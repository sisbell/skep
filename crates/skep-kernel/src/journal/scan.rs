//! The scan, which is recovery's read side.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use bincode::Options;

use super::attest::{self, Attestation};
use super::chain::{slot_digest, ChainLink};
use super::segment::{file_options, fsync_dir, scanned_above, SegmentMeta};
use super::{
    codec, find_magic, frame_len, parse_frame, record_frame_len, CommittedRecord, FramePayload,
    LogRecord, Marker, Parsed, Txn, FRAME_HEADER_LEN, MAGIC, MARKER_FRAME_LEN,
    MAX_CRASH_TAIL_BYTES, MAX_SEGMENT_LEN, MAX_TXN_BYTES, RESYNC_BUDGET_PASSES, STAMP_PREFIX,
};
use crate::error::{at_file, stamp_text, Cause, DamagedTail, DamagedTailTell};
use crate::{Seam, Seq, Step};

/// How a corrupt run (frames that fail their CRC or do not decode) ended (§7).
#[derive(Debug, PartialEq, Eq)]
enum RunEnd {
    /// The run ended on an intact frame that decodes.
    ///
    /// `at` = that next-intact coordinate; `inferred_max` = the greatest
    /// `Seq` the run itself can hold. The run's own seqs are unreadable, so
    /// these two are all that is known of its coordinates (§7). What each
    /// landing contributes is [`RunEnd::landed_on_record`] and
    /// [`RunEnd::landed_on_marker`], which are the only way the walk builds
    /// one of these.
    Landed { inferred_max: u64, at: u64 },
    /// The run reached end-of-journal before an intact frame that decodes.
    ///
    /// It classes as the un-acked / torn tail (`> W`), sound because the last
    /// committed marker is itself intact and so precedes any EOF-reaching run
    /// (§7). Whether that tail is a crash's or damage is a second question,
    /// asked of the whole tail once the scan returns
    /// ([`ScanOutcome::damaged_tail`]): an intact frame of no writer's in it,
    /// or a length past what one append leaves, makes it damage the open
    /// refuses rather than cuts.
    Eof,
}

impl RunEnd {
    /// Returns the end of a run that closed on an intact record.
    ///
    /// The run ends one below that record's own coordinate, and is reported
    /// at it (§7).
    fn landed_on_record(seq: u64) -> RunEnd {
        RunEnd::Landed {
            inferred_max: seq.saturating_sub(1),
            at: seq,
        }
    }

    /// Returns the end of a run that closed on an intact marker.
    ///
    /// A marker carries no `Seq` of its own, so the coordinate it contributes
    /// is one past its `last_seq`. At the ceiling there is no such coordinate
    /// and the run is reported at the ceiling itself — never wrapped to `0`,
    /// which would report a run above the base as one below it (§7).
    fn landed_on_marker(last_seq: u64) -> RunEnd {
        RunEnd::Landed {
            inferred_max: last_seq,
            at: last_seq.saturating_add(1),
        }
    }
}

/// One corrupt run as the walk met it.
///
/// How it ended ([`RunEnd`]), which the halts classify, and where its bytes
/// lie in the journal's files ([`RunPlace`]), which the account of a fatal
/// one names ([`run_cause`]).
#[derive(Debug, PartialEq, Eq)]
struct Run {
    end: RunEnd,
    place: RunPlace,
}

/// Where a corrupt run's bytes lie, resolved to file names by the walk.
///
/// Resolved while the segment list is in hand, as [`TailCut`] is, so the
/// account names the files that were scanned and no others. The run's own
/// `Seq`s are unreadable, but its place in the files is not — which is what
/// the act that clears it turns on: a run wholly in closed segments, whose
/// bytes never change once the segment after them begins (the writer appends
/// only to the active segment and rotates only after a committed marker, and
/// the tail cut never shortens a segment that ends on one), is cleared by
/// those files alone from any copy that holds the segment after them; a run
/// in the active segment, which every commit extends, is not.
#[derive(Debug, PartialEq, Eq)]
struct RunPlace {
    /// The segment files holding the run's bytes, first to last, by name.
    segments: Vec<String>,
    /// The byte of the first of them at which the run begins.
    from: usize,
    /// The byte of the last of them where the intact frame closing it begins.
    ///
    /// `None` where the run reaches that segment's end.
    to: Option<usize>,
    /// The segment listed after the last of them.
    ///
    /// `None` where the last is the active segment.
    next: Option<String>,
}

impl RunPlace {
    /// Returns the place of a run the walk opened and closed.
    ///
    /// The walk opened it at byte `from` of `segs[first]` and closed it at
    /// `landing` — the segment index and byte of the intact frame that closed
    /// it, `None` for a run that reached the journal's end. A landing at a
    /// segment's first byte holds none of the run: the run ended with the
    /// segment before. The landing's own segment is then never the run's
    /// first, since a run begins at a byte before the frame it lands on.
    ///
    /// # Panics
    ///
    /// May panic where `landing` does not lie after `(first, from)`, or
    /// `segs` holds no segment either names: places the walk never passes,
    /// since a run begins at a byte before the frame it lands on.
    fn of(
        segs: &[SegmentMeta],
        (first, from): (usize, usize),
        landing: Option<(usize, usize)>,
    ) -> RunPlace {
        let (last, to) = match landing {
            Some((segment, 0)) => (segment - 1, None),
            Some((segment, byte)) => (segment, Some(byte)),
            None => (segs.len() - 1, None),
        };
        RunPlace {
            segments: segs[first..=last].iter().map(SegmentMeta::name).collect(),
            from,
            to,
            next: segs.get(last + 1).map(SegmentMeta::name),
        }
    }
}

/// Why a scan could not produce an outcome (§7).
///
/// Both answers are the caller's to phrase in its own error vocabulary;
/// neither leaves a partial [`ScanOutcome`] for anyone to draw a verdict
/// from.
#[derive(Debug)]
pub(crate) enum ScanFail {
    /// A segment could not be read.
    Io(io::Error),
    /// A segment the scan could not take in within its bounds.
    ///
    /// Its resynchronization exceeded [`RESYNC_BUDGET_PASSES`], so its frame
    /// stream could not be enumerated in bounded work, or the file is longer
    /// than [`MAX_SEGMENT_LEN`], so it could not be read in bounded memory.
    /// Either way nothing derived from it would be more than a prefix of what
    /// the segment holds — a committed head that may be short, records that
    /// may be missing, a boundary set that may not be the journal's. Fatal at
    /// any height, which is why the scan refuses rather than answering with a
    /// qualification.
    Unscannable {
        /// The base's own coordinate, where the scan began.
        ///
        /// The damage lies somewhere in the segments it reads — above the
        /// base, or below it in a segment straddling it — and the scan could
        /// not get past the damage to say which coordinates it holds.
        at: u64,
        /// The account of the segment that refused.
        ///
        /// The segment by name, the bound it broke, and the act that clears
        /// it ([`oversized_cause`], [`unenumerable_cause`]).
        cause: Cause,
    },
}

impl From<io::Error> for ScanFail {
    fn from(e: io::Error) -> Self {
        ScanFail::Io(e)
    }
}

/// Where the un-acked / torn tail begins, and what it holds.
///
/// The segment file to cut, the offset to cut it at, and the wholly-later
/// segment files to remove (§7). Resolved to paths by the scan itself, while
/// the segment list is in hand, so a truncation cannot be aimed at a list
/// other than the one that was scanned. Beside them, measured off the same
/// read: the tail's length over every segment it reaches, and the first file
/// a byte of it lies in with the byte it begins at — the cut segment at the
/// offset where a byte lies past it, else the first wholly-later segment that
/// holds one, at `0`; `None` where the tail is empty. These are what the
/// damaged-tail verdict and its account read ([`ScanOutcome::damaged_tail`]),
/// before any file is touched.
struct TailCut {
    segment: PathBuf,
    offset: u64,
    discard: Vec<PathBuf>,
    bytes: u64,
    from: Option<(String, u64)>,
}

/// What a scan collects of the committed transactions it scans.
///
/// It is beyond what every scan derives — the head, the chain's running
/// value, the verdicts, the cut: the one thing the two entry functions differ
/// in, applied by [`ScanOutcome::collect_commit`], the only writer of either
/// collection, and read back by the outcome's doors to hold each caller to
/// what was collected — records above a fold bound were read and dropped,
/// and a boundary scan read every record and kept none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Collect {
    /// The committed records a fold to `bound` reads.
    ///
    /// Those at or below it, every one when `None` — and, at `Some`, the
    /// marker closing `bound` and the nearest boundary below it: [`scan`]'s,
    /// for recovery and the three one-boundary history reads.
    Records { bound: Option<u64> },
    /// Every committed marker above the base, and no record.
    ///
    /// Each as its `last_seq` and its signature slot: [`scan_boundaries`]'s,
    /// for the boundary read ([`crate::Kernel::boundaries_above`]).
    Boundaries,
}

/// The Pass-1 result (§7): what a scan derived of the region above its base.
///
/// The committed head (§7's `W`), the committed records a fold may read, the
/// corrupt runs, the commit chain's running value and the verdicts of its
/// links, where the tail to truncate begins, and — for a scan collected to a
/// boundary — what the marker closing it carries, or — for a boundary scan —
/// every committed boundary above the base with its slot. A scan that could
/// not enumerate the frame stream produces none of this — it answers
/// [`ScanFail`] — so nothing here is a prefix of what the region holds. What
/// it collected is bounded by the caller's own fold bound, or is the
/// boundaries and no record at all ([`Collect`]), which is why the records
/// are reached through [`ScanOutcome::records_to`] and the boundaries
/// through [`ScanOutcome::into_boundaries`] rather than read as a set; and
/// whether a caller must halt on what it found is one question, answered in
/// the order the verdicts speak ([`ScanOutcome::halt_to_head`],
/// [`ScanOutcome::halt_anywhere`]), the same under either mode.
pub(crate) struct ScanOutcome {
    /// The base this scan ran against — §7's `S_load`.
    ///
    /// Every judgment it answers is relative to that base, so it is carried
    /// here rather than re-supplied per question, where a caller could hand
    /// back a different one than the scan was run with.
    s_load: u64,
    /// The base's own chain value.
    ///
    /// The `SKC4` header's `chain_head`, or [`super::chain::CHAIN_GENESIS`]
    /// at genesis — which the marker closing the base's seq is compared with:
    /// the base-mismatch check. Carried for the reason `s_load` is.
    chain_at_base: [u8; 32],
    /// What this scan collected.
    ///
    /// As [`scan`] or [`scan_boundaries`] was called: a record scan's fold
    /// bound, `None` for the whole scanned region, or the boundary mode.
    /// Applied by [`ScanOutcome::collect_commit`], the only writer of the
    /// records collected below, of the nearest boundary below the bound, of
    /// the marker captured at it and of the boundaries, and read back by
    /// [`ScanOutcome::covers`], [`ScanOutcome::closing_marker`] and
    /// [`ScanOutcome::into_boundaries`] to hold a caller to it: records above
    /// a bound were read and dropped, so a fold past it is one this outcome
    /// cannot answer, and a boundary scan kept no record at all. Bounding the
    /// collection is what keeps a history read of one boundary from
    /// materializing the whole retained window; the boundary mode is what
    /// keeps the boundary read from materializing any record.
    collect: Collect,
    /// The last committed marker's `last_seq`, floored at `S_load` — §7's `W`.
    ///
    /// If no committed marker sits above the loaded checkpoint it is `S_load`
    /// itself and Pass 2 folds nothing. Never bounded: it is recovery's own
    /// fold bound, so it names the last committed marker of the whole scanned
    /// region.
    pub committed_head: u64,
    /// The committed transactions above the base, counted.
    ///
    /// Every marker [`ScanOutcome::collect_commit`] took whose `last_seq`
    /// exceeds `s_load`: the commits in `(S_load, W]`, which is what a
    /// recovery replays and reports as such ([`crate::Recovery`]'s
    /// `replayed`) — a count of transactions, never of the records they
    /// carry. Never bounded, for the reason the head is not: it counts the
    /// whole scanned region's.
    pub commits_above_base: u64,
    /// The records a fold may apply, unordered and unfiltered as collected.
    ///
    /// Written only by [`ScanOutcome::collect_commit`], which is where the
    /// collection bound is applied — and never under the boundary mode,
    /// which keeps no record; read through [`ScanOutcome::records_to`],
    /// which is where the order, the range and the one-coordinate-once rule
    /// are settled.
    committed_records: Vec<CommittedRecord>,
    /// The greatest committed boundary strictly below `bound`.
    ///
    /// Floored at the base — what a history read refuses a non-boundary with.
    /// Seeded with `s_load` and only ever raised, by
    /// [`ScanOutcome::collect_commit`], so a boundary below the base never
    /// names it: a segment straddling the base contributes boundaries with no
    /// base left to fold from. Never raised when `bound` is `None`, which
    /// asks no boundary question.
    nearest_below_bound: u64,
    /// Corrupt runs in scan order, each with where its bytes lie.
    ///
    /// What [`ScanOutcome::halt_to_head`] and [`ScanOutcome::halt_anywhere`]
    /// classify, through [`ScanOutcome::fatal_run`], and name the fatal one
    /// by. The verdict on a run belongs to those, not to a caller re-deriving
    /// the classifier.
    runs: Vec<Run>,
    /// The intact frames in the tail of a kind no torn write leaves.
    ///
    /// They are a commit marker that commits nothing, or a frame whose CRC
    /// passes and that does not decode, after the last committed marker.
    /// Counted by the walk and reset by every committed marker
    /// ([`ScanOutcome::collect_commit`]), so once the scan returns it counts
    /// them in the tail the cut removes ([`truncate_tail`]) — what a recovery
    /// reports as [`crate::Recovery`]'s `tail_cut_intact`. A crash leaves one
    /// only where the disk wrote an append's pages out of order; rot in the
    /// last committed transaction, or a rewrite of it, leaves one too, which
    /// is why one makes the tail damage ([`ScanOutcome::damaged_tail`]): the
    /// open refuses it until the cut is accepted, and then keeps the tail
    /// beside the journal before a byte of it is cut rather than cutting it
    /// in silence. Never bounded, for the reason the head is not.
    pub tail_intact: u64,
    /// The first intact frame of no writer's in the tail, as a tell.
    ///
    /// It is the frame [`ScanOutcome::tail_intact`] first counted — its
    /// kind, its segment and its byte, and the position it claims where it
    /// is a marker — recorded by the walk as it is met and reset beside the
    /// count by every committed marker, so once the scan returns it names
    /// the frame the damaged tail's account names ([`DamagedTailTell`]).
    /// `None` where the tail holds no such frame.
    tail_tell: Option<DamagedTailTell>,
    /// The greatest `last_seq` an intact marker in the tail claims.
    ///
    /// It is a marker after the last committed one that
    /// [`ScanOutcome::tail_intact`] counts, whose group it did not close — or
    /// `None` where no such marker stands. That claim is the position the
    /// transaction's acknowledgement named, where it was acknowledged: rot in
    /// the last committed transaction's records leaves its own marker intact
    /// and committing nothing, and this is that marker's `last_seq`. An intact
    /// frame that does not decode claims nothing, its fields unread. Reset
    /// beside the count by every committed marker
    /// ([`ScanOutcome::collect_commit`]), so once the scan returns it is the
    /// claim of the tail the cut removes — what a recovery reports as
    /// [`crate::Recovery`]'s `tail_cut_claimed`.
    pub tail_claimed: Option<u64>,
    /// The tail-truncation cut, `None` when nothing was scanned.
    ///
    /// It is what [`truncate_tail`] cuts. Resolved here and read there, so no
    /// caller can aim a truncation at a region other than the one this scan
    /// judged.
    tail: Option<TailCut>,
    /// The commit chain's running value.
    ///
    /// The chain of the last committed marker above the base, in journal
    /// order, else the base's own. Once the scan returns, that is the chain at
    /// the committed head — what the appender continues from and the
    /// recovered root carries. Advanced only by
    /// [`ScanOutcome::collect_commit`]; never bounded, for the reason the head
    /// is not.
    pub chain_head: [u8; 32],
    /// The first chain break above the base, as its transaction's `last_seq`.
    ///
    /// The committed transaction whose marker's `chain` was not the
    /// recomputation ([`ChainLink`]) over the previous committed transaction's
    /// value and its own bytes (its records, its marker's pre-chain fields, its
    /// salt and its slot's digest) — `None` when every link above the base
    /// verified. Recorded by [`ScanOutcome::collect_commit`] rather than
    /// refused on the spot, so the corrupt-run classification, which names the
    /// root cause when a run swallowed the predecessor, speaks first; ordered
    /// by [`ScanOutcome::chain_verdict`].
    chain_break: Option<u64>,
    /// The base mismatch (the tamper matrix's case 9, the at-head fork).
    ///
    /// The base's seq when the committed marker closing `s_load` itself was
    /// scanned and its `chain` is not `chain_at_base` — the `SKC4` header's
    /// `chain_head`, which nothing in the header covers. Two stored values
    /// disagreeing, nothing recomputed: the header was rewritten, or the
    /// marker was. `None` when they agree, and `None` — vacuously — when
    /// that marker was not scanned: a closed segment ending exactly at
    /// `s_load` is skipped, and one below the reclaim floor is gone. At the
    /// head the marker is scanned whenever the active segment holds it — not
    /// while that segment is empty after a rotation whose transaction failed
    /// or never landed, when the head's marker ends the closed segment before
    /// it and is skipped as the rest are. Recorded by
    /// [`ScanOutcome::collect_commit`], not refused, for the reason
    /// `chain_break` is; ordered by [`ScanOutcome::chain_verdict`].
    base_mismatch: Option<u64>,
    /// The edited transaction (case 2's coordinate), by its own last seq.
    ///
    /// The last seq of the first transaction whose frames were all intact and
    /// which an intact marker failed to close — its own marker refusing it
    /// ([`PendingTxn::commits`]), or its next intact frame being another
    /// transaction's marker, the marker's `txn` rewritten — the group's own
    /// last seq, since in the `last_seq`-edited shape the marker's is the
    /// forged field. No writer of this journal produces that shape:
    /// [`super::encode_txn`] streams `records_checksum` over the frames it
    /// writes and sets `last_seq` to the last record's, and emits one
    /// transaction's frames contiguously and `Seq`-ascending — so a clean
    /// group's next intact frame is its own marker — and
    /// [`super::Journal::commit_txn`] refuses a group past the budget before a
    /// byte lands; a crash truncates (a frame fails its CRC) or loses frames
    /// (they are absent), and never leaves a complete marker disagreeing with
    /// complete records. So the marker was rewritten — and the transaction it
    /// should have closed is un-committed, which on the last transaction is
    /// the tail cut in disguise this names before recovery cuts it. Recorded
    /// at any height, below the base as well: the verdict compares a marker
    /// with its own records and needs no link from the base. A group that met
    /// a corrupt or undecodable frame while open, or whose first record closed
    /// a corrupt run (the run may have eaten its own earlier frames), is not
    /// clean and never records here: that is the corrupt-run verdict's —
    /// which mid-history halts, and in the last transaction halts no recovery
    /// (the open item in [`crate::Kernel::open`]'s damage model) and halts a
    /// history read only where the run lands before the journal's end.
    /// Recorded by the walk itself, not refused; ordered by
    /// [`ScanOutcome::chain_verdict`].
    uncommitted_intact: Option<u64>,
    /// The committed marker closing `bound`, above the base.
    ///
    /// `None` when `bound` is `None`, is not a committed boundary above the
    /// base, or is the base's own seq (the base answers that itself). Captured
    /// by [`ScanOutcome::collect_commit`]; read through
    /// [`ScanOutcome::closing_marker`], which reads its presence as the
    /// membership test and holds its caller to the bound it is keyed on.
    closing_at_bound: Option<ClosingMarker>,
    /// The committed boundaries above the base, in journal order.
    ///
    /// Each as its marker's `last_seq` and the signature slot that marker
    /// carries — one entry per committed marker
    /// [`ScanOutcome::collect_commit`] took above `s_load`, under
    /// [`Collect::Boundaries`] alone; empty under a record scan, which
    /// captures the one marker closing its bound instead. Read through
    /// [`ScanOutcome::into_boundaries`], which holds its caller to the mode.
    /// The term that grows with the journal under the boundary mode: one
    /// entry per commit, an [`Attestation`] per attested one, and never a
    /// record.
    boundaries: Vec<(u64, Option<Attestation>)>,
}

/// What the committed marker closing a bounded scan's `bound` carries.
///
/// It is captured once, by [`ScanOutcome::collect_commit`], as that marker is
/// taken in the pass that verifies every link to the journal's end. Its
/// presence is the membership test every history read makes of its boundary,
/// and its fields are what the reads ask of one: the commit chain there
/// ([`crate::Kernel::chain_at`]) and the signature slot
/// ([`crate::Kernel::attestation_at`]).
#[derive(Clone)]
pub(crate) struct ClosingMarker {
    /// The marker's `chain`: the commit chain at the boundary.
    pub(crate) chain: [u8; 32],
    /// The marker's signature slot, `None` for the empty one.
    pub(crate) attestation: Option<Attestation>,
}

/// What a caller halts on: the coordinate naming the damage, and its account.
///
/// The account is there where it has one; the two are what a caller wraps as
/// its own `Corruption`.
type Halt = (u64, Option<Cause>);

impl ScanOutcome {
    /// Returns the first chain break above the base (the field).
    ///
    /// For [`ScanOutcome::chain_verdict`] to order. A caller outside the unit
    /// tests asks [`ScanOutcome::halt_to_head`] or
    /// [`ScanOutcome::halt_anywhere`], never this alone: three verdicts
    /// outrank it.
    fn chain_break(&self) -> Option<u64> {
        self.chain_break
    }

    /// Returns the base mismatch (the field).
    ///
    /// For [`ScanOutcome::chain_verdict`] to order: `Some(s_load)` when the
    /// scanned marker closing the base's seq does not carry the header's
    /// `chain_head`.
    fn base_mismatch(&self) -> Option<u64> {
        self.base_mismatch
    }

    /// Returns the first intact transaction no intact marker closed.
    ///
    /// It is the field, by the transaction's own last seq, for
    /// [`ScanOutcome::chain_verdict`] to order.
    fn uncommitted_intact(&self) -> Option<u64> {
        self.uncommitted_intact
    }

    /// Returns the first of the chain's verdicts, in the order they speak.
    ///
    /// The coordinate and the account of each: the base mismatch
    /// ([`ScanOutcome::base_mismatch`]), then the intact transaction no
    /// intact marker closes ([`ScanOutcome::uncommitted_intact`]), then the
    /// chain break ([`ScanOutcome::chain_break`]). A verdict of an earlier
    /// kind speaks first whatever its coordinate: the base mismatch sits at
    /// the base, below every chain link a scan judges, and the un-committed
    /// transaction is the root of the break the next committed one shows. The
    /// corrupt run's verdict speaks before all three, in
    /// [`ScanOutcome::halt_on`] — this method's one caller outside the unit
    /// tests, which both halts go through. `None` when every link verified.
    fn chain_verdict(&self) -> Option<(u64, Cause)> {
        if let Some(at) = self.base_mismatch() {
            return Some((at, base_mismatch_cause(at)));
        }
        if let Some(at) = self.uncommitted_intact() {
            return Some((at, uncommitted_intact_cause(at)));
        }
        self.chain_break().map(|at| (at, chain_break_cause(at)))
    }

    /// Collects a committed transaction's contribution, judging its link first.
    ///
    /// A link is judged against the chain the transaction found. *Above* the
    /// base, the marker's `chain` must be the recomputation over the running
    /// value the group opened on and the group's own bytes — its records, the
    /// marker's pre-chain fields, its salt and its slot's digest
    /// ([`PendingTxn::recomputed_chain`]) — else the first chain break is
    /// recorded at its `last_seq`; the running chain then continues from the
    /// marker's own claim, so one edit is one verdict at its own coordinate,
    /// and the marker closing the collection bound is captured for
    /// [`ScanOutcome::closing_marker`]. *At* the base, the marker's stored
    /// chain must be `chain_at_base` — two stored values compared, nothing
    /// recomputed — else the base mismatch is recorded. *Below* the base, the
    /// base embodies the transaction and nothing is judged, exactly as a
    /// corrupt run there is harmless. Recorded, never refused: the callers
    /// halt.
    ///
    /// Then the collection: the marker's `last_seq` raises the committed head
    /// and — below a record scan's collection bound — the nearest boundary
    /// below it, and the group's records join the committed set, those at or
    /// below the bound. The head is deliberately unbounded: it is recovery's
    /// own fold bound, so it must name the last committed marker wherever it
    /// sits. What is collected obeys `bound`, and per record rather than per
    /// group, so a transaction straddling the bound keeps the half below it.
    /// That asymmetry is the whole of what `bound` means, and stating it here
    /// is what keeps it off the walk — this is the only writer of either, so
    /// the rule has one site. Under the boundary mode ([`Collect::Boundaries`])
    /// the same site keeps, of every committed marker above the base, its
    /// `last_seq` and its slot, and releases the group's records with the
    /// group: the mode answers boundaries, not a fold, so no record is kept
    /// — which is the whole of what the mode means, stated at the one site
    /// that could keep one.
    ///
    /// Both are taken: the walk is done with a marker and its group once they
    /// commit, so the slot's blob moves whole into the captured
    /// [`ClosingMarker`], or into the boundary list, converted by the slot
    /// rule ([`admitted_slot`]) — the rule the marker decoder asked of these
    /// very bytes, so the conversion answers as the decode did.
    fn collect_commit(&mut self, marker: Marker, group: PendingTxn) {
        if marker.last_seq > self.s_load {
            if group.recomputed_chain(&marker) != marker.chain {
                self.chain_break.get_or_insert(marker.last_seq);
            }
            self.chain_head = marker.chain;
            self.commits_above_base += 1;
            match self.collect {
                Collect::Records { bound } if bound == Some(marker.last_seq) => {
                    self.closing_at_bound = Some(ClosingMarker {
                        chain: marker.chain,
                        attestation: admitted_slot(marker.sig_alg, marker.sig),
                    });
                }
                Collect::Records { .. } => {}
                Collect::Boundaries => {
                    self.boundaries
                        .push((marker.last_seq, admitted_slot(marker.sig_alg, marker.sig)));
                }
            }
        } else if marker.last_seq == self.s_load && marker.chain != self.chain_at_base {
            self.base_mismatch.get_or_insert(self.s_load);
        }
        // Whatever intact frame of no writer's preceded this marker lies below
        // a committed one now, and so outside any tail a cut removes.
        self.tail_intact = 0;
        self.tail_claimed = None;
        self.tail_tell = None;
        self.committed_head = self.committed_head.max(marker.last_seq);
        let Collect::Records { bound } = self.collect else {
            // The boundary mode keeps no record: the group, and every record
            // it holds, is released here.
            return;
        };
        if bound.is_some_and(|b| marker.last_seq < b) {
            self.nearest_below_bound = self.nearest_below_bound.max(marker.last_seq);
        }
        // Each record of the group is stamped with the transaction's own
        // coordinate — the marker's `last_seq` — which is what the fold is
        // handed for it (`CommittedRecord::committed_at`).
        self.committed_records.extend(
            group
                .records
                .into_iter()
                .filter(|entry| bound.is_none_or(|b| entry.seq <= b))
                .map(|entry| CommittedRecord { committed_at: marker.last_seq, ..entry }),
        );
    }

    /// Returns why a recovery cannot answer from this scan, if it cannot.
    ///
    /// It is the first at-rest verdict, in the order the verdicts speak — the
    /// corrupt run a recovery cannot answer around, then the chain's own, in
    /// [`ScanOutcome::chain_verdict`]'s order — as the coordinate naming the
    /// damage and its account (a corrupt run's own bytes are unreadable, so
    /// its account is where they lie, which the walk knows, and the act that
    /// clears it). The run speaks first because it is the root cause: a run
    /// that swallowed a transaction breaks the chain at the next one. The
    /// order has one site, [`ScanOutcome::halt_on`], which this and
    /// [`ScanOutcome::halt_anywhere`] share, so no caller can ask the chain
    /// before the run, or one of the chain's verdicts without the others.
    ///
    /// The run is classified within the committed region this scan derived:
    /// a run above the committed head is the un-acked / torn tail, which
    /// recovery discards (§7) — where that tail is a crash's. Whether it is
    /// one is the next question, asked after these verdicts and before the
    /// cut ([`ScanOutcome::damaged_tail`]): a rewrite that leaves one of the
    /// last transaction's frames intact and undecodable opens a run here
    /// above the head, which no verdict of this method halts on, and makes
    /// the tail damage, which that one refuses.
    pub(crate) fn halt_to_head(&self) -> Option<Halt> {
        self.halt_on(self.fatal_run(Some(self.committed_head)))
    }

    /// Returns the tail as damage, where it is not a crash's (§7).
    ///
    /// The tail is the bytes after the last committed marker, which the cut
    /// removes. A crash leaves one interrupted append's: intact record frames
    /// of one transaction and at most one short or CRC-failing frame, at most
    /// [`MAX_CRASH_TAIL_BYTES`] together, none of it acknowledged. Three
    /// tells say the tail is not that, the first met naming it
    /// ([`DamagedTailTell`]): an intact commit marker that commits nothing
    /// and a CRC-intact frame that does not decode — the frames
    /// [`ScanOutcome::tail_intact`] counts, rot in or a rewrite of the last
    /// acknowledged transaction — and a tail longer than one append leaves
    /// with no such frame in it, decay over the trailing bytes or bytes no
    /// writer left. Such a tail may hold an acknowledged write, so it is the
    /// open's ninth halt ([`crate::OpenError::Corruption`]) until the cut is
    /// accepted, when [`truncate_tail`] keeps every byte of it first. `None`
    /// for a crash's tail and for a journal that ends on its last committed
    /// marker, which the cut removes or leaves as every open does.
    ///
    /// Asked by a recovery alone: a history read truncates nothing, and
    /// answers the committed region whatever the tail holds.
    pub(crate) fn damaged_tail(&self) -> Option<DamagedTail> {
        let tail = self.tail.as_ref()?;
        let (segment, byte) = tail.from.clone()?;
        let tell = match &self.tail_tell {
            Some(tell) => tell.clone(),
            None if tail.bytes > MAX_CRASH_TAIL_BYTES => {
                DamagedTailTell::LongerThanOneAppend { bound: MAX_CRASH_TAIL_BYTES }
            }
            None => return None,
        };
        Some(DamagedTail {
            segment,
            byte,
            head: Seq(self.committed_head),
            bytes: tail.bytes,
            intact: self.tail_intact,
            claimed: self.tail_claimed.map(Seq),
            tell,
        })
    }

    /// Returns the position no transaction after an accepted cut takes (§7).
    ///
    /// It is the committed head, raised to the greatest position an intact
    /// marker in the tail claims ([`ScanOutcome::tail_claimed`]) where that
    /// claim is trusted: a client holding the acknowledgement that named it
    /// then finds no other write under its position, only a missing one, and
    /// the positions between the head and the claim are a gap the next
    /// recovery folds across without a contiguity check. The claim is
    /// trusted only as far as the tail could hold it — a record frame of the
    /// smallest payload per position, so a `last_seq` forged past what the
    /// tail's bytes could number is not — and never to the order's ceiling,
    /// where no successor could follow it. What the appender's first
    /// transaction after the cut draws past, and what a rollback of a failed
    /// transaction never goes below.
    pub(crate) fn restored_high_water(&self) -> u64 {
        let head = self.committed_head;
        let Some(claimed) = self.tail_claimed.filter(|&claimed| claimed > head) else {
            return head;
        };
        let could_hold = self.tail.as_ref().map_or(0, |tail| tail.bytes / record_frame_len(0));
        if claimed - head <= could_hold && claimed < u64::MAX - 1 {
            claimed
        } else {
            head
        }
    }

    /// Returns why a history read cannot answer from this scan, if it cannot.
    ///
    /// The same order as [`ScanOutcome::halt_to_head`], with the run
    /// classified at any height. A history read truncates nothing, so a run
    /// above the committed head is at-rest damage rather than a tail — and
    /// since a run's own seqs are unreadable, its reach below `inferred_max`
    /// is unknowable, so answering around it could answer from a hole (§7).
    pub(crate) fn halt_anywhere(&self) -> Option<Halt> {
        self.halt_on(self.fatal_run(None))
    }

    /// Returns whether a recovery from this base reads all through `at`.
    ///
    /// So it is where a committed marker closes `at` and none of the at-rest
    /// verdicts ([`ScanOutcome::halt_to_head`]) lands at or below it. What
    /// lands above is no matter here: a recovery from a base at `at` meets it
    /// too, so that base is worth no more for it than this one. Asked of a
    /// boundary scan, or of a scan collected to `at`: any other holds no
    /// marker of `at`, and answers `false`.
    pub(crate) fn reads_through(&self, at: u64) -> bool {
        let closed = match self.collect {
            Collect::Records { bound } => bound == Some(at) && self.closing_at_bound.is_some(),
            Collect::Boundaries => self.boundaries.iter().any(|&(closed, _)| closed == at),
        };
        let run = self.runs.iter().any(|run| match run.end {
            RunEnd::Landed { inferred_max, at: lands } => inferred_max > self.s_load && lands <= at,
            RunEnd::Eof => false,
        });
        let link = [self.base_mismatch(), self.uncommitted_intact(), self.chain_break()];
        closed && !run && !link.into_iter().flatten().any(|named| named <= at)
    }

    /// Applies the order both halts share, once each has classified its run.
    ///
    /// The run first, with the account of where its bytes lie and the act
    /// that clears it ([`run_cause`]), then the chain's own verdicts.
    fn halt_on(&self, fatal_run: Option<(u64, &RunPlace)>) -> Option<Halt> {
        fatal_run
            .map(|(at, place)| (at, Some(run_cause(place))))
            .or_else(|| self.chain_verdict().map(|(at, cause)| (at, Some(cause))))
    }

    /// Returns the run a fold over `(s_load, bound]` cannot answer around.
    ///
    /// It is the `at` payload of the first corrupt run whose inferred `Seq`
    /// max lands in that range — durable committed data the folded state
    /// needs, and unreadable — and where its bytes lie. Halt, never drop
    /// (§7). `bound = None` is unbounded above: every landed run above the
    /// base is fatal, however far above it lands.
    ///
    /// The run is classified by its `inferred_max` and reported by its `at`,
    /// and keeping the two apart is what the boundary case turns on: a run
    /// wholly embodied in the base can still land on the very next coordinate
    /// (`at = s_load + 1`), which is harmless — its content is already in the
    /// base — where classifying by `at` would spuriously halt. A
    /// [`RunEnd::Eof`] run is never fatal: it is the un-acked / torn tail,
    /// which the last committed marker precedes.
    fn fatal_run(&self, bound: Option<u64>) -> Option<(u64, &RunPlace)> {
        self.runs.iter().find_map(|run| match run.end {
            RunEnd::Landed { inferred_max, at }
                if inferred_max > self.s_load && bound.is_none_or(|b| inferred_max <= b) =>
            {
                Some((at, &run.place))
            }
            _ => None,
        })
    }

    /// Returns the corrupt runs below the base this scan read and passed over.
    ///
    /// How many, and the account of the first in scan order — where its bytes
    /// lie, the position it can hold none above, and the act that clears it
    /// ([`passed_over_account`]). Exactly the landed runs [`fatal_run`] passes
    /// over at every bound, whose inferred `Seq` max the base embodies — save
    /// a run inferred to hold no position at all, junk ahead of a journal's
    /// first frame, which no base lies below and so no derivation meets.
    ///
    /// The base embodies every position such a run can hold, so a recovery
    /// answers around it; a derivation from a base below the run's inferred
    /// max does not — a history read from an older base, an open that falls
    /// back past this one — and halts on it ([`ScanOutcome::halt_anywhere`],
    /// [`ScanOutcome::halt_to_head`]). So a recovery reports them
    /// ([`crate::Recovery`]'s `runs_passed_over`) rather than passing over in
    /// silence damage the next fallback meets.
    ///
    /// [`fatal_run`]: ScanOutcome::fatal_run
    pub(crate) fn runs_passed_over(&self) -> (u64, Option<String>) {
        let below: Vec<(u64, &RunPlace)> = self
            .runs
            .iter()
            .filter_map(|run| match run.end {
                RunEnd::Landed { inferred_max, .. }
                    if inferred_max > 0 && inferred_max <= self.s_load =>
                {
                    Some((inferred_max, &run.place))
                }
                _ => None,
            })
            .collect();
        let first =
            below.first().map(|&(inferred_max, place)| passed_over_account(inferred_max, place));
        (below.len() as u64, first)
    }

    /// Returns whether this scan can answer a fold over `(s_load, bound]`.
    ///
    /// That is, whether `bound` is at or below the boundary this scan
    /// collected to. Records above that boundary were read and dropped, so a
    /// fold past it cannot restore them and would answer `Ok` with a world
    /// missing exactly the range between (§7). A boundary scan read every
    /// record and kept none, so it covers no fold at all.
    fn covers(&self, bound: u64) -> bool {
        match self.collect {
            Collect::Records { bound: collected } => collected.is_none_or(|c| bound <= c),
            Collect::Boundaries => false,
        }
    }

    /// Returns the committed marker closing boundary `at`.
    ///
    /// It is the question every one-boundary history read asks of a scan above
    /// its base: whether a committed marker closes `at`, and what it carries.
    /// The capture is keyed on the collection bound, so its presence is the
    /// membership test, and one answer serves every read.
    ///
    /// # Errors
    ///
    /// Where no committed marker closes `at`, `Err` is the nearest boundary
    /// below `at`, never below the base — the value a refusal of a
    /// non-boundary names.
    ///
    /// # Panics
    ///
    /// Panics unless this scan collected to exactly `at`, above its base
    /// ([`scan`]'s `bound` was `Some(at)`, and `at > s_load`). The capture is
    /// keyed on that bound and on nothing else, so a scan collected to any
    /// other — a boundary scan among them, which captures no closing marker
    /// — would answer every boundary as absent: a caller's bug, answered as
    /// one, as [`ScanOutcome::records_to`] answers a fold past its
    /// collection.
    pub(crate) fn closing_marker(&self, at: u64) -> Result<&ClosingMarker, u64> {
        assert!(
            self.collect == Collect::Records { bound: Some(at) } && at > self.s_load,
            "boundary {at} asked of a scan that collected {:?} above {}: the capture is keyed \
             on the collection bound (Base::scan)",
            self.collect,
            self.s_load
        );
        self.closing_at_bound.as_ref().ok_or(self.nearest_below_bound)
    }

    /// Returns the committed boundaries above the base, each with its slot.
    ///
    /// Every one, each with the signature slot its marker carries, in journal
    /// order, which is `Seq` order for every journal this kernel's writer
    /// appended: the one question the boundary read asks of a scan
    /// ([`crate::Kernel::boundaries_above`]), asked after the at-rest verdicts
    /// ([`ScanOutcome::halt_anywhere`]) have spoken, as every history read
    /// asks its question. Taken rather than borrowed: the outcome holds
    /// nothing else that read wants, and the slots move rather than copy.
    ///
    /// # Panics
    ///
    /// Panics unless this scan collected boundaries ([`scan_boundaries`]). A
    /// record scan captures the one marker closing its bound and lists none,
    /// so asking it would answer every boundary as absent: a caller's bug,
    /// answered as one, as [`ScanOutcome::closing_marker`] answers a scan
    /// collected to another bound.
    pub(crate) fn into_boundaries(self) -> Vec<(u64, Option<Attestation>)> {
        assert!(
            self.collect == Collect::Boundaries,
            "the boundaries asked of a scan that collected {:?}: only a boundary scan lists \
             them (Base::scan_boundaries)",
            self.collect
        );
        self.boundaries
    }

    /// Returns the committed records a fold over `(s_load, bound]` must apply.
    ///
    /// In `Seq` order and each coordinate once. Order, range and uniqueness
    /// are all facts about the set *this* scan derived, so they are settled
    /// here rather than by whoever folds: [`crate::WorldState::apply`] is not
    /// required to be idempotent, so a coordinate applied twice is silent
    /// double application answered `Ok` — while a `Seq` merely missing is not
    /// corruption at all, since a burned-`Seq` gap folds harmlessly (§6/§7).
    ///
    /// # Errors
    ///
    /// `Err` is a `Seq` this scan saw twice in that range — a journal no
    /// sequencer here wrote, since each coordinate is minted once. This is the
    /// across-transactions half of "no coordinate twice"; [`PendingTxn`]'s
    /// `ordered` is the within-transaction half, and both sit with the journal
    /// they are properties of.
    ///
    /// # Panics
    ///
    /// Panics unless `bound` is at or below the boundary this scan collected
    /// to ([`ScanOutcome::covers`]), which a boundary scan never is: records
    /// above the bound were read and dropped, and a boundary scan kept none,
    /// so a fold past either reads records that were never collected, which
    /// no filter can restore — a caller's bug, answered as one rather than
    /// with a world short by exactly that range.
    pub(crate) fn records_to(&self, bound: u64) -> Result<Vec<&CommittedRecord>, u64> {
        assert!(
            self.covers(bound),
            "fold to {bound} against a scan that did not collect that far, or collected no \
             record at all: what was never collected cannot be restored (Base::scan, \
             Base::scan_boundaries)"
        );
        let mut records: Vec<&CommittedRecord> = self
            .committed_records
            .iter()
            .filter(|entry| entry.seq > self.s_load && entry.seq <= bound)
            .collect();
        records.sort_by_key(|entry| entry.seq);
        match records.windows(2).find(|pair| pair[0].seq == pair[1].seq) {
            Some(pair) => Err(pair[0].seq),
            None => Ok(records),
        }
    }
}

/// The record frames of the one transaction a scan currently has open (§1/§7).
///
/// They are accumulated as they arrive. A scan holds one of these at a time.
/// That is the writer's own shape: [`super::encode_txn`] emits a
/// transaction's records contiguously and closes them with its marker, so a
/// group left open by an intervening transaction's record can never be
/// closed by a later marker.
///
/// One group at a time is not by itself a memory bound, because a journal is
/// not obliged to have been written by this writer: frames spread across all
/// its segments, all carrying one `txn`, are one group. So the size of the
/// group is bounded here, by the same [`MAX_TXN_BYTES`] the write path
/// refuses at ([`Self::oversize`]) — one segment's bytes plus one
/// transaction's worth, which is the memory floor [`crate::Kernel::open`]
/// promises on every replica.
struct PendingTxn {
    txn: Txn,
    /// CRC32C over the record-frame payloads in arrival order.
    ///
    /// That is `Seq` order for anything this writer produced. Streaming it is
    /// what lets the group carry one copy of each record instead of a second
    /// copy kept only to checksum later.
    checksum: u32,
    last_seq: Option<u64>,
    /// Cleared by a record that does not exceed its predecessor.
    ///
    /// That is a transaction this writer cannot emit, and it is the shape that
    /// would have a non-idempotent [`crate::WorldState::apply`] fold one
    /// coordinate twice, so such a transaction never commits however its
    /// checksum lands.
    ordered: bool,
    /// What this group counts against [`MAX_TXN_BYTES`].
    ///
    /// It is accounted to the figure the write side's budget charges
    /// ([`super::Journal::commit_txn`]): seeded with the empty marker's frame,
    /// [`MARKER_FRAME_LEN`], whatever the slot of the marker that closes the
    /// group holds — the slot sits outside the budget on both sides, as
    /// [`MARKER_FRAME_LEN`]'s card says — then charged [`frame_len`] per
    /// record, which is [`super::record_frame_len`] reached from the framed
    /// payload a reader actually holds rather than from the record's own
    /// bytes. For an unattested group that is the very length
    /// [`super::txn_encoded_len`] gives the write side; an attested one
    /// occupies its blob's width more, which neither side's budget counts.
    accounted: u64,
    /// Set once [`Self::accounted`] passes [`MAX_TXN_BYTES`].
    ///
    /// A group past the budget is one no writer here can emit —
    /// [`super::Journal::commit_txn`] refuses it before a byte is appended —
    /// so the reader enforces the same bound rather than trusting it, which
    /// is what holds a scan's group memory to one transaction's worth against
    /// a journal this writer did not write.
    oversize: bool,
    /// The group's records, in arrival order.
    ///
    /// Released the moment the group is known dead, since nothing downstream
    /// can want it.
    records: Vec<CommittedRecord>,
    /// The chain link this group would close, streamed beside the checksum.
    ///
    /// It is streamed from the same payloads: opened on the running chain
    /// value ([`ScanOutcome::chain_head`]) — which cannot move while a group
    /// is open, since only a committed marker moves it and a committed marker
    /// closes the group — and closed with the marker's fields by
    /// [`PendingTxn::recomputed_chain`].
    link: ChainLink,
    /// Whether every frame this group could have had was seen intact.
    ///
    /// Set at [`PendingTxn::open`], and cleared by the walk when a corrupt run
    /// lands on one of the group's records — opened there, the run may have
    /// been this transaction's own earlier frames — or when a corrupt or
    /// undecodable frame is met while the group is open. A clean group no
    /// intact marker closes — its own refusing it, or another transaction's
    /// following it — is the shape no writer produces
    /// ([`ScanOutcome::uncommitted_intact`]); an unclean one is the
    /// corrupt-run verdict's, whatever its marker says.
    clean: bool,
}

impl PendingTxn {
    /// Returns a group with nothing in it yet, its link opened on `prev_chain`.
    ///
    /// `prev_chain` is the running chain value. It starts clean; the walk,
    /// which alone sees what could have cost it frames, clears that on the
    /// group itself.
    fn open(txn: Txn, prev_chain: &[u8; 32]) -> PendingTxn {
        PendingTxn {
            txn,
            checksum: 0,
            last_seq: None,
            ordered: true,
            // The write side's own starting figure, so an honest transaction
            // at the budget accounts to exactly the budget and is admitted.
            accounted: MARKER_FRAME_LEN,
            oversize: false,
            records: Vec::new(),
            link: ChainLink::open(prev_chain),
            clean: true,
        }
    }

    /// Returns the chain value `marker` must carry to close this group.
    ///
    /// It is this group's honest close: the link opened on the running value,
    /// streamed with this group's payloads, closed with the marker's own
    /// pre-chain fields, the salt the marker carries and the digest of the
    /// slot it carries — the writer's computation ([`super::encode_txn`])
    /// re-run from the bytes the CRC verified. The salt and the slot are read
    /// here, never drawn: a replay
    /// under any [`crate::SaltSource`] recomputes the link the writer closed,
    /// and an edited salt, or a slot stripped or altered since the commit,
    /// is a link that fails.
    fn recomputed_chain(&self, marker: &Marker) -> [u8; 32] {
        self.link.clone().close(
            marker.txn,
            marker.last_seq,
            marker.records_checksum,
            &marker.salt,
            &slot_digest(marker.sig_alg, &marker.sig),
        )
    }

    /// Takes one record frame of this transaction.
    ///
    /// `payload` is the frame payload exactly as framed, which is what
    /// `records_checksum` covers — and the chain, and what [`frame_len`]
    /// charges, a framed payload being the inner level
    /// [`super::record_payload_len`] gives the write side.
    fn push(&mut self, record: LogRecord, payload: &[u8]) {
        if self.last_seq.is_some_and(|prev| record.seq <= prev) {
            self.ordered = false;
        }
        self.last_seq = Some(record.seq);
        self.checksum = crc32c::crc32c_append(self.checksum, payload);
        self.link.add_payload(payload);
        self.accounted = self.accounted.saturating_add(frame_len(payload.len() as u64));
        self.oversize |= self.accounted > MAX_TXN_BYTES;
        if self.ordered && !self.oversize {
            self.records.push(CommittedRecord {
                seq: record.seq,
                bytes: record.bytes,
                // The marker's `last_seq` once it closes the group; its own
                // coordinate until then.
                committed_at: record.seq,
            });
        } else {
            // Dead: this group can never commit, so its records are released
            // as soon as that is known. The checksum and `last_seq` keep
            // advancing, so the refusal stays the one `commits` states.
            self.records = Vec::new();
        }
    }

    /// Returns whether `marker` commits this group (§1).
    ///
    /// It does when the marker is intact + durable (it is on the disk we
    /// read) + `records_checksum`-valid over a `Seq`-ascending group that the
    /// marker's own `last_seq` closes and that fits the journal's
    /// per-transaction budget.
    ///
    /// The `last_seq` conjunct is the one the checksum cannot supply: the
    /// checksum ties the records to the marker, while `last_seq` is a separate
    /// field under no protection but the frame CRC. [`super::encode_txn`] sets
    /// it to the last record's own `Seq`, so a marker claiming less is one
    /// this writer cannot emit — and it is the shape that has the fold drop
    /// committed records above the claim while the sequencer restarts over
    /// their coordinates, which the next recovery then meets as one `Seq`
    /// presented twice.
    ///
    /// The budget conjunct is the reader's half of a bound the write path
    /// already keeps: accepting a group past [`MAX_TXN_BYTES`] would fold a
    /// transaction this kernel could not have committed, and would let a
    /// journal spread one `txn` over all its segments while the scan held
    /// every record of it.
    fn commits(&self, marker: &Marker) -> bool {
        self.ordered
            && !self.oversize
            && self.last_seq == Some(marker.last_seq)
            && self.checksum == marker.records_checksum
    }
}

/// Reads one segment whole for [`scan`].
///
/// A file longer than [`MAX_SEGMENT_LEN`] is refused on its length alone,
/// before a byte of it is read: that length is the file's own claim, and an
/// allocation sized by it is what the ceiling exists to refuse. `take` bounds
/// the read even when the file grows after its length is read — a live
/// appender beneath [`crate::Kernel::world_at`] — and a read that reaches
/// past the ceiling refuses as well, since what it holds is then a prefix of
/// the file.
///
/// # Errors
///
/// Either refusal, as [`ScanFail::Unscannable`], names the segment and its
/// length ([`oversized_cause`]); a read that fails names the segment and the
/// act ([`ScanFail::Io`]).
fn read_segment(seg: &SegmentMeta, s_load: u64) -> Result<Vec<u8>, ScanFail> {
    let name = seg.name();
    let file = File::open(&seg.path).map_err(at_file(&name, "read"))?;
    let claimed = file.metadata().map_err(at_file(&name, "read"))?.len();
    if claimed > MAX_SEGMENT_LEN {
        return Err(ScanFail::Unscannable { at: s_load, cause: oversized_cause(&name, claimed) });
    }
    // `claimed` is at most the ceiling, 2^27, so the cast is exact on any 32-
    // or 64-bit target and the reservation is the file's own size, as
    // `fs::read` would make it.
    let mut buf = Vec::with_capacity(claimed as usize);
    file.take(MAX_SEGMENT_LEN + 1).read_to_end(&mut buf).map_err(at_file(&name, "read"))?;
    if buf.len() as u64 > MAX_SEGMENT_LEN {
        return Err(ScanFail::Unscannable {
            at: s_load,
            cause: oversized_cause(&name, buf.len() as u64),
        });
    }
    Ok(buf)
}

/// Scans the journal above `s_load` in file order: Pass 1 (§7).
///
/// File order is `Seq` order — in-order append plus the prior recovery's tail
/// truncation. The scan resynchronizes past bad frames via the magic word
/// (accepting only intact frames — a coincidental magic inside a payload
/// fails the CRC check and the scan continues), groups record frames by
/// `txn` — not file position — to validate each marker's `records_checksum`,
/// and derives `W`.
///
/// A transaction commits only if its records arrive `Seq`-ascending as well
/// as checksum-valid ([`PendingTxn`]), so no journal can present one
/// coordinate twice inside a transaction and have it folded twice.
///
/// Closed segments whose inferred `lastSeq` (successor's `firstSeq` − 1, a
/// conservative upper bound under TolerateGap burns) is `≤ s_load` are
/// skipped without opening them; the active (final) segment is always scanned
/// (§1/§7) — [`scanned_above`], the one statement of the rule. A corrupt run
/// persists across a segment boundary: the journal is one logical
/// `Seq`-ordered stream.
///
/// `bound` is the boundary the caller reads at, when it has one: committed
/// records above it are not collected, since no caller reads them, so a
/// history read of one boundary above a checkpoint does not materialize
/// every committed record in the retained window. `None` collects the whole
/// scanned region, which recovery needs — its own bound is
/// [`ScanOutcome::committed_head`], and that is not known until this returns.
/// Every segment above the base is still read either way: the corrupt-run
/// classification is at any height, and [`ScanOutcome::committed_head`] and
/// the tail cut must name the last committed marker wherever it sits.
///
/// Memory: one segment's bytes — at most [`MAX_SEGMENT_LEN`], a longer file
/// being refused ([`ScanFail::Unscannable`]) before a byte of it is read,
/// since its length is its own claim — one transaction's records, and the
/// committed records of the scanned region at or below `bound` — the last of
/// which is the term that grows with the journal, and is what a caller bounds
/// by checkpointing, or by asking for a lower boundary.
///
/// Work: the sequential walk is one pass per scanned segment, and
/// resynchronization is bounded at [`RESYNC_BUDGET_PASSES`] more. A segment
/// that exhausts that budget refuses the scan outright
/// ([`ScanFail::Unscannable`]) rather than answering with a prefix, so a
/// payload that plants frame headers costs a bounded scan and a halt rather
/// than an unbounded one.
///
/// **The chain is verified here**, in the same pass, by
/// [`ScanOutcome::collect_commit`] as each committed marker is taken: every
/// committed transaction above `s_load` must carry, in its marker, the
/// recomputation of [`ChainLink`] over the previous committed transaction's
/// value — `chain_at_base` for the first, which is
/// [`super::chain::CHAIN_GENESIS`] from genesis and the `SKC4` header's
/// `chain_head` off a checkpoint — its own record payloads as the CRC
/// verified them, the marker's pre-chain fields, the salt the marker itself
/// carries (`SKJ4`; read, never drawn) and the digest of the signature slot
/// it carries. A mismatch is recorded as the first chain break
/// ([`ScanOutcome::chain_break`]) and the running value continues from the
/// marker's own claim; transactions at or below the base are not verified,
/// being embodied in it, exactly as a corrupt run there is harmless. The
/// link is verified in journal order, which is the order the writer chained
/// in, and it is verified without re-serializing a record: the record bytes
/// hashed are the framed payloads in the buffer, and the marker's fields are
/// fixed-width.
///
/// **Two more verdicts are recorded** in the same pass, refused by the callers
/// as the break is. The base mismatch, judged by
/// [`ScanOutcome::collect_commit`] beside the chain: when the committed
/// marker closing `s_load` itself is scanned — at the head whenever the
/// active segment holds it, which it does unless that segment is empty after
/// a rotation whose transaction failed or never landed; mid-history whenever
/// the base's segment is — its `chain` must equal `chain_at_base`, the
/// header's `chain_head`, else [`ScanOutcome::base_mismatch`] names the base:
/// two stored values disagree, and a header edited at the head, which no
/// link above it would ever judge, is seen here rather than forked from. The
/// edited transaction, judged by the walk itself, since it concerns a group
/// that did not commit: a group whose every frame was intact and which an
/// intact marker fails to close — refusing it, or naming another transaction
/// as its own — a shape no writer of this format produces, is recorded as
/// [`ScanOutcome::uncommitted_intact`] at the group's own last seq, naming
/// the transaction that was edited rather than the next one, whose link then
/// also fails. Neither moves `committed_head`, what is collected or the tail
/// cut: the scan records, the callers halt. And one marker is captured, by
/// [`ScanOutcome::collect_commit`] too: the committed marker closing `bound`,
/// its chain and its signature slot, which [`ScanOutcome::closing_marker`]
/// answers every one-boundary history read's boundary judgment with — or,
/// under [`scan_boundaries`], the same pass in its other collection mode,
/// every committed marker above the base, as its boundary and its slot.
///
/// `segs` must be ascending by `firstSeq`, as
/// [`super::segment::list_segments`] produces it. The skip rule
/// ([`scanned_above`]), the tail resolution and the segment file's own
/// `inferred_last_seq` all read a neighbour's name as this segment's bound,
/// so an out-of-order slice makes those inferences meaningless — and
/// [`super::segment::reclaim_below`], which reads the same order, deletes on
/// one of them.
///
/// Reached through [`crate::replay::Base::scan`], which supplies `s_load` and
/// `chain_at_base` from the base it selected. A scan and the fold that
/// consumes it must agree on their base, and that is the one route where they
/// cannot disagree.
///
/// # Errors
///
/// [`ScanFail::Io`] where a segment cannot be read, and
/// [`ScanFail::Unscannable`] where one cannot be taken in within the scan's
/// bounds, as the memory and work paragraphs above say.
pub(crate) fn scan(
    segs: &[SegmentMeta],
    s_load: u64,
    bound: Option<u64>,
    chain_at_base: [u8; 32],
) -> Result<ScanOutcome, ScanFail> {
    walk(segs, s_load, Collect::Records { bound }, chain_at_base)
}

/// Scans as [`scan`] does, collecting boundaries in place of records.
///
/// It is the M2 seam §3.3 step 2 of the operations design names, "the
/// committed boundaries above a position with their attestation slots":
/// [`scan`]'s walk over the same segments — the skip rule, the
/// resynchronization and its budget, the grouping by `txn`, the committed
/// head, the cut, the chain verified link by link and the two other verdicts,
/// each derived and recorded exactly as there, so
/// [`ScanOutcome::halt_anywhere`] judges a boundary scan as it judges a scan
/// collected to one boundary — differing in one thing, what
/// [`ScanOutcome::collect_commit`] keeps of each committed transaction above
/// the base: its marker's `last_seq` and the signature slot that marker
/// carries, every one, and no record. The records are read, checksummed and
/// chained as they are in every scan, and released with their group. What a
/// caller reads of it is [`ScanOutcome::into_boundaries`]; a fold asked of
/// it is refused as a caller's bug ([`ScanOutcome::records_to`]), since
/// nothing was collected for one, and so is a closing marker
/// ([`ScanOutcome::closing_marker`]), since none was captured.
///
/// Memory: one segment's bytes and one open transaction's records, as
/// [`scan`] holds them, and — the term that grows with the journal — one
/// entry per committed transaction above the base, an [`Attestation`] per
/// attested one, never the committed records of the scanned region: that is
/// what the mode is for. Without it, a reader that wants every boundary of
/// the retained window with its slot runs [`scan`] once per boundary, each a
/// pass from the base to the journal's end, or collects the window's records
/// whole. Work: [`scan`]'s — one pass over the scanned segments,
/// resynchronization bounded.
///
/// Reached through [`crate::replay::Base::scan_boundaries`], as [`scan`] is
/// reached through [`crate::replay::Base::scan`], for the same reason: the
/// base the chain's first link is judged against, and whose closed segments
/// are skipped, is the base the derivation selected and never an `S_load` a
/// caller supplied.
///
/// # Errors
///
/// [`scan`]'s.
pub(crate) fn scan_boundaries(
    segs: &[SegmentMeta],
    s_load: u64,
    chain_at_base: [u8; 32],
) -> Result<ScanOutcome, ScanFail> {
    walk(segs, s_load, Collect::Boundaries, chain_at_base)
}

/// Walks the segments: the pass both entry functions run.
///
/// [`scan`]'s card states it whole, and `collect` is the one thing the two
/// differ in.
///
/// # Errors
///
/// [`scan`]'s.
fn walk(
    segs: &[SegmentMeta],
    s_load: u64,
    collect: Collect,
    chain_at_base: [u8; 32],
) -> Result<ScanOutcome, ScanFail> {
    let mut outcome = ScanOutcome {
        s_load,
        chain_at_base,
        collect,
        committed_head: s_load,
        commits_above_base: 0,
        committed_records: Vec::new(),
        nearest_below_bound: s_load,
        runs: Vec::new(),
        tail_intact: 0,
        tail_claimed: None,
        tail_tell: None,
        tail: None,
        chain_head: chain_at_base,
        chain_break: None,
        base_mismatch: None,
        uncommitted_intact: None,
        closing_at_bound: None,
        boundaries: Vec::new(),
    };
    // The scanned-segment index and the byte offset just past the last
    // committed marker's frame — where the tail begins. Resolved to a
    // `TailCut` once at the end rather than at each committed marker, which
    // would clone the discard list per commit.
    let mut cut: Option<(usize, u64)> = None;
    // The first segment this scan did not skip: what the tail resolution
    // below falls to when no committed marker is found anywhere.
    let mut first_scanned: Option<usize> = None;
    let mut pending: Option<PendingTxn> = None;
    // A corrupt run has begun — at this segment index and byte — and its end
    // is not yet known. The next intact frame that decodes closes it —
    // `RunEnd::landed_on_record` or `landed_on_marker` — and end-of-journal
    // closes it as `RunEnd::Eof`; either way the run is recorded with the
    // place its bytes span (`RunPlace::of`).
    let mut run_began: Option<(usize, usize)> = None;
    // Each scanned segment's length, by index, as read: what the tail is
    // measured from once the cut point is known, off the same bytes the
    // verdicts were drawn from.
    let mut lens: Vec<(usize, u64)> = Vec::new();
    for (seg_index, seg) in scanned_above(segs, s_load) {
        if first_scanned.is_none() {
            first_scanned = Some(seg_index);
        }
        let buf = read_segment(seg, s_load)?;
        lens.push((seg_index, buf.len() as u64));
        // This segment's resynchronization budget. Every rejected candidate
        // charges, not only the ones a resync landed on: a payload can plant
        // a valid frame between two expensive rejections, which clears the
        // resync and would leave the alternation uncharged.
        let budget = (buf.len() as u64).saturating_mul(RESYNC_BUDGET_PASSES);
        let mut spent = 0u64;
        let mut pos = 0usize;
        while pos < buf.len() {
            match parse_frame(&buf, pos) {
                Parsed::Intact { payload } => {
                    // The frame ends where its payload does, so the advance is
                    // one fact taken once — before the payload is consumed by
                    // the indexing below, and stated once for all three arms.
                    let end = payload.end;
                    let payload = &buf[payload];
                    match codec().deserialize::<FramePayload>(payload) {
                        Ok(FramePayload::Record(record)) => {
                            let mut group = pending
                                .take()
                                .filter(|group| group.txn == record.txn)
                                .unwrap_or_else(|| {
                                    PendingTxn::open(record.txn, &outcome.chain_head)
                                });
                            if let Some(began) = run_began.take() {
                                outcome.runs.push(Run {
                                    end: RunEnd::landed_on_record(record.seq),
                                    place: RunPlace::of(segs, began, Some((seg_index, pos))),
                                });
                                // A record a run landed on cannot vouch for its
                                // group: opened here, the run may have been
                                // this transaction's own earlier frames;
                                // already open, the group met the run while
                                // open and was marked then.
                                group.clean = false;
                            }
                            group.push(record, payload);
                            pending = Some(group);
                        }
                        Ok(FramePayload::Marker(marker)) => {
                            if let Some(began) = run_began.take() {
                                outcome.runs.push(Run {
                                    end: RunEnd::landed_on_marker(marker.last_seq),
                                    place: RunPlace::of(segs, began, Some((seg_index, pos))),
                                });
                            }
                            match pending.take_if(|group| group.txn == marker.txn) {
                                Some(group) if group.commits(&marker) => {
                                    outcome.collect_commit(marker, group);
                                    // The cut is unbounded for the reason the
                                    // head is: it must name the last committed
                                    // marker wherever it sits.
                                    cut = Some((seg_index, end as u64));
                                }
                                Some(group) => {
                                    // An intact marker that commits nothing:
                                    // a crash leaves one only where the disk
                                    // wrote an append's pages out of order, so
                                    // it is counted as the tail's own tell
                                    // (`ScanOutcome::tail_intact`), the
                                    // position it claims kept beside the
                                    // count, and the first such frame named.
                                    outcome.tail_intact += 1;
                                    outcome.tail_claimed =
                                        outcome.tail_claimed.max(Some(marker.last_seq));
                                    outcome.tail_tell.get_or_insert_with(|| {
                                        DamagedTailTell::MarkerCommitsNothing {
                                            segment: seg.name(),
                                            byte: pos as u64,
                                            position: Seq(marker.last_seq),
                                        }
                                    });
                                    if group.clean && outcome.uncommitted_intact.is_none() {
                                        // Every frame intact, the marker
                                        // intact, and it does not close them:
                                        // no writer produces this — the
                                        // marker was edited. Named at the
                                        // group's last seq, the marker's
                                        // being the forged field in one of
                                        // the two shapes. Not committed all
                                        // the same: the scan records, the
                                        // callers halt.
                                        outcome.uncommitted_intact =
                                            Some(group.last_seq.unwrap_or(marker.last_seq));
                                    }
                                    // else: torn txn — not committed; its
                                    // frames are either beyond W (tail,
                                    // truncated) or explained by a corrupt
                                    // run the caller classifies (§7).
                                }
                                None => {
                                    outcome.tail_intact += 1;
                                    outcome.tail_claimed =
                                        outcome.tail_claimed.max(Some(marker.last_seq));
                                    outcome.tail_tell.get_or_insert_with(|| {
                                        DamagedTailTell::MarkerCommitsNothing {
                                            segment: seg.name(),
                                            byte: pos as u64,
                                            position: Seq(marker.last_seq),
                                        }
                                    });
                                    if let Some(group) = pending.as_ref().filter(|group| group.clean)
                                    {
                                        // A clean group whose next intact frame
                                        // is another transaction's marker: the
                                        // writer emits a transaction's marker
                                        // immediately after its own records, so
                                        // no writer leaves this — the marker's
                                        // `txn` was rewritten, and the group it
                                        // should have closed can never commit.
                                        // Named at the group's own last seq, as
                                        // a refused close is; the group stays
                                        // open and inert, as a non-matching
                                        // marker leaves it.
                                        if outcome.uncommitted_intact.is_none() {
                                            outcome.uncommitted_intact = group.last_seq;
                                        }
                                    }
                                }
                            }
                        }
                        // Intact by CRC but undecodable: under one stamp no
                        // writer of this format writes it and no torn write
                        // leaves it, so it is a rewrite. It joins run
                        // classification, it is counted as the tail's own tell
                        // where no committed marker follows it, and an open
                        // group is marked unclean: mid-history the run lands
                        // on the next intact frame and halts the caller; in the
                        // last transaction the run lies above the committed
                        // head, where it makes the tail damage
                        // (`ScanOutcome::damaged_tail`), which the open refuses
                        // until the cut is accepted and then keeps beside the
                        // journal before it cuts (`truncate_tail`).
                        Err(_) => {
                            run_began.get_or_insert((seg_index, pos));
                            outcome.tail_intact += 1;
                            outcome.tail_tell.get_or_insert_with(|| {
                                DamagedTailTell::FrameDoesNotDecode {
                                    segment: seg.name(),
                                    byte: pos as u64,
                                }
                            });
                            if let Some(group) = pending.as_mut() {
                                group.clean = false;
                            }
                        }
                    }
                    pos = end;
                }
                Parsed::Bad { crc_bytes } => {
                    spent += crc_bytes;
                    if spent > budget {
                        // Everything derived so far is a prefix, so none of it
                        // travels: no verdict can be drawn from it and no
                        // truncation aimed with it.
                        return Err(ScanFail::Unscannable {
                            at: s_load,
                            cause: unenumerable_cause(&seg.name()),
                        });
                    }
                    run_began.get_or_insert((seg_index, pos));
                    // A group open across a corrupt frame may have lost one
                    // of its own: whatever its marker says of it is the
                    // run's to explain, never the edited-transaction verdict.
                    if let Some(group) = pending.as_mut() {
                        group.clean = false;
                    }
                    pos = match find_magic(&buf, pos + 1) {
                        Some(p) => p,
                        None => buf.len(),
                    };
                }
            }
        }
    }
    if let Some(began) = run_began {
        outcome.runs.push(Run { end: RunEnd::Eof, place: RunPlace::of(segs, began, None) });
    }
    // Everything past the last committed marker is tail. When the scanned
    // region holds no committed marker at all, everything scanned is tail:
    // the first scanned segment is cut at offset 0. A harmless corrupt run
    // (inferred max ≤ `s_load`) below the last committed marker sits below
    // the cut and is not touched; one past it is tail like the rest. The
    // tail is measured here, off the lengths read: the cut segment's bytes
    // past the offset and every wholly-later segment's, and the first file a
    // byte of it lies in — what the damaged-tail verdict reads before a file
    // is touched, and what the cut reads again off the files as it cuts.
    outcome.tail = cut
        .or_else(|| first_scanned.map(|first| (first, 0)))
        .map(|(seg_index, offset)| {
            let len_of = |index: usize| {
                lens.iter().find(|&&(i, _)| i == index).map_or(0, |&(_, len)| len)
            };
            let mut bytes = len_of(seg_index).saturating_sub(offset);
            let mut from = (bytes > 0).then(|| (segs[seg_index].name(), offset));
            for (later, seg) in segs.iter().enumerate().skip(seg_index + 1) {
                let len = len_of(later);
                if from.is_none() && len > 0 {
                    from = Some((seg.name(), 0));
                }
                bytes = bytes.saturating_add(len);
            }
            TailCut {
                segment: segs[seg_index].path.clone(),
                offset,
                discard: segs[seg_index + 1..]
                    .iter()
                    .map(|seg| seg.path.clone())
                    .collect(),
                bytes,
                from,
            }
        });
    Ok(outcome)
}

/// Returns a decoded marker's slot as the [`Attestation`] it spells.
///
/// `None` for the empty one — interpreted not at all. Every marker reaches
/// the walk through `MarkerShadow`'s door, which admitted these very bytes by
/// this same pure rule ([`attest::slot`]), so asking it again gives the
/// decode's own answer; the blob moves whole, since the walk is done with a
/// marker once it commits.
///
/// # Panics
///
/// Panics where the slot rule refuses the slot, which no marker the decoder
/// admitted carries.
fn admitted_slot(sig_alg: u8, sig: Vec<u8>) -> Option<Attestation> {
    attest::slot(sig_alg, sig)
        .expect("the marker decoder admitted this slot through this very rule")
}

/// Returns the account a chain break travels with, in the callers' `cause`.
///
/// What the marker at `at` should have carried and did not — the position
/// spelled as the operator's stream spells every one, `position N`.
fn chain_break_cause(at: u64) -> Cause {
    format!(
        "chain break: the commit marker closing the transaction at position {at} does not carry \
         SHA-256 over the previous committed transaction's chain value and this transaction's own \
         record frames — the transaction was rewritten consistently with its frame CRCs, or the \
         one it follows is not the one before it"
    )
    .into()
}

/// Returns the account the base mismatch travels with.
///
/// The mismatch is [`ScanOutcome::base_mismatch`]'s: two stored values at one
/// coordinate disagree, and which party lies is not said — so the remedy is
/// the operator's, named here, rather than a silent fallback to an older base
/// that would leave the edited header on disk for the next head to publish.
fn base_mismatch_cause(at: u64) -> Cause {
    // The checkpoint's own file name at `at` (`checkpoint.<seq>`, §6), spelled
    // here because the journal's module sits below the checkpoint's.
    let checkpoint = format!("checkpoint.{at}");
    format!(
        "chain break at the base: {checkpoint} carries a chain_head that is not the chain the \
         journal's own commit marker closing position {at} carries — the checkpoint header was \
         rewritten, or the marker was; nothing was recomputed, two stored values disagree. Remove \
         or restore {checkpoint} and the open re-verifies from the base below it"
    )
    .into()
}

/// Returns the account a fatal corrupt run travels with.
///
/// It travels through [`ScanOutcome::halt_on`]: where its bytes lie
/// ([`span_words`]) and the act that clears it, which turns on whether those
/// segments are closed ([`RunPlace`]): restoring them alone from a copy that
/// holds the segment after them loses nothing, and the open verifies what was
/// restored by the commit chain ([`closed_segments_act`]); a run in the
/// active segment is cleared only by a whole directory's copy, which rewinds
/// the journal to it.
fn run_cause(place: &RunPlace) -> Cause {
    let act = closed_segments_act(place).unwrap_or_else(|| {
        format!(
            "{last} is the active segment, which every commit extends, so a copy of it holds only \
             the commits made before the copy was taken: restore the journal directory whole from \
             one copy, which rewinds the journal to that copy",
            last = run_ends(place).1
        )
    });
    format!(
        "corrupt run {span}: its frames fail their CRC or do not decode, and an intact frame \
         follows it; {act}",
        span = span_words(place)
    )
    .into()
}

/// Returns the account a corrupt run below the base travels with.
///
/// It travels through [`ScanOutcome::runs_passed_over`]: where its bytes lie,
/// the position it can hold none above — its inferred max, `inferred_max` —
/// which bases meet it, and the act that clears it. A run wholly in closed
/// segments is cleared as a fatal one is ([`closed_segments_act`]); one in
/// the active segment has no copy to come from while the board writes — a
/// copy holds only the commits made before it was taken, so restoring one
/// would rewind the journal — and leaves the journal only once its segment
/// has closed and a landing reclaims below it. Positions are spelled as the
/// operator's stream spells every one, `position N`.
fn passed_over_account(inferred_max: u64, place: &RunPlace) -> String {
    let act = closed_segments_act(place).unwrap_or_else(|| {
        let last = run_ends(place).1;
        format!(
            "{last} is the active segment, which every commit extends, so a copy of it holds only \
             the commits made before the copy was taken and restoring one would rewind the \
             journal: the run stays in the journal until {last} has closed and a landing reclaims \
             the journal below it"
        )
    });
    format!(
        "corrupt run {span}, holding no position above position {inferred_max}: a history read \
         from a base below position {inferred_max}, or an open that falls back to one, meets it \
         and refuses; {act}",
        span = span_words(place)
    )
}

/// Returns the first and the last segment a run's bytes lie in.
///
/// One name twice for a run in one segment.
///
/// # Panics
///
/// Panics where `place` names no segment, which no run the walk records does.
fn run_ends(place: &RunPlace) -> (&str, &str) {
    match place.segments.as_slice() {
        [only] => (only.as_str(), only.as_str()),
        [first, .., last] => (first.as_str(), last.as_str()),
        // `RunPlace::of` slices from the segment the run began in, which
        // holds its first byte, so the list is never empty.
        [] => unreachable!("a corrupt run's bytes lie in the segment it began in"),
    }
}

/// Returns where a corrupt run's bytes lie, in a sentence's words.
///
/// The segment or segments, the byte it begins at, and the byte or the end it
/// reaches.
fn span_words(place: &RunPlace) -> String {
    let (first, last) = run_ends(place);
    match (place.segments.len() == 1, place.to) {
        (true, Some(to)) => format!("in {first} from byte {} to byte {to}", place.from),
        (true, None) => format!("in {first} from byte {} to its end", place.from),
        (false, Some(to)) => format!("from byte {} of {first} to byte {to} of {last}", place.from),
        (false, None) => format!("from byte {} of {first} to the end of {last}", place.from),
    }
}

/// Returns the act that clears a run whose segments are all closed.
///
/// Those files alone, from a copy that holds the segment after them, since a
/// closed segment's bytes never change — or `None` where the run reaches the
/// active segment, which every commit extends and no one file's copy
/// restores.
fn closed_segments_act(place: &RunPlace) -> Option<String> {
    let next = place.next.as_ref()?;
    let files = names_list(&place.segments);
    let (are, them) = if place.segments.len() == 1 { ("is", "it") } else { ("are", "them") };
    Some(format!(
        "{files} {are} closed — {next} follows {them} — and a closed segment's bytes never change: \
         restore {files} alone from a copy that holds {next}, and reopen; the open verifies what \
         it restores by the commit chain, and nothing is lost"
    ))
}

/// Returns `names` as one list in a sentence: `a`, `a and b`, `a, b and c`.
fn names_list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [only] => only.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// Returns the account an oversized segment travels with.
///
/// It is a segment longer than any this journal's writer produces
/// ([`ScanFail::Unscannable`]): the file, its length and the ceiling, and the
/// act — the file is not read whole, so what it holds is the operator's to
/// judge.
fn oversized_cause(segment: &str, len: u64) -> Cause {
    format!(
        "{segment} is {len} bytes, past the {MAX_SEGMENT_LEN} no segment this journal's writer \
         produces reaches: a file that is not one of this journal's segments, or one grown by \
         damage, refused rather than read whole — move it out of the journal directory where it \
         is not this journal's, and restore it from a copy where it is"
    )
    .into()
}

/// Returns the account an unenumerable segment travels with.
///
/// It is a segment whose frames could not be enumerated within the
/// resynchronization budget ([`ScanFail::Unscannable`]): the file and the
/// budget, and the act. Honest damage almost never spends the budget; damage
/// that sends the scan into a record whose own bytes plant frame headers
/// does, and a copy of the segment from before the damage clears it.
fn unenumerable_cause(segment: &str) -> Cause {
    format!(
        "{segment}'s frames could not be enumerated within {RESYNC_BUDGET_PASSES} passes over it: \
         damage inside it sent the scan into a record whose own bytes plant frame headers; \
         restore {segment} from a copy"
    )
    .into()
}

/// Returns the account the edited transaction travels with.
///
/// It is [`ScanOutcome::uncommitted_intact`]'s: the shape, the five ways an
/// intact marker fails to close an intact group, and why no writer leaves it.
fn uncommitted_intact_cause(at: u64) -> Cause {
    format!(
        "chain break at an edited transaction: the transaction ending at position {at} is intact \
         frame by frame but no commit marker closes it — the marker after its records disagrees \
         with them in records_checksum or last_seq, or they are not Seq-ascending, or they exceed \
         the transaction budget, or that marker names another transaction as its own; no writer \
         of this journal produces that shape, so the marker was rewritten, and the transaction it \
         should have closed is un-committed"
    )
    .into()
}

/// Returns the account a damaged sync word travels with.
///
/// It is [`FirstSyncWord::Damaged`]'s: the segment and the word found, why it
/// is damage and not a format, and the remedy — which is not
/// [`crate::OpenError::ForeignFormat`]'s, the journal being this build's —
/// named on the file it applies to.
pub(crate) fn damaged_sync_word_cause(found: [u8; 4], segment: &str) -> Cause {
    format!(
        "damaged sync word: {segment} opens with `{found}`, where its second frame opens with \
         this build's `{ours}` — another format's journal carries its stamp in every frame, so \
         this is one damaged word in a journal this build wrote, and the frame's CRC does not \
         cover it. Restore {segment} from a copy, or rewrite its first four bytes to `{ours}` and \
         reopen, when the scan judges the frame by its CRC; this journal needs no migration",
        found = stamp_text(&found),
        ours = stamp_text(&MAGIC),
    )
    .into()
}

/// What the first segment [`scan`] would read opens with.
///
/// It is the answer of [`first_sync_word`], which [`crate::Kernel::open`]
/// asks before the scan. A format shows in *every* frame's sync word, and
/// damage in *one*: the two are told apart by the frame after the first.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FirstSyncWord {
    /// The scan's to classify, never a format event.
    ///
    /// This build's stamp, an empty or absent segment, or no well-formed sync
    /// word at all — zeros, a torn header, junk: the scan classifies it as a
    /// corrupt run or the un-acked tail (the dirty-crash suite's honest
    /// outcomes).
    Scan,
    /// Another format's journal.
    ///
    /// A well-formed sync word of another format — [`STAMP_PREFIX`] and a
    /// fourth byte that is not this build's numeral — on a frame whose
    /// successor does not open with this build's stamp, or is not there to
    /// read.
    Foreign {
        /// The word the segment opens with.
        found: [u8; 4],
        /// The segment's name in the journal directory.
        ///
        /// The refusal names it: the file found under another format.
        segment: String,
    },
    /// One damaged word in a journal this build wrote.
    ///
    /// A well-formed sync word that is not this build's, on a frame whose
    /// successor opens with this build's. The frame CRC covers the length and
    /// the payload and not the sync word, so nothing else about the frame
    /// says so.
    Damaged {
        /// The word the segment opens with.
        found: [u8; 4],
        /// The segment's name in the journal directory.
        ///
        /// The remedy names it: the one file to restore, or whose four bytes
        /// to rewrite.
        segment: String,
    },
}

/// Probes what the first segment [`scanned_above`] yields opens with.
///
/// The first-sync-word probe (§8 of the encoding report): the segment is the
/// one [`scan`] reads first, so this looks where the scan will look by
/// construction.
///
/// Read before the scan by [`crate::Kernel::open`], because the scan cannot
/// tell a format from damage: a segment of another format contains no frame
/// this build's sync word anchors, so its resynchronization runs to
/// end-of-file, classifies the whole segment as the un-acked tail, and the
/// tail cut then truncates it to nothing and serves an empty world — a
/// journal under another stamp wiped rather than refused. Refusing on this
/// probe, ahead of the scan and the cut, is what leaves the segments
/// untouched.
///
/// And a foreign-shaped word alone does not name a format: every one-bit flip
/// of this build's numeral keeps the [`STAMP_PREFIX`], and the frame CRC does
/// not cover the sync word, so one flipped bit would read as a journal of
/// another format — whose remedy discards it. So such a word is judged by its
/// frame's successor, at the offset the first frame's own `len` names: this
/// build's stamp there is [`FirstSyncWord::Damaged`], anything else
/// [`FirstSyncWord::Foreign`]. A successor that cannot be read — a header too
/// short to name its offset, a segment ending first — stays foreign: a format
/// whose frame header is not this one's puts its successor wherever it likes,
/// and scanning such a journal would wipe it.
///
/// Reads the first frame's header and four bytes at its successor, whatever
/// the segment's size.
///
/// # Errors
///
/// A read that fails names the segment and the act.
pub(crate) fn first_sync_word(segs: &[SegmentMeta], s_load: u64) -> io::Result<FirstSyncWord> {
    let Some((_, first)) = scanned_above(segs, s_load).next() else {
        return Ok(FirstSyncWord::Scan);
    };
    let name = first.name();
    let mut file = File::open(&first.path).map_err(at_file(&name, "read"))?;
    let mut header = Vec::with_capacity(FRAME_HEADER_LEN);
    (&mut file)
        .take(FRAME_HEADER_LEN as u64)
        .read_to_end(&mut header)
        .map_err(at_file(&name, "read"))?;
    // The header's first two fields, each read as the four bytes it is: the
    // sync word, then the `len` that says where the successor begins.
    let Some((&word, rest)) = header.split_first_chunk::<4>() else {
        return Ok(FirstSyncWord::Scan); // shorter than a sync word: damage or empty
    };
    if word == MAGIC || !word.starts_with(STAMP_PREFIX) {
        return Ok(FirstSyncWord::Scan);
    }
    let Some(&len) = rest.first_chunk::<4>() else {
        return Ok(FirstSyncWord::Foreign { found: word, segment: name });
    };
    let len = u32::from_le_bytes(len);
    let mut successor = Vec::with_capacity(MAGIC.len());
    file.seek(SeekFrom::Start(FRAME_HEADER_LEN as u64 + u64::from(len)))
        .and_then(|_| file.take(MAGIC.len() as u64).read_to_end(&mut successor))
        .map_err(at_file(&name, "read"))?;
    Ok(if successor == MAGIC {
        FirstSyncWord::Damaged { found: word, segment: name }
    } else {
        FirstSyncWord::Foreign { found: word, segment: name }
    })
}

/// Removes everything after the last committed marker from the journal (§7).
///
/// The tail-truncation step, run after every refusal and before any write is
/// served: it cuts the marker's segment at the marker's frame end, takes
/// every wholly-later segment out, and fsyncs file and directory. Every halt
/// precedes it — every route to [`crate::OpenError::Corruption`], which
/// enumerates them, the foreign format of
/// [`crate::OpenError::ForeignFormat`], and the exhausted checkpoint chain of
/// [`crate::OpenError::BadCheckpoint`] — which is what leaves the journal
/// directory an operator images after a halt exactly as it was found (§7),
/// save the open's lock file and a stray `checkpoint.tmp` the open removed;
/// [`crate::Kernel::open`] is where that order is kept and stated. This is
/// what makes cross-session `Txn` uniqueness and file-order == `Seq`-order
/// true at the next recovery (§1/§7). Idempotent at the open: a failed cut
/// is retried by the next `open()`.
///
/// **The keep.** Where the tail is damage and not a crash's
/// ([`ScanOutcome::damaged_tail`]) — an intact frame no torn write leaves in
/// it, rot in or a rewrite of the journal's last acknowledged transaction,
/// or more bytes than one append leaves, decay over the trailing bytes —
/// the cut may take a transaction this kernel acknowledged, and its bytes
/// are then the one record of that write and of what befell it. So the open
/// cuts such a tail only where its configuration accepts the cut by name
/// (`accept`, [`crate::Durability::Fsync`]'s `cut_damaged_tail`; the open
/// has already refused it otherwise), and then every byte the cut takes is
/// first kept beside the journal, durably ([`keep_aside`]). The cut
/// segment's bytes from the cut on are copied to `{segment}.cut-{byte}`, and
/// each wholly-later segment that holds a byte is moved whole to
/// `{segment}.cut-0`, so no byte leaves the journal that a durable file
/// beside it does not hold. A crash's tail — intact record frames of one
/// transaction, a torn frame, the whole under [`MAX_CRASH_TAIL_BYTES`],
/// none of it acknowledged — is cut and gone under either value of
/// `accept`, as §7 has it. No listing of the kernel's reads a kept file's
/// name, so the next session's appends and every recovery's scan go on as if
/// the tail were gone; the kept files are the operator's, and no open writes
/// over one ([`keep_a_copy`]), or removes one save where the keep that made
/// or completed it fails.
///
/// The files are the scan's own [`TailCut`], so this cuts exactly what was
/// scanned and nothing else.
///
/// Answers what it removed ([`Truncated`]), which a journaled open reports
/// as the tail it cut ([`crate::Recovery`]'s `tail_cut`, `tail_cut_from` and
/// `tail_cut_kept`): the bytes — the cut segment's length above the cut,
/// read before the cut, plus each wholly-later segment's length, read before
/// it is removed or moved — where the cut began, the first file a byte left,
/// and the files the keep left beside the journal. `0` and nowhere where the
/// last committed marker ends the journal, and where nothing was scanned: a
/// cut that took nothing and no cut leave the same journal, so the two are
/// one answer. The lengths read are the lengths the scan read — recovery
/// holds the journal's lock, so nothing appends between the scan and this
/// cut.
///
/// **The seam** (`test-hooks`): the keep's copy is synced through `seam`'s
/// [`Step::TailKeep`]. [`crate::Kernel::open`] hands it the seam it makes,
/// which nothing can arm before the open runs, so only a test that hands the
/// cut a seam of its own fails that step; in a build without the feature the
/// hook is a no-op.
///
/// # Errors
///
/// Fails, and fails `open()` with `Io`, where a file of the cut cannot be
/// opened, sized, cut, synced or removed, named `{file}: {act}`, or where
/// the keep fails ([`keep_aside`]). A keep that fails cuts nothing and puts
/// back what it made, best-effort, so the next open keeps and cuts.
///
/// # Panics
///
/// Panics where the tail is damage and `accept` is `false`: the open halts
/// on such a tail before it reaches here, so the call is a caller's bug,
/// answered as one rather than with a cut the operator never accepted.
pub(crate) fn truncate_tail(
    dir: &Path,
    scan: &ScanOutcome,
    accept: bool,
    seam: &Seam,
) -> io::Result<Truncated> {
    let Some(tail) = &scan.tail else {
        return Ok(Truncated { bytes: 0, from: None, kept: Vec::new() });
    };
    let damaged = scan.damaged_tail().is_some();
    assert!(
        accept || !damaged,
        "a damaged journal tail is kept and cut only under cut_damaged_tail: the open refuses \
         it first (Kernel::open)"
    );
    let name = file_name(&tail.segment);
    let segment =
        OpenOptions::new().write(true).open(&tail.segment).map_err(at_file(&name, "truncate"))?;
    let above = segment
        .metadata()
        .map_err(at_file(&name, "truncate"))?
        .len()
        .saturating_sub(tail.offset);
    let kept = if damaged {
        keep_aside(dir, tail, above, seam)?
    } else {
        Kept::default()
    };
    segment
        .set_len(tail.offset)
        .and_then(|()| segment.sync_data())
        .map_err(at_file(&name, "truncate"))?;
    let mut cut = above;
    let mut from = (above > 0).then_some((name, tail.offset));
    for path in &tail.discard {
        // A segment the keep moved aside stands under its kept name, its
        // length read before the move. Every other is removed here.
        let len = match kept.moved.iter().find(|(moved, _)| moved == path) {
            Some(&(_, len)) => len,
            None => fs::metadata(path)
                .and_then(|meta| fs::remove_file(path).map(|()| meta.len()))
                .map_err(at_file(file_name(path), "remove"))?,
        };
        if from.is_none() && len > 0 {
            from = Some((file_name(path), 0));
        }
        cut = cut.saturating_add(len);
    }
    fsync_dir(dir)?;
    Ok(Truncated { bytes: cut, from, kept: kept.names })
}

/// What [`truncate_tail`] removed from the journal, and where it kept it.
///
/// `bytes` is the bytes cut. `from` is where the cut began — the name in the
/// journal directory of the first file a byte left, and the byte of it the
/// cut began at: the cut segment at the cut's offset, or else the first
/// wholly-later segment that held a byte, at byte `0` — and `None` where
/// nothing was cut. `kept` is the files the keep left the cut bytes in, by
/// name, in journal order: empty where the tail held no intact frame no torn
/// write leaves, and where nothing was cut.
#[derive(Debug)]
pub(crate) struct Truncated {
    pub(crate) bytes: u64,
    pub(crate) from: Option<(String, u64)>,
    pub(crate) kept: Vec<String>,
}

/// What the keep left beside the journal ([`keep_aside`]).
///
/// `names` is the files the cut bytes were kept in, by name, in journal
/// order; `moved` is the wholly-later segments the keep moved there, each by
/// the path it stood at and its length, which the cut counts and leaves where
/// the keep put them.
#[derive(Default)]
struct Kept {
    names: Vec<String>,
    moved: Vec<(PathBuf, u64)>,
}

/// Keeps every byte of `tail` beside the journal before a byte of it is cut.
///
/// The keep of §7's tail truncation, run ahead of the cut: the cut segment's
/// `above` bytes from the cut on are copied ([`keep_a_copy`]) and synced, and
/// the directory synced; then each wholly-later segment that holds a byte is
/// moved whole ([`move_aside`]), and the directory synced again. A segment
/// that holds none has nothing to keep, and the cut removes it. The order
/// keeps every journal byte the cut takes in a durable file beside it: the
/// copy is durable before any segment moves, and every move before the cut,
/// so a crash anywhere in between leaves the cut segment uncut and every
/// byte already moved kept — the next open scans what of the tail remains,
/// completes a copy it finds standing, and cuts.
///
/// # Errors
///
/// Fails where the copy cannot be made or synced, a later segment cannot be
/// sized or moved, or the directory cannot be synced, each named
/// `{file}: {act}`. A failure answers with what this call made put back,
/// best-effort ([`undone`]) — the segments it moved renamed to their own
/// names, the copy it made or completed removed — so the cut that does not
/// follow leaves the journal as the keep found it, and the room a copy took
/// is free again for the next open's.
fn keep_aside(dir: &Path, tail: &TailCut, above: u64, seam: &Seam) -> io::Result<Kept> {
    let mut kept = Kept::default();
    let mut copy: Option<PathBuf> = None;
    let mut moves: Vec<(PathBuf, PathBuf)> = Vec::new();
    let done = (|| -> io::Result<()> {
        if above > 0 {
            kept.names.push(keep_a_copy(dir, &tail.segment, tail.offset, seam, &mut copy)?);
            fsync_dir(dir)?;
        }
        for path in &tail.discard {
            let len = fs::metadata(path).map_err(at_file(file_name(path), "stat"))?.len();
            if len == 0 {
                continue;
            }
            let (name, to) = move_aside(dir, path)?;
            moves.push((path.clone(), to));
            kept.moved.push((path.clone(), len));
            kept.names.push(name);
        }
        if !moves.is_empty() {
            fsync_dir(dir)?;
        }
        Ok(())
    })();
    match done {
        Ok(()) => Ok(kept),
        Err(failed) => Err(undone(failed, copy.as_deref(), &moves)),
    }
}

/// Returns the name of a synced copy of `segment` from its byte `offset` on.
///
/// The copy [`keep_aside`] makes of the cut segment's tail, in a file of its
/// own beside the journal, `{segment}.cut-{offset}`, born owner-only as every
/// file the kernel makes ([`file_options`]).
///
/// A name already standing is never written over: the copy takes the first
/// of [`kept_name`]'s names that is absent, or that holds a regular file
/// whose bytes are a prefix of the bytes kept — a copy of these very bytes
/// an earlier attempt began and a crash cut short, completed in place, so a
/// crash loop over one open's keep leaves one copy and not one per attempt.
/// Any other file under a name — an earlier cut's bytes, kept by an earlier
/// open under the name the same segment and byte gave — is passed over
/// whole. `made` names the copy once it is created or opened, so a failure
/// past that point removes it, best-effort ([`undone`]). The seam's
/// [`Step::TailKeep`] is hooked before the copy's fsync, its bytes written.
///
/// # Errors
///
/// Fails where the segment cannot be read, a name cannot be looked at, or the
/// copy cannot be created, opened, written or synced, each named
/// `{file}: {act}`.
fn keep_a_copy(
    dir: &Path,
    segment: &Path,
    offset: u64,
    seam: &Seam,
    made: &mut Option<PathBuf>,
) -> io::Result<String> {
    let segment_name = file_name(segment);
    let mut bytes = Vec::new();
    let mut source = File::open(segment).map_err(at_file(&segment_name, "read"))?;
    source
        .seek(SeekFrom::Start(offset))
        .and_then(|_| source.take(MAX_SEGMENT_LEN).read_to_end(&mut bytes))
        .map_err(at_file(&segment_name, "read"))?;
    let mut k = 0;
    loop {
        let name = kept_name(&segment_name, offset, k);
        let path = dir.join(&name);
        let standing = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(at_file(&name, "stat")(e)),
            Ok(meta) => match unfinished_copy(&path, &meta, &bytes, &name)? {
                Some(len) => Some(len),
                None => {
                    k += 1;
                    continue;
                }
            },
        };
        let opened = match standing {
            None => file_options()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(at_file(&name, "create")),
            Some(_) => file_options().write(true).open(&path).map_err(at_file(&name, "open")),
        };
        let mut copy = opened?;
        *made = Some(path);
        let from = standing.unwrap_or(0);
        copy.seek(SeekFrom::Start(from))
            .and_then(|_| copy.write_all(&bytes[from as usize..]))
            .map_err(at_file(&name, "write"))?;
        seam.before(Step::TailKeep)
            .and_then(|()| copy.sync_all())
            .map_err(at_file(&name, "fsync"))?;
        return Ok(name);
    }
}

/// Returns the length of `path`'s file where it holds a short copy of `bytes`.
///
/// A copy of `bytes` a crash cut short is a regular file whose whole content
/// is a prefix of them, the whole of them included; `None` answers anything
/// else standing there.
///
/// # Errors
///
/// Fails where the file cannot be read, named `{name}: read`.
fn unfinished_copy(
    path: &Path,
    meta: &fs::Metadata,
    bytes: &[u8],
    name: &str,
) -> io::Result<Option<u64>> {
    if !meta.is_file() || meta.len() > bytes.len() as u64 {
        return Ok(None);
    }
    let held = fs::read(path).map_err(at_file(name, "read"))?;
    Ok(bytes.starts_with(&held).then_some(meta.len()))
}

/// Moves the wholly-later segment `discard` aside whole.
///
/// The segment goes to the first of [`kept_name`]'s names for its byte `0`
/// that is absent — a rename, which takes no room and keeps the segment's
/// own bytes and mode — and the name and the path it stands at are answered.
/// A name already standing, of whatever kind, is passed over: a rename
/// replaces its target, so the target is one no file holds.
///
/// # Errors
///
/// Fails where a name cannot be looked at, named `{name}: stat`, or the
/// rename is refused, named `{segment}: rename to {name}`.
fn move_aside(dir: &Path, discard: &Path) -> io::Result<(String, PathBuf)> {
    let segment_name = file_name(discard);
    let mut k = 0;
    loop {
        let name = kept_name(&segment_name, 0, k);
        let to = dir.join(&name);
        match fs::symlink_metadata(&to) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::rename(discard, &to)
                    .map_err(at_file(&segment_name, format!("rename to {name}")))?;
                return Ok((name, to));
            }
            Err(e) => return Err(at_file(&name, "stat")(e)),
            Ok(_) => k += 1,
        }
    }
}

/// Returns the `k`th name the keep may give `segment`'s bytes from `byte` on.
///
/// `segment` is a file of the journal directory by its name; the names are
/// `{segment}.cut-{byte}`, then `{segment}.cut-{byte}.{k}` where the earlier
/// ones stand. No listing of the kernel's reads one back — a segment's name
/// ends `.wal`, a checkpoint's opens `checkpoint.` — so a kept file is never
/// a segment or a base.
fn kept_name(segment: &str, byte: u64, k: u64) -> String {
    match k {
        0 => format!("{segment}.cut-{byte}"),
        k => format!("{segment}.cut-{byte}.{k}"),
    }
}

/// Returns a failed keep's account, once what the keep made is put back.
///
/// The segments it moved are renamed to their own names, newest first, and
/// then — every one of them back — the copy it made, or the short one it
/// opened to complete, is removed, so the cut that does not follow leaves
/// the journal as the keep found it, and its directory too, save that short
/// copy. Best-effort: what could not be put back is folded into the account
/// beside the failure, never masking it, its kind kept; and the copy stands
/// where a moved segment could not go back, so a byte missing from the next
/// open's tail stays kept.
fn undone(failed: io::Error, copy: Option<&Path>, moves: &[(PathBuf, PathBuf)]) -> io::Error {
    let mut left = Vec::new();
    for (from, to) in moves.iter().rev() {
        if let Err(e) = fs::rename(to, from) {
            left.push(format!(
                "{} could not be moved back to {}: {e}",
                file_name(to),
                file_name(from)
            ));
        }
    }
    if let Some(copy) = copy.filter(|_| left.is_empty()) {
        match fs::remove_file(copy) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => left.push(format!("{} could not be removed: {e}", file_name(copy))),
        }
    }
    if left.is_empty() {
        failed
    } else {
        io::Error::new(
            failed.kind(),
            format!("{failed}; and the keep could not be undone after it: {}", left.join("; ")),
        )
    }
}

/// Returns a journal file's name, by its path, as a refusal names it.
fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests;
