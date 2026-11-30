//! Deriving a world from the journal: a base, then the fold above it (§6/§7).
//!
//! The derivation chooses a base at or below a boundary, then folds the
//! committed records above it up to that boundary. Recovery and bounded
//! replay are the same derivation — they differ only in their bound
//! (recovery's is §7's `W`, bounded replay's is the requested boundary) and
//! in what else they do around it (recovery truncates the tail; bounded
//! replay checks the requested value is a boundary at all). So the
//! base-selection fallback chain, the `rebuild_derived` seeding and the fold
//! itself are stated once, here, and each caller supplies its bound and its
//! own error vocabulary. What makes that fold exactly-once is settled where
//! the records are — [`crate::journal::ScanOutcome::records_to`] hands over
//! an ordered, ranged set with no coordinate twice — so this module applies
//! what it is given.

use crate::checkpoint::{CheckpointMeta, ForeignStamp, LoadRefused, Loaded};
use crate::error::{Cause, RebuildError};
use crate::journal::{self, ScanFail, ScanOutcome, SegmentMeta};
use crate::{Seq, WorldState};

/// A retained checkpoint the base selection passed over, and why.
///
/// It is what a journaled open reports beside the start point it resolved
/// from ([`crate::Recovery`]), so the daemon above this kernel can log the
/// checkpoints it did not start from (the AUTH spec's startup report,
/// AUTH-2.85, AUTH-2.86). The account is the refusal's own sentence,
/// rendered — its fact alone where that sentence ends on a remedy
/// ([`SkippedBase::why`]): a base is skipped the same way whatever refused it
/// — a file that could not be read, a header or body that fails its checks,
/// a body that will not decode, or a seed [`WorldState::rebuild_derived`]
/// refuses — and only the sentence tells the reader which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedBase {
    /// The checkpoint's coordinate.
    pub seq: Seq,
    /// Why it could not stand in as a base: the refusal's fact.
    ///
    /// It is never a remedy for the board. A base is passed over only where
    /// an older one stood in, so the board opened whole, and the two refusals
    /// that end on a remedy — another format's stamp (delete the data
    /// directory) and a slice the base cannot seed (restore from backup) — are
    /// the exhausted chain's remedies, said through
    /// [`crate::OpenError::BadCheckpoint`]'s cause where no base stands in
    /// (PUB-1.2, AUTH-2.88). Here they say what refused and nothing an
    /// operator of a serving board must undo.
    pub why: String,
}

/// Returns a refusal's account as a skipped base carries it.
///
/// It is [`SkippedBase`]'s `why`: the fact alone where the refusal ends on
/// the exhausted chain's remedy — [`ForeignStamp::fact`],
/// [`RebuildError::fact`] — and the refusal's own sentence for every other,
/// which names no remedy for the board.
fn skip_account(refused: &LoadRefused) -> String {
    if let Some(stamp) = refused.downcast_ref::<ForeignStamp>() {
        return stamp.fact();
    }
    if let Some(unresolved) = refused.downcast_ref::<RebuildError>() {
        return unresolved.fact();
    }
    refused.to_string()
}

/// A base to fold onto, with its chain value and the bases passed over.
///
/// It is the world embodying every record with `Seq ≤ s_load`, already
/// seeded through [`WorldState::rebuild_derived`]; the commit chain's value
/// at that coordinate, which the scan above it verifies the first committed
/// transaction against; and the retained checkpoints the selection passed
/// over on its way to this one, which the fold does not read and a journaled
/// open reports.
///
/// The three that fold travel together and none is settable from outside
/// this module, so two doors alone can mint one: [`select_base`], which takes
/// the three from one file or from genesis, and [`Base::held`], which takes
/// them from one root the kernel installed. That is what makes the pairing an
/// invariant rather than a habit: a world at a coordinate it does not embody
/// folds records it already holds, and since [`WorldState::apply`] need not
/// be idempotent, that is silent double application answered `Ok`; and a
/// chain value other than the base's own — its header's, its root's, or the
/// chain's genesis value at genesis — would judge the first link above the
/// base against the wrong predecessor.
pub(crate) struct Base<W> {
    s_load: u64,
    world: W,
    chain: [u8; 32],
    skipped: Vec<SkippedBase>,
}

impl<W> Base<W> {
    /// Returns the base a root the kernel holds stands in for.
    ///
    /// The three are one installed root's coordinate, world and chain value
    /// — the one caller, the history reads' base selection, passes a held
    /// root's own fields — so the world embodies `s_load` and the chain is
    /// the value there, as a checkpoint written from that root carries them.
    /// Nothing was passed over to reach it, so it carries no skipped base.
    pub(crate) fn held(s_load: u64, world: W, chain: [u8; 32]) -> Base<W> {
        Base { s_load, world, chain, skipped: Vec::new() }
    }

    /// Returns the base's world, for the open to hold a copy of.
    pub(crate) fn world(&self) -> &W {
        &self.world
    }

    /// Returns the coordinate this base embodies, §7's `S_load`.
    pub(crate) fn s_load(&self) -> u64 {
        self.s_load
    }

    /// Returns the checkpoints above this base that could not stand in.
    ///
    /// They are retained checkpoints, newest first, and only those the
    /// selection tried, none above its ceiling: what a journaled open reports
    /// ([`crate::Recovery`]).
    pub(crate) fn skipped(&self) -> &[SkippedBase] {
        &self.skipped
    }

    /// Returns the commit chain's value at [`Base::s_load`].
    ///
    /// It is the `SKC4` header's `chain_head` this base was loaded with, or
    /// [`journal::CHAIN_GENESIS`] at genesis: what a boundary that is the base
    /// answers ([`crate::Kernel::chain_at`]), and what [`Base::scan`] judges
    /// the first link above it against.
    pub(crate) fn chain(&self) -> [u8; 32] {
        self.chain
    }

    /// Returns the base's world, for a boundary that is the base.
    ///
    /// Such a boundary has nothing above it to fold.
    pub(crate) fn into_world(self) -> W {
        self.world
    }

    /// Scans the journal above this base (§7).
    ///
    /// The base a scan is judged against is the base its records fold onto,
    /// by construction: this takes no `S_load` a caller could have got from
    /// somewhere else, and a scan run against a higher base than this one
    /// would skip closed segments whose records the fold still wants — a world
    /// missing records, answered `Ok`.
    ///
    /// `bound` is the boundary the caller reads at, when it has one — where a
    /// fold onto this base would end: the scan then collects no record above
    /// it. Recovery passes `None`, since its own bound is the committed head
    /// the scan is about to derive. A lower bound than the fold's leaves the
    /// records between them uncollected, which nothing downstream can restore
    /// — the outcome answers that pairing with a panic
    /// ([`ScanOutcome::records_to`]) rather than with a short world.
    ///
    /// # Errors
    ///
    /// [`journal::scan`]'s: [`ScanFail::Io`] where a segment cannot be read,
    /// and [`ScanFail::Unscannable`] where one cannot be taken in within the
    /// scan's bounds.
    pub(crate) fn scan(
        &self,
        segs: &[SegmentMeta],
        bound: Option<u64>,
    ) -> Result<ScanOutcome, ScanFail> {
        journal::scan(segs, self.s_load, bound, self.chain)
    }

    /// Scans the journal above this base for its committed boundaries.
    ///
    /// It takes every one, each with its signature slot, in one pass — the
    /// boundary read's door ([`crate::Kernel::boundaries_above`]; §3.3 step 2
    /// of the operations design) — beside [`Base::scan`] and for its reason:
    /// the base the first link is judged against, and whose closed segments
    /// are skipped, is the base this derivation selected, never an `S_load` a
    /// caller got from somewhere else — and here there is no fold to disagree
    /// with, so what the door guards is that the boundaries answered, and the
    /// chain links judged with them, are those above the base that was
    /// chosen. The scan collects no record ([`journal::scan_boundaries`]);
    /// what it answers is [`ScanOutcome::into_boundaries`], once the at-rest
    /// verdicts have been asked of it as they are asked of [`Base::scan`]'s
    /// outcome.
    ///
    /// # Errors
    ///
    /// As [`Base::scan`]'s: [`ScanFail::Io`] where a segment cannot be read,
    /// and [`ScanFail::Unscannable`] where one cannot be taken in within the
    /// scan's bounds.
    pub(crate) fn scan_boundaries(&self, segs: &[SegmentMeta]) -> Result<ScanOutcome, ScanFail> {
        journal::scan_boundaries(segs, self.s_load, self.chain)
    }
}

/// No base at or below the requested ceiling remains derivable (§6/§7).
///
/// No retained checkpoint there loads and seeds, and genesis cannot stand
/// in: the journal does not reach back to `Seq(1)`, or genesis's own seed
/// refuses.
pub(crate) struct Unreachable {
    /// The oldest retained checkpoint's seq when one exists.
    ///
    /// It is the oldest boundary a base could still be derived at.
    pub floor: Option<u64>,
    /// Why the newest base this derivation could have used refused.
    ///
    /// It is the whole of what is left to tell an operator once the fallback
    /// chain is exhausted: a body that will not decode says delete the data
    /// directory and start over, the remedy
    /// [`crate::OpenError::BadCheckpoint`]'s line appends after it, a failed
    /// checksum says restore the media, and a bare refusal says neither —
    /// named on the base's file, `checkpoint.{n}: …`
    /// ([`CheckpointMeta::named`]), save genesis's own refused seed where no
    /// checkpoint was tried, which is named on no file. `None` when no
    /// candidate was tried at all — no retained checkpoint, or every one of
    /// them above the ceiling, and the journal not reaching back to genesis.
    ///
    /// Only an exhausted fallback chain reaches a caller this way; a refusal
    /// the fallback walked past is no failure, and travels instead on the base
    /// that did stand in ([`Base::skipped`]), for a journaled open to report.
    pub cause: Option<LoadRefused>,
}

/// Chooses the base: the newest checkpoint that loads and seeds, else genesis.
///
/// The checkpoint is the newest at or below `ceiling` — the highest
/// coordinate the chosen base may embody — when one is given, and genesis
/// stands in while it is still reachable (§6/§7). A checkpoint that refuses
/// at either door — [`CheckpointMeta::load`], or the seed
/// [`WorldState::rebuild_derived`] runs over what loaded, which may refuse a
/// base written without a slice it cannot rebuild (the AUTH spec's seam
/// delta, AUTH-2.85) — is skipped and the next-older retained one tried,
/// which is what makes the fallback chain real rather than nominal
/// (AUTH-2.84: a checkpoint that is not a start point is handled by this
/// chain, at startup and for every history read that consults the directory
/// alike — a read standing on a base the kernel holds consults none, and
/// that base was chosen by this chain or written by a landing). What the chain
/// passed over on the way to the base it did choose rides on the base
/// ([`Base::skipped`]), for the open to report.
///
/// Whichever base is chosen is seeded through
/// [`WorldState::rebuild_derived`] before anything is folded onto it: the
/// seed stands in for the fold over `Seq ≤ s_load`, and [`WorldState::apply`]
/// carries the hints forward across everything above it (§7, seam
/// contract 2).
///
/// The chain value a base carries is its own: a checkpoint's `SKC4` header
/// holds the chain at its coordinate, and genesis holds
/// [`journal::CHAIN_GENESIS`] — the one seam replay needs for the chain, since
/// this is the only site that makes a base out of a header.
///
/// `genesis` is borrowed and copied only on the branch that uses it, so the
/// common case — a checkpoint that loads and seeds — costs no copy of a world
/// at all.
///
/// **Precondition.** `checkpoints` must be ascending by seq, as
/// [`crate::checkpoint::list`] produces it: this walks it from the back as
/// newest-first and reads its front as the oldest base still derivable, so an
/// out-of-order slice picks a base that is not the newest and names a floor
/// that is not the oldest. `segs` must be ascending by `firstSeq` for
/// [`journal::reaches_genesis`]'s own reason.
///
/// # Errors
///
/// [`Unreachable`] where nothing stands in, carrying why the newest candidate
/// refused where one was tried, since by then that account is all an operator
/// has. A genesis whose own seed refuses is the caller's broken genesis
/// obligation ([`WorldState::rebuild_derived`]), and is answered as the
/// exhausted chain it leaves: no base this derivation may use can stand in.
pub(crate) fn select_base<W: WorldState>(
    checkpoints: &[CheckpointMeta],
    segs: &[SegmentMeta],
    ceiling: Option<u64>,
    genesis: &W,
) -> Result<Base<W>, Unreachable> {
    let floor = checkpoints.first().map(|cp| cp.seq);
    let mut cause: Option<LoadRefused> = None;
    let mut skipped = Vec::new();
    for cp in checkpoints.iter().rev() {
        if ceiling.is_some_and(|c| cp.seq > c) {
            continue;
        }
        // Two doors, one verdict: a body that will not load and a body that
        // loads but will not seed are each a base that cannot stand in, and
        // the chain steps past either the same way.
        let refused = match cp.load::<W>() {
            Ok(Loaded { world, chain_head }) => match world.rebuild_derived() {
                Ok(world) => {
                    return Ok(Base { s_load: cp.seq, world, chain: chain_head, skipped });
                }
                Err(unresolved) => LoadRefused::from(unresolved),
            },
            Err(refused) => refused,
        };
        skipped.push(SkippedBase { seq: Seq(cp.seq), why: skip_account(&refused) });
        // Newest-first, so the first refusal met is the newest base's — the
        // one this derivation most wanted, and the one an operator needs if
        // nothing below it stands in either. Kept named on its file, since by
        // then it is read away from the base that refused: the line says
        // `checkpoint.{n}: …`, where a listing's order would mislead a reader
        // hunting "the newest" by name.
        cause.get_or_insert_with(|| cp.named(refused));
    }
    // Genesis stands in only while the journal still reaches back to it.
    if !journal::reaches_genesis(segs) {
        return Err(Unreachable { floor, cause });
    }
    let world = genesis.clone().rebuild_derived().map_err(|unresolved| Unreachable {
        floor,
        cause: cause.or_else(|| Some(LoadRefused::from(unresolved))),
    })?;
    Ok(Base { s_load: 0, world, chain: journal::CHAIN_GENESIS, skipped })
}

/// Why a fold refused: the coordinate naming the damage, and its account.
///
/// The account, where there was one, is of what could not be read there.
///
/// The two conditions differ in whether an account exists at all. A record
/// that does not decode has the serializer's own refusal. The fold is handed
/// only records whose frames passed their checksums and whose transactions
/// passed their chain links, so that refusal is of bytes a writer framed: a
/// layout this build does not read, never decay, and the account travels
/// unwrapped so the open's line can tell it from damage and end with the
/// no-migration remedy ([`crate::OpenError::Corruption`], condition 8). A
/// `Seq` the committed set presents twice
/// has none: the journal is malformed rather than unreadable, and the
/// coordinate is the whole of what there is to say.
pub(crate) struct FoldFail {
    /// The record's own, readable coordinate, unlike a corrupt run's.
    ///
    /// For a corrupt run's, see [`ScanOutcome::halt_anywhere`].
    pub at: u64,
    /// The decode's own account, for the condition that has one.
    pub cause: Option<Cause>,
}

/// Applies the committed records of `(base.s_load, bound]` onto `base`.
///
/// It applies them one at a time, decoding each, and hands each to the fold
/// at the coordinate of the transaction that committed it — its marker's
/// `last_seq`, the position the write path folded it at once its
/// transaction's count was known ([`crate::Staging::push`]), so a position a
/// world kept live is the position it keeps when derived. The order they
/// arrive in is `Seq` order
/// and each coordinate arrives once, because [`ScanOutcome::records_to`]
/// settles both — they are facts about the set that scan derived, and it is
/// the element holding the set (§6/§7). This fold therefore applies what it
/// is handed, which is what [`WorldState::apply`] not being idempotent
/// requires of it.
///
/// The scan is borrowed, so its other answers — the tail cut among them —
/// outlive the fold. That is what lets a caller refuse on this fold's verdict
/// before it acts on any of them.
///
/// **Precondition.** `scan` must be this base's own ([`Base::scan`]). A scan
/// judged against another base makes its own `(s_load, bound]` range a range
/// over a different base, and this answers `Ok` with a world missing records
/// — or, against a lower base, with records folded twice; a [`ScanOutcome`]'s
/// base is private to [`crate::journal`], so nothing here can check it —
/// [`Base::scan`] is what makes it true by construction.
///
/// # Errors
///
/// `Err` is a committed, CRC-intact record that fails to decode as
/// `W::Record` — corrupt committed data the derived state needs, and the one
/// refusal only a fold can make, since only a fold names `W::Record` — or a
/// `Seq` the scan presents twice, which is [`ScanOutcome::records_to`]'s
/// verdict carried out in this caller's vocabulary. [`FoldFail`] carries
/// which. Halt, never drop, and never twice (§7): folding a coordinate twice
/// through a fold that need not be idempotent is exactly what recovery may
/// not do.
///
/// # Panics
///
/// Panics where `bound` lies above what `scan` collected — a scan bounded
/// below it, or a boundary scan — as [`ScanOutcome::records_to`] does.
pub(crate) fn fold_to<W: WorldState>(
    base: Base<W>,
    scan: &ScanOutcome,
    bound: u64,
) -> Result<W, FoldFail> {
    let journaled_records = scan
        .records_to(bound)
        .map_err(|at| FoldFail { at, cause: None })?;
    let mut world = base.world;
    for entry in journaled_records {
        let record: W::Record = journal::decode_record(&entry.bytes).map_err(|e| FoldFail {
            at: entry.seq,
            cause: Some(e),
        })?;
        // The transaction's coordinate is the fold's input (D1): the marker's
        // `last_seq`, the position the commit is known by, stamped on every
        // record of the group by the scan — so a world that keeps positions
        // keeps the ones the journal's own boundaries name.
        world = world.apply(Seq(entry.committed_at), &record);
    }
    Ok(world)
}
