//! The restore — a draft's past state made current (B3-S7; `client.md`
//! §4b.1's `history.restore` row; skep #782).
//!
//! The module stands behind the `merge` feature, riding the merge's reader
//! and the one write the take-backs send (the `merge::undo` module): a
//! restore is the same read at a position, the same records' read and the
//! same mapping of the state's image the undo makes, and the same
//! `set_arrangement`, spelled as theirs is, with no base and no `merge`, at
//! any position the board still answers.
//! Two calls make the restore, the reads apart from the write, so an
//! embedder says what the draft will hold before anything is written; two
//! more lend its records and its mapping to a comparison by identity:
//!
//! * [`past`] — THE READS. The draft's `doc_metadata` at the head, whose
//!   `as_of` is the position the draft stands at: a published document is
//!   [`Refusal::Published`], and a position at or past that `as_of` is
//!   [`Refusal::NotPast`], refused before any read at a position. Then THE
//!   STATE: the draft's extent and image as of `at` through `/op-at`, each
//!   position fault typed as the reader types it — reclaimed
//!   ([`Refusal::HistoryReclaimed`]), inside one commit
//!   ([`Refusal::NotAPosition`] naming the nearest below), a draft that did
//!   not exist then ([`Refusal::NoSuchDocument`]) — and never read at the
//!   head instead; an empty state is admitted, and sets an empty
//!   arrangement. Then THE RECORDS, at the head and never at `at`, since a
//!   record minted after the state must be seen: for each distinct origin
//!   among the state's ispans, in ispan order — a draft of the person's and
//!   another account's draft the state holds words of alike — one four-set
//!   read per chunk of that origin's spans, `{home: [the origin], from: [the
//!   spans], ty: [the correspondence class]}`, each hit judged off its
//!   address against the account the origin lies in (the owned-home test:
//!   only that account's own shot homes a record in the origin), read once,
//!   and kept by `Record::of` as a record of that account's — the read
//!   [`records`] makes, below, at the cost stated there. An origin the
//!   reader may not read yields no record, the board answering no link
//!   homed where it may not read, and its words are kept as read. Then THE
//!   MAPPING ([`mapped_image`], the mapping of images below): the state's
//!   image mapped at its own spelling, the words a record covers coming back
//!   as the published span they became on the trunk's chain, the rest kept
//!   as read, an ispan minted under a member's chain kept under that chain —
//!   the ispans the write sends, [`Past::written`]; [`Past::sent`] is the same
//!   ispans as the core's, each origin the trunk its words were minted under,
//!   for drawing. A state in more ispans than one write may name, counted on
//!   the ispans the write sends, is [`Refusal::OverCap`], nothing sent.
//! * [`restore`] — THE ONE WRITE: `set_arrangement` of [`Past::written`],
//!   one change over every position the draft holds as the first read
//!   counted them ([`Past::held`]) — the restore reads the draft's ispans at
//!   `at` alone, so it holds no stretch that differs to name —
//!   `as_of` the first read's position, no `head`, no `base`, no `merge`, so
//!   the board moves nothing of the draft's record — the base and the merge
//!   marker stand as they are (wire.md §Arrangement, `set_arrangement`:
//!   absent, "NOTHING of the record moves, the marker included"). A draft
//!   changed since the read is refused `arrangement_moved` with nothing
//!   changed; the embedder reads again. The write's id names the draft, the
//!   position restored and the position the frame is typed against, so a
//!   second call over one [`Past`] in one session is answered from the memo,
//!   and a restore after the restore landed is a write of its own. No head
//!   record is read first: the frame has no entry frame and signs nothing,
//!   so SP-14's pre-check does not apply. Nothing of a merge record is
//!   written or replaced. Each ispan is as [`written_ispans`] spells it, the
//!   take-backs' spelling: its own first I-address, and its `origin` the
//!   document that minted it, a member's version component kept (wire.md
//!   §Arrangement, `publish`).
//! * [`records`] and [`mapped_image`] — THE RECORDS AND THE MAPPING OF
//!   IMAGES, for the diff (`text.diff`; skep #1095). A publication re-mints
//!   a draft's words, so a mark made before it, or a document that copied
//!   from the draft, no longer shares the draft's identity; the diff maps
//!   both images through one read of the records, made after both are read.
//!   [`records`] is THE RECORDS' read above over every image handed it at
//!   once, at every distinct origin among their ispans — the person's, and
//!   another account's draft a mark or a copy holds words of — each hit held
//!   to the account that owns the origin: only that account's own
//!   publication re-mints the draft's words, and it homes their records in
//!   the draft (the merge's `owners_records`). The ispans are the distinct
//!   ispans of all the images, as the merge's reads take them — exact for
//!   every ispan a record can name, records being homed only in private
//!   drafts, whose chains carry no member's component — and each record is
//!   read once however many images name its span. An origin the reader may
//!   not read yields no record, the board answering no link homed where it
//!   may not read, and its words are compared as read. [`mapped_image`] is
//!   the merge reads' mapping of one image at its own spelling, the one the
//!   restore's write and the take-backs' are mapped by: each ispan is keyed by
//!   its I-address prefix, so an ispan minted under a member's chain is
//!   compared as itself, the piece a record covers becomes the span the
//!   record's `to` names at the same offset, every sum checked (SP-19), and
//!   the ordinals are tiled again from 1, the extent unchanged. Their cost
//!   (SP-23), the restore's records and the diff's alike: one four-set read
//!   per distinct origin for each `MAX_WIRE_LIST` of its spans, one
//!   `read_link` per hit homed in a document of that origin's own account,
//!   then a walk of each ispan against the records.
//!
//! **Why the mapping.** The board's twin fence refuses a draft-native ispan a
//! record already names `already_published` (wire.md §The publish shot and
//! head-float), and the publication composition re-composes such an ispan by
//! reference before any send: a restore that sent the old identity would
//! leave the draft holding words the board no longer lets it publish as its
//! own, and the design's rule is that the restored words come back as they
//! stand now, marked public, the links on them returning with them (B3-S7).
//! The records are read at every origin the state holds, not the restored
//! draft's alone, each in its owner's account: a state of one draft can
//! hold another draft's identity — another draft of the person's family,
//! or another account's draft the person may read, whose words the state
//! windows — whose record its owner's publication homed in that draft, and
//! the board re-windows a draft through a record of either (wire.md §The
//! publish shot and head-float, the stray places). Every word of the state
//! a record names is mapped, those the draft still shows as they were read
//! among them: the write sends each as the published word it became.
//!
//! **The marker.** A restore to a state before a merge landed leaves the
//! draft's marker standing, so the next publication would claim its sides
//! superseded by a version without their words; [`Past::marker`] carries
//! the marker as it stands, for the embedder to say before and after the act
//! and to name the withdrawal (`merge::withdraw`) beside it. The restore
//! itself never takes a merge out of a draft with a recorded base. A draft
//! with none carries no marker, and the landing standing in it is read off
//! its rows (`merge::baseless_landing`; skep #914): there a restore that
//! leaves the draft as it stood before the landing standing in it is that
//! landing's take-back, the same write as the merge's undo, and a restore
//! to any other state leaves the landing standing.

use std::collections::HashSet;

use skep_address::Address;

use crate::board::answers::MergeMarker;
use crate::board::{frames, Answer, Board, Image, Token};
use crate::halt::Halt;
use crate::merge::shared::{
    judge, owners_records, ispans_of, session_ended, whole_change, Act, OnEnd, Reader,
};
use crate::merge::{Refusal, Ispan, SHOT_ISPAN_CAP};
use crate::publication::Record;

pub use crate::merge::shared::{mapped, mapped_image, written_ispans};

/// A draft's past state, read and mapped, before the write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Past {
    /// The draft.
    pub draft: Address,
    /// The position the state was read at.
    pub at: u64,
    /// The position the draft stands at — the first read's `as_of`, which
    /// the write is typed against. A caller that types its write against a
    /// state of its own — an editor's last acknowledgment, the command's
    /// `--as-of` — sets it there before the write. The board takes a write
    /// typed past its head, so such a caller holds its state to this position
    /// first.
    pub as_of: u64,
    /// The arrangement as read at `at`, in V order.
    pub state: Vec<Ispan>,
    /// [`Past::written`] as the core's ispans, for drawing.
    ///
    /// Each ispan's origin is the trunk its words were minted under, and
    /// I-adjacent ispans of one origin are one ispan, so a member's own words
    /// stand here as the trunk's positions of the same ordinals: never what
    /// the write sends.
    pub sent: Vec<Ispan>,
    /// The state's image mapped through the records at its own spelling, in
    /// V order: what the write sends.
    ///
    /// Each ispan lies on the chain that minted it — a deposit naming a member
    /// on the member's — and the words a record covers on the trunk's chain
    /// the record's `to` names ([`mapped_image`]).
    pub written: Image,
    /// The correspondence records the mapping used, in the order they were
    /// read.
    pub records: Vec<Record>,
    /// The draft's merge marker as it stands now; `None` where it carries
    /// none. The restore leaves it as it is.
    pub marker: Option<MergeMarker>,
    /// How many content positions the draft holds as it stands at `as_of`.
    ///
    /// It is the first read's own count of the draft (`doc_metadata`'s
    /// `own_count`), every one of which the write replaces; `None` where
    /// the board served none.
    pub held: Option<u64>,
}

impl Past {
    /// Returns the positions of the state a record covers: how many of its
    /// words come back as the published words they became.
    pub fn covered(&self) -> u64 {
        covered(&self.state, &self.records)
    }

    /// Returns the positions the state holds.
    pub fn extent(&self) -> u64 {
        self.state.iter().map(|r| r.width).sum()
    }
}

/// What a restore answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The draft restored.
    pub draft: Address,
    /// The position the state was read at.
    pub at: u64,
    /// The one write's commit position, its ack's `at`.
    pub position: u64,
}

/// Reads `draft`'s state as of `at`, mapped through the records, under
/// `token`.
///
/// It is the module's doc's reads, in order, writing nothing.
///
/// # Errors
///
/// In this order:
///
/// - the draft's `doc_metadata` read's refusals — [`Refusal::Unreadable`],
///   [`Refusal::NoSuchDocument`] — and [`Refusal::Published`] for a
///   published document; an answer naming no `as_of`, faced;
/// - [`Refusal::NotPast`] where `at` is at or past the draft's position,
///   before any read at a position;
/// - the state's reads' at `at`: [`Refusal::HistoryReclaimed`],
///   [`Refusal::NotAPosition`], [`Refusal::NoSuchDocument`] for a draft that
///   did not exist then, [`Refusal::HistoryBusy`] past the retries; an ispan
///   that is no content I-address, or an image that reaches the largest
///   ordinal, the board's fault, faced;
/// - the records' reads' refusals at the head;
/// - a record mapping the state past the largest ordinal, the board's
///   fault, faced (SP-19);
/// - [`Refusal::OverCap`] where the written ispans are more than one write
///   may name;
/// - a merge marker of the draft whose sides do not all read, faced: the
///   restore clears it, and what it cleared would be said wrong;
/// - the death signal under the token at any read,
///   [`Refusal::SessionEnded`], its face saying to run this again; the
///   dialer's halts.
pub fn past(board: &Board, token: &Token, draft: &Address, at: u64) -> Result<Past, Refusal> {
    let reader = Reader::new(board, Some(token), OnEnd::Rerun);
    let (meta, as_of) = reader.metadata_read(draft, None)?;
    if meta.published {
        return Err(Refusal::Published { doc: draft.clone() });
    }
    let as_of = as_of.ok_or_else(|| {
        Halt::face(
            "`doc_metadata` answered no `as_of`",
            // wire.md §The response envelope.
            format!("the read of {draft} named no position (every response names where it sits)"),
            "this board is not speaking the wire this client expects; nothing was written",
        )
    })?;
    if at >= as_of {
        return Err(Refusal::NotPast { draft: draft.clone(), at, current: as_of });
    }
    let imaged = reader.imaged(draft, Some(at))?;
    let state = ispans_of(&imaged.ispans)?;
    let read = imaged.into_image()?;
    let records = owners_records(&reader, &state)?;
    // Every sum of a record's numbers is made here, checked (SP-19): the
    // core's ispans below are the mapped image's, never mapped again.
    let written = mapped_image(&read, &records)?;
    if written.ispans().len() > SHOT_ISPAN_CAP {
        return Err(Refusal::OverCap { ispans: written.ispans().len(), cap: SHOT_ISPAN_CAP });
    }
    let sent = ispans_of(written.ispans())?;
    let marker = Reader::marker(&meta, draft)?.cloned();
    Ok(Past { draft: draft.clone(), at, as_of, state, sent, written, records, marker, held: meta.own_count })
}

/// Makes `past`'s state current: the one write under `token`.
///
/// The write sets [`Past::written`], each ispan as [`written_ispans`] spells
/// it: one change over every position the draft holds
/// ([`Past::held`]) — the restore reads the draft's ispans at `at` alone, so
/// it names no stretch that differs and replaces the draft's whole content.
///
/// # Errors
///
/// An ispan of [`Past::written`] that is no content I-address, the board's
/// fault, faced with nothing sent ([`written_ispans`]); a board that served
/// the draft no count of its own, faced with nothing sent; then
/// `arrangement_moved` as the board's verdict, [`Refusal::Halt`] with
/// `Refused` saying the draft changed since it was read and nothing was
/// changed, and asking a read of the draft and a restore typed at that
/// read, since a `past` whose `as_of` its caller set meets the same
/// refusal sent again; [`Refusal::NotOwner`]; [`Refusal::Published`];
/// [`Refusal::WindowWithheld`] naming an origin an ispan windows that the
/// person may not read, as the board names it, and its words' positions in
/// [`Past::written`], the past state as [`past`] answered it — a `withheld`
/// naming in `site.addr` no document this client parses is the board's
/// refusal verbatim (SP-18); [`Refusal::NeedsSignedSession`];
/// [`Refusal::NoSuchDocument`]; the refusals of the ispans as this library's
/// own fault, since it sends what the board itself held; the board's other
/// refusals verbatim; the death signal under the token,
/// [`Refusal::SessionEnded`], nothing restored and its face saying to run
/// this again; a lost acknowledgment as the dialer's halt, with no re-ask —
/// the embedder reads first on a re-run.
pub fn restore(board: &Board, token: &Token, past: &Past) -> Result<Restored, Refusal> {
    let Past { draft, at, as_of, written, held, .. } = past;
    // The ispans are spelled first, so an ispan that is no content I-address is
    // faced as itself; then the one change over every position the draft
    // holds, the restore holding no read of the draft's ispans as they stand.
    written_ispans(written)?;
    let changes = whole_change(draft, *held, written)?;
    let frame = frames::set_arrangement(
        &draft.to_string(),
        &changes,
        *as_of,
        None,
        None,
        None,
        Some(&format!("restore:{draft}:{at}:{as_of}.arrangement")),
    );
    let v = match board.op(Some(token), &frame)? {
        Answer::Closed => return Err(session_ended("restoring the draft", OnEnd::Rerun)),
        Answer::Document(v) => v,
    };
    let position = judge(&v, &frame, draft, *as_of, Act::Restore)?;
    Ok(Restored { draft: draft.clone(), at: *at, position })
}

/// Reads the correspondence records of every origin among `images`' ispans.
///
/// Each origin's records are held to its owner's own account, read at the
/// head under `token`. It is the module doc's THE RECORDS AND THE MAPPING
/// OF IMAGES: the distinct ispans of every image handed it at once, in order,
/// each record read once however many images name its span. A caller
/// comparing two images reads both first and hands both here, so a
/// publication landing between its reads leaves neither image unmapped.
///
/// # Errors
///
/// An ispan whose I-address is no content I-address, the board's fault, faced;
/// the records' reads' refusals — [`Refusal::Unreadable`] for an origin the
/// board answers `withheld`, [`Refusal::NoSuchDocument`] for one it answers
/// `doc_not_registered`, an answer of another shape faced; the death signal
/// under the token at any read, [`Refusal::SessionEnded`], its face saying
/// to run this again; the dialer's halts.
pub fn records(board: &Board, token: &Token, images: &[&Image]) -> Result<Vec<Record>, Refusal> {
    let (mut seen, mut ispans) = (HashSet::new(), Vec::new());
    for image in images {
        for ispan in ispans_of(image.ispans())? {
            if seen.insert(ispan.clone()) {
                ispans.push(ispan);
            }
        }
    }
    owners_records(&Reader::new(board, Some(token), OnEnd::Rerun), &ispans)
}

/// Returns how many positions of `state` the records cover.
pub fn covered(state: &[Ispan], records: &[Record]) -> u64 {
    state
        .iter()
        .map(|ispan| {
            let chain = format!("{}.0.1", ispan.origin);
            records.iter().filter_map(|r| r.from.overlap(&chain, ispan.i_start, ispan.reach())).map(|(lo, hi)| hi - lo).sum::<u64>()
        })
        .sum()
}

#[cfg(test)]
mod tests;
