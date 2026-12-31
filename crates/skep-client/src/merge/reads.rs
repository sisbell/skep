//! The merge's reads — the merge record's §1.3 in its order.
//!
//! Beside them stands what they build: [`compose`], which reads the head,
//! the base and every side as ispan lists, composes them through the core and
//! writes nothing; the conversion of an `image` answer's ispans to the core's,
//! each origin the bare document ([`origin_of`]); [`head_of`], the
//! newest version of a document as the board names it; the read of the
//! correspondence records of every origin among a past state's ispans, each
//! in its owner's own account, which a comparison by identity maps both its
//! texts through too (`history::records`), and [`mapped_image`], a state's
//! image mapped through them at its own spelling — what the restore and the
//! take-backs send, so words a publication made public since come back as
//! the published words they became and a member's own words as themselves
//! — with [`mapped`], the same mapping over the core's ispans; the read of
//! the person's own origins' records alone, the twin fence's; and
//! [`Refusal`], every refusal a read or a landing can meet.
//!
//! The reads, in the record's order (§1.3): the document's metadata; each
//! side's line of recorded bases, walked to the trunk; the head's extent;
//! the head imaged whole, then the base, derived from where those lines
//! end — the head's own image where the base is the head, else imaged
//! whole; each side imaged whole; the shared material joined by the core
//! over the lists; the values where the value rule has work, and as much of
//! the base text between two sides' neighbouring changes — two additions,
//! or an addition and a removal one side alone made — as the line rule
//! needs — the same positions for every reader, no ispan of it past them —
//! whatever the switches (skep #1173, #1174, #1176), read through the side
//! that holds them; and the prior
//! records for the key, so a standing record is known before anything is
//! written (§3, idempotence).
//! Every `image` past the ispan budget is read in pages, each answered — the
//! board's page and its go-on followed, no ispan cut and none re-joined — and
//! the pages are one state's: at the head a continuation the board refuses
//! because the draft changed begins the read again, a bounded number of
//! times, and then the pages are read at one position. Every value read
//! past the delivery budget or the dialer's answer cap is re-asked in
//! halves (§8).
//!
//! **The base, from the records** (the owner's ruling of 2026-11-02: a
//! version tree takes a daughter's parent from the base the board recorded,
//! never from its address). A side's line starts at its ANCHOR: a member's
//! is itself; a fork side's where the board records it standing — the BASE
//! the board records for it where it records one, `doc_metadata`'s `base`,
//! the member or the bare document another account's `stage` copied into
//! it, moved to the head by each landing into it (the owner's ruling of
//! 2026-11-19; skep #1106), else its SOURCE, `doc_metadata`'s `source`, the
//! member or the bare document a `version` minted it sharing (the
//! fork-source design record, arm A; the merge record's case (j)); a draft
//! side's the BASE the board records for it — `doc_metadata`'s `base`, the
//! member or the bare document it was staged from, moved to the member each
//! publication it rendered minted (wire.md §Namespace, `stage`). From the
//! anchor the line climbs the bases the board recorded, each hop below the
//! trunk read off its own `doc_metadata` — its `shot_base`, the base
//! its shot was made against, else its `source`, the member a `version`
//! snapshotted into it — until it ends at the document itself or at a trunk
//! member, where the address is the record: a shot naming the head lands on
//! the trunk and one naming any other base lands as that base's daughter,
//! save one naming the bare document once a member stands, which lands
//! under the first member, `D.1.k`, recorded against `D`
//! (`skep-arrangement`'s `shot_admission`). A hop the board records no
//! parent for is refused ([`Refusal::HopUnrecorded`]), never taken from its
//! address, and a parent the minting rule cannot have recorded is the
//! board's fault, faced. The base is the document itself where any side's
//! line ends there — a side begun before the document's first version — its
//! image the document's own arrangement from before that version, read with
//! `own` where the trunk's `own_count` is above 0 and not read at all at 0
//! (PUB-2.66); else it is the earliest trunk member the head and the
//! lines end at, the nearest common ancestor on the trunk. The lines are
//! walked before the head's extent, and the base is never the caller's to
//! know: a base the caller names is checked against the derived one beside
//! every side and refused where it disagrees, and one named beside a fork
//! side is refused unread.
//!
//! **One state, fenced at the head** (skep #762, #1144; the owner's ruling
//! of 2026-11-22). The record describes a state the
//! board held at ONE board position P, never one an edit landing between two
//! reads composed, and a composition reads it at the HEAD, rebuilding no
//! past state. What can change while it reads — the head, a side that is a
//! trunk member, which can take a deposit, the draft and each fork — is
//! FENCED: its `doc_metadata` is read before any `image` and again after the
//! images and the values, a fork's and a draft's opening fence the read its
//! anchor and its state come off, and P is the highest `as_of` the opening
//! fences answered. A side whose closing fence answers another `arranged_at`
//! — the position its text last changed at, which every placement, removal,
//! reorder, shot and snapshot into it moves — or another recorded base or
//! source, which move without it, is refused [`Refusal::SideMoved`], nothing
//! written, the way on to compose again: every opening fence came before
//! every closing one, so each side fenced held at P the state its image was
//! read in. What cannot change is read at the head with no fence: a member
//! below the head and each hop of a side's line are published versions, the
//! same at every position, and the document's own arrangement from before
//! its first version stands once a version does. Every VALUE is read at the
//! head ([`values_of`]): a member's by its V-ordinals, which a version never
//! moves and the head moves only by deposits past its extent; a draft's or a
//! fork's by the I-addresses its image served, a value at an I-address being
//! written once — so a value read needs no past state whenever it is made,
//! and the shot reads each holder's values in as few reads as the budgets
//! allow. The record carries P for its draft side (§4: "for a draft read at
//! N") and each fork's and draft's state as of P — its `arranged_at`, off the
//! one answer its anchor is read from (skep #770) — the result carries P as
//! its `as_of`, and the draft landing is typed against P, so an edit to the
//! draft after P is refused `arrangement_moved`. A composition whose draft
//! side names a position reads as of it instead — the trunk, the head, the
//! draft, each fork and each side that is a trunk member, each image and
//! anchor — the members that cannot change at the head, and fences nothing:
//! P is the position named. A verification reads every metadata and image as
//! of one position, its draft side's, else the `as_of` of its first read,
//! made at the head, and its values at the head ([`record::verify`]). A
//! position the board does not answer is refused by name — its history
//! reclaimed ([`Refusal::HistoryReclaimed`]), past the board's head
//! ([`Refusal::BeyondHead`]) or inside one commit ([`Refusal::NotAPosition`])
//! — never read at the head instead; where it is the position a merge record
//! names, [`record::verify`] answers for it (skep #761). The prior records'
//! lookup after the shape's reads reads the journal, at the head.
//!
//! A side whose base the library cannot read — a member of another
//! document or the bare document itself, a fork in the document's own
//! tree, a draft of an account other than the trunk owner's, a draft the
//! board records no base for, a fork it records neither a base nor a source
//! for, or one whose base, else source, lies in another document (decision
//! 15) — refuses before the first `image`, as does a fork of the trunk
//! owner's own account, whose draft is
//! the draft side and never a fork ([`Refusal::ForkOfOwner`]), a side whose
//! line passes a hop the board records no parent for, and a side begun
//! before the document's first version where the board serves no
//! `own_count`, its base an arrangement this board does not count
//! ([`Refusal::BareSource`]); a side the reader may not read refuses at its
//! own read. An ispan a readable side windows from a document the reader may
//! not read is answered whole by `image` and `compare`; a member's value
//! read masks it at its own position (`retrieve_v`; wire.md §The read
//! predicate, "a delivery masks per ispan") and a read by identity of a
//! draft's or a fork's words refuses it whole (`retrieve_i`), each naming
//! that document, so it refuses where a value is read: where the value rule
//! compares it, [`Refusal::Unreadable`], and where it stands in the text
//! that decides whether two sides' neighbouring changes meet at a line's
//! edge, which the line rule reads whatever the value rule's switches,
//! [`Refusal::LineTextWithheld`], naming the pair's anchors too — the first
//! such read in the walk's order. A `withheld` or
//! a `doc_not_registered` at a read of several documents — the join's
//! `compare`, the read by identity — names the document the board's
//! `site.addr` names, and one naming none this client parses is the
//! board's refusal verbatim, [`Refusal::Halt`], never one of the read's
//! documents in its place (SP-18).
//!
//! The reads go through [`Board::op`] under the caller's token, or with no
//! token where none is given, and through [`Board::op_at`] for a read as of
//! a position, whose `history_busy` is retried a bounded number of times
//! (§7, "What it reads through"); the feed walk goes through
//! [`Board::changes`]. Nothing here writes.
//!
//! **The session's end.** Every read and write of the merge, the restore
//! and the take-backs that meets the death signal under the caller's token
//! answers [`Refusal::SessionEnded`] (wire.md §Sessions), carrying the face
//! that names the step it met and the way on that the act it stopped
//! leaves — a landing resumed, a take-back whose write stands left as it
//! is, a take-back whose write's answer was lost before the signal named
//! unconfirmed with how the draft tells, every other act run again — so
//! an embedder ends its session on the arm, never on the words. The
//! reader and the writer are each built for one act's way on (`OnEnd`),
//! and the one constructor composes the face (`session_ended`). A read
//! that presented no token cannot meet the signal: one that does is the
//! board's or the transport's fault, [`Refusal::Halt`], as [`Board`]
//! faces it.

use serde_json::Value;
use skep_address::Address;

use crate::address::parse_address;
use crate::board::{answers, frames, Board, ChangesAnswer, ChangesQuery, Token};

use super::record::{self, Record, SideAt};

use readings::Readings;

mod addresses;
mod correspondence;
mod inputs;
mod join;
mod reader;
mod readings;
mod refusal;

pub use addresses::origin_of;
pub(crate) use addresses::ispans_of;
pub(super) use addresses::{
    comps, content_prefix, daughter_of, is_trunk_member, last_component, next_trunk_member,
    trunk_of, version_components,
};
pub use correspondence::{mapped, mapped_image};
pub(crate) use correspondence::{owners_records, records_of};
pub use inputs::{Family, Inputs, Merged, Role, Side};
pub(super) use join::{check_join, first_difference, first_word_difference};
pub(crate) use reader::{session_ended, LostTakeBack, OnEnd, Reader};
pub(super) use reader::unread_row;
pub(super) use readings::{check_shape, fence, read_shape, readable_of, values_for, values_of, Reading};
pub(super) use refusal::stretches;
pub use refusal::{NoUndo, Refusal};

/// The most ispans one write may place.
///
/// It is the board's own number for what one request places, 65,536: a
/// `publish`'s `ispans` and the ispans of a `set_arrangement`'s changes are each
/// parsed to it, and the store refuses a placement past it. It binds what
/// ONE WRITE SENDS, never the length of a file: a shot sends what the merge
/// changes in the head, so a merged list of any length lands where its
/// change fits; a landing into a draft, an undo, a withdrawal and a restore
/// each send a draft's list in one frame, so each is held to it by that
/// list's count. A write past it is refused with the count, before any
/// frame, and never split across writes (decision 13): two writes of one
/// act are two commits, and a death between them leaves a state neither
/// the act nor its undo names.
pub const SHOT_ISPAN_CAP: usize = 1 << 16;

/// The most sides one merge composes besides the head.
///
/// Every list the core walks is numbered by its one-byte [`SideIx`], the
/// head's `0` and each side's its place after it. A merge of more sides is
/// refused by name before any read.
///
/// [`SideIx`]: super::SideIx
pub(super) const MAX_SIDES: usize = u8::MAX as usize;

/// The most items one `retrieve_v` delivers.
///
/// It is `MAX_DELIVERY_ITEMS`, 131,072 (wire.md §Rejection codes,
/// `too_many_items`): a value read wider than it is made in parts.
pub(super) use crate::board::frames::MAX_DELIVERY_ITEMS;

/// How many times a `history_busy` on a read at a position is retried.
///
/// Past them the read is [`Refusal::HistoryBusy`] (§7: "retry with backoff,
/// bounded"), each wait 20 ms longer than the last, 200 ms in all. A
/// composition naming no position, and a landing into a draft with a
/// recorded base or by a shot, read at the head and never meet it; a
/// landing into a draft with none reads the past states its rows' walk
/// needs (the `landings` module's doc).
///
/// The retries wait out a short reconstruction and no long one. The board
/// admits two reconstructions and refuses a third at once, never queueing
/// it. One a commit above its base ran 14 ms and one sixteen above it
/// 170 ms, measured in process, which these waits outlast. A paged read of
/// a long draft holds its permit from its first page to its last — one
/// reconstruction, 8 to 11 s for a draft of 65,536 ispans a checkpoint
/// cadence above its base — and a third reader behind two such waited one
/// whole read of another, 24 s. No wait a call should make inside itself
/// covers that, and polling a door that never queues only meets it again:
/// the reader is told `HistoryBusy`, which names the cause and is safe to
/// ask again. A page of this reader's own paged read is not refused so
/// while its read is kept: it joins the reconstruction its first page
/// made and asks the pool nothing.
const HISTORY_BUSY_RETRIES: u32 = 4;

// ── compose ───────────────────────────────────────────────────────────────

/// Composes a merge from the board, writing nothing.
///
/// It makes §1.3's reads in order, the core's walk and the prior records'
/// read for the key (the merge record's §7, `compose`) — all but step 6's,
/// the shot's bytes, which the landing reads.
///
/// `token` is the caller's — `None` reads as a guest, which reads public
/// members alone. The shape is read at the head, each side that can change
/// fenced, or as of the position its draft side names (the module's doc),
/// and stands at one board position P, which the result carries as `as_of`
/// and as the record's draft side position, so a verifier reads the draft
/// and its recorded base as this composition did (§4: "for a draft read at
/// N") and the landing types its write against it. The result carries M
/// with each ispan's family, the gap report, the counts (`counts.m`, which a
/// landing into a draft holds to [`SHOT_ISPAN_CAP`] and a shot does not —
/// carried, not refused here), the record the landing
/// would write, and the standing record for the key where one is current.
///
/// # Errors
///
/// A base named beside a fork side, [`Refusal::ForkBaseNamed`], before any
/// read — a fork's base is the board's to serve (the fork-source design
/// record, decision 8); then `read_shape`'s — more than 255 sides besides
/// the head among them, faced before any read; a fork of the trunk owner's
/// own account, [`Refusal::ForkOfOwner`], after the trunk's metadata alone;
/// a hop the board records no parent for, [`Refusal::HopUnrecorded`]; a
/// named base the sides' recorded bases do not derive,
/// [`Refusal::DraftBaseDisagrees`] or [`Refusal::NamedBaseDisagrees`]; a
/// side begun before the document's first version on a board serving no
/// `own_count`, [`Refusal::BareSource`]; a side that can change that changed
/// while it was read, [`Refusal::SideMoved`] naming it, nothing written, and
/// a board serving no `arranged_at` to fence a side by, faced; a draft side
/// named at a position the board does not answer,
/// [`Refusal::HistoryReclaimed`], [`Refusal::BeyondHead`] or
/// [`Refusal::NotAPosition`], and [`Refusal::HistoryBusy`] past the bounded
/// retries — a composition naming no position meets none of the four; a
/// window onto a document the reader may not read in the text that decides
/// whether two sides' neighbouring changes meet at a line's edge,
/// [`Refusal::LineTextWithheld`] naming it and the pair's anchors, under
/// every switch — then the prior records' reads' refusals, which
/// `record::current` answers.
pub fn compose(board: &Board, token: Option<&Token>, inputs: &Inputs) -> Result<Merged, Refusal> {
    if let Some(base) = &inputs.base {
        if let Some(fork) = inputs.sides.iter().find_map(|s| match s {
            Side::Fork(f) => Some(f),
            _ => None,
        }) {
            return Err(Refusal::ForkBaseNamed { fork: fork.clone(), base: base.clone() });
        }
    }
    composed(&Reader::new(board, token, OnEnd::Rerun), inputs, Reading::Composing)
}

/// Composes a merge that was landed, as it was composed for the landing: as of the
/// position `past` where one of its sides changed since, and else as it stands.
///
/// # Errors
///
/// [`compose`]'s; [`Refusal::HistoryReclaimed`] where the board no longer holds that
/// past state.
pub(super) fn compose_landed(reader: &Reader<'_>, inputs: &Inputs, past: Option<u64>) -> Result<Merged, Refusal> {
    composed(reader, inputs, past.map_or(Reading::Composing, Reading::Landed))
}

/// Composes `inputs` through `reader`, its reads made as `reading` says.
fn composed(reader: &Reader<'_>, inputs: &Inputs, reading: Reading) -> Result<Merged, Refusal> {
    let readings = read_shape(
        reader,
        reading,
        &inputs.doc,
        &inputs.head,
        inputs.base.clone(),
        &inputs.sides,
        &inputs.options,
    )?;
    let Readings {
        at, base, base_image, maps, head_extent, owner, composed, held, families, arranged, head_minted,
    } = readings;
    // The record's sides: the head, then each side — a draft at P, the one
    // position it was read at, and a fork and a draft with their states.
    let mut sides: Vec<SideAt> = vec![SideAt::Member { at: inputs.head.clone(), role: Role::Head }];
    sides.extend(
        inputs
            .sides
            .iter()
            .zip(arranged)
            .map(|(side, arranged_at)| SideAt::of(side, at, arranged_at)),
    );
    let record = Record {
        doc: inputs.doc.clone(),
        base,
        sides,
        landed: None,
        claims: Vec::new(),
        ispans: composed.counts,
        retries: inputs.options.retries,
        gaps: composed.gaps.clone(),
        values: composed.values.clone(),
        answers: Vec::new(),
        replaces: None,
        by: record::by(),
        link: None,
    };
    // The key is the record's own, so the two never disagree.
    let key = record.key();
    // Step 7: the prior records, the trunk owner's account's current over
    // another's, found through the sides but the head — the journal's reads,
    // at the head: they raise the reader's running `as_of` past P, which
    // nothing below reads. The prior stands beside the record, never in its
    // `replaces`: it can be another account's record, which no landing of
    // the merger's replaces, and the landing names what its record replaces
    // from its own read (P20). They are read newest first down to the key's
    // floor, the head's mint and each side's state as read here, past which
    // every record of the key was linked: no read of an older record.
    let head = Some(&inputs.head);
    let floor = || Ok(key.floor(head_minted));
    let prior = record::current_among(reader, &inputs.kind, &key, Some(&owner), head, floor)?;
    Ok(Merged {
        inputs: inputs.clone(),
        composed,
        families,
        key,
        cap: SHOT_ISPAN_CAP,
        record,
        // P explicitly — never the reader's highest `as_of`, which the
        // closing fences and the prior records' reads at the head raised.
        as_of: at,
        prior,
        head_extent,
        maps,
        base_image,
        held,
        head_minted,
    })
}

// ── the newest version ────────────────────────────────────────────────────

/// Returns the newest version of the document `doc`, as the board names it.
///
/// It is the `head` that one `doc_metadata` of `doc` answers: the newest
/// member of its trunk (wire.md §The response envelope), whatever write made
/// it and whether or not the row of that write is still whole on the change
/// feed. So a version that a landing made is found (CHANGE-SETS-1393), and so
/// is one whose row lost its record (CHANGE-SETS-1394); a daughter is never
/// the head. `None` for a document that has no version, a draft among them,
/// and for an address that is itself a version.
///
/// # Errors
///
/// The read's, each as itself (SP-14): [`Refusal::NoSuchDocument`] and
/// [`Refusal::Unreadable`] for a document that is not there or not this
/// reader's to read; a transport fault, [`Refusal::Halt`]; the death signal
/// under the token, [`Refusal::SessionEnded`]; and an answer that names no
/// head, or one that is no address, faced and never read as no version.
pub fn head_of(
    board: &Board,
    token: Option<&Token>,
    doc: &Address,
) -> Result<Option<Address>, Refusal> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let answer = reader.answered(doc, &frames::doc_metadata(&[doc.to_string()]), None)?;
    let head = answers::sole_entry(&answer).and_then(|entry| entry.get("head"));
    let head = match head {
        Some(Value::Null) => return Ok(None),
        Some(head) => head.as_str().and_then(parse_address),
        None => None,
    };
    let head = head.ok_or_else(|| reader::shape("doc_metadata", &answer))?;
    Ok(Some(head).filter(|head| is_trunk_member(doc, head)))
}

/// Returns the position of the commit that made the version `member`.
///
/// It is the position of the row that says so, a landing's among them
/// (`answers::versions_made`), read off the version's own rows of the feed
/// through `reader`; `None` where the feed no longer holds it.
///
/// # Errors
///
/// [`feed_rows`]'s.
pub(super) fn position_of(reader: &Reader<'_>, member: &Address) -> Result<Option<u64>, Refusal> {
    let mut at = None;
    let text = member.to_string();
    feed_rows(reader, &text, false, 0, |row| {
        if at.is_none() && answers::versions_made(row).contains(&text.as_str()) {
            at = row["at"].as_u64();
        }
    })?;
    Ok(at)
}

/// The rows a walk of the drafts supplement asks each page for.
///
/// It is the wire's most (wire.md §The change feed, Paging: `limit`'s
/// maximum 4096). A draft's own rows carry no `attest`, so a page of them
/// stays far inside the page byte budget; a page that would pass it is
/// refused with the `limit` that fits, which the walk asks again at.
const DRAFTS_PAGE: u64 = 1 << 12;

/// Walks every row of the feed under `under` past `since`, oldest first.
///
/// The walk runs from `since` to the head, 0 walking from the floor: the
/// retention floor restarts the walk at the floor, a page past the byte
/// budget is re-asked at the limit that fits. With `drafts` the walk is the
/// supplement's, `drafts=true` — the rows naming a draft the token's class
/// may read, which is where a draft's own `set_arrangement` rows are
/// (wire.md §The change feed, Narrowings) — asked [`DRAFTS_PAGE`] rows a
/// page; without it the published stream's, the member rows a mint
/// position is read off, whose signed rows the wire's default page
/// holds. The pages are read through `reader`'s board under its token.
///
/// # Errors
///
/// The feed's halts, [`Refusal::Halt`]: a transport fault, and the death
/// signal on a walk that presents no token, the board's fault; the death
/// signal under the token, [`Refusal::SessionEnded`], faced for `reader`'s
/// act; and a row whose `docs` or whose `merge`'s sides do not all read,
/// faced, `each` never handed it: passed over, it could be the
/// publication or the landing the walk looks for (SP-14).
pub(super) fn feed_rows(
    reader: &Reader<'_>,
    under: &str,
    drafts: bool,
    mut since: u64,
    mut each: impl FnMut(&Value),
) -> Result<(), Refusal> {
    let mut limit = drafts.then_some(DRAFTS_PAGE);
    loop {
        let query = ChangesQuery { since, under: Some(under), drafts, limit };
        match reader.board.changes(reader.token, &query)? {
            ChangesAnswer::Page(page) => {
                for row in &page.changes {
                    if answers::row_docs(row).is_none() {
                        return Err(unread_row(row, "a row names a document by no address").into());
                    }
                    if answers::marker_of(row).is_err() {
                        return Err(unread_row(row, "a row's merge names a side by no address").into());
                    }
                    each(row);
                }
                if !page.more {
                    return Ok(());
                }
                since = page.last;
            }
            ChangesAnswer::HistoryReclaimed { floor } => {
                // The page is `(since, head]`, so the oldest answerable
                // position is reached from the one below it.
                let next = floor.map_or(since + 1, |f| f.saturating_sub(1));
                if next <= since {
                    return Ok(());
                }
                since = next;
            }
            ChangesAnswer::TooLarge { fits } => limit = Some(fits),
            ChangesAnswer::Closed => {
                return Err(session_ended("walking the change feed", reader.on_end))
            }
        }
    }
}
