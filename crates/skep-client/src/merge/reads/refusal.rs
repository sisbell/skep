//! Every refusal a merge's acts can meet (the merge record's §7).
//!
//! [`Refusal`] is the one error of the composition, the landing, the undo,
//! the withdrawal and its undo, and the restore; [`NoUndo`] says why an undo
//! has nothing to take back; [`stretches`] counts the words a
//! [`Refusal::WindowWithheld`] names, off the ispans its write sent. How a
//! session's end is answered is the `reads` module's doc.

use std::fmt;

use skep_address::Address;

use crate::halt::Halt;
use crate::leak_gate::Stopped;
use crate::merge::compose::GapId;
use crate::merge::gate::{Came, Unsure};
use crate::merge::windows::{Misfit, WindowPart};
use crate::publication::SupersedeCause;
use crate::unsealed::KeptIn;

use super::inputs::Side;

// ── the refusals ──────────────────────────────────────────────────────────

/// Every refusal the reads and the landing can meet.
///
/// The merge record's §7 names them ("Its errors"), each that answers a
/// wire code named for the code; the session's end under the caller's
/// token is [`Refusal::SessionEnded`]; the library's own faults and the
/// board's other refusals ride [`Refusal::Halt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A side whose base the library cannot read, refused before any `image`.
    ///
    /// It is a member of another document, the bare document itself or an
    /// address within a member, a fork in the document's own tree — the
    /// document, a member of its chain or an address within either — a
    /// draft of an account other than the trunk owner's, a draft the board
    /// records no base for — never staged, or minted by `fork` or
    /// `create_new_document` — or whose recorded base lies in another
    /// document, or a fork the board records neither a base nor a source
    /// for, or whose recorded base, else source, lies in another document —
    /// a staged fork published as an edition of its own among them
    /// (decision 15; no interim).
    BaseUnknown(Side),
    /// A fork side that lies in the trunk owner's own account.
    ///
    /// A fork is another account's document (§1.2 shape (4), case (j)),
    /// its words kept as windows onto it; the owner's own draft is the
    /// draft side (shape (2)), whose words the shot re-mints as the
    /// document's own. So a document of the owner's account named as a fork
    /// — a draft the owner staged from a version, its `source` in the chain
    /// — is refused after the trunk's metadata and before any other read,
    /// to be named as the draft side instead. The account is compared
    /// exactly: a sub-account's or an agent's document is another account's.
    ForkOfOwner {
        /// The fork side's address.
        fork: Address,
    },
    /// A side begun before the document's first version whose base cannot
    /// be read, refused before any `image`.
    ///
    /// Its base is the document's own arrangement from before that version
    /// (PUB-2.66), and either no version of the document stands yet, so
    /// there is nothing to merge onto — the editor's shell refuses a side
    /// so, `hop` none, before it composes — or the board serves no count of
    /// that arrangement, its `doc_metadata` carrying no `own_count` (an
    /// older board), which is where the composition refuses. The side is a
    /// draft staged from the bare document, a fork taken from it, or a side
    /// whose line of recorded bases passes a member published from it once
    /// version 1 stood (its daughter `D.1.k`, recorded against `D`).
    BareSource {
        /// The side whose line ends at the document.
        side: Side,
        /// Where the side's line ends: the bare document.
        source: Address,
        /// The member on the side's line whose recorded base is the
        /// document — the side itself where it is that member; `None` where
        /// the side's own base or source is the document.
        hop: Option<Address>,
    },
    /// A hop on a side's line of recorded bases the board records no parent
    /// for, refused before any `image` (the owner's ruling of 2026-11-02: a
    /// version tree takes a daughter's parent from the base the board
    /// recorded, never from its address).
    ///
    /// The hop is a member below the trunk whose `doc_metadata` serves
    /// neither `shot_base` nor `source` — one a build before the board
    /// recorded a shot's base minted. Its address need not name the member
    /// it was published against, so no base is derived through it.
    HopUnrecorded {
        /// The side whose line passes the hop.
        side: Side,
        /// The member the board records no parent for.
        hop: Address,
    },
    /// A base the caller named for a fork side, refused before any read.
    ///
    /// A fork's base is derived from where the board records it standing —
    /// its recorded base, else its source — never the caller's to name (the
    /// fork-source design record, decision 8): a named one contradicts the
    /// substrate's fact and is refused rather than honoured.
    ForkBaseNamed {
        /// The fork side's address.
        fork: Address,
        /// The base the caller named.
        base: Address,
    },
    /// A base the caller named beside a draft side that is not the one the
    /// board's records derive, refused before any `image`.
    ///
    /// A draft's anchor is the base the board records for it
    /// (`doc_metadata`'s `base`), and the merge's base is derived from it up
    /// the recorded bases as for every side; a named one is taken only
    /// where it equals that, so naming the base never moves what a merge
    /// composes against — a wrong guess is refused, never composed against.
    DraftBaseDisagrees {
        /// The draft side.
        side: Side,
        /// The base the caller named.
        named: Address,
        /// The base the board's records derive.
        served: Address,
    },
    /// A base the caller named beside member sides alone that is not the
    /// one the board's recorded bases derive, refused before any `image`.
    ///
    /// It is the rule [`Refusal::DraftBaseDisagrees`] keeps beside a draft:
    /// naming the base never moves what a merge composes against. A merge
    /// record names its base so at [`record::verify`], and a record composed
    /// over another base than the records derive is refused here, never
    /// verified against it.
    ///
    /// [`record::verify`]: super::record::verify
    NamedBaseDisagrees {
        /// The base the caller named.
        named: Address,
        /// The base the board's recorded bases derive.
        served: Address,
    },
    /// Two draft sides: not a merge shape.
    ///
    /// The shot admits one draft, so the way out is to shoot one (§1.2 shape
    /// (3)).
    TwoDrafts,
    /// `withheld` on the document named.
    ///
    /// It is a document an act reads before its first write that the reader
    /// may not read, so nothing of the act is written: at the composition the
    /// trunk, the head, the base or a side; at the shot an ispan's origin its
    /// values are read through; at the draft landing the draft landed into;
    /// at the undo and the withdrawal the draft taken back. It is as well
    /// the origin of a `withheld` item a value read met: an ispan a readable
    /// side windows from a document the reader may not read, which the board
    /// masks at its own position (wire.md §Value encodings) — where the value
    /// rule reads it; where the line rule does, the composition is
    /// [`Refusal::LineTextWithheld`]. Its words name
    /// the document and the code alone, the same at every act; the embedder
    /// says what the act did (SP-10). At a read of several documents — the
    /// join's `compare`, the read by identity — it is the one the board's
    /// `site.addr` names; a `withheld` there naming none this client parses
    /// is [`Refusal::Halt`], the board's refusal verbatim (SP-18).
    ///
    /// Where the reads are a merge record's recomputation, [`record::verify`]
    /// answers [`Verdict::Unreadable`] naming the document instead: the
    /// verdict withheld (D14).
    ///
    /// [`record::verify`]: super::record::verify
    /// [`Verdict::Unreadable`]: super::record::Verdict::Unreadable
    Unreadable(Address),
    /// `withheld` on a window in the text that decides the line rule.
    ///
    /// The line rule reads, whatever the value switches, the base text M
    /// lays between two sides' neighbouring changes — two additions, or an
    /// addition and a removal one side alone made with no words of its own
    /// in its place — to tell whether they meet at a line's edge: the
    /// position before the first, the text's first positions and its last
    /// byte, and on from them only where a longer line leaves the answer
    /// open — the same positions for every reader (the merge record's §2;
    /// skep #1173, #1174, #1176). Where one of them lies in a window onto a
    /// document the reader may not read, the board masks it (wire.md §Value
    /// encodings) and the composition is refused, naming the document and
    /// the pair's place in M: nothing is composed, under any switch, and no
    /// gap set is made of what the reader cannot see. The ways on are a
    /// share of `doc` to the merger, or its words published. Its words name
    /// these facts alone; the embedder says what the act did (SP-10).
    ///
    /// Where the reads are a merge record's recomputation, [`record::verify`]
    /// answers [`Verdict::Unreadable`] naming `doc` instead: the verdict
    /// withheld (D14).
    ///
    /// [`record::verify`]: super::record::verify
    /// [`Verdict::Unreadable`]: super::record::Verdict::Unreadable
    LineTextWithheld {
        /// The document the window opens on, the masked item's origin.
        doc: Address,
        /// The surviving base position M holds just before the first of the
        /// two changes, as that addition's gap names it
        /// ([`Gap::after`](crate::merge::Gap::after)), or that removal's
        /// ([`Removed::after`](crate::merge::Removed::after)); `None` at M's
        /// start.
        after: Option<Address>,
        /// The surviving base position M holds just after the second, as
        /// that addition's gap names it
        /// ([`Gap::before`](crate::merge::Gap::before)), or that removal's
        /// ([`Removed::before`](crate::merge::Removed::before)); `None` at
        /// M's end.
        before: Option<Address>,
    },
    /// `doc_not_registered` on the document named.
    ///
    /// At a read of several documents — the join's `compare`, the read by
    /// identity — it is the one the board's `site.addr` names; one naming
    /// none this client parses is [`Refusal::Halt`], the board's refusal
    /// verbatim (SP-18).
    NoSuchDocument(Address),
    /// `history_busy` on a read at a position, past the bounded retries.
    ///
    /// A read at a position is a verification's, a take-back's, a
    /// restore's, a composition's whose draft side names a position, or the
    /// walk that finds the landing standing in a draft with no recorded
    /// base, which a landing into such a draft and a lookup of its record
    /// make (the `landings` module's doc); a composition that names none,
    /// and a landing into any other draft or by a shot, read at the head and
    /// never meet it (the `reads` module's doc).
    HistoryBusy,
    /// `history_reclaimed` at a position the board no longer answers.
    ///
    /// Nothing is read at another position in its place (skep #762). A read
    /// at a position is one [`Refusal::HistoryBusy`] names. Where the
    /// position is one a merge record names, [`record::verify`] answers
    /// [`Verdict::Unreadable`] instead: the verdict withheld (skep #761).
    ///
    /// [`record::verify`]: super::record::verify
    /// [`Verdict::Unreadable`]: super::record::Verdict::Unreadable
    HistoryReclaimed {
        /// The position refused.
        at: u64,
        /// The oldest position the board still answers, where it said.
        floor: Option<u64>,
    },
    /// `beyond_head` on a read at a position past the board's head.
    ///
    /// The board has committed no position as late as `at`, and nothing is
    /// read at another position in its place (wire.md §Reading history).
    BeyondHead {
        /// The position refused.
        at: u64,
        /// The board's committed head, where it said.
        head: Option<u64>,
        /// The document a merge record names `at` for.
        ///
        /// It is the record's draft side, or the draft it landed in, where
        /// [`record::verify`] read a position the record names (skep #761);
        /// `None` where the position is the caller's — a draft side's named
        /// position, a take-back's or a restore's.
        ///
        /// [`record::verify`]: super::record::verify
        recorded: Option<Address>,
    },
    /// `not_a_position` on a read at a number inside one commit.
    ///
    /// No answer carries such a number, and nothing is read at another
    /// position in its place (wire.md §Reading history).
    NotAPosition {
        /// The position refused.
        at: u64,
        /// The greatest position at or below `at`, where the board said.
        nearest: Option<u64>,
        /// The document a merge record names `at` for.
        ///
        /// As [`Refusal::BeyondHead`]'s: `None` where the position is the
        /// caller's.
        recorded: Option<Address>,
    },
    /// A side that can change changed while the merge read it, or since.
    ///
    /// It changed after the position the reads stand at: nothing was merged,
    /// and the way on is to compose again. A composition reads every side
    /// that can change at the head — the
    /// head, a side that is a trunk member, the draft, a fork — and holds
    /// each to one state by its `doc_metadata`, read before its image and
    /// again after the images and the values (the `reads` module's doc): a
    /// side the two reads answer otherwise — its `arranged_at`, its recorded
    /// base, its source — is refused here, naming it. [`replaced`] holds the
    /// draft it reads to the composition's position the same way, and
    /// refuses one whose text changed past that position.
    ///
    /// It is no verdict. [`Verdict::SideMoved`] is [`record::verify`]'s
    /// answer about a stored record — a fork arranged since the record named
    /// its state, a record nobody need compose again; this refusal is raised
    /// while composing, or before a landing, of a side that changed after
    /// the position the reads stand at, and nothing is answered of it.
    ///
    /// [`replaced`]: crate::merge::replaced
    /// [`Verdict::SideMoved`]: super::record::Verdict::SideMoved
    /// [`record::verify`]: super::record::verify
    SideMoved {
        /// The side that changed.
        side: Address,
        /// The position the reads stand at: the composition's `as_of`.
        at: u64,
        /// Its `arranged_at` at the first of the two reads.
        ///
        /// It is `None` for `null`.
        before: Option<u64>,
        /// Its `arranged_at` at the second; `None` for `null`.
        ///
        /// It equals `before` where the side's recorded base moved and its
        /// text did not, and where its text changed after `at` and before
        /// the first read.
        after: Option<u64>,
    },
    /// `fork_base_moved` on the draft landing: `into` is a FORK — a document
    /// the board records no base for, born sharing a published version, its
    /// `source` — and the merge was composed on another head than that
    /// source, which a landing would make false (wire.md §Rejection codes).
    ///
    /// The way out is a fresh fork from the head, landed into.
    ForkBaseMoved {
        /// The fork landed into.
        fork: Address,
        /// The source the board records for it, `site.addr`.
        source: Address,
        /// The head the merge was composed on.
        head: Address,
    },
    /// `base_not_in_chain` on the draft landing: `into` is a draft of
    /// another document — its recorded base lies in a chain the head is no
    /// member of (wire.md §Rejection codes).
    BaseNotInChain {
        /// The draft landed into.
        into: Address,
        /// The head the merge was composed on.
        head: Address,
    },
    /// `withheld` on a write naming an origin the merger may not read.
    ///
    /// The write is the shot, the draft landing's one write, the restore's
    /// or a take-back's — the undo's, the withdrawal's, its undo's — the
    /// origin a document one of its ispans windows that the source gate
    /// refuses (§7, the shot; wire.md §Arrangement, `set_arrangement`), and
    /// the write is refused whole, nothing of it written. The words refused
    /// are the ispans of the list the write sends whose origin is `origin` —
    /// at the shot, save an ispan the head already arranges, which the board
    /// carries with no consult (PUB-6.24). Where the list holds words of
    /// more than one document the merger may not read, the board names the
    /// first in ispan order, and the refusal names that document and its words
    /// alone: another may stand behind it. Its words name the origin, the
    /// positions and the code, the same at every write; the embedder says
    /// what the act did (SP-10).
    ///
    /// A `withheld` whose `site.addr` is missing or names no document this
    /// client parses is no `WindowWithheld`: the wire names the origin on
    /// every `withheld` (wire.md §Rejections), so no document is typed in
    /// its place, and the answer is the board's refusal verbatim,
    /// [`Refusal::Halt`] (SP-18).
    WindowWithheld {
        /// The document the board names, `site.addr`.
        origin: Address,
        /// The words refused, each stretch its first position, from 1, and
        /// its width, in V order; empty where no ispan of the list has
        /// `origin` for its origin, and at the shot where each that does is
        /// one the head carries.
        ///
        /// A stretch is the refused ispans that stand next to each other in
        /// the list, whatever their I-addresses (`stretches`). The list is
        /// the state a restore, an undo, a withdrawal or a withdrawal's undo
        /// sets — a restore's the past state as [`history::past`] answers
        /// it, its mapping keeping every ispan's width — M at the draft
        /// landing, and at the shot the list the shot places: M with the
        /// window parts' answers applied, a part left out gone, so past a
        /// part left out its positions are not [`WindowPart::ordinal`]'s,
        /// which counts in M.
        ///
        /// [`history::past`]: crate::history::past
        positions: Vec<(u64, u64)>,
    },
    /// An ispan list holds more ispans than one write may name.
    ///
    /// It is the merged list at a landing, `counts.m` (decision 13), or the
    /// state a restore or a take-back — the undo, the withdrawal, its undo —
    /// would set, the ispans the write would send: refused with the count
    /// before any frame, never split.
    OverCap {
        /// The ispans the list holds.
        ispans: usize,
        /// [`SHOT_ISPAN_CAP`](super::SHOT_ISPAN_CAP).
        cap: usize,
    },
    /// A shot's signed body would pass what one request may carry: refused
    /// with its size before the send, never split (decision 13).
    ///
    /// The body spells every copied word of the list the shot places by
    /// value — the document's own text and a draft side's words alike — each
    /// beside its four-byte length, after the body's eight-byte count of
    /// positions. So a list whose copied positions alone pass the budget so
    /// counted is refused before any value is read, and one whose values'
    /// bytes pass it once read is refused with the body's whole size.
    BodyOverBudget {
        /// The body's size in bytes, at least: its whole size where it was
        /// composed, else the least its copied positions spell.
        bytes: u64,
        /// [`SHOT_BODY_BUDGET`](crate::merge::SHOT_BODY_BUDGET).
        budget: usize,
    },
    /// The check for secrets stopped the shot, nothing sent (PUB-2832).
    ///
    /// It found a secret in the words the shot would make public, or could
    /// not judge something it was to read.
    LeakGate(Stopped),
    /// `signed_session_required`: the landing's session is bare.
    NeedsSignedSession,
    /// `not_owner` naming the DRAFT side: the draft the merge stages its fresh
    /// words in is another account's — a sub-account's or an agent's proposal
    /// draft (wire.md §The publish shot and head-float, the unowned-draft
    /// edge) — and a publication keeps its records in the draft it was
    /// staged in, so the shot is refused; nothing was published.
    UnownedDraft {
        /// The draft named, `site.addr`.
        draft: Address,
    },
    /// `not_owner` on an undo's or a withdrawal's one write: the draft a
    /// merge is taken out of is another account's, and a draft's
    /// arrangement is its owner's to set (wire.md §Arrangement,
    /// `set_arrangement`); nothing was changed.
    NotOwner {
        /// The draft named.
        draft: Address,
    },
    /// A published document named to an undo or a withdrawal: a merge is
    /// taken out of a DRAFT alone — a published document, or a member of
    /// one, carries no marker and takes no `set_arrangement`
    /// (`published_target`); nothing was changed.
    Published {
        /// The document named.
        doc: Address,
    },
    /// A published document named as the merge journal: a merge record is
    /// kept only in a private document, so the act is refused before its
    /// first write, nothing sent (P13; the merge record's decision 7).
    ///
    /// It is any document the journal's `doc_metadata` names published —
    /// doc 1, a document born published, an edition or a version of one —
    /// found by the check of a journal named before a landing's, an undo's
    /// or a withdrawal's first write, the owner judged first: another
    /// account's published document is another account's journal, a halt.
    PublishedJournal {
        /// The journal named.
        journal: Address,
    },
    /// Nothing to undo on the draft named, and nothing was sent.
    ///
    /// The merge landed in it is not one an undo can take back, for the
    /// reason carried (the landing lane's precisions P2 and P4).
    NothingToUndo {
        /// The draft named.
        draft: Address,
        /// Why there is nothing to undo.
        why: NoUndo,
    },
    /// The draft named carries no merge: nothing to undo, and nothing to
    /// take out, with nothing sent.
    ///
    /// It is a draft with no marker and no base record, or whose feed holds
    /// no landing on it; for a withdrawal, any draft with no marker.
    NoMerge {
        /// The draft named.
        draft: Address,
    },
    /// The position a withdrawal's undo named is no withdrawal (skep #870).
    ///
    /// It names no withdrawal of a merge from the draft named, and nothing
    /// was sent.
    /// A withdrawal is a `set_arrangement` of the draft naming a base and no
    /// merge, before which the draft carried a marker and across which its
    /// base and its words did not move; a position naming any other write,
    /// a position inside a commit or past the board's head, or one before
    /// the draft existed, names none.
    NoWithdrawal {
        /// The draft named.
        draft: Address,
        /// The position named.
        at: u64,
    },
    /// A restore named a position at or past the draft's current one: no
    /// past state lies there, and nothing is read at a position (the
    /// `history` module; B3-S7).
    NotPast {
        /// The draft named.
        draft: Address,
        /// The position named.
        at: u64,
        /// The position the draft stands at — the `as_of` of its
        /// `doc_metadata` read at the head.
        current: u64,
    },
    /// `supersede_refused` on the shot: the board refused a daughter the
    /// shot names in `supersede`, the whole publication with it, nothing
    /// committed (wire.md §The publish shot and head-float, the deposits;
    /// the merge bridge lane) — never this library's fault. At
    /// [`SupersedeCause::HeadMoved`] the trunk's head moved under the merge,
    /// so the shot would have landed as a daughter and a claim would have
    /// named a side version for good: the merge is composed again on the
    /// head the cause names, with `retries` one higher, as the embedder
    /// re-runs after [`Landed::AsDaughter`](crate::merge::Landed::AsDaughter).
    SupersedeRefused {
        /// The entry in the shot's `supersede` — the `Member` sides in
        /// order — `site.index`; 0 at `head_moved`, the list refused whole.
        index: u64,
        /// The cause, the rejection's `detail`.
        cause: SupersedeCause,
    },
    /// Another version landed first: the head that the merge was composed on is the head no
    /// more, and a merge is published at the head or not at all (CLIENT-2504, PUB-2948).
    ///
    /// It is the board's `head_moved`, or what this client read ahead of the shot. Nothing
    /// was committed: the merge is composed again on `head`, with `retries` one higher.
    HeadMoved {
        /// The document.
        doc: Address,
        /// Its newest version.
        head: Address,
    },
    /// What the shot would send is not what the yes was given to
    /// ([`land_as_agreed`](crate::merge::land_as_agreed)): nothing was sent.
    Restated,
    /// The shot would be refused by the board for a cause that a read tells before it is
    /// sent, or was refused so, or for another that the person can understand: `why`, a
    /// sentence of its own.
    WouldBeRefused {
        /// The board's own code for it.
        code: &'static str,
        /// Why.
        why: String,
    },
    /// The shot's one re-send refused `already_published` (the twin fence).
    ///
    /// The shot sends a draft's words a correspondence record names as
    /// published by reference, so the fence (PUB-3.9; wire.md §The publish
    /// shot and head-float) is met only where a publication lands them after
    /// the records' read: met once, the records are read again and the shot
    /// sent once more; met again, it is this refusal, nothing committed,
    /// never the library's fault, the merge to run again (the merge record's
    /// §1.5).
    AlreadyPublished {
        /// The draft whose words the board found already published.
        draft: Address,
        /// The member the board names them published into (`site.addr`).
        member: Address,
    },
    /// The merge has gaps that nobody settled, or one that a side of it was made by
    /// has (CHANGE-SETS-1070): nothing was sent.
    ///
    /// An answer at each settles it, given in the call that publishes; a gap that a
    /// side brings is settled in the draft that the side's own merge was landed in.
    UnsettledGaps {
        /// The numbers of the merge's own open gaps.
        own: Vec<GapId>,
        /// Each merge that a private side brings with a gap that is open in the text.
        brought: Vec<Came>,
    },
    /// It cannot be told whether a side of the merge brings a gap that nobody settled:
    /// nothing was sent (SP-14).
    GapsUnknown(Box<Unsure>),
    /// The shot would publish the head again, superseding no daughter.
    ///
    /// The head, as the composition imaged it, holds the whole list the shot
    /// places — M as the window parts' answers leave it, no draft side's
    /// words to re-mint — and the shot names no daughter in `supersede`,
    /// every `Member` side an active claim of the merger's own already names,
    /// or none composed: it would mint a version identical to the head, for
    /// good, so nothing is sent (the merge record's §1.5, P13). It is met by
    /// a merge composed on a head its own shot minted — a second ispan after
    /// the first's acknowledgment was lost, the head read afresh — and by one
    /// whose sides bring nothing the head lacks. Where that first shot's
    /// record is unwritten, the merge composed on the head it was composed on
    /// then and resumed finds the member and writes it ([`resume`]).
    ///
    /// [`resume`]: crate::merge::resume
    HeadHolds {
        /// The head, which holds the list.
        head: Address,
    },
    /// A landing of this merge begun in a draft and never recorded.
    ///
    /// It is the answer of a draft landing with no draft named, at [`land`] and
    /// [`resume`] alike, where no record of the merger's own of the key names a
    /// landing its draft still marks and a draft of the merger's account
    /// carries this merge's landing as the board marks it, no record of the
    /// merger's own of the merge naming that draft: a landing cut off between
    /// its one write and its record. Nothing is staged and nothing is written,
    /// so the merge never lands twice, and the landing is never finished
    /// unasked (PUB-8.32). The ways on are the merger's: the merge composed
    /// again and landed naming `draft`, every check run again, the merged
    /// list set as `draft`'s whole text again — any edit made in `draft`
    /// since replaced — and its record written; `resume` naming `draft`, the
    /// record alone, written where the landing placed this composition's
    /// list, whatever was edited in `draft` since — save where the board has
    /// reclaimed `position` and `draft` as it stands no longer holds the
    /// merged list: that landing cannot be judged, and `resume` answers none
    /// and writes nothing (#914 F16); or the landing taken back by `undo`
    /// naming `draft`, which refuses [`Refusal::HistoryReclaimed`], nothing
    /// sent, where the board has reclaimed the state before the landing.
    ///
    /// [`land`]: fn@crate::merge::land
    /// [`resume`]: crate::merge::resume
    LandingBegun {
        /// The draft the merge landed in.
        draft: Address,
        /// The position the board marks the landing at.
        position: u64,
    },
    /// A window part of the shot with no answer, or an answer that fits
    /// nothing: nothing is sent (the merge record's §1.5, THE SHOT's WINDOW
    /// PARTS; §7).
    ///
    /// It names every part that needs an answer, final in meaning and the
    /// same for every caller: the landing never answers a window's part for
    /// its caller. A part named since its answer was given is among them,
    /// flagged [`WindowPart::named_since`] (PUB-3.108).
    WindowPartsOwed {
        /// Every part that needs an answer.
        parts: Vec<WindowPart>,
        /// The answers given that fit nothing, or name the same words.
        misfits: Vec<Misfit>,
        /// The answers that stand beside them.
        given: Vec<WindowPart>,
    },
    /// The death signal under the caller's token: the session ended
    /// (wire.md §Sessions).
    ///
    /// It is met at any read or write of an act that presents the token,
    /// and nothing is read or written past it; the write it met did not
    /// land, the board running a dead token's frame as a guest's. The face
    /// carried is the one the act owes its person: the step the signal met,
    /// and the way on — at a landing [`resume`](crate::merge::resume), at a
    /// take-back's record the act standing with its record unwritten, at a
    /// take-back's write whose first answer was lost before the signal met
    /// its re-ask or its read back the write unconfirmed, how the draft
    /// tells and what a re-run then does, at every other step the act run
    /// again, which reads what stands before it writes. An embedder that
    /// holds the session ends it on this arm.
    SessionEnded(Halt),
    /// The library's own fault named (A-288's own-bug class).
    ///
    /// The fault is a frame the board refused as malformed in substance, a
    /// shape it does not know; the board's other refusals ride here verbatim,
    /// every transport halt, and the death signal met by a read that
    /// presented no token, a fault of the board or the transport, never a
    /// session's end. One of the publication's own refusals of the shot rides
    /// here VERBATIM too, never as the library's fault:
    /// `publication_over_budget` with the daemon's detail, a `Halt::Refused`
    /// whose `body` carries the `site`.
    Halt(Halt),
    /// The merge would write into a file of a published project, or into the draft that
    /// a project's words are gathered in, which no hand does by itself
    /// (CHANGE-SETS-1218). It is met before the merge sends anything, so nothing of it
    /// can have landed. Where it is not known whether the merge would publish anything of
    /// a change, it is said here too.
    OfAProject(Halt),
    /// The merge would publish something of a change, of which
    /// nothing goes out by hand (CHANGE-SETS-1363): one of its sides is a document of
    /// the change, or a passage of the merged text was written in one. It is met before
    /// the merge sends anything.
    OfAChange(Box<KeptIn>),
    /// The merge would go into a draft of a change, which is not built yet: it would take
    /// the edits of the change out, and a place that it leaves open would be handed in
    /// with it. It is met before anything of the merge is written.
    IntoAChange(Box<KeptIn>),
}

/// Why an undo has nothing to take back ([`Refusal::NothingToUndo`]).
///
/// Each is read off the draft's `doc_metadata` and, for a draft whose base
/// is recorded with no marker beside it, off the draft's own latest feed row
/// of the kinds that end a marker — read, never acted on; for a draft with
/// no base record, off its `set_arrangement` rows and the states they left
/// (the undo module's doc; the `landings` module's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoUndo {
    /// The marker was inherited when the draft was staged (P2): its `at` is
    /// the stage's own position, so the state before it is the draft's own
    /// `doc_not_registered` — there is nothing of the draft's to take back;
    /// discard it or edit it.
    Inherited,
    /// The merge was published (P4), so there is nothing to undo.
    ///
    /// It was published from the draft, its base record standing on the
    /// version the shot minted, or by a merge's shot naming the draft, which
    /// keeps its base (skep #944); no marker stands, so the way back is to
    /// publish the older text again, never a re-recorded base.
    Published {
        /// The version the merge is.
        ///
        /// It is the member the draft's latest `publish` row names first.
        version: Address,
    },
    /// The merge was already taken back.
    ///
    /// The draft's latest marker-ending row is a `set_arrangement` naming a
    /// base and no merge — an undo's or a withdrawal's; or, on a draft with
    /// no base record, every landing its rows hold was taken back: each by a
    /// later `set_arrangement` naming no merge that left the draft as it
    /// stood before that landing, mapped as the undo's write is, taken back
    /// for good whatever was written since (P4; skep #914).
    TakenBack,
    /// A withdrawal's undo found a merge in the draft since (skep #870).
    ///
    /// It found the draft carrying a merge again, or one put back or landed
    /// in it since the withdrawal.
    /// The draft carries a marker — the one the withdrawal cleared, put
    /// back already by this undo, or a merge landed since; or its rows past
    /// the withdrawal hold the cleared marker put back since, taken out
    /// again after; or its base moved with no publication since the
    /// withdrawal, a merge having landed and been taken out again. The undo
    /// takes back the newest step alone, so the merge standing, or the draft
    /// as it stands, is the one to undo or edit.
    Remarked,
}

impl From<Halt> for Refusal {
    fn from(h: Halt) -> Refusal {
        Refusal::Halt(h)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::BaseUnknown(side) => write!(f, "the base of the side {} cannot be read: a side is a version of the document, a draft of the document owner's account the board records a base for (one `stage` minted), or another account's fork of one of the document's versions", side.address()),
            Refusal::ForkOfOwner { fork } => write!(f, "{fork} is of the document owner's own account, not another account's fork: name the owner's draft as the draft side; nothing was merged"),
            Refusal::BareSource { side, source, hop } => {
                write!(f, "the {} {} ", side.noun(), side.address())?;
                match hop {
                    Some(hop) if hop != side.address() => write!(f, "descends from {hop}, begun from {source} itself before its first version")?,
                    Some(_) | None => write!(f, "was begun from {source} itself, before its first version")?,
                }
                write!(f, ": its base is {source}'s arrangement from before that version, and either no version of {source} stands yet, so there is nothing to merge onto (publishing it lands version 1), or this board serves no count of that arrangement (doc_metadata's own_count), so it cannot be read; nothing was merged")
            }
            Refusal::HopUnrecorded { side, hop } => write!(f, "the board records no base for {hop}, on the line of the {} {} (its doc_metadata serves neither shot_base nor source — a member an older build minted): a base is never taken from an address, so this merge is not composed; nothing was merged", side.noun(), side.address()),
            Refusal::ForkBaseNamed { fork, base } => write!(f, "the base {base} was named for the fork {fork}: a fork's base is derived from where the board records it standing (doc_metadata's base, else its source), never the caller's to name — leave base unset"),
            Refusal::DraftBaseDisagrees { side, named, served } => write!(f, "the base {named} was named for the draft {}, whose recorded base (doc_metadata's base) derives the base {served}: a draft's base is the board's to serve — leave base unset, or name the base the board derives", side.address()),
            Refusal::NamedBaseDisagrees { named, served } => write!(f, "the base {named} was named, and the bases the board records for the sides derive the base {served}: a merge's base is the board's to serve — leave base unset, or name the base the board derives"),
            Refusal::TwoDrafts => f.write_str("two drafts off one head are no merge shape: shoot one first"),
            Refusal::Unreadable(doc) => write!(f, "{doc} is not readable to this reader (withheld)"),
            Refusal::LineTextWithheld { doc, after, before } => {
                write!(f, "{doc} is not readable to this reader (withheld), and a window onto it stands in the text the merge reads, whatever its switches, to tell whether two sides' changes meet at a line's edge — the first ")?;
                match after {
                    Some(after) => write!(f, "after {after}")?,
                    None => f.write_str("at the document's start")?,
                }
                f.write_str(", the second ")?;
                match before {
                    Some(before) => write!(f, "before {before}")?,
                    None => f.write_str("at its end")?,
                }
                write!(f, ": the merge composes once {doc} is shared with this reader or its words are published")
            }
            Refusal::NoSuchDocument(doc) => write!(f, "{doc} is not registered at this board"),
            Refusal::HistoryBusy => f.write_str("the board was busy reading history (history_busy) past the bounded retries"),
            Refusal::HistoryReclaimed { at, floor } => {
                write!(f, "the board no longer answers position {at} (history_reclaimed")?;
                if let Some(floor) = floor {
                    write!(f, "; the oldest it answers is {floor}")?;
                }
                f.write_str("): a read at a position is made there or not at all, and nothing was read at another — name a position the board still answers, or read at the head")
            }
            Refusal::SideMoved { side, at, before, after } => {
                match (*before, *after) {
                    (before, after) if before != after => {
                        write!(f, "{side} changed while this merge was reading it")?;
                        if let Some(after) = after {
                            write!(f, " (its text changed at position {after})")?;
                        }
                    }
                    (_, Some(after)) if after > *at => write!(f, "{side} changed at position {after}, after this merge was composed at position {at}")?,
                    _ => write!(f, "the base the board records for {side} moved while this merge was reading it, its text unchanged")?,
                }
                f.write_str(" — nothing was merged; compose the merge again, which reads it as it stands")
            }
            Refusal::BeyondHead { at, head, recorded } => {
                match recorded {
                    Some(doc) => write!(f, "the merge record names position {at} for {doc}, past the board's head")?,
                    None => write!(f, "position {at} is past the board's head")?,
                }
                if let Some(head) = head {
                    write!(f, " at position {head}")?;
                }
                match recorded {
                    Some(_) => f.write_str(" (beyond_head): the record was not written against this board's history as it stands, so it cannot be checked here, and nothing was read at another position"),
                    None => f.write_str(" (beyond_head), and nothing was read there: read at a position the board has answered, or at the head"),
                }
            }
            Refusal::NotAPosition { at, nearest, recorded } => {
                match recorded {
                    Some(doc) => write!(f, "the merge record names position {at} for {doc}, which falls inside one commit and is no position the board answers (not_a_position")?,
                    None => write!(f, "position {at} falls inside one commit and is no position the board answers (not_a_position")?,
                }
                if let Some(nearest) = nearest {
                    write!(f, "; the greatest position at or below it is {nearest}")?;
                }
                match recorded {
                    Some(_) => f.write_str("): the record was not written against this board's history, so it cannot be checked here, and nothing was read at another position"),
                    None => f.write_str("), and nothing was read there: read at a position the board has answered, or at the head"),
                }
            }
            Refusal::ForkBaseMoved { fork, source, head } => write!(f, "{fork} was forked from {source}, and this merge was composed on {head} — fork {head} afresh and land the merge there; nothing was merged"),
            Refusal::BaseNotInChain { into, head } => write!(f, "{into} is a draft of another document: its recorded base is no version of the document {head} heads — land the merge in a draft staged from that document; nothing was merged"),
            Refusal::WindowWithheld { origin, positions } => {
                write!(f, "{origin} is not shared with you (withheld), and ")?;
                match positions.as_slice() {
                    [] => f.write_str("an ispan this write sends windows it"),
                    [(at, 1)] => write!(f, "the word at position {at} of the state this write sends windows it"),
                    stretches => {
                        f.write_str("the words at positions ")?;
                        for (k, &(first, width)) in stretches.iter().enumerate() {
                            f.write_str(match k {
                                0 => "",
                                k if k + 1 == stretches.len() => " and ",
                                _ => ", ",
                            })?;
                            match first.saturating_add(width.saturating_sub(1)) {
                                last if last > first => write!(f, "{first}–{last}")?,
                                _ => write!(f, "{first}")?,
                            }
                        }
                        f.write_str(" of the state this write sends window it")
                    }
                }
            }
            Refusal::OverCap { ispans, cap } => write!(f, "the list is in more pieces than one write can carry — {ispans}, where {cap} is the most; nothing was sent"),
            Refusal::BodyOverBudget { bytes, budget } => write!(f, "the merged list is more than one publication can carry — its signed body would hold at least {bytes} bytes, where {budget} is the most; nothing was published"),
            Refusal::LeakGate(stopped) => write!(f, "{stopped}"),
            Refusal::NeedsSignedSession => f.write_str("a signed session is needed to land a merge on a claimed board (signed_session_required)"),
            Refusal::UnownedDraft { draft } => write!(f, "the draft {draft} is another account's (not_owner): a publication keeps its records in the draft it was staged in, so the shot is refused; nothing was published"),
            Refusal::NotOwner { draft } => write!(f, "{draft} is another account's draft (not_owner): a merge is taken out of a draft by its owner alone; nothing was changed"),
            Refusal::Published { doc } => write!(f, "{doc} is published (published_target): a merge is taken out of a draft alone, and a published document carries none — nothing to undo or take out"),
            Refusal::PublishedJournal { journal } => write!(f, "{journal} is published, and a merge record is kept only in a private document — nothing was written"),
            Refusal::NothingToUndo { draft, why } => match why {
                NoUndo::Inherited => write!(f, "nothing to undo: {draft} inherited the merge when it was staged; discard it or edit it"),
                NoUndo::Published { version } => write!(f, "nothing to undo: {draft} was published as version {version} since, and a version stands — the way back is to publish the older text again"),
                NoUndo::TakenBack => write!(f, "nothing to undo: the merge in {draft} was already taken back"),
                NoUndo::Remarked => write!(f, "nothing to undo: {draft} carries a merge again, or a merge was put back or landed in it since the merge was taken out — the newest step alone is taken back: undo the merge the draft carries, or edit the draft as it stands"),
            },
            Refusal::NoMerge { draft } => write!(f, "{draft} carries no merge: nothing to undo, nothing to take out"),
            Refusal::NoWithdrawal { draft, at } => write!(f, "position {at} names no withdrawal of a merge from {draft}: nothing to undo, and nothing was sent"),
            Refusal::NotPast { draft, at, current } => write!(f, "position {at} is not before the state {draft} stands at (position {current}): a restore names a position before the draft's current one, and nothing was read or sent"),
            Refusal::SupersedeRefused { index, cause } => match cause {
                SupersedeCause::HeadMoved { head: Some(head) } => write!(f, "the head moved under the merge: the trunk's head is now {head}, so the shot would have landed as a daughter, and a shot claiming a daughter superseded is refused whole (supersede_refused, head_moved) — nothing was published; compose the merge again on {head}"),
                SupersedeCause::HeadMoved { head: None } => f.write_str("the head moved under the merge, so the shot would have landed as a daughter, and a shot claiming a daughter superseded is refused whole (supersede_refused, head_moved) — nothing was published; compose the merge again on the trunk's head"),
                SupersedeCause::NotMember => write!(f, "the board refused the supersession claim at entry {index} (supersede_refused, not_member): the side is no registered version member of the document's own chain — nothing was published"),
                SupersedeCause::Base => write!(f, "the board refused the supersession claim at entry {index} (supersede_refused, base): the side is the member the shot appends to — nothing was published"),
                SupersedeCause::Duplicate => write!(f, "the board refused the supersession claim at entry {index} (supersede_refused, duplicate): the side is named twice — nothing was published"),
            },
            Refusal::HeadMoved { doc, head } => write!(f, "another version of {doc} was published first, {head}, and a merge is published right behind the version that it was composed on, or not at all (head_moved) — nothing was published; compose the merge again on {head}"),
            Refusal::Restated => f.write_str("what would be published is not what the yes was given to — nothing was published"),
            Refusal::WouldBeRefused { code, why } => write!(f, "{why} ({code}) — nothing was published"),
            Refusal::AlreadyPublished { draft, member } => write!(f, "the words of {draft} were published as {member} while this merge was being sent (already_published) — nothing was published; run the merge again, which sends words already published by reference"),
            Refusal::UnsettledGaps { own, brought } => {
                let numbers: Vec<String> = own.iter().map(|gap| gap.0.to_string()).collect();
                let own = if numbers.is_empty() { String::new() } else { format!(" at gap {}", numbers.join(", ")) };
                let brought: Vec<String> = brought.iter().map(|came| format!(" in the merge landed in {}, which a side of this one holds", came.into)).collect();
                write!(f, "nobody has chosen{own}{} — nothing was published", brought.join(" and"))
            }
            Refusal::GapsUnknown(unsure) => write!(f, "it cannot be told whether a side of this merge holds a merge with a place that nobody has chosen at: {unsure} — nothing was published"),
            Refusal::HeadHolds { head } => write!(f, "{head} already holds this merge, and the merge supersedes no daughter left: publishing it would mint a version identical to {head} — nothing was published; a merge already published whose record is not written is resumed on the head it was composed on"),
            Refusal::LandingBegun { draft, position } => write!(f, "this merge already landed in {draft} at position {position}, and its record is not written — nothing was staged or written, so the merge does not land twice; to go on, compose the merge again and land it naming {draft} (the command's --into {draft}), which runs every check again, sets the merged list as {draft}'s whole text again, replacing any edit made in {draft} since, and writes its record, or resume naming {draft}, which writes the record alone, keeping any edit made in {draft} since — save where the board has reclaimed position {position} and {draft} as it stands no longer holds the merged list, where the landing cannot be judged and resume writes nothing; to give it up, undo it naming {draft} (the command's --undo {draft}), which refuses history_reclaimed where the board has reclaimed the state before the landing, or discard {draft}"),
            Refusal::WindowPartsOwed { parts, misfits, .. } => {
                write!(f, "nothing was published: {} window part{} of this merge need{} an answer", parts.len(), if parts.len() == 1 { "" } else { "s" }, if parts.len() == 1 { "s" } else { "" })?;
                if !misfits.is_empty() {
                    write!(f, ", and {} answer{} fit{} nothing", misfits.len(), if misfits.len() == 1 { "" } else { "s" }, if misfits.len() == 1 { "s" } else { "" })?;
                }
                Ok(())
            }
            Refusal::SessionEnded(h) | Refusal::Halt(h) | Refusal::OfAProject(h) => h.fmt(f),
            Refusal::OfAChange(kept) => f.write_str(&kept.said_of_a_merge()),
            Refusal::IntoAChange(kept) => f.write_str(&kept.said_of_a_merge_into_it()),
        }
    }
}

impl std::error::Error for Refusal {}

/// Returns the stretches a write's refused ispans fill in the list it sent.
///
/// `ispans` are the list's ispans in V order, each given as whether the board
/// refused it and its width. A stretch is the refused ispans that stand next
/// to each other, one ending where the next begins, given as its first
/// position, from 1, and its width: the positions
/// [`Refusal::WindowWithheld`] names. An ispan not refused is never in one and
/// parts the stretches either side of it. Every sum saturates.
pub(in crate::merge) fn stretches(ispans: impl IntoIterator<Item = (bool, u64)>) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    // The position the next ispan opens at.
    let mut at = 1u64;
    for (refused, width) in ispans {
        if refused && width > 0 {
            match out.last_mut() {
                Some((first, joined)) if first.saturating_add(*joined) == at => {
                    *joined = joined.saturating_add(width)
                }
                _ => out.push((at, width)),
            }
        }
        at = at.saturating_add(width);
    }
    out
}
