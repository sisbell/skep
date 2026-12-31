//! The publication composition — a draft's one `publish` request, composed
//! (the link-sets design `_designs/LINK-SETS/2026-10-17-link-sets-design.md`
//! §5.1–§5.8; the client lane's brief 1).
//!
//! The daemon takes ONE `publish` request that carries the links a person
//! accepts, the marks they took off, the sets their page is read with, the
//! kept places that re-window the draft and a first edition's mint and
//! claim, and writes it all in one commit (wire.md §The publish shot and
//! head-float). This module composes that request from a draft and a
//! selection, as ONE composition family in P28's layer, beside `merge` and
//! behind `acting`: every step is a function the caller sequences, every
//! input is typed, every output is DATA with a code or a kind — the words a
//! person reads are the copy's and the UI lane's, never this module's — and
//! the composition holds its frames, its reads, its armed refusals and its
//! order in one place. Ahead of the steps, [`base`](mod@base) — THE DRAFT'S
//! BASE (B3-S10): the base the board records for the draft at its `stage`
//! and moves to the member each publication of it makes, read off the board
//! by [`draft_base`] for the caller's [`Inputs::base`] and never taken from
//! the caller's own index, or why the board records none; its STANDING
//! against the document's newest version, typed by [`standing`] off the
//! base's place in the chain and a read of the trunk past it, the newest
//! member named where the base is behind it; and the drafts of the family
//! the publication leaves behind, [`left_behind`]. The order:
//!
//! 1. [`enumerate`](mod@enumerate) — THE ENUMERATION (§5.1): one `image` of the draft
//!    inverted over the held selection, one of each draft `also` names for
//!    its own kept places; the atoms of the selection's ispans of a named
//!    draft read, each position whose atom is a MERGE RECORD left out of
//!    what the publication carries — no publication publishes a merge
//!    record (the merge record's decision 7), every later step composing
//!    from the selection so cut — and a selection of merge records alone
//!    refused; THE WINDOWS (§5.7; B3-S11 P2 (i)), each ispan onto an
//!    unpublished draft of the person's own cut into PARTS by the records
//!    that name its words as published, each part admitting its own
//!    answers; THE TWINS (§5.1, the stray words), each named draft's
//!    records whose `from` the selection holds, read as the twin pre-check
//!    reads them, the published words they name joining the words any
//!    answer can publish; the links on the selection's V-spans by
//!    `find_links_v` — one region array where a board answers it, and past
//!    the ispans one region read resolves or the spans one frame carries, the
//!    parts the draft's image cuts the region into, one read each, joined
//!    ([`region_parts`]) — each address kept where its home's account is
//!    the person's exactly, each kept link read once and kept where its
//!    STORED endset touches the words any answer can publish through a
//!    content span; THE COUNTERPART'S IDENTITY, the links on every named
//!    part's published words and on the stray words by two batched
//!    four-set reads; the read-through of the counterpart records whose
//!    `to` lies in those words and the links on their `from` spans by two
//!    batched four-set reads; the filter's `in_claims` and `out_claims` per
//!    candidate, each successor's ends kept; the candidates grouped by
//!    HOME. Then THE COMPOSITION, re-made at every answer from those reads
//!    alone (`Enumeration::composed`): the selection as the answers publish
//!    it — a stray stretch by reference onto the published words its twin
//!    names, as the twin pre-check sends it; a part by its counterpart, by
//!    its own words behind a placeholder, or not at all — every candidate
//!    judged over it, dropped where an active claim of the person's names a
//!    public successor homed in a published document of theirs covering
//!    the published spans version ⟨k⟩ did not hold — the candidate's ends
//!    read through the records, as the request spells them, and VERSION
//!    ⟨k⟩, the member the request's `base` names, imaged once (key (iii);
//!    E4 2.1) — or any other successor that is itself a candidate, each
//!    candidate decided UNCHANGED since version ⟨k⟩ or not (the fold, E4
//!    1.1), and a formatting mark judged on the words a reader receives,
//!    never onto a placeholder.
//!    [`parts`](mod@parts) holds the rules of a window's parts once, over
//!    placed ispans and their records with no draft in them, which the
//!    enumeration calls with the draft's placements and the merge library's
//!    shot with the merged list's (the merge record's §1.5).
//! 2. [`panel`](mod@panel) — THE PANEL's DATA (§5.2): the rows by home in the design's
//!    order with each set's state and label, the links folded by type with
//!    their far documents, the line counts, each row's FOLD — its links
//!    unchanged since version ⟨k⟩ and not, counted (E4 1.8) and folded by
//!    type (E4 1.3) — and whether P3 stands (E4 1.4), the formatting line
//!    by its test,
//!    the held removals as its job list with the re-makes split out, the
//!    public row's read-with state, and THE STATEMENT's count per `also`
//!    draft, the passages first written in it (B3-S11 P2 (i)); the merge
//!    records left out, per named draft; `E`'s own links on the words the
//!    shot re-inserts, §5.2's line for them and an input of whether P3
//!    stands; and THE COUNT's four numbers from the rows as switched
//!    (PUB-3.8). Its reads are made once, at the open, over every candidate
//!    of every identity, and the panel is re-decided at each answer from
//!    them alone (`Panel::composed`).
//! 3. [`price`](mod@price) — THE PRICE (§5.6): the lists and the body, the
//!    two caps a frame must be inside to parse, judged here; and the
//!    distinct draft positions, the units the board counts them as, the
//!    in-lock reads and the staged bytes, each held to the budget THE BOARD
//!    answers for it in one read (`publish_cost`) — summed nowhere here, no
//!    table copied, and no budget of the board's kept.
//! 4. [`request`](mod@request) — THE RE-READ (§5.6, §5.7) and THE REQUEST (§5.7): the
//!    enumeration read again over the same held selection and composed
//!    under the answers carried onto its windows, every test over what the
//!    draft still arranges of it, and the two answers diffed — a window part
//!    named, un-named or re-named since and an ispan standing whole at a second
//!    place since among the differences — the held ispans placed by the one
//!    image, a difference answered as a
//!    re-statement for the caller to confirm again; then the request built
//!    from the confirmed rows, composed from the answers at each part —
//!    every member, the kept places, the member-position end spelled
//!    canonically from the client's own ispans, the signed body through the
//!    one body builder, a fresh `id`.
//!    [`since`](mod@since) is the same look for a caller that keeps what the
//!    publisher was TOLD: the draft's image held against the one it was told
//!    by, position by position, so the words the draft gained are named, a
//!    whole draft is taken again as it stands by the one read, and each answer
//!    goes with its words.
//! 5. [`send`](mod@send) — THE SEND AND THE FACES (§5.7): the frame under the token,
//!    never unsigned on a claimed board, the one re-ask under the same `id`,
//!    the refusal family as typed arms with their sites — an entry the
//!    board refuses by its lineage the arm the caller leaves it out by, a
//!    document whose list the write would overfill named by its own — the
//!    one re-sign at a skipped deposit.
//! 6. [`landed`](mod@landed) — THE LANDED TEST (§5.5, §5.7): the twin pre-check before
//!    the act, and after a lost answer or `already_published` the one test
//!    that says whether THIS request's effect committed and in which member
//!    — by the draft's records, by the walk from the base, or by the edition
//!    claim — the position-fenced read per home and the retract-mark
//!    liveness read inside it.
//!
//! The caller — the shell for the page (brief 2), the merge landing for its
//! bare shot, a test — holds the selection as ispans in V-order (P51), its
//! published documents, the rows' switches, the answers at each part of a
//! window onto its own unpublished origin and the originals a lineage
//! refusal left out; nothing here asks a person anything. Every read goes
//! through one door, `Door`, under the caller's token, which counts its
//! frames per step and keeps each link's value for the one call it lives —
//! a link's slots and its age never change — so the report can say what
//! each step costs. A link's state can: whether it is retracted already is
//! asked of the board's own word on it, `read_link`'s `retracted_at`, and
//! never of a search for links of the retraction type; and the send, the
//! one step that writes between its reads, asks it again each time it
//! decides by it (`Door::retracted`), never of a value the door kept.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::thread;
use std::time::Duration;

use serde_json::Value;
use skep_address::{Address, Nat, Span, Tumbler};

use crate::address::{account_of, document_of, parse_address};
use crate::board::frames::{Slot, T_PATH, T_PIECE, T_SNAPSHOT, T_TITLE, T_TREE_DESIGNATION};
use crate::board::answers::{self, ImageIspan, LinkValue, ListAnswer, ListFault, Metadata};
use crate::board::{frames, Answer, AtAnswer, Board, Rejection, Token};
use crate::dial::DialError;
use crate::halt::Halt;
use crate::leak_gate::{self, OwnSecrets, Stopped, Unanswered};
use crate::sign::Signer;
use crate::unsealed::{said_not_known, Goes, KeptIn};

pub(crate) mod around;
pub mod base;
pub mod enumerate;
pub mod gone_out;
pub mod landed;
pub mod panel;
pub mod parts;
pub mod price;
pub mod request;
pub mod send;
pub mod since;

#[cfg(test)]
mod tests;

pub use base::{draft_base, left_behind, standing, Standing, Unrecorded};
pub use enumerate::{enumerate, enumerate_again, glance, is_formatting, is_formatting_type, is_merge_record, region_links, region_parts, windows, AlsoImage, BaseImage, Candidate, Enumeration, Placement, Record, RegionBound, Successor, Via, MAX_WIRE_LIST, MAX_WIRE_ISPANS, MERGE_RECORD_TYPE};
pub use gone_out::{followed_through, gone_out, lacked_by, outings, GoneOut, How, Named, Outing, Outings, Step, Unsure, Ways};
pub use landed::{landed, twin_precheck, Base, Missing, Recomposed, Verdict};
pub use parts::{answers_onto, compose_part, parts_of, renamed, Answer as OriginAnswer, OwedAnswer, Part, PartComposition, PartKey, Window};
pub use panel::{count, inherited, panel, Count, Destination, FoldCounts, Formatting, Inherited, LineCounts, MergeRecords, Original, Panel, PartCounts, Removal, Row, RowKind, Switches, TypeFold};
pub use price::{Budgets, Price, Shape, Term};
pub use request::{build, build_unpriced, originals_of, price, reread, AlsoPlaces, Built, Confirmed, End, Entry, EntryHome, Inert, OriginalEntry, Piece, Reread, Request, Restatement, Stretch, Unspellable, WHOLE_FORM_EVERY};
pub use send::{send, Ack, AckVia, LineageCause, OwnFault, RaceKey, Refusal, Sent, SupersedeCause};
pub use since::{chosen_spans, enumerate_whole, look_again, member_of, not_chosen, Asked, Beyond, DraftStretch, Look};

/// One ispan of permanent content I-addresses — the selection's unit, and a
/// request's.
///
/// `width` positions of the document `origin`'s content I-space from the
/// ordinal `i_start`: the address `origin·0·1·i_start` and the `width − 1`
/// after it. The origin is the document whose chain minted the positions —
/// the draft for its own words, the edition's trunk for kept words, another
/// document for a window. It is the shape the merge's core holds too; the
/// merge stands behind its own feature, so this module spells its own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ispan {
    /// The document whose chain minted the positions.
    pub origin: Address,
    /// The first position's ordinal in the origin's content subspace.
    pub i_start: u64,
    /// How many positions the ispan holds; at least one.
    pub width: u64,
}

impl Ispan {
    /// Returns an ispan over `width` positions of `origin` from `i_start`.
    pub fn new(origin: Address, i_start: u64, width: u64) -> Ispan {
        Ispan { origin, i_start, width }
    }

    /// Returns the ordinal one past the ispan's last position.
    pub fn reach(&self) -> u64 {
        self.i_start.saturating_add(self.width)
    }

    /// Returns the content chain the ispan lies on — `origin.0.1`, the spelling
    /// an I-address opens with.
    pub fn chain(&self) -> String {
        format!("{}.0.1", self.origin)
    }

    /// Returns the ispan's first I-address in its dotted spelling.
    pub fn i_start_text(&self) -> String {
        format!("{}.{}", self.chain(), self.i_start)
    }

    /// Returns the ispan as the piece of itself over `[from, to)` of its
    /// ordinals, `None` where the two do not cut it.
    pub fn piece(&self, from: u64, to: u64) -> Option<Ispan> {
        (from >= self.i_start && to <= self.reach() && from < to).then(|| Ispan::new(self.origin.clone(), from, to - from))
    }

    /// Returns the overlap of the ispan with `[first, reach)` on `chain`, as
    /// ordinals, where the chain is this ispan's.
    pub fn overlap(&self, chain: &str, first: u64, reach: u64) -> Option<(u64, u64)> {
        if self.chain() != chain {
            return None;
        }
        let (lo, hi) = (self.i_start.max(first), self.reach().min(reach));
        (lo < hi).then_some((lo, hi))
    }
}

/// A stored span read as an I-span: its content chain, its first ordinal and
/// its width — the shape every stored-endset test and every mapping through
/// a record works in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoredIspan {
    /// The content chain, `document.0.1`.
    pub chain: String,
    /// The first ordinal.
    pub first: u64,
    /// The positions.
    pub width: u64,
}

impl StoredIspan {
    /// Reads a stored span as an I-span: a span whose start is a content
    /// element address and whose width is one count at that depth. `None`
    /// for a unit span at a document, an account or a link, and for a span
    /// of another shape.
    pub fn of(span: &answers::LinkSpan) -> Option<StoredIspan> {
        let width = span.count()?;
        let (chain, first) = span.start.rsplit_once('.')?;
        let first: u64 = first.parse().ok()?;
        let parsed = parse_address(&span.start)?;
        if parsed.subspace() != Some(&skep_address::content_subspace()) || parsed.element_field().is_none() {
            return None;
        }
        Some(StoredIspan { chain: chain.to_string(), first, width })
    }

    /// Returns the ordinal one past the last.
    pub fn reach(&self) -> u64 {
        self.first.saturating_add(self.width)
    }

    /// Returns the document the chain lies in.
    pub fn document(&self) -> Option<String> {
        document_of(&format!("{}.{}", self.chain, self.first))
    }

    /// Returns the span as the ispan it names.
    pub fn ispan(&self) -> Option<Ispan> {
        Some(Ispan::new(parse_address(&self.document()?)?, self.first, self.width))
    }

    /// Returns the overlap with `[first, reach)` on `chain`.
    pub fn overlap(&self, chain: &str, first: u64, reach: u64) -> Option<(u64, u64)> {
        if self.chain != chain {
            return None;
        }
        let (lo, hi) = (self.first.max(first), self.reach().min(reach));
        (lo < hi).then_some((lo, hi))
    }

    /// Returns whether any of `ispans` holds a position of the span.
    ///
    /// A step an ispan, to the first that holds one. A caller asking it of
    /// many spans over one ispan set prepares the set once (`MemberImage`)
    /// and asks that, a search a span.
    pub fn touches(&self, ispans: &[Ispan]) -> bool {
        ispans.iter().any(|r| r.overlap(&self.chain, self.first, self.reach()).is_some())
    }

    /// Returns whether every position of the span lies in `ispans`.
    ///
    /// One pass over every ispan, each ispan of the span's chain cut out of it:
    /// two steps an ispan a call. A caller asking it of many spans over one
    /// ispan set prepares the set once (`MemberImage`) and asks that, a
    /// search a span.
    pub fn within(&self, ispans: &[Ispan]) -> bool {
        let held: Vec<StoredIspan> = ispans.iter().map(|r| StoredIspan { chain: r.chain(), first: r.i_start, width: r.width }).collect();
        self.less(&held).is_empty()
    }

    /// Returns the span less every position `cut` holds on its chain: the
    /// stretches left, in order.
    pub(crate) fn less(&self, cut: &[StoredIspan]) -> Vec<StoredIspan> {
        let mut pieces = vec![(self.first, self.reach())];
        for c in cut.iter().filter(|c| c.chain == self.chain) {
            let (lo_c, hi_c) = (c.first, c.reach());
            pieces = pieces
                .into_iter()
                .flat_map(|(lo, hi)| {
                    if hi_c <= lo || lo_c >= hi {
                        return vec![(lo, hi)];
                    }
                    let mut kept = Vec::new();
                    if lo < lo_c {
                        kept.push((lo, lo_c));
                    }
                    if hi_c < hi {
                        kept.push((hi_c, hi));
                    }
                    kept
                })
                .collect();
        }
        pieces.into_iter().map(|(lo, hi)| StoredIspan { chain: self.chain.clone(), first: lo, width: hi - lo }).collect()
    }

    /// Returns the span's spelling as a `spans`-form element.
    pub fn wire(&self) -> Value {
        frames::i_span(&format!("{}.{}", self.chain, self.first), self.width)
    }
}

/// Returns the span the board stores for `words`, or `None` where they start
/// at no content position or hold none.
pub(crate) fn stored(words: &StoredIspan) -> Option<Span> {
    let start = parse_address(&format!("{}.{}", words.chain, words.first))?;
    if words.width == 0 || start.element_field()?.len() != 2 || start.subspace() != Some(&skep_address::content_subspace()) {
        return None;
    }
    let depth = start.tumbler().len();
    let width: Vec<Nat> = std::iter::repeat_n(Nat::from(0u32), depth - 1).chain([Nat::from(words.width)]).collect();
    Span::new(start.tumbler().clone(), Tumbler::new(width).ok()?).ok()
}

/// Returns the document a link address is homed in: the text before its
/// `.0.2.` — a member's address for a link homed in a version member.
pub fn home_of_link(link: &str) -> Option<&str> {
    link.rfind(".0.2.").map(|idx| &link[..idx])
}

/// Returns the trunk document an address lies in — a member's document, a
/// link's or an element's document.
pub fn trunk_of(addr: &str) -> Option<String> {
    document_of(addr)
}

/// The person publishing: the board, the signed session they act as and
/// the hand that signs.
///
/// The facts are taken as facts, never as the ceremony's own session type:
/// the embedder opens the session through the handshake and lends its
/// token, its account and its signer here, as the merge's `Merger` does.
#[derive(Clone, Copy)]
pub struct Publisher<'a> {
    /// The board.
    pub board: &'a Board,
    /// The signed session's token — what every read and the write present.
    pub token: &'a Token,
    /// The account the session acts as, `principal_prefix(principal)`.
    pub account: &'a str,
    /// The signer the session was opened with — the request's hand.
    pub signer: &'a dyn Signer,
    /// The secrets this client itself holds, which no publication carries.
    pub own: &'a OwnSecrets,
}

impl<'a> Publisher<'a> {
    /// Returns the person who acts as `account` at `board`, in the session
    /// `token` names and by the hand of `signer`.
    pub fn new(board: &'a Board, token: &'a Token, account: &'a str, signer: &'a dyn Signer, own: &'a OwnSecrets) -> Publisher<'a> {
        Publisher { board, token, account, signer, own }
    }
}

/// What the caller holds for one publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inputs {
    /// `E`, the published document — the document form; `None` at the mint
    /// form, where [`Inputs::mint`] names the parent account.
    pub doc: Option<Address>,
    /// The parent account the edition is minted under — THE MINT FORM, a
    /// first publication of a free-standing draft (§5.7 (iv)).
    pub mint: Option<Address>,
    /// Whether the request carries the edition claim, at either form: with
    /// `mint`, or at the document form where `doc` is an edition holding no
    /// member yet (the owner's ruling (i); skep #692). The board, never this
    /// library, judges the edition's members — `claim_refused` where one
    /// stands (`send`'s arm).
    pub claim: bool,
    /// The base and `base_extent` — `None` the birth shape: the draft's own
    /// base as [`draft_base`] reads it off the board (`base::Base::Recorded`),
    /// the version its `stage` recorded (the bare document while the chain
    /// is empty) or the member its newest publication made, with the extent
    /// the board records, so the shot lands after it, or as its daughter
    /// where the trunk has moved past it (PUB-2.44; B3-S10) — for the bare
    /// document, as the first member's daughter once a member stands.
    pub base: Option<(Address, u64)>,
    /// `D`, the RENDERING draft — the draft whose arrangement the selection
    /// renders, the home of the kept places and of the records for its own
    /// identity.
    pub draft: Address,
    /// The OTHER private drafts of the person's own whose identity this shot
    /// re-mints as the document's own beside the rendering draft's — the
    /// family the client index names (the Nelson way, B3-S10; Q1 (a): the
    /// staging draft and the alternatives made from it, never the notes
    /// document or capture's container), in the request's order, each
    /// keeping its own correspondence records. The board judges each by
    /// registration and ω alone; the library treats an ispan of any of them as
    /// the document's own words — re-minted, not windowed — sends the
    /// rendering draft's kept place beside it, and images each of them for
    /// its OWN kept places, sent in its `also_places` entry, so the one
    /// commit re-windows every named draft at its own places (skep #739).
    /// Empty is the one-draft publication.
    pub also: Vec<Address>,
    /// THE SELECTION, held as ispans in V-order (P51): the ispans the client
    /// composes the shot from.
    pub selection: Vec<Ispan>,
    /// The person's notes documents, in the order their rows stand.
    pub notes: Vec<Address>,
    /// The person's drafts the caller lists, in its order.
    ///
    /// No step of the composition reads it: the read-through finds the
    /// person's records by their `to`, in any home of theirs, and the
    /// windows step reads the records of every window it keeps, each onto a
    /// draft the person owns.
    pub readable_drafts: Vec<Address>,
    /// The person's own published documents, the client's own list: key
    /// (i)'s home test and the public rows' destinations.
    pub published: Vec<Address>,
    /// THE DAUGHTERS the member takes in (wire.md §The publish shot and
    /// head-float, the deposits; the merge bridge lane): version members of
    /// `doc`'s own chain — a merged version's sides — in the request's
    /// order, empty where the publication takes none in. Each is deposited
    /// as one supersession claim homed in the trunk, `old` the daughter and
    /// `new` the member the commit mints, signed in the body as the edition
    /// claim is, so `in_claims` at the daughter answers the member. One an
    /// ACTIVE claim of the person's own already names is read off the board
    /// when the request is built and dropped from it, as the board's plan
    /// skips it, never refused ([`Request::supersede`]); the board refuses
    /// the whole publication where the base is not the trunk's head, a
    /// daughter no member of the chain, the base or a repeat
    /// ([`send::Refusal::SupersedeRefused`]). The document form's alone.
    pub supersede: Vec<Address>,
    /// Whether this publication carries a merge landed in the draft.
    ///
    /// At a merge, a window onto another account's unpublished document is
    /// asked as a window onto the person's own is, since a reader of the
    /// new version would meet a placeholder there (the merge record's §1.5;
    /// `parts`). Off, such a window stays a window by address, unasked.
    pub merge_landing: bool,
}

impl Inputs {
    /// Returns THE NAMED DRAFTS: the rendering draft first, then each draft
    /// `also` names, in the request's order — the family whose identity the
    /// shot re-mints, as M5's `Shot::named_drafts` yields them.
    pub fn named_drafts(&self) -> impl Iterator<Item = &Address> + '_ {
        std::iter::once(&self.draft).chain(&self.also)
    }

    /// Returns whether `origin` is a named draft — the rendering draft or
    /// one `also` names — so an ispan of it is the document's own words,
    /// re-minted as fresh identity: no window, no row of P2 (i), its values
    /// signed by value, the rendering draft's kept place beside it, and —
    /// for an `also` draft's ispan — that draft's own place in its
    /// `also_places` entry.
    pub fn is_named_draft(&self, origin: &Address) -> bool {
        self.draft == *origin || self.also.contains(origin)
    }

    /// Returns whether `addr` lies in a published document of the person's,
    /// off the caller's own list and no read.
    pub fn is_published_home(&self, home: &str) -> bool {
        let trunk = trunk_of(home);
        self.published.iter().any(|p| {
            let p = p.to_string();
            p == home || trunk.as_deref() == Some(p.as_str())
        })
    }
}

/// Why a step stopped: the composition's own arms, and every other halt
/// carried as it arrived.
///
/// The arms a caller acts on are named; a read's own halt, a refusal the
/// composition does not arm and every transport fault ride
/// [`Fault::Halt`]. The send's refusal family is [`send::Refusal`], a
/// RESULT of the send and not a fault of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// `withheld` on a document a read needs.
    Unreadable(Address),
    /// `doc_not_registered` on a document a read needs.
    NoSuchDocument(Address),
    /// The death signal under the session: the session ended.
    SessionEnded,
    /// `scan_busy` or `history_busy` past the bounded reissues on a read;
    /// nothing written.
    Busy,
    /// A held ispan the draft no longer arranges whole at one place.
    ///
    /// At the FIRST enumeration — before any re-read can re-state it — or,
    /// `index` 0, at the build over a selection the draft has wholly left,
    /// every ispan absent and re-stated so by the re-read.
    SelectionNotArranged {
        /// The ispan's index in the selection.
        index: usize,
    },
    /// The selection holds nothing but merge records, which no publication
    /// publishes: there is nothing in it to publish, and nothing is sent
    /// (the merge record's decision 7; [`enumerate`](mod@enumerate)).
    OnlyMergeRecords {
        /// The rendering draft.
        draft: Address,
    },
    /// A document the publication draws on is the record of a file tree, which
    /// an import alone publishes, whole and after its own checks: nothing was
    /// sent (TREE-RECORD-1372, TREE-RECORD-1756). `tree_records` says how
    /// one is told.
    TreeRecord {
        /// The document: the rendering draft, one `also` names, or the
        /// published document the draft would become the next version of.
        draft: Address,
        /// The tree whose record it is, where a link of the board's says so.
        tree: Option<Address>,
    },
    /// The document that the publication would add a version to is a file of a
    /// published project of the same account, which no act publishes by itself:
    /// nothing was sent (CHANGE-SETS-1218). `file_of_a_project` says how one is
    /// told.
    FileOfAProject {
        /// The file's document.
        document: Address,
        /// The project's tree.
        project: Address,
        /// The branch that the project follows, where it follows one.
        follows: Option<String>,
    },
    /// What was to go out is, or quotes, a document of a change,
    /// of which nothing goes out by hand: nothing was sent (CHANGE-SETS-1363,
    /// CHANGE-SETS-1006, CHANGE-SETS-1011). `unsealed` says how one is told.
    OfAChange(Box<KeptIn>),
    /// Whether it holds anything of a change is not known, since
    /// the board did not say: nothing was sent (SP-14).
    ChangeNotKnown {
        /// The rendering draft, or the document a merge makes a version of.
        document: Address,
        /// Why.
        why: String,
        /// The failed dial, where the board gave no answer: an act that says so of every
        /// other read of its says it of this one.
        unreachable: Option<Box<DialError>>,
    },
    /// The board answered a document this client cannot read as the frame's
    /// answer; `op` the frame, `body` the answer, clipped, or what of it does
    /// not read.
    Shape {
        /// The frame's op.
        op: String,
        /// The answer, clipped, or what of it does not read.
        body: String,
    },
    /// A request that no answer of the check for secrets is one for: its words
    /// were never judged, or are not the ones that were. Nothing was sent.
    Unanswered(Unanswered),
    /// Every other halt: the board's refusals verbatim, transport faults.
    Halt(Halt),
}

impl From<Unanswered> for Fault {
    fn from(unanswered: Unanswered) -> Fault {
        Fault::Unanswered(unanswered)
    }
}

impl From<Halt> for Fault {
    fn from(h: Halt) -> Fault {
        Fault::Halt(h)
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Unreadable(d) => write!(f, "{d} is not readable to this reader (withheld); nothing was published"),
            Fault::NoSuchDocument(d) => write!(f, "{d} is not registered at this board"),
            Fault::SessionEnded => f.write_str("the session ended (Skepd-Session: closed); nothing further was read or written"),
            Fault::Busy => f.write_str("the board was busy (scan_busy or history_busy) past the bounded reissues; nothing was published"),
            Fault::SelectionNotArranged { index } => write!(f, "the draft no longer arranges the selection's ispan {index} whole at one place"),
            Fault::OnlyMergeRecords { draft } => write!(f, "{draft} holds only merge records, and they stay private — there is nothing in it to publish"),
            Fault::TreeRecord { draft, tree: Some(tree) } => write!(f, "{draft} is the record of the file tree {tree}, which only an import publishes; nothing was published"),
            Fault::TreeRecord { draft, tree: None } => write!(f, "{draft} is the record of an import's file tree, which only an import publishes; nothing was published"),
            Fault::FileOfAProject { document, project, follows } => {
                write!(f, "{document} is a file of your published project {project}, and no file of a project is published by itself: the project's state would not have it, and whoever reads the file alone would. ")?;
                match follows {
                    Some(branch) => write!(f, "The project follows {branch}, so make the change there by a commit, and bring that in by `skep sync {project}`; or end the following first, and make it in skep. Neither act stands in this build yet, and there is nothing to do for either but to wait; nothing was published"),
                    None => f.write_str("It goes out as a change of the project, which is begun, sealed and landed. This build begins one (`skep change new`), edits the project's files in it (`skep edit-text`) and hands it in (`skep seal`), but cannot land one yet, and there is nothing to do for that but to wait; nothing was published"),
                }
            }
            Fault::OfAChange(kept) => kept.fmt(f),
            Fault::ChangeNotKnown { document, why, .. } => f.write_str(&said_not_known(document, why, "nothing was published by this")),
            Fault::Shape { op, body } => write!(f, "`{op}` answered a document this client cannot read: {body}"),
            Fault::Unanswered(unanswered) => write!(f, "{unanswered}; nothing was published"),
            Fault::Halt(h) => h.fmt(f),
        }
    }
}

impl std::error::Error for Fault {}

/// How many times a `scan_busy` or a `history_busy` on a read is reissued,
/// under a short backoff, before the step halts [`Fault::Busy`] — one bound for
/// the two busy doors a read can meet.
///
/// Either says that the board took nothing of the request and can take it in a
/// moment, so to ask again is safe; and there is a bound, since a board that stays
/// busy would else hold a person's act open for as long as it does.
pub const SCAN_BUSY_REISSUES: u32 = 6;

/// Returns whether a refusal's code is one of the two busy doors a read is
/// reissued at: the class scan's `scan_busy`, the history read's
/// `history_busy`.
pub(crate) fn is_busy(code: &str) -> bool {
    code == "scan_busy" || code == "history_busy"
}

/// Returns those of `documents` that are the record of a file tree, each with
/// its tree.
///
/// A tree's record is told by the tree's own title link: typed a title, homed
/// in the tree, `to` the tree, and `from` words of the record — and by the
/// tree's designation, a link that names that home a file tree, homed in the
/// tree or in its owner's documents. A title homed in the document whose words
/// it leads from is any document's own, and tells nothing. A designation or a
/// title since retracted still tells: giving a tree up changes no word of its
/// record.
///
/// It is told by its own first word too, whether or not those links stand: a
/// look's draft begins with the list of what its import took ([`SOURCE_TOOK`]),
/// or with the statement of the act, and that word keeps its address whatever
/// becomes of the draft (TREE-RECORD-1373). So from its first word on a draft
/// is known for a record, before anything on the board ties it to a tree; the
/// tree is then not known, and stands as `None`.
///
/// One search asks for the titles leading from every document at once, one more
/// asks at each tree so named whether it is designated, and one read asks for
/// the first word of each document that no title told of.
///
/// # Errors
///
/// The reads' faults: a search that was not answered never says that a
/// document is no record (SP-14).
pub(crate) fn tree_records(door: &Door<'_>, documents: &BTreeSet<String>) -> Result<BTreeMap<String, Option<String>>, Fault> {
    let mut out = BTreeMap::new();
    let title = frames::unit_span(T_TITLE);
    let titled = title.as_array().cloned().unwrap_or_default();
    let every: Vec<&String> = documents.iter().collect();
    for asked in every.chunks(MAX_WIRE_LIST) {
        let from: Vec<Value> = asked.iter().flat_map(|document| frames::unit_span(document).as_array().cloned().unwrap_or_default()).collect();
        let hits = door.addrs(asked[0], &frames::find_links_four(Slot::Any, Slot::Spans(&from), Slot::Any, Slot::Spans(&titled)))?;
        door.prefetch_links(hits.iter())?;
        for hit in hits {
            let Some(tree) = home_of_link(&hit) else { continue };
            let Some(value) = door.link(&hit)?.filter(|value| value.typed_exactly(T_TITLE) && value.to_exactly(tree)) else { continue };
            let led: BTreeSet<String> = value.from.iter().filter_map(|span| trunk_of(&span.start)).filter(|led| led != tree && documents.contains(led) && !out.contains_key(led)).collect();
            if !led.is_empty() && designated(door, tree)? {
                out.extend(led.into_iter().map(|document| (document, Some(tree.to_string()))));
            }
        }
    }
    let untold: Vec<&String> = documents.iter().filter(|document| !out.contains_key(*document)).collect();
    for asked in untold.chunks(FIRST_WORDS) {
        out.extend(begins_as_a_record(door, asked)?.into_iter().map(|document| (document, None)));
    }
    Ok(out)
}

/// The `type` of the atoms that hold the list of what an import took of a folder,
/// which stands ahead of the record's words in the draft that they are gathered in, a
/// look's and a published project's (TREE-RECORD-1025).
pub(crate) const SOURCE_TOOK: &str = "source_took";

/// How many documents' first words one read asks for: a list's part is up to a
/// mebibyte.
const FIRST_WORDS: usize = 16;

/// Returns those of `documents` whose own first word is an import's: the list
/// of what it took, or a record's statement, which names the act.
///
/// A document that has no word of its own, and one that is not this reader's to
/// read, is no record of this person's to publish.
fn begins_as_a_record(door: &Door<'_>, documents: &[&String]) -> Result<Vec<String>, Fault> {
    let first: Vec<String> = documents.iter().map(|document| format!("{document}.0.1.1")).collect();
    let frame = frames::retrieve_i(&first.iter().map(|at| (at.as_str(), 1)).collect::<Vec<_>>());
    let answer = door.read(&frame)?;
    if let Some(rejection) = Rejection::of(&answer) {
        // One of several that cannot be read hides no other's.
        return match documents {
            [_, _, ..] => documents.iter().map(|document| begins_as_a_record(door, &[document])).collect::<Result<Vec<_>, _>>().map(|found| found.concat()),
            _ if matches!(rejection.key(), "withheld" | "no_value" | "doc_not_registered") => Ok(Vec::new()),
            _ => Err(door.refuse(documents.first().map_or("", |document| document.as_str()), &rejection, &answer)),
        };
    }
    let values = answers::i_delivery_values(&answer).filter(|values| values.len() == documents.len()).ok_or_else(|| shape(&frame, &answer))?;
    let is_an_imports = |value: Vec<u8>| {
        let Ok(value) = serde_json::from_slice::<Value>(&value) else { return false };
        value["type"] == SOURCE_TOOK || value["type"] == "snapshot" && value["act"].is_string()
    };
    Ok(documents.iter().zip(values).filter_map(|(document, value)| value.is_some_and(is_an_imports).then(|| (*document).clone())).collect())
}

/// Returns whether a designation names `home` a file tree, retracted or not.
fn designated(door: &Door<'_>, home: &str) -> Result<bool, Fault> {
    let hits = door.addrs(home, &frames::find_links_ftt(T_TREE_DESIGNATION, home))?;
    door.prefetch_links(hits.iter())?;
    for hit in hits {
        let own = home_of_link(&hit).is_some_and(|by| account_of(by) == account_of(home));
        if own && door.link(&hit)?.is_some_and(|value| value.typed_exactly(T_TREE_DESIGNATION) && value.to_exactly(home)) {
            return Ok(true);
        }
    }
    // One that was taken back is in no search. A tree is designated by the
    // first link that is homed in it, which still says so where it is read by
    // its address.
    let first = format!("{home}.0.2.1");
    Ok(door.link(&first)?.is_some_and(|value| value.typed_exactly(T_TREE_DESIGNATION) && value.to_exactly(home)))
}

/// Refuses a publication one of whose own `documents` is a file tree's record
/// ([`tree_records`]).
///
/// # Errors
///
/// [`Fault::TreeRecord`] naming the first of them, in their order; else
/// [`tree_records`]'.
pub(crate) fn no_tree_record<'d>(door: &Door<'_>, documents: impl IntoIterator<Item = &'d Address>) -> Result<(), Fault> {
    let documents: Vec<String> = documents.into_iter().filter_map(|document| trunk_of(&document.to_string())).collect();
    let records = tree_records(door, &documents.iter().cloned().collect())?;
    first_record(&documents, &records)
}

/// Refuses a version of `document` where that is a file of a published project of
/// its own account ([`file_of_a_project`]): such a file changes with its project,
/// whose states name versions (CHANGE-SETS-1218).
///
/// # Errors
///
/// [`Fault::FileOfAProject`]; else the reads'.
pub(crate) fn no_file_of_a_project(door: &Door<'_>, document: &Address) -> Result<(), Fault> {
    door.step("project_file");
    let Some(trunk) = trunk_of(&document.to_string()) else { return Ok(()) };
    let Some((project, follows)) = file_of_a_project(door, &trunk)? else { return Ok(()) };
    let parsed = |text: &str| parse_address(text).ok_or_else(|| Fault::Shape { op: "find_links_ftt".to_string(), body: format!("{text} is no address") });
    Err(Fault::FileOfAProject { document: parsed(&trunk)?, project: parsed(&project)?, follows })
}

/// Refuses `draft` where it is a document of a change, and `doc` where that is the page on
/// which one was handed in, whatever else would keep the draft from being published there:
/// a caller that finds first that the board records no base for it asks this, so that its
/// maker is told the reason that stands.
///
/// # Errors
///
/// [`Fault::OfAChange`], [`Fault::ChangeNotKnown`], [`Fault::SessionEnded`].
pub fn no_draft_of_a_change(p: &Publisher<'_>, draft: &Address, doc: &Address) -> Result<(), Fault> {
    crate::unsealed::refuse(&Door::new(p.board, p.token), p.account, p.own, Goes { into: draft, onto: Some(doc), drafts: std::slice::from_ref(draft), passages: &[], links: &[] })
}

/// Returns the published project of the same account that `document` is a file of,
/// with the branch that it follows; `None` where it is of none.
///
/// It is told by the path link that leads to the document, homed in a published
/// tree of that account: one that a piece or a snapshot of the tree names, or, while
/// the tree has no state, any one where the tree is on its account's list, since its
/// import goes on with that very page. A tree with no state that is on no list was
/// given up: no state will ever name its pages, so each is its owner's to publish,
/// whatever pieces the import had made by then. A tree of another account's says
/// nothing of the document: anyone may write one.
///
/// **Cost.** One search; for a document that a path link of the account's leads to,
/// three to five reads more.
fn file_of_a_project(door: &Door<'_>, document: &str) -> Result<Option<(String, Option<String>)>, Fault> {
    let account = account_of(document);
    let hits = door.addrs(document, &frames::find_links_ftt(T_PATH, document))?;
    for hit in hits {
        let Some(tree) = home_of_link(&hit).filter(|tree| account_of(tree) == account) else { continue };
        let names_it = door.link(&hit)?.is_some_and(|value| value.typed_exactly(T_PATH) && value.to_exactly(document));
        if !names_it || !door.metadata(tree)?.published {
            continue;
        }
        let homed_there = |ty: &str| -> Result<bool, Fault> { Ok(door.addrs(tree, &frames::find_links_ftt(ty, &hit))?.iter().any(|link| home_of_link(link) == Some(tree))) };
        let has_a_state = !door.addrs(tree, &frames::find_links_ftt_home(T_SNAPSHOT, tree))?.is_empty();
        if if has_a_state { homed_there(T_PIECE)? || homed_there(T_SNAPSHOT)? } else { designated(door, tree)? } {
            return Ok(Some((tree.to_string(), branch_of(door, tree)?)));
        }
    }
    Ok(None)
}

/// Reads the branch that the published tree `tree` follows, off the statement ahead
/// of its label; `None` where it follows none, or nothing says so.
fn branch_of(door: &Door<'_>, tree: &str) -> Result<Option<String>, Fault> {
    let Some(title) = door.addrs(tree, &frames::find_links_ftt_home(T_TITLE, tree))?.into_iter().next() else { return Ok(None) };
    let Some(label) = door.link(&title)?.and_then(|value| value.from.first().and_then(StoredIspan::of)) else { return Ok(None) };
    let Some(first) = label.first.checked_sub(1).filter(|first| *first > 0) else { return Ok(None) };
    let frame = frames::retrieve_i(&[(&format!("{}.{first}", label.chain), 1)]);
    let answer = door.read(&frame)?;
    let statement = answers::i_delivery_values(&answer).and_then(|values| values.into_iter().next().flatten());
    Ok(statement.and_then(|value| serde_json::from_slice::<Value>(&value).ok()).and_then(|value| value["ref"].as_str().map(str::to_string)))
}

/// Refuses the first of `documents` that `records` names.
fn first_record(documents: &[String], records: &BTreeMap<String, Option<String>>) -> Result<(), Fault> {
    let named = documents.iter().find_map(|document| Some((parse_address(document)?, records.get(document)?.as_deref().and_then(parse_address))));
    named.map_or(Ok(()), |(draft, tree)| Err(Fault::TreeRecord { draft, tree }))
}

/// Returns the addresses of `asked` that `kept` does not answer, each once,
/// in the order asked — what a read ahead has left to read — and whether
/// the first address asked is among them.
fn unkept<S: AsRef<str>>(asked: impl IntoIterator<Item = S>, kept: impl Fn(&str) -> bool) -> (Vec<String>, bool) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let (mut wanted, mut first) = (Vec::new(), false);
    for (index, address) in asked.into_iter().enumerate() {
        let address = address.as_ref();
        if !kept(address) && seen.insert(address.to_string()) {
            first |= index == 0;
            wanted.push(address.to_string());
        }
    }
    (wanted, first)
}

/// The door of every read this module makes: the board under the caller's
/// token, the frames counted per step, each link's value kept.
///
/// A door lives one call of a step — an enumeration, a panel, a build, a
/// send, a landed test — and what it keeps it keeps for that call alone.
pub(crate) struct Door<'a> {
    board: &'a Board,
    token: &'a Token,
    as_of: Cell<u64>,
    step: Cell<&'static str>,
    frames: RefCell<Vec<(&'static str, usize)>>,
    links: RefCell<BTreeMap<String, Option<LinkValue>>>,
    meta: RefCell<BTreeMap<String, Metadata>>,
}

impl<'a> Door<'a> {
    /// Returns a door at `board` under `token`.
    pub(crate) fn new(board: &'a Board, token: &'a Token) -> Door<'a> {
        Door { board, token, as_of: Cell::new(0), step: Cell::new("start"), frames: RefCell::new(Vec::new()), links: RefCell::new(BTreeMap::new()), meta: RefCell::new(BTreeMap::new()) }
    }

    /// Names the step the frames from here on are counted under.
    pub(crate) fn step(&self, name: &'static str) {
        self.step.set(name);
    }

    /// Returns the frames sent per step, in the order the steps ran.
    pub(crate) fn counts(&self) -> Vec<(&'static str, usize)> {
        self.frames.borrow().clone()
    }

    /// Returns the highest `as_of` answered so far.
    pub(crate) fn as_of(&self) -> u64 {
        self.as_of.get()
    }

    fn count(&self) {
        let step = self.step.get();
        let mut frames = self.frames.borrow_mut();
        match frames.last_mut() {
            Some((s, n)) if *s == step => *n += 1,
            _ => frames.push((step, 1)),
        }
    }

    /// Sends one frame under the token and answers its document, a rejection
    /// included; `scan_busy` and `history_busy` are each reissued under a
    /// short backoff up to [`SCAN_BUSY_REISSUES`] times.
    pub(crate) fn read(&self, frame: &Value) -> Result<Value, Fault> {
        let ask = || {
            self.board.op(Some(self.token), frame).map(|answer| match answer {
                Answer::Closed => None,
                Answer::Document(v) => Some(v),
            })
        };
        self.dial(ask, answers::as_of)
    }

    /// Sends one frame as [`Door::read`] does — counted, its `as_of` kept,
    /// the busy doors reissued — and answers it as a list answer, its
    /// entries read one at a time ([`Board::op_list`]): the door of a read
    /// of many addresses.
    pub(crate) fn read_list(&self, frame: &Value) -> Result<ListAnswer, Fault> {
        self.dial(|| self.board.op_list(Some(self.token), frame), |list| answers::as_of(list.document()))
    }

    /// Sends one frame by `ask`, which answers `None` at the death signal:
    /// the frame counted under the step, the answer's `as_of` kept, and each
    /// busy door reissued under its backoff, a reissue counted as the frame
    /// it is.
    fn dial<A>(&self, ask: impl Fn() -> Result<Option<A>, Halt>, as_of: impl Fn(&A) -> Option<u64>) -> Result<A, Fault> {
        for attempt in 0..=SCAN_BUSY_REISSUES {
            self.count();
            match ask() {
                Ok(None) => return Err(Fault::SessionEnded),
                Ok(Some(answer)) => {
                    if let Some(a) = as_of(&answer) {
                        self.as_of.set(self.as_of.get().max(a));
                    }
                    return Ok(answer);
                }
                Err(Halt::Refused(r)) if is_busy(&r.code) && attempt < SCAN_BUSY_REISSUES => {
                    thread::sleep(Duration::from_millis(20 * u64::from(attempt + 1)));
                }
                Err(Halt::Refused(r)) if is_busy(&r.code) => return Err(Fault::Busy),
                Err(h) => return Err(Fault::Halt(h)),
            }
        }
        Err(Fault::Busy)
    }

    /// Maps the refusal a read of `about` answered.
    pub(crate) fn refuse(&self, about: &str, r: &Rejection, v: &Value) -> Fault {
        let addr = || parse_address(about);
        match (r.key(), addr()) {
            ("withheld", Some(a)) => Fault::Unreadable(a),
            ("doc_not_registered", Some(a)) => Fault::NoSuchDocument(a),
            _ => Fault::Halt(r.refused_one(v)),
        }
    }

    /// Reads a frame about `about` whose answer must be a document.
    pub(crate) fn answered(&self, about: &str, frame: &Value) -> Result<Value, Fault> {
        let v = self.read(frame)?;
        match Rejection::of_one(&v) {
            Some(r) => Err(self.refuse(about, &r, &v)),
            None => Ok(v),
        }
    }

    /// Reads a discovery's `addrs` — a `find_links_v` or a four-set.
    ///
    /// # Errors
    ///
    /// [`Door::answered`]'s; [`Fault::Shape`] for an answer that does not read
    /// whole, never a shorter list (SP-14).
    pub(crate) fn addrs(&self, about: &str, frame: &Value) -> Result<Vec<String>, Fault> {
        let v = self.answered(about, frame)?;
        let addrs = answers::addrs(&v).filter(|_| v["resp"].as_str() == Some("addrs")).ok_or_else(|| shape(frame, &v))?;
        Ok(addrs.into_iter().map(str::to_string).collect())
    }

    /// Reads the claims an `in_claims` or an `out_claims` answers.
    ///
    /// # Errors
    ///
    /// [`Door::answered`]'s; [`Fault::Shape`] for an answer that does not read
    /// whole: read shorter, a word already claimed would be claimed again, for
    /// good (SP-14).
    pub(crate) fn claims(&self, about: &str, frame: &Value) -> Result<Vec<answers::Claim>, Fault> {
        let v = self.answered(about, frame)?;
        answers::claims(&v).ok_or_else(|| shape(frame, &v))
    }

    /// Reads the links whose ends touch `region` of `d`, in parts.
    ///
    /// `region` is cut by `image`, the draft's image the caller holds, into
    /// parts a board answers under `bound` ([`region_parts`]), and each part
    /// is one `find_links_v`, sent and answered before the next: a document
    /// holds two region reads at once and refuses a third `scan_busy`
    /// (wire.md §Transport errors), so the parts never contend with one
    /// another. A region of one part is the one frame over its spans, and
    /// its answer as the board served it. A region of several is their
    /// answers joined — every address once, in ascending address order
    /// (`enumerate::joined`) — which is the answer one read of the whole
    /// region gives, [`region_parts`] saying why. A region of no position
    /// sends nothing.
    ///
    /// **The state.** Each part is answered at the head as it stands when
    /// the part is read, as every frame of the composition is, and the cut
    /// is the image's, read ahead of it. A draft written between the two
    /// answers each part for what it holds by then, and a part its writes
    /// left reaching more ispans than the board's budget is refused
    /// `image_too_large` as the board refuses it. Neither is held off here:
    /// the composition reads the draft again before it sends, and states
    /// what moved ([`request::reread`]), and the board judges the
    /// publication under its own lock.
    ///
    /// # Errors
    ///
    /// [`Door::addrs`]'s, at the first part that meets one.
    pub(crate) fn region_addrs(&self, d: &str, image: &[ImageIspan], region: &[(u64, u64)], bound: RegionBound) -> Result<Vec<String>, Fault> {
        let mut parts = region_parts(image, region, bound);
        if parts.len() < 2 {
            return match parts.pop() {
                Some(part) => self.addrs(d, &frames::find_links_v(d, &part)),
                None => Ok(Vec::new()),
            };
        }
        let mut answers = Vec::with_capacity(parts.len());
        for part in &parts {
            answers.push(self.addrs(d, &frames::find_links_v(d, part))?);
        }
        Ok(enumerate::joined(answers))
    }

    /// Reads a link's value once — `None` for an absent address or one in a
    /// home the reader may not read — and keeps it for the door's life: a
    /// link's slots and its `at` never change.
    ///
    /// **Its state is the read's.** The value's `retracted_at` is the link's
    /// state when it was read: final where it names a position, a
    /// retraction never being undone, and where it names none, "active
    /// then". A step that only reads decides by it — the panel's removals
    /// do, each a mark read a moment before in the same call. A step that
    /// writes between its reads does not: after its own publication a kept
    /// `None` is stale, so the send asks [`Door::retracted`], which reads
    /// the board each time.
    pub(crate) fn link(&self, a: &str) -> Result<Option<LinkValue>, Fault> {
        if let Some(cached) = self.links.borrow().get(a) {
            return Ok(cached.clone());
        }
        let frame = frames::read_link(&[a]);
        let v = self.answered(a, &frame)?;
        let value = answers::sole_entry(&v).and_then(answers::link_value).ok_or_else(|| shape(&frame, &v))?;
        self.links.borrow_mut().insert(a.to_string(), value.clone());
        Ok(value)
    }

    /// Maps the fault of a read of many addresses as the same fault of a
    /// list of one is mapped: the read's own as it stands, the board's
    /// refusal by [`Door::refuse`], an answer of another shape faced.
    pub(crate) fn list_fault(&self, fault: ListFault<Fault>) -> Fault {
        match fault {
            ListFault::Read(fault) => fault,
            ListFault::Refused { about, rejection, answer } => self.refuse(&about, &rejection, &answer),
            ListFault::Shape { frame, answer } => shape(&frame, &answer),
        }
    }

    /// Returns whether `fault` is the dialer's refusal of an answer past its
    /// cap: the fault a list is read as its halves on.
    fn too_large(fault: &Fault) -> bool {
        matches!(fault, Fault::Halt(halt) if answers::answer_too_large(halt))
    }

    /// Reads the values of `links`, in order, in as few lists as carry them
    /// ([`answers::link_values`]): the board's own state of each, read now.
    /// No kept value answers one and none is kept.
    ///
    /// # Errors
    ///
    /// The read's faults ([`Door::read`]); the board's refusal of a list
    /// that cannot be halved, mapped by [`Door::refuse`]; and an answer
    /// that is no list of as many entries as links asked, faced.
    pub(crate) fn link_values<S: AsRef<str>>(&self, links: &[S]) -> Result<Vec<Option<LinkValue>>, Fault> {
        answers::link_values(links, |frame| self.read_list(frame), Self::too_large).map_err(|fault| self.list_fault(fault))
    }

    /// Reads `doc_metadata` of each of `docs`, in order, in as few lists as
    /// carry them, each answered as a list of that one document
    /// ([`answers::metadata_answers`]). No kept metadata answers one and
    /// none is kept.
    ///
    /// # Errors
    ///
    /// [`Door::link_values`]'s. A refusal in one document's place is no
    /// fault here: it stands in that document's answer.
    pub(crate) fn metadata_answers<S: AsRef<str>>(&self, docs: &[S]) -> Result<Vec<Value>, Fault> {
        answers::metadata_answers(docs, |frame| self.read_list(frame), Self::too_large).map_err(|fault| self.list_fault(fault))
    }

    /// Reads ahead the values of the links a loop is about to read one at a
    /// time ([`Door::link`]), in as few lists as carry them, and keeps each.
    ///
    /// `links` are the links the loop reads, in the order it reads them. The
    /// ones already kept are not read, and one named twice is read once.
    /// Fewer than two to read is no read: the loop's own is the same frame.
    ///
    /// **Whose fault a fault is.** The loop decides what it decided reading
    /// a link at a time, so this read tells only the fault the loop's own
    /// first read would have met: a fault of the whole request — the
    /// session's end, a board busy past its reissues, a dial that fails —
    /// where the first link asked is not kept, that link being the loop's
    /// first read. Any other fault is left for the loop: one that is a
    /// single link's own — its refusal, an answer past the dialer's cap, an
    /// entry that does not read — and any fault where the first link asked
    /// is kept, since the loop may end before it reads another. This read
    /// then stops, what it read so far kept, and the loop reads the link
    /// the fault lies at by itself and meets it there.
    ///
    /// # Errors
    ///
    /// The whole request's fault, as the paragraph above says.
    pub(crate) fn prefetch_links<S: AsRef<str>>(&self, links: impl IntoIterator<Item = S>) -> Result<(), Fault> {
        let (wanted, first) = unkept(links, |link| self.links.borrow().contains_key(link));
        if wanted.len() < 2 {
            return Ok(());
        }
        let keep = |index: usize, entry: &Value, _: &Value| answers::link_value(entry).map(|value| self.links.borrow_mut().insert(wanted[index].clone(), value)).is_some();
        Self::ahead(answers::read_list(&wanted, |list| frames::read_link(list), |frame| self.read_list(frame), Self::too_large, keep), first)
    }

    /// Reads ahead the metadata of the documents a loop is about to read
    /// one at a time ([`Door::metadata`]), as [`Door::prefetch_links`] reads
    /// links ahead, and under its rule of whose fault a fault is.
    ///
    /// A document the board refuses in its place — one it does not hold,
    /// or one the reader may not read — is not kept: the loop's own read of
    /// it meets that refusal.
    ///
    /// # Errors
    ///
    /// [`Door::prefetch_links`]'s.
    pub(crate) fn prefetch_metadata<S: AsRef<str>>(&self, docs: impl IntoIterator<Item = S>) -> Result<(), Fault> {
        let (wanted, first) = unkept(docs, |doc| self.meta.borrow().contains_key(doc));
        if wanted.len() < 2 {
            return Ok(());
        }
        let keep = |index: usize, entry: &Value, _: &Value| {
            if let Some(meta) = answers::metadata(entry) {
                self.meta.borrow_mut().insert(wanted[index].clone(), meta);
            }
            true
        };
        Self::ahead(answers::read_list(&wanted, |list| frames::doc_metadata(list), |frame| self.read_list(frame), Self::too_large, keep), first)
    }

    /// Returns the fault a read ahead tells: the whole request's, where
    /// `first` says the first address asked was read here
    /// ([`Door::prefetch_links`]).
    fn ahead(read: Result<(), ListFault<Fault>>, first: bool) -> Result<(), Fault> {
        match read {
            Err(ListFault::Read(fault)) if first && !Self::too_large(&fault) => Err(fault),
            _ => Ok(()),
        }
    }

    /// Reads whether each link of `marks` is retracted already, in order.
    ///
    /// It is the board's own state of each, read now, by one `read_link`
    /// list of the marks, a list a wire list's worth: a
    /// mark is retracted where its link reads and its `retracted_at` names
    /// a position — the test the board's plan makes of a `retract` entry's
    /// target, its tombstone — and is not where it is active, where no link
    /// stands at it, or where its home is not the reader's to read. No
    /// kept value answers it, and every value read here replaces the one
    /// kept ([`Door::link`]), so a mark this door's own publication
    /// retracted is read as retracted. No mark, no frame.
    ///
    /// The board refuses a list whose answer would weigh more than a client
    /// reads, or whose values carry too many spans, whole
    /// (`too_many_items`), and this client reads no answer past its own
    /// cap; a list refused either way is read again as its two halves, in
    /// order, down to a list of one, whose refusal is the read's
    /// ([`answers::read_list`]).
    ///
    /// # Errors
    ///
    /// [`Door::link_values`]'s.
    pub(crate) fn retracted(&self, marks: &[String]) -> Result<Vec<bool>, Fault> {
        let values = self.link_values(marks)?;
        let mut kept = self.links.borrow_mut();
        Ok(marks
            .iter()
            .zip(values)
            .map(|(mark, value)| {
                let retracted = value.as_ref().is_some_and(|link| link.retracted_at.is_some());
                kept.insert(mark.clone(), value);
                retracted
            })
            .collect())
    }

    /// Returns the value kept for `link`, where one is kept and a link
    /// stands there: what [`Door::link`] would answer with no read.
    pub(crate) fn kept_link(&self, link: &str) -> Option<LinkValue> {
        self.links.borrow().get(link).cloned().flatten()
    }

    /// Reads `doc_metadata(doc)` once per document and keeps it.
    pub(crate) fn metadata(&self, doc: &str) -> Result<Metadata, Fault> {
        if let Some(cached) = self.meta.borrow().get(doc) {
            return Ok(cached.clone());
        }
        let frame = frames::doc_metadata(&[doc]);
        let v = self.answered(doc, &frame)?;
        let meta = answers::sole_entry(&v).and_then(answers::metadata).ok_or_else(|| shape(&frame, &v))?;
        self.meta.borrow_mut().insert(doc.to_string(), meta.clone());
        Ok(meta)
    }

    /// Reads the content extent of `doc`; one that does not read is the
    /// answer's fault, never 0 (SP-14).
    pub(crate) fn extent(&self, doc: &str) -> Result<u64, Fault> {
        let frame = frames::span_set(doc);
        let v = self.answered(doc, &frame)?;
        answers::content_extent(&v).ok_or_else(|| shape(&frame, &v))
    }

    /// Images content ordinals `from ..` of `doc`, `width` of them, whole.
    ///
    /// It is one frame where the ispans are within the board's ispan budget,
    /// else a page a frame, each answered and counted
    /// ([`paged_image`](answers::paged_image)): the pages are one state's,
    /// a moved draft's read begun again and past the restart bound read at
    /// one position. The ispans are the board's as it served them, in V
    /// order, each ispan's `ordinal` the document's own; no page cuts an ispan,
    /// so none is joined here.
    ///
    /// # Errors
    ///
    /// The board's refusal of the read, mapped by [`Door::refuse`]; an
    /// answer that is no image, faced; [`Door::read`]'s errors, and at a
    /// position [`Door::read_at`]'s.
    pub(crate) fn image(&self, doc: &str, from: u64, width: u64) -> Result<Vec<ImageIspan>, Fault> {
        if width == 0 {
            return Ok(Vec::new());
        }
        let frame = frames::image(doc, from, width);
        let v = answers::paged_image(&frame, |frame, at| match at {
            None => self.read(frame),
            Some(at) => self.read_at(at, frame),
        })?;
        if let Some(r) = Rejection::of(&v) {
            return Err(self.refuse(doc, &r, &v));
        }
        let mut ispans = answers::image_ispans(&v, width).ok_or_else(|| shape(&frame, &v))?;
        for ispan in &mut ispans {
            ispan.ordinal += from - 1;
        }
        Ok(ispans)
    }

    /// Sends one frame as of `at` under the token and answers its document.
    ///
    /// It is [`Door::read`] through `/op-at`, counted as it counts and
    /// reissued at `history_busy` as it reissues: the one read this door
    /// makes at a position, a paged image's pages once its draft has kept
    /// moving at the head.
    ///
    /// # Errors
    ///
    /// [`Fault::SessionEnded`] at the death signal; [`Fault::Busy`] past the
    /// reissues; the board's refusal of the position and
    /// [`Board::op_at`]'s errors, [`Fault::Halt`].
    fn read_at(&self, at: u64, frame: &Value) -> Result<Value, Fault> {
        for attempt in 0..=SCAN_BUSY_REISSUES {
            self.count();
            match self.board.op_at(Some(self.token), at, frame).map_err(Fault::Halt)? {
                AtAnswer::Busy if attempt < SCAN_BUSY_REISSUES => {
                    thread::sleep(Duration::from_millis(20 * u64::from(attempt + 1)));
                }
                AtAnswer::Busy => return Err(Fault::Busy),
                answered => {
                    return match answers::at_document(answered) {
                        Ok(Some(v)) => Ok(v),
                        Ok(None) => Err(Fault::SessionEnded),
                        Err(refused) => Err(Fault::Halt(Halt::Refused(refused))),
                    };
                }
            }
        }
        Err(Fault::Busy)
    }

    /// Reads the values at content ordinals `from ..` of `doc`, `width` of
    /// them, one item a position, in parts on `too_many_items`.
    pub(crate) fn values(&self, doc: &str, from: u64, width: u64) -> Result<Vec<Vec<u8>>, Fault> {
        let mut out = Vec::with_capacity(width as usize);
        self.values_into(doc, from, width, &mut out)?;
        Ok(out)
    }

    fn values_into(&self, doc: &str, from: u64, width: u64, out: &mut Vec<Vec<u8>>) -> Result<(), Fault> {
        if width == 0 {
            return Ok(());
        }
        let frame = frames::retrieve_v(doc, from, width);
        let v = self.read(&frame)?;
        if let Some(r) = Rejection::of(&v) {
            if r.key() != "too_many_items" || width == 1 {
                return Err(self.refuse(doc, &r, &v));
            }
            let left = width / 2;
            self.values_into(doc, from, left, out)?;
            return self.values_into(doc, from + left, width - left, out);
        }
        let items = answers::delivery_values(&v).ok_or_else(|| shape(&frame, &v))?;
        if items.len() as u64 != width {
            return Err(shape(&frame, &v));
        }
        out.extend(items);
        Ok(())
    }

    /// Reads the values at each of `spans` of `doc`, each `(from, width)`, in
    /// as few frames as carry them, and lets what the board withholds from the
    /// reader stand: the answer is a value a position, span after span, `None`
    /// at a withheld one.
    ///
    /// # Errors
    ///
    /// [`Door::values`]'s. A delivery with an item that is neither a value nor
    /// withheld is [`Fault::Shape`]: it is never read as words that hold
    /// nothing (SP-14).
    pub(crate) fn readable(&self, doc: &str, spans: &[(u64, u64)]) -> Result<Vec<Option<Vec<u8>>>, Fault> {
        let mut out = Vec::new();
        let (mut list, mut items) = (Vec::new(), 0);
        for &(from, width) in spans {
            let (mut from, mut left) = (from, width);
            while left > 0 {
                let part = left.min(frames::MAX_DELIVERY_ITEMS - items);
                list.push((from, part));
                (from, left, items) = (from + part, left - part, items + part);
                if items == frames::MAX_DELIVERY_ITEMS || list.len() == frames::MAX_WIRE_LIST {
                    self.readable_into(doc, &std::mem::take(&mut list), &mut out)?;
                    items = 0;
                }
            }
        }
        self.readable_into(doc, &list, &mut out)?;
        Ok(out)
    }

    fn readable_into(&self, doc: &str, spans: &[(u64, u64)], out: &mut Vec<Option<Vec<u8>>>) -> Result<(), Fault> {
        if spans.is_empty() {
            return Ok(());
        }
        let positions: u64 = spans.iter().map(|(_, width)| width).sum();
        let frame = frames::retrieve_v_of(doc, spans);
        let v = self.read(&frame)?;
        if let Some(r) = Rejection::of(&v) {
            if r.key() != "too_many_items" || positions == 1 {
                return Err(self.refuse(doc, &r, &v));
            }
            if let [(from, width)] = spans {
                let left = width / 2;
                self.readable_into(doc, &[(*from, left)], out)?;
                return self.readable_into(doc, &[(from + left, width - left)], out);
            }
            let (first, rest) = spans.split_at(spans.len() / 2);
            self.readable_into(doc, first, out)?;
            return self.readable_into(doc, rest, out);
        }
        out.extend(answers::delivery_readable(&v, positions).ok_or_else(|| shape(&frame, &v))?);
        Ok(())
    }

    /// Fills in the lines that what the check for secrets found stands on in
    /// `draft`, whether it stopped the act or the owner let it pass.
    ///
    /// The board counts them in one read, made only where something was found.
    /// Where it answers none, a place is told by its position alone:
    /// a match is never kept back for want of its line.
    pub(crate) fn on_lines(&self, draft: &str, judged: &mut Result<leak_gate::Answer, Stopped>) {
        let positions = judged.as_ref().map_or_else(Stopped::positions, leak_gate::Answer::positions);
        let lines = self.lines_at(draft, &positions);
        let line_of = |position: u64| lines.get(&position).copied();
        match judged {
            Ok(answer) => answer.on_lines(line_of),
            Err(stopped) => stopped.on_lines(line_of),
        }
    }

    /// Fills in the same of what was found in a document that is looked through
    /// whole.
    pub(crate) fn on_lines_of(&self, document: &str, found: &mut leak_gate::InThing) {
        let lines = self.lines_at(document, &found.positions());
        found.on_lines(|position| lines.get(&position).copied());
    }

    /// Returns the line that each of `positions` of `draft` stands on, as the
    /// board counts them, and none where it answers none.
    fn lines_at(&self, draft: &str, positions: &[u64]) -> BTreeMap<u64, u64> {
        let mut lines = BTreeMap::new();
        for asked in positions.chunks(frames::MAX_WIRE_LIST) {
            let answer = self.read(&frames::line_numbers(draft, asked, &[])).ok().and_then(|v| answers::line_numbers(&v));
            let Some(answer) = answer.filter(|answer| answer.positions.len() == asked.len()) else { return BTreeMap::new() };
            lines.extend(asked.iter().copied().zip(answer.positions.iter().map(|line| line.number)));
        }
        lines
    }

    /// Reads the atoms at content ordinals `from ..` of `doc`, `width` of
    /// them, each with its ordinal, in parts on `too_many_items`.
    ///
    /// An ispan's bytes are counted, one position each, and kept nowhere.
    pub(crate) fn atoms(&self, doc: &str, from: u64, width: u64) -> Result<Vec<(u64, Vec<u8>)>, Fault> {
        let mut out = Vec::new();
        self.atoms_into(doc, from, width, &mut out)?;
        Ok(out)
    }

    fn atoms_into(&self, doc: &str, from: u64, width: u64, out: &mut Vec<(u64, Vec<u8>)>) -> Result<(), Fault> {
        if width == 0 {
            return Ok(());
        }
        let frame = frames::retrieve_v(doc, from, width);
        let v = self.read(&frame)?;
        if let Some(r) = Rejection::of(&v) {
            if r.key() != "too_many_items" || width == 1 {
                return Err(self.refuse(doc, &r, &v));
            }
            let left = width / 2;
            self.atoms_into(doc, from, left, out)?;
            return self.atoms_into(doc, from + left, width - left, out);
        }
        let (covered, atoms) = answers::delivery_atoms(&v).ok_or_else(|| shape(&frame, &v))?;
        if covered != width {
            return Err(shape(&frame, &v));
        }
        out.extend(atoms.into_iter().map(|(k, bytes)| (from + k, bytes)));
        Ok(())
    }
}

/// Faces an answer without the shape the frame's `resp` promises.
pub(crate) fn shape(frame: &Value, v: &Value) -> Fault {
    Fault::Shape { op: frame["op"].as_str().unwrap_or("?").to_string(), body: crate::halt::clipped(&v.to_string(), 200).to_string() }
}

/// Returns the fault of a `doc_metadata` whose stretches do not read.
///
/// It is raised where the stretches of `member` are asked for: the entry's
/// other terms stand, and a reader that asks for none answers as it would.
pub(crate) fn unread_stretches(member: &str) -> Fault {
    Fault::Shape { op: "doc_metadata".to_string(), body: answers::unread_stretches(member) }
}

/// Returns whether `home`'s account is `account` exactly — the owned-home
/// test (§5.1), off the address and no read.
pub(crate) fn owned_by(home: &str, account: &str) -> bool {
    account_of(home).as_deref() == Some(account)
}

/// Returns whether an active claim among `claims`, an `in_claims` answer
/// at a daughter, is homed in a document of `account`'s own — the skip the
/// board's plan decides for a `supersede` entry (wire.md §The publish shot
/// and head-float, the deposits: "a daughter an ACTIVE claim of yours
/// already names as its `old`, homed in any document of yours and whatever
/// its `new`, is SKIPPED"), the home owned by the address's account as the
/// owned-home test reads it ([`owned_by`]). A signer reads it before signing
/// and spells no group for the daughter, so the body signed is the body the
/// board composes.
pub(crate) fn own_claim_names(claims: &[answers::Claim], account: &str) -> bool {
    claims.iter().any(|c| c.active && owned_by(&c.home, account))
}

/// Returns the member positions `ispans` tile from 1: per ispan its first
/// position.
pub(crate) fn positions_of(ispans: &[Ispan]) -> Vec<u64> {
    let mut out = Vec::with_capacity(ispans.len());
    let mut position = 1u64;
    for r in ispans {
        out.push(position);
        position = position.saturating_add(r.width);
    }
    out
}

/// One stretch of a content chain's addresses, and the lowest member
/// position that holds its first: a mark of a [`MemberImage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lowest {
    /// The stretch's first ordinal.
    first: u64,
    /// The ordinal one past its last.
    reach: u64,
    /// The lowest member position holding `first`; the stretch's other
    /// addresses stand at the positions after it, in order.
    position: u64,
}

/// One end of an ispan on its content chain, as the sweep that marks a
/// [`MemberImage`] reads it: the ordinal, whether the ispan opens there, and
/// the ispan by what orders it among the ispans holding one address — its
/// first position less its first ordinal — and its index.
type IspanEnd = (u64, bool, (i128, usize));

/// One stretch of a content chain's addresses that one ispan of a
/// [`MemberImage`] is the first to hold: of the ispans holding each of its
/// addresses, the earliest in the ispans' own order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Holder {
    /// The stretch's first ordinal.
    first: u64,
    /// The ordinal one past its last.
    reach: u64,
    /// The ordinal one past the last that first ispan holds: at or past
    /// `reach`, the ispan going on where an ispan before it takes over.
    ispan_reach: u64,
}

/// What each content chain of a [`MemberImage`] holds, prepared for the
/// reads that ask what the ispans hold of a span.
#[derive(Debug, Default)]
struct Extent {
    /// The chain's addresses some ispan holds, as stretches no two of which
    /// touch, in address order: the ispans' extents, merged.
    held: Vec<(u64, u64)>,
    /// The same addresses cut where the first ispan to hold them changes, in
    /// address order.
    holders: Vec<Holder>,
}

/// One content chain's ispans of a [`MemberImage`] by their first ordinal,
/// prepared for the read of every ispan a span meets
/// ([`MemberImage::met_stepped`]).
#[derive(Debug, Default)]
struct Met {
    /// Each ispan of the chain — its first ordinal, the ordinal one past its
    /// last, its index in the ispans' own order — by first ordinal.
    by_start: Vec<(u64, u64, usize)>,
    /// The greatest reach under each node of a binary tree over `by_start`:
    /// the root at 1, a node's two halves at twice its index and one more,
    /// the leaves the ispans in `by_start`'s order, padded to a power of two
    /// with reaches of 0, which reach past nothing.
    reach: Vec<u64>,
}

impl Met {
    /// Returns the chain's ispans, `by_start` in first-ordinal order.
    fn of(by_start: Vec<(u64, u64, usize)>) -> Met {
        let leaves = by_start.len().next_power_of_two();
        let mut reach = vec![0u64; 2 * leaves];
        for (i, &(_, end, _)) in by_start.iter().enumerate() {
            reach[leaves + i] = end;
        }
        for node in (1..leaves).rev() {
            reach[node] = reach[2 * node].max(reach[2 * node + 1]);
        }
        Met { by_start, reach }
    }
}

/// A member's ispans prepared for the reads of its positions and of what its
/// ispans hold.
///
/// The ispans are a request's own, or a member's image: they tile the
/// member's positions from 1 ([`positions_of`]). Prepared once, the image
/// answers each end of each entry by search — the canonical spelling of an
/// end's pieces ([`MemberImage::canonical_spans`]), the words a
/// spelling's positions hold ([`MemberImage::resolve_spans`]), whether the
/// ispans hold a span whole or any position of it
/// ([`MemberImage::holds_stepped`], [`MemberImage::touches_stepped`]),
/// the parts of a span they hold ([`MemberImage::held_pieces_stepped`]) and
/// each ispan that meets a span with the positions the two share
/// ([`MemberImage::met_stepped`]) —
/// where
/// reading the ispans again for every piece of every end costs a step an ispan
/// squared for one wide end, and a step an ispan for every piece of every end
/// at the least. It is the board's own preparation, mirrored
/// (skep-links' `PositionImage`): this crate links no board crate.
///
/// **What is prepared.** Each ispan's first position; and, for each content
/// chain, the chain's addresses that some ispan holds, cut into stretches
/// over which one ispan holds them lowest, in address order (`Lowest`). An
/// ispan holds its addresses at positions that rise with them one for one,
/// so of the ispans holding an address the lowest is the one whose first
/// position less its first ordinal is least, whichever address is asked:
/// one sweep of each chain's ispan ends in address order, the ispans open at
/// each kept in that order, marks the stretches. The same sweep keeps, for
/// each chain, the addresses its ispans hold merged into stretches that do
/// not touch, and those addresses cut where the first ispan to hold them
/// changes (`Extent`): the ispan of least position at an address is the
/// earliest in the ispans' order that holds it, the positions rising ispan by
/// ispan. And each chain's ispans by their first ordinal, under a tree of
/// the greatest reach of each half (`Met`): the ispans opening before a
/// span's end are a prefix of that order, and of those the ones reaching
/// past its first position are found down the tree, a branch holding none
/// left at its root.
///
/// **Cost.** With `n` ispans and `L = ⌈log₂(n + 2)⌉`, the preparation is at
/// most `8 × (n + 1) × (L + 1)` steps: a step an ispan, the sort of each
/// chain's ends, a search for each end as it opens and closes, a step a
/// stretch marked, of which there are fewer than two an ispan, and three
/// steps an ispan for the chains' ispans by first ordinal and their trees. A step is
/// counted through `steps`, the plain forms handing a count that compiles
/// away.
pub(crate) struct MemberImage<'r> {
    ispans: &'r [Ispan],
    /// Each ispan's first member position.
    positions: Vec<u64>,
    /// How many positions the ispans place.
    placed: u64,
    /// Each chain's marks, in address order.
    lowest: BTreeMap<String, Vec<Lowest>>,
    /// What each chain's ispans hold, merged and by its first holder.
    extents: BTreeMap<String, Extent>,
    /// Each chain's ispans by first ordinal, under their tree of reaches.
    met: BTreeMap<String, Met>,
    /// `⌈log₂(n + 2)⌉`: what one search of the image is charged.
    search: u64,
}

impl<'r> MemberImage<'r> {
    /// Prepares `ispans`.
    pub(crate) fn of(ispans: &'r [Ispan]) -> MemberImage<'r> {
        MemberImage::of_stepped(ispans, &mut |_| {})
    }

    /// Prepares `ispans`, the preparation's steps counted through `steps`.
    pub(crate) fn of_stepped(ispans: &'r [Ispan], steps: &mut impl FnMut(u64)) -> MemberImage<'r> {
        let search = u64::from((ispans.len() as u64 + 2).next_power_of_two().trailing_zeros());
        let positions = positions_of(ispans);
        let placed = ispans.iter().fold(0u64, |sum, r| sum.saturating_add(r.width));
        // Each chain's ispan ends.
        let mut ends: BTreeMap<String, Vec<IspanEnd>> = BTreeMap::new();
        let mut chain_of: Option<(&Address, String)> = None;
        for (k, r) in ispans.iter().enumerate() {
            steps(1);
            if r.width == 0 {
                continue;
            }
            let chain = match &chain_of {
                Some((origin, chain)) if **origin == r.origin => chain.clone(),
                _ => {
                    let chain = r.chain();
                    chain_of = Some((&r.origin, chain.clone()));
                    chain
                }
            };
            let order = (i128::from(positions[k]) - i128::from(r.i_start), k);
            let list = ends.entry(chain).or_default();
            list.push((r.i_start, true, order));
            list.push((r.reach(), false, order));
        }
        let mut lowest: BTreeMap<String, Vec<Lowest>> = BTreeMap::new();
        let mut extents: BTreeMap<String, Extent> = BTreeMap::new();
        let mut met: BTreeMap<String, Met> = BTreeMap::new();
        for (chain, mut list) in ends {
            steps(list.len() as u64 * (search + 1));
            list.sort_unstable();
            // The chain's ispans by first ordinal: its opening ends, in the
            // order just sorted, and the tree over their reaches.
            let by_start: Vec<(u64, u64, usize)> = list.iter().filter(|end| end.1).map(|&(start, _, (_, k))| (start, ispans[k].reach(), k)).collect();
            steps(3 * by_start.len() as u64);
            met.insert(chain.clone(), Met::of(by_start));
            let mut open: std::collections::BTreeSet<(i128, usize)> = std::collections::BTreeSet::new();
            let mut marks: Vec<Lowest> = Vec::new();
            let mut extent = Extent::default();
            // The ispan that held the stretch before this one first.
            let mut first_holder: Option<usize> = None;
            let mut at = 0usize;
            while at < list.len() {
                let here = list[at].0;
                while at < list.len() && list[at].0 == here {
                    steps(search);
                    let (_, opens, order) = list[at];
                    if opens {
                        open.insert(order);
                    } else {
                        open.remove(&order);
                    }
                    at += 1;
                }
                let (Some(&(order, holder)), Some(next)) = (open.first(), list.get(at)) else {
                    first_holder = None;
                    continue;
                };
                steps(1);
                // The position of `here`: its ordinal and the ispan's order.
                let position = u64::try_from(i128::from(here) + order).unwrap_or(u64::MAX);
                match marks.last_mut() {
                    // The ispan before it goes on: one stretch.
                    Some(last) if last.reach == here && last.position.saturating_add(last.reach - last.first) == position => last.reach = next.0,
                    _ => marks.push(Lowest { first: here, reach: next.0, position }),
                }
                // What the ispans hold: the stretch joins the one before it
                // where the two touch, and its holder's where the same ispan
                // holds both first.
                match extent.held.last_mut() {
                    Some(last) if last.1 == here => last.1 = next.0,
                    _ => extent.held.push((here, next.0)),
                }
                match extent.holders.last_mut() {
                    Some(last) if last.reach == here && first_holder == Some(holder) => last.reach = next.0,
                    _ => extent.holders.push(Holder { first: here, reach: next.0, ispan_reach: ispans[holder].reach() }),
                }
                first_holder = Some(holder);
            }
            lowest.insert(chain.clone(), marks);
            extents.insert(chain, extent);
        }
        MemberImage { ispans, positions, placed, lowest, extents, met, search }
    }

    /// Returns the positions of `span` each ispan holds — for every ispan
    /// that holds any, its overlap with the span ([`Ispan::overlap`]) — in
    /// the ispans' own order: an ispan placed twice, or two ispans holding
    /// one address, each answer for themselves.
    ///
    /// The ispans of the span's chain that open before the span ends are a
    /// prefix of the chain's ispans by first ordinal, found by one search;
    /// of those, the ones that reach past the span's first position are
    /// found down the tree of reaches, a half none of whose ispans reaches
    /// that far left at its root; and the found are put back in the ispans'
    /// order. `steps` is charged the search and two steps, a step a node of
    /// the tree looked at — at most `2 × (L + 1)` for each ispan found, and
    /// as many where none is — and a search an ispan found for the order:
    /// at most `(3 × found + 3) × (L + 2)`, whatever the ispans number. A
    /// span of no position meets none.
    pub(crate) fn met_stepped(&self, span: &StoredIspan, steps: &mut impl FnMut(u64)) -> Vec<(u64, u64)> {
        steps(self.search + 2);
        let (first, reach) = (span.first, span.reach());
        let Some(met) = self.met.get(&span.chain).filter(|met| first < reach && !met.by_start.is_empty()) else { return Vec::new() };
        let open = met.by_start.partition_point(|&(start, ..)| start < reach);
        let mut found: Vec<(usize, u64, u64)> = Vec::new();
        let mut branches = vec![(1usize, 0usize, met.reach.len() / 2)];
        while let Some((node, lo, hi)) = branches.pop() {
            steps(1);
            if lo >= open || met.reach[node] <= first {
                continue;
            }
            if hi - lo == 1 {
                let (start, end, k) = met.by_start[lo];
                found.push((k, start.max(first), end.min(reach)));
                continue;
            }
            let mid = lo + (hi - lo) / 2;
            branches.push((2 * node + 1, mid, hi));
            branches.push((2 * node, lo, mid));
        }
        steps(found.len() as u64 * self.search);
        found.sort_unstable();
        found.into_iter().map(|(_, lo, hi)| (lo, hi)).collect()
    }

    /// Returns whether every position of `span` lies in the ispans:
    /// [`StoredIspan::within`]'s answer over the ispans prepared.
    ///
    /// The ispans' extents on the span's chain are merged, so the span lies
    /// in them exactly where the one stretch holding its first position
    /// reaches as far as it does: `steps` is charged one search and two
    /// steps, `L + 2`, whatever the ispans number. A span of no position is
    /// no stretch's to answer, and is asked of the ispans as
    /// [`StoredIspan::within`] asks them, a step an ispan twice over.
    pub(crate) fn holds_stepped(&self, span: &StoredIspan, steps: &mut impl FnMut(u64)) -> bool {
        let reach = span.reach();
        if span.first >= reach {
            steps(2 * self.ispans.len() as u64);
            return span.within(self.ispans);
        }
        steps(self.search + 2);
        let held = self.extents.get(&span.chain).map_or(&[][..], |extent| extent.held.as_slice());
        let at = held.partition_point(|&(_, end)| end <= span.first);
        held.get(at).is_some_and(|&(start, end)| start <= span.first && reach <= end)
    }

    /// Returns whether any ispan holds a position of `span`:
    /// [`StoredIspan::touches`]'s answer over the ispans prepared.
    ///
    /// The first stretch of the chain's merged extents ending past the
    /// span's first position is the only one that can hold a position of
    /// it, and does where it opens before the span's reach: `steps` is
    /// charged one search and two steps, `L + 2`. A span of no position
    /// touches nothing.
    pub(crate) fn touches_stepped(&self, span: &StoredIspan, steps: &mut impl FnMut(u64)) -> bool {
        steps(self.search + 2);
        let reach = span.reach();
        let held = self.extents.get(&span.chain).map_or(&[][..], |extent| extent.held.as_slice());
        let at = held.partition_point(|&(_, end)| end <= span.first);
        span.first < reach && held.get(at).is_some_and(|&(start, _)| start < reach)
    }

    /// Returns the parts of `span` the ispans hold, in address order: from
    /// each held position on, as far as the first ispan holding it reaches —
    /// the earliest in the ispans' own order — or to the span's end.
    ///
    /// What a walk of the ispans of the span's chain answers, position by
    /// position: the first ispan in order holding the position gives a part
    /// to its reach, and a position no ispan holds is passed over to the next
    /// an ispan opens at. Two parts touch where one ispan ends inside the span
    /// and another holds the next position.
    ///
    /// `steps` is charged a search and two steps for the span and a search
    /// and two for each part and each stretch no ispan holds that it crosses:
    /// at most `(L + 2) × (1 + #parts + #gaps)`, whatever the ispans number.
    pub(crate) fn held_pieces_stepped(&self, span: &StoredIspan, steps: &mut impl FnMut(u64)) -> Vec<StoredIspan> {
        let reach = span.reach();
        let mut out: Vec<StoredIspan> = Vec::new();
        steps(self.search + 2);
        let holders = self.extents.get(&span.chain).map_or(&[][..], |extent| extent.holders.as_slice());
        let mut cursor = span.first;
        let mut k = holders.partition_point(|holder| holder.reach <= cursor);
        while cursor < reach {
            steps(self.search + 2);
            let Some(holder) = holders.get(k) else { break };
            if holder.first > cursor {
                // No ispan holds the position: on to the next an ispan opens at.
                cursor = holder.first.min(reach);
                continue;
            }
            let end = holder.ispan_reach.min(reach);
            out.push(StoredIspan { chain: span.chain.clone(), first: cursor, width: end - cursor });
            cursor = end;
            k += holders[k..].partition_point(|holder| holder.reach <= cursor);
        }
        out
    }

    /// Returns the canonical member-position spelling of `pieces`.
    ///
    /// Each piece's addresses are spelled at the LOWEST member position
    /// holding each, consecutive positions merged — the rule the daemon's
    /// `member_end` spells the row by (wire.md §Arrangement, `publish`; the
    /// link-sets design §5.7, W3 (a)), computed from the client's own ispans.
    /// `None` where a piece's address lies in no ispan.
    pub(crate) fn canonical_spans(&self, pieces: &[StoredIspan]) -> Option<Vec<(u64, u64)>> {
        self.canonical_spans_stepped(pieces, &mut |_| {})
    }

    /// Returns [`canonical_spans`](MemberImage::canonical_spans), counted.
    ///
    /// `steps` is charged a search and three steps a piece and two a
    /// stretch of the image a piece reads: at most
    /// `#pieces × (L + 3) + 2 × #stretches read`, whatever the ispans number.
    pub(crate) fn canonical_spans_stepped(&self, pieces: &[StoredIspan], steps: &mut impl FnMut(u64)) -> Option<Vec<(u64, u64)>> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        for piece in pieces {
            steps(self.search + 3);
            let reach = piece.reach();
            if piece.first >= reach {
                continue;
            }
            let marks = self.lowest.get(&piece.chain).map_or(&[][..], Vec::as_slice);
            let mut k = marks.partition_point(|mark| mark.reach <= piece.first);
            let mut cursor = piece.first;
            while cursor < reach {
                steps(2);
                // The stretch holding `cursor`, or no ispan holds it.
                let mark = marks.get(k).filter(|mark| mark.first <= cursor)?;
                let end = mark.reach.min(reach);
                let ordinal = mark.position.saturating_add(cursor - mark.first);
                match out.last_mut() {
                    Some(last) if last.0.saturating_add(last.1) == ordinal => last.1 += end - cursor,
                    _ => out.push((ordinal, end - cursor)),
                }
                cursor = end;
                k += 1;
            }
        }
        Some(out)
    }

    /// Resolves member-position spans to the I-spans the member holds at
    /// them, I-adjacent pieces merged.
    ///
    /// It is the daemon's `member_end`'s stored half, which the landed test
    /// compares a copy's stored slot to. `None` where a span holds no
    /// position or lies outside the positions the ispans place.
    pub(crate) fn resolve_spans(&self, spans: &[(u64, u64)]) -> Option<Vec<StoredIspan>> {
        self.resolve_spans_stepped(spans, &mut |_| {})
    }

    /// Returns [`resolve_spans`](MemberImage::resolve_spans), counted.
    ///
    /// `steps` is charged a search and three steps a span and two an ispan a
    /// span reaches: at most `#spans × (L + 3) + 2 × #ispans reached`.
    pub(crate) fn resolve_spans_stepped(&self, spans: &[(u64, u64)], steps: &mut impl FnMut(u64)) -> Option<Vec<StoredIspan>> {
        let mut pieces: Vec<StoredIspan> = Vec::new();
        for &(ordinal, width) in spans {
            steps(self.search + 3);
            if ordinal == 0 || width == 0 || ordinal.checked_add(width)? - 1 > self.placed {
                return None;
            }
            let reach = ordinal + width;
            // The first ispan reaching past `ordinal`: the ispans tile the
            // positions, so the last one opening at or before it.
            let first = self.positions.partition_point(|p| *p <= ordinal).saturating_sub(1);
            for (r, &p) in self.ispans[first..].iter().zip(&self.positions[first..]) {
                if p >= reach {
                    break;
                }
                steps(2);
                let (lo, hi) = (ordinal.max(p), reach.min(p.saturating_add(r.width)));
                if lo >= hi {
                    continue;
                }
                let piece = StoredIspan { chain: r.chain(), first: r.i_start + (lo - p), width: hi - lo };
                match pieces.last_mut() {
                    Some(last) if last.chain == piece.chain && last.reach() == piece.first => last.width += piece.width,
                    _ => pieces.push(piece),
                }
            }
        }
        Some(pieces)
    }
}

/// Returns a fresh per-request `id`: sixteen OS-drawn bytes in lowercase hex
/// under the publication's prefix — unique within the session (wire.md
/// §Correlation and idempotency), FRESH per request, re-signed or
/// re-composed request included (§5.7, A LOST ACKNOWLEDGMENT).
pub fn fresh_id() -> String {
    format!("publication.{}", crate::hex::encode(&crate::sign::fresh_bytes(16)))
}
