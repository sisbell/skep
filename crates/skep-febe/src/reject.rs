//! Typed rejection (the never-silent contract) and its classification (§5).
//!
//! It holds [`Rejection`], the flat deduped [`RejectCode`] union, the
//! advisory [`Disposition`] hint and its policy table, and the localized
//! [`FaultSite`]. The one rejection built for a frame that never parsed,
//! `Rejection::unparseable`, lives beside the codec that raises it, in
//! `codec`.

use std::{fmt, io};

use skep_address::{Address, Nat};
use skep_kernel::Seq;
use skep_retrieval::{Operand, SpanFault};

use crate::request::OpKind;

/// A typed, classified rejection.
///
/// `code` is authoritative; `disposition` is an advisory Lampson hint
/// (recomputable); `site` localizes span/operand/document faults; `detail` is
/// an optional message (ASN-0134 rejection path, OQ8).
///
/// For every rejection M10 produces: `disposition == code.disposition()`,
/// and `detail` is `code`'s standing explanation — the fixed sentence a code
/// that means the same thing every time it fires carries — unless a call site
/// threaded one of its own. [`Rejection::classified`] applies both policies
/// off the flat code and is the constructor that holds them.
///
/// The fields are public, so that pairing is a property of the rejections M10
/// builds rather than of the type: a caller assembling the struct by hand
/// answers for it. That is why the classifying constructor and
/// [`RejectCode::disposition`] are both published — a caller raising one of
/// these codes on its own channel can apply M10's policy instead of
/// transcribing it.
///
/// A value, with value equality, so a caller may keep one (the last refusal
/// per operation, say) and compare it against another. Equality is over all
/// six fields, `detail` and `io_kind` included: two rejections agreeing on
/// op/code/disposition/site but carrying different messages are different
/// answers to an operator, and compare unequal. `Hash` agrees with that
/// equality, so a transport may key by a whole rejection — per-`(op, code)`
/// tallies, a set of the distinct refusals a client has met — as it already
/// keys by a bare [`RejectCode`].
///
/// `#[must_use]`: a rejection is an answer owed to a client, so building one
/// and dropping it is the silence this module exists to prevent.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rejection {
    /// The operation refused.
    pub op: OpKind,
    /// The authoritative refusal code.
    pub code: RejectCode,
    /// The advisory hint on reissuing, recomputable from `code`.
    pub disposition: Disposition,
    /// Where in the request the fault landed, or which document it is about.
    pub site: Option<FaultSite>,
    /// Any message: `code`'s standing explanation, or one a call site threaded.
    ///
    /// It is marshaled — the client reads it, as it never reads `io_kind` —
    /// so nothing threads into it what a client may not read: the I/O text a
    /// `Durability` refusal carries is the kernel's account of the file and
    /// the act, which names no path (PATTERNS SP-13).
    pub detail: Option<String>,
    /// The I/O kind behind a `Durability` refusal, for the daemon alone.
    ///
    /// The kernel's journal append and barrier, its segment rotation and its
    /// salt's entropy refusal all lower to the one code with the OS text as
    /// `detail`, and the text is no contract — so the kind rides beside it,
    /// `Some` on exactly the rejections `lower_txn` builds from
    /// `TxnError::Durability` and `None` on every other. The daemon's write
    /// path reads it to tell a full volume (`StorageFull`) from any other
    /// durability failure and say so on its operator stream; it is never
    /// marshaled — the transport's codec reads the five members above by name
    /// and the wire's rejection carries them alone — and `Display` does not
    /// render it, so no client sees it and nothing in a log line changes with
    /// it (the operations design §1.1 m1: "set at `lower_txn`, read by the
    /// daemon and never marshaled").
    pub io_kind: Option<io::ErrorKind>,
}

/// The advisory half of a rejection: what reissuing would be worth.
///
/// `code` is authoritative and this is a hint, recomputed off it by
/// [`RejectCode::disposition`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Disposition {
    /// Reissuing the identical request cannot help.
    Permanent,
    /// The referent the request named may yet arrive.
    ///
    /// A client that raced its own prerequisite may reissue once that
    /// prerequisite commits.
    Reorder,
    /// The operation did nothing, and this same request may succeed unchanged.
    ///
    /// It may because the code is one many transient faults share — but where
    /// the cause is the volume's room (the journal's append or barrier failed
    /// on a full volume) no reissue succeeds until the operator frees it,
    /// which the operator stream names; the client's act is then to say so,
    /// never to reissue blindly.
    Retry,
    /// The kernel stopped accepting writes.
    ///
    /// Reads are still served.
    Halt,
}

/// Where a multi-part request's fault landed, or which document it concerns.
///
/// Each field below names every producer that fills it; a refusal none of
/// them names carries `site = None` (§5) — among them every fieldless
/// `DocNotRegistered` (M5's, M8's, and M6's single-document ones), M10's own
/// registration refusal for the two publication reads that take a document
/// and the content-frontier read (each names exactly one, so the client
/// already knows which address was refused), and the link-address absence
/// answers (`OriginalNotResident`, `EndpointNotResident`), which match a
/// never-deposited address's exactly.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub struct FaultSite {
    /// Which COMPARE spec-set (ρ₁/ρ₂) the fault came from.
    ///
    /// M6's alone.
    pub operand: Option<Operand>,
    /// The offending region index (COMPARE / FINDDOCSCONTAINING).
    ///
    /// M6's alone.
    pub region: Option<usize>,
    /// The offending link slot of an EDITLINK successor, in M7's numbering.
    ///
    /// The numbering is [`FROM`]/[`TO`]/[`TYPE`], re-exported by this crate,
    /// so the `index` beside it is read as a position within that slot.
    /// Filled by M10's successor guard, which is the only place M10 builds a
    /// slot for itself (§4). Every refusal that guard raises names its slot.
    ///
    /// [`FROM`]: crate::FROM
    /// [`TO`]: crate::TO
    /// [`TYPE`]: crate::TYPE
    pub slot: Option<usize>,
    /// The offending spec/span index, within the innermost container named.
    ///
    /// It counts within the innermost container the other fields name: within
    /// the slot where `slot` is present, else within the region `region` (and,
    /// for COMPARE, `operand`) names, else within the request's own top-level
    /// list — RETRIEVEV's `specs`, RETRIEVEI's `spans` or the line read's
    /// `positions`. So the fields are read together, and an `index` alone
    /// always has exactly one container. Filled by M6's per-spec, per-span
    /// and per-position refusals, by M10's successor guard
    /// for a per-spec refusal, by the doc-argument consult's refusal of a
    /// RETRIEVEI span's shape, by the publication's two re-window refusals
    /// (`KeptPlaceMoved`: the `ispans` entry whose place the draft `addr`
    /// names no longer honours; `StrayPlaceUnrecorded`: the `ispans` entry no
    /// record the caller may read covers whole, `addr` the draft being
    /// re-windowed at it), by the edit's per-change verdicts (the change in
    /// the request's `changes`, whichever of its ispans or its positions is at
    /// fault), by the publication's deposit plan (the codes of its entries,
    /// and every slot-form and class-fence code a `links` entry answers:
    /// the entry's position in its own list — `links`, `retract`,
    /// `originals`, `read_with` or `supersede` — never a span's within a
    /// slot), and by a transport's
    /// codec refusing the shape of one entry of a request's own list
    /// (`Malformed`, through `Rejection::unparseable`: a `publish`'s
    /// `places`, `links`, `retract` or `read_with` entry, an edit's
    /// `changes` entry); the guard's
    /// `SlotTooLarge` names its slot and no index, the slot rather than one
    /// spec being at fault.
    pub index: Option<usize>,
    /// The span well-formedness fault.
    ///
    /// M6's alone.
    pub fault: Option<SpanFault>,
    /// The document — or link — the code is about.
    ///
    /// It comes from three families: M6's multi-document
    /// `DocNotRegistered(Address)`
    /// (RetrieveError/DeletionsError/CompareError/FindError); every ω-gated
    /// write's `NotOwner(Address)`, M5's and M7's, naming the document or
    /// target link that failed the ω check; and every `Withheld` — M10's
    /// doc-argument consult and source consult, and M5's publish shot —
    /// naming the first unreadable document in declaration order (PUB-8.4's
    /// pinned `site.addr`); the landing's `fork_base_moved` naming the
    /// fork's source — and from the publication's own:
    /// `already_published` naming the member the words were published into,
    /// `claim_refused` naming the edition that already holds a member,
    /// `head_moved` naming the trunk's head, `supersede_refused` at its
    /// `head_moved` naming it beside the first entry in `index`, and
    /// the re-window's `kept_place_moved` and `stray_place_unrecorded`
    /// naming the draft being re-windowed — the rendering draft, or a draft
    /// `also` names whose `also_places` entry carries the place — beside
    /// the entry in `index`.
    pub addr: Option<Address>,
    /// The document state a refused edit was typed against (skep #442).
    ///
    /// `arrangement_moved`'s alone, beside `current`: the frame's `as_of`,
    /// echoed, so a client holding several frames on one document knows
    /// which state the refused one named. Filled by M5's six
    /// `ArrangementMoved` verdicts — the five in-place edits' and the edit's,
    /// under either of its names — and nothing else.
    pub as_of: Option<Seq>,
    /// The position the refused edit's document last changed its arrangement
    /// at (skep #442).
    ///
    /// `arrangement_moved`'s alone, beside `as_of`: the state the edit's
    /// positions would have to be true of — the newest the writer must read
    /// before placing its text again. Filled with `as_of`, and by the same
    /// six verdicts.
    pub current: Option<Seq>,
    /// The figure of the budget a refused delivery met (ENG-2325).
    ///
    /// `too_many_items`'s on RETRIEVEV and RETRIEVEI alone, beside `fits`:
    /// `skep_retrieval::MAX_DELIVERY_ITEMS` where the delivery passed it in
    /// positions, [`Response::MAX_ANSWER_BYTES`] where it did in bytes. Every
    /// other refusal of that code says nowhere.
    ///
    /// [`Response::MAX_ANSWER_BYTES`]: crate::Response::MAX_ANSWER_BYTES
    pub budget: Option<u64>,
    /// How many of the positions a refused delivery's request names, from the
    /// first, that budget lets by (ENG-2472): what the reader asks for next.
    ///
    /// Filled with `budget`. It is counted over the request's own spans, end
    /// to end in the order sent, a withheld ispan at its width and a position
    /// that holds nothing as one. It is a hint (ENG-2473): it speaks for the
    /// one budget named, and says nothing where it is 0 or no fewer than were
    /// asked. It is [`FaultSite::MOST_FITS`] at most, whatever the count: one
    /// span may name any number of positions past a document's end, and a
    /// smaller count is still one the budget lets by.
    pub fits: Option<u64>,
}

impl FaultSite {
    /// The most [`FaultSite::fits`] says: 2^53 − 1, the largest whole number a
    /// client whose numbers are doubles reads as it was written (DAEMON-1099).
    pub const MOST_FITS: u64 = (1 << 53) - 1;

    /// Returns the site of a delivery refused at `budget`, which lets by
    /// `fits` of the positions asked.
    pub(crate) fn of_delivery(budget: u64, fits: &Nat) -> FaultSite {
        let fits = u64::try_from(fits).map_or(FaultSite::MOST_FITS, |fits| fits.min(FaultSite::MOST_FITS));
        FaultSite { budget: Some(budget), fits: Some(fits), ..FaultSite::default() }
    }
}

/// The deduped union of every store error variant plus M10's own (§5).
///
/// Flat and `Copy`, keyed by the disposition table. Built mechanically: each
/// store error enum lowers to `(RejectCode, Option<FaultSite>)` via the
/// `Lower` trait, whose one table of impls is the `lower` module's.
///
/// `Hash`, so a caller may key by it: per-code counters are the first thing
/// a transport instruments this surface with, and only this crate can supply
/// the impl. Not `#[non_exhaustive]`, for [`Op`]'s reason.
///
/// [`Op`]: crate::Op
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RejectCode {
    // ── M10-originated ──
    /// A write under a session that resolves to no principal.
    Unauthenticated,
    /// A frame that never parsed, or an op handed to the other dispatch table.
    Malformed,
    /// The transaction could not be made durable, and nothing of it stands.
    Durability,
    /// The kernel could not turn the staged records into journal frames.
    TxnUnencodable,
    /// The transaction encodes past the journal's per-transaction budget.
    TxnOverBudget,
    /// The kernel has halted its write paths.
    Poisoned,
    // ── registration / residence (M3/M5/M7/M8; the content queries and this
    //    crate's own checks raise some too) ──
    /// A write's home is not a registered document.
    HomeNotRegistered,
    /// A document the request names is not a registered document.
    DocNotRegistered,
    /// A source the operation reads is not a registered document.
    ///
    /// Also the edit's, under either of its names, `edit` and
    /// `set_arrangement` (the landing lane; skep #764, #1082): the head the
    /// merge was composed on, on every draft, or the base to record, names
    /// no registered document — asked ahead of the chain, as the shot asks
    /// its base's (PUB-6.37) — or the origin of an ispan one of its changes
    /// places does, that change named in `site.index`.
    SourceNotRegistered,
    /// A delegated prefix's parent is not a registered entity.
    ParentNotRegistered,
    /// An emit's type names no registered coverage class.
    NotRegistered,
    /// The link an edit supersedes is not resident.
    OriginalNotResident,
    /// A supersession claim's `old` or `new` is not a resident link.
    EndpointNotResident,
    // ── M3 namespace / authority ──
    /// The caller is not the effective owner (ω) the write requires.
    NotOwner,
    /// A document mint's target is not a registered account.
    NotAnAccount,
    /// A well-known creation names the system account, which creates none.
    ///
    /// It is M3's own refusal (`CreateDocumentError`'s first variant), under
    /// the name the daemon's door refuses the same request by, its
    /// `system_account_no_well_known` token: the system account's slots are
    /// its own table, seeded at genesis (the mailbox design §2). The door
    /// answers first on every dispatched path, so a client meets the door's
    /// refusal and never this code, which answers a caller that reaches the
    /// store without that door. Permanent by the catch-all: no state admits
    /// the request.
    SystemAccountNoWellKnown,
    /// The inc gate refused a mint, a defect no store state reaches.
    Gate,
    /// The delegator id names no principal.
    DelegatorUnknown,
    /// A delegation's new id is already carried by a principal.
    DuplicateId,
    /// The delegator's prefix is not a strict ancestor of the new prefix.
    NotAncestor,
    /// The delegator is not the effective owner (ω) of the new prefix.
    NotAuthorized,
    /// A delegated prefix is not account-tier.
    NotAccountTier,
    /// A principal already sits strictly under the new prefix.
    NotTopDown,
    /// A delegated prefix is not the namespace's next address.
    NotNextForm,
    /// A delegated prefix or an admitted node address is not T4-valid.
    NotValid,
    /// An admitted node address is not node-level.
    NotNode,
    /// A delegated prefix or an admitted node address has too many components.
    TooDeep,
    /// An admitted node address lies outside the bootstrap lineage `[1]`.
    NotDescendantOfBootstrap,
    /// The delegated prefix or the admitted node is already allocated.
    NotFresh,
    // ── M5 arrangement ──
    /// An insert carries no values.
    EmptyContent,
    /// The content store refused a write; every cause lowers to this one code.
    Content,
    /// A copy spec's source arranges no content.
    EmptySource,
    /// A copy spec's span is not an ordinal V-span.
    NotOrdinalVSpan,
    /// An address a placed ispan names holds no stored value.
    ///
    /// An edit's change that places such an ispan is named in `site.index`.
    DanglingSource,
    /// A placement exceeds its ispan budget, or a write would leave an ispan list
    /// longer than a list may be.
    ///
    /// Two causes, one code. THE PLACEMENT: the ispans one request places —
    /// a copy's, a reinstate's, a shot's, or an edit's counted over all its
    /// changes together — exceed M5's `MAX_PLACED_ISPANS`; the rejection
    /// names no site and carries no detail. THE LIST: the write, whatever it
    /// places, would leave a document's ispan list longer than M5's
    /// `MAX_LIST_ISPANS` (M5's `ListTooLong`, on every write that can grow a
    /// list); `site.addr` names the document whose list it is and `detail`
    /// states the count the write would have left beside the cap, so a
    /// rejection that carries a site is the list's and one that carries none
    /// is the placement's. Neither writes anything.
    TooManyIspans,
    /// A publish shot exceeds one of its two re-insert budgets.
    ///
    /// Two causes, one code. The distinct positions the draft-native ispans
    /// name exceed M5's `MAX_REINSERTED_VALUES` — arithmetic on the request,
    /// asked first, which discloses nothing about what exists. Or, inside
    /// that budget, the units those positions would be staged as — an atom,
    /// or a whole run of single bytes, two records each — exceed M5's
    /// `MAX_REINSERTED_UNITS`: counted off the stored values of the named
    /// drafts, which M5's ω has found the caller's own, so it tells the
    /// caller of content it may read and of nothing else. Neither stages a
    /// record. The store's own message says which (M5's `TooManyValues` and
    /// `TooManyUnits`); the wire carries the code alone, and a client tells
    /// them apart by the figures the price read answers. Its own leaf
    /// rather than a ride on `TooManyIspans`: the re-inserted values are
    /// I-adjacent and coalesce, so a shot refused here may place a single
    /// ispan. Permanent by the catch-all, for `TooManyIspans`'s reason: a shot
    /// cannot be split to meet it.
    TooManyValues,
    /// The net placement is empty, or a reinstate names no ispan.
    ///
    /// Also an edit's: a request of no change that records no base and
    /// carries no merge, naming no site, and a change that removes nothing
    /// and places nothing, named in `site.index`.
    EmptyResult,
    /// A delete's start names no arranged content position.
    ///
    /// Also the start of an edit's change that removes, named in
    /// `site.index`.
    NotArranged,
    /// A position or range lies outside the bounds its operation admits.
    ///
    /// An edit's change whose positions do is named in `site.index`.
    OutOfBounds,
    /// An in-place edit typed against an older state of its document (skep
    /// #442).
    ///
    /// The seven edits — `insert`, `delete`, `copy`, `reinstate`,
    /// `rearrange`, `edit` and `set_arrangement`
    /// — each name the document state their positions are true of (`as_of`);
    /// where the document's content arrangement last changed at a position
    /// past it, M5 refuses the edit behind `published_target` and ahead of
    /// every shape check, so a stale frame meets this code and never
    /// `out_of_bounds`. Carries `site.as_of`, the typed state echoed, and
    /// `site.current`, the position of that last change. Permanent by the
    /// catch-all: the same frame can never land, and the act that does is
    /// another frame, typed against a fresh read. A link write homed in the
    /// document moves no arrangement and so never raises it.
    ArrangementMoved,
    /// A width is zero.
    EmptyWidth,
    /// A rearrange holds neither three cuts nor four.
    BadCutCount,
    /// A rearrange's cuts are not strictly ascending.
    ///
    /// Also an edit's change that begins before the change before it ends,
    /// named in `site.index`: the changes are ascending and apart in the
    /// coordinates of the typed state.
    NotAscending,
    /// A rearrange's document has an empty content subspace.
    EmptyContentSubspace,
    /// A `version`'s caller names no registered principal.
    NotAPrincipal,
    /// A cross-owner fork whose forker's prefix is not a registered account.
    NodeTierCrossOwner,
    /// A link being seated is not a full element position in the link subspace.
    NotLinkAddress,
    /// A link being seated is not homed in the document it is seated in.
    NotHomeLink,
    /// The link is already seated in its document's link subspace.
    AlreadySeated,
    /// A position, span or cut is not in the content subspace.
    ///
    /// Also the I-span form's shape fault on a link write (W6 (a)): a span
    /// of a `make_link` slot or an `edit_link` successor slot that is no
    /// content I-span — its start no content-subspace element position, or
    /// its width no ordinal displacement — by slot and index, as the read by
    /// identity names a span whose start is no element position.
    NotContentSubspace,
    // ── M5 arrangement: the version-chain model's three write-path
    //    refusals (PUB-kickoff D2b). Each is a permanent class (PUB-8.3's
    //    idiom); the faces are pinned verbatim at PUB-2.11's table and are
    //    the client's to render, keyed on the code (PUB-6.7) —
    //    `private_source_versionless`'s splitting on the flag the client
    //    itself sent, the code staying one. ──
    /// PUB-2.11: an in-place arrangement edit on a published target.
    ///
    /// The edits are `insert`, `copy`-into, `reinstate`, `delete` and
    /// `rearrange`; a declared deposit at fresh positions is the one insert it
    /// admits (PUB-2.59, PUB-9.13).
    PublishedTarget,
    /// PUB-2.7: a private `version` of a published source the caller owns.
    ///
    /// It is the explicit-`false` arm; absent inherits (PUB-2.8).
    PrivateVersionOfPublished,
    /// PUB-2.9: a `version` on a private source the caller owns.
    ///
    /// Whatever the flag: private documents are versionless. Also the publish
    /// shot's refusal on a private document: a shot appends a version, and
    /// the face is this code's `true` arm — publishing means minting a
    /// separate edition.
    PrivateSourceVersionless,
    // ── M5 arrangement: the publish shot. The source gate's `withheld` is
    //    the one code here whose disposition is not `Permanent`: it is
    //    `Reorder` in every cell (PUB-8.4, PUB-8.6), names the withheld
    //    document in `site.addr` and carries no `detail` (PUB-8.5). The four
    //    request-shape refusals beside it are the shot's, permanent, and
    //    `BadIspan` is the write by identity's too. ──
    /// PUB-6.23 / PUB-8.1 / PUB-8.4: a shot's ispan windows an unreadable origin.
    ///
    /// The shooter may not read that origin, and `site.addr` is its document.
    /// The front door's two consults answer it too, naming the first
    /// unreadable document a read names or derives, or a write reads.
    Withheld,
    /// A supplied ispan is not a content ispan of its stated origin.
    ///
    /// Address arithmetic on the request; discloses nothing about what exists.
    /// An edit's change that places such an ispan is named in `site.index`.
    BadIspan,
    /// The base is neither the document nor a member of its chain (PUB-2.37).
    ///
    /// Also the edit's, under either of its names (the landing lane; skep
    /// #764): the head the
    /// merge was composed on, or the base to record, is no member of the
    /// chain the draft's recorded base lies in, or of its fork's source's
    /// document.
    BaseNotInChain,
    /// The base is absent while the document already has a member.
    ///
    /// The birth shape names nothing to land under once the chain has opened
    /// (PUB-2.34). The document itself named as the base is no case of this:
    /// the shot lands as the first member's daughter, or is refused
    /// [`RejectCode::HeadMoved`] where the request sets `require_head`.
    BaseSuperseded,
    /// The base extent exceeds the base's current content count.
    ///
    /// Also the edit's, under either of its names: the head's extent as read
    /// at the compose, on a draft with a chain, or the base's to record,
    /// past that member's current count.
    BaseExtentTooLarge,
    /// An edit naming a head into a fork whose source is not that head, the
    /// landing `set_arrangement` sends (the landing lane; the owner's ruling
    /// N4 and its precision P5; skep #764).
    ///
    /// The destination has no recorded base and its source — the surface a
    /// `version` minted it sharing, immutable — is a published surface
    /// other than the frame's `head`: a landing composed on that head would
    /// hold the head's words under a source the board still names, so the
    /// recorded source would be false. `site.addr` is the source. Permanent
    /// by the catch-all: the source never moves; the act that exists is a
    /// fresh fork from the head, landed into. A fork whose source IS the
    /// head is admitted, gaining no base and no marker. Nothing is
    /// committed.
    ForkBaseMoved,
    /// An edit naming a base to record for a document the board records no
    /// base for, under either of its names (the landing lane; skep #764).
    ///
    /// A free-standing draft — one `create_new_document` or `fork` minted
    /// and never staged, an alternative of such a draft — and an admitted
    /// fork hold no record to move, so a frame carrying `base` has nothing
    /// to make true; sent without it, the frame lands and moves nothing.
    /// Permanent by the catch-all: no reissue of the same frame records a
    /// base. Nothing is committed.
    NoBaseToRecord,
    /// An edit's merge naming an unstamped position, under either of its
    /// names (skep #870).
    ///
    /// The board stamped no such marker on the document at it (the landing
    /// lane).
    /// A merge naming `at` puts back a marker the board stamped on the
    /// draft since its base last moved at a publication of it — the same
    /// sides, the frame's head pair and that position — as it stood. Any
    /// other position, or one carried beside no `head` or no `base`, would
    /// make the marker's `at` a position where nothing landed, so it is
    /// refused. Permanent by the catch-all: a stamp is made by a landing or
    /// a stage alone, and a publication of the draft ends them, so no
    /// reissue of the same frame lands; the act that exists is the merge
    /// landed anew, `at` absent. Nothing is committed.
    MarkerNotRestorable,
    /// A draft-native ispan of the shot is already published (the link-sets
    /// design §5.7's twin fence).
    ///
    /// Its I-span overlaps a span a correspondence record homed in the ispan's
    /// own draft — the rendering draft, or one of the family's other drafts
    /// — already names as its `from` — any part of it — so the words were
    /// re-inserted by an earlier shot, and `site.addr` is the member that
    /// shot minted them into, the record's `to`'s member. Permanent by the
    /// catch-all: the record stands for good, so the same request can never
    /// land; the act that exists is a shot re-composing the ispan by reference
    /// to the published words. Nothing is committed.
    AlreadyPublished,
    /// A re-windowed draft no longer arranges an ispan's identity at the kept
    /// place the shot carries for it in that draft (the link-sets design
    /// §5.7's re-window, of every named draft at its own places).
    ///
    /// Since the client read the place — the V-position the ispan held in
    /// that draft when the request was composed, carried in `places` for the
    /// rendering draft or in its `also_places` entry for a draft `also`
    /// names — the draft moved the ispan, split it, deleted it, or arranges it
    /// elsewhere or in another order, so the fresh ispan cannot be put where
    /// the draft's own words were; `site.index` is the `ispans` entry and
    /// `site.addr` the draft that no longer honours the place. Permanent by
    /// the catch-all: the same request can never land — the act that exists
    /// is a re-read of that draft and a request with its places composed
    /// afresh. Nothing is committed.
    KeptPlaceMoved,
    /// A kept place stands beside an ispan of published identity the shot does
    /// not mint — a stray ispan of the document's own, or another document's
    /// words, re-composed by reference to a correspondence record's
    /// published words — and no record the caller may read, wherever homed,
    /// names that identity whole as its `to` (the link-sets design §5.7's
    /// stray places).
    ///
    /// The records the caller may read covering the ispan's span leave a gap,
    /// or there is none: the identity was minted from words no readable
    /// record names, or the client mis-read the records. `site.index` is the
    /// `ispans` entry and `site.addr` the draft being re-windowed at the place
    /// — the rendering draft, or a draft `also` names whose `also_places`
    /// entry carries it. Permanent by the catch-all: a record names fresh
    /// identity once, at the publication that minted it, so no later commit
    /// can cover the span — the act that exists is a re-read of the records
    /// and an ispan re-composed by them. Nothing is committed.
    StrayPlaceUnrecorded,
    // ── M7 link ──
    /// A `Resolve` V-spec fails its well-formedness check.
    IllFormedSpec,
    /// A link slot is over a per-slot budget.
    SlotTooLarge,
    /// A make_link's type slot is empty as given.
    EmptyTypeResolution,
    /// An emit's span counts violate its class's registered shape.
    ShapeViolation,
    /// A type slot lands in the retraction class, which only `nullify` writes.
    RetractionClass,
    /// An emit's type is not address-denoting.
    NonAddressDenotingType,
    /// A nullify's target is not a resident link.
    BadTarget,
    /// A supersession claim names one link as both `old` and `new`.
    SelfSupersession,
    /// An edit's successor link is ill-formed.
    IllFormedSuccessor,
    /// A type slot breaks a sole-writer fence or the DC guard's claim schema.
    DcViolation,
    // ── M7 link: the publication's deposits (the link-sets design §5.7's
    //    validation (3)–(6) and (4′); lane S3 and the merge bridge lane).
    //    Each is
    //    permanent, carries its entry's index in `site.index`, and the five
    //    that name a cause carry it as `detail`, `head_moved` naming the
    //    trunk's head in `site.addr` beside the index and a record's link its
    //    type. The last two name no
    //    entry: the edition claim's own names the edition in `site.addr`,
    //    and `require_head`'s the trunk's head. ──
    /// A `links` entry's home is neither the tag `member` nor a published
    /// document of the caller's.
    ///
    /// A private document, a member `E.j`, an unregistered address, or the
    /// tag `edition` with no mint. A home of another's answers `not_owner`
    /// naming it instead.
    LinkHomeRefused,
    /// A `links` entry's `old` is refused.
    ///
    /// `detail` names which: `absent`, `public` (not homed in a private
    /// document), `retracted`, `not_owner`, or `superseded` — by an active
    /// claim of the caller's naming a public successor that covers the
    /// entry's published spans, or, where `old` is itself a successor, its
    /// own original so superseded.
    OldRefused,
    /// A second `links` entry of one request names one original.
    ///
    /// `site.index` is the second entry.
    DuplicateOriginal,
    /// A `links` entry's stored type slot names the read-with type.
    ///
    /// A publication writes a read-with through its `read_with` member
    /// alone, the one door with the presence check.
    ReadWithInLinks,
    /// A `links` entry's type slot names a type whose link is a record that
    /// the board judges: a key's, a registry's or the owner's line past the
    /// check for secrets, alone or beside any other type.
    ///
    /// Such a link is written by a `make_link` of its own, where its record is
    /// judged. `site.index` is the entry and `site.addr` the type. The daemon
    /// raises it, since no store knows which types those are. Permanent: it
    /// is a fact of the request alone.
    RecordInLinks,
    /// A `retract` entry is refused.
    ///
    /// `detail` names which: `absent`, `not_owner`, `not_published` (the
    /// target is not homed in a published document of the caller's), or the
    /// target's class, which the `nullify` class refuses to retract — the
    /// daemon's own cell: `audit_view` (the audit-view class),
    /// `not_retraction` (a credential-typed target), `not_revocation` (a
    /// grant).
    RetractRefused,
    /// An `originals` entry — the private rider's, naming an original the
    /// commit ends (the link-sets design §5.7 (vi′)) — is refused.
    ///
    /// `detail` names which: `absent`, `not_owner`, `public` (homed in a
    /// published document), `duplicate` (a second entry naming one original,
    /// the second's index), `not_content_span` (a rest span that is no
    /// content I-span), `too_large` (the rest past the slot budget),
    /// `fenced_type` (the original's type a class the open surface never
    /// writes, so no fresh mark of it over a rest), `rest_outside` (a rest
    /// span within no content span of the original's ends), `unclaimed` (no
    /// active claim of the caller's names the original as `old` and a mark
    /// of this request's `retract` list as `new`), or the target's class the
    /// daemon's own cell refuses, as `retract_refused` carries it:
    /// `audit_view`, `not_retraction`, `not_revocation`. An original already
    /// retracted is SKIPPED, never refused.
    OriginalRefused,
    /// A `read_with` entry is refused.
    ///
    /// `detail` names which: `not_registered`, `not_document` (a member),
    /// `not_owner`, or `not_published`.
    ReadWithRefused,
    /// A `supersede` entry is refused (the merge bridge lane, brief A).
    ///
    /// `detail` names which: `head_moved` (a member stands and the base is
    /// not the trunk's head, so the shot would mint the base's daughter and
    /// not the trunk's next member — the list refused whole, `site.index`
    /// the first entry and `site.addr` the trunk's head, ahead of every
    /// entry's own check), `not_member` (the daughter is no registered
    /// version member of `doc`'s own chain — the trunk itself, a document or
    /// member outside the chain, an element address, a member not yet
    /// minted, or any entry at the mint form), `base` (the daughter is the
    /// member the shot appends to), or `duplicate` (a second entry naming
    /// one daughter, the second's index). A daughter a claim of the caller's
    /// own already names is SKIPPED, never refused. Permanent by the
    /// catch-all: the head never moves back, so the client composes again
    /// on the head `site.addr` names.
    SupersedeRefused,
    /// The document form carries `claim: true` and `doc` already holds a
    /// member (the link-sets design §5.7; skep #692).
    ///
    /// The edition claim is a first version's alone: it is written in the
    /// same commit as the edition's first member — the one the mint form
    /// mints, or the one the document form publishes into an edition holding
    /// no member yet. `site.addr` is the edition, `detail` `member_stands`.
    /// Permanent by the catch-all: the member stands for good, so the same
    /// request never lands; the act that exists is the shot without its
    /// claim. Nothing is committed.
    ClaimRefused,
    /// The publication sets `require_head` and the trunk has moved past its
    /// base.
    ///
    /// A member stands and the base is not the trunk's head — an older
    /// member, a daughter, or the document itself — so the shot would mint
    /// the base's daughter, and the request asks to be the trunk's next
    /// member or nothing. The whole publication is refused: `site.addr` is
    /// the trunk's head, and no `index` and no `detail` ride the code.
    /// Without the flag the shot lands as the daughter, and a `supersede`
    /// list beside it answers `supersede_refused`, its `detail` this code's
    /// word. Permanent by the catch-all: a head never moves back, so the
    /// client composes again on the head `site.addr` names. Nothing is
    /// committed.
    HeadMoved,
    /// A publication's in-lock reads are priced past their budget (the
    /// link-sets design §5.7, EVERY IN-LOCK READ IS BOUNDED BY A REFUSAL
    /// AHEAD OF THE LOCK; lane S4).
    ///
    /// The daemon's own cell, raised ahead of its serialization lock off a
    /// lock-free snapshot: the caller's link-holding home count — the
    /// homes under its seat that the caller may read, and no other — ×
    /// (`links` + `originals` + `read_with` + `supersede` entries), plus
    /// the re-window's steps — per draft the commit re-windows, its content
    /// ispans and the pieces its lists place, summed
    /// — plus the twin fence's stab per re-inserted ispan and the existence
    /// walk's lookup per ispan placed by reference, past M7's
    /// `MAX_PUBLICATION_READS` — the reads the composite makes under the
    /// lock, bounded before it is taken — or the first of those terms
    /// alone, the homes × the entries, past M7's
    /// `MAX_PUBLICATION_ENTRY_READS`; or the bytes the commit would stage
    /// past the kernel's transaction budget. `detail` names each bound
    /// passed with its figures — the entries' reads and their budget, the
    /// price's five read terms, their total and the budget, the staged
    /// bytes and theirs — `site` nothing. Permanent by the
    /// catch-all: the same board prices the same request the same, so the
    /// act that exists is a narrower request — fewer entries, or fewer
    /// places. Nothing is committed and no lock was taken.
    PublicationOverBudget,
    // ── M6 content/provenance read (MalformedSpan also covers
    //    RetrieveError::MalformedSpec; the last four are M6's own budget
    //    refusals — two for COMPARE, whose join squares in the request, one
    //    for FINDDOCSCONTAINING, whose coverage is the multiplier it applies
    //    to two world-sized scans, and one for RETRIEVEV, whose delivery is
    //    sized by a virtual extent no request field prices; none refuses
    //    the way to a span, a descent of the ispan-list, and `TooManyItems`
    //    is the line read's walk refusal as
    //    well. The line read's two position faults are `NotContentSubspace`
    //    and `RangeNotPresent`, by index. This crate raises `TooManyItems`
    //    for RETRIEVEI too, on its spans' widths) ──
    /// A span's start subspace is neither the content nor the link subspace.
    NoSuchSubspace,
    /// A real subspace has no occupied positions.
    EmptySubspace,
    /// A span's depth is not its subspace's common depth.
    DepthIncompatible,
    /// A span names positions not all currently bound.
    ///
    /// Also a line read's listed position outside its document's positions
    /// and the one past its end, by `site.index`.
    RangeNotPresent,
    /// A span fails span well-formedness; `site.fault` says how.
    MalformedSpan,
    /// A COMPARE operand's resolution or walk exceeds its budget.
    TooManyBlocks,
    /// A COMPARE join runs past its correspondence budget.
    TooManyPairs,
    /// A FINDDOCSCONTAINING resolution or walk exceeds its budget.
    TooMuchCoverage,
    /// A delivery, or the walk behind it or a line read, exceeds its budget.
    TooManyItems,
    // ── M8 link discovery read (the last two are M8's own budget refusals —
    //    one for the arrangement ispans a request materializes or joins
    //    against, one for the spans a RETRIEVEENDSETS answer carries; the
    //    one before them is a paged read's, a continuation of a moved
    //    draft) ──
    /// No visible link occupies the address, or the slot is past its arity.
    NotALink,
    /// A region span is not the shape a content V-span takes.
    ///
    /// Also a paged read's continuation that names an arrangement other
    /// than its document's own or the member it floated to, or whose region
    /// does not begin where its go-on says the rest does — the image's, the
    /// projection's and the discoverability read's — and a paged COMPARE's
    /// whose go-on names no place its operands hold, or an arrangement that
    /// is not the one read there. On the discoverability read the shape is
    /// asked in either subspace: its region may name link V-spans after its
    /// content ones.
    BadRegion,
    /// A paged read's continuation names a state its arrangement has left.
    ///
    /// The go-on a page hands back names the arrangement the page was read
    /// from and that arrangement's `arranged_at`; where the arrangement
    /// takes in-place edits — a draft's, a private document's — and its
    /// `arranged_at` has moved, the continuation is refused, nothing
    /// answered, so no page set holds two states: the image's, the
    /// projection's and the discoverability read's. A paged COMPARE's is
    /// refused where any arrangement either operand reads has changed since
    /// its first page. Carries `site.addr`, the
    /// document read, or of a COMPARE the one that moved. Permanent by the catch-all: a position only rises, so
    /// the same continuation is never answered, and the act that is
    /// answered is another request, the read begun again from its first
    /// page.
    PageMoved,
    /// A read would materialize or hold more arrangement ispans than its budget.
    ///
    /// The region family's, past M8's ispan budget over the ispans its region
    /// resolves, and the delete preview's, past M5's placing budget over the
    /// ispans it holds in one request. Never an `image`'s, a `project`'s or a
    /// `discoverable_from`'s for the ispans its region resolves: each answers
    /// them in pages and reaches each span by a descent of the ispan-list.
    /// The pointwise pair raises it only for a link whose own coverage is
    /// past the read's join budget against one ispan.
    ImageTooLarge,
    /// A RETRIEVEENDSETS answer would carry more spans than its budget.
    EndsetsTooLarge,
}

/// The fixed detail a `Gate` rejection carries (§5).
///
/// Its words name a corrupted frontier, an operator condition. M3 documents
/// `MintError::Gate` as defensive: no store state reaches it, corrupted or
/// not, and it fires only if a mint's own structural gate regresses — a
/// defect in the minting code — and never on a well-formed request against a
/// healthy store.
const GATE_DETAIL: &str = "inc-gate tripped: corrupted frontier — operator condition";

/// The code's two per-code policies (§5), each a total lookup off the code.
///
/// They are the disposition, public, and the standing explanation
/// [`Rejection::classified`] attaches.
impl RejectCode {
    /// Returns the code's disposition: a single total lookup off it (§5).
    ///
    /// It answers exactly the explicit `Reorder`/`Retry`/`Halt` cases and
    /// defaults everything else to `Permanent` (the catch-all is the designed
    /// shape here: a code absent from the table is `Permanent` by
    /// construction).
    ///
    /// Public because the disposition is documented as recomputable, and a
    /// hint nobody outside the crate can recompute is one a transport
    /// transcribes instead: a caller raising one of these codes on its own
    /// channel asks here and cannot drift from the row
    /// [`Rejection::classified`] applies.
    ///
    /// Named `Permanent` calls (not left to the catch-all by accident — §5):
    /// `NotRegistered` (genesis-immutable registry), `NotFresh` (append-only
    /// allocations), `Gate` (a minting defect, which its detail calls store
    /// corruption), `TxnOverBudget` (M2's per-transaction byte budget — no
    /// retry shrinks a transaction; the client splits it) and
    /// `PublicationOverBudget` beside it (the daemon's budget on a
    /// publication's in-lock reads — its homes' entries, its re-window's
    /// steps, its fence's stabs and its ispans placed by reference — and on
    /// the bytes it would stage: the same board prices the same request
    /// the same; the client narrows it), `HeadMoved` (the trunk's head never
    /// moves back to the base the request names; the client composes again
    /// on the head), `TxnUnencodable`
    /// (a record M2 could not frame, its serializer refusing it or the frame
    /// cap — the same request re-presented stages the same record), the
    /// recovery-steering `NotNextForm` (re-derive via `NextAccountPrefix`, a
    /// *different* request), and the version-chain model's three refusals
    /// `PublishedTarget` / `PrivateVersionOfPublished` /
    /// `PrivateSourceVersionless` (PUB-8.3's "permanent class": publication
    /// never transitions, PUB-1.9, so the same request can never land — the
    /// act that does is another request, the one the face names).
    ///
    /// `Withheld` is `Reorder` in every cell (PUB-8.4, PUB-8.6): the one
    /// filling event is a later grant commit, and the wire token stays
    /// `reorder` wherever no such event can exist — the face derives the
    /// honest answer. The conservatively-`Permanent` state-dependent codes
    /// (`NotArranged`, `OutOfBounds`, `EmptySource`, `EmptyContentSubspace`,
    /// `RangeNotPresent`, `EmptySubspace`, `DelegatorUnknown`,
    /// `NotAPrincipal`, …) are the documented heuristic split of Open build
    /// decision 7.
    pub fn disposition(self) -> Disposition {
        match self {
            RejectCode::Poisoned => Disposition::Halt,
            RejectCode::Durability => Disposition::Retry,
            RejectCode::BadTarget
            | RejectCode::DocNotRegistered
            | RejectCode::HomeNotRegistered
            | RejectCode::SourceNotRegistered
            | RejectCode::NotAnAccount
            | RejectCode::OriginalNotResident
            | RejectCode::EndpointNotResident
            | RejectCode::ParentNotRegistered
            | RejectCode::Withheld => Disposition::Reorder,
            _ => Disposition::Permanent,
        }
    }

    /// Returns the code's standing explanation, if it carries one (§5).
    ///
    /// It is the second total lookup off the flat code, beside
    /// [`RejectCode::disposition`]. A code whose meaning is the same sentence
    /// every time it fires carries that sentence here rather than at
    /// whichever call site happened to raise it; everything else carries no
    /// detail unless a call site threads one (`Rejection::with_detail`).
    ///
    /// `Gate` is the one such code: its sentence names store corruption — an
    /// operator condition — though only a minting defect reaches it, and
    /// never client error.
    fn fixed_detail(self) -> Option<&'static str> {
        match self {
            RejectCode::Gate => Some(GATE_DETAIL),
            _ => None,
        }
    }
}

impl Rejection {
    /// Builds a classified rejection, both per-code policies applied (§5).
    ///
    /// Both come off the flat code: the disposition from
    /// [`RejectCode::disposition`], and the standing explanation the code
    /// carries by policy, when it carries one.
    ///
    /// Public for the reason [`RejectCode::disposition`] is: a caller that
    /// raises one of M10's codes on its own channel builds it here and gets
    /// the whole classification, rather than transcribing half of it and
    /// drifting from the rows every other rejection of that code is given.
    pub fn classified(kind: OpKind, code: RejectCode, site: Option<FaultSite>) -> Rejection {
        let detail = code.fixed_detail().map(str::to_string);
        Rejection { op: kind, code, disposition: code.disposition(), site, detail, io_kind: None }
    }

    /// Attaches a detail message (§5).
    ///
    /// The `Durability` arm threads the underlying `io::Error` text so an
    /// operator sees the cause behind the `Retry` hint.
    pub(crate) fn with_detail(mut self, d: String) -> Rejection {
        self.detail = Some(d);
        self
    }

    /// Attaches the I/O kind behind a `Durability` refusal.
    ///
    /// It is `with_detail`'s shape, for the member beside `detail`. Called at
    /// one site outside the tests, the `Durability` arm of `lower_txn`, which
    /// is what keeps [`Rejection::io_kind`]'s "`Some` on exactly the
    /// rejections `lower_txn` builds from `TxnError::Durability`" true.
    pub(crate) fn with_io_kind(mut self, kind: io::ErrorKind) -> Rejection {
        self.io_kind = Some(kind);
        self
    }
}

/// Formats an operator-facing line for the rejection.
///
/// The line names the op that was refused, the authoritative code, the
/// advisory disposition, and the detail when the rejection carries one. Not
/// the I/O kind: the detail already carries the OS text, and the kind is the
/// daemon's to read and put into words of its own ([`Rejection::io_kind`]).
///
/// The codes render through their own `Debug` spelling, not a table of wire
/// strings: the wire vocabulary is the transport's (skep-core's `code_name`,
/// pinned against `docs/wire.md`), and a second vocabulary here would be a
/// second thing to keep in step. A caller that needs the wire string reads
/// `code`, which is authoritative.
impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} rejected: {:?} ({:?})", self.op, self.code, self.disposition)?;
        match &self.detail {
            Some(d) => write!(f, ": {d}"),
            None => Ok(()),
        }
    }
}

/// Has no `source`: a rejection holds a classification, not the error.
///
/// The lowering table flattens each upstream error into a [`RejectCode`] and
/// a [`FaultSite`], so a rejection holds a classification rather than the
/// error it came from — there is nothing to return.
impl std::error::Error for Rejection {}

/// Returns a bare `Rejection` for dispatch arms (§5).
pub(crate) fn rejection(kind: OpKind, code: RejectCode) -> Rejection {
    Rejection::classified(kind, code, None)
}

#[cfg(test)]
mod tests;
