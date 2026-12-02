//! §Public interface — the plain values the reads take and return: the
//! windowing pair ([`Cursor`]/[`Window`]), the paged reads' go-on and their
//! pages ([`GoOn`]; [`ImagePage`], [`ProjectPage`], [`DiscoverablePage`]),
//! the count by home
//! ([`HomeCounts`]), the retracted-links read's rows ([`LinkRow`]/
//! [`LinkRows`]), a page of links' values ([`LinkValueRow`]/
//! [`LinkValuePage`]), the whole find's one refusal ([`TooManyLinks`]),
//! the lineage and survival reports
//! ([`SupClaim`]/[`OrphanReport`]) with the preview's counted work
//! ([`PreviewWork`]), and the two typed rejections
//! ([`QueryError`] for the query surface, [`OrphanError`] for the
//! delete-orphan preview). M8 journals nothing, so none of these serialize.
//! The four-set request, whose slots carry the descriptor family's logic,
//! lives with that family in `descriptor`.

use std::error::Error;
use std::fmt;

use skep_address::{Address, Nat, SpanSet};
use skep_arrangement::Ispan;
use skep_kernel::Seq;
use skep_links::Link;

/// Windowing cursor (ASN-0108 W2/W3): `None` = ⊥ (start); `Some(a)` = resume
/// strictly past `a`. The whole continuation is this value, held by the
/// client; there is no server iterator and no cached list.
///
/// In ordinary use `a` is the ≺-max of a previous batch — a permanent link
/// address — but the windowing operations require nothing of it: any
/// `Address` resumes, because the cut is by key rather than by lookup. Each
/// states that where a caller meets it.
pub type Cursor = Option<Address>;

/// One window of an enumeration (ASN-0108). A plain record: its fields are
/// public and independent, and a caller may build one freely.
///
/// The windowing operations RETURN values that satisfy these relations,
/// where `n′ = max(n, 1)` is what the `n` asked for is clamped to (W9):
///
/// * `batch` is the first `min(n′, k)` links, in ascending address order, of
///   the read's answer strictly past the cursor, `k` being how many remain —
///   so it never holds more than `n′`;
/// * `next` is the ≺-max of the batch, or the cursor unchanged if the batch
///   is empty;
/// * `exhausted` holds iff `batch.len() < n′`, the terminal signal.
///
/// They are stated against `n′`, not the `n` asked for: at `n = 0` a window
/// holds at most one link, and an empty one reports exhaustion — the terminal
/// signal the clamp exists to keep. They are postconditions of
/// [`crate::window_v_on`]/[`crate::window_ftt_on`], not properties of this
/// type.
///
/// A PASS — windows drained from `None` to `exhausted`, each at its own
/// state — returns every link that matches throughout it, under one
/// predicate held fixed, exactly once (W4/W5). A link that begins to match
/// during the pass is returned only if it sorts past the cursor at the
/// moment it begins to match. Link addresses grow within a home but not
/// across homes, so a link minted mid-pass in a home that sorts behind the
/// cursor is not returned by that pass.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Window {
    pub batch: Vec<Address>,
    pub next: Cursor,
    pub exhausted: bool,
}

/// Where a paged read goes on, and the one state its pages are of.
///
/// A read that answers what fits hands this back beside its page, and the
/// continuation hands it in whole. It names the arrangement the page was
/// answered from and that arrangement's position, so a page set never holds
/// two states: a continuation is answered from `surface`, wherever the
/// document's readers float by then, and where that arrangement can change
/// in place — a draft's, a private document's — only while its
/// `arranged_at` is still the one named, [`QueryError::PageMoved`]
/// otherwise. A published document's arrangement and a member's take no
/// in-place edit, only a deposit past their end, so the prefix a page read
/// never moves (PUB-2.43) and their continuation is answered whatever has
/// landed since.
///
/// One value for every paged read — the image ([`crate::image_page_on`]),
/// the projection ([`crate::project_on`]) and the discoverability read
/// ([`crate::addressably_discoverable_from_on`]): `image_page_on` states the
/// rule a continuation is held to, and each read what its page holds. A
/// plain record, its fields public and independent as [`Window`]'s are.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GoOn {
    /// The next page's first ordinal.
    ///
    /// It is the V-ordinal the first ispan not answered sits at, in the
    /// subspace of the span that ispan belongs to: a content ordinal, or —
    /// for the discoverability read alone, whose region may name link spans
    /// — a link ordinal. A page ends at an ispan's reach, never inside one,
    /// so within one span it is the reach of the last ispan answered.
    pub at: Nat,
    /// The arrangement the page was answered from.
    ///
    /// It is the address the read named, or the trunk head a bare published
    /// document's readers floated to when the first page was read
    /// (PUB-2.53).
    pub surface: Address,
    /// M5's `arranged_at` of `surface` as the page read it.
    ///
    /// `None` where the board keeps none for it.
    pub arranged_at: Option<Seq>,
}

/// One page of an image ([`crate::image_page_on`]): a plain record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImagePage {
    /// The page's ispans, in the order the image answers them.
    ///
    /// Every one is whole, and there are at most [`crate::MAX_IMAGE_ISPANS`].
    pub ispans: Vec<Ispan>,
    /// Where the rest begins, or `None` where the page ends the image.
    ///
    /// It is the one way a caller tells a short page from the whole: `Some`
    /// exactly where the region resolves an ispan past the page's last.
    pub next: Option<GoOn>,
}

/// One page of a projection ([`crate::project_on`]): a plain record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectPage {
    /// The page's footprint: the positions, among the ispans the page read,
    /// whose address the link's coverage contains.
    ///
    /// A normalized set of depth-2 content V-spans. The pages' sets, unioned
    /// and normalized, are the projection over the region asked.
    pub set: SpanSet,
    /// Where the rest begins, or `None` where the page ends the projection.
    ///
    /// `Some` exactly where the region resolves an ispan past the page's
    /// last.
    pub next: Option<GoOn>,
}

/// One page of the discoverability read
/// ([`crate::addressably_discoverable_from_on`]): a plain record.
///
/// A page RETURNED by that read is one of three: `val` true and no `next` —
/// the page found a touch, and the read's answer is true; `val` false and no
/// `next` — the read's answer is false, every ispan of the region read, or
/// the link retracted; `val` false and a `next` — nothing found yet, and the
/// rest begins there. They are postconditions of the read, not properties
/// of this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoverablePage {
    /// Whether the page found a touch.
    pub val: bool,
    /// Where the rest begins, or `None` where the page ends the read.
    pub next: Option<GoOn>,
}

/// One count by home (the link-sets design §7, W10 (a)): the answer of
/// [`crate::count_v_by_home_on`]. A plain record: its fields are public and
/// independent, and a caller may build one freely.
///
/// A count RETURNED by that read satisfies these relations, where `n′ =
/// max(n, 1)` is what the `n` asked for is clamped to (W9, as a window's):
///
/// * `homes` is one row per home the walk reached and counted, in ascending
///   address order, each the home with the number of its DISTINCT links
///   touching the region at some v1 slot — a home holding none is absent,
///   and so is every home the request's `except` names, whatever it holds;
/// * the rows' counts sum to at least `n′` where `exhausted` is false, and
///   to the whole count under `n′` where it is true: the walk stops at the
///   home that fills its budget, counting that home whole, so the sum may
///   pass `n′` by one home's share and never by more;
/// * `exhausted` holds iff the sum is under `n′` — every readable,
///   unexcepted home was reached — the terminal signal.
///
/// They are postconditions of the read, not properties of this type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HomeCounts {
    pub homes: Vec<(Address, usize)>,
    pub exhausted: bool,
}

/// One row of the retracted-links read (the link-sets design §7, lane 7):
/// a link whose endsets touch the region, active or retracted, with the
/// POSITION of the commit that minted it and, where it is retracted, the
/// position of its EARLIEST retraction. Positions only, no time (the owner's
/// ruling B (3), 2026-10-28): the "as published" switch tests a link by
/// position, and how old it is stays `read_link`'s one time at the act. A
/// plain record: its fields are public and a caller may build one freely.
///
/// A row RETURNED by [`crate::find_links_v_history_on`] satisfies these
/// relations:
///
/// * `a` is a resident link homed where the reader may read, touching the
///   region at some v1 slot under the AUDIT view;
/// * `at` is M3's `minted_at(a)` — `None` for a link a build before the
///   position map minted;
/// * `retracted_at` is the least `minted_at` over the `[R]` records that
///   retracted `a`, across every home that retracted it (the owner's ruling
///   B (2)) — `None` where `a` is active, and `None` where every retraction
///   of it predates the position map, which the row cannot tell apart; the
///   RECORD's address is never carried, so a retraction homed where the
///   reader may not read crosses as its position alone (PUB-6.47's bound).
///
/// They are postconditions of the read, not properties of this type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LinkRow {
    pub a: Address,
    pub at: Option<Seq>,
    pub retracted_at: Option<Seq>,
}

/// One window of the retracted-links read: the answer of
/// [`crate::find_links_v_history_on`]. A plain record: its fields are public
/// and independent, and a caller may build one freely.
///
/// A window RETURNED by that read satisfies [`Window`]'s relations over its
/// rows' addresses — `links` is the first `min(n′, k)` rows, in ascending
/// address order, of the read's answer strictly past the cursor; `next` the
/// ≺-max of their addresses, or the cursor unchanged where there are none;
/// `exhausted` iff `links.len() < n′` — the cursor being a link address as
/// `window_v`'s is, so a pass drains the audit answer as a pass of
/// `window_v` drains the active one. A retracted link is a ROW of the pass,
/// never skipped: resuming past one resumes at the next row. They are
/// postconditions of the read, not properties of this type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LinkRows {
    pub links: Vec<LinkRow>,
    pub next: Cursor,
    pub exhausted: bool,
}

/// One row of a page of links' values: a link, its whole value, and the
/// position of the commit that minted it.
///
/// It is what a read of the link by its address answers the same reader at
/// the same state — M7's `readlink` of `a`, every slot whole and never
/// clipped, and M3's `minted_at(a)`, `None` for a link a build before the
/// position map minted. `link` is a link and never an option of one: a link
/// homed where the reader may not read is no row at all, so a page cannot
/// spell an absent link, and the count of its rows says nothing of the
/// links it left out. Positions only, as a row of the retracted-links read
/// carries them: no time, and nothing of the link's retraction. A plain
/// record: its fields are public and a caller may build one freely; these
/// are postconditions of the reads that return one
/// ([`crate::window_ftt_values_on`], [`crate::window_v_values_on`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkValueRow {
    pub a: Address,
    pub at: Option<Seq>,
    pub link: Link,
}

/// One page of links' values: the answer of [`crate::window_ftt_values_on`]
/// and of [`crate::window_v_values_on`]. A plain record: its fields are
/// public and independent, and a caller may build one freely.
///
/// A page RETURNED by either read satisfies these relations, where `n′` is
/// the `n` asked for held between 1 and [`crate::MAX_PAGE_ROWS`]:
///
/// * `links` is a PREFIX of the batch the plain window answers the same
///   request at `n′`, in its order, under the same reader: each row the
///   link at that address with its value. There are at most `n′` rows,
///   carrying at most [`crate::MAX_ANSWER_SPANS`] spans between them, and
///   every row is one the caller's own budget admitted;
/// * `next` is the address of the last row, or the cursor unchanged where
///   there is none;
/// * `exhausted` is SAID, never derived from the rows' count: it is true
///   exactly where the walk ran out of links short of `n′` and no budget
///   ended the page. Where a budget ended the page before a row, it is
///   false, and the next page begins with that row. So a page shorter than
///   the `n` asked is the last page only where it says so — the one place
///   this page and a plain [`Window`] differ;
/// * every member is taken over the rows the home rule admitted alone, so
///   none of them moves for a link the reader may not read.
///
/// One page breaks the second-to-last promise by saying nothing more: where
/// the caller's budget refuses the FIRST row a page would carry, the page
/// comes back with no row, its cursor unchanged and `exhausted` false. No
/// later page can pass that row, so the caller that set the budget owes its
/// reader a refusal there and never that page; each read says so.
///
/// They are postconditions of the reads, not properties of this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkValuePage {
    pub links: Vec<LinkValueRow>,
    pub next: Cursor,
    pub exhausted: bool,
}

/// The one refusal of [`crate::findlinks_ftt_on`]: the descriptor's answer
/// would name more links than [`crate::MAX_FOUND_LINKS`].
///
/// Raised before the answer is built — the read counts the keys it finds
/// and lifts none past the bound — and permanent for the request that drew
/// it at the state it read: the same descriptor is answered whole by
/// [`crate::window_ftt_on`]'s pages, which is what a caller refused here
/// reads instead. A refusal rather than a truncation, as every budget here
/// that names links is. A type of its own beside [`QueryError`]: the
/// descriptor family raises none of that surface's six, and this is the
/// only word the whole find has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooManyLinks;

impl fmt::Display for TooManyLinks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("find: the descriptor matches more links than one answer names; page it with the windowed read")
    }
}
impl Error for TooManyLinks {}

/// One supersession claim from the archival lineage (ASN-0125 EL11b): `old`
/// is the address it records as superseded and `new` the address it records
/// as superseding. Which stored slot holds which endpoint is M7's convention,
/// stated on its `assert_sup`; this record carries the endpoints and never
/// the slots. `home` is the pure M1 `document_of` attribution (EL8b).
///
/// `active` is the CLAIM's own — M7's `is_active(claim)`, so a claim may be
/// disclosed from the Audit view yet itself nullified. `old` and `new` carry
/// no such flag and take no home rule: they are the addresses the claim
/// names, read out as recorded, and either may itself be a nullified link,
/// or one homed where the reader may not read (only the claim's home
/// filters, PUB-6.13). On a store a restored checkpoint or a replayed
/// journal frame folded, the endpoint a read did not probe — `new` for
/// [`crate::in_claims_on`], `old` for [`crate::out_claims_on`] — may also be
/// an address that is no resident link, or the probed key itself:
/// [`crate::in_claims_on`] states the domain.
///
/// A plain record: its fields are public and a caller may build one freely,
/// so none of the relations above is a property of this type. They are
/// postconditions of the reads that return one: a claim
/// [`crate::in_claims_on`] returns for `y` has `old = y`, one
/// [`crate::out_claims_on`] returns for `x` has `new = x`, and each has
/// `old`/`new` the addresses its stored tuple records as superseded and
/// superseding, `home = document_of(claim)` and `active = is_active(claim)`
/// at the read's snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SupClaim {
    pub claim: Address,
    pub old: Address,
    pub new: Address,
    pub home: Address,
    pub active: bool,
}

/// The pre-edit survival report (ASN-0117): the links the proposed DELETE
/// would orphan from `d` — the PER-DOCUMENT orphan set over the ACTIVE view (a
/// nullified link that lost its last witness in `d` is NOT reported). The
/// global-ghost / LP17 escalation is M6 territory, not computed here.
///
/// A plain record: `orphaned` is public and a caller may build one freely.
/// A report RETURNED by [`crate::delete_orphans_on`] carries it in ascending
/// address order — the same permanent key every enumeration here reads out
/// by, and a postcondition of that function rather than a property of this
/// type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OrphanReport {
    pub orphaned: Vec<Address>,
}

/// The preview's work, counted: what
/// [`crate::delete_orphans_counted_on`] tallies beside its report. A plain
/// record.
///
/// The preview's cost is the document once and then the links the removed
/// stretch touches, and each figure here is one factor of it as the read
/// met it:
///
/// * `probes` — the spans handed to M7's coverage index: the removed
///   stretch's distinct ispans, once a v1 slot. No kept ispan is among
///   them;
/// * `kept` — the ispans read into the kept union: the content the delete
///   leaves, as the range's ends cut it, and the document's link ispans;
/// * `pieces` — the pieces the union holds once the kept ispans are merged,
///   at most `kept`;
/// * `candidates` — the links of admitted homes the removed stretch
///   touches, each tested against the union;
/// * `tests` — the spans of those links asked of the union, one search
///   each, a link's test stopping at its first span the union meets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PreviewWork {
    pub probes: usize,
    pub kept: usize,
    pub pieces: usize,
    pub candidates: usize,
    pub tests: usize,
}

/// The typed rejection of the QUERY surface — the region resolver
/// [`crate::image_on`], the region family that reads through it, the paged
/// image and the pointwise pair. Exactly these six arise on the surface as a
/// whole, so a caller matching the whole surface — as M10's lowering does —
/// writes no unreachable arm. Each read states which of them it raises, and a
/// match over one read's result carries the rest as unreachable arms. The
/// delete-orphan preview refuses on its own preconditions and carries its
/// own [`OrphanError`].
///
/// The last two are M8's own BUDGET refusals, and they are refusals rather
/// than truncations for the reason every read here exists: a short answer
/// silently drops links, and a caller cannot tell a short answer from a true
/// one. Each is permanent for the request that drew it (M10 lowers both as
/// `Permanent`); whether a caller can reshape its way past one depends on
/// the read:
///
/// * a region's `ImageTooLarge` — the resolver's, which the region family
///   inherits — splits: the budgets are per call, so the region can be asked
///   in parts, down to single positions, and the parts recomposed by UNION —
///   a count by counting the union, never by adding counts. A single
///   position resolves one ispan and is never refused. The paged image
///   ([`crate::image_page_on`]) never raises it: the
///   ispans its region resolves past the budget it answers in pages;
/// * a pointwise `ImageTooLarge` — a fact about `a`'s coverage alone, a
///   stored slot of more spans than the read's own budget, the pair
///   answering in pages whatever `d` holds — and an `EndsetsTooLarge` over
///   one position do not: those questions cannot be answered through this
///   surface at this state.
///
/// **The exhaustiveness is promised, not merely current.** A downstream match
/// over these variants is a COMPLETENESS check — M10 must give every refusal
/// a wire code, and a variant added here has to fail that build rather than
/// fall into a catch-all arm that ships some default. That is what a caller
/// buys by matching without `_`, and it is why this enum is not sealed; the
/// suite matches it from outside the crate so the promise is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// `d` is not a registered document (M3) — distinct from a registered `d`
    /// whose reading surface arranges nothing, which yields a defined empty
    /// answer. The emptiness is the surface's and not `d`'s own: a bare
    /// published `d` that has a member answers from its trunk head
    /// (PUB-2.53), whatever its own arrangement holds.
    DocNotRegistered,
    /// `a ∉ dom(L)`. Two further cases answer the same. On both pointwise
    /// reads, a link homed in a document the reader may not read — absent to
    /// them (PUB-6.6), so it answers exactly as a non-link does. On
    /// [`crate::project_on`] alone, an out-of-range slot, which M7's
    /// `followlink` does not tell from a non-link (the `BadSlot` split is
    /// deferred).
    NotALink,
    /// Some span of the region is not the shape [`crate::content_vspan`]
    /// builds — rejected up front so M5's silent clipping never turns the
    /// request into a different query. A caller that builds its region
    /// through that constructor cannot provoke this.
    ///
    /// On the discoverability read the shape is asked in either subspace:
    /// a span of the link subspace passes there, after every content span
    /// ([`crate::addressably_discoverable_from_on`]).
    ///
    /// Also a continuation a paged read cannot be continued by
    /// ([`crate::image_page_on`] states the check, the paged image's and
    /// the pointwise pair's alike): one naming an arrangement that is not
    /// the document's own nor a member its readers floated to, or one whose
    /// region does not begin where its go-on says the rest does.
    BadRegion,
    /// A continuation names a state its arrangement has left.
    ///
    /// A paged read's — the image's, the projection's, the discoverability
    /// read's ([`crate::image_page_on`] states the check): the go-on's
    /// arrangement can change in place — a draft's, a private document's —
    /// and its `arranged_at` is no longer the one the go-on names, so the
    /// pages read so far and the page asked for would be of two states.
    /// Nothing is answered. No narrower request passes and the same one never
    /// will, a position only rising: the read that is answered is begun again
    /// from its first page.
    PageMoved,
    /// The read would materialize more arrangement ispans than
    /// [`crate::MAX_IMAGE_ISPANS`] admits — the region family's, over the
    /// ispans its region resolves — or its join is past its product against
    /// a single ispan: a link whose whole coverage is more spans than the
    /// square, at the touch test, or a slot of more spans than
    /// [`crate::MAX_ANSWER_SPANS`], at the projection. The pointwise pair
    /// answers in pages and is never refused for the ispans its region
    /// resolves. The ispans are the side of a join the request supplies;
    /// what they are joined against is the world's.
    ImageTooLarge,
    /// The RETRIEVEENDSETS answer would carry more spans than
    /// [`crate::MAX_ANSWER_SPANS`] — the pairs the store hands back, not
    /// anything the request names, so a caller cannot reshape its way past
    /// it. [`crate::project_on`]'s product is held at the same number and
    /// raises `ImageTooLarge` instead, which is why that constant is the
    /// ANSWER's and not this variant's: two reads, two words, one budget.
    EndsetsTooLarge,
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            QueryError::DocNotRegistered => "query: d is not a registered document",
            QueryError::NotALink => "query: the address is not a resident link (or the slot is out of range)",
            QueryError::BadRegion => {
                "query: the region is not ordinal-level depth-2 V-spans of the subspaces its read takes, or does not continue its go-on"
            }
            QueryError::PageMoved => {
                "query: the arrangement a continuation names has changed since its page was read"
            }
            QueryError::ImageTooLarge => {
                "query: the arrangement ispans the request would materialize, or the product of the join against them, are past this read's budget"
            }
            QueryError::EndsetsTooLarge => {
                "query: the endsets touching the region are past the answer's span budget"
            }
        })
    }
}
impl Error for QueryError {}

/// The typed rejection of the `delete_orphans` preview: five verdicts, four
/// drawn from the seven of M5's `DeleteError`, at M5's own granularity, so
/// the refusal is actionable, and one M8's own. `OutOfBounds` folds M5's
/// `NotArranged` and `OutOfBounds` into one ([`crate::delete_orphans_on`]
/// states where the two vocabularies label one refusal differently). Of M5's
/// other two, `NotOwner` is absent by decision — the preview takes no
/// `Caller`, so ownership is not its word to speak — and `PublishedTarget` is
/// absent and OPEN: a published `d` is one M5 refuses and the preview answers
/// about, a gap [`crate::delete_orphans_on`] states rather than a rule it
/// keeps. `ImageTooLarge` is the one M5 has no word for, because DELETE holds
/// nothing live: what it prices is the preview's own work.
///
/// Exhaustively matchable from outside the crate, and promised so, for the
/// reason [`QueryError`] states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrphanError {
    /// `d` is not a registered document (M3). A registered-but-empty `d` is
    /// refused too, but for its request's shape — `NotContentSubspace` off
    /// `s_C`, then `EmptyWidth` at width 0, and `OutOfBounds` otherwise,
    /// since `n_C = 0` admits no range — so what this variant buys a caller
    /// is WHICH fault is named, as M5's DELETE likewise refuses every request
    /// on an empty document.
    DocNotRegistered,
    /// `p.subspace ≠ s_C` (mirror of M5's variant).
    NotContentSubspace,
    /// `width = 0` (mirror of M5's variant).
    EmptyWidth,
    /// Out-of-range `(p, width)` — folds M5's `NotArranged` (start outside
    /// the arranged content) and `OutOfBounds` (range overrun).
    OutOfBounds,
    /// The ispans the preview would hold live — the removed stretch's, which
    /// it stabs with, and the kept ones, which it merges into one union —
    /// are past M5's `MAX_PLACED_ISPANS`, the store's number for the ispans
    /// one request commands. Named as the query surface names its own
    /// refusal for size ([`QueryError::ImageTooLarge`]), and lowered to the
    /// same code. [`crate::delete_orphans_on`] states which ispans it counts,
    /// and so which documents and ranges it refuses.
    ImageTooLarge,
}

impl fmt::Display for OrphanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OrphanError::DocNotRegistered => "delete-orphans: d is not a registered document",
            OrphanError::NotContentSubspace => {
                "delete-orphans: p.subspace is not the content subspace s_C"
            }
            OrphanError::EmptyWidth => "delete-orphans: width must be ≥ 1",
            OrphanError::OutOfBounds => {
                "delete-orphans: the range is outside the arranged content (p < 1 or p + width > n_C + 1)"
            }
            OrphanError::ImageTooLarge => {
                "delete-orphans: the ispans the preview would hold are past the store's placing budget"
            }
        })
    }
}
impl Error for OrphanError {}
