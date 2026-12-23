//! The spanfilade (§6): the per-slot coverage index `stab` answers from,
//! grouped by home, with a directory of the homes a query could meet.
//!
//! [`Spanfilade`] holds one [`SlotIndex`] per slot position a stored link has,
//! and the hint fold files every span of every slot there under the link that
//! holds it and the link's home. A stab asks the index which links' slot
//! overlaps a query instead of testing every link in the store, and it asks
//! home by home: the directory names the homes some filing of which could
//! meet the query, without visiting a link, and the stab of one home is the
//! stab of today's two halves within that home's keys alone. So a read costs
//! the directory entries it steps, one lift per candidate home, and the hits
//! of the homes it stabs; a home it leaves unstabbed — one its reader may not
//! read — costs it a directory step for each of the query's blocks and
//! nodes that home has a filing in, never one for each filing and never one
//! for each span of the request, and nothing of that home's links; and
//! the store's size enters only as the logarithm inside each ordered-set
//! range (PUB-7.18, at every slot).
//!
//! Overlap is [`overlaps`], which comes to `max start < min reach`. For a
//! stored span `[s, r)` and a query span `[q, e)` that is `s < e ∧ q < r`, and
//! splitting on the stored start gives two halves that never meet and together
//! hold every match: a span with `s ≥ q` overlaps exactly when it starts inside
//! the query span, and one with `s < q` exactly when it contains `q`.
//!
//! The index answers both halves for the spans the write paths store, the
//! sibling runs: a level-uniform span whose width is zero in every component
//! but its last, `[p·x, p·y)` — the subtrees of the siblings `p·x … p·(y−1)`
//! of its axis `p`, the start less its last component. `enc` builds them, as
//! `subtree_of`'s width is `δ(1, #p)`, and so does M5's `Ispan::iextent`. A
//! sibling run contains a tumbler `t` exactly when `p` is a proper prefix of
//! `t` and `x ≤ t[#p] < y`, so "contains `q`" is a one-coordinate stabbing
//! question asked on each prefix of `q` that is an axis. Any other span is
//! residue, tested whole against every query span; no deposit path the wire
//! reaches stores one.
//!
//! **The home-first keys.** Every part of a slot's index carries the link's
//! home as the leading key component — `starts` is `(home, start, link)`, the
//! axis parts `(home, axis, level, coordinate, link)`, the residue keyed by
//! `(home, link)` — the home an interned `Arc` every filing of that home
//! shares. One ordered set per part still, never a set per home: `im`
//! allocates a whole B-tree node for every set, however few keys it holds.
//! The stab of one home prefixes the home to every range bound, so it is
//! today's two halves over that home's keys, `O(log n + the home's hits)`.
//!
//! **A start is held as its parts.** A sibling run's start is its axis and
//! its first coordinate, and the filing holds both: the axis once a slot,
//! shared, and the coordinate. So a `starts` entry holds the start as that
//! shared axis and the coordinate as a machine word ([`Start`]), and no
//! tumbler is made for it; a coordinate past a machine word is the one start
//! held whole. The set's order is the start's all the same — two entries
//! compare as the tumblers `axis · first` they spell, component by
//! component, an axis that is a prefix of another's meeting it by its
//! components and never by the axes' own order — so a range between two
//! tumblers holds exactly the starts between them.
//!
//! **The directory.** Two more ordered sets per slot answer which homes have
//! a filing a query could meet, without visiting a link. For the half that
//! starts inside the query, `starting_homes` holds `(axis, block, home)` once
//! for every home with a run starting in that block of its axis, a block
//! being `2^BLOCK_BITS` coordinates on a content axis ([`BLOCK_BITS`]) and
//! one coordinate on any other; for the half that contains the query start,
//! `containing_homes` holds `(axis, slot, node, home)` once for every home
//! with a run the slot and node stand for (`containing_node`): the level
//! and node the axis index files the run at, except on a content axis below
//! level `BLOCK_BITS`, where a node is narrower than a block and the entry
//! is held at the run's block instead, under one of two slots — a run of
//! one position, and every level from 1 up to the block's together — so no
//! entry of either half says where inside a block a home's filings lie.
//! Each entry is written at a home's first filing in its key, a
//! `contains` then an insert, as the two level sets are kept. The enumeration for a
//! query span `[s, r)` is one range per block its coordinates cross on each
//! axis holding starts inside it — the axes that are prefixes of `s`, over
//! the coordinates between `s` and `r`, and every axis between `s` and `r`
//! in T1 order, whole — and one range per `(axis, slot, node)` the
//! containing probe set comes to; and across the spans of one query a
//! range is opened once, naming every span that needs it, a span the query
//! repeats walked once. Every home holding residue is a
//! candidate for every query. A directory range names a home with a run in
//! the block or at the node, which may yet miss the span: the candidate set
//! over-includes at block grain, and the per-home stab is exact.
//!
//! **The axis index.** Each sibling run on an axis is filed at one node of
//! its coordinates' binary partition: its level `ℓ = bits(x ⊕ (y − 1))`,
//! which is 0 for a width-1 run, and its block `m = x >> ℓ`. A level-0 node
//! holds only `[m, m + 1)`; a node at level `ℓ ≥ 1` holds only runs inside its
//! block `[m·2^ℓ, (m + 1)·2^ℓ)` that contain both `M − 1` and its midpoint
//! `M = m·2^ℓ + 2^(ℓ−1)`, and files each twice, by `x` and by `y`. A point `c`
//! meets one node per level, `(ℓ, c >> ℓ)`. At level 0 everything there
//! contains it; above, a point below the midpoint (bit `ℓ − 1` of `c` clear) is
//! contained by the runs with `x ≤ c`, and one at or past it by the runs with
//! `y > c`. On the query start's own axis a run with `x = c` starts at the
//! query start, which the first half holds, so there the second half takes
//! `x < c` and skips level 0, and each hit is visited once.
//!
//! **The levels, a home's own and the axis's.** Which levels hold a run is
//! kept twice. `levels` holds `(home, axis, level)` once for every level a
//! home files a run at on an axis, and the stab of one home probes those
//! and no other: a home's stab is a function of the home's own filings, so
//! the runs another home files on the same axis — one its reader may not
//! read among them — add no probe to it and show nothing in what it costs.
//! `axis_levels` holds `(axis, level)` once for every level any home files
//! at on an axis, and names no home: the directory's walk reads it, to open
//! the node of each level the axis holds entries at, ahead of knowing which
//! homes stand there.
//!
//! **The candidates, lazily and in address order.** [`Touching`] merges every
//! directory range a query opens — and, for the type slot, the typed slices'
//! homes the read surface seeks — into one walk yielding each candidate home
//! once, ascending, as the index holds it, with the query spans whose ranges
//! named it: each range yields its homes ascending, a heap of the ranges
//! yields the least next home across them, and the ranges naming one home are
//! drained together. Each range stands for one part of the stab ([`Parts`]) —
//! a block range for the starting half, a node range for the containing half,
//! the residue range for the residue test — and for the spans that need it,
//! and a span carries the parts of the ranges that named it. A touch keeps
//! the ranges that named its home and lists their spans only when a reader
//! asks, so a home a reader passes over costs the ranges and nothing that
//! grows with the request's spans. A caller stabs a home over the spans
//! that named it, at those parts, and no other, so the probes a read runs
//! follow the directory entries it stepped, not the product of its homes,
//! its spans and the parts of a stab; and a caller that stops early — a
//! window past its `n` — steps no entry past the homes it passed.

use std::borrow::Borrow;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap};
use std::iter::Peekable;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::sync::{Arc, LazyLock, OnceLock};

use im::{OrdMap, OrdSet};
use skep_address::{
    classify_spans, content_subspace, validate, Address, Nat, Span, SpanRel, Tumbler,
};

use super::stored::{EndView, HeldEnd, LinkView, Place, SpanView};

/// Returns whether two spans overlap, as the spanfilade counts it (§6).
///
/// Overlap is `ProperOverlap | Containment | Equal` — not `Adjacent`
/// (abutting spans share no tumbler; matching them would false-positive every
/// link whose slot coverage merely abuts the query) and never M1's
/// `intersect` (which faults on the mixed-length endpoints M5's resolve runs
/// routinely produce). [`SlotIndex::stab_in`] answers by it — its two halves
/// split it on the stored start, and it tests the residue directly — and so
/// does every later conjunct of `match_links`.
pub(super) fn overlaps(a: &Span, b: &Span) -> bool {
    matches!(
        classify_spans(a, b),
        SpanRel::ProperOverlap | SpanRel::Containment | SpanRel::Equal
    )
}

/// A home: a link's home document, as the hint fold computes it.
///
/// A [`Spanfilade`] holds each one once, and every filing of a link homed
/// there shares that allocation.
pub(super) type Home = Arc<Tumbler>;

/// An axis: a sibling run's start less its last component.
///
/// A [`SlotIndex`] holds each one once, and every filing on it shares that
/// allocation — and so does every place the map holds for a span of that
/// slot, which is why the index's axes are the one home of a stored span's
/// leading part. Only the hint fold adds one ([`SlotIndex::intern`], reached
/// from [`Spanfilade::file`] alone); every read looks an axis up and takes
/// its absence for an answer. An axis is never freed, as the map is
/// append-only: the index grows by one for each distinct axis a stored span
/// names in its slot.
pub(super) type Axis = Arc<[Nat]>;

/// One filing of a sibling run under its home: `(home, axis, level,
/// coordinate, link)`.
type Filing = (Home, Axis, u64, Nat, Arc<Tumbler>);

/// One sibling run's start beside its link, under its home: an entry of
/// `starts`.
///
/// The start is held as the filing holds it ([`HeldStart`]): the run's axis,
/// the one allocation the slot's index holds for it, and its first
/// coordinate. Every pointer here is shared — the home with every filing of
/// that home, the axis with every filing on it, the link with the map's key
/// — so a copy of an entry, which a persistent insert makes of every entry
/// of each node on its path, copies three pointers and a word and no
/// tumbler.
///
/// **The order is the start's.** Entries order by home, then by the start
/// as the tumbler it spells, then by link ([`cmp_keys`]): the order of the
/// `(home, start, link)` triples of whole tumblers, so a range bounded by
/// two tumblers under a home ([`StartBound`]) holds exactly the entries
/// whose starts lie between them. Equality follows the order, so two
/// entries are equal exactly where their homes, the starts they spell and
/// their links are; a pointer shortens a comparison of two entries that
/// share an allocation and decides nothing else.
#[derive(Debug, Clone)]
struct Start {
    home: Home,
    at: HeldStart,
    link: Arc<Tumbler>,
}

/// A sibling run's start as a `starts` entry holds it.
#[derive(Debug, Clone)]
enum HeldStart {
    /// The start as its parts: the run's axis, shared with the slot's index,
    /// and its first coordinate, a machine word.
    Parts(Axis, u64),
    /// The start whole: one whose first coordinate is past a machine word.
    Whole(Arc<Tumbler>),
}

/// A start as the order reads it: a held entry's, or a range bound's.
#[derive(Clone, Copy)]
enum StartAt<'a> {
    /// The tumbler `axis · first`.
    Parts(&'a [Nat], u64),
    /// A whole tumbler.
    Whole(&'a Tumbler),
}

impl StartAt<'_> {
    /// Compares two starts as the tumblers they spell, in T1 order:
    /// component by component, a proper prefix below what extends it.
    fn cmp(self, other: StartAt<'_>) -> Ordering {
        match (self, other) {
            (StartAt::Parts(a, x), StartAt::Parts(b, y)) => cmp_spelled(a, x, b, y),
            (StartAt::Parts(a, x), StartAt::Whole(t)) => cmp_spelled_to(a, x, t),
            (StartAt::Whole(t), StartAt::Parts(b, y)) => cmp_spelled_to(b, y, t).reverse(),
            (StartAt::Whole(t), StartAt::Whole(u)) => t.cmp(u),
        }
    }
}

/// Compares the machine word `word` with the number `n`.
pub(super) fn cmp_word(word: u64, n: &Nat) -> Ordering {
    match u64::try_from(n) {
        Ok(other) => word.cmp(&other),
        Err(_) => Ordering::Less, // `n` is past every machine word
    }
}

/// Compares the tumblers `a · x` and `b · y` in T1 order, building neither.
///
/// The axes are compared over the components both have. Where one axis
/// ends first, its coordinate meets the other axis's next component: a
/// coordinate below or above it decides, and one equal to it leaves the
/// shorter start a proper prefix of the longer, and so below it.
pub(super) fn cmp_spelled(a: &[Nat], x: u64, b: &[Nat], y: u64) -> Ordering {
    if std::ptr::eq(a, b) {
        return x.cmp(&y); // one allocation is one axis
    }
    let shared = a.len().min(b.len());
    match a[..shared].cmp(&b[..shared]) {
        Ordering::Equal => {}
        decided => return decided,
    }
    match a.len().cmp(&b.len()) {
        Ordering::Equal => x.cmp(&y),
        Ordering::Less => cmp_word(x, &b[shared]).then(Ordering::Less),
        Ordering::Greater => cmp_word(y, &a[shared]).reverse().then(Ordering::Greater),
    }
}

/// Compares the tumbler `axis · first` with `t` in T1 order, building
/// nothing.
pub(super) fn cmp_spelled_to(axis: &[Nat], first: u64, t: &Tumbler) -> Ordering {
    let mut theirs = t.iter();
    for mine in axis {
        match theirs.next() {
            None => return Ordering::Greater, // `t` is a proper prefix of the axis
            Some(component) => match mine.cmp(component) {
                Ordering::Equal => {}
                decided => return decided,
            },
        }
    }
    match theirs.next() {
        None => Ordering::Greater, // `t` is the axis itself, a proper prefix
        Some(component) => cmp_word(first, component).then_with(|| {
            if theirs.next().is_some() {
                Ordering::Less // `axis · first` is a proper prefix of `t`
            } else {
                Ordering::Equal
            }
        }),
    }
}

/// What `starts` orders and looks up by: a home, a start and a link, each
/// lent — by an entry, which holds them, or by a range's bound, which
/// borrows three tumblers and holds nothing.
trait StartKey {
    /// Lends the key's home, its start and its link.
    fn key(&self) -> (&Tumbler, StartAt<'_>, &Tumbler);
}

impl StartKey for Start {
    fn key(&self) -> (&Tumbler, StartAt<'_>, &Tumbler) {
        let at = match &self.at {
            HeldStart::Parts(axis, first) => StartAt::Parts(axis, *first),
            HeldStart::Whole(start) => StartAt::Whole(start),
        };
        (&self.home, at, &self.link)
    }
}

/// A bound of a range over `starts`: a home, a tumbler in the start's place
/// and a link, each borrowed.
struct StartBound<'a> {
    home: &'a Tumbler,
    at: &'a Tumbler,
    link: &'a Tumbler,
}

impl StartKey for StartBound<'_> {
    fn key(&self) -> (&Tumbler, StartAt<'_>, &Tumbler) {
        (self.home, StartAt::Whole(self.at), self.link)
    }
}

/// Compares two keys of `starts`: by home, then by the start each spells,
/// then by link — the one statement of the set's order, which an entry
/// against an entry and an entry against a bound both ask.
fn cmp_keys(a: &(impl StartKey + ?Sized), b: &(impl StartKey + ?Sized)) -> Ordering {
    let ((home, at, link), (other_home, other_at, other_link)) = (a.key(), b.key());
    let by_content = |one: &Tumbler, other: &Tumbler| {
        if std::ptr::eq(one, other) {
            Ordering::Equal // one allocation is one tumbler
        } else {
            one.cmp(other)
        }
    };
    by_content(home, other_home)
        .then_with(|| at.cmp(other_at))
        .then_with(|| by_content(link, other_link))
}

impl Ord for Start {
    fn cmp(&self, other: &Start) -> Ordering {
        cmp_keys(self, other)
    }
}

impl PartialOrd for Start {
    fn partial_cmp(&self, other: &Start) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Start {
    fn eq(&self, other: &Start) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Start {}

impl Ord for dyn StartKey + '_ {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_keys(self, other)
    }
}

impl PartialOrd for dyn StartKey + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for dyn StartKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for dyn StartKey + '_ {}

/// An entry read as the key it is ordered by, so a range over `starts` is
/// bounded by borrowed tumblers ([`StartBound`]) and builds no entry.
impl<'a> Borrow<dyn StartKey + 'a> for Start {
    fn borrow(&self) -> &(dyn StartKey + 'a) {
        self
    }
}

/// The width of a directory block on a content axis, as a power of two:
/// `2^BLOCK_BITS` positions share one `(axis, block, home)` entry per home.
///
/// Chosen by a counted measurement over two boards. At a document of 10⁴
/// linking homes, each with one link at its own position, a short passage
/// of ten positions steps as many directory entries as the block holds homes
/// — ten at a block of one, about sixty-four here, over a thousand at 2^10 —
/// against the ten links it answers, so a wider block costs a popular
/// document's short reads homes they never stab. At an ordinary passage —
/// a hundred homes with ten links apiece, at distinct positions inside a
/// passage of a hundred — the read steps one entry per home and position at
/// a block of one, a thousand, and one or two per home here, so a narrower
/// block prices an unreadable home's whole passage by its links again, the
/// cost this index exists to close. Sixty-four positions is the grain at
/// which a passage's links in one home collapse to one or two entries while
/// a ten-position read over-includes at most the block's other homes.
///
/// **Both halves keep it.** The starting half files every start by its
/// block. The containing half files a run at the node of the axis index it
/// sits at, and below this level a node is narrower than a block — two to
/// thirty-two positions — so there an entry is held at the run's block too
/// (`containing_node`): no directory entry of a content axis is keyed finer
/// than `2^BLOCK_BITS` positions, and a home a reader may not read is
/// stepped for the blocks it has filings in and for nothing inside one.
/// A reader of the homes it may read pays for that in probes, not in
/// candidates: the starting half names every home that starts a run in the
/// block a read starts in, and the containing half's entry there names,
/// among them, every home with a short run anywhere in that block — not
/// only those with a run at one of the start's own nodes — so each of
/// those is probed by the containing half as well as the starting half,
/// at the levels that home itself files a run at and at no level another
/// home brought to the axis.
/// `tests/it/spanfilade.rs` reports both halves' figures over the boards
/// above and their twins of three-position runs.
pub(super) const BLOCK_BITS: u64 = 6;

/// `[0]`, the least tumbler and so below every link address.
///
/// It closes the ranges over keys that end in a link.
static BELOW_EVERY_LINK: LazyLock<Arc<Tumbler>> =
    LazyLock::new(|| Arc::new(Tumbler::new([Nat::from(0u32)]).expect("one component")));

/// Returns [`BELOW_EVERY_LINK`], shared rather than built per range.
fn below_every_link() -> Arc<Tumbler> {
    Arc::clone(&BELOW_EVERY_LINK)
}

/// Returns the directory block of coordinate `c` on `axis`.
///
/// A content axis — one whose last two components are `0 · s_C`, the
/// content subspace of a document or a member — is where passages lie and
/// where a home's links cluster, so its coordinates share blocks of
/// `2^BLOCK_BITS`. Every other axis files at the coordinate itself: a link
/// ordinal is a name a claim gives one link and never a position a query
/// ranges over, a document or account number likewise, and grouping them
/// would name a home for the claims on a key's sixty-three neighbours — a
/// probe at an address no claim names would then cost what its block holds,
/// and tell a reader that claims lie nearby.
fn block_of(axis: &[Nat], c: &Nat) -> Nat {
    if is_content_axis(axis) {
        c >> BLOCK_BITS
    } else {
        c.clone()
    }
}

/// Returns whether `axis` is a content axis.
///
/// A content axis is one whose last two components are `0 · s_C`, the
/// content subspace of a document or a member.
fn is_content_axis(axis: &[Nat]) -> bool {
    matches!(axis, [.., separator, subspace] if separator.bits() == 0 && *subspace == content_subspace())
}

/// Returns the slot and node the containing half holds a run at.
///
/// The run is one filed at `level` whose coordinates include `c` on `axis`;
/// the answer is the level slot of its directory entry and its node there.
///
/// **The grain is never finer than a block.** A run is filed in the axis
/// index at its own node, `c >> level`, and at a level below
/// [`BLOCK_BITS`] that node is two to thirty-two positions wide: a
/// directory keyed by it names a home for the small node its short run
/// sits at, and a read that starts there steps the home once a level it
/// holds a run at — which tells a reader who may not read that home where
/// inside a block its links lie, and how they are shaped (PUB-7.18). So on
/// a content axis a run filed below `BLOCK_BITS` is held at its block,
/// `c >> BLOCK_BITS`, as the starting half holds every start, under one of
/// two slots: `0` for a run of one
/// position, which contains a point only beneath it, and `1` for every
/// level from 1 to `BLOCK_BITS − 1` together. One entry a home a block a
/// slot, whatever the home holds there; a run below `BLOCK_BITS` lies
/// inside one block, so its block is every coordinate's it holds. At
/// `BLOCK_BITS` and above a node is a block or wider and is the key as it
/// stands, and so is every node of an axis that is no content axis, where
/// a coordinate is a name and not a position ([`block_of`]).
///
/// The one statement of the key, which the filing and the walk both read:
/// a run is found by the walk because both ask this of its level and of a
/// coordinate it holds.
fn containing_node(axis: &[Nat], level: u64, c: &Nat) -> (u64, Nat) {
    if level < BLOCK_BITS && is_content_axis(axis) {
        (level.min(1), c >> BLOCK_BITS)
    } else {
        (level, c >> level)
    }
}

/// Lifts a home from the index's tumbler to an `Address`.
///
/// A home here is `document_of` a link key, computed by the hint fold, so it
/// is T4-valid; the `expect` restates that where it leaves the index.
fn lift_home(home: &Home) -> Address {
    validate((**home).clone()).expect("a filed home is document_of a T4-valid link key")
}

/// TEST SEAM: counts what this thread's directory walks and stabs cost.
///
/// The figures are the ranges a walk opens, the entries it steps, the
/// ranges a stab probes and the filings it is handed; and, of the reads
/// beside the index, the seeks a walk of the store's homes makes, the keys
/// of a typed slice a look in one home takes and the pairs of spans a
/// per-link overlap test compares. A count stands only while
/// [`tally::counted`] runs its closure, on the thread that runs it, so a read
/// outside one pays a thread-local's test and counts nothing. Each site of
/// the index counts through one of the four functions below, which without
/// the seam are empty; the reads count their three through their own
/// (`reads.rs`).
#[cfg(feature = "test-hooks")]
pub(super) mod tally {
    use std::cell::RefCell;

    use skep_address::Tumbler;

    /// The counts of one counted read, and the home whose steps are told
    /// apart.
    #[derive(Default)]
    struct Tally {
        watched: Option<Tumbler>,
        ranges: u64,
        steps: u64,
        watched_steps: u64,
        probes: u64,
        filings: u64,
        seeks: u64,
        typed_keys: u64,
        pairs: u64,
    }

    thread_local! {
        static TALLY: RefCell<Option<Tally>> = const { RefCell::new(None) };
    }

    fn count(add: impl FnOnce(&mut Tally)) {
        TALLY.with(|tally| {
            if let Some(tally) = tally.borrow_mut().as_mut() {
                add(tally);
            }
        });
    }

    /// One directory range opened.
    pub(in super::super) fn range() {
        count(|tally| tally.ranges += 1);
    }

    /// One directory entry stepped, naming `home`.
    pub(in super::super) fn step(home: &Tumbler) {
        count(|tally| {
            tally.steps += 1;
            if tally.watched.as_ref() == Some(home) {
                tally.watched_steps += 1;
            }
        });
    }

    /// One range of a home's filings probed by a stab.
    pub(in super::super) fn probe() {
        count(|tally| tally.probes += 1);
    }

    /// One filing a stab's range handed over.
    pub(in super::super) fn filing() {
        count(|tally| tally.filings += 1);
    }

    /// One seek of the store's key order made by a walk of its homes.
    pub(in super::super) fn seek() {
        count(|tally| tally.seeks += 1);
    }

    /// One key of a typed slice taken by a look within one home.
    pub(in super::super) fn typed_key() {
        count(|tally| tally.typed_keys += 1);
    }

    /// One query span compared with one stored span by a per-link overlap
    /// test.
    pub(in super::super) fn pair() {
        count(|tally| tally.pairs += 1);
    }

    /// Runs `read` and answers it with what the walks and stabs it made on
    /// this thread cost, each figure named; `watched` is the home whose
    /// steps are counted apart.
    pub(in super::super) fn counted<R>(watched: Option<&Tumbler>, read: impl FnOnce() -> R) -> (R, Vec<(&'static str, u64)>) {
        TALLY.with(|tally| *tally.borrow_mut() = Some(Tally { watched: watched.cloned(), ..Tally::default() }));
        let answer = read();
        let tally = TALLY.with(|tally| tally.borrow_mut().take()).unwrap_or_default();
        let figures = vec![
            ("ranges opened", tally.ranges),
            ("entries stepped", tally.steps),
            ("entries stepped naming the watched home", tally.watched_steps),
            ("stab ranges probed", tally.probes),
            ("filings handed over", tally.filings),
            ("home seeks made", tally.seeks),
            ("typed keys taken", tally.typed_keys),
            ("span pairs compared", tally.pairs),
        ];
        (answer, figures)
    }
}

/// Counts one directory range opened; nothing without the test seam.
fn count_range() {
    #[cfg(feature = "test-hooks")]
    tally::range();
}

/// Counts one directory entry stepped; nothing without the test seam.
fn count_step(home: &Home) {
    #[cfg(feature = "test-hooks")]
    tally::step(home);
    #[cfg(not(feature = "test-hooks"))]
    let _ = home;
}

/// Counts one range a stab probes; nothing without the test seam.
fn count_probe() {
    #[cfg(feature = "test-hooks")]
    tally::probe();
}

/// Counts one filing a stab is handed; nothing without the test seam.
fn count_filing() {
    #[cfg(feature = "test-hooks")]
    tally::filing();
}

/// How many slot positions the index holds inline: the three every stored
/// link has, `FROM`, `TO` and `TYPE`.
const STANDARD_SLOTS: usize = 3;

/// A filing's working room: the components of the axis a whole span is
/// split to, and the places an end's spans come to, each gathered here and
/// kept from span to span and from link to link.
///
/// A deposit's fold makes one and an open's rebuild makes one for every
/// link it files, so a filing asks the heap for its room once and reuses
/// it. It holds nothing between two filings but its capacity.
#[derive(Debug, Default)]
pub(super) struct FilingScratch {
    /// The axis of the whole span being filed: its start less its last
    /// component.
    parts: Vec<Nat>,
    /// The places of the end being filed, in order.
    places: Vec<Place>,
}

/// The spanfilade: one [`SlotIndex`] per slot position a stored link has.
///
/// The hint fold files every span of a deposit here ([`Spanfilade::file`]),
/// so the index covers the audit slice; a read applies its view to the
/// answer.
///
/// The indexes of the three standard slots stand inline, and those of any
/// slot past the third in one shared block, so a copy of the index — which
/// every fold makes of the state it folds from — copies pointers and asks
/// the heap for nothing. A store of triples, which is every store the write
/// paths build, holds no such block at all.
#[derive(Debug, Clone, Default)]
pub(super) struct Spanfilade {
    /// Slot `i + 1`'s index at position `i`, for the three slots every
    /// stored link has. An index no span was filed in is empty and answers
    /// nothing.
    standard: [SlotIndex; STANDARD_SLOTS],
    /// Slot `i + 1 + STANDARD_SLOTS`'s index at position `i`, for the widest
    /// arity filed past the third slot: none on a store of triples.
    wider: Arc<[SlotIndex]>,
    /// Every home a filed link has, held once.
    homes: OrdMap<Home, ()>,
}

impl Spanfilade {
    /// Files every span of `value`'s slots under the link `link`, homed at
    /// `home`, and answers the link's `FROM` and `TO` as the store is to
    /// hold them.
    ///
    /// It costs a few ordered-set inserts per span, `O(log n)` each, and a
    /// directory lookup per span — an insert too at a home's first filing in
    /// a block or at a node. `link` is the link's one allocation of its
    /// address, the map's own key: every filing shares it, and no copy of
    /// the address is made here.
    ///
    /// The two ends come back in the store's form, made as their spans are
    /// filed, since a place's axis is the allocation its filing holds: an
    /// end whose every span is a place as places over this index's axes,
    /// and any other end whole. `value` is a deposit's record at a live
    /// fold and the stored link itself at a rebuild; an end the stored link
    /// already holds over this index's own axes is answered as it stands.
    /// `scratch` is the filing's working room, kept from link to link.
    pub(super) fn file(
        &mut self,
        link: &Arc<Tumbler>,
        home: &Tumbler,
        value: LinkView<'_>,
        scratch: &mut FilingScratch,
    ) -> (HeldEnd, HeldEnd) {
        let home = self.intern(home);
        let held = value.as_held();
        let from = self.standard[0].file_end(&home, link, value.from_slot(), held.map(|(from, _)| from), scratch);
        let to = self.standard[1].file_end(&home, link, value.to_slot(), held.map(|(_, to)| to), scratch);
        for (position, end) in value.slots().enumerate().skip(2) {
            let slot = self.slot_mut(position);
            for (index, span) in end.spans().enumerate() {
                slot.file(&home, link, index, span, &mut scratch.parts);
            }
        }
        (from, to)
    }

    /// Returns the index at `position`, 0-based, to file into, holding an
    /// empty one there first where the position is past every arity filed.
    ///
    /// A position past the third is the one place the shared block is
    /// written: the block is this index's own once it has been copied for
    /// the write, and grows by a block of the indexes up to the position.
    fn slot_mut(&mut self, position: usize) -> &mut SlotIndex {
        let Some(at) = position.checked_sub(STANDARD_SLOTS) else {
            return &mut self.standard[position];
        };
        if at >= self.wider.len() {
            let more = at + 1 - self.wider.len();
            self.wider = self
                .wider
                .iter()
                .cloned()
                .chain(std::iter::repeat_with(SlotIndex::default).take(more))
                .collect();
        }
        &mut Arc::make_mut(&mut self.wider)[at]
    }

    /// Returns the held home equal to `home`, holding it first if it is new.
    fn intern(&mut self, home: &Tumbler) -> Home {
        if let Some((held, ())) = self.homes.get_key_value(home) {
            return Arc::clone(held);
        }
        let held: Home = Arc::new(home.clone());
        self.homes.insert(Arc::clone(&held), ());
        held
    }

    /// Returns the held home equal to `home`, or `None` where no link homed
    /// there is filed — and so no range keyed by it holds anything.
    pub(super) fn home(&self, home: &Tumbler) -> Option<&Home> {
        self.homes.get_key_value(home).map(|(held, ())| held)
    }

    /// Returns slot `slot`'s index, or `None` for a slot no stored link
    /// has — `0`, below the 1-based floor, or one past the third and past
    /// every arity filed.
    ///
    /// The three standard slots always answer an index, an empty one where
    /// no span was filed there, which names no home and finds no link.
    pub(super) fn slot(&self, slot: usize) -> Option<&SlotIndex> {
        let position = slot.checked_sub(1)?;
        match position.checked_sub(STANDARD_SLOTS) {
            None => Some(&self.standard[position]),
            Some(at) => self.wider.get(at),
        }
    }

    /// TEST SEAM: walks every slot's index, in slot order.
    #[cfg(feature = "test-hooks")]
    fn slots(&self) -> impl Iterator<Item = &SlotIndex> {
        self.standard.iter().chain(self.wider.iter())
    }

    /// TEST SEAM: lends `visit` the link every filing carries, a filing at
    /// a time.
    ///
    /// A link is lent once for each set a span of it is filed in, so a
    /// caller counting allocations tells them apart by where each stands.
    #[cfg(feature = "test-hooks")]
    pub(super) fn each_link(&self, visit: &mut dyn FnMut(&Tumbler)) {
        for slot in self.slots() {
            for start in slot.starts.iter() {
                visit(&start.link);
            }
            for (_, _, _, _, link) in slot.by_first.iter().chain(slot.by_end.iter()) {
                visit(link);
            }
            for (_, link, _) in slot.residue.keys() {
                visit(link);
            }
        }
    }

    /// TEST SEAM: lends `visit` every axis the index holds, each with the
    /// 1-based slot whose index holds it.
    ///
    /// An axis is lent as the one allocation its slot's index holds, so a
    /// caller tells that allocation from an equal copy by where the lent
    /// components stand. Read-only: no axis is added.
    #[cfg(feature = "test-hooks")]
    pub(super) fn each_axis(&self, visit: &mut dyn FnMut(usize, &[Nat])) {
        for (position, slot) in self.slots().enumerate() {
            for axis in slot.axes.keys() {
                visit(position + 1, axis);
            }
        }
    }

    /// TEST SEAM: names the inline sizes of the index's own types onto
    /// `sizes`.
    #[cfg(feature = "test-hooks")]
    pub(super) fn sizes(sizes: &mut Vec<(&'static str, usize)>) {
        sizes.push(("Spanfilade", std::mem::size_of::<Spanfilade>()));
        sizes.push(("SlotIndex", std::mem::size_of::<SlotIndex>()));
        sizes.push(("Filing", std::mem::size_of::<Filing>()));
        sizes.push(("starts entry", std::mem::size_of::<Start>()));
    }

    /// TEST SEAM: takes the index apart onto `parts`, each slot's nine sets
    /// under the slot's 1-based position, then the homes every set shares.
    #[cfg(feature = "test-hooks")]
    pub(super) fn into_parts(self, parts: &mut Vec<super::StorePart>) {
        let Spanfilade { standard, wider, homes } = self;
        for (position, slot) in standard.into_iter().chain(wider.iter().cloned()).enumerate() {
            let SlotIndex {
                starts,
                axes,
                levels,
                axis_levels,
                by_first,
                by_end,
                residue,
                starting_homes,
                containing_homes,
            } = slot;
            let at = position + 1;
            parts.push(("spanfilade.starts", at, Box::new(starts)));
            parts.push(("spanfilade.by_first", at, Box::new(by_first)));
            parts.push(("spanfilade.by_end", at, Box::new(by_end)));
            parts.push(("spanfilade.residue", at, Box::new(residue)));
            parts.push(("spanfilade.levels", at, Box::new(levels)));
            parts.push(("spanfilade.axis_levels", at, Box::new(axis_levels)));
            parts.push(("spanfilade.starting_homes", at, Box::new(starting_homes)));
            parts.push(("spanfilade.containing_homes", at, Box::new(containing_homes)));
            parts.push(("spanfilade.axes", at, Box::new(axes)));
        }
        parts.push(("spanfilade.homes", 0, Box::new(homes)));
    }
}

/// One slot position's index.
///
/// Its sibling runs are held twice — by start, for the half of a stab that
/// starts inside the query span, and on their axis, for the half that
/// contains the query start — and every other span once, as residue, each
/// part keyed by the link's home first. Beside them the directory's two
/// parts name the homes with a filing in a block or at a node. Each part is
/// one ordered set keyed by a tuple, never a set per home, per start or per
/// axis: `im` allocates a whole B-tree node for every set, however few keys
/// it holds. Homes, axes and links are shared `Arc`s and a start is its
/// shared axis and a word, so the path copies a persistent insert makes copy
/// pointers and words rather than tumblers.
#[derive(Debug, Clone, Default)]
pub(super) struct SlotIndex {
    /// Every sibling run's start beside its link, under its home, in the
    /// order of the `(home, start, link)` triples.
    starts: OrdSet<Start>,
    /// Every axis a run here sits on, held once.
    axes: OrdMap<Axis, ()>,
    /// Every level a home files a run at on an axis, as `(home, axis,
    /// level)`: the levels a stab of that home probes.
    levels: OrdSet<(Home, Axis, u64)>,
    /// Every level any home files a run at on an axis, as `(axis, level)`:
    /// the nodes the directory's containing half is walked at. It names no
    /// home.
    axis_levels: OrdSet<(Axis, u64)>,
    /// Every sibling run by its first coordinate `x`, under its home.
    by_first: OrdSet<Filing>,
    /// Every sibling run at level 1 or more by its end coordinate `y`, under
    /// its home.
    by_end: OrdSet<Filing>,
    /// Every span that is no sibling run, under its home and link, keyed by
    /// its position in the slot.
    residue: OrdMap<(Home, Arc<Tumbler>, usize), Span>,
    /// The directory's starting half: `(axis, block, home)` once per home
    /// with a run starting in the block.
    starting_homes: OrdSet<(Axis, Nat, Home)>,
    /// The directory's containing half: `(axis, slot, node, home)` once per
    /// home with a run the slot and node stand for ([`containing_node`]) —
    /// a run's own level and node, and on a content axis below
    /// [`BLOCK_BITS`] one of two slots at the run's block.
    containing_homes: OrdSet<(Axis, u64, Nat, Home)>,
}

impl SlotIndex {
    /// Files every span of `end`, this slot's end of `link`, homed at `home`,
    /// and answers the end as the store is to hold it.
    ///
    /// An end whose every span is a place is held as those places, over the
    /// axes this index holds; an end holding any span that is no place is
    /// held whole, every span of it, as the endset it was handed. `own` is
    /// the end as the stored link holds it now, where the fold is handed a
    /// stored link: it is answered as it stands where it already is the
    /// form this filing comes to, over the same allocations.
    fn file_end(
        &mut self,
        home: &Home,
        link: &Arc<Tumbler>,
        end: EndView<'_>,
        own: Option<&HeldEnd>,
        scratch: &mut FilingScratch,
    ) -> HeldEnd {
        scratch.places.clear();
        let mut placed = true;
        for (index, span) in end.spans().enumerate() {
            match self.file(home, link, index, span, &mut scratch.parts) {
                Some(place) if placed => scratch.places.push(place),
                _ => placed = false,
            }
        }
        if !placed {
            // One span that is no place, and the end is whole.
            scratch.places.clear();
            return own.cloned().unwrap_or_else(|| HeldEnd::from(end.to_endset()));
        }
        let stands = own.and_then(HeldEnd::places).is_some_and(|held| {
            held.len() == scratch.places.len()
                && held.iter().zip(&scratch.places).all(|(held, filed)| Arc::ptr_eq(held.axis(), filed.axis()))
        });
        match own {
            Some(own) if stands => {
                scratch.places.clear();
                own.clone()
            }
            _ => HeldEnd::of_places(scratch.places.drain(..)),
        }
    }

    /// Files the `index`-th span of `link`'s slot, homed at `home`, and
    /// answers the span as a place over this index's axis where it is one.
    ///
    /// A span the store holds as a place is filed by its parts, the split
    /// it already is; a whole span is split here, its axis gathered into
    /// `parts`, and filed as residue where it is no sibling run. A sibling
    /// run whose numbers pass a machine word is filed on its axis as any
    /// other and is no place.
    fn file(
        &mut self,
        home: &Home,
        link: &Arc<Tumbler>,
        index: usize,
        span: SpanView<'_>,
        parts: &mut Vec<Nat>,
    ) -> Option<Place> {
        let (axis, first, end, place) = match (span.as_place(), span.as_whole()) {
            (Some(place), _) => {
                let axis = self.intern(place.axis(), Some(place.axis()));
                let place = place.over(&axis);
                (axis, Nat::from(place.first()), Nat::from(place.end()), Some(place))
            }
            (None, Some(whole)) => {
                let Some((first, end)) = sibling_run(whole, parts) else {
                    self.residue
                        .insert((Arc::clone(home), Arc::clone(link), index), whole.clone());
                    return None;
                };
                let axis = self.intern(parts, None);
                let place = Place::fitting(&axis, &first, &end);
                (axis, first, end, place)
            }
            (None, None) => unreachable!("a span view is of a place or of a whole span"),
        };
        let level = (&first ^ &(&end - 1u32)).bits();
        // The start as the parts held here: no tumbler is made for it but
        // where its coordinate is past a machine word.
        let at = match u64::try_from(&first) {
            Ok(word) => HeldStart::Parts(Arc::clone(&axis), word),
            Err(_) => HeldStart::Whole(Arc::new(span.start())),
        };
        self.starts.insert(Start {
            home: Arc::clone(home),
            at,
            link: Arc::clone(link),
        });
        // Asked first because an insert copies its path even when the key is
        // there, and nearly every filing meets its home's level, its axis's
        // level, its home's block and its home's node already held.
        let home_level = (Arc::clone(home), Arc::clone(&axis), level);
        if !self.levels.contains(&home_level) {
            self.levels.insert(home_level);
        }
        let axis_level = (Arc::clone(&axis), level);
        if !self.axis_levels.contains(&axis_level) {
            self.axis_levels.insert(axis_level);
        }
        let in_block = (Arc::clone(&axis), block_of(&axis, &first), Arc::clone(home));
        if !self.starting_homes.contains(&in_block) {
            self.starting_homes.insert(in_block);
        }
        let (slot, node) = containing_node(&axis, level, &first);
        let at_node = (Arc::clone(&axis), slot, node, Arc::clone(home));
        if !self.containing_homes.contains(&at_node) {
            self.containing_homes.insert(at_node);
        }
        if level > 0 {
            self.by_end.insert((
                Arc::clone(home),
                Arc::clone(&axis),
                level,
                end,
                Arc::clone(link),
            ));
        }
        self.by_first
            .insert((Arc::clone(home), axis, level, first, Arc::clone(link)));
        place
    }

    /// Returns the held axis equal to `comps`, holding one first if none
    /// is: `given`, an allocation of those components the caller already
    /// shares, or a new one.
    ///
    /// The one adder of an axis, reached from the filing alone. A stored
    /// place hands its own allocation over, so an index rebuilt over a map
    /// of places holds the allocations those places point at and makes no
    /// second copy of an axis.
    fn intern(&mut self, comps: &[Nat], given: Option<&Axis>) -> Axis {
        if let Some((axis, ())) = self.axes.get_key_value(comps) {
            return Arc::clone(axis);
        }
        let axis: Axis = given.map_or_else(|| Arc::from(comps), Arc::clone);
        self.axes.insert(Arc::clone(&axis), ());
        axis
    }

    /// Hands `hit` every link homed at `home` one of whose spans here
    /// overlaps `q` — once per span and half that finds it, so a caller
    /// wanting each link once deduplicates what it is handed.
    pub(super) fn stab_in<'a>(&'a self, home: &Home, q: &Span, hit: &mut impl FnMut(&'a Tumbler)) {
        self.stab_in_parts(home, q, Parts::ALL, hit);
    }

    /// Hands `hit` every link homed at `home` one of whose spans here
    /// overlaps `q` and that one of `parts` finds.
    ///
    /// It is [`SlotIndex::stab_in`] at the parts named, every other part
    /// skipped. A part no range of which named the home finds no link of it
    /// ([`Parts`]), so at the parts the walk named a home and span at, this
    /// answers what `stab_in` answers for that span.
    pub(super) fn stab_in_parts<'a>(
        &'a self,
        home: &Home,
        q: &Span,
        parts: Parts,
        hit: &mut impl FnMut(&'a Tumbler),
    ) {
        if parts.has(Parts::STARTING) {
            self.starting_inside(home, q, hit);
        }
        if parts.has(Parts::CONTAINING) {
            self.containing(home, q.start(), hit);
        }
        if parts.has(Parts::RESIDUE) {
            let from = (Arc::clone(home), below_every_link(), 0);
            count_probe();
            for ((at, link, _), span) in self.residue.range((Included(from), Unbounded)) {
                if at != home {
                    break; // the home's residue is one key range
                }
                count_filing();
                if overlaps(q, span) {
                    hit(link);
                }
            }
        }
    }

    /// Hands `hit` the link of every sibling run homed at `home` starting
    /// inside `q`.
    ///
    /// One range of `starts`, from the query's start to its reach under the
    /// home: the bounds borrow the home and the query's start, and the reach
    /// is the one tumbler built.
    fn starting_inside<'a>(&'a self, home: &Home, q: &Span, hit: &mut impl FnMut(&'a Tumbler)) {
        let reach = q.reach();
        let least: &Tumbler = &BELOW_EVERY_LINK;
        let from = StartBound { home, at: q.start(), link: least };
        let to = StartBound { home, at: &reach, link: least };
        let between: (std::ops::Bound<&dyn StartKey>, std::ops::Bound<&dyn StartKey>) = (Included(&from), Excluded(&to));
        count_probe();
        for start in self.starts.range::<_, dyn StartKey>(between) {
            count_filing();
            hit(&start.link);
        }
    }

    /// Hands `hit` the link of every sibling run homed at `home` that
    /// contains `start`.
    ///
    /// A run starting at `start` itself is left to
    /// [`SlotIndex::starting_inside`]. On each prefix of `start` that is an
    /// axis, the probes are of the levels `home` itself files a run at there
    /// ([`SlotIndex::levels_of`]): a level the home holds no run at holds no
    /// filing of it, so no answer is lost, and the home's stab costs what
    /// the home's own runs make it cost, whatever any other home files on
    /// the axis.
    fn containing<'a>(&'a self, home: &Home, start: &Tumbler, hit: &mut impl FnMut(&'a Tumbler)) {
        let comps: Vec<Nat> = start.iter().cloned().collect();
        for (depth, c) in comps.iter().enumerate() {
            let Some((axis, ())) = self.axes.get_key_value(&comps[..depth]) else {
                continue;
            };
            let own_axis = depth + 1 == comps.len();
            for level in self.levels_of(home, axis) {
                if level == 0 {
                    if !own_axis {
                        collect(&self.by_first, home, axis, 0, c.clone(), c + 1u32, hit);
                    }
                } else if c.bit(level - 1) {
                    let block_end = ((c >> level) + 1u32) << level;
                    collect(&self.by_end, home, axis, level, c + 1u32, block_end + 1u32, hit);
                } else {
                    let block_start = (c >> level) << level;
                    let past = if own_axis { c.clone() } else { c + 1u32 };
                    collect(&self.by_first, home, axis, level, block_start, past, hit);
                }
            }
        }
    }

    /// Returns the levels `home` files runs at on `axis`, ascending: the
    /// levels a stab of the home probes there.
    fn levels_of(&self, home: &Home, axis: &Axis) -> impl Iterator<Item = u64> + '_ {
        let levels = (
            Included((Arc::clone(home), Arc::clone(axis), 0)),
            Included((Arc::clone(home), Arc::clone(axis), u64::MAX)),
        );
        self.levels.range(levels).map(|&(_, _, level)| level)
    }

    /// Returns the levels any home files runs at on `axis`, ascending: the
    /// levels the directory's walk opens a node at.
    fn axis_levels_of(&self, axis: &Axis) -> impl Iterator<Item = u64> + '_ {
        let levels = (
            Included((Arc::clone(axis), 0)),
            Included((Arc::clone(axis), u64::MAX)),
        );
        self.axis_levels.range(levels).map(|&(_, level)| level)
    }

    /// Opens the directory ranges a query's spans need, as streams.
    ///
    /// The ranges name the homes with a filing that could meet a span of
    /// `spans`, the spans of one query; each stream pushed onto `out` is
    /// tagged `pair` and the spans it names.
    ///
    /// **One range a distinct block or node**, whatever the spans repeat.
    /// Each span says which ranges it needs ([`SlotIndex::ranges_of`]); a range
    /// two spans need is opened once and names both, so the walk steps a
    /// home once for each block and node its filings hold among the
    /// query's, never once for each span that reaches it. For the starting
    /// half, one stream per block of each axis that holds a start inside a
    /// span, standing for [`Parts::STARTING`]; for the containing half, one
    /// stream per `(axis, slot, node)` the levels of each axis come to
    /// ([`containing_node`]), every home's probe set among them
    /// ([`SlotIndex::containing`]), standing for [`Parts::CONTAINING`]. Residue is the slot's, not the
    /// span's: [`SlotIndex::residue_stream`] opens it once per query.
    pub(super) fn streams<'a>(&'a self, spans: &[&Span], pair: usize, out: &mut Vec<Stream<'a>>) {
        let mut ranges = Ranges::default();
        for (span, q) in spans.iter().enumerate() {
            self.ranges_of(q, span, &mut ranges);
        }
        for ((axis, block), named) in ranges.starting {
            let from = (Arc::clone(&axis), block.clone(), below_every_link());
            let to = (axis, block + 1u32, below_every_link());
            let homes = self
                .starting_homes
                .range((Included(from), Excluded(to)))
                .map(|(_, _, home)| Arc::clone(home));
            count_range();
            out.push(Stream::new(pair, Some(named), Parts::STARTING, homes));
        }
        for ((axis, slot, node), named) in ranges.containing {
            let from = (Arc::clone(&axis), slot, node.clone(), below_every_link());
            let to = (axis, slot, node + 1u32, below_every_link());
            let homes = self
                .containing_homes
                .range((Included(from), Excluded(to)))
                .map(|(_, _, _, home)| Arc::clone(home));
            count_range();
            out.push(Stream::new(pair, Some(named), Parts::CONTAINING, homes));
        }
    }

    /// Names onto `ranges` the directory ranges the span `q` needs.
    ///
    /// `span` is the span's index among its query's. For the starting half, the blocks holding a start inside `[s, r)` —
    /// on the axes that are proper prefixes of `s`, over the coordinates
    /// that keep `a·c` inside the span, and on the axes between `s` and `r`
    /// in T1 order, whole — found by seeking the blocks each axis actually
    /// holds. For the containing half, the `(axis, slot, node)` of every
    /// level the axis holds a run at, whichever homes hold it
    /// ([`SlotIndex::axis_levels_of`]): a home's own probe set
    /// ([`SlotIndex::containing`]) is among them.
    fn ranges_of(&self, q: &Span, span: usize, ranges: &mut Ranges) {
        let s: Vec<Nat> = q.start().iter().cloned().collect();
        let r: Vec<Nat> = q.reach().iter().cloned().collect();
        // The starting half: the axes that are proper prefixes of `s`, each
        // over the coordinates `c` with `s ≤ a·c < r`.
        for depth in 0..s.len() {
            let Some((axis, ())) = self.axes.get_key_value(&s[..depth]) else {
                continue;
            };
            // `a·c` is `s` itself at the last depth and a proper prefix of
            // `s` — below it — at any other, so the first coordinate at or
            // past `s` is one more there.
            let lowest = if depth + 1 == s.len() {
                s[depth].clone()
            } else {
                &s[depth] + 1u32
            };
            if let Some(past) = coordinates_below(&s[..depth], &r) {
                self.held_blocks(axis, lowest, past, span, ranges);
            }
        }
        // …and every axis between `s` and `r`: on each, every coordinate is
        // past `s`, and the ones short of `r` are kept.
        let between: (std::ops::Bound<&[Nat]>, std::ops::Bound<&[Nat]>) =
            (Included(&s[..]), Excluded(&r[..]));
        for (axis, ()) in self.axes.range::<_, [Nat]>(between) {
            if let Some(past) = coordinates_below(axis, &r) {
                self.held_blocks(axis, Nat::from(0u32), past, span, ranges);
            }
        }
        // The containing half: the nodes the probe set visits.
        for (depth, c) in s.iter().enumerate() {
            let Some((axis, ())) = self.axes.get_key_value(&s[..depth]) else {
                continue;
            };
            let own_axis = depth + 1 == s.len();
            for level in self.axis_levels_of(axis) {
                if level == 0 && own_axis {
                    continue; // a run starting at `s` is the starting half's
                }
                let (slot, node) = containing_node(axis, level, c);
                Ranges::name(ranges.containing.entry((Arc::clone(axis), slot, node)).or_default(), span);
            }
        }
    }

    /// Names onto `ranges` each block of `axis` that holds a start.
    ///
    /// The blocks run from the block of `lowest` to the block of the
    /// coordinate before `past`, and each is named for the span `span`.
    fn held_blocks(&self, axis: &Axis, lowest: Nat, past: Past, span: usize, ranges: &mut Ranges) {
        let last_block = match &past {
            Past::Every => None,
            Past::At(past) if *past <= lowest => return,
            Past::At(past) => Some(block_of(axis, &(past - 1u32))),
        };
        let mut block = block_of(axis, &lowest);
        loop {
            // Seek the first held block at or past `block`: a block no home
            // starts in names no range and costs one seek.
            let from = (Arc::clone(axis), block.clone(), below_every_link());
            let Some((at, held, _)) = self
                .starting_homes
                .range((Included(from), Unbounded))
                .next()
            else {
                return;
            };
            if at != axis || last_block.as_ref().is_some_and(|last| held > last) {
                return;
            }
            Ranges::name(ranges.starting.entry((Arc::clone(axis), held.clone())).or_default(), span);
            block = held + 1u32;
        }
    }

    /// Returns a stream of every home holding residue here, tagged
    /// `(pair, None)` and standing for [`Parts::RESIDUE`] — a candidate for
    /// every query, the residue being tested whole — or `None` where there is
    /// no residue.
    pub(super) fn residue_stream(&self, pair: usize) -> Option<Stream<'_>> {
        if self.residue.is_empty() {
            return None;
        }
        let homes = self.residue.keys().map(|(home, _, _)| Arc::clone(home));
        count_range();
        Some(Stream::new(pair, None, Parts::RESIDUE, homes))
    }
}

/// The directory ranges the spans of one query need, each with its spans.
///
/// A range is a block of an axis for the starting half, and a slot and node
/// of an axis for the containing half ([`containing_node`]); beside each,
/// the indices of the spans that need it, ascending. Gathered ahead of any range being opened, so two spans that need one
/// range open it once ([`SlotIndex::streams`]).
#[derive(Default)]
struct Ranges {
    starting: BTreeMap<(Axis, Nat), Vec<usize>>,
    containing: BTreeMap<(Axis, u64, Nat), Vec<usize>>,
}

impl Ranges {
    /// Adds `span` to the spans `named` holds, once.
    ///
    /// The spans of a query are walked in order, so a span already there is
    /// the last.
    fn name(named: &mut Vec<usize>, span: usize) {
        if named.last() != Some(&span) {
            named.push(span);
        }
    }
}

/// Hands `hit` every filing's link homed at `home` on `axis` at `level` in
/// `[from, to)`.
fn collect<'a>(
    filings: &'a OrdSet<Filing>,
    home: &Home,
    axis: &Axis,
    level: u64,
    from: Nat,
    to: Nat,
    hit: &mut impl FnMut(&'a Tumbler),
) {
    let from = (Arc::clone(home), Arc::clone(axis), level, from, below_every_link());
    let to = (Arc::clone(home), Arc::clone(axis), level, to, below_every_link());
    count_probe();
    for (_, _, _, _, link) in filings.range((Included(from), Excluded(to))) {
        count_filing();
        hit(link);
    }
}

/// The exclusive upper bound on the coordinates `c` of an axis keeping `a·c`
/// below a reach `r`.
enum Past {
    /// Every coordinate keeps `a·c < r`.
    Every,
    /// The coordinates below this one do.
    At(Nat),
}

/// Returns the coordinates `c` with `a·c < r` in T1 order, or `None` where
/// no coordinate does.
///
/// T1 order is lexicographic and prefix-smaller. Where `a` is a proper
/// prefix of `r`, `a·c` is below `r` for `c` below `r`'s component there,
/// and at it too when `a·c` is still a proper prefix of `r`; where `a` is `r`
/// or past it, no `a·c` is below `r`; and where `a` is below `r` without
/// being its prefix, every `a·c` is.
fn coordinates_below(a: &[Nat], r: &[Nat]) -> Option<Past> {
    if a.len() < r.len() && r.starts_with(a) {
        let at = &r[a.len()];
        return Some(Past::At(if r.len() == a.len() + 1 {
            at.clone()
        } else {
            at + 1u32
        }));
    }
    (a < r).then_some(Past::Every)
}

/// Which parts of a home's stab a directory range stands for.
///
/// The parts are the starting half ([`SlotIndex::starting_inside`]), the
/// containing half ([`SlotIndex::containing`]) and the residue test. The
/// ranges of each part name every home that part could hit for a span
/// `[s, r)`: a run starting inside the span starts on an axis that is a
/// proper prefix of `s` or lies between `s` and `r` in T1 order, in a block
/// [`SlotIndex::streams`] opens; a run containing `s` and not starting at it
/// is filed, on an axis that is a proper prefix of `s`, at the node of `s`'s
/// coordinate there at one of the levels the axis files at — a node the
/// walk opens, and a level the home's own probe set visits; and the residue range names every home
/// holding residue. So a home no range of a part named for a span holds no
/// link that part finds for it, and a stab of the home at the parts that
/// named it answers what a stab at every part answers. A typed slice's
/// homes, named by class and not by a range of the index, stand for every
/// part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Parts(u8);

impl Parts {
    /// No part: what a span no range named stands for.
    const NONE: Parts = Parts(0);
    /// The starting half: the runs starting inside the span.
    const STARTING: Parts = Parts(1);
    /// The containing half: the runs containing the span's start.
    const CONTAINING: Parts = Parts(1 << 1);
    /// The residue test: every span that is no sibling run, tested whole.
    const RESIDUE: Parts = Parts(1 << 2);
    /// Every part: a whole stab.
    pub(super) const ALL: Parts = Parts(0b111);

    /// Returns the parts of `self` and of `other` together.
    fn with(self, other: Parts) -> Parts {
        Parts(self.0 | other.0)
    }

    /// Returns whether `self` holds `part`.
    fn has(self, part: Parts) -> bool {
        self.0 & part.0 != 0
    }
}

/// One directory range, or one typed slice's homes, with what it names.
///
/// It holds the homes it names, ascending, which query it was opened for —
/// `spans` the indices, within the query's spans, of the spans that need
/// the range, ascending, or `None` where it names a home for the whole
/// query — and the parts of a stab it stands for.
pub(super) struct Stream<'a> {
    tag: Tag,
    homes: Box<dyn Iterator<Item = Home> + 'a>,
}

/// What a stream names a home for: a query, spans of it, parts of a stab.
///
/// Kept by the walk for as long as a touch it yielded lives, so a touch
/// names its spans by the streams that named its home.
#[derive(Debug)]
struct Tag {
    pair: usize,
    spans: Option<Vec<usize>>,
    parts: Parts,
}

impl<'a> Stream<'a> {
    /// Wraps `homes`, which yields its homes ascending, under its tag.
    pub(super) fn new(
        pair: usize,
        spans: Option<Vec<usize>>,
        parts: Parts,
        homes: impl Iterator<Item = Home> + 'a,
    ) -> Stream<'a> {
        Stream {
            tag: Tag { pair, spans, parts },
            homes: Box::new(homes),
        }
    }
}

/// What every touch of one walk shares.
///
/// Per pair, the query's spans by index; and each stream's tag by the
/// stream's index.
#[derive(Debug)]
struct Named<'q> {
    spans: Vec<Vec<&'q Span>>,
    tags: Vec<Tag>,
}

impl<'q> Named<'q> {
    /// Returns the spans the streams `naming` name, each once.
    ///
    /// Each span carries the parts of the streams that named it, joined;
    /// the spans are grouped by pair, each pair's in its query's order. A
    /// pair named for its whole query carries every span of it, at the
    /// whole query's parts and the span's own ranges'.
    fn spans_of(&self, naming: &[usize]) -> Vec<(usize, Parts, &'q Span)> {
        // Each naming as `(pair, span, parts)`, the whole-query namings —
        // `None` — ahead of the per-span ones of their pair.
        let mut each: Vec<(usize, Option<usize>, Parts)> = Vec::new();
        for tag in naming.iter().map(|&i| &self.tags[i]) {
            match &tag.spans {
                None => each.push((tag.pair, None, tag.parts)),
                Some(spans) => each.extend(spans.iter().map(|&span| (tag.pair, Some(span), tag.parts))),
            }
        }
        each.sort_unstable_by_key(|&(pair, span, _)| (pair, span));
        let mut named = Vec::new();
        let mut at = each.iter().peekable();
        while let Some(&&(pair, _, _)) = at.peek() {
            let whole = join_parts(&mut at, pair, None, Parts::NONE);
            if whole == Parts::NONE {
                // Named by its spans alone: each span a range named, once,
                // at the parts its ranges stand for.
                while let Some(&&(next, Some(span), _)) = at.peek() {
                    if next != pair {
                        break;
                    }
                    let parts = join_parts(&mut at, pair, Some(span), Parts::NONE);
                    named.push((pair, parts, self.spans[pair][span]));
                }
            } else {
                // Named for the whole query: every span of it, at the whole
                // query's parts and its own ranges'.
                for (span, &q) in self.spans[pair].iter().enumerate() {
                    named.push((pair, join_parts(&mut at, pair, Some(span), whole), q));
                }
            }
        }
        named
    }
}

/// One candidate home a stab could meet, with the query spans whose
/// directory ranges named it.
///
/// Yielded by the walk `LinkState::homes_touching` answers (`Touching`): the
/// home in address order among its siblings, and, per query the walk was
/// opened for, the spans some filing of the home could overlap — the spans
/// the per-home stab need probe, every other span being one no filing of
/// this home meets — each with the parts of the stab whose ranges named the
/// home for it, the parts `LinkState::stab_in_slots` probes the span at. The
/// touch holds the home as the index holds it, so that stab looks the home
/// up nowhere.
///
/// **A touch costs its home's ranges until its spans are asked.** It holds
/// the streams that named the home, one for each directory range and no
/// more, and lists the spans they stand for only when a reader asks
/// ([`Touch::spans`], `Touch::named_at`): a home passed over — one its
/// reader may not read — costs the walk's steps and nothing that grows with
/// the spans of the request (PUB-7.18).
#[derive(Debug)]
pub struct Touch<'q> {
    /// The candidate home.
    home: Address,
    /// The candidate home as the index holds it.
    held: Home,
    /// The walk's spans and its streams' tags.
    walk: Arc<Named<'q>>,
    /// The streams that named the home, by index.
    naming: Vec<usize>,
    /// Per span named: its query's index in the walk, the parts of the stab
    /// whose ranges named the home for it, and the span — grouped by query,
    /// each query's spans in its order. Made at its first asking.
    named: OnceLock<Vec<(usize, Parts, &'q Span)>>,
}

impl<'q> Touch<'q> {
    /// Returns the candidate home.
    pub fn home(&self) -> &Address {
        &self.home
    }

    /// Returns the candidate home, consuming the touch.
    pub fn into_home(self) -> Address {
        self.home
    }

    /// Returns the spans of query `query` — its index in the list the walk
    /// was opened over — whose ranges named this home, in the query's order.
    ///
    /// Each distinct span once: a query that repeats a span is walked over
    /// the span's first occurrence, the repeats adding nothing to any
    /// answer, so no repeat is named.
    pub fn spans(&self, query: usize) -> impl Iterator<Item = &'q Span> + '_ {
        self.named_at(query).map(|(span, _)| span)
    }

    /// Returns the spans of query `query` whose ranges named this home, each
    /// with the parts of the stab those ranges stand for, in the query's
    /// order.
    pub(super) fn named_at(&self, query: usize) -> impl Iterator<Item = (&'q Span, Parts)> + '_ {
        self.named
            .get_or_init(|| self.walk.spans_of(&self.naming))
            .iter()
            .filter(move |(pair, _, _)| *pair == query)
            .map(|&(_, parts, span)| (span, parts))
    }

    /// Returns the candidate home as the index holds it.
    pub(super) fn held(&self) -> &Home {
        &self.held
    }
}

/// The walk of candidate homes over a list of `(slot, query)` pairs.
///
/// A heap of the streams every pair opened — the directory ranges, and the
/// typed slices' homes for a type query — ordered by each stream's next home,
/// so the least home across them comes first; every stream that names it is
/// drained together and advanced, and the touch keeps which streams those
/// were, from which its spans are read when a reader asks them
/// ([`Touch`]). Lazy: a stream is stepped only as far as the homes yielded,
/// so a caller that stops steps no entry past them.
pub(super) struct Touching<'q> {
    /// What the touches share: per pair the query's spans by index, and the
    /// streams' tags.
    walk: Arc<Named<'q>>,
    /// Each stream's homes, by the stream's index.
    homes: Vec<Box<dyn Iterator<Item = Home> + 'q>>,
    heap: BinaryHeap<Reverse<(Home, usize)>>,
}

impl<'q> Touching<'q> {
    /// Opens the walk over `streams`, each tagged with a pair of `spans` and
    /// the indices of the spans it names there.
    pub(super) fn open(spans: Vec<Vec<&'q Span>>, streams: Vec<Stream<'q>>) -> Touching<'q> {
        let mut heap = BinaryHeap::with_capacity(streams.len());
        let (mut tags, mut homes) = (Vec::with_capacity(streams.len()), Vec::with_capacity(streams.len()));
        for (i, mut stream) in streams.into_iter().enumerate() {
            if let Some(home) = stream.homes.next() {
                count_step(&home);
                heap.push(Reverse((home, i)));
            }
            tags.push(stream.tag);
            homes.push(stream.homes);
        }
        Touching {
            walk: Arc::new(Named { spans, tags }),
            homes,
            heap,
        }
    }

    /// Pushes stream `i`'s next home, if it has one.
    fn advance(&mut self, i: usize) {
        if let Some(home) = self.homes[i].next() {
            count_step(&home);
            self.heap.push(Reverse((home, i)));
        }
    }
}

impl<'q> Iterator for Touching<'q> {
    type Item = Touch<'q>;

    fn next(&mut self) -> Option<Touch<'q>> {
        let Reverse((home, first)) = self.heap.pop()?;
        let mut naming = vec![first];
        self.advance(first);
        while let Some(Reverse((next, _))) = self.heap.peek() {
            if *next != home {
                break;
            }
            let Reverse((_, i)) = self.heap.pop().expect("peeked");
            naming.push(i);
            self.advance(i);
        }
        Some(Touch {
            home: lift_home(&home),
            held: home,
            walk: Arc::clone(&self.walk),
            naming,
            named: OnceLock::new(),
        })
    }
}

/// Returns `parts` joined with the parts of the namings heading `at` that
/// stand for span `span` of pair `pair`, consuming those namings.
fn join_parts<'s>(
    at: &mut Peekable<impl Iterator<Item = &'s (usize, Option<usize>, Parts)>>,
    pair: usize,
    span: Option<usize>,
    mut parts: Parts,
) -> Parts {
    while let Some(&(_, _, named)) = at.next_if(|&&(p, s, _)| p == pair && s == span) {
        parts = parts.with(named);
    }
    parts
}

/// Splits `span` into a sibling run's parts if it is one: its axis gathered
/// into `axis`, and its first and end coordinates answered — the run
/// `[p·x, p·y)` as `p`, `x` and `y`.
///
/// A sibling run is level-uniform with a width zero in every component
/// but its last. T12 makes that last component nonzero, so `y > x`. The
/// axis is gathered into the caller's room, which a filing keeps from span
/// to span, so a split asks the heap for nothing once that room has grown
/// to an axis's length.
fn sibling_run(span: &Span, axis: &mut Vec<Nat>) -> Option<(Nat, Nat)> {
    let (start, width) = (span.start(), span.width());
    if start.len() != width.len() {
        return None;
    }
    let mut widths = width.iter();
    let step = widths.next_back().expect("a tumbler is nonempty");
    if widths.any(|w| w.bits() != 0) {
        return None;
    }
    let mut leading = start.iter();
    let first = leading.next_back().expect("a tumbler is nonempty").clone();
    axis.clear();
    axis.extend(leading.cloned());
    let end = &first + step;
    Some((first, end))
}

#[cfg(test)]
mod tests;
