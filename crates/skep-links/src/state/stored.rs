//! The store's own form of a link, and the views a reader of one takes.
//!
//! A deposit carries a [`Link`]: three endsets, each span two whole
//! tumblers. The map does not keep it so. Nearly every span a write path
//! stores is a sibling run — a start and a width that differ from a shared
//! leading part, the run's axis, in one number each — and the span index
//! beside the map already holds every such axis once a slot, shared. So the
//! map's value ([`Stored`]) holds a link's `FROM` and `TO` as **places**
//! ([`Place`]): the index's own allocation of the axis, by pointer, the
//! run's first coordinate and its width, two machine words. Its type slot
//! is the whole endset the hints keep one copy of for every link of that
//! value, and a slot past the third is held whole.
//!
//! **What is a place, and what is held whole.** A span is a place where it
//! is a sibling run — level-uniform, its width zero in every component but
//! its last — and its first coordinate and its first plus its width are
//! each a machine word, so a place's reach is word arithmetic that cannot
//! overflow. A first coordinate of zero is a place, and so is a start of
//! one component, whose axis is empty. Any other span — one that is no
//! sibling run, or whose numbers pass a machine word — is no place, and an
//! end holding one holds every span of it whole, as the endset the deposit
//! carried: an end is all places or all whole, and nothing marks a span
//! apart. No span is refused for its size, and no number is narrowed.
//!
//! **Only the fold makes a place.** An axis is added to the span index by
//! the hint fold alone, as it files a span, and a place takes the pointer
//! that filing holds; so a stored end is made by the fold — at a deposit,
//! from the record's endsets, and at an open's rebuild, from the endsets
//! the decode read — and by nothing else. The decode holds each end whole
//! ([`Stored::whole`]) and adds no axis. Built and opened, one store holds
//! each end in one form over one allocation of each axis.
//!
//! **A place never reaches a byte.** The map is written as a map of
//! addresses to links: each stored link writes the bytes the [`Link`] it
//! stands for writes ([`Written`]), a place's span as its start and its
//! width spelled whole, so a checkpoint is the same byte string whatever
//! form its links are held in.
//!
//! **A reader takes a view.** [`LinkView`] is a stored link lent, or a
//! `Link` a caller owns; [`EndView`] one end of either; [`SpanView`] one
//! span. Each is a small `Copy` value that answers what the whole value
//! answers and builds a tumbler only where one is asked for. Views are
//! equal, ordered and hashed by content — the tumblers they stand for —
//! and never by a pointer: a pointer may shorten a comparison of two views
//! that share an allocation, and decides nothing else. [`HeldEnd`] is one
//! stored end as an owned value, what a typed read's tuple carries: a copy
//! of it shares the end's block and asks the heap for nothing.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use serde::ser::{Error as _, SerializeSeq, SerializeStruct, SerializeTuple};
use serde::{Serialize, Serializer};
use skep_address::written::Sequence;
use skep_address::{is_prefix, subtree_of, Nat, Span, SpanSet, Tumbler};

use super::spanfilade::{cmp_spelled, cmp_spelled_to, cmp_word, Axis};
use crate::class::{classify, Classified, CoverageClass};
use crate::endset::{Endset, Link, Spans};

// ───────────────────────────── a place ─────────────────────────────

/// One span of a stored end, held as a place: the sibling run
/// `[axis · first, axis · (first + width))`.
///
/// The axis is the allocation the span index of the end's slot holds for
/// it, shared with every filing on it, so a place is a pointer and two
/// words and a copy of one copies no component. `first + width` is a
/// machine word ([`Place::fitting`]), and `width ≥ 1`, as a span's is.
#[derive(Debug, Clone)]
pub(super) struct Place {
    /// The run's axis: its start less its last component.
    axis: Axis,
    /// The run's first coordinate: its start's last component.
    first: u64,
    /// The run's width: its width's last component, at least 1.
    width: u64,
}

impl Place {
    /// Returns the place of the sibling run `[axis · first, axis · end)`,
    /// or `None` where its numbers do not fit.
    ///
    /// The fit is that `first` and `end` are each a machine word. `end` is
    /// the run's first coordinate and its width summed, so a place's reach
    /// never overflows a word, and a run reaching exactly `2^64` is no
    /// place. `axis` is the allocation the span index holds, which the
    /// place shares.
    pub(super) fn fitting(axis: &Axis, first: &Nat, end: &Nat) -> Option<Place> {
        let (first, end) = (u64::try_from(first).ok()?, u64::try_from(end).ok()?);
        Some(Place {
            axis: Arc::clone(axis),
            first,
            width: end - first,
        })
    }

    /// Returns this place over `axis`, an allocation equal to its own.
    pub(super) fn over(&self, axis: &Axis) -> Place {
        Place {
            axis: Arc::clone(axis),
            first: self.first,
            width: self.width,
        }
    }

    /// Returns the place's axis, as the allocation it shares.
    pub(super) fn axis(&self) -> &Axis {
        &self.axis
    }

    /// Returns the place's first coordinate.
    pub(super) fn first(&self) -> u64 {
        self.first
    }

    /// Returns the coordinate one past the place's last: its first and its
    /// width summed, a machine word by the fit.
    pub(super) fn end(&self) -> u64 {
        self.first + self.width
    }

    /// Returns the tumbler `axis · last`.
    fn spelled(&self, last: u64) -> Tumbler {
        Tumbler::new(self.axis.iter().cloned().chain([Nat::from(last)]))
            .expect("an axis and a coordinate are a component or more")
    }

    /// Returns the place's width as a displacement: zero at every component
    /// of the axis, then the width.
    fn displacement(&self) -> Tumbler {
        Tumbler::new(
            self.axis
                .iter()
                .map(|_| Nat::from(0u32))
                .chain([Nat::from(self.width)]),
        )
        .expect("an axis and a width are a component or more")
    }

    /// Returns whether the place contains `t`: the axis a proper prefix of
    /// `t`, and `t`'s next component within the place's coordinates.
    fn contains(&self, t: &Tumbler) -> bool {
        let mut theirs = t.iter();
        for mine in self.axis.iter() {
            if theirs.next() != Some(mine) {
                return false;
            }
        }
        theirs
            .next()
            .and_then(|at| u64::try_from(at).ok())
            .is_some_and(|at| self.first <= at && at < self.end())
    }

    /// Returns whether `prefix` is a prefix of the place's start.
    fn starts_under(&self, prefix: &Tumbler) -> bool {
        let depth = self.axis.len();
        prefix.len() <= depth + 1
            && prefix.iter().enumerate().all(|(i, component)| match self.axis.get(i) {
                Some(mine) => mine == component,
                None => cmp_word(self.first, component) == Ordering::Equal,
            })
    }
}

/// Compares a place's width — zero at `depth` components and then `width`
/// — with the tumbler `t`, in T1 order, building nothing.
fn cmp_width_to(depth: usize, width: u64, t: &Tumbler) -> Ordering {
    let mut theirs = t.iter();
    for _ in 0..depth {
        match theirs.next() {
            None => return Ordering::Greater, // `t` is a proper prefix of the width
            Some(component) if component.bits() != 0 => return Ordering::Less,
            Some(_) => {}
        }
    }
    match theirs.next() {
        None => Ordering::Greater,
        Some(component) => cmp_word(width, component).then_with(|| {
            if theirs.next().is_some() {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }),
    }
}

/// Returns whether a whole span is unit-depth: exactly its own start's
/// subtree span, the span that denotes an address.
fn is_unit_depth(span: &Span) -> bool {
    *span == subtree_of(span.start())
}

// ───────────────────────────── a span, viewed ─────────────────────────────

/// One span of a link's end, lent: the span, viewed.
///
/// It is what [`EndView::spans`] yields. A view is plain data — `Copy`, two
/// words — and making one allocates nothing: for a span the store holds as
/// a place it borrows the place, and for a span held whole, and for a
/// [`Span`] a caller owns (`From<&Span>`), it borrows that span. Which of
/// the two a view is cannot be told from outside and changes no answer.
///
/// **What it answers** is what a [`Span`] answers. Its start, its width and
/// its reach come back owned ([`start`](SpanView::start),
/// [`width`](SpanView::width), [`reach`](SpanView::reach)): a place holds an
/// axis and two numbers, not a tumbler, so one is built when it is asked for
/// and only then. A reader that only compares asks the view itself —
/// whether it contains a tumbler ([`contains`](SpanView::contains)), where
/// its start or its reach lies against one
/// ([`cmp_start`](SpanView::cmp_start), [`cmp_reach`](SpanView::cmp_reach)),
/// whether its start lies under a prefix
/// ([`starts_under`](SpanView::starts_under)) — and for a place each is
/// answered from the axis and the two numbers, building nothing.
///
/// **Equality is the span's.** Two views are equal exactly where the spans
/// they stand for are: one start and one width, component for component,
/// whatever form either is held in and whichever store lent it. `Hash`
/// agrees: it hashes the start's and the width's components, never a
/// pointer. A view equals the [`Span`] it stands for on the same test.
/// `Ord` is by start and then by width, each in M1's tumbler order — the
/// order a sorted answer lists an end's spans in, consistent with `Eq`, and
/// no statement about one span containing another.
///
/// A view borrows what it was lent from and is good for as long as that
/// borrow.
#[derive(Clone, Copy)]
pub struct SpanView<'a>(SeenSpan<'a>);

/// What a span view holds: a place, or a whole span.
#[derive(Clone, Copy)]
enum SeenSpan<'a> {
    Place(&'a Place),
    Whole(&'a Span),
}

impl<'a> SpanView<'a> {
    /// Returns the place the view is of, where it is of one.
    ///
    /// Crate-internal: the hint fold files a place by its parts, and a
    /// whole span by splitting it.
    pub(super) fn as_place(&self) -> Option<&'a Place> {
        match self.0 {
            SeenSpan::Place(place) => Some(place),
            SeenSpan::Whole(_) => None,
        }
    }

    /// Returns the whole span the view is of, where it is of one.
    pub(super) fn as_whole(&self) -> Option<&'a Span> {
        match self.0 {
            SeenSpan::Place(_) => None,
            SeenSpan::Whole(span) => Some(span),
        }
    }

    /// Returns the span's start, its lower endpoint, owned.
    ///
    /// Built from the axis and the first coordinate for a span held as a
    /// place, and a copy of the span's own for one held whole.
    pub fn start(&self) -> Tumbler {
        match self.0 {
            SeenSpan::Place(place) => place.spelled(place.first),
            SeenSpan::Whole(span) => span.start().clone(),
        }
    }

    /// Returns the span's width, its displacement, owned.
    pub fn width(&self) -> Tumbler {
        match self.0 {
            SeenSpan::Place(place) => place.displacement(),
            SeenSpan::Whole(span) => span.width().clone(),
        }
    }

    /// Returns the span's reach, `start ⊕ width`: the tumbler one step past
    /// its last position, owned.
    pub fn reach(&self) -> Tumbler {
        match self.0 {
            SeenSpan::Place(place) => place.spelled(place.end()),
            SeenSpan::Whole(span) => span.reach(),
        }
    }

    /// Returns the span as an owned [`Span`].
    ///
    /// What a caller that keeps a span asks for: a view is good for one
    /// borrow of the state, and a `Span` is the whole, owned form — what a
    /// request names and an answer carries.
    pub fn to_span(&self) -> Span {
        match self.0 {
            SeenSpan::Place(place) => Span::new(place.spelled(place.first), place.displacement())
                .expect("a positive width at the start's last component is T12"),
            SeenSpan::Whole(span) => span.clone(),
        }
    }

    /// Returns how many components the span's start has.
    pub fn start_len(&self) -> usize {
        match self.0 {
            SeenSpan::Place(place) => place.axis.len() + 1,
            SeenSpan::Whole(span) => span.start().len(),
        }
    }

    /// Returns whether the span contains `t`: `start ≤ t < reach`.
    pub fn contains(&self, t: &Tumbler) -> bool {
        match self.0 {
            SeenSpan::Place(place) => place.contains(t),
            SeenSpan::Whole(span) => span.contains(t),
        }
    }

    /// Returns whether the span is level-uniform: its start and its width
    /// of one length.
    pub fn is_level_uniform(&self) -> bool {
        match self.0 {
            SeenSpan::Place(_) => true, // a sibling run is, by its form
            SeenSpan::Whole(span) => span.is_level_uniform(),
        }
    }

    /// Compares the span's start with `t`, in M1's tumbler order.
    pub fn cmp_start(&self, t: &Tumbler) -> Ordering {
        match self.0 {
            SeenSpan::Place(place) => cmp_spelled_to(&place.axis, place.first, t),
            SeenSpan::Whole(span) => span.start().cmp(t),
        }
    }

    /// Compares the span's reach with `t`, in M1's tumbler order.
    ///
    /// For a span held whole the reach is derived for the comparison, as
    /// [`Span::reach`] derives it; a caller comparing one span's reach many
    /// times takes it once through [`SpanView::reach`].
    pub fn cmp_reach(&self, t: &Tumbler) -> Ordering {
        match self.0 {
            SeenSpan::Place(place) => cmp_spelled_to(&place.axis, place.end(), t),
            SeenSpan::Whole(span) => span.reach().cmp(t),
        }
    }

    /// Returns whether `prefix` is a prefix of the span's start: whether the
    /// span starts at `prefix` or beneath it.
    pub fn starts_under(&self, prefix: &Tumbler) -> bool {
        match self.0 {
            SeenSpan::Place(place) => place.starts_under(prefix),
            SeenSpan::Whole(span) => is_prefix(prefix, span.start()),
        }
    }

    /// Returns whether the span shares a position with the span
    /// `[start, reach)`: each starting before the other reaches.
    ///
    /// Crate-internal: the stab's relation asked of one stored span, the
    /// query's two bounds derived once by the caller.
    pub(super) fn overlaps(&self, start: &Tumbler, reach: &Tumbler) -> bool {
        self.cmp_start(reach) == Ordering::Less && self.cmp_reach(start) == Ordering::Greater
    }

    /// Returns whether the span is unit-depth: exactly its own start's
    /// subtree span, the span that denotes an address.
    fn is_unit_depth(&self) -> bool {
        match self.0 {
            SeenSpan::Place(place) => place.width == 1,
            SeenSpan::Whole(span) => is_unit_depth(span),
        }
    }

    /// Compares two spans' starts, in M1's tumbler order.
    fn cmp_starts(&self, other: &SpanView<'_>) -> Ordering {
        match (self.0, other.0) {
            (SeenSpan::Place(a), SeenSpan::Place(b)) => cmp_spelled(&a.axis, a.first, &b.axis, b.first),
            (SeenSpan::Place(a), SeenSpan::Whole(b)) => cmp_spelled_to(&a.axis, a.first, b.start()),
            (SeenSpan::Whole(a), SeenSpan::Place(b)) => cmp_spelled_to(&b.axis, b.first, a.start()).reverse(),
            (SeenSpan::Whole(a), SeenSpan::Whole(b)) => a.start().cmp(b.start()),
        }
    }

    /// Compares two spans' widths, in M1's tumbler order, where their
    /// starts are equal — and so of one length.
    fn cmp_widths(&self, other: &SpanView<'_>) -> Ordering {
        match (self.0, other.0) {
            (SeenSpan::Place(a), SeenSpan::Place(b)) => a.width.cmp(&b.width),
            (SeenSpan::Place(a), SeenSpan::Whole(b)) => cmp_width_to(a.axis.len(), a.width, b.width()),
            (SeenSpan::Whole(a), SeenSpan::Place(b)) => cmp_width_to(b.axis.len(), b.width, a.width()).reverse(),
            (SeenSpan::Whole(a), SeenSpan::Whole(b)) => a.width().cmp(b.width()),
        }
    }
}

/// Views a span a caller owns: the same view an end lends of a span the
/// store holds.
///
/// So a reader that takes views takes a stored link's spans and its own
/// alike, and compares the two.
impl<'a> From<&'a Span> for SpanView<'a> {
    fn from(span: &'a Span) -> SpanView<'a> {
        SpanView(SeenSpan::Whole(span))
    }
}

/// The span's order: by start, then by width.
impl Ord for SpanView<'_> {
    fn cmp(&self, other: &SpanView<'_>) -> Ordering {
        self.cmp_starts(other).then_with(|| self.cmp_widths(other))
    }
}

impl PartialOrd for SpanView<'_> {
    fn partial_cmp(&self, other: &SpanView<'_>) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The span's equality: one start and one width.
impl PartialEq for SpanView<'_> {
    fn eq(&self, other: &SpanView<'_>) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SpanView<'_> {}

/// A view equals the span it stands for.
impl PartialEq<Span> for SpanView<'_> {
    fn eq(&self, span: &Span) -> bool {
        *self == SpanView::from(span)
    }
}

/// A view equals a borrow of the span it stands for.
impl PartialEq<&Span> for SpanView<'_> {
    fn eq(&self, span: &&Span) -> bool {
        *self == SpanView::from(*span)
    }
}

/// Hashes the span: its start's components and its width's.
///
/// Never a pointer, so the hash is the same for one span whichever form it
/// is held in and whichever store lent it.
impl Hash for SpanView<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.0 {
            SeenSpan::Place(place) => {
                let depth = place.axis.len();
                state.write_usize(depth + 1);
                for component in place.axis.iter() {
                    component.hash(state);
                }
                Nat::from(place.first).hash(state);
                state.write_usize(depth + 1);
                let zero = Nat::from(0u32);
                for _ in 0..depth {
                    zero.hash(state);
                }
                Nat::from(place.width).hash(state);
            }
            SeenSpan::Whole(span) => {
                for tumbler in [span.start(), span.width()] {
                    state.write_usize(tumbler.len());
                    for component in tumbler.iter() {
                        component.hash(state);
                    }
                }
            }
        }
    }
}

/// Formats the span the view stands for, as that [`Span`] prints.
impl fmt::Debug for SpanView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_span(), f)
    }
}

// ───────────────────────────── an end, viewed ─────────────────────────────

/// One end of a link — one slot's endset — lent: the endset, viewed.
///
/// It is what [`LinkView::slot`], [`LinkView::from_slot`] and
/// [`LinkView::to_slot`] answer, what [`HeldEnd::view`] lends of a stored
/// end, and what `From<&Endset>` makes of an endset a caller owns. `Copy`,
/// two or three words; making one allocates nothing.
///
/// **What it answers** is what an [`Endset`] answers: its spans, in stored
/// order, each a [`SpanView`] ([`spans`](EndView::spans)); how many there
/// are; whether it covers a tumbler ([`covers`](EndView::covers)); the
/// addresses it denotes ([`addrs`](EndView::addrs),
/// [`single_denoted`](EndView::single_denoted)), which come back owned, an
/// address being built from a place where the store holds one; and the
/// endset itself, whole ([`to_endset`](EndView::to_endset)), for a caller
/// that keeps one or hands one on.
///
/// **Equality is the endset's**: the same spans in the same order, by the
/// spans' own equality, whatever form either end is held in. `Hash` agrees,
/// and an end view equals the [`Endset`] of the same spans. It is value
/// identity, as [`Endset`]'s own is — never type identity, which is
/// [`coverage_class`](crate::coverage_class)'s.
#[derive(Clone, Copy)]
pub struct EndView<'a>(SeenEnd<'a>);

/// What an end view holds: a stored end's places, or a whole endset.
#[derive(Clone, Copy)]
enum SeenEnd<'a> {
    Places(&'a [Place]),
    Whole(&'a Endset),
}

/// The spans of an end, viewed, in stored order.
#[derive(Clone)]
enum SpanViews<'a> {
    Places(std::slice::Iter<'a, Place>),
    Whole(Spans<'a>),
}

impl<'a> Iterator for SpanViews<'a> {
    type Item = SpanView<'a>;
    fn next(&mut self) -> Option<SpanView<'a>> {
        match self {
            SpanViews::Places(places) => places.next().map(|place| SpanView(SeenSpan::Place(place))),
            SpanViews::Whole(spans) => spans.next().map(SpanView::from),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            SpanViews::Places(places) => places.size_hint(),
            SpanViews::Whole(spans) => spans.size_hint(),
        }
    }
}

impl DoubleEndedIterator for SpanViews<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            SpanViews::Places(places) => places.next_back().map(|place| SpanView(SeenSpan::Place(place))),
            SpanViews::Whole(spans) => spans.next_back().map(SpanView::from),
        }
    }
}

impl ExactSizeIterator for SpanViews<'_> {}

impl std::iter::FusedIterator for SpanViews<'_> {}

impl<'a> EndView<'a> {
    /// Returns the end's spans, in stored order, each viewed.
    ///
    /// A representation view, as [`Endset::spans`] is: L5 reads an endset by
    /// membership, not position. The walk knows its length and runs from
    /// either end, and a copy of it is a second cursor at the same place.
    pub fn spans(&self) -> impl DoubleEndedIterator<Item = SpanView<'a>> + ExactSizeIterator + Clone + 'a {
        match self.0 {
            SeenEnd::Places(places) => SpanViews::Places(places.iter()),
            SeenEnd::Whole(endset) => SpanViews::Whole(endset.spans()),
        }
    }

    /// Returns the number of spans in the end's sequence, a repeated span
    /// counted twice, as [`Endset::len`] counts.
    pub fn len(&self) -> usize {
        match self.0 {
            SeenEnd::Places(places) => places.len(),
            SeenEnd::Whole(endset) => endset.len(),
        }
    }

    /// Returns whether the end is `⟨⟩`, the empty endset.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns whether some span of the end contains `t`: `t ∈ coverage(e)`,
    /// total over all of carrier T, as [`Endset::covers`] answers.
    pub fn covers(&self, t: &Tumbler) -> bool {
        self.spans().any(|span| span.contains(t))
    }

    /// Returns the addresses the end denotes (AD readback): the start of
    /// each unit-depth span, in stored order, as [`Endset::addrs`] answers
    /// them — each owned.
    pub fn addrs(&self) -> impl Iterator<Item = Tumbler> + 'a {
        self.spans().filter(SpanView::is_unit_depth).map(|span| span.start())
    }

    /// Returns whether every span is unit-depth — the address-denoting test,
    /// vacuously true for `⟨⟩`.
    pub fn is_address_denoting(&self) -> bool {
        self.spans().all(|span| span.is_unit_depth())
    }

    /// Returns whether every span is level-uniform (`#start = #width`).
    pub fn is_level_uniform(&self) -> bool {
        match self.0 {
            SeenEnd::Places(_) => true, // every place is, by its form
            SeenEnd::Whole(endset) => endset.is_level_uniform(),
        }
    }

    /// Returns the one address the end denotes, if it denotes exactly one:
    /// every span unit-depth and exactly one distinct denoted address, as
    /// [`Endset::single_denoted`] answers — owned.
    pub fn single_denoted(&self) -> Option<Tumbler> {
        let mut spans = self.spans();
        let first = spans.next()?;
        if !first.is_unit_depth() {
            return None;
        }
        for span in spans {
            if !span.is_unit_depth() || span.cmp_starts(&first) != Ordering::Equal {
                return None;
            }
        }
        Some(first.start())
    }

    /// Returns the one address the end names, where it names that address
    /// alone and once, as [`Endset::sole_address`] answers — owned.
    pub fn sole_address(&self) -> Option<Tumbler> {
        (self.len() == 1).then(|| self.single_denoted()).flatten()
    }

    /// Returns the end as an owned [`Endset`]: the same spans in the same
    /// order.
    ///
    /// A copy of the endset where the view is of a whole one, which shares
    /// its block; built span by span where the store holds the end as
    /// places.
    pub fn to_endset(&self) -> Endset {
        match self.0 {
            SeenEnd::Places(_) => Endset::from_spans(self.spans().map(|span| span.to_span())),
            SeenEnd::Whole(endset) => endset.clone(),
        }
    }

    /// Returns the end's coverage class: its type and I0 identity,
    /// [`coverage_class`](crate::coverage_class) of the endset it stands
    /// for, classified where the end stands — no endset is built for it.
    ///
    /// # Panics
    ///
    /// Panics where [`coverage_class`](crate::coverage_class) does: on an
    /// end holding a span that is not level-uniform, naming that
    /// precondition.
    pub fn coverage_class(&self) -> CoverageClass {
        classify(self)
    }

    /// Returns the end folded whole into a `SpanSet`.
    ///
    /// Crate-internal, as the endset's own fold is: FOLLOWLINK's read.
    pub(super) fn to_spanset(self) -> SpanSet {
        self.spans().map(|span| span.to_span()).collect()
    }
}

/// An end as the classifier reads it.
impl Classified for EndView<'_> {
    fn is_address_denoting(&self) -> bool {
        EndView::is_address_denoting(self)
    }

    fn starts(&self) -> impl Iterator<Item = Tumbler> + '_ {
        self.spans().map(|span| span.start())
    }

    fn to_spanset(&self) -> SpanSet {
        EndView::to_spanset(*self)
    }
}

/// Views an endset a caller owns: the same view a stored link lends of an
/// end it holds.
impl<'a> From<&'a Endset> for EndView<'a> {
    fn from(endset: &'a Endset) -> EndView<'a> {
        EndView(SeenEnd::Whole(endset))
    }
}

/// The endset's equality: the same spans in the same order.
impl PartialEq for EndView<'_> {
    fn eq(&self, other: &EndView<'_>) -> bool {
        self.len() == other.len() && self.spans().eq(other.spans())
    }
}

impl Eq for EndView<'_> {}

/// An end view equals the endset of the same spans.
impl PartialEq<Endset> for EndView<'_> {
    fn eq(&self, endset: &Endset) -> bool {
        *self == EndView::from(endset)
    }
}

/// An end view equals a borrow of the endset of the same spans.
impl PartialEq<&Endset> for EndView<'_> {
    fn eq(&self, endset: &&Endset) -> bool {
        *self == EndView::from(*endset)
    }
}

/// An endset equals the end view of the same spans.
impl PartialEq<EndView<'_>> for Endset {
    fn eq(&self, view: &EndView<'_>) -> bool {
        *view == EndView::from(self)
    }
}

/// Hashes the end: how many spans it has, and each span's own hash.
impl Hash for EndView<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_usize(self.len());
        for span in self.spans() {
            span.hash(state);
        }
    }
}

/// Formats the endset the view stands for, as that [`Endset`] prints.
impl fmt::Debug for EndView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_endset(), f)
    }
}

// ───────────────────────────── a stored end ─────────────────────────────

/// One end of a stored link as the store holds it, owned.
///
/// It is what a typed read's [`Tuple`](crate::Tuple) carries for the
/// tuple's `FROM` and `TO`: the stored end itself, by value. A copy of one
/// shares the end's block and asks the heap for nothing, so a read that
/// answers many tuples copies pointers where an endset built for each would
/// build two tumblers a span. It reads as [`EndView`] reads
/// ([`view`](HeldEnd::view)), and the commonest reads are answered here
/// directly.
///
/// The form is the store's own: a block of places where every span is one,
/// and the whole endset where any is not (the module's card). Which a value
/// is cannot be told from outside and changes no answer: equality and the
/// hash are the endset's, the same spans in the same order, and a held end
/// equals the [`Endset`] of the same spans. `From<Endset>` makes one of an
/// endset a caller owns, held whole.
#[derive(Clone)]
pub struct HeldEnd(Form);

/// The two forms of a stored end.
#[derive(Clone)]
enum Form {
    /// Every span a place, in one shared block of exactly their number, and
    /// none where the end has no span.
    Places(Arc<[Place]>),
    /// The end whole: the endset the deposit carried, its block shared.
    Whole(Endset),
}

impl HeldEnd {
    /// Returns the end holding `places`, in order: a block of exactly their
    /// number, and none where there is no place.
    pub(super) fn of_places(places: impl ExactSizeIterator<Item = Place>) -> HeldEnd {
        if places.len() == 0 {
            HeldEnd(Form::Places(Arc::default()))
        } else {
            HeldEnd(Form::Places(places.collect()))
        }
    }

    /// Returns the end's places, where it is held as places.
    pub(super) fn places(&self) -> Option<&[Place]> {
        match &self.0 {
            Form::Places(places) => Some(places),
            Form::Whole(_) => None,
        }
    }

    /// Returns whether `self` and `other` hold one block in one form: the
    /// same storage, never merely equal ends. Two ends of no span hold no
    /// block and are one storage.
    pub(super) fn same_storage(&self, other: &HeldEnd) -> bool {
        match (&self.0, &other.0) {
            (Form::Places(a), Form::Places(b)) => (a.is_empty() && b.is_empty()) || Arc::ptr_eq(a, b),
            (Form::Whole(a), Form::Whole(b)) => a.same_block(b),
            _ => false,
        }
    }

    /// Returns the end, viewed.
    pub fn view(&self) -> EndView<'_> {
        match &self.0 {
            Form::Places(places) => EndView(SeenEnd::Places(places)),
            Form::Whole(endset) => EndView::from(endset),
        }
    }

    /// Returns the end's spans, in stored order, each viewed
    /// ([`EndView::spans`]).
    pub fn spans(&self) -> impl DoubleEndedIterator<Item = SpanView<'_>> + ExactSizeIterator + Clone + '_ {
        self.view().spans()
    }

    /// Returns the number of spans in the end's sequence.
    pub fn len(&self) -> usize {
        self.view().len()
    }

    /// Returns whether the end is `⟨⟩`, the empty endset.
    pub fn is_empty(&self) -> bool {
        self.view().is_empty()
    }

    /// Returns whether some span of the end contains `t`
    /// ([`EndView::covers`]).
    pub fn covers(&self, t: &Tumbler) -> bool {
        self.view().covers(t)
    }

    /// Returns the addresses the end denotes, each owned
    /// ([`EndView::addrs`]).
    pub fn addrs(&self) -> impl Iterator<Item = Tumbler> + '_ {
        self.view().addrs()
    }

    /// Returns the one address the end denotes, if it denotes exactly one,
    /// owned ([`EndView::single_denoted`]).
    pub fn single_denoted(&self) -> Option<Tumbler> {
        self.view().single_denoted()
    }

    /// Returns the end as an owned [`Endset`] ([`EndView::to_endset`]).
    pub fn to_endset(&self) -> Endset {
        self.view().to_endset()
    }
}

/// The end of no span, which holds no block.
impl Default for HeldEnd {
    fn default() -> HeldEnd {
        HeldEnd(Form::Places(Arc::default()))
    }
}

/// An endset a caller owns, as a held end: held whole, its block shared.
impl From<Endset> for HeldEnd {
    fn from(endset: Endset) -> HeldEnd {
        HeldEnd(Form::Whole(endset))
    }
}

/// The endset's equality, whatever form either end is held in.
impl PartialEq for HeldEnd {
    fn eq(&self, other: &HeldEnd) -> bool {
        self.view() == other.view()
    }
}

impl Eq for HeldEnd {}

/// A held end equals the endset of the same spans.
impl PartialEq<Endset> for HeldEnd {
    fn eq(&self, endset: &Endset) -> bool {
        self.view() == *endset
    }
}

/// An endset equals the held end of the same spans.
impl PartialEq<HeldEnd> for Endset {
    fn eq(&self, held: &HeldEnd) -> bool {
        held.view() == *self
    }
}

/// Hashes the end as its view does.
impl Hash for HeldEnd {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.view().hash(state);
    }
}

/// Formats the endset the end stands for, as that [`Endset`] prints.
impl fmt::Debug for HeldEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

// ───────────────────────────── a stored link ─────────────────────────────

/// A link as the map holds it: one pointer to its slots.
///
/// The slots ([`Held`]) stand in one shared block, so a copy of a stored
/// link — which the map makes of every value of each node a deposit's path
/// copies — is a count moved, and the map's entry is a key's pointer and
/// this one.
#[derive(Clone)]
pub(super) struct Stored(Arc<Held>);

/// A stored link's slots.
pub(super) struct Held {
    /// `FROM`, slot 1: places, or whole.
    from: HeldEnd,
    /// `TO`, slot 2: places, or whole.
    to: HeldEnd,
    /// `TYPE`, slot 3: the whole endset, the one copy the hints keep of its
    /// value where the fold has met it.
    ty: Endset,
    /// The slots past the third, each whole, in order: none for a triple,
    /// which is every link a write path stores.
    wider: Arc<[Endset]>,
}

impl Held {
    /// Returns the slots a fold leaves for a link: its two ends as the
    /// filing made them, its type slot and its slots past the third.
    pub(super) fn new(from: HeldEnd, to: HeldEnd, ty: Endset, wider: Arc<[Endset]>) -> Held {
        Held { from, to, ty, wider }
    }

    /// Returns whether `self` and `other` hold every slot in one storage:
    /// the same blocks, never merely equal slots.
    fn same_storage(&self, other: &Held) -> bool {
        self.from.same_storage(&other.from)
            && self.to.same_storage(&other.to)
            && self.ty.same_block(&other.ty)
            && ((self.wider.is_empty() && other.wider.is_empty()) || Arc::ptr_eq(&self.wider, &other.wider))
    }
}

impl Stored {
    /// Returns the stored form of `held`.
    pub(super) fn of(held: Held) -> Stored {
        Stored(Arc::new(held))
    }

    /// Returns `link` as the decode holds it: every slot whole, each
    /// sharing the link's own endset.
    ///
    /// The decode's door. It makes no place and adds no axis: a place is
    /// the fold's to make, at the rebuild that follows.
    pub(super) fn whole(link: &Link) -> Stored {
        Stored::of(Held {
            from: HeldEnd::from(link.from_slot().clone()),
            to: HeldEnd::from(link.to_slot().clone()),
            ty: link.type_slot().clone(),
            wider: wider_of(link),
        })
    }

    /// Makes the stored link hold `held` where it does not already hold
    /// the same storage.
    ///
    /// The rebuild's step: a link that alone holds its slots takes the new
    /// ones where they stand; one whose slots another holder shares takes
    /// a block of its own.
    pub(super) fn hold(&mut self, held: Held) {
        if self.0.same_storage(&held) {
            return;
        }
        match Arc::get_mut(&mut self.0) {
            Some(mine) => *mine = held,
            None => self.0 = Arc::new(held),
        }
    }

    /// Returns the stored link, viewed.
    pub(super) fn view(&self) -> LinkView<'_> {
        LinkView(SeenLink::Stored(&self.0))
    }

    /// Returns `FROM`, as the store holds it.
    pub(super) fn from(&self) -> &HeldEnd {
        &self.0.from
    }

    /// Returns `TO`, as the store holds it.
    pub(super) fn to(&self) -> &HeldEnd {
        &self.0.to
    }

    /// Returns the stored link in its written form: the bytes the [`Link`]
    /// it stands for writes, spelled through `scratch`.
    pub(super) fn written<'a>(&'a self, scratch: &'a Scratch) -> Written<'a> {
        Written { held: &self.0, scratch }
    }
}

/// Formats the link the stored form stands for, as that [`Link`] prints.
impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

/// Returns `link`'s slots past the third, each shared, in one block — and
/// no block for a triple.
fn wider_of(link: &Link) -> Arc<[Endset]> {
    if link.arity() <= 3 {
        Arc::default()
    } else {
        link.slots().skip(3).cloned().collect::<Vec<Endset>>().into()
    }
}

// ───────────────────────────── a link, viewed ─────────────────────────────

/// A link lent: a stored link, or a [`Link`] a caller owns, viewed.
///
/// It is what [`LinkState::readlink`](crate::LinkState::readlink) answers,
/// and what `From<&Link>` makes of a link a caller holds — a deposit's
/// record, a staged value — so a reader that takes views reads a stored
/// link and its own alike. `Copy`, two words; making one allocates nothing.
///
/// **What it answers** is what a [`Link`] answers: its arity, each slot by
/// its 1-based position ([`slot`](LinkView::slot)) and the three standard
/// slots by name, each end a view ([`EndView`]) and the type slot the
/// endset itself, lent — the store holds a link's type endset whole, so a
/// reader that asks only a link's type borrows it and builds nothing; and
/// the link itself, whole ([`to_link`](LinkView::to_link)), for a caller
/// that keeps one.
///
/// **Equality is the link's value**: the same arity, and each slot the same
/// spans in the same order. A view equals the [`Link`] it stands for.
/// Structural, as [`Link`]'s own is — never link identity, which is the
/// store address (L11b).
#[derive(Clone, Copy)]
pub struct LinkView<'a>(SeenLink<'a>);

/// What a link view holds: a stored link's slots, or a whole link.
#[derive(Clone, Copy)]
enum SeenLink<'a> {
    Stored(&'a Held),
    Whole(&'a Link),
}

impl<'a> LinkView<'a> {
    /// Returns the stored slots the view is of, where it is of a stored
    /// link.
    ///
    /// Crate-internal: the hint fold keeps an end it finds already in its
    /// stored form as it stands.
    pub(super) fn as_held(&self) -> Option<(&'a HeldEnd, &'a HeldEnd)> {
        match self.0 {
            SeenLink::Stored(held) => Some((&held.from, &held.to)),
            SeenLink::Whole(_) => None,
        }
    }

    /// Returns the slots past the third, each shared, in one block: the
    /// stored link's own block, or one built of the whole link's.
    pub(super) fn wider(&self) -> Arc<[Endset]> {
        match self.0 {
            SeenLink::Stored(held) => Arc::clone(&held.wider),
            SeenLink::Whole(link) => wider_of(link),
        }
    }

    /// Returns the arity, `|L| ≥ 3`.
    pub fn arity(&self) -> usize {
        match self.0 {
            SeenLink::Stored(held) => 3 + held.wider.len(),
            SeenLink::Whole(link) => link.arity(),
        }
    }

    /// Returns the slot sequence, in order, each end viewed — the whole
    /// value's walk, as [`Link::slots`] is.
    pub fn slots(&self) -> impl ExactSizeIterator<Item = EndView<'a>> + Clone + 'a {
        let link = *self;
        (0..link.arity()).map(move |position| link.slot(position + 1).expect("a slot within the arity"))
    }

    /// Looks up a 1-based slot: `None` iff `slot < 1 ∨ slot > arity`,
    /// FOLLOWLINK's post-lookup arity bound.
    pub fn slot(&self, slot: usize) -> Option<EndView<'a>> {
        match self.0 {
            SeenLink::Stored(held) => match slot {
                1 => Some(held.from.view()),
                2 => Some(held.to.view()),
                3 => Some(EndView::from(&held.ty)),
                _ => held.wider.get(slot.checked_sub(4)?).map(EndView::from),
            },
            SeenLink::Whole(link) => link.slot(slot).map(EndView::from),
        }
    }

    /// Returns `e₁` (`FROM` = 1), viewed.
    pub fn from_slot(&self) -> EndView<'a> {
        match self.0 {
            SeenLink::Stored(held) => held.from.view(),
            SeenLink::Whole(link) => EndView::from(link.from_slot()),
        }
    }

    /// Returns `e₂` (`TO` = 2), viewed.
    pub fn to_slot(&self) -> EndView<'a> {
        match self.0 {
            SeenLink::Stored(held) => held.to.view(),
            SeenLink::Whole(link) => EndView::from(link.to_slot()),
        }
    }

    /// Returns `e₃` (`TYPE` = 3): the type endset itself, lent.
    pub fn type_slot(&self) -> &'a Endset {
        match self.0 {
            SeenLink::Stored(held) => &held.ty,
            SeenLink::Whole(link) => link.type_slot(),
        }
    }

    /// Returns the link as an owned [`Link`]: the same slots, each the same
    /// spans in the same order.
    ///
    /// What a caller that keeps a link asks for. A copy of the link where
    /// the view is of a whole one, which shares its block; where it is of a
    /// stored link, each end the store holds as places is built span by
    /// span, and each slot it holds whole is shared.
    pub fn to_link(&self) -> Link {
        match self.0 {
            SeenLink::Stored(held) if held.wider.is_empty() => {
                Link::triple(held.from.to_endset(), held.to.to_endset(), held.ty.clone())
            }
            SeenLink::Stored(_) => Link::new(self.slots().map(|end| end.to_endset()))
                .expect("a stored link holds three slots or more"),
            SeenLink::Whole(link) => link.clone(),
        }
    }
}

/// Views a link a caller owns: the same view the store lends of a link it
/// holds.
impl<'a> From<&'a Link> for LinkView<'a> {
    fn from(link: &'a Link) -> LinkView<'a> {
        LinkView(SeenLink::Whole(link))
    }
}

/// The link's value: one arity, and each slot the same spans in the same
/// order.
impl PartialEq for LinkView<'_> {
    fn eq(&self, other: &LinkView<'_>) -> bool {
        self.arity() == other.arity() && self.slots().eq(other.slots())
    }
}

impl Eq for LinkView<'_> {}

/// A view equals the link it stands for.
impl PartialEq<Link> for LinkView<'_> {
    fn eq(&self, link: &Link) -> bool {
        *self == LinkView::from(link)
    }
}

/// A view equals a borrow of the link it stands for.
impl PartialEq<&Link> for LinkView<'_> {
    fn eq(&self, link: &&Link) -> bool {
        *self == LinkView::from(*link)
    }
}

/// Formats the link the view stands for, as that [`Link`] prints.
impl fmt::Debug for LinkView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_link(), f)
    }
}

// ───────────────────────────── the written form ─────────────────────────────

/// The components a place's start and its width are gathered into to be
/// written, kept from span to span so a write of the whole map asks the
/// heap for one block and no more.
pub(super) type Scratch = RefCell<Vec<Nat>>;

/// A stored link in its written form: the bytes the [`Link`] it stands
/// for writes.
///
/// It hands a serializer what `Link`'s own write hands it, call for call:
/// one field `slots`, a sequence of the link's endsets; each endset the
/// sequence of its spans; each span its start and its width, each a tumbler
/// in M1's written form (`skep_address::written`). So a stored link is one
/// byte string under the checkpoint's codec, and one tree under a rendering
/// of the data model, whatever form its ends are held in. A place's start
/// and width are spelled from its axis and its two numbers through the
/// shared buffer, and a whole span's from the span's own tumblers, lent: no
/// tumbler is built or copied for the write.
pub(super) struct Written<'a> {
    held: &'a Held,
    scratch: &'a Scratch,
}

impl Serialize for Written<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut link = serializer.serialize_struct("Link", 1)?;
        link.serialize_field("slots", &WrittenSlots(self))?;
        link.end()
    }
}

/// A stored link's slots, as the sequence of endsets they are.
struct WrittenSlots<'a>(&'a Written<'a>);

impl Serialize for WrittenSlots<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Written { held, scratch } = *self.0;
        let mut slots = serializer.serialize_seq(Some(3 + held.wider.len()))?;
        slots.serialize_element(&WrittenEnd(held.from.view(), scratch))?;
        slots.serialize_element(&WrittenEnd(held.to.view(), scratch))?;
        slots.serialize_element(&WrittenEnd(EndView::from(&held.ty), scratch))?;
        for slot in held.wider.iter() {
            slots.serialize_element(&WrittenEnd(EndView::from(slot), scratch))?;
        }
        slots.end()
    }
}

/// One end, as the endset it stands for is written.
struct WrittenEnd<'a>(EndView<'a>, &'a Scratch);

impl Serialize for WrittenEnd<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct("Endset", &WrittenSpans(self.0, self.1))
    }
}

/// An end's spans, as the sequence they are.
struct WrittenSpans<'a>(EndView<'a>, &'a Scratch);

impl Serialize for WrittenSpans<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut spans = serializer.serialize_seq(Some(self.0.len()))?;
        for span in self.0.spans() {
            spans.serialize_element(&WrittenSpan(span, self.1))?;
        }
        spans.end()
    }
}

/// One span, as its start and its width, each a tumbler in its written
/// form.
struct WrittenSpan<'a>(SpanView<'a>, &'a Scratch);

impl Serialize for WrittenSpan<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut pair = serializer.serialize_tuple(2)?;
        match (self.0).0 {
            SeenSpan::Whole(span) => {
                pair.serialize_element(&Sequence::from(span.start()))?;
                pair.serialize_element(&Sequence::from(span.width()))?;
            }
            SeenSpan::Place(place) => {
                let mut parts = self.1.borrow_mut();
                // The start: the axis, then the first coordinate.
                parts.clear();
                parts.extend(place.axis.iter().cloned());
                parts.push(Nat::from(place.first));
                pair.serialize_element(&Sequence::new(&parts).map_err(S::Error::custom)?)?;
                // The width: zero at every component of the axis, then the
                // width.
                let depth = place.axis.len();
                for part in &mut parts[..depth] {
                    *part = Nat::from(0u32);
                }
                parts[depth] = Nat::from(place.width);
                pair.serialize_element(&Sequence::new(&parts).map_err(S::Error::custom)?)?;
            }
        }
        pair.end()
    }
}

// ───────────────────────────── the seam's parts ─────────────────────────────

/// TEST SEAM: how the map holds one end of a stored link.
///
/// A place is lent as its axis where that stands in the store — so a suite
/// tells the span index's own allocation from an equal copy by where the
/// components stand — its first coordinate and its width.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[derive(Debug)]
pub enum HeldForm<'a> {
    /// Every span a place, in order: its axis, its first and its width.
    Places(Vec<(&'a [Nat], u64, u64)>),
    /// The end whole.
    Whole(&'a Endset),
}

impl HeldEnd {
    /// TEST SEAM: lends the form the end is held in.
    #[cfg(feature = "test-hooks")]
    pub(super) fn form(&self) -> HeldForm<'_> {
        match &self.0 {
            Form::Places(places) => {
                HeldForm::Places(places.iter().map(|place| (&*place.axis, place.first, place.width)).collect())
            }
            Form::Whole(endset) => HeldForm::Whole(endset),
        }
    }
}

/// TEST SEAM: names the inline sizes of the stored form's own types and of
/// the views onto `sizes`.
#[cfg(feature = "test-hooks")]
pub(super) fn sizes(sizes: &mut Vec<(&'static str, usize)>) {
    sizes.push(("Place", std::mem::size_of::<Place>()));
    sizes.push(("a place behind a thin pointer", std::mem::size_of::<(Arc<Vec<Nat>>, u64, u64)>()));
    sizes.push(("HeldEnd", std::mem::size_of::<HeldEnd>()));
    sizes.push(("Stored", std::mem::size_of::<Stored>()));
    sizes.push(("Held", std::mem::size_of::<Held>()));
    sizes.push(("LinkView", std::mem::size_of::<LinkView<'_>>()));
    sizes.push(("EndView", std::mem::size_of::<EndView<'_>>()));
    sizes.push(("SpanView", std::mem::size_of::<SpanView<'_>>()));
}
