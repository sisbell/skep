//! The view of one ispan a walk of an arrangement lends ([`IspanView`]).
//!
//! An ispan-list holds an ispan that fits two machine words as its origin's
//! handle and the two words, and holds no [`Ispan`] to lend for it. What a
//! walk hands out instead is a view: a small plain value that stands for
//! the ispan and answers what a reader asks of one.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use num_traits::{One, Zero};
use skep_address::{ordinal, Address, Nat, Span, Tumbler};

use super::origins::Origins;
use super::place::{Lent, Place};
use crate::ispan::Ispan;
use crate::ispan_union::Chained;

/// One ispan of an arrangement, lent by a walk of it: the ispan, viewed.
///
/// It is what [`M5State::content_ispans`](crate::M5State::content_ispans) and
/// [`link_ispans`](crate::M5State::link_ispans) yield, an ispan at a step. A view
/// is plain data — `Copy`, three or four words — and making one allocates
/// nothing: for an ispan the list holds compactly it is the handle of the
/// ispan's origin, its first ordinal and its width, beside a borrow of the
/// table the origin is named in; for an ispan the list holds whole, and for an
/// [`Ispan`] a caller owns (`From<&Ispan>`), a borrow of that ispan. Which of the
/// two a view is cannot be told from outside and changes no answer.
///
/// **What it answers** is what an [`Ispan`] answers, each total: where the ispan
/// starts ([`i_start`](IspanView::i_start)), how wide it is
/// ([`width`](IspanView::width)), where it reaches
/// ([`reach`](IspanView::reach)), its I-extent as a span
/// ([`iextent`](IspanView::iextent)), its addresses
/// ([`addrs`](IspanView::addrs)), and the ispan itself, owned
/// ([`to_ispan`](IspanView::to_ispan)). Each answer is owned: a view holds an
/// origin and two numbers, not an address, so an address, a span and an ispan
/// are built when they are asked for and only then. A reader that needs
/// only whether two ispans are the same, or how wide one is, builds nothing.
///
/// **Equality is the ispan's.** Two views are equal exactly where the ispans
/// they stand for are: the same origin, component for component, the same
/// first ordinal and the same width. A handle is never compared across two
/// tables, so views lent by two states — two snapshots, a world before a
/// commit and the world after it, a state folded and the same state read
/// back from a rendering — compare as their ispans do, whatever number each
/// state's table gave an origin. A view equals an [`Ispan`] on the same test,
/// the view on the left: `Ispan` itself gains no comparison, so a
/// `Vec<Ispan>` compared with an untyped empty vector still names one type.
/// `Hash` agrees with `Eq`: it hashes the origin's components, the ordinal
/// and the width, and never a handle, so a set keyed on views keeps each
/// ispan once however the views came by it. There is no `Ord`, for
/// [`Ispan`]'s reason: an ispan's place in an arrangement is its V-order, which
/// the value does not carry.
///
/// A view borrows the state it was lent by, as the walk does, and is good
/// for as long as that borrow.
#[derive(Clone, Copy)]
pub struct IspanView<'a>(Seen<'a>);

#[cfg(test)]
thread_local! {
    /// The owned ispans this thread's views have built for
    /// [`IspanView::as_ispan`], counted for the suites.
    static BUILT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// What a view holds: a place beside the table that names its origin, or
/// a whole ispan.
#[derive(Clone, Copy)]
enum Seen<'a> {
    Place(&'a Origins, Place),
    Whole(&'a Ispan),
}

impl<'a> IspanView<'a> {
    /// Returns the view of `ispan`, an ispan of a list read beside `origins`.
    #[inline]
    pub(crate) fn of(ispan: Lent<'a>, origins: &'a Origins) -> IspanView<'a> {
        match ispan {
            Lent::Place(place) => IspanView(Seen::Place(origins, place)),
            Lent::Whole(ispan) => IspanView(Seen::Whole(ispan)),
        }
    }

    /// Returns the ispan's origin, lent: its start's leading components, the
    /// `doc·0·subspace` its ordinal counts within.
    ///
    /// From the table for an ispan held compactly, and from the ispan's own
    /// start for one held whole.
    pub(crate) fn origin(&self) -> &'a [Nat] {
        match self.0 {
            Seen::Place(origins, place) => origins.origin(place.origin()),
            Seen::Whole(ispan) => ispan.i_start.leading(),
        }
    }

    /// Returns the ispan's first ordinal: its start's last component.
    pub(crate) fn ord(&self) -> Cow<'a, Nat> {
        match self.0 {
            Seen::Place(_, place) => Cow::Owned(Nat::from(place.ord())),
            Seen::Whole(ispan) => Cow::Borrowed(ordinal(ispan.i_start.tumbler())),
        }
    }

    /// Returns the ordinal one past the ispan's last: its ordinal and its
    /// width summed.
    pub(crate) fn reach_ord(&self) -> Nat {
        match self.0 {
            Seen::Place(_, place) => Nat::from(place.reach()),
            Seen::Whole(ispan) => ordinal(ispan.i_start.tumbler()) + &ispan.width,
        }
    }

    /// Returns the ispan's width, ≥ 1.
    ///
    /// Owned: an ispan held compactly holds its width as a word and has no
    /// number to lend. A number of one word holds its digit inside itself,
    /// so nothing is allocated for it.
    #[inline]
    pub fn width(&self) -> Nat {
        self.width_lent().into_owned()
    }

    /// Returns the ispan's width, lent where the view is of a whole ispan: what
    /// the view's own comparison and hash read, cloning no number.
    fn width_lent(&self) -> Cow<'a, Nat> {
        match self.0 {
            Seen::Place(_, place) => Cow::Owned(Nat::from(place.width())),
            Seen::Whole(ispan) => Cow::Borrowed(&ispan.width),
        }
    }

    /// Returns the ispan's first I-address, built: its origin's components
    /// and its first ordinal.
    ///
    /// A full element position, T4-valid by construction, as
    /// [`Ispan::i_start`] is.
    pub fn i_start(&self) -> Address {
        match self.0 {
            Seen::Place(origins, place) => Lent::Place(place).addr_at(&Nat::zero(), origins),
            Seen::Whole(ispan) => ispan.i_start.clone(),
        }
    }

    /// Returns the tumbler one I-step past the ispan's last position.
    ///
    /// It is what [`Ispan::reach`] answers of the ispan: the exclusive end of
    /// its I-extent, a bound and not a position.
    pub fn reach(&self) -> Tumbler {
        match self.0 {
            Seen::Place(..) => {
                Tumbler::new(self.origin().iter().cloned().chain([self.reach_ord()])).expect("an origin and an ordinal are a component or more")
            }
            Seen::Whole(ispan) => ispan.reach(),
        }
    }

    /// Returns the ispan's I-extent: the one admissible lift of an ispan to a
    /// span, as [`Ispan::iextent`] answers it.
    ///
    /// Level-uniform and element-level, `[i_start, reach)`. The
    /// mixed-length hazard stated on [`Ispan::iextent`] is this lift's too:
    /// a set aggregating the extents of ispans whose origins sit at different
    /// depths is outside the domain of M1's length-gated set operations.
    pub fn iextent(&self) -> Span {
        match self.0 {
            Seen::Place(_, place) => {
                let origin = self.origin();
                let start = Tumbler::new(origin.iter().cloned().chain([Nat::from(place.ord())])).expect("an origin and an ordinal are a component or more");
                // The width as a displacement: zero at every component but
                // the last, where the ordinal moves.
                let width = Tumbler::new(origin.iter().map(|_| Nat::zero()).chain([Nat::from(place.width())])).expect("as long as the start");
                Span::new(start, width).expect("a positive width at the start's last component is T12")
            }
            Seen::Whole(ispan) => ispan.iextent(),
        }
    }

    /// Returns the ispan's addresses: offsets `[0, width)`, in I-order,
    /// which is V-order.
    ///
    /// The sequence [`Ispan::addrs`] yields for the ispan. Owned addresses,
    /// each built as it is pulled, and no `ExactSizeIterator`, for the
    /// reasons stated there.
    pub fn addrs(&self) -> impl Iterator<Item = Address> + 'a {
        let view = *self;
        let width = self.width();
        let mut k = Nat::zero();
        std::iter::from_fn(move || {
            (k < width).then(|| {
                let address = view.addr_at(&k);
                k = &k + Nat::one();
                address
            })
        })
    }

    /// Returns the address at offset `k` of the ispan.
    ///
    /// **Precondition.** `k ≤ width`, as [`Ispan::addr_at`] requires.
    fn addr_at(&self, k: &Nat) -> Address {
        match self.0 {
            Seen::Place(origins, place) => Lent::Place(place).addr_at(k, origins),
            Seen::Whole(ispan) => ispan.addr_at(k),
        }
    }

    /// Returns the ispan as an owned [`Ispan`].
    ///
    /// What a caller that keeps an ispan asks for: a view is good for one
    /// borrow of the state, and an `Ispan` is the whole, owned form — what a
    /// request names, a record carries and `resolve` answers.
    pub fn to_ispan(&self) -> Ispan {
        match self.0 {
            Seen::Place(origins, place) => Lent::Place(place).to_ispan(origins),
            Seen::Whole(ispan) => ispan.clone(),
        }
    }

    /// Returns whether the ispan's I-extent overlaps the tumbler interval
    /// `[start, reach)`: whether the ispan starts below `reach` and `start`
    /// lies below the ispan's reach.
    ///
    /// The two bounds of the ispan are compared as its origin's components
    /// and an ordinal, in the tumbler order and across lengths, so nothing
    /// is built for the answer whichever form the ispan is held in. It is
    /// the test a walk makes of a block before it asks the block's own
    /// arithmetic: a span that holds an address of the ispan overlaps its
    /// I-extent, so a block this refuses holds none of the span's addresses.
    /// The converse does not hold — a span lying strictly beneath one
    /// address of the ispan overlaps the extent and holds no address of it —
    /// so a block this admits is still asked.
    pub(crate) fn meets(&self, start: &Tumbler, reach: &Tumbler) -> bool {
        let origin = self.origin();
        let (first, past) = (self.ord(), self.reach_ord());
        origin.iter().chain([&*first]).cmp(reach.iter()) == Ordering::Less
            && start.iter().cmp(origin.iter().chain([&past])) == Ordering::Less
    }

    /// Returns the ispan as an [`Ispan`], lent where the view is of a whole
    /// ispan and built where it is of a place.
    ///
    /// A walk that asks each block's arithmetic asks [`meets`](IspanView::meets)
    /// first, and this only of a block a span reaches: an ispan held as a
    /// place has no [`Ispan`] to lend, so one is built for it here.
    pub(crate) fn as_ispan(&self) -> Cow<'a, Ispan> {
        match self.0 {
            Seen::Place(..) => {
                #[cfg(test)]
                BUILT.with(|built| built.set(built.get() + 1));
                Cow::Owned(self.to_ispan())
            }
            Seen::Whole(ispan) => Cow::Borrowed(ispan),
        }
    }

    /// Returns how many owned ispans this thread's views have built to
    /// answer [`as_ispan`](IspanView::as_ispan): the count a suite takes of
    /// a walk that asks each block's arithmetic.
    #[cfg(test)]
    pub(crate) fn owned_built() -> u64 {
        BUILT.with(std::cell::Cell::get)
    }

    /// Returns whether `other` lies in this ispan's content chain: whether
    /// the two share an origin.
    ///
    /// One handle where both are held compactly in one table, and the
    /// origins' components otherwise.
    pub(crate) fn same_origin(&self, other: &IspanView<'_>) -> bool {
        match (self.0, other.0) {
            (Seen::Place(mine, a), Seen::Place(theirs, b)) if mine.same_as(theirs) => a.origin() == b.origin(),
            _ => {
                let (mine, theirs) = (self.origin(), other.origin());
                std::ptr::eq(mine, theirs) || mine == theirs
            }
        }
    }
}

/// A view as the union of an ispan set reads it: by its content chain and its
/// two ordinals, one chain being one handle where both views are of one
/// table.
impl Chained for IspanView<'_> {
    fn chain(&self) -> &[Nat] {
        self.origin()
    }

    fn first(&self) -> Cow<'_, Nat> {
        self.ord()
    }

    fn reach(&self) -> Nat {
        self.reach_ord()
    }

    fn start(&self) -> Address {
        self.i_start()
    }

    fn same_chain(&self, other: &Self) -> bool {
        self.same_origin(other)
    }
}

/// Views an ispan a caller owns: the same view a walk lends of an ispan a list
/// holds.
///
/// So a reader that takes views takes a list's ispans and its own ispans
/// alike, and compares the two.
impl<'a> From<&'a Ispan> for IspanView<'a> {
    fn from(ispan: &'a Ispan) -> IspanView<'a> {
        IspanView(Seen::Whole(ispan))
    }
}

/// The ispan's equality: one origin, one first ordinal, one width.
impl PartialEq for IspanView<'_> {
    fn eq(&self, other: &IspanView<'_>) -> bool {
        match (self.0, other.0) {
            (Seen::Place(_, a), Seen::Place(_, b)) => a.ord() == b.ord() && a.width() == b.width() && self.same_origin(other),
            (Seen::Whole(a), Seen::Whole(b)) => a == b,
            _ => self.width_lent() == other.width_lent() && self.ord() == other.ord() && self.same_origin(other),
        }
    }
}

impl Eq for IspanView<'_> {}

/// A view equals the ispan it stands for.
impl PartialEq<Ispan> for IspanView<'_> {
    fn eq(&self, ispan: &Ispan) -> bool {
        *self == IspanView::from(ispan)
    }
}

/// A view equals a borrow of the ispan it stands for.
impl PartialEq<&Ispan> for IspanView<'_> {
    fn eq(&self, ispan: &&Ispan) -> bool {
        *self == IspanView::from(*ispan)
    }
}

/// Hashes the ispan: its origin's components, its ordinal and its width.
///
/// Never a handle, so the hash is the same for one ispan whichever table
/// numbers its origin and whichever form it is held in.
impl Hash for IspanView<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.origin().hash(state);
        self.ord().hash(state);
        self.width_lent().hash(state);
    }
}

/// Formats the ispan the view stands for, as that [`Ispan`] prints.
impl fmt::Debug for IspanView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_ispan(), f)
    }
}
