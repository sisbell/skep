//! The view of one run a walk of an arrangement lends ([`RunView`]).
//!
//! A run-list holds a run that fits two machine words as its origin's
//! handle and the two words, and holds no [`Run`] to lend for it. What a
//! walk hands out instead is a view: a small plain value that stands for
//! the run and answers what a reader asks of one.

use std::borrow::Cow;
use std::fmt;
use std::hash::{Hash, Hasher};

use num_traits::{One, Zero};
use skep_address::{ordinal, Address, Nat, Span, Tumbler};

use super::origins::Origins;
use super::place::{Lent, Place};
use crate::run::Run;
use crate::run_union::Chained;

/// One run of an arrangement, lent by a walk of it: the run, viewed.
///
/// It is what [`M5State::content_runs`](crate::M5State::content_runs) and
/// [`link_runs`](crate::M5State::link_runs) yield, a run at a step. A view
/// is plain data — `Copy`, three or four words — and making one allocates
/// nothing: for a run the list holds compactly it is the handle of the
/// run's origin, its first ordinal and its width, beside a borrow of the
/// table the origin is named in; for a run the list holds whole, and for a
/// [`Run`] a caller owns (`From<&Run>`), a borrow of that run. Which of the
/// two a view is cannot be told from outside and changes no answer.
///
/// **What it answers** is what a [`Run`] answers, each total: where the run
/// starts ([`i_start`](RunView::i_start)), how wide it is
/// ([`width`](RunView::width)), where it reaches
/// ([`reach`](RunView::reach)), its I-extent as a span
/// ([`iextent`](RunView::iextent)), its addresses
/// ([`addrs`](RunView::addrs)), and the run itself, owned
/// ([`to_run`](RunView::to_run)). Each answer is owned: a view holds an
/// origin and two numbers, not an address, so an address, a span and a run
/// are built when they are asked for and only then. A reader that needs
/// only whether two runs are the same, or how wide one is, builds nothing.
///
/// **Equality is the run's.** Two views are equal exactly where the runs
/// they stand for are: the same origin, component for component, the same
/// first ordinal and the same width. A handle is never compared across two
/// tables, so views lent by two states — two snapshots, a world before a
/// commit and the world after it, a state folded and the same state read
/// back from a rendering — compare as their runs do, whatever number each
/// state's table gave an origin. A view equals a [`Run`] on the same test,
/// the view on the left: `Run` itself gains no comparison, so a
/// `Vec<Run>` compared with an untyped empty vector still names one type.
/// `Hash` agrees with `Eq`: it hashes the origin's components, the ordinal
/// and the width, and never a handle, so a set keyed on views keeps each
/// run once however the views came by it. There is no `Ord`, for
/// [`Run`]'s reason: a run's place in an arrangement is its V-order, which
/// the value does not carry.
///
/// A view borrows the state it was lent by, as the walk does, and is good
/// for as long as that borrow.
#[derive(Clone, Copy)]
pub struct RunView<'a>(Seen<'a>);

/// What a view holds: a place beside the table that names its origin, or
/// a whole run.
#[derive(Clone, Copy)]
enum Seen<'a> {
    Place(&'a Origins, Place),
    Whole(&'a Run),
}

impl<'a> RunView<'a> {
    /// Returns the view of `run`, a run of a list read beside `origins`.
    #[inline]
    pub(crate) fn of(run: Lent<'a>, origins: &'a Origins) -> RunView<'a> {
        match run {
            Lent::Place(place) => RunView(Seen::Place(origins, place)),
            Lent::Whole(run) => RunView(Seen::Whole(run)),
        }
    }

    /// Returns the run's origin, lent: its start's leading components, the
    /// `doc·0·subspace` its ordinal counts within.
    ///
    /// From the table for a run held compactly, and from the run's own
    /// start for one held whole.
    pub(crate) fn origin(&self) -> &'a [Nat] {
        match self.0 {
            Seen::Place(origins, place) => origins.origin(place.origin()),
            Seen::Whole(run) => run.i_start.leading(),
        }
    }

    /// Returns the run's first ordinal: its start's last component.
    pub(crate) fn ord(&self) -> Cow<'a, Nat> {
        match self.0 {
            Seen::Place(_, place) => Cow::Owned(Nat::from(place.ord())),
            Seen::Whole(run) => Cow::Borrowed(ordinal(run.i_start.tumbler())),
        }
    }

    /// Returns the ordinal one past the run's last: its ordinal and its
    /// width summed.
    pub(crate) fn reach_ord(&self) -> Nat {
        match self.0 {
            Seen::Place(_, place) => Nat::from(place.reach()),
            Seen::Whole(run) => ordinal(run.i_start.tumbler()) + &run.width,
        }
    }

    /// Returns the run's width, ≥ 1.
    ///
    /// Owned: a run held compactly holds its width as a word and has no
    /// number to lend. A number of one word holds its digit inside itself,
    /// so nothing is allocated for it.
    #[inline]
    pub fn width(&self) -> Nat {
        self.width_lent().into_owned()
    }

    /// Returns the run's width, lent where the view is of a whole run: what
    /// the view's own comparison and hash read, cloning no number.
    fn width_lent(&self) -> Cow<'a, Nat> {
        match self.0 {
            Seen::Place(_, place) => Cow::Owned(Nat::from(place.width())),
            Seen::Whole(run) => Cow::Borrowed(&run.width),
        }
    }

    /// Returns the run's first I-address, built: its origin's components
    /// and its first ordinal.
    ///
    /// A full element position, T4-valid by construction, as
    /// [`Run::i_start`] is.
    pub fn i_start(&self) -> Address {
        match self.0 {
            Seen::Place(origins, place) => Lent::Place(place).addr_at(&Nat::zero(), origins),
            Seen::Whole(run) => run.i_start.clone(),
        }
    }

    /// Returns the tumbler one I-step past the run's last position.
    ///
    /// It is what [`Run::reach`] answers of the run: the exclusive end of
    /// its I-extent, a bound and not a position.
    pub fn reach(&self) -> Tumbler {
        match self.0 {
            Seen::Place(..) => {
                Tumbler::new(self.origin().iter().cloned().chain([self.reach_ord()])).expect("an origin and an ordinal are a component or more")
            }
            Seen::Whole(run) => run.reach(),
        }
    }

    /// Returns the run's I-extent: the one admissible lift of a run to a
    /// span, as [`Run::iextent`] answers it.
    ///
    /// Level-uniform and element-level, `[i_start, reach)`. The
    /// mixed-length hazard stated on [`Run::iextent`] is this lift's too:
    /// a set aggregating the extents of runs whose origins sit at different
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
            Seen::Whole(run) => run.iextent(),
        }
    }

    /// Returns the run's addresses: offsets `[0, width)`, in I-order,
    /// which is V-order.
    ///
    /// The sequence [`Run::addrs`] yields for the run. Owned addresses,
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

    /// Returns the address at offset `k` of the run.
    ///
    /// **Precondition.** `k ≤ width`, as [`Run::addr_at`] requires.
    fn addr_at(&self, k: &Nat) -> Address {
        match self.0 {
            Seen::Place(origins, place) => Lent::Place(place).addr_at(k, origins),
            Seen::Whole(run) => run.addr_at(k),
        }
    }

    /// Returns the run as an owned [`Run`].
    ///
    /// What a caller that keeps a run asks for: a view is good for one
    /// borrow of the state, and a `Run` is the whole, owned form — what a
    /// request names, a record carries and `resolve` answers.
    pub fn to_run(&self) -> Run {
        match self.0 {
            Seen::Place(origins, place) => Lent::Place(place).to_run(origins),
            Seen::Whole(run) => run.clone(),
        }
    }

    /// Returns the run as a [`Run`], lent where the view is of a whole
    /// run and built where it is of a place.
    pub(crate) fn as_run(&self) -> Cow<'a, Run> {
        match self.0 {
            Seen::Place(..) => Cow::Owned(self.to_run()),
            Seen::Whole(run) => Cow::Borrowed(run),
        }
    }

    /// Returns whether `other` lies in this run's content chain: whether
    /// the two share an origin.
    ///
    /// One handle where both are held compactly in one table, and the
    /// origins' components otherwise.
    pub(crate) fn same_origin(&self, other: &RunView<'_>) -> bool {
        match (self.0, other.0) {
            (Seen::Place(mine, a), Seen::Place(theirs, b)) if mine.same_as(theirs) => a.origin() == b.origin(),
            _ => {
                let (mine, theirs) = (self.origin(), other.origin());
                std::ptr::eq(mine, theirs) || mine == theirs
            }
        }
    }
}

/// A view as the union of a run set reads it: by its content chain and its
/// two ordinals, one chain being one handle where both views are of one
/// table.
impl Chained for RunView<'_> {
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

/// Views a run a caller owns: the same view a walk lends of a run a list
/// holds.
///
/// So a reader that takes views takes a list's runs and its own runs
/// alike, and compares the two.
impl<'a> From<&'a Run> for RunView<'a> {
    fn from(run: &'a Run) -> RunView<'a> {
        RunView(Seen::Whole(run))
    }
}

/// The run's equality: one origin, one first ordinal, one width.
impl PartialEq for RunView<'_> {
    fn eq(&self, other: &RunView<'_>) -> bool {
        match (self.0, other.0) {
            (Seen::Place(_, a), Seen::Place(_, b)) => a.ord() == b.ord() && a.width() == b.width() && self.same_origin(other),
            (Seen::Whole(a), Seen::Whole(b)) => a == b,
            _ => self.width_lent() == other.width_lent() && self.ord() == other.ord() && self.same_origin(other),
        }
    }
}

impl Eq for RunView<'_> {}

/// A view equals the run it stands for.
impl PartialEq<Run> for RunView<'_> {
    fn eq(&self, run: &Run) -> bool {
        *self == RunView::from(run)
    }
}

/// A view equals a borrow of the run it stands for.
impl PartialEq<&Run> for RunView<'_> {
    fn eq(&self, run: &&Run) -> bool {
        *self == RunView::from(*run)
    }
}

/// Hashes the run: its origin's components, its ordinal and its width.
///
/// Never a handle, so the hash is the same for one run whichever table
/// numbers its origin and whichever form it is held in.
impl Hash for RunView<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.origin().hash(state);
        self.ord().hash(state);
        self.width_lent().hash(state);
    }
}

/// Formats the run the view stands for, as that [`Run`] prints.
impl fmt::Debug for RunView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_run(), f)
    }
}
