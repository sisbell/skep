//! The place: an ispan held as its origin's handle and two machine words (§1).
//!
//! Every ispan of one document's one subspace opens under the same leading
//! components — its *origin*, `doc·0·subspace`, a full element position
//! less its ordinal — and differs from its neighbours only in its first
//! ordinal and its width. A [`Place`] holds exactly that difference: the
//! handle its origin has in the slice's one table of origins
//! (`origins`), the first ordinal and the width, the two numbers in
//! machine words. It is plain data, twenty-four bytes, and a leaf of the
//! tree holds its ispans so (`tree`).
//!
//! **The fit rule**, one test ([`Place::fitting`]): an ispan fits a place when
//! its first ordinal is at least 1, its width is at least 1, and its
//! ordinal plus its width does not pass a machine word. Every offset inside
//! the ispan and its reach are then a word's arithmetic, with no overflow to
//! test for. An ispan whose reach is exactly `2^64` does not fit.
//!
//! **A number has no upper bound** (M1's T0(a)), so an ispan that does not
//! fit is no error and is never refused, cut or dropped: it is held *whole*,
//! as an [`Ispan`], where it stands ([`Held`]). Only a place's ordinal and
//! width are narrowed. The sums a node carries, the V-ordinals a record and
//! a read name, and an origin's own components keep their unbounded form.
//!
//! **The form follows the content.** An ispan that fits, and whose origin the
//! table holds, is a place; any other ispan is whole — wherever it stands and
//! however the list came to hold it ([`Held::of`], the one judgment). So an
//! ispan cut out of a wide one is a place again where its part fits, and two
//! ispans that join past a word are one whole ispan, never two that touch.
//!
//! **I-adjacency** is asked here of every pair of forms and answers what the
//! ispan-list's whole-ispan test answers of the ispans they stand for
//! ([`Lent::joins`]): two places join exactly where they name one handle and
//! the left one's reach is the right one's ordinal — one origin, one handle
//! (`origins`), so the handle test is M16a's same-origin clause — and a pair
//! with a whole ispan in it is compared on the origins' components and the
//! ordinals as numbers, which is the same test spelled without the words.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use skep_address::{ordinal, validate, Address, Nat, Tumbler};

use super::origins::Origins;
use super::table::Refused;
use crate::ispan::Ispan;

/// The handle of an origin: its place in the table of origins, from 0.
///
/// A count of things held in memory, as a tumbler's component index and a
/// node's ispan count are, so a machine word holds it: the table grows by a
/// checked add and cannot hold as many origins as the word counts.
pub(crate) type Handle = u64;

/// An ispan held compactly: its origin's handle, first ordinal and width.
///
/// **Standing invariants**, which every constructor here establishes and no
/// field can be set past: `ord ≥ 1`, `width ≥ 1`, and `ord + width` does not
/// pass a machine word. The ispan it stands for is `width` positions from
/// `origin·ord` on, a full element position because the origin is one less
/// its ordinal (`origins`).
///
/// A handle means an origin in one table, so a place is read beside the
/// table of the state that holds it and two places are compared as they
/// stand only inside one table. `Eq` and `Hash` here are the three words',
/// which is content equality exactly there.
///
/// It writes as its three words in this order, which is what a leaf's row
/// and a recorded span are in a checkpoint. It has no `Deserialize`: read
/// words become a place only through [`Place::admitted`], the door.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub(crate) struct Place {
    origin: Handle,
    ord: u64,
    width: u64,
}

impl Place {
    /// Returns the place of `width` positions from ordinal `ord` of the
    /// origin `origin` names, where the ispan fits one: the fit rule.
    ///
    /// `None` where `ord` or `width` is 0 or past a machine word, and where
    /// their sum passes one. A reach of exactly `2^64` does not fit.
    pub(crate) fn fitting(origin: Handle, ord: &Nat, width: &Nat) -> Option<Place> {
        let (ord, width) = (u64::try_from(ord).ok()?, u64::try_from(width).ok()?);
        Place::admitted(origin, ord, width)
    }

    /// Returns the place three words read from a checkpoint name, where
    /// they keep the standing invariants: the door of a place's two
    /// numbers.
    ///
    /// `None` for an ordinal of 0, a width of 0, and an ordinal and a
    /// width whose sum passes a machine word. Whether `origin` is a handle
    /// of the table is the table's to say, and its caller asks it.
    pub(crate) fn admitted(origin: Handle, ord: u64, width: u64) -> Option<Place> {
        (ord >= 1 && width >= 1 && ord.checked_add(width).is_some()).then_some(Place { origin, ord, width })
    }

    /// Returns the handle of the place's origin.
    pub(crate) fn origin(&self) -> Handle {
        self.origin
    }

    /// Returns the place's first ordinal, ≥ 1.
    pub(crate) fn ord(&self) -> u64 {
        self.ord
    }

    /// Returns the place's width, ≥ 1.
    pub(crate) fn width(&self) -> u64 {
        self.width
    }

    /// Returns the ordinal one past the place's last: `ord + width`.
    ///
    /// No overflow: the sum is within a word by the standing invariant.
    pub(crate) fn reach(&self) -> u64 {
        self.ord + self.width
    }

    /// Returns whether `right` is I-adjacent to this place: one handle,
    /// and `right` opening where this place reaches.
    pub(crate) fn joins(&self, right: &Place) -> bool {
        self.origin == right.origin && self.reach() == right.ord
    }

    /// Returns this place widened over `right`, which it joins.
    ///
    /// Always a place: the widened ispan's reach is `right`'s own, which is
    /// within a word, so two places never join past one.
    ///
    /// **Precondition.** [`joins`](Place::joins) of `right`.
    pub(crate) fn widened(&self, right: &Place) -> Place {
        debug_assert!(self.joins(right), "a place is widened only over a place it joins");
        Place { origin: self.origin, ord: self.ord, width: right.reach() - self.ord }
    }

    /// Returns the part of the place that holds its offsets `[from, to)`.
    ///
    /// A part of a place fits a place: its ordinal and its reach lie
    /// within the place's own.
    ///
    /// **Precondition.** `from < to ≤ width`.
    pub(crate) fn part(&self, from: u64, to: u64) -> Place {
        debug_assert!(from < to && to <= self.width, "a part holds a position, and none past the place");
        Place { origin: self.origin, ord: self.ord + from, width: to - from }
    }
}

/// A place as a checkpoint's bytes present it: three words, held to
/// nothing yet.
///
/// It reads exactly what a [`Place`] writes. The words are a place only
/// past [`admitted`](Words::admitted), which holds them to the origins they
/// were written beside and to a place's standing invariants, so no decoded
/// body can present a place a fold could not have made: a handle with no
/// origin, an ordinal of 0 — which no ispan starts at — or a width of 0.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename = "Place")]
pub(crate) struct Words {
    origin: Handle,
    ord: u64,
    width: u64,
}

impl Words {
    /// Returns the place the words name, held to `origins`: the door of a
    /// place.
    ///
    /// # Errors
    ///
    /// [`Refused::HandlePastTheOrigins`] where `origins` holds no such
    /// handle, and then [`Refused::NotAPlace`] where the ordinal or the
    /// width is 0 or the two pass a machine word between them.
    pub(crate) fn admitted(self, origins: &Origins) -> Result<Place, Refused> {
        if !origins.holds(self.origin) {
            return Err(Refused::HandlePastTheOrigins);
        }
        Place::admitted(self.origin, self.ord, self.width).ok_or(Refused::NotAPlace)
    }

    /// Returns the three words as read: the handle, the ordinal, the
    /// width.
    pub(crate) fn read(self) -> (Handle, u64, u64) {
        (self.origin, self.ord, self.width)
    }
}

/// Returns the address `origin·ord`: an origin's components and an ordinal.
///
/// The one place an address is built from an origin, and so the one
/// `expect` on it: an origin is a full element position less its ordinal
/// (`origins` holds no other), so with an ordinal of 1 or more after it the
/// sequence is that position again, T4-valid by construction.
fn address_at(origin: &[Nat], ord: Nat) -> Address {
    let tumbler = Tumbler::new(origin.iter().cloned().chain([ord])).expect("an origin and an ordinal are a component or more");
    validate(tumbler).expect("an origin and an ordinal of 1 or more are a full element position")
}

/// One ispan as a list holds it: a place where it fits, whole where not.
///
/// It is what a fold hands a list to place and what the tree's builder
/// holds while a leaf fills. The form is never a caller's choice:
/// [`Held::of`] and the table's own placing judge every ispan by the one
/// rule, so an ispan that fits and whose origin the table holds is a place
/// here, always.
#[derive(Clone, Debug)]
pub(crate) enum Held {
    /// An ispan that fits, as its place.
    Place(Place),
    /// An ispan that does not fit two words, or whose origin the table does
    /// not hold, as it is.
    Whole(Ispan),
}

impl Held {
    /// Returns `ispan` as a list of `origins`' state holds it.
    ///
    /// The one judgment of an ispan's form outside the placing fold: its
    /// origin is looked up and never added, and it is a place where the
    /// table holds the origin and the ispan fits. Every ispan a list of a
    /// state holds names an origin of that state's table — the fold mints
    /// each at its first placement, an ispan that does not fit included, and
    /// the decode door refuses a body that breaks it — so the lookup
    /// misses only for an ispan no list of the state holds.
    pub(crate) fn of(ispan: Ispan, origins: &Origins) -> Held {
        match origins.handle_of(ispan.i_start.leading()).and_then(|origin| Place::fitting(origin, ordinal(ispan.i_start.tumbler()), &ispan.width)) {
            Some(place) => Held::Place(place),
            None => Held::Whole(ispan),
        }
    }

    /// Returns the ispan lent, in the form it is held.
    pub(crate) fn lent(&self) -> Lent<'_> {
        match self {
            Held::Place(place) => Lent::Place(*place),
            Held::Whole(ispan) => Lent::Whole(ispan),
        }
    }

    /// Returns the ispan's place, where it is held as one.
    pub(crate) fn place(&self) -> Option<Place> {
        match self {
            Held::Place(place) => Some(*place),
            Held::Whole(_) => None,
        }
    }
}

/// One ispan of a list, lent in the form it is held: a place by value, a
/// whole ispan by reference.
///
/// It is what a walk of the tree hands back. Everything asked of it that
/// needs the ispan's origin takes the table of the state the list is held
/// by, since a place names its origin by handle.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Lent<'l> {
    /// An ispan held as its place.
    Place(Place),
    /// An ispan held whole.
    Whole(&'l Ispan),
}

impl<'l> Lent<'l> {
    /// Returns the ispan's width, ≥ 1.
    ///
    /// Owned: a place holds a word and no number to lend. A number of one
    /// word holds its digit inside itself, so nothing is allocated for a
    /// place's.
    pub(crate) fn width(&self) -> Nat {
        match self {
            Lent::Place(place) => Nat::from(place.width),
            Lent::Whole(ispan) => ispan.width.clone(),
        }
    }

    /// Returns whether the ispan is wider than `offset`: whether the offset
    /// names one of its positions.
    pub(crate) fn holds_offset(&self, offset: &Nat) -> bool {
        match self {
            Lent::Place(place) => u64::try_from(offset).is_ok_and(|offset| offset < place.width),
            Lent::Whole(ispan) => *offset < ispan.width,
        }
    }

    /// Returns `at` moved on by the ispan's width.
    pub(crate) fn past(&self, at: &Nat) -> Nat {
        match self {
            Lent::Place(place) => at + place.width,
            Lent::Whole(ispan) => at + &ispan.width,
        }
    }

    /// Returns the ispan's first ordinal: its start's last component.
    pub(crate) fn ord(&self) -> Cow<'l, Nat> {
        match self {
            Lent::Place(place) => Cow::Owned(Nat::from(place.ord)),
            Lent::Whole(ispan) => Cow::Borrowed(ordinal(ispan.i_start.tumbler())),
        }
    }

    /// Returns the ispan's origin, lent: its start's leading components.
    ///
    /// From `origins` for a place, and from the ispan's own start for a
    /// whole ispan.
    ///
    /// # Panics
    ///
    /// Panics where a place names a handle `origins` does not hold: the
    /// table is another state's than the list's.
    pub(crate) fn origin<'o>(&self, origins: &'o Origins) -> &'o [Nat]
    where
        'l: 'o,
    {
        match self {
            Lent::Place(place) => origins.origin(place.origin),
            Lent::Whole(ispan) => ispan.i_start.leading(),
        }
    }

    /// Returns the address at offset `k` of the ispan.
    ///
    /// **Precondition.** `k ≤ width`, as [`Ispan::addr_at`] requires.
    ///
    /// # Panics
    ///
    /// As [`origin`](Lent::origin) panics; and in a debug build where `k`
    /// is past the ispan's reach, at the whole ispan's own check.
    pub(crate) fn addr_at(&self, k: &Nat, origins: &Origins) -> Address {
        match self {
            Lent::Place(place) => address_at(origins.origin(place.origin), k + place.ord),
            Lent::Whole(ispan) => ispan.addr_at(k),
        }
    }

    /// Returns the ispan as an owned [`Ispan`]: a whole ispan cloned, a place's
    /// start built from its origin and its ordinal.
    ///
    /// A propagating mint, as [`Ispan::admits_start`] lists them: a place's
    /// origin is a full element position less its ordinal and its ordinal
    /// and width are 1 or more.
    ///
    /// # Panics
    ///
    /// As [`origin`](Lent::origin) panics.
    pub(crate) fn to_ispan(self, origins: &Origins) -> Ispan {
        match self {
            Lent::Place(place) => Ispan { i_start: address_at(origins.origin(place.origin), Nat::from(place.ord)), width: Nat::from(place.width) },
            Lent::Whole(ispan) => ispan.clone(),
        }
    }

    /// Returns whether `right` is I-adjacent to this ispan (ASN-0058): it
    /// opens exactly where this ispan reaches.
    ///
    /// The ispan-list's residual merge test (`i_adjacent`, which states why
    /// I-adjacency is all of it and why it implies one origin, M16a),
    /// answered for every pair of forms as it answers of the two ispans: two
    /// places on their words ([`Place::joins`]); a pair holding a whole
    /// ispan on the two origins' components and on the reach and the
    /// ordinal as numbers. Nothing is built for either.
    ///
    /// # Panics
    ///
    /// As [`origin`](Lent::origin) panics.
    pub(crate) fn joins(&self, right: &Lent<'_>, origins: &Origins) -> bool {
        match (self, right) {
            (Lent::Place(left), Lent::Place(right)) => left.joins(right),
            (Lent::Whole(left), Lent::Whole(right)) => super::i_adjacent(left, &right.i_start),
            (left, right) => left.origin(origins) == right.origin(origins) && left.past(&left.ord()) == *right.ord(),
        }
    }

    /// Returns the part of the ispan that holds its offsets `[from, to)`,
    /// in the form its content takes.
    ///
    /// A place's part is a place. A whole ispan's part is judged again
    /// ([`Held::of`]): cut out of an ispan too wide for two words, a part
    /// that fits is a place.
    ///
    /// **Precondition.** `from < to ≤ width`: the part holds a position,
    /// and none past the ispan.
    pub(crate) fn part(&self, from: &Nat, to: &Nat, origins: &Origins) -> Held {
        match self {
            Lent::Place(place) => match (u64::try_from(from), u64::try_from(to)) {
                (Ok(from), Ok(to)) if from < to && to <= place.width => Held::Place(place.part(from, to)),
                // Outside the precondition: the place whole, as a clamp.
                _ => Held::Place(*place),
            },
            Lent::Whole(ispan) => Held::of(super::part_of(ispan, from, to), origins),
        }
    }
}

/// Returns `left` widened over `right`, which it joins, in the form the
/// joined ispan's content takes.
///
/// Two places join into a place ([`Place::widened`]). A pair holding a
/// whole ispan joins into the ispan they make together, judged again: where
/// the two pass a machine word between them the answer is one whole ispan —
/// never two ispans that touch, and never a panic — and where a whole ispan
/// that fits joins a place the answer is a place.
///
/// **Precondition.** [`Lent::joins`] of the pair.
///
/// # Panics
///
/// As [`Lent::origin`] panics.
pub(crate) fn joined(left: &Lent<'_>, right: &Lent<'_>, origins: &Origins) -> Held {
    if let (Lent::Place(left), Lent::Place(right)) = (left, right) {
        return Held::Place(left.widened(right));
    }
    let width = left.width() + right.width();
    // A place on either side names the joined ispan's handle already.
    let handle = match (left, right) {
        (Lent::Place(place), _) | (_, Lent::Place(place)) => Some(place.origin),
        _ => None,
    };
    if let Some(place) = handle.and_then(|origin| Place::fitting(origin, &left.ord(), &width)) {
        return Held::Place(place);
    }
    let joined = Ispan { i_start: left.addr_at(&Nat::default(), origins), width };
    match handle {
        // It names a handle and does not fit: whole.
        Some(_) => Held::Whole(joined),
        None => Held::of(joined, origins),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(x: u64) -> Nat {
        Nat::from(x)
    }

    #[test]
    fn an_ispan_fits_a_place_exactly_where_its_reach_is_within_a_word() {
        // The fit rule at its edge: an ordinal and a width of 1 or more
        // whose sum is at most the last word. A reach of exactly 2^64 is
        // held long, as is anything past it, and a zero of either number
        // is no ispan at all.
        let last = u64::MAX;
        let fits = |ord: &Nat, width: &Nat| Place::fitting(7, ord, width);
        assert_eq!(fits(&word(1), &word(1)), Place::admitted(7, 1, 1));
        assert_eq!(fits(&word(last - 1), &word(1)).map(|place| place.reach()), Some(last), "a reach of 2^64 - 1 fits");
        assert_eq!(fits(&word(1), &word(last - 1)).map(|place| place.reach()), Some(last));
        assert_eq!(fits(&word(last), &word(1)), None, "a reach of exactly 2^64 does not");
        assert_eq!(fits(&word(1), &word(last)), None, "nor at the other end");
        assert_eq!(fits(&word(last), &word(last)), None);
        assert_eq!(fits(&(word(last) + word(1)), &word(1)), None, "an ordinal past a word");
        assert_eq!(fits(&word(1), &(word(1) << 70usize)), None, "a width past a word");
        assert_eq!(fits(&word(0), &word(1)), None, "an ordinal of 0");
        assert_eq!(fits(&word(1), &word(0)), None, "a width of 0");
        // The door's words are judged by the same rule.
        assert_eq!(Place::admitted(0, 0, 1), None);
        assert_eq!(Place::admitted(0, 1, 0), None);
        assert_eq!(Place::admitted(0, last, 1), None);
        assert_eq!(Place::admitted(0, 1, last), None);
        assert!(Place::admitted(0, last - 1, 1).is_some());
    }

    #[test]
    fn two_places_join_on_one_handle_and_one_reach_and_their_join_and_their_parts_fit() {
        let place = |origin, ord, width| Place::admitted(origin, ord, width).expect("it fits");
        let (left, right) = (place(3, 10, 5), place(3, 15, 2));
        assert!(left.joins(&right));
        assert!(!right.joins(&left), "the order is the list's");
        assert!(!left.joins(&place(4, 15, 2)), "another origin whose ordinals line up");
        assert!(!left.joins(&place(3, 16, 2)), "a gap of one");
        assert!(!left.joins(&place(3, 14, 2)), "an overlap of one");
        assert_eq!(left.widened(&right), place(3, 10, 7));
        // At the top of the range the join's reach is the right place's
        // own, so the join fits wherever the two did.
        let (low, high) = (place(3, u64::MAX - 10, 4), place(3, u64::MAX - 6, 6));
        assert!(low.joins(&high));
        assert_eq!(low.widened(&high), place(3, u64::MAX - 10, 10));
        assert_eq!(low.widened(&high).reach(), u64::MAX);
        // A part is the place's own positions, and a place.
        assert_eq!(left.part(0, 5), left);
        assert_eq!(left.part(1, 3), place(3, 11, 2));
        assert_eq!(left.part(4, 5), place(3, 14, 1));
    }
}
