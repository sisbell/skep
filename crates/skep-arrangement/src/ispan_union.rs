//! The union of an ispan set's I-extents ([`IspanUnion`]).
//!
//! It holds every address some ispan of the set holds, merged within each
//! content chain in tumbler order, so that whether the set holds every
//! address of an ispan is one search. The ispan-list (`ispan_list.rs`) orders ispans
//! by V-position; the two share no private item, and this module's privacy
//! is what makes [`IspanUnion::of`] the union's one constructor.

use std::borrow::Cow;
use std::cmp::Ordering;

use skep_address::{ordinal, Address, Nat};

use crate::ispan::Ispan;

/// An ispan as the union reads it: its content chain, and where in the chain
/// it opens and reaches.
///
/// The union sorts, joins and searches on these alone, so it is built of a
/// caller's own ispans, borrowed, and of the views an ispan-list's walk lends
/// (`ispan_list`'s `IspanView`) alike, with no ispan built for either. A content
/// chain is a start's leading components, the `doc·0·subspace` every
/// position of the chain shares (each start a full element position,
/// [`Ispan::admits_start`](crate::Ispan::admits_start)).
pub(crate) trait Chained: Copy {
    /// Returns the ispan's content chain: its start's leading components.
    fn chain(&self) -> &[Nat];

    /// Returns the ispan's first ordinal: its start's last component.
    fn first(&self) -> Cow<'_, Nat>;

    /// Returns the ordinal one past the ispan's last.
    fn reach(&self) -> Nat;

    /// Returns the ispan's first address, owned.
    fn start(&self) -> Address;

    /// Returns whether `other` lies in this ispan's content chain.
    ///
    /// The chains compared component for component, where the implementer
    /// knows no shorter test.
    fn same_chain(&self, other: &Self) -> bool {
        self.chain() == other.chain()
    }
}

impl Chained for &Ispan {
    fn chain(&self) -> &[Nat] {
        self.i_start.leading()
    }

    fn first(&self) -> Cow<'_, Nat> {
        Cow::Borrowed(ordinal(self.i_start.tumbler()))
    }

    fn reach(&self) -> Nat {
        ordinal(self.i_start.tumbler()) + &self.width
    }

    fn start(&self) -> Address {
        self.i_start.clone()
    }
}

/// Compares two ispans' starts in the tumbler order (T1), neither built.
///
/// A start is its chain's components and then its ordinal, read as one
/// sequence, a prefix the smaller: the order of the two addresses.
fn by_start<A: Chained, B: Chained>(a: &A, b: &B) -> Ordering {
    let (first, other) = (a.first(), b.first());
    a.chain().iter().chain([&*first]).cmp(b.chain().iter().chain([&*other]))
}

/// The union of an ispan set's I-extents, merged: every address some ispan holds.
///
/// Within each content chain, ispans that overlap or abut are joined into one
/// piece, so the pieces are disjoint, hold each address once, lie in tumbler
/// order, and no two of one content chain abut. Built only by
/// [`IspanUnion::of`], which is what lets [`covers`](IspanUnion::covers) answer
/// by a binary search: the order it searches is the type's invariant, not a
/// promise its caller keeps.
///
/// **Borrowed**: a piece names the ispan that opens it and the ispan that
/// reaches furthest — a pointer apiece where the set is a caller's ispans,
/// and a view apiece, a few words, where it is an ispan-list's ([`Chained`]) —
/// so the union of a document's ispans costs that beside the ispan-list it is
/// asked of rather than an ispan built for each, whose number stored state,
/// and not the asking request, sets: one per ispan while
/// [`of`](IspanUnion::of) sorts them, and room for one piece, two of them,
/// per ispan once built. Two ispans lie in one content chain
/// ([`Chained::same_chain`]) where their starts are equal in every
/// component but the ordinal; two ispans share an address only within one
/// content chain. And among ispan starts one content chain's positions lie
/// together in the tumbler order: a start strictly between two positions of
/// a content chain either is of that content chain or extends its
/// `doc·0·subspace` by two components or more — an element field of three
/// or more, which no ispan admits — while a start differing earlier compares
/// alike with every position of it. That is what the union merges within
/// and searches by.
///
/// The publish shot asks it twice. Its existence walk (S3★) probes the union
/// of the supplied ispans, each address once, so a request naming one stored
/// I-extent many times pays for it once. Its carried-ispan test (PUB-6.24)
/// merges the base's ispans at most once per admission, at the first ispan its
/// source gate must judge, and asks each ispan the gate judges of the union by
/// one search, so a request of many carried ispans pays the base's ispan count
/// once and not once an ispan.
pub(crate) struct IspanUnion<V>(Vec<UnionPiece<V>>);

/// One piece of a [`IspanUnion`]: a range of one content chain's addresses.
///
/// Its addresses are `[first.start, furthest.reach)` — `first` the ispan
/// that opens the piece, `furthest` the one of its ispans reaching furthest,
/// both of that content chain, so the piece is one contiguous ordinal range.
/// Named fields, both being ispans: a positional pair would put them within
/// swapping distance.
struct UnionPiece<V> {
    first: V,
    furthest: V,
}

impl<V: Chained> IspanUnion<V> {
    /// Returns the union of `ispans`' I-extents.
    ///
    /// The ispans are sorted by start, then each ispan is joined to the piece
    /// before it when it is of that piece's content chain and opens at or
    /// before the piece's reach — overlapping or abutting it — and opens a
    /// piece of its own otherwise. Sorting is what lets one pass join: one
    /// content chain's ispans lie together among the starts and come in
    /// ordinal order within it, so an ispan
    /// joining no piece before it opens past every address that piece holds.
    /// `O(n log n)` comparisons for `n` ispans, and what an ispan is read by
    /// alone: one per ispan to sort them, and room for one piece, two of
    /// them, per ispan.
    pub(crate) fn of(ispans: impl IntoIterator<Item = V>) -> IspanUnion<V> {
        let mut sorted: Vec<V> = ispans.into_iter().collect();
        sorted.sort_unstable_by(|a, b| if a.same_chain(b) { a.first().cmp(&b.first()) } else { by_start(a, b) });
        let mut pieces: Vec<UnionPiece<V>> = Vec::with_capacity(sorted.len());
        // The last piece's reach, an ordinal of its content chain, kept
        // beside it rather than derived again for every ispan asked whether
        // it joins.
        let mut last_reach: Option<Nat> = None;
        for ispan in sorted {
            let ispan_reach = ispan.reach();
            if let (Some(piece), Some(piece_reach)) = (pieces.last_mut(), last_reach.as_mut()) {
                if piece.first.same_chain(&ispan) && *ispan.first() <= *piece_reach {
                    if ispan_reach > *piece_reach {
                        piece.furthest = ispan;
                        *piece_reach = ispan_reach;
                    }
                    continue;
                }
            }
            pieces.push(UnionPiece {
                first: ispan,
                furthest: ispan,
            });
            last_reach = Some(ispan_reach);
        }
        IspanUnion(pieces)
    }

    /// Returns whether the union holds every address of `ispan`.
    ///
    /// One binary search, the pieces being sorted by start and disjoint: the
    /// only piece that can hold `ispan`'s start is the last one opening at or
    /// before it, which is of `ispan`'s content chain whenever any piece of it
    /// opens there; and no two pieces of a content
    /// chain abut, so `ispan` is held whole exactly when that piece is of its
    /// content chain and reaches as far.
    ///
    /// A piece of another content chain holds no address of `ispan`. Within one
    /// length, content chains are disjoint by their prefixes. Across lengths,
    /// a shorter address lies outside a longer piece's I-extent — it is
    /// compared within the longer's leading components, where both ends of
    /// that extent agree, so it falls below both or above both — and a longer
    /// address inside a shorter piece's would follow that piece's subspace
    /// with two components or more, an element field no ispan admits. So
    /// neither the ispan's width nor any piece's is searched: `O(log #pieces)`
    /// comparisons and two reaches, the ispan's and that piece's, however wide
    /// the ispan. Transclusion multiplicity costs nothing — the union holds a
    /// doubly arranged address once.
    pub(crate) fn covers(&self, ispan: &Ispan) -> bool {
        let at = self.0.partition_point(|piece| by_start(&piece.first, &ispan) != Ordering::Greater);
        self.0[..at].last().is_some_and(|piece| piece.first.chain() == ispan.chain() && Chained::reach(&ispan) <= piece.furthest.reach())
    }

    /// Returns the union's pieces as owned ispans, in tumbler order.
    ///
    /// Every address the set holds lies in exactly one of them. What the
    /// shot's existence walk probes.
    pub(crate) fn ispans(&self) -> impl Iterator<Item = Ispan> + '_ {
        self.0.iter().map(UnionPiece::to_ispan)
    }
}

impl<V: Chained> UnionPiece<V> {
    /// Returns the piece as an owned ispan, `first`'s start widened to its reach.
    ///
    /// It is a propagating mint, as
    /// [`Ispan::admits_start`](crate::Ispan::admits_start) lists them: the start
    /// is an ispan's own, so a full element position; and the width is the
    /// ordinal distance to a reach of the same content chain at or past
    /// `first`'s own, so at least `first`'s width — positive, and the
    /// subtraction cannot underflow.
    fn to_ispan(&self) -> Ispan {
        Ispan {
            i_start: self.first.start(),
            width: self.furthest.reach() - &*self.first.first(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use skep_address::Address;

    use super::*;
    use crate::testutil::{ca, pca, ispan, vca};

    #[test]
    fn an_ispan_union_denotes_exactly_the_ispans_addresses_each_once_in_tumbler_order() {
        // S3★/PUB-6.24: the union an ispan set's I-extents name, merged within
        // each content chain — exactly the ispans' addresses, none dropped,
        // which the shot's existence walk and its re-insert's `assert!` stand
        // on, and each in one merged ispan, which is what lets the walk pay a
        // stored position once however often a request names it. Repeats,
        // nesting, overlap, abutment and a gap in one content chain; a second
        // content chain of the same length, kept apart by its prefix alone; a
        // third of another length — listed out of order, so the sort is what
        // brings each content chain's ispans together.
        let family = vec![
            ispan(&ca(3), 2),
            ispan(&ca(1), 2),
            ispan(&ca(3), 2),
            ispan(&ca(2), 5),
            ispan(&ca(9), 1),
            ispan(&ca(8), 1),
            ispan(&pca(3), 1),
            ispan(&pca(1), 1),
            ispan(&vca(1), 3),
            ispan(&vca(2), 1),
        ];
        let union = IspanUnion::of(&family);
        let merged: Vec<Ispan> = union.ispans().collect();
        assert_eq!(
            merged,
            vec![
                ispan(&ca(1), 6),
                ispan(&ca(8), 2),
                ispan(&vca(1), 3),
                ispan(&pca(1), 1),
                ispan(&pca(3), 1)
            ]
        );
        let named: BTreeSet<Address> = family.iter().flat_map(Ispan::addrs).collect();
        let denoted: Vec<Address> = merged.iter().flat_map(Ispan::addrs).collect();
        assert_eq!(denoted.len(), named.len(), "no address in two merged ispans");
        assert_eq!(denoted.into_iter().collect::<BTreeSet<_>>(), named);
        // And whole-ispan membership is its search, against the
        // address-by-address oracle, from every start and width across the
        // three content chains and their gaps — the same-length content chains
        // being where the prefix, and not the length, has to keep the search
        // apart.
        let mut checked = 0usize;
        for start in (1..=10u32).flat_map(|k| [ca(k), pca(k), vca(k)]) {
            for width in 1..=7u32 {
                let probe = ispan(&start, width);
                let held = probe.addrs().all(|address| named.contains(&address));
                assert_eq!(union.covers(&probe), held, "{start:?} × {width}");
                checked += 1;
            }
        }
        assert_eq!(checked, 210);
        assert_eq!(
            IspanUnion::of(std::iter::empty::<&Ispan>()).ispans().count(),
            0,
            "an empty union"
        );
        assert!(!IspanUnion::of(std::iter::empty::<&Ispan>()).covers(&ispan(&ca(1), 1)));
    }
}
