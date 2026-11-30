use std::cell::{Cell, RefCell};

use super::*;
use skep_address::{validate, Tumbler};

use crate::testutil::{a, ca, n, ispan, vca};

/// What one kept stretch and the seam before it may open of a tree of
/// `height`, in steps: `c` of [`IspanList::spliced`]'s card.
fn cut_bound(height: usize) -> u64 {
    6 * (height as u64 + 1) + 81
}

/// What a descent to one ordinal may read of a tree of `height`: a node a
/// level, and a leaf's ispans.
fn descent_bound(height: usize) -> u64 {
    height as u64 + 1 + 16
}

/// Returns `f`'s answer beside how many nodes its read walks entered: the
/// count of a read that takes no `steps`.
fn entered<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let before = tree::ENTERED.with(Cell::get);
    let answer = f();
    (answer, tree::ENTERED.with(Cell::get) - before)
}

/// A list as a cell of this suite holds one: the tree, beside the table its
/// ispans are placed in.
///
/// A state holds one table of origins for every list it holds. A cell here
/// holds lists and no state, so each list it makes carries a table of its
/// own, and a list made from another carries the table that list's placing
/// left: what a slice is to its lists, a list here is to itself. An ispan
/// enters a list by the path it enters one in a fold — placed in the table
/// (`Origins::placing`, the one mint), then handed to the store's mutator —
/// and every read is the store's own, handed the table. So the cells drive
/// the store under the surface a list has to its callers: whole ispans in,
/// whole ispans out, and equality on the ispan sequence, whichever table
/// numbers an origin.
///
/// It shadows the store's `IspanList` in this module, which the cells below
/// name it by.
#[derive(Clone, Default)]
struct IspanList {
    tree: super::IspanList,
    origins: Origins,
}

/// The ispan sequence's equality, through each list's own table.
impl PartialEq for IspanList {
    fn eq(&self, other: &IspanList) -> bool {
        self.tree.same_ispans(&self.origins, &other.tree, &other.origins)
    }
}

impl Eq for IspanList {}

/// Formats the ispan sequence, as the store prints a list beside its table.
impl fmt::Debug for IspanList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.tree.in_order(&self.origins).fmt(f)
    }
}

/// Writes the list as its ispans in V-order, as the store writes one alone.
impl Serialize for IspanList {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.tree.in_order(&self.origins).serialize(serializer)
    }
}

/// Reads a list written as its ispans, and places them: the store's two
/// steps of that door, the ispans read and then built into a list.
impl<'de> Deserialize<'de> for IspanList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<IspanList, D::Error> {
        IspansRead::deserialize(deserializer).map(|IspansRead(ispans)| IspanList::from_ispans(ispans))
    }
}

impl IspanList {
    /// Returns the list `f` makes of this one with `ispans` placed in its
    /// table.
    fn placing(&self, ispans: Vec<Ispan>, f: impl FnOnce(&super::IspanList, &Origins, Vec<Held>) -> super::IspanList) -> IspanList {
        let (origins, placed) = self.origins.placing(&ispans);
        IspanList { tree: f(&self.tree, &origins, placed), origins }
    }

    /// Returns the list `f` makes of this one, nothing placed.
    fn kept(&self, f: impl FnOnce(&super::IspanList, &Origins) -> super::IspanList) -> IspanList {
        IspanList { tree: f(&self.tree, &self.origins), origins: self.origins.clone() }
    }

    fn from_ispans(ispans: impl IntoIterator<Item = Ispan>) -> IspanList {
        IspanList::default().placing(ispans.into_iter().collect(), |_, origins, placed| super::IspanList::placed_in_order(origins, placed))
    }

    fn total_width(&self) -> Nat {
        self.tree.total_width()
    }

    fn ispan_count(&self) -> usize {
        self.tree.ispan_count()
    }

    fn height(&self) -> usize {
        self.tree.height()
    }

    fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    fn locate(&self, ord: &Nat) -> Option<(Ispan, Nat)> {
        self.tree.locate(ord).map(|(ispan, offset)| (ispan.to_ispan(&self.origins), offset))
    }

    fn locate_counted(&self, ord: &Nat, steps: &mut impl FnMut(u64)) -> Option<(Ispan, Nat)> {
        self.tree.locate_counted(ord, steps).map(|(ispan, offset)| (ispan.to_ispan(&self.origins), offset))
    }

    fn point(&self, ord: &Nat) -> Option<Address> {
        self.tree.point(&self.origins, ord)
    }

    fn holds(&self, a: &Address) -> bool {
        self.tree.holds(&self.origins, a)
    }

    fn covers(&self, ispan: &Ispan) -> bool {
        self.tree.covers(&self.origins, ispan)
    }

    fn splice_in(&self, ord: &Nat, ispans: impl IntoIterator<Item = Ispan>) -> IspanList {
        self.placing(ispans.into_iter().collect(), |tree, origins, placed| tree.splice_in(origins, ord, placed))
    }

    fn splice_in_counted(&self, ord: &Nat, ispans: impl IntoIterator<Item = Ispan>, steps: &mut impl FnMut(u64)) -> IspanList {
        self.placing(ispans.into_iter().collect(), |tree, origins, placed| tree.splice_in_counted(origins, ord, placed, steps))
    }

    fn append(&self, ispan: Ispan) -> IspanList {
        self.append_counted(ispan, &mut |_| {})
    }

    fn append_counted(&self, ispan: Ispan, steps: &mut impl FnMut(u64)) -> IspanList {
        self.placing(vec![ispan], |tree, origins, placed| placed.into_iter().fold(tree.clone(), |list, ispan| list.append_counted(origins, ispan, steps)))
    }

    fn remove_range(&self, from: &Nat, width: &Nat) -> IspanList {
        self.kept(|tree, origins| tree.remove_range(origins, from, width))
    }

    fn remove_range_counted(&self, from: &Nat, width: &Nat, steps: &mut impl FnMut(u64)) -> IspanList {
        self.kept(|tree, origins| tree.remove_range_counted(origins, from, width, steps))
    }

    fn spliced(&self, changes: &[Splice], steps: &mut impl FnMut(u64)) -> IspanList {
        let ispans: Vec<Ispan> = changes.iter().flat_map(|change| change.ispans.iter().cloned()).collect();
        self.placing(ispans, |tree, origins, placed| {
            let mut rest = placed.as_slice();
            let changes: Vec<PlacedSplice<'_>> = changes
                .iter()
                .map(|change| {
                    let (mine, later) = rest.split_at(change.ispans.len());
                    rest = later;
                    PlacedSplice { at: &change.at, width: &change.width, placed: mine }
                })
                .collect();
            tree.spliced(origins, &changes, steps)
        })
    }

    fn arranges_each<'r, S>(&self, sites: impl IntoIterator<Item = (&'r Nat, S)>, steps: &mut impl FnMut(u64)) -> Vec<bool>
    where
        S: IntoIterator<Item = &'r Ispan>,
    {
        self.tree.arranges_each(&self.origins, sites, steps)
    }

    fn reorder(&self, cut_ordinals: &[Nat]) -> IspanList {
        self.kept(|tree, origins| tree.reorder(origins, cut_ordinals))
    }

    fn reorder_counted(&self, cut_ordinals: &[Nat], steps: &mut impl FnMut(u64)) -> IspanList {
        self.kept(|tree, origins| tree.reorder_counted(origins, cut_ordinals, steps))
    }

    fn iter_resolve_range(&self, ord: &Nat, count: &Nat) -> impl Iterator<Item = Ispan> + '_ {
        self.tree.iter_resolve_range(&self.origins, ord, count)
    }

    fn iter_resolve_range_counted<'l, F: FnMut(u64) + 'l>(&'l self, ord: &Nat, count: &Nat, steps: F) -> impl Iterator<Item = Ispan> + 'l {
        self.tree.iter_resolve_range_counted(&self.origins, ord, count, steps)
    }

    fn iter_resolve_from(&self, ord: &Nat) -> impl Iterator<Item = Ispan> + '_ {
        self.tree.iter_resolve_from(&self.origins, ord)
    }

    fn iter_blocks(&self) -> impl Iterator<Item = Block<'_>> + '_ {
        self.tree.iter_blocks(&self.origins)
    }

    fn iter(&self) -> Ispans<'_> {
        self.tree.iter(&self.origins)
    }

    /// The list's ispans, collected and owned: what a cell compares against
    /// a literal sequence.
    fn ispans(&self) -> Vec<Ispan> {
        self.iter().map(|ispan| ispan.to_ispan()).collect()
    }

    fn image(&self) -> SpanSet {
        self.tree.image(&self.origins)
    }

    fn check(&self) -> Result<(), String> {
        self.tree.check(&self.origins)
    }

    fn shares_root_with(&self, other: &IspanList) -> bool {
        self.tree.shares_root_with(&other.tree)
    }

    fn made_anew(&self, others: &[&IspanList]) -> (usize, usize) {
        let others: Vec<&super::IspanList> = others.iter().map(|other| &other.tree).collect();
        self.tree.made_anew(&others)
    }

    fn fill(&self) -> (std::collections::BTreeMap<usize, usize>, std::collections::BTreeMap<usize, usize>) {
        self.tree.fill()
    }

    /// How many of the list's ispans it holds whole, in its long form.
    fn held_whole(&self) -> usize {
        self.tree.held_whole()
    }

    /// The list with every leaf forced to its long form: one ispan sequence,
    /// each ispan whole, in the same groups.
    fn forced_whole(&self) -> IspanList {
        self.kept(|tree, origins| tree.forced_whole(origins))
    }

    fn nodes_among(lists: &[&IspanList]) -> usize {
        let lists: Vec<&super::IspanList> = lists.iter().map(|list| &list.tree).collect();
        super::IspanList::nodes_among(&lists)
    }
}

/// A list through the coalesce every `IspanList` passes, so a fixture holds the
/// maximally-merged decomposition the type promises of every list in the
/// process.
fn list(ispans: Vec<Ispan>) -> IspanList {
    IspanList::from_ispans(ispans)
}

/// The whole of a resolution, for the assertions whose subject is WHICH
/// ispans come back rather than when. The laziness itself is the subject of
/// `the_lazy_resolution_yields_a_prefix_when_a_consumer_stops`.
fn resolved(l: &IspanList, ord: u32, count: u32) -> Vec<Ispan> {
    l.iter_resolve_range(&n(ord), &n(count)).collect()
}

/// How many ispans the unique maximally-merged decomposition of `addrs`
/// has (ASN-0058 M12), computed from the addresses alone: an ispan continues
/// exactly where the next address repeats every component of the one
/// before but the last and advances that one by one. Independent of
/// `IspanList`, so an assertion against it cannot inherit the list's own
/// merge.
fn canonical_ispan_count(addrs: &[Address]) -> usize {
    let continues = |prev: &Address, next: &Address| {
        let p: Vec<&Nat> = prev.tumbler().iter().collect();
        let q: Vec<&Nat> = next.tumbler().iter().collect();
        p.len() == q.len()
            && p[..p.len() - 1] == q[..q.len() - 1]
            && *q[q.len() - 1] == p[p.len() - 1] + &n(1)
    };
    let breaks = addrs.windows(2).filter(|w| !continues(&w[0], &w[1])).count();
    if addrs.is_empty() {
        0
    } else {
        breaks + 1
    }
}

/// `l` denotes exactly `want`, position by position and nothing past it,
/// in the maximally-merged decomposition of `want`.
fn assert_denotes(l: &IspanList, want: &[Address], label: &str) {
    for (i, addr) in want.iter().enumerate() {
        let ord = i as u32 + 1;
        assert_eq!(l.point(&n(ord)).as_ref(), Some(addr), "{label}: position {ord}");
    }
    assert_eq!(
        l.point(&n(want.len() as u32 + 1)),
        None,
        "{label}: nothing past the end"
    );
    assert_eq!(l.ispans().len(), canonical_ispan_count(want), "{label}: maximally merged");
}

#[test]
fn splice_at_the_append_boundary_concatenates_and_coalesces_iff_i_adjacent() {
    // §1: ord = total + 1 is the single accepted ord > total; I-adjacent
    // appends merge (M12), non-adjacent stay separate.
    let l = list(vec![ispan(&ca(1), 3)]);
    let merged = l.splice_in(&n(4), [ispan(&ca(4), 2)]); // shift(ca(1),3) = ca(4): adjacent
    assert_eq!(merged.ispans(), vec![ispan(&ca(1), 5)]);
    let apart = l.splice_in(&n(4), [ispan(&ca(9), 1)]); // not adjacent
    assert_eq!(apart.ispans(), vec![ispan(&ca(1), 3), ispan(&ca(9), 1)]);
    assert_eq!(apart.total_width(), n(4));
}

#[test]
fn the_blocks_are_the_stored_ispans_at_v_positions_that_tile_from_one() {
    // §1/ASN-0058: a mapping block is a stored ispan at the V-position the
    // list gives it, and the list gives positions by prefix sum — so the
    // first block opens at ordinal 1, each block reaches exactly where the
    // next opens (the V-adjacent conjunct of the merge condition, held by
    // construction), and the last reaches the boundary past the total.
    // `locate` is the same walk asked about one ordinal, so every ordinal
    // a block covers locates to that block's ispan at that offset.
    let frag = list(vec![ispan(&ca(1), 2), ispan(&vca(1), 1), ispan(&ca(5), 2)]);
    let blocks: Vec<Block<'_>> = frag.iter_blocks().collect();
    assert_eq!(blocks.len(), frag.ispan_count());
    assert_eq!(blocks[0].v_start, n(1), "the first block opens at ordinal 1");
    for pair in blocks.windows(2) {
        assert_eq!(pair[0].v_reach(), pair[1].v_start, "consecutive blocks are V-adjacent");
    }
    let last = blocks.last().expect("the fixture holds three ispans");
    assert_eq!(last.v_reach(), frag.total_width() + n(1));
    for block in &blocks {
        let mut k = n(0);
        while k < block.ispan.width() {
            assert_eq!(
                frag.locate(&(&block.v_start + &k)),
                Some((block.ispan.to_ispan(), k.clone())),
                "{block:?} at offset {k}"
            );
            k = &k + &n(1);
        }
    }
    // The ispans are the list's own, lent: what `iter` hands back, in order.
    assert!(blocks.iter().map(|b| b.ispan).eq(frag.iter()));
    assert_eq!(IspanList::default().iter_blocks().count(), 0, "an empty list has no block");
}

#[test]
fn the_list_answers_where_its_end_is_and_what_it_holds() {
    // §1/§8: appending is stated as "after everything", so the boundary
    // `total + 1` is computed by the list that knows its own total —
    // including the empty case, where that boundary is ordinal 1.
    let empty = IspanList::default();
    let one = empty.append(ispan(&ca(1), 1));
    assert_eq!(one.ispans(), vec![ispan(&ca(1), 1)]);
    assert_eq!(one.point(&n(1)), Some(ca(1)));
    // An I-adjacent append coalesces, a non-adjacent one opens an ispan, and
    // both land past everything already arranged.
    let merged = one.append(ispan(&ca(2), 1));
    assert_eq!(merged.ispans(), vec![ispan(&ca(1), 2)]);
    let apart = merged.append(ispan(&ca(9), 1));
    assert_eq!(apart.ispans(), vec![ispan(&ca(1), 2), ispan(&ca(9), 1)]);
    assert_eq!(apart.point(&n(3)), Some(ca(9)));
    // Membership is over I-extents, so an address INTERIOR to a coalesced
    // ispan counts — which is the whole of what CL-UNIQ asks.
    assert!(apart.holds(&ca(1)));
    assert!(apart.holds(&ca(2)));
    assert!(apart.holds(&ca(9)));
    assert!(!apart.holds(&ca(3)));
    assert!(!empty.holds(&ca(1)));
    // A different origin length is held by nobody here.
    assert!(!apart.holds(&vca(1)));
}

#[test]
fn covers_asks_membership_of_a_whole_i_extent() {
    // §8/PUB-6.24: an I-extent is carried when every one of its addresses
    // is arranged — as one ispan, or split across several by a foreign ispan
    // between them — and not when any address is missing, whatever the
    // rest.
    let l = list(vec![ispan(&ca(1), 2), ispan(&vca(5), 1), ispan(&ca(3), 2)]); // ca1..4, split
    assert!(l.covers(&ispan(&ca(1), 4)), "split across two residents, still whole");
    assert!(l.covers(&ispan(&ca(2), 2)), "an interior I-extent");
    assert!(l.covers(&ispan(&vca(5), 1)));
    assert!(!l.covers(&ispan(&ca(4), 2)), "ca(5) is arranged nowhere");
    assert!(!l.covers(&ispan(&ca(9), 1)));
    assert!(!l.covers(&ispan(&vca(1), 1)), "another origin length covers nothing");
    assert!(!IspanList::default().covers(&ispan(&ca(1), 1)));
    // A document arranging the same address twice — transclusion
    // multiplicity — counts it once: the union holds it in one piece.
    let twice = list(vec![ispan(&ca(1), 2), ispan(&vca(5), 1), ispan(&ca(1), 2)]);
    assert!(twice.covers(&ispan(&ca(1), 2)));
    assert!(!twice.covers(&ispan(&ca(1), 3)));
}

#[test]
fn an_ispan_is_covered_exactly_when_every_one_of_its_addresses_is_held() {
    // §8/PUB-6.24: `covers` is `holds` asked of a whole I-extent, and the
    // oracle is `holds` itself, address by address — a law over ispans the
    // list did not choose. The residents leave gaps a probe can straddle at
    // its opening, in its interior and at its tail, hold one address twice,
    // hold one of another length, and are listed OUT of the order they open
    // in — so the union's sort, its joins of overlapping and duplicated ispans,
    // its search landing in a gap, and its reach comparison are each visited.
    let l = list(vec![ispan(&ca(6), 2), ispan(&vca(1), 1), ispan(&ca(3), 1), ispan(&ca(2), 2)]);
    // held: ca2 ca3 ca6 ca7 (ca3 twice), vca1
    let mut carried = 0usize;
    let mut checked = 0usize;
    for start in (1..=8u32).map(ca).chain((1..=2u32).map(vca)) {
        for width in 1..=6u32 {
            let probe = ispan(&start, width);
            let held = probe.addrs().all(|address| l.holds(&address));
            assert_eq!(l.covers(&probe), held, "{start:?} × {width}");
            carried += usize::from(held);
            checked += 1;
        }
    }
    assert_eq!(checked, 60, "every start and width the residents can be probed with");
    assert_eq!(carried, 7, "the seven ispans lying whole within what is held");
}

#[test]
fn an_ispan_of_another_endpoint_length_is_covered_by_no_resident_whatever_its_width() {
    // PUB-6.24: `covers` asks an ispan only of the union's piece of its own
    // content chain and never searches a resident of another endpoint
    // length, which is sound only because such a resident holds no address
    // of the ispan, whatever the two widths. The law is asked of the ispan's own
    // boundary search — starts and residents of lengths 8 and 9 under three
    // origins, each the shorter in turn. Then the one shape a longer address
    // inside a shorter I-extent must take is shown to be no ispan start. Then
    // `covers` answers an ispan of the wire's widest width — one a search of
    // that width would walk for tens of thousands of bigint steps per
    // resident — by one reach comparison. Corpus seed for the fuzzing tier,
    // against a fragmented list.
    let other = a(&[1, 0, 1, 1, 0, 1, 0, 1, 1]); // length 9, another account's document
    let residents = vec![ispan(&ca(1), 3), ispan(&vca(1), 2), ispan(&other, 2)];
    let starts = [ca(1), ca(4), vca(1), vca(3), other.clone()];
    for resident in &residents {
        for start in &starts {
            if start.tumbler().len() == resident.i_start().tumbler().len() {
                continue;
            }
            for width in 1..=4u32 {
                assert_eq!(
                    ispan(start, width).offsets_covered_by(&resident.iextent()),
                    None,
                    "{start:?} × {width} against {resident:?}"
                );
            }
        }
    }
    // A longer address CAN lie inside a shorter ispan's I-extent in the
    // tumbler order — by following its subspace component with two more —
    // and that is exactly the element field no ispan admits.
    let inside = a(&[1, 0, 1, 0, 1, 0, 1, 2, 5]);
    assert!(ispan(&ca(1), 3).iextent().contains(inside.tumbler()));
    assert_eq!(Ispan::new(inside, n(1)), Err(crate::IspanError::NotAnElementPosition));
    // The widest ispan the wire can name: a width of 4096 decimal digits.
    let widest = Nat::from(10u32).pow(4096) - Nat::one();
    let l = list(residents);
    for start in [ca(1), vca(1)] {
        let wide = Ispan::new(start.clone(), widest.clone()).expect("a full element position");
        assert!(!l.covers(&wide), "{start:?}: its own length's residents hold only a prefix of it");
    }
}

#[test]
fn decoding_a_list_re_establishes_the_maximal_merge_the_reads_publish() {
    // §1/M12: `content_ispans` and `link_ispans` publish the unique
    // maximally-merged decomposition, and a list read back from its ispan
    // sequence — the form a slice is written in outside a checkpoint —
    // goes through a door that establishes the invariant as the mutators
    // do. Without that door a list so read could hold two I-adjacent
    // ispans, and every read publishing canonicality would answer off it:
    // M6's COMPARE would see a different block structure for the same
    // document, and M7's slot endsets would count more spans against
    // `MAX_SLOT_SPANS`. Nothing faults, because the denotation is intact —
    // which is why the door repairs rather than refuses, and why only a
    // comparison of ispan STRUCTURE sees it. A checkpoint's node table has a
    // door of its own, held to the same rule in `table/tests.rs`.
    //
    // The bytes are made by encoding the shadow's own shape, a sequence of
    // ispans.
    #[derive(Serialize)]
    struct Wire(Vec<Ispan>);
    let wire = |ispans: Vec<Ispan>| bincode::serialize(&Wire(ispans)).expect("the shadow encodes");
    // Two I-adjacent ispans — `shift(ca(1), 2) = ca(3)` — which no fold
    // could have written apart, since every mutator here joins its seams.
    let split = wire(vec![ispan(&ca(1), 2), ispan(&ca(3), 1)]);
    let decoded: IspanList = bincode::deserialize(&split).expect("an ispan sequence decodes");
    assert_eq!(
        decoded.ispans(),
        vec![ispan(&ca(1), 3)],
        "a decoded list is the maximally-merged decomposition"
    );
    // The denotation was never in doubt: repairing preserved it exactly,
    // which is what makes coalescing the right response to this input and
    // refusing the wrong one.
    assert_eq!(decoded.total_width(), n(3));
    for k in 1..=3u32 {
        assert_eq!(decoded.point(&n(k)), Some(ca(k)));
    }
    // The door costs the encoding nothing: a canonical list's bytes are
    // exactly what the shadow's shape writes, and it decodes to itself.
    let canonical = list(vec![ispan(&ca(1), 3), ispan(&ca(9), 1)]);
    let bytes = bincode::serialize(&canonical).expect("the list encodes");
    assert_eq!(bytes, wire(vec![ispan(&ca(1), 3), ispan(&ca(9), 1)]));
    assert_eq!(
        bincode::deserialize::<IspanList>(&bytes).expect("a canonical list decodes"),
        canonical
    );
}

#[test]
fn interior_splice_splits_the_boundary_ispan_and_shifts_the_suffix() {
    // §1: Ispan(a, w) → Ispan(a, c), Ispan(a ⊕ c, w − c); suffix positions move
    // +Σ width for free.
    let l = list(vec![ispan(&ca(1), 4)]);
    let spliced = l.splice_in(&n(3), [ispan(&ca(9), 1)]);
    assert_eq!(
        spliced.ispans(),
        vec![ispan(&ca(1), 2), ispan(&ca(9), 1), ispan(&ca(3), 2)]
    );
    // point: implicit positions after the shift.
    assert_eq!(spliced.point(&n(2)), Some(ca(2)));
    assert_eq!(spliced.point(&n(3)), Some(ca(9)));
    assert_eq!(spliced.point(&n(4)), Some(ca(3)));
    assert_eq!(spliced.point(&n(6)), None);
}

#[test]
fn remove_range_closes_the_gap_and_recoalesces_rejoined_neighbours() {
    // ASN-0117 P2: contract-then-reseat; the two survivors of one origin
    // ispan are I-adjacent again only if the removed middle made them so —
    // here removing an interleaved foreign ispan rejoins ca(1..2) & ca(3..4).
    let l = list(vec![ispan(&ca(1), 2), ispan(&vca(5), 1), ispan(&ca(3), 2)]);
    let out = l.remove_range(&n(3), &n(1));
    assert_eq!(out.ispans(), vec![ispan(&ca(1), 4)]);
    // And an interior removal within one ispan splits then re-shifts.
    let l2 = list(vec![ispan(&ca(1), 5)]);
    let out2 = l2.remove_range(&n(2), &n(2));
    assert_eq!(out2.ispans(), vec![ispan(&ca(1), 1), ispan(&ca(4), 2)]);
    assert_eq!(out2.total_width(), n(3));
}

#[test]
fn splice_in_inserts_before_every_boundary_and_merges_whichever_seams_it_closes() {
    // §1/M12: a law over boundaries, exhausted — the placed ispan goes in
    // before `ord`, and the list left is the maximally-merged
    // decomposition of the result. The fixture has gaps a placed ispan can
    // close from either side: ca(2) at 2 closes BOTH seams, ca(4) at 4
    // closes the RIGHT one — the seam no splice example above visits,
    // those that merge at all merging the placement into what lies before
    // it. The expectation is a plain address vector.
    let gaps = [ca(1), ca(3), vca(1), ca(5)];
    let l = list(gaps.iter().map(|start| ispan(start, 1)).collect());
    for placed in [ca(2), ca(4), ca(6), vca(2), vca(9)] {
        for ord in 1..=gaps.len() as u32 + 1 {
            let mut want = gaps.to_vec();
            want.insert(ord as usize - 1, placed.clone());
            assert_denotes(
                &l.splice_in(&n(ord), [ispan(&placed, 1)]),
                &want,
                &format!("{placed:?} at {ord}"),
            );
        }
    }
}

#[test]
fn remove_range_drops_every_range_and_merges_the_seam_it_closes() {
    // §1/ASN-0117 P2/M12: a law over every admissible (from, width) of a
    // fragmented, mixed-length fixture whose foreign ispan separates two
    // ispans of one origin, so the removals that take it out rejoin them.
    let woven = [ca(1), ca(2), vca(1), ca(3), ca(4), vca(5)];
    let l = list(vec![
        ispan(&ca(1), 2),
        ispan(&vca(1), 1),
        ispan(&ca(3), 2),
        ispan(&vca(5), 1),
    ]);
    let n_c = woven.len() as u32;
    let mut checked = 0usize;
    for from in 1..=n_c {
        for width in 1..=n_c + 1 - from {
            let mut want = woven.to_vec();
            want.drain(from as usize - 1..(from + width) as usize - 1);
            assert_denotes(
                &l.remove_range(&n(from), &n(width)),
                &want,
                &format!("[{from}, {})", from + width),
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 21, "every contained range at n_C = 6");
}

#[test]
fn cross_length_ispans_never_coalesce() {
    // §1: the I-adjacency guard is vacuously false across origin lengths
    // (shift preserves length) — a transclusion seam survives (M14/M16).
    let l = list(vec![ispan(&ca(1), 1)]);
    let out = l.splice_in(&n(2), [ispan(&vca(1), 1)]); // vca is length 9, ca length 8
    assert_eq!(out.ispans().len(), 2);
}

#[test]
fn two_origins_at_one_depth_never_coalesce_even_where_ordinals_line_up() {
    // §1/M16a: origins are kept apart by PREFIX, not by length. doc1's ispan
    // reaches ordinal 3 and doc2's element 3 opens at ordinal 3 — one
    // length, one level class, one ordinal — and they are still two
    // origins: widening doc1's ispan over it would place doc1's own ca(3),
    // which is not the address the second ispan names.
    let doc2_third = a(&[1, 0, 1, 0, 64, 0, 1, 3]);
    assert_eq!(doc2_third.tumbler().len(), ca(1).tumbler().len());
    let l = list(vec![ispan(&ca(1), 2)]);
    let out = l.splice_in(&n(3), [ispan(&doc2_third, 1)]);
    assert_eq!(out.ispans(), vec![ispan(&ca(1), 2), ispan(&doc2_third, 1)]);
    // The placing ops' accumulator answers the same.
    let mut placed = vec![ispan(&ca(1), 2)];
    extend_or_push_ispan(&mut placed, ispan(&doc2_third, 1));
    assert_eq!(placed, vec![ispan(&ca(1), 2), ispan(&doc2_third, 1)]);
}

#[test]
fn reorder_tiles_by_placement() {
    // ASN-0119: pivot (3 cuts) exchanges the two adjacent regions; swap
    // (4 cuts) exchanges the outer two around the fixed middle.
    let l = list(vec![ispan(&ca(1), 5)]); // ordinals 1..5 ↦ ca(1..5)
    let pivot = l.reorder(&[n(2), n(4), n(6)]); // α = {2,3}, β = {4,5}
    let got: Vec<Address> = (1..=5).map(|i| pivot.point(&n(i)).expect("arranged")).collect();
    assert_eq!(got, vec![ca(1), ca(4), ca(5), ca(2), ca(3)]);
    let swap = l.reorder(&[n(1), n(2), n(3), n(4)]); // α={1}, μ={2}, β={3}
    let got: Vec<Address> = (1..=5).map(|i| swap.point(&n(i)).expect("arranged")).collect();
    assert_eq!(got, vec![ca(3), ca(2), ca(1), ca(4), ca(5)]);
    // Pure permutation: width preserved.
    assert_eq!(swap.total_width(), n(5));
}

#[test]
fn reorder_recoalesces_the_neighbours_the_transposition_rejoins() {
    // ASN-0058 M12: the resident form is the unique MAXIMALLY MERGED
    // decomposition, and reorder must re-establish it — an exchange can
    // put two ispans of one origin side by side that a foreign ispan had
    // separated. Over a single contiguous ispan no admissible cut vector
    // can produce a merge (strict ascent forbids adjacency at all three
    // new seams), which is why the exhaustive tiling test below cannot
    // see this and why the fixture here is fragmented across two origin
    // lengths.
    let l = list(vec![ispan(&ca(1), 1), ispan(&vca(1), 1), ispan(&ca(2), 1)]);
    let out = l.reorder(&[n(1), n(2), n(3)]); // pivot: α = {1}, β = {2}
    // V-order becomes vca1, ca1, ca2 — and ca1 REACHES ca2, so the tail
    // merges. Without the coalesce the list holds three ispans denoting
    // the same addresses, which no `point` or `total_width` assertion
    // can see.
    assert_eq!(out.ispans(), vec![ispan(&vca(1), 1), ispan(&ca(1), 2)]);
    assert_eq!(out.total_width(), n(3));
    // The permutation itself is what it was; the merge is about
    // structure, not about which address sits where.
    let got: Vec<Address> = (1..=3).map(|i| out.point(&n(i)).expect("arranged")).collect();
    assert_eq!(got, vec![vca(1), ca(1), ca(2)]);
}

#[test]
fn reorder_tiles_by_placement_for_every_admissible_cut_vector() {
    // ASN-0119/ASN-0084 Q14: the tiling is a law over the whole
    // R-PRE-admissible input class, and at n_C = 5 that class is small
    // enough to exhaust — the strictly ascending 3- and 4-subsets of the
    // admissible boundaries [1, n_C + 1], 20 + 15 = 35 vectors. The two
    // worked examples above test two of them; the swap-α offset bug this
    // construction exists to avoid is exactly the kind that survives a
    // chosen example. The expectation is built by slicing a plain address
    // vector, never by a second ispan-list, so it cannot inherit the
    // implementation's mistake, and the result is read positionally, so
    // it does not depend on how the ispans decompose.
    let base: Vec<Address> = (1u32..=5).map(ca).collect();
    let l = list(vec![ispan(&ca(1), 5)]);
    let read = |l: &IspanList| -> Vec<Address> {
        (1..=5).map(|i| l.point(&n(i)).expect("arranged")).collect()
    };
    let mut checked = 0usize;
    for c0 in 1..=6usize {
        for c1 in c0 + 1..=6 {
            for c2 in c1 + 1..=6 {
                // Pivot: [c₀, c₁) and [c₁, c₂) exchange in place.
                let want = [
                    &base[..c0 - 1],
                    &base[c1 - 1..c2 - 1],
                    &base[c0 - 1..c1 - 1],
                    &base[c2 - 1..],
                ]
                .concat();
                let out = l.reorder(&[n(c0 as u32), n(c1 as u32), n(c2 as u32)]);
                assert_eq!(read(&out), want, "pivot at {c0}, {c1}, {c2}");
                assert_eq!(out.total_width(), n(5), "pivot at {c0}, {c1}, {c2} permutes");
                checked += 1;
                for c3 in c2 + 1..=6 {
                    // Swap: the outer regions exchange, the middle stays.
                    let want = [
                        &base[..c0 - 1],
                        &base[c2 - 1..c3 - 1],
                        &base[c1 - 1..c2 - 1],
                        &base[c0 - 1..c1 - 1],
                        &base[c3 - 1..],
                    ]
                    .concat();
                    let out =
                        l.reorder(&[n(c0 as u32), n(c1 as u32), n(c2 as u32), n(c3 as u32)]);
                    assert_eq!(read(&out), want, "swap at {c0}, {c1}, {c2}, {c3}");
                    assert_eq!(
                        out.total_width(),
                        n(5),
                        "swap at {c0}, {c1}, {c2}, {c3} permutes"
                    );
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 35, "every admissible 3- and 4-cut vector at n_C = 5");
}

#[test]
fn iter_resolve_range_clips_to_the_arranged_range() {
    // ASN-0118 accept-and-intersect: out-of-range silently dropped;
    // V-ordered result.
    let l = list(vec![ispan(&ca(1), 3)]);
    assert_eq!(resolved(&l, 2, 10), vec![ispan(&ca(2), 2)]);
    assert_eq!(resolved(&l, 0, 2), vec![ispan(&ca(1), 1)]); // lo clamps to 1
    assert!(resolved(&l, 4, 2).is_empty());
    // A narrow resolution over a FRAGMENTED list answers with the one ispan
    // it names and nothing else, and it names the right one from each
    // position in the list — first, middle, last. The interesting half is
    // what the answer costs: it is the size of the answer, not the size
    // of the list, which is why a per-spec loop over a heavily
    // transcluded source does not multiply that source's fragmentation
    // by its spec count.
    let frag = list(vec![ispan(&ca(1), 1), ispan(&vca(1), 1), ispan(&ca(5), 1)]);
    assert_eq!(resolved(&frag, 1, 1), vec![ispan(&ca(1), 1)]);
    assert_eq!(resolved(&frag, 2, 1), vec![ispan(&vca(1), 1)]);
    assert_eq!(resolved(&frag, 3, 1), vec![ispan(&ca(5), 1)]);
    // …and a range spanning the seams clips both boundary ispans.
    let wide = list(vec![ispan(&ca(1), 3), ispan(&vca(1), 3), ispan(&ca(9), 3)]);
    assert_eq!(
        resolved(&wide, 3, 5),
        vec![ispan(&ca(3), 1), ispan(&vca(1), 3), ispan(&ca(9), 1)]
    );
    // Over-reach past the last arranged ordinal is still dropped without
    // the total ever being computed.
    assert_eq!(resolved(&wide, 8, 99), vec![ispan(&ca(10), 2)]);
    assert!(resolved(&wide, 10, 99).is_empty());
}

#[test]
fn the_lazy_resolution_yields_a_prefix_when_a_consumer_stops() {
    // §1: a consumer with a budget of its own — COPY's placement cap —
    // takes what it can hold and stops there, which is the whole reason
    // the resolution is pulled rather than collected. What must be true
    // for that to be safe is that stopping yields exactly the prefix of
    // the full answer and never a different ispan: a truncated walk must
    // not silently clip an ispan differently for having been asked for less.
    let frag = list(vec![
        ispan(&ca(1), 2),
        ispan(&vca(1), 1),
        ispan(&ca(5), 2),
        ispan(&vca(5), 1),
    ]);
    for (ord, count) in [(1u32, 99u32), (2, 4), (3, 1), (0, 3), (7, 99)] {
        let whole = resolved(&frag, ord, count);
        for take in 0..=whole.len() {
            assert_eq!(
                frag.iter_resolve_range(&n(ord), &n(count))
                    .take(take)
                    .collect::<Vec<_>>(),
                whole[..take],
                "({ord}, {count}) stopped after {take}"
            );
        }
    }
    // The empty range is excluded before any clipping — a straddling ispan
    // would otherwise clip to a width the subtraction underflows on.
    assert!(frag.iter_resolve_range(&n(3), &n(0)).next().is_none());
    assert!(frag.iter_resolve_range(&n(0), &n(0)).next().is_none());
}

#[test]
fn the_suffix_walk_yields_what_the_range_walk_yields_past_the_end() {
    // §1: the suffix walk is the range walk asked for more positions than
    // the list holds — one past the total, so the range reaches the end
    // from ordinal 0 as well, where the clamp opens it at 1 — reached
    // without summing that total, and lazy the same way: stopping yields
    // exactly the prefix of the whole answer. Asked from before the list,
    // at 1, inside an ispan, at a seam, at the last position, at the end and
    // past it.
    let frag = list(vec![
        ispan(&ca(1), 2),
        ispan(&vca(1), 1),
        ispan(&ca(5), 2),
        ispan(&vca(5), 1),
    ]);
    let past_the_end = frag.total_width() + Nat::one();
    for ord in [0u32, 1, 2, 3, 5, 6, 7, 99] {
        let whole: Vec<Ispan> = frag.iter_resolve_from(&n(ord)).collect();
        assert_eq!(
            whole,
            frag.iter_resolve_range(&n(ord), &past_the_end).collect::<Vec<_>>(),
            "from {ord}: the range walk, reaching past the end"
        );
        for take in 0..=whole.len() {
            assert_eq!(
                frag.iter_resolve_from(&n(ord)).take(take).collect::<Vec<_>>(),
                whole[..take],
                "from {ord}: stopped after {take}"
            );
        }
    }
    // The two ends, and the boundary ispan's clip: from the first position
    // the whole list, ispan for ispan; from inside the first ispan its tail and
    // everything after; from the last position that position alone; past
    // the end nothing, as from an empty list.
    assert_eq!(frag.iter_resolve_from(&n(1)).collect::<Vec<_>>(), frag.ispans());
    assert_eq!(
        frag.iter_resolve_from(&n(2)).collect::<Vec<_>>(),
        vec![ispan(&ca(2), 1), ispan(&vca(1), 1), ispan(&ca(5), 2), ispan(&vca(5), 1)]
    );
    assert_eq!(frag.iter_resolve_from(&n(6)).collect::<Vec<_>>(), vec![ispan(&vca(5), 1)]);
    assert!(frag.iter_resolve_from(&n(7)).next().is_none());
    assert!(IspanList::default().iter_resolve_from(&n(1)).next().is_none());
}

/// A content address of the account's document `doc` at `ordinal`.
fn at_doc(doc: u32, ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, doc, 0, 1, ordinal])
}

/// One change, built as the fold's record holds one.
fn change(at: u32, width: u32, ispans: Vec<Ispan>) -> Splice {
    Splice { at: n(at), width: n(width), ispans }
}

/// What today's two mutators leave when each change is made by them in
/// turn from the last change down, the order in which no change moves the
/// positions of one still to make: the removal, then the placement.
fn made_one_at_a_time(l: &IspanList, changes: &[Splice]) -> IspanList {
    changes.iter().rev().fold(l.clone(), |l, c| {
        let removed = if c.width.is_zero() { l } else { l.remove_range(&c.at, &c.width) };
        if c.ispans.is_empty() {
            removed
        } else {
            removed.splice_in(&c.at, c.ispans.iter().cloned())
        }
    })
}

/// The splice of `changes`, held to the two mutators' answer, to the tree's
/// invariants and to its count: within the card's bound, which the list's
/// ispan count does not enter.
fn spliced_as_the_mutators(l: &IspanList, changes: &[Splice], label: &str) -> IspanList {
    let mut count = 0u64;
    let got = l.spliced(changes, &mut |steps| count += steps);
    assert_eq!(got, made_one_at_a_time(l, changes), "{label}: equal to the mutators' list");
    got.check().unwrap_or_else(|fault| panic!("{label}: {fault}"));
    let placed: usize = changes.iter().map(|c| c.ispans.len()).sum();
    let bound = (changes.len() as u64 + 1) * cut_bound(l.height()) + placed as u64;
    assert!(count <= bound, "{label}: {count} steps past the card's {bound}");
    got
}

/// A small generator, so a generated case is the same case at every ispan.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number in `[0, below)`; 0 where `below` is 0.
    fn below(&mut self, below: u64) -> u64 {
        if below == 0 {
            0
        } else {
            self.next() % below
        }
    }
}

/// A list of `ispans` ispans over four documents' I-space, each of width 1 to
/// 4: a document's ispans taken in address order, most of them cut off from
/// the one before by a gap or by another document's ispan, so a removal
/// between two of them brings I-adjacent neighbours together.
fn generated_list(gen: &mut Gen, ispans: usize) -> IspanList {
    let mut next = [1u32; 4];
    let mut out = Vec::with_capacity(ispans);
    for _ in 0..ispans {
        let doc = gen.below(4) as usize;
        let width = 1 + gen.below(4) as u32;
        // A gap in the document's I-space one time in three.
        next[doc] += if gen.below(3) == 0 { 1 + gen.below(3) as u32 } else { 0 };
        out.push(ispan(&at_doc(10 + doc as u32, next[doc]), width));
        next[doc] += width;
    }
    list(out)
}

/// `changes` changes to a list whose positions are `held`, ascending and
/// apart: sites at ispan boundaries and inside ispans, removals alone,
/// placements alone and both, placed ispans that continue the address before
/// the site or lead into the one after it, the first change at position 1
/// and the last at the end where `ends` asks.
fn generated_changes(gen: &mut Gen, held: &[Address], changes: usize, ends: bool) -> Vec<Splice> {
    let total = held.len() as u64;
    // An address continuing `a`, for an ispan I-adjacent to it.
    let after = |a: &Address, by: u32| -> Address {
        let comps: Vec<&Nat> = a.tumbler().iter().collect();
        let (last, lead) = comps.split_last().expect("an address has components");
        let mut next: Vec<Nat> = lead.iter().map(|c| (*c).clone()).collect();
        next.push(*last + n(by));
        validate(Tumbler::new(next).expect("nonempty")).expect("a content address shifted is one")
    };
    let mut out = Vec::with_capacity(changes);
    let mut reach = 1u64;
    for k in 0..changes {
        let left = (changes - k) as u64;
        // Room kept for the changes still to come, so every one has a site.
        let slack = (total + 1).saturating_sub(reach) / left;
        let at = if ends && k == 0 {
            1
        } else if ends && k + 1 == changes {
            total + 1
        } else {
            reach + gen.below(slack + 1)
        };
        let width = if at > total { 0 } else { gen.below(4).min(total + 1 - at) };
        let mut ispans = Vec::new();
        let placed = if width == 0 { 1 + gen.below(2) } else { gen.below(3) };
        for j in 0..placed {
            let fresh = ispan(&at_doc(20 + gen.below(3) as u32, 1 + gen.below(1000) as u32), 1 + gen.below(3) as u32);
            let chosen = match gen.below(4) {
                // Continuing the address standing before the site.
                0 if j == 0 && at >= 2 => ispan(&after(&held[at as usize - 2], 1), 1 + gen.below(2) as u32),
                // Leading into the address standing after the removal.
                1 if j + 1 == placed && at + width <= total => {
                    let next = &held[(at + width) as usize - 1];
                    let last = next.tumbler().iter().next_back().expect("an address has components").clone();
                    if last > n(1) {
                        let comps: Vec<Nat> = next.tumbler().iter().cloned().collect();
                        let mut before = comps[..comps.len() - 1].to_vec();
                        before.push(last - n(1));
                        ispan(&validate(Tumbler::new(before).expect("nonempty")).expect("a content address"), 1)
                    } else {
                        fresh
                    }
                }
                _ => fresh,
            };
            ispans.push(chosen);
        }
        out.push(change(at as u32, width as u32, ispans));
        reach = at + width;
    }
    out
}

/// Every address `l` arranges, in V-order.
fn positions(l: &IspanList) -> Vec<Address> {
    l.iter().flat_map(|ispan| ispan.addrs().collect::<Vec<_>>()).collect()
}

#[test]
fn the_splice_of_changes_joins_every_seam_they_make() {
    // A removal between two ispans of one document brings them together.
    let l = list(vec![ispan(&ca(1), 3), ispan(&vca(1), 2), ispan(&ca(4), 3)]);
    let joined = spliced_as_the_mutators(&l, &[change(4, 2, vec![])], "a removal between two I-adjacent ispans");
    assert_eq!(joined.ispans(), vec![ispan(&ca(1), 6)]);
    // An ispan placed at a boundary joins the ispan before it, and the one after.
    let l = list(vec![ispan(&ca(1), 3), ispan(&vca(1), 1), ispan(&ca(9), 2)]);
    let widened = spliced_as_the_mutators(
        &l,
        &[change(4, 0, vec![ispan(&ca(4), 2)]), change(5, 0, vec![ispan(&ca(7), 2)])],
        "ispans placed beside their neighbours",
    );
    assert_eq!(widened.ispans(), vec![ispan(&ca(1), 5), ispan(&vca(1), 1), ispan(&ca(7), 4)]);
    // A site inside an ispan cuts it, and a placement of nothing leaves it one.
    let l = list(vec![ispan(&ca(1), 6)]);
    let cut = spliced_as_the_mutators(&l, &[change(3, 0, vec![ispan(&vca(1), 1)])], "a site inside an ispan");
    assert_eq!(cut.ispans(), vec![ispan(&ca(1), 2), ispan(&vca(1), 1), ispan(&ca(3), 4)]);
    let removed = spliced_as_the_mutators(&l, &[change(2, 2, vec![]), change(5, 1, vec![])], "two removals inside one ispan");
    assert_eq!(removed.ispans(), vec![ispan(&ca(1), 1), ispan(&ca(4), 1), ispan(&ca(6), 1)]);
    // The addresses a change removes, placed back by it: the list as it was.
    let same = spliced_as_the_mutators(&l, &[change(3, 2, vec![ispan(&ca(3), 2)])], "a stretch replaced by itself");
    assert_eq!(same, l);
    // Position 1 and the end; two placements at one ordinal, in order; two
    // changes that touch.
    let ends = spliced_as_the_mutators(
        &l,
        &[change(1, 0, vec![ispan(&vca(1), 1)]), change(7, 0, vec![ispan(&vca(9), 1)])],
        "position 1 and the append boundary",
    );
    assert_eq!(ends.ispans(), vec![ispan(&vca(1), 1), ispan(&ca(1), 6), ispan(&vca(9), 1)]);
    let ordered = spliced_as_the_mutators(
        &l,
        &[change(4, 0, vec![ispan(&vca(1), 1)]), change(4, 0, vec![ispan(&vca(5), 1)])],
        "two placements at one ordinal",
    );
    assert_eq!(ordered.ispans(), vec![ispan(&ca(1), 3), ispan(&vca(1), 1), ispan(&vca(5), 1), ispan(&ca(4), 3)]);
    let touching = spliced_as_the_mutators(
        &l,
        &[change(2, 2, vec![ispan(&vca(1), 1)]), change(4, 1, vec![ispan(&vca(5), 1)])],
        "two changes that touch",
    );
    assert_eq!(touching.ispans(), vec![ispan(&ca(1), 1), ispan(&vca(1), 1), ispan(&vca(5), 1), ispan(&ca(5), 2)]);
    // The empty list takes placements at its one boundary, and no change at
    // all leaves a list as it stands.
    let filled = spliced_as_the_mutators(&IspanList::default(), &[change(1, 0, vec![ispan(&ca(1), 2)])], "into the empty list");
    assert_eq!(filled.ispans(), vec![ispan(&ca(1), 2)]);
    assert_eq!(spliced_as_the_mutators(&l, &[], "no change"), l);
}

#[test]
fn the_splice_of_changes_equals_the_two_mutators_on_generated_lists() {
    let mut gen = Gen(0x9e37_79b9_7f4a_7c15);
    for (ispans, changes) in [(0, 1), (1, 1), (1, 3), (7, 1), (7, 5), (40, 16), (64, 64), (300, 16), (300, 256), (1_500, 256)] {
        for ends in [false, true] {
            let l = generated_list(&mut gen, ispans);
            let set = generated_changes(&mut gen, &positions(&l), changes, ends);
            let label = format!("{ispans} ispans, {changes} changes, ends {ends}");
            let got = spliced_as_the_mutators(&l, &set, &label);
            // Maximally merged, by a count the list's own merge takes no
            // part in.
            assert_eq!(got.ispans().len(), canonical_ispan_count(&positions(&got)), "{label}");
        }
    }
}

#[test]
fn the_splice_of_changes_equals_the_two_mutators_at_the_wires_most_changes() {
    // 4,096 changes, the most one frame names, into a list of 1,024 ispans,
    // each made again by the two mutators in turn.
    let mut gen = Gen(0x2545_f491_4f6c_dd1d);
    let l = generated_list(&mut gen, 1_024);
    let set = generated_changes(&mut gen, &positions(&l), 4_096, true);
    assert_eq!(set.len(), 4_096);
    let got = spliced_as_the_mutators(&l, &set, "1,024 ispans, 4,096 changes");
    assert_eq!(got.ispans().len(), canonical_ispan_count(&positions(&got)));
}

#[test]
fn a_change_outside_the_folds_input_class_is_made_without_a_panic() {
    // The fold is total: a site the walk has passed is made where the walk
    // stands, a site past the list at its end, and a removal running past
    // the end removes what is there.
    let l = list(vec![ispan(&ca(1), 4), ispan(&vca(1), 2)]);
    let mut count = 0u64;
    let behind = l.spliced(
        &[change(3, 2, vec![]), change(2, 0, vec![ispan(&vca(7), 1)])],
        &mut |steps| count += steps,
    );
    assert_eq!(behind.ispans(), vec![ispan(&ca(1), 2), ispan(&vca(7), 1), ispan(&vca(1), 2)]);
    let past = l.spliced(&[change(0, 0, vec![ispan(&vca(7), 1)]), change(99, 5, vec![ispan(&vca(9), 1)])], &mut |_| {});
    assert_eq!(past.ispans(), vec![ispan(&vca(7), 1), ispan(&ca(1), 4), ispan(&vca(1), 2), ispan(&vca(9), 1)]);
    let over = l.spliced(&[change(5, 99, vec![])], &mut |_| {});
    assert_eq!(over.ispans(), vec![ispan(&ca(1), 4)]);
}


/// The check's answer for `sites`, each an ordinal and the ispans asked of
/// it, with the steps it charged.
fn held_at(l: &IspanList, sites: &[(u32, Vec<Ispan>)]) -> (Vec<bool>, u64) {
    let ordinals: Vec<Nat> = sites.iter().map(|(at, _)| n(*at)).collect();
    let mut count = 0u64;
    let held = l.arranges_each(ordinals.iter().zip(sites).map(|(at, (_, asked))| (at, asked.iter())), &mut |steps| count += steps);
    (held, count)
}

#[test]
fn a_site_is_held_where_the_list_arranges_exactly_its_ispans_whatever_the_ispan_boundaries() {
    // Positions 1–4 `ca(1..)`, 5–6 `vca(1..)`, 7–9 `ca(9..)`.
    let l = list(vec![ispan(&ca(1), 4), ispan(&vca(1), 2), ispan(&ca(9), 3)]);
    let one = |at: u32, asked: Vec<Ispan>| held_at(&l, &[(at, asked)]).0[0];
    assert!(one(2, vec![ispan(&ca(2), 2)]), "a piece of an ispan");
    assert!(one(1, vec![ispan(&ca(1), 1), ispan(&ca(2), 3)]), "two I-adjacent ispans asked where the list holds one");
    assert!(one(4, vec![ispan(&ca(4), 1), ispan(&vca(1), 2), ispan(&ca(9), 1)]), "across three ispans of the list");
    assert!(one(7, vec![ispan(&ca(9), 3)]), "the last ispan, to the end");
    assert!(!one(3, vec![ispan(&ca(4), 2)]), "the address stands one position on");
    assert!(!one(1, vec![ispan(&ca(2), 1), ispan(&ca(1), 1)]), "the addresses in another order");
    assert!(!one(4, vec![ispan(&ca(4), 2)]), "another address among them");
    assert!(!one(8, vec![ispan(&ca(10), 3)]), "reaching past the last position");
    assert!(!one(10, vec![ispan(&ca(12), 1)]), "opening past it");
    assert!(!one(0, vec![ispan(&ca(1), 1)]), "ordinal 0 lies before every ispan");
    assert!(!one(2, vec![]), "no ispan asked is no arrangement");
    assert!(!IspanList::default().arranges_each([(&n(1), [&ispan(&ca(1), 1)])], &mut |_| {})[0], "the empty list holds nothing");
    // Every site of one walk is answered on its own: one not held between
    // two that are.
    let (held, _) = held_at(&l, &[(1, vec![ispan(&ca(1), 2)]), (3, vec![ispan(&vca(1), 2)]), (5, vec![ispan(&vca(1), 2)])]);
    assert_eq!(held, vec![true, false, true]);
    // A site the cursor has passed is not held, whatever stands there.
    let (held, _) = held_at(&l, &[(5, vec![ispan(&vca(1), 2)]), (1, vec![ispan(&ca(1), 2)])]);
    assert_eq!(held, vec![true, false]);
}

#[test]
fn the_check_descends_to_each_site_and_reads_no_ispan_it_does_not_compare() {
    // A list of one leaf: a site costs its own step, the one node, the
    // leaf's ispans up to the one it opens in, and a step an ispan asked; a
    // site that opens where the comparison before it ended is reached by
    // one ispan read, with no descent.
    let l = list(vec![ispan(&ca(1), 4), ispan(&vca(1), 2), ispan(&ca(9), 3)]);
    // Two sites apart, the second in the last ispan: each its step, the node
    // and the ispans up to its own, and its one ispan asked.
    let (held, count) = held_at(&l, &[(2, vec![ispan(&ca(2), 2)]), (7, vec![ispan(&ca(9), 1)])]);
    assert_eq!((held, count), (vec![true, true], (1 + 1 + 1 + 1) + (1 + 1 + 3 + 1)));
    // One site in the first ispan: that ispan read and no other.
    let (held, count) = held_at(&l, &[(1, vec![ispan(&ca(1), 1), ispan(&ca(2), 1)])]);
    assert_eq!((held, count), (vec![true], 1 + 1 + 1 + 2));
    // Two sites in one ispan: the ispan in hand answers the second.
    let (held, count) = held_at(&l, &[(1, vec![ispan(&ca(1), 1)]), (3, vec![ispan(&ca(3), 2)])]);
    assert_eq!((held, count), (vec![true, true], (1 + 1 + 1 + 1) + (1 + 1)));
    // A site opening where the one before it ended, in the next ispan: one
    // ispan read on, no descent.
    let (held, count) = held_at(&l, &[(1, vec![ispan(&ca(1), 4)]), (5, vec![ispan(&vca(1), 2)])]);
    assert_eq!((held, count), (vec![true, true], (1 + 1 + 1 + 1) + (1 + 1 + 1)));
    // The same two far sites over 65,536 ispans cost what they cost over
    // three, but for the height: no ispan between them is read.
    let wide = list((0..65_536u32).map(|k| ispan(&at_doc(10, 1 + 3 * k), 2)).collect());
    let last = 2 * 65_535 + 1;
    let (held, count) = held_at(&wide, &[(1, vec![ispan(&at_doc(10, 1), 2)]), (last, vec![ispan(&at_doc(10, 1 + 3 * 65_535), 2)])]);
    assert_eq!(held, vec![true, true]);
    assert!(count <= 2 * (2 * (wide.height() as u64 + 1) + 20) + 3 * 2, "{count} steps over 65,536 ispans");
}

#[test]
fn the_check_of_several_sites_answers_what_a_position_by_position_read_answers_on_generated_lists() {
    let mut gen = Gen(0x0123_4567_89ab_cdef);
    for (ispans, sites) in [(1usize, 1usize), (7, 3), (40, 16), (300, 64), (1_500, 256)] {
        let l = generated_list(&mut gen, ispans);
        let held = positions(&l);
        // Sites ascending and apart, each one to five positions wide; the
        // ispans asked are the addresses standing there, cut at boundaries of
        // the generator's choosing, and one site in four asks its ispans one
        // position on.
        let mut asked: Vec<(u32, Vec<Ispan>)> = Vec::new();
        let mut reach = 1usize;
        for k in 0..sites {
            let slack = (held.len() + 1).saturating_sub(reach) / (sites - k);
            let at = reach + gen.below(slack as u64 + 1) as usize;
            let width = 1 + gen.below(5) as usize;
            let from = if gen.below(4) == 0 { at + 1 } else { at };
            let mut site: Vec<Ispan> = Vec::new();
            for addr in held.iter().skip(from - 1).take(width) {
                if gen.below(2) == 0 {
                    extend_or_push_ispan(&mut site, ispan(addr, 1));
                } else {
                    site.push(ispan(addr, 1));
                }
            }
            asked.push((at as u32, site));
            reach = at + width;
        }
        // The answer read position by position, the list's own `point`.
        let want: Vec<bool> = asked
            .iter()
            .map(|(at, site)| {
                let addrs: Vec<Address> = site.iter().flat_map(|ispan| ispan.addrs().collect::<Vec<_>>()).collect();
                !addrs.is_empty() && addrs.iter().enumerate().all(|(k, addr)| l.point(&n(*at + k as u32)).as_ref() == Some(addr))
            })
            .collect();
        let (got, count) = held_at(&l, &asked);
        assert_eq!(got, want, "{ispans} ispans, {sites} sites");
        assert!(want.iter().any(|held| *held) && (sites < 8 || want.iter().any(|held| !*held)), "{ispans} ispans: the case holds both answers");
        let compared: usize = asked.iter().map(|(_, site)| site.len()).sum();
        let bound = sites as u64 * (2 * (l.height() as u64 + 1) + 20) + 3 * compared as u64;
        assert!(count <= bound, "{ispans} ispans, {sites} sites: {count} steps past the card's {bound}");
        // Each site alone, on a cursor of its own, answers the same.
        for ((at, site), want) in asked.iter().zip(&want) {
            assert_eq!(held_at(&l, &[(*at, site.clone())]).0, vec![*want], "{ispans} ispans: the site at {at} alone");
        }
    }
}

// ---- The tree held to the vector-backed list, operation by operation ----

/// An address `by` past `a` in its own chain: `a`'s last component moved.
/// `None` where that would leave no ordinal.
fn shifted(a: &Address, by: i64) -> Option<Address> {
    let comps: Vec<Nat> = a.tumbler().iter().cloned().collect();
    let (last, lead) = comps.split_last().expect("an address has components");
    let moved = if by >= 0 {
        last + Nat::from(by as u64)
    } else {
        let back = Nat::from(by.unsigned_abs());
        if *last <= back {
            return None;
        }
        last - back
    };
    let mut next = lead.to_vec();
    next.push(moved);
    Some(validate(Tumbler::new(next).expect("nonempty")).expect("a content address shifted is one"))
}

/// An ispan of `width` positions from `start`, any width.
fn wide_ispan(start: &Address, width: Nat) -> Ispan {
    Ispan::new(start.clone(), width).expect("a content ispan")
}

/// The kinds of list the tree is held to the oracle over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// Ispans of one document's I-space, most of them continuing the one
    /// before, so nearly every seam a change makes can merge.
    OneOrigin,
    /// Ispans of six documents' I-space, of two address lengths.
    ManyOrigins,
    /// A few ispans placed over and over: the same identities repeated.
    Repeated,
    /// Many origins, and ispans wider than a machine word among them.
    PastAWord,
}

/// The tree-backed list and the vector-backed one, made by the same
/// operations.
#[derive(Clone)]
struct Twin {
    tree: IspanList,
    oracle: oracle::IspanList,
}

/// One block of the oracle's list: its first ordinal and its ispan.
type Seat = (Nat, Ispan);

/// The vector-backed list of `l`'s ispans, placed at once.
fn vector_backed(l: &IspanList) -> oracle::IspanList {
    oracle::IspanList::default().splice_in(&Nat::one(), l.ispans())
}

impl Twin {
    fn empty() -> Twin {
        Twin { tree: IspanList::default(), oracle: oracle::IspanList::default() }
    }

    /// `tree` beside the vector-backed list of its ispans.
    fn of(tree: IspanList) -> Twin {
        let oracle = vector_backed(&tree);
        Twin { tree, oracle }
    }

    /// The oracle's blocks, collected: where each ispan stands.
    fn seats(&self) -> Vec<Seat> {
        self.oracle.iter_blocks().map(|block| (block.v_start.clone(), block.ispan.clone())).collect()
    }

    fn end(&self) -> Nat {
        self.oracle.total_width()
    }

    fn splice_in(&mut self, ord: &Nat, ispans: Vec<Ispan>) {
        self.tree = self.tree.splice_in(ord, ispans.clone());
        self.oracle = self.oracle.splice_in(ord, ispans);
    }

    fn append(&mut self, ispan: Ispan) {
        self.tree = self.tree.append(ispan.clone());
        self.oracle = self.oracle.append(ispan);
    }

    fn remove_range(&mut self, from: &Nat, width: &Nat) {
        self.tree = self.tree.remove_range(from, width);
        self.oracle = self.oracle.remove_range(from, width);
    }

    fn reorder(&mut self, cuts: &[Nat]) {
        self.tree = self.tree.reorder(cuts);
        self.oracle = self.oracle.reorder(cuts);
    }

    fn spliced(&mut self, changes: &[Splice]) {
        self.tree = self.tree.spliced(changes, &mut |_| {});
        self.oracle = self.oracle.spliced(changes, &mut |_| {});
    }

    /// Holds the tree to the oracle: the ispan sequence, the counts, the
    /// tree's own invariants, and every read at the ordinals `probes`
    /// names and at the list's boundaries.
    fn assert_same(&self, gen: &mut Gen, label: &str) {
        assert!(self.tree.iter().eq(self.oracle.iter()), "{label}: the ispan sequences differ");
        self.tree.check().unwrap_or_else(|fault| panic!("{label}: {fault}"));
        assert_eq!(self.tree.ispan_count(), self.oracle.ispan_count(), "{label}: ispan count");
        assert_eq!(self.tree.total_width(), self.oracle.total_width(), "{label}: total width");
        assert_eq!(self.tree.is_empty(), self.oracle.is_empty(), "{label}: emptiness");
        assert_eq!(self.tree.iter().len(), self.oracle.iter().len(), "{label}: the walk's length");
        let seats = self.seats();
        let end = self.end();
        // The boundary ordinals, and the first, a middle and the last
        // position of sampled ispans — of every ispan where the list is short.
        let mut ordinals = vec![Nat::zero(), Nat::one(), end.clone(), &end + Nat::one(), &end + n(7)];
        // The vector-backed list answers each read by a walk from its first
        // ispan, so the longer the list the fewer ispans are sampled.
        let sampled: Vec<usize> = if seats.len() <= 48 {
            (0..seats.len()).collect()
        } else {
            let some = if seats.len() <= 600 { 12 } else if seats.len() <= 5_000 { 6 } else { 2 };
            (0..some).map(|_| gen.below(seats.len() as u64) as usize).chain([0, seats.len() - 1]).collect()
        };
        for &at in &sampled {
            let (v_start, ispan) = &seats[at];
            ordinals.push(v_start.clone());
            ordinals.push(v_start + &ispan.width - Nat::one());
            ordinals.push(v_start + (&ispan.width / n(2)));
        }
        for ord in &ordinals {
            assert_eq!(self.tree.locate(ord), self.oracle.locate(ord).map(|(ispan, at)| (ispan.clone(), at)), "{label}: locate {ord}");
            assert_eq!(self.tree.point(ord), self.oracle.point(ord), "{label}: point {ord}");
        }
        // Range reads opening at those ordinals: one position, a few, to
        // the end and past it, and none; pulled whole and stopped early.
        for (k, ord) in ordinals.iter().enumerate() {
            let counts = [Nat::zero(), Nat::one(), n(1 + gen.below(9) as u32), &end + n(3)];
            let count = &counts[k % counts.len()];
            let want: Vec<Ispan> = self.oracle.iter_resolve_range(ord, count).collect();
            let got: Vec<Ispan> = self.tree.iter_resolve_range(ord, count).collect();
            assert_eq!(got, want, "{label}: the range ({ord}, {count})");
            let take = gen.below(want.len() as u64 + 1) as usize;
            assert_eq!(self.tree.iter_resolve_range(ord, count).take(take).collect::<Vec<_>>(), want[..take], "{label}: the range ({ord}, {count}) stopped at {take}");
        }
        for ord in ordinals.iter().take(8) {
            let want: Vec<Ispan> = self.oracle.iter_resolve_from(ord).take(40).collect();
            assert_eq!(self.tree.iter_resolve_from(ord).take(40).collect::<Vec<_>>(), want, "{label}: the suffix from {ord}");
        }
        // Membership: addresses the list holds, and ones beside them.
        for &at in sampled.iter().take(12) {
            let ispan = &seats[at].1;
            for probe in [Some(ispan.i_start().clone()), shifted(ispan.i_start(), -1), Some(ispan.addr_at(&ispan.width))].into_iter().flatten() {
                assert_eq!(self.tree.holds(&probe), self.oracle.holds(&probe), "{label}: holds {probe:?}");
            }
        }
        // The whole-list reads, where the list is short enough to take
        // them at every step: the blocks, the image, and the walk backward.
        if seats.len() <= 600 {
            assert!(self.tree.iter_blocks().map(|b| (b.v_start, b.ispan.to_ispan())).eq(self.oracle.iter_blocks().map(|b| (b.v_start, b.ispan.clone()))), "{label}: the blocks");
            assert_eq!(self.tree.image(), self.oracle.image(), "{label}: the image");
            assert!(self.tree.iter().rev().eq(self.oracle.iter().rev()), "{label}: the walk backward");
        }
        self.assert_same_sites(gen, &seats, label);
    }

    /// Holds the check of several sites to the oracle's, site for site:
    /// sites held, not held, straddling ispans, reaching past the end, and
    /// out of order.
    fn assert_same_sites(&self, gen: &mut Gen, seats: &[Seat], label: &str) {
        if seats.is_empty() {
            let asked = [ispan(&ca(1), 1)];
            let sites = [(n(1), &asked[..])];
            let ask = || sites.iter().map(|(at, ispans)| (at, ispans.iter()));
            assert_eq!(self.tree.arranges_each(ask(), &mut |_| {}), self.oracle.arranges_each(ask(), &mut |_| {}), "{label}: a site of the empty list");
            return;
        }
        let mut sites: Vec<(Nat, Vec<Ispan>)> = Vec::new();
        let mut at = gen.below(seats.len() as u64) as usize;
        for _ in 0..6 {
            if at >= seats.len() {
                break;
            }
            let (v_start, first) = &seats[at];
            // The ispans standing from this seat on, as the list holds them,
            // one to three of them; the site opens at the first's start or
            // inside it.
            let take = 1 + gen.below(3) as usize;
            let mut asked: Vec<Ispan> = seats[at..].iter().take(take).map(|(_, ispan)| ispan.clone()).collect();
            let inside = if first.width > Nat::one() && gen.below(3) == 0 { &first.width / n(2) } else { Nat::zero() };
            if !inside.is_zero() {
                asked[0] = wide_ispan(&first.addr_at(&inside), &first.width - &inside);
            }
            match gen.below(6) {
                // Not held: the first ispan asked one address on.
                0 => {
                    if let Some(moved) = shifted(asked[0].i_start(), 1) {
                        asked[0] = wide_ispan(&moved, asked[0].width().clone());
                    }
                }
                // Not held: one position more than the list has there.
                1 => {
                    let last = asked.last().expect("an ispan asked").clone();
                    *asked.last_mut().expect("an ispan asked") = wide_ispan(last.i_start(), last.width() + Nat::one());
                }
                // Held, the first ispan asked in two pieces.
                2 if asked[0].width() > &Nat::one() => {
                    let whole = asked.remove(0);
                    let half = whole.width() / n(2);
                    asked.insert(0, wide_ispan(&whole.addr_at(&half), whole.width() - &half));
                    asked.insert(0, wide_ispan(whole.i_start(), half));
                }
                // No ispan asked.
                3 if gen.below(4) == 0 => asked.clear(),
                _ => {}
            }
            sites.push((v_start + inside, asked));
            at += take + gen.below(4) as usize;
        }
        // Out of order one time in four, and a site past the end, and one
        // at ordinal 0.
        if gen.below(4) == 0 && sites.len() > 1 {
            sites.swap(0, 1);
        }
        sites.push((self.end() + n(1 + gen.below(3) as u32), vec![seats[0].1.clone()]));
        if gen.below(3) == 0 {
            sites.insert(0, (Nat::zero(), vec![seats[0].1.clone()]));
        }
        if gen.below(3) == 0 {
            // After a seek past the end: a site inside the last ispan.
            let (v_start, last) = seats.last().expect("a seat");
            sites.push((v_start.clone(), vec![last.clone()]));
        }
        let ask = || sites.iter().map(|(at, ispans)| (at, ispans.iter()));
        let want = self.oracle.arranges_each(ask(), &mut |_| {});
        assert_eq!(self.tree.arranges_each(ask(), &mut |_| {}), want, "{label}: the sites {:?}", sites.iter().map(|(at, _)| at).collect::<Vec<_>>());
    }
}

/// A source of ispans of one [`Shape`], and of ordinals worth cutting at.
struct Source {
    shape: Shape,
    /// The next ordinal each origin's fresh ispans are taken from.
    next: [u32; 6],
}

impl Source {
    fn new(shape: Shape) -> Source {
        Source { shape, next: [1; 6] }
    }

    /// The origin documents' element addresses: five of one length, one of
    /// another.
    fn origin(&self, which: usize, ordinal: u32) -> Address {
        if which == 5 {
            a(&[1, 0, 1, 0, 64, 1, 0, 1, ordinal])
        } else {
            at_doc(10 + which as u32, ordinal)
        }
    }

    /// A fresh ispan of the shape.
    fn fresh(&mut self, gen: &mut Gen) -> Ispan {
        match self.shape {
            Shape::OneOrigin => {
                // Continuing where the origin's last ispan ended four times
                // in five: I-adjacent to it wherever the two meet.
                self.next[0] += if gen.below(5) == 0 { 1 + gen.below(3) as u32 } else { 0 };
                let width = 1 + gen.below(4) as u32;
                let ispan = ispan(&self.origin(0, self.next[0]), width);
                self.next[0] += width;
                ispan
            }
            Shape::ManyOrigins | Shape::PastAWord => {
                let which = gen.below(6) as usize;
                self.next[which] += if gen.below(3) == 0 { 1 + gen.below(3) as u32 } else { 0 };
                let start = self.origin(which, self.next[which]);
                if self.shape == Shape::PastAWord && gen.below(9) == 0 {
                    // An ispan wider than a machine word; its origin's later
                    // ispans are taken well past where a word could reach.
                    let width = (Nat::one() << 70usize) + n(gen.below(5) as u32);
                    self.next[which] += 1_000;
                    return wide_ispan(&start, width);
                }
                let width = 1 + gen.below(4) as u32;
                self.next[which] += width;
                ispan(&start, width)
            }
            Shape::Repeated => {
                // One of three ispans, over and over.
                let which = gen.below(3) as u32;
                ispan(&self.origin(which as usize, 1 + 10 * which), 1 + which)
            }
        }
    }

    /// One to three ispans to place at the boundary before seat `at` of
    /// `seats`: fresh ones, an ispan continuing the one before the boundary,
    /// or an ispan leading into the one after it.
    fn placed(&mut self, gen: &mut Gen, seats: &[Seat], at: usize) -> Vec<Ispan> {
        let mut ispans = Vec::new();
        for k in 0..1 + gen.below(3) {
            let choice = gen.below(5);
            let before = at.checked_sub(1).and_then(|before| seats.get(before)).map(|(_, ispan)| ispan);
            let after = seats.get(at).map(|(_, ispan)| ispan);
            let chosen = match (choice, before, after) {
                (0, Some(before), _) if k == 0 => wide_ispan(&before.addr_at(before.width()), n(1 + gen.below(2) as u32)),
                (1, _, Some(after)) => match shifted(after.i_start(), -1) {
                    Some(lead) => ispan(&lead, 1),
                    None => self.fresh(gen),
                },
                _ => self.fresh(gen),
            };
            ispans.push(chosen);
        }
        ispans
    }
}

/// An ordinal worth cutting `twin` at: a boundary between ispans, a position
/// inside an ispan, 0, 1, the end, the append boundary, or past it.
fn cut_at(gen: &mut Gen, twin: &Twin, seats: &[Seat]) -> Nat {
    let end = twin.end();
    match gen.below(12) {
        0 => Nat::zero(),
        1 => Nat::one(),
        2 => end,
        3 => end + Nat::one(),
        4 => end + n(2 + gen.below(5) as u32),
        _ if seats.is_empty() => Nat::one(),
        choice => {
            let (v_start, ispan) = &seats[gen.below(seats.len() as u64) as usize];
            if choice < 8 || ispan.width() == &Nat::one() {
                v_start.clone()
            } else {
                // Inside the ispan: any offset but the first, a wide ispan's
                // far ones among them.
                let span = ispan.width() - Nat::one();
                let offset = if span > n(1_000) { &span / n(1 + gen.below(7) as u32) } else { n(gen.below(1_000) as u32) % &span };
                v_start + Nat::one() + offset
            }
        }
    }
}

/// `count` changes to `twin`'s list, ascending and apart, by `pattern`:
/// spread over the whole list, clustered in one neighbourhood, or touching
/// — each change removing up to the next one's site — with two placements
/// at one ordinal among them and the last at the append boundary where
/// `to_the_end` asks.
fn changes_for(gen: &mut Gen, source: &mut Source, twin: &Twin, seats: &[Seat], count: usize, pattern: u64, to_the_end: bool) -> Vec<Splice> {
    if seats.is_empty() {
        return vec![Splice { at: Nat::one(), width: Nat::zero(), ispans: vec![source.fresh(gen)] }];
    }
    // The seats the changes fall at, ascending.
    let mut at: Vec<usize> = match pattern {
        0 => (0..count).map(|k| (k * seats.len() / count).min(seats.len() - 1)).collect(),
        1 => {
            let from = gen.below(seats.len() as u64) as usize;
            (0..count).map(|k| (from + k / 2).min(seats.len() - 1)).collect()
        }
        _ => (0..count).map(|_| gen.below(seats.len() as u64) as usize).collect(),
    };
    at.sort_unstable();
    let mut changes: Vec<Splice> = Vec::with_capacity(count);
    let mut reach = Nat::one();
    for (k, &seat) in at.iter().enumerate() {
        let (v_start, ispan) = &seats[seat];
        // At the ispan's start, or inside it; never before the change before
        // it ended.
        let inside = if ispan.width() > &Nat::one() && gen.below(3) == 0 { ispan.width() / n(2) } else { Nat::zero() };
        let site = std::cmp::max(v_start + inside, reach.clone());
        // Up to the next change's seat: nothing, a few positions, or all
        // of it where the changes touch.
        let room = match at.get(k + 1) {
            Some(&next) => {
                let next_start = &seats[next].0;
                if *next_start > site {
                    next_start - &site
                } else {
                    Nat::zero()
                }
            }
            None => twin.end() + Nat::one() - &site,
        };
        let width = match (pattern, gen.below(4)) {
            (2, _) => room.clone(),
            (_, 0) => Nat::zero(),
            (_, 1) => room.clone(),
            _ => std::cmp::min(room.clone(), n(1 + gen.below(5) as u32)),
        };
        let ispans = if width.is_zero() || gen.below(3) != 0 { source.placed(gen, seats, seat) } else { Vec::new() };
        reach = &site + &width;
        changes.push(Splice { at: site, width, ispans });
    }
    if to_the_end {
        changes.push(Splice { at: twin.end() + Nat::one(), width: Nat::zero(), ispans: vec![source.fresh(gen)] });
    }
    changes
}

/// One operation of the generated stream, made to both lists of `twin`.
fn one_operation(gen: &mut Gen, source: &mut Source, twin: &mut Twin) -> String {
    let seats = twin.seats();
    match gen.below(16) {
        0..=3 => {
            let ord = cut_at(gen, twin, &seats);
            let seat = seats.iter().position(|(v_start, _)| *v_start >= ord).unwrap_or(seats.len());
            let ispans = source.placed(gen, &seats, seat);
            twin.splice_in(&ord, ispans);
            format!("splice_in at {ord}")
        }
        4..=5 => {
            let ispan = match seats.last() {
                Some((_, last)) if gen.below(2) == 0 => wide_ispan(&last.addr_at(last.width()), n(1 + gen.below(2) as u32)),
                _ => source.fresh(gen),
            };
            twin.append(ispan);
            "append".to_string()
        }
        6..=8 => {
            let from = cut_at(gen, twin, &seats);
            // Nothing, a few positions, a few ispans' worth, or past the end.
            let width = match gen.below(5) {
                0 => Nat::zero(),
                1 => twin.end() + n(9),
                2 => n(1 + gen.below(40) as u32),
                _ => n(1 + gen.below(4) as u32),
            };
            twin.remove_range(&from, &width);
            format!("remove_range from {from}, {width} wide")
        }
        9..=10 => {
            // Three or four cuts ascending, as the op stages them — or,
            // one time in four, any vector: short, long, out of order.
            let honest = gen.below(4) != 0;
            let count = if honest { 3 + gen.below(2) as usize } else { gen.below(7) as usize };
            let mut cuts: Vec<Nat> = (0..count).map(|_| cut_at(gen, twin, &seats)).collect();
            if honest {
                cuts.sort();
            }
            twin.reorder(&cuts);
            format!("reorder at {cuts:?}")
        }
        11..=14 => {
            let count = [1usize, 1, 2, 3, 16][gen.below(5) as usize];
            let (pattern, to_the_end) = (gen.below(3), gen.below(4) == 0);
            let mut changes = changes_for(gen, source, twin, &seats, count, pattern, to_the_end);
            // One time in six, outside the fold's input class: the changes
            // out of order, a site at 0, a removal past the end.
            if gen.below(6) == 0 {
                changes.reverse();
                changes.push(Splice { at: Nat::zero(), width: twin.end() + n(5), ispans: vec![source.fresh(gen)] });
            }
            twin.spliced(&changes);
            format!("spliced, {} changes", changes.len())
        }
        _ => {
            // Two placements at one ordinal, the earlier's ispans first.
            let ord = cut_at(gen, twin, &seats);
            let changes = vec![
                Splice { at: ord.clone(), width: Nat::zero(), ispans: vec![source.fresh(gen)] },
                Splice { at: ord.clone(), width: Nat::zero(), ispans: vec![source.fresh(gen), source.fresh(gen)] },
            ];
            twin.spliced(&changes);
            format!("two placements at {ord}")
        }
    }
}

/// Holds the tree to the list it replaced over one shape of list: five
/// generated streams of every mutator, inside its precondition and outside
/// it, each made to both lists; after each operation the ispan sequences,
/// every read and the check of several sites answer alike and the tree
/// holds its invariants. Lists are kept and edited apart, so a list an
/// operation was made from is held equal again after it.
fn every_operation_leaves_what_the_vector_backed_list_holds(shape: Shape) {
    for (seed, start, operations) in [(1u64, 0usize, 220usize), (2, 6, 220), (3, 40, 160), (4, 300, 90), (5, 2_000, 24)] {
        let mut gen = Gen(0x9e37_79b9_7f4a_7c15 ^ (seed << 32) ^ ((shape as u64 + 1) << 8));
        let mut source = Source::new(shape);
        let mut twin = Twin::empty();
        // The start: ispans placed at once, a bulk build.
        let ispans: Vec<Ispan> = (0..start).map(|_| source.fresh(&mut gen)).collect();
        twin.splice_in(&Nat::one(), ispans);
        let label = format!("{shape:?}, from {start} ispans");
        twin.assert_same(&mut gen, &label);
        // Lists kept as they stood, each edited on from time to time.
        let mut kept: Vec<Twin> = vec![twin.clone()];
        for step in 0..operations {
            if gen.below(9) == 0 {
                let which = gen.below(kept.len() as u64) as usize;
                twin = kept[which].clone();
            }
            let made = one_operation(&mut gen, &mut source, &mut twin);
            twin.assert_same(&mut gen, &format!("{label}, operation {step}: {made}"));
            if gen.below(7) == 0 && kept.len() < 12 {
                kept.push(twin.clone());
            }
        }
        // Every list kept stands as it stood: nothing a later operation
        // did reached it.
        for (at, twin) in kept.iter().enumerate() {
            twin.assert_same(&mut gen, &format!("{label}, the list kept {at}th"));
        }
    }
}

#[test]
fn ispans_of_one_origin_are_left_as_the_vector_backed_list_leaves_them() {
    every_operation_leaves_what_the_vector_backed_list_holds(Shape::OneOrigin);
}

#[test]
fn ispans_of_many_origins_are_left_as_the_vector_backed_list_leaves_them() {
    every_operation_leaves_what_the_vector_backed_list_holds(Shape::ManyOrigins);
}

#[test]
fn repeated_identities_are_left_as_the_vector_backed_list_leaves_them() {
    every_operation_leaves_what_the_vector_backed_list_holds(Shape::Repeated);
}

#[test]
fn ispans_wider_than_a_machine_word_are_left_as_the_vector_backed_list_leaves_them() {
    every_operation_leaves_what_the_vector_backed_list_holds(Shape::PastAWord);
}

#[test]
fn a_splice_of_many_changes_equals_the_vector_backed_ones_at_every_pattern() {
    // The splice of one record's changes, at the counts a frame carries:
    // 1, 16, 256 and 4,096 changes into lists of 4,096 ispans of each shape,
    // built at once and grown an ispan at a time, and into one of 65,536 —
    // spread over the list, clustered in one neighbourhood and touching,
    // the spread ones with a placement at the append boundary.
    let mut cases = 0usize;
    for (shape, ispans, grown) in [
        (Shape::ManyOrigins, 4_096usize, false),
        (Shape::ManyOrigins, 4_096, true),
        (Shape::OneOrigin, 4_096, false),
        (Shape::OneOrigin, 4_096, true),
        (Shape::PastAWord, 4_096, false),
        (Shape::Repeated, 4_096, true),
        (Shape::ManyOrigins, 65_536, false),
    ] {
        let mut gen = Gen(0x2545_f491_4f6c_dd1d ^ (ispans as u64) ^ ((shape as u64 + 1) << 40) ^ u64::from(grown));
        let mut source = Source::new(shape);
        let placed: Vec<Ispan> = (0..ispans).map(|_| source.fresh(&mut gen)).collect();
        let twin = Twin::of(if grown { placed.into_iter().fold(IspanList::default(), |list, ispan| list.append(ispan)) } else { IspanList::from_ispans(placed) });
        let seats = twin.seats();
        // Every count at every pattern over the first list; over the
        // others each count once, the patterns in turn.
        let patterns: &[(usize, u64)] = if shape == Shape::ManyOrigins && ispans == 4_096 && !grown {
            &[(1, 0), (1, 1), (1, 2), (16, 0), (16, 1), (16, 2), (256, 0), (256, 1), (256, 2), (4_096, 0), (4_096, 1), (4_096, 2)]
        } else {
            &[(1, 2), (16, 1), (256, 0), (256, 2), (4_096, 1)]
        };
        for &(count, pattern) in patterns {
            let changes = changes_for(&mut gen, &mut source, &twin, &seats, count, pattern, pattern == 0);
            let mut made = twin.clone();
            made.spliced(&changes);
            made.assert_same(&mut gen, &format!("{shape:?}, {ispans} ispans (grown: {grown}), {count} changes, pattern {pattern}"));
            cases += 1;
        }
    }
    assert_eq!(cases, 12 + 6 * 5);
}

// ---- Equality is the ispan sequence's ----

#[test]
fn lists_of_one_ispan_sequence_are_equal_whatever_their_shape() {
    // One ispan sequence reached three ways — built at once, grown an ispan at
    // a time, and left by a history of splices and removals — is three
    // trees of three shapes. They are equal, print alike and write the same
    // ispan-sequence form; and a list of the same total width holding other
    // ispans is equal to none of them.
    let ispans: Vec<Ispan> = (0..3_000u32).map(|k| ispan(&at_doc(10 + k % 4, 1 + 3 * k), 2)).collect();
    let bulk = IspanList::from_ispans(ispans.clone());
    let grown = ispans.iter().fold(IspanList::default(), |list, ispan| list.append(ispan.clone()));
    // Every third ispan placed first, the rest spliced in where they
    // belong, then a stretch removed and put back.
    let mut edited = IspanList::from_ispans(ispans.iter().step_by(3).cloned());
    for (at, ispan) in ispans.iter().enumerate().filter(|(at, _)| at % 3 != 0) {
        edited = edited.splice_in(&n(2 * at as u32 + 1), [ispan.clone()]);
    }
    edited = edited.remove_range(&n(1_001), &n(600)).splice_in(&n(1_001), ispans[500..800].iter().cloned());
    for list in [&bulk, &grown, &edited] {
        list.check().expect("each tree holds");
        assert!(list.iter().eq(ispans.iter()), "each holds the one ispan sequence");
    }
    assert_ne!(bulk.fill(), grown.fill(), "the premise: the bulk build and the grown list are two shapes");
    assert_ne!(bulk.fill(), edited.fill(), "the premise: the edited list is a third");
    assert_eq!(bulk, grown);
    assert_eq!(bulk, edited);
    assert_eq!(grown, edited);
    assert_eq!(format!("{bulk:?}"), format!("{grown:?}"));
    assert_eq!(format!("{bulk:?}"), format!("{edited:?}"));
    assert_eq!(format!("{bulk:#?}"), format!("{edited:#?}"));
    let written = bincode::serialize(&bulk).expect("the list encodes");
    assert_eq!(bincode::serialize(&grown).expect("the list encodes"), written);
    assert_eq!(bincode::serialize(&edited).expect("the list encodes"), written);
    // The print is the ispan sequence's, as a list of ispans prints.
    assert_eq!(format!("{:?}", IspanList::from_ispans(ispans[..2].to_vec())), format!("IspanList({:?})", &ispans[..2]));
    // Another sequence of the same width, the same count and the same
    // first and last ispans.
    let mut other = ispans.clone();
    other.swap(1_000, 1_001);
    let other = IspanList::from_ispans(other);
    assert_eq!((other.total_width(), other.ispan_count()), (bulk.total_width(), bulk.ispan_count()));
    assert_ne!(other, bulk);
    assert_ne!(other, grown);
    assert_ne!(IspanList::default(), bulk);
    assert_eq!(IspanList::default(), bulk.remove_range(&n(1), &bulk.total_width()));
}

// ---- A write and a locate do not follow the list's length ----

/// The count a counted call charges its steps to.
type Charge<'a> = &'a mut dyn FnMut(u64);

/// A list of `ispans` ispans of width 2, none I-adjacent to the next: built at
/// once, or grown an ispan at a time.
fn fragmented(ispans: u32, grown: bool) -> IspanList {
    let each = |k: u32| ispan(&at_doc(10 + k % 4, 1 + 3 * k), 2);
    if grown {
        (0..ispans).fold(IspanList::default(), |list, k| list.append(each(k)))
    } else {
        IspanList::from_ispans((0..ispans).map(each))
    }
}

/// `count` changes spread over a list of `ispans` ispans of width 2: each
/// replaces one ispan's second position with an ispan of another document.
fn spread_changes(ispans: u32, count: u32) -> Vec<Splice> {
    (0..u64::from(count))
        .map(|j| {
            let at_ispan = ((2 * j + 1) * u64::from(ispans) / (2 * u64::from(count))) as u32;
            change(2 * at_ispan + 2, 1, vec![ispan(&at_doc(30, 1 + 2 * j as u32), 1)])
        })
        .collect()
}

#[test]
fn a_write_and_a_locate_cost_the_cut_paths_whatever_the_list_holds() {
    // Every write and every read that finds an ordinal, counted on lists
    // of 4,096, 65,536 and 262,144 ispans, built at once and grown an ispan at
    // a time: each stays within the bound its card states, the same bound
    // at every size but for the tree's height. Beside each stands what the
    // vector-backed list's own count is for the same call at 65,536 —
    // every ispan of the list, whatever the call asks.
    let mut splice_counts: Vec<(u32, bool, u32, u64)> = Vec::new();
    // Every count taken, for the line printed at the end: the call, its
    // steps and the bound it was held to.
    let taken: RefCell<Vec<String>> = RefCell::new(Vec::new());
    for (ispans, grown) in [(4_096u32, false), (4_096, true), (65_536, false), (65_536, true), (262_144, false), (262_144, true)] {
        let l = fragmented(ispans, grown);
        let height = l.height();
        let (cut, descent) = (cut_bound(height), descent_bound(height));
        let label = format!("{ispans} ispans (grown: {grown}), height {height}");
        taken.borrow_mut().push(format!("\n  {label}:"));
        let note = |call: &str, count: u64, bound: u64| taken.borrow_mut().push(format!(" {call} {count}/{bound}"));
        let end = l.total_width();
        let counted = |f: &mut dyn FnMut(Charge<'_>)| {
            let mut count = 0u64;
            f(&mut |steps| count += steps);
            count
        };
        // The splice of one change, and of 256 spread.
        for changes in [1u32, 256] {
            let set = spread_changes(ispans, changes);
            let count = counted(&mut |steps| drop(l.spliced(&set, &mut |by| steps(by))));
            let bound = (u64::from(changes) + 1) * cut + u64::from(changes);
            assert!(count <= bound, "{label}: spliced of {changes}: {count} steps past {bound}");
            note(&format!("spliced({changes})"), count, bound);
            splice_counts.push((ispans, grown, changes, count));
        }
        // The four mutators of one site.
        let middle = n(ispans + 1);
        let count = counted(&mut |steps| drop(l.splice_in_counted(&middle, [ispan(&at_doc(31, 1), 1)], &mut |by| steps(by))));
        assert!(count <= 2 * cut + 1, "{label}: splice_in: {count} steps");
        note("splice_in", count, 2 * cut + 1);
        let count = counted(&mut |steps| drop(l.remove_range_counted(&middle, &n(5), &mut |by| steps(by))));
        assert!(count <= 2 * cut, "{label}: remove_range: {count} steps");
        note("remove_range", count, 2 * cut);
        let count = counted(&mut |steps| drop(l.remove_range_counted(&n(2), &(&end - n(3)), &mut |by| steps(by))));
        assert!(count <= 2 * cut, "{label}: remove_range of nearly all: {count} steps");
        note("remove_range(nearly all)", count, 2 * cut);
        let count = counted(&mut |steps| drop(l.append_counted(ispan(&at_doc(31, 1), 1), &mut |by| steps(by))));
        assert!(count <= 2 * cut, "{label}: append: {count} steps");
        note("append", count, 2 * cut);
        let cuts = [n(ispans / 2), n(ispans), n(ispans + ispans / 2), n(2 * ispans - 5)];
        let count = counted(&mut |steps| drop(l.reorder_counted(&cuts[..3], &mut |by| steps(by))));
        assert!(count <= 4 * cut, "{label}: reorder at three cuts: {count} steps");
        note("reorder(3)", count, 4 * cut);
        let count = counted(&mut |steps| drop(l.reorder_counted(&cuts, &mut |by| steps(by))));
        assert!(count <= 5 * cut, "{label}: reorder at four cuts: {count} steps");
        note("reorder(4)", count, 5 * cut);
        // A point at the first, a middle and the last ordinal.
        for ord in [Nat::one(), middle.clone(), end.clone()] {
            let count = counted(&mut |steps| drop(l.locate_counted(&ord, &mut |by| steps(by))));
            assert!(count <= descent, "{label}: locate {ord}: {count} steps");
            note(&format!("locate({ord})"), count, descent);
            assert!(l.point(&ord).is_some());
        }
        // The width, the count and a walk's length: the root's sums.
        let ((width, count, len), entered_nodes) = entered(|| (l.total_width(), l.ispan_count(), l.iter().len()));
        assert_eq!((width, count, len, entered_nodes), (n(2 * ispans), ispans as usize, ispans as usize, 0), "{label}: read off the root");
        // A range read of one position at the end, and one past it.
        let steps = Cell::new(0u64);
        let last: Vec<Ispan> = l.iter_resolve_range_counted(&end, &Nat::one(), |by| steps.set(steps.get() + by)).collect();
        assert_eq!(last.len(), 1);
        assert!(steps.get() <= descent + 1, "{label}: the last position resolved: {} steps", steps.get());
        note("resolve(the last position)", steps.get(), descent + 1);
        steps.set(0);
        assert_eq!(l.iter_resolve_range_counted(&(&end + Nat::one()), &n(9), |by| steps.set(steps.get() + by)).count(), 0);
        assert_eq!(steps.get(), 0, "{label}: a range past the end reads nothing");
        // The check of one site at the end, and of 64 sites spread.
        let asked = |k: u32| (n(2 * k + 1), vec![ispan(&at_doc(10 + k % 4, 1 + 3 * k), 2)]);
        for sites in [vec![asked(ispans - 1)], (0..64).map(|j| asked(j * (ispans / 64))).collect::<Vec<_>>()] {
            let mut count = 0u64;
            let held = l.arranges_each(sites.iter().map(|(at, ispans)| (at, ispans.iter())), &mut |by| count += by);
            assert!(held.iter().all(|held| *held), "{label}: every site held");
            let bound = sites.len() as u64 * (2 * (height as u64 + 1) + 20) + 3 * sites.len() as u64;
            assert!(count <= bound, "{label}: {} sites checked: {count} steps past {bound}", sites.len());
            note(&format!("arranges_each({})", sites.len()), count, bound);
        }
        // The vector-backed list's count for the same calls: every ispan.
        if ispans == 65_536 && !grown {
            let old = vector_backed(&l);
            let set = spread_changes(ispans, 1);
            let mut old_count = 0u64;
            let old_made = old.spliced(&set, &mut |by| old_count += by);
            assert_eq!(old_count, u64::from(ispans) + 1 + 1, "the vector-backed splice: #ispans + #changes + #ispans placed");
            let mut new_count = 0u64;
            let new_made = l.spliced(&set, &mut |by| new_count += by);
            assert!(new_made.iter().eq(old_made.iter()));
            assert!(new_count <= 2 * cut + 1 && new_count * 100 < old_count, "the tree's: {new_count} steps against {old_count}");
            let (at, ispans_asked) = asked(ispans - 1);
            let mut old_count = 0u64;
            assert_eq!(old.arranges_each([(&at, ispans_asked.iter())], &mut |by| old_count += by), vec![true]);
            assert_eq!(old_count, u64::from(ispans) + 1 + 1, "the vector-backed check: #ispans + #sites + #ispans asked");
        }
    }
    // The splice's count does not follow the list: sixty-four times the
    // ispans cost a level or two of the tree more, a change.
    let count_at = |ispans: u32, changes: u32| splice_counts.iter().find(|(r, grown, c, _)| (*r, *grown, *c) == (ispans, false, changes)).expect("counted").3;
    for changes in [1u32, 256] {
        let (small, large) = (count_at(4_096, changes), count_at(262_144, changes));
        assert!(large <= small + 12 * u64::from(changes), "{changes} changes: {small} steps into 4,096 ispans, {large} into 262,144");
    }
    // Each call's steps over its bound, at each size.
    eprintln!("steps a call, over the bound it is held to:{}", taken.borrow().concat());
}

// ---- A version shares what it did not change ----

#[test]
fn a_changed_list_shares_every_node_its_change_did_not_reach() {
    // After one change into 65,536 and 262,144 ispans, the nodes of the new
    // list the old one does not hold are the cut path: a leaf or two, and
    // an inner node a level. After 256 changes spread, 256 such paths less
    // what they share near the root. A clone holds the root itself.
    let mut made_a_version = Vec::new();
    for (ispans, grown) in [(65_536u32, false), (65_536, true), (262_144, false), (262_144, true)] {
        let l = fragmented(ispans, grown);
        let height = l.height();
        let label = format!("{ispans} ispans (grown: {grown}), height {height}");
        assert!(l.clone().shares_root_with(&l), "{label}: a clone is one more handle on the root");
        // An ispan replaced by an ispan: its leaf, and the node above it at each
        // level, and no other.
        let replaced = l.spliced(&[change(ispans + 1, 2, vec![ispan(&at_doc(30, 1), 2)])], &mut |_| {});
        replaced.check().expect("the changed tree holds");
        assert_eq!(replaced.made_anew(&[&l]), (1, height), "{label}: one ispan replaced makes its path anew");
        // A position replaced inside an ispan, which leaves the list an ispan
        // more: where the leaf was full it becomes two, and so may each
        // node above it — two nodes a level, and a new root over them.
        let one = l.spliced(&spread_changes(ispans, 1), &mut |_| {});
        one.check().expect("the changed tree holds");
        let (leaves, inner) = one.made_anew(&[&l]);
        assert!((1..=2).contains(&leaves) && (height..=2 * height + 1).contains(&inner), "{label}: one change made {leaves} leaves and {inner} inner nodes anew");
        let many = l.spliced(&spread_changes(ispans, 256), &mut |_| {});
        many.check().expect("the changed tree holds");
        let (leaves, inner) = many.made_anew(&[&l]);
        assert!(leaves <= 2 * 256 && inner <= 256 * (height - 1) + 20, "{label}: 256 changes made {leaves} leaves and {inner} inner nodes anew");
        made_a_version.push((ispans, grown, height, one.made_anew(&[&l]), (leaves, inner)));
        // Each of the other mutators: the cut paths, and nothing else.
        let middle = n(ispans + 1);
        let made = [
            ("splice_in", l.splice_in(&middle, [ispan(&at_doc(31, 1), 1)])),
            ("remove_range", l.remove_range(&middle, &n(5))),
            ("append", l.append(ispan(&at_doc(31, 1), 1))),
            ("reorder", l.reorder(&[n(ispans / 2), n(ispans), n(ispans + ispans / 2)])),
        ];
        for (name, list) in &made {
            list.check().unwrap_or_else(|fault| panic!("{label}: {name}: {fault}"));
            let (leaves, inner) = list.made_anew(&[&l]);
            assert!(leaves <= 8 && inner <= 4 * (height + 1), "{label}: {name} made {leaves} leaves and {inner} inner nodes anew");
        }
        // Ten changes in a row, each list kept: ten cut paths, not ten
        // lists.
        let mut kept: Vec<IspanList> = vec![l.clone()];
        for j in 0..10u32 {
            let last = kept.last().expect("a list");
            let at = 2 * (j * (ispans / 10) + 7) + 2;
            kept.push(last.spliced(&[change(at, 1, vec![ispan(&at_doc(32, 1 + 2 * j), 1)])], &mut |_| {}));
        }
        let all: Vec<&IspanList> = kept.iter().collect();
        let before = IspanList::nodes_among(&[&l]);
        let after = IspanList::nodes_among(&all);
        assert!(after - before <= 10 * (2 * height + 3), "{label}: ten versions hold {} nodes beside the first list's {before}", after - before);
    }
    // What a version makes anew, at each size: (ispans, grown, height, the
    // leaves and inner nodes of one change, and of 256).
    eprintln!("nodes made anew a version: {made_a_version:?}");
}

// ---- The walk from both ends ----

#[test]
fn the_ispans_are_walked_from_either_end_with_their_count_exact() {
    // Over the empty list, one leaf, and trees of several levels, built at
    // once and grown: the walk forward and backward, from both ends until
    // they meet, with its length exact at every step and fused past the
    // end — each equal to the vector-backed list's own walk.
    for (ispans, grown) in [(0u32, false), (1, false), (7, false), (16, false), (17, true), (200, false), (200, true), (5_000, false), (5_000, true)] {
        let l = fragmented(ispans, grown);
        let old = vector_backed(&l);
        let label = format!("{ispans} ispans (grown: {grown})");
        assert!(l.iter().eq(old.iter()), "{label}: forward");
        assert!(l.iter().rev().eq(old.iter().rev()), "{label}: backward");
        assert_eq!(l.iter().next_back().map(|ispan| ispan.to_ispan()), old.iter().next_back().cloned(), "{label}: the last ispan first");
        // Both ends, in a generated order, until they meet.
        let mut gen = Gen(0x0123_4567_89ab_cdef ^ u64::from(ispans));
        let (mut mine, mut theirs) = (l.iter(), old.iter());
        let mut left = ispans as usize;
        loop {
            assert_eq!(mine.len(), left, "{label}: the length, {left} ispans from the end");
            assert_eq!(mine.size_hint(), (left, Some(left)));
            let (got, want) = if gen.below(2) == 0 { (mine.next(), theirs.next()) } else { (mine.next_back(), theirs.next_back()) };
            let (got, want) = (got.map(|ispan| ispan.to_ispan()), want.cloned());
            assert_eq!(got, want, "{label}: {left} ispans from the end");
            if got.is_none() {
                break;
            }
            left -= 1;
        }
        assert_eq!(left, 0, "{label}: every ispan yielded once");
        for _ in 0..3 {
            assert!(mine.next().is_none() && mine.next_back().is_none(), "{label}: fused at both ends");
            assert_eq!(mine.len(), 0);
        }
    }
    // The length is the root's count: asking it enters no node, at any
    // point of the walk.
    let l = fragmented(65_536, false);
    let mut ispans = l.iter();
    let ((), walked) = entered(|| {
        assert_eq!(ispans.len(), 65_536);
    });
    assert_eq!(walked, 0, "the length of an unpulled walk");
    ispans.next();
    ispans.next_back();
    let ((), walked) = entered(|| {
        assert_eq!(ispans.len(), 65_534);
    });
    assert_eq!(walked, 0, "the length of a walk pulled at both ends");
    assert_eq!(format!("{ispans:?}"), "Ispans { .. }");
}

/// A content position of document `doc` whose ordinal is any number: the
/// door for ordinals no `u32` literal reaches.
fn at_ordinal(doc: u32, ordinal: Nat) -> Address {
    let comps = [1u32, 0, 1, 0, doc, 0, 1].map(n).into_iter().chain([ordinal]);
    validate(Tumbler::new(comps).expect("nonempty")).expect("a content address")
}

/// 2^64 less `below`.
fn below_a_word(below: u64) -> Nat {
    (Nat::one() << 64usize) - Nat::from(below)
}

#[test]
fn an_ispan_is_held_as_a_place_exactly_where_its_reach_is_within_a_machine_word() {
    // The fit rule at its edge, through the list: an ispan whose reach is
    // 2^64 - 1 is a place; one whose reach is exactly 2^64, or past it, is
    // held whole, and so is one whose width or whose ordinal alone passes a
    // word. Whole or a place, the list answers the ispan it was handed —
    // its start, its width, the address at its last position — and its
    // tree holds its invariants.
    let narrow = |ordinal: Nat, width: Nat| wide_ispan(&at_ordinal(40, ordinal), width);
    for (what, ispan, whole) in [
        ("a reach of 2^64 - 1", narrow(below_a_word(6), n(5)), false),
        ("a reach of exactly 2^64", narrow(below_a_word(5), n(5)), true),
        ("a reach of 2^64 + 1", narrow(below_a_word(4), n(5)), true),
        ("the widest ispan that fits", narrow(n(1), below_a_word(2)), false),
        ("a width of 2^64 - 1 from ordinal 1", narrow(n(1), below_a_word(1)), true),
        ("a width of 2^70", narrow(n(1), Nat::one() << 70usize), true),
        ("an ordinal of 2^64", narrow(below_a_word(0), n(1)), true),
        ("an ordinal of 2^64 + 5", narrow(below_a_word(0) + n(5), n(3)), true),
    ] {
        let l = list(vec![ispan.clone()]);
        l.check().unwrap_or_else(|fault| panic!("{what}: {fault}"));
        assert_eq!(l.held_whole(), usize::from(whole), "{what}: held whole");
        assert_eq!(l.ispans(), vec![ispan.clone()], "{what}: the ispan as handed");
        assert_eq!(l.total_width(), ispan.width, "{what}");
        assert_eq!(l.point(&n(1)), Some(ispan.i_start.clone()), "{what}: its first position");
        assert_eq!(l.point(&ispan.width), Some(ispan.addr_at(&(&ispan.width - n(1)))), "{what}: its last position");
        assert_eq!(l.point(&(&ispan.width + n(1))), None, "{what}: nothing past it");
        assert!(l.holds(&ispan.i_start) && !l.holds(&at_ordinal(41, n(1))), "{what}: membership");
        // Beside fifteen ispans that fit, in one leaf: the leaf is whole
        // where the ispan is, and of places where it is not.
        let mut beside: Vec<Ispan> = (0..15u32).map(|k| super::tests::ispan(&ca(1 + 3 * k), 2)).collect();
        beside.insert(7, ispan.clone());
        let l = list(beside.clone());
        l.check().unwrap_or_else(|fault| panic!("{what}, in a leaf of sixteen: {fault}"));
        assert_eq!((l.ispans(), l.held_whole()), (beside, if whole { 16 } else { 0 }), "{what}: a leaf holding it");
    }
}

#[test]
fn two_ispans_that_join_past_a_machine_word_are_one_whole_ispan() {
    // A place and the ispan that continues it past the last word: the two
    // are I-adjacent, and the list holds one ispan for them — whole, the
    // join's reach fitting no place — never two ispans that touch. Inside one
    // leaf, across a leaf's edge, and whichever of the two was placed
    // first; and the same where both are wider than a word already.
    let low = wide_ispan(&at_ordinal(40, below_a_word(10)), n(5));
    let high = wide_ispan(&at_ordinal(40, below_a_word(5)), n(5));
    let joined = wide_ispan(&at_ordinal(40, below_a_word(10)), n(10));
    assert!(i_adjacent(&low, &high.i_start), "the premise: the second opens where the first reaches");
    assert_eq!((list(vec![low.clone()]).held_whole(), list(vec![high.clone()]).held_whole()), (0, 1), "the premise: a place, and an ispan held whole");
    for (what, l) in [
        ("appended", list(vec![low.clone()]).append(high.clone())),
        ("built together", list(vec![low.clone(), high.clone()])),
        ("placed before", list(vec![high.clone()]).splice_in(&n(1), vec![low.clone()])),
    ] {
        l.check().unwrap_or_else(|fault| panic!("{what}: {fault}"));
        assert_eq!((l.ispans(), l.held_whole()), (vec![joined.clone()], 1), "{what}: one ispan, held whole");
    }
    // Across a leaf's edge: lists whose last ispan is the place, standing in
    // a leaf already made, and the wide ispan appended after it.
    for count in [16u32, 32, 300, 4_096] {
        let mut ispans: Vec<Ispan> = (0..count - 1).map(|k| ispan(&ca(1 + 3 * k), 2)).collect();
        ispans.push(low.clone());
        let l = list(ispans.clone()).append(high.clone());
        l.check().unwrap_or_else(|fault| panic!("{count} ispans: {fault}"));
        ispans[count as usize - 1] = joined.clone();
        assert_eq!(l.ispan_count(), count as usize, "{count} ispans: the appended ispan joined the last and added none");
        assert_eq!(l.ispans(), ispans, "{count} ispans: the last ispan widened past a word");
        assert!(l.held_whole() >= 1, "{count} ispans: its leaf holds it whole");
    }
    // Two ispans each past a word already join as any two do.
    let (wide, wider) = (wide_ispan(&ca(1), Nat::one() << 70usize), wide_ispan(&at_ordinal(1, (Nat::one() << 70usize) + n(1)), Nat::one() << 71usize));
    let l = list(vec![wide.clone()]).append(wider);
    assert_eq!(l.ispans(), vec![wide_ispan(&ca(1), (Nat::one() << 70usize) + (Nat::one() << 71usize))]);
    // An ispan that fits, continued by an ispan that fits, is a place: its reach
    // is the second ispan's own.
    let l = list(vec![wide_ispan(&at_ordinal(40, below_a_word(30)), n(9))]).append(wide_ispan(&at_ordinal(40, below_a_word(21)), n(20)));
    assert_eq!((l.ispan_count(), l.held_whole()), (1, 0), "two places whose join's reach is 2^64 - 1");
}

#[test]
fn a_wide_ispan_cut_back_to_parts_that_fit_is_held_as_places_again() {
    // A leaf holding an ispan wider than a word holds every ispan whole. Cut so
    // that what is left of the wide ispan fits — by a removal, a reorder, a
    // splice over it — the leaf is made again of places, each part of the
    // wide ispan among them, and the list is the one the same ispans build
    // when placed as they are.
    let wide = wide_ispan(&at_ordinal(40, n(1)), Nat::one() << 70usize);
    let mut ispans: Vec<Ispan> = (0..15u32).map(|k| ispan(&ca(1 + 3 * k), 2)).collect();
    ispans.insert(7, wide.clone());
    let held = list(ispans.clone());
    assert_eq!(held.held_whole(), 16, "the premise: one wide ispan, and its leaf whole");
    // The wide ispan stands at ordinals 15 to 14 + 2^70. All of it but its
    // first hundred positions removed.
    let cut = held.remove_range(&n(115), &((Nat::one() << 70usize) - n(100)));
    cut.check().expect("the cut list holds");
    ispans[7] = wide_ispan(&at_ordinal(40, n(1)), n(100));
    assert_eq!((cut.ispans(), cut.held_whole()), (ispans.clone(), 0), "what is left of it fits, and the leaf is places");
    assert_eq!(cut, list(ispans.clone()), "the list the same ispans build");
    assert_eq!(cut.fill(), list(ispans.clone()).fill());
    // Its middle removed: two parts, the first a place and the second,
    // opening past where a word reaches, whole still.
    let middle = held.remove_range(&n(115), &(Nat::one() << 64usize));
    middle.check().expect("the cut list holds");
    assert_eq!(middle.ispan_count(), 17);
    assert!(middle.held_whole() >= 1 && middle.held_whole() < 17, "one part fits and one does not: {}", middle.held_whole());
    // Replaced whole by a splice: no ispan of the leaf is wide, and it is
    // places.
    let replaced = held.spliced(&[change(15, 0, vec![])], &mut |_| {}).remove_range(&n(15), &(Nat::one() << 70usize));
    replaced.check().expect("the list holds");
    assert_eq!(replaced.held_whole(), 0, "the wide ispan gone, the leaf is places");
    // A reorder that cuts inside the wide ispan leaves both parts wide, and
    // one that only moves it leaves it whole and its old neighbours places
    // where they no longer share its leaf.
    let moved = held.reorder(&[n(1), n(3), n(5)]);
    moved.check().expect("the reordered list holds");
    assert_eq!(moved.ispans().iter().filter(|ispan| ispan.width > Nat::from(u64::MAX)).count(), 1);
}

#[test]
fn a_list_answers_alike_whether_its_leaves_hold_places_or_whole_ispans() {
    // One ispan sequence held two ways: as the builder holds it, leaves of
    // places, and with every leaf forced to whole ispans. Every read answers
    // alike of the two, and every mutator leaves equal lists — the one made
    // from the forced list in the builder's own form wherever the change
    // reached, its opened leaves places again.
    for (label, base) in [("bulk", fragmented(700, false)), ("grown", fragmented(700, true)), ("one leaf", fragmented(9, false))] {
        let forced = base.forced_whole();
        assert_eq!((base.held_whole(), forced.held_whole()), (0, base.ispan_count()), "{label}: the premise");
        assert_eq!(forced, base, "{label}: one ispan sequence");
        assert_eq!(forced.fill(), base.fill(), "{label}: one shape");
        let end = base.total_width();
        let ordinals: Vec<Nat> = [0u32, 1, 2, 3, 100, 1_399, 1_400, 1_401].iter().map(|k| n(*k)).chain([end.clone(), &end + n(1)]).collect();
        for ord in &ordinals {
            assert_eq!(forced.locate(ord), base.locate(ord), "{label}: locate {ord}");
            assert_eq!(forced.point(ord), base.point(ord), "{label}: point {ord}");
            for count in [0u32, 1, 5, 200] {
                assert!(forced.iter_resolve_range(ord, &n(count)).eq(base.iter_resolve_range(ord, &n(count))), "{label}: resolve {count} from {ord}");
            }
        }
        assert!(forced.iter().eq(base.iter()) && forced.iter().rev().eq(base.iter().rev()), "{label}: the walk, both ways");
        assert!(forced.iter_blocks().map(|b| (b.v_start, b.ispan.to_ispan())).eq(base.iter_blocks().map(|b| (b.v_start, b.ispan.to_ispan()))), "{label}: the blocks");
        assert_eq!(forced.image(), base.image(), "{label}: the image");
        for ispan in base.ispans().iter().step_by(37) {
            assert!(forced.holds(&ispan.i_start) && forced.covers(ispan), "{label}: membership of {ispan:?}");
            assert_eq!(forced.holds(&ispan.addr_at(&ispan.width)), base.holds(&ispan.addr_at(&ispan.width)), "{label}: one past {ispan:?}");
        }
        let sites = [(n(1), vec![base.ispans()[0].clone()]), (n(5), vec![base.ispans()[2].clone()]), (n(9), vec![ispan(&at_doc(77, 1), 2)])];
        let asked = |l: &IspanList| l.arranges_each(sites.iter().map(|(at, ispans)| (at, ispans.iter())), &mut |_| {});
        assert_eq!(asked(&forced), asked(&base), "{label}: the check by identity");
        // The mutators: equal lists either way, the tree holding.
        let placed = vec![ispan(&at_doc(50, 1), 3), ispan(&at_doc(51, 9), 1)];
        let changes = vec![change(3, 2, vec![ispan(&at_doc(52, 1), 2)]), change(9, 0, placed.clone()), change(11, 4, vec![])];
        for (what, from_forced, from_base) in [
            ("splice_in", forced.splice_in(&n(4), placed.clone()), base.splice_in(&n(4), placed.clone())),
            ("append", forced.append(placed[0].clone()), base.append(placed[0].clone())),
            ("remove_range", forced.remove_range(&n(4), &n(9)), base.remove_range(&n(4), &n(9))),
            ("reorder", forced.reorder(&[n(2), n(6), n(11)]), base.reorder(&[n(2), n(6), n(11)])),
            ("spliced", forced.spliced(&changes, &mut |_| {}), base.spliced(&changes, &mut |_| {})),
        ] {
            from_base.check().unwrap_or_else(|fault| panic!("{label}, {what}: {fault}"));
            assert_eq!(from_forced, from_base, "{label}, {what}: equal lists");
            assert_eq!(from_forced.ispans(), from_base.ispans(), "{label}, {what}: ispan for ispan");
            assert!(from_forced.held_whole() < forced.held_whole(), "{label}, {what}: the leaves the change opened are places again");
        }
    }
}

#[test]
fn lists_of_one_ispan_sequence_are_equal_whichever_tables_number_their_origins() {
    // The same ispans placed in two orders number their origins two ways:
    // the lists are equal all the same, ispan for ispan, and so are the views
    // their walks lend, which hash alike — each by its origin's components
    // and never by its handle. A list of another sequence is unequal, in
    // one table and across two.
    let ispans: Vec<Ispan> = (0..300u32).map(|k| ispan(&at_doc(30 + k % 5, 1 + 3 * k), 2)).collect();
    let one = list(ispans.clone());
    // The other table meets the five origins in the reverse order first.
    let other = list((0..5u32).rev().map(|d| ispan(&at_doc(30 + d, 9_000), 1)).collect()).remove_range(&n(1), &n(5)).splice_in(&n(1), ispans.clone());
    assert_ne!(one.origins.listed(), other.origins.listed(), "the premise: two numberings");
    assert_eq!(other.origins.len(), one.origins.len(), "…of the same origins");
    assert_eq!(one, other);
    assert!(one.iter().eq(other.iter()) && one.iter().rev().eq(other.iter().rev()), "view for view, from either end");
    let hashed = |view: IspanView<'_>| {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        view.hash(&mut hasher);
        hasher.finish()
    };
    assert!(one.iter().map(hashed).eq(other.iter().map(hashed)), "views of one ispan hash alike under either table");
    let both: std::collections::HashSet<IspanView<'_>> = one.iter().chain(other.iter()).collect();
    assert_eq!(both.len(), 300, "a set of views keeps each ispan once, whichever list lent it");
    // The places themselves differ: a handle read beside the wrong table
    // is another origin.
    let handles = |l: &IspanList| -> Vec<Vec<Nat>> { l.ispans().iter().map(|ispan| ispan.i_start.leading().to_vec()).collect() };
    assert_eq!(handles(&one), handles(&other));
    let changed = other.spliced(&[change(11, 2, vec![ispan(&at_doc(99, 1), 2)])], &mut |_| {});
    assert_ne!(one, changed);
    assert_ne!(one, one.remove_range(&n(1), &n(2)));
    // A view of an ispan a caller owns is the view a list lends of it.
    for (view, owned) in one.iter().zip(&ispans) {
        assert!(view == IspanView::from(owned) && view == *owned && view == owned, "{owned:?}");
        assert_eq!(hashed(view), hashed(IspanView::from(owned)));
    }
}

#[test]
fn a_view_answers_what_the_ispan_it_stands_for_answers() {
    // Each view a walk lends — of a place, and of an ispan a whole leaf holds
    // — beside the ispan it stands for: its start, width, reach, I-extent,
    // addresses and the owned ispan are that ispan's own, and it prints as it.
    let mut ispans: Vec<Ispan> = (0..40u32).map(|k| ispan(&at_doc(30 + k % 3, 1 + 5 * k), 1 + k % 4)).collect();
    ispans.push(wide_ispan(&at_ordinal(40, below_a_word(5)), n(5)));
    ispans.push(wide_ispan(&at_ordinal(41, n(7)), (Nat::one() << 70usize) + n(3)));
    ispans.extend((0..14u32).map(|k| ispan(&vca(1 + 4 * k), 2)));
    let l = list(ispans.clone());
    assert!(l.held_whole() >= 2 && l.held_whole() < ispans.len(), "the premise: both forms are walked");
    assert_eq!(l.iter().len(), ispans.len());
    for (view, ispan) in l.iter().zip(&ispans) {
        assert_eq!(view.i_start(), ispan.i_start, "{ispan:?}: start");
        assert_eq!(view.width(), ispan.width, "{ispan:?}: width");
        assert_eq!(view.reach(), ispan.reach(), "{ispan:?}: reach");
        assert_eq!(view.iextent(), ispan.iextent(), "{ispan:?}: I-extent");
        assert_eq!(view.to_ispan(), *ispan, "{ispan:?}: the owned ispan");
        assert_eq!(format!("{view:?}"), format!("{ispan:?}"), "{ispan:?}: as it prints");
        if ispan.width <= n(4) {
            assert!(view.addrs().eq(ispan.addrs()), "{ispan:?}: addresses");
        } else {
            assert!(view.addrs().take(3).eq(ispan.addrs().take(3)), "{ispan:?}: its first addresses");
        }
    }
}
