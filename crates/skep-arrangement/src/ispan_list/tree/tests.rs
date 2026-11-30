//! The tree's own invariants, and the helpers the ispan-list's suites read a
//! tree's shape with.

use std::collections::{BTreeMap, HashSet};

use num_traits::One;

use super::*;
use crate::ispan_list::origins::Origins;
use crate::testutil::{a, n, ispan};

/// Holds the tree at `root` to every invariant of the module's card.
///
/// Each node's two sums equal a recount of what stands under it; every node
/// holds [`MIN`] to [`MAX`] entries, the root excepted — a root leaf one
/// ispan or more, a root inner node two children or more; every child of a
/// node is one level lower than it, so every leaf stands at one depth; a
/// leaf's form follows its ispans — every place names a handle `origins`
/// holds, and a leaf of whole ispans holds one ispan or more that `origins`
/// makes no place of; and no two neighbouring ispans are I-adjacent, across
/// every boundary and whichever form each is held in.
///
/// # Errors
///
/// Says which invariant the first node to break one broke.
pub(in crate::ispan_list) fn check(root: &Node, origins: &Origins) -> Result<(), String> {
    fn held(node: &Node, is_root: bool, origins: &Origins) -> Result<(), String> {
        let len = node.len();
        let leaf = |width: Nat| {
            if node.height() != 0 {
                return Err(format!("a leaf at height {}", node.height()));
            }
            if len == 0 || len > MAX || (!is_root && len < MIN) {
                return Err(format!("a leaf of {len} ispans (root: {is_root})"));
            }
            if width != *node.width() || node.count() != len {
                return Err(format!("a leaf's sums {}/{} against its recount {width}/{len}", node.width(), node.count()));
            }
            Ok(())
        };
        match node.view() {
            View::Places(places) => {
                leaf(places.iter().map(|place| Nat::from(place.width())).sum())?;
                if let Some(astray) = places.iter().find(|place| !origins.holds(place.origin())) {
                    return Err(format!("a place of handle {} past the table's {} origins", astray.origin(), origins.len()));
                }
            }
            View::Ispans(ispans) => {
                leaf(ispans.iter().map(|ispan| &ispan.width).sum())?;
                if ispans.iter().all(|ispan| Held::of(ispan.clone(), origins).place().is_some()) {
                    return Err(format!("a leaf of {len} whole ispans every one of which fits a place"));
                }
            }
            View::Nodes(children) => {
                if !(2..=MAX).contains(&len) || (!is_root && len < MIN) {
                    return Err(format!("an inner node of {len} children (root: {is_root})"));
                }
                let width: Nat = children.iter().map(|child| child.width()).sum();
                let count: usize = children.iter().map(|child| child.count()).sum();
                if width != *node.width() || count != node.count() {
                    return Err(format!("an inner node's sums {}/{} against its recount {width}/{count}", node.width(), node.count()));
                }
                for child in children {
                    if child.height() + 1 != node.height() {
                        return Err(format!("a child of height {} under a node of height {}", child.height(), node.height()));
                    }
                    held(child, false, origins)?;
                }
            }
        }
        Ok(())
    }
    held(root, true, origins)?;
    let mut walk = Walk::from_first(root, &mut |_| {});
    let mut before: Option<Lent<'_>> = None;
    let mut at = 0usize;
    while let Some(ispan) = walk.next(&mut |_| {}) {
        if before.is_some_and(|before| before.joins(&ispan, origins)) {
            return Err(format!("ispans {} and {at} are I-adjacent", at - 1));
        }
        before = Some(ispan);
        at += 1;
    }
    if at != root.count() {
        return Err(format!("the walk read {at} ispans under a root counting {}", root.count()));
    }
    Ok(())
}

/// Collects the address of every node under `root`, itself among them.
pub(in crate::ispan_list) fn nodes_of(root: &Arc<Node>, into: &mut HashSet<*const Node>) {
    if !into.insert(Arc::as_ptr(root)) {
        return;
    }
    if let View::Nodes(children) = root.view() {
        for child in children {
            nodes_of(child, into);
        }
    }
}

/// Counts the nodes under `root` whose address `held` does not hold: the
/// leaves, then the inner nodes. Each is added to `held` as it is counted.
pub(in crate::ispan_list) fn made_anew(root: &Arc<Node>, held: &mut HashSet<*const Node>) -> (usize, usize) {
    if !held.insert(Arc::as_ptr(root)) {
        return (0, 0);
    }
    match root.view() {
        View::Places(_) | View::Ispans(_) => (1, 0),
        View::Nodes(children) => children.iter().fold((0, 1), |(leaves, inner), child| {
            let (more_leaves, more_inner) = made_anew(child, held);
            (leaves + more_leaves, inner + more_inner)
        }),
    }
}

/// The fill of the tree at `root`: how many leaves hold each count of ispans,
/// and how many inner nodes each count of children.
pub(in crate::ispan_list) fn fill(root: &Node) -> (BTreeMap<usize, usize>, BTreeMap<usize, usize>) {
    fn count(node: &Node, leaves: &mut BTreeMap<usize, usize>, inner: &mut BTreeMap<usize, usize>) {
        match node.view() {
            View::Places(_) | View::Ispans(_) => *leaves.entry(node.len()).or_default() += 1,
            View::Nodes(children) => {
                *inner.entry(children.len()).or_default() += 1;
                for child in children {
                    count(child, leaves, inner);
                }
            }
        }
    }
    let (mut leaves, mut inner) = (BTreeMap::new(), BTreeMap::new());
    count(root, &mut leaves, &mut inner);
    (leaves, inner)
}

/// Counts what the nodes under `root` whose address `held` does not hold
/// hold between them: the leaves of places and the places in them, the
/// leaves of whole ispans, the ispans in them and the bytes those ispans are
/// written in, and the inner nodes and the children under them. Each node
/// is added to `held` as it is counted.
pub(in crate::ispan_list) fn counted(root: &Arc<Node>, held: &mut HashSet<*const Node>) -> [usize; 7] {
    if !held.insert(Arc::as_ptr(root)) {
        return [0; 7];
    }
    match root.view() {
        View::Places(places) => [1, places.len(), 0, 0, 0, 0, 0],
        View::Ispans(ispans) => {
            let written = ispans.iter().map(|ispan| bincode::serialize(ispan).expect("an ispan encodes").len()).sum();
            [0, 0, 1, ispans.len(), written, 0, 0]
        }
        View::Nodes(children) => children.iter().fold([0, 0, 0, 0, 0, 1, children.len()], |sum, child| {
            let more = counted(child, held);
            std::array::from_fn(|at| sum[at] + more[at])
        }),
    }
}

/// Counts the ispans under `root` that stand in a leaf of whole ispans: the
/// ispans the list holds in its long form.
pub(in crate::ispan_list) fn whole_ispans(root: &Node) -> usize {
    match root.view() {
        View::Places(_) => 0,
        View::Ispans(ispans) => ispans.len(),
        View::Nodes(children) => children.iter().map(|child| whole_ispans(child)).sum(),
    }
}

/// Returns the tree at `root` with every leaf a leaf of whole ispans, node
/// for node: the same ispans in the same groups, each place built whole.
///
/// No builder makes such a tree of ispans that fit; it is how a suite holds
/// the two forms of one list side by side.
pub(in crate::ispan_list) fn forced_whole(root: &Arc<Node>, origins: &Origins) -> Arc<Node> {
    match root.view() {
        View::Places(places) => Node::of_ispans(places.iter().map(|place| Lent::Place(*place).to_ispan(origins)).collect()),
        View::Ispans(ispans) => Node::of_ispans(ispans.to_vec()),
        View::Nodes(children) => Node::inner(children.iter().map(|child| forced_whole(child, origins)).collect()),
    }
}

/// `count` ispans of width 2, none I-adjacent to the next.
fn apart(count: u32) -> impl Iterator<Item = Ispan> {
    (0..count).map(|k| ispan(&a(&[1, 0, 1, 0, 1, 0, 1, 1 + 3 * k]), 2))
}

/// The table the cells here build beside: the two origins their ispans
/// name, each placed once, as a fold places an ispan.
fn table() -> Origins {
    Origins::default().placing([&ispan(&a(&[1, 0, 1, 0, 1, 0, 1, 1]), 1), &ispan(&a(&[1, 0, 1, 0, 64, 0, 1, 1]), 1)]).0
}

/// The tree a builder handed `ispans` alone answers, each ispan in the form
/// `origins` gives it.
fn built(ispans: impl IntoIterator<Item = Ispan>, origins: &Origins) -> Option<Arc<Node>> {
    let mut out = Builder::new(origins);
    for ispan in ispans {
        out.place(Held::of(ispan, origins), &mut |_| {});
    }
    out.finish(&mut |_| {})
}

#[test]
fn a_bulk_build_packs_every_node_full_and_balances_the_last_two() {
    let origins = table();
    // Ispans alone, handed in order: leaves of sixteen from the left, the
    // last two sharing what is left so neither is short, and every level
    // above them packed the same way. Every count from none to past two
    // levels holds the invariants, and the shape is the one this arithmetic
    // gives.
    assert!(built(apart(0), &origins).is_none(), "no ispan, no root");
    for count in (1..=600u32).chain([4_096, 4_097, 4_103, 4_104, 65_536]) {
        let root = built(apart(count), &origins).expect("a list of an ispan or more has a root");
        check(&root, &origins).unwrap_or_else(|fault| panic!("{count} ispans: {fault}"));
        assert_eq!(root.count(), count as usize);
        assert_eq!(*root.width(), n(2 * count));
        let (leaves, _) = fill(&root);
        let count = count as usize;
        let want: BTreeMap<usize, usize> = if count <= MAX {
            BTreeMap::from([(count, 1)])
        } else {
            let (full, over) = (count / MAX, count % MAX);
            let mut want = BTreeMap::new();
            if over == 0 {
                want.insert(MAX, full);
            } else if over >= MIN {
                want.insert(MAX, full);
                *want.entry(over).or_default() += 1;
            } else {
                // The last full leaf and the short tail, shared evenly.
                if full > 1 {
                    want.insert(MAX, full - 1);
                }
                *want.entry((MAX + over).div_ceil(2)).or_default() += 1;
                *want.entry((MAX + over) / 2).or_default() += 1;
            }
            want
        };
        assert_eq!(leaves, want, "{count} ispans: the leaves' fill");
    }
    let (leaves, inner) = fill(&built(apart(65_536), &origins).expect("a root"));
    assert_eq!((leaves, inner), (BTreeMap::from([(16, 4_096)]), BTreeMap::from([(16, 273)])), "65,536 ispans: three full levels over full leaves");
}

#[test]
fn a_list_grown_by_appends_settles_at_leaves_of_nine() {
    let origins = table();
    // One ispan appended at a time: the last leaf fills to sixteen, and the
    // seventeenth ispan splits it nine and eight; the nine stand for good and
    // the eight fill again. So every leaf but the last few holds nine, and
    // the levels above them the same.
    let mut root: Option<Arc<Node>> = None;
    for (at, ispan) in apart(4_096).enumerate() {
        let mut out = Builder::new(&origins);
        if let Some(root) = &root {
            out.keep(root, &Nat::zero(), None, &mut |_| {});
        }
        out.place(Held::of(ispan, &origins), &mut |_| {});
        root = out.finish(&mut |_| {});
        if at < 200 || at % 97 == 0 {
            check(root.as_ref().expect("a root"), &origins).unwrap_or_else(|fault| panic!("{} ispans: {fault}", at + 1));
        }
    }
    let root = root.expect("a root");
    check(&root, &origins).expect("the grown tree holds");
    let (leaves, inner) = fill(&root);
    let nines = leaves.get(&9).copied().unwrap_or(0);
    let all: usize = leaves.values().sum();
    assert!(nines + 2 >= all, "all but the last leaves hold nine: {leaves:?}");
    assert!(inner.keys().all(|children| *children >= 2), "{inner:?}");
}

#[test]
fn a_short_root_is_never_shared_beneath_another_node() {
    let origins = table();
    // A root may hold fewer than eight entries, and may not stand so under
    // a node. Kept whole and followed by enough runs to stand beneath a new
    // root, a root of three ispans — and one of three children — is opened,
    // its entries joining the levels.
    for short in [3u32, 7, 40, 100] {
        let old = built(apart(short), &origins).expect("a root");
        let mut out = Builder::new(&origins);
        out.keep(&old, &Nat::zero(), None, &mut |_| {});
        for k in 0..5_000u32 {
            out.place(Held::of(ispan(&a(&[1, 0, 1, 0, 64, 0, 1, 1 + 3 * k]), 2), &origins), &mut |_| {});
        }
        let root = out.finish(&mut |_| {}).expect("a root");
        check(&root, &origins).unwrap_or_else(|fault| panic!("a root of {short} ispans kept: {fault}"));
        assert_eq!(root.count(), (short + 5_000) as usize);
    }
}

#[test]
fn keeping_a_tree_whole_shares_its_root() {
    let origins = table();
    // Nothing placed and the whole tree kept: the root itself, where it
    // holds eight entries or more, and an equal tree over the same
    // children where it holds fewer.
    for count in [1u32, 5, 8, 16, 17, 100, 300, 5_000] {
        let old = built(apart(count), &origins).expect("a root");
        let mut out = Builder::new(&origins);
        out.keep(&old, &Nat::zero(), None, &mut |_| {});
        let kept = out.finish(&mut |_| {}).expect("a root");
        check(&kept, &origins).expect("the kept tree holds");
        if old.len() >= MIN {
            assert!(Arc::ptr_eq(&old, &kept), "{count} ispans: the root is shared");
        } else {
            let mut held = HashSet::new();
            nodes_of(&old, &mut held);
            let (leaves, inner) = made_anew(&kept, &mut held);
            assert!(leaves + inner <= 1, "{count} ispans: at most the root is made anew");
        }
    }
}

#[test]
fn an_ispan_that_joins_across_a_leafs_edge_is_merged_into_the_leaf() {
    let origins = table();
    // The last ispan of a kept tree stands in a leaf already shared whole. An
    // ispan placed after it that continues it widens it there: the leaf is
    // taken back and made anew, and no two ispans stand I-adjacent across the
    // edge.
    for count in [16u32, 32, 300, 4_096] {
        let old = built(apart(count), &origins).expect("a root");
        let last = old.last_ispan().expect("a last ispan").to_ispan(&origins);
        let continues = Ispan { i_start: last.addr_at(&last.width), width: Nat::one() };
        let mut out = Builder::new(&origins);
        out.keep(&old, &Nat::zero(), None, &mut |_| {});
        out.place(Held::of(continues, &origins), &mut |_| {});
        let root = out.finish(&mut |_| {}).expect("a root");
        check(&root, &origins).unwrap_or_else(|fault| panic!("{count} ispans: {fault}"));
        assert_eq!(root.count(), count as usize, "the ispan joined the last and added none");
        assert_eq!(*root.width(), n(2 * count + 1));
        let mut held = HashSet::new();
        nodes_of(&old, &mut held);
        let (leaves, inner) = made_anew(&root, &mut held);
        assert!(leaves == 1 && inner <= old.height(), "{count} ispans: one leaf and its path made anew, {leaves} + {inner}");
    }
}

#[test]
fn a_stretch_is_kept_by_its_two_paths_and_the_rest_is_shared() {
    let origins = table();
    // A stretch cut out of the middle of a tree: the ispans its ends fall in
    // are clipped, the nodes whole inside it are shared, and the walk opens
    // the two paths and what stands beside them, however many ispans the
    // stretch holds.
    let old = built(apart(65_536), &origins).expect("a root");
    let mut steps = 0u64;
    let mut out = Builder::new(&origins);
    // Offsets 3 to 100,001: from inside the second ispan to inside a far one.
    out.keep(&old, &n(3), Some(&n(100_001)), &mut |by| steps += by);
    let root = out.finish(&mut |by| steps += by).expect("a root");
    check(&root, &origins).expect("the stretch's tree holds");
    assert_eq!(*root.width(), n(99_998));
    let mut held = HashSet::new();
    nodes_of(&old, &mut held);
    let (leaves, inner) = made_anew(&root, &mut held);
    assert!(leaves <= 4 && inner <= 4 * (old.height() + 1), "the two paths made anew: {leaves} leaves, {inner} inner");
    assert!(steps <= (4 * (old.height() as u64 + 1)) + 4 * MAX as u64, "the two paths opened: {steps} steps");
}

/// What a node, a place, an ispan and a view of one occupy, printed: a
/// measurement, judged nowhere.
///
/// A node is held through an `Arc`, whose block adds its two counts. A
/// place is what a leaf of places holds for an ispan and a whole ispan what a
/// leaf of whole ispans holds; the ispan as the builder holds it while a leaf
/// fills, the ispan as a descent lends it and the view a walk lends are
/// beside them, with the handle a slice holds its origins by.
#[test]
#[ignore = "a measurement: sizes printed, nothing judged"]
fn measure_what_a_node_and_an_ispan_occupy() {
    use std::mem::size_of;

    use crate::ispan_list::place::{Held, Lent, Place};
    use crate::ispan_list::IspanView;
    eprintln!(
        "measure: a node is {} B, {} B with its Arc's two counts; a place {} B; a whole ispan {} B; an ispan as the builder holds it {} B, as a descent lends it {} B; a view {} B; the origins' handle {} B",
        size_of::<Node>(),
        size_of::<Node>() + 2 * size_of::<usize>(),
        size_of::<Place>(),
        size_of::<Ispan>(),
        size_of::<Held>(),
        size_of::<Lent<'_>>(),
        size_of::<IspanView<'_>>(),
        size_of::<Origins>()
    );
}
