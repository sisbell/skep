//! The node table's claims over lists alone: each node written once, by
//! content; bytes that are a function of the lists; a decode that shares
//! what the table shares; and the door's refusals and repairs. The slice's
//! own suite holds the same over a whole `M5State`.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use bincode::Options;
use skep_address::Address;

use super::super::tree::tests::{made_anew, nodes_of};
use super::super::{PlacedSplice, Splice, MAX_LIST_ISPANS};
use super::*;
use crate::testutil::{a, n, ispan};

thread_local! {
    /// The origins of the lists a cell holds: one table a cell, as a slice
    /// holds one for every list it holds. It grows by the placing a fold's
    /// arms call ([`placed`]) and by nothing else; the door reads beside it
    /// ([`read`]).
    static ORIGINS: RefCell<Origins> = RefCell::new(Origins::default());
}

/// The cell's table, as it stands.
fn origins() -> Origins {
    ORIGINS.with(|table| table.borrow().clone())
}

/// Places `ispans` in the cell's table, as a fold places a record's ispans:
/// the table that leaves, and each ispan as a list of it holds one.
fn placed(ispans: &[Ispan]) -> (Origins, Vec<Held>) {
    ORIGINS.with(|table| {
        let (grown, placed) = table.borrow().placing(ispans);
        *table.borrow_mut() = grown.clone();
        (grown, placed)
    })
}

/// The place a list of the cell holds `ispan` as: its origin looked up in
/// the cell's table, which a placing has put there.
fn place_of(ispan: &Ispan) -> Place {
    Held::of(ispan.clone(), &origins()).place().expect("an ispan that fits a place, its origin placed")
}

/// A list of `ispans` built at once.
fn of(ispans: Vec<Ispan>) -> IspanList {
    let (origins, placed) = placed(&ispans);
    IspanList::placed_in_order(&origins, placed)
}

/// `list` with `changes` made, as an edit's fold makes them.
fn spliced(list: &IspanList, changes: &[Splice]) -> IspanList {
    let ispans: Vec<Ispan> = changes.iter().flat_map(|change| change.ispans.iter().cloned()).collect();
    let (origins, placed) = placed(&ispans);
    let mut rest = placed.as_slice();
    let shares: Vec<PlacedSplice<'_>> = changes
        .iter()
        .map(|change| {
            let (mine, later) = rest.split_at(change.ispans.len());
            rest = later;
            PlacedSplice { at: &change.at, width: &change.width, placed: mine }
        })
        .collect();
    list.spliced(&origins, &shares, &mut |_| {})
}

/// Whether two lists of the cell are one ispan sequence.
fn same(one: &IspanList, other: &IspanList) -> bool {
    let origins = origins();
    one.same_ispans(&origins, other, &origins)
}

/// Whether two rows of lists are the same ispan sequences, list for list.
fn all_same(one: &[IspanList], other: &[IspanList]) -> bool {
    one.len() == other.len() && one.iter().zip(other).all(|(one, other)| same(one, other))
}

/// Holds `list`'s tree to its invariants, beside the cell's table.
fn check(list: &IspanList) -> Result<(), String> {
    list.check(&origins())
}

/// A content address of document `doc` at `ordinal`.
fn at_doc(doc: u32, ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, doc, 0, 1, ordinal])
}

/// Ispan `k` of the lists these cells build: width 2, apart from ispan `k + 1`.
fn each(k: u32) -> Ispan {
    ispan(&at_doc(10 + k % 4, 1 + 3 * k), 2)
}

/// A list of `ispans` ispans built at once.
fn bulk(ispans: u32) -> IspanList {
    of((0..ispans).map(each).collect())
}

/// A list of `ispans` ispans grown an ispan at a time: leaves of nine.
fn grown(ispans: u32) -> IspanList {
    (0..ispans).fold(IspanList::default(), |list, k| {
        let (origins, placed) = placed(&[each(k)]);
        placed.into_iter().fold(list, |list, ispan| list.append(&origins, ispan))
    })
}

/// `list` with ispan `k` replaced by an ispan of another document.
fn changed(list: &IspanList, k: u32) -> IspanList {
    spliced(list, &[Splice { at: n(2 * k + 1), width: n(2), ispans: vec![ispan(&at_doc(30, 1 + 3 * k), 2)] }])
}

/// The table of `lists`, in order: its bytes, each list's root and how
/// many nodes it holds.
fn written(lists: &[&IspanList]) -> (Vec<u8>, Vec<Root>, usize) {
    let mut table = Writer::new();
    let roots = lists.iter().map(|list| table.root(list)).collect();
    (bincode::serialize(&table).expect("the table encodes"), roots, table.nodes.len())
}

/// `bytes` read through the door, beside the cell's table.
fn read(bytes: &[u8]) -> bincode::Result<Decoded> {
    read_beside(bytes, &origins())
}

/// `bytes` read through the door, beside `origins`: M2's own decoding, the
/// door handed the table as the slice hands it.
fn read_beside(bytes: &[u8], origins: &Origins) -> bincode::Result<Decoded> {
    bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes().deserialize_seed(Within(origins), bytes)
}

/// The door's refusal of `bytes`, in its words.
#[track_caller]
fn refusal(bytes: &[u8]) -> String {
    match read(bytes) {
        Ok(_) => panic!("the table decoded"),
        Err(refused) => refused.to_string(),
    }
}

/// How many distinct nodes, by address, the lists of `lists` hold.
fn nodes_among(lists: &[&IspanList]) -> usize {
    let mut held = HashSet::new();
    for root in lists.iter().filter_map(|list| list.root.as_ref()) {
        nodes_of(root, &mut held);
    }
    held.len()
}

thread_local! {
    /// How many nodes a table keyed by [`counting_key`] has opened.
    static OPENED: Cell<u64> = const { Cell::new(0) };
}

/// The content key, counting each node it is asked of: once a node opened.
fn counting_key(node: &Written<'_>) -> u64 {
    OPENED.with(|opened| opened.set(opened.get() + 1));
    content_key(node)
}

/// One bucket for every node: every key collides.
fn one_bucket(_: &Written<'_>) -> u64 {
    0
}

#[test]
fn a_table_is_its_nodes_children_first_and_a_list_is_its_roots_id() {
    // Seventeen ispans: two leaves and a root over them. The table writes
    // the first leaf, the second, then the root as their two ids — a leaf
    // of places the variant's index 0 and its places, each three words: its
    // origin's handle in the cell's table, its first ordinal and its width;
    // an inner node the index 2 and its children's ids — and the list is
    // the root's id. The empty list has no
    // node and no id, and a list written again is the id it was given.
    let list = bulk(17);
    let empty = IspanList::default();
    let (bytes, roots, nodes) = written(&[&list, &empty, &list.clone()]);
    // Ispan `k` is of document `10 + k % 4`, the cell's `k % 4`-th origin,
    // opening at ordinal `1 + 3k`, two wide.
    let words: Vec<(u64, u64, u64)> = (0..17u64).map(|k| (k % 4, 1 + 3 * k, 2)).collect();
    type RawNode<'r> = (u32, &'r [(u64, u64, u64)]);
    let twin = [
        bincode::serialize(&3u64).expect("encodes"),
        bincode::serialize::<RawNode<'_>>(&(0, &words[..9])).expect("encodes"),
        bincode::serialize::<RawNode<'_>>(&(0, &words[9..])).expect("encodes"),
        bincode::serialize(&(2u32, vec![0u64, 1])).expect("encodes"),
    ]
    .concat();
    assert_eq!(bytes, twin, "the table's bytes: a count, then each node");
    assert_eq!((roots.clone(), nodes), (vec![Root(Some(2)), Root(None), Root(Some(2))], 3));
    assert_eq!(bincode::serialize(&roots).expect("encodes"), bincode::serialize(&vec![Some(2u64), None, Some(2)]).expect("encodes"));
    // Read back: the three lists, the two that were one root one root.
    let mut table = read(&bytes).expect("the table decodes");
    let back: Vec<IspanList> = roots.iter().map(|root| table.list(*root).expect("a root of the table")).collect();
    table.balanced().expect("every node but the root holds eight or more");
    assert!(all_same(&back, &[list.clone(), empty, list]));
    assert!(back[0].shares_root_with(&back[2]));
    check(&back[0]).expect("the decoded tree holds");
}

#[test]
fn each_node_is_opened_once_and_written_once_whatever_roots_share_it() {
    // A list of 65,536 ispans, ten versions each a change on from the last,
    // and a list sharing nothing with them: the table holds exactly the
    // nodes the twelve hold between them, the walk opens each of them once
    // — a subtree a root shares with an earlier one is met by its address
    // and not entered — and the bytes are those nodes' own: a leaf its
    // places, an inner node its children's ids.
    let first = bulk(65_536);
    let mut lists = vec![first];
    for j in 0..10u32 {
        let next = changed(lists.last().expect("a list"), j * 6_000 + 11);
        lists.push(next);
    }
    lists.push(of((0..300u32).map(|k| ispan(&at_doc(40, 1 + 3 * k), 2)).collect()));
    let all: Vec<&IspanList> = lists.iter().collect();
    let distinct = nodes_among(&all);
    OPENED.with(|opened| opened.set(0));
    let mut table = Writer::keyed_by(counting_key);
    let roots: Vec<Root> = all.iter().map(|list| table.root(list)).collect();
    assert_eq!(table.nodes.len(), distinct, "the table holds each node the lists hold, once");
    assert_eq!(OPENED.with(Cell::get), distinct as u64, "the walk opens each node once");
    let bytes = bincode::serialize(&table).expect("the table encodes");
    // The bytes: the count, then for each node its tag, its length and its
    // entries — 24 bytes a place, three words of fixed width, where the
    // ispan it stands for written whole is its address and its width at
    // their written length, ten bytes for the lists' first — and 8 a child
    // id.
    let whole_ispan = |ispan: &Ispan| bincode::serialize(ispan).expect("encodes").len();
    let (ispan_bytes, place_bytes) = (whole_ispan(&each(0)), bincode::serialize(&place_of(&each(0))).expect("encodes").len());
    assert_eq!((ispan_bytes, place_bytes), (10, 24));
    let mut held = HashSet::new();
    let (leaves, inner) = all.iter().filter_map(|list| list.root.as_ref()).fold((0, 0), |(leaves, inner), root| {
        let (more_leaves, more_inner) = made_anew(root, &mut held);
        (leaves + more_leaves, inner + more_inner)
    });
    let entries: usize = table.nodes.iter().map(|node| match node {
        Written::Places(places) => places.len() * place_bytes,
        Written::Whole(ispans) => ispans.iter().map(whole_ispan).sum(),
        Written::Inner(children) => children.len() * 8,
    }).sum();
    assert_eq!(bytes.len(), 8 + 12 * (leaves + inner) + entries, "the table's bytes are its distinct nodes'");
    // Eleven lists of 65,536 ispans written whole are eleven times the
    // first, ten to twelve bytes an ispan; the table is the first and ten cut
    // paths. A place is wider than the ispan it stands for, so the table is
    // past one list written whole, and under a quarter of the eleven: what
    // it saves is what the lists share.
    let table_origins = origins();
    let whole: usize = all.iter().map(|list| bincode::serialize(&list.in_order(&table_origins)).expect("the list encodes").len()).sum();
    let one = bincode::serialize(&lists[0].in_order(&table_origins)).expect("the list encodes").len();
    assert!((8 + 65_536 * 10..=8 + 65_536 * 12).contains(&one), "one list written whole: {one} bytes");
    assert!(whole > 10 * one + one / 2, "the twelve written whole: {whole} bytes against the first's {one}");
    assert!(
        one < bytes.len() && bytes.len() < whole / 4,
        "the table: {} bytes against one list's {one} written whole and the twelve's {whole}",
        bytes.len()
    );
    // Read back: every list equal, and every node shared before shared
    // after — the decoded lists hold as many nodes between them as the
    // table has.
    let mut decoded = read(&bytes).expect("the table decodes");
    let back: Vec<IspanList> = roots.iter().map(|root| decoded.list(*root).expect("a root of the table")).collect();
    decoded.balanced().expect("the table is balanced");
    drop(decoded);
    assert!(all_same(&back, &lists));
    assert_eq!(nodes_among(&back.iter().collect::<Vec<_>>()), distinct, "the decoded lists share as the written ones did");
    for (list, written) in back.iter().zip(&lists) {
        assert_eq!(list.fill(), written.fill(), "a decoded list has the shape that was written");
    }
    eprintln!("table: 11 lists of 65,536 ispans and one of 300: {} bytes in {distinct} nodes ({leaves} leaves, {inner} inner), against {whole} bytes written whole", bytes.len());
}

#[test]
fn nodes_of_equal_content_at_two_addresses_are_one_entry() {
    // One ispan sequence built twice is two trees of equal nodes at
    // different addresses; and a change made and then reversed leaves a
    // list whose path of nodes is new in memory and equal in content to
    // the one it replaced. Each is one set of entries, by content: the
    // table is no larger for the second, and the two lists are one root id.
    let (first, second) = (bulk(5_000), bulk(5_000));
    assert!(!first.shares_root_with(&second), "the premise: two trees");
    let (alone, _, nodes_alone) = written(&[&first]);
    let (both, roots, nodes_both) = written(&[&first, &second]);
    assert_eq!((nodes_both, roots[0]), (nodes_alone, roots[1]), "the second tree adds no entry and is the first's root");
    assert_eq!(both, alone, "the table is the same bytes for one tree as for two of its content");
    // The change and its reversal: ispan 2,000 replaced, then put back.
    let reverted = spliced(&changed(&first, 2_000), &[Splice { at: n(4_001), width: n(2), ispans: vec![each(2_000)] }]);
    assert!(same(&reverted, &first));
    assert_eq!(reverted.made_anew(&[&first]), (1, first.height()), "the premise: the path is new in memory");
    let (bytes, roots, nodes) = written(&[&first, &reverted]);
    assert_eq!((nodes, roots[0], bytes), (nodes_alone, roots[1], alone), "the reverted list is the first list's entries and its root");
    // Decoded, the two are one tree.
    let mut decoded = read(&both).expect("the table decodes");
    let (one, other) = (decoded.list(roots[0]).expect("a root"), decoded.list(roots[1]).expect("a root"));
    assert!(one.shares_root_with(&other), "nodes one in the table are one after the decode");
    // The same sequence in another shape is other nodes, and its own root.
    let other_shape = grown(5_000);
    let (_, roots, nodes) = written(&[&first, &other_shape]);
    assert_ne!(roots[0], roots[1]);
    assert_eq!(nodes, nodes_alone + nodes_among(&[&other_shape]), "a list of another shape shares no node with the first");
}

#[test]
fn nodes_whose_bucket_keys_collide_are_told_apart_by_their_contents() {
    // Every node under one bucket key: each is still compared in full with
    // the nodes before it, so different nodes are different entries, equal
    // ones are one, and the bytes are the bytes any key gives.
    let lists = [bulk(300), grown(300), changed(&bulk(300), 100), bulk(300)];
    let all: Vec<&IspanList> = lists.iter().collect();
    let (bytes, roots, nodes) = written(&all);
    let mut colliding = Writer::keyed_by(one_bucket);
    let colliding_roots: Vec<Root> = all.iter().map(|list| colliding.root(list)).collect();
    assert_eq!((colliding.nodes.len(), &colliding_roots), (nodes, &roots), "one bucket: the same entries and the same ids");
    assert_eq!(bincode::serialize(&colliding).expect("the table encodes"), bytes, "one bucket: the same bytes");
    let mut decoded = read(&bytes).expect("the table decodes");
    for (root, list) in roots.iter().zip(&lists) {
        assert!(same(&decoded.list(*root).expect("a root"), list), "each list decodes to its own ispans");
    }
    assert_ne!(roots[0], roots[2], "two different lists are two roots");
    assert_eq!(roots[0], roots[3], "two equal lists of one shape are one");
}

#[test]
fn the_bytes_are_the_lists_whatever_memory_holds_them() {
    // The same lists written twice, by two tables with maps of their own,
    // are one byte string; so are the same lists built again from the same
    // operations, at other addresses and allocated in another order.
    let make = |reversed: bool| -> Vec<IspanList> {
        let mut made: Vec<(usize, IspanList)> = Vec::new();
        let order: Vec<usize> = if reversed { (0..4).rev().collect() } else { (0..4).collect() };
        for which in order {
            let list = match which {
                0 => bulk(3_000),
                1 => grown(700),
                2 => changed(&bulk(3_000), 1_234),
                _ => grown(700).remove_range(&origins(), &n(100), &n(333)),
            };
            made.push((which, list));
        }
        made.sort_by_key(|(which, _)| *which);
        made.into_iter().map(|(_, list)| list).collect()
    };
    let (first, second) = (make(false), make(true));
    let (bytes, roots, _) = written(&first.iter().collect::<Vec<_>>());
    for _ in 0..3 {
        assert_eq!(written(&first.iter().collect::<Vec<_>>()).0, bytes, "one table written again");
    }
    let (again, again_roots, _) = written(&second.iter().collect::<Vec<_>>());
    assert_eq!((again, again_roots), (bytes.clone(), roots.clone()), "the same lists built again, in another order");
    // And the table read and written again is the table: a decoded list has
    // the shape that was written.
    let mut decoded = read(&bytes).expect("the table decodes");
    let back: Vec<IspanList> = roots.iter().map(|root| decoded.list(*root).expect("a root")).collect();
    assert_eq!(written(&back.iter().collect::<Vec<_>>()).0, bytes, "a table decoded and written again");
}

/// A table of hand-made nodes, as the encoder writes one.
fn table_of(nodes: &[Written<'_>]) -> Vec<u8> {
    bincode::serialize(nodes).expect("the nodes encode")
}

#[test]
fn the_door_refuses_a_table_no_fold_wrote() {
    // The rows are written as a writer writes them: each ispan the place a
    // list holds it as, its origin placed in the cell's table.
    let ispans: Vec<Ispan> = (0..40).map(each).collect();
    placed(&ispans);
    let places: Vec<Place> = ispans.iter().map(place_of).collect();
    let leaf = |from: usize, to: usize| Written::Places(&places[from..to]);
    // A child id equal to its node's own, one past it, and a cycle of two:
    // each names a node not yet read.
    for (what, nodes) in [
        ("a child that is its own node", vec![leaf(0, 8), Written::Inner(vec![0, 1])]),
        ("a child past its node", vec![leaf(0, 8), Written::Inner(vec![0, 2]), leaf(8, 16)]),
        ("two nodes each the other's child", vec![Written::Inner(vec![1, 1]), Written::Inner(vec![0, 0])]),
        ("a child id no machine word holds", vec![leaf(0, 8), Written::Inner(vec![0, u64::MAX])]),
    ] {
        assert_eq!(refusal(&table_of(&nodes)), Refused::ForwardId.to_string(), "{what}");
    }
    // A chain of one-child nodes as deep as the table: refused where it
    // passes the height a list a machine word counts can have, with every
    // node past that unread and none of them built.
    let mut chain = vec![leaf(0, 8)];
    chain.extend((0..100_000u64).map(|below| Written::Inner(vec![below])));
    assert_eq!(refusal(&table_of(&chain)), Refused::TooDeep.to_string(), "a chain of one-child nodes");
    let admitted = read(&table_of(&chain[..=MAX_HEIGHT])).expect("a chain of the bound's height is read");
    assert_eq!(admitted.nodes.len(), MAX_HEIGHT + 1);
    assert_eq!(admitted.balanced(), Err(Refused::ShortNode), "…and its one-child nodes are refused once the roots are known");
    // A node sixteen wide at every level holds more ispans than a machine
    // word counts before it is as tall as the bound.
    let mut wide = vec![leaf(0, 16)];
    wide.extend((0..MAX_HEIGHT as u64).map(|below| Written::Inner(vec![below; 16])));
    assert_eq!(refusal(&table_of(&wide)), Refused::TooManyIspans.to_string(), "more ispans than a machine word counts");
    // Children at two heights.
    let uneven = vec![leaf(0, 8), leaf(8, 16), Written::Inner(vec![0, 1]), Written::Inner(vec![2, 0])];
    assert_eq!(refusal(&table_of(&uneven)), Refused::UnevenChildren.to_string());
    // A node of no entry, and one of seventeen.
    assert_eq!(refusal(&table_of(&[leaf(0, 0)])), Refused::EmptyNode.to_string());
    assert_eq!(refusal(&table_of(&[leaf(0, 8), Written::Inner(vec![])])), Refused::EmptyNode.to_string());
    assert_eq!(refusal(&table_of(&[leaf(0, 17)])), Refused::OverfullNode.to_string(), "a leaf of seventeen ispans");
    assert_eq!(refusal(&table_of(&[leaf(0, 8), Written::Inner(vec![0; 17])])), Refused::OverfullNode.to_string(), "a node of seventeen children");
    // A whole ispan its own door refuses: a width of zero, as the bytes
    // spell it.
    let mut zero_width = table_of(&[Written::Whole(&ispans[..1])]);
    let width_of = |width: u32| bincode::serialize(&skep_address::written::Natural(&n(width))).expect("encodes");
    let width_at = zero_width.len() - width_of(2).len();
    assert_eq!(zero_width[width_at..], width_of(2)[..], "the premise: the ispan's width ends the body");
    zero_width.truncate(width_at);
    zero_width.extend(width_of(0));
    assert!(refusal(&zero_width).contains("width must be ≥ 1"), "an ispan of no width");
    // The roots, once the table is read: an id past it; an inner root of
    // one child; and a short node that is not a root alone.
    let two_leaves = table_of(&[leaf(0, 8), leaf(8, 16), Written::Inner(vec![0, 1]), Written::Inner(vec![0])]);
    let mut table = read(&two_leaves).expect("the table is read");
    for past in [4u64, 5, u64::MAX] {
        assert_eq!(table.list(Root(Some(past))).err(), Some(Refused::RootPastTheTable));
    }
    assert_eq!(table.list(Root(Some(3))).err(), Some(Refused::LoneChild));
    assert!(table.list(Root(Some(2))).is_ok(), "a root of two children");
    assert_eq!(table.balanced(), Err(Refused::ShortNode), "the one-child node is no root");
    // A leaf of seven under a root, and of seven as a root and a child at
    // once: short where any node holds it.
    let short_child = table_of(&[leaf(0, 7), leaf(8, 16), Written::Inner(vec![0, 1])]);
    let mut table = read(&short_child).expect("the table is read");
    table.list(Root(Some(2))).expect("the root");
    assert_eq!(table.balanced(), Err(Refused::ShortNode), "a leaf of seven ispans under a root");
    table.list(Root(Some(0))).expect("the short leaf, as a root too");
    assert_eq!(table.balanced(), Err(Refused::ShortNode), "a root that is a child as well holds eight or more");
    // …and alone as a root it stands.
    let mut table = read(&table_of(&[leaf(0, 7)])).expect("the table is read");
    assert_eq!(table.list(Root(Some(0))).expect("the root").ispan_count(), 7);
    assert_eq!(table.balanced(), Ok(()));
    // A node no list and no node names is short like any other.
    let mut table = read(&table_of(&[leaf(0, 7), leaf(8, 16)])).expect("the table is read");
    table.list(Root(Some(1))).expect("the root");
    assert_eq!(table.balanced(), Err(Refused::ShortNode));
}

#[test]
fn a_count_the_body_does_not_carry_reserves_nothing() {
    // The table's own count, a leaf's and an inner node's, each declared
    // as 2^60 over a body that carries a few entries: the read runs out of
    // body, or meets the seventeenth entry, and refuses, having sized no
    // room by the count. Then `u64::MAX` over every eight bytes of a table
    // of three levels: decoded or refused, never reserved for.
    let list = grown(160);
    let (bytes, _, nodes) = written(&[&list]);
    assert!(list.height() == 2 && nodes > 18, "the premise: leaves, inner nodes and a root over them");
    let declared = |at: usize, count: u64| {
        let mut lying = bytes.clone();
        lying[at..at + 8].copy_from_slice(&count.to_le_bytes());
        std::panic::catch_unwind(|| read(&lying).map(|_| ())).unwrap_or_else(|_| panic!("a count of {count} at byte {at} panicked the read: room sized by a count the body does not carry"))
    };
    // The table's count leads the body; the first node's tag and its
    // ispans' count follow it.
    assert_eq!(bytes[..8], (nodes as u64).to_le_bytes());
    assert_eq!(bytes[8..12], 0u32.to_le_bytes(), "the premise: the first node is a leaf");
    assert_eq!(bytes[12..20], 9u64.to_le_bytes(), "the premise: a grown leaf of nine ispans");
    assert!(declared(0, 1 << 60).is_err(), "the table's count");
    assert!(declared(12, 1 << 60).is_err(), "a leaf's count");
    // The last node written is the root: its tag, its children's count,
    // then their two ids.
    let root = bytes.len() - (4 + 8 + 2 * 8);
    assert_eq!(bytes[root..root + 4], 2u32.to_le_bytes(), "the premise: the last node is an inner node");
    assert_eq!(bytes[root + 4..root + 12], 2u64.to_le_bytes(), "the premise: two nodes under the root");
    assert!(declared(root + 4, 1 << 60).is_err(), "an inner node's count");
    let mut refused = 0usize;
    for at in 0..=bytes.len() - 8 {
        refused += usize::from(declared(at, u64::MAX).is_err());
    }
    assert!(refused > bytes.len() / 2, "most of the body refuses a count of u64::MAX: {refused} of {}", bytes.len());
}

#[test]
fn an_unmerged_seam_is_mended_and_only_its_path_is_unshared() {
    // A table whose list holds two I-adjacent ispans side by side — inside
    // one leaf, and across the edge of two leaves — denotes the right map
    // and breaks the maximal merge. The door reads it, and the list comes
    // back merged: the ispan sequence the two were split from, in a tree that
    // holds its invariants, sharing with a second list of the table every
    // node the seam's path does not hold.
    let whole = grown(1_000);
    let height = whole.height();
    // The list a change elsewhere leaves: it shares every node of `whole`
    // off its own path, and holds neither damaged leaf.
    for across in [false, true] {
        let mut table = Writer::new();
        let root = table.root(&whole);
        // The leaf holding ispan 500, by its first ispan, and the leaf after
        // it. Ispan 500 is cut in two I-adjacent halves: both in its leaf, or
        // the second moved to open the next leaf.
        let target = place_of(&each(500));
        let at = table.nodes.iter().position(|node| matches!(node, Written::Places(places) if places.contains(&target))).expect("the ispan's leaf");
        let (Written::Places(first), Written::Places(next)) = (&table.nodes[at], &table.nodes[at + 1]) else {
            panic!("two leaves side by side");
        };
        let (first, next) = (first.to_vec(), next.to_vec());
        // A place of two positions as its two halves: one handle, the
        // second opening where the first reaches.
        let halves = |whole: &Place| [whole.part(0, 1), whole.part(1, 2)];
        let (damaged, damaged_next): (Vec<Place>, Vec<Place>) = if across {
            // The leaf's last ispan cut, its second half the next leaf's first.
            let cut = halves(first.last().expect("an ispan"));
            let mut head = first[..first.len() - 1].to_vec();
            head.push(cut[0]);
            let mut tail = vec![cut[1]];
            tail.extend(next.iter().copied());
            (head, tail)
        } else {
            let seat = first.iter().position(|place| *place == target).expect("the ispan");
            let mut cut = first[..seat].to_vec();
            cut.extend(halves(&target));
            cut.extend(first[seat + 1..].iter().copied());
            (cut, next.clone())
        };
        table.nodes[at] = Written::Places(&damaged);
        table.nodes[at + 1] = Written::Places(&damaged_next);
        let bytes = bincode::serialize(&table).expect("the table encodes");
        let mut decoded = read(&bytes).expect("an unmerged seam is read");
        let mended = decoded.list(root).expect("the root");
        decoded.balanced().expect("the table is balanced");
        assert!(same(&mended, &whole), "across leaves: {across}: the list comes back merged");
        check(&mended).expect("the mended tree holds");
        assert!(decoded.list(root).expect("the root").shares_root_with(&mended), "the root asked twice is one mended tree");
        // What the mending made anew: against the nodes the table itself
        // decoded, the seam's path — a leaf or two and the nodes above
        // them — and no more.
        let mut held = HashSet::new();
        for entry in &decoded.nodes {
            held.insert(Arc::as_ptr(&entry.node));
        }
        let (leaves, inner) = made_anew(mended.root.as_ref().expect("a root"), &mut held);
        assert!((1..=3).contains(&leaves) && inner <= 2 * height, "across leaves: {across}: the mending made {leaves} leaves and {inner} inner nodes anew");
    }
    // A list with nothing unmerged is the table's own nodes, none made.
    let (bytes, roots, nodes) = written(&[&whole]);
    let mut decoded = read(&bytes).expect("the table decodes");
    let back = decoded.list(roots[0]).expect("the root");
    assert_eq!(nodes_among(&[&back]), nodes);
}

#[test]
fn a_seam_under_a_node_named_many_times_is_mended_once() {
    // A table may name one child many times, and so hold lists of more ispans
    // than it has entries for: a leaf, then a node of eight of that leaf,
    // then a node of eight of that node, and on. Where the leaf holds an
    // unmerged seam every node above it does, and the door mends each ONCE
    // — the leaf, then each node over it from its child's mended tree —
    // whatever number of times the list reaches it. A mend that walked the
    // list would build the leaf again for every time the root reaches it:
    // 4,096 times four levels up, and 8¹² times twelve. Twelve levels up
    // the list is past what an ispan-list may hold, and is refused — mended
    // once a node all the same, the judgment being the mended list's.
    placed(&(0..7).map(each).collect::<Vec<Ispan>>());
    let table = origins();
    let whole = each(1);
    let split = place_of(&whole);
    let mut leaf = vec![place_of(&each(0)), split.part(0, 1), split.part(1, 2)];
    leaf.extend((2..7).map(|k| place_of(&each(k))));
    assert_eq!(leaf.len(), MIN, "the premise: a leaf at the least a child holds");
    for levels in [4u32, 5, 12] {
        let mut nodes = vec![Written::Places(&leaf)];
        for level in 0..u64::from(levels) {
            nodes.push(Written::Inner(vec![level; MIN]));
        }
        let mut decoded = read(&table_of(&nodes)).expect("the table is read");
        decoded.balanced().expect("every node holds eight entries");
        // The list is the leaf's seven merged ispans, 8^levels times over.
        let leaves = 8usize.pow(levels);
        if 7 * leaves > MAX_LIST_ISPANS {
            assert_eq!(decoded.list(Root(Some(u64::from(levels)))).err(), Some(Refused::ListTooLong), "{levels} levels: {} ispans", 7 * leaves);
            assert_eq!(decoded.mends, u64::from(levels) + 1, "{levels} levels: refused for the price of its entries, each node holding the seam built again once");
            continue;
        }
        let mended = decoded.list(Root(Some(u64::from(levels)))).expect("the root");
        assert_eq!(decoded.mends, u64::from(levels) + 1, "{levels} levels: each node holding the seam is built again once");
        assert_eq!((mended.ispan_count(), mended.total_width()), (7 * leaves, Nat::from(14 * leaves)), "{levels} levels");
        assert_eq!(mended.point(&table, &n(3)), Some(whole.i_start.clone()), "the mended ispan stands where its two halves stood");
        assert_eq!(mended.point(&table, &mended.total_width()), Some(each(6).addr_at(&n(1))), "the last position of the last leaf");
        assert!(decoded.list(Root(Some(u64::from(levels)))).expect("the root").shares_root_with(&mended), "asked again, the one mended tree");
        // The mended tree shares as the table did: its nodes number with
        // the levels, never with the ispans.
        assert!(nodes_among(&[&mended]) <= 4 * (levels as usize + 1), "{levels} levels: {} nodes", nodes_among(&[&mended]));
        if levels == 4 {
            check(&mended).expect("the mended tree holds its invariants");
            assert!(mended.iter(&table).eq((0..leaves).flat_map(|_| (0..7).map(each)).collect::<Vec<_>>().iter()), "the ispan sequence, merged");
        }
    }
}

/// THE LIST CAP AT THE DOOR. A table can name a list of far more ispans than
/// it carries: one leaf of eight ispans, and twenty nodes each naming the node
/// before it eight times — the last twice — is a list of `2^61` ispans in
/// twenty-one entries, every node of it well made. The door reads the
/// twenty-one and refuses the list as it is taken, on the count its root
/// carries: no node is entered and no ispan read. A list of the same table
/// exactly at the cap is answered, and the next node up, eight times it,
/// refused; and of two lists an ispan apart, one at the cap and one an ispan past
/// it, the first is answered and the second refused.
#[test]
fn the_door_refuses_a_list_of_more_ispans_than_an_ispan_list_may_hold() {
    // The leaves are written as a writer writes them: each ispan the place a
    // list holds it as, its origin placed in the cell's table.
    let ispans: Vec<Ispan> = (0..17).map(each).collect();
    placed(&ispans);
    let ispans: Vec<Place> = ispans.iter().map(place_of).collect();
    // 2^61 ispans in twenty-one entries: node `k` holds 8^(k + 1) ispans.
    let mut vast = vec![Written::Places(&ispans[..8])];
    vast.extend((0..19u64).map(|below| Written::Inner(vec![below; 8])));
    vast.push(Written::Inner(vec![19; 2]));
    let mut table = read(&table_of(&vast)).expect("every node of the table is well made");
    assert_eq!((table.nodes.len(), table.nodes[20].node.count()), (21, 1usize << 61), "the premise: twenty-one entries naming 2^61 ispans");
    let entered = IspanList::nodes_entered();
    assert_eq!(table.list(Root(Some(20))).err(), Some(Refused::ListTooLong));
    assert_eq!((IspanList::nodes_entered(), table.mends), (entered, 0), "refused on the root's count: no node entered, nothing built again");
    assert_eq!(MAX_LIST_ISPANS, 8usize.pow(6), "the premise: the table's sixth node holds a list exactly at the cap");
    assert_eq!(table.list(Root(Some(5))).map(|list| list.ispan_count()), Ok(MAX_LIST_ISPANS), "a list at the cap is answered");
    assert_eq!(table.list(Root(Some(6))).err(), Some(Refused::ListTooLong), "eight times the cap");
    // Read through the door's own error, as a slice's decode meets it.
    assert_eq!(Refused::ListTooLong.to_string(), "node table: a list holds more ispans than an ispan-list may");
    // One ispan past the cap, and exactly at it: two leaves, of eight ispans
    // and of nine, and at each level a node of eight of the node below and
    // one of seven of it and the node an ispan longer.
    let mut near = vec![Written::Places(&ispans[..8]), Written::Places(&ispans[8..17])];
    for level in 0..4u64 {
        let (even, odd) = (2 * level, 2 * level + 1);
        near.push(Written::Inner(vec![even; 8]));
        near.push(Written::Inner([vec![even; 7], vec![odd]].concat()));
    }
    near.push(Written::Inner(vec![8; 8]));
    near.push(Written::Inner([vec![8; 7], vec![9]].concat()));
    let mut table = read(&table_of(&near)).expect("every node of the table is well made");
    assert_eq!((table.nodes[10].node.count(), table.nodes[11].node.count()), (MAX_LIST_ISPANS, MAX_LIST_ISPANS + 1), "the premise: the cap, and an ispan past it");
    let at_the_cap = table.list(Root(Some(10))).expect("a list at the cap decodes");
    assert_eq!((at_the_cap.ispan_count(), check(&at_the_cap)), (MAX_LIST_ISPANS, Ok(())));
    assert_eq!(table.list(Root(Some(11))).err(), Some(Refused::ListTooLong), "one ispan past the cap");
}

/// A table of rows spelled as the bytes spell them: for a leaf of places
/// the variant's index, 0, and each place's three words.
fn table_of_words(leaves: &[Vec<(u64, u64, u64)>]) -> Vec<u8> {
    bincode::serialize(&leaves.iter().map(|places| (0u32, places)).collect::<Vec<_>>()).expect("the rows encode")
}

/// A content position of document `doc` whose ordinal is any number.
fn at_ordinal(doc: u32, ordinal: Nat) -> Address {
    let comps = [1u32, 0, 1, 0, doc, 0, 1].map(n).into_iter().chain([ordinal]);
    skep_address::validate(skep_address::Tumbler::new(comps).expect("nonempty")).expect("a content address")
}

#[test]
fn the_door_refuses_a_place_no_fold_wrote() {
    // Each a body no fold wrote, one fault a body, and each a refusal by
    // name — never a place a read would later trip on, and never a panic.
    // The cell's table holds four origins.
    placed(&(0..4).map(each).collect::<Vec<Ispan>>());
    assert_eq!(origins().len(), 4);
    let read_words = |leaves: &[Vec<(u64, u64, u64)>]| {
        let bytes = table_of_words(leaves);
        std::panic::catch_unwind(|| read(&bytes).map(|_| ())).expect("the read panicked").map_err(|refused| refused.to_string())
    };
    assert_eq!(read_words(&[vec![(0, 1, 2), (3, 9, 1)]]), Ok(()), "the premise: places of held origins are read");
    for (what, place, refused) in [
        ("a handle one past the origins", (4, 1, 2), Refused::HandlePastTheOrigins),
        ("a handle no table holds", (u64::MAX, 1, 2), Refused::HandlePastTheOrigins),
        ("an ordinal of zero", (0, 0, 2), Refused::NotAPlace),
        ("a width of zero", (0, 1, 0), Refused::NotAPlace),
        ("an ordinal and a width of zero", (0, 0, 0), Refused::NotAPlace),
        ("a reach of exactly 2^64", (0, u64::MAX, 1), Refused::NotAPlace),
        ("a reach of exactly 2^64, the other way", (0, 1, u64::MAX), Refused::NotAPlace),
        ("two words whose sum wraps", (0, u64::MAX, u64::MAX), Refused::NotAPlace),
    ] {
        assert_eq!(read_words(&[vec![(1, 1, 2), place]]), Err(refused.to_string()), "{what}");
        assert_eq!(read_words(&[vec![place]]), Err(refused.to_string()), "{what}, alone in its leaf");
    }
    assert_eq!(read_words(&[vec![(0, u64::MAX - 1, 1)]]), Ok(()), "a reach of 2^64 - 1 is a place");
    // Read beside no origins at all, every handle is past them.
    assert_eq!(
        read_beside(&table_of_words(&[vec![(0, 1, 2)]]), &Origins::default()).err().map(|refused| refused.to_string()),
        Some(Refused::HandlePastTheOrigins.to_string())
    );
    // A whole ispan whose origin is not among the origins: a fold mints an
    // ispan's origin as it places the ispan, whether the ispan fits or not, so
    // no fold wrote the row — fitting, or wider than a word.
    let foreign = [ispan(&at_doc(77, 1), 2), Ispan::new(at_doc(78, 1), Nat::from(1u8) << 70usize).expect("an ispan")];
    for row in [&foreign[..1], &foreign[1..]] {
        assert_eq!(refusal(&table_of(&[Written::Whole(row)])), Refused::OriginNotHeld.to_string());
    }
    assert_eq!(origins().len(), 4, "the door added no origin to read them");
}

#[test]
fn a_row_of_whole_ispans_that_all_fit_is_read_back_as_the_places_a_fold_holds() {
    // A row of whole ispans every one of which fits a place is no fold's: a
    // fold holds such ispans as a leaf of places. The door reads the row and
    // answers that leaf — each origin looked up, none added — so the list
    // is the one the same ispans build, in form as in ispans, and writes the
    // rows that list writes. A row holding one ispan too wide for a place
    // stands whole, as written.
    let ispans: Vec<Ispan> = (0..12).map(each).collect();
    let canonical = of(ispans.clone());
    let table_origins = origins();
    let (canonical_bytes, canonical_roots, _) = written(&[&canonical]);
    let whole_row = table_of(&[Written::Whole(&ispans)]);
    assert_ne!(whole_row, canonical_bytes, "the premise: another row for the same ispans");
    let mut decoded = read(&whole_row).expect("a row of whole ispans is read");
    let mended = decoded.list(Root(Some(0))).expect("the root");
    decoded.balanced().expect("a root alone");
    assert_eq!(decoded.mends, 0, "read as its leaf at once: nothing is built again");
    assert!(same(&mended, &canonical));
    assert_eq!((mended.held_whole(), check(&mended)), (0, Ok(())), "a leaf of places, as a fold holds the ispans");
    assert_eq!(written(&[&mended]), (canonical_bytes.clone(), canonical_roots.clone(), 1), "written again, the rows a fold's list writes");
    assert!(origins().same_as(&table_origins), "no origin added");
    // One ispan of the row wider than a word: the row is the leaf, whole.
    let mut with_a_wide_ispan = ispans.clone();
    with_a_wide_ispan[5] = Ispan::new(at_doc(10, 500), Nat::from(1u8) << 70usize).expect("an ispan");
    let wide = of(with_a_wide_ispan.clone());
    assert_eq!(wide.held_whole(), 12, "the premise: the builder holds that leaf whole");
    let (wide_bytes, wide_roots, _) = written(&[&wide]);
    assert_eq!(wide_bytes, table_of(&[Written::Whole(&with_a_wide_ispan)]), "the writer writes it as its ispans");
    let mut decoded = read(&wide_bytes).expect("the row is read");
    let back = decoded.list(wide_roots[0]).expect("the root");
    assert!(same(&back, &wide) && back.held_whole() == 12 && check(&back).is_ok());
    assert_eq!(written(&[&back]).0, wide_bytes, "read and written again, the same row");
    // A seam between a place and a whole ispan across two leaves — the place
    // reaching the last word, the whole ispan opening past it — is read
    // unmerged and mended into the one ispan the two are, once.
    let low = Ispan::new(at_ordinal(10, (Nat::from(1u8) << 64usize) - n(10)), n(5)).expect("an ispan");
    let high = Ispan::new(at_ordinal(10, (Nat::from(1u8) << 64usize) - n(5)), n(5)).expect("an ispan");
    let first: Vec<Place> = (0..7).map(|k| place_of(&each(k))).chain([place_of(&low)]).collect();
    let second: Vec<Ispan> = std::iter::once(high.clone()).chain((20..27).map(each)).collect();
    let apart = table_of(&[Written::Places(&first), Written::Whole(&second), Written::Inner(vec![0, 1])]);
    let mut decoded = read(&apart).expect("an unmerged seam is read");
    let joined = decoded.list(Root(Some(2))).expect("the root");
    decoded.balanced().expect("two leaves of eight under a root");
    assert_eq!(decoded.mends, 1, "the node over the seam is built again, once");
    assert_eq!((joined.ispan_count(), check(&joined)), (15, Ok(())), "the two halves are one ispan");
    let whole = Ispan::new(low.i_start.clone(), n(10)).expect("an ispan");
    assert!(joined.iter(&table_origins).any(|ispan| ispan == whole), "the ispan the place and the whole ispan make together");
}

#[test]
fn one_ispan_sequence_reached_as_places_and_through_a_wide_ispan_cut_back_is_one_entry() {
    // The form follows the content: a list built of sixteen ispans that fit,
    // and a list that held an ispan wider than a word in the sixteenth's stead
    // and was cut back to the same sixteen, hold one leaf of places each —
    // equal leaves, so one entry of the table, one root id, and the bytes
    // the first list writes alone.
    let ispans: Vec<Ispan> = (0..16).map(each).collect();
    let as_places = of(ispans.clone());
    let mut through_a_wide_ispan = ispans.clone();
    let wide = Ispan::new(ispans[15].i_start.clone(), Nat::from(1u8) << 70usize).expect("an ispan");
    through_a_wide_ispan[15] = wide;
    let held_wide = of(through_a_wide_ispan);
    assert_eq!(held_wide.held_whole(), 16, "the premise: the leaf held whole while its last ispan was wide");
    // The first fifteen ispans hold thirty positions; the wide ispan is cut
    // back to the two the sixteenth holds.
    let cut_back = held_wide.remove_range(&origins(), &n(33), &((Nat::from(1u8) << 70usize) - n(2)));
    assert!(same(&cut_back, &as_places) && !cut_back.shares_root_with(&as_places), "one ispan sequence, two trees");
    assert_eq!(cut_back.held_whole(), 0, "cut back to ispans that fit, the leaf is places again");
    let (alone, _, nodes_alone) = written(&[&as_places]);
    let (both, roots, nodes_both) = written(&[&as_places, &cut_back]);
    assert_eq!((nodes_both, roots[0]), (nodes_alone, roots[1]), "the second list adds no entry and is the first's root");
    assert_eq!(both, alone, "and the table is the bytes the first list writes alone");
}
