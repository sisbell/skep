//! The store's form, held by count: what a link's slots and an endset's
//! spans ask of the heap and keep, the bytes a link and a board's `links`
//! section are written as, what a clone and a deposit ask, how many
//! allocations hold a link's address and a type endset, what the links
//! map keeps live a link, and what a count the bytes do not carry costs the
//! decode that refuses it. Every figure here is a count — of blocks or
//! bytes from the binary's allocator (`heap`), of written bytes under the
//! checkpoint's codec, of entries, or of the places a value stands; none is
//! a time.

use std::collections::{BTreeMap, BTreeSet};

use bincode::Options;
use skep_address::{Address, Span, Tumbler};
use skep_kernel::Kernel;
use skep_links::{enc, Endset, HasLinks, Link, LinkRec, LinkState, Pattern, SlotArg, View, FROM, TO, TYPE};
use tempfile::tempdir;

use crate::common::*;
use crate::heap::{blocks, freed_by_dropping, heap_bytes, requested};
use crate::measure::{
    board_links, board_world, codec, deposit_record, digest, document_spans, documents_for, folded, journaled_at,
    links_section, passage_slots, write_board, Shape,
};

/// `text`'s hex digits as bytes, its spaces and line breaks apart.
fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len().is_multiple_of(2), "a byte is two hex digits");
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex digits"))
        .collect()
}

/// `bytes` as hex digits, sixteen bytes a line.
fn hex(bytes: &[u8]) -> String {
    bytes
        .chunks(16)
        .map(|line| line.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A span of one-component tumblers: `[start]` wide `[width]`.
fn short(start: u32, width: u32) -> Span {
    Span::new(t(&[start]), t(&[width])).expect("a one-component span")
}

/// A link of three endsets of no span, one span and two spans.
fn a_link_of_three() -> Link {
    Link::triple(Endset::empty(), Endset::from_spans([short(5, 1)]), Endset::from_spans([short(7, 2), short(9, 3)]))
}

/// A link of four slots: one span, no span, one span, one span.
fn a_link_of_four() -> Link {
    Link::new([
        Endset::from_spans([short(1, 1)]),
        Endset::empty(),
        Endset::from_spans([short(2, 1)]),
        Endset::from_spans([short(3, 1)]),
    ])
    .expect("four slots are past the floor")
}

/// The bytes [`a_link_of_three`] is written as under the checkpoint's codec.
///
/// A line a count or a span: the slot count; then each endset its span count
/// and, indented, each span's start and its width. A slot count and a span
/// count are the codec's, eight bytes, least byte first. A tumbler is M1's
/// written form: the count of its components and then each component, every
/// one a single byte here, as a number under 128 is written.
const A_LINK_OF_THREE: &str = "\
    03 00 00 00 00 00 00 00 \
    00 00 00 00 00 00 00 00 \
    01 00 00 00 00 00 00 00 \
        01 05  01 01 \
    02 00 00 00 00 00 00 00 \
        01 07  01 02 \
        01 09  01 03";

/// The bytes [`a_link_of_four`] is written as.
const A_LINK_OF_FOUR: &str = "\
    04 00 00 00 00 00 00 00 \
    01 00 00 00 00 00 00 00 \
        01 01  01 01 \
    00 00 00 00 00 00 00 00 \
    01 00 00 00 00 00 00 00 \
        01 02  01 01 \
    01 00 00 00 00 00 00 00 \
        01 03  01 01";

#[test]
fn a_link_is_written_as_its_slot_count_and_each_slots_span_sequence() {
    // The written form of a link, spelled out byte for byte for two values
    // that between them hold an endset of no span, of one and of two, and a
    // fourth slot: what a checkpoint's `links` section and a journal's
    // deposit record carry for each link. A container that wrote its slots
    // or its spans otherwise — without their count, or with a count of its
    // own beside it — moves these bytes; and a decode that read them into
    // another value fails the read back.
    for (what, link, pinned) in [
        ("three endsets of 0, 1 and 2 spans", a_link_of_three(), A_LINK_OF_THREE),
        ("four slots", a_link_of_four(), A_LINK_OF_FOUR),
    ] {
        let written = codec().serialize(&link).expect("a link encodes");
        assert_eq!(hex(&written), hex(&unhex(pinned)), "{what}: the bytes a link is written as");
        let read: Link = codec().deserialize(&unhex(pinned)).expect("the pinned bytes decode");
        assert_eq!(read, link, "{what}: the pinned bytes read back as the link");
        // An endset alone is its span sequence: the bytes it has inside the
        // link, which begin after the slot count.
        let mut within = 8;
        for endset in link.slots() {
            let alone = codec().serialize(endset).expect("an endset encodes");
            assert_eq!(written[within..within + alone.len()], alone[..], "{what}: an endset is written alone as it is in its link");
            let back: Endset = codec().deserialize(&alone).expect("an endset decodes");
            assert_eq!(&back, endset);
            // And an endset is its span count and then each span as M1
            // writes one, whatever form M1 gives a tumbler.
            let spans: Vec<&Span> = endset.spans().collect();
            let mut parts = codec().serialize(&(spans.len() as u64)).expect("a count encodes");
            for span in spans {
                parts.extend(codec().serialize(span).expect("a span encodes"));
            }
            assert_eq!(alone, parts, "{what}: an endset is its span count and each span's own bytes");
            within += alone.len();
        }
        assert_eq!(within, written.len(), "{what}: the link is its slot count and its endsets, and nothing more");
    }
}

// ───────────────────────── the blocks a value asks for ─────────────────────────

/// The two counts a shared block carries ahead of its elements.
const COUNTS: usize = 2 * std::mem::size_of::<usize>();

#[test]
fn a_links_slots_and_an_endsets_spans_ask_one_block_of_exactly_their_length() {
    // A link's slots: one block, its two counts and its endsets, whether
    // built as a triple or at a wider arity — never a block with room for
    // more slots than the link has.
    let (endset, span) = (std::mem::size_of::<Endset>(), std::mem::size_of::<Span>());
    let (from, to, ty) = passage_slots();
    let (link, sized) = blocks(move || Link::triple(from, to, ty));
    assert_eq!(sized.asked, [(COUNTS + 3 * endset, 1)], "a triple asks one block for its three endsets");
    assert_eq!(sized.given, [], "and gives none back: nothing is gathered first");
    assert_eq!(freed_by_dropping(link) as usize, COUNTS + 3 * endset + three_passage_endsets(), "and holds what it asked");
    for arity in [4usize, 5] {
        let slots: Vec<Endset> = (0..arity).map(|_| Endset::empty()).collect();
        let moved_in = slots.capacity() * endset;
        let (link, sized) = blocks(move || Link::new(slots).expect("an arity past the floor"));
        assert_eq!(sized.asked, [(COUNTS + arity * endset, 1)], "{arity} slots ask one block of {arity} endsets");
        assert_eq!(sized.given, [(moved_in, 1)], "the sequence moved in is given back");
        assert_eq!(link.arity(), arity);
    }

    // An endset of no span asks nothing, however it is made.
    let nothing: [fn() -> Endset; 4] = [
        Endset::empty,
        Endset::default,
        || Endset::from_spans(Vec::new()),
        || document_spans(3).into_iter().filter(|_| false).collect(),
    ];
    for (i, make) in nothing.into_iter().enumerate() {
        let (empty, bytes) = heap_bytes(make);
        assert!(empty.is_empty());
        // The last builds its three spans first, and asks for those alone.
        let built_first = if i == 3 { heap_bytes(|| document_spans(3)).1 } else { 0 };
        assert_eq!(bytes, built_first, "an endset of no span asks the heap for nothing (form {i})");
    }

    // An endset of spans: one block, its two counts and its spans, at every
    // count from one to a slot's budget.
    for count in [1usize, 2, 13, 16, 64, 4096] {
        let spans = document_spans(count);
        let (want, moved_in) = (spans.clone(), spans.capacity() * span);
        let (built, sized) = blocks(move || Endset::from_spans(spans));
        assert_eq!(sized.asked, [(COUNTS + count * span, 1)], "{count} spans ask one block of {count} spans");
        assert_eq!(sized.given, [(moved_in, 1)], "the sequence moved in is given back");
        assert_eq!(built.spans().cloned().collect::<Vec<Span>>(), want, "and the spans are the ones given, in order");
    }
}

/// The bytes the three endsets of [`passage_slots`] hold: a block of one
/// span each, and each span's two tumblers.
fn three_passage_endsets() -> usize {
    let (from, to, ty) = passage_slots();
    (freed_by_dropping(from) + freed_by_dropping(to) + freed_by_dropping(ty)) as usize
}

// ───────────────────────── what a clone and a deposit ask ─────────────────────────

/// Where a value's first element stands: one address for every holder of
/// one block.
fn standing<T>(first: Option<&T>) -> usize {
    first.map_or(0, |element| std::ptr::from_ref(element) as usize)
}

/// A store of `links` passage links, folded without a kernel, and the
/// address its next link takes.
fn passage_store(links: u32) -> (LinkState, Address) {
    (folded(&board_links(Shape::P, links, documents_for(links))), la(links + 1))
}

#[test]
fn a_clone_of_a_link_or_an_endset_shares_its_block_and_asks_nothing() {
    // The store clones a link wherever its map copies a node, and a reader
    // clones one to keep it: each is a count moved on the block the value
    // already holds.
    let (from, to, ty) = passage_slots();
    let link = Link::triple(from, to, ty);
    let (copy, bytes) = heap_bytes(|| link.clone());
    assert_eq!(bytes, 0, "a link's clone asks the heap for nothing");
    assert_eq!(standing(copy.slots().next()), standing(link.slots().next()), "and holds the same slots");
    for count in [0usize, 1, 2, 13, 64] {
        let endset = Endset::from_spans(document_spans(count));
        let (copy, bytes) = heap_bytes(|| endset.clone());
        assert_eq!(bytes, 0, "an endset's clone asks the heap for nothing ({count} spans)");
        assert_eq!(standing(copy.spans().next()), standing(endset.spans().next()), "and holds the same spans ({count} spans)");
        assert_eq!(copy, endset);
    }

    // The readers that hand a stored value on. A link read is a view,
    // which asks nothing; its type slot is the held endset itself, lent;
    // and a typed read's tuples carry the stored link's own two ends, so a
    // tuple asks the heap for neither end and a copy of one for its address
    // alone.
    let (store, _) = passage_store(64);
    let first = la(1);
    let (stored, bytes) = heap_bytes(|| store.readlink(&first));
    assert_eq!(bytes, 0, "a link read asks the heap for nothing");
    let stored = stored.expect("the store's first link");
    let (again, bytes) = heap_bytes(|| store.readlink(&first).expect("resident").type_slot());
    assert_eq!(bytes, 0, "nor does its type slot, read");
    assert_eq!(standing(again.spans().next()), standing(stored.type_slot().spans().next()), "which is the held endset itself");
    let ty = stored.type_slot().clone();
    let query = stored.from_slot().to_endset();
    let observed = store.observe(&ty, Pattern::default(), View::Active);
    let stabbed = store.stab_typed(&ty, FROM, &query, View::Active);
    assert!(!observed.is_empty() && !stabbed.is_empty(), "both reads answer tuples");
    for tuple in observed.iter().chain(&stabbed) {
        let at = store.readlink(&tuple.addr).expect("a tuple names a stored link");
        assert_eq!((tuple.from.view(), tuple.to.view()), (at.from_slot(), at.to_slot()), "a tuple's ends are its link's");
        let (ends, bytes) = heap_bytes(|| (tuple.from.clone(), tuple.to.clone()));
        assert_eq!(bytes, 0, "a copy of a tuple's two ends asks the heap for nothing");
        assert_eq!(ends, (tuple.from.clone(), tuple.to.clone()));
        let (copy, asked, _) = requested(|| tuple.clone());
        assert_eq!(asked, 1, "and a copy of the tuple for one block, its address");
        assert_eq!(&copy, tuple);
    }
    // A link read and kept is the link deposited, whole.
    let kept = store.readlink(&first).map(|link| link.to_link()).expect("resident");
    assert_eq!(stored, kept, "a view equals the link it stands for");
    assert_eq!(kept.type_slot(), &ty);
    // A snapshot of the slice shares everything: the map, every hint and
    // the span index's slot indexes, which stand inline.
    let (_, bytes) = heap_bytes(|| store.clone());
    assert_eq!(bytes, 0, "a clone of the slice asks the heap for nothing");
}

/// The most bytes, and the most blocks, one deposit's fold may ask of the
/// heap at the two stores below.
///
/// A deposit copies the path to where it lands — one node of the map and of
/// each hint set it touches for each level of its tree — so what it asks
/// grows with a tree's depth and never with the links the store holds: a
/// passage link folded into a thousand links asks 71,240 bytes in 52
/// blocks, and into ten thousand, where the trees stand a level deeper,
/// 102,432 to 104,592 bytes in 61 to 63 blocks — the spread a hashed hint's
/// own layout, which differs a process. Nearly all of it is the nodes
/// copied; the link itself is its block of slots and a block of places an
/// end. The bounds stand a tenth and a fifth above the most seen. A fold
/// that copied each link's address into every node it copies asks some 250
/// blocks; one whose stored link copied its slots at every copy of a node, a
/// block for each of the seventy to eighty links a path's nodes hold; one
/// that built the map anew, a node for every 32 links.
const DEPOSIT_MOST: (u64, u64) = (115_000, 75);

#[test]
fn a_deposit_asks_for_the_path_it_copies_whatever_the_store_holds() {
    let (_, _, ty) = passage_slots();
    for links in [1_000u32, 10_000] {
        let (store, next) = passage_store(links);
        let value = Link::triple(Endset::from_spans([iext(1, 17)]), skep_links::enc([&doc(2)]), ty.clone());
        let record = deposit_record(&next, &value);
        let (after, sized) = blocks(|| store.apply_link(&record));
        eprintln!(
            "store_form: a deposit into {links} links asks {} B in {} blocks: {}",
            sized.asked_bytes(),
            sized.asked_blocks(),
            sized.asked_text()
        );
        assert!(
            sized.asked_bytes() <= DEPOSIT_MOST.0 && sized.asked_blocks() <= DEPOSIT_MOST.1,
            "a deposit into {links} links asks {} B in {} blocks, past {DEPOSIT_MOST:?}: {}",
            sized.asked_bytes(),
            sized.asked_blocks(),
            sized.asked_text()
        );
        assert_eq!(after.readlink(&next).map(|link| link.to_link()), Some(value), "and the deposit is read back");
        assert!(store.readlink(&next).is_none(), "from the state it made, never the one it was folded from");
    }
}

// ───────────────────────── a board's written bytes and live bytes ─────────────────────────

/// A board of `links` links of `shape`, written through a kernel that
/// journals nothing, as the world its commits left.
fn board(shape: Shape, links: u32) -> World {
    let documents = documents_for(links);
    let k = kernel_over(board_world(documents));
    write_board(&k, shape, links, documents);
    let world = k.snapshot().world().clone();
    drop(k);
    world
}

/// `slice` as an open makes it from a checkpoint: written under the
/// checkpoint's codec, read back, and its hints rebuilt.
fn opened(slice: &LinkState) -> LinkState {
    let decoded: LinkState = codec().deserialize(&links_section(slice)).expect("the section decodes");
    decoded.rebuild_derived()
}

/// The bytes the links map alone gives back a link: the slice taken apart
/// and its map dropped first, every hint set still standing.
fn map_bytes_a_link(slice: LinkState) -> f64 {
    let held = slice.match_links(&[], View::Audit).len();
    let mut parts = slice.into_parts();
    let at = parts.iter().position(|(name, _, _)| *name == "links").expect("the map is a part of the slice");
    let (_, _, map) = parts.swap_remove(at);
    let boxed = std::mem::size_of_val(&*map) as i64;
    let freed = freed_by_dropping(map) - boxed;
    freed as f64 / held as f64
}

/// What a board is held to: the length and digest of its `links` section,
/// and the most bytes its map alone may keep a link.
///
/// The map keeps 241 to 242 bytes a passage link, and 567 a link of the
/// commits of eighteen, at either size, as built and as opened — figures
/// of the links alone, the same every run — and the bounds stand a
/// thirtieth above. A passage link's two ends are a place each, thirty-two
/// bytes behind a block's two counts, beside the link's own block of slots
/// and its entry in the map's nodes; a link of the commits of eighteen holds
/// a place for each of its thirteen or sixteen documents. A map that held
/// each end whole, every span two tumblers, keeps 882 bytes a passage link
/// and 3,924 a link of the commits of eighteen.
struct Held {
    shape: Shape,
    section: (usize, u64),
    map_most: f64,
}

/// The two boards the cells below hold, at a thousand links: passage links,
/// and commits of eighteen whose `to` slots hold thirteen and sixteen spans.
const A_THOUSAND: [Held; 2] = [
    Held { shape: Shape::P, section: (90_581, 0xe9c2_7f45_5b6c_a1c5), map_most: 250.0 },
    Held { shape: Shape::T, section: (223_817, 0xd735_7d69_5e8b_a1bf), map_most: 585.0 },
];

/// The same two at ten thousand links, where the map stands three nodes
/// deep.
const TEN_THOUSAND: [Held; 2] = [
    Held { shape: Shape::P, section: (919_492, 0xd451_d35c_19a2_3503), map_most: 250.0 },
    Held { shape: Shape::T, section: (2_335_085, 0x66a7_8291_92e8_9e0f), map_most: 585.0 },
];

/// Holds each board of `links` links, written through a kernel, to its
/// pinned `links` section and to the links [`board_links`] names for it.
fn hold_written_boards(links: u32, boards: &[Held; 2]) {
    for Held { shape, section: pinned, .. } in boards {
        let world = board(*shape, links);
        let section = links_section(world.links());
        assert_eq!((section.len(), digest(&section)), *pinned, "{shape:?} {links}: the links section's bytes");
        let named = folded(&board_links(*shape, links, documents_for(links)));
        assert!(links_section(&named) == section, "{shape:?} {links}: the links named for the board are the links its writes deposit");
        let again: World = codec().deserialize(&codec().serialize(&world).expect("the world encodes")).expect("the body decodes");
        let again = skep_kernel::WorldState::rebuild_derived(again).expect("this world's rebuild never refuses");
        assert!(links_section(again.links()) == section, "{shape:?} {links}: an opened board writes the section it read");
    }
}

/// The bytes of each board's `links` section are pinned by length and
/// digest: they are a function of the links deposited, whatever container
/// holds a link's slots, an endset's spans or the map's keys. And the links
/// the cells below fold without a kernel are the links these writes deposit.
#[test]
fn a_board_written_through_a_kernel_writes_its_pinned_links_section() {
    hold_written_boards(1_000, &A_THOUSAND);
}

/// The same at ten thousand links.
#[test]
#[ignore = "boards of ten thousand links through a kernel - gate-full only"]
fn a_board_of_ten_thousand_links_written_through_a_kernel_writes_its_pinned_links_section() {
    hold_written_boards(10_000, &TEN_THOUSAND);
}

/// Holds each board of `links` links, folded, to its pinned section and to
/// the bytes its map may keep a link: the section the links write is the
/// pinned one, as built and as opened, and the map is weighed — the bytes
/// it alone gives back a link, under a bound, and as an open makes it
/// within a hundredth of as the fold left it. Every board is weighed before
/// any is judged, so a miss names them all.
fn hold_the_maps(links: u32, boards: &[Held; 2]) {
    let mut weighed = Vec::new();
    let mut past = Vec::new();
    for Held { shape, section: pinned, map_most } in boards {
        let built = folded(&board_links(*shape, links, documents_for(links)));
        let section = links_section(&built);
        assert_eq!((section.len(), digest(&section)), *pinned, "{shape:?} {links}: the links section's bytes");
        let reopened = opened(&built);
        assert!(links_section(&reopened) == section, "{shape:?} {links}: an opened slice writes the section it read");
        drop(section);
        let (built, again) = (map_bytes_a_link(built), map_bytes_a_link(reopened));
        weighed.push(format!("{shape:?} {links}: {built:.1} B a link as built, {again:.1} B as opened"));
        if built > *map_most {
            past.push(format!("{shape:?} {links}: {built:.1} B a link as built is past {map_most}"));
        }
        if (again - built).abs() > built / 100.0 {
            past.push(format!("{shape:?} {links}: {again:.1} B a link as opened is more than a hundredth from {built:.1} as built"));
        }
    }
    eprintln!("store_form: the links map keeps: {}", weighed.join("; "));
    assert!(past.is_empty(), "the links map keeps more than its links hold: {}; weighed: {}", past.join("; "), weighed.join("; "));
}

#[test]
fn the_links_map_keeps_what_its_links_hold_and_writes_the_pinned_section() {
    hold_the_maps(1_000, &A_THOUSAND);
}

/// The same at ten thousand links, where the map stands three nodes deep.
#[test]
#[ignore = "boards of ten thousand links folded and weighed - gate-full only"]
fn the_links_map_of_ten_thousand_links_keeps_what_its_links_hold_and_writes_the_pinned_section() {
    hold_the_maps(10_000, &TEN_THOUSAND);
}

// ───────────────────────── a link's address, held once ─────────────────────────

/// Where the slice holds each link's own address: by link, the structures
/// holding it, and under each the places it stands there.
fn held_addresses(links: &LinkState) -> BTreeMap<Tumbler, BTreeMap<&'static str, BTreeSet<usize>>> {
    let mut held: BTreeMap<Tumbler, BTreeMap<&'static str, BTreeSet<usize>>> = BTreeMap::new();
    links.each_held_address(&mut |holder, address| {
        held.entry(address.clone()).or_default().entry(holder).or_default().insert(std::ptr::from_ref(address) as usize);
    });
    held
}

/// Holds every link of `links` to one allocation of its address: the map's
/// key, its typed slice's entry and every filing of the span index stand at
/// one place, and so does each of `named`, a link with the further structure
/// that must hold it.
fn hold_each_address_to_one_allocation(links: &LinkState, named: &[(&Address, &'static str)], when: &str) {
    let held = held_addresses(links);
    let every = links.match_links(&[], View::Audit);
    assert_eq!(held.len(), every.len(), "{when}: every link's address is held, and no other");
    for at in every.iter() {
        let holders = &held[at.tumbler()];
        for holder in ["links", "type_slices", "spanfilade"] {
            assert!(holders.contains_key(holder), "{when}: {holder} holds {at}");
        }
        let places: BTreeSet<usize> = holders.values().flatten().copied().collect();
        assert_eq!(places.len(), 1, "{when}: {at} is held at one allocation, by {:?}", holders.keys().collect::<Vec<_>>());
    }
    for (at, holder) in named {
        assert!(held[at.tumbler()].contains_key(holder), "{when}: {holder} holds {at}");
    }
}

#[test]
fn a_links_address_is_one_allocation_shared_by_the_map_and_every_hint_that_names_it() {
    // One link of each kind the fold files apart: a passage link, a link of
    // many targets, an idempotent tuple (the dedup hint), two tuples and the
    // claim that one supersedes the other (the supersession edge), and a
    // retraction (the record under its root) — written through a journaled
    // kernel, read as the commits left them, and again as an open makes
    // them from a checkpoint.
    let dir = tempdir().expect("a directory for the board");
    let k = Kernel::<World>::open(journaled_at(dir.path()), genesis_world()).expect("the board opens");
    seed_content(&k, &doc1(), 40);
    let w = writer(&k);
    let (passage, _) = w
        .makelink(
            P1,
            &doc1(),
            SlotArg::Resolve(vec![spec(&doc1(), 1, 1, 16)]),
            SlotArg::Addrs(vec![doc2()]),
            SlotArg::Addrs(vec![unregistered_ta(1)]),
        )
        .expect("a passage link");
    let (many, _) = w
        .makelink(
            P1,
            &doc2(),
            SlotArg::Addrs(vec![]),
            SlotArg::Addrs((1..=13).map(ca).collect()),
            SlotArg::Addrs(vec![unregistered_ta(2)]),
        )
        .expect("a link of many targets");
    let emitted = w.emit(P1, &doc1(), &pred_def_ty(), &ca(1), &[]).expect("an idempotent tuple").fresh();
    let old = w.emit(P1, &doc1(), &pred_stable_ty(), &ca(3), &[]).expect("a tuple").fresh();
    let new = w.emit(P1, &doc1(), &pred_stable_ty(), &ca(4), &[]).expect("a second").fresh();
    let claim = w.assert_sup(P1, &doc1(), &old, &new).expect("a claim").fresh();
    let retraction = w.nullify(P1, &doc2(), &old).expect("a retraction").fresh();
    let named = [
        (&emitted, "dedup"),
        (&old, "dedup"),
        (&claim, "dedup"),
        (&claim, "sup_fwd"),
        (&retraction, "dedup"),
        (&retraction, "retractions"),
    ];
    let reads = |links: &LinkState| {
        (
            [&passage, &many, &emitted, &old, &new, &claim, &retraction].map(|at| links.readlink(at).map(|link| link.to_link())),
            links.succs(&supersedes_ty(), &old),
            links.retractions_of(&old).collect::<Vec<_>>(),
            links.type_slice(&pred_stable_ty(), View::Active),
            links.stab(TO, &enc([&ca(7)]), View::Audit),
            links.homes(),
        )
    };
    let snap = k.snapshot();
    hold_each_address_to_one_allocation(snap.world().links(), &named, "as the commits left it");
    let live = reads(snap.world().links());
    assert_eq!(live.1, std::slice::from_ref(&new));
    assert_eq!(live.2, std::slice::from_ref(&retraction));
    assert_eq!(live.4.iter().collect::<Vec<_>>(), [&many]);
    drop(snap);
    k.checkpoint().expect("a checkpoint");
    drop(k);
    let k = Kernel::<World>::open(journaled_at(dir.path()), genesis_world()).expect("the board opens again");
    let snap = k.snapshot();
    hold_each_address_to_one_allocation(snap.world().links(), &named, "as an open makes it");
    assert_eq!(reads(snap.world().links()), live, "an opened board reads as the live one did");
}

// ───────────────────────── a type endset, held once ─────────────────────────

/// How the slice holds its links' type endsets: how many links, the
/// distinct values among their type slots, the distinct places those slots'
/// spans stand, and the places the held copies' spans stand.
struct TypeEndsets {
    links: usize,
    values: BTreeSet<Vec<String>>,
    storages: BTreeSet<usize>,
    held: BTreeSet<usize>,
}

/// An endset's value, spelled: each span's start and width.
fn spelled(endset: &Endset) -> Vec<String> {
    endset.spans().map(|span| format!("{}+{}", span.start(), span.width())).collect()
}

fn type_endsets(links: &LinkState) -> TypeEndsets {
    let every = links.match_links(&[], View::Audit);
    let slots: Vec<&Endset> = every.iter().map(|at| links.readlink(at).expect("a matched link reads").type_slot()).collect();
    let mut held = BTreeSet::new();
    let mut held_entries = 0;
    links.each_held_type(&mut |endset| {
        held_entries += 1;
        held.insert(standing(endset.spans().next()));
    });
    assert_eq!(held.len(), held_entries, "each held type endset stands at a place of its own");
    TypeEndsets {
        links: every.len(),
        values: slots.iter().map(|endset| spelled(endset)).collect(),
        storages: slots.iter().map(|endset| standing(endset.spans().next())).collect(),
        held,
    }
}

/// Holds `links` to one stored copy of each distinct type endset: as many
/// storages as values, `values` of them, each the held copy.
fn hold_to_one_copy_a_value(links: &LinkState, values: usize, when: &str) {
    let found = type_endsets(links);
    assert_eq!(found.values.len(), values, "{when}: the distinct type endset values among {} links", found.links);
    assert_eq!(found.storages.len(), values, "{when}: one stored copy a distinct value, among {} links", found.links);
    assert_eq!(found.storages, found.held, "{when}: every link's type slot is the held copy of its value");
}

/// Deposits a link typed by the endset of `ty`'s addresses, in that order,
/// from doc1's `from`-th position to doc2.
fn typed(k: &Kernel<World>, from: u32, ty: &[Address]) -> Address {
    writer(k)
        .makelink(P1, &doc1(), SlotArg::Addrs(vec![ca(from)]), SlotArg::Addrs(vec![doc2()]), SlotArg::Addrs(ty.to_vec()))
        .expect("a typed deposit")
        .0
}

#[test]
fn every_link_of_one_type_endset_value_holds_the_one_stored_copy() {
    let k = kernel();
    // Twenty-four links of three type values: three stored copies.
    let mut written: Vec<(Address, Endset)> = Vec::new();
    for i in 0..24u32 {
        let ty = unregistered_ta(1 + i % 3);
        written.push((typed(&k, 1 + i, std::slice::from_ref(&ty)), enc([&ty])));
    }
    hold_to_one_copy_a_value(k.snapshot().world().links(), 3, "twenty-four links of three types");
    // A deposit of a held value adds no copy; of a new value, one.
    written.push((typed(&k, 30, &[unregistered_ta(1)]), enc([&unregistered_ta(1)])));
    hold_to_one_copy_a_value(k.snapshot().world().links(), 3, "a deposit of a held value");
    written.push((typed(&k, 31, &[unregistered_ta(4)]), enc([&unregistered_ta(4)])));
    hold_to_one_copy_a_value(k.snapshot().world().links(), 4, "a deposit of a new value");
    // A held copy is taken for an equal value, never for an equal class:
    // two endsets naming the same two types in two orders are one class and
    // two values, and so two stored copies, each shared by its own links.
    let pair = [unregistered_ta(5), unregistered_ta(6)];
    let reversed = [unregistered_ta(6), unregistered_ta(5)];
    assert_eq!(skep_links::coverage_class(&enc(&pair)), skep_links::coverage_class(&enc(&reversed)));
    for (from, ty) in [(32, &pair), (33, &reversed), (34, &pair), (35, &reversed)] {
        written.push((typed(&k, from, ty), enc(ty)));
    }
    hold_to_one_copy_a_value(k.snapshot().world().links(), 6, "two values of one class");

    // A snapshot taken before a deposit reads every type slot as it did,
    // and holds the copies it held, whatever is deposited after it.
    let before = k.snapshot();
    let held_before = type_endsets(before.world().links());
    let slots_before: Vec<(Vec<String>, usize)> = written
        .iter()
        .map(|(at, _)| {
            let ty = before.world().links().readlink(at).expect("resident").type_slot();
            (spelled(ty), standing(ty.spans().next()))
        })
        .collect();

    // A transaction that stages a deposit of a new type value and is then
    // refused: the staging's own world holds the new copy, and the store's
    // is left as it was.
    let refused = k.transact(&[], |staging| {
        let unheld = Link::triple(enc([&ca(40)]), enc([&doc2()]), enc([&unregistered_ta(7)]));
        staging.push(Record::Links(deposit_record(&la(200), &unheld)));
        assert_eq!(type_endsets(staging.working().links()).held.len(), 7, "the staging's world holds the staged value");
        Err::<(), &str>("refused")
    });
    assert!(refused.is_err());
    hold_to_one_copy_a_value(k.snapshot().world().links(), 6, "after a refused staging of a new value");
    assert_eq!(type_endsets(k.snapshot().world().links()).held, held_before.held, "the store's held copies are the ones it held");

    written.push((typed(&k, 41, &[unregistered_ta(8)]), enc([&unregistered_ta(8)])));
    written.push((typed(&k, 42, &[unregistered_ta(2)]), enc([&unregistered_ta(2)])));
    let now = k.snapshot();
    hold_to_one_copy_a_value(now.world().links(), 7, "after two more deposits");
    assert_eq!(type_endsets(before.world().links()).held, held_before.held, "the earlier snapshot holds what it held");
    for ((at, _), (value, place)) in written.iter().zip(&slots_before) {
        let ty = before.world().links().readlink(at).expect("resident").type_slot();
        assert_eq!((&spelled(ty), &standing(ty.spans().next())), (value, place), "the earlier snapshot reads {at} as it did");
    }
    assert!(before.world().links().readlink(&written[written.len() - 1].0).is_none());

    // Every type slot reads by value as the deposit carried it, live and
    // opened; and an open holds one copy a value where the decoded map held
    // one a link.
    let body = codec().serialize(now.world()).expect("the world encodes");
    let decoded: World = codec().deserialize(&body).expect("the body decodes");
    let apart = type_endsets(decoded.links());
    assert_eq!((apart.storages.len(), apart.held.len()), (written.len(), 0), "a decoded map holds one type endset a link, and no held copy");
    let reopened = skep_kernel::WorldState::rebuild_derived(decoded).expect("this world's rebuild never refuses");
    hold_to_one_copy_a_value(reopened.links(), 7, "as an open makes it");
    for links in [now.world().links(), reopened.links()] {
        for (at, ty) in &written {
            assert_eq!(links.readlink(at).expect("resident").type_slot(), ty, "{at} reads the type endset deposited");
        }
        assert_eq!(links.type_slice(&enc([&unregistered_ta(1)]), View::Audit).len(), 9);
        assert_eq!(links.type_slice(&enc(&pair), View::Audit).len(), 4, "a typed slice is its class's, whatever the values");
    }
}

#[test]
fn only_the_fold_adds_a_held_type_endset_and_a_rebuild_holds_what_the_fold_held() {
    let k = kernel();
    seed_content(&k, &doc1(), 20);
    let w = writer(&k);
    for i in 0..12u32 {
        typed(&k, 1 + i, &[unregistered_ta(1 + i % 4)]);
    }
    let old = w.emit(P1, &doc1(), &pred_stable_ty(), &ca(3), &[]).expect("a tuple").fresh();
    let new = w.emit(P1, &doc1(), &pred_stable_ty(), &ca(4), &[]).expect("a second").fresh();
    w.assert_sup(P1, &doc1(), &old, &new).expect("a claim");
    w.nullify(P1, &doc1(), &old).expect("a retraction");
    let snap = k.snapshot();
    let live = snap.world().links();
    let held = |links: &LinkState| {
        let mut values: BTreeSet<Vec<String>> = BTreeSet::new();
        links.each_held_type(&mut |endset| assert!(values.insert(spelled(endset)), "a value is held once"));
        values
    };
    let held_live = held(live);
    assert_eq!(held_live.len(), 7, "four open types, and the three shipped ones written");

    // Every read that takes a type, asked of types the store holds no link
    // of and of ones it does, and the reads that take none: none adds.
    let unheld = [enc([&unregistered_ta(90)]), enc([&unregistered_ta(91), &unregistered_ta(92)]), retired_ty()];
    let read_everything = |links: &LinkState| {
        for ty in unheld.iter().chain([&enc([&unregistered_ta(1)]), &supersedes_ty()]) {
            let _ = links.observe(ty, Pattern::default(), View::Active);
            let _ = links.is_k(ty, ca(1).tumbler());
            let _ = links.members(ty, View::Default);
            let _ = links.targets_of(ty, &ca(1), View::Default);
            let _ = links.type_slice(ty, View::Audit);
            let _ = links.stab_typed(ty, FROM, &enc([&ca(1)]), View::Active);
            let _ = links.stab(TYPE, ty, View::Audit);
            let _ = links.match_links(&[(TYPE, ty), (FROM, &enc([&ca(1)]))], View::Active);
            let _ = links.homes_touching([(TYPE, ty)]).count();
            let _ = links.succs(ty, &old);
            let _ = links.chain(ty, &old);
            let _ = links.tip(ty, &old);
            let _ = links.sources_to(ty, &new);
            let _ = links.target_of(ty, &old);
            let _ = links.stale(ty, 0);
        }
        let _ = links.readlink(&old).map(|link| link.to_link());
        let _ = links.followlink(&old, TYPE);
        let _ = links.targets_keyed(&ca(3));
        let _ = links.current(&old);
        let _ = links.is_filtered(ca(1).tumbler());
        let _ = links.clone();
    };
    read_everything(live);
    assert_eq!(held(live), held_live, "no read adds a held type endset");

    // The slice's decode adds none: a decoded slice holds no copy for its
    // links to share until the fold has run over it, and no read of it adds
    // one either.
    let decoded: LinkState = codec().deserialize(&links_section(live)).expect("the section decodes");
    assert!(held(&decoded).is_empty(), "the decode adds no held type endset");
    read_everything(&decoded);
    assert!(held(&decoded).is_empty(), "and no read of a decoded slice adds one");

    // The rebuild holds what the live fold held, and files what it filed.
    let rebuilt = decoded.rebuild_derived();
    assert_eq!(held(&rebuilt), held_live, "a rebuild holds the values the fold held");
    let filed = |links: &LinkState| -> BTreeMap<Tumbler, BTreeSet<&'static str>> {
        held_addresses(links).into_iter().map(|(at, holders)| (at, holders.into_keys().collect())).collect()
    };
    assert_eq!(filed(&rebuilt), filed(live), "and names each link in the structures the fold named it in");
    read_everything(&rebuilt);
    assert_eq!(held(&rebuilt), held_live, "and no read of it adds one");
    for ty in [enc([&unregistered_ta(1)]), pred_stable_ty(), supersedes_ty(), retraction_ty()] {
        assert_eq!(rebuilt.type_slice(&ty, View::Audit), live.type_slice(&ty, View::Audit));
        assert_eq!(rebuilt.type_slice(&ty, View::Active), live.type_slice(&ty, View::Active));
    }
    assert_eq!(rebuilt.succs(&supersedes_ty(), &old), live.succs(&supersedes_ty(), &old));
    assert_eq!(rebuilt.retractions_of(&old).collect::<Vec<_>>(), live.retractions_of(&old).collect::<Vec<_>>());
    assert_eq!(rebuilt.stab(FROM, &enc([&ca(3)]), View::Audit), live.stab(FROM, &enc([&ca(3)]), View::Audit));
}

// ───────────────────────── a count the bytes do not carry ─────────────────────────

/// The count each crafted body below claims, as the codec writes a count:
/// 2^60 in eight bytes, least byte first.
const CLAIMED: [u8; 8] = (1u64 << 60).to_le_bytes();

/// The most one refused decode below may ask of the heap: its blocks and
/// their bytes.
///
/// The refusals below ask from 2 blocks of 536 bytes in all — a link's
/// slot count with no slot after it: room for thirty-two endsets, and the
/// refusal's own words — to 20 blocks and to 4,312 bytes, where an entry
/// arrived whole before the bytes ran out; a slice of one link, decoded
/// whole, asks 29 blocks of 16,160 bytes. A door that reserved room from
/// the claimed count asks a mebibyte for it where it is cautious, and more
/// than a process may ask where it is not.
const REFUSAL_MOST: (u64, u64) = (32, 8_192);

/// Decodes `bytes` as a `T` under the checkpoint's codec, which must refuse
/// them for running out, and holds what the refused decode asked of the
/// heap under [`REFUSAL_MOST`].
#[track_caller]
fn refused_for_running_out<T: serde::de::DeserializeOwned>(what: &str, bytes: &[u8]) {
    let (outcome, blocks, asked) = requested(|| codec().deserialize::<T>(bytes).map(drop));
    let Err(refusal) = outcome else { panic!("{what}: a body of {} bytes decoded", bytes.len()) };
    assert!(refusal.to_string().contains("unexpected end of file"), "{what}: refused in other words: {refusal}");
    assert!(
        blocks <= REFUSAL_MOST.0 && asked <= REFUSAL_MOST.1,
        "{what}: the refused decode asked the heap for {blocks} blocks of {asked} B in all, past {REFUSAL_MOST:?}"
    );
}

#[test]
fn a_count_the_bytes_do_not_carry_is_refused_having_reserved_no_room_for_it() {
    // The slice's map, a link's slots and an endset's spans each open with a
    // count, and each is read one entry at a time: a body that claims 2^60
    // of them and carries none, or one, runs out of input and is refused —
    // never a panic, never an abort — having asked the heap for what
    // arrived and a constant. As a checkpoint's section, and as a journal's
    // deposit record, each decoded under the codec.
    let link = a_link_of_three();
    let at = la(1);
    let under = |parts: &[&[u8]]| parts.concat();
    let entry = codec().serialize(&(at.tumbler(), &link)).expect("a map entry encodes");
    let endset = codec().serialize(link.slots().nth(1).expect("three slots")).expect("an endset encodes");
    let span = codec().serialize(&short(5, 1)).expect("a span encodes");
    let three = 3u64.to_le_bytes();

    // The premise: with its own counts each body is the value it names.
    let whole: LinkState = codec().deserialize(&under(&[&1u64.to_le_bytes(), &entry])).expect("a slice of one link decodes");
    assert_eq!(whole.match_links(&[], View::Audit).len(), 1);
    let head = bincode::serialize(&(0u32, at.tumbler())).expect("a record's head encodes");
    let record = under(&[&head, &codec().serialize(&link).expect("a link encodes")]);
    codec().deserialize::<LinkRec>(&record).expect("a deposit record is its head and its link");

    refused_for_running_out::<LinkState>("the slice's map count, no entry carried", &CLAIMED);
    refused_for_running_out::<LinkState>("the slice's map count, one entry carried", &under(&[&CLAIMED, &entry]));
    refused_for_running_out::<Link>("a link's slot count, no slot carried", &CLAIMED);
    refused_for_running_out::<Link>("a link's slot count, one slot carried", &under(&[&CLAIMED, &endset]));
    refused_for_running_out::<Endset>("an endset's span count, no span carried", &CLAIMED);
    refused_for_running_out::<Endset>("an endset's span count, one span carried", &under(&[&CLAIMED, &span]));
    refused_for_running_out::<LinkRec>("a deposit record's slot count", &under(&[&head, &CLAIMED]));
    refused_for_running_out::<LinkRec>("a deposit record's span count", &under(&[&head, &three, &CLAIMED, &span]));
    refused_for_running_out::<LinkState>(
        "a span count inside the slice's first link",
        &under(&[&1u64.to_le_bytes(), &codec().serialize(at.tumbler()).expect("a key encodes"), &three, &CLAIMED, &span]),
    );
}
