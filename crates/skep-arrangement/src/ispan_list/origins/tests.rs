//! The table of origins' own claims: handles numbered by first placement in
//! the order given; a lookup that adds nothing and probes one entry
//! whatever the table holds; an origin told from another by its components
//! and never by its key; a section that is the origins in handle order,
//! and a door that reads it back, refuses what no fold wrote and reserves
//! nothing by a count. The slice's own suite holds the same through the
//! fold.

use std::cell::Cell;

use bincode::Options;
use skep_address::Tumbler;

use super::*;
use crate::testutil::{a, n, ispan};

/// A content position of document `doc`: ordinal `ordinal` of its content
/// subspace.
fn at_doc(doc: u32, ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, doc, 0, 1, ordinal])
}

/// The origin of `doc`'s content subspace, as its components.
fn origin_of(doc: u32) -> Vec<Nat> {
    [1, 0, 1, 0, doc, 0, 1].map(n).to_vec()
}

/// A table holding the content origins of documents `1 ..= count`, each
/// placed once, in that order.
fn of(count: u32) -> Origins {
    let ispans: Vec<Ispan> = (1..=count).map(|doc| ispan(&at_doc(doc, 1), 1)).collect();
    Origins::default().placing(&ispans).0
}

/// What a lookup of `origin` answers, beside how many held origins it
/// compared in full.
fn probed(table: &Origins, origin: &[Nat]) -> (Option<Handle>, u64) {
    let before = PROBED.with(Cell::get);
    let found = table.handle_of(origin);
    (found, PROBED.with(Cell::get) - before)
}

/// The section's bytes, as M2's codec writes them.
fn section(table: &Origins) -> Vec<u8> {
    bincode::serialize(&table.section()).expect("the section encodes")
}

/// `bytes` read through the section's door.
fn read(bytes: &[u8]) -> bincode::Result<Origins> {
    bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes().deserialize(bytes)
}

/// One bucket for every origin: every key collides.
fn one_bucket(_: &[Nat]) -> u64 {
    7
}

#[test]
fn a_handle_is_its_origins_rank_among_first_placements_in_the_order_given() {
    // Ispans placed in one order: each origin takes the next integer where
    // its first ispan stands, an ispan of an origin already held takes that
    // origin's handle, and an ispan too wide for a place mints its origin all
    // the same. Placed again from nothing, in the same order, the handles
    // are the same; in another order, other handles for the same origins.
    let wide = Ispan::new(at_doc(9, 1), Nat::from(1u8) << 70usize).expect("an ispan");
    let ispans = vec![ispan(&at_doc(5, 1), 2), ispan(&at_doc(3, 7), 1), ispan(&at_doc(5, 40), 3), wide.clone(), ispan(&at_doc(3, 1), 1), ispan(&at_doc(9, 2), 1)];
    let (table, placed) = Origins::default().placing(&ispans);
    assert_eq!(table.listed(), vec![origin_of(5), origin_of(3), origin_of(9)], "the origins, in the order first placed");
    let handles: Vec<Option<Handle>> = placed.iter().map(|held| held.place().map(|place| place.origin())).collect();
    assert_eq!(handles, vec![Some(0), Some(1), Some(0), None, Some(1), Some(2)], "each ispan its origin's handle; the wide ispan whole");
    assert!(matches!(&placed[3], Held::Whole(held) if *held == wide), "an ispan past a machine word is kept as it is");
    assert_eq!(table.handle_of(&origin_of(9)), Some(2), "…and its origin is held, minted where the wide ispan stood");
    let (again, _) = Origins::default().placing(&ispans);
    assert_eq!(again.listed(), table.listed(), "the same ispans in the same order number the same");
    let reversed: Vec<Ispan> = ispans.iter().rev().cloned().collect();
    assert_eq!(Origins::default().placing(&reversed).0.listed(), vec![origin_of(9), origin_of(3), origin_of(5)], "another order, another numbering");
    // A placing that meets no new origin answers the very table it was
    // asked of, and one that mints leaves the older table as it stood.
    let (same, _) = table.placing(&ispans);
    assert!(same.same_as(&table), "nothing minted: one table, held twice");
    let (grown, _) = table.placing(&[ispan(&at_doc(77, 1), 1)]);
    assert!(!grown.same_as(&table));
    assert_eq!((table.len(), grown.len()), (3, 4), "the older table holds what it held");
    assert_eq!(grown.shared_with(&table), 3, "every origin the two hold is one value in memory");
    assert_eq!(grown.listed()[..3], table.listed()[..], "and no handle moved");
}

#[test]
fn a_lookup_adds_nothing_and_probes_one_entry_whatever_the_table_holds() {
    // An origin the table holds is found on one comparison in full, and one
    // it does not hold on none, at one origin, at 256 and at 65,536: the
    // index finds the bucket and the bucket holds one. Neither lookup
    // changes the table.
    for count in [1u32, 256, 65_536] {
        let table = of(count);
        assert_eq!(table.len(), count as usize);
        for doc in [1, count / 2 + 1, count] {
            assert_eq!(probed(&table, &origin_of(doc)), (Some(u64::from(doc - 1)), 1), "{count} origins: document {doc}'s origin, one probe");
        }
        for foreign in [origin_of(count + 1), [1, 0, 1, 0, 1, 0, 2].map(n).to_vec(), [1, 0, 2, 0, 1, 0, 1].map(n).to_vec()] {
            let (found, compared) = probed(&table, &foreign);
            assert_eq!((found, compared), (None, 0), "{count} origins: an origin not held is absent, on no comparison");
        }
        let before = table.clone();
        table.handle_of(&origin_of(count + 7));
        assert!(table.same_as(&before) && table.len() == count as usize, "{count} origins: a lookup adds nothing");
    }
}

#[test]
fn origins_whose_keys_collide_are_told_apart_by_their_components() {
    // Every origin under one bucket key: each is still compared in full
    // with the origins before it, so different origins are different
    // handles, a held one is found as itself, and the section is the
    // section any key gives — and reads back to the same origins.
    let ispans: Vec<Ispan> = [4u32, 9, 4, 2, 9, 30].iter().map(|doc| ispan(&at_doc(*doc, 1), 1)).collect();
    let (colliding, placed) = Origins::keyed_by(one_bucket).placing(&ispans);
    let (plain, plain_placed) = Origins::default().placing(&ispans);
    assert_eq!(colliding.listed(), vec![origin_of(4), origin_of(9), origin_of(2), origin_of(30)], "four origins, one key");
    let handles = |placed: &[Held]| placed.iter().map(|held| held.place().expect("a place").origin()).collect::<Vec<_>>();
    assert_eq!((handles(&placed), handles(&plain_placed)), (vec![0, 1, 0, 2, 1, 3], vec![0, 1, 0, 2, 1, 3]));
    for (handle, doc) in [4u32, 9, 2, 30].iter().enumerate() {
        let (found, compared) = probed(&colliding, &origin_of(*doc));
        assert_eq!(found, Some(handle as u64), "document {doc}'s origin is its own handle");
        assert_eq!(compared, handle as u64 + 1, "found past the {handle} minted before it under the key");
    }
    assert_eq!(probed(&colliding, &origin_of(5)), (None, 4), "an origin not held is compared with all four and is none of them");
    assert_eq!(section(&colliding), section(&plain), "one key or many: the same bytes");
    assert_eq!(read(&section(&colliding)).expect("the section decodes").listed(), plain.listed());
}

#[test]
fn the_section_is_the_origins_in_handle_order_each_as_its_address() {
    // What a checkpoint writes of the table: a count, then each origin as
    // M1 writes an address — the count of its components and each
    // component, eight bytes for one of seven components under 128 and nine
    // where one takes two — in handle order, which is the order minted and
    // no other. Read back, it is the same origins under the same handles;
    // and the encode read each origin once.
    let ispans: Vec<Ispan> = [50u32, 7, 1_000, 7, 3].iter().map(|doc| ispan(&at_doc(*doc, 1), 1)).collect();
    let (table, _) = Origins::default().placing(&ispans);
    let origins: Vec<Address> = [50u32, 7, 1_000, 3].iter().map(|doc| a(&[1, 0, 1, 0, *doc, 0, 1])).collect();
    // One pass of the encoder, as M2's checkpoint write makes one into its
    // buffer: each origin read once.
    let before = WRITTEN.with(Cell::get);
    let mut bytes = Vec::new();
    bincode::serialize_into(&mut bytes, &table.section()).expect("the section encodes");
    assert_eq!(WRITTEN.with(Cell::get) - before, 4, "each origin read once");
    assert_eq!(bytes, section(&table));
    assert_eq!(bytes, bincode::serialize(&origins).expect("addresses encode"), "the section is its origins' addresses, in handle order");
    assert_eq!(bytes.len(), 8 + 8 + 8 + 9 + 8);
    let back = read(&bytes).expect("the section decodes");
    assert_eq!(back.listed(), table.listed());
    assert_eq!(section(&back), bytes, "read and written again, the same bytes");
    for doc in [50u32, 7, 1_000, 3] {
        assert_eq!(back.handle_of(&origin_of(doc)), table.handle_of(&origin_of(doc)), "document {doc}'s origin under its handle");
    }
    // No origin, no entry: a count of zero and nothing after it.
    assert_eq!(section(&Origins::default()), 0u64.to_le_bytes());
    assert_eq!(read(&0u64.to_le_bytes()).expect("an empty section decodes").len(), 0);
}

#[test]
fn the_section_writes_each_origin_in_the_form_its_door_reads_at_any_component_size() {
    // An origin whose document number is past a machine word, between two
    // that are not: the section is the count of origins and then each
    // origin in M1's written form of a component sequence — the count of
    // its components, then each component seven bits a byte — spelled out
    // here byte for byte; and the door, which reads each origin as M1 reads
    // an address, gives back the same origins under the same handles. A
    // section that wrote its components in another form than the door
    // reads moves these bytes and does not read back.
    let wide = (Nat::from(1u32) << 64u32) + n(7);
    let past_a_word = |ordinal: u32| {
        let comps = [n(1), n(0), n(1), n(0), wide.clone(), n(0), n(1), n(ordinal)];
        skep_address::validate(Tumbler::new(comps).expect("nonempty")).expect("an element position")
    };
    let starts = [at_doc(5, 1), past_a_word(1), at_doc(300, 1)];
    let ispans: Vec<Ispan> = starts.iter().map(|start| Ispan::new(start.clone(), n(1)).expect("an ispan of one")).collect();
    let (table, _) = Origins::default().placing(&ispans);
    let bytes = section(&table);
    let spelled: &[&[u8]] = &[
        &[3, 0, 0, 0, 0, 0, 0, 0],
        &[7, 1, 0, 1, 0, 5, 0, 1],
        &[7, 1, 0, 1, 0, 0x87, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, 0, 1],
        &[7, 1, 0, 1, 0, 0xac, 0x02, 0, 1],
    ];
    assert_eq!(bytes, spelled.concat(), "the count of origins, then each as its component count and its components");
    let back = read(&bytes).expect("the section decodes");
    assert_eq!(back.listed(), table.listed());
    assert_eq!(section(&back), bytes, "read and written again, the same bytes");
    for (handle, start) in starts.iter().enumerate() {
        let origin: Vec<Nat> = start.tumbler().iter().take(7).cloned().collect();
        assert_eq!(table.handle_of(&origin), Some(handle as Handle), "minted in the order placed");
        assert_eq!(back.handle_of(&origin), table.handle_of(&origin), "the same origin under the same handle");
    }
    // One spelling a value: the wide origin's component written a byte
    // longer than it needs is no origin the door reads.
    let long: &[&[u8]] = &[&[1, 0, 0, 0, 0, 0, 0, 0], &[7, 1, 0, 1, 0, 0x85, 0x00, 0, 1]];
    assert!(read(&long.concat()).is_err(), "a component written long is refused at the door");
}

#[test]
fn the_door_refuses_an_origin_no_fold_minted_and_reserves_nothing_by_a_count() {
    let tumbler = |comps: &[u32]| Tumbler::new(comps.iter().map(|c| n(*c))).expect("nonempty");
    let refusal = |entries: &[Tumbler]| read(&bincode::serialize(entries).expect("the entries encode")).expect_err("the section is refused").to_string();
    let origin = tumbler(&[1, 0, 1, 0, 5, 0, 1]);
    // An entry no ispan's start could have: a full element position, whose
    // element field is two components; a subdivision of one; a document, an
    // account and a node, which have no element field at all.
    for (what, entry) in [
        ("a full element position", tumbler(&[1, 0, 1, 0, 5, 0, 1, 9])),
        ("an element field of three components", tumbler(&[1, 0, 1, 0, 5, 0, 1, 9, 2])),
        ("a document", tumbler(&[1, 0, 1, 0, 5])),
        ("an account", tumbler(&[1, 0, 1])),
        ("a node", tumbler(&[1])),
    ] {
        assert_eq!(refusal(&[origin.clone(), entry]), Refused::NotAnOrigin.to_string(), "{what}");
    }
    // An origin twice: beside itself, and with another between.
    assert_eq!(refusal(&[origin.clone(), origin.clone()]), Refused::RepeatedOrigin.to_string());
    assert_eq!(refusal(&[origin.clone(), tumbler(&[1, 0, 1, 0, 6, 0, 1]), origin.clone()]), Refused::RepeatedOrigin.to_string());
    // An entry M1's own door refuses is no address, and so no origin.
    assert!(read(&bincode::serialize(&[tumbler(&[1, 0, 0, 1])]).expect("encodes")).is_err(), "adjacent separators");
    // A count the body does not carry: 2^60 origins declared over a body of
    // two. The door adds an origin as it arrives and runs out of body; it
    // sizes no room by the count, and neither panics nor asks for it.
    let two = bincode::serialize(&[origin.clone(), tumbler(&[1, 0, 1, 0, 6, 0, 1])]).expect("encodes");
    let mut lying = two.clone();
    lying[..8].copy_from_slice(&(1u64 << 60).to_le_bytes());
    let outcome = std::panic::catch_unwind(|| read(&lying).map(|table| table.len())).expect("a count of 2^60 panicked the read: room sized by a count the body does not carry");
    assert!(outcome.is_err(), "a count the body does not carry is refused where the body ends");
    // And `u64::MAX` over every eight bytes of a section of origins:
    // decoded or refused, never reserved for.
    let bytes = section(&of(40));
    for at in 0..=bytes.len() - 8 {
        let mut lying = bytes.clone();
        lying[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let _decoded_or_refused = std::panic::catch_unwind(|| read(&lying).map(|_| ())).unwrap_or_else(|_| panic!("u64::MAX at byte {at} panicked the read"));
    }
}

/// What a lookup and a mint take in a table of a given size, printed: a
/// measurement, judged nowhere.
///
/// At 1, 256 and 65,536 origins: a lookup of an origin the table holds,
/// one of an origin it does not, a mint of a new origin into a table
/// another value still holds — so the mint copies what it changes — and a
/// clone of the table. Run by name in the release profile;
/// `SKEP_MEASURE_REPEATS` says how many rounds are taken, each of many
/// calls, once where it is unset.
#[test]
#[ignore = "a measurement: times printed, nothing judged"]
fn measure_what_a_lookup_and_a_mint_take() {
    use std::time::{Duration, Instant};
    let rounds: usize = std::env::var("SKEP_MEASURE_REPEATS").ok().and_then(|said| said.parse().ok()).filter(|&n| n >= 1).unwrap_or(1);
    let spread = |mut times: Vec<Duration>| {
        times.sort();
        (times[times.len() / 2], times[0], times[times.len() - 1])
    };
    const CALLS: u32 = 10_000;
    for count in [1u32, 256, 65_536] {
        let table = of(count);
        // The origins asked: spread over the table, built outside the clock.
        let held: Vec<Vec<Nat>> = (0..CALLS).map(|k| origin_of(1 + k.wrapping_mul(2_654_435_761) % count)).collect();
        let foreign: Vec<Vec<Nat>> = (0..CALLS).map(|k| origin_of(count + 1 + k)).collect();
        let fresh: Vec<Ispan> = (0..CALLS).map(|k| ispan(&at_doc(count + 1 + k, 1), 1)).collect();
        let each = |took: Duration| took.as_nanos() as f64 / f64::from(CALLS);
        let timed = |f: &dyn Fn() -> u64| {
            spread((0..rounds).map(|_| { let start = Instant::now(); let sum = f(); let took = start.elapsed(); assert!(sum < u64::MAX); took }).collect())
        };
        let (found, found_least, found_most) = timed(&|| held.iter().map(|origin| table.handle_of(origin).map_or(0, |handle| handle + 1)).sum());
        let (absent, ..) = timed(&|| foreign.iter().map(|origin| table.handle_of(origin).map_or(0, |handle| handle + 1)).sum());
        // Each mint is into a fresh handle on the shared table, so each
        // copies the path it changes and the next starts from the same
        // table: a mint as a fold's first placement of an origin makes it.
        let (minted, minted_least, minted_most) = timed(&|| fresh.iter().map(|ispan| table.placing([ispan]).0.len() as u64).sum());
        let (cloned, ..) = timed(&|| (0..CALLS).map(|_| table.clone().len() as u64).sum());
        eprintln!(
            "measure: {count} origins: a lookup of a held origin {:.1} ns (min {:.1}, max {:.1}; {rounds} rounds of {CALLS}), of one not held {:.1} ns; \
             a mint {:.1} ns (min {:.1}, max {:.1}); a clone {:.1} ns; the section {} B",
            each(found), each(found_least), each(found_most), each(absent), each(minted), each(minted_least), each(minted_most), each(cloned), section(&table).len()
        );
    }
}
