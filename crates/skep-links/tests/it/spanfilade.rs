//! The spanfilade over a real kernel (InMemory): `stab` answers from the
//! coverage index exactly what a scan of the store under `classify_spans`
//! would — over every slot, view and query of a world holding every span
//! shape a deposit path stores, live and after a checkpoint rebuild — and so
//! does the stab a reader composes over the homes it may read, each stabbed
//! at every part or at the parts of the stab that named it, against the same
//! scan filtered by each link's home; and a stab pays nothing for the links
//! it cannot match.

use std::collections::HashSet;

use crate::common;
use crate::heap::settled_heap_bytes;

use common::*;
use im::OrdSet;
use skep_address::{classify_spans, document_of, subtree_of, Address, Span, SpanRel, Tumbler};
use skep_kernel::{Kernel, WorldState};
use skep_links::{enc, Caller, Endset, HasLinks, Link, LinkState, SlotArg, View, FROM, TYPE};

#[test]
fn stab_does_not_pay_for_the_links_it_cannot_match() {
    // A stab costs its probes and its hits, so a query that matches nothing
    // costs the same over a thousand links as over a hundred: the probes are
    // the same in both, where a walk of the store allocates for every link it
    // tests.
    let world_of = |n: u32| {
        let k = kernel();
        {
            let w = writer(&k);
            for i in 1..=n {
                open_deposit(&w, &[ca(i)], &[], &[unregistered_ta(1)]);
            }
        }
        k
    };
    let (fewer, more) = (world_of(100), world_of(1_000));
    let query = enc(&[ca(5_000)]);
    let heap_of = |k: &Kernel<World>| {
        let snap = k.snapshot();
        let (hits, bytes) =
            settled_heap_bytes(|| snap.world().links().stab(FROM, &query, View::Active));
        assert!(hits.is_empty(), "nothing stored overlaps the query");
        bytes
    };
    assert_eq!(
        heap_of(&more),
        heap_of(&fewer),
        "a link the stab cannot match costs it nothing"
    );
}

#[test]
fn stab_answers_exactly_what_a_scan_of_the_store_would() {
    // The oracle walks every link and asks `classify_spans` of every pair of
    // a query span and a stored span — the relation the index splits into
    // its two halves and its residue — so an index that lost a span, filed
    // one at the wrong node, probed a level too few, or kept a home out of
    // its directory answers differently somewhere in the pool. The reader's
    // stab — the candidate homes, those the reader may read stabbed over the
    // spans that named them, concatenated — is held to the same scan
    // filtered by each link's home, stabbed at every part and at the parts
    // of the stab that named each home alone, so a part a range stands for
    // that misses the hits only another part finds answers differently: the
    // reader may read everything but doc2, which homes a third of the store.
    let k = kernel();
    let nullified = assorted(&k);
    let snap = k.snapshot();
    let live = snap.world().links();
    let bytes = bincode::serialize(snap.world()).expect("world serializes");
    let decoded: World = bincode::deserialize(&bytes).expect("world deserializes");
    let rebuilt = WorldState::rebuild_derived(decoded).expect("this world's seed never refuses");
    let back = rebuilt.links();

    let every: Vec<(Address, Link)> = live
        .match_links(&[], View::Audit)
        .into_iter()
        .map(|addr| {
            let link = live
                .readlink(&addr)
                .expect("a store key names a resident link")
                .to_link();
            (addr, link)
        })
        .collect();
    assert_eq!(
        back.match_links(&[], View::Audit).len(),
        every.len(),
        "one store, decoded"
    );
    let cannot_read_doc2 = |home: &Address| *home != doc2();
    let homed_outside_doc2 =
        |hits: &OrdSet<Address>| -> Vec<Address> { hits.iter().filter(|a| document_of(a) != Some(doc2())).cloned().collect() };
    let pool = pool(&every);
    let (mut answered, mut nullified_found, mut dropped) = (0, false, 0);
    for slot in 0..=4 {
        for query in &pool {
            let audit = scanned(&every, slot, query);
            let active: OrdSet<Address> = audit
                .iter()
                .filter(|addr| !live.is_nullified(addr))
                .cloned()
                .collect();
            answered += usize::from(!audit.is_empty());
            nullified_found |= audit.contains(&nullified);
            dropped += audit.len() - homed_outside_doc2(&audit).len();
            for (label, links) in [("live", live), ("rebuilt", back)] {
                let at = |view| format!("{label}, slot {slot}, {view:?}, {query:?}");
                assert_eq!(
                    links.stab(slot, query, View::Audit),
                    audit,
                    "{}",
                    at(View::Audit)
                );
                assert_eq!(
                    links.stab(slot, query, View::Active),
                    active,
                    "{}",
                    at(View::Active)
                );
                assert_eq!(
                    links.stab(slot, query, View::Default),
                    active,
                    "{}",
                    at(View::Default)
                );
                for (view, scan) in [(View::Audit, &audit), (View::Active, &active)] {
                    assert_eq!(
                        under_reader(links, slot, query, view, &cannot_read_doc2),
                        homed_outside_doc2(scan),
                        "the reader's stab: {}",
                        at(view)
                    );
                    assert_eq!(
                        under_reader_by_parts(links, slot, query, view, &cannot_read_doc2),
                        homed_outside_doc2(scan),
                        "the reader's stab at the parts that named each home: {}",
                        at(view)
                    );
                }
            }
        }
    }
    // ...and the agreement is not vacuous: most queries meet some link, the
    // nullified one is found and then left out of the active answers, and
    // the reader's filter drops something.
    assert!(
        answered > pool.len(),
        "{answered} answered queries over {} in the pool",
        pool.len()
    );
    assert!(nullified_found, "a query reaches the nullified link");
    assert!(dropped > pool.len(), "{dropped} links dropped by the reader over the pool");
}

/// The directory's block grain, measured and REPORTED: at a document of ten
/// thousand linking homes — each with one link at its own position — read
/// over a short passage of ten positions, and at an ordinary passage — a
/// hundred homes with ten links apiece at distinct positions inside a passage
/// of a hundred, and a thousand notes of one home over forty positions, S36's
/// shape — the candidate homes the directory names against the links the
/// read answers. A figure for the record, printed; the grain is
/// `spanfilade.rs`'s constant, and this test is run at each grain tried.
#[test]
#[ignore = "timing test - gate-full only"]
fn the_directory_at_its_block_grain_reports_its_candidates_against_its_hits() {
    let report = |label: &str, k: &Kernel<World>, query: &Endset| {
        let snap = k.snapshot();
        let links = snap.world().links();
        let candidates = links.homes_touching([(FROM, query)]).count();
        let hits = links.stab(FROM, query, View::Active).len();
        eprintln!("B-MEASURE {label}: candidates {candidates}, links visited {hits}");
        // The same read as a reader of every home makes it, counted: the
        // walk, and each candidate stabbed at the parts that named it.
        let cost = read_cost(links, query, None);
        assert_eq!((cost.candidates, cost.links), (candidates, hits), "{label}: the counted read is the read");
        eprintln!("D-MEASURE readable homes, {label}: {}", cost.said());
    };
    // (A) the popular document: home i links FROM position i.
    const HOMES: u32 = 10_000;
    let popular = kernel_with_documents(HOMES);
    for i in 1..=HOMES {
        deposit_in(&popular, &doc(i), &[ca(i)], &[], &unregistered_ta(1));
    }
    report(
        "popular document, ten positions",
        &popular,
        &Endset::from_spans([iext(5_001, 5_011)]),
    );
    report(
        "popular document, one position",
        &popular,
        &enc(&[ca(5_005)]),
    );
    report(
        "popular document, a thousand positions",
        &popular,
        &Endset::from_spans([iext(5_001, 6_001)]),
    );
    // (B) the ordinary passage: a hundred homes, ten links apiece, at
    // positions h..h+9 of a passage of a hundred and nine.
    let ordinary = kernel_with_documents(100);
    for h in 1..=100 {
        for j in 0..10 {
            deposit_in(&ordinary, &doc(h), &[ca(h + j)], &[], &unregistered_ta(1));
        }
    }
    report(
        "ordinary passage, whole",
        &ordinary,
        &Endset::from_spans([iext(1, 110)]),
    );
    report(
        "ordinary passage, ten positions",
        &ordinary,
        &Endset::from_spans([iext(50, 60)]),
    );
    // (B') one home's thousand notes over forty positions, S36 (a)'s shape,
    // beside the two floor links of another home.
    let notes = kernel_with_documents(2);
    deposit_in(&notes, &doc(1), &[ca(1)], &[], &unregistered_ta(1));
    deposit_in(&notes, &doc(1), &[ca(20)], &[], &unregistered_ta(1));
    for i in 0..1_000 {
        deposit_in(&notes, &doc(2), &[ca(1 + i % 40)], &[], &unregistered_ta(1));
    }
    report(
        "a thousand notes of one home over forty positions",
        &notes,
        &Endset::from_spans([iext(1, 41)]),
    );
    // A short read of each: one position and ten.
    report("ordinary passage, one position", &ordinary, &enc(&[ca(55)]));
    report("a thousand notes, one position", &notes, &enc(&[ca(20)]));
    report("a thousand notes, ten positions", &notes, &Endset::from_spans([iext(15, 25)]));
    // The three boards again with every link's end a short run of positions
    // in place of one position — three, at each board's own places — so the
    // runs are filed at levels above the lowest, where the containing half
    // of a read at a position looks.
    const RUN: u32 = 3;
    let popular_runs = kernel_with_documents(HOMES);
    for i in 1..=HOMES {
        deposit_run(&popular_runs, &doc(i), i, i + RUN);
    }
    report("popular document of runs, ten positions", &popular_runs, &Endset::from_spans([iext(5_001, 5_011)]));
    report("popular document of runs, one position", &popular_runs, &enc(&[ca(5_005)]));
    report("popular document of runs, a thousand positions", &popular_runs, &Endset::from_spans([iext(5_001, 6_001)]));
    let ordinary_runs = kernel_with_documents(100);
    for h in 1..=100 {
        for j in 0..10 {
            deposit_run(&ordinary_runs, &doc(h), h + j, h + j + RUN);
        }
    }
    report("ordinary passage of runs, whole", &ordinary_runs, &Endset::from_spans([iext(1, 113)]));
    report("ordinary passage of runs, ten positions", &ordinary_runs, &Endset::from_spans([iext(50, 60)]));
    report("ordinary passage of runs, one position", &ordinary_runs, &enc(&[ca(55)]));
    let notes_runs = kernel_with_documents(2);
    deposit_run(&notes_runs, &doc(1), 1, 1 + RUN);
    deposit_run(&notes_runs, &doc(1), 20, 20 + RUN);
    for i in 0..1_000 {
        deposit_run(&notes_runs, &doc(2), 1 + i % 40, 1 + i % 40 + RUN);
    }
    report("a thousand notes of runs over forty positions", &notes_runs, &Endset::from_spans([iext(1, 41)]));
    report("a thousand notes of runs, ten positions", &notes_runs, &Endset::from_spans([iext(15, 25)]));
    report("a thousand notes of runs, one position", &notes_runs, &enc(&[ca(20)]));
}

/// A PAGE OF ONE HOME CUT FROM A SLOT'S STAB, MEASURED: one home of a
/// hundred thousand links of one type, read by pages of 4,096 past a cursor
/// on the type slot — the filings the index hands a page, each a hit looked
/// at and compared, and what a pass over the home looks at in all. The index
/// files a home's hits by where they fall and never by address, so a page
/// looks at every hit of its home on the slot and keeps its own.
#[test]
#[ignore = "timing test - gate-full only"]
fn a_page_of_one_home_cut_from_a_slots_stab_reports_the_hits_it_looks_at() {
    const LINKS: u32 = 100_000;
    const PAGE: usize = 4_096;
    let k = kernel_with_documents(1);
    for i in 1..=LINKS {
        deposit_in(&k, &doc(1), &[ca(i)], &[], &unregistered_ta(1));
    }
    let snap = k.snapshot();
    let links = snap.world().links();
    let ty = enc(&[unregistered_ta(1)]);
    let (mut cur, mut pages, mut pass, mut first, mut listed): (Option<Address>, u64, u64, u64, usize) = (None, 0, 0, 0, 0);
    loop {
        let (page, figures) = LinkState::counted(None, || links.match_links_in_past(&doc(1), (TYPE, ty.spans()), &[], View::Active, cur.as_ref(), PAGE));
        let looked = figures.iter().find(|(name, _)| *name == "filings handed over").map(|(_, n)| *n).expect("the figure is counted");
        if pages == 0 {
            first = looked;
        }
        pages += 1;
        pass += looked;
        listed += page.len();
        if page.len() < PAGE {
            break;
        }
        cur = page.last().cloned();
    }
    assert_eq!(listed, LINKS as usize, "the pass lists the home");
    eprintln!("P-MEASURE one home of {LINKS} hits on the type slot, pages of {PAGE}: a page looks at {first} hits, a pass of {pages} pages at {pass}");
}

/// Deposits into `home` one link FROM a run of doc1's content positions.
///
/// A system-caller deposit; the run is `lo..hi` as one I-span.
fn deposit_run(k: &Kernel<World>, home: &Address, lo: u32, hi: u32) -> Address {
    writer(k)
        .makelink(Caller::System, home, SlotArg::Spans(vec![iext(lo, hi)]), SlotArg::Addrs(Vec::new()), SlotArg::Addrs(vec![unregistered_ta(1)]))
        .expect("a system deposit of a content run into a registered home")
        .0
}

/// What one read at `FROM` cost, counted.
///
/// The candidate homes its walk named, how many of them were the hidden
/// home, the links its stabs answered, and the index's own figures of it
/// (`LinkState::counted`).
struct ReadCost {
    candidates: usize,
    hidden: usize,
    links: usize,
    figures: Vec<(&'static str, u64)>,
}

impl ReadCost {
    /// The figure named `name`.
    fn figure(&self, name: &str) -> u64 {
        self.figures.iter().find(|(figure, _)| *figure == name).map(|(_, n)| *n).unwrap_or_else(|| panic!("no figure named {name}"))
    }

    /// The cost on one line.
    fn said(&self) -> String {
        let figures: Vec<String> = self.figures.iter().map(|(name, n)| format!("{name} {n}")).collect();
        format!("candidates {}, of them the hidden home {}, links answered {}, {}", self.candidates, self.hidden, self.links, figures.join(", "))
    }
}

/// Reads `query` at `FROM` as a reader of every home but `hidden`, counted.
///
/// The read is the walk, the predicate asked of each candidate, and each
/// readable candidate stabbed at the parts that named it; the answer is
/// what it cost, the steps naming `hidden` counted apart.
fn read_cost(links: &LinkState, query: &Endset, hidden: Option<&Address>) -> ReadCost {
    let ((candidates, tests, found), figures) = LinkState::counted(hidden, || {
        let (mut candidates, mut tests, mut found) = (0, 0, 0);
        for touch in links.homes_touching([(FROM, query)]) {
            candidates += 1;
            if Some(touch.home()) == hidden {
                tests += 1;
                continue;
            }
            found += links.stab_in_slots(&touch, [(FROM, 0)], View::Active).len();
        }
        (candidates, tests, found)
    });
    ReadCost { candidates, hidden: tests, links: found, figures }
}

/// Checks a home its reader may not read costs a read its block alone.
///
/// Nothing of what the home holds in the block is told. Four boards differ
/// only by the short runs one hidden home holds FROM positions of one block
/// of sixty-four — one run;
/// two; eight; thirty-two, of one position and of two, at distinct nodes of
/// the axis index below the block's own level — and are read by a reader
/// who may not read that home: one span starting inside the block, the same
/// span sixty-four times and 4,096 times, 4,096 one-position spans over the
/// block's passage, and a span beneath one position of it.
///
/// The directory entries naming the hidden home that a read steps do not
/// grow with the home's runs. A read at a position steps two — one of the
/// block its runs start in, and exactly one for the containing half below
/// the block, where the home's short runs are filed by block — and a read
/// beneath a position at most two, one for each of the two level slots a
/// block keeps: its runs of one position, and every longer run short of a
/// block. A span repeated costs what it costs once: the request of 4,096
/// equal spans opens the ranges, steps the entries and probes the stabs of
/// the one span, and sixty-four distinct spans in one block open that
/// block's two ranges. The predicate is asked of the hidden home once a
/// read. And every read answers what a scan of the store answers the same
/// reader.
///
/// Each figure is said before any is judged (`D-MEASURE`), so a run that
/// fails here still reports them all.
#[test]
fn a_hidden_home_costs_a_read_its_block_whatever_runs_it_holds_and_whatever_spans_repeat() {
    let hidden = doc(2);
    let cannot_read_hidden = |home: &Address| *home != hidden;
    // The hidden home's runs, each board's a prefix of the next: around
    // position 80 one run at each of the levels 1 to 5, then runs of one
    // position, then runs of two at even positions — every one inside the
    // block of positions 64 to 127 and filed below level 6.
    let around_80 = [(80, 82), (81, 83), (83, 85), (87, 89), (79, 81)];
    let single = [70u32, 90, 100, 105, 107, 109, 111, 113, 115, 117, 119, 121, 123, 125, 127];
    let pairs = [64u32, 66, 68, 72, 74, 76, 92, 94, 96, 98, 102, 104];
    let mut all: Vec<(u32, u32)> = around_80.to_vec();
    all.extend(single[..3].iter().map(|&at| (at, at + 1)));
    all.extend(pairs.iter().map(|&at| (at, at + 2)));
    all.extend(single[3..].iter().map(|&at| (at, at + 1)));
    assert_eq!(all.len(), 32, "the widest board's runs");
    let boards: Vec<(&str, Kernel<World>)> = [("one run", 1usize), ("two runs", 2), ("eight runs", 8), ("thirty-two runs", 32)]
        .into_iter()
        .map(|(label, runs)| {
            let k = kernel_with_documents(3);
            // A readable home's runs in the block, the same on every board.
            deposit_run(&k, &doc(3), 70, 75);
            deposit_run(&k, &doc(3), 100, 101);
            deposit_run(&k, &doc(3), 80, 82);
            for &(lo, hi) in &all[..runs] {
                deposit_run(&k, &hidden, lo, hi);
            }
            (label, k)
        })
        .collect();
    let one = iext(80, 90);
    let beneath = subtree_of(&t(&[1, 0, 1, 0, 1, 0, 1, 80, 5]));
    let requests: Vec<(&str, Endset)> = vec![
        ("one span", Endset::from_spans([one.clone()])),
        ("the span 64 times", Endset::from_spans(std::iter::repeat_n(one.clone(), 64))),
        ("the span 4,096 times", Endset::from_spans(std::iter::repeat_n(one.clone(), 4_096))),
        ("4,096 one-position spans over the block", Endset::from_spans((0..4_096u32).map(|i| iext(64 + i % 64, 65 + i % 64)))),
        ("one span beneath a position", Endset::from_spans([beneath])),
    ];
    const NAMING: &str = "entries stepped naming the watched home";
    let mut costs: Vec<Vec<ReadCost>> = Vec::new();
    for (board, k) in &boards {
        let snap = k.snapshot();
        let links = snap.world().links();
        let every: Vec<(Address, Link)> = links
            .match_links(&[], View::Audit)
            .into_iter()
            .map(|addr| {
                let link = links.readlink(&addr).expect("a store key names a resident link").to_link();
                (addr, link)
            })
            .collect();
        let mut row = Vec::new();
        for (request, query) in &requests {
            let cost = read_cost(links, query, Some(&hidden));
            eprintln!("D-MEASURE hidden home of {board}, {request}: {}", cost.said());
            // The answer is the scan's, under the same reader.
            let scan: Vec<Address> = scanned(&every, FROM, query).into_iter().filter(|a| document_of(a).as_ref() != Some(&hidden)).collect();
            assert_eq!(under_reader_by_parts(links, FROM, query, View::Active, &cannot_read_hidden), scan, "{board}, {request}: the reader's stab is the scan");
            assert_eq!(cost.links, scan.len(), "{board}, {request}: the counted read answers the scan's links");
            row.push(cost);
        }
        costs.push(row);
    }
    for (r, (request, _)) in requests.iter().enumerate() {
        let steps: Vec<u64> = costs.iter().map(|row| row[r].figure(NAMING)).collect();
        let at_a_position = r < 4;
        if at_a_position {
            assert_eq!(steps, [2, 2, 2, 2], "{request}: one step of the block the hidden home starts runs in and one of its short runs' slot, whatever it holds there");
        } else {
            assert!(steps.iter().all(|&n| n <= 2), "{request}: at most one step a level slot below the block: {steps:?}");
        }
        for row in &costs {
            assert_eq!(row[r].hidden, 1, "{request}: the predicate is asked of the hidden home once");
        }
    }
    // The stab of the home the reader does read probes that home's own
    // levels: its probes do not move with the runs the hidden home files on
    // the same axis, which bring levels of their own to it.
    for (r, (request, _)) in requests.iter().enumerate() {
        let probes: Vec<u64> = costs.iter().map(|row| row[r].figure("stab ranges probed")).collect();
        assert!(probes.iter().all(|&n| n == probes[0]), "{request}: the readable home's probes are its own, whatever the hidden home holds: {probes:?}");
    }
    // A span repeated costs what it costs once: the walk, and the stab of
    // the home the reader does read.
    for (row, (board, _)) in costs.iter().zip(&boards) {
        for repeated in [1, 2] {
            for figure in ["ranges opened", "entries stepped", NAMING, "stab ranges probed", "filings handed over"] {
                assert_eq!(row[repeated].figure(figure), row[0].figure(figure), "{board}, {}: {figure} as the one span's", requests[repeated].0);
            }
        }
        // …and sixty-four distinct spans in one block open the block's two
        // ranges, never two a span.
        assert_eq!(row[3].figure("ranges opened"), 2, "{board}, {}: one range of the block's starts and one of its short runs", requests[3].0);
    }
}

/// Checks a home's stab probes the levels that home files at, and no level
/// another home brought to the axis.
///
/// A hundred homes hold ten three-position runs apiece over one passage, so
/// the axis files at several levels below the block and each home at the
/// levels of its own ten runs. Read whole, over ten positions and at one,
/// by a reader of every home, the read probes fewer ranges than the homes'
/// probes at every level of the axis came to — 478, 441 and 441 — and
/// answers what a scan of the store answers.
#[test]
fn a_homes_stab_probes_the_levels_it_files_at_and_no_other_homes() {
    const RUN: u32 = 3;
    let k = kernel_with_documents(100);
    for h in 1..=100 {
        for j in 0..10 {
            deposit_run(&k, &doc(h), h + j, h + j + RUN);
        }
    }
    let snap = k.snapshot();
    let links = snap.world().links();
    let every: Vec<(Address, Link)> = links
        .match_links(&[], View::Audit)
        .into_iter()
        .map(|addr| {
            let link = links.readlink(&addr).expect("a store key names a resident link").to_link();
            (addr, link)
        })
        .collect();
    let every_home = |_: &Address| true;
    for (request, query, axis_wide) in [
        ("the passage whole", Endset::from_spans([iext(1, 113)]), 478u64),
        ("ten positions", Endset::from_spans([iext(50, 60)]), 441),
        ("one position", enc(&[ca(55)]), 441),
    ] {
        let cost = read_cost(links, &query, None);
        eprintln!("D-MEASURE a hundred homes of runs, {request}: {}", cost.said());
        let scan: Vec<Address> = scanned(&every, FROM, &query).into_iter().collect();
        assert_eq!(under_reader_by_parts(links, FROM, &query, View::Active, &every_home), scan, "{request}: the reader's stab is the scan");
        assert_eq!(cost.links, scan.len(), "{request}: the counted read answers the scan's links");
        let probes = cost.figure("stab ranges probed");
        assert!(probes < axis_wide, "{request}: {probes} probes, where every level of the axis probed for every home came to {axis_wide}");
    }
}

/// The stab a reader composes: the candidate homes of `query` at `slot`,
/// each the reader may read stabbed over the spans that named it, their
/// shares concatenated in home order — which the law in `discovery.rs` holds
/// to be address order.
fn under_reader(
    links: &skep_links::LinkState,
    slot: usize,
    query: &Endset,
    view: View,
    readable: &dyn Fn(&Address) -> bool,
) -> Vec<Address> {
    let mut found = Vec::new();
    for touch in links.homes_touching([(slot, query)]) {
        if readable(touch.home()) {
            found.extend(links.stab_in(touch.home(), slot, touch.spans(0), view));
        }
    }
    found
}

/// The stab a reader composes as the region family does: [`under_reader`]
/// with each readable home probed by `stab_in_slots`, at the spans that named
/// it and the parts of the stab whose ranges named it for each, its pairs
/// read out as links.
fn under_reader_by_parts(
    links: &skep_links::LinkState,
    slot: usize,
    query: &Endset,
    view: View,
    readable: &dyn Fn(&Address) -> bool,
) -> Vec<Address> {
    let mut found = Vec::new();
    for touch in links.homes_touching([(slot, query)]) {
        if readable(touch.home()) {
            let pairs = links.stab_in_slots(&touch, [(slot, 0)], view);
            found.extend(pairs.into_iter().map(|(link, _)| link));
        }
    }
    found
}

/// Fills `k`'s store with every span shape and returns the link it nullifies.
///
/// The shapes are those a deposit path stores. Every slot holds more spans
/// than one `im` B-tree leaf holds (64 keys), so each set the index keeps
/// spans several leaves. A third of the element-level links are homed in
/// doc2, the home the reader's law may not read.
fn assorted(k: &Kernel<World>) -> Address {
    let w = writer(k);
    // Element-level unit spans: one link per element, a type apiece — every
    // third one homed in doc2.
    let elements: Vec<Address> = (1..=70)
        .map(|i| {
            if i % 3 == 0 {
                deposit_in(k, &doc2(), &[ca(i)], &[ca(2 * i), la(i)], &unregistered_ta(i))
            } else {
                open_deposit(&w, &[ca(i)], &[ca(2 * i), la(i)], &[unregistered_ta(i)])
            }
        })
        .collect();
    // Unit spans at every other level, nested and repeated: node, account,
    // document, subspace and link addresses, a document beside its own
    // element, and an address named twice.
    open_deposit(&w, &[a(&[1])], &[a(&[1, 0, 1])], &[doc1()]);
    open_deposit(&w, &[doc1(), ca(3)], &[doc2(), doc2()], &[sib_doc()]);
    open_deposit(&w, &[la(2)], &[a(&[1, 0, 2])], &[a(&[1, 0, 1, 0, 1, 0, 1])]);
    // Extents, through `editlink`'s successor, whose slots are its caller's.
    let runs =
        |pairs: &[(u32, u32)]| Endset::from_spans(pairs.iter().map(|&(lo, hi)| iext(lo, hi)));
    let edit = |from: Endset, to: Endset, ty: u32| {
        let successor = Link::triple(from, to, unregistered_ty(100 + ty));
        w.editlink(P1, &elements[0], successor, &doc1(), &doc1())
            .expect("a level-uniform successor");
    };
    // Widths 1 to 9, and runs crossing 64.
    edit(
        runs(&[(10, 11), (12, 14), (15, 18)]),
        runs(&[(20, 24), (25, 30), (31, 37)]),
        1,
    );
    edit(
        runs(&[(40, 47), (48, 56), (57, 66)]),
        runs(&[(63, 66), (60, 70)]),
        2,
    );
    // Nested, abutting, separated and repeated.
    edit(runs(&[(1, 9), (2, 4)]), runs(&[(1, 3), (3, 5)]), 3);
    edit(runs(&[(1, 3), (7, 9)]), runs(&[(2, 4), (2, 4)]), 4);
    // Empty slots.
    edit(Endset::empty(), runs(&[(5, 6)]), 5);
    edit(runs(&[(6, 8)]), Endset::empty(), 6);
    // A run on an axis beneath an element, and runs on short axes: the
    // one-component axis under every address a fixture names.
    let between = |lo: &[u32], hi: &[u32]| Span::from_endpoints(t(lo), &t(hi)).expect("lo < hi");
    let beneath = between(
        &[1, 0, 1, 0, 1, 0, 1, 3, 0, 1, 4],
        &[1, 0, 1, 0, 1, 0, 1, 3, 0, 1, 9],
    );
    edit(
        Endset::from_spans([beneath]),
        Endset::from_spans([between(&[1, 2], &[1, 6]), between(&[1], &[3])]),
        7,
    );
    // The residue: a width nonzero ahead of its last component, from ca(5)
    // through the first link elements of doc1.
    let residue =
        Span::new(ca(5).tumbler().clone(), t(&[0, 0, 0, 0, 0, 0, 1, 3])).expect("T12 admits it");
    edit(Endset::from_spans([residue]), enc(&[ca(9)]), 8);
    w.nullify(P1, &doc1(), &elements[3]).expect("retract one");
    elements[3].clone()
}

/// Returns the query pool the agreement test asks every slot and view.
///
/// It is every stored span alone, the subtree of every prefix of every
/// stored start, every extent of doc1's first twelve elements, the
/// off-contract witness, two mixed-length spans, and each neighbouring pair
/// of those as one two-span query.
fn pool(every: &[(Address, Link)]) -> Vec<Endset> {
    let mut candidates: Vec<Endset> = Vec::new();
    for (_, link) in every {
        for span in link.slots().flat_map(Endset::spans) {
            candidates.push(Endset::from_spans([span.clone()]));
            let comps: Vec<_> = span.start().iter().cloned().collect();
            for depth in 1..=comps.len() {
                let prefix = Tumbler::new(comps[..depth].iter().cloned()).expect("nonempty");
                candidates.push(Endset::from_spans([subtree_of(&prefix)]));
            }
        }
    }
    for lo in 1..12 {
        for hi in lo + 1..=12 {
            candidates.push(Endset::from_spans([iext(lo, hi)]));
        }
    }
    candidates.push(skew());
    // A width longer than its start, and one whose reach is shorter than it.
    let deeper = Span::new(ca(3).tumbler().clone(), t(&[0, 0, 0, 0, 0, 0, 0, 4, 2])).expect("T12");
    let shorter = Span::new(ca(60).tumbler().clone(), t(&[0, 0, 0, 0, 0, 0, 1])).expect("T12");
    candidates.push(Endset::from_spans([deeper]));
    candidates.push(Endset::from_spans([shorter]));
    let mut seen: HashSet<Endset> = HashSet::new();
    let singles: Vec<Endset> = candidates
        .into_iter()
        .filter(|q| seen.insert(q.clone()))
        .collect();
    let pairs: Vec<Endset> = singles
        .windows(2)
        .map(|pair| pair[0].spans().chain(pair[1].spans()).cloned().collect())
        .collect();
    singles
        .into_iter()
        .chain(pairs.into_iter().filter(|q| seen.insert(q.clone())))
        .collect()
}

/// Returns the links of `every` whose `slot` some span of `query` overlaps.
///
/// It asks `classify_spans` of every pair of a query span and a stored span.
fn scanned(every: &[(Address, Link)], slot: usize, query: &Endset) -> OrdSet<Address> {
    every
        .iter()
        .filter(|(_, link)| {
            link.slot(slot).is_some_and(|stored| {
                query.spans().any(|q| {
                    stored.spans().any(|s| {
                        matches!(
                            classify_spans(q, s),
                            SpanRel::ProperOverlap | SpanRel::Containment | SpanRel::Equal
                        )
                    })
                })
            })
        })
        .map(|(addr, _)| addr.clone())
        .collect()
}
