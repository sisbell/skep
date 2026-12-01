//! The cost of the three reads that walk a document's ispans — the
//! projection, the discoverability read and the delete preview — counted
//! in-process and printed: the pages each takes, the pair tests its join
//! makes, the heap it asks for and the most it holds at once, over a
//! document of 4,096, 4,097 and 65,536 ispans, and of 262,144 where
//! `SKEP_READS_COST_FULL` is set. Run by name with `--nocapture`; every
//! figure is a count or a byte figure, none a time.

use crate::common::*;
use crate::heap::heap_asked_and_peak;

use skep_address::Address;
use skep_arrangement::HasM5;
use skep_discovery::{delete_orphans_counted_on, OrphanError, FROM, MAX_ANSWER_SPANS, MAX_IMAGE_ISPANS};
use skep_links::LinkWriter;

/// The ispan counts measured: the budget, one past it, the store's placing
/// cap, and the list cap where the environment asks for it.
fn sizes() -> Vec<u32> {
    let mut sizes = vec![4_096, 4_097, 65_536];
    if std::env::var_os("SKEP_READS_COST_FULL").is_some() {
        sizes.push(262_144);
    }
    sizes
}

/// A whole projection of one link end into a document of each size, at a
/// coverage of 1, 16 and 4,096 spans: its pages, the pair tests they make —
/// every ispan of a page against every span of the coverage — the spans
/// answered, and the heap.
#[test]
#[ignore = "measurement - run by name with --nocapture"]
fn the_cost_of_a_projection_over_a_fragmented_document() {
    for count in sizes() {
        let k = kernel();
        scattered(&k, count);
        let store = LinkWriter::new(&k, &EVERYONE);
        for coverage in [1u32, 16, 4_096] {
            // The widest coverage over the larger documents is a quarter of
            // a billion pair tests: asked where the environment asks for the
            // full sizes.
            if coverage == 4_096 && count > 4_097 && std::env::var_os("SKEP_READS_COST_FULL").is_none() {
                continue;
            }
            let from: Vec<Address> = (1..=coverage).map(ca).collect();
            let a = link(&store, &doc1(), &from, &[ca(count + 101)]);
            let snap = k.snapshot();
            let region = content_of(&snap, &doc2());
            let (answer, asked, peak) = heap_asked_and_peak(|| project_pages_on(&snap, &a, FROM, &doc2(), &region, &every_home));
            let (set, pages) = answer.expect("answered in pages");
            let most = (MAX_ANSWER_SPANS as u32 / coverage).min(MAX_IMAGE_ISPANS as u32);
            assert_eq!(pages.len() as u32, count.div_ceil(most));
            println!(
                "M1 project: {count} ispans, coverage {coverage}: {} page(s) of {most} ispans; answered {} spans; pair tests {}; asked {asked} B, peak {peak} B",
                pages.len(),
                set.len(),
                u64::from(count) * u64::from(coverage)
            );
        }
    }
}

/// A whole discoverability read of a link of three spans from a document of
/// each size: a witness on the first ispan, on the last content ispan, in
/// the link subspace alone, and none — its pages, the pair tests they make
/// until the first touch, and the heap.
#[test]
#[ignore = "measurement - run by name with --nocapture"]
fn the_cost_of_a_discoverability_read_over_a_fragmented_document() {
    for count in sizes() {
        let k = kernel();
        scattered(&k, count);
        let store = LinkWriter::new(&k, &EVERYONE);
        let first_page = link(&store, &doc1(), &[scattered_at(count, 1)], &[ca(count + 101)]);
        let last_content = link(&store, &doc1(), &[scattered_at(count, count)], &[ca(count + 102)]);
        let none = link(&store, &doc1(), &[ca(count + 103)], &[ca(count + 104)]);
        let snap = k.snapshot();
        let region = surface_of(&snap, &doc2());
        // The pair tests: the witness's span is the link's first, so a page
        // before the witness's tests its every ispan against all three
        // spans, and the witness's page stops at the witness.
        let page = MAX_IMAGE_ISPANS as u64;
        let whole_pages = |ispans: u64| 3 * ispans;
        for (case, a, tests) in [
            ("a touch on the first ispan", &first_page, 1),
            ("a touch on the last content ispan", &last_content, whole_pages((u64::from(count) - 1) / page * page) + (u64::from(count) - 1) % page + 1),
            ("no touch", &none, whole_pages(u64::from(count))),
        ] {
            let (answer, asked, peak) = heap_asked_and_peak(|| discoverable_pages_on(&snap, a, &doc2(), &region, &every_home));
            let (val, pages) = answer.expect("answered in pages");
            println!("M2 discoverable_from: {count} content ispans, {case}: {} page(s); {val}; pair tests {tests}; asked {asked} B, peak {peak} B", pages.len());
        }
        let seated = link(&store, &doc2(), &[ca(count + 105)], &[ca(count + 106)]);
        let link_alone = link(&store, &doc1(), &[ca(count + 107)], &[seated]);
        let snap = k.snapshot();
        assert_eq!(snap.world().m5().link_ispan_count(&doc2()), 1);
        let region = surface_of(&snap, &doc2());
        let (answer, asked, peak) = heap_asked_and_peak(|| discoverable_pages_on(&snap, &link_alone, &doc2(), &region, &every_home));
        let (val, pages) = answer.expect("answered in pages");
        // FROM's span against every ispan, content and link, then TO's
        // against the link ispan's page alone.
        let tests = whole_pages(u64::from(count)) + 2;
        println!("M2 discoverable_from: {count} content ispans and 1 link ispan, a touch in the link subspace alone: {} page(s); {val}; pair tests {tests}; asked {asked} B, peak {peak} B", pages.len());
    }
}

/// A delete preview over a document of 4,096 and of 65,536 ispans, removing
/// one ispan and a thousand: the spans its stab hands the index, the ispans
/// its kept union is built of, the links tested against it, and the heap.
#[test]
#[ignore = "measurement - run by name with --nocapture"]
fn the_cost_of_a_delete_preview_over_a_fragmented_document() {
    for count in [4_096u32, 65_536] {
        let k = kernel();
        scattered(&k, count);
        let store = LinkWriter::new(&k, &EVERYONE);
        // Sixty-four links, link `i` reaching doc2's position `i`: the odd
        // ones nothing else doc2 arranges, the even ones a position 2,000
        // on as well, which every stretch here keeps.
        for i in 1..=64u32 {
            let to = if i % 2 == 0 { ca(2 * (i + 2_000) - 1) } else { ca(count + 200 + i) };
            link(&store, &doc1(), &[ca(2 * i - 1)], &[to]);
        }
        let snap = k.snapshot();
        for width in [1u32, 1_000] {
            let (answer, asked, peak) = heap_asked_and_peak(|| delete_orphans_counted_on(&snap, &doc2(), &vp(1, 1), &n(width), &every_home));
            let said = match &answer {
                Ok((report, work)) => format!("{} orphaned; {work:?}", report.orphaned.len()),
                Err(OrphanError::ImageTooLarge) => format!("refused ImageTooLarge at {count} ispans"),
                Err(e) => format!("refused {e:?}"),
            };
            println!("M3 delete_orphans: {count} ispans, removing {width}: {said}; asked {asked} B, peak {peak} B");
        }
    }
}
