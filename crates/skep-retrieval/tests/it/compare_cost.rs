//! COMPARE's cost over fragmented documents, counted in-process and printed:
//! the calls a whole report takes, its pairs, the heap it asks for and the
//! most it holds at once — two versions of one file at 4,096 and at 65,536
//! ispans a side, a stretch one version holds twice, a version put back as
//! an older one stood, read live and from a world read back from its
//! checkpoint form, and operands that share one address many times over.
//! Run by name with `--nocapture`. Every figure but the last cell's is a
//! count or a byte figure; that cell's times are printed and assert nothing.

use skep_address::Address;
use skep_arrangement::{AsOf, Caller, HasM5, VSpec, Vstream};
use skep_kernel::{Kernel, Snapshot};
use skep_retrieval::{CompareError, CompareRegion, CorrPair};

use crate::common::*;
use crate::heap::heap_asked_and_peak;

const SYS: Caller = Caller::System;

/// One whole COMPARE, read in pages: its report's pairs or its refusal, and
/// the calls it took.
fn compare_whole(snap: &Snapshot<World>, rho1: &[CompareRegion], rho2: &[CompareRegion]) -> (Result<Vec<CorrPair>, CompareError>, usize) {
    match compare_pages(snap, rho1, rho2) {
        Ok(pages) => {
            let calls = pages.len();
            (Ok(report_of(pages).0), calls)
        }
        Err(e) => (Err(e), 1),
    }
}

fn said(answer: &Result<Vec<CorrPair>, CompareError>) -> String {
    match answer {
        Ok(pairs) => format!("{} pairs", pairs.len()),
        Err(e) => format!("refused {e:?}"),
    }
}

#[test]
#[ignore = "measurement - run by name with --nocapture"]
fn the_cost_of_comparing_two_versions_of_one_file() {
    for count in [4_096u32, 65_536] {
        let k = mem_kernel();
        scattered(&k, count);
        let second = version_of(&k, &doc2(), 2);
        // The second version's own change: one position gone from its middle.
        Vstream::new(&k).delete(SYS, &second, vp(1, count / 2), n(1), AsOf::Typed(k.current_seq())).expect("delete commits");
        let snap = k.snapshot();
        let (p, q) = (snap.world().m5().content_ispan_count(&doc2()), snap.world().m5().content_ispan_count(&second));
        let ((answer, calls), asked, peak) = heap_asked_and_peak(|| compare_whole(&snap, &whole(&doc2(), count), &whole(&second, count)));
        println!("M4 compare two versions, {p} x {q} blocks: {calls} call(s); {}; asked {asked} B, peak {peak} B", said(&answer));
    }
}

#[test]
#[ignore = "measurement - run by name with --nocapture"]
fn the_cost_of_comparing_a_copied_stretch_and_a_version_put_back() {
    let count = 4_000u32;
    let k = mem_kernel();
    scattered(&k, count);
    let vs = Vstream::new(&k);
    // The third version holds a stretch twice: positions 101 to 116 of the
    // file placed again at its end.
    let third = version_of(&k, &doc2(), 2);
    vs.copy(SYS, &third, vp(1, count + 1), &[VSpec { source: third.clone(), span: vspan(1, 101, 16) }], AsOf::Typed(k.current_seq())).expect("copy commits");
    // The fourth changes a line elsewhere and shares the rest.
    let fourth = version_of(&k, &third, 1);
    vs.delete(SYS, &fourth, vp(1, 3_000), n(1), AsOf::Typed(k.current_seq())).expect("delete commits");
    // The fifth puts the fourth back as the third stood: the same ispans,
    // in nodes of its own.
    let fifth = version_of(&k, &fourth, 2);
    let gone = snap_ispan(&k, &third, 3_000);
    vs.copy(SYS, &fifth, vp(1, 3_000), &[VSpec { source: gone.0, span: vspan(1, gone.1, 1) }], AsOf::Typed(k.current_seq())).expect("copy commits");
    let snap = k.snapshot();
    let extent = count + 16;
    for (case, left, right) in [("a stretch held twice (3 against 4)", &third, &fourth), ("a version put back (3 against 5)", &third, &fifth)] {
        let ((live, calls), asked, peak) = heap_asked_and_peak(|| compare_whole(&snap, &whole(left, extent), &whole(right, extent)));
        let again = reopened(&snap);
        let opened = compare_whole(&again.snapshot(), &whole(left, extent), &whole(right, extent)).0;
        println!("M4 compare {case}: {calls} call(s); {}; the same report from a world read back: {}; asked {asked} B, peak {peak} B", said(&live), live == opened);
    }
}

/// Where position `at` of `doc` reads from: the document and the ordinal of
/// doc1 it was copied from, every ispan here being one of doc1's positions.
fn snap_ispan(k: &Kernel<World>, doc: &Address, at: u32) -> (Address, u32) {
    let snap = k.snapshot();
    let held = snap.world().m5().point(doc, &vp(1, at)).expect("an arranged position");
    let ordinal = held.tumbler().iter().next_back().expect("an ordinal");
    (doc1(), u32::try_from(ordinal).expect("a small ordinal"))
}

#[test]
#[ignore = "measurement - run by name with --nocapture"]
fn the_cost_of_comparing_operands_that_share_one_address() {
    let k = mem_kernel();
    let vs = insert3(&k);
    let ca1 = VSpec { source: doc1(), span: vspan(1, 1, 1) };
    vs.copy(P1, &doc2(), vp(1, 1), &vec![ca1; 257], AsOf::Typed(k.current_seq())).expect("copy commits");
    let snap = k.snapshot();
    let ((answer, calls), asked, peak) = heap_asked_and_peak(|| compare_whole(&snap, &whole(&doc2(), 256), &whole(&doc2(), 256)));
    println!("M4 compare a fan-out, 256 x 256 blocks of one address: {calls} call(s); {}; asked {asked} B, peak {peak} B", said(&answer));
    let ((answer, calls), asked, peak) = heap_asked_and_peak(|| compare_whole(&snap, &whole(&doc2(), 256), &whole(&doc2(), 257)));
    println!("M4 compare a fan-out, 256 x 257 blocks of one address: {calls} call(s); {}; asked {asked} B, peak {peak} B", said(&answer));
}

#[test]
#[ignore = "measurement - run by name in release with --nocapture"]
fn the_time_of_comparing_two_versions_of_one_file() {
    for count in [4_096u32, 65_536] {
        let k = mem_kernel();
        scattered(&k, count);
        let second = version_of(&k, &doc2(), 2);
        Vstream::new(&k).delete(SYS, &second, vp(1, count / 2), n(1), AsOf::Typed(k.current_seq())).expect("delete commits");
        let snap = k.snapshot();
        let rounds: Vec<String> = (0..3)
            .map(|_| {
                let began = std::time::Instant::now();
                let (answer, calls) = compare_whole(&snap, &whole(&doc2(), count), &whole(&second, count));
                format!("{:.1} ms ({}, {calls} call(s))", began.elapsed().as_secs_f64() * 1e3, said(&answer))
            })
            .collect();
        println!("TIME compare two versions of {count} ispans, three rounds: {}", rounds.join("; "));
    }
}
