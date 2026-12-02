//! What a `read_link` list costs the surface that answers it, counted: the
//! heap one request asks for and holds, at a list whose values carry the
//! most spans a list may and at a list of a wire list's worth of small
//! links, none of them retracted, one in sixteen and every one — with the
//! heap the lookup of each link's retraction asks beside it.
//!
//! The cell is `#[ignore]`d and judges no figure: each is printed, one
//! `L-MEASURE` line a row, for a reader to set beside another build's. Its
//! one time is a note of the machine it ran on, printed and never judged.

use std::sync::Arc;
use std::time::Instant;

use skep_address::{validate, Address, Span, Tumbler};
use skep_discovery::retracted_at_on;
use skep_febe::{Op, Response};
use skep_kernel::Kernel;
use skep_links::SlotArg;

use crate::common::*;
use crate::heap::heap_asked_and_peak;

/// `doc` extended by `tail`.
fn child(doc: &Address, tail: &[u32]) -> Address {
    let comps = doc.tumbler().iter().cloned().chain(tail.iter().map(|&c| nat(c)));
    validate(Tumbler::new(comps).expect("nonempty")).expect("a T4-valid child address")
}

/// The I-span of `width` positions from `doc`'s content ordinal `first`.
fn i_span(doc: &Address, first: u32, width: u32) -> Span {
    let start = child(doc, &[0, 1, first]);
    let mut displacement = vec![0u32; start.tumbler().len()];
    *displacement.last_mut().expect("nonempty") = width;
    Span::new(start.tumbler().clone(), tum(&displacement)).expect("a content I-span")
}

/// One `read_link` of `links`, counted: the entries answered, the spans
/// their values carry, the heap the request asked and held, and the time it
/// took.
fn listed(fx: &Fixture, links: &[Address]) -> (usize, usize, u64, u64, u128) {
    let read = || ex(&fx.febe, fx.user, Op::ReadLink { links: links.to_vec() });
    let _ = read();
    let began = Instant::now();
    let (answer, asked, held) = heap_asked_and_peak(read);
    let took = began.elapsed().as_micros();
    let Response::LinkValue { links: entries, .. } = answer else { panic!("the list is answered") };
    let spans = entries.iter().filter_map(|entry| entry.link.as_ref()).flat_map(|link| link.slots()).map(|slot| slot.len()).sum();
    (entries.len(), spans, asked, held, took)
}

/// THE LINK LIST, MEASURED AT THE SURFACE: the heap one `read_link` asks and
/// holds for thirty-two links of 4,096 spans apiece — the most spans a list
/// may carry — and for 4,096 links of the correspondence record's shape, one
/// I-span from, one to and a ten-component type, with none of them
/// retracted, one in sixteen and every one; and beside each the heap the
/// lookups of the links' retractions ask.
#[test]
#[ignore = "timing test - gate-full only"]
fn a_link_list_reports_what_its_read_asks_of_the_heap() {
    let kernel: Arc<Kernel<World>> = kernel();
    let fx = fixture_on(surface_over(Arc::clone(&kernel)));
    let home = create_doc(&fx);
    let other = create_doc(&fx);
    let ty = child(&home, &[0, 3, 1]);
    let make = |from: SlotArg, to: SlotArg, ty: &Address| {
        ack_addr(ex(&fx.febe, fx.user, Op::MakeLink { home: home.clone(), from, to, ty: SlotArg::Addrs(vec![ty.clone()]), replaces: None })).0
    };
    // Thirty-two links of 4,095 `from` addresses and one type: no two equal.
    let wide: Vec<Address> = (0..32u32)
        .map(|j| {
            let from = (1..4_095).map(|k| child(&home, &[0, 1, k])).chain([child(&home, &[0, 1, 5_000 + j])]).collect();
            make(SlotArg::Addrs(from), SlotArg::Addrs(vec![]), &ty)
        })
        .collect();
    let (entries, spans, asked, held, took) = listed(&fx, &wide);
    println!("L-MEASURE a list of {entries} links carrying {spans} spans: the read asks {asked} B and holds {held} B (NOTE {took} µs)");
    // 4,096 links of the record's shape.
    let record_ty = child(&home, &[0, 3, 10, 1, 1]);
    let records: Vec<Address> = (0..4_096u32)
        .map(|n| make(SlotArg::Spans(vec![i_span(&home, 100_001 + 5 * n, 5)]), SlotArg::Spans(vec![i_span(&other, 100_001 + 5 * n, 5)]), &record_ty))
        .collect();
    let lookups = |what: &str| {
        let snap = kernel.snapshot();
        let (found, asked, held) = heap_asked_and_peak(|| records.iter().filter(|a| retracted_at_on(&snap, a).is_some()).count());
        println!("L-MEASURE the retraction lookups of the 4096 links, {what}: {found} found, asking {asked} B and holding {held} B");
    };
    let mut retracted = 0;
    for (what, every) in [("none retracted", 0usize), ("one in sixteen retracted", 16), ("every one retracted", 1)] {
        if every > 0 {
            for target in records.iter().step_by(every) {
                if let Response::AckAddr { committed: true, .. } = ex(&fx.febe, fx.user, Op::Nullify { home: home.clone(), target: target.clone() }) {
                    retracted += 1;
                }
            }
        }
        let (entries, spans, asked, held, took) = listed(&fx, &records);
        println!("L-MEASURE a list of {entries} record-shaped links carrying {spans} spans, {what} ({retracted} in all): the read asks {asked} B and holds {held} B (NOTE {took} µs)");
        lookups(what);
    }
}
