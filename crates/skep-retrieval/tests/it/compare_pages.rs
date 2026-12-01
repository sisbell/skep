//! COMPARE in pages (`Query::compare_page`): operands past the operand
//! budget answered a page of one against a page of the other, never refused
//! for their blocks; the pages' pairs, merged in the one presentation, the
//! report one whole COMPARE answers; a page holding at most the page's
//! blocks a side, none cut; a continuation held to the state its first page
//! read and to the places its go-on names; and the refusals that remain —
//! the spans an operand names, and a fan-out past the pair budget.

use skep_address::{Address, Nat};
use skep_arrangement::{AsOf, Caller, Deposit, HasM5, VSpec, Vstream};
use skep_kernel::Kernel;
use skep_namespace::PrincipalId;
use skep_retrieval::{
    CompareError, CompareGoOn, ComparePage, CompareRegion, CompareReport, CorrPair, Operand,
    OperandGoOn, Query, MAX_COMPARE_OPERAND_BLOCKS,
};

use crate::common::*;

const SYS: Caller = Caller::System;

/// The operand budget as a count of positions or blocks in a `u32`.
const PAGE: u32 = MAX_COMPARE_OPERAND_BLOCKS as u32;

/// The correspondence of position `u1` of `d1` with position `u2` of `d2`.
fn pair(d1: &Address, u1: u32, d2: &Address, u2: u32) -> CorrPair {
    CorrPair { d1: d1.clone(), u1: vp(1, u1), d2: d2.clone(), u2: vp(1, u2), width: n(1) }
}

/// The places the pages of one read began at in each operand: the first
/// place, and each go-on's.
fn places(pages: &[ComparePage]) -> Vec<(u32, u32)> {
    let small = |nat: &Nat| u32::try_from(nat).expect("a small place");
    std::iter::once((1, 1)).chain(pages.iter().filter_map(|page| page.next.as_ref()).map(|next| (small(&next.rho1.at), small(&next.rho2.at)))).collect()
}

/// Compares two versions of a file of `count` ispans in pages: the file,
/// and a version of it with one position gone from its middle. Neither
/// operand is refused for its blocks; the calls are a page of the one
/// against a page of the other, each holding at most the operand budget's
/// blocks a side, the second operand begun again at each new page of the
/// first; and the pages' pairs, merged, are the report the two arrangements
/// define — every position of the first version beside the place the second
/// holds it, the one position the second lost aside.
fn two_versions_compared_in_pages(count: u32) {
    let k = mem_kernel();
    scattered(&k, count);
    let second = version_of(&k, &doc2(), 2);
    let gone = count / 2;
    Vstream::new(&k).delete(SYS, &second, vp(1, gone), n(1), AsOf::Typed(k.current_seq())).expect("delete commits");
    let snap = k.snapshot();
    let (rho1, rho2) = (whole(&doc2(), count), whole(&second, count));
    assert_eq!(
        Query::new(&snap).compare_named(&rho1, &rho2),
        Err(CompareError::TooManyBlocks { operand: Operand::First }),
        "the whole form answers one page or refuses"
    );
    let pages = compare_pages(&snap, &rho1, &rho2).expect("never refused for the blocks");
    let (p_pages, q_pages) = (count.div_ceil(PAGE), (count - 1).div_ceil(PAGE));
    assert_eq!(pages.len() as u32, p_pages * q_pages, "every page of the one against every page of the other");
    // Each block is one position, so a page's blocks are the places between
    // two go-ons: the second operand's pages in turn against one page of
    // the first, then the first's next.
    let expected: Vec<(u32, u32)> = (0..p_pages).flat_map(|p| (0..q_pages).map(move |q| (1 + p * PAGE, 1 + q * PAGE))).collect();
    assert_eq!(places(&pages), expected);
    assert!(pages.iter().all(|page| page.rep.len() <= 2 * MAX_COMPARE_OPERAND_BLOCKS));
    let want: Vec<CorrPair> = (1..=count).filter(|v| *v != gone).map(|v| pair(&doc2(), v, &second, if v < gone { v } else { v - 1 })).collect();
    assert_eq!(report_of(pages), CompareReport(want), "the pages merged are the whole report");
}

/// TWO VERSIONS OF A FILE PAST THE OPERAND BUDGET ARE COMPARED IN PAGES: at
/// 12,289 ispans a side, four pages of each operand and sixteen calls.
#[test]
fn two_versions_past_the_operand_budget_are_compared_in_pages() {
    two_versions_compared_in_pages(12_289);
}

/// The same at the store's placing cap, 65,536 ispans a side: sixteen pages
/// of each operand, 256 calls.
#[test]
#[ignore = "256 calls over two documents of 65,536 ispans - gate-full only"]
fn two_versions_of_65_536_ispans_are_compared_in_pages() {
    two_versions_compared_in_pages(1 << 16);
}

/// THE PAGES OF A COMPARE, MERGED, ARE ONE WHOLE COMPARE'S REPORT, pair for
/// pair and in its order: over operands of several regions and documents,
/// spans that repeat, nest, overlap, run past a document's end and resolve
/// nothing, a region read as named beside one that floats, and an operand
/// that is empty, the report read at every page size from one block to ten
/// is the listing the whole form answers — pairs that share both feet and
/// differ in width among them, which stand on two pages either way round
/// and are listed narrower first at every size. A read that fits one page
/// is that page, with no rest.
#[test]
fn the_pages_of_a_compare_merged_are_one_whole_compares_report() {
    let k = mem_kernel();
    three_ispans(&k); // doc1 = [a, b, c]; doc2 = [x][ca1, ca2][ca1]
    let vs = Vstream::new(&k);
    // pdoc: a published edition whose head holds doc1's words twice over.
    vs.insert(P1, &pdoc(), vp(1, 1), vec![val(b"p"), val(b"q")], declared(), AsOf::Typed(k.current_seq())).expect("deposit commits");
    let (head, _) = vs.version(PrincipalId(1), &pdoc(), None).expect("the owner versions its edition");
    vs.insert(P1, &pdoc(), vp(1, 3), vec![val(b"r")], declared(), AsOf::Typed(k.current_seq())).expect("deposit commits");
    let snap = k.snapshot();
    let region = |doc: Address, own: bool, spans: &[(u32, u32)]| CompareRegion {
        region: region_spec(doc, spans.iter().map(|&(from, count)| vspan(1, from, count)).collect()),
        own,
    };
    let operands: Vec<Vec<CompareRegion>> = vec![
        vec![region(doc2(), false, &[(1, 4)])],
        vec![region(doc1(), false, &[(1, 3), (1, 2), (2, 9)]), region(doc2(), false, &[(2, 3), (1, 4)])],
        vec![region(doc2(), false, &[(1, 4), (1, 4), (3, 1)]), region(doc1(), false, &[(1, 3)])],
        vec![region(pdoc(), false, &[(1, 5)]), region(pdoc(), true, &[(1, 5)]), region(head.clone(), false, &[(2, 2)])],
        vec![region(doc1(), false, &[(7, 3)]), region(doc2(), false, &[(1, 1)]), region(doc1(), false, &[(3, 1)])],
        vec![region(doc1(), false, &[(9, 2)])],
        // Two windows of one start behind a block of their own: against
        // another operand's two, their pairs tie on both feet, differ in
        // width, and at a page of two blocks stand on two pages.
        vec![region(doc1(), false, &[(3, 1), (1, 3), (1, 1)])],
        vec![],
    ];
    let q = Query::new(&snap);
    let (mut reads, mut paged, mut shared) = (0, 0, 0);
    for rho1 in &operands {
        for rho2 in &operands {
            let want = q.compare_named(rho1, rho2).expect("within one page");
            shared += want.as_slice().windows(2).filter(|w| (&w[0].d1, &w[0].u1, &w[0].d2, &w[0].u2) == (&w[1].d1, &w[1].u1, &w[1].d2, &w[1].u2) && w[0].width != w[1].width).count();
            assert_eq!(q.compare_page(rho1, rho2, None), Ok(ComparePage { rep: want.clone(), next: None }), "a read that fits is one page");
            for blocks in 1..=10usize {
                let pages = compare_pages_of(&snap, rho1, rho2, blocks).expect("answered in pages");
                paged += usize::from(pages.len() > 1);
                assert_eq!(report_of(pages), want, "{rho1:?} against {rho2:?} in pages of {blocks}");
                reads += 1;
            }
        }
    }
    assert_eq!(reads, 640);
    assert!(paged > 100 && shared > 10, "the grid reads in many pages, and meets pairs of one pair of feet and two widths: {paged} paged, {shared} such");
}

/// A PAGE HOLDS AT MOST ITS BLOCKS A SIDE AND CUTS NONE, and the calls walk
/// the grid: over operands of wide and narrow blocks, in pages of three, a
/// go-on's place is the place a block opens at, the second operand begins
/// again at each new page of the first, and a call's pairs lie between the
/// places its two pages hold.
#[test]
fn a_page_holds_at_most_its_blocks_a_side_and_cuts_none() {
    let k = mem_kernel();
    let vs = insert3(&k); // doc1 = ca(1..3), one ispan
    // doc2: eight ispans of widths 3, 1, 2, 3, 1, 2, 3, 1 — sixteen positions.
    let widths = [3u32, 1, 2, 3, 1, 2, 3, 1];
    let specs: Vec<VSpec> = widths.iter().map(|&width| VSpec { source: doc1(), span: vspan(1, 1, width) }).collect();
    vs.copy(P1, &doc2(), vp(1, 1), &specs, AsOf::Typed(k.current_seq())).expect("copy commits");
    let snap = k.snapshot();
    let opens: Vec<u32> = widths.iter().scan(1u32, |at, width| {
        let opened = *at;
        *at += width;
        Some(opened)
    }).collect();
    let (rho1, rho2) = (whole(&doc2(), 16), whole(&doc2(), 16));
    let pages = compare_pages_of(&snap, &rho1, &rho2, 3).expect("answered in pages");
    assert_eq!(pages.len(), 9, "three pages of each operand");
    let places = places(&pages);
    let page_starts = [opens[0], opens[3], opens[6]];
    let expected: Vec<(u32, u32)> = page_starts.iter().flat_map(|p| page_starts.iter().map(move |q| (*p, *q))).collect();
    assert_eq!(places, expected, "each page begins where a block opens, three blocks on");
    let bounds = |at: u32| -> (u32, u32) {
        let index = page_starts.iter().position(|start| *start == at).expect("a page's start");
        (at, page_starts.get(index + 1).copied().unwrap_or(17))
    };
    for (page, (p_at, q_at)) in pages.iter().zip(&places) {
        let ((p_lo, p_hi), (q_lo, q_hi)) = (bounds(*p_at), bounds(*q_at));
        for c in page.rep.iter() {
            let (u1, u2, width) = (u32::try_from(&c.u1.ordinal).unwrap(), u32::try_from(&c.u2.ordinal).unwrap(), u32::try_from(&c.width).unwrap());
            assert!(p_lo <= u1 && u1 + width <= p_hi && q_lo <= u2 && u2 + width <= q_hi, "a page's pairs lie in its own blocks: {c:?}");
        }
    }
    assert_eq!(report_of(pages), Query::new(&snap).compare_named(&rho1, &rho2).expect("within one page"));
}

/// The first page of a paged read of doc2 against `other`, in pages of
/// `blocks`, and its go-on.
fn first_page(k: &Kernel<World>, other: &Address, blocks: usize) -> CompareGoOn {
    let snap = k.snapshot();
    Query::new(&snap)
        .compare_page_within(&whole(&doc2(), 9), &whole(other, 9), None, blocks)
        .expect("a first page")
        .next
        .expect("a go-on")
}

/// ONE STATE A PAGE SET. A continuation is answered while every arrangement
/// its operands read stands as the first page read it, and refused
/// `PageMoved`, naming the document, once one has changed: a draft operand
/// written, in either operand; a version landed that a region's readers
/// float to; a deposit on a member an operand reads. A write to another
/// document moves the board and no operand. The read begun again answers
/// the new state.
#[test]
fn a_compares_continuation_is_refused_once_an_operand_has_moved() {
    let k = mem_kernel();
    three_ispans(&k); // doc2 = [x][ca1, ca2][ca1], three ispans
    let vs = Vstream::new(&k);
    let second = version_of(&k, &doc2(), 2);
    let continued = |k: &Kernel<World>, other: &Address, cur: &CompareGoOn| {
        let snap = k.snapshot();
        Query::new(&snap).compare_page_within(&whole(&doc2(), 9), &whole(other, 9), Some(cur), 2)
    };
    let next = first_page(&k, &second, 2);
    assert_eq!(
        next,
        CompareGoOn {
            rho1: OperandGoOn { at: n(1), surface: doc2(), arranged_at: k.snapshot().world().m5().arranged_at(&doc2()) },
            rho2: OperandGoOn { at: n(4), surface: second.clone(), arranged_at: k.snapshot().world().m5().arranged_at(&second) },
        },
        "the first operand's page again, against the second's next"
    );
    // Another document's write moves the board and no operand.
    vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"z")], Deposit::Undeclared, AsOf::Typed(k.current_seq())).expect("insert commits");
    assert!(continued(&k, &second, &next).is_ok());
    // The second operand's draft is written.
    vs.insert(SYS, &second, vp(1, 1), vec![val(b"w")], Deposit::Undeclared, AsOf::Typed(k.current_seq())).expect("insert commits");
    assert_eq!(continued(&k, &second, &next), Err(CompareError::PageMoved(second.clone())), "nothing answered");
    // The first operand's.
    let next = first_page(&k, &second, 2);
    vs.insert(P1, &doc2(), vp(1, 1), vec![val(b"v")], Deposit::Undeclared, AsOf::Typed(k.current_seq())).expect("insert commits");
    assert_eq!(continued(&k, &second, &next), Err(CompareError::PageMoved(doc2())));
    // Begun again: the new state, whole.
    let snap = k.snapshot();
    let (rho1, rho2) = (whole(&doc2(), 9), whole(&second, 9));
    assert_eq!(report_of(compare_pages_of(&snap, &rho1, &rho2, 2).expect("read again")), Query::new(&snap).compare_named(&rho1, &rho2).expect("within one page"));

    // A published document read where its readers float: a version landed
    // between two pages moves them, and a deposit on the head moves the head.
    vs.insert(P1, &pdoc(), vp(1, 1), vec![val(b"p"), val(b"q"), val(b"r")], declared(), AsOf::Typed(k.current_seq())).expect("deposit commits");
    let (head, _) = vs.version(PrincipalId(1), &pdoc(), None).expect("the owner versions its edition");
    let next = first_page(&k, &pdoc(), 1);
    assert_eq!(next.rho2.surface, head, "the member the bare address floats to");
    vs.insert(P1, &pdoc(), vp(1, 4), vec![val(b"s")], declared(), AsOf::Typed(k.current_seq())).expect("a deposit on the head");
    assert_eq!(continued(&k, &pdoc(), &next), Err(CompareError::PageMoved(pdoc())), "a deposit on the member read");
    let next = first_page(&k, &pdoc(), 1);
    vs.version(PrincipalId(1), &pdoc(), None).expect("a second version lands");
    assert_eq!(continued(&k, &pdoc(), &next), Err(CompareError::PageMoved(pdoc())), "the readers float to a new member");
}

/// A CONTINUATION IS HELD TO ITS GO-ON, behind the request's own checks: a
/// place its operand does not hold, and an arrangement that is not the one
/// read there, are `BadContinuation`; a state that is not the operand's is
/// `PageMoved`; and the gate and the span count speak first, as on a first
/// page.
#[test]
fn a_compares_continuation_is_held_to_the_places_its_go_on_names() {
    let k = mem_kernel();
    three_ispans(&k);
    let second = version_of(&k, &doc2(), 2);
    let snap = k.snapshot();
    let q = Query::new(&snap);
    let (rho1, rho2) = (whole(&doc2(), 4), whole(&second, 4));
    let next = q.compare_page_within(&rho1, &rho2, None, 2).expect("a first page").next.expect("a go-on");
    let asked = |cur: &CompareGoOn| q.compare_page_within(&rho1, &rho2, Some(cur), 2).map(|page| page.rep.len());
    assert!(asked(&next).is_ok(), "the control");
    let with = |change: &dyn Fn(&mut CompareGoOn)| {
        let mut cur = next.clone();
        change(&mut cur);
        cur
    };
    for (what, cur) in [
        ("a place past the operand", with(&|cur| cur.rho2.at = n(5))),
        ("no place", with(&|cur| cur.rho1.at = n(0))),
        ("another arrangement", with(&|cur| cur.rho2.surface = doc1())),
        ("the other operand's arrangement", with(&|cur| cur.rho1.surface = second.clone())),
    ] {
        assert_eq!(asked(&cur), Err(CompareError::BadContinuation), "{what}");
    }
    assert_eq!(asked(&with(&|cur| cur.rho1.arranged_at = None)), Err(CompareError::PageMoved(doc2())), "a state the operand is not in");
    // A place inside the operand, whichever it is, is a page of it: the
    // go-on names places, and a page begins at any.
    assert!(asked(&with(&|cur| cur.rho2.at = n(2))).is_ok());
    // The request's own faults first.
    let unregistered_first: Vec<CompareRegion> = whole(&unregistered(), 4);
    assert_eq!(
        q.compare_page_within(&unregistered_first, &rho2, Some(&next), 2).map(|page| page.rep.len()),
        Err(CompareError::DocNotRegistered(unregistered()))
    );
}

/// THE REFUSALS THAT REMAIN. An operand NAMING more spans than the operand
/// budget is refused `TooManyBlocks` before a span is walked, by the paged
/// form as by the whole ones — the first operand's count ahead of the
/// second's — though the same spans' blocks, however many, are pages. And a
/// call's pairs are held to the pair budget: operands that share one
/// address many times over are refused `TooManyPairs` at the page that
/// would report past it, which no page divides.
#[test]
fn the_paged_compare_keeps_the_span_count_and_the_pair_budget() {
    let k = mem_kernel();
    let vs = insert3(&k);
    let ca1 = VSpec { source: doc1(), span: vspan(1, 1, 1) };
    vs.copy(P1, &doc2(), vp(1, 1), &vec![ca1; 257], AsOf::Typed(k.current_seq())).expect("copy commits");
    let snap = k.snapshot();
    let q = Query::new(&snap);
    let one: Vec<CompareRegion> = whole(&doc1(), 1);
    let spans = |count: usize| -> Vec<CompareRegion> { vec![region_spec(doc2(), vec![vspan(1, 1, 1); count]).into()] };
    assert_eq!(q.compare_page(&spans(MAX_COMPARE_OPERAND_BLOCKS), &one, None).map(|page| (page.rep.len(), page.next)), Ok((MAX_COMPARE_OPERAND_BLOCKS, None)));
    assert_eq!(q.compare_page(&spans(MAX_COMPARE_OPERAND_BLOCKS + 1), &one, None), Err(CompareError::TooManyBlocks { operand: Operand::First }));
    assert_eq!(q.compare_page(&one, &spans(MAX_COMPARE_OPERAND_BLOCKS + 1), None), Err(CompareError::TooManyBlocks { operand: Operand::Second }));
    assert_eq!(
        q.compare_page(&spans(MAX_COMPARE_OPERAND_BLOCKS + 1), &spans(MAX_COMPARE_OPERAND_BLOCKS + 1), None),
        Err(CompareError::TooManyBlocks { operand: Operand::First })
    );
    // 256 blocks of one address a side: the pair budget itself. One block
    // more in an operand is one pair past it.
    assert_eq!(q.compare_page(&whole(&doc2(), 256), &whole(&doc2(), 256), None).map(|page| (page.rep.len(), page.next)), Ok((65_536, None)));
    assert_eq!(q.compare_page(&whole(&doc2(), 256), &whole(&doc2(), 257), None), Err(CompareError::TooManyPairs));
    // In pages a fan-out is refused at the page that passes the budget, and
    // answered where each page is inside it.
    let pages = compare_pages_of(&snap, &whole(&doc2(), 257), &whole(&doc2(), 257), 200).expect("each page inside the pair budget");
    assert_eq!((pages.len(), report_of(pages).len()), (4, 257 * 257));
}
