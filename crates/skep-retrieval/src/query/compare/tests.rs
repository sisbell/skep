//! The join's own tests: a block's feet and the overlap of two, the
//! presentation's order, and the sweep held to a walk of the whole
//! rectangle, pair for pair, and both to a per-position join on address,
//! with the sweep's comparisons counted against the rectangle's.

use std::collections::HashMap;

use super::*;
use skep_address::validate;

fn t(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("test tumblers are nonempty")
}

fn a(comps: &[u32]) -> Address {
    validate(t(comps)).expect("test addresses are T4-valid")
}

fn n(x: u32) -> Nat {
    Nat::from(x)
}

/// doc1's content element at `ordinal`, M3's minted shape.
fn ca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 1, ordinal])
}

fn vp(subspace: u32, ordinal: u32) -> VPos {
    VPos {
        subspace: n(subspace),
        ordinal: n(ordinal),
    }
}

/// A block over `doc`, which the block borrows and the caller therefore
/// binds first — the same shape `resolve_blocks` has, where the document
/// belongs to the region that named the span.
fn block(doc: &Address, v_ordinal: u32, i_start: Address, width: u32) -> Block<'_> {
    Block::new(
        doc,
        vp(1, v_ordinal),
        Ispan::new(i_start, n(width)).expect("test ispans are well-formed"),
    )
}

#[test]
fn overlap_pair_computes_each_foot_within_its_own_block() {
    // X12 R1: a block answers for its own foot WHOLE — document and
    // position together — so each foot is offset within the block it
    // comes from and both resolve to the overlap's shared start address.
    let (d1, d2) = (a(&[1, 0, 1, 0, 1]), a(&[1, 0, 1, 0, 64]));
    let pb = block(&d1, 1, ca(1), 3); // [ca1, ca4) at V 1..
    let qb = block(&d2, 1, ca(2), 1); // [ca2, ca3) at V 1..
    // The same I-address is a different foot in each block…
    assert_eq!(pb.foot_at(ca(2).tumbler()), (d1.clone(), vp(1, 2)));
    assert_eq!(qb.foot_at(ca(2).tumbler()), (d2.clone(), vp(1, 1)));
    // …and each block's reach is one I-step past its own last position.
    assert_eq!(pb.reach, *ca(4).tumbler());
    assert_eq!(qb.reach, *ca(3).tumbler());
    let c = overlap_pair(&pb, &qb).expect("overlapping I-intervals correspond");
    assert_eq!(c.d1, d1);
    assert_eq!(c.u1.subspace, n(1));
    assert_eq!(c.u1.ordinal, n(2)); // start = ca2 is offset 1 within P
    assert_eq!(c.d2, d2);
    assert_eq!(c.u2.subspace, n(1));
    assert_eq!(c.u2.ordinal, n(1)); // start = ca2 is offset 0 within Q
    assert_eq!(c.width, n(1));
}

#[test]
fn overlap_pair_rejects_disjoint_and_cross_chain_intervals() {
    let (d1, d2) = (a(&[1, 0, 1, 0, 1]), a(&[1, 0, 1, 0, 64]));
    // Same chain, disjoint: [ca1, ca4) vs [ca5, ca6).
    let pb = block(&d1, 1, ca(1), 3);
    let qb = block(&d2, 1, ca(5), 1);
    assert!(overlap_pair(&pb, &qb).is_none());
    // Adjacent (half-open, touching): [ca1, ca4) vs [ca4, ca5) share
    // nothing.
    let qb = block(&d2, 1, ca(4), 1);
    assert!(overlap_pair(&pb, &qb).is_none());
    // Different chains have disjoint I-intervals — the guard rejects
    // BEFORE any ordinal arithmetic runs (co-chain precondition). doc2's
    // own content element 1 is on a chain doc1's `ca` never touches.
    let doc2_ca1 = a(&[1, 0, 1, 0, 64, 0, 1, 1]);
    let qb = block(&d2, 1, doc2_ca1, 2);
    assert!(overlap_pair(&pb, &qb).is_none());
    // A MIXED-LENGTH pair — an 8-component base-chain start against a
    // 9-component fork-chain start — is the one that would underflow
    // `ordinal_gap` if it reached it: `ordinal` reads the last component
    // of each, and two lengths share no chain. It never reaches it. A
    // 9-component tumbler nested inside an 8-component ispan's half-open
    // interval would agree with the ispan on its first seven components
    // and so carry a THREE-component element field, which `Ispan::new`
    // (element field exactly two) refuses — so a valid 9-component start
    // diverges from an 8-component chain at or before the document
    // separator, the two intervals sit in strict tumbler order, and the
    // guard rejects the pair before any ordinal arithmetic. That is what
    // keeps `ordinal_gap` total AND the join address-exact: addresses of
    // different lengths are never equal, so a cross-length pair would be
    // a false correspondence (X12 R1). A document transcluding from both
    // a base chain and a fork chain hands `interval_join` exactly this
    // pair, from the wire.
    let vca1 = a(&[1, 0, 1, 0, 65, 1, 0, 1, 1]); // a fork's length-9 content element
    let nine = block(&d2, 1, vca1, 3);
    assert!(overlap_pair(&pb, &nine).is_none());
    assert!(overlap_pair(&nine, &pb).is_none());
}

#[test]
fn the_presentation_orders_two_pairs_tied_on_d1_u1_d2_by_u2() {
    // X12 R3: one deterministic lexicographic (d1, u1, d2, u2, width)
    // presentation; v1's fold is the identity (finer-than-maximal
    // conforms — R4's canonical form is not required).
    let pair = |u2_ordinal: u32| CorrPair {
        d1: a(&[1, 0, 1, 0, 1]),
        u1: vp(1, 1),
        d2: a(&[1, 0, 1, 0, 64]),
        u2: vp(1, u2_ordinal),
        width: n(1),
    };
    let got = deterministic_presentation(vec![pair(2), pair(1)]);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].u2.ordinal, n(1));
    assert_eq!(got[1].u2.ordinal, n(2));
}

/// THE PRESENTATION ORDERS PAIRS TOTALLY: two pairs that share both feet
/// and differ in width alone — the pairs of two nested windows — are
/// listed narrower first whatever order the join hands them over in, and
/// every ordering of a drawn list is presented as one listing.
#[test]
fn the_presentation_lists_two_pairs_of_one_pair_of_feet_narrower_first() {
    let pair = |u1: u32, u2: u32, width: u32| CorrPair {
        d1: a(&[1, 0, 1, 0, 1]),
        u1: vp(1, u1),
        d2: a(&[1, 0, 1, 0, 64]),
        u2: vp(1, u2),
        width: n(width),
    };
    let widths = |pairs: Vec<CorrPair>| deterministic_presentation(pairs).into_iter().map(|c| c.width).collect::<Vec<_>>();
    assert_eq!(widths(vec![pair(1, 1, 3), pair(1, 1, 2)]), [n(2), n(3)]);
    assert_eq!(widths(vec![pair(1, 1, 2), pair(1, 1, 3)]), [n(2), n(3)]);
    // Every rotation and the reversal of one list: one presentation.
    let listed = vec![pair(1, 1, 3), pair(2, 1, 1), pair(1, 1, 1), pair(1, 2, 2), pair(1, 1, 2), pair(1, 1, 1), pair(1, 2, 1)];
    let want = deterministic_presentation(listed.clone());
    for turn in 0..listed.len() {
        let mut turned = listed.clone();
        turned.rotate_left(turn);
        assert_eq!(deterministic_presentation(turned.clone()), want, "rotated by {turn}");
        turned.reverse();
        assert_eq!(deterministic_presentation(turned), want, "rotated by {turn} and reversed");
    }
    assert_eq!(want.iter().map(|c| (c.u1.ordinal.clone(), c.u2.ordinal.clone(), c.width.clone())).collect::<Vec<_>>(), [
        (n(1), n(1), n(1)),
        (n(1), n(1), n(1)),
        (n(1), n(1), n(2)),
        (n(1), n(1), n(3)),
        (n(1), n(2), n(1)),
        (n(1), n(2), n(2)),
        (n(2), n(1), n(1)),
    ]);
}

/// A block of `count` positions of the content chain `chain` — its leading
/// components — from ordinal `first`, standing at V-ordinal `v` of `doc`.
fn chained<'a>(doc: &'a Address, v: u32, chain: &[u32], first: u32, count: u32) -> Block<'a> {
    let mut start = chain.to_vec();
    start.push(first);
    block(doc, v, a(&start), count)
}

/// The rectangle's walk: every block of `p` against every block of `q`,
/// each overlap's places, by `p`'s place and under it `q`'s — the join the
/// sweep replaces, kept as its oracle. `tests` counts the candidate pairs
/// it tests.
fn rectangle(p: &[Block<'_>], q: &[Block<'_>], tests: &mut u64) -> Vec<(u32, u32)> {
    let mut found = Vec::new();
    for (i, pb) in p.iter().enumerate() {
        for (j, qb) in q.iter().enumerate() {
            *tests += 1;
            if cmp::max(pb.i_start(), qb.i_start()) < cmp::min(&pb.reach, &qb.reach) {
                found.push((i as u32, j as u32));
            }
        }
    }
    found
}

/// The position pairs two block lists correspond at, by a join on address
/// that shares no step with either block join: every position of every
/// block of `q` filed under its I-address, and every position of every
/// block of `p` looked up there. Sorted, so two of these compare as
/// multisets.
fn by_address(p: &[Block<'_>], q: &[Block<'_>]) -> Vec<(Address, Nat, Address, Nat)> {
    let positions = |blocks: &[Block<'_>]| -> Vec<(Address, Address, Nat)> {
        let mut out = Vec::new();
        for block in blocks {
            for (offset, held) in block.ispan.addrs().enumerate() {
                out.push((held, block.doc.clone(), &block.v_start.ordinal + Nat::from(offset)));
            }
        }
        out
    };
    let mut filed: HashMap<Address, Vec<(Address, Nat)>> = HashMap::new();
    for (held, doc, at) in positions(q) {
        filed.entry(held).or_default().push((doc, at));
    }
    let mut out = Vec::new();
    for (held, d1, u1) in positions(p) {
        for (d2, u2) in filed.get(&held).into_iter().flatten() {
            out.push((d1.clone(), u1.clone(), d2.clone(), u2.clone()));
        }
    }
    out.sort();
    out
}

/// The position pairs a pair list denotes: a pair of width `w` is `w`
/// consecutive position pairs on both feet. Sorted, as [`by_address`] is.
fn denoted(pairs: &[CorrPair]) -> Vec<(Address, Nat, Address, Nat)> {
    let mut out = Vec::new();
    for c in pairs {
        let mut offset = n(0);
        while offset < c.width {
            out.push((c.d1.clone(), &c.u1.ordinal + &offset, c.d2.clone(), &c.u2.ordinal + &offset));
            offset += n(1);
        }
    }
    out.sort();
    out
}

/// A small deterministic generator: the cells below draw their block lists
/// from it, so a failure names a round.
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: u32) -> u32 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % u64::from(bound)) as u32
    }
}

/// The three content chains the drawn blocks lie on: two documents' own, of
/// one length, and a member's, a component longer.
const CHAINS: [&[u32]; 3] = [&[1, 0, 1, 0, 1, 0, 1], &[1, 0, 1, 0, 64, 0, 1], &[1, 0, 1, 0, 65, 1, 0, 1]];

/// `count` blocks drawn over a few addresses of the three chains: they
/// overlap, nest, abut and repeat, and stand in no I-order. One block in
/// four stands at the V-start of the one before it, as the blocks of two
/// nested windows of one operand do, so pairs share both feet.
fn drawn<'a>(draw: &mut Draw, doc: &'a Address, count: u32) -> Vec<Block<'a>> {
    let (mut v, mut before) = (1, 1);
    (0..count)
        .map(|_| {
            let width = 1 + draw.below(4);
            let at = if draw.below(4) == 0 { before } else { v };
            let block = chained(doc, at, CHAINS[draw.below(3) as usize], 1 + draw.below(24), width);
            before = at;
            v = at + width;
            block
        })
        .collect()
}

/// THE SWEEP IS THE RECTANGLE'S WALK, pair for pair, and both are the join
/// on address: over drawn block lists of every size up to forty a side —
/// overlapping, nested, abutting and repeated blocks on chains of two
/// lengths — the sweep's places are the rectangle's, each once, the
/// correspondences built of them denote the position pairs a per-position
/// join on address finds, and the report is the same listing either join
/// presents, pairs that share both feet among them.
#[test]
fn the_sweep_finds_the_rectangles_pairs_each_once() {
    let (d1, d2) = (a(&[1, 0, 1, 0, 1]), a(&[1, 0, 1, 0, 64]));
    let mut draw = Draw(7);
    let (mut cases, mut pairs_met, mut shared) = (0, 0usize, 0);
    for round in 0..400u32 {
        let (p, q) = (drawn(&mut draw, &d1, round % 41), drawn(&mut draw, &d2, (round * 7) % 41));
        let mut tests = 0;
        let want = rectangle(&p, &q, &mut tests);
        assert_eq!(tests, (p.len() * q.len()) as u64);
        let mut found = overlapping(&p, &q, &mut |_| {}).expect("within the pair budget");
        found.sort_unstable();
        assert_eq!(found, want, "round {round}: the sweep's pairs are the rectangle's, each once");
        let joined = interval_join(&p, &q).expect("within the pair budget");
        assert_eq!(denoted(&joined), by_address(&p, &q), "round {round}: the join on address");
        // The presentation of the sweep's list is the presentation of the
        // rectangle's: one listing, whichever join found the pairs.
        let walked: Vec<CorrPair> = want.iter().map(|(i, j)| overlap_pair(&p[*i as usize], &q[*j as usize]).expect("an overlap")).collect();
        let presented = deterministic_presentation(joined);
        assert_eq!(presented, deterministic_presentation(walked), "round {round}");
        let feet = |c: &CorrPair| (c.d1.clone(), c.u1.clone(), c.d2.clone(), c.u2.clone());
        shared += presented.windows(2).filter(|w| feet(&w[0]) == feet(&w[1]) && w[0].width != w[1].width).count();
        pairs_met += want.len();
        cases += 1;
    }
    assert_eq!(cases, 400);
    assert!(pairs_met > 5_000 && shared > 30, "the cases meet pairs, and pairs of one pair of feet and two widths: {pairs_met} pairs, {shared} such");
}

/// Two versions of one file of `count` one-position blocks, no address
/// twice: the first holds every second address in order, and the second the
/// same with one block gone from its middle.
fn two_versions<'a>(d1: &'a Address, d2: &'a Address, count: u32) -> (Vec<Block<'a>>, Vec<Block<'a>>) {
    let p: Vec<Block<'a>> = (0..count).map(|k| block(d1, 1 + k, ca(1 + 2 * k), 1)).collect();
    let q: Vec<Block<'a>> = (0..count).filter(|k| *k != count / 2).enumerate().map(|(v, k)| block(d2, 1 + v as u32, ca(1 + 2 * k), 1)).collect();
    (p, q)
}

/// The comparisons the sweep may take of `p` and `q` blocks reporting
/// `pairs`: the two sorts, the merge, and a step an open block met — a
/// pair, or a block let go.
fn sweep_bound(p: usize, q: usize, pairs: usize) -> u64 {
    let sort = |blocks: usize| blocks as u64 * u64::from(usize::BITS - blocks.max(1).leading_zeros()) * 2;
    sort(p) + sort(q) + 2 * (p + q) as u64 + pairs as u64
}

/// THE SWEEP'S WORK IS LINEAR IN THE BLOCKS AND THE PAIRS, counted. Over two
/// versions of one file the rectangle tests every pair of blocks — counted
/// here at 1,024 a side, 1,047,552 candidate tests — and the sweep takes its
/// comparisons inside `2·(P log P + Q log Q) + 2·(P + Q) + pairs`: at 4,096
/// a side, where the rectangle is 16,773,120 tests, some tens of thousands;
/// and at 65,536 a side, joined a page of 4,096 against a page of 4,096 as
/// the paged read joins them, every call's sweep is inside the same bound
/// for its two pages, where the rectangle is 4,096² a call.
#[test]
fn the_sweeps_comparisons_follow_the_blocks_and_the_pairs_never_their_product() {
    let (d1, d2) = (a(&[1, 0, 1, 0, 1]), a(&[1, 0, 1, 0, 64]));
    for count in [1_024u32, 4_096] {
        let (p, q) = two_versions(&d1, &d2, count);
        let mut steps = 0u64;
        let found = overlapping(&p, &q, &mut |n| steps += n).expect("within the pair budget");
        assert_eq!(found.len(), q.len(), "every block of the second version, once");
        let product = (p.len() * q.len()) as u64;
        if count == 1_024 {
            let mut tests = 0u64;
            assert_eq!(rectangle(&p, &q, &mut tests), found);
            assert_eq!(tests, product, "the rectangle tests every pair");
        }
        let bound = sweep_bound(p.len(), q.len(), found.len());
        println!("compare {} x {} blocks: the rectangle {product} candidate tests, the sweep {steps} comparisons (bound {bound})", p.len(), q.len());
        assert!(steps <= bound, "{steps} comparisons past the bound {bound}");
        assert!(steps * 20 < product, "the sweep's comparisons are not the rectangle's: {steps} against {product}");
    }

    // 65,536 a side, in pages: sixteen pages of each, every one against
    // every one.
    let (p, q) = two_versions(&d1, &d2, 1 << 16);
    let page = MAX_COMPARE_OPERAND_BLOCKS;
    let (mut calls, mut steps, mut pairs) = (0u64, 0u64, 0usize);
    for p_page in p.chunks(page) {
        for q_page in q.chunks(page) {
            let mut call = 0u64;
            let found = overlapping(p_page, q_page, &mut |n| call += n).expect("within the pair budget");
            assert!(call <= sweep_bound(p_page.len(), q_page.len(), found.len()), "a call's sweep is inside its bound");
            (calls, steps, pairs) = (calls + 1, steps + call, pairs + found.len());
        }
    }
    println!("compare 65536 x 65535 blocks in pages of {page}: {calls} calls, the sweep {steps} comparisons in all, {pairs} pairs; the rectangle {} candidate tests", (1u64 << 16) * 65_535);
    assert_eq!((calls, pairs), (256, 65_535));
}

/// The rectangle at the operand budget, counted whole: 16,773,120 candidate
/// tests for two versions of 4,096 blocks, and the sweep's pairs exactly.
#[test]
#[ignore = "walks the whole rectangle at the operand budget - gate-full only"]
fn the_rectangle_at_the_operand_budget_tests_every_pair() {
    let (d1, d2) = (a(&[1, 0, 1, 0, 1]), a(&[1, 0, 1, 0, 64]));
    let (p, q) = two_versions(&d1, &d2, 4_096);
    let mut tests = 0u64;
    let walked = rectangle(&p, &q, &mut tests);
    let mut steps = 0u64;
    let mut found = overlapping(&p, &q, &mut |n| steps += n).expect("within the pair budget");
    found.sort_unstable();
    assert_eq!(found, walked);
    println!("compare 4096 x 4095 blocks: the rectangle {tests} candidate tests, the sweep {steps} comparisons");
    assert_eq!(tests, 4_096 * 4_095);
}

/// THE SWEEP IS COMPLETE UNDER FAN-OUT. A stretch one operand holds twice
/// pairs with each place the other holds it — the cross pairs, a place of
/// one with the other place of the other, as well as the aligned ones — and
/// blocks that all hold one address pair every one with every one, the
/// rectangle itself, counted to the pair budget and refused one pair past
/// it.
#[test]
fn the_sweep_reports_every_cross_pair_of_a_stretch_held_twice() {
    let (d1, d2) = (a(&[1, 0, 1, 0, 1]), a(&[1, 0, 1, 0, 64]));
    // Both versions: the file's 200 blocks, then blocks 101 to 116 again at
    // their end; the second version has lost an unrelated block.
    fn version(doc: &Address, gone: Option<u32>) -> Vec<Block<'_>> {
        let file = (0..200u32).filter(move |k| Some(*k) != gone).map(|k| ca(1 + 2 * k));
        let again = (100..116u32).map(|k| ca(1 + 2 * k));
        file.chain(again).enumerate().map(|(v, held)| block(doc, 1 + v as u32, held, 1)).collect()
    }
    let (p, q) = (version(&d1, None), version(&d2, Some(150)));
    let mut found = overlapping(&p, &q, &mut |_| {}).expect("within the pair budget");
    found.sort_unstable();
    let mut tests = 0;
    assert_eq!(found, rectangle(&p, &q, &mut tests));
    // 183 blocks held once in both, and sixteen held twice in both: four
    // pairs apiece.
    assert_eq!(found.len(), 183 + 16 * 4);
    let pairs = interval_join(&p, &q).expect("within the pair budget");
    let cross = pairs.iter().filter(|c| c.u1.ordinal <= n(200) && c.u2.ordinal > n(199)).count();
    assert_eq!(cross, 16, "each block of the stretch at its first place against its second place in the other");
    assert_eq!(denoted(&pairs), by_address(&p, &q));

    // One address throughout: 256 blocks a side is the pair budget itself,
    // and a block more is past it.
    fn all_one(doc: &Address, count: u32) -> Vec<Block<'_>> {
        (0..count).map(|v| block(doc, 1 + v, ca(1), 1)).collect()
    }
    let (p, q) = (all_one(&d1, 256), all_one(&d2, 257));
    assert_eq!(overlapping(&p, &q[..256], &mut |_| {}).map(|found| found.len()).ok(), Some(MAX_COMPARE_PAIRS));
    assert!(overlapping(&p, &q, &mut |_| {}).is_err(), "one pair past the pair budget");
}
