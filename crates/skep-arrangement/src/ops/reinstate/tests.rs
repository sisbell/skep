//! REINSTATE's in-crate claims, in a world whose arrangement and content
//! store are seeded INDEPENDENTLY — a state no engine reaches: the guard
//! order the op states where the unit state can reach it (the destination's
//! publication ahead of every ispan, an ispan's shape ahead of its registration
//! and its bytes, the first defective ispan deciding), THE EVERY-ADDRESS PROBE
//! that COPY's start-alone gate does not make, the ispan budget measured as
//! each ispan lands, and the empty list.

use skep_kernel::Kernel;

use super::*;
use crate::state::M5State;
use crate::testutil::{
    a, ca, doc1, doc2, ispan, la, mem_kernel_of, n, now, pdoc, rejected, seeded_m3, vp, written, GateWorld, P1,
};

/// A world arranging NOTHING — no document holds any position — with the
/// content store holding the bytes of exactly doc1's addresses `present`.
/// What a reinstate places here, no arrangement vouches for: the probe
/// alone decides.
fn gate_kernel(present: &[u32]) -> Kernel<GateWorld> {
    mem_kernel_of(GateWorld { m3: seeded_m3(), content: written(ca, present), m5: M5State::genesis() })
}

/// An ispan of doc1's I-space, `width` positions from `ca(start)`, stated
/// under doc1 — the client's statement as the wire carries it.
fn of_doc1(start: u32, width: u32) -> ShotIspan {
    ShotIspan { origin: doc1(), ispan: ispan(&ca(start), width) }
}

/// Re-places `ispans` at `doc`'s position `at` as its owner, typed against
/// the state as it stands.
fn reinstate(k: &Kernel<GateWorld>, doc: &Address, at: VPos, ispans: &[ShotIspan]) -> Result<Seq, TxnError<ReinstateError>> {
    Vstream::new(k).reinstate(P1, doc, at, ispans, now(k))
}

fn content_count(k: &Kernel<GateWorld>, doc: &Address) -> skep_address::Nat {
    k.snapshot().world().m5().content_count(doc)
}

/// T1a — PUB-2.11 on REINSTATE's destination: the refusal fires ahead of
/// every per-ispan check and ahead of the destination's own shape checks, so an
/// ispan defective in every later way never speaks; into a draft the same ispan
/// is judged, and refused for what it is.
#[test]
fn reinstate_into_a_published_destination_refuses_before_any_ispan_is_judged() {
    let k = gate_kernel(&[]);
    // A link-element start: no content ispan of any origin, over a store
    // holding nothing at all.
    let defective = [ShotIspan { origin: doc1(), ispan: ispan(&la(1), 1) }];
    assert!(matches!(rejected(reinstate(&k, &pdoc(), vp(1, 1), &defective)), ReinstateError::PublishedTarget));
    // Ahead of the destination's own shape checks as well: a link-subspace
    // position past every boundary, with nothing to place.
    assert!(matches!(rejected(reinstate(&k, &pdoc(), vp(2, 99), &[])), ReinstateError::PublishedTarget));
    assert_eq!(content_count(&k, &pdoc()), n(0));
    // The control: into the draft, the ispan is read — and refused for its
    // own defect.
    assert!(matches!(rejected(reinstate(&k, &doc2(), vp(1, 1), &defective)), ReinstateError::BadIspan));
    assert_eq!(content_count(&k, &doc2()), n(0), "a refusal places nothing");
}

/// T1b — the per-ispan order, and WHICH ISPAN SPEAKS. An ispan is judged by its
/// SHAPE (`BadIspan`: the client's stated origin must project to the trunk of
/// the document its start settles) before its origin's REGISTRATION
/// (`SourceNotRegistered`) before its BYTES (`DanglingSource`) — each pinned
/// against the next by an ispan defective in both ways — and the destination's
/// own checks stand ahead of every ispan. The ispans are walked in order and the
/// FIRST defective one decides, whatever defect a later one carries.
#[test]
fn an_ispan_is_judged_by_its_shape_then_its_origin_then_its_bytes_and_the_first_defective_ispan_decides(
) {
    let k = gate_kernel(&[1, 2]);
    // Shape before bytes: an address the store does not hold, stated under
    // the wrong document — `BadIspan`, never `DanglingSource`…
    let mis_stated = ShotIspan { origin: doc2(), ispan: ispan(&ca(9), 1) };
    assert!(matches!(rejected(reinstate(&k, &doc2(), vp(1, 1), &[mis_stated.clone()])), ReinstateError::BadIspan));
    // …and rightly stated, the same address is probed and refused for its
    // absence.
    assert!(matches!(rejected(reinstate(&k, &doc2(), vp(1, 1), &[of_doc1(9, 1)])), ReinstateError::DanglingSource));
    // Registration before bytes: an unregistered document's own address,
    // rightly stated, is refused for the document — the address is never
    // probed.
    let ghost = a(&[1, 0, 1, 0, 71]);
    let ghost_ispan = ShotIspan { origin: ghost.clone(), ispan: ispan(&a(&[1, 0, 1, 0, 71, 0, 1, 1]), 1) };
    assert!(matches!(
        rejected(reinstate(&k, &doc2(), vp(1, 1), &[ghost_ispan.clone()])),
        ReinstateError::SourceNotRegistered
    ));
    // Shape before registration: that same address stated under doc1 is
    // `BadIspan` — its start does not settle doc1.
    assert!(matches!(
        rejected(reinstate(
            &k,
            &doc2(),
            vp(1, 1),
            &[ShotIspan { origin: doc1(), ispan: ispan(&a(&[1, 0, 1, 0, 71, 0, 1, 1]), 1) }],
        )),
        ReinstateError::BadIspan
    ));
    // The destination's own checks stand ahead of every ispan.
    assert!(matches!(
        rejected(reinstate(&k, &doc2(), vp(2, 1), &[mis_stated.clone()])),
        ReinstateError::NotContentSubspace
    ));
    assert!(matches!(rejected(reinstate(&k, &doc2(), vp(1, 2), &[mis_stated.clone()])), ReinstateError::OutOfBounds));
    assert_eq!(content_count(&k, &doc2()), n(0), "every refusal places nothing");
    // A stated origin that is a MEMBER of the minting document's chain
    // projects to it (PUB-2.15) and is admitted: doc1's first version
    // address names doc1's I-space.
    reinstate(&k, &doc2(), vp(1, 1), &[ShotIspan { origin: a(&[1, 0, 1, 0, 1, 1]), ispan: ispan(&ca(1), 1) }])
        .expect("a member names its document's own I-space");
    assert_eq!(content_count(&k, &doc2()), n(1));
    // WHICH ISPAN SPEAKS: the list is walked and the first defective ispan
    // decides. A sound ispan, then a mis-stated one: the second's verdict.
    assert!(matches!(
        rejected(reinstate(&k, &doc2(), vp(1, 2), &[of_doc1(2, 1), mis_stated.clone()])),
        ReinstateError::BadIspan
    ));
    // A dangling ispan, then a mis-stated one: the FIRST's verdict — read the
    // other way (guards outermost, ispans within) `BadIspan` would win.
    assert!(matches!(
        rejected(reinstate(&k, &doc2(), vp(1, 2), &[of_doc1(9, 1), mis_stated.clone()])),
        ReinstateError::DanglingSource
    ));
    // An unregistered origin, then a mis-stated ispan: the first's again.
    assert!(matches!(
        rejected(reinstate(&k, &doc2(), vp(1, 2), &[ghost_ispan, mis_stated])),
        ReinstateError::SourceNotRegistered
    ));
    assert_eq!(content_count(&k, &doc2()), n(1), "the one admitted ispan alone was placed");
}

/// T1c — THE EVERY-ADDRESS PROBE. A client-named ispan was resolved from no
/// arrangement, so S3★'s induction does not cover its interior: every
/// address is asked, not the start alone. An ispan whose FIRST address holds a
/// value and whose THIRD does not is `DanglingSource` — the ispan COPY's
/// start-alone gate admits (`copy::tests`, Open decision #5's default) —
/// while the same start over the two present addresses commits, and a hole
/// AT the start is refused as any other.
#[test]
fn every_address_of_an_ispan_is_probed_not_its_start_alone() {
    let k = gate_kernel(&[1, 2]);
    assert!(matches!(rejected(reinstate(&k, &doc2(), vp(1, 1), &[of_doc1(1, 3)])), ReinstateError::DanglingSource));
    assert_eq!(content_count(&k, &doc2()), n(0), "a refusal places nothing");
    reinstate(&k, &doc2(), vp(1, 1), &[of_doc1(1, 2)]).expect("an ispan whose every address holds a value is admitted");
    assert_eq!(content_count(&k, &doc2()), n(2));
    assert!(matches!(rejected(reinstate(&k, &doc2(), vp(1, 3), &[of_doc1(3, 1)])), ReinstateError::DanglingSource));
    assert_eq!(content_count(&k, &doc2()), n(2));
}

/// T1e — the staging form keeps REINSTATE's own bound and reads the working
/// world. In `GateWorld` — `Record = M5Rec`, no mint and no byte write —
/// placements staged under one transaction each judge the boundary the
/// placement before them left: a second past it is refused, and the refusal
/// discards the first with it, nothing committed; three in order commit as
/// one, the arrangement what their order made.
#[test]
fn a_staged_reinstate_reads_the_working_world_and_a_refusal_discards_the_whole_transaction() {
    let k = gate_kernel(&[1, 2, 3]);
    let key = [M3State::content_lock_key(&doc2())];
    let before = k.current_seq();
    // Ordinal 3 lies past the boundary the first placement leaves (one
    // position arranged, so 2 is the append boundary): refused, and the
    // first placement goes with it.
    let refused = rejected(k.transact(&key, |stg| {
        stage_reinstate_at(stg, P1, &doc2(), vp(1, 1), &[of_doc1(1, 1)], AsOf::Unchecked)?;
        stage_reinstate_at(stg, P1, &doc2(), vp(1, 3), &[of_doc1(2, 1)], AsOf::Unchecked)
    }));
    assert_eq!(refused, ReinstateError::OutOfBounds);
    assert_eq!(k.current_seq(), before, "the refusal commits nothing of the transaction");
    assert_eq!(content_count(&k, &doc2()), n(0));
    // In order: ca(1) at 1; ca(3) at the boundary the first left; ca(2)
    // between them — one ispan, the ispan-list's own merge.
    k.transact(&key, |stg| {
        stage_reinstate_at(stg, P1, &doc2(), vp(1, 1), &[of_doc1(1, 1)], AsOf::Unchecked)?;
        stage_reinstate_at(stg, P1, &doc2(), vp(1, 2), &[of_doc1(3, 1)], AsOf::Unchecked)?;
        stage_reinstate_at(stg, P1, &doc2(), vp(1, 2), &[of_doc1(2, 1)], AsOf::Unchecked)
    })
    .expect("three placements commit as one");
    let s = k.snapshot();
    let m5 = s.world().m5();
    assert_eq!(m5.content_count(&doc2()), n(3));
    for (ord, addr) in [(1, ca(1)), (2, ca(2)), (3, ca(3))] {
        assert_eq!(m5.point(&doc2(), &vp(1, ord)), Some(addr), "ordinal {ord}");
    }
    assert_eq!(m5.content_ispan_count(&doc2()), 1);
}

/// T1d — the ispan budget and the empty list. The cap binds the ACCUMULATOR,
/// measured as each ispan lands, so an over-budget list is refused at the cap
/// with nothing placed; a list of exactly the budget is placed whole — and
/// since it names ONE address every time, it is also the duplicate edge
/// pinned: an ispan already arranged is placed again, as a self-copy's is. Two
/// I-adjacent ispans of one origin coalesce into one ispan of the accumulator.
/// An empty list is `EmptyResult`, behind the destination's own checks.
#[test]
fn the_budget_is_measured_as_each_ispan_lands_duplicates_are_admitted_and_an_empty_list_is_refused(
) {
    let k = gate_kernel(&[1, 2, 3]);
    // `ca(1)` named MAX_PLACED_ISPANS + 1 times: `shift(ca(1), 1) = ca(2) ≠
    // ca(1)`, so no two coalesce and every one pushes.
    let same: Vec<ShotIspan> =
        std::iter::repeat_with(|| of_doc1(1, 1)).take(MAX_PLACED_ISPANS + 1).collect();
    assert!(matches!(rejected(reinstate(&k, &doc2(), vp(1, 1), &same)), ReinstateError::TooManyIspans));
    assert_eq!(content_count(&k, &doc2()), n(0), "refused inside the closure: nothing staged");
    // Exactly the budget: placed whole, one address MAX_PLACED_ISPANS times.
    reinstate(&k, &doc2(), vp(1, 1), &same[..MAX_PLACED_ISPANS])
        .expect("a placement of exactly the budget commits, duplicates and all");
    let s = k.snapshot();
    assert_eq!(s.world().m5().content_ispan_count(&doc2()), MAX_PLACED_ISPANS);
    assert_eq!(s.world().m5().content_count(&doc2()), n(MAX_PLACED_ISPANS as u32));
    assert_eq!(s.world().m5().point(&doc2(), &vp(1, 2)), Some(ca(1)), "the same address again");
    // I-adjacent ispans of one origin are one ispan of the accumulator.
    reinstate(&k, &doc1(), vp(1, 1), &[of_doc1(1, 1), of_doc1(2, 2)]).expect("adjacent ispans commit");
    assert_eq!(k.snapshot().world().m5().content_ispan_count(&doc1()), 1);
    assert_eq!(k.snapshot().world().m5().content_count(&doc1()), n(3));
    // The empty list — and the destination's checks ahead of it.
    assert!(matches!(rejected(reinstate(&k, &doc1(), vp(1, 4), &[])), ReinstateError::EmptyResult));
    assert!(matches!(rejected(reinstate(&k, &doc1(), vp(2, 1), &[])), ReinstateError::NotContentSubspace));
    assert!(matches!(rejected(reinstate(&k, &doc1(), vp(1, 0), &[])), ReinstateError::OutOfBounds));
    assert_eq!(k.snapshot().world().m5().content_count(&doc1()), n(3));
}
