//! The handle and what its operations share, tested. The per-op-bound claim,
//! verified literally: a MINIMAL world — `HasM5 + HasM3`, `Record = M5Rec`
//! (the identity `From`) — drives `delete` and `rearrange`, their in-place
//! refusal included, and answers the shot's admission, with no content store
//! and no `From<M3Rec>`; and the handle prints though that world does not.
//! J0's allocation step, driven in a world of M3 and M4 alone, which is all it
//! reads. And the two budgets, each measured against M2's own encoding and
//! ceiling rather than restated.

use serde::{Deserialize, Serialize};
use skep_content::ContentStore;
use skep_kernel::{Kernel, Seq, TxnError};
use skep_namespace::{M3State, PrincipalId};

use super::*;
use crate::error::{DeleteError, InsertError, PublishError, RearrangeError};
use crate::ownership::Caller;
use crate::shot::{Shot, ShotIspan};
use crate::state::{M5Rec, M5State};
use crate::deposit::Deposit;
use crate::ispan_list::IspanList;
use crate::seat::stage_seat_link;
use crate::testutil::{a, ca, doc1, doc2, mem_kernel_of, n, nth_doc, pca, pdoc, rejected, ispan, seeded_m3, vp};
use crate::vspace::VSpec;
use crate::HasM5;

#[derive(Clone, Serialize, Deserialize)]
struct MiniWorld {
    m3: M3State,
    m5: M5State,
}

impl WorldState for MiniWorld {
    type Record = M5Rec;
    fn apply(&self, at: Seq, r: &M5Rec) -> MiniWorld {
        MiniWorld {
            m3: self.m3.clone(),
            m5: self.m5.apply_m5(at, r),
        }
    }
}
impl HasM3 for MiniWorld {
    fn m3(&self) -> &M3State {
        &self.m3
    }
}
impl HasM5 for MiniWorld {
    fn m5(&self) -> &M5State {
        &self.m5
    }
}

fn mini_kernel() -> Kernel<MiniWorld> {
    let m5 = M5State::genesis().apply_m5(Seq(0), &M5Rec::ContentPlace {
        doc: doc1(),
        at: n(1),
        ispans: vec![ispan(&ca(1), 5)],
    });
    mem_kernel_of(MiniWorld {
        m3: seeded_m3(),
        m5,
    })
}

#[test]
fn the_handle_prints_its_arm_without_its_world_being_printable() {
    // `MiniWorld` is not `Debug`, and the handle is — which is the whole
    // reason the impl is written out rather than derived. What it prints is
    // the one fact that changes what its commits write: whether it carries
    // an attestation, and never the attestation's bytes.
    let k = mini_kernel();
    assert_eq!(
        format!("{:?}", Vstream::new(&k)),
        "Vstream { attested: false, .. }"
    );
    let tag = Attestation::new(1, vec![0x11; 8]).expect("a non-zero tag and a non-empty blob");
    assert_eq!(
        format!("{:?}", Vstream::attested(&k, Some(&tag))),
        "Vstream { attested: true, .. }"
    );
}

/// The two slices J0's allocation step touches — M3's frontier and M4's
/// store — with a record for each, and nothing else: no arrangement, no
/// `M5Rec`. So the step's bounds are witnessed as `MiniWorld` witnesses
/// the per-op ones: it needs M3 and M4 and stages their records alone.
#[derive(Clone, Serialize, Deserialize)]
struct AllocWorld {
    m3: M3State,
    content: ContentStore,
}

#[derive(Clone, Serialize, Deserialize)]
enum AllocRec {
    M3(M3Rec),
    Content(ContentWrite),
    Stretch(ContentStretch),
}

impl From<M3Rec> for AllocRec {
    fn from(r: M3Rec) -> AllocRec {
        AllocRec::M3(r)
    }
}
impl From<ContentWrite> for AllocRec {
    fn from(r: ContentWrite) -> AllocRec {
        AllocRec::Content(r)
    }
}
impl From<ContentStretch> for AllocRec {
    fn from(r: ContentStretch) -> AllocRec {
        AllocRec::Stretch(r)
    }
}

impl WorldState for AllocWorld {
    type Record = AllocRec;
    fn apply(&self, at: Seq, r: &AllocRec) -> AllocWorld {
        match r {
            AllocRec::M3(x) => AllocWorld {
                m3: self.m3.apply_m3(at, x),
                content: self.content.clone(),
            },
            AllocRec::Content(x) => AllocWorld {
                m3: self.m3.clone(),
                content: self.content.apply_write(x),
            },
            AllocRec::Stretch(x) => AllocWorld {
                m3: self.m3.clone(),
                content: self.content.apply_stretch(x),
            },
        }
    }
}
impl HasM3 for AllocWorld {
    fn m3(&self) -> &M3State {
        &self.m3
    }
}
impl HasContent for AllocWorld {
    fn content(&self) -> &ContentStore {
        &self.content
    }
}

#[test]
fn the_allocation_step_mints_writes_and_accumulates_through_the_merge_condition() {
    // J0's one enforcement site, which INSERT and the shot's re-insert
    // both call: each call mints under the home it is given, writes the
    // value there, and accumulates the address through the element that
    // owns the merge condition — so consecutive mints under one home
    // coalesce into one ispan, and a mint under another home, whose address
    // is not I-adjacent, opens an ispan of its own rather than widening the
    // first over addresses nobody allocated.
    let k = mem_kernel_of(AllocWorld {
        m3: seeded_m3(),
        content: ContentStore::default(),
    });
    let keys = [M3State::content_lock_key(&doc1()), M3State::content_lock_key(&doc2())];
    let (ispans, _) = k
        .transact(&keys, |stg| {
            let mut ispans: Vec<Ispan> = Vec::new();
            for (home, byte) in [(doc1(), b"a"), (doc1(), b"b"), (doc2(), b"c")] {
                allocate_for_placement::<_, InsertError>(stg, &home, Val::new(&byte[..]), &mut ispans)?;
            }
            Ok::<_, InsertError>(ispans)
        })
        .expect("the allocations commit");
    let doc2_first = a(&[1, 0, 1, 0, nth_doc(2), 0, 1, 1]);
    assert_eq!(ispans, vec![ispan(&ca(1), 2), ispan(&doc2_first, 1)]);
    // Each address holds the value written at it, and each mint advanced
    // its home's frontier: the next mint under doc1 is ca(3).
    let s = k.snapshot();
    let content = s.world().content();
    for (addr, byte) in [(ca(1), b"a"), (ca(2), b"b"), (doc2_first, b"c")] {
        assert_eq!(content.value_at(addr.tumbler()).map(|p| p.as_bytes()), Some(&byte[..]));
    }
    let (next, _) = s.world().m3().mint_content(&doc1()).expect("doc1 is registered");
    assert_eq!(next, ca(3));
}

#[test]
fn the_placement_budget_stays_inside_the_transaction_budget() {
    // MAX_PLACED_ISPANS is a number with an argument behind it, and the
    // argument is about M2's encoding — so it is measured against that
    // encoding rather than remembered. At the shallowest content address,
    // where the card states it, a full placement must still be a
    // transaction M2 could accept: a cap above the journal's own ceiling
    // would be no cap at all, since the work would be done and then refused
    // downstream, which is the cost the cap exists to refuse. The card's
    // scope is measured too. An ispan journals as its start and its width in
    // M1's written form of a number, so every further component lengthens
    // each ispan by a byte and every seven bits a component holds past its
    // first seven by a byte more: with every component under 128 a full
    // placement still fits at a thousand and twenty components and no
    // longer at a thousand and twenty-one, and at the deepest address a
    // frame spells, 256 components, it fits while each component takes
    // four bytes and no longer where each takes five.
    const SAMPLE: u32 = 32;
    // The encoded bytes each ispan adds to a placement of content ispans whose
    // starts are `depth` components long, every component the address's
    // shape leaves free of them `part` — node, account, a document field of
    // `depth − 7` components (a member nested `depth − 8` deep), then the
    // element's subspace and an ordinal: the three separators and the
    // subspace numeral are a byte each whatever `part` is, and each ordinal
    // is `part` and a little more, so none is I-adjacent to the next and
    // all are as long as `part`.
    let per_ispan = |depth: usize, part: u32| -> u64 {
        let placement = |ispans: u32| -> u64 {
            let ispans: Vec<Ispan> = (1..=ispans)
                .map(|k| {
                    let mut comps = vec![part, 0, part, 0];
                    comps.resize(depth - 3, part);
                    comps.extend([0, 1, part + 2 * k]);
                    ispan(&a(&comps), 1)
                })
                .collect();
            let rec = M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans };
            bincode::serialize(&rec).expect("the record encodes").len() as u64
        };
        let each = (placement(SAMPLE) - placement(0)) / u64::from(SAMPLE);
        assert_eq!(placement(SAMPLE) - placement(0), each * u64::from(SAMPLE), "every ispan of the sample is as long as the next");
        each
    };
    let full = |depth: usize, part: u32| MAX_PLACED_ISPANS as u64 * per_ispan(depth, part);
    assert_eq!(
        ca(1).tumbler().len(),
        8,
        "the premise: the shallowest content address"
    );
    assert_eq!(per_ispan(8, 1), 10, "an ispan at the shallowest content address: its start's count and eight components, and its width");
    assert!(
        full(8, 1) < skep_kernel::MAX_TXN_BYTES / 100,
        "a full placement encodes to ~{} bytes, two orders inside M2's {}",
        full(8, 1),
        skep_kernel::MAX_TXN_BYTES
    );
    // Every component under 128: the crossing lies past a thousand
    // components, four times the 256 a frame spells.
    assert!(full(256, 1) < skep_kernel::MAX_TXN_BYTES, "the deepest address a frame spells fits, each component a byte");
    assert!(full(1_020, 1) < skep_kernel::MAX_TXN_BYTES, "a thousand and twenty components still fit");
    assert!(full(1_021, 1) >= skep_kernel::MAX_TXN_BYTES, "a thousand and twenty-one no longer do");
    // At 256 components, 252 of them free: the count, four of a byte each,
    // the free ones at four bytes or at five, and the width.
    assert_eq!((per_ispan(256, 1 << 21), per_ispan(256, 1 << 28)), (2 + 4 + 4 * 252 + 1, 2 + 4 + 5 * 252 + 1), "four bytes a component, and five");
    assert!(full(256, 1 << 21) < skep_kernel::MAX_TXN_BYTES, "256 components of four bytes each still fit");
    assert!(full(256, 1 << 28) > skep_kernel::MAX_TXN_BYTES, "256 components of five bytes each no longer do");
}

#[test]
fn the_reinsert_budget_is_a_transaction_m2_accepts() {
    // The re-insert's two budgets each have an argument behind them, as
    // MAX_PLACED_ISPANS does, and each is measured against what it is argued
    // from and not against a restatement of it.
    //
    // THE UNITS: M2's accounting — two records a unit, each charged its
    // encoded bytes and its framing. A re-insert of exactly the budget,
    // every unit an atom at the shallowest content address, staged through
    // J0's own step — the one the shot's re-insert calls — in one
    // transaction, commits: the cap refuses no shot M2 could have accepted
    // at that depth, which is what keeps it a bound on the staging rather
    // than a second, tighter journal budget.
    let k = mem_kernel_of(AllocWorld {
        m3: seeded_m3(),
        content: ContentStore::default(),
    });
    let (ispans, _) = k
        .transact(&[M3State::content_lock_key(&doc1())], |stg| {
            let mut ispans: Vec<Ispan> = Vec::new();
            for _ in 0..MAX_REINSERTED_UNITS {
                allocate_for_placement::<_, InsertError>(stg, &doc1(), Val::new(&b"x"[..]), &mut ispans)?;
            }
            Ok::<_, InsertError>(ispans)
        })
        .expect("a re-insert of exactly the units' budget is a transaction M2 accepts");
    // One ispan: the fresh addresses are I-adjacent, which is why the ispan
    // budget alone could never have seen this many values.
    assert_eq!(ispans, vec![ispan(&ca(1), MAX_REINSERTED_UNITS as u32)]);
    // THE POSITIONS, at their own budget, as ONE unit: a run of single-byte
    // values of exactly the positions' budget, staged through J0's stretch
    // step — one range mint and one stretch, two records however wide the
    // ispan — in one transaction, commits, and lands as one ispan.
    let stored = k.snapshot().world().content().len();
    let before = k.current_seq();
    let (ispans, _) = k
        .transact(&[M3State::content_lock_key(&doc2())], |stg| {
            let mut ispans: Vec<Ispan> = Vec::new();
            let bytes: Arc<[u8]> = Arc::from(vec![b'x'; MAX_REINSERTED_VALUES]);
            allocate_stretch_for_placement::<_, InsertError>(stg, &doc2(), bytes, &mut ispans)?;
            Ok::<_, InsertError>(ispans)
        })
        .expect("the positions' budget of single bytes, one unit, is a transaction M2 accepts");
    let doc2_first = a(&[1, 0, 1, 0, nth_doc(2), 0, 1, 1]);
    assert_eq!(ispans, vec![ispan(&doc2_first, MAX_REINSERTED_VALUES as u32)]);
    assert_eq!(k.current_seq().0 - before.0, 2, "two records: the range mint and the stretch");
    assert_eq!(k.snapshot().world().content().len() - stored, 1, "one entry: the stretch");
    // …and the positions' budget is the signed body's: a shot's entry frame
    // spells a re-inserted single byte as a four-byte length and the byte,
    // and the frame routes hold a body to 8 MiB (skep-core's
    // `MAX_REQUEST_BODY`; its composer's suite holds this budget to that
    // constant in turn). The budget is the largest power of two whose
    // one-byte rows fit.
    const SIGNED_BODY_BYTES: usize = 8 * 1024 * 1024;
    const ONE_BYTE_ROW: usize = 4 + 1;
    let fits = |positions: usize| positions * ONE_BYTE_ROW <= SIGNED_BODY_BYTES;
    let budget = MAX_REINSERTED_VALUES;
    assert!(budget.is_power_of_two(), "{budget} is a power of two");
    assert!(fits(budget), "the budget's one-byte rows are past the signed body's {SIGNED_BODY_BYTES} bytes");
    assert!(!fits(2 * budget), "the next power of two fits too: {budget} is not the largest inside the body");
    // The units' budget lies inside the positions': a shot's units are never
    // more than its positions, each unit holding one at least.
    assert!(budget.checked_sub(MAX_REINSERTED_UNITS).is_some(), "the units' budget is past the positions'");
}

#[test]
fn delete_and_rearrange_drive_a_minimal_world() {
    let k = mini_kernel();
    let vs = Vstream::new(&k);
    // The seeded owner of doc1 — the ω gate is exercised, not skipped.
    let p1 = Caller::Principal(PrincipalId(1));
    vs.delete(p1, &doc1(), vp(1, 2), n(1), AsOf::Typed(k.current_seq())).expect("delete commits");
    let seq = vs
        .rearrange(p1, &doc1(), &[vp(1, 1), vp(1, 2), vp(1, 3)], AsOf::Typed(k.current_seq()))
        .expect("rearrange commits");
    let s = k.snapshot();
    assert_eq!(s.seq(), seq);
    let m5 = s.world().m5();
    // After deleting V2 (ca(2)): [ca1, ca3, ca4, ca5]; pivot at [1,2,3]
    // exchanges V1 and V2: [ca3, ca1, ca4, ca5].
    assert_eq!(m5.content_count(&doc1()), n(4));
    assert_eq!(m5.point(&doc1(), &vp(1, 1)), Some(ca(3)));
    assert_eq!(m5.point(&doc1(), &vp(1, 2)), Some(ca(1)));
    assert_eq!(m5.point(&doc1(), &vp(1, 3)), Some(ca(4)));
}

#[test]
fn a_staged_delete_keeps_deletes_bound_and_reads_what_the_staging_before_it_left() {
    // The per-op-bound claim on the staging form: `stage_delete_at` drives
    // the MINIMAL world — `HasM5 + HasM3`, `Record = M5Rec` — as `delete`
    // does, so a caller composing it under a transaction of its own needs no
    // content store and no `From<M3Rec>`. And it reads the working world:
    // a second staging in the same transaction judges the positions the
    // first moved, and the two commit as one.
    let k = mini_kernel();
    let p1 = Caller::Principal(PrincipalId(1));
    let ((), seq) = k
        .transact(&[M3State::content_lock_key(&doc1())], |stg| {
            // [ca1, ca2, ca3, ca4, ca5] → [ca1, ca4, ca5].
            stage_delete_at(stg, p1, &doc1(), vp(1, 2), n(2), AsOf::Unchecked)?;
            // Ordinal 4 is arranged no more: the staging before it left
            // three positions.
            assert_eq!(
                stage_delete_at(stg, p1, &doc1(), vp(1, 4), n(1), AsOf::Unchecked),
                Err(DeleteError::NotArranged)
            );
            // [ca1, ca4, ca5] → [ca1, ca4].
            stage_delete_at(stg, p1, &doc1(), vp(1, 3), n(1), AsOf::Unchecked)
        })
        .expect("the two deletes commit as one");
    let s = k.snapshot();
    assert_eq!(s.seq(), seq);
    let m5 = s.world().m5();
    assert_eq!(m5.content_count(&doc1()), n(2));
    assert_eq!(m5.point(&doc1(), &vp(1, 1)), Some(ca(1)));
    assert_eq!(m5.point(&doc1(), &vp(1, 2)), Some(ca(4)));
}

#[test]
fn the_in_place_refusal_needs_only_the_registry_and_the_arrangement() {
    // PUB-2.11 in the MINIMAL world: the published-target refusal reads
    // M3's bit and nothing else, so `delete`/`rearrange` refuse it under
    // `HasM5 + HasM3` alone — after ω, before every shape check (the
    // edition is empty, and the shape checks would have said so), and for
    // `Caller::System` as for the owner (PUB-6.28).
    let k = mini_kernel();
    let vs = Vstream::new(&k);
    let p1 = Caller::Principal(PrincipalId(1));
    let before = k.current_seq();
    assert!(matches!(
        rejected(vs.delete(p1, &pdoc(), vp(1, 1), n(1), AsOf::Typed(k.current_seq()))),
        DeleteError::PublishedTarget
    ));
    assert!(matches!(
        rejected(vs.rearrange(p1, &pdoc(), &[vp(1, 1), vp(1, 2), vp(1, 3)], AsOf::Typed(k.current_seq()))),
        RearrangeError::PublishedTarget
    ));
    assert!(matches!(
        rejected(vs.delete(Caller::System, &pdoc(), vp(1, 1), n(1), AsOf::Typed(k.current_seq()))),
        DeleteError::PublishedTarget
    ));
    // ω stands ahead of it: a stranger learns nothing about publication.
    assert!(matches!(
        rejected(vs.delete(Caller::Principal(PrincipalId(2)), &pdoc(), vp(1, 1), n(1), AsOf::Typed(k.current_seq()))),
        DeleteError::NotOwner(d) if d == pdoc()
    ));
    assert_eq!(k.current_seq(), before, "a refusal commits nothing");
    // And the draft beside it is edited as before.
    vs.delete(p1, &doc1(), vp(1, 1), n(1), AsOf::Typed(k.current_seq())).expect("a draft's delete commits");
}

#[test]
fn the_shots_admission_needs_only_the_registry_and_the_arrangement() {
    // `shot_admission` is `publish`'s checks through its source gate, and
    // they read M3 and M5 and nothing else: the MINIMAL world — no content
    // store, no kernel transaction — answers them, the gate's consult
    // included, each in the slot `publish` gives it.
    let k = mini_kernel();
    let s = k.snapshot();
    let p1 = Caller::Principal(PrincipalId(1));
    let anyone = |_: &MiniWorld, _: &Address| true;
    let no_one = |_: &MiniWorld, _: &Address| false;
    let plain = |ispans: Vec<ShotIspan>| Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans,
        stretches: Vec::new(),
    };
    let window = ShotIspan {
        origin: doc1(),
        ispan: ispan(&ca(1), 1),
    };
    assert_eq!(
        shot_admission(s.world(), p1, &doc1(), &plain(vec![]), &anyone),
        Err(PublishError::PrivateSourceVersionless)
    );
    let withheld = plain(vec![window.clone()]);
    assert_eq!(
        shot_admission(s.world(), p1, &pdoc(), &withheld, &no_one),
        Err(PublishError::Withheld(doc1()))
    );
    assert_eq!(
        shot_admission(s.world(), p1, &pdoc(), &plain(vec![window]), &anyone),
        Ok(())
    );
}

/// The one check the five edits share (skep #442), over its whole domain:
/// a typed state below the document's recorded position answers the two
/// positions, typed first; one at it, one past it, one on a document never
/// arranged, and the unchecked arm answer nothing — so an edit typed against
/// the current state costs the lookup and no refusal.
#[test]
fn the_stale_edit_check_refuses_exactly_a_typed_state_below_the_recorded_position() {
    let never = M5State::genesis();
    let arranged = never.apply_m5(
        Seq(7),
        &M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&ca(1), 1)] },
    );
    assert_eq!(arranged.arranged_at(&doc1()), Some(Seq(7)));
    assert_eq!(arrangement_moved(&arranged, &doc1(), AsOf::Typed(Seq(6))), Some((Seq(6), Seq(7))));
    assert_eq!(arrangement_moved(&arranged, &doc1(), AsOf::Typed(Seq(0))), Some((Seq(0), Seq(7))));
    assert_eq!(arrangement_moved(&arranged, &doc1(), AsOf::Typed(Seq(7))), None, "at the change");
    assert_eq!(arrangement_moved(&arranged, &doc1(), AsOf::Typed(Seq(8))), None, "past it");
    assert_eq!(arrangement_moved(&arranged, &doc1(), AsOf::Unchecked), None, "the unchecked arm");
    assert_eq!(arrangement_moved(&arranged, &doc2(), AsOf::Typed(Seq(0))), None, "never arranged");
    assert_eq!(arrangement_moved(&never, &doc1(), AsOf::Typed(Seq(0))), None, "never arranged");
}

// ───────────────────────────── the list cap ─────────────────────────────

/// The world of the list cap's cells: the `set_arrangement` suite's — M3,
/// M4 and M5 under the real kernel — with pdoc's first member heading its
/// chain,
/// sixty-four one-byte values stored at pdoc's first addresses, and `doc1`,
/// `doc2` and that member each holding a list of the count given, its nodes
/// shared (`IspanList::sharing`): no list here is built an ispan at a time.
/// `doc2`'s ispans are those stored words, so a copy of them finds them.
fn capped_world(doc1_ispans: usize, doc2_ispans: usize, member_ispans: usize) -> Kernel<super::set_arrangement::tests::LandWorld> {
    use skep_content::{stage_stretch, ContentStore};
    let stretch = stage_stretch(&ContentStore::default(), pca(1), std::sync::Arc::from(vec![b'p'; 64])).expect("stored once");
    let content = ContentStore::default().apply_stretch(&stretch);
    let m3 = seeded_m3().apply_m3(Seq(0), &M3Rec::allocate(capped_member(), true));
    // The three origins the lists' ispans name, each placed once by a fold,
    // into a document no cell judges: the lists are then stood beside the
    // table that fold left, their ispans places by a lookup, and no entry of
    // doc1, doc2 or the member — an arranged-at position among them — is
    // written by it.
    let (doc2_ispans_of, placed_in) = (std::array::from_fn(|k| ispan(&pca(1 + 4 * k as u32), 3)), a(&[1, 0, 1, 1, 0, 1]));
    let seeded = M5State::genesis().apply_m5(
        Seq(0),
        &M5Rec::ContentPlace { doc: placed_in, at: n(1), ispans: vec![spaced_ispans(40)[0].clone(), doc2_ispans_of[0].clone(), spaced_ispans(42)[0].clone()] },
    );
    let shared = |count: usize, ispans: &[Ispan; 16]| IspanList::sharing(count, ispans, &seeded.origins);
    let m5 = seeded
        .holding(&doc1(), shared(doc1_ispans, &spaced_ispans(40)), IspanList::default())
        .holding(&doc2(), shared(doc2_ispans, &doc2_ispans_of), IspanList::default())
        .holding(&capped_member(), shared(member_ispans, &spaced_ispans(42)), IspanList::default());
    // The seams added no origin and looked each ispan's up: the state holds
    // the table the fold left, and every ispan of the three lists is a
    // place in it, as a fold would hold it.
    assert!(m5.origins.same_as(&seeded.origins) && m5.origins.len() == 3, "the seams add no origin");
    for doc in [doc1(), doc2(), capped_member()] {
        assert_eq!(m5.content_list(&doc).held_whole(), 0, "{doc}: every ispan a place");
    }
    mem_kernel_of(super::set_arrangement::tests::LandWorld { m3, content, m5 })
}

/// pdoc's first member.
fn capped_member() -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 1])
}

/// Sixteen ispans of document `doc`'s content chain, three positions wide
/// and a gap apart: no two I-adjacent, the last not continuing into the
/// first, so a list sharing them is maximally merged at every seam.
fn spaced_ispans(doc: u32) -> [Ispan; 16] {
    std::array::from_fn(|k| ispan(&a(&[1, 0, 1, 0, doc, 0, 1, 1 + 4 * k as u32]), 3))
}

/// THE LIST CAP AT THE WRITE. Each operation that can leave a content list
/// longer is refused `ListTooLong` where the list it would leave is one ispan
/// past [`MAX_LIST_ISPANS`] — naming the document and that count — and
/// nothing is written: no commit, the list as it stood, no arranged-at
/// position noted. The same write over a list an ispan shorter leaves the list
/// exactly at the cap, and lands. INSERT at the end and inside an ispan; COPY;
/// REINSTATE; DELETE of an ispan's middle; REARRANGE about three cuts inside
/// ispans; the edit; and the substitution of a place inside an ispan.
#[test]
fn a_write_that_would_leave_a_list_past_the_cap_is_refused_and_one_at_the_cap_lands() {
    use super::set_arrangement::tests::LandWorld;
    use crate::error::{CopyError, EditError, ReinstateError, SubstituteError};
    use crate::ispan_list::MAX_LIST_ISPANS as N;
    let p1 = Caller::Principal(PrincipalId(1));
    let published = |k: u32| ShotIspan { origin: pdoc(), ispan: ispan(&pca(k), 1) };
    // A write over doc1 holding `before` ispans, and what it left: the
    // refusal with nothing written, or the count it landed at.
    fn judged<E: std::fmt::Debug>(before: usize, write: impl FnOnce(&Kernel<LandWorld>) -> Result<(), TxnError<E>>) -> Result<usize, E> {
        let k = capped_world(before, 16, 16);
        let seq = k.current_seq();
        match write(&k) {
            Ok(()) => Ok(k.snapshot().world().m5().content_ispan_count(&doc1())),
            Err(TxnError::Rejected(refused)) => {
                let s = k.snapshot();
                assert_eq!((k.current_seq(), s.world().m5().content_ispan_count(&doc1()), s.world().m5().arranged_at(&doc1())), (seq, before, None), "a refusal writes nothing");
                Err(refused)
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    // Every list here is 3 positions an ispan: its end is past position 3 × ispans.
    let end = |ispans: usize| 3 * ispans as u32 + 1;

    // INSERT at the end: one ispan more.
    let insert = |before: usize, at: u32| judged(before, |k| Vstream::new(k).insert(p1, &doc1(), vp(1, at), vec![Val::new(*b"x")], Deposit::Undeclared, AsOf::Unchecked).map(|_| ()));
    assert_eq!(insert(N, end(N)), Err(InsertError::ListTooLong { doc: doc1(), ispans: N + 1 }));
    assert_eq!(insert(N - 1, end(N - 1)), Ok(N), "the cap itself is a list a write may leave");
    // …and inside an ispan, which it cuts in two: two ispans more.
    assert_eq!(insert(N - 1, 2), Err(InsertError::ListTooLong { doc: doc1(), ispans: N + 1 }));
    assert_eq!(insert(N - 2, 2), Ok(N));

    // COPY of one ispan of doc2's, and REINSTATE of one published word.
    let copy = |before: usize| judged(before, |k| Vstream::new(k).copy(p1, &doc1(), vp(1, end(before)), &[VSpec { source: doc2(), span: crate::vspace::ordinal_vspan(vp(1, 1), n(3)).expect("a span") }], AsOf::Unchecked).map(|_| ()));
    assert_eq!(copy(N), Err(CopyError::ListTooLong { doc: doc1(), ispans: N + 1 }));
    assert_eq!(copy(N - 1), Ok(N));
    let reinstate = |before: usize| judged(before, |k| Vstream::new(k).reinstate(p1, &doc1(), vp(1, end(before)), &[published(1)], AsOf::Unchecked).map(|_| ()));
    assert_eq!(reinstate(N), Err(ReinstateError::ListTooLong { doc: doc1(), ispans: N + 1 }));
    assert_eq!(reinstate(N - 1), Ok(N));

    // DELETE of the middle position of an ispan: the ispan is two.
    let delete = |before: usize| judged(before, |k| Vstream::new(k).delete(p1, &doc1(), vp(1, 2), n(1), AsOf::Unchecked).map(|_| ()));
    assert_eq!(delete(N), Err(DeleteError::ListTooLong { doc: doc1(), ispans: N + 1 }));
    assert_eq!(delete(N - 1), Ok(N));

    // REARRANGE about three cuts, each inside an ispan: three ispans more.
    let rearrange = |before: usize| judged(before, |k| Vstream::new(k).rearrange(p1, &doc1(), &[vp(1, 2), vp(1, 5), vp(1, 8)], AsOf::Unchecked).map(|_| ()));
    assert_eq!(rearrange(N - 2), Err(RearrangeError::ListTooLong { doc: doc1(), ispans: N + 1 }));
    assert_eq!(rearrange(N - 3), Ok(N));

    // THE EDIT, placing one published word at the end.
    let edit = |before: usize| {
        judged(before, |k| {
            let change = Change { at: vp(1, end(before)), width: n(0), placed: Placed::Ispans(vec![published(2)]) };
            Vstream::new(k).edit(p1, &doc1(), Edit { changes: vec![change], head: None, base: None, merge: None }, AsOf::Unchecked).map(|_| ())
        })
    };
    assert_eq!(edit(N), Err(EditError::ListTooLong { doc: doc1(), ispans: N + 1 }));
    assert_eq!(edit(N - 1), Ok(N));

    // THE SUBSTITUTION of the middle position of an ispan: the ispan is three.
    let substitute = |before: usize| {
        judged(before, |k| {
            let from = ispan(&a(&[1, 0, 1, 0, 40, 0, 1, 2]), 1);
            let entry = Substitution { index: 7, at: vp(1, 2), pieces: Some(vec![Replacement { from, to: ispan(&pca(3), 1) }]) };
            k.transact(&[M3State::content_lock_key(&doc1())], |stg| stage_substitute(stg, p1, &doc1(), &[entry], &mut |_| {})).map(|_| ())
        })
    };
    assert_eq!(substitute(N - 1), Err(SubstituteError::ListTooLong { doc: doc1(), ispans: N + 1 }));
    assert_eq!(substitute(N - 2), Ok(N));
}

/// THE LIST CAP AT THE SHOT AND AT THE SEAT. A shot whose member would be
/// born holding a list one ispan past the cap — its base's, an ispan spliced in
/// — is refused `ListTooLong` naming the document published into and the
/// count, no member minted and nothing committed; off a base an ispan shorter
/// the member is born exactly at the cap. And a link seated in a home whose
/// link list stands at the cap is refused where it would stand as an ispan of
/// its own, ahead of its record, and admitted where it joins the list's
/// last ispan.
#[test]
fn a_shot_and_a_seat_that_would_leave_a_list_past_the_cap_are_refused() {
    use crate::error::SeatError;
    use crate::ispan_list::MAX_LIST_ISPANS as N;
    use crate::shot::{Base, Shot};
    let p1 = Caller::Principal(PrincipalId(1));
    let anyone = |_: &super::set_arrangement::tests::LandWorld, _: &Address| true;
    // A shot off the member, one published word placed before its second
    // ispan: an ispan more than the base holds.
    let shot = |extent: usize| Shot {
        base: Some(Base { member: capped_member(), extent: n(3 * extent as u32) }),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan { origin: pdoc(), ispan: ispan(&pca(5), 1) }],
        stretches: vec![crate::ShotStretch { start: n(4), width: n(0), count: 1 }],
    };
    let k = capped_world(16, 16, N);
    let seq = k.current_seq();
    assert_eq!(rejected(Vstream::new(&k).publish(p1, &pdoc(), &shot(N), &anyone)), PublishError::ListTooLong { doc: pdoc(), ispans: N + 1 });
    assert_eq!(k.current_seq(), seq, "nothing committed");
    assert!(!k.snapshot().world().m3().is_registered_document(&a(&[1, 0, 1, 0, nth_doc(3), 2])), "no member minted");
    let k = capped_world(16, 16, N - 1);
    let (member, _) = Vstream::new(&k).publish(p1, &pdoc(), &shot(N - 1), &anyone).expect("a member born at the cap");
    assert_eq!(k.snapshot().world().m5().content_ispan_count(&member), N);

    // THE SEAT. doc1's link list at the cap, its links a gap apart.
    let la = |ordinal: u32| a(&[1, 0, 1, 0, 1, 0, 2, ordinal]);
    let links: [Ispan; 16] = std::array::from_fn(|k| ispan(&la(1 + 3 * k as u32), 1));
    // The links' origin placed once by a fold — a seat in a document no
    // cell judges — so the list is stood beside a table that holds it.
    let seeded = M5State::genesis().apply_m5(Seq(0), &M5Rec::LinkSeat { doc: a(&[1, 0, 1, 1, 0, 1]), link: la(1) });
    let seated = |ispans: usize| seeded.holding(&doc1(), IspanList::default(), IspanList::sharing(ispans, &links, &seeded.origins));
    let full = seated(N);
    let last = full.link_ispans(&doc1()).next_back().expect("a last ispan").to_ispan();
    let joining = a(&[1, 0, 1, 0, 1, 0, 2, 2 + (0..16).find(|k| links[*k] == last).expect("one of the sixteen") as u32 * 3]);
    assert_eq!(stage_seat_link(&full, &doc1(), &la(1_000)).err(), Some(SeatError::ListTooLong { doc: doc1(), ispans: N + 1 }), "a link apart from the last ispan is an ispan of its own");
    assert!(stage_seat_link(&full, &doc1(), &joining).is_ok(), "a link that joins the list's last ispan leaves the list its length");
    assert!(stage_seat_link(&seated(N - 1), &doc1(), &la(1_000)).is_ok(), "an ispan short of the cap, an ispan of its own lands at it");
    assert_eq!(stage_seat_link(&full, &doc1(), &la(1)).err(), Some(SeatError::AlreadySeated), "a link the list holds answers as it did, ahead of the cap");
}
