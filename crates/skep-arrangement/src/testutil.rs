//! In-crate test fixtures.
//!
//! They include `mem_kernel_of`, which opens the in-memory kernel every
//! in-crate test world runs on, and `rejected`, which unwraps an op's typed
//! refusal. Addresses follow M3's minted shapes: account `[1,0,1]`, documents
//! `[1,0,1,0,d]`, content elements `[doc·0·s_C·k]` (length 8), the version
//! fork `doc·1` whose content elements are length 9 — the mixed-length
//! transclusion case the level-class discipline exists for.

use serde::{Deserialize, Serialize};
use skep_address::{validate, Address, Nat, Span, Tumbler};
use skep_content::{stage_write, ContentStore, HasContent, Val};
use skep_kernel::{
    CheckpointPolicy, Durability, Kernel, KernelConfig, SaltSource, Seq, TxnError, WorldState,
};
use skep_namespace::{HasM3, M3Rec, M3State, PrincipalId, FIRST_ORDINARY_DOCUMENT};

use crate::ispan::Ispan;
use crate::ops::AsOf;
use crate::ownership::Caller;
use crate::shot::{Base, Shot, ShotIspan};
use crate::state::{M5Rec, M5State};
use crate::vspace::{ordinal_vspan, VPos};
use crate::HasM5;

/// The seeded owner of doc1, doc2 and pdoc.
pub(crate) const P1: Caller = Caller::Principal(PrincipalId(1));

pub(crate) fn t(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("test tumblers are nonempty")
}

pub(crate) fn a(comps: &[u32]) -> Address {
    validate(t(comps)).expect("test addresses are T4-valid")
}

pub(crate) fn n(x: u32) -> Nat {
    Nat::from(x)
}

/// Returns document 1, `[1,0,1,0,1]`.
pub(crate) fn doc1() -> Address {
    a(&[1, 0, 1, 0, 1])
}

/// Returns the number of the account's `k`-th document.
///
/// The account's home page is 1, and its documents past it are numbered
/// from [`FIRST_ORDINARY_DOCUMENT`] on, past the reserved block of
/// well-known slots: doc2 and pdoc are its second and third. Every fixture
/// address at or below one of them reads its number here, worked out from
/// that constant and never spelled.
///
/// # Panics
///
/// Panics where `k` is zero: an account has no 0th document.
pub(crate) fn nth_doc(k: u32) -> u32 {
    assert_ne!(k, 0, "an account has no 0th document");
    if k == 1 {
        1
    } else {
        FIRST_ORDINARY_DOCUMENT + k - 2
    }
}

/// Returns doc2, the account's second document, `[1,0,1,0,nth_doc(2)]`.
pub(crate) fn doc2() -> Address {
    a(&[1, 0, 1, 0, nth_doc(2)])
}

/// Returns pdoc, the account's third document, `[1,0,1,0,nth_doc(3)]`: its
/// published edition.
///
/// It is the target the version-chain refusals (PUB-2.11) key on.
pub(crate) fn pdoc() -> Address {
    a(&[1, 0, 1, 0, nth_doc(3)])
}

/// Returns the first version fork of doc1, on M3's `(d_src, 1)` chain.
///
/// It is `[1,0,1,0,1,1]`.
pub(crate) fn vdoc() -> Address {
    a(&[1, 0, 1, 0, 1, 1])
}

/// Returns doc1's content element at `ordinal` (length 8).
///
/// It is `[1,0,1,0,1,0,1,ordinal]`.
///
/// # Panics
///
/// Panics where `ordinal` is zero: no T4-valid address ends in a zero.
pub(crate) fn ca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 1, ordinal])
}

/// Returns pdoc's content element at `ordinal` (length 8).
///
/// It is `[1,0,1,0,nth_doc(3),0,1,ordinal]`.
///
/// # Panics
///
/// Panics where `ordinal` is zero: no T4-valid address ends in a zero.
pub(crate) fn pca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 0, 1, ordinal])
}

/// Returns the content element at `ordinal` of the account's document
/// numbered `doc`.
///
/// It is `[1,0,1,0,doc,0,1,ordinal]`.
///
/// # Panics
///
/// Panics where `doc` or `ordinal` is zero: no T4-valid address holds them.
pub(crate) fn at_doc(doc: u32, ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, doc, 0, 1, ordinal])
}

/// Returns doc1's link element at `ordinal` (length 8).
///
/// It is `[1,0,1,0,1,0,2,ordinal]`.
///
/// # Panics
///
/// Panics where `ordinal` is zero: no T4-valid address ends in a zero.
pub(crate) fn la(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 2, ordinal])
}

/// Returns vdoc's content element at `ordinal` (length 9).
///
/// It is `[1,0,1,0,1,1,0,1,ordinal]` — a different level class than [`ca`].
///
/// # Panics
///
/// Panics where `ordinal` is zero: no T4-valid address ends in a zero.
pub(crate) fn vca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 1, 0, 1, ordinal])
}

/// Returns an `Ispan` built through its own door, `Ispan::new`.
///
/// A test builds runs as a foreign producer must, so the standing invariants
/// — a start that is a full element position `doc·0·subspace·ordinal`, a
/// width ≥ 1 — hold in a test process as in every other.
///
/// # Panics
///
/// Panics where `start` is not a full element position or `width` is zero.
pub(crate) fn ispan(start: &Address, width: u32) -> Ispan {
    Ispan::new(start.clone(), n(width))
        .expect("a test ispan starts at a full element position, width ≥ 1")
}

/// Returns an ordinal-level depth-2 V-span of `count` positions.
///
/// Its start is `[subspace, ordinal]` and its width `[0, count]`.
///
/// # Panics
///
/// Panics where `count` is zero: there is no zero-width span.
pub(crate) fn vspan(subspace: u32, ordinal: u32, count: u32) -> Span {
    ordinal_vspan(vp(subspace, ordinal), n(count)).expect("test spans name ≥ 1 position")
}

/// Returns a depth-2 V-position.
pub(crate) fn vp(subspace: u32, ordinal: u32) -> VPos {
    VPos {
        subspace: n(subspace),
        ordinal: n(ordinal),
    }
}

/// Returns the record placing `ispans` in `doc` at content ordinal `at`.
pub(crate) fn place_rec(doc: &Address, at: u32, ispans: Vec<Ispan>) -> M5Rec {
    M5Rec::ContentPlace { doc: doc.clone(), at: n(at), ispans }
}

/// Returns the record removing `width` positions of `doc` from ordinal
/// `from`.
pub(crate) fn remove_rec(doc: &Address, from: u32, width: u32) -> M5Rec {
    M5Rec::ContentRemove { doc: doc.clone(), from: n(from), width: n(width) }
}

/// Returns the record seating `link` in `doc`.
pub(crate) fn seat_rec(doc: &Address, link: &Address) -> M5Rec {
    M5Rec::LinkSeat { doc: doc.clone(), link: link.clone() }
}

/// Returns `s` with `ispans` placed in `doc` at ordinal `at`, folded at
/// position 1.
pub(crate) fn place(s: &M5State, doc: &Address, at: u32, ispans: Vec<Ispan>) -> M5State {
    s.apply_m5(Seq(1), &place_rec(doc, at, ispans))
}

/// Returns a slice where `doc` arranges `ispans` and nothing else stands,
/// folded at position 0.
pub(crate) fn arranging(doc: &Address, ispans: Vec<Ispan>) -> M5State {
    M5State::genesis().apply_m5(Seq(0), &place_rec(doc, 1, ispans))
}

/// Returns `doc`'s content ispans in `s`, owned.
pub(crate) fn content_of(s: &M5State, doc: &Address) -> Vec<Ispan> {
    s.content_ispans(doc).map(|ispan| ispan.to_ispan()).collect()
}

/// Returns a shot of `ispans` naming no base, no draft and no stretch.
pub(crate) fn shot_of(ispans: Vec<ShotIspan>) -> Shot {
    Shot { base: None, draft: None, also: vec![], keep_base: false, ispans, stretches: Vec::new() }
}

/// Returns a shot of `ispans` off `member`, its copy having taken `extent`
/// of it, naming no draft and no stretch.
pub(crate) fn shot_off(member: &Address, extent: u32, ispans: Vec<ShotIspan>) -> Shot {
    Shot { base: Some(Base { member: member.clone(), extent: n(extent) }), ..shot_of(ispans) }
}

/// Lets every caller read every document: a shot's consult that refuses
/// none.
pub(crate) fn anyone<W>(_: &W, _: &Address) -> bool {
    true
}

/// Returns `width` positions of pdoc's I-space from `pca(start)`, stated
/// under pdoc.
pub(crate) fn of_edition(start: u32, width: u32) -> ShotIspan {
    ShotIspan { origin: pdoc(), ispan: ispan(&pca(start), width) }
}

/// Returns a store holding one byte at each address `at` gives for
/// `present`, and nothing else.
pub(crate) fn written(at: fn(u32) -> Address, present: &[u32]) -> ContentStore {
    let mut content = ContentStore::default();
    for &k in present {
        let cw = stage_write(&content, at(k), Val::new(&b"x"[..]))
            .expect("each seeded address is written once");
        content = content.apply_write(&cw);
    }
    content
}

/// Returns an M3 slice of two principal-owned accounts and three documents.
///
/// The documents are registered, and the slice is built by folding exactly
/// the records M3's own `delegate` / `create_new_document` would stage:
/// account `[1,0,1]` → principal 1 (owns doc1, doc2, pdoc), account
/// `[1,0,2]` → principal 2. The publication bits: doc1 and doc2 are private
/// drafts — the working documents the edit ops admit (doc1 as an
/// explicit-`false` first mint, the state M3 produces below the daemon's
/// first-mint door, PUB-8.20 being the daemon's alone) — and pdoc, the
/// account's third document, is a published edition (an explicit `true`),
/// the target the version-chain model's in-place refusal keys on (PUB-2.11).
/// An account's `Allocate` carries no publication state.
pub(crate) fn seeded_m3() -> M3State {
    M3State::genesis()
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 1]), PrincipalId(1)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 2]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 2]), PrincipalId(2)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, nth_doc(2)]), false))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, nth_doc(3)]), true))
}

/// Returns an in-memory kernel over `world`.
///
/// Every in-crate test world opens one this way: no journal, manual
/// checkpoints, a fixed salt.
pub(crate) fn mem_kernel_of<W: WorldState>(world: W) -> Kernel<W> {
    let cfg = KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    Kernel::open(cfg, world).expect("in-memory open")
}

/// A world carrying a content store beside the arrangement — the one
/// slice `ops/tests.rs`'s `MiniWorld` deliberately lacks, kept a separate
/// type so the per-op-bound claim `MiniWorld` witnesses stays witnessed. The
/// two are seeded apart, so a test can say which of them an op reads.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct GateWorld {
    pub(crate) m3: M3State,
    pub(crate) content: ContentStore,
    pub(crate) m5: M5State,
}

impl WorldState for GateWorld {
    type Record = M5Rec;
    fn apply(&self, at: Seq, r: &M5Rec) -> GateWorld {
        GateWorld {
            m3: self.m3.clone(),
            content: self.content.clone(),
            m5: self.m5.apply_m5(at, r),
        }
    }
}
impl HasM3 for GateWorld {
    fn m3(&self) -> &M3State {
        &self.m3
    }
}
impl HasContent for GateWorld {
    fn content(&self) -> &ContentStore {
        &self.content
    }
}
impl HasM5 for GateWorld {
    fn m5(&self) -> &M5State {
        &self.m5
    }
}

/// Returns `doc`'s content ispans as `k` holds them, owned.
pub(crate) fn ispans_of<W: WorldState + HasM5>(k: &Kernel<W>, doc: &Address) -> Vec<Ispan> {
    content_of(k.snapshot().world().m5(), doc)
}

/// Returns the state an edit typed against `k` as it stands names.
pub(crate) fn now<W: WorldState>(k: &Kernel<W>) -> AsOf {
    AsOf::Typed(k.current_seq())
}

/// Returns the typed rejection an op's result carries.
///
/// That is `TxnError::Rejected(E)`, surfaced verbatim, per M2's transact
/// contract.
///
/// # Panics
///
/// Panics where `r` is `Ok` or a `TxnError` other than `Rejected`.
pub(crate) fn rejected<T, E: std::fmt::Debug>(r: Result<T, TxnError<E>>) -> E {
    match r {
        Err(TxnError::Rejected(e)) => e,
        Err(other) => panic!("expected TxnError::Rejected, got {other:?}"),
        Ok(_) => panic!("expected TxnError::Rejected, got Ok"),
    }
}
