//! The minimal engine assembly every suite runs on — the toy `World`/`Rec`
//! pair the composition contract prescribes — and the addresses, spans and
//! fixtures the suites share. All state is arranged through M5's real
//! `Vstream` ops, since `M5Rec` is sealed to foreign crates.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use skep_address::{validate, Address, Nat, Span, Tumbler};
use skep_arrangement::AsOf;
use skep_arrangement::{
    deposit_class_types, Caller, Deposit, HasM5, M5State, Ispan, Shot, ShotIspan, VPos, VSpec, Vstream,
};
use skep_content::{ContentStore, ContentStretch, ContentWrite, HasContent, Val};
use skep_kernel::{CheckpointPolicy, Durability, Kernel, KernelConfig, SaltSource, Seq, WorldState};
use skep_namespace::{HasM3, M3Rec, M3State, PrincipalId, FIRST_ORDINARY_DOCUMENT};
use skep_retrieval::{
    CompareError, CompareGoOn, ComparePage, CompareRegion, CompareReport, Delivery, DeliveryItem, Query,
    RegionSpec, RetrieveError, Spec,
};

// ---- the minimal engine assembly (composition contract) ----

#[derive(Clone, Serialize, Deserialize)]
pub struct World {
    m3: M3State,
    content: ContentStore,
    m5: M5State,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Rec {
    M3(M3Rec),
    Content(ContentWrite),
    M5(skep_arrangement::M5Rec),
    Stretch(ContentStretch),
}

impl From<M3Rec> for Rec {
    fn from(r: M3Rec) -> Rec {
        Rec::M3(r)
    }
}
impl From<ContentWrite> for Rec {
    fn from(r: ContentWrite) -> Rec {
        Rec::Content(r)
    }
}
impl From<ContentStretch> for Rec {
    fn from(r: ContentStretch) -> Rec {
        Rec::Stretch(r)
    }
}
impl From<skep_arrangement::M5Rec> for Rec {
    fn from(r: skep_arrangement::M5Rec) -> Rec {
        Rec::M5(r)
    }
}

impl HasM3 for World {
    fn m3(&self) -> &M3State {
        &self.m3
    }
}
impl HasContent for World {
    fn content(&self) -> &ContentStore {
        &self.content
    }
}
impl HasM5 for World {
    fn m5(&self) -> &M5State {
        &self.m5
    }
}

impl WorldState for World {
    type Record = Rec;
    fn apply(&self, at: Seq, r: &Rec) -> World {
        match r {
            Rec::M3(x) => World {
                m3: self.m3.apply_m3(at, x),
                ..self.clone()
            },
            Rec::Content(x) => World {
                content: self.content.apply_write(x),
                ..self.clone()
            },
            Rec::Stretch(x) => World {
                content: self.content.apply_stretch(x),
                ..self.clone()
            },
            Rec::M5(x) => World {
                m5: self.m5.apply_m5(at, x),
                ..self.clone()
            },
        }
    }
}

// ---- helpers ----

pub fn t(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("test tumblers are nonempty")
}

pub fn a(comps: &[u32]) -> Address {
    validate(t(comps)).expect("test addresses are T4-valid")
}

pub fn n(x: u32) -> Nat {
    Nat::from(x)
}

pub fn doc1() -> Address {
    a(&[1, 0, 1, 0, 1])
}

/// The number of principal 1's account's `k`-th document: its home page is
/// 1, and its documents past it are numbered from `FIRST_ORDINARY_DOCUMENT`
/// on, past the reserved block of well-known slots. [`doc2`] and [`pdoc`]
/// are its second and third; every fixture address at or below one of them
/// reads its number here, worked out from that constant and never spelled.
pub fn nth_doc(k: u32) -> u32 {
    assert_ne!(k, 0, "an account has no 0th document");
    if k == 1 {
        1
    } else {
        FIRST_ORDINARY_DOCUMENT + k - 2
    }
}

pub fn doc2() -> Address {
    a(&[1, 0, 1, 0, nth_doc(2)])
}

/// Never registered.
pub fn unregistered() -> Address {
    a(&[1, 0, 1, 0, 71])
}

/// A second never-registered document, so a two-document rejection can say
/// WHICH one it named.
pub fn unregistered2() -> Address {
    a(&[1, 0, 1, 0, 70])
}

/// doc1's content element at `ordinal` (length 8), M3's minted shape.
pub fn ca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 1, ordinal])
}

/// doc2's content element at `ordinal` — doc2's OWN minted content, on a
/// different I-chain from doc1's [`ca`].
pub fn doc2_ca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(2), 0, 1, ordinal])
}

/// doc1's link element at `ordinal`.
pub fn la(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 2, ordinal])
}

/// doc2's link element at `ordinal`.
pub fn doc2_la(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(2), 0, 2, ordinal])
}

/// Pdoc — principal 1's PUBLISHED edition, the account's third document
/// `[1,0,1,0,nth_doc(3)]`: the one owned source `version` admits (PUB-2.9),
/// whose content enters by declared deposit alone (PUB-2.59).
pub fn pdoc() -> Address {
    a(&[1, 0, 1, 0, nth_doc(3)])
}

/// pdoc's own content element at `ordinal` — what [`deposit3`] mints.
pub fn pca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 0, 1, ordinal])
}

/// The version fork of pdoc (`(d_src, 1)` chain) and its length-9 content
/// elements — the mixed-length transclusion case.
pub fn vdoc() -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 1])
}
pub fn vca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 1, 0, 1, ordinal])
}

/// The fork's link element at `ordinal` — a link whose HOME is the fork.
pub fn vla(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 1, 0, 2, ordinal])
}

/// pdoc's ninth member, never minted — an origin no registration names.
pub fn unheld_member() -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 9])
}

/// [`unheld_member`]'s content element at `ordinal`.
pub fn unheld_ca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 9, 0, 1, ordinal])
}

pub fn vp(subspace: u32, ordinal: u32) -> VPos {
    VPos {
        subspace: n(subspace),
        ordinal: n(ordinal),
    }
}

/// An ordinal-level depth-2 V-span `[subspace, ordinal]` × `[0, count]`.
pub fn vspan(subspace: u32, ordinal: u32, count: u32) -> Span {
    Span::new(t(&[subspace, ordinal]), t(&[0, count])).expect("ordinal-level V-span is T12-valid")
}

pub fn val(b: &[u8]) -> Val {
    Val::new(b)
}

/// The deposit declaration every declared fixture and test carries: ENROLL's
/// type, the first of M5's deposit class types (PUB-2.11, RES-261). What they
/// deposit is prose (`b"a"`, `b"z"`) — PUB-2.60's residue, bytes of the
/// depositor's choosing under a declared class type — which the door admits
/// on the type alone.
pub fn declared() -> Deposit {
    Deposit::Declared(deposit_class_types()[0].clone())
}

/// The seeded owner of doc1/doc2 — write fixtures run under it, so the ω
/// gate (ownership ruling, 2026-08-16) is exercised, not skipped.
pub const P1: Caller = Caller::Principal(PrincipalId(1));

pub fn spec(doc: Address, span: Span) -> Spec {
    Spec { doc, span }
}

pub fn region_spec(doc: Address, spans: Vec<Span>) -> RegionSpec {
    RegionSpec { doc, spans }
}

/// A T12-legal but non-ordinal-level width (action point 1).
pub fn not_ordinal_level_span() -> Span {
    Span::new(t(&[1, 1]), t(&[1, 0])).expect("T12-legal")
}

/// A well-formed depth-3 span — depth-INCOMPATIBLE, not malformed.
pub fn deep_span(subspace: u32) -> Span {
    Span::new(t(&[subspace, 1, 1]), t(&[0, 0, 1])).expect("T12-legal")
}

/// Unwrap Ok — `Result::expect` under one name, so the unwrap and its failure
/// message are uniform across all eight operations, and `#[track_caller]` as
/// `expect` itself is, so a failure is reported at the test's line and not at
/// this one. The `Debug` bound is what makes a failure name WHICH rejection
/// fired rather than only that one did: every M6 error renders, and a suite
/// this size cannot afford a panic that says nothing about the answer it got.
#[track_caller]
pub fn ok_of<T, E: fmt::Debug>(r: Result<T, E>) -> T {
    r.expect("expected Ok, got Err")
}

/// Unwrap Err, the mirror of [`ok_of`] — printing the answer that arrived
/// where a rejection was claimed, at the line that claimed it.
#[track_caller]
pub fn err_of<T: fmt::Debug, E>(r: Result<T, E>) -> E {
    r.expect_err("expected Err, got Ok")
}

/// Genesis with M3 pre-seeded by folding exactly the records its own
/// delegate/create_new_document ops would stage: account [1,0,1] → principal
/// 1 (owns doc1, doc2, pdoc), account [1,0,2] → principal 2. doc1 and doc2
/// are PRIVATE drafts — the documents the suites' edits are admitted on
/// (PUB-2.11; doc1 as an explicit-`false` first mint, the state M3 produces
/// below the daemon's door) — and pdoc is a PUBLISHED edition. An account's
/// `Allocate` carries no publication state.
fn genesis() -> World {
    let m3 = M3State::genesis()
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 1]), PrincipalId(1)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 2]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 2]), PrincipalId(2)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, nth_doc(2)]), false))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, nth_doc(3)]), true));
    World {
        m3,
        content: ContentStore::default(),
        m5: M5State::genesis(),
    }
}

pub fn mem_kernel() -> Kernel<World> {
    let cfg = KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    Kernel::open(cfg, genesis()).expect("in-memory open")
}

/// A delivered run of single-byte positions as ONE item — the piece of a
/// stretch RETRIEVEV lends — which is how every per-byte insert the suites
/// make is delivered: the one helper the expected deliveries are spelled
/// with. An atom is spelled as `DeliveryItem::Content(val(..))` beside it.
pub fn text(b: &[u8]) -> DeliveryItem {
    DeliveryItem::Bytes(Arc::from(b))
}

/// The positions a delivery stands for — a byte-run item its width, a
/// withheld ispan its width, every other item one: R3's one-per-position
/// exactness read off the items, which `Delivery::len` no longer counts.
pub fn positions(d: &Delivery) -> usize {
    d.iter()
        .map(|item| match item {
            DeliveryItem::Bytes(b) => b.len(),
            DeliveryItem::Withheld { width, .. } => {
                usize::try_from(width).expect("a test width fits a usize")
            }
            DeliveryItem::Content(_) | DeliveryItem::Ref(_) | DeliveryItem::LongValue { .. } => 1,
        })
        .sum()
}

/// RETRIEVEV through `readable`, every value whole and its bytes weighed by
/// nobody: the masked form as a cell that asks nothing of either reads it.
pub fn masked(
    q: &Query<'_, World>,
    specs: &[Spec],
    readable: &dyn Fn(&Address) -> bool,
) -> Result<Delivery, RetrieveError> {
    q.retrieve_v_masked(specs, readable, None, &mut |_| Ok(()))
}

/// doc1 arranged with content a, b, c (ca1..ca3).
pub fn insert3(k: &Kernel<World>) -> Vstream<'_, World> {
    let vs = Vstream::new(k);
    vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"a"), val(b"b"), val(b"c")], Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("insert commits");
    vs
}

/// pdoc — the published edition — arranged with a, b, c: a DECLARED deposit
/// at its fresh positions, the one way content enters a published document
/// (PUB-2.59, PUB-9.13).
pub fn deposit3(k: &Kernel<World>) -> Vstream<'_, World> {
    let vs = Vstream::new(k);
    vs.insert(P1, &pdoc(), vp(1, 1), vec![val(b"a"), val(b"b"), val(b"c")], declared(), AsOf::Typed(k.current_seq()))
        .expect("deposit commits");
    vs
}

/// doc1 = `[a, b, c]`; doc2 = `[x][ca1, ca2][ca1]` — its own content, then
/// two transclusions of doc1. doc2's content resolves to THREE ispans and one
/// address (ca1) sits at two V-positions: the multi-block document every
/// per-ispan claim in the suites is about.
pub fn three_ispans(k: &Kernel<World>) -> Vstream<'_, World> {
    let vs = insert3(k);
    vs.insert(P1, &doc2(), vp(1, 1), vec![val(b"x")], Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("insert commits");
    vs.copy(
        P1,
        &doc2(),
        vp(1, 2),
        &[VSpec {
            source: doc1(),
            span: vspan(1, 1, 2),
        }],
        AsOf::Typed(k.current_seq()),
    )
    .expect("copy commits");
    vs.copy(
        P1,
        &doc2(),
        vp(1, 4),
        &[VSpec {
            source: doc1(),
            span: vspan(1, 1, 1),
        }],
        AsOf::Typed(k.current_seq()),
    )
    .expect("copy commits");
    vs
}

/// doc1 = `[a, b, c]`; doc2 = 8192 one-position ispans, every one holding ca1 —
/// two COPY commits of 4096 specs, the wire's per-array cap. They never
/// coalesce (each reaches ca2, and the next opens at ca1), so doc2 is the
/// fragmented surface the size cells resolve spans over, built from one
/// stored value.
pub fn fragmented_doc2(k: &Kernel<World>) -> Vstream<'_, World> {
    let vs = insert3(k);
    let ca1_spec = VSpec {
        source: doc1(),
        span: vspan(1, 1, 1),
    };
    for at in [1, 4097] {
        vs.copy(P1, &doc2(), vp(1, at), &vec![ca1_spec.clone(); 4096], AsOf::Typed(k.current_seq()))
            .expect("copy commits");
    }
    vs
}

/// pdoc = `[a, b, c]` — [`deposit3`]'s one ispan — and its birth version, the
/// head vdoc, published by one shot of 8192 one-position ispans, every one pca1
/// by reference. They never coalesce (each reaches pca2, and the next opens
/// at pca1), so the bare published address reads a surface of 8192 ispans
/// while its own arrangement is one ispan. The published twin of
/// [`fragmented_doc2`], built by a shot because COPY refuses a published
/// target (PUB-2.11).
pub fn fragmented_head(k: &Kernel<World>) -> Vstream<'_, World> {
    let vs = deposit3(k);
    let pca1_ispan = ShotIspan {
        origin: pdoc(),
        ispan: Ispan::new(pca(1), n(1)).expect("a one-position content ispan"),
    };
    let shot = Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![pca1_ispan; 8192],
        stretches: Vec::new(),
    };
    let (head, _) = vs
        .publish(P1, &pdoc(), &shot, &|_: &World, _: &Address| true)
        .expect("the birth shot commits");
    assert_eq!(head, vdoc(), "the shot mints pdoc's birth version");
    vs
}

/// pdoc = `[a, b, c]` — [`deposit3`] — and its birth version, the head vdoc,
/// published by one shot of two ispans: pdoc's own pca1, then two positions
/// `u`, `v` under [`unheld_member`], whose bytes M4's test-only
/// `write_stretch` stores as one stretch at addresses no registration names.
/// M5 admits both ispans on their TRUNK's registration, pdoc's; M6 takes an
/// ispan's origin at its document, so the second ispan's origin is registered
/// nowhere here — one node's RES-162 unheld origin, which a guest-class
/// mirror meets at a published window onto a draft it never held.
pub fn unheld_origin_head(k: &Kernel<World>) -> Vstream<'_, World> {
    let vs = deposit3(k);
    skep_content::write_stretch(k, &unheld_ca(1), Arc::from(&b"uv"[..]))
        .expect("M4's test-only stretch write commits");
    let shot_ispan = |start: Address, width: u32| ShotIspan {
        origin: pdoc(),
        ispan: Ispan::new(start, n(width)).expect("a content ispan"),
    };
    let shot = Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![shot_ispan(pca(1), 1), shot_ispan(unheld_ca(1), 2)],
        stretches: Vec::new(),
    };
    let (head, _) = vs
        .publish(P1, &pdoc(), &shot, &|_: &World, _: &Address| true)
        .expect("the birth shot commits: both ispans' trunk is pdoc, which is registered");
    assert_eq!(head, vdoc(), "the shot mints pdoc's birth version");
    vs
}

/// doc1 = `[a, b, c]`; doc2 = `[ca1][ca1][own "a"]` — ca1 placed twice, then
/// doc2's own content whose BYTES equal doc1's ca1 at a different address.
/// The fan-out and value-blindness fixture.
pub fn fanout_doc2(k: &Kernel<World>) -> Vstream<'_, World> {
    let vs = insert3(k);
    vs.copy(
        P1,
        &doc2(),
        vp(1, 1),
        &[VSpec {
            source: doc1(),
            span: vspan(1, 1, 1),
        }],
        AsOf::Typed(k.current_seq()),
    )
    .expect("copy commits");
    vs.copy(
        P1,
        &doc2(),
        vp(1, 2),
        &[VSpec {
            source: doc1(),
            span: vspan(1, 1, 1),
        }],
        AsOf::Typed(k.current_seq()),
    )
    .expect("copy commits");
    vs.insert(P1, &doc2(), vp(1, 3), vec![val(b"a")], Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("insert commits");
    vs
}

// ---- the paged COMPARE ----

/// One whole COMPARE of `rho1` against `rho2`, read in pages off `snap`:
/// every page in the order it was answered, each continuation sending the
/// page before's go-on back whole beside the operands as first sent.
///
/// # Panics
///
/// Where the read answers more pages than any grid of these suites holds: a
/// go-on that does not advance.
pub fn compare_pages(
    snap: &skep_kernel::Snapshot<World>,
    rho1: &[CompareRegion],
    rho2: &[CompareRegion],
) -> Result<Vec<ComparePage>, CompareError> {
    compare_pages_of(snap, rho1, rho2, skep_retrieval::MAX_COMPARE_OPERAND_BLOCKS)
}

/// [`compare_pages`] at a page of `blocks` blocks an operand: a small
/// surface read in many pages.
pub fn compare_pages_of(
    snap: &skep_kernel::Snapshot<World>,
    rho1: &[CompareRegion],
    rho2: &[CompareRegion],
    blocks: usize,
) -> Result<Vec<ComparePage>, CompareError> {
    let q = Query::new(snap);
    let mut pages: Vec<ComparePage> = Vec::new();
    let mut cur: Option<CompareGoOn> = None;
    loop {
        let page = q.compare_page_within(rho1, rho2, cur.as_ref(), blocks)?;
        cur = page.next.clone();
        pages.push(page);
        if cur.is_none() {
            return Ok(pages);
        }
        assert!(pages.len() <= 1 << 14, "a go-on advances: {cur:?}");
    }
}

/// The report the pages of one paged COMPARE make together.
pub fn report_of(pages: Vec<ComparePage>) -> CompareReport {
    CompareReport::of_pages(pages.into_iter().map(|page| page.rep))
}

/// Stands doc1 at `count` positions of its own, one ispan, and doc2 at the
/// same positions an ispan apiece — the odd ones and then the even, so no
/// ispan continues into the next and no address stands twice. One COPY
/// places up to the store's cap of ispans, so a document of any count is a
/// few commits.
pub fn scattered(k: &Kernel<World>, count: u32) {
    let vs = Vstream::new(k);
    vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"a"); count as usize], Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("insert commits");
    let order: Vec<u32> = (1..=count).step_by(2).chain((2..=count).step_by(2)).collect();
    let mut at = 1;
    for part in order.chunks(1 << 16) {
        let specs: Vec<VSpec> = part.iter().map(|&p| VSpec { source: doc1(), span: vspan(1, p, 1) }).collect();
        vs.copy(P1, &doc2(), vp(1, at), &specs, AsOf::Typed(k.current_seq())).expect("copy commits");
        at += part.len() as u32;
    }
    assert_eq!(k.snapshot().world().m5().content_ispan_count(&doc2()), count as usize);
}

/// A private document of principal `by`'s account born sharing `source`'s
/// arrangement: another account's document, versioned across owners.
pub fn version_of(k: &Kernel<World>, source: &Address, by: u64) -> Address {
    Vstream::new(k).version(PrincipalId(by), source, Some(false)).expect("the other account versions it").0
}

/// The whole of `doc`'s first `count` positions as a COMPARE operand.
pub fn whole(doc: &Address, count: u32) -> Vec<CompareRegion> {
    vec![region_spec(doc.clone(), vec![vspan(1, 1, count)]).into()]
}

/// The world `snap` holds, read back from its checkpoint form into a kernel
/// of its own: what an open stands on.
pub fn reopened(snap: &skep_kernel::Snapshot<World>) -> Kernel<World> {
    let bytes = bincode::serialize(snap.world()).expect("the world encodes");
    let world: World = bincode::deserialize(&bytes).expect("the world decodes");
    let cfg = KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    Kernel::open(cfg, world).expect("in-memory open")
}
