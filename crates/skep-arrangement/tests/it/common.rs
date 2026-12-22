//! The minimal engine assembly every suite runs on — the toy `World`/`Rec`
//! pair the composition contract prescribes: the `HasM3`/`HasContent`/`HasM5`
//! read accessors, the `From` record lifts, `apply` dispatching into each
//! store's fold — and the helpers the suites share.

use std::path::Path;

use serde::{Deserialize, Serialize};
use skep_address::{validate, Address, Nat, Span, SpanSet, Tumbler};
use skep_arrangement::{
    as_ordinal_vspan, deposit_class_types, ordinal_vspan, AsOf, Base, Caller, CopyError, DeleteError,
    Deposit, HasM5, InsertError, Ispan, M5State, PublishError, RearrangeError, SegmentIspan, Shot,
    ShotIspan, VPos, VSpec, Vstream,
};
use skep_content::{ContentStore, ContentStretch, ContentWrite, HasContent, Val};
use skep_kernel::{
    BurnedSeqPolicy, CheckpointPolicy, Durability, Kernel, KernelConfig, Reclaim, SaltSource, Seq,
    Snapshot, TxnError, WorldState,
};
use skep_namespace::{HasM3, M3Rec, M3State, PrincipalId, FIRST_ORDINARY_DOCUMENT};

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

/// Document 1 — principal 1's working DRAFT (private), the target of every
/// in-place edit the suites make.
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

/// Doc2, the account's second document — principal 1's second draft
/// (private, empty at genesis).
pub fn doc2() -> Address {
    a(&[1, 0, 1, 0, nth_doc(2)])
}

/// Pdoc, the account's third document — principal 1's PUBLISHED edition (an
/// explicit `true` at its mint): the target the version-chain model's
/// refusals key on, and the one owned source the owner may version.
pub fn pdoc() -> Address {
    a(&[1, 0, 1, 0, nth_doc(3)])
}

/// doc1 content element at `ordinal` (length 8), M3's minted shape.
pub fn ca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 1, ordinal])
}

/// pdoc's content element at `ordinal` (length 8).
pub fn pca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 0, 1, ordinal])
}

/// doc2's content element at `ordinal` (length 8).
pub fn ca2(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(2), 0, 1, ordinal])
}

/// The sub-account's document — principal 3's draft (private, empty at
/// genesis), which principal 1 neither owns nor may read.
pub fn subdoc() -> Address {
    a(&[1, 0, 1, 1, 0, 1])
}

/// The version member of pdoc on M3's `(d_src, 1)` chain — the owned fork of
/// the published edition — and its length-9 elements.
pub fn vdoc() -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 1])
}
pub fn vca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 1, 0, 1, ordinal])
}

pub fn vp(subspace: u32, ordinal: u32) -> VPos {
    VPos {
        subspace: n(subspace),
        ordinal: n(ordinal),
    }
}

/// Content positions at `ordinals`: a rearrangement's cuts.
pub fn cuts<const N: usize>(ordinals: [u32; N]) -> [VPos; N] {
    ordinals.map(|ordinal| vp(1, ordinal))
}

pub fn vspan(subspace: u32, ordinal: u32, count: u32) -> Span {
    ordinal_vspan(vp(subspace, ordinal), n(count)).expect("test spans name ≥ 1 position")
}

/// The content span of `count` positions from ordinal `at` of `source`, as
/// COPY names one.
pub fn vspec(source: &Address, at: u32, count: u32) -> VSpec {
    VSpec { source: source.clone(), span: vspan(1, at, count) }
}

pub fn val(b: &[u8]) -> Val {
    Val::new(b)
}

/// One value a byte of `bytes`, in order.
pub fn letters(bytes: &[u8]) -> Vec<Val> {
    bytes.iter().map(|b| val(&[*b])).collect()
}

/// Two of the door's four held types (PUB-2.11, RES-261), as M5 spells them:
/// the set's first, ENROLL's, and its second, RETIRE's — the credential pair,
/// ahead of the registry's BINDING and ENDPOINT.
pub fn enroll_ty() -> Address {
    deposit_class_types()[0].clone()
}
pub fn retire_ty() -> Address {
    deposit_class_types()[1].clone()
}

/// The deposit declaration every declared fixture in the suites carries:
/// ENROLL's type. What these fixtures deposit is prose (`b"z"`, `b"atom"`),
/// which is PUB-2.60's residue — bytes of the depositor's choosing under a
/// declared class type — and the door, which tests the type and cannot test
/// what the bytes are, admits it on the type alone.
pub fn declared() -> Deposit {
    Deposit::Declared(enroll_ty())
}

/// The seeded owner of doc1/doc2/pdoc — the caller every pre-ruling op runs
/// under, so the ω gate is exercised on every path, not skipped.
pub const P1: Caller = Caller::Principal(PrincipalId(1));

/// The sibling account's principal: a stranger to every document seeded here.
pub const P2: Caller = Caller::Principal(PrincipalId(2));

/// The sub-account's principal — account [1,0,1,1], under [1,0,1] — the owner
/// of [`subdoc`] alone.
pub const P3: Caller = Caller::Principal(PrincipalId(3));

/// Genesis with M3 pre-seeded by folding exactly the records its own
/// delegate/create_new_document ops would stage: account [1,0,1] → principal
/// 1 (owns doc1, doc2, pdoc), sibling account [1,0,2] → principal 2,
/// sub-account [1,0,1,1] (delegated under [1,0,1]) → principal 3 with its own
/// document [1,0,1,1,0,1] — the ownership-exactness fixtures. Deterministic,
/// per M2's byte-identical-genesis contract.
///
/// The publication bits: doc1, doc2 and the sub-account's document are
/// PRIVATE drafts — the documents the suites' in-place edits are admitted on
/// (a first mint carrying an explicit `false` is the state M3 produces below
/// the daemon's first-mint door, PUB-8.20 being the daemon's alone) — and
/// pdoc is a PUBLISHED edition. An account's `Allocate` carries no
/// publication state.
pub fn genesis() -> World {
    let m3 = M3State::genesis()
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 1]), PrincipalId(1)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 2]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 2]), PrincipalId(2)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 1]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 1, 1]), PrincipalId(3)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, nth_doc(2)]), false))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, nth_doc(3)]), true))
        .apply_m3(Seq(0), &M3Rec::allocate(subdoc(), false));
    World {
        m3,
        content: ContentStore::default(),
        m5: M5State::genesis(),
    }
}

/// [`genesis`] plus one version MEMBER under each of doc1 and pdoc, each
/// journaled with the bit its DOCUMENT does NOT carry — `[1,0,1,0,1,1]`
/// (a member of the private doc1) stamped `true`, `[1,0,1,0,nth_doc(3),1]`
/// (a member of the published pdoc) stamped `false`. Neither state is one
/// the write path admits any more (PUB-2.7, PUB-2.9); both are reachable by
/// fold, and they are exactly what tells a projected read (PUB-2.15) from a
/// read of the member's own bit.
pub fn genesis_with_members() -> World {
    let world = genesis();
    let m3 = world
        .m3
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, 1, 1]), true))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, nth_doc(3), 1]), false));
    World { m3, ..world }
}

pub fn mem_kernel() -> Kernel<World> {
    mem_kernel_of(genesis())
}

pub fn mem_kernel_of(world: World) -> Kernel<World> {
    Kernel::open(cfg_of(Durability::InMemory), world).expect("in-memory open")
}

pub fn cfg_fsync(dir: &Path) -> KernelConfig {
    cfg_of(Durability::Fsync {
        journal_path: dir.to_path_buf(),
        retain_checkpoints: 1,
        reclaim: Reclaim::BelowOldestRetained,
        burned_seq: BurnedSeqPolicy::Rollback,
        cut_damaged_tail: false,
    })
}

fn cfg_of(durability: Durability) -> KernelConfig {
    KernelConfig { durability, checkpoint: CheckpointPolicy::Manual, salt: SaltSource::Seeded(0) }
}

/// Unwrap an op's typed rejection (`TxnError::Rejected(E)` — surfaced
/// verbatim, per M2's transact contract).
pub fn rejected<T, E: std::fmt::Debug>(r: Result<T, TxnError<E>>) -> E {
    match r {
        Err(TxnError::Rejected(e)) => e,
        Err(other) => panic!("expected TxnError::Rejected, got {other:?}"),
        Ok(_) => panic!("expected TxnError::Rejected, got Ok"),
    }
}

/// Read the value bytes at content V-ordinal `ord` — point (M5) then
/// value_at (M4), both off ONE snapshot.
pub fn read_v(s: &Snapshot<World>, doc: &Address, ord: u32) -> Vec<u8> {
    let addr = s
        .world()
        .m5()
        .point(doc, &vp(1, ord))
        .expect("ordinal is arranged");
    s.world()
        .content()
        .value_at(addr.tumbler())
        .expect("arranged content is present (S3★)")
        .as_bytes()
        .to_vec()
}

/// The bytes at every arranged content position of `doc`, in V-order —
/// [`read_v`] at each ordinal of the dense prefix, off ONE snapshot.
pub fn bytes_of(s: &Snapshot<World>, doc: &Address) -> Vec<Vec<u8>> {
    (1u32..)
        .map_while(|ord| s.world().m5().point(doc, &vp(1, ord)).map(|_| read_v(s, doc, ord)))
        .collect()
}

/// `doc`'s content ispans, V-ordered and owned, off one snapshot.
pub fn content_ispans_of(s: &Snapshot<World>, doc: &Address) -> Vec<Ispan> {
    s.world().m5().content_ispans(doc).map(|ispan| ispan.to_ispan()).collect()
}

/// One ispan's I-extent as a coverage: what `project` is asked about.
pub fn coverage_of(ispan: &Ispan) -> SpanSet {
    SpanSet::singleton(ispan.iextent())
}

/// The V-position a one-span footprint opens at — a kept place as `project`
/// answers it, read back as the position a staging takes.
///
/// # Panics
///
/// Panics where `footprint` holds other than one V-span.
pub fn place_of(footprint: &SpanSet) -> VPos {
    let mut spans = footprint.iter();
    let span = spans.next().expect("the footprint holds one V-span");
    assert!(spans.next().is_none(), "the footprint holds one V-span: {footprint:?}");
    let v = as_ordinal_vspan(span).expect("a V-span of project's is ordinal-level depth-2");
    VPos { subspace: v.subspace.clone(), ordinal: v.ordinal.clone() }
}

/// The state an edit made here is typed against: the kernel's committed
/// head at the call — the `as_of` a read made now would answer, which is
/// what a writer that has just read the document holds (skep #442). Asked
/// at each call, never kept, so a cell that writes twice types its second
/// edit against the state its first left.
pub fn now(k: &Kernel<World>) -> AsOf {
    AsOf::Typed(k.current_seq())
}

/// `caller` types `bytes`, one value a byte, at content ordinal `at` of
/// `doc`: an undeclared insert, against the state committed now.
pub fn type_as(
    k: &Kernel<World>,
    caller: Caller,
    doc: &Address,
    at: u32,
    bytes: &[u8],
) -> Result<(Address, Seq), TxnError<InsertError>> {
    Vstream::new(k).insert(caller, doc, vp(1, at), letters(bytes), Deposit::Undeclared, now(k))
}

/// [`type_as`] by principal 1: how a draft of its own comes to hold `bytes`.
pub fn type_into(k: &Kernel<World>, doc: &Address, at: u32, bytes: &[u8]) -> Result<(Address, Seq), TxnError<InsertError>> {
    type_as(k, P1, doc, at, bytes)
}

/// Principal 1 deposits `bytes`, one value a byte, at content ordinal `at` of
/// `doc`: a DECLARED insert, against the state committed now.
pub fn deposit_into(k: &Kernel<World>, doc: &Address, at: u32, bytes: &[u8]) -> Result<(Address, Seq), TxnError<InsertError>> {
    Vstream::new(k).insert(P1, doc, vp(1, at), letters(bytes), declared(), now(k))
}

/// Leave doc1 (the draft) holding `a`, `b`, `c` at content ordinals 1..3,
/// and hand back the `Vstream` the caller goes on to drive.
pub fn insert_abc(kernel: &Kernel<World>) -> Vstream<'_, World> {
    type_into(kernel, &doc1(), 1, b"abc").expect("insert commits");
    Vstream::new(kernel)
}

/// Leave pdoc (the published edition) holding `a`, `b`, `c` — the ONE way
/// content enters a published document through these ops: a DECLARED deposit
/// at its fresh positions (PUB-2.59, PUB-9.13).
pub fn deposit_abc(kernel: &Kernel<World>) -> Vstream<'_, World> {
    deposit_into(kernel, &pdoc(), 1, b"abc").expect("a declared deposit at the edition's fresh positions commits");
    Vstream::new(kernel)
}

/// A board whose edition holds `a`, `b`, `c` at pca(1..3), no member minted
/// yet, and whose draft doc1 holds an `a`, `b`, `c` of its own at ca(1..3).
pub fn edition_and_draft() -> Kernel<World> {
    let k = mem_kernel();
    deposit_abc(&k);
    insert_abc(&k);
    k
}

/// What an insert typed against the state committed now is refused with.
pub fn insert_refused(k: &Kernel<World>, caller: Caller, doc: &Address, at: VPos, values: Vec<Val>, deposit: Deposit) -> InsertError {
    rejected(Vstream::new(k).insert(caller, doc, at, values, deposit, now(k)))
}

/// What a copy typed against the state committed now is refused with.
pub fn copy_refused(k: &Kernel<World>, caller: Caller, doc: &Address, at: VPos, specs: &[VSpec]) -> CopyError {
    rejected(Vstream::new(k).copy(caller, doc, at, specs, now(k)))
}

/// What a delete typed against the state committed now is refused with.
pub fn delete_refused(k: &Kernel<World>, caller: Caller, doc: &Address, at: VPos, width: Nat) -> DeleteError {
    rejected(Vstream::new(k).delete(caller, doc, at, width, now(k)))
}

/// What a rearrangement typed against the state committed now is refused with.
pub fn rearrange_refused(k: &Kernel<World>, caller: Caller, doc: &Address, cuts: &[VPos]) -> RearrangeError {
    rejected(Vstream::new(k).rearrange(caller, doc, cuts, now(k)))
}

/// Stores `b` at `addr` through M4's stage door alone.
///
/// It writes under the content lock key of `addr`'s document what no mint
/// issues — such as a key that extends a minted address and so lies off its
/// chain, which the door admits wherever nothing covers it.
pub fn store_unminted(kernel: &Kernel<World>, addr: &Address, b: &[u8]) {
    let home = skep_address::document_of(addr).expect("an element address has a document");
    kernel
        .transact(&[M3State::content_lock_key(&home)], |stg| {
            let rec = skep_content::stage_write(stg.working().content(), addr.clone(), val(b))?;
            stg.push(rec.into());
            Ok::<(), skep_content::ContentError>(())
        })
        .expect("nothing covers the address");
}

/// An ispan of `width` positions from `start`.
pub fn ispan(start: &Address, width: u32) -> Ispan {
    Ispan::new(start.clone(), n(width)).expect("an ispan")
}

/// One ispan of a shot: `width` positions from `start`, windowing `origin`.
pub fn shot_ispan(origin: &Address, start: &Address, width: u32) -> ShotIspan {
    ShotIspan {
        origin: origin.clone(),
        ispan: Ispan::new(start.clone(), n(width)).expect("a content ispan"),
    }
}

/// One ispan of a shot over pdoc's own content: `width` positions from
/// `pca(ordinal)`.
pub fn from_pdoc(ordinal: u32, width: u32) -> ShotIspan {
    shot_ispan(&pdoc(), &pca(ordinal), width)
}

/// The same over doc1's, from `ca(ordinal)`.
pub fn from_doc1(ordinal: u32, width: u32) -> ShotIspan {
    shot_ispan(&doc1(), &ca(ordinal), width)
}

/// The same over doc2's, from `ca2(ordinal)`.
pub fn from_doc2(ordinal: u32, width: u32) -> ShotIspan {
    shot_ispan(&doc2(), &ca2(ordinal), width)
}

/// The base a draft was staged from, and how much of it the copy took.
pub fn base(member: &Address, extent: u32) -> Base {
    Base {
        member: member.clone(),
        extent: n(extent),
    }
}

/// A shot of `ispans` in the birth shape: no base, no draft, its whole
/// arrangement placed.
pub fn birth_shot(ispans: Vec<ShotIspan>) -> Shot {
    Shot { base: None, draft: None, also: vec![], keep_base: false, ispans, stretches: Vec::new() }
}

/// [`birth_shot`] made against `member` at `extent` of its positions.
pub fn shot_off(member: &Address, extent: u32, ispans: Vec<ShotIspan>) -> Shot {
    Shot { base: Some(base(member, extent)), ..birth_shot(ispans) }
}

/// [`shot_off`] naming `draft` as its rendering draft, whose own ispans it
/// re-inserts.
pub fn shot_from(draft: &Address, member: &Address, extent: u32, ispans: Vec<ShotIspan>) -> Shot {
    Shot { draft: Some(draft.clone()), ..shot_off(member, extent, ispans) }
}

/// Principal 1 publishes `shot` to its edition, reading each origin as
/// `readable` answers.
pub fn shoot_under(
    k: &Kernel<World>,
    shot: &Shot,
    readable: &dyn Fn(&World, &Address) -> bool,
) -> Result<(Address, Seq), TxnError<PublishError>> {
    Vstream::new(k).publish(P1, &pdoc(), shot, readable)
}

/// [`shoot_under`] the class principal 1 reads by.
pub fn shoot(k: &Kernel<World>, shot: &Shot) -> Result<(Address, Seq), TxnError<PublishError>> {
    shoot_under(k, shot, &readable_by(PrincipalId(1)))
}

/// One item of a shot's signed body as it spells the address form: a
/// position of a VALUE ispan by its value, and a WINDOW by its ispan — so the
/// ispans a value stretch was named by, and the addresses they name, are
/// spelled by nothing, and consecutive value ispans read as the ONE stretch
/// the body's segments make of them.
#[derive(Debug, PartialEq)]
pub enum Spelled {
    Value(Vec<u8>),
    Window(Ispan),
}

/// `form` as the signed body spells it, each value ispan's values read off
/// `content`.
pub fn spelled(form: &[SegmentIspan], content: &ContentStore) -> Vec<Spelled> {
    let mut out = Vec::new();
    for segment_ispan in form {
        match segment_ispan {
            SegmentIspan::Value(ispan) => out.extend(ispan.addrs().map(|a| {
                let value = content.value_at(a.tumbler()).expect("a value ispan's position holds a value");
                Spelled::Value(value.as_bytes().to_vec())
            })),
            SegmentIspan::Window(ispan) => out.push(Spelled::Window(ispan.clone())),
        }
    }
    out
}

/// A consult over the world it is handed: a published origin is readable to
/// everyone, a private one to its owner `p`. It reads that world and nothing
/// else — `publish` hands it the working world of the shot's own transaction.
pub fn readable_by(p: PrincipalId) -> impl Fn(&World, &Address) -> bool {
    move |world: &World, origin: &Address| {
        let m3 = world.m3();
        m3.published(&skep_arrangement::trunk_of(origin)) || m3.is_effective_owner(p, origin)
    }
}
