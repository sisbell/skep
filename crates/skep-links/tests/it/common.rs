//! Shared test scaffolding: a minimal engine-side world (the composition
//! contract's assembler role, in miniature) over M3 + M4 + M5 + M7, plus
//! address/type fixtures. Addresses follow M3's minted shapes: account
//! `[1,0,1]`, documents `[1,0,1,0,d]`, content elements `[doc·0·1·k]`, link
//! elements `[doc·0·2·k]`. The five reserved type addresses are the compiled
//! ghost tumblers (`ReservedAddrs::format` — owner ruling, 2026-08-26); the
//! registry's population is exactly the shipped five, so a managed emit
//! lands on a shipped Unary idem⊤ class and anything else is unregistered.
//! The suite's kernels are here too: [`kernel`] and [`kernel_over`] in
//! memory, and [`journaled`], the one kind that writes commit markers; and
//! [`Answered`], which reads a managed write's answer as fresh or as the
//! incumbent, asserting which.

use std::ops::Deref;

use serde::{Deserialize, Serialize};
use skep_address::{validate, Address, Nat, Span, Tumbler};
use skep_arrangement::AsOf;
use skep_arrangement::{Deposit, HasM5, M5Rec, M5State, VPos, VSpec};
use skep_content::{ContentStore, ContentStretch, ContentWrite, HasContent, Val};
use skep_kernel::{
    BurnedSeqPolicy, CheckpointPolicy, Durability, Kernel, KernelConfig, Reclaim, SaltSource, Seq,
    WorldState,
};
use skep_links::{
    enc, Caller, Deposited, Endset, HasLinks, LinkRec, LinkState, LinkWriter, ReservedAddrs,
    SlotArg, Visibility,
};
use skep_namespace::{HasM3, M3Rec, M3State, PrincipalId, FIRST_ORDINARY_DOCUMENT};
use tempfile::{tempdir, TempDir};

/// The seeded owner of doc1/doc2 — every pre-ruling op runs under it, so
/// the ω gate is exercised on every path, not skipped.
pub const P1: Caller = Caller::Principal(PrincipalId(1));

/// The sibling principal (account [1,0,2]) — the ownership probes' foreign
/// caller.
pub const P2: Caller = Caller::Principal(PrincipalId(2));

/// The ALL-VISIBLE class: the visibility predicate that admits every
/// document (lane 3.3b). This miniature world carries no publication state
/// — M3's bit is folded engine-side — so it is the honest visibility class
/// for a suite whose verdicts never turn on what a caller may read; a test
/// about the visibility-filtered lookup builds a narrower one of its own.
pub static ALL_VISIBLE: fn(&World, &Address) -> bool = every_document;

fn every_document(_: &World, _: &Address) -> bool {
    true
}

/// The suite's writer: every test that takes one runs at the ALL-VISIBLE
/// class — the one predicate supplied once for the whole suite (lane 3.3b's
/// repair line). No verdict at this visibility class depends on a hit
/// against an incumbent the caller cannot read; the tests that exercise the
/// visibility-filtered lookup build their own visibility classes
/// ([`writer_at`]).
pub fn writer(k: &Kernel<World>) -> LinkWriter<'_, World> {
    writer_at(k, &ALL_VISIBLE)
}

/// A writer at a caller-chosen visibility class.
pub fn writer_at<'k>(
    k: &'k Kernel<World>,
    visibility: &'k Visibility<'k, World>,
) -> LinkWriter<'k, World> {
    LinkWriter::new(k, visibility)
}

/// A managed write's answer, read as the test expects it.
///
/// It is `emit`'s, `nullify`'s and `assert_sup`'s `(Deposited, Seq)`. Each
/// reader asserts the outcome before it hands back the address, so a
/// deposit the test takes for fresh that met an incumbent, or the reverse,
/// fails at the call that answered it rather than passing on the address
/// alone, which the two outcomes share.
pub trait Answered {
    /// Returns the address this call minted, asserting it minted one.
    fn fresh(self) -> Address;
    /// Returns the incumbent's address, asserting nothing was committed.
    fn incumbent(self) -> Address;
}

impl Answered for (Deposited, Seq) {
    #[track_caller]
    fn fresh(self) -> Address {
        match self.0 {
            Deposited::Fresh(addr) => addr,
            Deposited::Incumbent(addr) => panic!("a fresh deposit was expected; the incumbent {addr:?} answered"),
        }
    }

    #[track_caller]
    fn incumbent(self) -> Address {
        match self.0 {
            Deposited::Incumbent(addr) => addr,
            Deposited::Fresh(addr) => panic!("an incumbent was expected; {addr:?} was minted"),
        }
    }
}

// ───────────────────────── the assembled test world ─────────────────────────

#[derive(Clone, Serialize, Deserialize)]
pub struct World {
    pub m3: M3State,
    pub content: ContentStore,
    pub m5: M5State,
    pub links: LinkState,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Record {
    M3(M3Rec),
    Content(ContentWrite),
    M5(M5Rec),
    Links(LinkRec),
    Stretch(ContentStretch),
}

impl WorldState for World {
    type Record = Record;
    fn apply(&self, at: Seq, r: &Record) -> World {
        match r {
            Record::M3(x) => World {
                m3: self.m3.apply_m3(at, x),
                ..self.clone()
            },
            Record::Content(x) => World {
                content: self.content.apply_write(x),
                ..self.clone()
            },
            Record::Stretch(x) => World {
                content: self.content.apply_stretch(x),
                ..self.clone()
            },
            Record::M5(x) => World {
                m5: self.m5.apply_m5(at, x),
                ..self.clone()
            },
            Record::Links(x) => World {
                links: self.links.apply_link(x),
                ..self.clone()
            },
        }
    }
    fn rebuild_derived(self) -> Result<Self, skep_kernel::RebuildError> {
        let World {
            m3,
            content,
            m5,
            links,
        } = self;
        Ok(World {
            m3,
            content,
            m5: m5.rebuild_derived(),
            links: links.rebuild_derived(),
        })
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
impl HasLinks for World {
    fn links(&self) -> &LinkState {
        &self.links
    }
}
impl From<M3Rec> for Record {
    fn from(r: M3Rec) -> Record {
        Record::M3(r)
    }
}
impl From<ContentWrite> for Record {
    fn from(r: ContentWrite) -> Record {
        Record::Content(r)
    }
}
impl From<ContentStretch> for Record {
    fn from(r: ContentStretch) -> Record {
        Record::Stretch(r)
    }
}
impl From<M5Rec> for Record {
    fn from(r: M5Rec) -> Record {
        Record::M5(r)
    }
}
impl From<LinkRec> for Record {
    fn from(r: LinkRec) -> Record {
        Record::Links(r)
    }
}

// ───────────────────────────── address fixtures ─────────────────────────────

pub fn t(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("test tumblers are nonempty")
}

pub fn a(comps: &[u32]) -> Address {
    validate(t(comps)).expect("test addresses are T4-valid")
}

pub fn n(x: u32) -> Nat {
    Nat::from(x)
}

/// Document 1: `[1,0,1,0,1]`.
pub fn doc1() -> Address {
    a(&[1, 0, 1, 0, 1])
}

/// Doc2, the owner's account's second document: [`doc`]`(2)`.
pub fn doc2() -> Address {
    doc(2)
}

/// doc1 content element `k`: `[1,0,1,0,1,0,1,k]`.
pub fn ca(k: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 1, k])
}

/// doc1 link element `k`: `[1,0,1,0,1,0,2,k]`.
pub fn la(k: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 2, k])
}

/// doc2 link element `k`: `[1,0,1,0,nth_doc(2),0,2,k]`.
pub fn la2(k: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(2), 0, 2, k])
}

/// Reserved type address `k` — ghost tumbler `[1,1,0,1,0,1,0,1,k]`, content
/// position `k` of the ghost doc. DOMAIN `k = 1..=5`: those are the compiled
/// format constants, in `ReservedAddrs::format`'s assignment order (pred_def,
/// pred_stable, retired, supersedes, retraction), and the ghost region has
/// exactly those five names (M3's `GHOST_POSITIONS`). A position past it is
/// ordinary mintable content of the operator's own document — reserved by
/// nothing and ghost in no sense — so a test wanting an arbitrary type NAME
/// asks [`unregistered_ta`] instead.
pub fn ra(k: u32) -> Address {
    a(&[1, 1, 0, 1, 0, 1, 0, 1, k])
}

/// An ordinal-level depth-2 V-span `[subspace, ordinal] × [0, count]`.
pub fn vspan(subspace: u32, ordinal: u32, count: u32) -> Span {
    Span::new(t(&[subspace, ordinal]), t(&[0, count])).expect("ordinal-level V-span is T12-valid")
}

/// A depth-2 V-position.
pub fn vp(subspace: u32, ordinal: u32) -> VPos {
    VPos {
        subspace: n(subspace),
        ordinal: n(ordinal),
    }
}

/// One COPY/MAKELINK source spec.
pub fn spec(source: &Address, subspace: u32, ordinal: u32, count: u32) -> VSpec {
    VSpec {
        source: source.clone(),
        span: vspan(subspace, ordinal, count),
    }
}

/// The I-extent `[ca(lo), ca(hi))` — doc1's content elements `lo..hi` as one
/// level-uniform span, the shape M5's `Ispan::iextent` yields and a `Resolve`
/// slot stores verbatim. Half-open: `iext(1, 3)` covers `ca(1)` and `ca(2)`.
pub fn iext(lo: u32, hi: u32) -> Span {
    Span::from_endpoints(ca(lo).tumbler().clone(), ca(hi).tumbler())
        .expect("test extents are well-formed")
}

/// The design's pinned off-contract witness: one span, T12-valid and NOT
/// level-uniform — `([5,3], [0,2,7])` — as a one-span endset. The one input
/// `coverage_class` aborts on, so every "panics rather than answers" and
/// "refuses before it classifies" test hands it where a `ty` or a slot goes.
pub fn skew() -> Endset {
    Endset::from_spans([Span::new(t(&[5, 3]), t(&[0, 2, 7])).expect("T12 admits this span")])
}

/// An open-surface deposit into doc1 by its owner, every slot in the `Addrs`
/// form — how the read and discovery suites populate a relation. Returns the
/// link's address; ML0 makes every call a fresh link.
pub fn open_deposit(
    w: &LinkWriter<'_, World>,
    from: &[Address],
    to: &[Address],
    ty: &[Address],
) -> Address {
    w.makelink(
        P1,
        &doc1(),
        SlotArg::Addrs(from.to_vec()),
        SlotArg::Addrs(to.to_vec()),
        SlotArg::Addrs(ty.to_vec()),
    )
    .expect("open-surface deposit")
    .0
}

// ─────────────────────────── the format type set ────────────────────────────

/// The five reserved type addresses — the compiled format constants.
pub fn reserved() -> ReservedAddrs {
    ReservedAddrs::format()
}

/// The registered Unary idem⊤ classes an ordinary managed emit may land on:
/// `PredDef`/`PredStable`/`Retired` (the `Retraction` and `Supersedes`
/// classes are sole-writer-fenced at `emit`).
pub fn pred_def_ty() -> Endset {
    enc(&[ra(1)])
}
pub fn pred_stable_ty() -> Endset {
    enc(&[ra(2)])
}
pub fn retired_ty() -> Endset {
    enc(&[ra(3)])
}
/// The two fenced shipped classes, for the tests that probe the fences and
/// the sole-writer surfaces.
pub fn supersedes_ty() -> Endset {
    enc(&[ra(4)])
}
pub fn retraction_ty() -> Endset {
    enc(&[ra(5)])
}

/// An UNREGISTERED type's address — an ordinary content address of a foreign
/// document (`[1,0,9,0,71,0,1,k]`). A type is a number: the open surface
/// deposits it verbatim, and the managed surface refuses it `NotRegistered`,
/// because the registry's population is the shipped five and nothing else.
pub fn unregistered_ta(k: u32) -> Address {
    a(&[1, 0, 9, 0, 71, 0, 1, k])
}

/// [`unregistered_ta`] as the one-address type endset the reads take.
pub fn unregistered_ty(k: u32) -> Endset {
    enc(&[unregistered_ta(k)])
}

// ─────────────────────────────── world assembly ─────────────────────────────

/// An M3 slice with a principal-owned account and two registered documents,
/// built by folding exactly the records M3's own `delegate`/
/// `create_new_document` would stage (the M5 testutil precedent), plus a
/// SIBLING account [1,0,2] → principal 2 with its own document [1,0,2,0,1]
/// — the ownership-gate probe fixtures (as amended 2026-08-16). The
/// publication bits are the flagless create path's (PUB-8.21): each
/// account's first document born published, [`doc2`] private; an account's
/// `Allocate` carries no publication state.
pub fn seeded_m3() -> M3State {
    M3State::genesis()
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 1]), PrincipalId(1)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 2]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 2]), PrincipalId(2)))
        // doc1 and doc2 are PRIVATE drafts: the link fixtures seed and
        // fragment their content in place, which a published document
        // refuses (PUB-2.11) — doc1 as an explicit-`false` first mint, the
        // state M3 produces below the daemon's door. The sibling's document
        // keeps its born-published bit: nothing edits it.
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::allocate(doc(2), false))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 2, 0, 1]), true))
}

/// The sibling principal's document: `[1,0,2,0,1]` (owned by principal 2).
pub fn sib_doc() -> Address {
    a(&[1, 0, 2, 0, 1])
}

/// Principal 1's PUBLISHED edition, the account's third document,
/// [`doc`]`(3)`: registered by [`edition_world`] alone — the target the
/// publication suite's shots append to, M5's `pdoc` by another name.
pub fn pdoc() -> Address {
    doc(3)
}

/// The edition's content element at `ordinal`:
/// `[1,0,1,0,nth_doc(3),0,1,k]`, where a shot's fresh identity lands.
pub fn pca(k: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 0, 1, k])
}

/// The edition's `k`-th trunk member: `[1,0,1,0,nth_doc(3),k]`.
pub fn pmember(k: u32) -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), k])
}

/// [`genesis_world`] with [`pdoc`] registered published, an explicit `true`
/// at its mint — the one document of the owner's a shot may append to,
/// doc1 and doc2 being the drafts it is staged from.
pub fn edition_world() -> World {
    let world = genesis_world();
    World {
        m3: world.m3.apply_m3(Seq(0), &M3Rec::allocate(pdoc(), true)),
        ..world
    }
}

/// The owner's account's `d`-th document, as its counter hands them out:
/// doc1 at `[1,0,1,0,1]`, and the rest from `FIRST_ORDINARY_DOCUMENT` on,
/// past the reserved block of well-known slots — the homes
/// [`many_documents`] registers, and the document a mint over any fixture
/// here answers. The second and third are the seeded fixtures' [`doc2`] and
/// [`pdoc`].
pub fn doc(d: u32) -> Address {
    a(&[1, 0, 1, 0, if d == 1 { 1 } else { FIRST_ORDINARY_DOCUMENT + d - 2 }])
}

/// The number of the owner's account's `d`-th document, [`doc`]`(d)`'s last
/// component: the document place of an address these fixtures spell below
/// one of its documents, as [`pmember`] does.
pub fn nth_doc(d: u32) -> u32 {
    let home = doc(d);
    let place = home.tumbler().iter().next_back().expect("a document's address is nonempty");
    u32::try_from(place).expect("a document's number is small")
}

/// An M3 slice registering `count` private documents under the owner's
/// account, [`doc`]`(1)` through [`doc`]`(count)`, each allocated at its
/// chain's next ordinal as M3's fold requires — the many-homes fixture the
/// cost laws and the open's timing read, where [`seeded_m3`]'s two documents
/// cannot spread links over a thousand homes. Doc1 and doc2 are the first
/// two, so every fixture address holds.
pub fn many_documents(count: u32) -> M3State {
    let mut m3 = M3State::genesis()
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 1]), PrincipalId(1)));
    for d in 1..=count {
        m3 = m3.apply_m3(Seq(0), &M3Rec::allocate(doc(d), false));
    }
    m3
}

/// An in-memory kernel over a world of [`many_documents`], its content and
/// links at genesis.
pub fn kernel_with_documents(count: u32) -> Kernel<World> {
    kernel_over(World {
        m3: many_documents(count),
        content: ContentStore::default(),
        m5: M5State::genesis(),
        links: LinkState::genesis(),
    })
}

/// A system-caller deposit into `home` of one link FROM `from` TO `to`, typed
/// `ty` — how a fixture populates a home the suite's owner does not own, or
/// many homes at once.
pub fn deposit_in(
    k: &Kernel<World>,
    home: &Address,
    from: &[Address],
    to: &[Address],
    ty: &Address,
) -> Address {
    writer(k)
        .makelink(
            Caller::System,
            home,
            SlotArg::Addrs(from.to_vec()),
            SlotArg::Addrs(to.to_vec()),
            SlotArg::Addrs(vec![ty.clone()]),
        )
        .expect("a system deposit into a registered home")
        .0
}

pub fn genesis_world() -> World {
    World {
        m3: seeded_m3(),
        content: ContentStore::default(),
        m5: M5State::genesis(),
        links: LinkState::genesis(),
    }
}

/// An in-memory kernel over the seeded genesis world (MIC-faithful; no
/// journal, no recovery).
pub fn kernel() -> Kernel<World> {
    kernel_over(genesis_world())
}

/// An in-memory kernel over `world` — the genesis world for [`kernel`], or a
/// world a suite decoded and reopens.
pub fn kernel_over(world: World) -> Kernel<World> {
    let cfg = KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    Kernel::open(cfg, world).expect("in-memory open cannot fail")
}

/// A journaled kernel and the temporary directory its journal lives in, held
/// together so the directory cannot be removed while the kernel still writes
/// there: the fields are private and the kernel is declared first, so it
/// drops before the directory does. Derefs to the kernel, so a test uses it
/// as one.
pub struct Journaled {
    kernel: Kernel<World>,
    _dir: TempDir,
}

impl Deref for Journaled {
    type Target = Kernel<World>;
    fn deref(&self) -> &Kernel<World> {
        &self.kernel
    }
}

impl Journaled {
    /// Returns the bytes the journal directory holds: every regular file's
    /// length, summed — what a transaction's commit grows by the frames and
    /// the marker the kernel priced it at (its `MAX_TXN_BYTES` accounting),
    /// so two readings around one commit measure that commit's bytes.
    pub fn journal_bytes(&self) -> u64 {
        std::fs::read_dir(self._dir.path())
            .expect("the journal directory lists")
            .map(|entry| entry.expect("an entry").metadata().expect("a length"))
            .filter(|meta| meta.is_file())
            .map(|meta| meta.len())
            .sum()
    }
}

/// A journaled kernel over the seeded genesis world, its journal in a fresh
/// temporary directory. Only a journaled kernel writes commit markers, so a
/// suite that reads an attestation back with `Kernel::attestation_at` opens
/// this one — an in-memory kernel refuses that read as `Unjournaled`.
pub fn journaled() -> Journaled {
    journaled_over(genesis_world())
}

/// [`journaled`] over `world` — the edition world, for a suite whose
/// commits it counts with `Kernel::boundaries_above`, a read the journal
/// alone answers.
pub fn journaled_over(world: World) -> Journaled {
    let dir = tempdir().expect("a temporary journal directory");
    let cfg = KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.path().to_path_buf(),
            retain_checkpoints: 1,
            reclaim: Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    let kernel = Kernel::open(cfg, world).expect("journaled open");
    Journaled { kernel, _dir: dir }
}

/// Seed `count` one-byte content values into `doc`'s content subspace via
/// M5's INSERT composite (so MAKELINK has arranged content to resolve).
/// Runs as `System`: harness seeding, not an attributed write — the doc
/// under seed may belong to any fixture principal.
pub fn seed_content(k: &Kernel<World>, doc: &Address, count: u32) {
    let vals: Vec<Val> = (0..count).map(|i| Val::new(vec![b'a' + i as u8])).collect();
    skep_arrangement::Vstream::new(k)
        .insert(Caller::System, doc, vp(1, 1), vals, Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("test content INSERT succeeds");
}

/// Seed `doc` with `ispans` content elements arranged as `ispans` SEPARATE
/// ispans: one INSERT of one value at V-position 1 each time, so every new
/// element takes a fresh I-address ahead of everything already there and the
/// V-order descends through I-space. No two neighbours are I-contiguous, so
/// `resolve` coalesces nothing and one spec over the whole document yields
/// one ispan per element — the expansion `seed_content`'s single wide INSERT
/// (one ispan, whatever its width) cannot produce.
pub fn fragment_content(k: &Kernel<World>, doc: &Address, ispans: u32) {
    for i in 0..ispans {
        skep_arrangement::Vstream::new(k)
            .insert(
                Caller::System,
                doc,
                vp(1, 1),
                vec![Val::new(vec![b'a' + (i % 26) as u8])],
                Deposit::Undeclared,
                AsOf::Typed(k.current_seq()),
            )
            .expect("test content INSERT succeeds");
    }
}

/// COPY `src`'s first `width` V-positions to the front of `dst`, `times`
/// over. A copy carries the source's ispan decomposition with it, so `dst`
/// ends holding `times × ispans(src)` ispans for `times` transactions — the
/// multiplicative half of the amplification a `Resolve` slot inherits.
pub fn copy_prefix(k: &Kernel<World>, src: &Address, width: u32, dst: &Address, times: u32) {
    for _ in 0..times {
        skep_arrangement::Vstream::new(k)
            .copy(Caller::System, dst, vp(1, 1), &[spec(src, 1, 1, width)], AsOf::Typed(k.current_seq()))
            .expect("test content COPY succeeds");
    }
}
