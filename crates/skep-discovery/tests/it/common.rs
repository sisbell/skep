//! Shared test scaffolding: a minimal engine-side world (the composition
//! contract's assembler role, in miniature) over M3 + M4 + M5 + M7 — exactly
//! the bound M8 queries under, plus M4 so INSERT can arrange content — and,
//! under a banner each and in this order, the predicates its writes and reads
//! run under, its address fixtures, the suite's relation type, the world's
//! assembly into seeded kernels and the pinned snapshots a cost pin compares,
//! the suite's reads of a kernel's current state with the claim addresses a
//! lineage answer reduces to, and the window law and wide endset more than one
//! suite reads.
//! Addresses follow M3's minted shapes: account
//! `[1,0,1]`, documents `[1,0,1,0,d]`, content elements `[doc·0·1·k]`, link
//! elements `[doc·0·2·k]`; the five reserved type addresses are the compiled
//! ghost tumblers (`ReservedAddrs::format` — owner ruling, 2026-08-26).

use std::cell::RefCell;

use serde::{Deserialize, Serialize};
use skep_address::{validate, Address, Nat, Span, SpanSet, Tumbler};
use skep_arrangement::AsOf;
use skep_arrangement::{
    as_ordinal_vspan, deposit_class_types, reading_surface, Deposit, HasM5, M5Rec, M5State, Ispan, Shot,
    ShotIspan, VPos, VSpec,
};
use skep_content::{ContentStore, ContentStretch, ContentWrite, HasContent, Val};
use skep_discovery::{
    addressably_discoverable_from_on, count_ftt_on, count_v_by_home_on, count_v_on,
    delete_orphans_on, find_links_v_history_on, findlinks_ftt_on, findlinks_v_on, image_on,
    image_page_on, in_claims_on, out_claims_on, project_on, retrieve_endsets_on, window_ftt_on,
    window_v_on, Cursor, DiscoverablePage, FourSet, GoOn, HomeCounts, ImagePage, LinkRows,
    OrphanError, OrphanReport, ProjectPage, QueryError, SupClaim, Window, MAX_IMAGE_ISPANS,
};
use skep_kernel::{
    CheckpointPolicy, Durability, Kernel, KernelConfig, SaltSource, Seq, Snapshot, WorldState,
};
use skep_links::{
    enc, Endset, HasLinks, LinkRec, LinkState, LinkWriter, SlotArg, View,
};
use skep_namespace::{
    HasM3, M3Rec, M3State, PrincipalId, FIRST_ORDINARY_DOCUMENT, GHOST_POSITIONS,
};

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

// ────────────── the predicates the writes and reads run under ───────────────

/// The ALL-VISIBLE class the suite's M7 fixture writes run at (lane 3.3b):
/// this miniature world carries no publication state — M3's bit is folded
/// engine-side — so every document is readable to every caller here, and no
/// M8 verdict turns on what a writer could read.
pub static EVERYONE: fn(&World, &Address) -> bool = every_document;

fn every_document(_: &World, _: &Address) -> bool {
    true
}

/// The TOTAL predicate, admitting every home — the reader this suite's M8
/// reads run at, beside [`EVERYONE`] for its writes, so every link a query
/// finds is returned. It belongs to a harness, never a request: a request
/// without a principal reads as the GUEST, which admits published documents
/// alone.
pub fn every_home(_: &Address) -> bool {
    true
}

/// The documents a reader predicate was asked about, in order — the
/// instrument behind the predicate contract the crate header states: asked
/// only of homes, at most once per candidate, and only past a read's other
/// filters.
#[derive(Default)]
pub struct Asked(RefCell<Vec<Address>>);

impl Asked {
    /// A reader that admits every home and records each document it is asked
    /// about.
    pub fn recorder(&self) -> impl Fn(&Address) -> bool + '_ {
        self.recording(|_| true)
    }

    /// A reader that answers as `admit` does and records each document it is
    /// asked about.
    pub fn recording<'a>(&'a self, admit: impl Fn(&Address) -> bool + 'a) -> impl Fn(&Address) -> bool + 'a {
        move |d: &Address| {
            self.0.borrow_mut().push(d.clone());
            admit(d)
        }
    }

    /// What was asked since the last `take`, in order, leaving the record
    /// empty.
    pub fn take(&self) -> Vec<Address> {
        self.0.take()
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

/// Doc2, the account's second document: [`doc`]`(2)`.
pub fn doc2() -> Address {
    doc(2)
}

/// The PUBLISHED document, the account's third: [`doc`]`(3)`. Its readers
/// answer from its trunk head once it has one (head-float, PUB-2.53), and
/// content enters it only as a declared deposit ([`seed_published_content`]).
pub fn pdoc() -> Address {
    doc(3)
}

/// `pdoc`'s first trunk member, `[1,0,1,0,nth_doc(3),1]` — its head, once
/// VERSION mints it.
pub fn phead() -> Address {
    a(&[1, 0, 1, 0, nth_doc(3), 1])
}

/// An UNREGISTERED document address: `[1,0,1,0,69]` (the account chain's
/// frontier is its third document, [`pdoc`], so 69 is beyond it).
pub fn unregistered_doc() -> Address {
    a(&[1, 0, 1, 0, 69])
}

/// doc1 content element `k`: `[1,0,1,0,1,0,1,k]`.
pub fn ca(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 1, ordinal])
}

/// pdoc content element `k`: [`doc_ca`]`(3, k)` — minted under pdoc's own
/// content chain wherever the deposit that minted it was placed.
pub fn pca(ordinal: u32) -> Address {
    doc_ca(3, ordinal)
}

/// doc2 content element `k`: [`doc_ca`]`(2, k)`.
pub fn ca2(ordinal: u32) -> Address {
    doc_ca(2, ordinal)
}

/// doc1 link element `k`: `[1,0,1,0,1,0,2,k]`.
pub fn la(ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, 1, 0, 2, ordinal])
}

/// doc2 link element `k`: [`doc_la`]`(2, k)`.
pub fn la2(ordinal: u32) -> Address {
    doc_la(2, ordinal)
}

/// Reserved type address `k` — ghost tumbler `[1,1,0,1,0,1,0,1,k]`, content
/// element `k` of the ghost home document (M3's `ghost_home_document`).
/// DOMAIN `k = 1..=5`, asserted: those are the compiled format constants
/// (`ReservedAddrs::format`), and the ghost region has exactly those five
/// names (M3's `GHOST_POSITIONS`). An element past it is ordinary mintable
/// content of that document — reserved by nothing and ghost in no sense — so
/// the suite's own relation type, [`rel`], is spelled without this.
pub fn ra(k: u32) -> Address {
    assert!(
        (1..=GHOST_POSITIONS).contains(&k),
        "the ghost region is content elements 1..={GHOST_POSITIONS} of the ghost home document"
    );
    a(&[1, 1, 0, 1, 0, 1, 0, 1, k])
}

/// An ordinal-level depth-2 V-span `[subspace, ordinal] × [0, count]`.
pub fn vspan(subspace: u32, ordinal: u32, count: u32) -> Span {
    Span::new(t(&[subspace, ordinal]), t(&[0, count])).expect("ordinal-level V-span is T12-valid")
}

/// An ordinal-level depth-2 CONTENT V-span whose REACH ORDINAL is past
/// `usize` — a well-formed region span the gate admits, which resolves
/// nothing. [`vspan`] cannot build one: its ordinal is a `u32`.
pub fn vspan_reaching_past_usize(count: u32) -> Span {
    let start = Tumbler::new([n(1), Nat::from(u128::MAX)])
        .expect("a two-component sequence is nonempty");
    Span::new(start, t(&[0, count])).expect("count ≥ 1 at action point 2 ⇒ T12-valid")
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

/// An arrangement ispan (M5's checked constructor).
pub fn ispan(start: &Address, width: u32) -> Ispan {
    Ispan::new(start.clone(), n(width)).expect("element-level start with width ≥ 1 is a valid Ispan")
}

// ──────────────────────── the suite's relation type ─────────────────────────

/// The one relation type the discovery tests deposit under — an ordinary
/// unregistered NUMBER (a type is a number; the class-keyed reads serve it
/// verbatim): content element 10 of the ghost home document, past its five
/// ghost tumblers, so reserved by nothing and ghost in no sense. It is
/// carried into tuples through MAKELINK's open surface, since the managed
/// gate admits only the shipped Unary classes in this format.
pub fn rel() -> Address {
    a(&[1, 1, 0, 1, 0, 1, 0, 1, 10])
}

/// [`rel`] as the TYPE endset a whole tuple carries.
pub fn rel_ty() -> Endset {
    enc(&[rel()])
}

/// A SECOND relation type, as unregistered as [`rel`] and as ordinary: content
/// element 11 of the ghost home document. The cost tests deposit a flood of
/// [`rel`]-typed links beside a few of this type, so a descriptor naming it
/// has a small class to drive from where the flood's slot would walk the
/// whole passage.
pub fn rel2() -> Address {
    a(&[1, 1, 0, 1, 0, 1, 0, 1, 11])
}

/// Deposit one link of the suite's relation type in `home`, FROM naming
/// `from` and TO naming `to`, as the automation caller — the fixture nearly
/// every test here needs — and answer its address.
pub fn link(store: &LinkWriter<'_, World>, home: &Address, from: &[Address], to: &[Address]) -> Address {
    typed_link(store, home, from, to, &rel())
}

/// [`link`] with the type the caller names — the one way a fixture deposits a
/// link outside the suite's relation type, through MAKELINK's open surface,
/// which admits any address as a type.
pub fn typed_link(
    store: &LinkWriter<'_, World>,
    home: &Address,
    from: &[Address],
    to: &[Address],
    ty: &Address,
) -> Address {
    store
        .makelink(
            SYS,
            home,
            SlotArg::Addrs(from.to_vec()),
            SlotArg::Addrs(to.to_vec()),
            SlotArg::Addrs(vec![ty.clone()]),
        )
        .expect("a fixture link is admitted through the open surface")
        .0
}

// ─────────────────────────────── world assembly ─────────────────────────────

/// An M3 slice with a principal-owned account and three registered
/// documents, built by folding exactly the records M3's own `delegate`/
/// `create_new_document` would stage. The first two are PRIVATE drafts — the
/// discovery fixtures edit them in place, which a published document refuses
/// (PUB-2.11); the first as an explicit-`false` mint, the state M3 produces
/// below the daemon's first-mint door. The third, [`pdoc`], is PUBLISHED and
/// memberless: the one document here whose readers can answer from an
/// arrangement other than its own. An account's `Allocate` carries no
/// publication state.
pub fn seeded_m3() -> M3State {
    M3State::genesis()
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 1]), PrincipalId(1)))
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::allocate(doc(2), false))
        .apply_m3(Seq(0), &M3Rec::allocate(doc(3), true))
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

/// The seeded kernel with a second principal seated at a second account,
/// `[1,0,2]`: the forker of a cross-owner `version`, which mints a fresh
/// document there sharing its source's arrangement — the one way a published
/// document comes to hold an arrangement of many ispans as its own.
pub fn kernel_with_a_second_account() -> Kernel<World> {
    let mut world = genesis_world();
    world.m3 = world
        .m3
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 2]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 2]), PrincipalId(2)));
    kernel_over(world)
}

/// An in-memory kernel over `world`.
fn kernel_over(world: World) -> Kernel<World> {
    let cfg = KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    Kernel::open(cfg, world).expect("in-memory open cannot fail")
}

/// The account's `d`-th document, as its counter hands them out: doc1 at
/// `[1,0,1,0,1]`, and the rest from `FIRST_ORDINARY_DOCUMENT` on, past the
/// reserved block of well-known slots — the homes [`kernel_with_documents`]
/// registers. The second and third are the seeded fixture's [`doc2`] and
/// [`pdoc`].
pub fn doc(d: u32) -> Address {
    a(&[1, 0, 1, 0, if d == 1 { 1 } else { FIRST_ORDINARY_DOCUMENT + d - 2 }])
}

/// Content element `ordinal` of [`doc`]`(d)`, as [`ca`] is doc1's: the
/// address a link's end names in a home [`kernel_with_documents`] registers.
pub fn doc_ca(d: u32, ordinal: u32) -> Address {
    element_of(&doc(d), 1, ordinal)
}

/// Link element `ordinal` of [`doc`]`(d)`, as [`la`] is doc1's: the address
/// of the `ordinal`-th link homed in it.
pub fn doc_la(d: u32, ordinal: u32) -> Address {
    element_of(&doc(d), 2, ordinal)
}

/// The number of the account's `d`-th document, [`doc`]`(d)`'s last
/// component: the document place of an address these fixtures spell below
/// one of its documents, as [`phead`] does.
pub fn nth_doc(d: u32) -> u32 {
    let home = doc(d);
    let place = home.tumbler().iter().next_back().expect("a document's address is nonempty");
    u32::try_from(place).expect("a document's number is small")
}

/// Element `ordinal` of `doc`'s `subspace`: the document's components, the
/// separator, the subspace and the ordinal.
fn element_of(doc: &Address, subspace: u32, ordinal: u32) -> Address {
    let comps = doc.tumbler().iter().cloned().chain([0, subspace, ordinal].map(Nat::from));
    validate(Tumbler::new(comps).expect("a document's address is nonempty"))
        .expect("an element of a document is T4-valid")
}

/// An in-memory kernel over a world registering `count` PRIVATE documents
/// under the account, [`doc`]`(1)` through [`doc`]`(count)`, each allocated
/// at its chain's next ordinal as M3's fold requires — the many-homes fixture
/// the cost laws read, where [`seeded_m3`]'s three documents cannot spread
/// links over a thousand homes. Doc1 and doc2 are the first two, so every
/// fixture address of theirs holds; the third is private here where
/// [`pdoc`] is published.
pub fn kernel_with_documents(count: u32) -> Kernel<World> {
    let mut m3 = M3State::genesis()
        .apply_m3(Seq(0), &M3Rec::allocate(a(&[1, 0, 1]), false))
        .apply_m3(Seq(0), &M3Rec::register_principal(a(&[1, 0, 1]), PrincipalId(1)));
    for d in 1..=count {
        m3 = m3.apply_m3(Seq(0), &M3Rec::allocate(doc(d), false));
    }
    kernel_over(World {
        m3,
        content: ContentStore::default(),
        m5: M5State::genesis(),
        links: LinkState::genesis(),
    })
}

/// The write-fixture caller (ownership ruling, 2026-08-16): this crate
/// tests the READ layer — its writes are harness seeding, run on the
/// automation path, so the ω gate (the write stores' own concern) never
/// shapes a discovery verdict.
pub const SYS: skep_arrangement::Caller = skep_arrangement::Caller::System;

/// Seed `count` one-byte content values into `doc`'s content subspace via
/// M5's INSERT composite (so the discovery queries have arranged content).
/// The bytes cycle: M8 reads no content, so what each position HOLDS is never
/// asserted, and cycling is what keeps the helper total at any `count`.
pub fn seed_content(k: &Kernel<World>, doc: &Address, count: u32) {
    let vals: Vec<Val> = (0..count)
        .map(|i| Val::new(vec![b'a' + (i % 26) as u8]))
        .collect();
    skep_arrangement::Vstream::new(k)
        .insert(SYS, doc, vp(1, 1), vals, Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("test content INSERT succeeds");
}

/// Seed `count` one-byte content values into the PUBLISHED `doc`, the one way
/// content enters a published document (PUB-2.11): a DECLARED deposit
/// appended at the fresh end of the arrangement its readers answer from —
/// `doc`'s own while it has no member, its trunk head's once it has one
/// (PUB-2.66). The atoms are minted under `doc`'s own content chain either
/// way; only the placement floats. The declaration names ENROLL's type, the
/// first member of M5's set (PUB-2.11, RES-261): the bytes are prose —
/// PUB-2.60's residue — which the door admits on the type alone. They cycle
/// through `p`..`y`, as [`seed_content`]'s do, so the helper is total at any
/// `count`.
pub fn seed_published_content(k: &Kernel<World>, doc: &Address, count: u32) {
    let fresh = {
        let snap = k.snapshot();
        let w = snap.world();
        w.m5().content_count(&reading_surface(w.m3(), doc)) + n(1)
    };
    let vals: Vec<Val> = (0..count)
        .map(|i| Val::new(vec![b'p' + (i % 10) as u8]))
        .collect();
    skep_arrangement::Vstream::new(k)
        .insert(
            SYS,
            doc,
            VPos {
                subspace: n(1),
                ordinal: fresh,
            },
            vals,
            Deposit::Declared(deposit_class_types()[0].clone()),
            AsOf::Typed(k.current_seq()),
        )
        .expect("a declared deposit at the fresh end is admitted into a published document");
}

/// The published fixture, where head-float decides which positions an answer
/// reads: `pdoc` takes two positions while memberless — they land in its
/// OWN arrangement — then VERSION mints its head member, which shares that
/// arrangement, and two more deposits land in the HEAD alone. So pdoc's own
/// arrangement is frozen at its pre-chain state (`pca(1..=2)`) while every
/// reader of pdoc answers from the head (`pca(1..=4)`).
pub fn published_world() -> Kernel<World> {
    let k = kernel();
    seed_published_content(&k, &pdoc(), 2); // memberless: pdoc's own V 1..2
    let (head, _) = skep_arrangement::Vstream::new(&k)
        .version(PrincipalId(1), &pdoc(), None)
        .expect("the owner versions its published document");
    assert_eq!(head, phead(), "the chain's first member");
    seed_published_content(&k, &pdoc(), 2); // the head's V 3..4, and nowhere else
    k
}

/// The published fixture with its head FRAGMENTED where its own arrangement
/// is not — the one shape where a count taken of the address named and a
/// count taken of its reading surface part. `pdoc` takes two positions while
/// memberless (`pca(1..=2)`, one ispan of its own); the BIRTH shot (PUB-2.33,
/// PUB-2.34) then mints the head from `ispan_count` copies of the first, placed
/// by reference to pdoc's own I-space (PUB-2.40), each a width-1 ispan that
/// abuts nothing. One declared deposit after it lands on the head as an ispan of
/// its own — the atom it mints, `pca(3)`, abuts no `pca(1)` ispan — which is how
/// a test grows the head by exactly one ispan.
pub fn fragmented_head_world(ispan_count: usize) -> Kernel<World> {
    let k = kernel();
    seed_published_content(&k, &pdoc(), 2); // memberless: pdoc's own V 1..2, one ispan
    let birth = Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![
            ShotIspan {
                origin: pdoc(),
                ispan: ispan(&pca(1), 1),
            };
            ispan_count
        ],
        stretches: Vec::new(),
    };
    let (head, _) = skep_arrangement::Vstream::new(&k)
        .publish(SYS, &pdoc(), &birth, &EVERYONE)
        .expect("the birth shot commits");
    assert_eq!(head, phead(), "the chain's first member");
    k
}

/// doc2 fragmented PAST the ispan budget at two ispan counts, pinned as two
/// snapshots of `k`: first `MAX + 1` width-1 ispans, then `2 × MAX`, every ispan a
/// COPY of doc1's position 1, so none abuts the next. A read refused by a
/// budget it asks AHEAD of the work that budget prices refuses both at the
/// same cost — the ispans between the two counts are work it never reaches — and
/// one that asks after the work pays for them. `k` must already arrange doc1's
/// position 1.
pub fn doc2_past_the_ispan_budget_at_two_ispan_counts(
    k: &Kernel<World>,
) -> (Snapshot<World>, Snapshot<World>) {
    let vstream = skep_arrangement::Vstream::new(k);
    let place = |copies: usize| {
        vstream
            .copy(
                SYS,
                &doc2(),
                vp(1, 1),
                &vec![spec(&doc1(), 1, 1, 1); copies],
                AsOf::Typed(k.current_seq()),
            )
            .expect("copy succeeds");
    };
    place(MAX_IMAGE_ISPANS + 1);
    let fewer = k.snapshot();
    place(MAX_IMAGE_ISPANS - 1);
    let more = k.snapshot();
    assert_eq!(
        fewer.world().m5().content_ispans(&doc2()).len(),
        MAX_IMAGE_ISPANS + 1
    );
    assert_eq!(
        more.world().m5().content_ispans(&doc2()).len(),
        2 * MAX_IMAGE_ISPANS
    );
    (fewer, more)
}

/// Stands doc1 at `count` positions of its own, one ispan, and doc2 at the
/// same positions an ispan apiece — the odd ones and then the even, so no
/// ispan continues into the next and no address stands twice. Position `v`
/// of doc2 holds `ca(2v − 1)` through the odd ones and `ca(2(v − o))` after
/// them, `o` their number. One COPY places up to the store's cap of ispans,
/// so a document of any count is a few commits.
pub fn scattered(k: &Kernel<World>, count: u32) {
    seed_content(k, &doc1(), count);
    let order: Vec<u32> = (1..=count).step_by(2).chain((2..=count).step_by(2)).collect();
    let vstream = skep_arrangement::Vstream::new(k);
    let mut at = 1;
    for part in order.chunks(1 << 16) {
        let specs: Vec<_> = part.iter().map(|&p| spec(&doc1(), 1, p, 1)).collect();
        vstream.copy(SYS, &doc2(), vp(1, at), &specs, AsOf::Typed(k.current_seq())).expect("copy succeeds");
        at += part.len() as u32;
    }
    assert_eq!(k.snapshot().world().m5().content_ispan_count(&doc2()), count as usize);
}

/// The address doc2's position `v` holds in a [`scattered`] world of `count`
/// positions.
pub fn scattered_at(count: u32, v: u32) -> Address {
    let odd = count.div_ceil(2);
    if v <= odd {
        ca(2 * v - 1)
    } else {
        ca(2 * (v - odd))
    }
}

// ───────────────────────────── the suite's reads ────────────────────────────

/// The suite's reads of the kernel's CURRENT state under the total
/// predicate: each method takes one fresh snapshot and hands it, with
/// [`every_home`], to the M8 read of the same name, so two calls read two
/// states. A harness's convenience — which is why it lives here and M8
/// publishes none.
#[derive(Clone, Copy)]
pub struct Reads<'k>(pub &'k Kernel<World>);

impl Reads<'_> {
    pub fn image(&self, d: &Address, region: &[Span]) -> Result<Vec<Ispan>, QueryError> {
        image_on(&self.0.snapshot(), d, region)
    }

    pub fn image_page(
        &self,
        d: &Address,
        region: &[Span],
        own: bool,
        cur: Option<&GoOn>,
    ) -> Result<ImagePage, QueryError> {
        image_page_on(&self.0.snapshot(), d, region, own, cur)
    }

    pub fn findlinks_v(&self, d: &Address, region: &[Span]) -> Result<Vec<Address>, QueryError> {
        findlinks_v_on(&self.0.snapshot(), d, region, &every_home)
    }

    pub fn count_v(&self, d: &Address, region: &[Span]) -> Result<usize, QueryError> {
        count_v_on(&self.0.snapshot(), d, region, &every_home)
    }

    pub fn window_v(
        &self,
        d: &Address,
        region: &[Span],
        cur: Cursor,
        n: usize,
    ) -> Result<Window, QueryError> {
        window_v_on(&self.0.snapshot(), d, region, cur, n, &every_home)
    }

    pub fn count_v_by_home(
        &self,
        d: &Address,
        region: &[Span],
        n: usize,
        except: &[Address],
    ) -> Result<HomeCounts, QueryError> {
        count_v_by_home_on(&self.0.snapshot(), d, region, n, except, &every_home)
    }

    pub fn find_links_v_history(
        &self,
        d: &Address,
        region: &[Span],
        cur: Cursor,
        n: usize,
    ) -> Result<LinkRows, QueryError> {
        find_links_v_history_on(&self.0.snapshot(), d, region, cur, n, &every_home)
    }

    pub fn retrieve_endsets(
        &self,
        d: &Address,
        region: &[Span],
    ) -> Result<Vec<(usize, Endset)>, QueryError> {
        retrieve_endsets_on(&self.0.snapshot(), d, region, &every_home)
    }

    pub fn findlinks_ftt(&self, q: &FourSet) -> Vec<Address> {
        findlinks_ftt_on(&self.0.snapshot(), q, &every_home).expect("a find within its bound")
    }

    pub fn count_ftt(&self, q: &FourSet) -> usize {
        count_ftt_on(&self.0.snapshot(), q, &every_home)
    }

    pub fn window_ftt(&self, q: &FourSet, cur: Cursor, n: usize) -> Window {
        window_ftt_on(&self.0.snapshot(), q, cur, n, &every_home)
    }

    /// The whole projection into `d`, read in pages ([`project_all_on`]).
    pub fn project(&self, a: &Address, slot: usize, d: &Address) -> Result<SpanSet, QueryError> {
        project_all_on(&self.0.snapshot(), a, slot, d, &every_home)
    }

    /// The whole discoverability read from `d`, read in pages
    /// ([`discoverable_all_on`]).
    pub fn addressably_discoverable_from(
        &self,
        a: &Address,
        d: &Address,
    ) -> Result<bool, QueryError> {
        discoverable_all_on(&self.0.snapshot(), a, d, &every_home)
    }

    pub fn delete_orphans(
        &self,
        d: &Address,
        p: &VPos,
        width: &Nat,
    ) -> Result<OrphanReport, OrphanError> {
        delete_orphans_on(&self.0.snapshot(), d, p, width, &every_home)
    }

    pub fn in_claims(&self, y: &Address, view: View) -> Vec<SupClaim> {
        in_claims_on(&self.0.snapshot(), y, view, &every_home)
    }

    pub fn out_claims(&self, x: &Address, view: View) -> Vec<SupClaim> {
        out_claims_on(&self.0.snapshot(), x, view, &every_home)
    }
}

// ───────────────────────── the paged pointwise reads ────────────────────────

/// The whole of `d`'s reading surface as a projection's region: one span
/// over its content positions, none where it arranges no content.
pub fn content_of(snap: &Snapshot<World>, d: &Address) -> Vec<Span> {
    let w = snap.world();
    let count = w.m5().content_count(&reading_surface(w.m3(), d));
    u32::try_from(&count).ok().filter(|count| *count > 0).map(|count| vspan(1, 1, count)).into_iter().collect()
}

/// The whole of `d`'s reading surface as the discoverability read's region:
/// its content positions and then its link positions, a span for each
/// subspace that arranges any.
pub fn surface_of(snap: &Snapshot<World>, d: &Address) -> Vec<Span> {
    let w = snap.world();
    let links = w.m5().link_count(&reading_surface(w.m3(), d));
    let links = u32::try_from(&links).ok().filter(|count| *count > 0).map(|count| vspan(2, 1, count));
    content_of(snap, d).into_iter().chain(links).collect()
}

/// The rest of `region` the go-on `next` names: the rest of the span the
/// page stopped in from `next.at`, and the spans after it — the span whose
/// positions hold `next.at` past its start, or, where the page ended with
/// the span before it, the first later span opening there.
///
/// # Panics
///
/// Where no span of `region` holds the ordinal: no continuation of it
/// begins there.
pub fn rest_of_region(region: &[Span], next: &GoOn) -> Vec<Span> {
    let parts = |span: &Span| {
        let v = as_ordinal_vspan(span).expect("an ordinal span");
        (v.subspace.clone(), v.ordinal.clone(), v.ordinal + v.count)
    };
    let inside = region.iter().position(|span| {
        let (_, start, reach) = parts(span);
        start < next.at && next.at < reach
    });
    let opening = region.iter().skip(1).position(|span| parts(span).1 == next.at).map(|at| at + 1);
    let index = inside.or(opening).unwrap_or_else(|| panic!("no span of {region:?} holds {:?}", next.at));
    let (subspace, _, reach) = parts(&region[index]);
    let start = Tumbler::new([subspace, next.at.clone()]).expect("two components");
    let width = Tumbler::new([n(0), reach - &next.at]).expect("two components");
    let rest = Span::new(start, width).expect("the rest of a span is T12-valid");
    std::iter::once(rest).chain(region[index + 1..].iter().cloned()).collect()
}

/// One projection of `a`'s `slot` over `region` of `d`, read to its last
/// page off `snap`: the pages' sets joined and normalized, and the pages.
///
/// # Panics
///
/// Where a go-on names no ordinal past the one its page began at: a read
/// that follows it would never end.
pub fn project_pages_on(
    snap: &Snapshot<World>,
    a: &Address,
    slot: usize,
    d: &Address,
    region: &[Span],
    readable: &dyn Fn(&Address) -> bool,
) -> Result<(SpanSet, Vec<ProjectPage>), QueryError> {
    let mut region = region.to_vec();
    let mut page = project_on(snap, a, slot, d, &region, None, readable)?;
    let (mut joined, mut pages) = (SpanSet::empty(), Vec::new());
    loop {
        joined = skep_address::union(&joined, &page.set);
        let next = page.next.clone();
        pages.push(page);
        let Some(next) = next else {
            let set = joined.normalize().expect("depth-2 V-spans share one level class");
            return Ok((set, pages));
        };
        assert!(pages.len() <= 1 << 16, "a go-on advances: {next:?}");
        region = rest_of_region(&region, &next);
        page = project_on(snap, a, slot, d, &region, Some(&next), readable)?;
    }
}

/// The whole projection of `a`'s `slot` into `d`'s reading surface, read in
/// pages under `readable`: what a caller asking the whole surface is
/// answered.
pub fn project_all_on(
    snap: &Snapshot<World>,
    a: &Address,
    slot: usize,
    d: &Address,
    readable: &dyn Fn(&Address) -> bool,
) -> Result<SpanSet, QueryError> {
    project_pages_on(snap, a, slot, d, &content_of(snap, d), readable).map(|(set, _)| set)
}

/// One discoverability read of `a` over `region` of `d`, read to the page
/// that answers it off `snap`: the answer, and the pages.
pub fn discoverable_pages_on(
    snap: &Snapshot<World>,
    a: &Address,
    d: &Address,
    region: &[Span],
    readable: &dyn Fn(&Address) -> bool,
) -> Result<(bool, Vec<DiscoverablePage>), QueryError> {
    let mut region = region.to_vec();
    let mut page = addressably_discoverable_from_on(snap, a, d, &region, None, readable)?;
    let mut pages = Vec::new();
    loop {
        let (val, next) = (page.val, page.next.clone());
        pages.push(page);
        let Some(next) = next else { return Ok((val, pages)) };
        assert!(!val, "a page that finds a touch names no rest");
        assert!(pages.len() <= 1 << 16, "a go-on advances: {next:?}");
        region = rest_of_region(&region, &next);
        page = addressably_discoverable_from_on(snap, a, d, &region, Some(&next), readable)?;
    }
}

/// The whole discoverability read of `a` from `d`'s reading surface, both
/// subspaces, read in pages under `readable`.
pub fn discoverable_all_on(
    snap: &Snapshot<World>,
    a: &Address,
    d: &Address,
    readable: &dyn Fn(&Address) -> bool,
) -> Result<bool, QueryError> {
    discoverable_pages_on(snap, a, d, &surface_of(snap, d), readable).map(|(val, _)| val)
}

/// The claim addresses of a lineage answer, in the order the read returned
/// them — what a lineage assertion compares when the claims' endpoints are
/// not its subject. It consumes the answer, so each address moves out rather
/// than being cloned.
pub fn claims_of(found: Vec<SupClaim>) -> Vec<Address> {
    found.into_iter().map(|c| c.claim).collect()
}

/// The count by home a reader's enumeration implies: `links` grouped by home
/// in the order they come, each home once with its links' number — what a
/// `count_v_by_home` with no budget and nothing excepted must answer off the
/// same selection, since an enumeration is in home order and a home's links
/// are adjacent in it.
pub fn by_home(links: &[Address]) -> Vec<(Address, usize)> {
    let mut rows: Vec<(Address, usize)> = Vec::new();
    for a in links {
        let home = skep_address::document_of(a).expect("a link has a home");
        match rows.last_mut() {
            Some((at, count)) if *at == home => *count += 1,
            _ => rows.push((home, 1)),
        }
    }
    rows
}

/// The rows' sum: the number a corner draws off a count by home.
pub fn counted(counts: &HomeCounts) -> usize {
    counts.homes.iter().map(|(_, n)| n).sum()
}

/// A retracted-links window as a [`Window`] over its rows' addresses — what
/// [`drain_window`] holds a page to, the rows' positions being the row law's
/// and not the window's.
pub fn rows_window(rows: &LinkRows) -> Window {
    Window {
        batch: rows.links.iter().map(|row| row.a.clone()).collect(),
        next: rows.next.clone(),
        exhausted: rows.exhausted,
    }
}

/// The addresses of a retracted-links answer's ACTIVE rows — those carrying
/// no retraction position — in the order they came: what `findlinks_v` must
/// answer off the same selection under the same reader.
pub fn active_rows(rows: &LinkRows) -> Vec<Address> {
    rows.links
        .iter()
        .filter(|row| row.retracted_at.is_none())
        .map(|row| row.a.clone())
        .collect()
}

// ───────────────────── the window law and a wide endset ─────────────────────

/// Drain one window read to exhaustion at batch size `n`, holding EVERY page
/// to what a returned `Window` promises — `batch` strictly ascending and no
/// longer than the clamped `n`, `next` its ≺-max or else the cursor
/// unchanged, `exhausted` iff the batch is short — and answer the
/// concatenation. A post-filter moved after the slice keeps the concatenation
/// and breaks a page, so the pages are where it shows. Bounded by `limit`
/// pages, so a window that never reports exhaustion fails rather than hangs.
pub fn drain_window(n: usize, limit: usize, page: impl Fn(Cursor) -> Window) -> Vec<Address> {
    let clamped = n.max(1);
    let mut drained = Vec::new();
    let mut cur: Cursor = None;
    for _ in 0..limit {
        let w = page(cur.clone());
        assert!(
            w.batch.windows(2).all(|p| p[0] < p[1]),
            "batch strictly ascending: {w:?}"
        );
        assert!(w.batch.len() <= clamped, "at most n = {n} links: {w:?}");
        assert_eq!(
            w.exhausted,
            w.batch.len() < clamped,
            "exhausted iff short, n = {n}: {w:?}"
        );
        assert_eq!(
            w.next,
            w.batch.last().cloned().or(cur),
            "next is the batch's max, else the cursor: {w:?}"
        );
        drained.extend(w.batch);
        if w.exhausted {
            return drained;
        }
        cur = w.next;
    }
    panic!("the window never reported exhaustion within {limit} pages at n = {n}");
}

/// A FROM endset of `spans` addresses touching doc1's position 1: `ca(1)` is
/// the span a region naming that position touches, and the rest name
/// unarranged positions of doc1. Endsets collapse by VALUE, so the filler is
/// keyed: the same `key` gives the same endset, distinct keys give distinct
/// ones.
pub fn wide_from(key: u32, spans: u32) -> Vec<Address> {
    let mut addrs = vec![ca(1)];
    addrs.extend((1..spans).map(|j| ca(1000 + key * spans + j)));
    addrs
}
