//! Shared fixtures for the engine's integration tests: address/span
//! constructors, kernel configurations, the bootstrap→delegate→create
//! prologue every cross-store scenario starts from, and the dump's text for
//! an address and an address sequence, which the suites that read a dump
//! build their expectations from.

use std::path::Path;

use skep_address::{validate, Address, Nat, Span, Tumbler};
use skep_arrangement::{Caller, VPos, VSpec};
// The kernel configuration types come through the engine's own re-exports,
// which is what holds that set to covering `Engine::open`: a narrowed set
// fails to build here.
use skep_engine::{
    BurnedSeqPolicy, CheckpointPolicy, Durability, Engine, KernelConfig, SaltSource, World,
};
use skep_namespace::{HasM3, PrincipalId, BOOTSTRAP_PRINCIPAL};
use skep_retrieval::{Delivery, DeliveryItem};

pub const USER: PrincipalId = PrincipalId(7);

/// [`USER`] as the stores' ω-gated caller (the ownership ruling,
/// 2026-08-16) — the owner of everything `setup_draft` and `setup_home` create.
pub const OWNER: Caller = Caller::Principal(USER);

#[track_caller]
pub fn tum(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("test tumblers are nonempty")
}

#[track_caller]
pub fn addr(comps: &[u32]) -> Address {
    validate(tum(comps)).expect("test addresses are T4-valid")
}

pub fn nat(x: u32) -> Nat {
    Nat::from(x)
}

/// The genesis bootstrap node `[1]`.
pub fn node1() -> Address {
    addr(&[1])
}

pub fn vp(subspace: u32, ordinal: u32) -> VPos {
    VPos { subspace: nat(subspace), ordinal: nat(ordinal) }
}

/// An ordinal-level depth-2 V-span `[subspace, ordinal] w [0, width]`.
#[track_caller]
pub fn vspan(subspace: u32, ordinal: u32, width: u32) -> Span {
    Span::new(tum(&[subspace, ordinal]), tum(&[0, width])).expect("well-formed test span")
}

/// A content V-spec over `doc`'s content subspace.
#[track_caller]
pub fn vspec(doc: &Address, ordinal: u32, width: u32) -> VSpec {
    VSpec { source: doc.clone(), span: vspan(1, ordinal, width) }
}

/// An element of `doc`'s subspace `s` at ordinal `n` — NEVER MINTED, which
/// neither a link slot nor an `emit` member requires. Subspace 1 is a
/// document's content space, so an element there is a position a read can
/// name; subspace 3 is a space nothing ever mints into, so a type slot filled
/// from it lands in a coverage class of its own.
#[track_caller]
pub fn element(doc: &Address, s: u32, n: u32) -> Address {
    let comps = doc.tumbler().iter().cloned().chain([nat(0), nat(s), nat(n)]);
    validate(Tumbler::new(comps).expect("test element tumblers are nonempty"))
        .expect("an element of a document is T4-valid")
}

/// The seeded salt source every fixture here writes under: deterministic,
/// so a journaled fixture's bytes are the same on every run.
const TEST_SEED: u64 = 0xE7;

pub fn mem_cfg() -> KernelConfig {
    KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(TEST_SEED),
    }
}

pub fn fsync_cfg(path: &Path) -> KernelConfig {
    fsync_cfg_retaining(path, 1)
}

/// Returns [`fsync_cfg`] keeping `retain` checkpoints.
///
/// For a fixture that reads a base below the newest from disk: a reopen
/// holds its start base alone.
pub fn fsync_cfg_retaining(path: &Path, retain: usize) -> KernelConfig {
    KernelConfig {
        durability: Durability::Fsync {
            journal_path: path.to_path_buf(),
            retain_checkpoints: retain,
            reclaim: skep_kernel::Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(TEST_SEED),
    }
}

pub fn mem_engine() -> Engine {
    Engine::open(mem_cfg()).expect("in-memory open cannot fail")
}

/// The engine's committed world, owned: one snapshot's, cloned out of it.
pub fn world(engine: &Engine) -> World {
    engine.kernel().snapshot().world().clone()
}

/// A fresh ACCOUNT under `parent`, delegated by `delegator` to `principal` at
/// the prefix M3 names next: peeked off one snapshot and claimed by the next
/// commit, which nothing else in a single-threaded test can take first. The
/// integration suite's twin of the unit `testkit`'s `delegated_account`,
/// general in its parent and its delegator.
#[track_caller]
pub fn delegated_account(
    engine: &Engine,
    parent: &Address,
    delegator: PrincipalId,
    principal: PrincipalId,
) -> Address {
    let prefix = engine
        .kernel()
        .snapshot()
        .world()
        .m3()
        .next_account_prefix(parent)
        .expect("the parent has a delegable next-form prefix");
    engine
        .namespace()
        .delegate(delegator, prefix.tumbler().clone(), principal)
        .expect("delegation of the peeked prefix succeeds")
        .0
}

/// Bootstrap prologue, all through the real drivers: peek the next delegable
/// prefix under the genesis node, delegate it to [`USER`], create one
/// document in the new account — a DRAFT, its commit making the account's
/// mailbox beside it, a second draft holding nothing (M3's mailbox rule).
/// Returns `(account, draft)`.
///
/// The draft is an explicit `false` on the account's FIRST mint: flagless,
/// that mint would be the account's born-published home (PUB-8.21), and a
/// published document takes no in-place edit (PUB-2.11) — so the scenarios
/// that write, delete and re-arrange content work here. The explicit-`false`
/// first mint is refused at the daemon's door alone (PUB-8.20); the engine
/// mints it, which is the state this prologue wants. [`setup_home`] is the
/// published twin.
pub fn setup_draft(engine: &Engine) -> (Address, Address) {
    setup_with(engine, Some(false))
}

/// [`setup_draft`]'s published twin: the same prologue, minting the account's
/// HOME — its flagless first document, born published (PUB-8.21, PUB-1.17),
/// the account's private mailbox beside it. Returns `(account, home)`. Content enters it by declared deposits alone
/// (PUB-2.59), and it is the one owned source `version` admits (PUB-2.9).
pub fn setup_home(engine: &Engine) -> (Address, Address) {
    setup_with(engine, None)
}

fn setup_with(engine: &Engine, published: Option<bool>) -> (Address, Address) {
    let acct = delegated_account(engine, &node1(), BOOTSTRAP_PRINCIPAL, USER);
    let (doc, _) = engine
        .namespace()
        .create_new_document(USER, &acct, published)
        .expect("the delegated owner may create a document");
    (acct, doc)
}

/// One address as the world dump renders it: dotted decimal, quoted.
pub fn quoted(addr: &Address) -> String {
    format!("{:?}", addr.to_string())
}

/// An address sequence as the world dump renders one — the hints' ordered
/// sets and the publication section alike: in ADDRESS order, each address
/// [`quoted`]. Sorting the rendered strings instead gives TEXT order, which
/// agrees with this only while every ordinal has the same digit count.
pub fn seq_of(addrs: &[&Address]) -> String {
    let mut sorted = addrs.to_vec();
    sorted.sort();
    let rendered: Vec<String> = sorted.iter().map(|a| quoted(a)).collect();
    format!("[{}]", rendered.join(", "))
}

/// The delivered content bytes, in delivery order — one entry per ITEM, a
/// byte-run item (a run of single-byte positions, read out of one stored
/// stretch) as its whole run; panics on a `Ref` item.
pub fn delivered_bytes(d: &Delivery) -> Vec<Vec<u8>> {
    d.0.iter()
        .map(|item| match item {
            DeliveryItem::Content(v) => v.as_bytes().to_vec(),
            DeliveryItem::Bytes(run) => run.to_vec(),
            DeliveryItem::Ref(_) => panic!("expected a content item, got a link reference"),
            DeliveryItem::Withheld { .. } => panic!("expected a content item, got a withheld ispan"),
        })
        .collect()
}
