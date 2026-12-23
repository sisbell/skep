//! Shared fixtures for the engine's integration tests: address/span
//! constructors, kernel configurations, the bootstrap→delegate→create
//! prologue every cross-store scenario starts from, and the dump's text for
//! an address and an address sequence, which the suites that read a dump
//! build their expectations from. Beside them: one mint, one insert and one
//! link through the real drivers, a board closed and opened again over its
//! checkpoint, and a checkpoint's file with M2's header over it.

use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use skep_address::{validate, Address, Nat, Span, Tumbler};
use skep_arrangement::{AsOf, Caller, Deposit, InsertError, VPos, VSpec};
use skep_content::Val;
// The kernel configuration types come through the engine's own re-exports,
// which is what holds that set to covering `Engine::open`: a narrowed set
// fails to build here.
use skep_engine::{
    BurnedSeqPolicy, CheckpointPolicy, Draft, Durability, Engine, KernelConfig, SaltSource, Seq,
    World,
};
use skep_febe::OperationSurface;
use skep_kernel::TxnError;
use skep_links::{MakeLinkError, SlotArg};
use skep_namespace::{HasM3, PrincipalId, BOOTSTRAP_PRINCIPAL};
use skep_retrieval::{Delivery, DeliveryItem};
use tempfile::{tempdir, TempDir};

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

/// The address `tail` beneath `prefix`, which no mint need have produced; one
/// that is not T4-valid panics with `words`.
#[track_caller]
pub fn beneath(prefix: &Address, tail: impl IntoIterator<Item = Nat>, words: &str) -> Address {
    let comps = prefix.tumbler().iter().cloned().chain(tail);
    validate(Tumbler::new(comps).expect("nonempty")).expect(words)
}

/// A link slot naming `addr` alone.
pub fn slot(addr: &Address) -> SlotArg {
    SlotArg::Addrs(vec![addr.clone()])
}

/// One single-byte value for each of `bytes`, in order.
pub fn vals(bytes: &[u8]) -> Vec<Val> {
    bytes.iter().map(|&b| Val::new(vec![b])).collect()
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

/// The exception set as `(draft, owner account)` pairs in address order — the
/// hash-keyed map has no order of its own, and its rows sort by document.
pub fn drafts_of(world: &World) -> Vec<(Address, Address)> {
    let mut rows: Vec<Draft<'_>> = world.drafts().collect();
    rows.sort();
    rows.into_iter().map(|d| (d.document.clone(), d.owner_account.clone())).collect()
}

/// The operation surface over `engine`'s own stores.
pub fn surface_of(engine: &Engine) -> OperationSurface<World> {
    OperationSurface::new(Box::new(engine.stores()), NonZeroUsize::MIN)
}

/// Mints one document in `account` for `owner`, the principal seated there; a
/// refusal panics with `words`.
#[track_caller]
pub fn mint(
    engine: &Engine,
    owner: PrincipalId,
    account: &Address,
    published: Option<bool>,
    words: &str,
) -> Address {
    engine.namespace().create_new_document(owner, account, published).expect(words).0
}

/// Inserts `values` into `doc`'s content at `ordinal`, as `caller` and as of
/// the head. The answer is the driver's own, so a test says at its own line
/// what a refusal would mean.
pub fn insert(
    engine: &Engine,
    caller: Caller,
    doc: &Address,
    ordinal: u32,
    values: Vec<Val>,
    deposit: Deposit,
) -> Result<(Address, Seq), TxnError<InsertError>> {
    let as_of = AsOf::Typed(engine.kernel().current_seq());
    engine.vstream().insert(caller, doc, vp(1, ordinal), values, deposit, as_of)
}

/// Deposits a link in `home`, as `caller` and at the caller's own visibility
/// class. The answer is the driver's own, as [`insert`]'s is.
pub fn make_link(
    engine: &Engine,
    caller: Caller,
    home: &Address,
    from: SlotArg,
    to: SlotArg,
    ty: SlotArg,
) -> Result<(Address, Seq), TxnError<MakeLinkError>> {
    engine.linkstore(&World::visible_to(caller)).makelink(caller, home, from, to, ty)
}

/// A board `fill` writes on a fresh journal, checkpointed at its head, closed
/// and opened again. The checkpoint sits at the head, so the base the second
/// engine stands on IS the checkpoint and nothing replays onto it. Returns the
/// journal's directory, which must outlive the engine, the engine opened
/// again, and what `fill` returned.
#[track_caller]
pub fn reopened_over_its_checkpoint<T>(fill: impl FnOnce(&Engine) -> T) -> (TempDir, Engine, T) {
    let dir = tempdir().expect("tempdir");
    let filled = {
        let engine = Engine::open(fsync_cfg(dir.path())).expect("fsync open");
        let filled = fill(&engine);
        engine.kernel().checkpoint().expect("checkpoint at head");
        filled
    };
    let engine = Engine::open(fsync_cfg(dir.path())).expect("reopen over the checkpoint");
    (dir, engine, filled)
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
    let doc = mint(engine, USER, &acct, published, "the delegated owner may create a document");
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
            DeliveryItem::LongValue { .. } => panic!("expected a value whole, got its length"),
        })
        .collect()
}

/// The files in `dir` whose names begin with `prefix`.
pub fn files_named(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .expect("the board's directory lists")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.file_name().is_some_and(|name| name.to_string_lossy().starts_with(prefix))
        })
        .collect()
}

/// The one checkpoint file in `dir`.
#[track_caller]
pub fn checkpoint_file(dir: &Path) -> PathBuf {
    let mut found = files_named(dir, "checkpoint.");
    assert_eq!(found.len(), 1, "exactly one checkpoint expected: {found:?}");
    found.pop().expect("one checkpoint")
}

/// The one checkpoint file in `dir`, read whole.
#[track_caller]
pub fn checkpoint_bytes(dir: &Path) -> Vec<u8> {
    fs::read(checkpoint_file(dir)).expect("the checkpoint reads")
}

/// M2's checkpoint layout (`SKC4`), at the offsets [`checkpoint_holding`] and
/// a suite's read of a body take it at: `[magic 4][seq u64 LE][crc32c(body)
/// u32 LE][body_len u64 LE][chain_head 32][body_hash 32][body]`. Three fields
/// are carried across a rewrite unchanged — the magic and the seq, and the
/// chain head, which is the commit chain's value at the checkpoint's
/// coordinate and no function of the body — and three are recomputed for the
/// body written: the crc, the length, and the SHA-256 body hash the header
/// commits to the body by. So [`CKPT_KEPT_PREFIX`] ends where the crc begins,
/// the chain head is the second carried span at
/// [`CKPT_CHAIN_HEAD_AT`]..[`CKPT_BODY_HASH_AT`], and [`CKPT_HEADER_LEN`] is
/// where the body starts. All four are here rather than at their uses, so the
/// read and the write cannot drift apart.
const CKPT_KEPT_PREFIX: usize = 12;
const CKPT_CHAIN_HEAD_AT: usize = 24;
const CKPT_BODY_HASH_AT: usize = 56;
pub const CKPT_HEADER_LEN: usize = 88;

/// The bytes of the checkpoint `data` with `body` in its body's place, under
/// a header M2 still reads: the magic, the seq and the chain head carried
/// over, the checksum, the length and the body hash made for the body
/// written.
#[track_caller]
pub fn checkpoint_holding(data: &[u8], body: &[u8]) -> Vec<u8> {
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    let mut out = data[..CKPT_KEPT_PREFIX].to_vec();
    out.extend_from_slice(&crc32c::crc32c(body).to_le_bytes());
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&data[CKPT_CHAIN_HEAD_AT..CKPT_BODY_HASH_AT]);
    out.extend_from_slice(&body_hash);
    assert_eq!(out.len(), CKPT_HEADER_LEN, "the header rebuilt is the one the body starts after");
    out.extend_from_slice(body);
    out
}
