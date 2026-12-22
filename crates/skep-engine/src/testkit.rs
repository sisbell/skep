//! The unit tests' shared fixtures, compiled for the crate's own tests alone.
//!
//! They are the in-memory engine every in-crate suite but the canon's and the
//! types' stands up, the delegated account most of them start from, the
//! address constructors they spell addresses with, and the published home
//! beside a private draft that three of them deposit across. Beside them: an
//! account with its first document, and one mint, one insert and one link
//! through the real drivers.
//!
//! `tests/it/common` is this module's twin for the integration suite, and the
//! two cannot share: an integration test is a separate crate, which reaches
//! nothing compiled under `#[cfg(test)]` here, and a unit test cannot reach a
//! file under `tests/`. So each owns its own copy of one small prologue.
//!
//! What a fixture mints stays that fixture's own where its flags are what its
//! tests are about. The draft doc 1, and the published home beside a later
//! draft, are here because three suites mint exactly each, and each would
//! otherwise assert it afresh.

use skep_address::{validate, Address, Nat, Tumbler};
use skep_arrangement::{AsOf, Base, Deposit, InsertError, Shot, ShotIspan, VPos};
use skep_content::Val;
use skep_kernel::{CheckpointPolicy, Durability, KernelConfig, SaltSource, Seq, TxnError};
use skep_links::{Caller, MakeLinkError, SlotArg};
use skep_namespace::{HasM3, PrincipalId, BOOTSTRAP_PRINCIPAL};

use crate::{Engine, World};

/// The principal the fixtures delegate to and write as.
pub(crate) const USER: PrincipalId = PrincipalId(7);

/// [`USER`] as the stores' caller, the owner of what the fixtures mint.
pub(crate) const OWNER: Caller = Caller::Principal(USER);

/// Returns an engine over an in-memory kernel, with no journal.
///
/// [`crate::World::genesis`] is installed as the root exactly as built. The
/// salt source is the seeded one every fixture uses — consulted by nothing
/// here, since an in-memory kernel frames no marker to salt.
///
/// # Panics
///
/// Panics where the in-memory open refuses, which it cannot.
pub(crate) fn mem_engine() -> Engine {
    let cfg = KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    Engine::open(cfg).expect("in-memory open cannot fail")
}

/// Returns the T4-valid address with the components `comps`.
///
/// # Panics
///
/// Panics where `comps` is empty or not T4-valid.
#[track_caller]
pub(crate) fn addr(comps: &[u32]) -> Address {
    let t = Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("test tumblers are nonempty");
    validate(t).expect("test addresses are T4-valid")
}

/// Returns an element of `doc`'s subspace `s` at ordinal `n`, never minted.
///
/// Neither a link slot nor an `emit` member requires it minted. Subspace 1 is
/// a document's content space, so an element there is a position a
/// projection can name; subspace 3 is a space nothing ever mints into, so a
/// type slot filled from it lands in a coverage class of its own.
///
/// # Panics
///
/// Panics where `s` or `n` is zero, or where `doc` is an element, since the
/// address is then not T4-valid.
#[track_caller]
pub(crate) fn element(doc: &Address, s: u32, n: u32) -> Address {
    beneath(doc, &[0, s, n], "an element of a document is T4-valid")
}

/// Returns the address `tail` beneath `prefix`, which no mint need have made.
///
/// # Panics
///
/// Panics with `words` where the address is not T4-valid.
#[track_caller]
pub(crate) fn beneath(prefix: &Address, tail: &[u32], words: &str) -> Address {
    let comps = prefix.tumbler().iter().cloned().chain(tail.iter().map(|&c| Nat::from(c)));
    validate(Tumbler::new(comps).expect("nonempty")).expect(words)
}

/// Returns a link slot naming `addr` alone.
pub(crate) fn slot(addr: &Address) -> SlotArg {
    SlotArg::Addrs(vec![addr.clone()])
}

/// Returns a fresh account under the genesis node `[1]`, delegated from π₀.
///
/// It is delegated to `principal` at the prefix M3 names next: peeked off one
/// snapshot and claimed by the next commit, which nothing else in a
/// single-threaded test can take first.
///
/// # Panics
///
/// Panics where the genesis node has no delegable next prefix, or where the
/// delegation is refused.
#[track_caller]
pub(crate) fn delegated_account(engine: &Engine, principal: PrincipalId) -> Address {
    let prefix = engine
        .kernel()
        .snapshot()
        .world()
        .m3()
        .next_account_prefix(&addr(&[1]))
        .expect("the genesis node has a delegable next-form prefix");
    let (account, _) = engine
        .namespace()
        .delegate(BOOTSTRAP_PRINCIPAL, prefix.tumbler().clone(), principal)
        .expect("delegation of the peeked prefix succeeds");
    account
}

/// Returns a document minted in `account` for `owner`, the principal it seats.
///
/// # Panics
///
/// Panics with `words` where the mint is refused.
#[track_caller]
pub(crate) fn mint(
    engine: &Engine,
    owner: PrincipalId,
    account: &Address,
    published: Option<bool>,
    words: &str,
) -> Address {
    engine.namespace().create_new_document(owner, account, published).expect(words).0
}

/// Returns a fresh account of [`USER`]'s and its first document.
///
/// The flag decides what that document is: none, the account's published
/// home (PUB-8.21); `false`, a private doc 1; `true`, a published edition.
///
/// # Panics
///
/// Panics with `words` where the mint is refused.
#[track_caller]
pub(crate) fn an_account_with_a_document(
    engine: &Engine,
    published: Option<bool>,
    words: &str,
) -> (Address, Address) {
    let acct = delegated_account(engine, USER);
    let doc = mint(engine, USER, &acct, published, words);
    (acct, doc)
}

/// Returns an engine, [`USER`]'s account in it, and its one draft.
///
/// The draft is the account's first mint, by an explicit `false`: a private
/// doc 1, with no published home beside it.
///
/// # Panics
///
/// Panics with `words` where the mint is refused.
#[track_caller]
pub(crate) fn a_draft_doc_1(words: &str) -> (Engine, Address, Address) {
    let engine = mem_engine();
    let (acct, draft) = an_account_with_a_document(&engine, Some(false), words);
    (engine, acct, draft)
}

/// Inserts `values` into `doc`'s content at `ordinal`, as of the head.
///
/// The answer is the driver's own, so a test says at its own line what a
/// refusal would mean.
pub(crate) fn insert(
    engine: &Engine,
    caller: Caller,
    doc: &Address,
    ordinal: u32,
    values: Vec<Val>,
    deposit: Deposit,
) -> Result<(Address, Seq), TxnError<InsertError>> {
    let as_of = AsOf::Typed(engine.kernel().current_seq());
    let at = VPos::content(Nat::from(ordinal));
    engine.vstream().insert(caller, doc, at, values, deposit, as_of)
}

/// Deposits a link in `home` at `caller`'s own visibility class.
///
/// The answer is the driver's own, as [`insert`]'s is.
pub(crate) fn make_link(
    engine: &Engine,
    caller: Caller,
    home: &Address,
    from: SlotArg,
    to: SlotArg,
    ty: SlotArg,
) -> Result<(Address, Seq), TxnError<MakeLinkError>> {
    engine.linkstore(&World::visible_to(caller)).makelink(caller, home, from, to, ty)
}

/// Returns a link of [`OWNER`]'s in `home`, both its ends empty.
///
/// Its type is `home`'s never-minted [`element`] of subspace 3 at ordinal
/// `n`, so it stands in a coverage class of its own.
///
/// # Panics
///
/// Panics with `words` where the link is refused.
#[track_caller]
pub(crate) fn bare_link(engine: &Engine, home: &Address, n: u32, words: &str) -> Address {
    let (from, to) = (SlotArg::Addrs(Vec::new()), SlotArg::Addrs(Vec::new()));
    make_link(engine, OWNER, home, from, to, slot(&element(home, 3, n))).expect(words).0
}

/// Returns a shot of `ispans` against `base`, publishing `draft`.
///
/// It names no other draft, keeps no base and lists no stretch.
pub(crate) fn shot_of(
    base: Option<Base>,
    draft: Option<&Address>,
    ispans: Vec<ShotIspan>,
) -> Shot {
    let draft = draft.cloned();
    Shot { base, draft, also: vec![], keep_base: false, ispans, stretches: Vec::new() }
}

/// Returns an account's published home and private draft, with their engine.
///
/// The account is [`USER`]'s, and the engine is the in-memory one that
/// minted both: `(engine, home, draft)`. The account's first flagless mint is
/// its home (PUB-8.21), its commit making the account's mailbox beside it, a
/// private document holding nothing (M3's mailbox rule), and a later one is
/// a draft; the home's and the draft's states are asserted here, so a suite
/// that deposits across that boundary — the dump filter's, the grant
/// fold's, the hint check's — states only what it deposits.
///
/// # Panics
///
/// Panics where a mint is refused, or where the home does not read published
/// or the draft does not read private.
#[track_caller]
pub(crate) fn a_published_home_and_a_private_draft() -> (Engine, Address, Address) {
    let engine = mem_engine();
    let (acct, home) = an_account_with_a_document(&engine, None, "the home mint");
    let draft = mint(&engine, USER, &acct, None, "a later mint, private");
    {
        let snap = engine.kernel().snapshot();
        let world = snap.world();
        assert!(world.readable(None, &home), "the first flagless mint is published");
        assert!(!world.readable(None, &draft), "a later flagless mint is a draft");
    }
    (engine, home, draft)
}
