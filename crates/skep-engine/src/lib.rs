//! skep-engine — the single assembler.
//!
//! It is the one crate allowed to know everything (Engine Composition
//! Contract, §The model): it defines the one concrete [`World`] (every store's
//! slice), the one central [`Record`] enum (every store's delta), implements
//! M2's `WorldState` for `World` (dispatching `apply` into each store's fold),
//! implements every store's accessor trait, and supplies every `From`-lift.
//! No store crate names `World`/`Record`, so the lib graph stays a DAG by
//! construction (§Crate-graph consequence); what sits above it, as built, is
//! the daemon's two crates (`skep-core`, whose session layer reads the world
//! and whose commits drive the kernel and the stores, and `skepd` over it),
//! the conformance harness (`skep-conformance`, a library, not a binary),
//! and — dev-only, the edges back through M2 and the media crate that cargo
//! permits — M2's integration suites, its dirty-crash harness among them,
//! which judge recovery against this crate's world dump, and `skep-media`'s
//! unit suites, which judge generic code against the concrete `World`.
//! Sizing a change to the public surface means those four.
//!
//! **The engine re-decides nothing a store decides.** A store's guards,
//! policies and computations live in that store, and the engine reaches them
//! by dispatch, lifting, construction and rendering alone. What the engine
//! owns is what no single store can hold, one module apiece — and where one
//! of those obligations applies a rule of its own (the grant fold's
//! classification and admission, the read predicate's subtree clause, the
//! edition class's membership test, the dump's per-class reduction), the
//! module that applies it states it:
//!
//! * **Genesis** ([`World::genesis`], [`Engine::open`]) — the initial world,
//!   a compiled constant (the reserved type set is format, not
//!   configuration). The type registry is M7's module constant rather than
//!   any slice's state, so genesis carries none of it: every reader asks M7
//!   for the one `Arc<TypeRegistry>`, and [`Engine::coordinator`] clones it
//!   for M9, which takes an owned one. The World leads its checkpoint body
//!   with a format stamp, the door for a World layout change M2's own stamps
//!   do not track; [`Engine::open`] states what either door's refusal does.
//! * **Recovery order** (`WorldState::rebuild_derived` for `World`) — the
//!   cross-store rebuild sequence at load, stated in one place, with its two
//!   engine edges pinned by the tests that method names.
//! * **The identity slice** ([`World`]'s `identity`; the `world::identity`
//!   module; the pins [`types::IDENTITY_TYPES`], [`types::t_enroll`],
//!   [`types::t_retire`], [`types::t_claim`]) — AUTH's key table and claim,
//!   `skep-identity`'s pure fold seated as a World slice (AUTH-2.79):
//!   stepped by `World::apply` at each credential deposit's commit
//!   (AUTH-2.80), checkpointed with the world, read through
//!   `skep_identity::HasIdentity`, and never rebuilt from the deposits —
//!   a checkpoint whose body ends before it, or whose bytes there do not
//!   decode, is refused naming the slice and is not a start point
//!   (AUTH-2.84), which [`Engine::recovery`] reports.
//!   The World implements the fold's seam (`FoldCtx`, `Values`), so the
//!   fold reads every fact as of the deposit's own commit (AUTH-2.66).
//! * **The exception set** ([`World::published`], [`World::owner_account`];
//!   the `publication` module) — the derived membership index over M3's
//!   publication bit (PUB-7.5; PUB-kickoff D1: one publication definition),
//!   seeded at load and folded on every document-minting record (PUB-7.7).
//!   The daemon's publication reads answer `doc ∉ exception_set` and nothing
//!   else; and the set's one enumeration ([`World::drafts`]) hands its
//!   entries out as [`Draft`] rows.
//! * **The read predicate** ([`World::readable`]; the `readable` module) —
//!   the one function `readable(doc, principal) = published(doc) ∨ subtree ∨
//!   grant_exists` (PUB-1.31), composing the exception set's clause, the
//!   subtree clause the `readable` module writes over the exception set's
//!   memo of M3's ω and M3's seat, and the grant fold's probe. Every read
//!   surface — M6's deliveries, the front door's doc-argument consults, M8's
//!   result-set filters — answers through this one predicate, threaded down
//!   as an opaque `Fn(&Address) -> bool` (PUB-6.39), and a caller that asks
//!   it once per row binds one [`ReaderClass`] ([`World::reader_class`]), so
//!   the reader's seat in M3's principal registry is looked up once rather
//!   than per row; a write evaluates it over its own transaction's working
//!   world — the publish shot's source gate on each origin, and every link
//!   write at the visibility class [`World::visible_to`] maps its caller to
//!   (PUB-6.25).
//! * **The grant fold** (the `grants` module) — the second derived index the
//!   predicate rests on: a fold over the link slice keyed grantee ×
//!   content-prefix, seeded at load and folded on every link deposit
//!   (PUB-7.7), with no checkpoint slice. It also publishes its two feed
//!   enumerations ([`World::universal_grants`], [`World::issuers_for`]) — the
//!   live any-principal set and a grantee's issuers with the prefixes their
//!   index entries name, as [`UniversalGrantIndexRow`] and
//!   [`IssuerGrantIndexRow`] rows — the key set the daemon's change feed
//!   resolves once per request (PUB-7.22, PUB-7.28); M10's any-principal
//!   discovery read (PUB-8.47) takes a page off the live any-principal set
//!   through `PublicationWorld::universal_places`
//!   ([`World::universal_places`], a walk from a place on), raw, and narrows it
//!   itself. What they enumerate is the fold's stored index — a superset of
//!   entitlement, one operative grant behind each entry, since PUB-5.15's
//!   fourth outcome honors a grant only where the state its `replaces` names
//!   is its key's current one (the `grants` module states both, and the
//!   shared-entry shortfall that outcome rules out).
//! * **The edition-claim lookup** ([`World::edition_claims`]; the `editions`
//!   module) — the audit-view `to`-range lookup over the R20 edition-claim
//!   class (PUB-8.46), composed from M7's own audit reads over a type address
//!   pinned beside the grants class; M10's `PublicationWorld::edition_claims`
//!   reaches it and applies the home rule.
//! * **A file tree's states** ([`World::honored_snapshots`],
//!   [`World::current_snapshot`]; the `tree_states` module) — which of a
//!   tree's snapshots count and which is its newest, told by the function
//!   every reader calls ([`skep_registry::honored_links`]) over the links the
//!   world holds, so the board and its readers name one state
//!   (CHANGE-SETS-1346).
//! * **A landing's steps** (the public [`landing`] module) — the one write
//!   that makes a finished change its tree's next state, staged part by part
//!   in a transaction that its caller opens, with what it makes read off the
//!   records it staged (CHANGE-SETS-1341).
//! * **The commons type pins** (the public [`types`] module) — every commons
//!   type address the engine or the daemon keys on as a value, in one
//!   ledger: the credential types the identity slice's fold reads, the grant
//!   and `replaces` classes the grant fold reads, the edition class the
//!   edition-claim lookup reads, the audit-view classes the daemon's write
//!   path refuses a `nullify` at (PUB-6.30, PUB-6.64), and the registry's
//!   rows — `skep-registry`'s table, read through the ledger's readers
//!   (REG-1.14, REG-1.15). None is a registered M7 type, and genesis
//!   seeds nothing at any of them: a commons row is a compiled address, never
//!   a record.
//! * **The world dump** ([`dump`], behind the `dump` feature) — a
//!   deterministic, byte-comparable rendering of the world's authoritative
//!   state but the identity slice (every store slice, and M3's publication
//!   map as a v5 `publication` section of its own) beside its derived state
//!   (the grant fold's operative set as a v5 `grants` section of its own, and
//!   the `hints` section, the exception set among them), for the conformance
//!   and crash harnesses — and the same tree post-filtered at a reader's
//!   class for the daemon's `/dump`.

#![forbid(unsafe_code)]

// The canonicalizing transcode is the dump's, and its way back is how the
// engine's own tests build the shapes a checkpoint can carry and no op can
// produce — so it is compiled for either and for nothing else.
#[cfg(any(feature = "dump", test))]
mod canon;
mod editions;
mod engine;
mod genesis;
mod grants;
pub mod landing;
mod publication;
mod readable;
// The in-crate suites' shared fixtures: the in-memory engine, the delegated
// account and the address constructors they start from, and the published
// home beside a private draft three of them deposit across.
#[cfg(test)]
mod testkit;
mod tree_states;
pub mod types;
mod world;

#[cfg(feature = "dump")]
pub mod dump;

pub use engine::{Engine, EngineError, EngineStores, Recovery};
pub use grants::{IssuerGrantIndexRow, UniversalGrantIndexRow};
pub use publication::Draft;
pub use readable::ReaderClass;
pub use world::{Record, World, WORLD_FORMAT};

// The kernel types this crate's own public signatures name — `Kernel`,
// `KernelConfig`, `OpenError`, `HistoryError`, `Seq`, and `Recovery`'s
// `SkippedBase` — and the four a `KernelConfig` is built from, re-exported
// so a binary can open an engine, pair a reconstructed world with a kernel
// at `EngineStores::new`, call `world_at` and read the open's report without
// naming M2 itself. The integration suite is a separate crate and builds its
// kernel configurations and its historical kernel through these names, so
// narrowing the set fails that build. What those types' own methods hand
// back (`Snapshot`, `CheckpointError`, the drivers' `TxnError`), and the
// `WorldState` trait `World` implements with its `RebuildError`, are M2's
// surface and stay M2's to export. The address and principal vocabulary the
// read surfaces speak (`Address`, `PrincipalId`, `Caller`) stays the stores'
// to export: a caller holding an argument for `World::readable` or
// `Engine::world_dump_visible_to` already built it out of the crate that
// owns it.
pub use skep_kernel::{
    BurnedSeqPolicy, CheckpointPolicy, Durability, HistoryError, Kernel, KernelConfig, OpenError,
    SaltSource, Seq, SkippedBase,
};
