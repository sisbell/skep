//! skep-febe — M10: Operation Surface (FEBE Command Layer).
//!
//! The engine's **front door**: each external FEBE request is dispatched to
//! the store/query module that owns it, gated on commit (ASN-0134 A7),
//! stamped with its linearization coordinate (`at` on every write that
//! commits, `as_of` on every read that answers — A1/A2/V1), and every
//! failure that reaches it surfaces as a *typed, classified, never-silent*
//! rejection — a durability refusal carrying the I/O kind for the daemon's
//! eyes alone ([`Rejection::io_kind`]), and the lowering that classifies a
//! store's refusal published as a door ([`lower_txn`]) for the one caller
//! that drives a store without this front door. One thing well:
//! the uniform request lifecycle — *parse → authorize → linearize →
//! commit-gate → marshal → surface* — driven by a static dispatch table
//! ([`OperationSurface::execute`]).
//!
//! M10 owns **no** per-store operation logic (M5/M6/M7/M8), **no** automation
//! (M9 — a parallel surface, not below it), **no** ordering/durability/
//! recovery (M2), and **no** journaled state; the one rule it performs on
//! another component's behalf is named below, beside the reads that need it.
//! It holds exactly one piece of *authoritative* state, and authoritative
//! only for the uptime: which principal a session speaks for (§6).
//! Everything else it holds is a **hint** that may be lost with no loss of
//! correctness — the best-effort retry memo (§7).
//! It is, concretely, a lifecycle wrapper + dispatch table + readability
//! door + client-model adapter; the door, the largest of the four, is the one
//! read predicate a request answers through and every rule that predicate
//! decides (`operation/door.rs` lists them). Cross-family composite
//! orchestration — a write spanning store families committed as one M2
//! transaction — is latent with zero occupants: the design resolves that no
//! v1 operation needs one (Conflicts resolved #1). A read spanning store
//! families needs no transaction and is answered off the one snapshot the
//! read dispatch pins; M10 composes three, the publication reads:
//! [`Op::DocMetadata`] (M3's publication bit, owner and chain with M5's
//! frozen birth extent, shot terms, fork source, draft base, own content
//! count and the arranged-at position of the arrangement a reader reads),
//! [`Op::EditionClaims`]
//! (the world's edition-claim class under the door's home rule) and
//! [`Op::UniversalGrants`] (a page of the grant fold's live universal index,
//! narrowed by M3's ω). Each says at its arm what it assembles, and what the three
//! need that no store computes for them is the `publication` card's. That
//! card holds the one rule M10 performs on another component's behalf: the
//! any-principal read's fold-filter re-derives the grant fold's issuer test
//! as a projection over the index, because the world hands its universal index
//! raw ([`PublicationWorld::universal_places`]). A fourth read of a
//! publication, [`Op::PublishCost`], is forwarded and not composed: its
//! answer is M7's whole — the price M7's own refusal reads
//! (`skep_links::price_publication_reads`), computed over that snapshot.
//!
//! Spec traceability: each public item's doc-comment cites the labels it
//! realizes (ASN-0134 A1/A2/A5/A7/V1/V2/G0, and §§ of the M10 design), so a
//! reviewer can walk from code to design without the documents open.
//!
//! A `§n` throughout this crate indexes `_design/module-designs/M10/design.md`
//! §Internal design, whose sections are:
//!
//! 1. Dispatch & the lifecycle entry
//! 2. The read path — M10 owns the snapshot
//! 3. The write path — commit-before-ack falls out of the call order
//! 4. EditLink — the one read-assembled request
//! 5. Rejection surfacing & the disposition hint
//! 6. Session binding & authorization pass-through
//! 7. Idempotency cache
//! 8. Client model — pipelining vs sequential
//! 9. Poisoned-halt & startup
//! 10. Cross-family composite orchestration (latent)
//!
//! A citation naming a section by title instead (§Public interface, §Core data
//! model, §Invariants) indexes that document's top-level headings.
//!
//! ## The two coordinates
//!
//! Every answer but a rejection carries one `Seq`, and which one it is says
//! how to use it. Both are positions on the single kernel a [`Stores`] impl
//! names, so they are points on one totally ordered, never-regressing log and
//! compare directly:
//!
//! * a write's `at` is the coordinate it committed at (A1/A7) — the operation
//!   is in the log at that position and at every later one; a write answered
//!   with an incumbent it deduplicated against, or a well-known mint that
//!   found its slot filled, commits nothing and says so — `committed: false`
//!   on [`Response::AckAddr`] — and its `at` is the coordinate of the base it
//!   found that incumbent in, where the incumbent already stands: a position
//!   some other write took, never one to count as this write's;
//! * a read's `as_of` is the coordinate of the snapshot it answered from
//!   (A2/V1) — the answer reflects every write committed at or before that
//!   position, and none after it.
//!
//! So a read answer whose `as_of` is at or past a write's `at` reflects that
//! write, and that comparison is the whole protocol. A **sequential** client —
//! one that waits for the acknowledgment before issuing the read — gets it
//! without arithmetic: the write commits before it is acknowledged and the log
//! never regresses, so any snapshot taken afterwards is at or past `at` (G0).
//! A **pipelining** client has requests in flight by construction and gets no
//! such ordering — M10 fixes one linearization point per operation and imposes
//! none between concurrent ones (§8) — so it compares the `as_of` it receives
//! against the `at` it is waiting for, and reissues the read until the
//! comparison holds. [`OperationSurface::log_position`] answers with the
//! coordinate of the committed head without issuing an operation.
//!
//! A rejection is the one answer carrying no coordinate — a refused read
//! reports no position, though it pinned a snapshot before it refused — so a
//! client tracking the committed head across a refusal asks
//! [`OperationSurface::log_position`] or reissues.
//!
//! ## Boundary — deliberately not owned here
//!
//! * per-store operation logic (M5/M6/M7/M8) and automation (M9 ⟂ M10);
//! * ordering, durability, recovery (M2) — the binary calls `Kernel::open`
//!   and handles `OpenError` before constructing [`OperationSurface`];
//! * journaled state — M10 names no concrete `World`/`Record` and contributes
//!   no slice, record, or fold to the engine;
//! * the wire codec byte format, and the request-size limits that travel with
//!   it — [`Codec`] is a seam the transport fills, and its parser is what
//!   bounds how large a request may be, M10 itself measuring almost nothing
//!   ([`Codec::parse`] says exactly what); the request↔response correlation
//!   — no frame M10 marshals carries a correlation id, and the optional
//!   `ReqId` is an idempotency key, never one (§8); the `SessionId`
//!   non-forgeability precondition and the authentication mechanism (§6), the
//!   concurrency policy, and reorder/retry buffering (M10 *surfaces*
//!   `Reorder`, it does not reorder);
//! * exactly-once, in both of the ways a client can fail to get it — the
//!   retry memo is an in-memory, per-`(SessionId, ReqId)` hint holding
//!   committed-write acks only (§7), bounded at the capacity
//!   [`OperationSurface::new`] is handed — the daemon's own pin, no default
//!   of this crate's. It answers a sequential client's reissue
//!   of a write whose acknowledgment was lost; it is empty after a restart,
//!   and it offers nothing between concurrent requests, a retry issued while
//!   its original is still in flight finding no entry and executing;
//! * the fine-grained ownership check `ω` — the owning store's, passed through
//!   verbatim (§6); M10 pre-checks only "is there a principal at all", and
//!   only on the write path. A read is served against any `SessionId`, its
//!   principal resolved for the read predicate and for the any-principal
//!   read's guest test rather than to gate it, so reads are masked (by M6,
//!   M8 and this crate's own read arms, through that predicate and that test)
//!   rather than gated — a read is never refused for want of a bound session,
//!   though the predicate itself refuses a request that names — or, reading
//!   by identity, derives — a document the caller may not read
//!   ([`OperationSurface::execute`] gives the four forms). The one place M10
//!   asks ω of the caller without wording it is the write door's source
//!   consult (PUB-6.36/6.38): it defers to the store wherever the
//!   destination's own ownership gate would refuse, through the store's own
//!   `Caller::passes_ownership_gate` (registration, then ω), so no source is
//!   judged ahead of the store's registration refusal or its `not_owner`.
//!
//! ## Composition
//!
//! M10 is generic over `W` (Engine Composition Contract): it names no concrete
//! `World`/`Record`, reaches upstream state only through the accessor traits
//! ([`FebeWorld`] names all four) via one pinned snapshot per request, and
//! acquires the three transact-driving store drivers per-op from the injected
//! [`Stores`] factory. Two capabilities of that world are M10's own seams,
//! and are two because they answer unrelated questions: [`ReadableWorld`],
//! the world's own read predicate, which the surface answers through unless a
//! [`ReadPredicate`] is supplied, and [`PublicationWorld`], the class
//! lookups [`Op::EditionClaims`], [`Op::UniversalGrants`] and
//! [`Op::IssuedGrants`] ask.
//! The whole of that contract — the world, its two capabilities, the rows the
//! second hands over, and the factory — is written in one module, `world`,
//! save the read predicate's obligations, which [`ReadPredicate`] states.
//!
//! The `M10 → M4` edge (design, Conflicts resolved #4) names five types and
//! calls M4 in one place alone: `HasContent` is a [`FebeWorld`] supertrait,
//! `ContentWrite` and `ContentStretch` are the record lifts
//! `Vstream::insert`'s bound requires, `Val` rides in `Op::Insert`'s payload,
//! and `ContentError` is lowered when M5's insert or publish refuses through
//! `InsertError::Content` or `PublishError::Content`; the read by identity's
//! arm asks the content store's point read, `value_at`, at each position and
//! owns the piece it lends through `to_val`.

#![forbid(unsafe_code)]

// The modules in dependency order: each names, in code, only modules above
// it, which `tests/it/tidy.rs` checks.

// The parsed request — `Request`, the `Op` enum and its `OpKind` echo — and
// the questions a request answers about its own shape.
mod request;
// The refusal vocabulary — `RejectCode`, `Disposition`, `FaultSite`,
// `Rejection` — and its two per-code policies.
mod reject;
// The answer: `Response`, its payload rows, and `CommittedAck`, the one
// shape the retry memo holds.
mod response;
// The transport's seam: `Codec`, `ParseError`, and the rejection an
// unparseable frame is given.
mod codec;
// Which principal each session speaks for, for one uptime.
mod session;
// The retry memo of committed-write acknowledgments, at the capacity its
// constructor is handed.
mod memo;
// Every upstream store error lowered into a classified `Rejection`, and the
// door a caller driving a store itself lowers its refusal through.
mod lower;
// EDITLINK's successor, the one request M10 assembles itself.
mod successor;
// What M10 requires of the engine that assembles it: the world it reads and
// the factory it writes through.
mod world;
// What the three publication reads need that no store computes.
mod publication;
// The lifecycle — `OperationSurface`, its sessions, `execute` — with the
// readability door and the two dispatch tables beneath it.
mod operation;

pub use codec::{Codec, ParseError};
// The lowering door: the one function the dispatch table lowers a write
// path's `TxnError` through, for a caller that drives a store itself — the
// daemon's head writer — so its refusal renders as the wire renders a
// rejection (code and detail, the I/O kind beside them), never as the store
// error's `Debug`; and the trait its bound names, whose one table of impls
// is `lower`'s.
pub use lower::{lower_txn, Lower};
pub use operation::{consult_entries, consult_read, OperationSurface, ReadPredicate};
pub use reject::{Disposition, FaultSite, RejectCode, Rejection};
pub use request::{AskedIspan, AskedIspanFault, Op, OpKind, ReqId, Request, SuccessorSpec, MAX_REQ_ID_BYTES};
pub use response::{
    BirthVersion, DocumentMetadata, EditionClaim, IItem, IValue, IssuedGrant, IssuedState, LinkRead, MintTime, Response, TimeSource, UniversalGrant,
};
pub use session::SessionId;
// EDITLINK's successor build, for the daemon's composer of its entry frame
// (signed ops): the one function the dispatch and the composer both resolve
// a successor's V-specs through, so the two cannot disagree.
pub use successor::{successor_link, Judgment};
pub use publication::{MAX_ISSUED_LINKS, MAX_UNIVERSAL_PLACES};
pub use world::{FebeWorld, IssuedGrantRecord, IssuedLink, PublicationWorld, ReadableWorld, Stores, UniversalPlace};

// Every upstream type or constructor named on the request/response path, plus
// two of the budgets a request is held to, re-exported so a caller of
// [`OperationSurface::execute`] spells one crate. That is where the line
// falls: what a *caller* must name to build a `Request` or read a `Response`
// is nameable from `skep_febe`; what an *assembler* of the engine must name —
// `Kernel`, `WorldState`, `Namespace`, `Vstream`, `LinkWriter`, the four
// accessor traits — is not, because the binary that implements [`Stores`]
// holds every crate by construction. A constructor's error type travels with
// it: a `Result` whose failure cannot be named is one a caller can only
// `unwrap`. A re-export claims no ownership: each type's owning module stays
// authoritative for it, exactly as M8 re-exports M7's slot numbering.
//
// M1, with the constructors, because `Address` is a field of thirty-odd `Op`
// variants and `validate` is the only way to make one: `validate`/`T4Error`
// for an address, `Span::new`/`T12Clause` for a span, `Tumbler::new`/
// `EmptySequence` for a tumbler, and `elem_addr`/`ElemPos`/`ElemError` for
// the element addresses `Op::Emit`'s `from` and `Op::Nullify`'s `target`
// take.
pub use skep_address::{
    elem_addr, validate, Address, ElemError, ElemPos, EmptySequence, Nat, Span, SpanSet, T12Clause,
    T4Error, Tumbler,
};
// M5, the publish shot's three request values included: `Op::Publish` is
// unbuildable without them, and `Ispan::new`/`IspanError` is the one constructor
// of the ispans a shot carries. `Deposit` is the two-state deposit declaration
// `Op::Insert` carries, so an insert is unbuildable without it.
pub use skep_arrangement::{
    Base, Change, Deposit, Edit, Marker, Placed, Ispan, IspanError, SetMerge, Shot, ShotIspan, ShotTerms, VPos,
    VSpec,
};
pub use skep_content::Val; // M4
                           // M8, `SlotSpec` included: every field of a
                           // `FourSet` is one, so the three descriptor ops
                           // are unbuildable without it.
pub use skep_discovery::{Cursor, FourSet, GoOn, OrphanReport, SlotSpec, SupClaim, Window};
// M2, `AttestationError` included: `Attestation::new` is the one constructor
// of the value `Request::attest` carries, and its refusal travels with it —
// the rule above — so a caller assembling a signed request spells one crate
// for the tag, the blob, and what it refuses: the two spellings of "no
// signature", and a blob wider than M2's slot holds.
pub use skep_kernel::{Attestation, AttestationError, Seq}; // M2
pub use skep_namespace::PrincipalId; // M3
                                     // M6, the three enclosed shapes
                                     // included: `Delivery` and
                                     // `CompareReport` are collections of
                                     // `DeliveryItem` and `CorrPair`, and
                                     // each number of a `LineNumbers` is
                                     // a `Flagged`, so marshaling any of
                                     // the three answers means naming the
                                     // element it yields; and
                                     // `CompareRegion`, without which
                                     // `Op::Compare` is unbuildable, with
                                     // the paged COMPARE's go-on, one
                                     // `OperandGoOn` an operand, which
                                     // its continuation carries.
pub use skep_retrieval::{
    CompareGoOn, CompareRegion, CompareReport, CorrPair, Deletions, Delivery, DeliveryItem, Flagged,
    LineNumbers, Operand, OperandGoOn, RegionSpec, SpanFault, Spec,
};
// M7, whose slot vocabulary the request model uses directly: `SlotArg` is the
// two-form endset slot naming `Op::MakeLink`'s three slots and
// `SuccessorSpec`'s type slot, and `FROM`/`TO`/`TYPE` are the numbering
// `Op::FollowLink`'s and `Op::Project`'s `slot` index is in — as is
// [`FaultSite`]'s `slot` — so a caller spells `FROM` rather than a bare `1`
// whose meaning lives elsewhere. `enc` rides with `Endset::from_spans`: they
// are two constructors of one type, one reachable as an inherent method and
// the other only as a free function, and an address-denoting `Op::Emit` type
// or `SlotSpec::Spans` needs the second. `MAX_SLOT_SPANS` is here for the
// reason [`MAX_REQ_ID_BYTES`] is public: they are two of the budgets that
// govern what a request may carry, and a caller that checks both before
// sending should not have to spell two crates to do it. The publication's
// members — `PublishTarget`, `PublishDeposits` with its `LinkEntry`, `EndArg`,
// `NamedAddress` and `MemberSpan` — are M7's, as `SlotArg` is: `Op::Publish`
// is unbuildable without them (the link-sets design §5.7).
pub use skep_links::{
    enc, AlsoPlaces, EndArg, Endset, Invalid, Link, LinkEntry, MemberSpan, NamedAddress,
    OriginalEntry, PublishDeposits, PublishTarget, SlotArg, View, FROM, MAX_SLOT_SPANS, TO, TYPE,
};
