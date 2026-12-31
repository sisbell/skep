//! skep-links — M7: Link & Relation Store.
//!
//! The **authoritative, append-only store of links and typed relations** —
//! every connection in the docuverse — keyed by the link's own permanent
//! address, together with the recomputable coverage indexes that answer
//! "which links touch this region". M7 is the single writer and single
//! source of truth for link values, and serves every read of structural
//! relation state that does not require V-resolution: the write surfaces
//! (MAKELINK \[ASN-0120\], Emit_K/Nullify \[ASN-0086/0126/0128\],
//! assert_sup/editlink \[ASN-0125\]), the raw reads (READLINK/FOLLOWLINK
//! \[ASN-0111/0114\]), the typed-relation observers (Observe + the behavior
//! atoms BH1–BH4 \[ASN-0128\]) with the tombstone's record beside it
//! (`retractions_of`, the `[R]` records that retracted a root), the immutable
//! type/shape registry, idempotent
//! de-duplication, and the discovery primitives for M8: the spanfilade's
//! `stab` and `match_links`, the homes-first pair beneath them —
//! `homes_touching`, the candidate homes a query could meet, and `stab_in`,
//! one home's hits, with `stab_in_slots` and `count_in_slots`, one home's
//! hits at several slots lifted or counted — and the home ranges
//! `homes_under` and `homed_in`, which answer a home's links off the map's
//! own key order.
//!
//! The Lampson spine (§Core data model): the journal (via M2) is truth; the
//! authoritative state is one append-only map; everything else is a
//! recomputable hint — lose any hint and replay rebuilds it, never wrong —
//! and the type registry is a compiled format constant, not state (the five
//! reserved classes are ghost tumblers, [`ReservedAddrs::format`]). There is
//! no update, no delete, no tombstone record.
//!
//! ## Boundary — deliberately not owned here
//!
//! * address minting and home-existence/ownership facts (M3 — M7 *calls*
//!   `mint_link`, reads `is_registered_document`);
//! * the V→I arrangement and home seating mechanism (M5 — M7 *calls* the
//!   semantics-blind `iter_resolve`/`stage_seat_link`, never interpreting
//!   arrangement, never reading link semantics back);
//! * ordering/durability/recovery (M2);
//! * the provenance relation R (M5 — link placement is uncoupled from R,
//!   ASN-0047 J-LV: M7 appends none);
//! * non-transcludability enforcement (M5's content-side referential
//!   integrity — M7's only duty is keeping links in `s_L`);
//! * indexed discovery *presentation* — findlinks/count/pagination/
//!   projection/RETRIEVEENDSETS and archival in/out (M8, executing over M7's
//!   primitives across the `M8→M7` edge);
//! * no `coverage` function — coverage is the query-time `covers`
//!   projection, never a stored value.
//!
//! ## Composition
//!
//! Per the Engine Composition Contract, M7 never names the concrete
//! `World`/`Record`: the engine implements [`HasLinks`] for its
//! `W: WorldState`, lifts M7's delta via `impl From<LinkRec> for W::Record`,
//! and dispatches its `Record::Links` variant into the fold
//! [`LinkState::apply_link`]; [`LinkState::rebuild_derived`] runs once at
//! load, before replay. M7's dedup `LockKey` draws the `Space::CoverageClass`
//! tag from M2's central enum; namespace alloc keys come from M3's
//! `link_lock_key`. The type registry every gate and fold reads is the
//! module's own compiled constant, [`registry()`], so an assembler that needs
//! it (M9's catalog, the world dump) shares that one value rather than
//! building a second from the same constants. A caller threads in two
//! values, and M7 interprets neither. Its [`Visibility`] class: the write
//! handle takes the caller's read predicate at construction, and the
//! value-keyed gates (idempotency, `assert_sup`'s dedup) see only the
//! incumbents that predicate admits at link-home identity — M7 names no
//! principal. And the attestation its link writes commit under (signed ops;
//! [`LinkWriter::attested`]; `None` through [`LinkWriter::new`]) —
//! `makelink` in both forms, `emit`, `nullify`, `assert_sup` and `editlink`,
//! each one transaction: handed to the kernel's attested arm at that
//! transaction's commit marker, and read by no gate, no fold and no index
//! here. What a signature over one of them covers is the stored link —
//! the endset each slot deposits, verbatim — which the daemon's composer
//! reads off this crate's own builders ahead of the transaction:
//! [`slot_endset`] for a MAKELINK's slots, [`emit_tuple`],
//! [`retraction_tuple`] and [`supersession_claim`] for the managed writes'
//! tuples.
//!
//! Two commons values are spelled here, beside the fences that read them:
//! the `replaces` type ([`replaces_type`]; PUB-5.15), the authority
//! successor whose one writer is [`LinkWriter::makelink_replacing`], and
//! the correspondence type ([`correspondence_type`]; the link-sets design
//! §5.7), the publish shot's record whose one writer is
//! [`LinkWriter::publication`] — the shot staged with one record per piece
//! of draft identity it minted and the draft re-windowed at the kept places
//! the request carries, in one transaction, the composite a staging
//! function ([`stage_publication`], [`stage_correspondence`]) over M5's
//! exported shot bound and its two placement stagings. Each a type no registration holds, which every
//! write that takes a caller's type slot refuses: exactly the slots
//! [`is_replaces_class`] and [`is_correspondence_class`] answer `true` for.

#![forbid(unsafe_code)]

use skep_kernel::WorldState;
use skep_namespace::HasM3;

// The modules in dependency order, each with a line saying what it holds.
// Each names, in code, only modules above it, and an item by its home
// module, never through the re-exports below — `LinkWorld`, defined in this
// file, is the one exception. `tests/it/tidy.rs` checks that, and that every
// file under `src/` is declared with its line.

// The stored value's carriers: `Endset`, the verbatim span sequence, with its
// two walks and `enc`; `Link`, a positional sequence of endsets, with its
// serde door.
mod endset;
// Type identity: `CoverageClass` and `coverage_class`, the one classifier
// every type, dedup and fence question asks.
mod class;
// The type registry: the five shipped classes over the ghost-tumbler
// constants, their registrations and declarations, `sh_conf`, and
// `registry()`, the one instance.
mod registry;
// The idempotence identity `DedupKey` and the M2 lock section it encodes.
mod dedup;
// The per-slot budget, the spans a slot keeps, and the publication's
// budget on its in-lock reads.
mod budget;
// The typed rejections, each enum in its op's precedence order bar two
// hoists, and FOLLOWLINK's ⊥.
mod error;
// M7's slice: `LinkState` (the authoritative map and the hints folded from
// it), the one delta `LinkRec`, the fold, the slot numerals; beneath it
// `state/reads.rs`, the read surface, `state/spanfilade.rs`, the coverage
// index `stab` answers from, grouped by home, and `state/stored.rs`, the
// form the map holds a link in and the views a reader of one takes.
mod state;
// `LinkWriter` and what its ops share — `emit_core`, the one deposit gate,
// the lock set, the `replaces` and correspondence classes; one file per op
// family beneath, each with the public function that builds what its ops
// deposit, and the publication's with the staging functions it composes.
mod writes;

pub use budget::{MAX_PUBLICATION_ENTRY_READS, MAX_PUBLICATION_READS, MAX_SLOT_SPANS};
pub use class::{coverage_class, CoverageClass};
pub use endset::{enc, Endset, IntoSpans, Link, Spans};
// The one caller-identity type of the write-surface ownership gate —
// defined beside M5's edit ops, re-exported here because M7's five deposit
// ops, MAKELINK in both forms, take it too.
pub use skep_arrangement::Caller;
pub use error::{
    AssertSupError, EditLinkError, EmitError, Invalid, MakeLinkError, NotBh4, NullifyError,
    OldCause, OriginalCause, PlanFault, PublicationError, ReadWithCause, RetractCause,
    RetractStaleError, SupersedeCause,
};
pub use registry::{
    registry, Behavior, Registration, ReservedAddrs, Shape, ShippedType, TypeRegistry,
};
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub use state::HeldForm;
pub use state::{
    CurrentMember, EndView, HeldEnd, LinkRec, LinkState, LinkView, Pattern, SpanView, Tip, Touch,
    Tuple, View, FROM, TO, TYPE,
};
pub use writes::{
    base_ispans, canonical_member_spans, correspondence_type, edition_type, emit_tuple, is_correspondence_class,
    is_replaces_class, member_end, member_image, names_read_with, plan_deposits,
    price_document_bytes, price_link_bytes, price_publication_reads, price_staged_bytes,
    read_with_in, read_with_type, replaces_type,
    request_image, resolve_end, retraction_tuple, slot_endset, stage_correspondence,
    stage_makelink, stage_makelink_replacing, stage_publication, stored_span_bytes,
    stored_tumbler_bytes, stored_unit_span_bytes, supersession_claim,
    supersession_claim_in, AlsoPlaces,
    DepositPlan, Deposited, Edit, EndArg, LinkEntry, LinkWriter, MemberEnd, MemberSpan, NamedAddress, OriginalEntry,
    PlannedClaim, PlannedDeposit, PlannedEnd, PlannedHome, PlannedOriginal, PositionImage, PublishDeposits,
    PublishTarget,
    ReadPrice, SlotArg,
    Visibility, CLAIM_BYTES, COPY_BYTES, COPY_FIXED_BYTES, CORRESPONDENCE_RECORD_BYTES,
    EDITION_CLAIM_BYTES, EDITION_MINT_BYTES, KEPT_PLACE_BYTES, PLACED_ISPAN_BYTES, READ_WITH_BYTES,
    REINSERTED_UNIT_BYTES, REQUEST_BODY_BYTES, RETRACTION_BYTES, REWINDOWED_DRAFT_BYTES,
    SHOT_BYTES, STRETCH_BYTES,
};

/// The auto traits M7's slice promises without saying.
///
/// `WorldState` is `Send + Sync + 'static`, so the engine's
/// `impl WorldState for World` owes those bounds of [`LinkState`] and
/// [`LinkRec`] through types no signature in this crate mentions — and they
/// are kept by what the private fields contain, so swapping this crate's `im`
/// for the `Rc`-backed `im-rc`, or the carriers' shared blocks for `Rc`
/// ones, would revoke them with nothing here failing to build. Asserted in
/// the library rather than the suite, because that is the build a manifest
/// change is made in, and it is this crate's manifest that names `im`.
const _: fn() = || {
    fn owed<T: Send + Sync + 'static>() {}
    owed::<LinkState>(); // the `WorldState` bound reaches this through the engine
    owed::<LinkRec>(); // and this through `WorldState::Record`
    owed::<TypeRegistry>();
    owed::<Endset>();
    owed::<Link>();
    owed::<CoverageClass>();
    owed::<Tuple>();
    owed::<HeldEnd>(); // a tuple's two ends, and so held wherever a tuple is
    owed::<CurrentMember>();
    owed::<Edit>();
    owed::<Deposited>();
    // Every rejection too: a caller that boxes one meets
    // `Box<dyn Error + Send + Sync>`, which is the crossing form.
    owed::<MakeLinkError>();
    owed::<EmitError>();
    owed::<NullifyError>();
    owed::<AssertSupError>();
    owed::<EditLinkError>();
    owed::<PublicationError>();
    owed::<NotBh4>();
    owed::<Invalid>();
    owed::<RetractStaleError>();
    // `LinkWriter` is deliberately absent: it borrows the kernel, so it is
    // not `'static` and cannot ride this helper.
};

/// The engine's **read accessor** for M7's slice (Engine Composition Contract).
///
/// The engine implements this for its concrete world
/// (`W: WorldState + HasLinks`), and M7 — built before `W` exists — codes
/// against it, reaching its slice as `stg.working().links()` inside a
/// composite and `snapshot.world().links()` for a read. Read side only; the
/// write-side mirror is the engine's `impl From<LinkRec> for W::Record` lift.
pub trait HasLinks {
    /// Returns M7's slice of the world state.
    fn links(&self) -> &LinkState;
}

/// The world M7 deposits into: M2's fold contract, M7's own slice, and M3's.
///
/// Every write path passes the deposit gate, which reads the store and calls
/// the namespace to mint, so the three travel together and are named once
/// here. MAKELINK adds `HasM5` on top, being the only op that seats.
/// Blanket-implemented, so an engine that implements the accessors gets this
/// for free.
pub trait LinkWorld: WorldState + HasLinks + HasM3 {}
impl<W: WorldState + HasLinks + HasM3> LinkWorld for W {}

