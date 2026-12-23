//! # skep-retrieval — M6: Content Retrieval & Query
//!
//! M6 is the system's **read-only observer over documents**. It owns
//! the eight content/provenance queries — RETRIEVEV [ASN-0115],
//! RETRIEVEDOCVSPAN [ASN-0112], RETRIEVEDOCVSPANSET [ASN-0113], SHOWORIGIN
//! (V-arity) [ASN-0077], SHOWDELETIONS [ASN-0075], COMPARE [ASN-0122],
//! FINDDOCSCONTAINING [ASN-0124], and the line read
//! ([`Query::line_numbers`]) — and turns the authoritative state held
//! below it (M3's registry, M4's content, M5's arrangements and provenance
//! relation R) into delivered values, extents, origins, deletion sets,
//! correspondence reports, containment answers, and line numbers. Every
//! operation is a **pure function of one consistent M2 snapshot**: it
//! resolves through M5's arrangements, fetches bytes from M4 or asks it its
//! line-break counts, projects origin via M1, reads R through M5, and gates
//! on M3's registry — and writes nothing, ever.
//!
//! One thing well: *observe documents over a single pinned snapshot —
//! resolve, fetch, project, classify, compose — never mutate.*
//!
//! ## The distinction every operation opens with
//!
//! M3's `is_registered_document` answers one bool, and M6 reads two answers
//! out of it: a REGISTERED-but-empty document — empty in the arrangement the
//! operation reads, which the next section names — is an ordinary success
//! that contributes the operation's empty form (`⟨⟩`, an empty delivery, an
//! empty half), while a NOT-REGISTERED one is that operation's typed
//! `*NotRegistered` failure (ASN-0113's W-pre; ASN-0112's precondition, the
//! `dom(M)` of V0). Registered is the word throughout, and it is narrower
//! than M3's `is_allocated`, which is true of account and element addresses
//! no operation here will accept as a document.
//! Which of the two a given document is belongs to M3; which of the two
//! answers M6 gives back is M6's own, and it is the first thing each of the
//! eight operations decides.
//!
//! SHOWORIGIN is the one exception, and it is the specification's: an
//! occupied subspace is WF_V(iii)'s own precondition, so the V-arity has no
//! empty form to contribute and answers a registered-empty document with
//! `EmptySubspace` — an inadmissible request, never an empty success. The
//! other seven contribute `⟨⟩`, an empty delivery, empty halves, an empty
//! report, `[]`, or the line read's count of no lines.
//!
//! ## Which arrangement an operation answers from
//!
//! An operation gates on the address the caller NAMED, and only then asks
//! which arrangement to read: M5's `reading_surface` of that address
//! (head-float — PUB-2.49, PUB-2.50, PUB-2.53). A version address answers
//! its own member, forever; a bare PUBLISHED address answers its trunk head,
//! and its own arrangement while it has no member yet; a private document
//! answers its own. The gate is what discharges `reading_surface`'s stated
//! contract (PUB-6.37: it is asked of registered documents alone), and the
//! answer is reported under the name the caller gave. The float is decided
//! in M5, in that one function; M6 re-derives nothing about trunks, heads or
//! publication — it asks, and reads the arrangement it is told.
//!
//! Six operations float: RETRIEVEV, the line read, both extent queries,
//! SHOWORIGIN, and COMPARE, whose feet still NAME the address asked about
//! while the positions they carry are the surface's. Two do not:
//! SHOWDELETIONS and FINDDOCSCONTAINING read R and the arrangement of the
//! address named. So a bare published address with a head answers RETRIEVEV
//! from the head and FINDDOCSCONTAINING from itself — the seam the PUB lane's
//! report records, and one each card states on its own side.
//!
//! COMPARE alone reads either way, region by region: a region a
//! [`CompareRegion`] flags `own` reads the address named, through
//! [`Query::compare_named`], beside regions that float. At a bare published
//! address whose chain has a member that is the arrangement it held before
//! its first version, frozen since that version's mint — what a draft begun
//! before version 1 was copied from (PUB-2.66).
//!
//! REGISTERED-EMPTY FOLLOWS THE FLOAT. The empty form the section above names
//! is decided of the arrangement an operation READS — for the six that
//! float, the reading surface, not the address named: a bare published
//! address whose own arrangement holds nothing answers its head's content
//! once it has a head, and SHOWORIGIN's `EmptySubspace` is the surface's
//! subspace unoccupied. SHOWDELETIONS and FINDDOCSCONTAINING read the named
//! address's own arrangement, so theirs is decided of it, as a COMPARE
//! region flagged `own` is.
//!
//! ## No state, no fold
//!
//! M6 owns **no authoritative and no derived-authoritative state**: no
//! `WorldState` slice, no journal record, no `apply`/`rebuild_derived` fold,
//! no lock-key space tag. It is a pure consumer of `HasM3 + HasM5` — and of
//! `HasContent` in two operations alone, RETRIEVEV, the only one that
//! delivers bytes, and the line read, which asks M4 its line-break counts —
//! generic over `W`, naming no concrete `World`/`Record`, so it trivially
//! satisfies the Engine Composition Contract. Its whole "data model" is the
//! borrowed [`Snapshot`], the returned value types, and per-query transients
//! dropped at return.
//!
//! ## What M6 refuses for size, and what it does not
//!
//! Four of the eight operations cost what their answer costs, or what the
//! documents they name cost, and M6 bounds neither: capping request size,
//! rate and concurrency for a route carrying a read is M10's, as the request
//! lifecycle's owner. One of the four says so on its own card, because its
//! cost OUTRUNS its answer and the request names nothing that narrows it: a
//! two-address [`Query::show_deletions`] pays a membership pass over each
//! document's whole extent, which a few placing requests can make far larger
//! than anything stored, to return two halves that may be empty.
//!
//! Three carry budgets of their own, each for a factor no upstream cap can
//! price. COMPARE's operands are block lists the caller sizes independently
//! of what it sends — one span over a fragmented document resolves to many
//! blocks — and its report can be the product of the two, where they share
//! one address many times over. So it carries an operand budget,
//! [`MAX_COMPARE_OPERAND_BLOCKS`] per operand a call, and a pair budget,
//! [`MAX_COMPARE_PAIRS`] per call's report. The operand budget is a page's
//! size at the paged form ([`Query::compare_page`]), which answers operands
//! past it a page of one against a page of the other and is refused only
//! for the spans an operand NAMES; at the whole forms it is a refusal, a
//! page being all they answer. The pair budget is a refusal at both: a
//! fan-out is the content's repetition, which no page divides. FINDDOCSCONTAINING's request is the
//! multiplier on two world-sized scans, and the request-to-coverage step
//! EXPANDS: a region set nests two wire caps whose product only a body cap
//! bounds, and one span over a fragmented document resolves to many coverage
//! spans from a single span on the wire — so it carries a coverage budget,
//! [`MAX_FIND_COVERAGE_SPANS`]. RETRIEVEV's answer is sized by stored state
//! the request does not see — a document's extent is virtual, so one spec may
//! name more positions than the store holds values — and the delivery is
//! built whole before any caller holds it, so it carries a delivery budget,
//! [`MAX_DELIVERY_ITEMS`], counted in positions. One position may hold a value
//! of any length, so a delivery is held to its bytes too, by the caller's
//! measure and figure and not by any M6 holds: [`Query::retrieve_v_masked`]
//! is handed a [`Weigher`], asks it of each item before it keeps it, and is
//! refused at the first the weigher refuses, saying at either budget how many
//! of the positions asked it lets by. The operand budget and the coverage budget are each
//! counted twice, on the spans handed to M5 and on what they produce;
//! [`MAX_COMPARE_OPERAND_BLOCKS`]'s card says why.
//!
//! Those budgets are the whole of what the three refuse for size. None
//! prices the way to a span: M5 reaches a span by a descent of the ispan-list —
//! a node a level of its tree, whatever the list holds left of the span — and
//! reads from there the ispans the span yields, so what a resolution reads is
//! what it produces, and each budget counts that as it is produced. A span
//! that resolves to nothing — R6's silent degradation, X12's consulting-state
//! window, a foreign-subspace span, a span opening past the arranged end —
//! reads no ispan and counts as one span handed over, and a request of such
//! spans is never refused for the fragmentation of the documents it names.
//!
//! The line read carries a walk budget, `2^24` ispans, and no other. It walks
//! its document's content ispans once, whatever its two lists hold, so its
//! walk is priced, before the first ispan is pulled, at the reading surface's
//! content ispan count; a step of that walk is two reads of M4's line-break
//! counts. Nothing in its request narrows that price: a caller so
//! refused asks a version whose arrangement holds fewer ispans.
//!
//! The four numbers are published, so a caller sizes a request against them
//! rather than transcribing them; what a weigher holds a delivery to is its
//! caller's to publish, and no reader can size a request by it, the bytes
//! being what it asks for, which is why the refusal says what fits; the walk
//! budget is not — as M8's join
//! budget is not, no answer here reporting the ispan count it prices — and its
//! refusal renders it. All of them are refusals rather than truncations — a
//! COMPARE page answers under a shape of its own, which says it is a page
//! and where the rest begins — so every request
//! these four operations answer is answered completely. What no number here
//! bounds is the WORLD's own size — `|R|`, a candidate's fragmentation, the
//! provenance record and the extents behind a two-address SHOWDELETIONS —
//! which stays with rate and concurrency, M10's.
//!
//! ## SHOWORIGIN's I-arity — de-scoped (ruling)
//!
//! Only the V-arity ships ([`Query::show_origin_v`]). The I-arity needs an
//! I-ordered enumeration of `dom(C)` over an interval, which M4's point-only
//! boundary (range/prefix scans forbidden) and M3's point-only registry
//! deliberately exclude; stateless M6 has no fold hook to grow its own index.
//! The I-arity is a recorded decomposition amendment (a future I-ordered
//! content index), settled by construction: M10 can marshal only what `Query`
//! exposes, and no I-arity method exists (§Conflicts resolved 2).
//!
//! ## Boundary — deliberately NOT owned here
//!
//! * the R relation and its reverse index `docs_ever_containing` (M5 —
//!   co-located with R's authoritative state); content bytes (M4);
//!   arrangements (M5);
//! * authorization / owner resolution (`effective_owner`) — M10's. M6
//!   DECIDES no readability and APPLIES one: the predicate M10 threads into
//!   [`Query::retrieve_v_masked`] (per ispan, against the ispan's origin, withheld
//!   at the ispan's own position), [`Query::line_numbers_masked`] (per ispan, by
//!   the same test, a withheld ispan counting no line break) and
//!   [`Query::find_docs_containing_filtered`] (per container, at its
//!   identity, dropped). The named documents' own
//!   readability is M10's pre-dispatch consult. The other five take no
//!   predicate and answer WHOLE for readable arguments (PUB-6.15) — the
//!   extents COUNT the positions a masked-origin ispan occupies and are never
//!   shrunk to the deliverable ones (PUB-6.41); SHOWORIGIN's origins,
//!   SHOWDELETIONS' halves and COMPARE's feet come back whole, material
//!   originating in an unreadable document INCLUDED — by the specification's
//!   decision, not by omission. SHOWORIGIN reports origin *documents* —
//!   address arithmetic, registered on this node or not — not owners;
//! * link-side discovery (M8); the request lifecycle, dispatch, and
//!   marshaling (M10);
//! * any write path — M6 exposes no `transact`/`Kernel` and has no
//!   commit-before-acknowledge obligation for reads.
//!
//! [`Snapshot`]: skep_kernel::Snapshot

#![forbid(unsafe_code)]

// The modules, in dependency order, each with a line saying what it holds.
// Each names, in code, only modules above it, and an item by its home module
// rather than through the re-exports below; `tests/it/tidy.rs` checks all of
// it.

// The request budgets and their argument — COMPARE's operand and pair
// budgets, FINDDOCSCONTAINING's coverage budget, RETRIEVEV's delivery budget,
// and the walk budget the line read prices its one walk against — and the
// `Count` that takes every count against them.
mod budget;
// The typed rejections, one enum per operation, and the two fault
// vocabularies they carry.
mod error;
// The request and result values every operation takes and returns.
mod types;
// How M6 reads one request V-span: `Subspace`, the span gate, and the price
// of the line read's walk against the walk budget (`walk_price`).
mod vspan;
// `Query` and what its operations share; the operations' files beneath.
mod query;

pub use budget::{
    MAX_COMPARE_OPERAND_BLOCKS, MAX_COMPARE_PAIRS, MAX_DELIVERY_ITEMS, MAX_FIND_COVERAGE_SPANS,
};
pub use error::{
    CompareError, DeletionsError, ExtentError, FindError, LinesError, Operand, OriginError,
    RetrieveError, SpanFault,
};
pub use query::{Query, RetrievalWorld};
pub use types::{
    CompareGoOn, ComparePage, CompareRegion, CompareReport, CorrPair, Deletions, Delivery, DeliveryItem,
    Flagged, OperandGoOn,
    LineNumbers, Overweight, RegionSpec, Spec, Weigher,
};
