//! §Errors — the typed rejections of M6's eight operations (all surfaced
//! verbatim by M10 — never a silent skip).
//!
//! WHICH REFUSAL SPEAKS, in three clauses a caller may rely on.
//!
//! ONE PASS, REQUEST ORDER. Each gate checks the request in the order
//! submitted and reports the FIRST fault it reaches, whatever its kind — a
//! fault earlier in the request outranks any fault later in it, which is what
//! makes `index` / `(region, index)` / `(operand, region, index)` locate
//! anything: the payload names a spec, or a region and a span, before which
//! everything is clean.
//!
//! WITHIN ONE SPEC, OR ONE REGION AND ONE OF ITS SPANS, the checks run in
//! variant declaration order: registry, then (COMPARE) content residence, then
//! the span gate. [`OriginError`] is the whole-enum case, its operation naming
//! one document and one span, so its six variants read WF_V's conjuncts i,
//! ii/iv, iii, v, vi in sequence with no request-order clause to compose
//! against.
//!
//! The line read's gate keeps both clauses over its list of positions: the
//! first faulty position in request order speaks, by its `index`, and within
//! one position the checks run as [`LinesError`] declares them, content
//! residence ahead of range.
//!
//! THE BUDGET REFUSALS LOCATE NO SPAN — `TooManyBlocks` names only the
//! operand it refuses, the others nothing. `TooManyItems`, `TooManyBlocks`,
//! `TooManyPairs` and `TooMuchCoverage` can fire only after their operation's
//! gate has completed over the WHOLE request, so a gate fault always outranks
//! a budget refusal — which is also their declaration order, the budget
//! variants being declared last.
//!
//! The first two clauses compose, and the composition is what a caller reads
//! precedence by: a request whose FIRST spec has a malformed span and whose
//! SECOND names an unregistered document reports `MalformedSpec`, though
//! `DocNotRegistered` is declared first.
//!
//! [`SpanFault`] is a fault VOCABULARY rather than an operation's ladder, so
//! none of the three applies to it: which of its four a malformed span reports
//! is fixed by its own decision order, stated on [`SpanFault`] and enforced at
//! `gate_vspan`, where it is tested.
//!
//! Derive policy, in two classes that take different derives for a reason.
//! The seven OPERATION enums are the `E` of a public `Result`, and derive
//! `Clone + Debug + PartialEq + Eq + Serialize`. [`SpanFault`] and [`Operand`]
//! are classification VOCABULARIES that travel as payload inside those seven,
//! so they take the derives M1 gives its own — `Level`, `Class`, `SpanRel` —
//! adding `Copy` and `Hash`: a consumer that keys by one cannot supply the
//! impl (both the trait and the type are foreign to it), and M10's `FaultSite`
//! embeds both, so withholding `Hash` here is what would decide whether that
//! type can have it. Not `Ord`, and the asymmetry is deliberate:
//! [`SpanFault`]'s declaration order carries no meaning for the ladder (the
//! decision order is stated on the type itself), and a derived `Ord` would
//! publish the declaration order as a comparison. What DOES pin the declared
//! list is the derived `Serialize`: serde's derived form names each variant
//! and bincode numbers them in declaration order, so reordering the variants
//! is observable to a serde consumer — a promise the derive makes whether or
//! not one exists, and none ships (the marshaling clause below). Not `Hash` on
//! the seven either — no consumer keys by a rejection, and M10 converts each
//! to its own `Rejection` at the seam.
//!
//! `DocNotRegistered` carries the offending document wherever
//! the interface declares a payload (RETRIEVEV/SHOWDELETIONS/COMPARE/
//! FINDDOCSCONTAINING); the interface declares ExtentError's and OriginError's
//! as payload-free — the document is recoverable from the single-document
//! request — and the interface is the verbatim binding. [`LinesError`]'s is
//! payload-free for the same reason: its request names one document.
//!
//! WHERE THE DOCUMENT SITS. A registry rejection carries no index, and the
//! first clause above is what locates it: the offending spec or region is the
//! FIRST, in request order and ρ₁ before ρ₂, naming the carried document.
//! Everything before it is span-clean too, since a span fault there would have
//! spoken instead. So the payload localizes exactly as an `index` does, and
//! the before-is-clean promise is one a caller can act on rather than only
//! read.
//!
//! All seven carry the workspace's shape for a typed rejection —
//! `Debug + Display + std::error::Error`, each a LEAF with no `source()`,
//! because no M6 variant wraps another error — so a caller boxes one, `?`s it
//! into a `Box<dyn Error>` or an `anyhow` chain, and reads its message like
//! any other error in the system. That is independent of `Serialize`, the
//! marshaling affordance the derive policy gives every value whose leaves
//! carry it — exercised by this crate's marshal test with bincode, M2's wire
//! format; the shipped codec (skepd's `JsonCodec`, the workspace's one
//! `impl Codec`) names each variant by hand and consults no serde impl;
//! `Display` carries the human-readable message, naming the offending
//! document in M1's dotted-decimal form wherever the variant carries one.
//!
//! [`SpanFault`] and [`Operand`] deliberately stop at `Debug + Display`: they
//! are payload INSIDE those seven and are never the `E` of a public `Result`,
//! so an `Error` impl there would only invite a `source()` that double-prints
//! the message its carrier already interpolates.

use std::error::Error;
use std::fmt;

use serde::Serialize;
use skep_address::{Address, Nat};

use crate::budget::{
    MAX_COMPARE_OPERAND_BLOCKS, MAX_COMPARE_PAIRS, MAX_FIND_COVERAGE_SPANS,
    MAX_WALK_STEPS,
};

/// Span well-formedness faults (ASN-0115): the four ways a request span fails
/// the span half of the V-spec gate. `StartTooShallow` is `#start < 2`; a
/// well-formed `#start ≥ 3` span is NOT a fault here — depth-compatibility is
/// consulting-state, not well-formedness (§Conflicts resolved 8).
///
/// THE DECISION ORDER, which a repair loop may rely on. A span can fail
/// several of the four at once, and the one reported is the first of:
/// [`NotLevelUniform`], [`NotOrdinalLevel`], [`StartNotZeroFree`],
/// [`StartTooShallow`]. So a fault means "the clauses before it hold" and
/// says nothing about the ones after it: a caller repairing a span climbs the
/// ladder, in a bounded number of round trips, rather than treating each
/// report as the only defect.
///
/// That is the DECISION order and deliberately NOT the declaration order
/// below, which carries no meaning for the ladder — the reason `Ord` is
/// withheld, so that no comparison publishes it. The declared list is pinned
/// only by the derived `Serialize` (the module doc says how). The ladder is
/// enforced in one place, `gate_vspan`, where it is tested.
///
/// [`NotLevelUniform`]: SpanFault::NotLevelUniform
/// [`NotOrdinalLevel`]: SpanFault::NotOrdinalLevel
/// [`StartNotZeroFree`]: SpanFault::StartNotZeroFree
/// [`StartTooShallow`]: SpanFault::StartTooShallow
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize)]
pub enum SpanFault {
    /// Width does not act at its deepest component (not ordinal-level).
    NotOrdinalLevel,
    /// `#start ≠ #width` (not level-uniform).
    NotLevelUniform,
    /// The start carries a zero component (not zero-free).
    StartNotZeroFree,
    /// `#start < 2` (ASN-0115 WF requires `#start ≥ 2`).
    StartTooShallow,
}

/// Which COMPARE spec-set (ρ₁/ρ₂) a fault came from — `Copy`, captured into
/// the gate loop.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize)]
pub enum Operand {
    First,
    Second,
}

/// RETRIEVEV rejection (ASN-0115): a malformed spec rejects the WHOLE request
/// (well-formedness precondition); `index` names the offending spec.
///
/// The last is the budget refusal, and the only rejection here that names
/// nothing the gate faults — only the request's size. It names the budget
/// it refuses at, and how much of the request that budget lets by: a client
/// cannot size a request by bytes it has not seen, so it learns how much of
/// this one to ask for (ENG-1810).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum RetrieveError {
    DocNotRegistered(Address),
    MalformedSpec {
        index: usize,
        fault: SpanFault,
    },
    /// The delivery passes one of its two budgets, refused as it is produced:
    /// [`MAX_DELIVERY_ITEMS`](crate::MAX_DELIVERY_ITEMS) positions, a delivered ispan's as one batch, or
    /// what the caller's weigher lets an answer weigh, item by item (crate
    /// doc, *What M6 refuses for size*). A document's extent is virtual, and
    /// one position may hold a value of any length, so one spec may name a
    /// delivery no request field prices; a refusal, never a truncation, so
    /// R3, R5 and R8 hold verbatim for every delivery answered.
    TooManyItems {
        /// The figure of the budget the delivery met: `MAX_DELIVERY_ITEMS`, or
        /// the weigher's own ([`Overweight::budget`](crate::Overweight::budget)).
        budget: u64,
        /// How many of the positions the request names, from the first, that
        /// budget lets by (ENG-2472).
        ///
        /// It is counted over the request's own spans, end to end in the
        /// order sent: every span before at its width, a withheld ispan at its
        /// width, and a position that holds nothing as one. A span may name
        /// any number of positions past a document's end, so the count has no
        /// bound. It says nothing of the other budget (ENG-2473).
        #[serde(serialize_with = "skep_address::written::natural::serialize")]
        fits: Nat,
    },
}

/// The line read's rejection: the document, a listed position, or the walk.
///
/// A position is refused, never clipped to the nearest one the document
/// holds, as SHOWORIGIN_V refuses a span it cannot wholly resolve; `index`
/// names the offending entry of the request's position list, the first in
/// request order, and within one position residence is judged ahead of range.
/// A listed line faults nothing: one that names no line is answered as none.
///
/// The last is the budget refusal, and the only rejection here that names
/// nothing the gate faults. It names the walk budget it refuses at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum LinesError {
    /// The document is not a registered document.
    DocNotRegistered,
    /// The position at `index` names a subspace other than the content one.
    ///
    /// The link subspace has no lines, and a foreign numeral selects nothing.
    NotContentSubspace {
        /// The position's place in the request's list.
        index: usize,
    },
    /// The position at `index` lies outside `1 ..= n + 1`.
    ///
    /// `n` is the content count of the document's reading surface, so the
    /// range is every position the surface binds and the one an insert at
    /// the end would land on. Ordinal zero is no position.
    RangeNotPresent {
        /// The position's place in the request's list.
        index: usize,
    },
    /// The surface holds more content ispans than one line read walks.
    ///
    /// The read walks the reading surface's content ispans once, whatever its
    /// lists hold, so its walk is priced at that surface's ispan count and
    /// refused past the walk budget (crate doc,
    /// *What M6 refuses for size*). A refusal, never a truncation: no number
    /// is answered from a walk cut short.
    TooManyItems,
}

/// RETRIEVEDOCVSPAN / RETRIEVEDOCVSPANSET rejection (ASN-0113 W-pre; ASN-0112's
/// precondition, the `dom(M)` of V0): the document is not registered.
/// Payload-free per the interface (the document is the request's one
/// argument).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum ExtentError {
    DocNotRegistered,
}

/// SHOWORIGIN_V rejection (ASN-0077 WF_V/O13) — reject, never clip; each
/// inadmissibility carries its own variant so M10/clients can localize the
/// cause ("wrong-depth span" is never conflated with "unbound positions").
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum OriginError {
    /// The document is not a registered document (WF_V(i)'s `d ∈ Σ.E_doc`).
    DocNotRegistered,
    /// WF_V(ii/iv): the span fails span well-formedness.
    MalformedSpan(SpanFault),
    /// The span's start subspace is ∉ {s_C, s_L} — distinct from a real but
    /// empty subspace.
    NoSuchSubspace,
    /// WF_V(iii): a real subspace (s_C or s_L) with no occupied positions.
    EmptySubspace,
    /// WF_V(v): span depth ≠ the subspace common depth `m_S ≡ 2`
    /// (`#start ≥ 3`) — decided by M5's own span reader (`as_ordinal_vspan`),
    /// the shape its `resolve` serves.
    DepthIncompatible,
    /// WF_V(vi): a depth-2 span naming positions not all currently bound.
    RangeNotPresent,
}

/// SHOWDELETIONS rejection (ASN-0075): both documents must be registered;
/// carries the offending document (`d_a` is checked first).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum DeletionsError {
    DocNotRegistered(Address),
}

/// COMPARE rejection (ASN-0122): every SPAN fault carries an unambiguous
/// `(operand, region, span-index)` — FINDDOCSCONTAINING's `(region, index)`
/// plus the operand tag; the registry fault carries the offending document
/// instead, which locates it just as unambiguously. Per span, the
/// content-subspace residence check runs BEFORE the well-formedness gate.
///
/// `TooManyBlocks` and `TooManyPairs` are the budget refusals, and name
/// nothing the gate faults — only the request's size. `TooManyBlocks` names
/// the operand it refuses and the budget it refuses at — the operand budget,
/// on either of its two counts, though not which of them this refusal
/// crossed; `TooManyPairs` names the pair budget. So a client learns which
/// operand, or the report, to narrow, and the numbers to size it against.
///
/// The last two are the paged form's own ([`Query::compare_page`]), raised
/// of a continuation alone: `PageMoved` where the state its pages are of has
/// moved, and `BadContinuation` where its go-on names nothing the operands
/// hold. M8's paged reads refuse a continuation under the same two
/// meanings, and M10 lowers each pair to one code.
///
/// [`Query::compare_page`]: crate::Query::compare_page
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum CompareError {
    DocNotRegistered(Address),
    NotContentSubspace {
        operand: Operand,
        region: usize,
        index: usize,
    },
    MalformedSpan {
        operand: Operand,
        region: usize,
        index: usize,
        fault: SpanFault,
    },
    /// The operand's resolution exceeds [`MAX_COMPARE_OPERAND_BLOCKS`] on
    /// either of its two counts: more spans handed to M5 — one resolution
    /// apiece, whatever it yields — refused before its first span is walked,
    /// by every form; or, at the whole forms alone, more blocks built than
    /// one page holds (crate doc, *What M6 refuses for size*), refused as
    /// the operand resolves and before the join runs, with ρ₁ resolved
    /// first. The paged form is never refused for the blocks: it answers
    /// them a page at a time.
    TooManyBlocks { operand: Operand },
    /// The join runs to more than [`MAX_COMPARE_PAIRS`] correspondences. The
    /// operand budget cannot see this one: two small operands resolving to the
    /// same I-address fan out to their product, and no page divides it.
    TooManyPairs,
    /// A continuation names a state its operands have left: an arrangement
    /// one of them reads has changed since the first page — a draft written,
    /// a version landed that a region's readers float to, a deposit on a
    /// member — so the pages read and the page asked for would be of two
    /// states. It carries the document whose arrangement moved. Nothing is
    /// answered, and the same continuation never will be, a position only
    /// rising: the read that is answered is begun again from its first page.
    PageMoved(Address),
    /// A continuation's go-on names no place in its operand, or an
    /// arrangement that is not the one read there: it continues no page of
    /// these operands.
    BadContinuation,
}

/// FINDDOCSCONTAINING rejection (ASN-0124): every named document must be
/// registered and every region span well-formed; a malformed span is a typed
/// rejection, never a silent under-resolution that drops containers
/// (FD-COMPLETE).
///
/// The last is the budget refusal, and the only rejection here that names
/// nothing the gate faults — only the request's size. It names the budget
/// it refuses at — the coverage budget, on either of its two counts, though
/// not which of them this refusal crossed: a client
/// learns the number to size its next request against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum FindError {
    DocNotRegistered(Address),
    MalformedSpan {
        region: usize,
        index: usize,
        fault: SpanFault,
    },
    /// The request's resolution exceeds [`MAX_FIND_COVERAGE_SPANS`] on either
    /// of its two counts: more spans handed to M5 — one resolution apiece,
    /// whatever it yields — or more coverage spans produced, than the budget
    /// (crate doc,
    /// *What M6 refuses for size*). That is the one factor of this operation's
    /// cost that the request owns, and the multiplier it applies to two
    /// world-sized scans. Refused BEFORE the candidate scan runs; a refusal,
    /// never a truncation, so FD-COMPLETE holds verbatim for every request
    /// answered.
    TooMuchCoverage,
}

impl fmt::Display for SpanFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SpanFault::NotOrdinalLevel => {
                "span width does not act at its deepest component (not ordinal-level)"
            }
            SpanFault::NotLevelUniform => "span start and width lengths differ (not level-uniform)",
            SpanFault::StartNotZeroFree => "span start carries a zero component (not zero-free)",
            SpanFault::StartTooShallow => "span start has fewer than 2 components (#start < 2)",
        })
    }
}
impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Operand::First => "first spec-set (ρ₁)",
            Operand::Second => "second spec-set (ρ₂)",
        })
    }
}

impl fmt::Display for RetrieveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RetrieveError::DocNotRegistered(d) => {
                write!(f, "retrieve_v: {d} is not a registered document")
            }
            RetrieveError::MalformedSpec { index, fault } => {
                write!(f, "retrieve_v: spec {index} is malformed: {fault}")
            }
            RetrieveError::TooManyItems { budget, fits } => write!(
                f,
                "retrieve_v: the delivery passes its budget of {budget}, which lets by the \
                 first {fits} of the positions named; ask for that many, or for fewer"
            ),
        }
    }
}
impl Error for RetrieveError {}

impl fmt::Display for LinesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinesError::DocNotRegistered => {
                f.write_str("line_numbers: doc is not a registered document")
            }
            LinesError::NotContentSubspace { index } => write!(
                f,
                "line_numbers: position {index} is not in the content subspace"
            ),
            LinesError::RangeNotPresent { index } => write!(
                f,
                "line_numbers: position {index} lies outside the document's positions and \
                 the one past its end (never clipped)"
            ),
            LinesError::TooManyItems => write!(
                f,
                "line_numbers: the document holds more than {MAX_WALK_STEPS} content ispans, \
                 the most one line read walks; ask a version of fewer ispans"
            ),
        }
    }
}
impl Error for LinesError {}

impl fmt::Display for ExtentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ExtentError::DocNotRegistered => {
                "doc_vspan/doc_vspanset: doc is not a registered document"
            }
        })
    }
}
impl Error for ExtentError {}

impl fmt::Display for OriginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OriginError::DocNotRegistered => {
                f.write_str("show_origin_v: doc is not a registered document")
            }
            OriginError::MalformedSpan(fault) => {
                write!(f, "show_origin_v: span is malformed: {fault}")
            }
            OriginError::NoSuchSubspace => f.write_str(
                "show_origin_v: the span's start subspace is neither content nor link",
            ),
            OriginError::EmptySubspace => {
                f.write_str("show_origin_v: the named subspace has no occupied positions")
            }
            OriginError::DepthIncompatible => f.write_str(
                "show_origin_v: span depth must equal the subspace common depth (#start = 2)",
            ),
            OriginError::RangeNotPresent => f.write_str(
                "show_origin_v: the span names positions not all currently bound (never clipped)",
            ),
        }
    }
}
impl Error for OriginError {}

impl fmt::Display for DeletionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeletionsError::DocNotRegistered(d) => {
                write!(f, "show_deletions: {d} is not a registered document")
            }
        }
    }
}
impl Error for DeletionsError {}

impl fmt::Display for CompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompareError::DocNotRegistered(d) => {
                write!(f, "compare: {d} is not a registered document")
            }
            CompareError::NotContentSubspace {
                operand,
                region,
                index,
            } => write!(
                f,
                "compare: {operand} region {region} span {index} does not start in the content subspace"
            ),
            CompareError::MalformedSpan {
                operand,
                region,
                index,
                fault,
            } => write!(
                f,
                "compare: {operand} region {region} span {index} is malformed: {fault}"
            ),
            CompareError::TooManyBlocks { operand } => write!(
                f,
                "compare: {operand} resolves past the operand budget of \
                 {MAX_COMPARE_OPERAND_BLOCKS} spans or {MAX_COMPARE_OPERAND_BLOCKS} blocks \
                 (MAX_COMPARE_OPERAND_BLOCKS); narrow its spans or split the request"
            ),
            CompareError::TooManyPairs => write!(
                f,
                "compare: the join ispans past the pair budget of {MAX_COMPARE_PAIRS} \
                 correspondences (MAX_COMPARE_PAIRS); narrow the two operands"
            ),
            CompareError::PageMoved(d) => write!(
                f,
                "compare: the arrangement {d} reads has changed since the continuation's first page"
            ),
            CompareError::BadContinuation => {
                write!(f, "compare: the continuation's go-on names no page of these operands")
            }
        }
    }
}
impl Error for CompareError {}

impl fmt::Display for FindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FindError::DocNotRegistered(d) => {
                write!(f, "find_docs_containing: {d} is not a registered document")
            }
            FindError::MalformedSpan {
                region,
                index,
                fault,
            } => write!(
                f,
                "find_docs_containing: region {region} span {index} is malformed: {fault}"
            ),
            FindError::TooMuchCoverage => write!(
                f,
                "find_docs_containing: the request resolves past the coverage budget of \
                 {MAX_FIND_COVERAGE_SPANS} spans or {MAX_FIND_COVERAGE_SPANS} coverage spans \
                 (MAX_FIND_COVERAGE_SPANS); narrow its spans or split the request"
            ),
        }
    }
}
impl Error for FindError {}