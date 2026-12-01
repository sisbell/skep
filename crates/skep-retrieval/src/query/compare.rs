//! §D COMPARE / SHOWRELATIONOF2VERSIONS (ASN-0122) — an interval equi-join on
//! I-address, complete under fan-out. The contract is a relational join keyed
//! on **address equality, never value** — so COMPARE never opens M4. Three
//! phases: resolve each spec-set to the blocks of its operand region,
//! interval-join on the I-axis with cross-product on overlap (X12 R2
//! completeness; the cross-product is `corr`'s own comprehension over
//! `P × Q`), sort into one deterministic presentation (X12 R3; R4's canonical
//! maximal form NOT required — v1 ships the finer-than-maximal per-overlap
//! report, fully conforming under R1–R3).
//!
//! The join is a SWEEP of the two block lists in I-order: its work is their
//! sort and the pairs it reports, never their product. And the read answers
//! IN PAGES: an operand resolves [`MAX_COMPARE_OPERAND_BLOCKS`] blocks a
//! call, so a call's work is two pages' sort and their pairs, and operands
//! past a page are more calls ([`Query::compare_page`]), each a page of one
//! against a page of the other, held to one state. What one call REPORTS is
//! held to [`MAX_COMPARE_PAIRS`], a refusal rather than a truncation: a
//! fan-out is the content's repetition, which no page divides.

use std::cmp;

use num_traits::{CheckedSub, One, Zero};
use skep_address::{ordinal, Address, Nat, Span, Tumbler};
use skep_arrangement::{as_ordinal_vspan, ordinal_vspan, reading_surface, Ispan, M5State, VPos};
use skep_kernel::Seq;

use skep_namespace::M3State;

use super::{Query, RetrievalWorld};
use crate::budget::{
    Count, OverBudget, MAX_COMPARE_OPERAND_BLOCKS, MAX_COMPARE_PAIRS,
};
use crate::error::{CompareError, Operand};
use crate::types::{CompareGoOn, ComparePage, CompareRegion, CompareReport, CorrPair, OperandGoOn, RegionSpec};
use crate::vspan::{gate_vspan, Subspace};

impl<W: RetrievalWorld> Query<'_, W> {
    /// COMPARE (ASN-0122): two content-subspace spec-sets `ρ₁, ρ₂`, each a set
    /// of [`RegionSpec`]s — ASN-0122's `(dᵢ, Sᵢ)`; reports address-equal
    /// correspondences (X1/X2 — value-blind, NEVER opens M4), complete under
    /// fan-out (X12 R2), in one deterministic presentation (X12 R3); in each
    /// pair, slot 1 ⇐ ρ₁ and slot 2 ⇐ ρ₂.
    ///
    /// A spec-set denotes its OPERAND REGION `R_Σ(ρᵢ)` — each span clipped
    /// against the document's current content arrangement — and that region
    /// is what the join runs over. Every reported pair is confined to the two
    /// operand regions `R_Σ(ρ₁) × R_Σ(ρ₂)` (X12 R1), and a span that clips to
    /// nothing contributes to neither. (Each `RegionSpec` is itself a region
    /// in ASN-0124's sense — what a fault coordinate's `region` counts; see
    /// its card for the two words.)
    ///
    /// Each region resolves through its document's READING SURFACE (crate
    /// doc, *Which arrangement an operation answers from*), asked as each
    /// region resolves; the gate runs on the address named, and the feet
    /// still NAME the document the caller asked about while the positions
    /// they carry are the surface's. [`Query::compare_named`] is the form
    /// that reads a region as named instead.
    ///
    /// Whole for two readable arguments (PUB-6.15): correspondences whose
    /// shared content originates in an unreadable document are INCLUDED; no
    /// predicate is threaded, the two spec-sets' documents being M10's
    /// pre-dispatch consult.
    ///
    /// Gate, per operand: each region's doc registered, each span
    /// content-subspace-started (`NotContentSubspace`) and well-formed
    /// (`MalformedSpan`), every span fault located by an unambiguous
    /// `(operand, region, span-index)`. A well-formed depth-incompatible span
    /// passes and contributes nothing to its operand's region
    /// (consulting-state — success, X12), though it counts toward its
    /// operand's span count like any span;
    /// overlapping/repeated windows within one operand are redundant, not
    /// wrong (⟦Γ⟧ is a set-union; duplicates collapse denotationally and the
    /// presentation lists them in its one order).
    ///
    /// WHICH REFUSAL SPEAKS. The gate checks ρ₁'s regions and their spans in
    /// submitted order, then ρ₂'s, and reports the FIRST fault whatever its
    /// kind — so `(operand, region, index)` promises that everything listed
    /// before it is clean. BOTH operands are gated in FULL before either is
    /// resolved, so a gate fault always outranks a budget refusal: a client
    /// told `TooManyBlocks { operand: First }` knows ρ₂ was examined too and
    /// found well-formed.
    ///
    /// THE WHOLE REPORT, OR A REFUSAL. This form answers the whole report in
    /// one call, which it can where each operand resolves within one page:
    /// [`MAX_COMPARE_OPERAND_BLOCKS`] blocks. An operand past it is refused
    /// `TooManyBlocks` — as it resolves, before the join runs, ρ₁ resolved
    /// first — and is answered by the paged form, [`Query::compare_page`],
    /// whose pages together are this report. The same refusal answers an
    /// operand NAMING more spans than that number, one resolution apiece
    /// whatever it yields, before its first span is walked (crate doc, *What
    /// M6 refuses for size*). The report is held to the pair budget,
    /// [`MAX_COMPARE_PAIRS`] correspondences (`TooManyPairs`, refused AS THE
    /// PAIRS ARE PRODUCED, so an over-budget fan-out stops accumulating rather
    /// than being built and then measured).
    ///
    /// COST. Each operand's resolution reads the ispans its spans yield, each
    /// span reached by a descent of the ispan-list; the join sorts the two
    /// block lists by I-start and sweeps them once, so its work is
    /// `(|P| + |Q|) log (|P| + |Q|)` comparisons and a step a pair reported —
    /// never the product of the two lists; the presentation sorts the pairs.
    ///
    /// All are REFUSALS, never truncations: a request past any gets a typed
    /// rejection and no report, so X12 R1–R2 hold verbatim for every request
    /// COMPARE answers.
    pub fn compare(
        &self,
        rho1: &[RegionSpec],
        rho2: &[RegionSpec],
    ) -> Result<CompareReport, CompareError> {
        self.compare_whole(rho1, rho2)
    }

    /// Runs COMPARE with each region read where its flag says.
    ///
    /// It is [`Query::compare`] — the same gate, the same budgets, the same
    /// join and presentation, in the same order — save one thing: a region
    /// whose [`CompareRegion::own`] is set resolves against the arrangement of
    /// the address it names rather than its reading surface (the type's card
    /// says where the two part), and its
    /// blocks are that arrangement's ispans. An unset region reads exactly as
    /// `compare` reads it. The gate runs on the address named either way, so
    /// a flagged region of an unregistered document is refused as an
    /// unflagged one is.
    ///
    /// **One name, two arrangements.** A foot names the region's document
    /// whichever arrangement its position is in, so the slot is what tells a
    /// flagged region's feet from an unflagged one's. Across the two operands
    /// it does: a pair's first foot comes from `rho1`, its second from `rho2`.
    /// Within one operand it does not, and an operand naming one document
    /// both flagged and unflagged reports feet from two position spaces under
    /// one name — a caller wanting both of one document puts them in
    /// separate operands or separate requests.
    ///
    /// # Errors
    ///
    /// The refusals [`Query::compare`] states, in its order: the gate's, over
    /// `rho1` and then `rho2`, then [`CompareError::TooManyBlocks`] priced and
    /// counted against each region's own surface, then
    /// [`CompareError::TooManyPairs`].
    pub fn compare_named(
        &self,
        rho1: &[CompareRegion],
        rho2: &[CompareRegion],
    ) -> Result<CompareReport, CompareError> {
        self.compare_whole(rho1, rho2)
    }

    /// Runs one page of COMPARE: a page of each operand joined, and where
    /// the rest begins.
    ///
    /// It is [`Query::compare_named`]'s report answered a page at a time,
    /// never refused for the blocks its operands resolve. Each operand is
    /// read in its own order — its regions as submitted, each region's spans
    /// in order, each span's blocks in V-order — a page of at most
    /// [`MAX_COMPARE_OPERAND_BLOCKS`] blocks at a time, every block whole.
    /// One call joins one page of `rho1` against one page of `rho2`, and the
    /// calls walk the grid of them: every page of `rho2` against a page of
    /// `rho1`, `rho2` starting again from its first region at each new page
    /// of `rho1`. So two operands of `R₁` and `R₂` blocks are
    /// `⌈R₁ ÷ page⌉ × ⌈R₂ ÷ page⌉` calls, and an operand that fits one page
    /// is read whole at every call. Where both fit, the one call is the
    /// whole report and `next` is `None`, exactly as `compare_named` answers.
    ///
    /// **A continuation.** `cur` is the `next` of the page before, whole,
    /// with `rho1` and `rho2` AS FIRST SENT: one go-on an operand
    /// ([`OperandGoOn`]), naming the place in the operand its next page
    /// begins at. The reader cuts nothing.
    ///
    /// **One state.** Each region is read from its reading surface — or the
    /// address named, where its flag is set — settled anew at each call, and
    /// a continuation is answered only while every arrangement its operands
    /// read stands as the first page read it: each go-on carries the latest
    /// `arranged_at` among its operand's arrangements, and a draft written
    /// since, a version landed that a region's readers now float to, or a
    /// deposit on a member an operand reads moves it. The continuation is
    /// then refused [`CompareError::PageMoved`], nothing answered, and the
    /// read that is answered is begun again from its first page.
    ///
    /// **The pages are the report.** Each page's pairs are in the one
    /// presentation, and the pages' pairs together, sorted by the
    /// presentation's key, are the report [`Query::compare_named`] answers of
    /// the same operands at the same state, pair for pair: the pairs of two
    /// pages never repeat, a page being one rectangle of the grid, and the
    /// key orders pairs totally — two it does not separate are the same
    /// pair — so the listing is one whatever pages it was read in
    /// ([`CompareReport::of_pages`]).
    ///
    /// # Errors
    ///
    /// In this order, the first that holds answering:
    ///
    /// 1. The gate's refusals, over `rho1` and then `rho2`, as
    ///    [`Query::compare`] states them.
    /// 2. [`CompareError::TooManyBlocks`] for an operand NAMING more spans
    ///    than [`MAX_COMPARE_OPERAND_BLOCKS`], before any span is walked. No
    ///    operand is refused for the blocks it resolves.
    /// 3. For a continuation, [`CompareError::PageMoved`] where an
    ///    arrangement an operand reads has changed since the first page,
    ///    naming its document; then [`CompareError::BadContinuation`] where
    ///    a go-on names no place in its operand, or an arrangement that is
    ///    not the one read there.
    /// 4. [`CompareError::TooManyPairs`] where the call's two pages report
    ///    more than [`MAX_COMPARE_PAIRS`] correspondences.
    pub fn compare_page(
        &self,
        rho1: &[CompareRegion],
        rho2: &[CompareRegion],
        cur: Option<&CompareGoOn>,
    ) -> Result<ComparePage, CompareError> {
        self.compare_page_of(rho1, rho2, cur, MAX_COMPARE_OPERAND_BLOCKS)
    }

    /// Runs one page of COMPARE at a page of at most `blocks` blocks an
    /// operand.
    ///
    /// It is [`Query::compare_page`] with a smaller page: `blocks` held to
    /// at least one and at most [`MAX_COMPARE_OPERAND_BLOCKS`], the page
    /// that read takes. Everything else is that read's — its gate, its
    /// refusals and their order, its go-ons, which name places and no page
    /// size, so a read may be continued at another. It stands for the
    /// suites, which read a small surface in many pages by it; no transport
    /// serves it.
    ///
    /// # Errors
    ///
    /// [`Query::compare_page`]'s, in its order.
    #[doc(hidden)]
    pub fn compare_page_within(
        &self,
        rho1: &[CompareRegion],
        rho2: &[CompareRegion],
        cur: Option<&CompareGoOn>,
        blocks: usize,
    ) -> Result<ComparePage, CompareError> {
        self.compare_page_of(rho1, rho2, cur, blocks.clamp(1, MAX_COMPARE_OPERAND_BLOCKS))
    }

    /// Runs COMPARE whole over two operands of one region form: the one body
    /// both whole forms run, so their gate, budgets and order cannot come
    /// apart — the paged form's first page, refused where a page is not the
    /// whole.
    fn compare_whole<R: OperandRegion>(
        &self,
        rho1: &[R],
        rho2: &[R],
    ) -> Result<CompareReport, CompareError> {
        let w = self.0.world();
        let (m3, m5) = (w.m3(), w.m5());
        // BOTH operands whole, before either resolves.
        gate_spec_set(m3, Operand::First, rho1)?;
        gate_spec_set(m3, Operand::Second, rho2)?;
        // p = R_Σ(ρ₁), q = R_Σ(ρ₂), as blocks — each region against the
        // surface it reads, each operand within the operand budget on both
        // its counts, ρ₁ counted and resolved before ρ₂ is counted.
        let whole = |operand, regions| {
            count_spans(operand, regions)?;
            match resolve_page(m3, m5, regions, &Nat::one(), MAX_COMPARE_OPERAND_BLOCKS) {
                OperandPage { blocks, rest: None } => Ok(blocks),
                OperandPage { rest: Some(_), .. } => Err(CompareError::TooManyBlocks { operand }),
            }
        };
        let p = whole(Operand::First, rho1)?;
        let q = whole(Operand::Second, rho2)?;
        // Cross-product per overlap (`corr` is a comprehension over `P × Q`),
        // within the pair budget.
        let pairs = interval_join(&p, &q).map_err(|OverBudget| CompareError::TooManyPairs)?;
        Ok(CompareReport(deterministic_presentation(pairs))) // R1–R3 (X12)
    }

    /// Runs one page of COMPARE at a page of `most` blocks an operand: the
    /// body [`Query::compare_page`] runs at the operand budget.
    fn compare_page_of<R: OperandRegion>(
        &self,
        rho1: &[R],
        rho2: &[R],
        cur: Option<&CompareGoOn>,
        most: usize,
    ) -> Result<ComparePage, CompareError> {
        let w = self.0.world();
        let (m3, m5) = (w.m3(), w.m5());
        // Every check of the REQUEST, ahead of any span walked: both
        // operands gated whole, then the spans each names.
        gate_spec_set(m3, Operand::First, rho1)?;
        gate_spec_set(m3, Operand::Second, rho2)?;
        count_spans(Operand::First, rho1)?;
        count_spans(Operand::Second, rho2)?;
        // Each operand's state, and where its page begins.
        let (state1, state2) = (latest(m3, m5, rho1), latest(m3, m5, rho2));
        let one = Nat::one();
        let (at1, at2) = match cur {
            None => (&one, &one),
            Some(cur) => {
                for (regions, go_on, state) in [(rho1, &cur.rho1, state1), (rho2, &cur.rho2, state2)] {
                    if state != go_on.arranged_at {
                        return Err(CompareError::PageMoved(moved(m3, m5, regions, go_on)));
                    }
                }
                for (regions, go_on) in [(rho1, &cur.rho1), (rho2, &cur.rho2)] {
                    if surface_at(m3, regions, &go_on.at) != Some(go_on.surface.clone()) {
                        return Err(CompareError::BadContinuation);
                    }
                }
                (&cur.rho1.at, &cur.rho2.at)
            }
        };
        let p = resolve_page(m3, m5, rho1, at1, most);
        let q = resolve_page(m3, m5, rho2, at2, most);
        let pairs = interval_join(&p.blocks, &q.blocks).map_err(|OverBudget| CompareError::TooManyPairs)?;
        let rep = CompareReport(deterministic_presentation(pairs));
        // The grid's next cell: the next page of ρ₂ against this page of ρ₁,
        // and past ρ₂'s last, ρ₂ from its start against ρ₁'s next. An
        // operand that resolved nothing joins nothing at any page, so the
        // read ends with it.
        let go_on = |regions: &[R], at: Nat, state| {
            surface_at(m3, regions, &at).map(|surface| OperandGoOn { at, surface, arranged_at: state })
        };
        let next = if p.blocks.is_empty() || q.blocks.is_empty() {
            None
        } else {
            match (q.rest, p.rest) {
                (Some(rest), _) => go_on(rho1, at1.clone(), state1).zip(go_on(rho2, rest, state2)),
                (None, Some(rest)) => go_on(rho1, rest, state1).zip(go_on(rho2, Nat::one(), state2)),
                (None, None) => None,
            }
        };
        Ok(ComparePage { rep, next: next.map(|(rho1, rho2)| CompareGoOn { rho1, rho2 }) })
    }
}

/// One region of a COMPARE operand as the walk reads it: the region named,
/// and the arrangement its spans resolve against.
///
/// A [`RegionSpec`] reads its document's reading surface, as every region of
/// [`Query::compare`] does; a [`CompareRegion`] reads that, or the address
/// named where its `own` is set. [`resolve_page`] asks
/// [`OperandRegion::surface`] of each region it consumes, so the choice
/// between the two is made in this one place.
trait OperandRegion {
    /// Returns the region named: its document and its spans.
    fn named(&self) -> &RegionSpec;

    /// Returns the arrangement this region's spans resolve against.
    ///
    /// **Precondition.** The region's document is registered (PUB-6.37):
    /// [`reading_surface`] is contracted to registered documents and is total
    /// rather than panicking, so an ungated region would resolve against its
    /// own arrangement and answer.
    fn surface(&self, m3: &M3State) -> Address;
}

/// A plain region reads its document's reading surface (PUB-2.49).
impl OperandRegion for RegionSpec {
    fn named(&self) -> &RegionSpec {
        self
    }

    fn surface(&self, m3: &M3State) -> Address {
        reading_surface(m3, &self.doc)
    }
}

/// A flagged region reads the address named; an unflagged one, as a plain
/// region reads.
impl OperandRegion for CompareRegion {
    fn named(&self) -> &RegionSpec {
        &self.region
    }

    fn surface(&self, m3: &M3State) -> Address {
        if self.own {
            self.region.doc.clone()
        } else {
            self.region.surface(m3)
        }
    }
}

/// Counts the spans an operand NAMES against the operand budget: one
/// resolution apiece, whatever it yields, refused before the operand's
/// first span is walked ([`MAX_COMPARE_OPERAND_BLOCKS`]' card).
///
/// # Errors
///
/// [`CompareError::TooManyBlocks`] for an operand naming more spans than
/// [`MAX_COMPARE_OPERAND_BLOCKS`].
fn count_spans<R: OperandRegion>(operand: Operand, regions: &[R]) -> Result<(), CompareError> {
    let mut spans_handed = Count::against(MAX_COMPARE_OPERAND_BLOCKS);
    for region in regions {
        spans_handed
            .admit(region.named().spans.len())
            .map_err(|OverBudget| CompareError::TooManyBlocks { operand })?;
    }
    Ok(())
}

/// One operand's admissibility: every region's doc registered, every span
/// content-subspace-started and well-formed, faults located by
/// `(operand, region, span-index)`.
///
/// Checks the regions and their spans in SUBMITTED ORDER and returns at the
/// first fault whatever its kind, which is what makes the triple locate
/// anything: it names a span before which everything listed is clean. Per span
/// the residence check runs BEFORE [`gate_vspan`] — a link-started span that
/// is also malformed reports `NotContentSubspace` — because a request naming
/// the wrong subspace is a different request, not a malformed one.
///
/// Content residence is COMPARE's own clause (ASN-0122 spec-sets are
/// content-subspace), rejected loudly rather than resolved to nothing: a span
/// that merely DENOTES link positions from a content start is always legal,
/// and `resolve` clips it.
fn gate_spec_set<R: OperandRegion>(
    m3: &M3State,
    operand: Operand,
    regions: &[R],
) -> Result<(), CompareError> {
    for (region, r) in regions.iter().map(OperandRegion::named).enumerate() {
        if !m3.is_registered_document(&r.doc) {
            return Err(CompareError::DocNotRegistered(r.doc.clone()));
        }
        for (index, span) in r.spans.iter().enumerate() {
            if Subspace::of_span(span) != Some(Subspace::Content) {
                return Err(CompareError::NotContentSubspace {
                    operand,
                    region,
                    index,
                });
            }
            gate_vspan(span).map_err(|fault| CompareError::MalformedSpan {
                operand,
                region,
                index,
                fault,
            })?;
        }
    }
    Ok(())
}

/// Transient per-query working row for COMPARE: built by [`resolve_page`],
/// consumed by [`overlap_pair`]/[`interval_join`]; dropped at return. One
/// block per resolved ispan of one region's span — the ispan as M5 handed it
/// over, plus where the block's first position sits in its document's V-space
/// and one I-step past its last position.
///
/// A block REFERS TO the document of the region that named it, which outlives
/// every block built from it, so the row borrows what it only reads and owns
/// only what it computed. The join builds one block per resolved ispan BEFORE it
/// emits anything, so an owned document here would be one `Address` clone per
/// block — paid in full by a query whose two operand regions share nothing
/// and report no pairs at all.
#[derive(Debug)]
struct Block<'a> {
    doc: &'a Address,
    v_start: VPos,
    ispan: Ispan,
    /// One I-step past the block: the ispan's own exclusive reach, which is all
    /// the half-open `start < reach` compare needs. A `Tumbler` endpoint,
    /// because no `Address` invariant is consumed by a comparison.
    ///
    /// Stored rather than derived per comparison, because the join asks for
    /// it at every block it meets while this one is open: deriving it is a
    /// fresh `Vec<BigUint>` with a `BigUint` clone per component, so a block
    /// whose reach is computed on demand pays an allocation a comparison
    /// where one suffices.
    reach: Tumbler,
}

impl<'a> Block<'a> {
    /// One block over one resolved ispan, with its reach taken once —
    /// [`Ispan::reach`], the ispan's own exclusive I-end.
    fn new(doc: &'a Address, v_start: VPos, ispan: Ispan) -> Block<'a> {
        let reach = ispan.reach();
        Block {
            doc,
            v_start,
            ispan,
            reach,
        }
    }

    /// The block's inclusive I-start, borrowed — the ispan's own, unpacked to
    /// the `Tumbler` a comparison consumes. Paired with the stored `reach` so
    /// the block answers for BOTH its endpoints and the overlap guard reads as
    /// the half-open interval it is.
    fn i_start(&self) -> &Tumbler {
        self.ispan.i_start().tumbler()
    }

    /// The FOOT this block contributes at the I-address `i` — X11's word for
    /// one side of a correspondence, `(document, position)`: the block's own
    /// document, and its `v_start` advanced by `i`'s offset from its own
    /// I-start. A foot comes WHOLE from the block it belongs to, so its
    /// document and its position can never be drawn from different blocks, and
    /// the inter-block I-gap of a cross-document pair can never leak into the
    /// other block's V-coordinate (X12 R1 soundness: both feet must resolve to
    /// the shared address).
    ///
    /// REQUIRES `i` inside this block's I-interval — the co-chain
    /// precondition [`ordinal_gap`] states, discharged by [`overlap_pair`]'s
    /// overlap guard before it asks.
    fn foot_at(&self, i: &Tumbler) -> (Address, VPos) {
        (
            self.doc.clone(),
            VPos {
                subspace: self.v_start.subspace.clone(),
                ordinal: &self.v_start.ordinal + &ordinal_gap(i, self.i_start()),
            },
        )
    }
}

/// One page of an operand: its blocks, and where the operand's rest begins.
struct OperandPage<'a> {
    /// The page's blocks, in the operand's order.
    blocks: Vec<Block<'a>>,
    /// The place in the operand the first block not read stands at
    /// ([`OperandGoOn::at`]'s count), `None` where the page read the
    /// operand's last block.
    rest: Option<Nat>,
}

/// The spans an operand names, in its order, each beside the arrangement its
/// region reads and the count of positions the operand holds ahead of it:
/// the one walk [`resolve_page`], [`surface_at`] and the state reads make of
/// an operand, so a place in it means one thing to all of them.
///
/// A span M5's shape reader declines — well-formed but depth-incompatible,
/// `#start ≥ 3` — names no position and is passed: it resolves no ispan, as
/// the resolution would have yielded none for it.
fn named_spans<'a, R: OperandRegion>(
    m3: &'a M3State,
    regions: &'a [R],
) -> impl Iterator<Item = NamedSpan<'a>> + 'a {
    let mut before = Nat::zero();
    regions.iter().flat_map(move |region| {
        let surface = region.surface(m3);
        let r = region.named();
        r.spans.iter().filter_map(as_ordinal_vspan).map(move |shape| (&r.doc, surface.clone(), shape)).collect::<Vec<_>>()
    }).map(move |(doc, surface, shape)| {
        let named = NamedSpan { doc, surface, subspace: shape.subspace, ordinal: shape.ordinal, count: shape.count, before: before.clone() };
        before += shape.count;
        named
    })
}

/// One span of an operand as [`named_spans`] hands it over.
struct NamedSpan<'a> {
    /// The document of the region that named the span: a foot's document.
    doc: &'a Address,
    /// The arrangement the region reads.
    surface: Address,
    subspace: &'a Nat,
    /// The span's first ordinal, and the positions it names.
    ordinal: &'a Nat,
    count: &'a Nat,
    /// The positions the operand's spans ahead of this one name.
    before: Nat,
}

/// Returns the arrangement read at place `at` of an operand: the surface of
/// the region whose span holds the operand's `at`-th named position, counted
/// from 1; `None` where the operand names fewer.
fn surface_at<R: OperandRegion>(m3: &M3State, regions: &[R], at: &Nat) -> Option<Address> {
    if at.is_zero() {
        return None;
    }
    named_spans(m3, regions).find(|span| *at <= &span.before + span.count).map(|span| span.surface)
}

/// Returns the latest `arranged_at` among the arrangements an operand's
/// regions read: the operand's state, which every write to one of them —
/// and every landing that moves a region's readers to a new member —
/// carries past the value it had.
fn latest<R: OperandRegion>(m3: &M3State, m5: &M5State, regions: &[R]) -> Option<Seq> {
    regions.iter().filter_map(|region| m5.arranged_at(&region.surface(m3))).max()
}

/// Returns the document a moved continuation names: the first region's
/// whose arrangement stands past the go-on's state, or, where none does,
/// the one read at the go-on's place.
fn moved<R: OperandRegion>(m3: &M3State, m5: &M5State, regions: &[R], go_on: &OperandGoOn) -> Address {
    regions
        .iter()
        .find(|region| m5.arranged_at(&region.surface(m3)) > go_on.arranged_at)
        .or(regions.first())
        .map_or_else(|| go_on.surface.clone(), |region| region.named().doc.clone())
}

/// One page of the operand region a spec-set denotes, as blocks: the blocks
/// from place `at` of the operand on, at most `most` of them, each ispan's
/// V-start reconstructed by accumulation, and the place the first block not
/// read stands at.
///
/// The operand's places are the positions its spans name, end to end in its
/// order and counted from 1 ([`named_spans`]), so `at` falls in one span, at
/// one V-ordinal of it, and the page begins there: that span's rest is
/// resolved, then the spans after it, until the page holds `most` blocks and
/// a block more is met. The walk pulls M5's lazy `iter_resolve`, so the
/// block past the page is met before the next is built, and what a page
/// holds live is its blocks and that one.
///
/// REQUIRES A GATED SPEC-SET: every region's document REGISTERED, and every
/// span content-subspace-started and `gate_vspan`-clean — which
/// [`gate_spec_set`] establishes before either form calls. THREE clauses of
/// that gate ride here.
///
/// The REGISTRY clause rides furthest: every other `reading_surface` call in
/// the crate sits in the body of the operation that gated, while the calls
/// this function makes through [`OperandRegion::surface`] float where
/// the gate ran. `reading_surface` is contracted to registered
/// documents (PUB-6.37) and is TOTAL rather than panicking, so an ungated
/// region would not stop here — it would resolve against its own arrangement
/// and answer.
///
/// The ZERO-FREE start puts `ordinal ≥ 1` at every span, so the cursor M6
/// opens at the span's own ordinal IS the resolution's `max(ordinal, 1)` and M6
/// carries no clamp of its own — relax zero-freedom and every foot of every
/// correspondence from an ordinal-0 span is off by one, with the assertion
/// below the only thing that would say so, and only in debug. And the
/// CONTENT-subspace start is ASN-0122's own restriction on what a spec-set
/// may name — the operand region this builds is a content region because the
/// gate admits nothing else.
///
/// The blocks borrow the REGIONS, not `m3` or `m5`: each carries a reference
/// to the document of the region that named it.
///
/// EACH REGION'S SURFACE IS ASKED HERE, of M3, at the point it is consumed
/// ([`OperandRegion::surface`]; crate doc, *Which arrangement
/// an operation answers from*): the arrangement RESOLVED is the surface's —
/// the region's reading surface, or the address named for a region read as
/// named — while the block's document — the foot a correspondence reports —
/// stays the one the region NAMED. The two are bound by the region they both
/// come from, so a region can be paired with no arrangement but its own: a
/// block whose `doc` is one document and whose ispans are another's — feet
/// naming one document with positions from another, the X12 R1 failure — is
/// not a thing this walk can build.
fn resolve_page<'a, R: OperandRegion>(
    m3: &'a M3State,
    m5: &M5State,
    regions: &'a [R],
    at: &Nat,
    most: usize,
) -> OperandPage<'a> {
    let mut blocks = Vec::new();
    for span in named_spans(m3, regions) {
        let reach = &span.before + span.count;
        if *at > reach {
            continue; // the span lies wholly ahead of the page
        }
        // The V-ordinal the page takes this span up at: its own start, or —
        // in the span `at` falls in — the ordinal of that place.
        let from = if *at > &span.before + Nat::one() { span.ordinal + (at - &span.before - Nat::one()) } else { span.ordinal.clone() };
        let left = span.ordinal + span.count - &from;
        let rest_of_span: Span = ordinal_vspan(VPos { subspace: span.subspace.clone(), ordinal: from.clone() }, left)
            .expect("a place inside a span leaves a position or more of it");
        // V-RECONSTRUCTION (load-bearing for X12-R1 soundness):
        // `iter_resolve` yields `resolve`'s ispans in `resolve`'s order, and
        // `resolve` PROMISES that they tile V contiguously from the first
        // ispan's `max(ordinal, 1)`, each next ispan beginning where the
        // previous one ends — which is precisely what lets this loop
        // recover every ispan's V-start by accumulating widths from the
        // span's own ordinal, with no V-gaps to skip and no second
        // question asked. That promise rests on D-SEQ★ (ASN-0047), a
        // subspace's arranged positions being its dense prefix, and D-SEQ★
        // is what the per-ispan assertion tripwires. Asserting on EVERY ispan
        // (not first-run-only) localizes a future M5 regression to the
        // EXACT mis-aligning ispan instead of letting a mid-document V-gap
        // slip past a first-run check and silently mis-set a later
        // block's `v_start`.
        let mut cursor = VPos { subspace: span.subspace.clone(), ordinal: from };
        for ispan in m5.iter_resolve(&span.surface, &rest_of_span) {
            if blocks.len() == most {
                // The place the block past the page stands at.
                let rest = &span.before + (&cursor.ordinal - span.ordinal) + Nat::one();
                return OperandPage { blocks, rest: Some(rest) };
            }
            debug_assert!(
                m5.point(&span.surface, &cursor).as_ref() == Some(ispan.i_start()),
                "D-SEQ★: each content ispan must begin at the V-cursor (gap-free tiling)"
            );
            let v_start = cursor.clone();
            cursor.ordinal += ispan.width();
            blocks.push(Block::new(span.doc, v_start, ispan));
        }
    }
    OperandPage { blocks, rest: None }
}

// ── COMPARE helpers ──
//
// CO-CHAIN PRECONDITION: `overlap_pair` calls `ordinal_gap` — directly, and
// through `Block::foot_at` — only AFTER the `start < reach` overlap guard,
// i.e. only on ispans whose I-intervals overlap. Overlapping content ispans lie on
// ONE content chain (shared origin sub-allocator ⇒ equal-length, equal prefix
// below the action point), so the ordinal subtraction is a TOTAL `Nat` op —
// no borrow, no underflow. Different-chain pairs have disjoint I-intervals
// and are rejected by the guard before any ordinal arithmetic runs.

/// Co-chain ⇒ `ordinal(hi) ≥ ordinal(lo)`, so the subtraction is total under
/// the precondition — and the `expect` names the lemma a violation would have
/// falsified, rather than surfacing as a bignum borrow panic from inside
/// `num-bigint` that says nothing about the argument.
fn ordinal_gap(hi: &Tumbler, lo: &Tumbler) -> Nat {
    ordinal(hi)
        .checked_sub(ordinal(lo))
        .expect("co-chain overlap ⇒ ordinal(hi) ≥ ordinal(lo)")
}

/// One correspondence per I-overlap of two blocks, or `None` when the
/// I-intervals are disjoint. The overlap is itself an I-interval, named the
/// way M1 names one: inclusive `start`, exclusive `reach`. Each FOOT is asked
/// whole of the block it belongs to ([`Block::foot_at`]), so both resolve to
/// the shared address `start` and slot `i` draws from operand `i` (X3).
///
/// Each endpoint is asked of the block that owns it — [`Block::i_start`] and
/// the reach it stores — and both stay BORROWED across the guard, so a pair
/// builds nothing before its two intervals are known to overlap.
fn overlap_pair(pb: &Block<'_>, qb: &Block<'_>) -> Option<CorrPair> {
    let start = cmp::max(pb.i_start(), qb.i_start());
    let reach = cmp::min(&pb.reach, &qb.reach);
    if start >= reach {
        return None; // disjoint I-intervals ⇒ no correspondence
    }
    // start < reach now discharges the co-chain precondition: every
    // ordinal_gap below is total.
    let (d1, u1) = pb.foot_at(start); // slot 1 ⇐ operand 1 (X3)
    let (d2, u2) = qb.foot_at(start); // slot 2 ⇐ operand 2
    Some(CorrPair {
        d1,
        u1,
        d2,
        u2,
        width: ordinal_gap(reach, start),
    })
}

/// The block join: EVERY I-overlap of a block of `p` with a block of `q`
/// (X12 R2 completeness: `corr_Σ(P, Q)` is the comprehension over the whole
/// rectangle `P × Q`, so an address in multiple P-blocks and/or Q-blocks
/// yields the full cross-product, never a lockstep merge), found by a SWEEP.
///
/// **The sweep.** The blocks of both lists are taken in order of their
/// I-starts, a block of `p` ahead of a block of `q` that starts with it.
/// Each list keeps the blocks OPEN at the point reached: those taken whose
/// reach lies past it. A block taken overlaps exactly the other list's open
/// blocks — each starts at or before it and reaches past its start — so it
/// is paired with each, and a block of the other list found closed is let
/// go there, never to be met again. The two orders are two sorts,
/// `|P| log |P| + |Q| log |Q|` comparisons; then every block is taken once,
/// and each open block met is a pair reported or a block let go, a block
/// let go once: `(|P| + |Q|) log (|P| + |Q|)` comparisons and a step a
/// pair, whatever the product of the two lists.
///
/// **The same pairs.** The pairs are the rectangle's, each once: two blocks
/// overlap exactly where the later-starting one finds the other open. They
/// are listed as the sweep finds them, which is no order of the report's:
/// the presentation orders pairs totally ([`deterministic_presentation`]),
/// so the report is one listing whatever order its pairs were found in.
/// The in-file tests hold the sweep to a walk of the rectangle, pair for
/// pair, and both to a per-position join on address that shares no step
/// with either.
///
/// `Err(OverBudget)` when the report would exceed [`MAX_COMPARE_PAIRS`]
/// correspondences, each pair admitted through a [`Count`] as it is found,
/// before any correspondence is built. That budget is on the REPORT, not on
/// the join's shape: the sweep changes how many candidate pairs are TESTED
/// and not how many are EMITTED, and it is the only budget that sees a
/// fan-out.
fn interval_join(p: &[Block<'_>], q: &[Block<'_>]) -> Result<Vec<CorrPair>, OverBudget> {
    let found = overlapping(p, q, &mut |_| {})?;
    Ok(found
        .into_iter()
        .map(|(pi, qi)| overlap_pair(&p[pi as usize], &q[qi as usize]).expect("the sweep pairs blocks whose I-intervals overlap"))
        .collect())
}

/// Returns the places `(i, j)` of every pair of blocks `p[i]`, `q[j]` whose
/// I-intervals overlap, each once, in the order the sweep finds them.
///
/// It is [`interval_join`]'s sweep, apart from the correspondences it
/// builds. `steps` is charged one for every comparison of two blocks'
/// bounds: each comparison of the two sorts, each of the merge that takes
/// the next block, and each open block met — the count the in-file tests
/// hold to the bound [`interval_join`] states.
///
/// # Errors
///
/// [`OverBudget`] where the pairs pass [`MAX_COMPARE_PAIRS`], at the pair
/// that would.
fn overlapping(p: &[Block<'_>], q: &[Block<'_>], steps: &mut impl FnMut(u64)) -> Result<Vec<(u32, u32)>, OverBudget> {
    // Each list's blocks by I-start. Which of two blocks starting together
    // is taken first changes no pair: each meets the same open blocks, and
    // every later block finds both open.
    let mut order = |blocks: &[Block<'_>]| -> Vec<u32> {
        let mut by_start: Vec<u32> = (0..blocks.len() as u32).collect();
        by_start.sort_unstable_by(|a, b| {
            steps(1);
            blocks[*a as usize].i_start().cmp(blocks[*b as usize].i_start())
        });
        by_start
    };
    let (p_order, q_order) = (order(p), order(q));
    let mut pairs_produced = Count::against(MAX_COMPARE_PAIRS);
    let mut found: Vec<(u32, u32)> = Vec::new();
    // The blocks of each list taken and not yet found closed.
    let (mut p_open, mut q_open): (Vec<u32>, Vec<u32>) = (Vec::new(), Vec::new());
    let (mut pn, mut qn) = (0usize, 0usize);
    while pn < p_order.len() || qn < q_order.len() {
        // The next block in I-order, a block of `p` first where two start
        // together: the later one then finds the earlier open.
        let take_p = match (p_order.get(pn), q_order.get(qn)) {
            (Some(pi), Some(qi)) => {
                steps(1);
                p[*pi as usize].i_start() <= q[*qi as usize].i_start()
            }
            (Some(_), None) => true,
            (None, _) => false,
        };
        if take_p {
            let pi = p_order[pn];
            pn += 1;
            let start = p[pi as usize].i_start();
            // Every open block of `q` reaching past this start overlaps it;
            // one that does not overlaps nothing still to come.
            let mut at = 0;
            while at < q_open.len() {
                steps(1);
                let qi = q_open[at];
                if q[qi as usize].reach <= *start {
                    q_open.swap_remove(at);
                } else {
                    pairs_produced.admit(1)?;
                    found.push((pi, qi));
                    at += 1;
                }
            }
            p_open.push(pi);
        } else {
            let qi = q_order[qn];
            qn += 1;
            let start = q[qi as usize].i_start();
            let mut at = 0;
            while at < p_open.len() {
                steps(1);
                let pi = p_open[at];
                if p[pi as usize].reach <= *start {
                    p_open.swap_remove(at);
                } else {
                    pairs_produced.admit(1)?;
                    found.push((pi, qi));
                    at += 1;
                }
            }
            q_open.push(qi);
        }
    }
    Ok(found)
}

/// The one presentation X12 R3 requires the implementation to fix, over the
/// complete+sound relation (R1/R2). NOT R4's canonical report, which is the
/// MAXIMAL pairs of X11 and is explicitly not required for conformance. Sort
/// lexicographically by `(d1, u1, d2, u2, width)` — the pair's own five
/// members — over a BORROWED key: the pair's components already carry the
/// order the comparison wants, so the sort builds nothing and clones
/// nothing. The adjacent-pair fold is the IDENTITY in v1 (a
/// finer-than-maximal, per-overlap report conforms — see [`fold_adjacent`]).
///
/// A TOTAL ORDER ON PAIRS: two pairs the key does not separate are the same
/// pair, member for member. So the listing is a function of the pairs alone
/// — whatever order the join found them in, and whatever pages they were
/// read in ([`CompareReport::of_pages`]) — and the sort need not be stable:
/// it is the in-place one, which asks no buffer the size of the report.
///
/// THE SECOND FOOT IS IN THE KEY BECAUSE OF FAN-OUT, which is X11's own
/// strictness clause — stated there of MAXIMAL pairs: two maximal pairs
/// sharing both starts would share their first element and coincide, and
/// sharing ONLY the first start "happens exactly under fan-out", where several
/// of X11's succ-chains (here, several pairs) land on one first foot — so the
/// second foot is what separates them, and a presentation keyed on the
/// first foot alone would leave a fanned-out report's order undetermined.
///
/// THE WIDTH IS IN THE KEY BECAUSE THIS FINER REPORT CAN REPEAT BOTH FEET:
/// two nested windows of one operand resolve to two blocks with one
/// V-start, and their pairs against a block of the other operand share all
/// four foot components and differ in width alone. Keyed on the feet, such
/// pairs would stand as the join happened to list them, and a report read
/// in pages has no such order to keep: two of them can stand on two pages
/// either way round. With the width last they are listed narrower first,
/// at every page size.
fn deterministic_presentation(mut pairs: Vec<CorrPair>) -> Vec<CorrPair> {
    pairs.sort_unstable_by(|a, b| corr_key(a).cmp(&corr_key(b)));
    fold_adjacent(pairs)
}

/// The five components X12 R3's presentation is keyed on, borrowed, each
/// ordering by its own type: the documents by `Address`'s `Ord`, which IS the
/// T1 tumbler order, each foot by `VPos`'s, which is the order of the
/// depth-2 tumbler `[subspace, ordinal]` it denotes, stated on `VPos`'s own
/// card, and the width as the natural it is.
fn corr_key(c: &CorrPair) -> (&Address, &VPos, &Address, &VPos, &Nat) {
    (&c.d1, &c.u1, &c.d2, &c.u2, &c.width)
}

impl CompareReport {
    /// Returns the report the pages of one paged COMPARE make together.
    ///
    /// `pages` are the reports of the pages [`Query::compare_page`]
    /// answered of one read, in any order. Their pairs together, sorted by
    /// the presentation's key, are the report [`Query::compare_named`]
    /// answers of the same operands at the same state, pair for pair: no
    /// pair stands in two pages, and the key orders pairs totally, so the
    /// listing is the same at every page size.
    ///
    /// The first page's list is the one the others' pairs are moved into
    /// and the sort runs in place, so a report of one page is that page's
    /// own list, copied nowhere.
    pub fn of_pages(pages: impl IntoIterator<Item = CompareReport>) -> CompareReport {
        let mut pairs: Vec<CorrPair> = Vec::new();
        for page in pages {
            if pairs.is_empty() {
                pairs = page.0;
            } else {
                pairs.extend(page.0);
            }
        }
        CompareReport(deterministic_presentation(pairs))
    }
}

/// Adjacent-pair folding is OPTIONAL — X12 R4 (maximal pairs) is NOT
/// required, and a per-overlap, finer-than-maximal report already satisfies
/// R1–R3. v1 ships the IDENTITY (no fold); the reference is therefore
/// complete, not an unimplemented stub. A builder wanting the X11 maximal
/// form merges SUCCESSOR-ADJACENT pairs here — pair₂'s two starts are the
/// unit-successors of pair₁'s two last positions, `u₂ = u₁ + n₁` on each
/// foot — into one wider pair. That is X11's whole condition: `succ` steps
/// both FEET by one V-position and asks only that the stepped element be in
/// the relation; it says nothing about the shared I-addresses, which X10(c)
/// lets be any sequence, so two abutting pairs merge whether or not their
/// ispans are consecutive. A pure presentation post-pass that never changes
/// ⟦Γ⟧. Implementing that merge is exactly what would make the output X11's
/// `CANON`, and only then would *canonical* be the right word for this step.
///
/// Landing that merge would leave every report EQUIVALENT to today's and
/// UNEQUAL to it — which is exactly what R4 licenses, conformance being
/// denotational. So a consumer that must survive a presentation change
/// compares denotations, not [`CompareReport`] values; `==` is the listing's.
fn fold_adjacent(pairs: Vec<CorrPair>) -> Vec<CorrPair> {
    pairs
}

#[cfg(test)]
mod tests;
