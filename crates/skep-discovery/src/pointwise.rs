//! §5 — pointwise projection & discoverability: `project` (ASN-0098 I→V into
//! the CONTENT subspace alone, through M5's level-class-safe `project`) and
//! `addressably_discoverable_from` (ASN-0098's LP12 discoverability, read over
//! BOTH subspaces and narrowed to ASN-0121/0132's addressable population,
//! `dom(L) ∖ nullified`). The two read the active view differently, and
//! deliberately:
//! `addressably_discoverable_from` conjoins `is_active`, while `project`
//! reports the recorded coverage M7's `followlink` hands over, retracted
//! links included.
//!
//! Both are DOC-GATED, as the region family is: `d` must be M3-registered,
//! and that is the first act of each — a registered `d` whose reading
//! surface arranges nothing yields a defined answer (∅ / `Ok(false)`), an
//! unregistered one yields `DocNotRegistered`, and drawing those apart is
//! the gate's whole purpose.
//! Each read states its own refusal order, since a call can be faulty in `d`
//! and in `a` at once and only one verdict speaks.
//!
//! Both answer IN PAGES over the stretch of `d` they are asked about: a
//! region, as the image's, and where the join past it would outrun its
//! budget, the page that fits and the go-on every paged read hands back
//! ([`crate::GoOn`]), its continuation held to the one check
//! ([`crate::image_page_on`] states it). Neither is refused for `d`'s
//! ispans: each page is sized by the budget its own join multiplies.
//!
//! Both read `d`'s READING SURFACE (HEAD-FLOAT — PUB-2.49, PUB-2.50,
//! PUB-2.53): M5's `reading_surface`, the one place the float is decided,
//! which [`crate::image_on`] routes the whole region family through as well.
//! So the pair answers about the arrangement a reader of `d` sees, and
//! `addressably_discoverable_from` agrees with the region family about which
//! links reach `d` — a link `findlinks_v` finds through `d` is one it calls
//! reachable — because both touch by M7's overlap with the ispans' I-extents;
//! `project` asks membership, and the crate header states the one shape where
//! that parts them. The document gate runs on the address named, ahead of the
//! float (PUB-6.37).
//!
//! Both take the caller's DOCUMENT predicate and apply the ABSENCE RULE
//! (PUB-6.6) — the home rule asked of `a`'s home: neither answer names a
//! link, so there is no result set to filter, and a link the reader may not
//! see is instead ABSENT as an argument.
//!
//! The per-link touch test here — M7's stab overlap restated over each span's
//! bounds, derived once — is M8's one pointwise span comparison: a
//! level-gate-free order relation, total on cross-length spans, categorically
//! distinct from the level-gated set algebra M8 avoids.

use std::borrow::Cow;

use skep_address::{Address, Span, SpanSet, Tumbler};
use skep_arrangement::Ispan;
use skep_kernel::Snapshot;
use skep_links::{EndView, SpanView};

use crate::budget::{MAX_ANSWER_SPANS, MAX_IMAGE_ISPANS, MAX_JOIN_STEPS};
use crate::home::home_readable;
use crate::image::{next_from, paged_surface, pull, PastBudget, Resolved, Stretch};
use crate::types::{DiscoverablePage, GoOn, ProjectPage, QueryError};
use crate::DiscoveryWorld;

/// Returns the most ispans one page of a join of `span_count` coverage
/// spans may read, or `None` where a single ispan's share is past
/// `max_product`.
///
/// The pair's one budget rule, held at both reads: a page is at most
/// [`MAX_IMAGE_ISPANS`] ispans, the number every page of ispans is held to,
/// and its product with the coverage — one step per (ispan, coverage span)
/// pair — at most `max_product`, since the coverage side is the link's and
/// an ispan count does not reach it. So the page is the lesser of the two,
/// `⌊max_product ÷ span_count⌋` where the coverage is the wider, and a
/// read is never refused for the ispans its region resolves: more of them
/// are more pages.
///
/// The two reads pass different caps: [`addressably_discoverable_from_on`]
/// the square, [`MAX_JOIN_STEPS`], and [`project_on`] the answer budget,
/// [`MAX_ANSWER_SPANS`]. [`MAX_IMAGE_ISPANS`] states why the square holds the
/// touch test, and [`MAX_ANSWER_SPANS`] why the answer budget holds the
/// projection. `None` is the one refusal left: a coverage of more spans
/// than the cap is past it against one ispan, and no page of it fits.
///
/// **Precondition.** `span_count ≥ 1`: a coverage of no span joins nothing,
/// and each read answers it before it asks for a page.
fn page_ispans(span_count: usize, max_product: usize) -> Option<usize> {
    let most = max_product / span_count;
    (most > 0).then(|| most.min(MAX_IMAGE_ISPANS))
}

/// I→V projection of link `a`'s `slot` into the CONTENT subspace of the
/// arrangement a reader of `d` sees (ASN-0098 `project`).
///
/// NOT ADDRESSABLE-FILTERED — the one link read here that the active view
/// never narrows; the lineage pair, the crate header's other departure, reads
/// the view its caller names. The coverage comes from M7's `followlink`,
/// which takes no `View` and reports what is recorded, so a NULLIFIED link's
/// slot still projects to the V-positions it covers. That is ASN-0098's
/// `project`, which knows nothing of retraction; the addressable-filtered
/// question — is this link discoverable AND active? — is
/// [`addressably_discoverable_from_on`], and a caller who wants "the live
/// links reaching here" asks that or the region family, not this.
///
/// CONTENT-SUBSPACE ONLY — strictly weaker than ASN-0098's subspace-agnostic
/// `project`: a link reachable solely through `d`'s LINK subspace projects ∅
/// here (a non-empty projection witnesses discoverability through content
/// only; LP12's biconditional holds only within the content subspace). The
/// link-subspace POSITIONAL projection that would close that gap is NOT M7's
/// BH3 (BH3 is typed reverse *lookup*, target→sources — it yields no
/// V-positions); it is the scoped-out contextual EL11a, composed above M8.
///
/// BY MEMBERSHIP, as ASN-0098's `project` is: a position answers when the
/// coverage CONTAINS the address arranged there, which is what the
/// biconditional above rests on. [`addressably_discoverable_from_on`] and the
/// region family touch by M7's overlap with each ispan's I-extent instead, which
/// reaches one shape this does not — a coverage strictly beneath an arranged
/// address, projected ∅ here in every slot — and the crate header states it.
///
/// HEAD-FLOAT: the arrangement projected into is `d`'s reading surface, so
/// the result is in the V-coordinates [`crate::image_on`] resolves for the
/// same `d`.
///
/// IN PAGES, OVER A STRETCH. `region` names the content V-spans of `d` the
/// projection is asked about, as [`crate::image_page_on`]'s does, and the
/// answer is the footprint among the ispans the region resolves: a region
/// reaching from the first position past the last asks the whole surface.
/// A page reads the region's ispans in region order and V-order within each
/// span, at most `⌊MAX_ANSWER_SPANS ÷ |coverage|⌋` of them and at most
/// [`crate::MAX_IMAGE_ISPANS`], each whole — a page ends at an ispan's reach
/// — and `next` names where the rest begins ([`GoOn`]), `None` where the
/// page read the region's last ispan. `cur` is the continuation: the `next`
/// of the page before, whole, with `region` the rest of the region from the
/// ordinal it names, held to the arrangement and the state that page read
/// ([`crate::image_page_on`] states the check, the one every paged read's
/// continuation passes). The pages' sets, unioned and normalized, are the
/// footprint the coverage has in the region.
///
/// The ABSENCE RULE (PUB round 2, lane 3.3, §2; PUB-6.6) — the home rule
/// asked of the ARGUMENT `a`, because the answer names no link: a link whose
/// home `readable` refuses is ABSENT, and answers `Err(NotALink)` — exactly
/// what an address naming no link gets. The rule runs after every argument
/// about `d` and AHEAD of the resident-link read. After, so the pair's
/// precedence holds: an unregistered `d` names the document fault, whatever
/// `a` is. Ahead, so a refused link and an address naming nothing under the
/// same unreadable document answer alike, and the answer says nothing about
/// that document's link chain. `d`'s own readability is the caller's
/// doc-argument consult (pre-dispatch), not this read's; an `a` with no
/// document field has no home to withhold, and the store answers for it.
///
/// REFUSES, IN THIS ORDER: `DocNotRegistered` (`d` is not M3-registered);
/// `BadRegion` for a span of `region` that is not the shape
/// [`crate::content_vspan`] builds; for a continuation, `BadRegion` and then
/// `PageMoved` as [`crate::image_page_on`] refuses one; `NotALink` for an
/// absent `a`, then for an `a` that names no link or a `slot` out of range;
/// then `ImageTooLarge`. The order is the pair's, not this function's —
/// every argument about `d` is settled before any argument about `a` — so a
/// call that is faulty in two ways names the document fault. `NotALink`
/// subsumes BOTH `a ∉ dom(L)` AND an out-of-range `slot` (M7's `followlink`
/// conflates them; a `BadSlot` split is deferred — it would cost an extra
/// `readlink` to read arity).
///
/// Each page's set is a NORMALIZED set of depth-2 content V-spans
/// (`[s_C, ordinal] × [0, count]`) in the reading surface's V-coordinates,
/// M5's projection handed back verbatim — so a caller reads the covered
/// positions straight off the spans. The two probe routes are `SpanSet`
/// membership (`denotes(&[s_C, k])` over the surface's content positions,
/// cross-checkable via M5's `point`) and `SpanSet::is_empty`, which is
/// total where the level-gated set comparisons can fault.
///
/// COST, A PAGE AT A TIME: M5 states the work as the blocks read ×
/// `|coverage|` and leaves admission control to its caller, which is this
/// function: a page reads at most [`crate::MAX_IMAGE_ISPANS`] CONTENT ispans
/// — the ispans M5's projection joins against, so the factor priced is the
/// factor multiplied — and at most as many as hold their product with the
/// slot's spans at [`crate::MAX_ANSWER_SPANS`], which states why the
/// answer's budget and not the ispan budget's square holds this join. So a
/// large-slot projection into a heavily fragmented document is more pages,
/// never a refusal: `ImageTooLarge` is left for a slot of more spans than
/// the answer budget itself, whose product is past it against one ispan —
/// a fact about the stored link, which no deposit M7 admits produces. A
/// slot of no span joins nothing and answers the empty set with no page
/// read.
pub fn project_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    a: &Address,
    slot: usize,
    d: &Address,
    region: &[Span],
    cur: Option<&GoOn>,
    readable: &dyn Fn(&Address) -> bool,
) -> Result<ProjectPage, QueryError> {
    let w = s.world();
    // The document gate, the region gate and the continuation's check: every
    // argument about `d`, on the registered `d`, head-float decided inside.
    let surface = paged_surface(w, d, region, false, cur, Stretch::Content)?;
    if !home_readable(readable, a) {
        return Err(QueryError::NotALink); // absent (PUB-6.6), ahead of the resident-link read
    }
    let coverage = w
        .links()
        .followlink(a, slot)
        .map_err(|_| QueryError::NotALink)?; // Err(Invalid) ⇒ NotALink (a ∉ dom(L) OR slot OOB)
    if coverage.is_empty() {
        return Ok(ProjectPage { set: SpanSet::empty(), next: None });
    }
    // The page's ispans, off the request's own count: no ispan is read to
    // size it.
    let most = page_ispans(coverage.len(), MAX_ANSWER_SPANS).ok_or(QueryError::ImageTooLarge)?;
    // I→V, content subspace, level-class-safe inside M5.
    let (set, rest) = w.m5().project_stretch(&surface, region, &coverage, most);
    Ok(ProjectPage { set, next: rest.map(|at| next_from(w, at, surface)) })
}

/// One span as the two bounds the touch test compares: its start, borrowed,
/// and its reach, derived ONCE — M1's derived `(start, reach)` form, which M1
/// keeps crate-private. M1's `classify_spans` derives both operands' bounds
/// afresh on every call, a copy of each start and an addition for each reach,
/// so a join run through it allocates four tumblers per (coverage span, ispan)
/// PAIR. Derived once per span instead — as M6's COMPARE stores each block's
/// reach, for the same reason — a test compares borrowed tumblers and builds
/// nothing, which is the step [`MAX_JOIN_STEPS`] is argued at. Named for the
/// span's bounds rather than M1's `Endpoints`, since an endpoint in this crate
/// is a supersession claim's (`lineage`'s `Endpoint`).
struct SpanBounds<'s> {
    start: Cow<'s, Tumbler>,
    reach: Tumbler,
}

impl<'s> SpanBounds<'s> {
    /// The bounds of a span a caller holds, for the overlap's own test.
    #[cfg(test)]
    fn of(span: &'s Span) -> SpanBounds<'s> {
        SpanBounds {
            start: Cow::Borrowed(span.start()),
            reach: span.reach(),
        }
    }

    /// The bounds of an ispan's I-extent: its start, borrowed, and its
    /// reach, taken once.
    fn of_ispan(ispan: &'s Ispan) -> SpanBounds<'s> {
        SpanBounds {
            start: Cow::Borrowed(ispan.i_start().tumbler()),
            reach: ispan.reach(),
        }
    }

    /// The bounds of a span of a stored link's end, lent as a view: its
    /// start and its reach each taken once, owned — the store holds such a
    /// span as an axis and two numbers, and has no tumbler to lend.
    fn viewed(span: SpanView<'_>) -> SpanBounds<'static> {
        SpanBounds {
            start: Cow::Owned(span.start()),
            reach: span.reach(),
        }
    }

    /// M7's stab overlap — ProperOverlap | Containment | Equal, never
    /// Adjacent — over the two spans' bounds. M1's classification answers
    /// one of those three relations exactly when `max start < min reach`, and
    /// over non-empty spans — which T12 makes every `Span`, its reach strictly
    /// past its start — that is each span starting before the other reaches:
    /// at most two tumbler comparisons, the first deciding every pair whose
    /// first span lies wholly past the second. Pure tumbler order, total on
    /// cross-length operands as `classify_spans` is, so a link-address span
    /// against a content ispan compares without fault. M7 keeps its own
    /// statement of the relation private, so this is a second one and the two
    /// change together: `tests/it/pointwise.rs` holds discoverability to the
    /// region family's stab on every relation `classify_spans` draws, and the
    /// test below holds this to M1's classification on every pair of a
    /// mixed-length grid.
    fn overlaps(&self, other: &SpanBounds<'_>) -> bool {
        *self.start < other.reach && *other.start < self.reach
    }
}

/// `coverage(e) ∩ ⋃ extents ≠ ∅` — pointwise, by [`SpanBounds::overlaps`].
/// Vacuously false over an empty extent list.
///
/// `extent_bounds` are the bounds of the document's ispans' I-extents, derived
/// by the caller: this is asked once per slot of a link, and an ispan's extent
/// depends on the ispan alone, so the derivation belongs where the ispans are
/// read. Each span of `e` derives its own bounds once, ahead of every extent
/// it is tested against.
fn touches(e: EndView<'_>, extent_bounds: &[SpanBounds<'_>]) -> bool {
    e.spans().any(|span| {
        let span = SpanBounds::viewed(span);
        extent_bounds.iter().any(|extent| span.overlaps(extent))
    })
}

/// Is `a` discoverable from `d` AND addressable? Both halves are the corpus's
/// own words in their corpus senses: `discoverable_from` is ASN-0098's LP12
/// (arrangement-reachable, derived and per-document), and `addressable` is
/// ASN-0121/0132's population `dom(L) ∖ nullified`. Their conjunction is
/// STRICTLY stronger than LP12 alone (Conflicts #8) — a nullified-but-
/// reachable link is discoverable and not addressable, so it answers
/// `Ok(false)`. Bare LP12, which predates retraction, has no read of its own
/// here, and it is NOT M7's `followlink` composed with M5's `project`: that
/// composition reads `d`'s content ispans alone, so it calls unreachable a link
/// whose only witness in `d` is a link address `d` seats — which LP12 calls
/// reachable ([`project_on`] states the restriction).
///
/// Tests LP12's characterisation directly per link —
/// `∃ i : coverage(Σ.L(a).eᵢ) ∩ ran(M(reading_surface(d))) ≠ ∅` over BOTH
/// subspaces (`content_ispans` + `link_ispans`) — conjoined with `is_active(a)`,
/// and reads the intersection as the region family's touch: M7's overlap with
/// each ispan's I-extent. That is wider than LP12 on the one shape the crate
/// header states — a coverage strictly beneath an arranged address, which an
/// extent covers and `ran(M(·))` does not hold — and there this answers
/// `Ok(true)` where [`project_on`], which asks membership, projects ∅. Each
/// span's bounds are derived once, `Σᵢ|eᵢ| + |ispans|` reaches, and then at
/// most `Σᵢ|eᵢ| × |ispans|` tests of at most two tumbler comparisons apiece,
/// building nothing. The test iterates the link's full arity, so it carries
/// no arity-3 caveat.
///
/// HEAD-FLOAT: LP12 is read at `d`'s reading surface —
/// `M(reading_surface(d))`, which is `M(d)` itself wherever `d` is its own
/// reading surface — the arrangement the region family resolves for the same
/// `d`, which is what keeps the two agreeing that a link reaches `d`.
///
/// IN PAGES, OVER A STRETCH OF BOTH SUBSPACES. `region` names the V-spans
/// of `d` the read ranges over: content spans and then link spans, each the
/// shape [`crate::content_vspan`] builds in its own subspace, so a region
/// of the whole content extent and then the whole link extent asks LP12's
/// own question. A page reads the region's ispans in region order, at most
/// `⌊MAX_JOIN_STEPS ÷ Σᵢ|eᵢ|⌋` of them and at most
/// [`crate::MAX_IMAGE_ISPANS`], each whole. A region the page holds whole is
/// one page, both subspaces together; one it cannot is read a subspace at a
/// time — the page of a region that opens with a content span ends among
/// its content ispans or with the last of them, never among its link
/// spans, and past the content the rest begins at the first link span's
/// own start — so a go-on names an ordinal inside a link span only for a
/// page whose region opens with one, and a reader tells the two apart by
/// the region it sent: the link span where the go-on names that span's
/// start, the content span it lies in otherwise. The read STOPS AT ITS
/// FIRST TOUCH:
/// the page that finds one answers `val: true` and names no rest, whatever
/// the region still holds. A page that finds none, with more to read,
/// answers `val: false` beside `next` ([`GoOn`]); the page that reads the
/// region's last ispan and finds none answers `val: false` and no `next` —
/// the read's `false`. `cur` is the continuation, as [`project_on`]'s is:
/// the `next` of the page before, whole, with `region` the rest from the
/// ordinal it names — the rest of the span that page stopped in, of
/// whichever subspace, and the spans after it. A document's link ispans
/// take a seat past their end alone, so the state a continuation is held to
/// is the content arrangement's ([`crate::image_page_on`]).
///
/// The ABSENCE RULE (PUB round 2, lane 3.3, §2; PUB-6.6) — the home rule
/// asked of the ARGUMENT `a`, because the answer names no link: a link whose
/// home `readable` refuses is ABSENT, and answers `Err(NotALink)` — exactly
/// what an address naming no link gets, and what [`project_on`] beside this
/// answers for the same `a`. NOT `Ok(false)`: that is the RETRACTED link's
/// answer, and a reader handed it for an unreadable home would learn that a
/// link occupies the address (PUB-6.6's table pins `not_a_link` here). The
/// rule runs AHEAD of the resident-link read, so every address under an
/// unreadable document answers `Err(NotALink)`, a refused link and a
/// non-link alike, and the answer says nothing about that document's link
/// chain. It runs after every argument about `d`, so an unregistered `d`
/// names the document fault whatever `a` is; `d`'s own readability is the
/// caller's doc-argument consult (pre-dispatch); an `a` with no document
/// field has no home to withhold, and the store answers for it.
///
/// REFUSES, IN THIS ORDER: `DocNotRegistered`; `BadRegion` for a span of
/// `region` that is no ordinal V-span of the content or the link subspace,
/// or a content span after a link span; for a continuation, `BadRegion` and
/// then `PageMoved` as [`crate::image_page_on`] refuses one; then
/// `NotALink`, for an absent `a` first and then for an admitted `a` that
/// names no link; then `ImageTooLarge`. A retracted `a` — resident, so
/// admitted, in a home the reader may read — answers `val: false` with no
/// `next` between `NotALink` and the budget, and never reaches a page: the
/// addressable half is settled before any ispan of `d` is read. Every
/// argument about `d` is settled before any argument about `a`, so an
/// unregistered `d` with a non-link `a` names the document fault. Given the
/// document's gates pass and `a` is admitted, `Err(NotALink)` iff
/// `a ∉ dom(L)` (aligned with `project`'s non-link handling).
///
/// A registered `d` whose reading surface arranges nothing yields `val:
/// false` — nothing is reachable — and never `DocNotRegistered`, which is
/// the distinction the document gate exists to draw.
///
/// COST, A PAGE AT A TIME: the page's ispans are lifted into their I-extent
/// bounds, one reach apiece and for that page alone, and each is tested
/// against every span of every slot until one touches. Both factors are
/// held before the lift: the page's ispans at [`crate::MAX_IMAGE_ISPANS`],
/// and their product with the link's WHOLE coverage, `Σᵢ|eᵢ|`, at that
/// constant's square — [`crate::MAX_IMAGE_ISPANS`] states why the square
/// holds this join. So a document past the ispan budget, or a wide link
/// over a fragmented one, is more pages and never a refusal:
/// `ImageTooLarge` is left for a link whose own coverage is more spans than
/// the square, which no deposit M7 admits produces. A link of no span
/// touches nothing and answers `val: false` with no page read.
pub fn addressably_discoverable_from_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    a: &Address,
    d: &Address,
    region: &[Span],
    cur: Option<&GoOn>,
    readable: &dyn Fn(&Address) -> bool,
) -> Result<DiscoverablePage, QueryError> {
    let w = s.world();
    // The document gate, the region gate and the continuation's check: every
    // argument about `d`, on the registered `d`, head-float decided inside.
    let surface = paged_surface(w, d, region, false, cur, Stretch::ContentThenLink)?;
    if !home_readable(readable, a) {
        return Err(QueryError::NotALink); // absent (PUB-6.6), ahead of the resident-link read
    }
    let link = w.links().readlink(a).ok_or(QueryError::NotALink)?;
    let unreached = DiscoverablePage { val: false, next: None };
    if !w.links().is_active(a) {
        return Ok(unreached); // the ADDRESSABLE half (Conflicts #8)
    }
    let span_count = link.slots().map(|e| e.len()).sum::<usize>(); // Σᵢ|eᵢ|, the side the link supplies
    if span_count == 0 {
        return Ok(unreached);
    }
    // The page's ispans, off the link's own count, so the budget is asked
    // before an ispan is read.
    let most = page_ispans(span_count, MAX_JOIN_STEPS).ok_or(QueryError::ImageTooLarge)?;
    // LP12's characterisation tested directly, per link, over the page's
    // ispans alone — never the F-FULL whole-document-stab membership route.
    let Resolved { ispans, surface, rest } = pull(w, surface, region, most, PastBudget::Paged)?;
    let extent_bounds: Vec<SpanBounds<'_>> = ispans.iter().map(SpanBounds::of_ispan).collect();
    if link.slots().any(|e| touches(e, &extent_bounds)) {
        return Ok(DiscoverablePage { val: true, next: None });
    }
    Ok(DiscoverablePage { val: false, next: rest.map(|at| next_from(w, at, surface)) })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use skep_address::{classify_spans, subtree_of, Nat, SpanRel};

    fn t(comps: &[u32]) -> Tumbler {
        Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty")
    }

    /// `count` positions from `start`, counted at its last component.
    fn wide(start: &[u32], count: u32) -> Span {
        let mut width = vec![0; start.len()];
        *width.last_mut().expect("nonempty") = count;
        Span::new(t(start), t(&width)).expect("a width at the last component is T12-valid")
    }

    /// The restated overlap answers as M1's classification does on every pair
    /// of a grid that mixes lengths — a node's subtree, an account's, a
    /// document's, a trailing-zero carrier's, content ispans of eight components
    /// and of nine, a link address, the zero sentinel's span — and meets all
    /// five relations in both orders of their operands, so each of the two
    /// comparisons `overlaps` makes is asked on both sides of its boundary: a
    /// `<=` in either would take Adjacent for a touch, and either comparison
    /// alone would take Separated for one.
    #[test]
    fn overlaps_answers_as_classify_spans_on_every_pair_of_mixed_lengths() {
        let grid = [
            subtree_of(&t(&[1])),
            subtree_of(&t(&[1, 0, 1])),
            subtree_of(&t(&[1, 0, 1, 0, 1])),
            subtree_of(&t(&[1, 0, 1, 0, 1, 0])),
            wide(&[1, 0, 1, 0, 1, 0, 1, 1], 3), // positions 1 to 3
            wide(&[1, 0, 1, 0, 1, 0, 1, 3], 2), // 3 and 4: overlaps the one above
            subtree_of(&t(&[1, 0, 1, 0, 1, 0, 1, 4])), // abuts 1 to 3
            subtree_of(&t(&[1, 0, 1, 0, 1, 0, 2, 1])), // a link address
            subtree_of(&t(&[1, 0, 1, 1, 0, 1, 0, 1, 1])), // nine components
            wide(&[0], 1),
        ];
        let mut met = HashSet::new();
        for a in &grid {
            for b in &grid {
                let relation = classify_spans(a, b);
                met.insert(relation);
                assert_eq!(
                    SpanBounds::of(a).overlaps(&SpanBounds::of(b)),
                    matches!(
                        relation,
                        SpanRel::ProperOverlap | SpanRel::Containment | SpanRel::Equal
                    ),
                    "{a:?} against {b:?}: {relation:?}"
                );
            }
        }
        assert_eq!(met.len(), 5, "every relation is met: {met:?}");
    }

    /// A page is the ispans that hold its join's product at the cap, and at
    /// most the ispan budget: the projection's against the answer budget,
    /// the touch test's against the square. A coverage of more spans than
    /// the cap has no page — its product is past it against one ispan —
    /// and is the one refusal either read has left for size.
    #[test]
    fn a_page_is_the_ispans_that_hold_its_product_and_at_most_the_ispan_budget() {
        for (spans, page) in [(1, MAX_IMAGE_ISPANS), (16, 4_096), (17, 3_855), (4_096, 16), (MAX_ANSWER_SPANS, 1)] {
            assert_eq!(page_ispans(spans, MAX_ANSWER_SPANS), Some(page), "a slot of {spans} spans");
        }
        assert_eq!(page_ispans(MAX_ANSWER_SPANS + 1, MAX_ANSWER_SPANS), None);
        for (spans, page) in [(3, MAX_IMAGE_ISPANS), (4_096, 4_096), (4_097, 4_095), (3 * 4_096, 1_365), (MAX_JOIN_STEPS, 1)] {
            assert_eq!(page_ispans(spans, MAX_JOIN_STEPS), Some(page), "a link of {spans} spans");
        }
        assert_eq!(page_ispans(MAX_JOIN_STEPS + 1, MAX_JOIN_STEPS), None);
    }
}
