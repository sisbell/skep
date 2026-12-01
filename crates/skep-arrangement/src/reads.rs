//! Arrangement reads, admission predicates and provenance reads (§D/§E).
//!
//! The arrangement reads (resolve/iter_resolve/point, the ispan decompositions
//! and their counts, project/arranges_any), the
//! admission predicates the ops ask, the provenance reads
//! (recorded_span_count/deletions/docs_ever_containing) over R's three
//! parts — the spans appended, the list a snapshot named and a shot
//! member's own arrangement — the fork-source
//! reads (fork_source/fork_source_copied) and the draft-base read
//! (draft_base) are pure over any M2 snapshot (§2, §9).
//!
//! **Level-class discipline** (§2): a SpanSet aggregated across ispans — a
//! region image, an endset's coverage, the internal `content_image`, a
//! document's `ever_contained` cover (R↾doc) — is in general mixed-length
//! (transclusion mixes origin lengths), and M1's length-gated set ops fault
//! `LevelMismatch` on mixed operands. Where geometry is needed, M5 keeps each
//! set op inside one class: [`M5State::deletions`] partitions each operand
//! into level-classes by endpoint length (`SpanSet::by_level_class`), runs
//! the M1 op within each class, and unions the per-class results, while
//! [`M5State::project`] and [`M5State::arranges_any`] ask ispans about spans
//! pair by pair, intersecting within the ispan's own class and searching the
//! ispan's boundary across classes. Where overlap or membership alone suffices
//! — the R⁻¹ candidates, a link's seat — it uses the total
//! `classify_spans`/`contains`. The discipline is encapsulated behind the
//! query methods ([`M5State::project`], [`M5State::arranges_any`],
//! [`M5State::deletions`]) and owed by whoever applies those set ops to ispan
//! I-extents it aggregates itself — lifting the ispans [`M5State::resolve`] and
//! [`M5State::iter_resolve`] hand back through [`Ispan::iextent`], where the
//! obligation is stated (Conflicts #8).

use num_traits::One;
use skep_address::{difference_sets, union, Address, Nat, Span, SpanSet, Tumbler};

use crate::provenance::Covers;
use crate::ispan::Ispan;
use crate::ispan_list::{Block, IspanView, Ispans};
use crate::state::{DraftBase, M5State};
use crate::vspace::{as_ordinal_vspan, ordinal_vspan, VPos};

/// A coverage as the projection's walk asks blocks about it: each span
/// beside its reach, taken once.
///
/// A span's reach is derived, an addition and a tumbler of its own, and the
/// walk compares it with every block, so it is taken here once a span
/// rather than once a pair.
struct Covered<'c>(Vec<(&'c Span, Tumbler)>);

impl<'c> Covered<'c> {
    /// Returns `coverage`'s spans, each with its reach.
    fn of(coverage: &'c SpanSet) -> Covered<'c> {
        Covered(coverage.iter().map(|cover| (cover, cover.reach())).collect())
    }

    /// Returns whether some span of the coverage holds an address of
    /// `ispan`.
    ///
    /// Each span is asked of the view by its two bounds first, which builds
    /// nothing, and the ispan's own offset arithmetic
    /// (`Ispan::offsets_covered_by`) answers for a span that overlaps its
    /// I-extent: the ispan is lent where the list holds it whole and built
    /// once, at the first such span, where it is a place.
    fn reaches(&self, ispan: &IspanView<'_>) -> bool {
        let mut owned = None;
        self.0.iter().any(|(cover, reach)| {
            ispan.meets(cover.start(), reach)
                && owned.get_or_insert_with(|| ispan.as_ispan()).offsets_covered_by(cover).is_some()
        })
    }

    /// Pushes onto `vspans` the V-range of each run of `block`'s positions
    /// a span of the coverage holds, one a (block, span) pair that has any,
    /// cut to the ordinals `[lo, hi)` of `within` where it is given.
    ///
    /// The block's ispan reports which of its offsets a span covers (the
    /// ispan owns both the same-level-class intersection and the
    /// cross-class boundary search that decide it), and the offset range
    /// becomes a V-range by adding the block's V-start to where it opens.
    /// A block no span overlaps is tested by its bounds alone and builds no
    /// ispan, as [`Covered::reaches`] states.
    fn footprint_in(&self, block: &Block<'_>, within: Option<(&Nat, &Nat)>, vspans: &mut Vec<Span>) {
        let mut owned = None;
        for (cover, reach) in &self.0 {
            if !block.ispan.meets(cover.start(), reach) {
                continue;
            }
            let ispan = owned.get_or_insert_with(|| block.ispan.as_ispan());
            let Some(covered) = ispan.offsets_covered_by(cover) else {
                continue;
            };
            let mut from = &block.v_start + covered.lo();
            let mut to = &from + covered.width();
            if let Some((lo, hi)) = within {
                from = std::cmp::max(from, lo.clone());
                to = std::cmp::min(to, hi.clone());
                if from >= to {
                    continue;
                }
            }
            let width = to - &from;
            vspans.push(ordinal_vspan(VPos::content(from), width).expect("a covered range inside its stretch holds a position or more"));
        }
    }
}

/// Returns `vspans` as one normalized set.
///
/// The V-spans are all depth-2, hence one level class — safe to normalize
/// (fragmentation across ispans and spans coalesces where ranges touch).
fn footprint(vspans: Vec<Span>) -> SpanSet {
    let set: SpanSet = vspans.into_iter().collect();
    set.normalize().expect("depth-2 V-spans share one level class")
}

impl M5State {
    /// Resolves V→I: the ispans covering an ordinal-level depth-2 V-span.
    ///
    /// It is V→I resolution (§2; ASN-0058 C0; ASN-0118 accept-and-intersect):
    /// the span's width is `[0, n]`, action point 2, and the ispans come
    /// V-ordered, clipped to the arranged range. The span's subspace, ordinal
    /// and count come from the one reader that establishes it has them.
    ///
    /// **The ispans tile V contiguously**, which is what lets a caller recover
    /// each ispan's V-position without asking a second time: the first ispan
    /// returned holds V-ordinal `max(ord, 1)` — the clamp is load-bearing, a
    /// span opening at ordinal 0 still starting its answer at 1 — and each
    /// next ispan begins where the previous one ends, so accumulating widths
    /// from that start gives every ispan's V-start. There are no V-gaps to skip
    /// because there are none to have: a subspace's arranged positions are its
    /// dense prefix (D-SEQ★, stated on [`M5State`]), so a span reaching past
    /// the prefix is clipped and one opening past it binds nothing at all
    /// rather than skipping forward to a later position.
    ///
    /// **Defensive** (returns ⟨⟩, cannot fault — no `Result`) unless the span
    /// is usable: a span the shared shape reader refuses — the same shape
    /// COPY's `NotOrdinalVSpan` rejects on — yields ⟨⟩, and so does a
    /// shape-valid span whose subspace ∉ {s_C, s_L}, a `DocArrangement` having
    /// exactly the content and link ispan-lists. Absent doc ⇒ ⟨⟩ (M6/M8
    /// disambiguate registered-empty vs unallocated via M3). A caller that
    /// must tell "bad request" from "genuinely empty" calls
    /// [`is_ordinal_vspan`](crate::is_ordinal_vspan) itself before asking;
    /// M6's own request gate is deliberately weaker (ASN-0115
    /// well-formedness, `#start ≥ 2`), leaving depth compatibility to this
    /// defensive fold.
    ///
    /// **Mixed-length hazard** for whoever aggregates the returned ispans'
    /// I-extents: see [`Ispan::iextent`].
    pub fn resolve(&self, doc: &Address, span: &Span) -> Vec<Ispan> {
        self.iter_resolve(doc, span).collect()
    }

    /// Returns [`resolve`](M5State::resolve)'s ispans lazily, as they are pulled.
    ///
    /// It is `resolve`'s lazy twin — the same ispans, in the same order, under
    /// the same defensive folds, clipped as they are pulled — so every promise
    /// `resolve` makes of its ispans, the contiguous V tiling included, is made
    /// of what this yields.
    ///
    /// The form for a consumer that carries a budget of its own, and the
    /// reason is what the two forms cost: a resolution's size is the source
    /// document's fragmentation, which the asking request does not choose.
    /// Pulled an ispan at a time and counted as it is pulled, an over-budget
    /// span stops its walk at the budget rather than materializing the
    /// source's every ispan and being refused afterwards, so what the consumer
    /// holds live is its budget and not the resolution. COPY's accumulator
    /// (capped at [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS)) consumes it so,
    /// and so do the neighbours' produced-as-they-go budgets: M6's COMPARE
    /// blocks, FINDDOCSCONTAINING coverage and RETRIEVEV delivery,
    /// skep-discovery's region images, M7's MAKELINK slot spans and M10's
    /// successor slot spans. [`resolve`](M5State::resolve) is this collected,
    /// for a caller that hands the ispans onward whole.
    ///
    /// **The way to the span's opening ordinal is a descent**, whatever the
    /// call yields: the first pull reads one node a level of the list's tree
    /// and the ispans of one leaf, and no ispan left of the span, however many
    /// the list holds there; a span opening past the arranged end reads
    /// nothing. So what a caller prices is the ispans it pulls, as it pulls
    /// them, and no charge is owed for the list's ispan count.
    pub fn iter_resolve(&self, doc: &Address, span: &Span) -> impl Iterator<Item = Ispan> + '_ {
        as_ordinal_vspan(span)
            .and_then(|vspan| {
                self.arrangement_of(doc)
                    .list(vspan.subspace)
                    .map(|list| list.iter_resolve_range(&self.origins, vspan.ordinal, vspan.count))
            })
            .into_iter()
            .flatten()
    }

    /// Returns `M(d)(p)`, the I-address at V-position `p` (§2).
    ///
    /// It answers `None` when `p.subspace ∉ {s_C, s_L}` (no such ispan-list) or
    /// the ordinal is unarranged — which under D-SEQ★ ([`M5State`]) is
    /// exactly `p.ordinal ∉ [1, n_s]`, a subspace's arranged positions being
    /// its dense prefix, so one bound settles membership. Every returned
    /// `Address` is T4-valid (synthesis routes through `validate`).
    pub fn point(&self, doc: &Address, p: &VPos) -> Option<Address> {
        self.arrangement_of(doc)
            .list(&p.subspace)?
            .point(&self.origins, &p.ordinal)
    }

    /// Returns the canonical, V-ordered content ispan decomposition, lent.
    ///
    /// It is maximally merged (ASN-0058 M12), and so unique: two content
    /// arrangements are the same V→I map exactly when their decompositions
    /// are equal. Absent doc ⇒ yields nothing. The ispans tile the whole content
    /// prefix `[1, n_C]` contiguously (D-SEQ★, stated on [`M5State`]), so the
    /// first begins at V-ordinal 1 and each next where the previous ends.
    ///
    /// **Lent as views, not built**: each item is a [`IspanView`](crate::IspanView)
    /// of one ispan, a small plain value read off the arrangement with no
    /// allocation, which answers the ispan's start, width, reach, I-extent
    /// and addresses when asked. A caller that keeps an ispan asks its view
    /// for the owned [`Ispan`] (`IspanView::to_ispan`); two decompositions
    /// compare with `Iterator::eq` without collecting either, views of two
    /// states comparing as their ispans do — though a caller that wants only
    /// whether a document is arranged alike in two states asks
    /// [`arranged_alike`](M5State::arranged_alike), which reads no ispan
    /// where the two hold one list — and `.len()` is the number
    /// [`content_ispan_count`](M5State::content_ispan_count) answers.
    pub fn content_ispans(&self, doc: &Address) -> Ispans<'_> {
        self.content_list(doc).iter(&self.origins)
    }

    /// Returns the canonical, V-ordered link ispan decomposition, lent.
    ///
    /// It is maximally merged, and so unique as
    /// [`content_ispans`](M5State::content_ispans)' is: two link arrangements are
    /// the same V→I map exactly when their decompositions are equal. Absent
    /// doc ⇒ yields nothing; it tiles `[1, n_L]` as `content_ispans` tiles the
    /// content prefix, D-SEQ★ holding per subspace. Lent as views, as
    /// `content_ispans`' ispans are, and its `.len()` is
    /// [`link_ispan_count`](M5State::link_ispan_count).
    pub fn link_ispans(&self, doc: &Address) -> Ispans<'_> {
        self.link_list(doc).iter(&self.origins)
    }

    /// Returns `n_C(d)`, the arranged content width.
    ///
    /// Absent doc ⇒ 0. Under D-SEQ★ ([`M5State`]) it is equally the largest
    /// arranged content ordinal and the width sum of
    /// [`content_ispans`](M5State::content_ispans): the content positions are
    /// `[1, n_C]` with no holes, so a count fixes the extent (ASN-0113 W2/W4)
    /// rather than over-reporting one.
    pub fn content_count(&self, doc: &Address) -> Nat {
        self.content_list(doc).total_width()
    }

    /// Returns `n_L(d)`, the arranged link width.
    ///
    /// Absent doc ⇒ 0; the D-SEQ★ reading of
    /// [`content_count`](M5State::content_count) holds per subspace, so this
    /// is likewise the largest arranged link ordinal.
    pub fn link_count(&self, doc: &Address) -> Nat {
        self.link_list(doc).total_width()
    }

    /// Returns `#ispans(doc)` in the content subspace.
    ///
    /// That is how many ispans [`content_ispans`](M5State::content_ispans) would
    /// hand back, without handing them back — not
    /// [`content_count`](M5State::content_count), which is the positions those
    /// ispans cover. It is the quantity
    /// [`project`](M5State::project)'s and
    /// [`arranges_any`](M5State::arranges_any)'s joins, the list a VERSION
    /// names in R and the shot's carried-ispan union are priced in — the reads
    /// that walk every ispan — so a caller that owns
    /// admission control for one of them reads the number here rather than
    /// materializing the ispans to count them. One map lookup and the count
    /// the list's root carries, reading no ispan; absent doc ⇒ 0.
    pub fn content_ispan_count(&self, doc: &Address) -> usize {
        self.content_list(doc).ispan_count()
    }

    /// Returns `#ispans(doc)` in the link subspace.
    ///
    /// It is what [`content_ispan_count`](M5State::content_ispan_count) is in the
    /// content one. One map lookup, reading no ispan; absent doc ⇒ 0.
    pub fn link_ispan_count(&self, doc: &Address) -> usize {
        self.link_list(doc).ispan_count()
    }

    /// Returns the most steps a substitution into `doc` takes, in all.
    ///
    /// It bounds from above what
    /// [`stage_substitute`](crate::stage_substitute) and the one fold of its
    /// record read of `doc`'s content ispan-list, whatever the list
    /// holds — what a caller that owns the refusal ahead of that work
    /// prices it at, as the publication's reads price does for each draft
    /// it re-windows. `places` are the substitution's entries in the order
    /// it is handed them, each as the ordinal its place opens at, the
    /// positions the place holds and its pieces: what a caller reads off
    /// its own request, before any ispan of the list is read. Three counts
    /// are taken of them: `E`, the entries; `P`, the pieces; and `A`, the
    /// entries that stand APART — every entry that does not open at the
    /// position the entry before it ends on, the first among them. Places
    /// that touch are reached by a step along the list and joined by no
    /// kept stretch, so an ispan of them costs one descent, where every place
    /// apart costs its own.
    ///
    /// With `L` the list's levels, the height of its tree and one, the
    /// bound is the greater of two commits.
    ///
    /// THE ONE THAT LANDS: the check, and the record's one fold, at its
    /// push — what a board's commit takes, its world answering the seal
    /// itself and folding no record again, as the engine's does. A world
    /// that keeps M2's default seal folds the record a second time, at the
    /// seal of a transaction that staged more than the one record, as a
    /// composite's does: a fold this bound does not count, so a commit over
    /// such a world may take one fold more than it charges.
    ///
    /// * The check, at most `2 × E + 3 × P + ⌈P ÷ 7⌉ + A × (2 × L + 15)`:
    ///   a step an entry judged and a step its place; for a piece, its
    ///   comparison, the one ispan of the list it stands in — the list holds
    ///   no two I-adjacent ispans side by side — and its probe; a node
    ///   entered for every seven ispans read on, no leaf beside the root
    ///   holding fewer than eight; and for a place apart the descent to
    ///   it, `L` nodes and the sixteen ispans of a leaf, and the `L − 1`
    ///   nodes the walk on from it may enter at its first leaf's edge.
    /// * One fold, at most `E + 2 × P` — a step a change, a step an ispan
    ///   placed and a span appended to R a piece — and what the kept
    ///   stretches open. Places apart are joined by `A − 1` stretches
    ///   between them, one before the first and one after the last. A
    ///   stretch between two reads at most `4 × L + 46`: the two paths to
    ///   its ends, `2 × L − 1` nodes; the ispans of the leaf each end falls
    ///   in, sixteen and sixteen; a leaf opened whole where fewer than
    ///   eight ispans wait for a leaf of their own, seventeen; and a node a
    ///   level on either side where a level waits short, `2 × (L − 1)`.
    ///   Where a stretch ends on a leaf's edge and the ispan placed after it
    ///   joins its last, that leaf is taken back in place of the one the
    ///   end would have fallen in, by the same path and the same sixteen.
    ///   The stretch before the first place has one end, `L + 16`; the one
    ///   after the last has one end, a leaf opened whole and a short level
    ///   a side, `2 × L + 32`; and closing the list repairs at most one
    ///   leaf and a short level a level, `2 × L + 15`: together
    ///   `(A − 1) × (4 × L + 46) + 5 × L + 63`. A list of one level is one
    ///   leaf, with no path to open and no leaf beside it: each of its
    ///   `A + 1` stretches reads it once, seventeen steps, and nothing is
    ///   repaired.
    ///
    /// THE ONE THAT REFUSES, a place having moved: the check alone, no
    /// record staged. A place that does not hold leaves the walk standing
    /// where the comparison failed, so the place after it is reached by a
    /// descent though the two touch, and a place holding in part reads one
    /// ispan more before it fails: at most
    /// `E × (2 × L + 18) + 3 × P + ⌈(P + E) ÷ 7⌉`. Where the places touch
    /// this is the greater of the two, and where they stand apart the
    /// commit that lands is.
    ///
    /// Saturating. It grows with the places and the pieces, and with what
    /// the list holds only by `L`: the list's ispan count does not enter it,
    /// and no ispan a place does not reach is charged a step. The constants
    /// are the worst case of each part — a place at the far end of a full
    /// leaf, every stretch's ends in three leaves — so one place that
    /// falls on a leaf's edge takes under a third of what it is charged,
    /// and so does a commit that lands on places each opening where the one
    /// before it ends, the rest being the descents of the commit that
    /// refuses; in a list of more than one leaf the bound is within four
    /// times the steps taken. No entry is no substitution: no step.
    ///
    /// One map lookup and the height the list's root carries, reading no
    /// ispan; an absent doc is the empty list, of one level.
    pub fn substitution_steps<'p>(&self, doc: &Address, places: impl IntoIterator<Item = (&'p Nat, &'p Nat, usize)>) -> usize {
        let (mut entries, mut pieces, mut apart) = (0usize, 0usize, 0usize);
        // Where the entry before this one ends: an entry opening there
        // touches it.
        let mut reach: Option<Nat> = None;
        for (at, width, held) in places {
            entries = entries.saturating_add(1);
            pieces = pieces.saturating_add(held);
            if reach.as_ref() != Some(at) {
                apart += 1;
            }
            reach = Some(at + width);
        }
        if entries == 0 {
            return 0;
        }
        let levels = self.content_list(doc).height().saturating_add(1);
        let descent = levels.saturating_mul(2).saturating_add(15);
        let judged = entries.saturating_mul(2).saturating_add(pieces.saturating_mul(3));
        // The commit that lands: the check, a descent a place apart, and
        // the record's one fold, at its push — a world that answers the
        // seal itself, as a board's does, folds it no second time.
        let check = judged.saturating_add(pieces.div_ceil(7)).saturating_add(apart.saturating_mul(descent));
        let stretches = if levels == 1 {
            apart.saturating_add(1).saturating_mul(17)
        } else {
            (apart - 1).saturating_mul(levels.saturating_mul(4).saturating_add(46)).saturating_add(levels.saturating_mul(5).saturating_add(63))
        };
        let fold = entries.saturating_add(pieces.saturating_mul(2)).saturating_add(stretches);
        let landed = check.saturating_add(fold);
        // The commit that refuses: the check alone, a descent a place and
        // one ispan more read where a place holds in part.
        let refused = judged
            .saturating_add(entries.saturating_mul(descent.saturating_add(1)))
            .saturating_add(pieces.saturating_add(entries).div_ceil(7));
        landed.max(refused)
    }

    /// Returns `|R↾doc|`, how many spans the provenance reads walk for `doc`.
    ///
    /// R↾doc is read from three places, and the count is theirs summed: one
    /// per ispan of the list a snapshot named for `doc` — the list a `stage`,
    /// a `version` or a `fork` shared into it, as it stood at the mint; one
    /// per ispan a placement or an edit has put into it since, deleted or not
    /// (P2); and, for a member a shot minted, one per ispan of its
    /// arrangement, which is its own record. So it counts exactly what
    /// [`deletions`](M5State::deletions) walks for its historical operand,
    /// and is the term of that read's cost a document's current arrangement
    /// does not reveal: a caller pricing SHOWDELETIONS reads it here. A few
    /// map lookups, reading no span and no ispan; absent doc ⇒ 0.
    pub fn recorded_span_count(&self, doc: &Address) -> usize {
        let arranged = if self.shot_terms(doc).is_some() { self.content_ispan_count(doc) } else { 0 };
        arranged + self.provenance.recorded_span_count(doc)
    }

    /// Returns whether `ord` is a placement boundary of `doc`'s content.
    ///
    /// A boundary is `1 ≤ ord ≤ n_C + 1` (§1/§3): the arrangement's own
    /// admission rule, asked rather than re-derived, so the append boundary
    /// (and the `ord = 1` case at `n_C = 0`, ASN-0116's
    /// FirstInsertionPosition) has one definition for INSERT, COPY, REINSTATE
    /// and REARRANGE's cuts to share. The verdict each op reports for a
    /// refusal stays with that op's error type.
    pub(crate) fn admits_content_boundary(&self, doc: &Address, ord: &Nat) -> bool {
        *ord >= Nat::one() && *ord <= &self.content_count(doc) + &Nat::one()
    }

    /// Returns whether `doc` arranges no content, `n_C = 0`.
    ///
    /// Asked of the ispan-list's emptiness, O(1), rather than of
    /// [`content_count`](M5State::content_count), which sums every ispan's
    /// width to learn the same bit. COPY's `EmptySource` and REARRANGE's
    /// `EmptyContentSubspace` ask it. Absent doc ⇒ `true`.
    pub(crate) fn content_is_empty(&self, doc: &Address) -> bool {
        self.content_list(doc).is_empty()
    }

    /// Returns whether `doc` arranges content ordinal `ord` (§4).
    ///
    /// That is, whether `ord` is a position holding an I-address,
    /// `ord ∈ [1, n_C]`. Answered off the ispan-list's own locate, which is the
    /// same descent `point` uses. One short of
    /// [`admits_content_boundary`](M5State::admits_content_boundary), which
    /// admits the append boundary as well.
    pub(crate) fn arranges_content_position(&self, doc: &Address, ord: &Nat) -> bool {
        self.content_list(doc).locate(ord).is_some()
    }

    /// Returns whether `at` names a fresh content position of `doc`.
    ///
    /// A fresh position lies past the arranged extent,
    /// `at.subspace = s_C ∧ at.ordinal > n_C`, so that an insert there appends
    /// and disturbs no arrangement (PUB-2.59, PUB-2.61: the deposit shape).
    /// It is the one fact the write path keys the deposit exemption on beside
    /// the caller's declaration (PUB-9.13, declared).
    ///
    /// Deliberately wider than the append boundary: an ordinal past
    /// `n_C + 1` is fresh too — it touches nothing arranged — and is left for
    /// the op's own shape check to refuse `OutOfBounds`, so a declared
    /// deposit aimed past the boundary is told its position is bad rather
    /// than that its target is published. An insert at or below `n_C` shifts
    /// the suffix, which is a disturbance, and a link-subspace position is
    /// not a deposit shape at all.
    pub(crate) fn names_fresh_content_position(&self, doc: &Address, at: &VPos) -> bool {
        at.is_content() && at.ordinal > self.content_count(doc)
    }

    /// Returns whether `doc`'s arranged content contains the whole range.
    ///
    /// The range is `[from, from + width)`, and the test
    /// `from + width ≤ n_C + 1`, subtraction-free (§4): the containment half
    /// of DELETE's admission (ASN-0117: "containment within the document's
    /// current arranged extent"), stated where `n_C` lives. "Contain" here is
    /// the V-side word: a range of V-ordinals lying inside the arranged prefix
    /// `[1, n_C]`. It is not the corpus's I-side containment — a document
    /// holding an I-address in its image (FD-FIND) — whose present tense is
    /// [`project`](M5State::project) and whose history is
    /// [`docs_ever_containing`](M5State::docs_ever_containing).
    ///
    /// **Precondition.** `from ≥ 1`, and this is the upper bound alone.
    /// Arranged content is `[1, n_C]`, so containment of `[from, from + width)`
    /// is `from ≥ 1 ∧ from + width ≤ n_C + 1`; given the first conjunct the
    /// test below is containment, and without it the answer says nothing about
    /// where the range opens — `from = 0` passes for every document, including
    /// an empty one, though ordinal 0 is arranged nowhere. Every caller
    /// establishes the conjunct by asking
    /// [`arranges_content_position`](M5State::arranges_content_position)
    /// first, which is why this predicate does not re-ask it.
    pub(crate) fn contains_content_range(&self, doc: &Address, from: &Nat, width: &Nat) -> bool {
        from + width <= &self.content_count(doc) + &Nat::one()
    }

    /// Returns whether `link` is seated in `doc`'s link subspace (§8, CL-UNIQ).
    ///
    /// It is the link ispan-list's own membership answer, so a link interior to
    /// a coalesced link ispan counts as seated. Absent doc ⇒ not seated.
    pub(crate) fn seats_link(&self, doc: &Address, link: &Address) -> bool {
        self.link_list(doc).holds(&self.origins, link)
    }

    /// Returns the V-positions whose content I-address falls in `coverage`.
    ///
    /// It is I→V projection (§2; ASN-0119 RA7c) over `doc`, content subspace
    /// only, by construction (link reverse-discovery is M7's BH3; there is no
    /// subspace argument). `coverage` is an I-address cover, an endset's
    /// coverage (M8's route) or a region's ispans lifted through
    /// [`Ispan::iextent`] alike, possibly fragmented and mixed-length; the
    /// positions come back as depth-2 V-spans, normalized. The result is the
    /// footprint those addresses have in `doc` (ASN-0119's `project`), which
    /// is why a footprint interrupted in V-space comes back as several spans.
    /// Total — the level-class discipline is applied internally, so the call
    /// is fault-free for any coverage, including cross-length prefix/subtree
    /// spans.
    ///
    /// Per content block × coverage span: the block's ispan reports which of
    /// its offsets the span covers (the ispan owns both the same-level-class
    /// intersection and the cross-class boundary search that decide it), and
    /// this method turns that offset range into a V-range by adding the
    /// block's V-start to where the range opens — the range answering for how
    /// many positions it covers, so no reader subtracts its bounds. Scan of
    /// the forward content map (Open decision #2 v1 default), so the cost is
    /// `#ispans(doc) × |coverage|` — the product of two quantities this method
    /// does not bound. `#ispans(doc)` grows with `doc`'s own edit and
    /// transclusion history; `|coverage|` is the caller's — on M8's route an
    /// endset's coverage, capped at deposit (M7's `MAX_SLOT_SPANS`).
    /// Admission control is the caller's, as it is for
    /// [`docs_ever_containing`](M5State::docs_ever_containing), and both
    /// factors are cheap to read before asking:
    /// [`content_ispan_count`](M5State::content_ispan_count) and
    /// `coverage.len()`.
    ///
    /// **Heap**, which the work does not state: the footprint is built whole
    /// before it is normalized — one V-span per overlapping (block, cover)
    /// pair, held live — so the transient reaches that product itself where a
    /// coverage repeats an address the arrangement repeats. A caller pricing
    /// this read prices that vector; one that holds it to a budget asks
    /// [`project_stretch`](M5State::project_stretch), the same projection a
    /// bounded count of blocks at a time, as M8's projection does; and a
    /// caller that needs only whether the footprint is empty asks
    /// [`arranges_any`](M5State::arranges_any), which builds none of it.
    /// Beside the footprint the walk holds each span's reach, taken once,
    /// and builds an ispan only for a block some span overlaps: a block is
    /// asked by its two bounds first, which the list lends.
    pub fn project(&self, doc: &Address, coverage: &SpanSet) -> SpanSet {
        let covers = Covered::of(coverage);
        let mut vspans: Vec<Span> = Vec::new();
        // An absent document is a case and not a path: its content ispan-list is
        // the empty one, which iterates no blocks and answers ⟨⟩.
        for block in self.content_list(doc).iter_blocks(&self.origins) {
            covers.footprint_in(&block, None, &mut vspans);
        }
        footprint(vspans)
    }

    /// Returns the I→V projection over a stretch of `doc`'s content, a page
    /// of it: the footprint `coverage` has among the blocks `region`
    /// resolves, at most `most` of them, and the V-ordinal the first block
    /// not read sits at.
    ///
    /// It is [`project`](M5State::project) asked of part of the
    /// arrangement, for a caller that prices the join a page at a time. The
    /// blocks are read in region-span order and V-order within each span,
    /// each reached by a descent of the list as
    /// [`iter_resolve`](M5State::iter_resolve) reaches a span, and each
    /// answers for the positions its span holds of it: a block an end of a
    /// span cuts is one block, read for the part inside the span. The
    /// footprint is those blocks' alone, normalized, in `doc`'s
    /// V-coordinates; a span that is no ordinal-level depth-2 content
    /// V-span resolves no block, as it resolves no ispan.
    ///
    /// The second answer is `None` where every block the region resolves
    /// was read, and otherwise where the rest begins: the V-ordinal, within
    /// the span it belongs to, of the first block past the `most` read —
    /// the span's own start where that block opens before it. A page so
    /// ends at a block's reach and never inside one. With `most` at zero
    /// nothing is read, and the rest begins at the region's first block.
    ///
    /// **Cost**: a descent a span, then `blocks read × |coverage|` pair
    /// tests, at most `most × |coverage|`, and the footprint built before
    /// it is normalized is at most as many V-spans; a block no span of the
    /// coverage reaches is tested by its two bounds and builds nothing.
    /// Admission control is the caller's, as `project`'s is.
    pub fn project_stretch(&self, doc: &Address, region: &[Span], coverage: &SpanSet, most: usize) -> (SpanSet, Option<Nat>) {
        let covers = Covered::of(coverage);
        let list = self.content_list(doc);
        let mut vspans: Vec<Span> = Vec::new();
        let mut read = 0usize;
        for span in region {
            let Some(vspan) = as_ordinal_vspan(span).filter(|vspan| vspan.is_content()) else {
                continue;
            };
            let lo = std::cmp::max(vspan.ordinal.clone(), Nat::one());
            let hi = vspan.ordinal + vspan.count;
            for block in list.iter_blocks_from(&self.origins, &lo) {
                if block.v_start >= hi {
                    break;
                }
                if read == most {
                    return (footprint(vspans), Some(std::cmp::max(block.v_start, lo)));
                }
                read += 1;
                covers.footprint_in(&block, Some((&lo, &hi)), &mut vspans);
            }
        }
        (footprint(vspans), None)
    }

    /// Returns whether `doc`'s content holds any address `coverage` contains.
    ///
    /// That is, whether its [`project`](M5State::project) footprint is
    /// non-empty: exactly `!project(doc, coverage).is_empty()`, answered
    /// without building the footprint — the same ispan-by-cover question
    /// `project` asks, stopping at the first yes, so nothing is held beyond
    /// one pair's transient. The present tense of the corpus's I-side
    /// containment (FD-FIND), and the narrowing that turns
    /// [`docs_ever_containing`](M5State::docs_ever_containing)'s candidates
    /// into present containers — what M6's FINDDOCSCONTAINING asks of each
    /// candidate its reader may read.
    ///
    /// Total for any coverage, mixed-length included: each ispan is asked about
    /// a cover through the ispan's own offset arithmetic
    /// (`Ispan::offsets_covered_by`, both of whose branches are total), never
    /// through the carried-ispan test's chain match (`IspanUnion::covers`), which
    /// is sound only between two ispans — a subtree cover holds addresses of
    /// every length beneath it. Content subspace only, as `project` is.
    ///
    /// **Cost**: at most `#ispans(doc) × |coverage|` pair tests — `project`'s
    /// factors, whose admission control stays the caller's — and no heap
    /// beyond the coverage's reaches, taken once a span, and one ispan for
    /// a block some span overlaps: a block is asked by its two bounds
    /// first. Absent doc or empty coverage ⇒ `false`.
    pub fn arranges_any(&self, doc: &Address, coverage: &SpanSet) -> bool {
        let covers = Covered::of(coverage);
        self.content_list(doc).iter(&self.origins).any(|ispan| covers.reaches(&ispan))
    }

    /// Returns the current image cover: `⋃ r.iextent()` over the content ispans.
    ///
    /// It is M5-internal — the SHOWDELETIONS operand consumed only by
    /// `deletions` (§2/§9). Union (concatenation) only; possibly mixed-length
    /// across transcluded origins — never blindly normalized, and it never
    /// crosses a module seam.
    fn content_image(&self, doc: &Address) -> SpanSet {
        self.content_list(doc).image(&self.origins)
    }

    /// Returns R↾doc: the iextent cover of everything `doc` ever contained.
    ///
    /// It is the relation's own two parts — the list a snapshot named for
    /// `doc`, then the spans appended for it (`Provenance::ever_contained`)
    /// — and, ahead of them for a member a shot minted, the member's
    /// arrangement: no span is stored for such a member's mint, since no
    /// record takes a position out of it (P4★ on [`M5State`]), so what it
    /// arranges is what it ever contained. M5-internal, raw and possibly
    /// mixed-length, as [`content_image`](M5State::content_image) is.
    fn ever_contained(&self, doc: &Address) -> SpanSet {
        let recorded = self.provenance.ever_contained(doc, &self.origins);
        if self.shot_terms(doc).is_none() {
            return recorded;
        }
        self.content_list(doc).iter(&self.origins).map(|ispan| ispan.iextent()).chain(recorded.iter().cloned()).collect()
    }

    /// Returns what `doc` has ever contained, minus its current content image.
    ///
    /// It is the SHOWDELETIONS primitive (§9; ASN-0047 P2; ASN-0075's
    /// `DELETED(a, d) ≡ (a, d) ∈ R ∧ a ∉ ran(M(d))`), computed per
    /// level-class — both operands are iextent-covers that mix origin-lengths
    /// when `doc` transcludes across heterogeneous-depth documents, so each is
    /// partitioned by endpoint length (M1's `by_level_class`),
    /// `difference_sets` ispans within each class, and the per-class results
    /// are unioned. Per-class is also the correct semantics:
    /// different-length addresses are distinct and cannot cancel. Classes
    /// ascend by endpoint length, the partition being ordered. M6 reads
    /// SHOWDELETIONS straight off this — neither operand crosses the
    /// boundary. Fault-free.
    ///
    /// **Cost, and who owns it** — the historical operand can dominate, and
    /// the answer's size bounds none of it. Per call both operands are rebuilt
    /// and partitioned, and each per-class `difference_sets` normalizes and
    /// sorts its two operands, so the work is
    /// `Θ(|R↾doc| log |R↾doc| + #ispans(doc) log #ispans(doc))` and the transient
    /// heap is several full copies of each operand. `|R↾doc|` —
    /// [`recorded_span_count`](M5State::recorded_span_count), cheap to read,
    /// which counts what this read walks: the list a snapshot named for
    /// `doc`, the spans appended since, and a shot's member's own
    /// arrangement — is not bounded here. Its appended part is monotone (P2,
    /// R losing no member): every ispan `doc` has placed, grown by INSERT, by
    /// COPY, REINSTATE and an edit up to
    /// [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS) per request; its named
    /// part is the ispan count of the source a `stage` or a `version` shared,
    /// which has no ceiling
    /// ([`Vstream::version`](crate::Vstream::version)); so a document that has
    /// deleted much more than it holds costs far more here than its current
    /// arrangement suggests. A member a shot minted answers nothing deleted:
    /// its historical operand is its arrangement, and its deposits' spans
    /// lie in it. There is no index over R in v1 (Open decision #3)
    /// and no admission gate: this read refuses nothing and bounds nothing, so
    /// admission control and concurrency for the query that composes on it
    /// are the caller's, as they are for
    /// [`docs_ever_containing`](M5State::docs_ever_containing) — and a request
    /// naming two documents is not a small request whatever its size.
    pub fn deletions(&self, doc: &Address) -> SpanSet {
        let image = self.content_image(doc).by_level_class();
        // A class the current image does not reach subtracts nothing.
        let absent = SpanSet::empty();
        let mut out = SpanSet::empty();
        for (len, ever) in self.ever_contained(doc).by_level_class() {
            let now = image.get(&len).unwrap_or(&absent);
            let deleted = difference_sets(&ever, now).expect(
                "per-class operands share one length class, and every span of \
                 either is an ispan I-extent hence level-uniform — the gate passes",
            );
            out = union(&out, &deleted);
        }
        out
    }

    /// Returns the fork source of `doc`: the address `doc` was born sharing.
    ///
    /// It is the `source` of the
    /// [`VersionSnapshot`](crate::M5Rec::VersionSnapshot) that minted it,
    /// which is the reading surface `version` resolved at the mint — a version
    /// member where the source had a chain (its head, pinned then, or the
    /// member named), the bare document otherwise — and which the doc-metadata
    /// read serves as `source` to every reader of the fork (the fork-source
    /// design record).
    ///
    /// **The invariant** it answers under is SOURCE★, stated on [`M5State`]:
    /// the entry is written by the `version` record alone, once, at the
    /// mint, and never moved — not by a shot, which mints its member off no
    /// source, not by a placement, not by a `fork`, which reaches this slice
    /// with no record. So `Some` exactly for a document a `version` minted,
    /// an owned member and a cross-owner fork alike, and `None` for every
    /// other address: a trunk document no `version` minted, a shot member, a
    /// `fork`-minted or created document, and an address never minted. The
    /// answer is one hop — a fork of a fork answers the fork it was taken
    /// from, never the line's root — and it is the same at every position
    /// from the mint on, the fact being immutable.
    ///
    /// Answers the address named, as every read here does: a trunk whose
    /// chain a `version` opened answers its own entry — `None` unless a
    /// `version` minted the trunk itself — never its member's source; a
    /// member answers its own. One map lookup, reading no ispan; the address
    /// is lent, as [`shot_terms`](M5State::shot_terms) lends the terms, and a
    /// caller keeping it clones it.
    pub fn fork_source(&self, doc: &Address) -> Option<&Address> {
        self.fork_sources.get(doc)
    }

    /// Returns the count of `doc`'s fork source that its copy took.
    ///
    /// It is the width of the ispan-list the
    /// [`VersionSnapshot`](crate::M5Rec::VersionSnapshot) that minted `doc`
    /// shared, noted by the fold beside the source at that record's commit
    /// (skep #1111), zero for an empty surface — which the doc-metadata read
    /// serves as `source_copied` beside `source`. A source that is a trunk's
    /// head or a memberless edition keeps growing by declared deposits after
    /// the copy (PUB-2.66), and the count stays where the copy ended,
    /// saying how much of the source the fork held. It is the fork's own
    /// count at its mint, the share copying the source's whole content, so
    /// it tells a reader of `doc` nothing of the source `doc` did not hold
    /// (PUB-1.13).
    ///
    /// **The invariant** it answers under is SOURCE★, stated on [`M5State`]:
    /// noted by the record that notes the source, once, and never moved. So
    /// `Some` exactly where [`fork_source`](M5State::fork_source) is `Some` —
    /// an owned member, a cross-owner fork and a staged draft alike — and
    /// `None` for every other address. For a staged draft it is the copy's
    /// own count of its source, which is the recorded base's extent where the
    /// draft was staged from a published surface and the source draft's
    /// count where it is an alternative, whose base is inherited; and it
    /// stays put when the draft's publications or landings move the base.
    ///
    /// Answers the address named, as every read here does; one map lookup,
    /// reading no ispan. The count is lent, as `fork_source` lends the address.
    pub fn fork_source_copied(&self, doc: &Address) -> Option<&Nat> {
        self.source_copied.get(doc)
    }

    /// Returns the recorded base of `draft`: where its next publication
    /// lands, and the merge it carries.
    ///
    /// It is the [`DraftBase`] the staging operation
    /// ([`Vstream::stage`](crate::Vstream::stage)) recorded when it minted
    /// `draft` — the member or memberless document copied from with the
    /// extent the copy took, or an alternative's inherited base with its
    /// source draft and its inherited marker — as the draft's own
    /// publications and the landings that named a base since moved it:
    /// `base` the member the draft's last own publication minted
    /// ([`Shot::moves_base_of`](crate::Shot::moves_base_of)), or the base a
    /// landing named — its head, or the old base an undo restores — and
    /// `extent` that member's whole count at the shot, or the extent the
    /// landing named, never past its member's count (B3-S10; the landing
    /// lane), and `merge` the marker the last landing set, `None` where it
    /// set none or a shot cleared it — or the stamped marker a landing put
    /// back as it stood, its `at` its own (skep #870) — which the
    /// doc-metadata read serves as `base`, `base_copied` and `merge` to every
    /// reader of the draft; `stamped` the markers the fold stamped on it
    /// since its base last moved at a shot, read by the landing op alone. A
    /// shot that publishes the draft's words keeping its base moves neither.
    ///
    /// **The invariant** it answers under is BASE★, stated on [`M5State`]:
    /// the entry is written by the staging record and the landing's — its
    /// base record or its restore record — moved
    /// by the placing record of every shot that is the draft's own
    /// publication, and by nothing
    /// else. So `Some` for every draft the operation made with a base to
    /// record, and for a draft whose own publication the board recorded;
    /// `None` for every other address: a `create_new_document` or `fork`
    /// draft never staged and never published, an alternative of a draft
    /// the board held no base for, a version member, a trunk, an address
    /// never minted.
    ///
    /// Answers the address named, as every read here does; one map lookup,
    /// reading no ispan. The record is lent, as
    /// [`fork_source`](M5State::fork_source) lends the address, and a caller
    /// keeping it clones it.
    pub fn draft_base(&self, draft: &Address) -> Option<&DraftBase> {
        self.draft_bases.get(draft)
    }

    /// Returns the R⁻¹ candidate documents for `coverage` (§9; Conflicts #6).
    ///
    /// They are every document with a recorded span not `Separated` from a
    /// span of `coverage`, distinct and in deterministic Tumbler order: a
    /// candidate superset of ASN-0124's FD-HIST `finddocs_R` (the documents
    /// that have ever contained an address of `coverage`), and not that set
    /// itself: `SpanRel::Adjacent` is touching with the spans half-open, so an
    /// adjacent recorded span shares no position with the coverage and its
    /// document need never have contained an address of `coverage` at all.
    ///
    /// **Why the coarse test.** Membership is decided by M1's
    /// `classify_spans`, which is total and length-gate-free, so a
    /// mixed-length coverage — which is what transclusion across
    /// heterogeneous-depth origins produces — is answered without the
    /// level-class discipline. Exact ever-containment would cost a per-class
    /// intersection of the whole relation against the coverage, which this
    /// read declines; the narrowing below removes the difference anyway.
    ///
    /// **History, not containment**, and the corpus keeps the two apart:
    /// present containment is `finddocs` (FD-FIND), whose members each carry a
    /// live witness (FD-SOUND), and it is a subset of this answer (FD-SUPER).
    /// Two narrowings separate them — from order-overlap to genuine
    /// ever-containment, and from ever to now, the second being FD-GHOST's
    /// `ghosts`, documents that held queried material at some past boundary
    /// and hold none of it now. A caller wanting present containment
    /// discharges both at once with
    /// [`arranges_any`](M5State::arranges_any)`(d, coverage)` — `project(d,
    /// coverage) ≠ ⟨⟩` without the footprint — off the same M2 snapshot, which
    /// answers from the live arrangement and so admits neither a ghost nor a
    /// merely adjacent candidate (M6's FINDDOCSCONTAINING).
    ///
    /// **A superset with no false negatives**: a document genuinely holding an
    /// address of `coverage` holds it in a recorded span that overlaps it in
    /// the tumbler order (P4★ puts every present containment in R), so it is
    /// always a candidate — which is what makes the narrowing sound. Total
    /// for any coverage, mixed-length included.
    ///
    /// **Where R↾doc is read from.** The relation's own two parts — the list
    /// a snapshot named for a document, and the spans appended for it — and
    /// then every member a shot minted, read off its arrangement, ispan by
    /// ispan: no span is stored for such a member's mint (P4★). An ispan of the
    /// arrangement is the union of the ispans its shot and its deposits
    /// placed, I-adjacent ones merged, and overlap-or-adjacency with a
    /// coverage span is the same question of a merged ispan as of its parts,
    /// so a member is a candidate exactly where the spans its placements
    /// would have recorded made it one.
    ///
    /// **Cost, and who owns it.** Per call: at most one span comparison for
    /// every pair of (recorded span, coverage span) over the whole relation
    /// and (arranged ispan, coverage span) over every shot's member —
    /// a document's walk stops at its first match — the coverage's
    /// endpoints derived once a call, and a recorded span or an ispan compared
    /// on its origin's components and its two ordinals, with no span built
    /// for it. Neither factor is bounded here — R never
    /// loses a member (P2), so it is the sum of every ispan ever placed by any
    /// document, of every list a snapshot named, and of every shot member's
    /// ispan count, each member walked for itself whatever it shares with its
    /// base; and `coverage` is as large as the caller's own aggregation
    /// (M6 builds it from region images, whose size is the source documents'
    /// fragmentation, and caps it as it is produced). There is no index over R
    /// in v1 (Open decision #3, which belongs here, R's owner) and no
    /// admission gate: this method refuses nothing and bounds nothing, so
    /// admission control and concurrency for the query that composes on it
    /// are the caller's, and a route that carries this read owes that number.
    /// The relation's total size has no cheap read: it is
    /// [`recorded_span_count`](M5State::recorded_span_count) summed over every
    /// document, which v1 does not keep.
    pub fn docs_ever_containing(&self, coverage: &SpanSet) -> Vec<Address> {
        let covers = Covers::of(coverage);
        let mut docs = self.provenance.docs_ever_containing(&covers, &self.origins);
        for member in self.shot_members() {
            let held = || self.content_list(member).iter(&self.origins).any(|ispan| covers.touch_ispan(&ispan));
            if !docs.contains(member) && held() {
                docs.insert(member.clone());
            }
        }
        docs.into_iter().collect()
    }
}

#[cfg(test)]
mod tests;
