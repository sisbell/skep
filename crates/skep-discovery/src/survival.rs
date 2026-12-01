//! §6 — the pre-edit link-survival check (ASN-0117), which the crate calls
//! the delete-orphan preview: which links a proposed DELETE would ORPHAN from
//! `d`. The survival it checks is a link's discoverability from `d`, the one
//! thing ASN-0117 lets a delete take: ASN-0117's own LINK SURVIVAL — the link
//! and its coverage outlasting every DELETE — holds by construction, and no
//! read checks it. A pure what-if over the snapshot — it never calls M5's
//! delete — built on the F-UDIST set identity
//! `orphaned = findlinks(A_del) ∖ findlinks(retained)` over the ACTIVE
//! view (a nullified link that lost its last witness in `d` is NOT reported —
//! a deliberate divergence from ASN-0117's `D(d,Σ)` over `dom(L)`,
//! Conflicts #8). The preview is of the DELETE requested, never of a clipped
//! one: it restates M5's DELETE admission, which M5 keeps private, in
//! [`DeletePartition::of`], the one element here a change to DELETE's
//! admission changes.
//!
//! The identity is computed from the DELETED side alone: M7's index is
//! stabbed with the removed stretch's ispans, and each link they touch is
//! tested against one union of the kept ispans' I-extents (`sets`'
//! `ExtentUnion`), so the document's kept ispans cost the preview one sort
//! and no probe of the index.

use num_traits::{One, Zero};
use skep_address::{Address, Nat, Span};
use skep_arrangement::{M5State, Ispan, VPos, MAX_PLACED_ISPANS};
use skep_kernel::Snapshot;
use skep_links::{LinkState, Touch, View};

use crate::home::home_admitted;
use crate::image::content_vspan;
use crate::sets::{distinct, extents, probes, ExtentUnion, V1_SLOTS};
use crate::types::{OrphanError, OrphanReport, PreviewWork};
use crate::DiscoveryWorld;

/// `d`'s content as a requested DELETE `[p, p + width)` partitions it —
/// ASN-0117's three-region (prefix/deleted/suffix) partition: the range it
/// takes, and the prefix `[1, p)` and suffix `[p + width, n_C]` it leaves,
/// each `None` where it is empty — no prefix at `p = 1`, and no suffix once
/// the range reaches `n_C`. All three are built by the query surface's own
/// V-span constructor, [`content_vspan`], so what M5 resolves is the shape the
/// region gate accepts.
struct DeletePartition {
    deleted: Span,
    prefix: Option<Span>,
    suffix: Option<Span>,
}

impl DeletePartition {
    /// The partition, or the refusal of the range's shape —
    /// `NotContentSubspace`, then `EmptyWidth`, then `OutOfBounds` — that M5's
    /// DELETE gives the same request, in the order and under the labels
    /// [`delete_orphans_on`] states. The document gate is not this element's:
    /// the preview asks it first, as M5's DELETE does.
    ///
    /// A RESTATEMENT. M5 keeps DELETE's admission pair (ASN-0117)
    /// crate-private — `arranges_content_position`, the position test behind
    /// its `NotArranged` (`p ∈ [1, n_C]`), and `contains_content_range`, the
    /// containment test behind its `OutOfBounds` (`p + width ≤ n_C + 1`) — so
    /// the bounds check here is a second statement of the two, folded into one
    /// check as [`delete_orphans_on`] states. The two statements change
    /// together: the admission grid in `tests/it/survival.rs` holds this one to
    /// M5's DELETE on every request it draws. The partition is built from the
    /// check's own arithmetic, so the deleted range is never clipped and
    /// neither side's count can underflow — the check holds `p ≥ 1` and
    /// `p + width ≤ n_C + 1`.
    fn of(
        m5: &M5State,
        d: &Address,
        p: &VPos,
        width: &Nat,
    ) -> Result<DeletePartition, OrphanError> {
        if !p.is_content() {
            return Err(OrphanError::NotContentSubspace); // s_C only (mirror M5 DeleteError)
        }
        let p_ordinal = &p.ordinal;
        if width.is_zero() {
            return Err(OrphanError::EmptyWidth); // mirror M5 EmptyWidth
        }
        let suffix_start = p_ordinal + width; // the first position past the deleted range
        let content_end = m5.content_count(d) + Nat::one(); // n_C + 1, past the arranged content
        if p_ordinal.is_zero() || suffix_start > content_end {
            return Err(OrphanError::OutOfBounds); // folds M5's NotArranged + OutOfBounds, width ≥ 1
        }
        let suffix_count = &content_end - &suffix_start;
        Ok(DeletePartition {
            deleted: content_vspan(p, width)
                .expect("p is s_C and width ≥ 1, both refused above when not"),
            prefix: content_vspan(&VPos::content(Nat::one()), &(p_ordinal - Nat::one())),
            suffix: content_vspan(&VPos::content(suffix_start), &suffix_count),
        })
    }
}

/// Pre-edit what-if (ASN-0117): the links the proposed DELETE `[p, p+width)`
/// would orphan from `d` — read-only, never the edit path.
///
/// Refuses the requests DELETE refuses on its checks of the REQUEST — its
/// target's registration and its range's shape — so the preview is of the
/// REQUESTED delete and never a silently-clipped different one:
/// `DocNotRegistered`; non-`s_C` `p` → `NotContentSubspace`; zero `width` →
/// `EmptyWidth`; and `p < 1 ∨ p + width > n_C + 1` → `OutOfBounds`, the
/// single check to which M5's `NotArranged` + `OutOfBounds` pair is jointly
/// equivalent under width ≥ 1.
///
/// TWO of M5's DELETE refusals have no counterpart here, and they are not
/// alike:
///
/// * The ω GATE, by decision. M5 refuses a caller who does not own `d` with
///   `NotOwner`; this takes no `Caller`, so it answers alike for every asker,
///   and a non-owner previewing a delete they cannot perform gets the
///   preview. That is not M8's word to withhold — ownership is M5's rule and
///   the session is M10's — and it is a fact about the ASKER, where every
///   check above is a fact about the request.
/// * The PUBLICATION refusal, as a GAP and not a decision. M5 refuses
///   `PublishedTarget` (PUB-2.11) on a `d` whose document is published —
///   after registration, ahead of every shape check this mirrors, and for
///   `Caller::System` as for a principal — so a published `d` is refused
///   there and answered here. That is a fact about the request's TARGET,
///   which the reason given for the ω gate does not reach, and it does worse
///   than answer for an edit M5 refuses: on a bare published `d` that has a
///   member, this reads `d`'s own arrangement, whose content is frozen at its
///   pre-chain state, while every reader of `d` answers from its trunk head
///   (PUB-2.53) — so the report describes positions no reader of `d` sees.
///   On every `d` M5's DELETE admits, `d` IS its own reading surface, which
///   is why the preview reads `d` and does not float.
///
/// And ONE refusal is the preview's own, which DELETE has no word for
/// because DELETE holds no ispan live: `ImageTooLarge`, asked last, when the
/// ispans the preview would hold are past M5's `MAX_PLACED_ISPANS`, the
/// store's number for the ispans one request commands. The preview resolves
/// the removed stretch's ispans, which it stabs M7's index with, and the
/// kept ones — the content the delete leaves and `d`'s link ispans — which
/// it sorts and merges into one union, so these ispans are what one request
/// makes it hold, and the count is taken where they are held. It has NO
/// PAGE: the union is whole or it answers nothing, a link's last witness
/// being anywhere in it, so past the number the preview is refused, as a
/// placing request past it is. The ispans counted are `d`'s own, content and
/// link, plus one for each end of the range that falls INSIDE an ispan:
/// M5's resolution clips an ispan to the span asked, so the prefix, the
/// deleted range and the suffix each take a piece of an ispan the range
/// cuts. So a `d` whose own ispans are past the number is refused every
/// range; a `d` that one or two cut ispans would carry past it — at the
/// number, or one ispan under — is refused exactly the ranges that cut that
/// many; and every other `d` is answered for every range. A faulty request
/// names its own fault first.
///
/// The accepted set is M5's DELETE admission minus those two gates, and minus
/// every request whose ispans, as its range splits them, are past the
/// number. Two LABELS differ within it, both where M5 would say `NotArranged`
/// (`p ∉ [1, n_C]`): this reports `OutOfBounds` when `width ≥ 1`, and
/// `EmptyWidth` when `width = 0`, because the width check runs ahead of the
/// bounds check here and behind it in M5. A caller relaying a refusal
/// verbatim relays a different word for the same refusal, never a different
/// verdict.
///
/// The report's `orphaned` is in ascending address order — the permanent key
/// every enumeration here reads out by, inherited from walking the links that
/// touch the deleted range in that order.
///
/// `orphaned = findlinks(A_del) ∖ findlinks(retained)` where `retained` =
/// the prefix + suffix content that survives plus the link ispans (a text
/// delete never touches links) — the last-witness condition with no per-pair
/// reasoning. The deleted side stabs the ACTIVE view through the region
/// family's lift, and each link it finds is asked whether it touches the
/// retained side by M7's own overlap, over its v1 slots, against the union
/// of the retained ispans' I-extents — the answer a stab of the retained
/// side gives for that link, without the stab. So a link whose coverage
/// meets `d`'s ispan extents only strictly beneath a deleted address is
/// reported orphaned — the one shape the crate header states — though it
/// has no witness in `d` in ASN-0117's sense (an arranged address its
/// coverage contains), and ASN-0117's `D(d,Σ)`, over ASN-0098's membership,
/// never counted it discoverable from `d`. The global-ghost determination
/// (LP17 — discoverable from NO document) reaches provenance R and is M6
/// territory; M8 stops at the per-document set.
///
/// The result-set filter (PUB round 2, lane 3.3, §3; PUB-7.18): the preview
/// is read home by home — the candidate homes of the deleted ispans at every
/// slot, in address order, the reader asked of each ONCE ahead of its links,
/// and for each admitted home the identity above over that home's links
/// alone — so a home the reader may not read costs one test and none of its
/// links are read, and a home none of whose links touch the deleted range is
/// never named. A `d` argument's own readability is the caller's
/// doc-argument consult (pre-dispatch), not this preview's. Membership in
/// the identity is per link, so the per-home identities concatenated are the
/// filtered identity: the rule changes which orphans are reported and never
/// which links are orphaned.
///
/// [`delete_orphans_counted_on`] is this read with its work beside the
/// report.
pub fn delete_orphans_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    p: &VPos,
    width: &Nat,
    readable: &dyn Fn(&Address) -> bool,
) -> Result<OrphanReport, OrphanError> {
    delete_orphans_counted_on(s, d, p, width, readable).map(|(report, _)| report)
}

/// Returns [`delete_orphans_on`]'s report beside the work it took.
///
/// The one body both run, so the report is the same and the count is of the
/// read that made it: the spans handed to M7's index, the ispans the kept
/// union was built of and the pieces it holds, the links tested against it
/// and the span tests they took ([`PreviewWork`]). What a caller pricing a
/// preview reads: the index probes follow the removed stretch, the union
/// the document, and the tests the links the stretch touches.
///
/// # Errors
///
/// [`delete_orphans_on`]'s, in its order.
pub fn delete_orphans_counted_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    p: &VPos,
    width: &Nat,
    readable: &dyn Fn(&Address) -> bool,
) -> Result<(OrphanReport, PreviewWork), OrphanError> {
    let w = s.world();
    if !w.m3().is_registered_document(d) {
        return Err(OrphanError::DocNotRegistered);
    }
    // DELETE's checks of the range's shape, restated, and the partition the
    // range makes of `d`'s content.
    let DeletePartition {
        deleted,
        prefix,
        suffix,
    } = DeletePartition::of(w.m5(), d, p, width)?;
    // The placing budget as `d` alone already settles it, off M5's own
    // `#ispans`, which reads no ispan: the partition's three spans cover
    // `[1, n_C]` and every content ispan contributes at least one piece, so
    // this is a LOWER bound on the exact count taken after they resolve, and
    // refuses nothing that check would admit. What it buys is that a `d`
    // past the budget however the range falls is refused without its
    // arrangement being resolved into a vector first.
    let link_ispan_count = w.m5().link_ispan_count(d);
    if w.m5().content_ispan_count(d) + link_ispan_count > MAX_PLACED_ISPANS {
        return Err(OrphanError::ImageTooLarge);
    }

    let a_del = w.m5().resolve(d, &deleted);
    // The surviving ispans, owned, for the union to sort: the CONTENT ones
    // pulled off M5's lazy resolution, and `d`'s link ispans after them — a
    // text delete never touches links — each built from M5's loan.
    let mut retained: Vec<Ispan> = Vec::new();
    for span in [prefix, suffix].into_iter().flatten() {
        retained.extend(w.m5().iter_resolve(d, &span));
    }
    // The placing budget, exactly, on the ispans the preview holds: the
    // deleted range's and the retained, after every check of the request.
    // The content is counted RESOLVED because the exact count holds the
    // pieces the range's two ends cut out of ispans, which no count M5
    // publishes shows; the link ispans, which no text range cuts, are
    // counted off M5's own `#ispans` — the count the pre-check read — before
    // one of them is built.
    if a_del.len() + retained.len() + link_ispan_count > MAX_PLACED_ISPANS {
        return Err(OrphanError::ImageTooLarge);
    }
    retained.extend(w.m5().link_ispans(d).map(|ispan| ispan.to_ispan()));
    let mut work = PreviewWork { kept: retained.len(), ..PreviewWork::default() };
    let deleted = extents(&a_del);
    let kept = ExtentUnion::of(retained);
    work.pieces = kept.pieces();
    // The candidate homes of the DELETED side at every slot, in one walk:
    // the three pairs are the deleted ispans at FROM, TO, TYPE. A home they
    // name is asked of the reader once and, admitted, read within the home;
    // a home only the retained side would name touches nothing the delete
    // takes, and no probe names it.
    let l = w.links();
    work.probes = V1_SLOTS.len() * deleted.spans().count();
    let mut orphaned = Vec::new();
    for touch in l.homes_touching(V1_SLOTS.map(|slot| (slot, &deleted))) {
        if !home_admitted(readable, touch.home()) {
            continue; // PUB-6.13 — an unreadable home's orphans are never read
        }
        // The relative complement is walked from the DELETED side — a link
        // touching what goes is kept unless the retained side also holds
        // it, which the union answers — never a symmetric difference, which
        // would fold in the plainly-surviving links.
        for a in touching_deleted(l, &touch) {
            work.candidates += 1;
            if !touches_kept(l, &a, &kept, &mut work.tests) {
                orphaned.push(a);
            }
        }
    }
    Ok((OrphanReport { orphaned }, work))
}

/// One home's links touching the deleted side of the preview's identity —
/// the disjunction over the v1 slots of the per-home stab, each slot over
/// the spans that named the home at that slot's pair, at the parts that
/// named them — each link once, in address order.
fn touching_deleted(l: &LinkState, touch: &Touch<'_>) -> Vec<Address> {
    distinct(l.stab_in_slots(touch, probes(0), View::Active)).collect()
}

/// Returns whether link `a` touches the retained side: whether a span of
/// one of its v1 slots overlaps an I-extent `kept` holds — the answer M7's
/// stab of the retained ispans gives for the link, slot by slot and by the
/// same relation.
///
/// `tests` counts the spans asked of the union, the test stopping at the
/// first the union meets.
///
/// **Precondition.** `a` is a resident link: one a stab of this state found.
fn touches_kept(l: &LinkState, a: &Address, kept: &ExtentUnion, tests: &mut usize) -> bool {
    let link = l.readlink(a).expect("a link the stab found is resident");
    V1_SLOTS.into_iter().filter_map(|slot| link.slot(slot)).any(|end| {
        end.spans().any(|span| {
            *tests += 1;
            kept.touches(&span.start(), &span.reach())
        })
    })
}
