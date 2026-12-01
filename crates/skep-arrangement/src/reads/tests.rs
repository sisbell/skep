use std::collections::BTreeSet;

use super::*;
use crate::state::M5Rec;
use crate::testutil::{a, ca, doc1, doc2, la, n, ispan, t, vca, vp, vspan};
use skep_address::subtree_of;
use skep_kernel::Seq;

fn place(s: &M5State, doc: &Address, at: u32, ispans: Vec<Ispan>) -> M5State {
    s.apply_m5(Seq(1), &M5Rec::ContentPlace {
        doc: doc.clone(),
        at: n(at),
        ispans,
    })
}

fn arranged() -> M5State {
    // doc1 content: ca(1..3) then a transcluded length-9 ispan vca(1..2).
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    place(&s, &doc1(), 4, vec![ispan(&vca(1), 2)])
}

#[test]
fn resolve_folds_every_malformed_request_to_nothing() {
    // §2: every malformed request folds to ⟨⟩ — never a fault.
    let s = arranged();
    // The usable form resolves.
    assert_eq!(s.resolve(&doc1(), &vspan(1, 1, 3)), vec![ispan(&ca(1), 3)]);
    // #start ≠ 2 (both < 2 and > 2).
    let shallow = Span::new(t(&[5]), t(&[1])).expect("T12");
    assert!(s.resolve(&doc1(), &shallow).is_empty());
    let deep = Span::new(t(&[1, 1, 1]), t(&[0, 0, 1])).expect("T12");
    assert!(s.resolve(&doc1(), &deep).is_empty());
    // #width ≠ 2 alone: T12 admits this span (action point 2 ≤ #start 2),
    // its start is a well-formed V-position and its width position 1 is
    // zero, so only the width-length clause refuses it. Served, it would
    // resolve five content ordinals for a span whose reach is [1, 6, 0].
    let deep_width = Span::new(t(&[1, 1]), t(&[0, 5, 0])).expect("T12: action point 2 ≤ #start");
    assert!(s.resolve(&doc1(), &deep_width).is_empty());
    // Non-ordinal width [m, n] with m > 0 (action-point-1).
    let action_point_1 = Span::new(t(&[1, 1]), t(&[1, 0])).expect("T12");
    assert!(s.resolve(&doc1(), &action_point_1).is_empty());
    // Unknown subspace selects no ispan-list.
    let odd = Span::new(t(&[3, 1]), t(&[0, 1])).expect("T12");
    assert!(s.resolve(&doc1(), &odd).is_empty());
    // Absent doc.
    assert!(s.resolve(&doc2(), &vspan(1, 1, 1)).is_empty());
}

#[test]
fn resolve_serves_the_link_subspace_off_its_own_ispan_list() {
    // §2: the span's subspace numeral selects the ispan-list, so a link
    // span resolves against the LINK ispans — which is what makes COPY's
    // `SourceNotContentSubspace` a needed guard rather than a formality,
    // and what M7 relies on when it builds a slot endset.
    let s = arranged();
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(2) });
    assert_eq!(s.resolve(&doc1(), &vspan(2, 1, 2)), vec![ispan(&la(1), 2)]);
    // Clipped to n_L, exactly as the content side is.
    assert!(s.resolve(&doc1(), &vspan(2, 3, 1)).is_empty());
}

#[test]
fn resolve_clips_the_over_reach_and_preserves_v_order() {
    // ASN-0118 accept-and-intersect: over-reach silently clipped; V-order
    // preserved across the transclusion seam.
    let s = arranged();
    let got = s.resolve(&doc1(), &vspan(1, 2, 10));
    assert_eq!(got, vec![ispan(&ca(2), 2), ispan(&vca(1), 2)]);
}

#[test]
fn the_arrangement_states_which_positions_it_admits() {
    // §1/§3/§4/§8: the placement boundary, the arranged position, the
    // containment of a range and the seating of a link are all facts
    // about the arrangement, so the arrangement answers them.
    let s = arranged(); // n_C = 5
    assert!(s.admits_content_boundary(&doc1(), &n(1)));
    assert!(s.admits_content_boundary(&doc1(), &n(6))); // the append boundary
    assert!(!s.admits_content_boundary(&doc1(), &n(0)));
    assert!(!s.admits_content_boundary(&doc1(), &n(7)));
    // An empty document admits ordinal 1 and nothing else.
    assert!(s.admits_content_boundary(&doc2(), &n(1)));
    assert!(!s.admits_content_boundary(&doc2(), &n(2)));
    // Arranged positions stop one short of that boundary.
    assert!(s.arranges_content_position(&doc1(), &n(5)));
    assert!(!s.arranges_content_position(&doc1(), &n(6)));
    assert!(!s.arranges_content_position(&doc1(), &n(0)));
    assert!(!s.arranges_content_position(&doc2(), &n(1)));
    // A FRESH position (the deposit shape) is one past the extent: the
    // append boundary and beyond, in the content subspace alone.
    assert!(s.names_fresh_content_position(&doc1(), &vp(1, 6)));
    assert!(s.names_fresh_content_position(&doc1(), &vp(1, 9)));
    assert!(!s.names_fresh_content_position(&doc1(), &vp(1, 5)));
    assert!(!s.names_fresh_content_position(&doc1(), &vp(1, 1)));
    assert!(!s.names_fresh_content_position(&doc1(), &vp(2, 6)));
    assert!(s.names_fresh_content_position(&doc2(), &vp(1, 1)));
    assert!(!s.names_fresh_content_position(&doc2(), &vp(1, 0)));
    // Containment: [from, from + width) must fit the arranged content.
    assert!(s.contains_content_range(&doc1(), &n(2), &n(4)));
    assert!(!s.contains_content_range(&doc1(), &n(2), &n(5)));
    // Seating is I-extent membership, so an interior position of a
    // coalesced link ispan counts.
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(2) });
    assert_eq!(s.link_ispans(&doc1()).len(), 1);
    assert!(s.seats_link(&doc1(), &la(1)));
    assert!(s.seats_link(&doc1(), &la(2)));
    assert!(!s.seats_link(&doc1(), &la(3)));
    assert!(!s.seats_link(&doc2(), &la(1)));
}

#[test]
fn the_counts_a_caller_prices_with_are_the_lengths_of_what_they_count() {
    // The quantities the cost statements name, each against the thing it
    // counts: `#ispans` per subspace is the length of what `content_ispans` /
    // `link_ispans` would hand back — ispans, not the positions they cover —
    // and `|R↾doc|` is how many spans R↾doc holds, one per placed ispan,
    // which a delete leaves standing (P2) and a link seat never adds to
    // (J-LV).
    let s = arranged(); // ca(1..3) then vca(1..2): two ispans, two placements
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(2) }); // coalesces
    assert_eq!(s.content_ispan_count(&doc1()), s.content_ispans(&doc1()).len());
    assert_eq!(s.content_ispan_count(&doc1()), 2, "two ispans over five positions");
    assert_eq!(s.link_ispan_count(&doc1()), s.link_ispans(&doc1()).len());
    assert_eq!(s.link_ispan_count(&doc1()), 1);
    assert_eq!(
        s.recorded_span_count(&doc1()),
        s.provenance.ever_contained(&doc1(), &s.origins).len()
    );
    assert_eq!(s.recorded_span_count(&doc1()), 2, "two placements; the seats record nothing");
    // Emptiness is the count's zero, asked of the list rather than summed:
    // a document arranging content is not empty, whatever its links.
    assert!(!s.content_is_empty(&doc1()));
    let s = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(1),
        width: n(5),
    });
    assert_eq!(s.content_ispan_count(&doc1()), 0);
    assert!(s.content_is_empty(&doc1()), "every position removed, the links kept");
    assert_eq!(s.link_ispan_count(&doc1()), 1, "a text delete never touches the links");
    assert_eq!(s.recorded_span_count(&doc1()), 2, "R keeps what the delete removed");
    for count in [
        s.content_ispan_count(&doc2()),
        s.link_ispan_count(&doc2()),
        s.recorded_span_count(&doc2()),
    ] {
        assert_eq!(count, 0, "an absent document");
    }
    assert!(s.content_is_empty(&doc2()), "an absent document");
}

#[test]
fn the_ispans_are_lent_in_v_order_with_their_length_and_reverse_walk() {
    // §2: `content_ispans`/`link_ispans` lend the stored ispans, and the loan
    // forwards what the walk knows — the exact length, which is `#ispans`,
    // the reverse walk, and fusing. A hand-written wrapper can drop a
    // forwarded capability without any signature changing, so each is
    // asked of it here.
    let s = arranged(); // ca(1..3) then vca(1..2)
    let (first, second) = (ispan(&ca(1), 3), ispan(&vca(1), 2));
    assert_eq!(s.content_ispans(&doc1()).collect::<Vec<_>>(), vec![&first, &second]);
    let mut lent = s.content_ispans(&doc1());
    assert_eq!(lent.len(), s.content_ispan_count(&doc1()));
    assert_eq!(lent.len(), 2);
    assert_eq!(lent.next().map(|ispan| ispan.to_ispan()), Some(first.clone()));
    assert_eq!((lent.len(), lent.size_hint()), (1, (1, Some(1))), "the length tracks the walk");
    assert_eq!(lent.next_back().map(|ispan| ispan.to_ispan()), Some(second.clone()), "the reverse walk meets the forward one");
    assert_eq!(lent.len(), 0);
    assert_eq!(lent.next(), None);
    assert_eq!(lent.next(), None, "exhausted stays exhausted");
    assert_eq!(
        s.content_ispans(&doc1()).rev().collect::<Vec<_>>(),
        vec![&second, &first]
    );
    // The link subspace lends its own list, by the same walk.
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    assert_eq!(s.link_ispans(&doc1()).collect::<Vec<_>>(), vec![&ispan(&la(1), 1)]);
    assert_eq!(s.link_ispans(&doc1()).len(), s.link_ispan_count(&doc1()));
    // An absent document lends nothing, in either subspace.
    for mut empty in [s.content_ispans(&doc2()), s.link_ispans(&doc2())] {
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.next(), None);
    }
}

#[test]
fn each_subspace_arranges_the_dense_prefix_its_count_names() {
    // D-SEQ★ (§1; ASN-0047, via contiguity D-CTG★ and minimum-position
    // D-MIN★), which this slice now PUBLISHES rather than merely keeping:
    // a subspace's arranged positions are exactly [1, n_s], the count is
    // the largest of them, and `resolve`'s ispans tile that prefix
    // contiguously from max(ord, 1). All three are what a caller walking
    // an arrangement stands on, so all three are checked — over a
    // fragmented, mixed-length arrangement, after the one fold arm that
    // would open a hole in the middle if the representation admitted one.
    let s = arranged(); // ca(1..3) then vca(1..2): two ispans, two lengths
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(3) }); // not I-adjacent
    let s = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(2),
        width: n(2),
    });
    let at = |subspace: u32, ordinal: &Nat| VPos {
        subspace: n(subspace),
        ordinal: ordinal.clone(),
    };
    for (subspace, count, ispans) in [
        (1u32, s.content_count(&doc1()), s.content_ispans(&doc1())),
        (2, s.link_count(&doc1()), s.link_ispans(&doc1())),
    ] {
        assert!(count >= n(2), "the fixture arranges both subspaces");
        assert_eq!(
            ispans.map(|ispan| ispan.width()).sum::<Nat>(),
            count,
            "subspace {subspace}: the count is the ispan widths' sum"
        );
        // Dense from 1: every ordinal below the count is arranged, and the
        // count is the largest — so one bound settles membership.
        assert_eq!(s.point(&doc1(), &at(subspace, &n(0))), None);
        let mut k = n(1);
        while k <= count {
            assert!(
                s.point(&doc1(), &at(subspace, &k)).is_some(),
                "subspace {subspace}: ordinal {k} is arranged"
            );
            k = &k + &n(1);
        }
        assert_eq!(
            s.point(&doc1(), &at(subspace, &(&count + &n(1)))),
            None,
            "subspace {subspace}: the count is the LARGEST arranged ordinal"
        );
        // The ispans tile V contiguously: accumulating widths from
        // max(ord, 1) names each ispan's own V-start, and the walk ends at
        // the boundary past the prefix.
        for open in [0u32, 1, 2] {
            let mut v = std::cmp::max(n(open), n(1));
            for r in s.resolve(&doc1(), &vspan(subspace, open, 99)) {
                assert_eq!(
                    s.point(&doc1(), &at(subspace, &v)).as_ref(),
                    Some(r.i_start()),
                    "subspace {subspace} from {open}: each ispan begins at the accumulated V-start"
                );
                v = &v + r.width();
            }
            assert_eq!(
                v,
                &count + &n(1),
                "subspace {subspace} from {open}: the ispans tile the whole prefix"
            );
        }
    }
}

#[test]
fn point_answers_m_of_d_and_folds_bad_positions_to_none() {
    let s = arranged();
    assert_eq!(s.point(&doc1(), &vp(1, 1)), Some(ca(1)));
    assert_eq!(s.point(&doc1(), &vp(1, 4)), Some(vca(1)));
    assert_eq!(s.point(&doc1(), &vp(1, 6)), None); // unarranged ordinal
    assert_eq!(s.point(&doc1(), &vp(3, 1)), None); // unknown subspace
    assert_eq!(s.point(&doc1(), &vp(1, 0)), None); // ordinal 0
    assert_eq!(s.point(&doc2(), &vp(1, 1)), None); // absent doc
    // Link subspace answers off the link ispan-list.
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    assert_eq!(s.point(&doc1(), &vp(2, 1)), Some(la(1)));
}

#[test]
fn a_resolution_lifts_to_the_concatenated_iextent_cover() {
    // §2: the ispans `iter_resolve` yields, each lifted by `Ispan::iextent` —
    // ⋃ r.iextent(), not normalized, possibly mixed-length: the cover every
    // aggregator of ispan I-extents builds, under the level-class discipline.
    let s = arranged();
    let cov: SpanSet = s
        .iter_resolve(&doc1(), &vspan(1, 1, 5))
        .map(|r| r.iextent())
        .collect();
    let spans: Vec<Span> = cov.iter().cloned().collect();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].start().len(), 8);
    assert_eq!(spans[1].start().len(), 9); // mixed-length across origins
    assert!(cov.denotes(ca(2).tumbler()));
    assert!(cov.denotes(vca(2).tumbler()));
    assert!(!cov.denotes(ca(4).tumbler()));
}

#[test]
fn project_maps_i_coverage_back_to_v_spans_in_both_branches() {
    let s = arranged();
    // Level-uniform, same-length branch: one element's I-extent.
    let one = SpanSet::singleton(ispan(&ca(2), 1).iextent());
    let got = s.project(&doc1(), &one);
    let spans: Vec<Span> = got.iter().cloned().collect();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].start(), &t(&[1, 2]));
    assert_eq!(spans[0].width(), &t(&[0, 1]));
    // Cross-length fallback: doc1's content-base subtree (length 7) picks
    // out exactly the length-8 positions 1..3, not the transcluded tail.
    let base = subtree_of(&t(&[1, 0, 1, 0, 1, 0, 1]));
    let got = s.project(&doc1(), &SpanSet::singleton(base));
    let spans: Vec<Span> = got.iter().cloned().collect();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].start(), &t(&[1, 1]));
    assert_eq!(spans[0].width(), &t(&[0, 3]));
    // Same-length but NOT level-uniform — M1's length-gated `intersect`
    // faults on it, so it takes the fallback too, and `project`'s
    // fault-free claim covers it. `[ca(3), [2])` opens inside the
    // length-8 ispan and reaches past every address either ispan holds, so
    // it takes that ispan's last position and all of the transcluded one:
    // ordinals 3, 4, 5, coalesced into one span.
    let skew = Span::new(ca(3).tumbler().clone(), t(&[1])).expect("T12: action point 1 ≤ 8");
    assert!(!skew.is_level_uniform());
    let got = s.project(&doc1(), &SpanSet::singleton(skew));
    let spans: Vec<Span> = got.iter().cloned().collect();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].start(), &t(&[1, 3]));
    assert_eq!(spans[0].width(), &t(&[0, 3]));
    // Absent doc ⇒ ⟨⟩; empty coverage ⇒ ⟨⟩.
    assert!(s.project(&doc2(), &one).is_empty());
    assert!(s.project(&doc1(), &SpanSet::empty()).is_empty());
}

#[test]
fn project_reports_content_positions_only() {
    // §2/BH3: I→V projection is the CONTENT subspace's, by construction —
    // link reverse-discovery is M7's. A link-subspace coverage has no
    // footprint here, and mixing one into a content coverage adds
    // nothing: the answer is the content footprint alone. The link
    // addresses share the content addresses' length class, so this is
    // decided by the ispan-lists consulted, not by a length mismatch.
    let s = arranged();
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(2) });
    let links = ispan(&la(1), 2).iextent();
    assert_eq!(links.start().len(), ca(1).tumbler().len());
    assert!(s.project(&doc1(), &SpanSet::singleton(links.clone())).is_empty());
    let mixed: SpanSet = vec![ispan(&ca(2), 1).iextent(), links].into_iter().collect();
    let got = s.project(&doc1(), &mixed);
    let spans: Vec<Span> = got.iter().cloned().collect();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].start(), &t(&[1, 2]));
    assert_eq!(spans[0].width(), &t(&[0, 1]));
}

#[test]
fn project_reports_fragmented_footprints() {
    // ASN-0119 RA7c: a footprint interrupted in V-space comes back as
    // separate V-spans (normalized, so truly separate ranges stay apart).
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 1)]);
    let s = place(&s, &doc1(), 2, vec![ispan(&vca(1), 1)]);
    let s = place(&s, &doc1(), 3, vec![ispan(&ca(2), 1)]);
    // Coverage over ca(1..2) hits V-ordinals 1 and 3, not 2.
    let cov = SpanSet::singleton(ispan(&ca(1), 2).iextent());
    let got = s.project(&doc1(), &cov);
    let spans: Vec<Span> = got.iter().cloned().collect();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].start(), &t(&[1, 1]));
    assert_eq!(spans[1].start(), &t(&[1, 3]));
}

#[test]
fn project_reports_every_position_an_address_occupies() {
    // ASN-0119 RA7c: the footprint is EVERY V-position whose I-address
    // falls in the coverage. A document that transcludes its own text
    // holds those addresses twice, and both occurrences are its
    // footprint. An I→V lookup answering one position per address — Open
    // decision #2's inverse hint, built as a map — keeps the first and
    // loses the second.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    let s = place(&s, &doc1(), 4, vec![ispan(&ca(1), 3)]); // a b c a b c
    let b = SpanSet::singleton(ispan(&ca(2), 1).iextent());
    let spans: Vec<Span> = s.project(&doc1(), &b).iter().cloned().collect();
    assert_eq!(spans.len(), 2, "b at positions 2 and 5");
    assert_eq!(spans[0].start(), &t(&[1, 2]));
    assert_eq!(spans[1].start(), &t(&[1, 5]));
    for span in &spans {
        assert_eq!(span.width(), &t(&[0, 1]));
    }
}

#[test]
fn project_answers_exactly_the_positions_whose_address_the_coverage_contains() {
    // ASN-0119 RA7c as a law: for every coverage span in a generated family
    // and every V-ordinal, the footprint holds [s_C, k] exactly when the span
    // contains M(d)(k) — the oracle being `point` and `Span::contains`, which
    // know nothing of blocks or offsets — and it is normalized. The
    // arrangement is fragmented, mixed in length and holds two addresses
    // twice, and the family's spans open and close on every block seam and
    // inside every block, through both of the ispan's branches.
    let s = place(&arranged(), &doc1(), 6, vec![ispan(&ca(2), 2)]); // ca1 ca2 ca3 vca1 vca2 ca2 ca3
    let mut family: Vec<Span> = Vec::new();
    for lo in 1..=4u32 {
        for hi in lo + 1..=5 {
            family.push(
                Span::from_endpoints(ca(lo).tumbler().clone(), ca(hi).tumbler()).expect("lo < hi"),
            );
        }
    }
    for lo in 1..=2u32 {
        for hi in lo + 1..=3 {
            family.push(
                Span::from_endpoints(vca(lo).tumbler().clone(), vca(hi).tumbler()).expect("lo < hi"),
            );
        }
    }
    for k in 1..=4u32 {
        family.push(Span::new(ca(k).tumbler().clone(), t(&[1])).expect("T12: action point 1 ≤ 8"));
    }
    family.push(subtree_of(&t(&[1, 0, 1, 0, 1, 0, 1])));
    family.push(subtree_of(&t(&[1, 0, 1, 0, 1, 1])));
    assert_eq!(family.len(), 19);
    for cover in &family {
        let footprint = s.project(&doc1(), &SpanSet::singleton(cover.clone()));
        assert!(footprint.is_empty() || footprint.is_normalized(), "{cover:?}");
        for k in 0..=8u32 {
            let expected = s
                .point(&doc1(), &vp(1, k))
                .is_some_and(|address| cover.contains(address.tumbler()));
            assert_eq!(footprint.denotes(&t(&[1, k])), expected, "{cover:?} at ordinal {k}");
        }
        assert!(!footprint.denotes(&t(&[2, 1])), "{cover:?}: the footprint is the content subspace's");
    }
}

#[test]
fn arranges_any_is_the_footprints_non_emptiness_without_building_it() {
    // §2/FD-FIND: `arranges_any(d, c)` is `!project(d, c).is_empty()`,
    // asked against `project` itself — every span alone, then mixed
    // coverages. The family hits through both of the ispan's branches (the
    // subtree reaches only the length-9 ispans, which a length filter over
    // the covers would skip) and misses three ways.
    let s = place(&arranged(), &doc1(), 6, vec![ispan(&ca(2), 2)]); // ca1 ca2 ca3 vca1 vca2 ca2 ca3
    let mut family: Vec<Span> = Vec::new();
    for lo in 1..=4u32 {
        for hi in lo + 1..=5 {
            family.push(
                Span::from_endpoints(ca(lo).tumbler().clone(), ca(hi).tumbler()).expect("lo < hi"),
            );
        }
    }
    family.push(subtree_of(&t(&[1, 0, 1, 0, 1, 1])));
    family.push(Span::new(ca(3).tumbler().clone(), t(&[1])).expect("T12: action point 1 ≤ 8"));
    family.push(ispan(&ca(9), 1).iextent());
    family.push(ispan(&la(1), 2).iextent());
    assert_eq!(family.len(), 14);
    let mut hits = 0usize;
    for cover in &family {
        let one = SpanSet::singleton(cover.clone());
        let has_footprint = !s.project(&doc1(), &one).is_empty();
        assert_eq!(s.arranges_any(&doc1(), &one), has_footprint, "{cover:?}");
        hits += usize::from(has_footprint);
    }
    assert_eq!(hits, 11, "every span but [ca4, ca5), [ca9, ca10) and the link extent");
    let misses: SpanSet = vec![ispan(&ca(9), 1).iextent(), ispan(&la(1), 2).iextent()]
        .into_iter()
        .collect();
    assert!(!s.arranges_any(&doc1(), &misses));
    assert!(s.project(&doc1(), &misses).is_empty());
    let one_hit: SpanSet = vec![ispan(&ca(9), 1).iextent(), ispan(&vca(2), 1).iextent()]
        .into_iter()
        .collect();
    assert!(s.arranges_any(&doc1(), &one_hit));
    assert!(!s.project(&doc1(), &one_hit).is_empty());
    assert!(!s.arranges_any(&doc1(), &SpanSet::empty()), "an empty coverage");
    assert!(
        !s.arranges_any(&doc2(), &SpanSet::singleton(ispan(&ca(1), 1).iextent())),
        "an absent document"
    );
}

#[test]
fn an_address_the_document_still_arranges_elsewhere_is_not_deleted() {
    // §9: SHOWDELETIONS is ASN-0075's DELETED(a, d) ≡ (a, d) ∈ R ∧
    // a ∉ ran(M(d)) — a SET difference. A document that transcludes its
    // own text holds those addresses twice, so removing one occurrence
    // deletes nothing; only the last occurrence's removal makes a
    // deletion. R recording the span twice changes no answer either: it
    // is read as the set-union of its pairs (P2; Open decision #9's
    // premise). A deleted set kept by recording what each ContentRemove
    // took out — the obvious index for this read's cost (Open decision
    // #3) — would report `b` after the first removal.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    let s = place(&s, &doc1(), 4, vec![ispan(&ca(1), 3)]); // a b c a b c
    let one_b = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(2),
        width: n(1),
    });
    assert!(one_b.deletions(&doc1()).is_empty(), "the other b is still arranged");
    let one_copy = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(4),
        width: n(3),
    });
    assert!(one_copy.deletions(&doc1()).is_empty(), "a, b and c are each still arranged");
    let last_b = one_copy.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(2),
        width: n(1),
    });
    let spans: Vec<Span> = last_b.deletions(&doc1()).iter().cloned().collect();
    assert_eq!(spans.len(), 1, "b's last occurrence is gone, and now b is deleted");
    assert_eq!(spans[0].start(), ca(2).tumbler());
    assert_eq!(spans[0].reach(), *ca(3).tumbler());
}

#[test]
fn deletions_is_ever_contained_minus_the_image_over_every_two_placement_history() {
    // §9 / ASN-0075: DELETED(a, d) ≡ (a, d) ∈ R ∧ a ∉ ran(M(d)) — a law over
    // histories, asserted address by address against an oracle built from
    // `Ispan::addrs` and plain sets. The histories are every ordered pair of
    // placements from a menu — one origin twice, two lengths, an overlapping
    // pair — the second placed at every boundary of the first (so a foreign
    // ispan can split one origin's R span into two image ispans), the state
    // before any removal, then every contained removal. R holding
    // overlapping spans, an image split across a seam, and a class the image
    // no longer reaches are all visited by inputs no one chose.
    let menu = [(ca(1), 2u32), (ca(2), 2), (ca(3), 1), (vca(1), 2)];
    let alphabet: Vec<Address> = (1..=5).map(ca).chain((1..=3).map(vca)).collect();
    let check = |s: &M5State, ever: &BTreeSet<Address>, label: &str| {
        let image: BTreeSet<Address> = s.content_ispans(&doc1()).flat_map(|ispan| ispan.addrs()).collect();
        let deleted = s.deletions(&doc1());
        for address in &alphabet {
            assert_eq!(
                deleted.denotes(address.tumbler()),
                ever.contains(address) && !image.contains(address),
                "{label}: {address:?}"
            );
        }
    };
    let mut checked = 0usize;
    for (first, w1) in &menu {
        for (second, w2) in &menu {
            let ever: BTreeSet<Address> = ispan(first, *w1)
                .into_addrs()
                .chain(ispan(second, *w2).into_addrs())
                .collect();
            let n_c = w1 + w2;
            for at in 1..=w1 + 1 {
                let placed = place(&M5State::genesis(), &doc1(), 1, vec![ispan(first, *w1)]);
                let placed = place(&placed, &doc1(), at, vec![ispan(second, *w2)]);
                let label = format!("{first:?}×{w1}, then {second:?}×{w2} at {at}");
                check(&placed, &ever, &label);
                for from in 1..=n_c {
                    for width in 1..=n_c + 1 - from {
                        let removed = placed.apply_m5(Seq(1), &M5Rec::ContentRemove {
                            doc: doc1(),
                            from: n(from),
                            width: n(width),
                        });
                        check(&removed, &ever, &format!("{label}, remove [{from}, {})", from + width));
                        checked += 1;
                    }
                }
            }
        }
    }
    // 9 width-2 pairs × 3 boundaries × 10 removals, 3 × 3 × 6, 3 × 2 × 6, 1 × 2 × 3.
    assert_eq!(checked, 366, "every contained removal of every history");
}

#[test]
fn deletions_subtracts_within_each_level_class() {
    // §9: iextent covers mix origin-lengths under transclusion; the
    // difference ispans within each endpoint-length class and unions the
    // results — different-length addresses cannot cancel.
    let s = arranged(); // ever: len-8 [ca1,ca4) + len-9 [vca1,vca3); image same
    assert!(s.deletions(&doc1()).is_empty());
    // Drop everything: both classes surface.
    let s = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(1),
        width: n(5),
    });
    assert_eq!(s.content_count(&doc1()), n(0));
    let d = s.deletions(&doc1());
    let spans: Vec<Span> = d.iter().cloned().collect();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].start(), ca(1).tumbler()); // class 8 first (BTreeMap order)
    assert_eq!(spans[1].start(), vca(1).tumbler()); // then class 9
    // Absent doc: empty.
    assert!(s.deletions(&doc2()).is_empty());
}

#[test]
fn docs_ever_containing_is_a_deterministic_overlap_superset() {
    // §9: not-Separated candidates (Adjacent included — a harmless
    // superset member the present-tense filter, `arranges_any`, removes),
    // distinct keys, Tumbler order.
    let s = place(&M5State::genesis(), &doc2(), 1, vec![ispan(&ca(1), 2)]);
    let s = place(&s, &doc1(), 1, vec![ispan(&ca(1), 2)]);
    let cov = SpanSet::singleton(ispan(&ca(1), 1).iextent());
    assert_eq!(s.docs_ever_containing(&cov), vec![doc1(), doc2()]);
    // Adjacent (touching, no shared position) still lands in the
    // candidate superset.
    let adj = SpanSet::singleton(ispan(&ca(3), 1).iextent());
    assert_eq!(s.docs_ever_containing(&adj), vec![doc1(), doc2()]);
    // Separated does not.
    let sep = SpanSet::singleton(ispan(&ca(9), 1).iextent());
    assert!(s.docs_ever_containing(&sep).is_empty());
    // A cross-length cover never faults (classify_spans is gate-free).
    let deep = SpanSet::singleton(subtree_of(a(&[1, 0, 1, 0, 1]).tumbler()));
    assert_eq!(s.docs_ever_containing(&deep), vec![doc1(), doc2()]);
}

#[test]
fn ever_containing_keeps_a_ghost_whose_footprint_is_now_empty() {
    // ASN-0124 FD-GHOST: doc1 places and then deletes what doc2 still
    // holds. The historical answer keeps doc1 (FD-RMONO — R never loses a
    // member); `project` is the present witness that separates them, and
    // the gap between the two answers IS `ghosts`.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 2)]);
    let s = place(&s, &doc2(), 1, vec![ispan(&ca(1), 2)]);
    let s = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(1),
        width: n(2),
    });
    let cov = SpanSet::singleton(ispan(&ca(1), 2).iextent());
    assert_eq!(s.docs_ever_containing(&cov), vec![doc1(), doc2()]);
    assert!(s.project(&doc1(), &cov).is_empty()); // the ghost
    assert!(!s.project(&doc2(), &cov).is_empty()); // the live container
}

/// A document of `count` content ispans, every one a place, its tree's nodes
/// shared: sixteen ispans of one origin, none continuing into the next, as
/// many times as the count asks.
fn fragmented(count: usize) -> (M5State, [Ispan; 16]) {
    use crate::ispan_list::IspanList;
    let spaced: [Ispan; 16] = std::array::from_fn(|k| ispan(&a(&[1, 0, 1, 0, 40, 0, 1, 1 + 4 * k as u32]), 3));
    // The ispans' origin placed once by a fold, into a document the cells
    // ask nothing of, so the long list's ispans are places, as a fold's are.
    let seeded = M5State::genesis().apply_m5(Seq(0), &M5Rec::ContentPlace { doc: a(&[1, 0, 1, 1, 0, 1]), at: n(1), ispans: vec![spaced[0].clone()] });
    let s = seeded.holding(&doc2(), IspanList::sharing(count, &spaced, &seeded.origins), IspanList::default());
    assert_eq!((s.content_ispan_count(&doc2()), s.content_list(&doc2()).held_whole()), (count, 0), "every ispan a place");
    (s, spaced)
}

/// The owned ispans one projection builds, counted over documents of 4,096
/// to 262,144 ispans, every one held as a place: none for a block no span
/// of the coverage reaches, and one for each block one does. A projection
/// that built an ispan a block would build the document's count each time.
#[test]
fn a_projection_builds_an_owned_ispan_only_for_a_block_its_coverage_reaches() {
    use crate::ispan_list::IspanView;
    for count in [4_096usize, 4_097, 65_536, 262_144] {
        let (s, spaced) = fragmented(count);
        // A coverage of another origin's addresses: it reaches no block.
        let elsewhere = SpanSet::singleton(ispan(&a(&[1, 0, 1, 0, 41, 0, 1, 1]), 64).iextent());
        // One reaching the first of the sixteen ispans, wherever it stands.
        let one_of_sixteen = SpanSet::singleton(spaced[0].iextent());
        let reached = s.content_ispans(&doc2()).filter(|held| *held == spaced[0]).count();
        let built = |read: &dyn Fn()| {
            let before = IspanView::owned_built();
            read();
            IspanView::owned_built() - before
        };
        let (none, some) = (built(&|| assert!(s.project(&doc2(), &elsewhere).is_empty())), built(&|| assert!(!s.project(&doc2(), &one_of_sixteen).is_empty())));
        println!("project over {count} ispans: {none} owned ispans built for a coverage reaching no block, {some} for one reaching {reached} blocks");
        assert_eq!((none, some), (0, reached as u64), "{count} ispans");
        let whole = [vspan(1, 1, 3 * count as u32)];
        assert_eq!(built(&|| assert!(s.project_stretch(&doc2(), &whole, &elsewhere, count).0.is_empty())), 0, "{count} ispans, as a stretch");
        // The emptiness read stops at the first block reached, and builds
        // that block's ispan alone.
        assert_eq!(built(&|| assert!(s.arranges_any(&doc2(), &one_of_sixteen))), 1);
        assert_eq!(built(&|| assert!(!s.arranges_any(&doc2(), &elsewhere))), 0);
    }
}

/// A document of ispans of two origin lengths and several widths, none
/// continuing into the next: doc1's own and a version's, placed in turn.
fn mixed() -> M5State {
    let ispans = vec![
        ispan(&ca(1), 3),
        ispan(&vca(1), 2),
        ispan(&ca(10), 2),
        ispan(&ca(20), 1),
        ispan(&vca(7), 4),
        ispan(&ca(1), 2),
        ispan(&ca(30), 5),
    ];
    place(&M5State::genesis(), &doc1(), 1, ispans)
}

/// The coverages the projection cells ask: spans of the ispans' own length,
/// subtrees above them, one strictly beneath an address, one that is not
/// level-uniform, a link address, and several together.
fn coverages() -> Vec<SpanSet> {
    let beneath = Span::new(t(&[1, 0, 1, 0, 1, 0, 1, 2, 5]), t(&[0, 0, 0, 0, 0, 0, 0, 0, 3])).expect("T12");
    let skew = Span::new(ca(3).tumbler().clone(), t(&[1])).expect("T12: action point 1 ≤ 8");
    let singles = vec![
        ispan(&ca(2), 1).iextent(),
        ispan(&ca(1), 12).iextent(),
        ispan(&vca(2), 6).iextent(),
        subtree_of(&t(&[1, 0, 1, 0, 1, 0, 1])),
        subtree_of(&t(&[1, 0, 1])),
        subtree_of(ca(20).tumbler()),
        subtree_of(la(1).tumbler()),
        beneath,
        skew,
    ];
    let mut sets: Vec<SpanSet> = singles.iter().cloned().map(SpanSet::singleton).collect();
    sets.push(singles.iter().cloned().collect());
    sets.push([ispan(&ca(2), 1).iextent(), ispan(&ca(2), 1).iextent(), ispan(&ca(31), 2).iextent()].into_iter().collect());
    sets.push(SpanSet::empty());
    sets
}

/// The content positions of `s`'s doc1 a set denotes, as ordinals.
fn positions_of(s: &M5State, set: &SpanSet) -> BTreeSet<u32> {
    let extent = u32::try_from(&s.content_count(&doc1())).expect("a small extent");
    (1..=extent).filter(|k| set.denotes(&t(&[1, *k]))).collect()
}

/// The projection answers as each block's own arithmetic does, over every
/// coverage of the grid: the walk asks a block by its two bounds before it
/// asks the ispan, and a bounds test that turned a covered block away would
/// drop its positions here.
#[test]
fn the_projection_answers_as_each_blocks_own_arithmetic_does() {
    let s = mixed();
    for coverage in coverages() {
        let mut at = 1u32;
        let mut want = BTreeSet::new();
        for held in s.content_ispans(&doc1()) {
            let owned = held.to_ispan();
            let width = u32::try_from(owned.width()).expect("a small width");
            for cover in coverage.iter() {
                if let Some(covered) = owned.offsets_covered_by(cover) {
                    let lo = u32::try_from(covered.lo()).expect("a small offset");
                    let count = u32::try_from(&covered.width()).expect("a small width");
                    want.extend(at + lo..at + lo + count);
                }
            }
            at += width;
        }
        assert_eq!(positions_of(&s, &s.project(&doc1(), &coverage)), want, "{coverage:?}");
        assert_eq!(s.arranges_any(&doc1(), &coverage), !want.is_empty(), "{coverage:?}");
    }
}

/// A projection read a stretch at a time is the whole projection: over
/// every window of the document and every block count, the pages' positions
/// together are the whole footprint's inside the window, each page reads at
/// most the count of blocks, and its rest is the ordinal the first block
/// not read sits at — a block's own start, or the window's where the window
/// opens inside it.
#[test]
fn a_projection_read_a_stretch_at_a_time_is_the_whole_projection() {
    let s = mixed();
    let extent = u32::try_from(&s.content_count(&doc1())).expect("a small extent");
    // Each block's first ordinal, and one past the last.
    let mut starts = vec![1u32];
    for held in s.content_ispans(&doc1()) {
        starts.push(starts.last().expect("nonempty") + u32::try_from(&held.width()).expect("a small width"));
    }
    for coverage in coverages() {
        let whole = positions_of(&s, &s.project(&doc1(), &coverage));
        for from in 0..=extent + 1 {
            for width in 1..=extent + 2 {
                let window: BTreeSet<u32> = (from.max(1)..from + width).collect();
                for most in 1..=4usize {
                    let (mut read, mut at, mut pages) = (BTreeSet::new(), from, 0);
                    loop {
                        let region = [vspan(1, at, from + width - at)];
                        let (set, rest) = s.project_stretch(&doc1(), &region, &coverage, most);
                        pages += 1;
                        let page = positions_of(&s, &set);
                        // The blocks the page read: those opening in
                        // `[at, rest)`, and the one `at` opens inside.
                        let end = rest.as_ref().map_or(from + width, |rest| u32::try_from(rest).expect("a small ordinal"));
                        let blocks = starts.windows(2).filter(|b| b[0] < end.min(extent + 1) && b[1] > at.max(1)).count();
                        assert!(blocks <= most, "{blocks} blocks in a page of {most}: [{at}, {end})");
                        assert!(page.iter().all(|k| (at.max(1)..end).contains(k)), "a page answers inside its own blocks: {page:?} in [{at}, {end})");
                        read.extend(page);
                        let Some(rest) = rest else { break };
                        let rest = u32::try_from(&rest).expect("a small ordinal");
                        assert!(rest > at.max(1) || (rest == at.max(1) && most == 0), "a page reads a block or more");
                        assert!(starts.contains(&rest), "a page ends at a block's reach: {rest}");
                        at = rest;
                    }
                    let want: BTreeSet<u32> = whole.intersection(&window).copied().collect();
                    assert_eq!(read, want, "{coverage:?} over [{from}, {from}+{width}) in pages of {most}");
                    let held = starts.windows(2).filter(|b| b[0] < (from + width).min(extent + 1) && b[1] > from.max(1)).count();
                    assert_eq!(pages, held.div_ceil(most).max(1), "the pages a window of {held} blocks takes at {most} a page");
                }
            }
        }
    }
    // Several spans: read in region order, the rest an ordinal of the span
    // the first block not read belongs to; a span of the link subspace, and
    // one no ordinal span, resolve no block.
    let everything = SpanSet::singleton(subtree_of(&t(&[1])));
    let region = [vspan(1, 1, 5), vspan(2, 1, 5), vspan(1, 4, 7)];
    let (set, rest) = s.project_stretch(&doc1(), &region, &everything, 3);
    assert_eq!((positions_of(&s, &set), rest), ((1..=5).chain(4..=5).collect(), Some(n(6))), "two blocks of the first span, one of the third");
    let (set, rest) = s.project_stretch(&doc1(), &[vspan(1, 6, 5)], &everything, 3);
    assert_eq!((positions_of(&s, &set), rest), ((6..=10).collect(), None));
    let (set, rest) = s.project_stretch(&doc1(), &region, &everything, 0);
    assert_eq!((set.is_empty(), rest), (true, Some(n(1))), "nothing read: the rest is the region's first block");
    assert_eq!(s.project_stretch(&doc2(), &region, &everything, 3), (SpanSet::empty(), None), "an absent document");
}
