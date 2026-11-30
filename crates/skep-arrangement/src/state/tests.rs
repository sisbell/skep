use num_traits::Zero;
use skep_address::{Span, SpanSet, Tumbler};

use super::*;
use crate::ispan_list::{Ispans, Splice};
use crate::testutil::{a, ca, doc1, doc2, la, n, nth_doc, pca, pdoc, ispan, vca, vdoc};
use crate::vspace::VPos;

/// A count as the slice and its records write one outside an address: a
/// natural in M1's written form (`skep_address::written`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Written(#[serde(with = "skep_address::written::natural")] Nat);

/// `x`, as a count is written.
fn w(x: u32) -> Written {
    Written(n(x))
}

/// A map of counts as the slice writes one: each count in M1's written
/// form.
#[derive(Serialize)]
struct WrittenCounts<'m>(
    #[serde(serialize_with = "skep_address::written::natural_values::serialize")] &'m im::OrdMap<Address, Nat>,
);

/// What `s` records in R, whole and owned: each document's appended spans
/// and its named list's ispans. Two states' relations are compared by it,
/// whatever each numbers an origin.
fn recorded(s: &M5State) -> crate::provenance::Listed {
    s.provenance.listed(&s.origins)
}

/// What `s` arranges, owned: each document of its map beside its content
/// ispans and its link ispans. An absent document and one whose two lists are
/// empty are told apart here, as the map tells them.
fn arranged(s: &M5State) -> Vec<(Address, Vec<Ispan>, Vec<Ispan>)> {
    let ispans = |walk: Ispans<'_>| walk.map(|ispan| ispan.to_ispan()).collect::<Vec<Ispan>>();
    s.arrangement_map().keys().map(|doc| (doc.clone(), ispans(s.content_ispans(doc)), ispans(s.link_ispans(doc)))).collect()
}

fn place(s: &M5State, doc: &Address, at: u32, ispans: Vec<Ispan>) -> M5State {
    s.apply_m5(Seq(1), &M5Rec::ContentPlace {
        doc: doc.clone(),
        at: n(at),
        ispans,
    })
}

/// The six maps the slice writes after R, in the order it writes them,
/// the first `kept` of them.
fn maps_after_r(s: &M5State, kept: usize) -> Vec<u8> {
    let maps = [
        bincode::serialize(&WrittenCounts(&s.birth_extents)),
        bincode::serialize(&s.shot_terms),
        bincode::serialize(&s.fork_sources),
        bincode::serialize(&s.arranged_at),
        bincode::serialize(&s.draft_bases),
        bincode::serialize(&WrittenCounts(&s.source_copied)),
    ];
    maps.into_iter().take(kept).flat_map(|map| map.expect("a map serializes")).collect()
}

/// The slice's checkpoint form cut short after the first `kept` of the six
/// maps it writes after R: the body a build wrote before the others joined
/// the slice.
fn cut_after(s: &M5State, kept: usize) -> Vec<u8> {
    let bytes = bincode::serialize(s).expect("state serializes");
    let lists = bytes.len() - maps_after_r(s, 6).len();
    [&bytes[..lists], &maps_after_r(s, kept)].concat()
}

/// Holds the slice's fields to their order in both its forms.
///
/// The checkpoint form `bytes` ends with the six maps after R as they
/// stand, in declaration order — what stands before them, the node table,
/// the arrangements and R, is the byte pin's — and the ispan-sequence form is
/// the eight fields in declaration order: the arrangements each document's
/// two ispan sequences, R its whole spans and named ispan sequences, and the
/// six maps each as it writes itself.
#[track_caller]
fn assert_field_order(s: &M5State, bytes: &[u8], said: &str) {
    assert!(bytes.ends_with(&maps_after_r(s, 6)), "{said}");
    let fields = bincode::serialize(&(
        Arranged(s),
        s.provenance.in_whole(&s.origins),
        WrittenCounts(&s.birth_extents),
        &s.shot_terms,
        &s.fork_sources,
        &s.arranged_at,
        &s.draft_bases,
        WrittenCounts(&s.source_copied),
    ))
    .expect("the fields serialize");
    assert_eq!(bincode::serialize(&s.as_ispan_sequences()).expect("the ispan-sequence form serializes"), fields, "{said}");
}

#[test]
fn content_place_splices_and_appends_provenance_in_one_fold() {
    // §3: J1★ by construction — the same fold updates M and R, so one
    // state carries both; the R entry is the placed ispan's iextent.
    let s0 = M5State::genesis();
    let s1 = place(&s0, &doc1(), 1, vec![ispan(&ca(1), 3)]);
    assert_eq!(s1.content_count(&doc1()), n(3));
    assert_eq!(s1.content_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(), vec![ispan(&ca(1), 3)]);
    // ever_contained ∖ image is empty right after a place…
    assert!(s1.deletions(&doc1()).is_empty());
    // …and the R side is visible through docs_ever_containing.
    let cov = skep_address::SpanSet::singleton(ispan(&ca(1), 3).iextent());
    assert_eq!(s1.docs_ever_containing(&cov), vec![doc1()]);
    // Purity: the receiver was untouched.
    assert_eq!(s0.content_count(&doc1()), n(0));
}

#[test]
fn content_remove_contracts_the_arrangement_and_leaves_r_standing() {
    // §4: DELETE drops arrangement entries only; R keeps the pair (P2),
    // which is exactly what SHOWDELETIONS reads.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 5)]);
    let s = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(2),
        width: n(2),
    });
    assert_eq!(s.content_count(&doc1()), n(3));
    assert_eq!(
        s.content_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![ispan(&ca(1), 1), ispan(&ca(4), 2)]
    );
    // The deleted iextent [ca(2), ca(4)) is ever-contained minus image.
    let d = s.deletions(&doc1());
    let spans: Vec<_> = d.iter().cloned().collect();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].start(), ca(2).tumbler());
    assert_eq!(spans[0].reach(), *ca(4).tumbler());
    // R permanence: the placing doc is still a candidate for the deleted
    // region.
    let cov = skep_address::SpanSet::singleton(spans[0].clone());
    assert_eq!(s.docs_ever_containing(&cov), vec![doc1()]);
}

#[test]
fn link_seat_appends_at_the_next_link_position_and_never_touches_r() {
    // §8: append at n_L(d) + 1; sequential A_L(d) allocations coalesce to
    // one maximally-merged ispan (a valid S8★ witness); J-LV — no R.
    let s = M5State::genesis();
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(2) });
    assert_eq!(s.link_count(&doc1()), n(2));
    assert_eq!(s.link_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(), vec![ispan(&la(1), 2)]);
    assert_eq!(s.content_count(&doc1()), n(0));
    // J-LV: no provenance from link seating.
    let cov = skep_address::SpanSet::singleton(ispan(&la(1), 2).iextent());
    assert!(s.docs_ever_containing(&cov).is_empty());
}

#[test]
fn the_link_seat_fold_mints_through_the_ispan_door_and_drops_what_it_refuses() {
    // §8/§10: the seated address becomes an Ispan START, and on the REPLAY
    // path a record's `Address` has re-entered only M1's `validate` —
    // T4-validity does not imply a full element position, which is the
    // clause the ispan's ordinal arithmetic stands on. So the fold mints
    // through `Ispan::new`, and an address the door refuses is dropped.
    //
    // Dropping rather than placing is the point: a document address and a
    // subspace base are both T4-valid, and seating either would give a
    // width-1 ispan whose I-extent covers a whole document or a whole link
    // subspace — after which CL-UNIQ, which IS I-extent membership,
    // reports every later link of that document as already seated, with no
    // unseat anywhere in the module. Panicking is not the alternative:
    // this fold runs inside `Kernel::open`.
    let s = M5State::genesis();
    for link in [doc1(), a(&[1, 0, 1, 0, 1, 0, 2])] {
        let out = s.apply_m5(Seq(1), &M5Rec::LinkSeat {
            doc: doc1(),
            link: link.clone(),
        });
        assert_eq!(out.link_count(&doc1()), n(0), "{link:?} is no ispan start");
        assert_eq!(out.link_ispans(&doc1()).len(), 0, "{link:?}");
        // And the subspace is still seatable afterwards, which is what
        // dropping buys and placing would have cost permanently.
        let after = out.apply_m5(Seq(1), &M5Rec::LinkSeat {
            doc: doc1(),
            link: la(1),
        });
        assert_eq!(
            after.link_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
            vec![ispan(&la(1), 1)],
            "{link:?}"
        );
        assert!(after.seats_link(&doc1(), &la(1)), "{link:?}");
    }
    // A well-formed seat still lands, so the assertions above are not
    // earned by a fold that has stopped seating anything.
    let ok = s.apply_m5(Seq(1), &M5Rec::LinkSeat {
        doc: doc1(),
        link: la(1),
    });
    assert_eq!(ok.link_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(), vec![ispan(&la(1), 1)]);
}

#[test]
fn version_snapshot_shares_the_map_preserving_multiplicity() {
    // ASN-0123 V2: the V→I map is copied, not the I-range — a
    // within-document transclusion duplicate survives into the fork.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 2)]);
    let s = place(&s, &doc1(), 3, vec![ispan(&ca(1), 2)]); // duplicate placement
    assert_eq!(s.content_count(&doc1()), n(4));
    let s = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: vdoc(),
    });
    assert_eq!(s.content_count(&vdoc()), n(4));
    assert_eq!(
        s.content_ispans(&vdoc()).collect::<Vec<_>>(),
        s.content_ispans(&doc1()).collect::<Vec<_>>()
    );
    // Fork provenance recorded (a candidate for the shared region).
    let cov = skep_address::SpanSet::singleton(ispan(&ca(1), 2).iextent());
    assert_eq!(s.docs_ever_containing(&cov), vec![doc1(), vdoc()]);
    // Source untouched (V3).
    assert_eq!(
        s.content_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![ispan(&ca(1), 2), ispan(&ca(1), 2)]
    );
}

#[test]
fn a_fork_names_its_sources_list_in_r_and_appends_no_span() {
    // §7: a snapshot's two halves are both O(1) at the fold. The
    // arrangement is a structural share, and R↾new is that same list NAMED
    // — one more handle on the vector — with no span appended, whatever the
    // source holds: the record is two addresses, and it commands two
    // handles. What R↾new answers is unchanged — one span an ispan of the
    // list as it stood — and what the document places afterwards is
    // appended beside it. `ContentPlace` carries its ispans and appends a
    // span for each, so it is priced for them; the contrast is measured
    // here rather than remembered.
    //
    // Non-adjacent starts, so nothing coalesces and the source really
    // holds one ispan per placed address.
    let ispans = |count: u32| -> Vec<Ispan> { (1..=count).map(|k| ispan(&ca(2 * k), 1)).collect() };
    let fork = |count: u32| {
        let s = place(&M5State::genesis(), &doc1(), 1, ispans(count));
        let rec = M5Rec::VersionSnapshot {
            source: doc1(),
            new: vdoc(),
        };
        let fork_bytes = bincode::serialize(&rec).expect("the record encodes").len();
        let forked = s.apply_m5(Seq(1), &rec);
        assert_eq!(
            forked.content_ispans(&vdoc()).collect::<Vec<_>>(),
            s.content_ispans(&doc1()).collect::<Vec<_>>()
        );
        // Nothing appended at the snapshot, and the count of what R↾new
        // walks is the named list's ispans — once, never those ispans again as
        // spans.
        assert_eq!(forked.provenance.appended_span_count(&vdoc()), 0, "a snapshot appends no span");
        assert_eq!(forked.recorded_span_count(&vdoc()), count as usize);
        // What the fork places afterwards is recorded beside the name, and
        // what it then removes is still what it ever contained.
        let edited = place(&forked, &vdoc(), 1, vec![ispan(&vca(9), 1)]);
        assert_eq!(edited.provenance.appended_span_count(&vdoc()), 1);
        assert_eq!(edited.recorded_span_count(&vdoc()), count as usize + 1);
        let emptied = edited.apply_m5(Seq(2), &M5Rec::ContentRemove {
            doc: vdoc(),
            from: n(1),
            width: n(count + 1),
        });
        let deleted = emptied.deletions(&vdoc());
        assert!(
            ispans(count).iter().flat_map(Ispan::addrs).all(|a| deleted.denotes(a.tumbler())),
            "every address the fork was born holding is in R↾fork by name"
        );
        assert!(deleted.denotes(vca(9).tumbler()), "and so is the one it placed since");
        (
            s.content_ispans(&doc1()).len(),
            fork_bytes,
            forked.provenance.ever_contained(&vdoc(), &forked.origins).len(),
        )
    };
    // One span of R↾fork per source ispan, at both sizes…
    assert_eq!(fork(2), (2, fork(2).1, 2));
    let (source_ispan_count, fork_bytes, r_span_count) = fork(64);
    assert_eq!((source_ispan_count, r_span_count), (64, 64));
    // …from a record whose size did not move between them.
    assert_eq!(fork_bytes, fork(2).1);
    // And the record that carries what it places, for contrast: the same
    // ispans into R as spans.
    let placing_bytes = bincode::serialize(&M5Rec::ContentPlace {
        doc: doc1(),
        at: n(1),
        ispans: ispans(64),
    })
    .expect("the record encodes")
    .len();
    assert!(
        fork_bytes * 10 < placing_bytes,
        "a fork names {r_span_count} ispans in R in {fork_bytes} bytes; \
         placing the same ispans costs {placing_bytes}"
    );
}

#[test]
fn version_snapshot_leaves_the_forks_link_subspace_empty() {
    // ASN-0123 V2: what the fork receives is the source's CONTENT map,
    // restricted — the link subspace does not travel with it. Carrying
    // it would seat, in the fork, links whose origin is the SOURCE
    // document: the state CL-OWN forbids and `stage_seat_link` will not
    // create, reachable then only through versioning.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 2)]);
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(2) });
    assert_eq!(s.link_count(&doc1()), n(2));
    let s = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: vdoc(),
    });
    // The content map is shared…
    assert_eq!(
        s.content_ispans(&vdoc()).collect::<Vec<_>>(),
        s.content_ispans(&doc1()).collect::<Vec<_>>()
    );
    // …and the link subspace is not.
    assert_eq!(s.link_count(&vdoc()), n(0));
    assert_eq!(s.link_ispans(&vdoc()).len(), 0);
    // Both subspaces of the source are untouched (V3).
    assert_eq!(s.link_count(&doc1()), n(2));
    assert_eq!(s.content_count(&doc1()), n(2));
}

#[test]
fn a_fork_keeps_the_arrangement_its_source_had_at_the_fork_point() {
    // ASN-0123 V11, the half V3 does not cover: the source is untouched
    // by the fork, AND the fork is untouched by later edits to the
    // source. That is what makes the divergence copy-on-write, and it is
    // the property a lazy or by-reference share — the explicit-ispans
    // migration this record's own doc anticipates — would quietly lose.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 2)]);
    let s = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: vdoc(),
    });
    // The source grows…
    let s = place(&s, &doc1(), 3, vec![ispan(&ca(5), 1)]);
    // …and shrinks, after the fork was taken.
    let s = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
        doc: doc1(),
        from: n(1),
        width: n(1),
    });
    assert_eq!(s.content_count(&doc1()), n(2));
    assert_eq!(
        s.content_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![ispan(&ca(2), 1), ispan(&ca(5), 1)]
    );
    // The fork still reads as doc1 did at the fork point.
    assert_eq!(s.content_count(&vdoc()), n(2));
    assert_eq!(s.content_ispans(&vdoc()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(), vec![ispan(&ca(1), 2)]);
    // And the fork's R records the fork-point placement and nothing the
    // source placed afterwards.
    let later = skep_address::SpanSet::singleton(ispan(&ca(5), 1).iextent());
    assert_eq!(s.docs_ever_containing(&later), vec![doc1()]);
}

#[test]
fn every_address_a_document_arranged_is_recorded_in_r() {
    // P4★ (the class invariant on M5State), at ADDRESS granularity. The
    // per-class assertions elsewhere catch dropping a whole origin
    // length; a truncated append records spans of the right classes and
    // passes them. Here the subject is the addresses: remove a
    // document's whole content, and every address it ever arranged must
    // surface in `deletions` — which is `ever_contained ∖ image` with the
    // image empty, hence exactly what R holds.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 2)]);
    // ONE record placing TWO ispans — the shape COPY stages, and the only
    // shape in which a truncated ContentPlace append is observable.
    let s = place(&s, &doc1(), 3, vec![ispan(&vca(1), 1), ispan(&ca(5), 2)]);
    let s = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: vdoc(),
    });
    for doc in [doc1(), vdoc()] {
        let arranged: Vec<Address> = s.content_ispans(&doc).flat_map(|ispan| ispan.addrs()).collect();
        assert_eq!(
            arranged.len(),
            5,
            "the fixture arranges five positions in {doc:?}"
        );
        let gone = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
            doc: doc.clone(),
            from: n(1),
            width: n(5),
        });
        assert_eq!(gone.content_count(&doc), n(0));
        let deleted = gone.deletions(&doc);
        for address in arranged {
            assert!(
                deleted.denotes(address.tumbler()),
                "{address:?} was arranged in {doc:?}; P4★ says R recorded it"
            );
        }
    }
}

#[test]
fn only_a_placement_appends_to_r_and_only_a_snapshot_names_in_it() {
    // §4/§6/§8: DELETE, REARRANGE and link seating leave R alone — P2 is
    // about never LOSING a pair, and J-LV uncouples link placement from R
    // altogether — and so does the shot's placing record, whose member's
    // arrangement is its own record. No public read can witness this: R's
    // denotation is the set-union of its pairs, so a redundant append
    // answers every query identically and shows up only as unbounded
    // growth. R itself has to be compared directly.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 4)]);
    let s = s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    for r in [
        M5Rec::ContentRemove {
            doc: doc1(),
            from: n(2),
            width: n(1),
        },
        M5Rec::ContentReorder {
            doc: doc1(),
            cut_ordinals: vec![n(1), n(2), n(3)],
        },
        M5Rec::LinkSeat {
            doc: doc1(),
            link: la(2),
        },
    ] {
        assert_eq!(
            recorded(&s.apply_m5(Seq(1), &r)),
            recorded(&s),
            "{r:?} must not append to R"
        );
    }
    // The shot's record places a member's ispans and leaves R as it stands:
    // nothing is appended and nothing named for the member it mints.
    let shot = s.apply_m5(Seq(1), &M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: vec![ispan(&ca(1), 1)],
        terms: ShotTerms {
            placed: n(1),
            base_extent: None,
            base: None,
            stretches: Vec::new(),
            chain_depth: 0,
        },
        draft: None,
    });
    assert_eq!(shot.content_count(&vdoc()), n(1), "the member is placed");
    assert_eq!(recorded(&shot), recorded(&s), "a shot's member stores no span");
    // The two that DO move R, so the comparisons above cannot pass
    // vacuously — a `provenance` that had stopped changing at all would
    // satisfy them: a placement appends a span an ispan, and a snapshot names
    // the list it shares and appends none.
    let placed = s.apply_m5(Seq(1), &M5Rec::ContentPlace {
        doc: doc2(),
        at: n(1),
        ispans: vec![ispan(&ca(1), 1)],
    });
    assert_ne!(recorded(&placed), recorded(&s));
    assert_eq!(placed.provenance.appended_span_count(&doc2()), 1);
    let forked = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: vdoc(),
    });
    assert_ne!(recorded(&forked), recorded(&s));
    assert_eq!(forked.provenance.appended_span_count(&vdoc()), 0, "named, never appended");
    assert!(forked.provenance.is_recorded(&vdoc()));
}

#[test]
fn version_snapshot_of_an_empty_source_gives_the_fork_no_arrangement_entry_and_no_provenance() {
    // §7: n = 0 ⇒ no provenance append AND no arrangements entry — the
    // lazy absent-⇒-empty convention stays clean.
    let s0 = M5State::genesis();
    let s1 = s0.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc2(),
        new: vdoc(),
    });
    assert!(s1.arrangements.get(&vdoc()).is_none());
    assert!(!s1.provenance.is_recorded(&vdoc()));
    assert_eq!(s1.content_count(&vdoc()), n(0));
}

#[test]
fn a_birth_version_s_extent_is_frozen_at_its_mint_and_a_deposit_never_joins_it() {
    // BIRTH★ (PUB-3.19, RES-276): the shot journals a member's whole
    // arrangement as ONE `ShotPlace` at ordinal 1, the record that mints
    // `D.1`, and the count it leaves is the birth extent. Every later
    // placement is a deposit the head took — a `ContentPlace`, which notes
    // nothing: the arrangement grows (PUB-2.66) and the birth extent does
    // not.
    let born = M5State::genesis().apply_m5(Seq(1), &M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: vec![ispan(&ca(1), 3)],
        terms: ShotTerms { placed: n(3), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
        draft: None,
    });
    assert_eq!(born.birth_extent(&vdoc()), Some(&n(3)));
    // An I-ADJACENT deposit, which is why the extent is noted at the mint
    // rather than read off the arrangement: the ispan-list merges the
    // deposit INTO the last birth ispan, so afterwards no ispan boundary marks
    // where the birth content ended.
    let grown = place(&born, &vdoc(), 4, vec![ispan(&ca(4), 1)]);
    assert_eq!(grown.content_ispans(&vdoc()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(), vec![ispan(&ca(1), 4)]);
    assert_eq!(grown.content_count(&vdoc()), n(4), "the head's arrangement grew");
    assert_eq!(grown.birth_extent(&vdoc()), Some(&n(3)), "the birth content did not");
    // A second deposit, minted under the member's own content chain: the
    // same.
    let grown = place(&grown, &vdoc(), 5, vec![ispan(&vca(1), 1)]);
    assert_eq!(grown.content_count(&vdoc()), n(5));
    assert_eq!(grown.birth_extent(&vdoc()), Some(&n(3)));
    // Purity: the state the deposit folded onto still answers its own.
    assert_eq!(born.content_count(&vdoc()), n(3));
}

#[test]
fn only_a_trunk_s_birth_version_has_its_extent_noted() {
    // `birth_extents` holds one entry per TRUNK, keyed by its birth
    // version `D.1` — the one address the doc-metadata read serves an
    // extent for. A trunk, a later trunk member, a daughter of the birth
    // version and the first daughter of a later member each take the record
    // that mints a member — `ShotPlace`, which notes — and note nothing:
    // the last is `first_version_address` of ITS anchor, which is why the
    // test asks the chain the TRUNK opens. The birth version beside them is
    // noted by the same record, so the silence is the predicate's.
    let mint = |doc: &Address| M5Rec::ShotPlace {
        doc: doc.clone(),
        ispans: vec![ispan(&ca(1), 2)],
        terms: ShotTerms { placed: n(2), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
        draft: None,
    };
    let mut s = M5State::genesis();
    for doc in [
        doc1(),
        a(&[1, 0, 1, 0, 1, 2]),
        a(&[1, 0, 1, 0, 1, 1, 1]),
        a(&[1, 0, 1, 0, 1, 3, 1]),
    ] {
        s = s.apply_m5(Seq(1), &mint(&doc));
        assert_eq!(s.content_count(&doc), n(2));
        assert_eq!(s.birth_extent(&doc), None, "{doc:?} is no birth version");
    }
    assert!(
        s.birth_extents.is_empty(),
        "and `birth_extents` holds no entry for any of them"
    );
    let s = s.apply_m5(Seq(1), &mint(&vdoc()));
    assert_eq!(
        s.birth_extent(&vdoc()),
        Some(&n(2)),
        "the birth version beside them is noted"
    );
}

#[test]
fn a_snapshot_born_version_is_noted_at_what_it_shares_and_an_empty_birth_at_zero() {
    // An owned VERSION of a memberless published document mints the birth
    // version by `VersionSnapshot`: what it shares is what it is born with.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    let s = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: vdoc(),
    });
    assert_eq!(s.birth_extent(&vdoc()), Some(&n(3)));
    let s = place(&s, &vdoc(), 4, vec![ispan(&ca(9), 1)]);
    assert_eq!((s.content_count(&vdoc()), s.birth_extent(&vdoc())), (n(4), Some(&n(3))));
    // The record is staged whatever the surface holds, so an EMPTY birth
    // is noted as zero — the arrangement and R still gain no entry — and
    // the version's first deposit, which notes nothing, leaves it so: a
    // home born with no content stays an edition of nothing (RES-130).
    let born_empty = M5State::genesis().apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc2(),
        new: vdoc(),
    });
    assert_eq!(born_empty.birth_extent(&vdoc()), Some(&n(0)), "noted at zero, not absent");
    assert!(born_empty.arrangements.get(&vdoc()).is_none());
    let deposited = place(&born_empty, &vdoc(), 1, vec![ispan(&ca(1), 1)]);
    assert_eq!(deposited.content_count(&vdoc()), n(1));
    assert_eq!(deposited.birth_extent(&vdoc()), Some(&n(0)), "born empty, whatever it took since");
    // A cross-owner fork's `new` is a fresh DOCUMENT and notes nothing.
    let forked = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: doc2(),
    });
    assert_eq!(forked.birth_extents, s.birth_extents);
}

#[test]
fn a_member_the_shot_minted_empty_is_noted_at_zero_by_its_own_record() {
    // D25's (c′): the shot's record is pushed whatever the placement holds,
    // since it carries the shot's terms, so an empty shot-born member is
    // noted at zero by its own mint — the arrangement and R gaining no
    // entry, as the snapshot arm's empty birth leaves them — and its first
    // DEPOSIT, a `ContentPlace` at the same ordinal into the same absent
    // arrangement, notes nothing and grows the count alone. No conforming
    // mint is empty (PUB-3.11).
    let minted_empty = M5State::genesis().apply_m5(Seq(1), &M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: vec![],
        terms: ShotTerms { placed: n(0), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
        draft: None,
    });
    assert_eq!(minted_empty.birth_extent(&vdoc()), Some(&n(0)), "noted at zero by the mint");
    assert!(minted_empty.arrangements.get(&vdoc()).is_none(), "the lazy empty arrangement");
    assert!(!minted_empty.provenance.is_recorded(&vdoc()), "no R entry");
    assert_eq!(
        minted_empty.shot_terms(&vdoc()),
        Some(&ShotTerms { placed: n(0), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 }),
        "the terms are noted all the same: the count zero, the birth bit"
    );
    let deposited = place(&minted_empty, &vdoc(), 1, vec![ispan(&ca(1), 1)]);
    assert_eq!(deposited.content_count(&vdoc()), n(1), "the head took the deposit");
    assert_eq!(deposited.birth_extent(&vdoc()), Some(&n(0)), "born empty, whatever it took since");
}

#[test]
fn shot_place_builds_the_member_from_its_base_and_notes_the_terms() {
    // D25's (c′): the shot's record carries the ispans the shot placed and
    // its terms, and the fold builds the member from the BASE's list, read
    // at the record's own slot: the base's positions `[1, base_extent]`
    // replaced by the ispans, its positions past the extent left standing —
    // the carried tail, which no ispan of the record holds. It appends
    // nothing to R, and notes the birth extent and the member's TERMS —
    // neither of which an insert's or copy's placement does, a placement
    // minting nothing. The terms ride the checkpoint with the rest of the
    // slice. And the two records keep their indices — `ContentPlace` 0,
    // `ShotPlace` 5 — as every variant does (`M5Rec`'s card), the shot's
    // record writing its fields in order with its terms nested in place,
    // no framing of their own. The member is doc1's birth version, its
    // base the memberless doc1 itself, holding four positions and taken at
    // two.
    let base = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 4)]);
    let ispans = vec![ispan(&vca(1), 3), ispan(&pca(1), 2)];
    let by_place = place(&base, &vdoc(), 1, ispans.clone());
    let terms = ShotTerms { placed: n(5), base_extent: Some(n(2)), base: Some(doc1()), stretches: Vec::new(), chain_depth: 0 };
    let shot = M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: ispans.clone(),
        terms: terms.clone(),
        draft: None,
    };
    let by_shot = base.apply_m5(Seq(1), &shot);
    assert_eq!(
        by_shot.content_ispans(&vdoc()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![ispan(&vca(1), 3), ispan(&pca(1), 2), ispan(&ca(3), 2)],
        "the ispans placed, then the base's positions past the extent its copy took"
    );
    assert_eq!(recorded(&by_shot), recorded(&base), "nothing appended to R, nothing named");
    assert_eq!(by_shot.recorded_span_count(&vdoc()), 3, "R↾member is its arrangement, ispan for ispan");
    assert_eq!(by_shot.birth_extent(&vdoc()), Some(&n(7)), "the whole member is the birth");
    assert_eq!(
        by_shot.shot_terms(&vdoc()),
        Some(&terms),
        "the shot's client terms, as the record carried them"
    );
    assert_eq!(by_place.shot_terms(&vdoc()), None, "a `ContentPlace` notes no terms");
    assert_eq!(
        by_place.birth_extent(&vdoc()),
        None,
        "a `ContentPlace` mints nothing: naming a birth version first, it notes no birth"
    );
    assert_eq!(by_shot.shot_terms(&doc1()), None, "answers the address named");
    let bytes = bincode::serialize(&by_shot).expect("state serializes");
    let back: M5State = bincode::deserialize(&bytes).expect("state deserializes");
    assert_eq!(back, by_shot, "the terms ride the checkpoint");
    assert_eq!(
        &bincode::serialize(&M5Rec::ContentPlace { doc: vdoc(), at: n(1), ispans: ispans.clone() })
            .expect("encodes")[..4],
        &0u32.to_le_bytes(),
        "`ContentPlace` is index 0, as every journaled insert and copy encodes"
    );
    assert_eq!(
        bincode::serialize(&shot).expect("encodes"),
        bincode::serialize(&(
            5u32,
            vdoc(),
            &ispans,
            w(5),
            Some(w(2)),
            Some(doc1()),
            Vec::<(Written, Written, Written)>::new(),
            0u64,
            None::<Address>
        ))
        .expect("encodes"),
        "`ShotPlace` is index 5, then its fields in order, the terms' five flat in place — the \
         count, the extent, the base, the stretches (none: the whole form) and the depth — the \
         rendering draft last"
    );
    // A record with a stretch list writes each stretch as its three counts.
    let places = M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: vec![ispan(&pca(1), 2)],
        terms: ShotTerms {
            placed: n(2),
            base_extent: Some(n(4)),
            base: Some(doc1()),
            stretches: vec![Stretch { start: n(2), width: n(1), placed: n(2) }],
            chain_depth: 1,
        },
        draft: None,
    };
    assert_eq!(
        bincode::serialize(&places).expect("encodes"),
        bincode::serialize(&(
            5u32,
            vdoc(),
            vec![ispan(&pca(1), 2)],
            w(2),
            Some(w(4)),
            Some(doc1()),
            vec![(w(2), w(1), w(2))],
            1u64,
            None::<Address>
        ))
        .expect("encodes"),
        "a stretch is its start, its width and its placed count, in that order"
    );
    assert_eq!(
        base.apply_m5(Seq(1), &places).content_ispans(&vdoc()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![ispan(&ca(1), 1), ispan(&pca(1), 2), ispan(&ca(3), 2)],
        "the base whole, its one stretch replaced"
    );
}

#[test]
fn the_fold_answers_records_outside_its_input_class_without_panicking() {
    // §10 TOTALITY DOMAIN: an out-of-contract record can arise only from
    // corruption and is deliberately NOT re-validated here — what the
    // fold promises instead is that the ispan-list clamps keep it
    // panic-free. `Nat` is a BigUint, so a lost clamp is an UNDERFLOW
    // PANIC, and this fold runs on the replay path: the failure would be
    // an abort inside `Kernel::open` rather than a rejected request.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 5)]);
    let content_at = |k: &Nat| VPos::content(k.clone());
    for r in [
        // `at` below the first boundary, past the append boundary, and a
        // placement carrying no ispans at all.
        M5Rec::ContentPlace {
            doc: doc1(),
            at: n(0),
            ispans: vec![ispan(&ca(9), 1)],
        },
        M5Rec::ContentPlace {
            doc: doc1(),
            at: n(99),
            ispans: vec![ispan(&ca(9), 1)],
        },
        M5Rec::ContentPlace {
            doc: doc1(),
            at: n(1),
            ispans: vec![],
        },
        // Removals that overrun, open below 1, or open past the end.
        M5Rec::ContentRemove {
            doc: doc1(),
            from: n(3),
            width: n(999),
        },
        M5Rec::ContentRemove {
            doc: doc1(),
            from: n(0),
            width: n(0),
        },
        M5Rec::ContentRemove {
            doc: doc1(),
            from: n(999),
            width: n(1),
        },
        // Cut vectors violating R-PRE, the COUNT clause included: the
        // 3|4 rule is the OP's, discharged at staging by `BadCutCount`,
        // so a corrupt record can carry any vector and the tiling has to
        // answer for all of them.
        M5Rec::ContentReorder {
            doc: doc1(),
            cut_ordinals: vec![n(3), n(2), n(1)],
        },
        M5Rec::ContentReorder {
            doc: doc1(),
            cut_ordinals: vec![n(0), n(0), n(0)],
        },
        M5Rec::ContentReorder {
            doc: doc1(),
            cut_ordinals: vec![n(1), n(2), n(999)],
        },
        M5Rec::ContentReorder {
            doc: doc1(),
            cut_ordinals: vec![n(1), n(2)],
        },
        M5Rec::ContentReorder {
            doc: doc1(),
            cut_ordinals: vec![n(1), n(2), n(3), n(4), n(5)],
        },
        // And against a document the arrangement has never touched.
        M5Rec::ContentRemove {
            doc: doc2(),
            from: n(1),
            width: n(1),
        },
        M5Rec::ContentReorder {
            doc: doc2(),
            cut_ordinals: vec![n(1), n(2), n(3)],
        },
    ] {
        let out = s.apply_m5(Seq(1), &r);
        // It answered — and what it answered is still an arrangement:
        // D-SEQ★ holds, the count being the largest arranged ordinal.
        let n_c = out.content_count(&doc1());
        assert_eq!(out.point(&doc1(), &content_at(&n(0))), None, "{r:?}");
        assert_eq!(out.point(&doc1(), &content_at(&(&n_c + &n(1)))), None, "{r:?}");
        if !n_c.is_zero() {
            assert!(out.point(&doc1(), &content_at(&n_c)).is_some(), "{r:?}");
        }
    }
}

#[test]
fn fold_is_deterministic_and_state_serde_round_trips() {
    // §10: replaying the same records yields byte-identical state
    // (bincode is M2's wire format; the OrdMap serialization is ordered,
    // hence canonical); rebuild_derived is the identity.
    let build = || {
        let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
        let s = s.apply_m5(Seq(1), &M5Rec::ContentRemove {
            doc: doc1(),
            from: n(2),
            width: n(1),
        });
        s.apply_m5(Seq(1), &M5Rec::LinkSeat { doc: doc1(), link: la(1) })
    };
    let first = build();
    let second = build();
    assert_eq!(first, second); // the same records fold to the same state…
    let first_bytes = bincode::serialize(&first).expect("state serializes");
    let second_bytes = bincode::serialize(&second).expect("state serializes");
    assert_eq!(first_bytes, second_bytes); // …and that state encodes alike
    let back: M5State = bincode::deserialize(&first_bytes).expect("state deserializes");
    assert_eq!(bincode::serialize(&back).expect("reserializes"), first_bytes);
    assert_eq!(back.content_count(&doc1()), n(2));
    let rebuilt_bytes =
        bincode::serialize(&back.clone().rebuild_derived()).expect("serializes");
    assert_eq!(rebuilt_bytes, first_bytes);
}

#[test]
fn the_birth_extents_ride_the_checkpoint_because_nothing_can_rebuild_them() {
    // The birth extents are DERIVED by the fold and CARRIED by the
    // checkpoint: a checkpoint replaces the journal prefix it was folded
    // from, and the arrangement it holds no longer says where the birth
    // content ended (the deposit below merged into the birth ispan). So they
    // are a serialized field, not a skip-serialized hint —
    // `rebuild_derived` is still the identity — and a decoded state
    // answers the extent its records folded to, where a rebuild off the
    // arrangement could only answer the live count.
    let mint = M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: vec![ispan(&ca(1), 3)],
        terms: ShotTerms { placed: n(3), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
        draft: None,
    };
    let born = M5State::genesis().apply_m5(Seq(1), &mint);
    let grown = place(&born, &vdoc(), 4, vec![ispan(&ca(4), 1)]);
    let bytes = bincode::serialize(&grown).expect("state serializes");
    let back: M5State = bincode::deserialize(&bytes).expect("state deserializes");
    assert_eq!(back, grown);
    assert_eq!(back.content_count(&vdoc()), n(4));
    assert_eq!(back.birth_extent(&vdoc()), Some(&n(3)), "the frozen extent, not the live count");
    assert_eq!(back.clone().rebuild_derived(), back);
    // Replay re-derives them: the same records fold to the same birth
    // extents.
    let again = place(
        &M5State::genesis().apply_m5(Seq(1), &mint),
        &vdoc(),
        4,
        vec![ispan(&ca(4), 1)],
    );
    assert_eq!(bincode::serialize(&again).expect("serializes"), bytes);
}

/// The account's fourth document: an alternative staged from `vdoc`.
///
/// It is `[1,0,1,0,nth_doc(4)]`.
fn alternative() -> Address {
    a(&[1, 0, 1, 0, nth_doc(4)])
}

/// A slice whose every collection holds entries, folded from records alone.
///
/// Two tests read its bytes: the hostile-count sweep writes over every count
/// in them, and the byte pin holds them against a twin spelled from the
/// literals below. doc1 holds two content ispans and a link, and doc2 is its
/// snapshot, the copy taking doc1's four positions; two members are minted
/// by shots, one carrying a base — the memberless doc1 — with its extent
/// and one the birth shape. Of the two draft bases, doc2's carries the
/// marker of its first landing, put back after a second landing, with both
/// stamps standing; the alternative's merge was withdrawn, its stamp kept.
/// Every record folds at a position of its own but the staging pair, which
/// is one commit, so the arranged-at entries and the markers' `at`s each
/// read the commit that wrote them.
fn every_field_held() -> M5State {
    let first = Merge { sides: vec![vdoc()], head: doc1(), head_copied: n(4) };
    let second = Merge { sides: vec![vdoc(), pca_member()], head: doc1(), head_copied: n(4) };
    let withdrawn = Merge { sides: vec![], head: vdoc(), head_copied: n(2) };
    let doc2_base = |merge: Option<Merge>| M5Rec::DraftBase {
        draft: doc2(),
        base: doc1(),
        extent: n(4),
        source: doc1(),
        merge,
    };
    let alternative_base = |merge: Option<Merge>| M5Rec::DraftBase {
        draft: alternative(),
        base: vdoc(),
        extent: n(2),
        source: vdoc(),
        merge,
    };
    let shot = |doc: Address, ispans: Vec<Ispan>, placed: u32, base: Option<(Address, u32)>| {
        M5Rec::ShotPlace {
            doc,
            ispans,
            terms: ShotTerms {
                placed: n(placed),
                base_extent: base.as_ref().map(|(_, extent)| n(*extent)),
                base: base.map(|(member, _)| member),
                stretches: Vec::new(),
                chain_depth: 0,
            },
            draft: None,
        }
    };
    [
        (1, M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&ca(1), 3)] }),
        (2, M5Rec::ContentPlace { doc: doc1(), at: n(4), ispans: vec![ispan(&vca(1), 1)] }),
        (3, M5Rec::LinkSeat { doc: doc1(), link: la(1) }),
        (4, shot(vdoc(), vec![ispan(&ca(1), 2)], 2, Some((doc1(), 1)))),
        (5, shot(pca_member(), vec![ispan(&pca(1), 1)], 1, None)),
        (6, M5Rec::VersionSnapshot { source: doc1(), new: doc2() }),
        (6, doc2_base(None)),
        (8, doc2_base(Some(first.clone()))),
        (11, doc2_base(Some(second))),
        (13, M5Rec::MarkerRestore {
            draft: doc2(),
            base: doc1(),
            extent: n(4),
            source: doc1(),
            marker: first.stamped(Seq(8)),
        }),
        (15, alternative_base(Some(withdrawn))),
        (17, alternative_base(None)),
    ]
    .iter()
    .fold(M5State::genesis(), |s, (at, rec)| s.apply_m5(Seq(*at), rec))
}

#[test]
fn the_slice_decodes_or_refuses_whatever_count_its_bytes_declare() {
    // M2's HOSTILE-INPUT OBLIGATION on `WorldState`: a checkpoint body is
    // bytes M2 does not trust, and its load refuses one that will not decode
    // and falls back to an older base. So no count the body declares may size
    // a reservation before the entries it counts have arrived — past
    // `isize::MAX` bytes the reservation panics, and short of it a count the
    // allocator cannot grant aborts the process where the load must refuse.
    // Every collection the slice holds — the node table and each node's
    // entries, the arrangement map, R's two maps and each document's spans,
    // the birth extents, the shot terms, the fork sources, the arranged-at
    // positions, the draft bases and each base's stamps, the copied counts —
    // decodes through
    // `decode`'s doors, the table's own or reserves cautiously, and so does every sequence
    // beneath them (a marker's sides, an address's components, a natural's
    // digits). So `u64::MAX` written over ANY eight bytes
    // of a body holding every one of them is decoded or refused, and never
    // reserved for: a collection decoded by `im`'s own visitor fails here,
    // the empty count of a field added since included. It fails one of two
    // ways, both the hazard itself. Written squarely over a count, `u64::MAX`
    // overflows the reservation's layout and panics, caught below and
    // reported at its offset; written across one, the window reads part of it
    // and part of the bytes beside it — a count the layout admits and the
    // allocator cannot grant — and the process aborts, which nextest reports
    // against this test. A corpus seed for the fuzzing tier: this body, at
    // every offset, under every count.
    //
    // The premise: every collection the slice decodes holds an entry, so the
    // sweep writes over each one's count and over the counts within it.
    let s = every_field_held();
    assert_eq!(s.arrangements.len(), 4);
    assert_eq!(s.link_ispan_count(&doc1()), 1);
    assert_eq!(s.recorded_span_count(&doc1()), 2);
    assert_eq!(s.birth_extents.len(), 2);
    assert_eq!(s.shot_terms.len(), 2);
    assert_eq!(s.fork_sources.len(), 1);
    assert_eq!(s.arranged_at.len(), 4);
    assert_eq!(s.draft_bases.len(), 2);
    assert_eq!(s.source_copied.len(), 1);
    assert_eq!(s.draft_base(&doc2()).map(|b| b.stamped.len()), Some(2), "the entry's stamps");
    assert_eq!(
        s.draft_base(&alternative()).map(|b| (b.merge.is_none(), b.stamped.len())),
        Some((true, 1)),
        "the withdrawn merge's stamp, standing"
    );
    let bytes = bincode::serialize(&s).expect("state serializes");
    assert_eq!(
        bincode::deserialize::<M5State>(&bytes).expect("state deserializes"),
        s
    );
    let mut refused_at = Vec::new();
    for at in 0..=bytes.len() - 8 {
        let mut lying = bytes.clone();
        lying[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        match std::panic::catch_unwind(|| bincode::deserialize::<M5State>(&lying)) {
            Ok(Err(_)) => refused_at.push(at),
            Ok(Ok(_)) => {}
            Err(_) => panic!(
                "u64::MAX over bytes {at}..{} panicked the decode: a reservation sized by a \
                 count the body does not carry",
                at + 8
            ),
        }
    }
    assert_eq!(
        refused_at.first(),
        Some(&0),
        "the node table's count, the body's first eight bytes, is refused"
    );
}

/// An ispan as the slice writes it: its start, then its width.
type RawIspan = (Tumbler, Written);

/// A document's arrangement as the ispan-sequence form writes it: content,
/// then links.
type RawArrangement = (Vec<RawIspan>, Vec<RawIspan>);

/// A place as the checkpoint form writes it: its origin's handle, its
/// first ordinal and its width.
type RawPlace = (u64, u64, u64);

/// A leaf of places of the node table as the checkpoint form writes it: the
/// variant's index, 0, then its places.
type RawLeaf = (u32, Vec<RawPlace>);

/// A document's recorded spans as the checkpoint form writes them: a place
/// a span, then the spans held whole beside them.
type RawRecorded = (Vec<RawPlace>, Vec<Span>);

/// A list as the checkpoint form writes it: its root's id in the node
/// table, none for the empty list.
type RawRoot = Option<u64>;

/// A marker as the slice writes it.
///
/// Its sides, its head, the head's extent as read at the compose, then the
/// position it was put at.
type RawMarker = (Vec<Tumbler>, Tumbler, Written, u64);

/// A draft base as the slice writes it.
///
/// Its base, extent and source, then its marker and its stamps.
type RawDraftBase = (Tumbler, Written, Tumbler, Option<RawMarker>, Vec<RawMarker>);

/// The slice's bytes down to each entry's fields, against a plain twin, in
/// both its forms.
///
/// The twins are spelled in plain types from the fixture's literals, never
/// read off the state. The checkpoint form's bytes are a format: M2 hashes
/// them into a checkpoint's header and the engine's `World` lays them down
/// as one slice of its layout. The engine's own pin sees the slice's field
/// names alone, so a field gained, lost or reordered *beneath* them — a
/// draft base's marker or stamps, a marker's position, a shot's terms, an
/// ispan, a node of the table — moves the World's bytes with every name
/// unchanged. This pin sees it. The checkpoint twin is the origins, the
/// node table and then the eight fields after them in declaration order:
/// the origins a `Vec` of their addresses in the order the fixture's
/// records first placed an ispan of each; the table a `Vec` of nodes, each a
/// leaf of places — a place its origin's number, its ordinal and its width
/// — each list's root written at its first meeting — a document's content
/// list, then its link list, the documents in address order, then R's named
/// lists — and a list two documents share written once; the arrangements a
/// `Vec` of pairs in address order (bincode writes a map exactly so), each
/// a document's two root ids; R's appended spans each the place its ispan
/// was, in placing order, beside the spans held whole, none here, and then
/// its named lists each a root id; and the six maps after R every entry
/// its fields in order — a shot's terms its count, extent, base, stretches
/// and depth, a draft base its base, extent, source, marker and stamps.
/// The ispan-sequence twin is the eight fields but the origins with every
/// list its ispans in V-order and every span whole, the form the engine's
/// world dump renders. Each twin decodes back to the fixture through its
/// own door, so it is the slice's form and not merely bytes alike.
#[test]
fn the_slice_serializes_as_its_origins_its_node_table_and_nine_maps_down_to_each_entry_s_fields() {
    let tumbler = |address: Address| address.tumbler().clone();
    let raw_ispan = |start: Address, width: u32| -> RawIspan { (tumbler(start), w(width)) };
    let extent = |start: Address, reach: Address| {
        Span::from_endpoints(tumbler(start), reach.tumbler()).expect("an ispan's I-extent is a span")
    };
    let raw_marker = |sides: Vec<Address>, head: Address, copied: u32, at: u64| -> RawMarker {
        (sides.into_iter().map(tumbler).collect(), tumbler(head), w(copied), at)
    };
    // The lists, each a leaf: doc1's content, which its snapshot doc2 and
    // doc2's named list share; doc1's link; the shot's member — its two
    // positions, then doc1's past the one its copy took, the base's list
    // with its first position replaced; and the birth member's.
    let doc1_content = || vec![raw_ispan(ca(1), 3), raw_ispan(vca(1), 1)];
    let doc1_link = || vec![raw_ispan(la(1), 1)];
    let member = || vec![raw_ispan(ca(1), 2), raw_ispan(ca(2), 2), raw_ispan(vca(1), 1)];
    let birth = || vec![raw_ispan(pca(1), 1)];
    // The origins, in the order the fixture's records first placed an ispan of
    // each: doc1's content at position 1, the version's at 2, doc1's links
    // at 3, the edition's at 5 — a start's components but its ordinal.
    let origin = |start: Address| Tumbler::new(start.leading().iter().cloned()).expect("a start holds components before its ordinal");
    let origins: Vec<Tumbler> = vec![origin(ca(1)), origin(vca(1)), origin(la(1)), origin(pca(1))];
    let (in_doc1, in_version, a_link, in_edition) = (0u64, 1u64, 2u64, 3u64);
    // The same lists as the leaves hold them: each ispan its origin's
    // handle, its first ordinal and its width.
    let nodes: Vec<RawLeaf> = vec![
        (0, vec![(in_doc1, 1, 3), (in_version, 1, 1)]),
        (0, vec![(a_link, 1, 1)]),
        (0, vec![(in_doc1, 1, 2), (in_doc1, 2, 2), (in_version, 1, 1)]),
        (0, vec![(in_edition, 1, 1)]),
    ];
    let rooted: Vec<(Tumbler, (RawRoot, RawRoot))> = vec![
        (tumbler(doc1()), (Some(0), Some(1))),
        (tumbler(vdoc()), (Some(2), None)),
        (tumbler(doc2()), (Some(0), None)),
        (tumbler(pca_member()), (Some(3), None)),
    ];
    let arrangements: Vec<(Tumbler, RawArrangement)> = vec![
        (tumbler(doc1()), (doc1_content(), doc1_link())),
        (tumbler(vdoc()), (member(), vec![])),
        (tumbler(doc2()), (doc1_content(), vec![])),
        (tumbler(pca_member()), (birth(), vec![])),
    ];
    // R's two maps: the spans appended — the placements' alone, a shot's
    // member storing none — then the lists named, the snapshot's.
    let appended = || -> Vec<(Tumbler, Vec<Span>)> { vec![(tumbler(doc1()), vec![extent(ca(1), ca(4)), extent(vca(1), vca(2))])] };
    // …which the checkpoint form writes as the places their ispans were, no
    // span of them whole.
    let recorded: Vec<(Tumbler, RawRecorded)> = vec![(tumbler(doc1()), (vec![(in_doc1, 1, 3), (in_version, 1, 1)], vec![]))];
    let named_roots: Vec<(Tumbler, RawRoot)> = vec![(tumbler(doc2()), Some(0))];
    let named_ispans: Vec<(Tumbler, Vec<RawIspan>)> = vec![(tumbler(doc2()), doc1_content())];
    let birth_extents: Vec<(Tumbler, Written)> =
        vec![(tumbler(vdoc()), w(5)), (tumbler(pca_member()), w(1))];
    type RawTerms = (Written, Option<Written>, Option<Tumbler>, Vec<(Written, Written, Written)>, u64);
    let shot_terms: Vec<(Tumbler, RawTerms)> = vec![
        (tumbler(vdoc()), (w(2), Some(w(1)), Some(tumbler(doc1())), vec![], 0)),
        (tumbler(pca_member()), (w(1), None, None, vec![], 0)),
    ];
    let fork_sources: Vec<(Tumbler, Tumbler)> = vec![(tumbler(doc2()), tumbler(doc1()))];
    let arranged_at: Vec<(Tumbler, u64)> = vec![
        (tumbler(doc1()), 2),
        (tumbler(vdoc()), 4),
        (tumbler(doc2()), 6),
        (tumbler(pca_member()), 5),
    ];
    let first = || raw_marker(vec![vdoc()], doc1(), 4, 8);
    let draft_bases: Vec<(Tumbler, RawDraftBase)> = vec![
        (
            tumbler(doc2()),
            (
                tumbler(doc1()),
                w(4),
                tumbler(doc1()),
                Some(first()),
                vec![first(), raw_marker(vec![vdoc(), pca_member()], doc1(), 4, 11)],
            ),
        ),
        (
            tumbler(alternative()),
            (tumbler(vdoc()), w(2), tumbler(vdoc()), None, vec![raw_marker(vec![], vdoc(), 2, 15)]),
        ),
    ];
    let source_copied: Vec<(Tumbler, Written)> = vec![(tumbler(doc2()), w(4))];
    let maps = (&birth_extents, &shot_terms, &fork_sources, &arranged_at, &draft_bases, &source_copied);
    let twin = bincode::serialize(&(origins, nodes, rooted, (recorded, named_roots), maps)).expect("the twin encodes");
    let state = every_field_held();
    assert!(
        bincode::serialize(&state).expect("the slice serializes") == twin,
        "M5's slice serialized as something other than its origins in the order minted, its node table and then \
         its nine maps in declaration \
         order, each in address order and each entry its fields as the twin spells them: those bytes are M2's \
         hashed checkpoint body and a slice of the engine's World layout — a change to them owes the engine's \
         WORLD_FORMAT bump (or, under the owner's no-stamp ruling, a line in its list of the layouts its count \
         names)"
    );
    assert_eq!(
        bincode::deserialize::<M5State>(&twin).expect("the twin decodes"),
        state,
        "the twin's bytes are the fixture's slice"
    );
    // The ispan-sequence form: the eight fields, every list its ispans.
    let by_ispans = bincode::serialize(&(arrangements, (appended(), named_ispans), maps)).expect("the twin encodes");
    assert!(
        bincode::serialize(&state.as_ispan_sequences()).expect("the form serializes") == by_ispans,
        "M5's ispan-sequence form serialized as something other than its nine maps in declaration order, each \
         list its ispans in V-order: the engine's world dump renders it — a change to it owes a dump-filter \
         disposition"
    );
    let read_back = {
        use bincode::Options;
        let options = bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes();
        M5State::from_ispan_sequences(&mut bincode::Deserializer::from_slice(&by_ispans, options)).expect("the twin decodes")
    };
    assert_eq!(read_back, state, "the ispan-sequence twin's bytes are the fixture's slice");
    // One list, three handles: the snapshot's document, its source and its
    // named list are one root in the fixture, and one again once decoded
    // from the checkpoint form — where the ispan-sequence form, which writes
    // each list whole, reads them back apart.
    for (label, held, shared) in [
        ("the fold's", &state, true),
        ("the checkpoint form's", &bincode::deserialize::<M5State>(&twin).expect("the twin decodes"), true),
        ("the ispan-sequence form's", &read_back, false),
    ] {
        let named = held.provenance.named_list(&doc2()).expect("the snapshot's named list");
        assert_eq!(held.content_list(&doc2()).shares_root_with(held.content_list(&doc1())), shared, "{label} snapshot and its source");
        assert_eq!(named.shares_root_with(held.content_list(&doc1())), shared, "{label} named list and its source");
    }
}

/// Another account's document, `[1,0,2,0,1]`: where a cross-owner fork of
/// `doc1` is minted.
fn fork_doc() -> Address {
    a(&[1, 0, 2, 0, 1])
}

/// A second document of that account, `[1,0,2,0,64]`: a fork of the fork.
fn fork_of_fork_doc() -> Address {
    a(&[1, 0, 2, 0, 64])
}

#[test]
fn a_version_minted_document_is_noted_with_the_source_it_was_born_sharing() {
    // SOURCE★, the noting half: the `VersionSnapshot` arm writes `new →
    // source` for an OWNED version — the member minted against its bare
    // memberless document — and for a CROSS-OWNER fork alike, and the
    // source noted is the record's `source`, the surface the op resolved:
    // a bare document here, and a MEMBER where the source had a chain. The
    // source itself answers none: the read answers the address named.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    let owned = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: vdoc(),
    });
    assert_eq!(owned.fork_source(&vdoc()), Some(&doc1()), "the owned version's source");
    assert_eq!(owned.fork_source_copied(&vdoc()), Some(&n(3)), "…beside the count the copy took");
    assert_eq!(owned.fork_source(&doc1()), None, "the trunk answers none, never its member's");
    assert_eq!(owned.fork_source_copied(&doc1()), None, "…and no count");
    // A cross-owner fork taken off the chain's member: the surface a bare
    // published source with members resolves to is its head, and the record
    // names that member, so the fork's source IS the member.
    let forked = owned.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: vdoc(),
        new: fork_doc(),
    });
    assert_eq!(forked.fork_source(&fork_doc()), Some(&vdoc()), "the member, not its trunk");
    assert_eq!(forked.fork_source_copied(&fork_doc()), Some(&n(3)), "the member's count");
    assert_eq!(forked.fork_source(&vdoc()), Some(&doc1()), "the member keeps its own");
    // The arrangement shared and the source noted come from one record, so
    // the fork reads as the member did and names it.
    assert_eq!(
        forked.content_ispans(&fork_doc()).collect::<Vec<_>>(),
        forked.content_ispans(&vdoc()).collect::<Vec<_>>()
    );
    // Purity: the receiver was untouched.
    assert_eq!(owned.fork_source(&fork_doc()), None);
}

#[test]
fn a_fork_of_an_empty_source_is_noted_all_the_same() {
    // SOURCE★: the fact is the source, not the content — the empty arm
    // installs no arrangement and appends no provenance, and writes the one
    // entry a snapshot writes whatever the surface holds.
    let s = M5State::genesis().apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc2(),
        new: fork_doc(),
    });
    assert!(s.arrangements.get(&fork_doc()).is_none(), "nothing shared");
    assert!(!s.provenance.is_recorded(&fork_doc()), "no R entry");
    assert_eq!(s.fork_source(&fork_doc()), Some(&doc2()), "noted, an empty surface included");
    assert_eq!(
        s.fork_source_copied(&fork_doc()),
        Some(&n(0)),
        "the count the copy took noted beside it, a zero and never an absence"
    );
}

#[test]
fn only_a_version_record_notes_a_fork_source() {
    // SOURCE★, the silence half: a shot's member is minted off no source
    // and notes none, a placement mints nothing, a `fork`-minted document
    // reaches this slice with no record at all — so each answers `None`,
    // as does a document nothing has touched and the trunk the version
    // chain belongs to.
    let shot = M5State::genesis().apply_m5(Seq(1), &M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: vec![ispan(&ca(1), 2)],
        terms: ShotTerms { placed: n(2), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
        draft: None,
    });
    assert_eq!(shot.fork_source(&vdoc()), None, "a shot member");
    assert_eq!(shot.birth_extent(&vdoc()), Some(&n(2)), "…minted all the same");
    let placed = place(&shot, &doc2(), 1, vec![ispan(&ca(1), 1)]);
    assert_eq!(placed.fork_source(&doc2()), None, "a placement mints nothing");
    // A `fork` stages M3's record alone: the slice sees nothing, so the
    // document it minted is, here, an untouched one.
    assert_eq!(placed.fork_source(&fork_doc()), None, "a `fork`-minted or untouched document");
    assert_eq!(placed.fork_source(&doc1()), None, "the trunk");
    assert!(placed.fork_sources.is_empty(), "and the map holds no entry for any of them");
    assert!(placed.source_copied.is_empty(), "nor the copied counts beside it");
}

#[test]
fn a_fork_of_a_fork_answers_its_own_source_one_hop() {
    // SOURCE★: the fact as journaled, one hop — the second fork names the
    // first, never the line's root; the whole line is read by iterating,
    // each hop under its own document's gate.
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 2)]);
    let s = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: doc1(),
        new: fork_doc(),
    });
    let s = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
        source: fork_doc(),
        new: fork_of_fork_doc(),
    });
    assert_eq!(s.fork_source(&fork_of_fork_doc()), Some(&fork_doc()), "one hop");
    assert_eq!(s.fork_source(&fork_doc()), Some(&doc1()), "the hop before it");
    assert_eq!(s.fork_source(&doc1()), None, "the root");
}

#[test]
fn the_fork_sources_ride_the_checkpoint_and_replay_re_derives_them() {
    // The map is carried by every checkpoint as its four siblings are, and
    // a replay of the same records folds to the same map and the same
    // bytes — so a board opened from a checkpoint and one replayed from
    // genesis answer one source. A source the fork has since edited away
    // from is still its source: the fact is the mint's, not the content's.
    let build = || {
        let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
        let s = s.apply_m5(Seq(1), &M5Rec::VersionSnapshot {
            source: doc1(),
            new: fork_doc(),
        });
        s.apply_m5(Seq(1), &M5Rec::ContentRemove {
            doc: fork_doc(),
            from: n(1),
            width: n(3),
        })
    };
    let live = build();
    assert_eq!(live.content_count(&fork_doc()), n(0), "the fork edited away every shared ispan");
    assert_eq!(live.fork_source(&fork_doc()), Some(&doc1()), "…and keeps its source");
    let bytes = bincode::serialize(&live).expect("state serializes");
    let back: M5State = bincode::deserialize(&bytes).expect("state deserializes");
    assert_eq!(back, live);
    assert_eq!(back.fork_source(&fork_doc()), Some(&doc1()), "the checkpoint carries it");
    assert_eq!(back.clone().rebuild_derived(), back);
    let replayed = build();
    assert_eq!(bincode::serialize(&replayed).expect("serializes"), bytes, "replay equals live");
    // A checkpoint written before the map misreads every field after it,
    // and decodes no default (the engine's World door holds that refusal;
    // the field order is pinned here).
    assert_field_order(&live, &bytes, "`fork_sources` is written after `shot_terms`, before `arranged_at`");
}

#[test]
fn m5rec_survives_a_bincode_round_trip() {
    // §A: M5Rec is THE journaled delta, and every variant of it rides
    // replay — so each one comes back as the same record, and the
    // replayed record folds to the same effect. Folded off a base that
    // arranges doc1, so that no arm answers by leaving the state alone.
    let base = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 5)]);
    for rec in [
        M5Rec::ContentPlace {
            doc: doc1(),
            at: n(1),
            ispans: vec![ispan(&ca(1), 2), ispan(&vca(1), 1)],
        },
        M5Rec::ContentRemove {
            doc: doc1(),
            from: n(2),
            width: n(2),
        },
        M5Rec::ContentReorder {
            doc: doc1(),
            cut_ordinals: vec![n(1), n(2), n(4), n(6)],
        },
        M5Rec::LinkSeat {
            doc: doc1(),
            link: la(1),
        },
        M5Rec::VersionSnapshot {
            source: doc1(),
            new: vdoc(),
        },
        M5Rec::ShotPlace {
            doc: vdoc(),
            ispans: vec![ispan(&ca(1), 2), ispan(&pca(1), 1)],
            terms: ShotTerms { placed: n(3), base_extent: Some(n(1)), base: Some(doc1()), stretches: Vec::new(), chain_depth: 0 },
            draft: None,
        },
        M5Rec::ShotPlace {
            doc: a(&[1, 0, 1, 0, 64, 1]),
            ispans: vec![],
            terms: ShotTerms { placed: n(0), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
            draft: Some(doc2()),
        },
        M5Rec::DraftBase { draft: doc2(), base: doc1(), extent: n(5), source: doc1(), merge: None },
        M5Rec::MarkerRestore {
            draft: doc2(),
            base: doc1(),
            extent: n(5),
            source: doc1(),
            marker: Marker { sides: vec![vdoc()], head: doc1(), head_copied: n(5), at: Seq(3) },
        },
        M5Rec::ContentEdit {
            doc: doc1(),
            changes: vec![
                Splice { at: n(2), width: n(1), ispans: vec![ispan(&vca(1), 2)] },
                Splice { at: n(6), width: n(0), ispans: vec![ispan(&pca(1), 1)] },
            ],
        },
    ] {
        let bytes = bincode::serialize(&rec).expect("record serializes");
        let back: M5Rec = bincode::deserialize(&bytes).expect("record deserializes");
        assert_eq!(back, rec, "the same record, not merely one folding alike");
        let folded = base.apply_m5(Seq(1), &rec);
        assert_ne!(folded, base, "{rec:?} changes the base it folds onto");
        assert_eq!(
            bincode::serialize(&folded).expect("serializes"),
            bincode::serialize(&base.apply_m5(Seq(1), &back)).expect("serializes"),
            "{rec:?}"
        );
    }
}

/// MOVED★ (skep #442), arm by arm: the four content-touching records and
/// the snapshot move their document's arranged-at entry to the position
/// the fold is handed — the shot's and the snapshot's on both branches,
/// an empty placement and an empty source included — and the link seat
/// moves none; the snapshot leaves its source's entry where it stood.
#[test]
fn every_arm_that_changes_a_content_arrangement_notes_its_position_and_the_link_seat_does_not() {
    let s = M5State::genesis();
    assert_eq!(s.arranged_at(&doc1()), None, "never arranged");
    let s = s.apply_m5(
        Seq(3),
        &M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&ca(1), 3)] },
    );
    assert_eq!(s.arranged_at(&doc1()), Some(Seq(3)), "the placement");
    let s = s.apply_m5(Seq(5), &M5Rec::ContentRemove { doc: doc1(), from: n(2), width: n(1) });
    assert_eq!(s.arranged_at(&doc1()), Some(Seq(5)), "the removal");
    let s = s.apply_m5(
        Seq(7),
        &M5Rec::ContentReorder { doc: doc1(), cut_ordinals: vec![n(1), n(2), n(3)] },
    );
    assert_eq!(s.arranged_at(&doc1()), Some(Seq(7)), "the reorder");
    let s = s.apply_m5(Seq(9), &M5Rec::LinkSeat { doc: doc1(), link: la(1) });
    assert_eq!(s.link_count(&doc1()), n(1), "the link was seated…");
    assert_eq!(s.arranged_at(&doc1()), Some(Seq(7)), "…and moved the entry nowhere");
    // The snapshot: `new` at its mint, the source where it stood — on the
    // sharing branch and the empty-source branch alike.
    let s = s.apply_m5(Seq(11), &M5Rec::VersionSnapshot { source: doc1(), new: vdoc() });
    assert_eq!(s.arranged_at(&vdoc()), Some(Seq(11)), "the fork starts at its mint");
    assert_eq!(s.arranged_at(&doc1()), Some(Seq(7)), "the source is untouched");
    let s = s.apply_m5(Seq(13), &M5Rec::VersionSnapshot { source: doc2(), new: a(&[1, 0, 2, 0, 1]) });
    assert_eq!(s.content_count(&a(&[1, 0, 2, 0, 1])), n(0), "an empty source shares nothing…");
    assert_eq!(s.arranged_at(&a(&[1, 0, 2, 0, 1])), Some(Seq(13)), "…and its fork is noted all the same");
    assert_eq!(s.arranged_at(&doc2()), None, "an empty source never arranged stays so");
    // The shot's placement: the member at the shot, placed or empty.
    let terms = ShotTerms { placed: n(1), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 };
    let s = s.apply_m5(
        Seq(17),
        &M5Rec::ShotPlace { doc: pca_member(), ispans: vec![ispan(&pca(1), 1)], terms: terms.clone(), draft: None },
    );
    assert_eq!(s.arranged_at(&pca_member()), Some(Seq(17)), "the shot's member");
    let empty_member = a(&[1, 0, 1, 0, 64, 1]);
    let s = s.apply_m5(Seq(19), &M5Rec::ShotPlace { doc: empty_member.clone(), ispans: vec![], terms, draft: None });
    assert_eq!(s.content_count(&empty_member), n(0));
    assert_eq!(s.arranged_at(&empty_member), Some(Seq(19)), "an empty placement is noted too");
}

/// The member the shot places into in the cell above: pdoc's first member.
fn pca_member() -> Address {
    a(&[1, 0, 1, 0, 65, 1])
}

/// The arranged-at map rides the checkpoint as its siblings do, is
/// re-derived by replay to the same bytes, and is the slice's sixth field —
/// after `fork_sources`, before `draft_bases`, under the same no-default rule
/// — so a checkpoint written before it ends where it would begin and
/// decodes no default.
#[test]
fn the_arranged_at_positions_ride_the_checkpoint_sixth_and_replay_re_derives_them() {
    let build = || {
        let s = M5State::genesis().apply_m5(
            Seq(4),
            &M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&ca(1), 3)] },
        );
        let s = s.apply_m5(Seq(6), &M5Rec::VersionSnapshot { source: doc1(), new: vdoc() });
        s.apply_m5(Seq(9), &M5Rec::ContentRemove { doc: doc1(), from: n(1), width: n(3) })
    };
    let live = build();
    assert_eq!(live.arranged_at(&doc1()), Some(Seq(9)));
    assert_eq!(live.arranged_at(&vdoc()), Some(Seq(6)));
    let bytes = bincode::serialize(&live).expect("state serializes");
    let back: M5State = bincode::deserialize(&bytes).expect("state deserializes");
    assert_eq!(back, live);
    assert_eq!(back.arranged_at(&doc1()), Some(Seq(9)), "the checkpoint carries it");
    assert_eq!(bincode::serialize(&build()).expect("serializes"), bytes, "replay equals live");
    assert_field_order(&live, &bytes, "`arranged_at` is written after `fork_sources`, before `draft_bases`");
    // A body cut short of the map — a checkpoint written before it — does
    // not decode: the no-default rule.
    let without = cut_after(&live, 3);
    assert!(
        bincode::deserialize::<M5State>(&without).is_err(),
        "a checkpoint body without the map must fail to decode, never read as never arranged"
    );
}

/// BASE★ (the staging act, B3-S10), the noting half: the staging record
/// installs the draft's base, extent and source as it carries them,
/// touching no arrangement and no arranged-at entry; the read answers the
/// address named — the draft, never its source or its base — and a draft no
/// record names answers none.
#[test]
fn a_staging_record_notes_the_drafts_base_extent_and_source_and_moves_nothing_else() {
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    let shared = s.apply_m5(Seq(5), &M5Rec::VersionSnapshot { source: doc1(), new: doc2() });
    let staged = shared.apply_m5(
        Seq(5),
        &M5Rec::DraftBase { draft: doc2(), base: doc1(), extent: n(3), source: doc1(), merge: None },
    );
    assert_eq!(
        staged.draft_base(&doc2()),
        Some(&DraftBase { base: doc1(), extent: n(3), source: doc1(), merge: None, stamped: vec![] }),
        "the record as it was carried"
    );
    assert_eq!(staged.draft_base(&doc1()), None, "the source answers none: the address named");
    assert_eq!(arranged(&staged), arranged(&shared), "no arrangement moves");
    assert_eq!(recorded(&staged), recorded(&shared), "no R-append");
    assert_eq!(staged.arranged_at, shared.arranged_at, "no arranged-at entry moves");
    assert_eq!(staged.fork_sources, shared.fork_sources, "the snapshot noted the source already");
    // An alternative's record names the source draft and its inherited base.
    let alternative = staged.apply_m5(
        Seq(7),
        &M5Rec::DraftBase { draft: pdoc(), base: doc1(), extent: n(3), source: doc2(), merge: None },
    );
    assert_eq!(
        alternative.draft_base(&pdoc()),
        Some(&DraftBase { base: doc1(), extent: n(3), source: doc2(), merge: None, stamped: vec![] })
    );
    // Purity: the receiver was untouched.
    assert_eq!(shared.draft_base(&doc2()), None);
}

/// BASE★, the moving half: a shot naming its rendering draft moves that
/// draft's base to the member minted and its extent to the member's whole
/// count — the carried tail counted, the source kept — on both of the arm's
/// branches, an empty placement included; a shot naming no draft moves
/// nothing; and a shot naming a draft the map holds no entry for makes one,
/// the member its source too.
#[test]
fn a_shot_naming_its_draft_moves_the_drafts_base_to_the_member_it_minted() {
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    let s = s.apply_m5(
        Seq(5),
        &M5Rec::DraftBase { draft: doc2(), base: pdoc(), extent: n(2), source: pdoc(), merge: None },
    );
    let terms = ShotTerms { placed: n(2), base_extent: Some(n(2)), base: Some(pdoc()), stretches: Vec::new(), chain_depth: 0 };
    // The shot that renders doc2 into pdoc's first member, placing two ispans
    // of three positions in all.
    let rendered = s.apply_m5(
        Seq(8),
        &M5Rec::ShotPlace {
            doc: vdoc(),
            ispans: vec![ispan(&ca(1), 2), ispan(&pca(1), 1)],
            terms: terms.clone(),
            draft: Some(doc2()),
        },
    );
    assert_eq!(
        rendered.draft_base(&doc2()),
        Some(&DraftBase { base: vdoc(), extent: n(3), source: pdoc(), merge: None, stamped: vec![] }),
        "the base moved to the member, the extent its whole count, the source kept"
    );
    // A shot naming no draft moves nothing.
    let unnamed = s.apply_m5(
        Seq(8),
        &M5Rec::ShotPlace {
            doc: vdoc(),
            ispans: vec![ispan(&ca(1), 2)],
            terms: terms.clone(),
            draft: None,
        },
    );
    assert_eq!(unnamed.draft_bases, s.draft_bases, "no draft named, no base moved");
    // An empty placement moves the base all the same, the extent zero.
    let empty = s.apply_m5(
        Seq(9),
        &M5Rec::ShotPlace {
            doc: vdoc(),
            ispans: vec![],
            terms: ShotTerms { placed: n(0), base_extent: Some(n(2)), base: Some(pdoc()), stretches: Vec::new(), chain_depth: 0 },
            draft: Some(doc2()),
        },
    );
    assert_eq!(
        empty.draft_base(&doc2()),
        Some(&DraftBase { base: vdoc(), extent: n(0), source: pdoc(), merge: None, stamped: vec![] })
    );
    // A draft the map holds no entry for gains one: the member it rendered
    // as its base and its source, its extent the member's count.
    let first = s.apply_m5(
        Seq(10),
        &M5Rec::ShotPlace {
            doc: vdoc(),
            ispans: vec![ispan(&ca(1), 3)],
            terms: ShotTerms { placed: n(3), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
            draft: Some(pdoc()),
        },
    );
    assert_eq!(
        first.draft_base(&pdoc()),
        Some(&DraftBase { base: vdoc(), extent: n(3), source: vdoc(), merge: None, stamped: vec![] })
    );
    assert_eq!(first.draft_base(&doc2()), Some(&DraftBase { base: pdoc(), extent: n(2), source: pdoc(), merge: None, stamped: vec![] }), "another draft's entry stands");
    // Purity: the receiver was untouched.
    assert_eq!(s.draft_base(&doc2()), Some(&DraftBase { base: pdoc(), extent: n(2), source: pdoc(), merge: None, stamped: vec![] }));
}

/// The draft bases ride the checkpoint as their siblings do, are re-derived
/// by replay to the same bytes, and are the slice's seventh field — after
/// `arranged_at`, before `source_copied`, under the same no-default rule —
/// so a checkpoint written before the map ends where it would begin and
/// decodes no default.
#[test]
fn the_draft_bases_ride_the_checkpoint_seventh_and_replay_re_derives_them() {
    let build = || {
        let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
        let s = s.apply_m5(Seq(6), &M5Rec::VersionSnapshot { source: doc1(), new: doc2() });
        let s = s.apply_m5(
            Seq(6),
            &M5Rec::DraftBase { draft: doc2(), base: doc1(), extent: n(3), source: doc1(), merge: None },
        );
        s.apply_m5(
            Seq(9),
            &M5Rec::ShotPlace {
                doc: vdoc(),
                ispans: vec![ispan(&ca(1), 3)],
                terms: ShotTerms { placed: n(3), base_extent: Some(n(3)), base: Some(doc1()), stretches: Vec::new(), chain_depth: 0 },
                draft: Some(doc2()),
            },
        )
    };
    let live = build();
    assert_eq!(live.draft_base(&doc2()), Some(&DraftBase { base: vdoc(), extent: n(3), source: doc1(), merge: None, stamped: vec![] }));
    let bytes = bincode::serialize(&live).expect("state serializes");
    let back: M5State = bincode::deserialize(&bytes).expect("state deserializes");
    assert_eq!(back, live);
    assert_eq!(back.draft_base(&doc2()), live.draft_base(&doc2()), "the checkpoint carries it");
    assert_eq!(back.clone().rebuild_derived(), back);
    assert_eq!(bincode::serialize(&build()).expect("serializes"), bytes, "replay equals live");
    assert_field_order(&live, &bytes, "`draft_bases` is written after `arranged_at`, before `source_copied`");
    // A body cut short of the map — a checkpoint written before it — does
    // not decode: the no-default rule.
    let without = cut_after(&live, 4);
    assert!(
        bincode::deserialize::<M5State>(&without).is_err(),
        "a checkpoint body without the map must fail to decode, never read as no base"
    );
    // The base record's index: appended after the shot's, its fields in
    // order, as every variant encodes (`M5Rec`'s card) — the marker its
    // fifth and last, appended at the landing lane, so a record journaled
    // before it stays decodable as it was written.
    let rec = M5Rec::DraftBase { draft: doc2(), base: doc1(), extent: n(3), source: doc1(), merge: None };
    assert_eq!(
        bincode::serialize(&rec).expect("encodes"),
        bincode::serialize(&(6u32, doc2(), doc1(), w(3), doc1(), None::<Merge>)).expect("encodes"),
        "`DraftBase` is index 6, then its five fields in order"
    );
    let marked = M5Rec::DraftBase {
        draft: doc2(),
        base: doc1(),
        extent: n(3),
        source: doc1(),
        merge: Some(Merge { sides: vec![vdoc()], head: doc1(), head_copied: n(3) }),
    };
    assert_eq!(
        bincode::serialize(&marked).expect("encodes"),
        bincode::serialize(&(6u32, doc2(), doc1(), w(3), doc1(), Some((vec![vdoc()], doc1(), w(3)))))
            .expect("encodes"),
        "the marker's content: its sides, its head and the head's extent, in order, with no position"
    );
    // An entry written before the marker — three fields — or before the
    // stamps — four — no longer decodes: the entry carries no default for
    // either (the owner's accepted cost, a development board regenerating).
    let old_entry: Vec<u8> = bincode::serialize(&(doc1(), w(3), doc1())).expect("encodes");
    assert!(
        bincode::deserialize::<DraftBase>(&old_entry).is_err(),
        "an entry without the marker must fail to decode, never read as unmarked"
    );
    let unstamped: Vec<u8> = bincode::serialize(&(doc1(), w(3), doc1(), None::<Marker>)).expect("encodes");
    assert!(
        bincode::deserialize::<DraftBase>(&unstamped).is_err(),
        "an entry without the stamps must fail to decode, never read as stamping nothing"
    );
}

/// SOURCE★, the count half (skep #1111): the snapshot notes the count its
/// copy took beside the source, on both branches, and nothing moves it — a
/// deposit into the source after the copy grows the source and leaves the
/// fork's count where the copy ended, and an edit to the fork leaves it
/// too. An owned version, a cross-owner fork and a staged draft (whose
/// staging record rides beside the snapshot) are noted alike.
#[test]
fn a_snapshot_notes_the_count_its_copy_took_and_nothing_moves_it() {
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    let forked = s.apply_m5(Seq(4), &M5Rec::VersionSnapshot { source: doc1(), new: fork_doc() });
    assert_eq!(
        forked.fork_source_copied(&fork_doc()),
        Some(&n(3)),
        "the source's count at the copy"
    );
    // The source grows by a deposit after the copy, and the fork's count
    // stays where its copy ended.
    let grown = place(&forked, &doc1(), 4, vec![ispan(&ca(9), 2)]);
    assert_eq!(grown.content_count(&doc1()), n(5), "the source took the deposit");
    assert_eq!(grown.fork_source_copied(&fork_doc()), Some(&n(3)), "the count is the mint's");
    // The fork's own edits leave it too.
    let edited =
        grown.apply_m5(Seq(6), &M5Rec::ContentRemove { doc: fork_doc(), from: n(1), width: n(2) });
    assert_eq!(edited.content_count(&fork_doc()), n(1));
    assert_eq!(
        edited.fork_source_copied(&fork_doc()),
        Some(&n(3)),
        "an edit to the fork moves nothing"
    );
    // A staged draft: the snapshot and the staging record of one commit,
    // the count the snapshot's own.
    let staged =
        edited.apply_m5(Seq(8), &M5Rec::VersionSnapshot { source: doc1(), new: doc2() }).apply_m5(
            Seq(8),
            &M5Rec::DraftBase {
                draft: doc2(),
                base: doc1(),
                extent: n(5),
                source: doc1(),
                merge: None,
            },
        );
    assert_eq!(staged.fork_source_copied(&doc2()), Some(&n(5)), "the staged draft's copy");
    // A shot moving that draft's base moves no count.
    let published = staged.apply_m5(
        Seq(10),
        &M5Rec::ShotPlace {
            doc: pca_member(),
            ispans: vec![ispan(&pca(1), 1)],
            terms: ShotTerms { placed: n(1), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
            draft: Some(doc2()),
        },
    );
    assert_eq!(
        published.draft_base(&doc2()).map(|b| &b.base),
        Some(&pca_member()),
        "the base moved…"
    );
    assert_eq!(published.fork_source_copied(&doc2()), Some(&n(5)), "…and the count did not");
    assert_eq!(published.fork_source_copied(&pca_member()), None, "a shot member notes none");
    // Every record but the snapshot leaves the map whole.
    assert_eq!(published.source_copied, staged.source_copied);
    // Purity: the receiver was untouched.
    assert_eq!(s.fork_source_copied(&fork_doc()), None);
}

/// The copied counts ride the checkpoint as their siblings do, are
/// re-derived by replay to the same bytes, and are the slice's LAST field —
/// after `draft_bases`, under the same no-default rule — so a checkpoint
/// written before the map ends where it would begin and decodes no default.
#[test]
fn the_copied_counts_ride_the_checkpoint_last_and_replay_re_derives_them() {
    let build = || {
        let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
        let s = s.apply_m5(Seq(4), &M5Rec::VersionSnapshot { source: doc1(), new: fork_doc() });
        let s = place(&s, &doc1(), 4, vec![ispan(&ca(9), 1)]);
        s.apply_m5(Seq(7), &M5Rec::VersionSnapshot { source: doc2(), new: fork_of_fork_doc() })
    };
    let live = build();
    assert_eq!(
        (live.fork_source_copied(&fork_doc()), live.fork_source_copied(&fork_of_fork_doc())),
        (Some(&n(3)), Some(&n(0))),
        "the count at the copy, and an empty surface's zero"
    );
    let bytes = bincode::serialize(&live).expect("state serializes");
    let back: M5State = bincode::deserialize(&bytes).expect("state deserializes");
    assert_eq!(back, live);
    assert_eq!(back.fork_source_copied(&fork_doc()), Some(&n(3)), "the checkpoint carries it");
    assert_eq!(back.clone().rebuild_derived(), back);
    assert_eq!(bincode::serialize(&build()).expect("serializes"), bytes, "replay equals live");
    assert_field_order(&live, &bytes, "`source_copied` is written after `draft_bases`, last");
    // A body cut short of the map — a checkpoint written before it — does
    // not decode: the no-default rule.
    let without = cut_after(&live, 5);
    assert!(
        bincode::deserialize::<M5State>(&without).is_err(),
        "a checkpoint body without the map must fail to decode, never read as no count"
    );
}

/// BASE★'s three arms for the marker (the owner's ruling N3; skep #764): a
/// base record carrying a merge installs the marker with THIS commit's
/// position stamped — the landing's own, or a stage's for the content it
/// inherited — never a position the record names; a shot naming the draft
/// moves the base and CLEARS the marker; a placement and a removal naming
/// the draft (the publication's re-window of an `also` draft) touch neither
/// the base nor the marker; and a base record carrying no merge clears a
/// marker that stood.
#[test]
fn the_marker_is_stamped_at_the_fold_cleared_by_the_shot_and_kept_by_the_rewindow() {
    let s = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 3)]);
    let s = s.apply_m5(
        Seq(5),
        &M5Rec::DraftBase { draft: doc2(), base: pdoc(), extent: n(2), source: pdoc(), merge: None },
    );
    let merge = Merge { sides: vec![vdoc(), vca(1)], head: pdoc(), head_copied: n(2) };
    // The landing's record at 8: the marker stamped 8.
    let landed = s.apply_m5(
        Seq(8),
        &M5Rec::DraftBase {
            draft: doc2(),
            base: pdoc(),
            extent: n(2),
            source: pdoc(),
            merge: Some(merge.clone()),
        },
    );
    let marker = Marker { sides: vec![vdoc(), vca(1)], head: pdoc(), head_copied: n(2), at: Seq(8) };
    assert_eq!(
        landed.draft_base(&doc2()),
        Some(&DraftBase {
            base: pdoc(),
            extent: n(2),
            source: pdoc(),
            merge: Some(marker.clone()),
            stamped: vec![marker.clone()],
        }),
        "the marker's content as carried, its position the commit's own"
    );
    assert_eq!(landed.arranged_at(&doc2()), None, "the record moves no arranged-at entry");
    // A stage of the marked draft at 11 carries the content and is stamped
    // 11: the position the marker was put on the alternative.
    let staged = landed.apply_m5(
        Seq(11),
        &M5Rec::DraftBase {
            draft: a(&[1, 0, 1, 0, 66]),
            base: pdoc(),
            extent: n(2),
            source: doc2(),
            merge: Some(Merge::from(&marker)),
        },
    );
    assert_eq!(
        staged.draft_base(&a(&[1, 0, 1, 0, 66])).and_then(|b| b.merge.as_ref()),
        Some(&Marker { at: Seq(11), ..marker.clone() }),
        "inherited content, the stage's own position"
    );
    assert_eq!(staged.draft_base(&doc2()).and_then(|b| b.merge.as_ref()), Some(&marker), "the source's stands");
    // The re-window: a placement and a removal naming the draft move the
    // arrangement and nothing of the record.
    let rewindowed = landed
        .apply_m5(Seq(12), &M5Rec::ContentPlace { doc: doc2(), at: n(1), ispans: vec![ispan(&pca(1), 1)] })
        .apply_m5(Seq(12), &M5Rec::ContentRemove { doc: doc2(), from: n(1), width: n(1) });
    assert_eq!(rewindowed.draft_base(&doc2()), landed.draft_base(&doc2()), "the base and the marker stand");
    assert_eq!(rewindowed.arranged_at(&doc2()), Some(Seq(12)), "the arrangement moved all the same");
    // The shot naming the draft: the base to the member, the marker cleared.
    let shot = landed.apply_m5(
        Seq(14),
        &M5Rec::ShotPlace {
            doc: vdoc(),
            ispans: vec![ispan(&pca(1), 2)],
            terms: ShotTerms { placed: n(2), base_extent: Some(n(2)), base: Some(pdoc()), stretches: Vec::new(), chain_depth: 0 },
            draft: Some(doc2()),
        },
    );
    assert_eq!(
        shot.draft_base(&doc2()),
        Some(&DraftBase { base: vdoc(), extent: n(2), source: pdoc(), merge: None, stamped: vec![] }),
        "the shot folds the merge into the member and clears the marker"
    );
    // A base record carrying no merge — an undo's, or a plain landing's —
    // clears a marker that stood.
    let cleared = landed.apply_m5(
        Seq(15),
        &M5Rec::DraftBase { draft: doc2(), base: pdoc(), extent: n(2), source: pdoc(), merge: None },
    );
    assert_eq!(cleared.draft_base(&doc2()).and_then(|b| b.merge.as_ref()), None);
    // Purity: the receiver was untouched throughout.
    assert_eq!(landed.draft_base(&doc2()).and_then(|b| b.merge.as_ref()), Some(&marker));
}

/// BASE★'s stamps, record by record (skep #870).
///
/// A base record carrying a merge appends the marker it stamps to the
/// draft's stamps, every base record keeps those
/// that stood, a stage's record starts the alternative's with its inherited
/// marker alone, the restore record installs its marker as carried — its
/// `at` the stamp's, never the commit's — keeping the stamps and moving no
/// arrangement, and a shot naming the draft empties them while one naming
/// none keeps them. The restore record is index 7, its fields in order.
#[test]
fn the_stamps_keep_every_marker_stamped_and_the_restore_installs_one_as_carried() {
    let base_record = |s: &M5State, at: u64, merge: Option<Merge>| {
        s.apply_m5(Seq(at), &M5Rec::DraftBase { draft: doc2(), base: pdoc(), extent: n(2), source: pdoc(), merge })
    };
    let staged = base_record(&place(&M5State::genesis(), &doc2(), 1, vec![ispan(&pca(1), 2)]), 5, None);
    assert_eq!(staged.draft_base(&doc2()).map(|b| b.stamped.len()), Some(0), "nothing stamped");
    let merge = Merge { sides: vec![vca(1)], head: pdoc(), head_copied: n(2) };
    let (m8, m11) = (merge.stamped(Seq(8)), merge.stamped(Seq(11)));
    // A landing, its withdrawal, the same merge landed again.
    let relanded = base_record(&base_record(&base_record(&staged, 8, Some(merge.clone())), 9, None), 11, Some(merge.clone()));
    let stamps = vec![m8.clone(), m11.clone()];
    assert_eq!(
        relanded.draft_base(&doc2()),
        Some(&DraftBase { base: pdoc(), extent: n(2), source: pdoc(), merge: Some(m11.clone()), stamped: stamps.clone() }),
        "each landing's stamp kept, in stamp order, through the withdrawal between"
    );
    // The restore at 13 puts the first landing's marker back as carried.
    let restore = M5Rec::MarkerRestore { draft: doc2(), base: pdoc(), extent: n(2), source: pdoc(), marker: m8.clone() };
    let restored = relanded.apply_m5(Seq(13), &restore);
    assert_eq!(
        restored.draft_base(&doc2()),
        Some(&DraftBase { base: pdoc(), extent: n(2), source: pdoc(), merge: Some(m8.clone()), stamped: stamps.clone() }),
        "the marker as carried, its `at` the stamp's and never 13, the stamps kept"
    );
    assert_eq!(arranged(&restored), arranged(&relanded), "no arrangement moves");
    assert_eq!(restored.arranged_at(&doc2()), relanded.arranged_at(&doc2()), "no arranged-at entry moves");
    // A stage of the restored draft: the alternative's stamps hold its
    // inherited marker alone, stamped at the stage.
    let alternative = a(&[1, 0, 1, 0, 66]);
    let inherited = restored.apply_m5(
        Seq(15),
        &M5Rec::DraftBase { draft: alternative.clone(), base: pdoc(), extent: n(2), source: doc2(), merge: Some(Merge::from(&m8)) },
    );
    assert_eq!(
        inherited.draft_base(&alternative).map(|b| b.stamped.clone()),
        Some(vec![Marker { at: Seq(15), ..m8.clone() }]),
        "none of the source's stamps"
    );
    // A shot naming the draft empties its stamps; one naming none keeps them.
    let shot = |draft: Option<Address>| M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: vec![ispan(&pca(1), 2)],
        terms: ShotTerms { placed: n(2), base_extent: Some(n(2)), base: Some(pdoc()), stretches: Vec::new(), chain_depth: 0 },
        draft,
    };
    let published = restored.apply_m5(Seq(17), &shot(Some(doc2())));
    assert_eq!(published.draft_base(&doc2()).map(|b| b.stamped.is_empty()), Some(true), "the merge is the member's");
    let kept = restored.apply_m5(Seq(17), &shot(None));
    assert_eq!(kept.draft_base(&doc2()), restored.draft_base(&doc2()), "a shot keeping the base keeps the stamps");
    // The record's index and its fields, in order.
    assert_eq!(
        bincode::serialize(&restore).expect("encodes"),
        bincode::serialize(&(7u32, doc2(), pdoc(), w(2), pdoc(), (vec![vca(1)], pdoc(), w(2), Seq(8)))).expect("encodes"),
        "`MarkerRestore` is index 7, then its five fields, the marker whole with its position"
    );
}

/// The edit's record: its changes spliced in one fold, each placed ispan
/// appended to R and nothing a change removes taken from it (P4★, P2), and
/// the document's arranged-at entry moved to the record's position whatever
/// it holds (MOVED★) — a record of no change included, which leaves the
/// arrangement and R as they stand, an absent document absent.
#[test]
fn the_edits_record_splices_its_changes_appends_what_it_places_and_always_moves_the_position() {
    let base = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 5)]);
    let edit = M5Rec::ContentEdit {
        doc: doc1(),
        changes: vec![
            Splice { at: n(2), width: n(2), ispans: vec![ispan(&vca(1), 1)] },
            Splice { at: n(5), width: n(1), ispans: vec![] },
            Splice { at: n(6), width: n(0), ispans: vec![ispan(&pca(1), 2)] },
        ],
    };
    let s = base.apply_m5(Seq(7), &edit);
    assert_eq!(
        s.content_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![ispan(&ca(1), 1), ispan(&vca(1), 1), ispan(&ca(4), 1), ispan(&pca(1), 2)]
    );
    assert_eq!(s.arranged_at(&doc1()), Some(Seq(7)));
    // R: the two placed ispans appended, in the changes' order, after what
    // stood; the removed addresses keep the span that placed them.
    assert_eq!(s.recorded_span_count(&doc1()), base.recorded_span_count(&doc1()) + 2);
    let ever = s.provenance.ever_contained(&doc1(), &s.origins);
    for placed in [ispan(&ca(1), 5), ispan(&vca(1), 1), ispan(&pca(1), 2)] {
        assert!(ever.iter().any(|span| *span == placed.iextent()), "{placed:?} is recorded");
    }
    assert!(!s.deletions(&doc1()).is_empty(), "what the changes removed reads as deleted");
    // A record of removals alone appends nothing to R.
    let removing = M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(1), width: n(2), ispans: vec![] }] };
    assert_eq!(recorded(&base.apply_m5(Seq(7), &removing)), recorded(&base));
    // A record of no change: the position moves, and nothing else does.
    let none = M5Rec::ContentEdit { doc: doc1(), changes: vec![] };
    let bytes = bincode::serialize(&none).expect("record serializes");
    assert_eq!(bincode::deserialize::<M5Rec>(&bytes).expect("record deserializes"), none);
    let moved = base.apply_m5(Seq(9), &none);
    assert_eq!(moved.arranged_at(&doc1()), Some(Seq(9)));
    assert_eq!(arranged(&moved), arranged(&base));
    assert_eq!(recorded(&moved), recorded(&base));
    let absent = M5State::genesis().apply_m5(Seq(9), &M5Rec::ContentEdit { doc: doc2(), changes: vec![] });
    assert_eq!(absent.arranged_at(&doc2()), Some(Seq(9)));
    assert!(absent.arrangement_map().is_empty(), "an absent document stays absent");
    assert!(!absent.provenance.is_recorded(&doc2()));
    // Outside the input class the fold answers without a panic: changes
    // that overlap, and one past the list.
    let wild = M5Rec::ContentEdit {
        doc: doc1(),
        changes: vec![
            Splice { at: n(3), width: n(9), ispans: vec![] },
            Splice { at: n(2), width: n(0), ispans: vec![ispan(&vca(1), 1)] },
            Splice { at: n(99), width: n(4), ispans: vec![ispan(&pca(1), 1)] },
        ],
    };
    let folded = base.apply_m5(Seq(7), &wild);
    assert_eq!(
        folded.content_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![ispan(&ca(1), 2), ispan(&vca(1), 1), ispan(&pca(1), 1)]
    );
}

/// THE SHAPE A RE-WINDOW STAGES, OUTSIDE ITS INPUT CLASS. A publication's
/// kept places are one edit record: a change a place, as wide as the ispans
/// it puts in, an ispan a piece. Where such a record does not fit the list it
/// is folded over, the fold answers without a panic and by the splice's
/// clamps: a place past the end is made at the end; a place reaching past
/// the end removes what is there; of two places that overlap, or stand out
/// of order, the later is made where the build stands; and a
/// record replayed over a shorter draft, or an absent one, places every ispan
/// it carries. Each fold appends a span for every ispan of the record and
/// moves the arranged-at position.
#[test]
fn a_re_windows_record_that_does_not_fit_its_draft_is_folded_without_a_panic() {
    let base = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 6)]);
    let kept = |at: u32, to: u32, width: u32| Splice { at: n(at), width: n(width), ispans: vec![ispan(&pca(to), width)] };
    let folded = |over: &M5State, changes: Vec<Splice>| -> (Vec<Ispan>, usize) {
        let s = over.apply_m5(Seq(7), &M5Rec::ContentEdit { doc: doc1(), changes });
        assert_eq!(s.arranged_at(&doc1()), Some(Seq(7)));
        (s.content_ispans(&doc1()).map(|ispan| ispan.to_ispan()).collect(), s.recorded_span_count(&doc1()) - over.recorded_span_count(&doc1()))
    };
    // An ordinal past the end: made at the end, nothing there to remove.
    assert_eq!(folded(&base, vec![kept(9, 1, 2)]), (vec![ispan(&ca(1), 6), ispan(&pca(1), 2)], 1));
    // A place reaching past the end removes the one position there.
    assert_eq!(folded(&base, vec![kept(6, 1, 3)]), (vec![ispan(&ca(1), 5), ispan(&pca(1), 3)], 1));
    // Two places that overlap, positions 2–4 and 3–4: the second is made
    // where the first's removal ends, and removes from there.
    assert_eq!(folded(&base, vec![kept(2, 1, 3), kept(3, 5, 2)]), (vec![ispan(&ca(1), 1), ispan(&pca(1), 3), ispan(&pca(5), 2)], 2));
    // Two places out of order: the second, behind the walk, is made where
    // the walk stands.
    assert_eq!(folded(&base, vec![kept(5, 1, 1), kept(2, 3, 1)]), (vec![ispan(&ca(1), 4), ispan(&pca(1), 1), ispan(&pca(3), 1)], 2));
    // A record replayed over a draft it no longer fits: a shorter one, and
    // an absent one.
    let record = || vec![kept(2, 1, 2), kept(5, 3, 2)];
    assert_eq!(folded(&base, record()), (vec![ispan(&ca(1), 1), ispan(&pca(1), 2), ispan(&ca(4), 1), ispan(&pca(3), 2)], 2), "the draft it was staged for");
    let shorter = place(&M5State::genesis(), &doc1(), 1, vec![ispan(&ca(1), 2)]);
    assert_eq!(folded(&shorter, record()), (vec![ispan(&ca(1), 1), ispan(&pca(1), 4)], 2));
    assert_eq!(folded(&M5State::genesis(), record()), (vec![ispan(&pca(1), 4)], 2));
    // A piece's ispan stays a span of its own in R though the list holds two
    // adjacent pieces as one ispan.
    let pieces = Splice { at: n(2), width: n(2), ispans: vec![ispan(&pca(1), 1), ispan(&pca(2), 1)] };
    assert_eq!(folded(&base, vec![pieces]), (vec![ispan(&ca(1), 1), ispan(&pca(1), 2), ispan(&ca(4), 3)], 2));
}

#[test]
fn a_shots_fold_reads_its_base_at_its_stretches_alone_and_shares_the_rest() {
    // The fold builds a shot's member from its base's tree: each stretch
    // found by a descent, its ispans placed, and every node of the base no
    // stretch reaches shared with the member. The count is the stretches'
    // and the placed ispans' — a bound the base's 65,536 ispans do not enter —
    // whether the shot names one stretch or four thousand.
    let base_ispan_count = 1u32 << 16;
    let base_ispans: Vec<Ispan> = (1..=base_ispan_count).map(|k| ispan(&ca(2 * k), 1)).collect();
    let base = place(&M5State::genesis(), &doc1(), 1, base_ispans.clone());
    let base_list = base.content_list(&doc1()).clone();
    for stretches in [1u32, 64, 4_096] {
        // Each stretch replaces one position of the base by one ispan, the
        // stretches spread evenly over it.
        let spread = base_ispan_count / stretches;
        let terms = ShotTerms {
            placed: n(stretches),
            base_extent: Some(n(base_ispan_count)),
            base: Some(doc1()),
            stretches: (0..stretches).map(|i| Stretch { start: n(1 + i * spread), width: n(1), placed: n(1) }).collect(),
            chain_depth: 1,
        };
        let ispans: Vec<Ispan> = (1..=stretches).map(|i| ispan(&pca(2 * i), 1)).collect();
        let mut steps = 0u64;
        let (origins, member) = base.shot_member_list(&ispans, &terms, &mut |n| steps += n);
        let bound = (u64::from(stretches) + 1) * base_list.cut_steps() + u64::from(stretches);
        assert!(steps <= bound, "{stretches} stretches: {steps} steps past {bound}");
        if stretches < 4_096 {
            assert!(steps < u64::from(base_ispan_count) / 8, "{stretches} stretches: {steps} steps follow the base");
        }
        // The member holds the base's nodes but for the stretches' paths:
        // a leaf a stretch, and the nodes above it.
        member.check(&origins).expect("the member's tree holds");
        let (leaves, inner) = member.made_anew(&[&base_list]);
        assert_eq!(leaves, stretches as usize, "{stretches} stretches: one leaf made anew a stretch");
        assert!(inner <= stretches as usize * base_list.height(), "{stretches} stretches: {inner} inner nodes made anew");
        assert_eq!(member.ispan_count(), base_ispan_count as usize);
        let mut expected = base_ispans.clone();
        for i in 0..stretches {
            expected[(i * spread) as usize] = ispan(&pca(2 * (i + 1)), 1);
        }
        assert!(member.iter(&origins).eq(expected.iter()), "{stretches} stretches: the base, each stretch replaced");
        // The record's fold is that list, installed.
        let folded = base.apply_m5(Seq(2), &M5Rec::ShotPlace { doc: vdoc(), ispans: ispans.clone(), terms, draft: None });
        assert!(folded.content_ispans(&vdoc()).eq(expected.iter()));
    }
}

#[test]
fn the_fold_leaves_each_list_sharing_what_its_record_did_not_change() {
    // Each arm that makes a list from another leaves the two sharing every
    // node the record did not reach, by address. A snapshot's document, its
    // source and the list R names for it are three handles on one root. An
    // edit's list holds its document's old one but for the paths to its
    // changes. Ten edits in a row, a snapshot kept after each, keep ten
    // such paths beside the first list, not ten lists. And a shot that
    // carries its whole arrangement shares nothing with its base and reads
    // none of it.
    let ispans = 1u32 << 16;
    let base_ispans: Vec<Ispan> = (1..=ispans).map(|k| ispan(&ca(2 * k), 1)).collect();
    let mut state = place(&M5State::genesis(), &doc1(), 1, base_ispans.clone());
    let first = state.content_list(&doc1()).clone();
    let height = first.height();
    let mut kept: Vec<Address> = Vec::new();
    for j in 0..10u32 {
        // One position of the draft replaced by one ispan of another origin.
        let at = 1 + j * (ispans / 10) + 7;
        let edit = M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(at), width: n(1), ispans: vec![ispan(&pca(2 * j + 1), 1)] }] };
        let before = state.content_list(&doc1()).clone();
        state = state.apply_m5(Seq(u64::from(2 * j + 2)), &edit);
        let edited = state.content_list(&doc1());
        assert_eq!(edited.made_anew(&[&before]), (1, height), "edit {j}: its leaf and the node above it at each level");
        // The snapshot: the new document, its source and the named list,
        // one root.
        let version = a(&[1, 0, 2, 0, 100 + j]);
        state = state.apply_m5(Seq(u64::from(2 * j + 3)), &M5Rec::VersionSnapshot { source: doc1(), new: version.clone() });
        let source = state.content_list(&doc1());
        assert!(state.content_list(&version).shares_root_with(source), "version {j}: the document and its source");
        assert!(state.provenance.named_list(&version).expect("named").shares_root_with(source), "version {j}: the named list and its source");
        kept.push(version);
    }
    // Every version still holds the list its edit left, and they hold
    // between them the first list's nodes and ten paths.
    let lists: Vec<&IspanList> = kept.iter().map(|doc| state.content_list(doc)).chain([&first]).collect();
    let named: Vec<&IspanList> = kept.iter().map(|doc| state.provenance.named_list(doc).expect("named")).collect();
    for (version, named) in kept.iter().zip(&named) {
        assert!(state.content_list(version).shares_root_with(named), "a named list stands as its version does");
    }
    let alone = IspanList::nodes_among(&[&first]);
    let together = IspanList::nodes_among(&lists);
    assert_eq!(together - alone, 10 * (height + 1), "ten versions: ten leaves and ten paths beside the first list's {alone} nodes");
    assert_eq!(IspanList::nodes_among(&named), IspanList::nodes_among(&lists[..10]), "the named lists hold no node the versions do not");
    // The source edited once more: the last version and its named list
    // keep the list as it stood, reached from the version and from R.
    let last = kept.last().expect("a version");
    let before = state.content_list(last).clone();
    let edited = state.apply_m5(Seq(99), &M5Rec::ContentRemove { doc: doc1(), from: n(1), width: n(ispans / 2) });
    assert!(edited.content_list(last).shares_root_with(&before));
    assert!(edited.provenance.named_list(last).expect("named").shares_root_with(&before));
    assert!(!edited.content_list(&doc1()).shares_root_with(&before));
    // A shot carrying its whole arrangement over a base: one change over
    // the base's extent. Its member is the bulk build of its ispans: no node
    // of the base is opened, none is shared, and the count is the placed
    // ispans' alone.
    let whole: Vec<Ispan> = (1..=ispans).map(|k| ispan(&pca(2 * k), 1)).collect();
    let terms = ShotTerms { placed: n(ispans), base_extent: Some(n(ispans)), base: Some(doc1()), stretches: Vec::new(), chain_depth: 1 };
    let mut steps = 0u64;
    let (origins, member) = state.shot_member_list(&whole, &terms, &mut |by| steps += by);
    assert_eq!(steps, 1 + u64::from(ispans), "the whole form: its one change and each ispan placed, no step of the base's");
    let base_list = state.content_list(&doc1());
    let (leaves, inner) = member.made_anew(&[base_list]);
    assert_eq!(leaves + inner, IspanList::nodes_among(&[&member]), "the whole form shares no node with its base");
    assert!(member.iter(&origins).eq(whole.iter()));
    let (table, placed) = Origins::default().placing(&whole);
    assert_eq!(member.fill(), IspanList::placed_in_order(&table, placed).fill(), "the member is the bulk build of its ispans");
    // …and where the base grew past the extent the copy took, the tail is
    // kept after the ispans placed, by a descent to it.
    let grown = state.apply_m5(Seq(100), &M5Rec::ContentPlace { doc: doc1(), at: n(ispans + 1), ispans: vec![ispan(&vca(1), 3)] });
    let mut steps = 0u64;
    let (origins, member) = grown.shot_member_list(&whole, &terms, &mut |by| steps += by);
    assert!(member.iter(&origins).eq(whole.iter().chain([&ispan(&vca(1), 3)])), "the base's tail past the extent stands after the ispans placed");
    assert!(steps <= 1 + u64::from(ispans) + grown.content_list(&doc1()).cut_steps(), "the tail kept by one descent: {steps} steps");
}

/// Every ispan-list `s` holds: both lists of every document, then every list
/// R names — the roots its checkpoint form writes, in the order it takes
/// them.
fn every_list(s: &M5State) -> Vec<&IspanList> {
    s.arrangements.values().flat_map(|arrangement| [&arrangement.content, &arrangement.link]).chain(s.provenance.named_lists()).collect()
}

/// How many nodes the slice's checkpoint form writes: the node table's
/// count, which follows the origins that lead its bytes.
fn table_nodes(bytes: &[u8]) -> usize {
    use bincode::Options;
    let options = bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes();
    let mut body = bincode::Deserializer::from_slice(bytes, options);
    // The origins: their count, then each as M1 writes a component
    // sequence.
    for _ in 0..u64::deserialize(&mut body).expect("the origins' count") {
        Tumbler::deserialize(&mut body).expect("an origin's components");
    }
    u64::deserialize(&mut body).expect("the node table's count") as usize
}

/// A draft of `ispans` ispans, then `versions` rounds of one change and a
/// snapshot kept, and a second document sharing nothing with it.
fn a_document_and_its_versions(ispans: u32, versions: u32) -> M5State {
    let base_ispans: Vec<Ispan> = (1..=ispans).map(|k| ispan(&ca(2 * k), 1)).collect();
    let mut state = place(&M5State::genesis(), &doc1(), 1, base_ispans);
    for j in 0..versions {
        let at = 1 + j * (ispans / versions) + 7;
        let edit = M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(at), width: n(1), ispans: vec![ispan(&pca(2 * j + 1), 1)] }] };
        state = state.apply_m5(Seq(u64::from(2 * j + 2)), &edit);
        state = state.apply_m5(Seq(u64::from(2 * j + 3)), &M5Rec::VersionSnapshot { source: doc1(), new: a(&[1, 0, 2, 0, 100 + j]) });
    }
    place(&state, &doc2(), 1, (1..=300).map(|k| ispan(&vca(2 * k), 1)).collect())
}

#[test]
fn the_checkpoint_form_writes_each_node_the_slices_lists_share_once() {
    // A document of 65,536 ispans, ten versions each a change on from the
    // last — each a document of its own and a list R names — and a second
    // document sharing nothing: twenty-three lists, of which twenty-one hold
    // the first document's ispans, whole. The checkpoint form writes exactly
    // the nodes those lists hold between them, each once, and is far under
    // the lists written whole; decoded, the slice is equal, shares every
    // node it shared, and holds as many nodes as the table has.
    let state = a_document_and_its_versions(1 << 16, 10);
    let lists = every_list(&state);
    assert_eq!(lists.iter().filter(|list| !list.is_empty()).count(), 22, "the document, its ten versions and their ten named lists, and the second document");
    let distinct = IspanList::nodes_among(&lists);
    let bytes = bincode::serialize(&state).expect("the slice serializes");
    assert_eq!(table_nodes(&bytes), distinct, "the table holds each node the lists hold, once");
    // The lists' own bytes in each form. Written whole, a list is a count
    // and each ispan as M1 writes its address and its width, ten to twelve
    // bytes an ispan of these lists; in the checkpoint form it is a root — one
    // byte for the empty list, nine for any other — and its nodes' share of
    // the table, a place 24 bytes, twice the ispan it stands for. What the
    // table saves is what the lists share: twenty-one of them are one
    // list's nodes and ten paths.
    let written_whole = |list: &IspanList| -> usize {
        let ispans = list.iter(&state.origins).map(|ispan| bincode::serialized_size(&ispan.to_ispan()).expect("an ispan's size") as usize);
        8 + ispans.sum::<usize>()
    };
    let whole: usize = lists.iter().map(|list| written_whole(list)).sum();
    let table = {
        let mut table = Writer::new();
        for list in &lists {
            table.root(list);
        }
        bincode::serialize(&table).expect("the table encodes").len()
    };
    let one_list = written_whole(state.content_list(&doc1()));
    assert!((10 << 16..=12 << 16).contains(&one_list), "one list written whole: {one_list} bytes, ten to twelve an ispan");
    assert!(whole > 20 * one_list, "the lists written whole: {whole} bytes");
    assert!(table < 3 * one_list, "the table: {table} bytes against one list's {one_list} written whole");
    assert!(table < whole / 5, "the table: {table} bytes against the lists' {whole} written whole");
    eprintln!("slice: 21 lists of 65,536 ispans and one of 300: a table of {distinct} nodes in {table} bytes, {whole} bytes written whole");
    // Decoded: equal, and sharing as written — across the document, its
    // versions and the lists R names.
    let back: M5State = bincode::deserialize(&bytes).expect("the slice decodes");
    assert_eq!(back, state);
    assert_eq!(IspanList::nodes_among(&every_list(&back)), distinct, "the decoded lists hold between them the table's nodes");
    for j in 0..10u32 {
        let version = a(&[1, 0, 2, 0, 100 + j]);
        let named = back.provenance.named_list(&version).expect("the version's named list");
        assert!(named.shares_root_with(back.content_list(&version)), "version {j} and its named list are one root after the decode");
        assert_eq!(back.content_list(&version).fill(), state.content_list(&version).fill(), "version {j} has the shape that was written");
    }
    assert!(back.content_list(&doc1()).shares_root_with(back.content_list(&a(&[1, 0, 2, 0, 109]))), "the document and its last version are one root");
    // A list R names whose version has since been edited away from it is
    // reached from R alone: it is in the table, and decodes equal.
    let first = a(&[1, 0, 2, 0, 100]);
    let moved_on = state.apply_m5(Seq(90), &M5Rec::ContentRemove { doc: first.clone(), from: n(1), width: n(40_000) });
    let named = moved_on.provenance.named_list(&first).expect("named").clone();
    assert!(!named.shares_root_with(moved_on.content_list(&first)));
    let back: M5State = bincode::deserialize(&bincode::serialize(&moved_on).expect("the slice serializes")).expect("the slice decodes");
    assert_eq!(back, moved_on);
    assert!(
        back.provenance.named_list(&first).is_some_and(|list| list.same_ispans(&back.origins, &named, &moved_on.origins)),
        "the named list stands as it stood"
    );
    assert_eq!(IspanList::nodes_among(&every_list(&back)), IspanList::nodes_among(&every_list(&moved_on)));
}

#[test]
fn the_checkpoint_form_is_a_function_of_the_records_folded() {
    // M2 names a checkpoint by the hash of its body, so the slice's bytes
    // are one byte string however the state was reached: folded twice from
    // one record stream; decoded and written again; decoded part way and
    // folded on, against a fold of the whole; and with a change made and
    // then reversed, whose path of nodes is new in memory and equal in
    // content to the one it replaced.
    let records = |upto: u32| -> Vec<(u64, M5Rec)> {
        let mut records = vec![(1, M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: (1..=3_000u32).map(|k| ispan(&ca(2 * k), 1)).collect() })];
        for j in 0..upto {
            let at = 1 + (j * 211) % 2_900;
            let rec = match j % 5 {
                0 => M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(at), width: n(1), ispans: vec![ispan(&pca(2 * j + 1), 2)] }] },
                1 => M5Rec::VersionSnapshot { source: doc1(), new: a(&[1, 0, 2, 0, 100 + j]) },
                2 => M5Rec::ContentRemove { doc: doc1(), from: n(at), width: n(3) },
                3 => M5Rec::ContentPlace { doc: doc1(), at: n(at), ispans: vec![ispan(&vca(2 * j + 1), 1), ispan(&vca(2 * j + 9), 1)] },
                _ => M5Rec::ContentReorder { doc: doc1(), cut_ordinals: vec![n(at), n(at + 5), n(at + 40)] },
            };
            records.push((u64::from(j) + 2, rec));
        }
        records
    };
    let folded = |from: M5State, records: &[(u64, M5Rec)]| records.iter().fold(from, |s, (at, rec)| s.apply_m5(Seq(*at), rec));
    let all = records(60);
    // One record stream folded twice: one body.
    let (first, second) = (folded(M5State::genesis(), &all), folded(M5State::genesis(), &all));
    let bytes = bincode::serialize(&first).expect("the slice serializes");
    assert_eq!(bincode::serialize(&second).expect("the slice serializes"), bytes, "two folds of one record stream");
    assert!(first.content_list(&doc1()).height() >= 2, "the premise: a list of several levels");
    // Decoded and written again with no record between: the same body.
    let back: M5State = bincode::deserialize(&bytes).expect("the slice decodes");
    assert_eq!(bincode::serialize(&back).expect("the slice serializes"), bytes, "decoded and written again");
    // Decoded part way and folded on, against the fold of the whole — at
    // every cut of the stream.
    for cut in [1usize, 2, 7, 23, 40, 59] {
        let part = bincode::serialize(&folded(M5State::genesis(), &all[..cut])).expect("the slice serializes");
        let opened: M5State = bincode::deserialize(&part).expect("the slice decodes");
        assert_eq!(
            bincode::serialize(&folded(opened, &all[cut..])).expect("the slice serializes"),
            bytes,
            "opened after {cut} records and folded on, against the fold of the whole"
        );
    }
    // A change and its reversal: the document's list is the one a version
    // kept, in content, on nodes of its own along one path. The table
    // writes that path once.
    let kept = first.apply_m5(Seq(100), &M5Rec::VersionSnapshot { source: doc1(), new: a(&[1, 0, 2, 0, 99]) });
    let was = kept.content_list(&doc1()).point(&kept.origins, &n(500)).expect("arranged");
    let changed = kept.apply_m5(Seq(101), &M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(500), width: n(1), ispans: vec![ispan(&pca(9_001), 1)] }] });
    let reverted = changed.apply_m5(Seq(102), &M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(500), width: n(1), ispans: vec![Ispan::new(was, n(1)).expect("an ispan")] }] });
    let (list, version) = (reverted.content_list(&doc1()), reverted.content_list(&a(&[1, 0, 2, 0, 99])));
    assert!(list.same_ispans(&reverted.origins, version, &reverted.origins), "the change reversed leaves the version's ispans");
    assert!(!list.shares_root_with(version) && list.made_anew(&[version]).0 >= 1, "the premise: on nodes of its own");
    assert_eq!(
        table_nodes(&bincode::serialize(&reverted).expect("the slice serializes")),
        table_nodes(&bincode::serialize(&kept).expect("the slice serializes")),
        "nodes equal in content at two addresses are one entry"
    );
    assert!(IspanList::nodes_among(&every_list(&reverted)) > IspanList::nodes_among(&every_list(&kept)));
}

/// THE LIST CAP AT THE SLICE's DECODE, AND AT A BOARD's OPEN. A slice
/// holding a list one ispan past [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS) —
/// which no operation leaves, and the fold, total, builds — is written in
/// the checkpoint form and does not decode: the node table's door refuses
/// the list. One holding a list exactly at the cap decodes to itself.
///
/// And so at a board. A journal's records are replayed over a genesis that
/// holds such a list, a checkpoint of that world is written at the head,
/// and the board's older checkpoint is put back beside it: the next open
/// reads the newer body, is refused its list, passes that base over, and
/// folds from the older one — the world the journal's records alone make.
#[test]
fn a_checkpoint_naming_a_list_past_the_cap_does_not_decode_and_an_older_base_stands_in() {
    use crate::ispan_list::{IspanList, MAX_LIST_ISPANS as N};
    use serde::{Deserialize, Serialize};
    use skep_kernel::{BurnedSeqPolicy, CheckpointPolicy, Durability, Kernel, KernelConfig, Reclaim, SaltSource, WorldState};

    let spaced: [Ispan; 16] = std::array::from_fn(|k| ispan(&a(&[1, 0, 1, 0, 40, 0, 1, 1 + 4 * k as u32]), 3));
    // The ispans' origin placed once by a fold, into a document the cell
    // asks nothing of, so the long list is stood beside a table that holds
    // it and its ispans are places, as a fold's are.
    let seeded = M5State::genesis().apply_m5(Seq(0), &M5Rec::ContentPlace { doc: a(&[1, 0, 1, 1, 0, 1]), at: n(1), ispans: vec![spaced[0].clone()] });
    let holding = |ispans: usize| seeded.holding(&doc2(), IspanList::sharing(ispans, &spaced, &seeded.origins), IspanList::default());
    // The slice alone, through M2's own encoding.
    let (past, at_the_cap) = (holding(N + 1), holding(N));
    assert!(past.origins.same_as(&seeded.origins) && at_the_cap.origins.same_as(&seeded.origins), "the seams add no origin");
    assert_eq!((past.content_list(&doc2()).held_whole(), at_the_cap.content_list(&doc2()).held_whole()), (0, 0), "every ispan a place, by a lookup");
    // Handed ispans of an origin the table does not hold, the seams add none
    // either: the ispans stand whole, which is how a suite sees that it
    // folded no placement of their origin first.
    let unplaced: [Ispan; 16] = std::array::from_fn(|k| ispan(&a(&[1, 0, 1, 0, 77, 0, 1, 1 + 4 * k as u32]), 3));
    let unheld = seeded.holding(&doc1(), IspanList::sharing(16, &unplaced, &seeded.origins), IspanList::default());
    assert!(unheld.origins.same_as(&seeded.origins) && unheld.content_list(&doc1()).held_whole() == 16, "a seam adds no origin for ispans of one the table does not hold");
    let Err(refused) = bincode::deserialize::<M5State>(&bincode::serialize(&past).expect("the slice encodes")) else { panic!("a list past the cap decodes") };
    assert!(refused.to_string().contains("a list holds more ispans than an ispan-list may"), "{refused}");
    let back: M5State = bincode::deserialize(&bincode::serialize(&at_the_cap).expect("the slice encodes")).expect("a list at the cap decodes");
    assert_eq!((back.content_ispan_count(&doc2()), back == at_the_cap), (N, true));

    // A board of the one slice.
    #[derive(Clone, Serialize, Deserialize)]
    struct Board(M5State);
    impl WorldState for Board {
        type Record = M5Rec;
        fn apply(&self, at: Seq, r: &M5Rec) -> Board {
            Board(self.0.apply_m5(at, r))
        }
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = || KernelConfig {
        durability: Durability::Fsync { journal_path: dir.path().to_path_buf(), retain_checkpoints: 2, reclaim: Reclaim::Never, burned_seq: BurnedSeqPolicy::Rollback, cut_damaged_tail: false },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    let place = |k: &Kernel<Board>, ordinal: u32| {
        k.transact(&[], |stg| {
            stg.push(M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&ca(ordinal), 1)] });
            Ok::<(), ()>(())
        })
        .expect("the record commits");
    };
    let checkpoint = |seq: Seq| dir.path().join(format!("checkpoint.{}", seq.0));
    // The board's own life: two writes, a checkpoint, two more.
    let (older, head) = {
        let k = Kernel::open(cfg(), Board(M5State::genesis())).expect("open");
        place(&k, 1);
        place(&k, 3);
        let older = k.checkpoint().expect("checkpoint");
        place(&k, 5);
        place(&k, 7);
        (older, k.current_seq())
    };
    assert!(head > older && checkpoint(older).exists(), "the premise: a base below the head");
    // The same journal replayed over a genesis holding the long list, and
    // a checkpoint of that world at the head; the older base set aside for
    // the replay and put back after it.
    let aside = dir.path().join("older.aside");
    std::fs::rename(checkpoint(older), &aside).expect("the older base set aside");
    {
        let k = Kernel::open(cfg(), Board(past.clone())).expect("replayed from the genesis given");
        assert_eq!(k.snapshot().world().0.content_ispan_count(&doc2()), N + 1, "the premise: the world past the cap");
        assert_eq!(k.checkpoint().expect("checkpoint"), head, "the body naming the long list, at the head");
    }
    std::fs::rename(&aside, checkpoint(older)).expect("the older base put back");
    // The open: the newer base refused at its decode, the older one stands in.
    let k = Kernel::open(cfg(), Board(M5State::genesis())).expect("the board opens");
    let recovery = k.recovery().expect("a journaled open").clone();
    assert_eq!((recovery.start_point, recovery.replayed), (older, 2), "folded from the older base, the two commits above it replayed");
    assert_eq!(recovery.skipped.iter().map(|base| base.seq).collect::<Vec<_>>(), [head], "the base at the head passed over");
    assert!(recovery.skipped[0].why.contains("a list holds more ispans than an ispan-list may"), "{}", recovery.skipped[0].why);
    let s = k.snapshot();
    assert_eq!((k.current_seq(), s.world().0.content_ispan_count(&doc2()), s.world().0.content_count(&doc1())), (head, 0, n(4)), "the world the journal's records make, the long list no part of it");
}

/// What the two placing folds take, printed: a measurement, judged nowhere.
///
/// One record placing 65,536 ispans, no two I-adjacent, folded into an empty
/// slice: as a placement, whose fold builds the list and appends a span an
/// ispan to R, and as a shot's birth, whose fold builds the same list and
/// appends nothing. The difference is what recording the spans takes. Ispan
/// by name in the release profile; `SKEP_MEASURE_REPEATS` says how many
/// times each fold is taken, once where it is unset.
#[test]
#[ignore = "a measurement: times printed, nothing judged"]
fn measure_what_the_placing_folds_take() {
    let repeats: usize = std::env::var("SKEP_MEASURE_REPEATS").ok().and_then(|said| said.parse().ok()).filter(|&n| n >= 1).unwrap_or(1);
    let ispans: Vec<Ispan> = (1..=1u32 << 16).map(|k| ispan(&ca(2 * k), 1)).collect();
    let placement = M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: ispans.clone() };
    let birth = M5Rec::ShotPlace {
        doc: vdoc(),
        ispans: ispans.clone(),
        terms: ShotTerms { placed: n(1 << 16), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 },
        draft: None,
    };
    let empty = M5State::genesis();
    let median = |record: &M5Rec| {
        let mut times: Vec<std::time::Duration> = (0..repeats)
            .map(|_| {
                let start = std::time::Instant::now();
                let folded = empty.apply_m5(Seq(1), record);
                let took = start.elapsed();
                drop(folded);
                took
            })
            .collect();
        times.sort();
        (times[times.len() / 2], times[0], times[times.len() - 1])
    };
    let (placed, placed_least, placed_most) = median(&placement);
    let (born, born_least, born_most) = median(&birth);
    let each = |took: std::time::Duration| took.as_nanos() as f64 / 65_536.0;
    eprintln!(
        "measure: a placement of 65,536 ispans folds in {placed:?} (min {placed_least:?}, max {placed_most:?}; {repeats} taken), \
         {:.1} ns an ispan: the list built and a span an ispan recorded",
        each(placed)
    );
    eprintln!(
        "measure: a birth of the same ispans folds in {born:?} (min {born_least:?}, max {born_most:?}), {:.1} ns an ispan: the list \
         alone; the spans' share is {:.1} ns an ispan",
        each(born),
        each(placed) - each(born)
    );
}

/// A content position of document `[1,0,1,0,doc]`.
fn at_doc(doc: u32, ordinal: u32) -> Address {
    a(&[1, 0, 1, 0, doc, 0, 1, ordinal])
}

/// An ispan of `2^70 + more` positions from `start`: wider than a machine
/// word.
fn wide_ispan(start: Address, more: u32) -> Ispan {
    Ispan::new(start, (Nat::one() << 70usize) + n(more)).expect("an ispan")
}

/// A record stream that reaches every arm that places an ispan, over many
/// origins and two address lengths, with an ispan wider than a machine word
/// placed by a placement and by an edit — so one leaf of the draft holds
/// its ispans whole and R holds two spans whole — a snapshot whose list R
/// names, a shot's member built over a base, seated links, removals and a
/// reorder.
fn a_stream_of_many_origins() -> Vec<(u64, M5Rec)> {
    let shot = |doc: Address, ispans: Vec<Ispan>, placed: u32, base: Option<(Address, u32)>| M5Rec::ShotPlace {
        doc,
        ispans,
        terms: ShotTerms { placed: n(placed), base_extent: base.as_ref().map(|(_, extent)| n(*extent)), base: base.map(|(member, _)| member), stretches: Vec::new(), chain_depth: 0 },
        draft: None,
    };
    let records = vec![
        M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: (0..300u32).map(|k| ispan(&at_doc(36 - k % 7, 1 + 3 * k), 2)).collect() },
        M5Rec::LinkSeat { doc: doc1(), link: la(1) },
        M5Rec::ContentPlace { doc: doc1(), at: n(101), ispans: vec![wide_ispan(at_doc(40, 5), 0)] },
        M5Rec::VersionSnapshot { source: doc1(), new: doc2() },
        M5Rec::ContentEdit {
            doc: doc1(),
            changes: vec![
                Splice { at: n(5), width: n(2), ispans: vec![ispan(&at_doc(50, 1), 3)] },
                Splice { at: n(40), width: n(0), ispans: vec![ispan(&vca(7), 1), ispan(&at_doc(30, 9_000), 2), wide_ispan(at_doc(51, 9), 3)] },
                Splice { at: n(61), width: n(4), ispans: vec![] },
            ],
        },
        M5Rec::LinkSeat { doc: doc1(), link: la(2) },
        M5Rec::LinkSeat { doc: doc2(), link: a(&[1, 0, 1, 0, nth_doc(2), 0, 2, 1]) },
        shot(vdoc(), vec![ispan(&vca(1), 3), ispan(&at_doc(52, 1), 2)], 5, Some((doc1(), 4))),
        M5Rec::ContentRemove { doc: doc1(), from: n(20), width: n(6) },
        M5Rec::ContentReorder { doc: doc1(), cut_ordinals: vec![n(3), n(9), n(15)] },
        M5Rec::ContentPlace { doc: doc2(), at: n(1), ispans: vec![ispan(&pca(1), 4), ispan(&at_doc(36, 5_000), 1)] },
        shot(pca_member(), vec![ispan(&pca(9), 2)], 2, None),
        M5Rec::ContentEdit { doc: doc2(), changes: vec![] },
    ];
    records.into_iter().enumerate().map(|(at, record)| (at as u64 + 1, record)).collect()
}

/// `records` folded, each at its position, onto `from`.
fn folded_onto(from: M5State, records: &[(u64, M5Rec)]) -> M5State {
    records.iter().fold(from, |state, (at, record)| state.apply_m5(Seq(*at), record))
}

/// The ispans `record` places, in the order its fold places them.
fn placed_by(record: &M5Rec) -> Vec<Ispan> {
    match record {
        M5Rec::ContentPlace { ispans, .. } | M5Rec::ShotPlace { ispans, .. } => ispans.clone(),
        M5Rec::ContentEdit { changes, .. } => changes.iter().flat_map(|change| change.ispans.iter().cloned()).collect(),
        M5Rec::LinkSeat { link, .. } => vec![Ispan::new(link.clone(), n(1)).expect("a link is an ispan of one")],
        _ => Vec::new(),
    }
}

/// The origins `records` place an ispan of, each once, in the order first
/// placed: worked out from the records alone.
fn first_placed(records: &[(u64, M5Rec)]) -> Vec<Vec<Nat>> {
    let mut origins: Vec<Vec<Nat>> = Vec::new();
    for ispan in records.iter().flat_map(|(_, record)| placed_by(record)) {
        let origin = ispan.i_start.leading().to_vec();
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    origins
}

/// `s` read back from its rendering by ispan sequences.
fn read_back_from_ispan_sequences(s: &M5State) -> M5State {
    use bincode::Options;
    let bytes = bincode::serialize(&s.as_ispan_sequences()).expect("the form serializes");
    let options = bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes();
    M5State::from_ispan_sequences(&mut bincode::Deserializer::from_slice(&bytes, options)).expect("the form decodes")
}

#[test]
fn only_the_fold_adds_an_origin_and_in_the_order_its_records_place_ispans() {
    // The origins a slice holds are exactly the origins its records placed
    // an ispan of, each under its rank among first placements in the stream's
    // order — a placement's ispans in theirs, an edit's changes in theirs, a
    // shot's ispans, a seat — whether the stream is folded once, folded
    // again, or folded part way: a prefix of the stream leaves a prefix of
    // the origins.
    let stream = a_stream_of_many_origins();
    let state = folded_onto(M5State::genesis(), &stream);
    let expected = first_placed(&stream);
    assert!(expected.len() >= 12 && expected.iter().any(|origin| origin.len() == 8), "the premise: many origins, of two lengths: {}", expected.len());
    assert_eq!(state.origins.listed(), expected, "numbered by first placement, in journal order");
    assert_eq!(folded_onto(M5State::genesis(), &stream).origins.listed(), expected, "a second fold numbers alike");
    for cut in 0..=stream.len() {
        assert_eq!(folded_onto(M5State::genesis(), &stream[..cut]).origins.listed(), first_placed(&stream[..cut]), "the stream to record {cut}");
    }
    // A record that places no ispan of a new origin leaves the very table it
    // found: the snapshot, the removal, the reorder, the base records, an
    // edit of no change, and a placement of origins already held.
    let no_mint = [
        M5Rec::VersionSnapshot { source: doc1(), new: a(&[1, 0, 2, 0, 77]) },
        M5Rec::ContentRemove { doc: doc1(), from: n(1), width: n(9) },
        M5Rec::ContentReorder { doc: doc1(), cut_ordinals: vec![n(2), n(5), n(8)] },
        M5Rec::DraftBase { draft: doc2(), base: doc1(), extent: n(4), source: doc1(), merge: None },
        M5Rec::ContentEdit { doc: doc1(), changes: vec![] },
        M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(1), width: n(1), ispans: vec![] }] },
        M5Rec::ContentPlace { doc: doc2(), at: n(1), ispans: vec![ispan(&at_doc(33, 70_000), 2), ispan(&vca(900), 1)] },
        M5Rec::LinkSeat { doc: doc1(), link: la(50) },
        M5Rec::LinkSeat { doc: doc1(), link: doc1() },
        M5Rec::ShotPlace {
            doc: a(&[1, 0, 1, 0, nth_doc(2), 7]),
            ispans: vec![ispan(&at_doc(34, 90_000), 2), ispan(&pca(40), 1)],
            terms: ShotTerms { placed: n(3), base_extent: Some(n(2)), base: Some(doc1()), stretches: Vec::new(), chain_depth: 0 },
            draft: None,
        },
    ];
    for record in &no_mint {
        let after = state.apply_m5(Seq(99), record);
        assert!(after.origins.same_as(&state.origins), "{record:?} placed no new origin: the state it leaves holds the table it found");
    }
    // …and one that does leaves the older state's table as it stood.
    let minted = state.apply_m5(Seq(99), &M5Rec::ContentPlace { doc: doc2(), at: n(1), ispans: vec![ispan(&at_doc(900, 1), 1)] });
    assert_eq!((minted.origins.len(), state.origins.len()), (expected.len() + 1, expected.len()));
    assert_eq!(minted.origins.shared_with(&state.origins), expected.len(), "the newer table shares every origin of the older");
    assert_eq!(state.origins.listed(), expected, "the state the mint was folded from reads what it read");
}

#[test]
fn every_read_given_an_address_of_no_held_origin_leaves_the_origins_as_they_were() {
    // A read that must learn whether a list holds an ispan of some origin
    // looks the origin up and takes its absence for "not held": no read
    // and no check ahead of a write adds one. Each read of the slice, and
    // the two list reads the staging checks ask — the count a list would
    // hold with an ispan appended, and whether it arranges given ispans at
    // given places — is asked about addresses of an origin no record
    // placed, and of a document no record named, and the table is the
    // very value it was.
    let state = folded_onto(M5State::genesis(), &a_stream_of_many_origins());
    let before = state.origins.clone();
    let foreign = at_doc(4_000, 3);
    let foreign_ispan = ispan(&foreign, 2);
    let coverage: SpanSet = [foreign_ispan.iextent(), Span::from_endpoints(foreign.tumbler().clone(), at_doc(4_000, 900).tumbler()).expect("a span")].into_iter().collect();
    for doc in [doc1(), doc2(), vdoc(), a(&[1, 0, 9, 0, 1])] {
        assert!(!state.seats_link(&doc, &foreign) && !state.seats_link(&doc, &a(&[1, 0, 1, 0, 4_000, 0, 2, 1])), "no link of an origin not held is seated");
        assert!(!state.arranges_any(&doc, &coverage));
        assert!(state.project(&doc, &coverage).is_empty());
        assert_eq!(state.content_list(&doc).ispan_count_appending(&state.origins, &foreign), state.content_ispan_count(&doc) + 1, "an ispan of an origin not held joins nothing");
        assert!(state.content_list(&doc).arranges_each(&state.origins, [(&n(1), [&foreign_ispan])], &mut |_| {}).iter().all(|held| !held));
        let _ = (state.point(&doc, &VPos::content(n(1))), state.resolve(&doc, &crate::testutil::vspan(1, 1, 5)), state.deletions(&doc), state.recorded_span_count(&doc));
        assert_eq!(state.content_ispans(&doc).count() + state.link_ispans(&doc).count(), state.content_ispan_count(&doc) + state.link_ispan_count(&doc));
        assert!(state.arranged_alike(&state, &doc));
    }
    assert!(state.docs_ever_containing(&coverage).is_empty());
    assert!(state.origins.same_as(&before) && state.origins.len() == before.len(), "the origins are the value they were");
    // The ispan-sequence rendering and the checkpoint form are reads too.
    let _ = (bincode::serialize(&state).expect("the slice serializes"), bincode::serialize(&state.as_ispan_sequences()).expect("the form serializes"));
    assert!(state.origins.same_as(&before));
}

#[test]
fn a_refused_write_a_past_world_and_an_older_snapshot_each_meet_their_own_origins() {
    use serde::{Deserialize, Serialize};
    use skep_kernel::{BurnedSeqPolicy, CheckpointPolicy, Durability, Kernel, KernelConfig, Reclaim, SaltSource, WorldState};

    // A board of the one slice, driven by its records.
    #[derive(Clone, Serialize, Deserialize)]
    struct Board(M5State);
    impl WorldState for Board {
        type Record = M5Rec;
        fn apply(&self, at: Seq, r: &M5Rec) -> Board {
            Board(self.0.apply_m5(at, r))
        }
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = || KernelConfig {
        durability: Durability::Fsync { journal_path: dir.path().to_path_buf(), retain_checkpoints: 2, reclaim: Reclaim::Never, burned_seq: BurnedSeqPolicy::Rollback, cut_damaged_tail: false },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    let k = Kernel::open(cfg(), Board(M5State::genesis())).expect("open");
    let place = |doc: u32, ordinal: u32| M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&at_doc(doc, ordinal), 1)] };
    let commit = |record: M5Rec| k.transact(&[], |stg| { stg.push(record); Ok::<(), ()>(()) }).expect("the record commits").1;
    let first = commit(place(30, 1));
    let second = commit(place(31, 1));
    let origin = |doc: u32| at_doc(doc, 1).leading().to_vec();
    let root = k.snapshot();
    assert_eq!(root.world().0.origins.listed(), vec![origin(30), origin(31)]);
    // A REFUSED WRITE. The transaction stages a placement of a new origin —
    // its working world holds the origin, minted by the staging's own fold
    // — and refuses: the root's origins are the value they were.
    let refused = k.transact(&[], |stg| {
        stg.push(place(32, 1));
        assert_eq!(stg.working().0.origins.listed(), vec![origin(30), origin(31), origin(32)], "the staged fold minted it, in the working world");
        Err::<(), &str>("refused")
    });
    assert!(refused.is_err());
    assert!(k.snapshot().world().0.origins.same_as(&root.world().0.origins), "the refused write's mint died with its staging");
    // A composite's first fold leaves nothing either: two records staged,
    // folded at the push and again at the seal, mint each origin once.
    k.transact(&[], |stg| { stg.push(place(33, 1)); stg.push(place(34, 1)); stg.push(place(33, 2)); Ok::<(), ()>(()) }).expect("the composite commits");
    assert_eq!(k.snapshot().world().0.origins.listed(), vec![origin(30), origin(31), origin(33), origin(34)], "handle 2 is the composite's first, the refused origin nowhere");
    // AN OLDER SNAPSHOT. The snapshot taken before those mints holds the
    // table it was built with, and reads every ispan it holds as it read it.
    assert_eq!(root.world().0.origins.listed(), vec![origin(30), origin(31)]);
    assert_eq!(root.world().0.content_ispans(&doc1()).map(|view| view.to_ispan()).collect::<Vec<_>>(), vec![ispan(&at_doc(31, 1), 1), ispan(&at_doc(30, 1), 1)]);
    // A PAST WORLD. Rebuilt at each earlier position, the slice holds the
    // origins placed up to it, numbered as the live fold numbered them.
    assert_eq!(k.world_at(first).expect("a past world").0.origins.listed(), vec![origin(30)]);
    assert_eq!(k.world_at(second).expect("a past world").0.origins.listed(), vec![origin(30), origin(31)]);
    assert!(k.world_at(second).expect("a past world").0 == root.world().0);
    // A REPLAY. The board closed and opened again from its journal alone
    // holds the origins the live fold held, under the same numbers.
    let live = k.snapshot().world().0.clone();
    drop((k, root));
    let reopened = Kernel::open(cfg(), Board(M5State::genesis())).expect("the board reopens");
    assert_eq!(reopened.snapshot().world().0.origins.listed(), live.origins.listed(), "the replay numbers as the live fold numbered");
    assert!(reopened.snapshot().world().0 == live);
}

#[test]
fn a_slice_is_equal_to_itself_read_back_under_another_numbering() {
    // The rendering by ispan sequences carries no handle, and reading it back
    // numbers the origins in the order that reading meets them — each
    // document's ispans in address order, then R's — which is not the order
    // the records first placed them. The slice read back is equal to the
    // slice folded all the same: every list the same ispan sequence, view for
    // view, R the same spans and named lists, and the two renderings one
    // byte string. Its checkpoint form is other bytes, the handles being
    // other numbers; decoded, that is the slice again.
    let state = folded_onto(M5State::genesis(), &a_stream_of_many_origins());
    let back = read_back_from_ispan_sequences(&state);
    assert_ne!(back.origins.listed(), state.origins.listed(), "the premise: two numberings");
    let sorted = |origins: &Origins| {
        let mut listed = origins.listed();
        listed.sort();
        listed
    };
    assert_eq!(sorted(&back.origins), sorted(&state.origins), "…of the same origins");
    assert!(back == state && state == back, "equal, whatever numbers their origins");
    assert_eq!(arranged(&back), arranged(&state));
    assert_eq!(recorded(&back), recorded(&state));
    for doc in state.arrangement_map().keys() {
        assert!(back.arranged_alike(&state, doc) && state.arranged_alike(&back, doc), "{doc}: arranged alike");
        assert!(back.content_ispans(doc).eq(state.content_ispans(doc)) && back.link_ispans(doc).rev().eq(state.link_ispans(doc).rev()), "{doc}: view for view");
        assert_eq!(back.deletions(doc), state.deletions(doc), "{doc}: what it deleted");
    }
    assert_eq!(
        bincode::serialize(&back.as_ispan_sequences()).expect("the form serializes"),
        bincode::serialize(&state.as_ispan_sequences()).expect("the form serializes"),
        "one rendering by ispan sequences"
    );
    assert_eq!(format!("{back:?}"), format!("{state:?}"), "and one printing: neither shows a handle");
    let (back_bytes, state_bytes) = (bincode::serialize(&back).expect("the slice serializes"), bincode::serialize(&state).expect("the slice serializes"));
    assert_ne!(back_bytes, state_bytes, "the checkpoint form writes each slice's own handles");
    assert!(bincode::deserialize::<M5State>(&back_bytes).expect("the slice decodes") == state);
    // Two slices that differ in one ispan are unequal, whichever numbering.
    let other = state.apply_m5(Seq(50), &M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(2), width: n(1), ispans: vec![ispan(&at_doc(31, 77_000), 1)] }] });
    assert!(other != state && read_back_from_ispan_sequences(&other) != state && back != other);
    assert!(!other.arranged_alike(&back, &doc1()) && other.arranged_alike(&back, &doc2()));
    // …and in one recorded span: a placement and its removal leave the
    // arrangement as it stood and R one span longer.
    let placed_and_removed = state
        .apply_m5(Seq(50), &M5Rec::ContentPlace { doc: doc2(), at: n(1), ispans: vec![ispan(&at_doc(31, 5), 1)] })
        .apply_m5(Seq(51), &M5Rec::ContentRemove { doc: doc2(), from: n(1), width: n(1) });
    assert!(placed_and_removed.same_arrangements(&state) && placed_and_removed != state && placed_and_removed != back);
}

#[test]
fn the_checkpoint_form_is_the_origins_once_each_leaf_its_places_and_each_span_its_place() {
    // What the slice's bytes are, counted: its origins, each once, in the
    // order minted; its node table — a count, and for each node a tag and a
    // count, then 24 bytes a place of a leaf of places, a whole ispan's own
    // bytes in a leaf of whole ispans, and 8 a child id; each document's two
    // roots; and for R each document's key, 24 bytes a recorded span, its
    // whole spans as they are written, and a named list's root. Beside
    // them, what the same lists and spans take written whole.
    let mut state = folded_onto(M5State::genesis(), &a_stream_of_many_origins());
    // Versions of the draft, each a change on: lists that share nodes.
    for j in 0..6u32 {
        state = state.apply_m5(Seq(100 + 2 * u64::from(j)), &M5Rec::ContentEdit { doc: doc1(), changes: vec![Splice { at: n(7 + 40 * j), width: n(1), ispans: vec![ispan(&at_doc(60 + j, 1), 1)] }] });
        state = state.apply_m5(Seq(101 + 2 * u64::from(j)), &M5Rec::VersionSnapshot { source: doc1(), new: a(&[1, 0, 2, 0, 100 + j]) });
    }
    let bytes = bincode::serialize(&state).expect("the slice serializes");
    let size = |value: &dyn Fn() -> Vec<u8>| value().len();
    // The origins: each once, in handle order, as its address.
    let origins: Vec<Tumbler> = state.origins.listed().into_iter().map(|origin| Tumbler::new(origin).expect("nonempty")).collect();
    let section = bincode::serialize(&origins).expect("the origins encode");
    assert_eq!(bytes[..section.len()], section[..], "the slice leads with its origins, each once, in the order minted");
    let written = |origin: &Tumbler| skep_address::written::sequence_len(origin.iter()) as usize;
    assert_eq!(section.len(), 8 + origins.iter().map(written).sum::<usize>(), "a count, then each origin at its written length");
    // The table.
    let lists = every_list(&state);
    let [place_leaves, places, whole_leaves, whole_ispans, whole_ispan_bytes, inner, children] = IspanList::held_among(&lists);
    assert!(place_leaves > 20 && whole_leaves >= 1 && inner >= 2, "the premise: leaves of both forms under inner nodes");
    assert_eq!(table_nodes(&bytes), place_leaves + whole_leaves + inner, "each node the lists hold between them, once");
    let table = 8 + 12 * (place_leaves + whole_leaves + inner) + 24 * places + whole_ispan_bytes + 8 * children;
    // The arrangements' roots and R.
    let key = |doc: &Address| bincode::serialize(doc).expect("an address encodes").len();
    let root = |list: &IspanList| if list.is_empty() { 1 } else { 9 };
    let roots: usize = 8 + state.arrangements.iter().map(|(doc, arrangement)| key(doc) + root(&arrangement.content) + root(&arrangement.link)).sum::<usize>();
    let listed = recorded(&state);
    let whole_spans = |doc: &Address| state.provenance.whole_span_count(doc);
    let appended: usize = 8 + listed.appended.iter().map(|(doc, spans)| key(doc) + 8 + 24 * spans.len() + 8 + whole_bytes(spans)).sum::<usize>();
    let named: usize = 8 + listed.named.iter().map(|(doc, _)| key(doc) + 9).sum::<usize>();
    let maps = maps_after_r(&state, 6).len();
    assert_eq!(bytes.len(), section.len() + table + roots + appended + named + maps, "the slice's bytes are those and no other");
    assert!(listed.appended.iter().map(|(doc, _)| whole_spans(doc)).sum::<usize>() == 2, "the premise: two spans held whole");
    // The same lists and spans written whole: each ispan and each span as M1
    // writes its addresses, every list in full.
    let by_ispans = size(&|| bincode::serialize(&state.as_ispan_sequences()).expect("the form serializes"));
    eprintln!(
        "slice: {} origins in {} B; {} nodes, {places} places and {whole_ispans} whole ispans in {table} B; {} spans in {appended} B; the slice {} B, its rendering by ispan sequences {by_ispans} B",
        origins.len(),
        section.len(),
        place_leaves + whole_leaves + inner,
        listed.appended.iter().map(|(_, spans)| spans.len()).sum::<usize>(),
        bytes.len()
    );
    assert!(bytes.len() * 3 < by_ispans, "the slice is under a third of its lists and spans written whole");
    // Decoded: the slice again — its origins entry for entry, its lists
    // sharing every node they shared, every span the span written — and
    // written again, the same bytes.
    let back: M5State = bincode::deserialize(&bytes).expect("the slice decodes");
    assert!(back == state);
    assert_eq!(back.origins.listed(), state.origins.listed(), "the origins, entry for entry");
    assert_eq!(IspanList::held_among(&every_list(&back)), IspanList::held_among(&lists), "every node shared before is shared after");
    assert_eq!(recorded(&back), listed, "every span");
    assert_eq!(bincode::serialize(&back).expect("the slice serializes"), bytes, "decoded and written again");
    // One pass of the encoder reads each origin once.
    let before = crate::ispan_list::origins::WRITTEN.with(std::cell::Cell::get);
    bincode::serialize_into(&mut Vec::new(), &state).expect("the slice serializes");
    assert_eq!(crate::ispan_list::origins::WRITTEN.with(std::cell::Cell::get) - before, origins.len() as u64, "each origin read once an encode");
}

/// The bytes the spans of `spans` wider than a machine word are written
/// in: the spans a document's record holds whole.
fn whole_bytes(spans: &[Span]) -> usize {
    let wide = |span: &&Span| *skep_address::ordinal(span.width()) > Nat::from(u64::MAX);
    spans.iter().filter(wide).map(|span| bincode::serialize(span).expect("a span encodes").len()).sum()
}

#[test]
fn the_checkpoint_form_of_a_slice_of_many_origins_is_one_body_however_it_was_reached() {
    // The slice's bytes are one byte string however the state was reached,
    // its origins among them: a stream that places many origins, an ispan
    // wider than a machine word and spans of both forms, folded twice;
    // decoded and written again; and decoded at every cut of the stream
    // and folded on, against the fold of the whole — the decoded table
    // holding each origin under the number the fold gave it, so the tail's
    // new origins take the numbers they take in a fold from the start.
    let stream = a_stream_of_many_origins();
    let (first, second) = (folded_onto(M5State::genesis(), &stream), folded_onto(M5State::genesis(), &stream));
    let bytes = bincode::serialize(&first).expect("the slice serializes");
    assert_eq!(bincode::serialize(&second).expect("the slice serializes"), bytes, "two folds of one record stream");
    let [_, _, whole_leaves, ..] = IspanList::held_among(&every_list(&first));
    assert!(whole_leaves >= 1 && first.provenance.whole_span_count(&doc1()) == 2, "the premise: a leaf of whole ispans and spans held whole");
    let back: M5State = bincode::deserialize(&bytes).expect("the slice decodes");
    assert_eq!(bincode::serialize(&back).expect("the slice serializes"), bytes, "decoded and written again");
    for cut in 0..=stream.len() {
        let part = bincode::serialize(&folded_onto(M5State::genesis(), &stream[..cut])).expect("the slice serializes");
        let opened: M5State = bincode::deserialize(&part).expect("the slice decodes");
        assert_eq!(opened.origins.listed(), first_placed(&stream[..cut]), "opened after {cut} records: the origins as the fold numbered them");
        assert_eq!(bincode::serialize(&folded_onto(opened, &stream[cut..])).expect("the slice serializes"), bytes, "opened after {cut} records and folded on, against the fold of the whole");
    }
}

#[test]
fn the_door_refuses_a_recorded_span_no_fold_wrote() {
    // A slice's body built by hand: its origins, no list, and one
    // document's recorded spans — three words a span, and the spans held
    // whole beside them. What a fold writes decodes. One fault a body, in a
    // span's place, is a decode error and never a panic.
    let tumbler = |address: Address| address.tumbler().clone();
    let origin = Tumbler::new(ca(1).leading().iter().cloned()).expect("a start holds components before its ordinal");
    let wide = wide_ispan(ca(9), 0).iextent();
    let body = |spans: Vec<RawPlace>, whole: Vec<Span>| {
        let nodes: Vec<RawLeaf> = vec![];
        let rooted: Vec<(Tumbler, (RawRoot, RawRoot))> = vec![];
        let named: Vec<(Tumbler, RawRoot)> = vec![];
        let recorded: Vec<(Tumbler, RawRecorded)> = vec![(tumbler(doc1()), (spans, whole))];
        bincode::serialize(&(vec![origin.clone()], nodes, rooted, (recorded, named), [0u64; 6])).expect("the body encodes")
    };
    let read = |bytes: &[u8]| {
        let outcome = std::panic::catch_unwind(|| bincode::deserialize::<M5State>(bytes).map_err(|refused| refused.to_string()));
        outcome.unwrap_or_else(|_| panic!("the door panicked"))
    };
    // What a fold writes: a place, a place whose reach is the last a
    // machine word holds, the marker of a whole span, and a place after it.
    let last_that_fits = Ispan::new(ca(1), Nat::from(u64::MAX - 1)).expect("an ispan");
    let good = read(&body(vec![(0, 1, 3), (0, 1, u64::MAX - 1), (0, 0, 0), (0, 9, 2)], vec![wide.clone()])).expect("what a fold writes decodes");
    assert_eq!(recorded(&good).appended, vec![(doc1(), vec![ispan(&ca(1), 3).iextent(), last_that_fits.iextent(), wide.clone(), ispan(&ca(9), 2).iextent()])]);
    assert_eq!((good.provenance.appended_span_count(&doc1()), good.provenance.whole_span_count(&doc1())), (4, 1));
    use crate::ispan_list::table::Refused;
    let skew = Span::new(ca(1).tumbler().clone(), Tumbler::new([n(1)]).expect("nonempty")).expect("T12");
    let fits = ispan(&ca(1), 3).iextent();
    let faults: Vec<(&str, Vec<RawPlace>, Vec<Span>, String)> = vec![
        ("a handle past the origins", vec![(1, 1, 3)], vec![], Refused::HandlePastTheOrigins.to_string()),
        ("a handle far past the origins", vec![(u64::MAX, 1, 3)], vec![], Refused::HandlePastTheOrigins.to_string()),
        ("an ordinal of 0", vec![(0, 0, 3)], vec![], Refused::NotAPlace.to_string()),
        ("an ordinal and a width whose sum is one past a word", vec![(0, 1, u64::MAX)], vec![], Refused::NotAPlace.to_string()),
        ("an ordinal and a width that wrap a word", vec![(0, u64::MAX, 2)], vec![], Refused::NotAPlace.to_string()),
        ("a width of 0 where no span is held whole", vec![(0, 1, 0)], vec![], Refused::MarkerAstray.to_string()),
        ("a width of 0 and an ordinal of 0 where no span is held whole", vec![(0, 0, 0)], vec![], Refused::MarkerAstray.to_string()),
        ("a marker under a handle", vec![(1, 0, 0)], vec![wide.clone()], Refused::MarkerAstray.to_string()),
        ("a marker that names the second whole span first", vec![(0, 1, 0), (0, 0, 0)], vec![wide.clone(), wide.clone()], Refused::MarkerAstray.to_string()),
        ("a whole span named twice", vec![(0, 0, 0), (0, 0, 0)], vec![wide.clone()], Refused::MarkerAstray.to_string()),
        ("a whole span no marker names", vec![(0, 1, 3)], vec![wide.clone()], Refused::MarkerAstray.to_string()),
        ("a whole span that is the extent of an ispan that fits", vec![(0, 0, 0)], vec![fits], Refused::SpanFitsAPlace.to_string()),
        ("a whole span no ispan's extent could be", vec![(0, 0, 0)], vec![skew], "provenance: every recorded span is an ispan I-extent (level-uniform)".to_owned()),
    ];
    for (what, spans, whole, refusal) in faults {
        let refused = read(&body(spans, whole)).err().unwrap_or_else(|| panic!("{what} decoded"));
        assert!(refused.contains(&refusal), "{what}: {refused}");
    }
    // A count the body does not carry: 2^60 spans declared, and 2^60 whole
    // spans, over a body of four and one. The door takes a span as it
    // arrives and runs out of body; it sizes no room by the count.
    let bytes = body(vec![(0, 1, 3), (0, 1, 9), (0, 0, 0), (0, 9, 2)], vec![wide.clone()]);
    let spans_at = bincode::serialize(&vec![origin.clone()]).expect("encodes").len() + 8 + 8 + 8 + bincode::serialize(&tumbler(doc1())).expect("encodes").len();
    let whole_at = spans_at + 8 + 4 * 24;
    assert_eq!((&bytes[spans_at..spans_at + 8], &bytes[whole_at..whole_at + 8]), (&4u64.to_le_bytes()[..], &1u64.to_le_bytes()[..]), "the premise: the two counts");
    for (what, at) in [("spans", spans_at), ("whole spans", whole_at)] {
        let mut lying = bytes.clone();
        lying[at..at + 8].copy_from_slice(&(1u64 << 60).to_le_bytes());
        assert!(read(&lying).is_err(), "2^60 {what} declared over a short body");
    }
    // And `u64::MAX` over every eight bytes of the body: decoded or
    // refused, never reserved for and never a panic.
    for at in 0..=bytes.len() - 8 {
        let mut lying = bytes.clone();
        lying[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let _decoded_or_refused = read(&lying);
    }
}

#[test]
fn the_recorded_spans_answer_what_the_extents_of_the_ispans_placed_answer() {
    use skep_address::{classify_spans, difference_sets, union, SpanRel};
    use std::collections::{BTreeMap, BTreeSet};
    // R against an oracle that keeps every recorded span whole: the
    // I-extent of each ispan a placement or an edit placed, in the order
    // placed, and for a version the ispans of the list it was taken from.
    // After each record of a stream of placements, edits, snapshots, wide
    // ispans, seats, shots, removals and a reorder, the relation's reads are
    // the oracle's.
    let stream = a_stream_of_many_origins();
    let (mut appended, mut named): (BTreeMap<Address, Vec<Span>>, BTreeMap<Address, Vec<Ispan>>) = Default::default();
    let mut state = M5State::genesis();
    let foreign = ispan(&at_doc(4_000, 3), 2).iextent();
    for (at, record) in &stream {
        match record {
            M5Rec::ContentPlace { doc, ispans, .. } => appended.entry(doc.clone()).or_default().extend(ispans.iter().map(Ispan::iextent)),
            M5Rec::ContentEdit { doc, changes } if changes.iter().any(|change| !change.ispans.is_empty()) => {
                appended.entry(doc.clone()).or_default().extend(changes.iter().flat_map(|change| change.ispans.iter().map(Ispan::iextent)));
            }
            M5Rec::VersionSnapshot { source, new } => {
                named.insert(new.clone(), state.content_ispans(source).map(|view| view.to_ispan()).collect());
            }
            _ => {}
        }
        state = state.apply_m5(Seq(*at), record);
        let listed = recorded(&state);
        assert_eq!(listed.appended, appended.clone().into_iter().collect::<Vec<_>>(), "record {at}: the spans appended, each whole, in the order placed");
        assert_eq!(listed.named, named.clone().into_iter().collect::<Vec<_>>(), "record {at}: the lists named");
        // What a document ever contained, by the oracle: its named list's
        // ispans and its appended spans, and a shot's member's own ispans.
        let content = |doc: &Address| -> Vec<Span> { state.content_ispans(doc).map(|view| view.iextent()).collect() };
        let ever = |doc: &Address| -> Vec<Span> {
            let named = named.get(doc).into_iter().flatten().map(Ispan::iextent);
            let member = if state.shot_terms(doc).is_some() { content(doc) } else { Vec::new() };
            member.into_iter().chain(named).chain(appended.get(doc).into_iter().flatten().cloned()).collect()
        };
        let docs: BTreeSet<Address> = state.arrangement_map().keys().chain(appended.keys()).chain(named.keys()).cloned().chain([a(&[1, 0, 9, 0, 9])]).collect();
        for doc in &docs {
            let recorded_alone: SpanSet = named.get(doc).into_iter().flatten().map(Ispan::iextent).chain(appended.get(doc).into_iter().flatten().cloned()).collect();
            assert_eq!(state.provenance.ever_contained(doc, &state.origins), recorded_alone, "record {at}, {doc}: what it ever contained");
            assert_eq!(state.recorded_span_count(doc), ever(doc).len(), "record {at}, {doc}: how many spans");
            // What it deleted: per length class, what it ever contained
            // less what it holds.
            let (ever_set, image): (SpanSet, SpanSet) = (ever(doc).into_iter().collect(), content(doc).into_iter().collect());
            let image = image.by_level_class();
            let mut deleted = SpanSet::empty();
            for (len, ever) in ever_set.by_level_class() {
                let less = difference_sets(&ever, image.get(&len).unwrap_or(&SpanSet::empty())).expect("one length class");
                deleted = union(&deleted, &less);
            }
            assert_eq!(state.deletions(doc), deleted, "record {at}, {doc}: what it deleted");
        }
        // Which documents ever contained a coverage: a span of each
        // document's record, the spans beside them, a wide one, a
        // mixed-length set, and one of an origin no record placed.
        let mut coverages: Vec<SpanSet> = vec![SpanSet::singleton(foreign.clone()), [foreign.clone(), ispan(&vca(7), 1).iextent(), ispan(&at_doc(33, 40), 9).iextent()].into_iter().collect()];
        for doc in &docs {
            let spans = ever(doc);
            coverages.extend(spans.first().into_iter().chain(spans.last()).chain(spans.get(spans.len() / 2)).map(|span| SpanSet::singleton(span.clone())));
        }
        for coverage in &coverages {
            let touching: Vec<Address> = docs.iter().filter(|doc| ever(doc).iter().any(|span| coverage.iter().any(|cover| classify_spans(span, cover) != SpanRel::Separated))).cloned().collect();
            assert_eq!(state.docs_ever_containing(coverage), touching, "record {at}: the documents that ever contained {coverage:?}");
        }
    }
    assert!(appended.values().flatten().count() > 300 && named.len() == 1, "the premise: many spans and a named list");
    // A PLACEMENT APPENDS ONE SPAN A PLACED ISPAN, NEVER MERGED. Two
    // I-adjacent ispans placed together are one ispan of the list and two
    // spans of the record.
    let target = a(&[1, 0, 3, 0, 1]);
    let together = state.apply_m5(Seq(90), &M5Rec::ContentPlace { doc: target.clone(), at: n(1), ispans: vec![ispan(&at_doc(33, 100), 2), ispan(&at_doc(33, 102), 3)] });
    assert_eq!((together.content_ispan_count(&target), together.provenance.appended_span_count(&target)), (1, 2));
    assert_eq!(recorded(&together).appended.last(), Some(&(target.clone(), vec![ispan(&at_doc(33, 100), 2).iextent(), ispan(&at_doc(33, 102), 3).iextent()])));
    // An ISPAN WIDER THAN A WORD IS RECORDED WHOLE. Its span is held beside
    // the places and reads back as the ispan's own extent, where a place's
    // two words could not hold its width.
    let (first_wide, second_wide) = (wide_ispan(at_doc(40, 5), 0), wide_ispan(at_doc(51, 9), 3));
    assert_eq!(state.provenance.whole_span_count(&doc1()), 2);
    let of_doc1 = &appended[&doc1()];
    assert!(of_doc1.contains(&first_wide.iextent()) && of_doc1.contains(&second_wide.iextent()));
    // …and is found by a coverage deep inside it: in the draft that placed
    // it, and in the shot's member, whose list holds the draft's ispans past
    // its own.
    assert_eq!(state.docs_ever_containing(&SpanSet::singleton(ispan(&at_doc(51, 1 << 30), 1).iextent())), vec![doc1(), vdoc()], "found deep inside the wide span");
    // THE RECORD LOOKS UP NO ORIGIN OF ITS OWN. A placement asks the
    // origins once for each ispan it places, and the record takes the places
    // that answer made: a placement of five ispans asks five times, an edit
    // placing three asks three, a seat one.
    let asked = |record: M5Rec| {
        let before = crate::ispan_list::origins::ASKED.with(std::cell::Cell::get);
        let after = state.apply_m5(Seq(91), &record);
        assert!(after != state, "the premise: the record lands");
        crate::ispan_list::origins::ASKED.with(std::cell::Cell::get) - before
    };
    let five: Vec<Ispan> = (0..5u32).map(|k| ispan(&at_doc(31 + k, 70_000 + 9 * k), 2)).collect();
    assert_eq!(asked(M5Rec::ContentPlace { doc: target.clone(), at: n(1), ispans: five.clone() }), 5, "a placement of five ispans");
    assert_eq!(asked(M5Rec::ContentPlace { doc: doc2(), at: n(3), ispans: five.clone() }), 5, "…into a list that holds ispans");
    assert_eq!(asked(M5Rec::ContentEdit { doc: doc2(), changes: vec![Splice { at: n(2), width: n(1), ispans: five[..3].to_vec() }] }), 3, "an edit placing three");
    assert_eq!(asked(M5Rec::LinkSeat { doc: doc2(), link: a(&[1, 0, 1, 0, nth_doc(2), 0, 2, 9]) }), 1, "a seat");
}

#[test]
fn a_document_is_arranged_alike_exactly_where_its_two_ispan_walks_compare_equal() {
    // The question a reader of two states asks of each document — is it
    // arranged alike in both — against the comparison it stands for: the
    // two states' content walks compared, then their link walks. Over a
    // state and itself, a state a record on from it, a draft edited and
    // edited back (the ispans it had, on nodes of its own), a state rebuilt
    // apart under another numbering, and a document neither holds.
    let base = folded_onto(M5State::genesis(), &a_stream_of_many_origins());
    let by_walks = |one: &M5State, other: &M5State, doc: &Address| one.content_ispans(doc).eq(other.content_ispans(doc)) && one.link_ispans(doc).eq(other.link_ispans(doc));
    let swap = |doc: Address, at: u32, with: Ispan| M5Rec::ContentEdit { doc, changes: vec![Splice { at: n(at), width: with.width.clone(), ispans: vec![with] }] };
    let was = base.content_list(&doc2()).point(&base.origins, &n(2)).expect("arranged");
    let edited = base.apply_m5(Seq(60), &swap(doc2(), 2, ispan(&at_doc(33, 80_000), 1)));
    let edited_back = edited.apply_m5(Seq(61), &swap(doc2(), 2, Ispan::new(was, n(1)).expect("an ispan")));
    let states: Vec<(&str, M5State)> = vec![
        ("the state itself", base.clone()),
        ("a draft edited", edited.clone()),
        ("the draft edited back", edited_back.clone()),
        ("a link seated", base.apply_m5(Seq(60), &M5Rec::LinkSeat { doc: doc1(), link: la(77) })),
        ("a version taken", base.apply_m5(Seq(60), &M5Rec::VersionSnapshot { source: doc2(), new: a(&[1, 0, 2, 0, 5]) })),
        ("an ispan removed", base.apply_m5(Seq(60), &M5Rec::ContentRemove { doc: doc1(), from: n(3), width: n(2) })),
        ("rebuilt apart", read_back_from_ispan_sequences(&base)),
        ("the edited state rebuilt apart", read_back_from_ispan_sequences(&edited)),
        ("nothing", M5State::genesis()),
    ];
    let docs: Vec<Address> = base.arrangement_map().keys().cloned().chain([a(&[1, 0, 2, 0, 5]), a(&[1, 0, 9, 0, 9])]).collect();
    let mut differing = 0;
    for (what, one) in &states {
        for (other_what, other) in &states {
            for doc in &docs {
                let alike = one.arranged_alike(other, doc);
                assert_eq!(alike, by_walks(one, other, doc), "{doc} in {what} and in {other_what}");
                differing += usize::from(!alike);
            }
        }
    }
    assert!(differing > 20, "the premise: the cases differ: {differing}");
    assert!(!edited_back.content_list(&doc2()).shares_root_with(base.content_list(&doc2())), "the premise: the draft edited back holds nodes of its own");
    // A DOCUMENT NO RECORD TOUCHED IS ANSWERED WITHOUT READING An ISPAN. The
    // two states hold one list for it: the read enters no node of either,
    // where the comparison of a document whose list was replaced by one of
    // the same count and width walks both.
    let entered = |one: &M5State, other: &M5State, doc: &Address| {
        let before = IspanList::nodes_entered();
        let alike = one.arranged_alike(other, doc);
        (alike, IspanList::nodes_entered() - before)
    };
    for doc in docs.iter().filter(|doc| **doc != doc2()) {
        assert_eq!(entered(&base, &edited, doc), (true, 0), "{doc}: untouched by the edit, and no node entered");
        assert_eq!(entered(&edited, &edited_back, doc), (true, 0), "{doc}: untouched by the edit back");
    }
    assert_eq!(entered(&base, &edited, &doc2()), (false, 0), "the edit left the draft another count of ispans: told apart on the roots' sums");
    // One ispan swapped for another of its width: the same count and the
    // same width, and other ispans.
    let swapped = base.apply_m5(Seq(60), &swap(doc2(), 5, ispan(&at_doc(33, 80_000), 1)));
    assert_eq!((swapped.content_ispan_count(&doc2()), swapped.content_count(&doc2())), (base.content_ispan_count(&doc2()), base.content_count(&doc2())), "the premise: the sums alike");
    let (alike, walked) = entered(&base, &swapped, &doc2());
    assert!(!alike && walked >= 2, "a draft of the same sums and other ispans is compared ispan by ispan: {walked} nodes entered");
    let (alike, walked) = entered(&base, &edited_back, &doc2());
    assert!(alike && walked >= 2, "…and the draft edited back is equal by its ispans: {walked} nodes entered");
}

#[test]
fn two_slices_are_compared_without_reading_what_both_hold() {
    // The slice's equality is asked of the worlds either side of every
    // commit, so it reads what moved and not what the two share. A slice
    // and a clone of it, and a slice and the slice a record on that moved
    // no list and recorded no span, are equal reading no recorded span and
    // entering no node of a list. Two relations either side of a
    // placement into one document read that document's spans and not the
    // hundreds another holds, though the placement added an origin and the
    // two slices hold two tables. A document of a span or two is read
    // either way: so short a vector is held inside its handle, and has no
    // pointer to be known by.
    let spans_read = || crate::provenance::READ.with(std::cell::Cell::get);
    let state = folded_onto(M5State::genesis(), &a_stream_of_many_origins());
    let counted = |one: &M5State, other: &M5State| {
        let (spans, nodes) = (spans_read(), IspanList::nodes_entered());
        let equal = one == other;
        (equal, spans_read() - spans, IspanList::nodes_entered() - nodes)
    };
    assert_eq!(counted(&state, &state.clone()), (true, 0, 0), "a slice and its clone");
    // A seat of an address that is no link's is folded to no change: the
    // state it leaves holds every field the state before it held.
    let unmoved = state.apply_m5(Seq(70), &M5Rec::LinkSeat { doc: doc1(), link: doc1() });
    assert_eq!(counted(&state, &unmoved), (true, 0, 0), "a slice and the slice a record on that changed nothing");
    // A placement into a document of few spans, of an origin the slice
    // does not hold: R is another map, the origins another table, and the
    // other documents' vectors the very ones.
    let small = a(&[1, 0, 3, 0, 1]);
    let seeded = state.apply_m5(Seq(70), &M5Rec::ContentPlace { doc: small.clone(), at: n(1), ispans: (0..70u32).map(|k| ispan(&at_doc(31, 90_000 + 3 * k), 2)).collect() });
    let placed = seeded.apply_m5(Seq(71), &M5Rec::ContentPlace { doc: small.clone(), at: n(1), ispans: vec![ispan(&at_doc(950, 1), 1)] });
    assert!(!placed.origins.same_as(&seeded.origins), "the premise: the placement added an origin");
    let short: usize = recorded(&seeded).appended.iter().map(|(_, spans)| spans.len()).filter(|spans| *spans <= 2).sum();
    let before = spans_read();
    assert!(!seeded.provenance.same(&seeded.origins, &placed.provenance, &placed.origins));
    let read = spans_read() - before;
    assert!(read <= 2 * short as u64, "told apart on the count of the one document's spans, {read} spans read of the short documents' {short}");
    // …and the relation with that one span more against itself rebuilt by
    // the same two folds: equal, and only the one document's spans read,
    // from each side.
    let again = state
        .apply_m5(Seq(70), &M5Rec::ContentPlace { doc: small.clone(), at: n(1), ispans: (0..70u32).map(|k| ispan(&at_doc(31, 90_000 + 3 * k), 2)).collect() })
        .apply_m5(Seq(71), &M5Rec::ContentPlace { doc: small.clone(), at: n(1), ispans: vec![ispan(&at_doc(950, 1), 1)] });
    let before = spans_read();
    assert!(placed.provenance.same(&placed.origins, &again.provenance, &again.origins));
    let read = spans_read() - before;
    assert!((2 * 71..=2 * (71 + short as u64)).contains(&read), "the one document's seventy-one spans, from each side, and the short documents': {read}");
    assert!(recorded(&state).appended.iter().map(|(_, spans)| spans.len()).sum::<usize>() > 300, "the premise: the other documents hold hundreds");
}

/// No record writes a number in any form but M1's.
///
/// Each of the nine variants, built with a different natural past a machine
/// word in every numeric field it has, is exactly its variant's index, the
/// codec's own counts, tags and positions, each address's written length
/// and each natural's (`skep_address::written`): a field left on another
/// form — a count of digits and then the digits — moves the sum. And each
/// reads back the record it was.
#[test]
fn every_record_writes_each_natural_at_its_written_length() {
    use skep_address::written::{natural_len, sequence_len};

    // The codec's own widths: a variant's index, a sequence's count, an
    // option's tag, and a position or a depth.
    const INDEX: u64 = 4;
    const COUNT: u64 = 8;
    const TAG: u64 = 1;
    const WORD: u64 = 8;

    // Twenty naturals past a word, no two of one length: 2^64 + 1 is ten
    // bytes written and each after it nine or ten more.
    let v: Vec<Nat> = (1..=20u32).map(|k| (Nat::from(1u32) << (64 * k)) + n(k)).collect();
    let nat = natural_len;
    let adr = |a: &Address| sequence_len(a.tumbler().iter());
    let wide = |width: &Nat| Ispan::new(ca(1), width.clone()).expect("an ispan of a width past a word");
    let ispan = |width: &Nat| adr(&ca(1)) + nat(width);
    let (doc, other) = (doc1(), doc2());

    let records: Vec<(&str, M5Rec, u64)> = vec![
        (
            "a placement",
            M5Rec::ContentPlace { doc: doc.clone(), at: v[0].clone(), ispans: vec![wide(&v[1])] },
            INDEX + adr(&doc) + nat(&v[0]) + COUNT + ispan(&v[1]),
        ),
        (
            "a removal",
            M5Rec::ContentRemove { doc: doc.clone(), from: v[2].clone(), width: v[3].clone() },
            INDEX + adr(&doc) + nat(&v[2]) + nat(&v[3]),
        ),
        (
            "a reorder",
            M5Rec::ContentReorder { doc: doc.clone(), cut_ordinals: vec![v[4].clone(), v[5].clone(), v[6].clone()] },
            INDEX + adr(&doc) + COUNT + nat(&v[4]) + nat(&v[5]) + nat(&v[6]),
        ),
        ("a link's seat", M5Rec::LinkSeat { doc: doc.clone(), link: la(1) }, INDEX + adr(&doc) + adr(&la(1))),
        ("a version", M5Rec::VersionSnapshot { source: doc.clone(), new: other.clone() }, INDEX + adr(&doc) + adr(&other)),
        (
            "a shot",
            M5Rec::ShotPlace {
                doc: doc.clone(),
                ispans: vec![wide(&v[7])],
                terms: ShotTerms {
                    placed: v[8].clone(),
                    base_extent: Some(v[9].clone()),
                    base: Some(other.clone()),
                    stretches: vec![Stretch { start: v[10].clone(), width: v[11].clone(), placed: v[12].clone() }],
                    chain_depth: 3,
                },
                draft: Some(other.clone()),
            },
            INDEX
                + adr(&doc)
                + (COUNT + ispan(&v[7]))
                + (nat(&v[8]) + (TAG + nat(&v[9])) + (TAG + adr(&other)) + (COUNT + nat(&v[10]) + nat(&v[11]) + nat(&v[12])) + WORD)
                + (TAG + adr(&other)),
        ),
        (
            "a draft's base",
            M5Rec::DraftBase {
                draft: other.clone(),
                base: doc.clone(),
                extent: v[13].clone(),
                source: doc.clone(),
                merge: Some(Merge { sides: vec![doc.clone()], head: other.clone(), head_copied: v[14].clone() }),
            },
            INDEX + adr(&other) + adr(&doc) + nat(&v[13]) + adr(&doc) + (TAG + COUNT + adr(&doc) + adr(&other) + nat(&v[14])),
        ),
        (
            "a marker's restore",
            M5Rec::MarkerRestore {
                draft: other.clone(),
                base: doc.clone(),
                extent: v[15].clone(),
                source: doc.clone(),
                marker: Marker { sides: vec![doc.clone()], head: other.clone(), head_copied: v[16].clone(), at: Seq(9) },
            },
            INDEX + adr(&other) + adr(&doc) + nat(&v[15]) + adr(&doc) + (COUNT + adr(&doc) + adr(&other) + nat(&v[16]) + WORD),
        ),
        (
            "an edit",
            M5Rec::ContentEdit {
                doc: doc.clone(),
                changes: vec![Splice { at: v[17].clone(), width: v[18].clone(), ispans: vec![wide(&v[19])] }],
            },
            INDEX + adr(&doc) + COUNT + (nat(&v[17]) + nat(&v[18]) + COUNT + ispan(&v[19])),
        ),
    ];
    assert_eq!(records.len(), 9, "every variant of the record");
    for (what, record, by_field) in records {
        let bytes = bincode::serialize(&record).expect("a record encodes");
        assert_eq!(bytes.len() as u64, by_field, "{what}: the record is its fields, each number at its written length");
        assert_eq!(bincode::deserialize::<M5Rec>(&bytes).expect("a record decodes"), record, "{what}: read back");
    }
}

/// A restamped state is the state its records fold to at the transaction's
/// own position.
///
/// The seal's claim, held against the fold itself: for every transaction of
/// one to four records drawn from ten — three that move a document's
/// arranged-at entry, a seat that moves none, a base record carrying a merge
/// for each of two drafts and one carrying none, a restore whose marker
/// carries a position a record of the transaction may be folded at, a shot
/// naming a draft and one naming none — the state the records leave when
/// each is folded at its own place in the journal, then restamped, equals
/// the state they leave when each is folded at the transaction's last
/// position. Over a state holding nothing, and over one whose drafts already
/// carry a marker and stamps and whose documents were arranged before.
#[test]
fn a_restamped_state_is_the_state_its_records_fold_to_at_the_transactions_own_position() {
    const FIRST: u64 = 10;
    let merge = |side: u32| Merge { sides: vec![vca(side)], head: pdoc(), head_copied: n(2) };
    let terms = || ShotTerms { placed: n(0), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 };
    let base_record =
        |draft: Address, merge: Option<Merge>| M5Rec::DraftBase { draft, base: pdoc(), extent: n(2), source: pdoc(), merge };
    let records = [
        M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&ca(1), 1)] },
        M5Rec::ContentEdit { doc: doc2(), changes: Vec::new() },
        M5Rec::VersionSnapshot { source: doc1(), new: vdoc() },
        M5Rec::LinkSeat { doc: doc1(), link: la(1) },
        base_record(doc2(), Some(merge(1))),
        base_record(doc2(), None),
        base_record(alternative(), Some(merge(2))),
        M5Rec::MarkerRestore { draft: doc2(), base: pdoc(), extent: n(2), source: pdoc(), marker: merge(1).stamped(Seq(FIRST + 1)) },
        M5Rec::ShotPlace { doc: pca_member(), ispans: Vec::new(), terms: terms(), draft: Some(doc2()) },
        M5Rec::ShotPlace { doc: vdoc(), ispans: Vec::new(), terms: terms(), draft: None },
    ];
    let arranged_before = [
        M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&ca(5), 1)] },
        base_record(doc2(), Some(merge(1))),
        base_record(doc2(), Some(merge(3))),
        base_record(alternative(), Some(merge(2))),
        M5Rec::ContentEdit { doc: doc2(), changes: Vec::new() },
    ];
    let standing = [
        M5State::genesis(),
        arranged_before.iter().enumerate().fold(M5State::genesis(), |s, (place, record)| s.apply_m5(Seq(2 + place as u64), record)),
    ];
    let mut held = 0u32;
    for (which, base) in standing.iter().enumerate() {
        for length in 1..=4u32 {
            for code in 0..records.len().pow(length) {
                let staged_records: Vec<&M5Rec> =
                    (0..length).map(|place| &records[code / records.len().pow(place) % records.len()]).collect();
                let last = Seq(FIRST + u64::from(length) - 1);
                let staged = staged_records
                    .iter()
                    .enumerate()
                    .fold(base.clone(), |s, (place, record)| s.apply_m5(Seq(FIRST + place as u64), record));
                let folded = staged_records.iter().fold(base.clone(), |s, record| s.apply_m5(last, record));
                assert!(
                    staged.restamped(staged_records.iter().copied(), last) == folded,
                    "over standing state {which}, the transaction {staged_records:?}: restamped, it is not the state folded at {last:?}"
                );
                held += 1;
            }
        }
    }
    assert_eq!(held, 2 * (10 + 100 + 1_000 + 10_000), "every transaction of one to four records");
    // The claim has teeth where a transaction of more than one record keeps
    // a position: staged and not restamped, it is another state.
    let pair = [&records[4], &records[0]];
    let staged = pair.iter().enumerate().fold(M5State::genesis(), |s, (place, record)| s.apply_m5(Seq(FIRST + place as u64), record));
    let folded = pair.iter().fold(M5State::genesis(), |s, record| s.apply_m5(Seq(FIRST + 1), record));
    assert!(staged != folded, "the premise: a marker stamped at its record's own place is not the marker the fold stamps");
}
