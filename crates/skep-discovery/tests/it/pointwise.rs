//! §5 — projection and addressable discoverability: what each answers, the
//! overlap discoverability shares with the region family's stab, the one
//! shape where it parts from the projection and the coarse one where they
//! agree, the order their refusals speak in, the absence rule both apply, and
//! their pages — a document past the ispan budget answered in pages whose
//! answers joined are the whole read's, each page sized by the budget its
//! own join multiplies and ending at an ispan's reach, the discoverability
//! read stopping at its first touch and ranging over both subspaces, a
//! continuation held to the arrangement and the state its first page read,
//! the pages read off a published address's trunk head, no ispan read past
//! the one that ends a page, and the touch test at a step that builds
//! nothing per pair. Which arrangement the pair reads is `head_float`'s.

use crate::common;
use crate::heap::{heap_bytes, settled_heap_bytes};

use common::*;
use skep_address::{classify_spans, is_prefix, Address, Nat, Span, SpanRel, SpanSet};
use skep_arrangement::AsOf;
use skep_arrangement::{seat_link, HasM5, Ispan, Vstream};
use skep_discovery::{
    addressably_discoverable_from_on, project_on, DiscoverablePage, GoOn, OrphanReport,
    ProjectPage, QueryError, FROM, MAX_ANSWER_SPANS, MAX_IMAGE_ISPANS, TO, TYPE,
};
use skep_kernel::{Kernel, Snapshot};
use skep_links::{enc, HasLinks, LinkWriter, SlotArg};

#[test]
fn project_is_content_subspace_i_to_v_with_conflated_not_a_link() {
    let k = kernel();
    seed_content(&k, &doc1(), 3);
    let store = LinkWriter::new(&k, &EVERYONE);
    let reads = Reads(&k);
    let e1 = link(&store, &doc1(), &[ca(2)], &[ca(101)]);

    // FROM covers ca(2) ⇒ exactly V-position [s_C, 2] of doc1.
    let proj = reads.project(&e1, FROM, &doc1()).expect("project");
    assert!(proj.denotes(&t(&[1, 2])));
    assert!(!proj.denotes(&t(&[1, 1])));
    assert!(!proj.denotes(&t(&[1, 3])));

    // A slot whose coverage lands nowhere in d's content projects ∅: TO names
    // ca(101), a content address doc1 never minted, and TYPE names `rel()`,
    // an ordinary content address of another document.
    assert!(reads.project(&e1, TO, &doc1()).expect("project").is_empty());
    assert!(reads.project(&e1, TYPE, &doc1()).expect("project").is_empty());

    // NotALink covers BOTH a non-link `a` AND an out-of-range slot.
    assert_eq!(reads.project(&ca(1), FROM, &doc1()), Err(QueryError::NotALink));
    assert_eq!(reads.project(&e1, 4, &doc1()), Err(QueryError::NotALink));
    // Slot numerals are 1-based: 0 is as far out of range below as 4 is above.
    assert_eq!(reads.project(&e1, 0, &doc1()), Err(QueryError::NotALink));
    // The doc gate comes first.
    assert_eq!(
        reads.project(&e1, FROM, &unregistered_doc()),
        Err(QueryError::DocNotRegistered)
    );
    // A registered-but-empty d projects ∅, a defined answer — never
    // DocNotRegistered, which is the distinction the document gate draws.
    assert!(reads
        .project(&e1, FROM, &doc2())
        .expect("registered-empty answers")
        .is_empty());

    // NOT ADDRESSABLE-FILTERED — the one link read here that the active view
    // never narrows.
    // Nullifying e1 leaves its projection exactly as it was (followlink
    // reports what is RECORDED), while addressably_discoverable_from, which
    // conjoins is_active, flips: the two answer different questions about one
    // link.
    store.nullify(SYS, &doc2(), &e1).expect("nullify succeeds");
    let after_retraction = reads.project(&e1, FROM, &doc1()).expect("project");
    assert_eq!(after_retraction, proj);
    assert!(after_retraction.denotes(&t(&[1, 2])));
    assert_eq!(reads.addressably_discoverable_from(&e1, &doc1()), Ok(false));
}

/// §5 — `project` is CONTENT-SUBSPACE ONLY, strictly weaker than ASN-0098's
/// subspace-agnostic `project`: a link reachable solely through `d`'s LINK
/// subspace projects ∅. That is the reason `project` and
/// `addressably_discoverable_from` are two functions, so the case is stated
/// as the pair answering oppositely off one state. The ∅ cases beside it are
/// coverage that lands nowhere at all; this is coverage that lands squarely
/// in `d`, in the other subspace — which the last assertion is what
/// witnesses. Every slot projects ∅, TYPE included, so `followlink` composed
/// with `project` calls this live claim unreachable from `d` where LP12 calls
/// it reachable: the composition is not LP12, and
/// `addressably_discoverable_from_on`'s card says so.
#[test]
fn project_is_content_subspace_only_where_discoverability_reaches_the_link_subspace() {
    let k = kernel();
    seed_content(&k, &doc1(), 2);
    let store = LinkWriter::new(&k, &EVERYONE);
    let reads = Reads(&k);
    let m1 = link(&store, &doc1(), &[ca(1)], &[ca(101)]);
    let m2 = link(&store, &doc1(), &[ca(2)], &[ca(102)]);
    // The claim's F and G cover m1 and m2 — link addresses makelink SEATED in
    // doc1's link ispans, and nothing of doc1's content.
    let claim = store
        .assert_sup(SYS, &doc1(), &m1, &m2)
        .expect("assert_sup succeeds")
        .0
        .into_address();

    assert!(reads.project(&claim, FROM, &doc1()).expect("project").is_empty());
    assert!(reads.project(&claim, TO, &doc1()).expect("project").is_empty());
    assert!(reads.project(&claim, TYPE, &doc1()).expect("project").is_empty());
    assert_eq!(reads.addressably_discoverable_from(&claim, &doc1()), Ok(true));
}

#[test]
fn addressably_discoverable_from_is_lp12_and_addressable_over_both_subspaces() {
    let k = kernel();
    seed_content(&k, &doc1(), 2);
    let store = LinkWriter::new(&k, &EVERYONE);
    let reads = Reads(&k);
    let e1 = link(&store, &doc1(), &[ca(1)], &[ca(101)]);
    assert_eq!(reads.addressably_discoverable_from(&e1, &doc1()), Ok(true));
    // Registered-but-empty d: nothing is reachable.
    assert_eq!(reads.addressably_discoverable_from(&e1, &doc2()), Ok(false));

    // The LINK-subspace half of LP12: a supersession claim's slots cover only
    // link addresses, which are seated in doc1's link ispans by makelink.
    let (m1, _) = store
        .makelink(
            SYS,
            &doc1(),
            SlotArg::Resolve(vec![spec(&doc1(), 1, 1, 1)]),
            SlotArg::Resolve(vec![spec(&doc1(), 1, 2, 1)]),
            SlotArg::Resolve(vec![spec(&doc1(), 1, 1, 1)]),
        )
        .expect("makelink succeeds");
    let (m2, _) = store
        .makelink(
            SYS,
            &doc1(),
            SlotArg::Resolve(vec![spec(&doc1(), 1, 2, 1)]),
            SlotArg::Resolve(vec![spec(&doc1(), 1, 1, 1)]),
            SlotArg::Resolve(vec![spec(&doc1(), 1, 2, 1)]),
        )
        .expect("makelink succeeds");
    let claim = store.assert_sup(SYS, &doc2(), &m1, &m2).expect("assert_sup succeeds").0.into_address();
    assert_eq!(reads.addressably_discoverable_from(&claim, &doc1()), Ok(true));
    // The claim is homed in doc2 but reaches nothing arranged there
    // (assert_sup never seats).
    assert_eq!(reads.addressably_discoverable_from(&claim, &doc2()), Ok(false));

    // LP12 conjoined with addressability: a nullified-but-reachable link is
    // discoverable and not addressable, so it answers Ok(false) — and a
    // nullified link is still a link (it is still resident, so it passes the
    // resident-link read rather than erring NotALink).
    store.nullify(SYS, &doc2(), &e1).expect("nullify succeeds");
    assert_eq!(reads.addressably_discoverable_from(&e1, &doc1()), Ok(false));

    assert_eq!(
        reads.addressably_discoverable_from(&ca(1), &doc1()),
        Err(QueryError::NotALink)
    );
    assert_eq!(
        reads.addressably_discoverable_from(&e1, &unregistered_doc()),
        Err(QueryError::DocNotRegistered)
    );
}

/// §5 — `addressably_discoverable_from` tests its touch by a second statement
/// of M7's per-link overlap, which M7 keeps private, so the two must give one
/// answer: a live link is discoverable from `d` exactly when the region
/// family's stab finds it through `d`'s content, on every relation
/// `classify_spans` draws. doc1 arranges one ispan and seats no link, and six
/// links meet that ispan at FROM under the five relations — Equal, Containment
/// from either side, ProperOverlap, Adjacent, Separated — while their TO and
/// TYPE meet nothing doc1 arranges. Every other discoverability fixture meets
/// an ispan Equal or contained, so a touch test that dropped ProperOverlap, or
/// took Adjacent for a touch, would pass them all and part from M7 here.
#[test]
fn discoverability_agrees_with_the_region_familys_stab_on_every_span_relation() {
    let k = kernel();
    seed_content(&k, &doc1(), 4); // one ispan: V 1..4 → ca(1..4)
    let store = LinkWriter::new(&k, &EVERYONE);
    // Homed in doc2, so doc1 seats none of them and its one content ispan is all
    // `addressably_discoverable_from` tests a link against.
    let from_positions = |at: u32, count: u32| {
        store
            .makelink(
                SYS,
                &doc2(),
                SlotArg::Resolve(vec![spec(&doc1(), 1, at, count)]),
                SlotArg::Addrs(vec![ca(101)]),
                SlotArg::Addrs(vec![rel()]),
            )
            .expect("makelink succeeds")
            .0
    };
    let equal = from_positions(1, 3); // [ca(1), ca(4))
    let containing = from_positions(1, 4); // [ca(1), ca(5))
    let straddling = from_positions(3, 2); // [ca(3), ca(5))
    let contained = link(&store, &doc2(), &[ca(2)], &[ca(101)]); // [ca(2), ca(3))
    let adjacent = link(&store, &doc2(), &[ca(4)], &[ca(101)]); // [ca(4), ca(5))
    let separated = link(&store, &doc2(), &[ca(9)], &[ca(101)]); // [ca(9), ca(10))

    // Position 4 leaves doc1, which then arranges `[ca(1), ca(4))` alone.
    Vstream::new(&k)
        .delete(SYS, &doc1(), vp(1, 4), n(1), AsOf::Typed(k.current_seq()))
        .expect("delete succeeds");
    let reads = Reads(&k);
    let region = [vspan(1, 1, 3)];
    assert_eq!(reads.image(&doc1(), &region), Ok(vec![ispan(&ca(1), 3)]));
    let cases = [
        (&equal, SpanRel::Equal),
        (&containing, SpanRel::Containment),
        (&straddling, SpanRel::ProperOverlap),
        (&contained, SpanRel::Containment),
        (&adjacent, SpanRel::Adjacent),
        (&separated, SpanRel::Separated),
    ];

    // The premise: each link's FROM meets that ispan under the relation it is
    // paired with.
    let arranged = ispan(&ca(1), 3).iextent();
    let snap = k.snapshot();
    for &(addr, relation) in &cases {
        let from = snap
            .world()
            .links()
            .readlink(addr)
            .expect("a deposited link")
            .from_slot();
        let spans: Vec<Span> = from.spans().map(|span| span.to_span()).collect();
        assert_eq!(spans.len(), 1, "{addr:?}: one FROM span");
        assert_eq!(classify_spans(&spans[0], &arranged), relation, "{addr:?}");
    }

    let found = reads.findlinks_v(&doc1(), &region).expect("findlinks_v");
    assert_eq!(
        found,
        vec![
            equal.clone(),
            containing.clone(),
            straddling.clone(),
            contained.clone()
        ]
    );
    for &(addr, _) in &cases {
        assert_eq!(
            reads.addressably_discoverable_from(addr, &doc1()),
            Ok(found.contains(addr)),
            "{addr:?}: discoverable from doc1 exactly where the stab finds it"
        );
    }
}

/// §1/§5/§6 — the ONE shape the crate header states the touch is wider on: a
/// slot naming an address strictly BENEATH one `d` arranges. No mint produces
/// such an address, but M7's `Addrs` form deposits any T4-valid name. An ispan's
/// I-extent covers every address extending one it arranges, so M7's overlap —
/// the region family's touch, the preview's, and discoverability's
/// restatement of it — reaches the link; ASN-0127's image and ASN-0098's
/// `ran(M(d))` are the arranged addresses themselves, and `project`, asking
/// M5's membership, places it at no position. Pinned as the gap the header
/// states, so a change to either relation is a change this test is told
/// about.
#[test]
fn the_touch_reaches_a_coverage_beneath_an_arranged_address_where_the_projection_does_not() {
    let k = kernel();
    seed_content(&k, &doc1(), 1); // ca(1), at position 1
    let store = LinkWriter::new(&k, &EVERYONE);
    let beneath = a(&[1, 0, 1, 0, 1, 0, 1, 1, 1]); // extends ca(1); no mint produces it
    assert!(is_prefix(ca(1).tumbler(), beneath.tumbler()) && beneath != ca(1));
    // Homed in doc2, so doc1 seats nothing and its one content ispan is all it
    // arranges.
    let naming = link(&store, &doc2(), std::slice::from_ref(&beneath), &[ca(101)]);
    let reads = Reads(&k);
    let region = [vspan(1, 1, 1)];
    assert_eq!(reads.image(&doc1(), &region), Ok(vec![ispan(&ca(1), 1)]));

    // The extent's overlap reaches it: found, counted, paged, shipped as an
    // endset, called reachable, and orphaned by the delete of the one position
    // it lies beneath …
    assert_eq!(
        reads.findlinks_v(&doc1(), &region),
        Ok(vec![naming.clone()])
    );
    assert_eq!(reads.count_v(&doc1(), &region), Ok(1));
    assert_eq!(
        reads.window_v(&doc1(), &region, None, 5).map(|w| w.batch),
        Ok(vec![naming.clone()])
    );
    assert_eq!(
        reads.retrieve_endsets(&doc1(), &region),
        Ok(vec![(FROM, enc([&beneath]))])
    );
    assert_eq!(
        reads.addressably_discoverable_from(&naming, &doc1()),
        Ok(true)
    );
    assert_eq!(
        reads.delete_orphans(&doc1(), &vp(1, 1), &n(1)),
        Ok(OrphanReport {
            orphaned: vec![naming.clone()]
        })
    );
    // … and membership does not: no slot projects to any position.
    for slot in [FROM, TO, TYPE] {
        assert!(
            reads
                .project(&naming, slot, &doc1())
                .expect("project")
                .is_empty(),
            "slot {slot}"
        );
    }
}

/// §1/§5/§6 — the other half of the crate header's statement of the touch:
/// "On every other slot — one containing an arranged address, or one meeting
/// no extent — the two relations agree." Elsewhere the suite meets that
/// agreement at the arranged ispans' own length, where an overlap with an
/// extent and membership in it are one test. A COARSE slot — one naming doc1
/// itself, an address shorter than every address doc1 arranges and a prefix
/// of each — is where the agreement rests on both relations being total
/// across lengths: M7's overlap and its restatement here, and M5's membership
/// search. It is the slot a change that closes the gap must keep: the beneath
/// shape's test above would flip, and this one must not.
#[test]
fn the_touch_and_the_projection_agree_on_a_coverage_above_every_arranged_address() {
    let k = kernel();
    seed_content(&k, &doc1(), 2); // ca(1) and ca(2), one ispan
    let store = LinkWriter::new(&k, &EVERYONE);
    // Homed in doc2, so doc1 seats nothing and its one content ispan is all it
    // arranges.
    let coarse = link(&store, &doc2(), &[doc1()], &[ca(101)]);
    assert!(
        doc1().tumbler().len() < ca(1).tumbler().len(),
        "the slot names a shorter address"
    );
    let reads = Reads(&k);
    let region = [vspan(1, 1, 2)];
    assert_eq!(reads.image(&doc1(), &region), Ok(vec![ispan(&ca(1), 2)]));

    // The extent's overlap reaches it: found, counted, paged, shipped as an
    // endset, called reachable …
    assert_eq!(
        reads.findlinks_v(&doc1(), &region),
        Ok(vec![coarse.clone()])
    );
    assert_eq!(reads.count_v(&doc1(), &region), Ok(1));
    assert_eq!(
        reads.window_v(&doc1(), &region, None, 5).map(|w| w.batch),
        Ok(vec![coarse.clone()])
    );
    assert_eq!(
        reads.retrieve_endsets(&doc1(), &region),
        Ok(vec![(FROM, enc(&[doc1()]))])
    );
    assert_eq!(
        reads.addressably_discoverable_from(&coarse, &doc1()),
        Ok(true)
    );
    // … and membership agrees: the slot projects to doc1's whole content.
    let proj = reads.project(&coarse, FROM, &doc1()).expect("project");
    assert_eq!(proj.len(), 1, "one span: positions 1 and 2");
    assert!(proj.denotes(&t(&[1, 1])) && proj.denotes(&t(&[1, 2])));
    assert!(!proj.denotes(&t(&[1, 3])));
    // The preview too: either position witnesses the link, so deleting one
    // orphans nothing, and deleting both orphans it.
    assert_eq!(
        reads.delete_orphans(&doc1(), &vp(1, 1), &n(1)),
        Ok(OrphanReport { orphaned: vec![] })
    );
    assert_eq!(
        reads.delete_orphans(&doc1(), &vp(1, 1), &n(2)),
        Ok(OrphanReport {
            orphaned: vec![coarse]
        })
    );
}

/// §5 — the precedence between the two gates, on the call that is faulty in
/// BOTH arguments at once. Each read states its refusal order, and only a
/// doubly-faulty call can tell the stated order from the other one: every
/// other case in the suite is faulty in `d` alone or in `a` alone, where
/// either order answers alike. The rule is the pair's — every argument
/// about `d` is settled before any argument about `a` — so an unregistered
/// document with a non-link address names the document.
#[test]
fn the_pointwise_gates_settle_the_document_before_the_address() {
    let k = kernel();
    seed_content(&k, &doc1(), 1);
    let reads = Reads(&k);

    // `ca(1)` is arranged content, not a link, and `unregistered_doc()` names
    // nothing — two faults, one verdict.
    assert_eq!(
        reads.project(&ca(1), FROM, &unregistered_doc()),
        Err(QueryError::DocNotRegistered)
    );
    assert_eq!(
        reads.addressably_discoverable_from(&ca(1), &unregistered_doc()),
        Err(QueryError::DocNotRegistered)
    );
    // Each fault alone, so the doubly-faulty verdict above is a precedence
    // and not the only refusal either read can give.
    assert_eq!(reads.project(&ca(1), FROM, &doc1()), Err(QueryError::NotALink));
    assert_eq!(
        reads.addressably_discoverable_from(&ca(1), &doc1()),
        Err(QueryError::NotALink)
    );
}

/// §5 — the pointwise pair apply the ABSENCE RULE: a link homed where the
/// reader may not read is ABSENT — both `project` and
/// `addressably_discoverable_from` give the non-link's `NotALink`, never the
/// retracted link's `Ok(false)`, which would tell the reader a link is
/// there. The rule sits where both cards put it: after the document gate, so
/// an unregistered `d` still names the document fault; and ahead of the
/// resident-link read, so a refused link and an address naming nothing under
/// the same unreadable document answer alike — the reader learns nothing of
/// that document's link chain. A RETRACTED link in that home is among the
/// refused, because it is the address whose answer changes if the rule slips
/// behind the addressable half. No answer can show the rule ahead of the
/// resident-link read itself — placed between that read and the addressable
/// half, it still answers every refused address `NotALink` — so a recording
/// predicate does: it is asked the home of an address that names nothing. An
/// address with no home is no one's to withhold, so the store answers for
/// it, whatever the reader.
#[test]
fn the_pointwise_reads_apply_the_absence_rule_after_the_document_and_before_residence() {
    let k = kernel();
    seed_content(&k, &doc1(), 1);
    let store = LinkWriter::new(&k, &EVERYONE);
    let doc2_link = link(&store, &doc2(), &[ca(1)], &[ca(101)]);
    // Homed in doc2 as well, reaching position 1 — and then RETRACTED.
    let retracted = link(&store, &doc2(), &[ca(1)], &[ca(102)]);
    store.nullify(SYS, &doc2(), &retracted).expect("nullify succeeds");
    let nothing = la2(99); // under doc2, naming no link
    let snap = k.snapshot();
    let cannot_read_doc2 = |d: &Address| *d != doc2();

    // Admitted, the link answers as a link, the retracted link as present and
    // not active, and the non-link as a non-link …
    assert!(project_all_on(&snap, &doc2_link, FROM, &doc1(), &every_home)
        .expect("project")
        .denotes(&t(&[1, 1])));
    assert_eq!(
        discoverable_all_on(&snap, &doc2_link, &doc1(), &every_home),
        Ok(true)
    );
    assert_eq!(
        discoverable_all_on(&snap, &retracted, &doc1(), &every_home),
        Ok(false)
    );
    assert_eq!(
        project_all_on(&snap, &nothing, FROM, &doc1(), &every_home),
        Err(QueryError::NotALink)
    );
    assert_eq!(
        discoverable_all_on(&snap, &nothing, &doc1(), &every_home),
        Err(QueryError::NotALink)
    );
    // … and refused, the three cannot be told apart — the retracted link
    // included.
    for addr in [&doc2_link, &retracted, &nothing] {
        assert_eq!(
            project_all_on(&snap, addr, FROM, &doc1(), &cannot_read_doc2),
            Err(QueryError::NotALink),
            "{addr:?} is absent to project"
        );
        assert_eq!(
            discoverable_all_on(&snap, addr, &doc1(), &cannot_read_doc2),
            Err(QueryError::NotALink),
            "{addr:?} is absent to addressably_discoverable_from"
        );
    }
    // After the document gate: the document fault still speaks first.
    assert_eq!(
        project_all_on(&snap, &doc2_link, FROM, &unregistered_doc(), &cannot_read_doc2),
        Err(QueryError::DocNotRegistered)
    );
    assert_eq!(
        discoverable_all_on(&snap, &doc2_link, &unregistered_doc(), &cannot_read_doc2),
        Err(QueryError::DocNotRegistered)
    );
    // A NODE or an ACCOUNT address has no home: nothing to withhold, even
    // from a reader who may read nothing, and the store's own answer stands —
    // under every reader, since a read that took the caller's `a` for a link
    // and asked its home would fault here rather than answer.
    let no_one = |_: &Address| false;
    for homeless in [a(&[1]), a(&[1, 0, 1])] {
        for reader in [&every_home as &dyn Fn(&Address) -> bool, &no_one] {
            assert_eq!(
                project_all_on(&snap, &homeless, FROM, &doc1(), reader),
                Err(QueryError::NotALink),
                "project, {homeless:?}"
            );
            assert_eq!(
                discoverable_all_on(&snap, &homeless, &doc1(), reader),
                Err(QueryError::NotALink),
                "addressably_discoverable_from, {homeless:?}"
            );
        }
    }
    // AHEAD of the resident-link read, literally: the predicate is asked the
    // home of an address that names nothing, before anything establishes that
    // it does. A rule moved just behind the read answers every case above
    // alike, and asks nothing here.
    let asked = Asked::default();
    let recorder = asked.recorder();
    assert_eq!(
        project_all_on(&snap, &nothing, FROM, &doc1(), &recorder),
        Err(QueryError::NotALink)
    );
    assert_eq!(
        asked.take(),
        vec![doc2()],
        "project asks before the resident-link read"
    );
    assert_eq!(
        discoverable_all_on(&snap, &nothing, &doc1(), &recorder),
        Err(QueryError::NotALink)
    );
    assert_eq!(
        asked.take(),
        vec![doc2()],
        "addressably_discoverable_from asks before the resident-link read"
    );
}

/// The budget as a count of positions, ispans or spans in a `u32`.
const MAX: u32 = MAX_IMAGE_ISPANS as u32;

/// The ordinals at which the pages of a read of `region` began: the
/// region's first, and each go-on's.
fn page_starts<P>(pages: &[P], next: impl Fn(&P) -> Option<&GoOn>) -> Vec<u32> {
    pages.iter().filter_map(next).map(|next| u32::try_from(&next.at).expect("a small ordinal")).collect()
}

/// The coverage `a`'s FROM end names, as M7 stores it.
fn coverage_of(snap: &Snapshot<World>, a: &Address) -> SpanSet {
    snap.world().links().followlink(a, FROM).expect("a deposited link's slot")
}

/// Whether some span of `a`'s slots overlaps an ispan of doc2's reading
/// surface, either subspace, by M1's classification: the discoverability
/// read's answer over the whole surface, asked of the stores directly.
fn touches_doc2(snap: &Snapshot<World>, a: &Address) -> bool {
    let w = snap.world();
    let link = w.links().readlink(a).expect("a deposited link");
    let spans: Vec<Span> = link.slots().flat_map(|end| end.spans().map(|span| span.to_span()).collect::<Vec<_>>()).collect();
    w.m5().content_ispans(&doc2()).chain(w.m5().link_ispans(&doc2())).any(|ispan| {
        let extent = ispan.iextent();
        spans.iter().any(|span| matches!(classify_spans(span, &extent), SpanRel::ProperOverlap | SpanRel::Containment | SpanRel::Equal))
    })
}

/// §5 — A PROJECTION IS ANSWERED IN PAGES OVER THE WHOLE SURFACE. A link end
/// projected into a document of 4,097 and of 65,536 ispans is never refused
/// for the ispans: it answers the page that fits and where the rest begins,
/// and the pages' sets, unioned and normalized, are M5's projection of the
/// coverage over the whole surface, asked of M5 directly. A page holds at
/// most `⌊MAX_ANSWER_SPANS ÷ |coverage|⌋` ispans and at most the ispan
/// budget — so a coverage of one span and of sixteen page by the budget,
/// one of 256 spans by 256 ispans, and one at the slot's cap, 4,096 spans,
/// by sixteen — and the whole read is as many pages as that count divides
/// the surface into.
#[test]
fn a_projection_past_the_ispan_budget_is_answered_in_pages_over_the_whole_surface() {
    // The widest coverages are asked of the smaller documents: a page's
    // work is its ispans by the coverage's spans, whatever the document.
    for (count, coverages) in [(MAX + 1, &[1u32, 16, 256][..]), (1 << 16, &[1, 16]), (400, &[MAX])] {
        let k = kernel();
        scattered(&k, count);
        let store = LinkWriter::new(&k, &EVERYONE);
        let snap_region = |k: &Kernel<World>| {
            let snap = k.snapshot();
            let region = content_of(&snap, &doc2());
            (snap, region)
        };
        for &spans in coverages {
            // Addresses spread over the document where it holds as many, so
            // every page holds a position that answers.
            let step = (count / spans).max(1);
            let from: Vec<Address> = (0..spans).map(|i| ca(1 + i * step)).collect();
            let a = link(&store, &doc1(), &from, &[ca(count + 4_200)]);
            let (snap, region) = snap_region(&k);
            let coverage = coverage_of(&snap, &a);
            assert_eq!(coverage.len(), spans as usize);
            let most = (MAX_ANSWER_SPANS as u32 / spans).min(MAX);
            let (set, pages) = project_pages_on(&snap, &a, FROM, &doc2(), &region, &every_home).expect("never refused for the ispans");
            assert_eq!(set, snap.world().m5().project(&doc2(), &coverage), "{count} ispans, {spans} spans: the pages joined are the whole projection");
            assert!(!set.is_empty());
            assert_eq!(pages.len() as u32, count.div_ceil(most), "{count} ispans in pages of {most}");
            // Each ispan is one position here, so a page's ispans are the
            // ordinals between two go-ons.
            let starts: Vec<u32> = std::iter::once(1).chain(page_starts(&pages, |page| page.next.as_ref())).collect();
            assert!(starts.windows(2).all(|pair| pair[1] - pair[0] == most), "every page but the last holds {most} ispans: {starts:?}");
            assert!(pages.iter().all(|page| page.next.as_ref().is_none_or(|next| next.surface == doc2())));
            // A page answers inside its own ispans.
            for (page, from) in pages.iter().zip(&starts) {
                assert!(page.set.iter().all(|span| page_holds(span, *from, most)), "a page's set lies in its own ispans");
            }
        }
    }
}

/// Whether the content V-span `span` lies within the `most` positions from
/// ordinal `from`.
fn page_holds(span: &Span, from: u32, most: u32) -> bool {
    let (start, reach) = (span.start().clone(), span.reach());
    t(&[1, from]) <= start && reach <= t(&[1, from + most])
}

/// §5 — A PROJECTION THAT FITS ONE PAGE ANSWERS IT WHOLE, and over the
/// stretch asked alone: at the budget's ispans and under it the page names
/// no rest and is M5's projection; a region of part of the document answers
/// the footprint inside that part, a region of several spans each span's,
/// an empty region nothing; and a slot of no span answers the empty set.
#[test]
fn a_projection_within_one_page_answers_whole_over_the_stretch_asked() {
    let k = kernel();
    scattered(&k, MAX);
    let store = LinkWriter::new(&k, &EVERYONE);
    // doc2's positions 1 to 3 and 2,049 to 2,051: its first three odd and
    // its first three even addresses.
    let a = link(&store, &doc1(), &[ca(1), ca(3), ca(5), ca(2), ca(4), ca(6)], &[ca(MAX + 101)]);
    let empty = store
        .makelink(SYS, &doc1(), SlotArg::Addrs(vec![]), SlotArg::Addrs(vec![ca(MAX + 102)]), SlotArg::Addrs(vec![rel()]))
        .expect("an empty FROM is admitted")
        .0;
    let snap = k.snapshot();
    let whole = content_of(&snap, &doc2());
    let footprint: SpanSet = [vspan(1, 1, 3), vspan(1, MAX / 2 + 1, 3)].into_iter().collect();
    let page = |region: &[Span]| project_on(&snap, &a, FROM, &doc2(), region, None, &every_home);
    assert_eq!(page(&whole), Ok(ProjectPage { set: footprint.clone(), next: None }));
    assert_eq!(snap.world().m5().project(&doc2(), &coverage_of(&snap, &a)), footprint);
    // Part of the document: the footprint inside it, clipped at its edges.
    assert_eq!(page(&[vspan(1, 2, 2_050)]), Ok(ProjectPage { set: [vspan(1, 2, 2), vspan(1, 2_049, 3)].into_iter().collect(), next: None }));
    assert_eq!(page(&[vspan(1, 10, 100)]), Ok(ProjectPage { set: SpanSet::empty(), next: None }));
    // Several spans, each its own part; a span past the end resolves none.
    assert_eq!(
        page(&[vspan(1, 2_050, 1), vspan(1, 3, 1), vspan(1, MAX + 5, 9)]),
        Ok(ProjectPage { set: [vspan(1, 3, 1), vspan(1, 2_050, 1)].into_iter().collect(), next: None })
    );
    assert_eq!(page(&[]), Ok(ProjectPage { set: SpanSet::empty(), next: None }));
    assert_eq!(
        project_on(&snap, &empty, FROM, &doc2(), &whole, None, &every_home),
        Ok(ProjectPage { set: SpanSet::empty(), next: None }),
        "a slot of no span joins nothing"
    );
    // The region gate, as the image's: a span of the link subspace, and one
    // that is no ordinal span.
    assert_eq!(page(&[vspan(2, 1, 1)]), Err(QueryError::BadRegion));
    assert_eq!(page(&[vspan(1, 1, 1), Span::new(t(&[1, 1, 1]), t(&[0, 0, 1])).expect("T12")]), Err(QueryError::BadRegion));
}

/// §5 — NO PAGE OF A PROJECTION CUTS AN ISPAN, and a page's size follows
/// the coverage: over ispans of widths 1 to 9, every go-on is the ordinal
/// an ispan opens at, and the continuation reads the next ispan whole. A
/// slot of 17 spans pages by `⌊MAX_ANSWER_SPANS ÷ 17⌋` = 3,855 ispans, where
/// one of 16 pages by the ispan budget.
#[test]
fn no_page_of_a_projection_cuts_an_ispan_and_its_size_follows_the_coverage() {
    let k = kernel();
    seed_content(&k, &doc1(), 9);
    let specs: Vec<_> = (0..5_000u32).map(|i| spec(&doc1(), 1, 1, 1 + i % 9)).collect();
    Vstream::new(&k).copy(SYS, &doc2(), vp(1, 1), &specs, AsOf::Typed(k.current_seq())).expect("copy succeeds");
    let store = LinkWriter::new(&k, &EVERYONE);
    let sixteen = link(&store, &doc1(), &vec![ca(1); 16], &[ca(101)]);
    let seventeen = link(&store, &doc1(), &vec![ca(1); 17], &[ca(101)]);
    let snap = k.snapshot();
    // Each ispan's first ordinal, and one past the last.
    let mut opens = vec![1u32];
    for held in snap.world().m5().content_ispans(&doc2()) {
        opens.push(opens.last().expect("nonempty") + u32::try_from(&held.width()).expect("a small width"));
    }
    let region = content_of(&snap, &doc2());
    for (a, most) in [(&sixteen, MAX), (&seventeen, MAX_ANSWER_SPANS as u32 / 17)] {
        let coverage = coverage_of(&snap, a);
        let (set, pages) = project_pages_on(&snap, a, FROM, &doc2(), &region, &every_home).expect("answered in pages");
        assert_eq!(set, snap.world().m5().project(&doc2(), &coverage));
        let starts = page_starts(&pages, |page| page.next.as_ref());
        assert_eq!(pages.len() as u32, 5_000u32.div_ceil(most));
        let expected: Vec<u32> = (1..pages.len() as u32).map(|page| opens[(page * most) as usize]).collect();
        assert_eq!(starts, expected, "each go-on is the ordinal ispan {most}, {} … opens at", 2 * most);
    }
}

/// §5 — ONE STATE A PAGE SET. A draft read one page and then written
/// refuses the continuation of either read `PageMoved`, nothing answered;
/// another document's write moves the board and not the draft; the read
/// begun again answers the new state whole. A continuation is held to its
/// go-on as the image's is: an arrangement that is not the document's, and
/// a region that does not begin where the go-on says, are `BadRegion`.
#[test]
fn a_pointwise_continuation_is_refused_once_the_draft_is_written() {
    let k = kernel();
    scattered(&k, 5_000);
    let store = LinkWriter::new(&k, &EVERYONE);
    let a = link(&store, &doc1(), &[scattered_at(5_000, 4_500)], &[ca(9_001)]);
    let nowhere = link(&store, &doc1(), &[ca(9_002)], &[ca(9_003)]);
    let snap = k.snapshot();
    let whole = content_of(&snap, &doc2());
    let projected = project_on(&snap, &a, FROM, &doc2(), &whole, None, &every_home).expect("a first page");
    let reached = addressably_discoverable_from_on(&snap, &nowhere, &doc2(), &whole, None, &every_home).expect("a first page");
    assert_eq!((projected.set.is_empty(), reached.val), (true, false), "the first page finds nothing");
    let (next, reach_next) = (projected.next.expect("a go-on"), reached.next.expect("a go-on"));
    assert_eq!(next, GoOn { at: n(MAX + 1), surface: doc2(), arranged_at: snap.world().m5().arranged_at(&doc2()) });
    assert_eq!(reach_next, next, "one go-on for every paged read");
    let rest = rest_of_region(&whole, &next);
    let continued = |k: &Kernel<World>| {
        let snap = k.snapshot();
        (
            project_on(&snap, &a, FROM, &doc2(), &rest, Some(&next), &every_home),
            addressably_discoverable_from_on(&snap, &nowhere, &doc2(), &rest, Some(&next), &every_home),
        )
    };

    // Another document's write moves the board and not the draft.
    seed_content(&k, &doc1(), 1);
    let (projected, reached) = continued(&k);
    assert_eq!(projected, Ok(ProjectPage { set: SpanSet::singleton(vspan(1, 4_500, 1)), next: None }));
    assert_eq!(reached, Ok(DiscoverablePage { val: false, next: None }));

    // Held to the go-on: another arrangement, a region that begins elsewhere.
    let snap = k.snapshot();
    let elsewhere = GoOn { surface: doc1(), ..next.clone() };
    assert_eq!(project_on(&snap, &a, FROM, &doc2(), &rest, Some(&elsewhere), &every_home), Err(QueryError::BadRegion));
    assert_eq!(addressably_discoverable_from_on(&snap, &a, &doc2(), &whole, Some(&next), &every_home), Err(QueryError::BadRegion));
    assert_eq!(project_on(&snap, &a, FROM, &doc2(), &[], Some(&next), &every_home), Err(QueryError::BadRegion));

    // The draft's own write: one position placed at its front.
    seed_content(&k, &doc2(), 1);
    assert_eq!(continued(&k), (Err(QueryError::PageMoved), Err(QueryError::PageMoved)), "nothing answered");
    // The gates of `d` speak first, and then the continuation's, ahead of
    // every argument about the link.
    let snap = k.snapshot();
    assert_eq!(project_on(&snap, &ca(1), FROM, &doc2(), &rest, Some(&next), &every_home), Err(QueryError::PageMoved));
    assert_eq!(project_on(&snap, &ca(1), FROM, &unregistered_doc(), &rest, Some(&next), &every_home), Err(QueryError::DocNotRegistered));
    // Begun again: the new state, whole.
    let (set, pages) = project_pages_on(&snap, &a, FROM, &doc2(), &content_of(&snap, &doc2()), &every_home).expect("read again");
    assert_eq!((set, pages.len()), (SpanSet::singleton(vspan(1, 4_501, 1)), 2));
}

/// §5 — DISCOVERABILITY PAST THE ISPAN BUDGET IS READ IN PAGES AND STOPS AT
/// ITS FIRST TOUCH. Over a document of 4,097 and of 65,536 content ispans
/// and one link ispan: a link whose one witness is on the first page
/// answers true on that page; one whose witness is the last content ispan,
/// on the last content page; one whose witness is a link `d` seats, on the
/// page that reads the link ispan — the last content page where it has
/// room, the page after where it has none; a link with none answers false
/// after every page of both subspaces; and a retracted link answers false
/// with no ispan read. Each answer is the one the stores give over the
/// whole surface.
#[test]
fn discoverability_past_the_ispan_budget_is_read_in_pages_and_stops_at_its_first_touch() {
    for count in [MAX + 1, 1 << 16] {
        let k = kernel();
        scattered(&k, count);
        let store = LinkWriter::new(&k, &EVERYONE);
        let seated = link(&store, &doc2(), &[ca(count + 201)], &[ca(count + 202)]);
        let first = link(&store, &doc1(), &[scattered_at(count, 1)], &[ca(count + 101)]);
        let last = link(&store, &doc1(), &[scattered_at(count, count)], &[ca(count + 102)]);
        let in_links = link(&store, &doc1(), &[ca(count + 103)], std::slice::from_ref(&seated));
        let none = link(&store, &doc1(), &[ca(count + 104)], &[ca(count + 105)]);
        let retracted = link(&store, &doc1(), &[scattered_at(count, 1)], &[ca(count + 106)]);
        store.nullify(SYS, &doc1(), &retracted).expect("nullify succeeds");
        let snap = k.snapshot();
        assert_eq!(snap.world().m5().link_ispan_count(&doc2()), 1);
        let region = surface_of(&snap, &doc2());
        let content_pages = (count as usize).div_ceil(MAX_IMAGE_ISPANS);
        let every_page = (count as usize + 1).div_ceil(MAX_IMAGE_ISPANS);
        for (case, a, pages_expected) in [
            ("the first page", &first, 1),
            ("the last content page", &last, content_pages),
            ("the link subspace alone", &in_links, every_page),
            ("no witness", &none, every_page),
        ] {
            let (val, pages) = discoverable_pages_on(&snap, a, &doc2(), &region, &every_home).expect("never refused for the ispans");
            assert_eq!(val, touches_doc2(&snap, a), "{count} ispans, {case}");
            assert_eq!(val, case != "no witness");
            assert_eq!(pages.len(), pages_expected, "{count} ispans, {case}: the read stops at the page that answers it");
            assert!(pages[..pages.len() - 1].iter().all(|page| !page.val && page.next.is_some()), "{case}: a page before the last finds nothing and names a rest");
        }
        // Where the last content page has no room for the link ispan, its
        // rest begins at the link span's own start.
        let (_, pages) = discoverable_pages_on(&snap, &none, &doc2(), &region, &every_home).expect("answered");
        assert_eq!(pages[content_pages - 1].next.as_ref().map(|next| next.at.clone()), (every_page > content_pages).then(|| n(1)));
        // A retracted link: false, and no page.
        assert_eq!(
            addressably_discoverable_from_on(&snap, &retracted, &doc2(), &region, None, &every_home),
            Ok(DiscoverablePage { val: false, next: None })
        );
        // The content alone, asked alone: the link-subspace witness is not
        // in the stretch, and the read says so.
        let content = content_of(&snap, &doc2());
        assert_eq!(discoverable_pages_on(&snap, &in_links, &doc2(), &content, &every_home).map(|(val, pages)| (val, pages.len())), Ok((false, content_pages)));
    }
}

/// §5 — THE DISCOVERABILITY READ PAGES THE LINK SUBSPACE TOO, in region
/// order after the content: a document of 100 content ispans and 5,000
/// link ispans, more than one page holds, is one page of its content,
/// ending where the link spans begin, and two of its link ispans; a
/// continuation's region opens in the link subspace at the ordinal its
/// go-on names; and a witness among the link ispans of the last page is
/// found there. With 3,000 link ispans the region is one page, both
/// subspaces together. The region gate admits link spans after content
/// spans and nothing else.
#[test]
fn the_discoverability_read_pages_the_link_subspace_after_the_content() {
    let k = kernel();
    scattered(&k, 100);
    for ordinal in 1..=5_000u32 {
        seat_link(&k, &doc2(), &la2(2 * ordinal)).expect("a home link seats");
    }
    let store = LinkWriter::new(&k, &EVERYONE);
    let witnessed = link(&store, &doc1(), &[ca(301)], &[la2(9_000)]); // the 4,500th link ispan
    let none = link(&store, &doc1(), &[ca(302)], &[ca(303)]);
    let snap = k.snapshot();
    assert_eq!((snap.world().m5().content_ispan_count(&doc2()), snap.world().m5().link_ispan_count(&doc2())), (100, 5_000));
    let region = surface_of(&snap, &doc2());
    assert_eq!(region, vec![vspan(1, 1, 100), vspan(2, 1, 5_000)]);

    let (val, pages) = discoverable_pages_on(&snap, &none, &doc2(), &region, &every_home).expect("answered");
    assert_eq!((val, pages.len()), (false, 3), "the content, then two pages of link ispans");
    let starts = page_starts(&pages, |page| page.next.as_ref());
    assert_eq!(starts, [1, MAX + 1], "the link span's start, then a link ordinal inside it");
    let (val, pages) = discoverable_pages_on(&snap, &witnessed, &doc2(), &region, &every_home).expect("answered");
    assert_eq!((val, pages.len()), (true, 3), "found on the page that holds its ispan");
    assert!(touches_doc2(&snap, &witnessed) && !touches_doc2(&snap, &none));

    // A continuation inside the link span: its region's first span begins at
    // the go-on's ordinal, in the link subspace.
    let inside = GoOn { at: n(MAX + 1), surface: doc2(), arranged_at: snap.world().m5().arranged_at(&doc2()) };
    let page = |region: &[Span], cur: Option<&GoOn>| addressably_discoverable_from_on(&snap, &witnessed, &doc2(), region, cur, &every_home);
    assert_eq!(page(&[vspan(2, MAX + 1, 904)], Some(&inside)), Ok(DiscoverablePage { val: true, next: None }));
    assert_eq!(page(&[vspan(2, MAX, 905)], Some(&inside)), Err(QueryError::BadRegion), "a region that begins elsewhere");
    // The link spans alone, as a first page: the same ispans, the same answer.
    assert_eq!(discoverable_pages_on(&snap, &witnessed, &doc2(), &[vspan(2, 1, 5_000)], &every_home).map(|(val, pages)| (val, pages.len())), Ok((true, 2)));
    // A stretch one page holds whole is one page, content and link ispans
    // together.
    let fits = [vspan(1, 1, 100), vspan(2, 1, 3_000)];
    assert_eq!(page(&fits, None), Ok(DiscoverablePage { val: false, next: None }));
    assert_eq!(page(&[vspan(1, 1, 100), vspan(2, 4_400, 200)], None), Ok(DiscoverablePage { val: true, next: None }));
    // The region gate: link spans after content spans, and nothing else.
    assert_eq!(page(&[vspan(2, 1, 5), vspan(1, 1, 5)], None), Err(QueryError::BadRegion), "a content span after a link span");
    assert_eq!(page(&[vspan(3, 1, 5)], None), Err(QueryError::BadRegion), "a third subspace");
    assert_eq!(page(&[], None), Ok(DiscoverablePage { val: false, next: None }), "an empty region reaches nothing");
}

/// §5 — A REGION THAT OPENS WITH A CONTENT SPAN IS NEVER LEFT INSIDE A LINK
/// SPAN, even where its content spans resolve nothing: a document of no
/// content and 5,000 link ispans, asked over a content span and then the
/// link span, answers a first page that read no ispan and names the link
/// span's own start, and its link ispans in the two pages after — so a
/// reader composing each continuation from the region it sent reads on to
/// the end, where a go-on naming a link ordinal for it would be read as a
/// content ordinal and asked again without end. The link span asked alone
/// opens with a link span, and its page ends inside it.
#[test]
fn a_discoverability_page_over_no_content_ends_where_the_link_spans_begin() {
    let k = kernel();
    for ordinal in 1..=5_000u32 {
        seat_link(&k, &doc2(), &la2(2 * ordinal)).expect("a home link seats");
    }
    let store = LinkWriter::new(&k, &EVERYONE);
    let witnessed = link(&store, &doc1(), &[ca(301)], &[la2(9_000)]); // the 4,500th link ispan
    let none = link(&store, &doc1(), &[ca(302)], &[ca(303)]);
    let snap = k.snapshot();
    assert_eq!((snap.world().m5().content_ispan_count(&doc2()), snap.world().m5().link_ispan_count(&doc2())), (0, 5_000));
    let region = [vspan(1, 1, 100), vspan(2, 1, 5_000)];

    let first = addressably_discoverable_from_on(&snap, &none, &doc2(), &region, None, &every_home).expect("answered");
    assert_eq!((first.val, first.next.as_ref().map(|next| next.at.clone())), (false, Some(n(1))), "no ispan read, the rest at the link span's start");
    assert_eq!(rest_of_region(&region, first.next.as_ref().expect("a rest")), [vspan(2, 1, 5_000)]);
    let (val, pages) = discoverable_pages_on(&snap, &none, &doc2(), &region, &every_home).expect("answered");
    assert_eq!((val, pages.len()), (false, 3), "the empty content, then two pages of link ispans");
    assert_eq!(page_starts(&pages, |page| page.next.as_ref()), [1, MAX + 1]);
    let (val, pages) = discoverable_pages_on(&snap, &witnessed, &doc2(), &region, &every_home).expect("answered");
    assert_eq!((val, pages.len()), (true, 3), "found on the page that holds its ispan");
    // The link span alone: a page of it ends inside it.
    let (val, pages) = discoverable_pages_on(&snap, &none, &doc2(), &[vspan(2, 1, 5_000)], &every_home).expect("answered");
    assert_eq!((val, pages.len(), page_starts(&pages, |page| page.next.as_ref())), (false, 2, vec![MAX + 1]));
}

/// §5 — the touch test's page follows the link's WHOLE coverage: every span
/// of every slot is tested against every ispan of a page, so the page is
/// `⌊MAX_IMAGE_ISPANS² ÷ Σᵢ|eᵢ|⌋` ispans where that is under the ispan
/// budget. With `M` the budget, a link `M + 1` spans wide pages by `M − 1`:
/// over `M` ispans it is two pages, the first ending at ispan `M − 1`,
/// where a link three spans wide is one.
#[test]
fn the_discoverability_page_follows_the_links_whole_coverage() {
    let k = kernel();
    seed_content(&k, &doc1(), 1);
    let store = LinkWriter::new(&k, &EVERYONE);
    // Each FROM is spans of unarranged addresses alone, so no page touches.
    let narrow = link(&store, &doc1(), &[ca(10_000)], &[ca(101)]);
    // A FROM of `M − 1` spans beside a one-span TO and TYPE: `M + 1` in all.
    let unarranged: Vec<Address> = (0..MAX - 1).map(|j| ca(20_000 + j)).collect();
    let wider = link(&store, &doc1(), &unarranged, &[ca(101)]);
    Vstream::new(&k)
        .copy(SYS, &doc2(), vp(1, 1), &vec![spec(&doc1(), 1, 1, 1); MAX_IMAGE_ISPANS], AsOf::Typed(k.current_seq()))
        .expect("copy succeeds");
    let snap = k.snapshot();
    let region = surface_of(&snap, &doc2());
    let (val, pages) = discoverable_pages_on(&snap, &narrow, &doc2(), &region, &every_home).expect("answered");
    assert_eq!((val, pages.len()), (false, 1), "three spans against M ispans: one page");
    let (val, pages) = discoverable_pages_on(&snap, &wider, &doc2(), &region, &every_home).expect("answered");
    assert_eq!((val, pages.len()), (false, 2), "M + 1 spans: a page of M − 1 ispans");
    assert_eq!(page_starts(&pages, |page| page.next.as_ref()), [MAX], "the first page ends at ispan M − 1");
}

/// §5 — the pages are of `d`'s READING SURFACE, the arrangement each read
/// joins against, never the document named (HEAD-FLOAT, PUB-2.53): pdoc's
/// own arrangement holds one ispan and its head 5,000, and both reads of
/// the bare address answer in pages of the head's ispans, the go-on naming
/// the head, each the answer the head named itself gives. A version landed
/// between two pages moves where pdoc's readers float and not the page set,
/// which the continuation answers from the member its first page read.
#[test]
fn the_pointwise_pages_are_of_the_trunk_heads_ispans_not_the_address_named() {
    let k = fragmented_head_world(5_000);
    let store = LinkWriter::new(&k, &EVERYONE);
    let e1 = link(&store, &doc1(), &[pca(1)], &[ca(101)]); // touches every ispan of the head
    let nowhere = link(&store, &doc1(), &[ca(102)], &[ca(103)]);
    let snap = k.snapshot();
    assert_eq!((snap.world().m5().content_ispans(&phead()).len(), snap.world().m5().content_ispans(&pdoc()).len()), (5_000, 1));
    let whole = [vspan(1, 1, 5_001)];
    for d in [pdoc(), phead()] {
        let (set, pages) = project_pages_on(&snap, &e1, FROM, &d, &whole, &every_home).expect("answered in pages");
        assert_eq!((set, pages.len()), (SpanSet::singleton(vspan(1, 1, 5_000)), 2), "{d:?}: the head's every position");
        assert_eq!(pages[0].next.as_ref().map(|next| &next.surface), Some(&phead()), "{d:?}: the head the address floated to");
        assert_eq!(discoverable_pages_on(&snap, &e1, &d, &whole, &every_home).map(|(val, pages)| (val, pages.len())), Ok((true, 1)));
        assert_eq!(discoverable_pages_on(&snap, &nowhere, &d, &whole, &every_home).map(|(val, pages)| (val, pages.len())), Ok((false, 2)));
    }
    // A landing between two pages: the continuation reads the member the
    // first page read.
    let first = project_on(&snap, &e1, FROM, &pdoc(), &whole, None, &every_home).expect("a first page");
    let next = first.next.expect("a go-on");
    Vstream::new(&k).version(skep_namespace::PrincipalId(1), &pdoc(), None).expect("the owner versions its published document again");
    seed_published_content(&k, &pdoc(), 1); // one more ispan, on the new head alone
    let landed = k.snapshot();
    let second = project_on(&landed, &e1, FROM, &pdoc(), &rest_of_region(&whole, &next), Some(&next), &every_home).expect("answered across the landing");
    assert_eq!(second, ProjectPage { set: SpanSet::singleton(vspan(1, MAX + 1, 904)), next: None }, "the first page's member, to its end");
}

/// §5 — the touch test BUILDS NOTHING PER PAIR. Its join is held to the
/// square of `MAX_IMAGE_ISPANS`, which that constant argues as M6's COMPARE
/// budget — comparisons of bounds derived once per span — and the daemon runs
/// this read with no scan permit on the strength of it. A test that derived a
/// span's reach for every (coverage span, ispan) PAIR, as M1's `classify_spans`
/// does and M7's private overlap does through it, answers exactly as the
/// right one does while paying heap work the square never priced: no answer
/// shows it, and the heap does. Every span of both links names an address
/// past doc2's one arranged position, so no pair touches, `any` never stops
/// early, and every pair is tested — and thirty-two ispans more then cost a
/// link three spans wide exactly the heap bytes they cost a link forty-two
/// spans wide: their ispans and a reach apiece, and nothing per span they
/// meet.
#[test]
fn the_touch_test_builds_nothing_per_pair() {
    let k = kernel();
    seed_content(&k, &doc1(), 1); // ca(1): the one address every ispan of doc2 holds
    let store = LinkWriter::new(&k, &EVERYONE);
    // Homed, and so seated, in doc1, so doc2's ispans are its content alone.
    let narrow = link(&store, &doc1(), &[ca(1001)], &[ca(101)]); // three spans in all
    let forty: Vec<Address> = (1001..1041).map(ca).collect();
    let wide = link(&store, &doc1(), &forty, &[ca(101)]); // forty-two
    let vstream = Vstream::new(&k);
    let specs = vec![spec(&doc1(), 1, 1, 1); 32];
    vstream
        .copy(SYS, &doc2(), vp(1, 1), &specs, AsOf::Typed(k.current_seq()))
        .expect("copy succeeds");
    let fewer = k.snapshot();
    vstream
        .copy(SYS, &doc2(), vp(1, 1), &specs, AsOf::Typed(k.current_seq()))
        .expect("copy succeeds");
    let more = k.snapshot();
    assert_eq!(fewer.world().m5().content_ispans(&doc2()).len(), 32);
    assert_eq!(more.world().m5().content_ispans(&doc2()).len(), 64);
    assert_eq!(more.world().m5().link_ispans(&doc2()).len(), 0);

    let d = doc2();
    let region = [vspan(1, 1, 64)];
    let heap_of = |snap: &Snapshot<World>, a: &Address| -> u64 {
        let (answer, bytes) =
            heap_bytes(|| addressably_discoverable_from_on(snap, a, &d, &region, None, &every_home));
        assert_eq!(
            answer,
            Ok(DiscoverablePage { val: false, next: None }),
            "{a:?}: every pair is tested, and none touches"
        );
        bytes
    };
    let narrow_added = heap_of(&more, &narrow) - heap_of(&fewer, &narrow);
    let wide_added = heap_of(&more, &wide) - heap_of(&fewer, &wide);
    assert_eq!(
        wide_added, narrow_added,
        "thirty-two ispans more cost the same heap whatever the coverage they meet"
    );
}

/// §5 — A PAGE READS NO ISPAN PAST THE ONE THAT ENDS IT: each read sizes
/// its page off the link's own count before an ispan is read, and its walk
/// stops at the ispan past the page. No verdict shows it — a read that
/// resolved the whole surface and cut its page afterwards answers the same
/// page. The heap shows it: over doc2 at two ispan counts past the budget,
/// each read's first page costs the same heap bytes at both, and the
/// `MAX − 1` ispans `more` adds are never read.
#[test]
fn a_pointwise_page_reads_no_ispan_past_the_one_that_ends_it() {
    let k = kernel();
    seed_content(&k, &doc1(), 1);
    let store = LinkWriter::new(&k, &EVERYONE);
    // Homed, and so seated, in doc1, so doc2's ispans are its content alone.
    let e1 = link(&store, &doc1(), &[ca(1)], &[ca(101)]); // touches every ispan of doc2
    let nowhere = link(&store, &doc1(), &[ca(102)], &[ca(103)]);
    let (fewer, more) = doc2_past_the_ispan_budget_at_two_ispan_counts(&k);
    let d = doc2();
    let region = [vspan(1, 1, 2 * MAX)];
    let project_heap = |snap: &Snapshot<World>| -> u64 {
        let (page, bytes) = settled_heap_bytes(|| project_on(snap, &e1, FROM, &d, &region, None, &every_home));
        let page = page.expect("a first page");
        assert_eq!((page.set, page.next.map(|next| next.at)), (SpanSet::singleton(vspan(1, 1, MAX)), Some(n(MAX + 1))));
        bytes
    };
    assert_eq!(project_heap(&more), project_heap(&fewer), "a projection's page reads its own ispans alone");
    let discoverable_heap = |snap: &Snapshot<World>| -> u64 {
        let (page, bytes) =
            settled_heap_bytes(|| addressably_discoverable_from_on(snap, &nowhere, &d, &region, None, &every_home));
        assert_eq!(page.map(|page| (page.val, page.next.map(|next| next.at))), Ok((false, Some(n(MAX + 1)))));
        bytes
    };
    assert_eq!(discoverable_heap(&more), discoverable_heap(&fewer), "a discoverability page lifts its own ispans alone");
}

/// The ispans a kernel's doc2 arranges, owned: what a cell compares a page
/// set against.
#[allow(dead_code)]
fn arranged(snap: &Snapshot<World>) -> Vec<Ispan> {
    snap.world().m5().content_ispans(&doc2()).map(|ispan| ispan.to_ispan()).collect()
}

/// A natural as the suite's small counts are compared.
#[allow(dead_code)]
fn small(nat: &Nat) -> u32 {
    u32::try_from(nat).expect("a small count")
}
