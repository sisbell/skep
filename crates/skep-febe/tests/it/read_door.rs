//! THE READ PATH'S use of the one predicate, pinned at the engine-free seam
//! `common`'s readability fixture gives it (PUB round 2, lane 3.3; PUB-6.1,
//! PUB-6.4, PUB-6.6, PUB-6.8, PUB-6.12, PUB-6.13, PUB-8.46).
//!
//! Seven claims, all of them disclosure claims, and each a separate rule,
//! and an eighth that is none:
//!
//! 1. the DOC-ARGUMENT CONSULT — the first unreadable NAMED document of a
//!    read answers WITHHELD naming itself, ahead of every other validation;
//! 2. the LINK-ADDRESS ABSENCE RULE — a link homed in an unreadable document
//!    reads as `⊥`, exactly as a never-deposited address, never as ⟨⟩ and
//!    never as a refusal that would confirm the link exists;
//! 3. the RESULT-SET FILTER — a read whose arguments are all readable still
//!    drops each RESULT the caller may not read, at its identity;
//! 4. the WITHHELD ITEM — a delivery masks per ISPAN, in place, so an
//!    unreadable origin costs its positions and not its neighbours';
//! 5. the GUEST — a session resolving to no principal is MASKED, not gated;
//! 6. beneath all five, WHICH PREDICATE ANSWERS — the world's own where a
//!    front door supplies none, the supplied one OVERRIDING it where it does;
//! 7. and THE LIST READS — each address of a `read_link` or `doc_metadata`
//!    list answered in its place as a read of it alone answers, the absence
//!    rule and the consult judged one an entry, and a `read_link` list held
//!    to the delivery budget on the spans its link values carry;
//! 8. WHAT A DELIVERY MAY WEIGH — by position and by identity alike, a read
//!    past the bytes an answer may weigh, or past the positions, is refused
//!    whole saying what fits, its first position let in, and a value longer
//!    than the reader wants is given by its length (ENG-2325, ENG-2340).
//!
//! The write path's use of the same predicate is `write_door.rs`.
//!
//! Three words, three concepts, each the corpus's: a DOCUMENT is unreadable
//! (PUB-6.1), a REQUEST is refused, an ANSWER is withheld.

use crate::common;

use common::*;
use skep_content::Val;
use skep_febe::{
    consult_entries, consult_read, enc, validate, Address, AskedIspan, CompareGoOn, CompareRegion, Deposit, DeliveryItem, Disposition,
    DocumentMetadata, EditionClaim, FaultSite, Flagged, FourSet, GoOn, IItem, IValue, LineNumbers, LinkRead, Op, OpKind, OperandGoOn, RegionSpec, RejectCode,
    Rejection, Response, SessionId, SlotArg, SlotSpec, Span, SpanSet, Spec, Tumbler, View, FROM, TO,
};
use skep_retrieval::{CompareReport, MAX_DELIVERY_ITEMS};

/// One link whose endsets cover `covered`'s content, homed in `home` — the
/// shape both the absence rule and the result-set filter turn on, since the
/// coverage decides which region index it stabs and the HOME decides who may
/// see it.
fn link_over(fx: &Fixture, home: &Address, covered: &Address) -> Address {
    link_from(fx, home, covered, 1)
}

/// [`link_over`], its FROM at `covered`'s position `from`.
fn link_from(fx: &Fixture, home: &Address, covered: &Address, from: u32) -> Address {
    make_link(
        fx,
        home,
        vec![vspec(covered, from, 1)], // populated
        SlotArg::Addrs(vec![]),        // ⟨⟩
        vec![vspec(covered, 3, 1)],
    )
}

/// The link USER's MAKELINK of these three slots mints in `home`.
fn make_link(
    fx: &Fixture,
    home: &Address,
    from: impl Into<SlotArg>,
    to: impl Into<SlotArg>,
    ty: impl Into<SlotArg>,
) -> Address {
    ack_addr(ex(&fx.febe, fx.user, link_op(home, from, to, ty))).0
}

/// The readability fixture's link pair. Four same-typed addresses, NAMED
/// rather than positional: a tuple of four `Address`es is the swap this file
/// would not notice.
struct LinkPair {
    /// The readable document both links' endsets cover, and `readable_l`'s home.
    readable_doc: Address,
    /// The home the stranger may not read — `unreadable_l`'s.
    unreadable_doc: Address,
    /// Homed in `unreadable_doc`: the link only the home rule removes.
    unreadable_l: Address,
    /// Homed in `readable_doc`: the link that survives every filter.
    readable_l: Address,
}

/// Two links over ONE readable document's content, distinguished by nothing
/// but their HOME, so only the result-set filter (PUB-6.13) can tell them
/// apart — the query, the census, the window, the lineage probe and the
/// orphan preview all reach both.
///
/// The unreadable home is created FIRST, so `unreadable_l` sorts BEFORE
/// `readable_l`: a link is minted in its home's link subspace, so the homes'
/// address order is the links'. That is what lets a window of one distinguish
/// a rule applied before the slice from one applied after (PUB-6.14) — and
/// the fixture asserts its own premise rather than depending on it silently.
fn two_links_over_one_document(fx: &Fixture, unreadable: &Unreadable) -> LinkPair {
    let unreadable_doc = create_doc(fx);
    let readable_doc = create_doc(fx);
    insert3(fx, &readable_doc);
    let unreadable_l = link_over(fx, &unreadable_doc, &readable_doc);
    let readable_l = link_over(fx, &readable_doc, &readable_doc);
    assert!(unreadable_l < readable_l, "the unreadable home's link must sort first");
    unreadable.lock().expect("no poisoning").push(unreadable_doc.clone());
    LinkPair { readable_doc, unreadable_doc, unreadable_l, readable_l }
}

// ────────────────────── 1. the doc-argument consult ─────────────────────────

/// PUB-6.12 / PUB-6.4: the FIRST unreadable NAMED document of a read, in
/// declaration order, answers WITHHELD naming itself — `reorder`, `site.addr`
/// that document, no `detail` — and the OWNER, for whom the same documents
/// are readable, is answered. Across an op's lists in declaration order, and
/// within a list by index.
#[test]
fn a_read_is_withheld_naming_its_first_unreadable_document() {
    let (fx, unreadable) = setup_with_unreadable();
    let d1 = filled_doc(&fx);
    let d2 = filled_doc(&fx);
    unreadable.lock().expect("no poisoning").extend([d1.clone(), d2.clone()]);
    let other = fx.febe.open_session(OTHER);
    let first_span = || vspan(1, 1, 1);

    // (op, the document the answer must name)
    let cases: Vec<(Op, &Address)> = vec![
        (Op::RetrieveDocVSpan { doc: d1.clone() }, &d1),
        (Op::RetrieveDocVSpanSet { doc: d1.clone() }, &d1),
        (Op::LineNumbers { doc: d1.clone(), positions: vec![vp(1, 1)], lines: vec![nat(1)] }, &d1),
        (Op::ShowOrigin { doc: d1.clone(), span: first_span() }, &d1),
        // Two named documents: the first DECLARED one speaks, either way round.
        (Op::ShowDeletions { d_a: d1.clone(), d_b: d2.clone() }, &d1),
        (Op::ShowDeletions { d_a: d2.clone(), d_b: d1.clone() }, &d2),
        // Across an op's lists: rho1's regions before rho2's.
        (
            Op::Compare {
                rho1: vec![RegionSpec { doc: d2.clone(), spans: vec![first_span()] }.into()],
                rho2: vec![RegionSpec { doc: d1.clone(), spans: vec![first_span()] }.into()],
                cur: None,
            },
            &d2,
        ),
        // A region read as named is consulted as a floating one is: the
        // flag picks an arrangement, never the document's gate.
        (
            Op::Compare {
                rho1: vec![CompareRegion {
                    region: RegionSpec { doc: d1.clone(), spans: vec![first_span()] },
                    own: true,
                }],
                rho2: vec![RegionSpec { doc: d2.clone(), spans: vec![first_span()] }.into()],
                cur: None,
            },
            &d1,
        ),
        // Within a list, by index.
        (
            Op::RetrieveV {
                specs: vec![
                    Spec { doc: d2.clone(), span: first_span() },
                    Spec { doc: d1.clone(), span: first_span() },
                ],
                longest_value: None,
            },
            &d2,
        ),
        (
            Op::FindDocsContaining {
                regions: vec![
                    RegionSpec { doc: d2.clone(), spans: vec![first_span()] },
                    RegionSpec { doc: d1.clone(), spans: vec![first_span()] },
                ],
            },
            &d2,
        ),
        // The region family's `d`.
        (Op::Image { d: d1.clone(), region: vec![first_span()], own: false, cur: None }, &d1),
        (Op::Image { d: d1.clone(), region: vec![first_span()], own: true, cur: None }, &d1),
        (Op::FindLinksV { d: d1.clone(), region: vec![first_span()] }, &d1),
        (Op::CountV { d: d1.clone(), region: vec![first_span()] }, &d1),
        (Op::WindowV { d: d1.clone(), region: vec![first_span()], cur: None, n: 1, values: false }, &d1),
        (Op::RetrieveEndsets { d: d1.clone(), region: vec![first_span()] }, &d1),
        (Op::DeleteOrphans { d: d1.clone(), p: vp(1, 1), width: nat(1) }, &d1),
        // The edition lookup takes its document: the H1 row (PUB-8.46).
        (Op::EditionClaims { target: d2.clone() }, &d2),
    ];
    for (op, named) in cases {
        let kind = op.kind();
        assert_withheld(ex(&fx.febe, other, op), kind, named);
    }
    // The metadata list answers the same refusal in the document's own
    // entry's place (PUB-8.12): the list is answered.
    assert_withheld_entry(sole_doc(ex(&fx.febe, other, Op::DocMetadata { docs: vec![d1.clone()] })), &d1);

    // The consult is per principal: the owner reads its own documents.
    let (set, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpan { doc: d1 }));
    assert_ne!(set, SpanSet::empty());
}

/// PUB-6.49's second front door: a transport answering a HISTORICAL read runs
/// the consult itself, over the head's predicate, before any reconstruction —
/// and what it runs is `consult_read`, the function `execute` ispans. Called
/// directly with the predicate this front door answers the stranger through,
/// it refuses exactly as `execute` does, every field of the rejection alike,
/// and admits exactly what `execute` answers — so one request has one verdict
/// at either front door.
#[test]
fn a_transport_running_the_consult_itself_gets_the_verdict_execute_gives() {
    let (fx, unreadable) = setup_with_unreadable();
    let readable_doc = filled_doc(&fx);
    let unreadable_doc = unreadable_doc(&fx, &unreadable);
    let other = fx.febe.open_session(OTHER);
    // The predicate the front door answers the stranger through, spelled for
    // a caller that holds no front door.
    let unreadable_to_other = unreadable.lock().expect("no poisoning").clone();
    let readable = |doc: &Address| !unreadable_to_other.contains(doc);

    let refused = Op::ShowDeletions { d_a: readable_doc.clone(), d_b: unreadable_doc.clone() };
    let direct = consult_read(&refused, &readable).expect_err("`d_b` is unreadable");
    assert_eq!(
        direct,
        rejected(ex(&fx.febe, other, refused)),
        "one request, one verdict — whichever front door runs the consult"
    );
    assert_withheld(Response::Rejected(direct), OpKind::ShowDeletions, &unreadable_doc);

    let admitted = Op::RetrieveDocVSpan { doc: readable_doc.clone() };
    assert!(consult_read(&admitted, &readable).is_ok(), "a readable argument passes");
    let (set, _) = spanset(ex(&fx.febe, other, admitted));
    assert_ne!(set, SpanSet::empty(), "…and `execute` answers it");
}

/// PUB-6.12's ORDER: the consult runs before any other validation, so a
/// private document never reaches a refusal that would describe it. The OWNER
/// meets the span fault — which is what proves the fixture's span really is
/// faulty — and the stranger meets the consult instead.
#[test]
fn the_doc_argument_consult_speaks_before_any_other_validation() {
    let (fx, d) = setup_with_unreadable_doc();
    let other = fx.febe.open_session(OTHER);
    // Too shallow to be a V-span (#start ≥ 2): M6 faults it.
    let shallow = || {
        Span::new(
            Tumbler::new([nat(5)]).expect("nonempty"),
            Tumbler::new([nat(1)]).expect("nonempty"),
        )
        .expect("a well-formed span")
    };

    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::RetrieveV { specs: vec![Spec { doc: d.clone(), span: shallow() }], longest_value: None },
    ));
    assert_eq!(rej.code, RejectCode::MalformedSpan, "the fixture's span is genuinely faulty");

    assert_withheld(
        ex(
            &fx.febe,
            other,
            Op::RetrieveV { specs: vec![Spec { doc: d.clone(), span: shallow() }], longest_value: None },
        ),
        OpKind::RetrieveV,
        &d,
    );
}

/// PUB-6.8, the dual row: `project` and `discoverable_from` name the DOCUMENT
/// `d`, never the link `a`. An unreadable `d` is withheld naming `d`; a link
/// homed in an unreadable document takes M8's own ABSENCE answer — `NotALink`
/// from both — and never a withheld, which would confirm the link exists.
///
/// The two absence answers are alike, and the contrast row below is what
/// makes that visible: each op answers an unreadable home exactly as it
/// answers an address NO LINK OCCUPIES, which is what PUB-6.6's table
/// requires (`not_a_link` at both), so neither answer tells this caller
/// whether a link sits at the address.
#[test]
fn the_dual_row_consults_the_document_and_never_the_link() {
    let (fx, unreadable) = setup_with_unreadable();
    let home = filled_doc(&fx);
    let link = link_over(&fx, &home, &home);
    let target = unreadable_doc(&fx, &unreadable);
    let other = fx.febe.open_session(OTHER);

    assert_withheld(
        ex(&fx.febe, other, Op::Project { a: link.clone(), slot: FROM, d: target.clone(), region: whole_content(), cur: None }),
        OpKind::Project,
        &target,
    );
    assert_withheld(
        ex(&fx.febe, other, Op::DiscoverableFrom { a: link.clone(), d: target.clone(), region: whole_surface(), cur: None }),
        OpKind::DiscoverableFrom,
        &target,
    );

    // The LINK's home unreadable, `d` readable: the link is ABSENT to this
    // caller (PUB-6.6) — `project` and `discoverable_from` each answer
    // `NotALink`, exactly as an address naming no link (the contrast row
    // below). Never a WITHHELD, which would confirm the link is there.
    // The link covers `d`'s OWN content, so a door that stopped threading the
    // predicate would hand this caller the very positions of a document it may
    // read that a link it may not see points at.
    let d = filled_doc(&fx);
    let over_d = link_over(&fx, &home, &d);
    // The owner's answers first, so the stranger's below are the absence rule
    // and not an empty world.
    let (mine, _) =
        spanset(ex(&fx.febe, fx.user, Op::Project { a: over_d.clone(), slot: FROM, d: d.clone(), region: whole_content(), cur: None }));
    assert_ne!(mine, SpanSet::empty(), "the link really does project into `d`");
    assert!(bool_val(ex(&fx.febe, fx.user, Op::DiscoverableFrom { a: over_d.clone(), d: d.clone(), region: whole_surface(), cur: None })));

    unreadable.lock().expect("no poisoning").push(home);

    let rej =
        rejected(ex(&fx.febe, other, Op::Project { a: over_d.clone(), slot: FROM, d: d.clone(), region: whole_content(), cur: None }));
    assert_eq!(
        rej.code,
        RejectCode::NotALink,
        "absent, exactly as an address naming no link: {rej}"
    );
    // The CONTRAST that makes the rule legible: an address NO LINK OCCUPIES
    // answers `NotALink`, and the draft-homed link below answers the SAME —
    // PUB-6.6's table pins `not_a_link` for this op, so a `false` here would
    // tell this caller that a link occupies the address.
    assert_eq!(
        rejected(ex(&fx.febe, other, Op::DiscoverableFrom { a: d.clone(), d: d.clone(), region: whole_surface(), cur: None })).code,
        RejectCode::NotALink,
        "an unoccupied address is the answer a draft-homed link must match"
    );
    let rej = rejected(ex(&fx.febe, other, Op::DiscoverableFrom { a: over_d, d, region: whole_surface(), cur: None }));
    assert_eq!(
        rej.code,
        RejectCode::NotALink,
        "absent, exactly as an address naming no link: {rej}"
    );
}

/// A never-deposited address in `doc`'s own LINK subspace — `doc.0.2.99` —
/// the "address no link occupies" whose answer PUB-6.6 makes an unreadable
/// home's answer match.
fn unoccupied_link_address(doc: &Address) -> Address {
    let comps = doc.tumbler().iter().cloned().chain([nat(0), nat(2), nat(99)]);
    validate(Tumbler::new(comps).expect("nonempty")).expect("a T4-valid link address")
}

/// PUB-6.6's table row for `discoverable_from`, pinned as the rule states
/// it: to ONE caller, over ONE readable `d`, a link homed in a document the
/// caller may not read and an address no link occupies answer the SAME
/// rejection code — `NotALink` — so the answer never tells a guest that a
/// draft's link sits at an address. The addressable half stands beside it:
/// a RETRACTED link in a home the caller may read is present to them, so it
/// still answers `false`, an answer and not a rejection.
#[test]
fn discoverable_from_answers_an_unreadable_home_exactly_as_an_unoccupied_address() {
    let (fx, unreadable) = setup_with_unreadable();
    let d = filled_doc(&fx);
    let home = filled_doc(&fx);
    // Homed where the stranger may not read, reaching into `d`'s content:
    // discoverable from `d` in truth, which the owner's answer proves.
    let unreadable_l = link_over(&fx, &home, &d);
    // Homed in `d` itself, which the stranger may read — and then RETRACTED.
    let retracted = link_over(&fx, &d, &d);
    ack_addr(ex(&fx.febe, fx.user, Op::Nullify { home: d.clone(), target: retracted.clone() }));
    let unoccupied = unoccupied_link_address(&d);
    unreadable.lock().expect("no poisoning").push(home);
    let other = fx.febe.open_session(OTHER);

    assert!(
        bool_val(ex(
            &fx.febe,
            fx.user,
            Op::DiscoverableFrom { a: unreadable_l.clone(), d: d.clone(), region: whole_surface(), cur: None }
        )),
        "to its owner the link is discoverable from `d`"
    );

    let code_for = |a: &Address| {
        rejected(ex(&fx.febe, other, Op::DiscoverableFrom { a: a.clone(), d: d.clone(), region: whole_surface(), cur: None })).code
    };
    assert_eq!(code_for(&unoccupied), RejectCode::NotALink, "an address no link occupies");
    assert_eq!(
        code_for(&unreadable_l),
        code_for(&unoccupied),
        "a link homed where the caller cannot read answers exactly as an address no link occupies"
    );
    assert!(
        !bool_val(ex(&fx.febe, other, Op::DiscoverableFrom { a: retracted, d, region: whole_surface(), cur: None })),
        "a retracted link in a readable home is present and not active: `false`, not a rejection"
    );
}

/// PUB-6.12: a read that names no DOCUMENT has nothing to withhold — the FTT
/// descriptor family (a `home` constraint is not a named document), the raw
/// link reads (link-address ABSENCE, PUB-6.6), the lineage probes (probe keys)
/// and the two namespace reads. Every document in this world is unreadable to
/// this caller and each of the nine is still answered.
#[test]
fn a_read_naming_no_document_is_never_withheld() {
    let (fx, unreadable) = setup_with_unreadable();
    let d = filled_doc(&fx);
    let link = link_over(&fx, &d, &d);
    unreadable.lock().expect("no poisoning").push(d.clone());
    let other = fx.febe.open_session(OTHER);
    let q = || homed_in(&d);

    for op in vec![
        Op::FindLinksFtt { q: q() },
        Op::CountFtt { q: q() },
        Op::WindowFtt { q: q(), cur: None, n: 1, values: false },
        Op::ReadLink { links: vec![link.clone()] },
        Op::FollowLink { a: link.clone(), slot: FROM },
        Op::InClaims { y: link.clone(), view: View::Active },
        Op::OutClaims { x: link, view: View::Active },
        Op::NextAccountPrefix { parent: node1() },
        Op::PrincipalPrefix { id: USER },
    ] {
        let kind = op.kind();
        if let Response::Rejected(rej) = ex(&fx.febe, other, op) {
            assert_ne!(rej.code, RejectCode::Withheld, "{kind:?} names no document to withhold");
        }
    }
}

// ───────────────────── 2. the link-address absence rule ─────────────────────

/// PUB-6.6 on the READ side, the twin of the write door's rule: a link homed
/// in a document the caller may not read reads as `⊥` — `None` from READLINK,
/// `Err(Invalid)` from FOLLOWLINK — exactly as a never-deposited address, and
/// never ⟨⟩, which is a PRESENT link's empty slot and an ANSWER. The absence
/// is an answer too, never a rejection that would confirm the link exists.
#[test]
fn a_link_homed_in_an_unreadable_document_reads_as_absent() {
    let (fx, unreadable) = setup_with_unreadable();
    let home = filled_doc(&fx);
    let link = link_over(&fx, &home, &home);
    let other = fx.febe.open_session(OTHER);

    // Readable home: a value, a populated slot, and an EMPTY slot that is an
    // answer rather than an absence.
    assert!(link_value(ex(&fx.febe, other, Op::ReadLink { links: vec![link.clone()] })).is_some());
    assert_ne!(
        follow(ex(&fx.febe, other, Op::FollowLink { a: link.clone(), slot: FROM }))
            .expect("a present link's populated slot"),
        SpanSet::empty()
    );
    assert_eq!(
        follow(ex(&fx.febe, other, Op::FollowLink { a: link.clone(), slot: TO }))
            .expect("⟨⟩ is an ANSWER: a present link's empty slot"),
        SpanSet::empty()
    );

    unreadable.lock().expect("no poisoning").push(home);

    assert!(
        link_value(ex(&fx.febe, other, Op::ReadLink { links: vec![link.clone()] })).is_none(),
        "a link homed in an unreadable document reads as ⊥, never as its value"
    );
    assert!(
        follow(ex(&fx.febe, other, Op::FollowLink { a: link.clone(), slot: TO })).is_err(),
        "⊥, never ⟨⟩: an unreadable home is an absence, not an empty slot"
    );
    assert!(
        follow(ex(&fx.febe, other, Op::FollowLink { a: link.clone(), slot: FROM })).is_err(),
        "the populated slot is absent too — the whole link is ⊥"
    );
    assert!(
        matches!(
            ex(&fx.febe, other, Op::ReadLink { links: vec![link.clone()] }),
            Response::LinkValue { .. }
        ),
        "absence is an ANSWER, not a rejection"
    );

    // The owner still reads it: the rule is per principal.
    assert!(link_value(ex(&fx.febe, fx.user, Op::ReadLink { links: vec![link] })).is_some());
}

// ────────────────────────── 3. the result-set filter ────────────────────────

/// PUB-6.13, the RESULT-SET rule — which is not the consult: a read whose
/// named arguments are all readable still drops each RESULT whose HOME the
/// caller cannot read. A link homed in an unreadable draft covers the readable
/// document's content, so it stabs the region index either way; only the filter
/// removes it.
#[test]
fn link_discovery_drops_links_homed_where_the_caller_cannot_read() {
    let (fx, unreadable) = setup_with_unreadable();
    let LinkPair { readable_doc, unreadable_doc, unreadable_l, readable_l } =
        two_links_over_one_document(&fx, &unreadable);
    let other = fx.febe.open_session(OTHER);
    let region = || vec![vspan(1, 1, 3)];

    let mine = addrs(ex(&fx.febe, fx.user, Op::FindLinksV { d: readable_doc.clone(), region: region() }));
    assert!(mine.contains(&unreadable_l) && mine.contains(&readable_l), "the owner reads both homes");
    let theirs = addrs(ex(&fx.febe, other, Op::FindLinksV { d: readable_doc.clone(), region: region() }));
    assert!(theirs.contains(&readable_l), "a link homed where the caller reads survives");
    assert!(!theirs.contains(&unreadable_l), "a link homed in an unreadable document is dropped");

    // The census counts what the caller may see, by the same rule.
    assert_eq!(count(ex(&fx.febe, fx.user, Op::CountV { d: readable_doc.clone(), region: region() })), 2);
    assert_eq!(count(ex(&fx.febe, other, Op::CountV { d: readable_doc.clone(), region: region() })), 1);

    // The count by home: a row per home the caller may read, in address
    // order, and none for the home it may not — a link homed there is
    // neither counted nor paid for, the home passed on one test (the heap
    // law is the discovery suite's). The owner's budget of one is filled by
    // the first home; the stranger's first home is passed ahead of its
    // budget, so its one row is the readable home's.
    let by_home = |session, n: usize| match ex(
        &fx.febe,
        session,
        Op::CountVByHome { d: readable_doc.clone(), region: region(), n, except: vec![] },
    ) {
        Response::Homes { homes, exhausted, .. } => (homes, exhausted),
        other => panic!("expected Homes, got {other:?}"),
    };
    assert_eq!(
        by_home(fx.user, 64),
        (vec![(unreadable_doc.clone(), 1), (readable_doc.clone(), 1)], true),
        "the owner's two homes, one link each"
    );
    assert_eq!(by_home(other, 64), (vec![(readable_doc.clone(), 1)], true), "the stranger's one");
    assert_eq!(by_home(fx.user, 1), (vec![(unreadable_doc.clone(), 1)], false));
    assert_eq!(by_home(other, 1), (vec![(readable_doc.clone(), 1)], false));

    // The window applies the rule BEFORE its slice (PUB-6.14), so a window of
    // one returns the link this caller may see rather than an empty batch.
    let w = page(ex(
        &fx.febe,
        other,
        Op::WindowV { d: readable_doc.clone(), region: region(), cur: None, n: 1, values: false },
    ));
    assert_eq!(w.batch, vec![readable_l.clone()]);

    // The retracted-links read (the link-sets design §7, lane 7) filters at
    // the LINK's home like the rest: a link homed where the caller cannot
    // read is neither a row nor paid for, retracted or not — the owner's
    // rows are both links, the stranger's the readable one, each at its own
    // position and none retracted.
    let history = |session, cur: Option<Address>, n: usize| match ex(
        &fx.febe,
        session,
        Op::FindLinksVHistory { d: readable_doc.clone(), region: region(), cur, n },
    ) {
        Response::Links { links, next, exhausted, .. } => (links, next, exhausted),
        other => panic!("expected Links, got {other:?}"),
    };
    let (rows, _, exhausted) = history(fx.user, None, 64);
    assert_eq!(rows.iter().map(|r| r.a.clone()).collect::<Vec<_>>(), vec![unreadable_l.clone(), readable_l.clone()]);
    assert!(rows.iter().all(|r| r.at.is_some() && r.retracted_at.is_none()) && exhausted);
    let (rows, next, _) = history(other, None, 1);
    assert_eq!(rows.iter().map(|r| r.a.clone()).collect::<Vec<_>>(), vec![readable_l.clone()], "the rule before the slice");
    assert_eq!(next, Some(readable_l.clone()));

    // THE RETRACTION HOMED WHERE THE CALLER CANNOT READ (the owner's ruling
    // B (4), 2026-10-28; PUB-6.47): the owner retracts the readable link
    // FROM the unreadable draft. The stranger's row for the link still
    // carries the retraction's POSITION — class-invariant, as the feed's
    // straddle shows it — and no address under the unreadable draft leaves
    // the read; `find_links_v` drops the link, retracted, where this read
    // keeps it as a row.
    let (retraction, retracted_at) = ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Nullify { home: unreadable_doc.clone(), target: readable_l.clone() },
    ));
    assert_eq!(skep_address::document_of(&retraction), Some(unreadable_doc.clone()), "homed in the draft");
    let (rows, _, _) = history(other, None, 64);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].a, readable_l);
    assert_eq!(rows[0].retracted_at, Some(retracted_at), "the position crosses to a reader who may not read its home");
    assert!(rows.iter().all(|r| skep_address::document_of(&r.a) != Some(unreadable_doc.clone())), "no address of the draft");
    assert!(!addrs(ex(&fx.febe, other, Op::FindLinksV { d: readable_doc.clone(), region: region() })).contains(&readable_l));
    let (rows, _, _) = history(fx.user, None, 64);
    assert_eq!(rows.iter().map(|r| (r.a.clone(), r.retracted_at)).collect::<Vec<_>>(), vec![(unreadable_l, None), (readable_l, Some(retracted_at))]);
}

/// PUB-6.13 on RETRIEVEENDSETS: its answer withholds link identity and
/// collapses value-identical endsets, so two links drawn alike are one pair
/// to every caller and a dropped link would be invisible in it. Two links
/// whose FROM slots DIFFER are two pairs; the one homed where the caller
/// cannot read contributes none, or a stranger is handed where a private
/// draft's link points.
#[test]
fn retrieve_endsets_drops_the_pairs_of_a_link_homed_where_the_caller_cannot_read() {
    let (fx, unreadable) = setup_with_unreadable();
    let unreadable_doc = create_doc(&fx);
    let readable_doc = filled_doc(&fx);
    // FROM at position `from`, TYPE shared — so the TYPE pairs collapse into
    // one and the FROM pairs are the witnesses.
    let from_pair = |link: &Address| {
        let value = link_value(ex(&fx.febe, fx.user, Op::ReadLink { links: vec![link.clone()] }))
            .expect("a resident link reads back");
        (FROM, value.from_slot().clone())
    };
    let unreadable_pair = from_pair(&link_from(&fx, &unreadable_doc, &readable_doc, 1));
    let readable_pair = from_pair(&link_from(&fx, &readable_doc, &readable_doc, 2));
    assert_ne!(unreadable_pair, readable_pair, "premise: distinct values, so neither collapses");
    unreadable.lock().expect("no poisoning").push(unreadable_doc);
    let other = fx.febe.open_session(OTHER);
    let read = |session| {
        endsets(ex(
            &fx.febe,
            session,
            Op::RetrieveEndsets { d: readable_doc.clone(), region: vec![vspan(1, 1, 3)] },
        ))
    };

    let mine = read(fx.user);
    assert!(
        mine.contains(&unreadable_pair) && mine.contains(&readable_pair),
        "the owner reads both homes: {mine:?}"
    );
    let theirs = read(other);
    assert!(
        theirs.contains(&readable_pair),
        "a link homed where the caller reads contributes its pair"
    );
    assert!(
        !theirs.contains(&unreadable_pair),
        "a link homed where the caller cannot read contributes none: {theirs:?}"
    );
}

/// PUB-6.13 on the reads that name NO document: the descriptor's `home` slot
/// is a coverage constraint and not a doc-argument (PUB-6.12), so the consult
/// never fires and the result-set filter is the ONLY thing between a caller
/// and every link in the store. All three read-outs are filtered, the census
/// counts the set the enumeration returns, and the window skips a refused link
/// rather than counting it against `n`.
#[test]
fn the_descriptor_family_drops_links_homed_where_the_caller_cannot_read() {
    let (fx, unreadable) = setup_with_unreadable();
    let LinkPair { readable_doc, unreadable_l, readable_l, .. } =
        two_links_over_one_document(&fx, &unreadable);
    let other = fx.febe.open_session(OTHER);
    let q = || FourSet { from: SlotSpec::Spans(enc([&readable_doc])), ..FourSet::any() };

    let mine = addrs(ex(&fx.febe, fx.user, Op::FindLinksFtt { q: q() }));
    assert!(mine.contains(&unreadable_l) && mine.contains(&readable_l), "the owner reads both homes");
    let theirs = addrs(ex(&fx.febe, other, Op::FindLinksFtt { q: q() }));
    assert_eq!(theirs, vec![readable_l.clone()], "only the link homed where the caller reads");

    assert_eq!(count(ex(&fx.febe, fx.user, Op::CountFtt { q: q() })), mine.len());
    assert_eq!(
        count(ex(&fx.febe, other, Op::CountFtt { q: q() })),
        theirs.len(),
        "the census counts the set the enumeration returns"
    );

    let w = page(ex(&fx.febe, other, Op::WindowFtt { q: q(), cur: None, n: 1, values: false }));
    assert_eq!(
        w.batch,
        vec![readable_l],
        "the link homed where the caller cannot read is skipped, not counted against n"
    );
}

/// PUB-6.12 and PUB-6.13 in one read, on BOTH lineage probes: each CLAIM is
/// dropped at its own home, while the probe KEY takes no rule — every key
/// below is itself homed where this caller cannot read, and every probe is
/// still ANSWERED. So a stranger probing a link it may not see learns the
/// claims living in documents it may read, and none of the others.
#[test]
fn supersession_claims_are_dropped_at_their_home_while_the_probe_key_takes_no_rule() {
    let (fx, unreadable) = setup_with_unreadable();
    let LinkPair { readable_doc, unreadable_doc, unreadable_l, readable_l } =
        two_links_over_one_document(&fx, &unreadable);
    // A third link in the unreadable home, so BOTH probe keys below are homed
    // where the stranger cannot read — the KEY half of the claim, in each
    // direction rather than one.
    let third = link_over(&fx, &unreadable_doc, &readable_doc);
    let sup = |home: &Address, old: &Address, new: &Address| {
        ack_addr(ex(
            &fx.febe,
            fx.user,
            Op::AssertSup { home: home.clone(), old: old.clone(), new: new.clone() },
        ))
        .0
    };
    // THREE DISTINCT `(old, new)` PAIRS, because a `[K_sup]` claim dedups on
    // its VALUE across every home the writer can read: two homes asserting one
    // pair are one claim, so a per-home pair is what makes these three claims.
    // The readable one names both probe keys; each of the other two shares one
    // key with it and lives where the stranger cannot read.
    let readable_claim = sup(&readable_doc, &unreadable_l, &third);
    let (by_old, by_new) =
        (sup(&unreadable_doc, &unreadable_l, &readable_l), sup(&unreadable_doc, &readable_l, &third));
    let other = fx.febe.open_session(OTHER);

    for (op, unreadable_claim) in [
        (Op::InClaims { y: unreadable_l, view: View::Active }, by_old),
        (Op::OutClaims { x: third, view: View::Active }, by_new),
    ] {
        let kind = op.kind();
        let mine: Vec<Address> =
            claims(ex(&fx.febe, fx.user, op.clone())).into_iter().map(|c| c.claim).collect();
        assert_eq!(mine.len(), 2, "{kind:?}: the owner reads both homes");
        assert!(mine.contains(&readable_claim) && mine.contains(&unreadable_claim));
        let theirs: Vec<Address> =
            claims(ex(&fx.febe, other, op)).into_iter().map(|c| c.claim).collect();
        assert_eq!(
            theirs,
            vec![readable_claim.clone()],
            "{kind:?}: the claim homed where the caller cannot read is dropped — and the probe \
             was answered, its own key being homed there too"
        );
    }
}

/// PUB-6.13 on the survival preview: the orphaned set drops every link whose
/// HOME the caller may not read, at link identity — so a stranger previewing a
/// delete in a document it CAN read is not handed the addresses of links
/// living in documents it cannot. The whole of the readable document's content
/// goes, so both links lose their last witness and what is left is the home
/// rule's alone.
#[test]
fn the_orphan_preview_drops_links_homed_where_the_caller_cannot_read() {
    let (fx, unreadable) = setup_with_unreadable();
    let LinkPair { readable_doc, unreadable_l, readable_l, .. } =
        two_links_over_one_document(&fx, &unreadable);
    let other = fx.febe.open_session(OTHER);
    let whole = || Op::DeleteOrphans { d: readable_doc.clone(), p: vp(1, 1), width: nat(3) };

    let mine = orphans(ex(&fx.febe, fx.user, whole())).orphaned;
    assert!(mine.contains(&unreadable_l) && mine.contains(&readable_l), "both lose their last witness");
    let theirs = orphans(ex(&fx.febe, other, whole())).orphaned;
    assert_eq!(theirs, vec![readable_l], "the link homed where the caller cannot read is dropped");
}

/// PUB-6.13 on the container family: FINDDOCSCONTAINING drops a container the
/// caller cannot read, at its identity. Both documents hold the same element —
/// one allocated it, the other transcludes it — so only the filter
/// distinguishes them.
#[test]
fn find_docs_containing_drops_a_container_the_caller_cannot_read() {
    let (fx, unreadable) = setup_with_unreadable();
    let readable_doc = filled_doc(&fx);
    let unreadable_doc = create_doc(&fx);
    ack(ex(
        &fx.febe,
        fx.user,
        Op::Copy { doc: unreadable_doc.clone(), at: vp(1, 1), specs: vec![vspec(&readable_doc, 1, 1)], as_of: head(&fx) },
    ));
    unreadable.lock().expect("no poisoning").push(unreadable_doc.clone());
    let other = fx.febe.open_session(OTHER);
    let region = || vec![RegionSpec { doc: readable_doc.clone(), spans: vec![vspan(1, 1, 1)] }];

    let mine = addrs(ex(&fx.febe, fx.user, Op::FindDocsContaining { regions: region() }));
    assert!(mine.contains(&readable_doc) && mine.contains(&unreadable_doc), "the owner sees both containers");
    let theirs = addrs(ex(&fx.febe, other, Op::FindDocsContaining { regions: region() }));
    assert!(theirs.contains(&readable_doc));
    assert!(!theirs.contains(&unreadable_doc), "an unreadable container is dropped at its identity");
}

/// PUB-8.46 / PUB-6.13: the world answers the CLASS unfiltered, in
/// link-address order, and the DOOR keeps only the rows whose HOME the caller
/// can read — so a draft edition's claim is invisible to a stranger and listed
/// for its owner. The dropped row sits BETWEEN the two survivors, so the order
/// is a claim the answer can break: with one survivor every order is the right
/// one. The seeded rows stand for claims; nothing here asserts they are links.
#[test]
fn an_edition_claim_homed_where_the_caller_cannot_read_is_dropped() {
    let (fx, unreadable) = setup_with_unreadable();
    let target = create_doc(&fx);
    let first_home = create_doc(&fx);
    let unreadable_home = create_doc(&fx);
    let second_home = create_doc(&fx);
    unreadable.lock().expect("no poisoning").push(unreadable_home.clone());
    let row = |home: &Address| EditionClaim {
        claim: home.clone(),
        home: home.clone(),
        to: enc([&target]),
        active: true,
    };
    seed_edition_claims(vec![row(&first_home), row(&unreadable_home), row(&second_home)]);
    let other = fx.febe.open_session(OTHER);

    let mine = edition_claims(ex(&fx.febe, fx.user, Op::EditionClaims { target: target.clone() }));
    assert_eq!(mine.len(), 3, "the owner reads every home, so every row is listed");
    let theirs = edition_claims(ex(&fx.febe, other, Op::EditionClaims { target }));
    assert_eq!(
        theirs.iter().map(|c| c.home.clone()).collect::<Vec<_>>(),
        vec![first_home, second_home],
        "the filter drops rows between survivors and never reorders them"
    );
}

// ───────────────────────── 4. the withheld item ─────────────────────────────

/// PUB-6.41: a delivery is masked per ISPAN, IN PLACE. A document the caller
/// may read, holding one transcluded ispan from a document it may not, answers
/// a `Withheld` item naming that ORIGIN at the ispan's own position — neither
/// dropped from the delivery nor raised as a rejection — with the readable
/// content on either side of it intact. So positions are preserved, one
/// unreadable origin costs its own positions and not its neighbours', and a
/// caller must handle the arm.
#[test]
fn a_delivery_masks_an_unreadable_origin_in_place() {
    let (fx, unreadable) = setup_with_unreadable();
    let readable_doc = filled_doc(&fx);
    let unreadable_origin = filled_doc(&fx);
    // One of the unreadable origin's positions transcluded into the MIDDLE of
    // the readable document, so "at its own position" is a claim with
    // neighbours on both sides: the readable document's V-order becomes
    // [readable#1, origin#1, readable#2, readable#3].
    ack(ex(
        &fx.febe,
        fx.user,
        Op::Copy { doc: readable_doc.clone(), at: vp(1, 2), specs: vec![vspec(&unreadable_origin, 1, 1)], as_of: head(&fx) },
    ));
    unreadable.lock().expect("no poisoning").push(unreadable_origin.clone());
    let other = fx.febe.open_session(OTHER);
    let whole = || Op::RetrieveV { specs: vec![Spec { doc: readable_doc.clone(), span: vspan(1, 1, 4) }], longest_value: None };

    // The owner reads both origins: four positions in three ispans — the
    // readable document's first byte, the transcluded byte, the readable
    // document's last two — each ispan one byte-run item, nothing withheld.
    let (mine, _) = delivery(ex(&fx.febe, fx.user, whole()));
    assert_eq!(mine.len(), 3, "three ispans: {mine:?}");
    let widths = |items: &[DeliveryItem]| -> Vec<usize> {
        items
            .iter()
            .map(|item| match item {
                DeliveryItem::Bytes(run) => run.len(),
                DeliveryItem::Content(_) | DeliveryItem::Ref(_) | DeliveryItem::LongValue { .. } => 1,
                DeliveryItem::Withheld { width, .. } => usize::try_from(width).expect("small"),
            })
            .collect()
    };
    assert_eq!(widths(mine.as_slice()), [1, 1, 2], "four positions");
    assert!(
        mine.iter().all(|i| matches!(i, DeliveryItem::Bytes(_))),
        "the owner's delivery masks nothing: {mine:?}"
    );

    // The stranger reads the document and not the transcluded ispan's origin:
    // same ispans, same positions, one item replaced by the withheld arm.
    let (theirs, _) = delivery(ex(&fx.febe, other, whole()));
    assert_eq!(theirs.len(), 3, "a masked ispan is emitted, not dropped: {theirs:?}");
    assert_eq!(widths(theirs.as_slice()), [1, 1, 2], "the same four positions");
    match &theirs.as_slice()[1] {
        DeliveryItem::Withheld { origin, width } => {
            assert_eq!(origin, &unreadable_origin, "the withheld item names the ispan's ORIGIN document");
            assert_eq!(width, &nat(1), "…and the positions it stands for");
        }
        other => panic!("expected the transcluded ispan to be withheld at its own position: {other:?}"),
    }
    for (i, item) in theirs.iter().enumerate().filter(|(i, _)| *i != 1) {
        assert!(
            matches!(item, DeliveryItem::Bytes(_)),
            "ispan {i} is `readable_doc`'s own content and survives: {item:?}"
        );
    }
}

/// A line read masks per ispan, as the delivery does (PUB-6.41).
///
/// An ispan whose origin the caller may not read counts no line break and flags
/// each number it lies at or before — never a rejection, and never a number
/// the caller could not count in the delivery it is served. The readable
/// document is `a`, a line break, one line break transcluded from a document
/// the stranger may not read, then `c`.
#[test]
fn a_line_read_counts_no_line_break_of_an_unreadable_origin_and_flags_its_numbers() {
    let (fx, unreadable) = setup_with_unreadable();
    let insert = |doc: &Address, text: &[u8]| {
        ack_addr(ex(&fx.febe, fx.user, insert_op(doc, 1, text, head(&fx))));
    };
    let readable_doc = create_doc(&fx);
    insert(&readable_doc, b"a\nc");
    let unreadable_origin = create_doc(&fx);
    insert(&unreadable_origin, b"\n");
    let specs = vec![vspec(&unreadable_origin, 1, 1)];
    ack(ex(
        &fx.febe,
        fx.user,
        Op::Copy { doc: readable_doc.clone(), at: vp(1, 3), specs, as_of: head(&fx) },
    ));
    unreadable.lock().expect("no poisoning").push(unreadable_origin);
    let other = fx.febe.open_session(OTHER);
    let ask = || Op::LineNumbers {
        doc: readable_doc.clone(),
        positions: vec![vp(1, 2), vp(1, 3), vp(1, 4)],
        lines: vec![nat(2), nat(3)],
    };
    let numbers = |r: Response| match r {
        Response::LineNumbers { numbers, .. } => numbers,
        other => panic!("expected LineNumbers, got {other:?}"),
    };
    fn flagged<T>(number: T, masked: bool) -> Flagged<T> {
        Flagged { number, masked }
    }

    // The owner reads both origins: `a`, two line breaks, `c` — three lines.
    assert_eq!(
        numbers(ex(&fx.febe, fx.user, ask())),
        LineNumbers {
            positions: vec![flagged(nat(1), false), flagged(nat(2), false), flagged(nat(3), false)],
            lines: vec![Some(flagged(vp(1, 3), false)), Some(flagged(vp(1, 4), false))],
            count: flagged(nat(3), false),
        }
    );
    // The stranger is served `a`, a line break, a withheld ispan of one, `c`:
    // two lines, the transcluded line break counted nowhere, and every
    // number at or past the withheld ispan flagged.
    assert_eq!(
        numbers(ex(&fx.febe, other, ask())),
        LineNumbers {
            positions: vec![flagged(nat(1), false), flagged(nat(2), true), flagged(nat(2), true)],
            lines: vec![Some(flagged(vp(1, 3), true)), None],
            count: flagged(nat(2), true),
        }
    );
}

// ───────────────────────────────── 5. the guest ─────────────────────────────

/// §2/§6: a read resolves the session to an `Option<PrincipalId>` for the
/// PREDICATE, so a retired id is answered as the GUEST — masked, not gated.
/// The same read that answers while bound is WITHHELD after logout, and the
/// WRITE on that id is what is refused. Logout narrows the read surface; it
/// does not close it.
#[test]
fn a_retired_session_reads_as_the_guest_while_its_writes_are_refused() {
    let (fx, d) = setup_with_unreadable_doc();

    let (set, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpan { doc: d.clone() }));
    assert_ne!(set, SpanSet::empty(), "bound, and the owner: answered");

    fx.febe.close_session(fx.user);
    assert_withheld(
        ex(&fx.febe, fx.user, Op::RetrieveDocVSpan { doc: d.clone() }),
        OpKind::RetrieveDocVSpan,
        &d,
    );
    // A read naming no document is still ANSWERED on the retired id: the
    // masking is the predicate's, and the session gate is not a read's.
    let (prefix, _) = maybe_addr(ex(&fx.febe, fx.user, Op::PrincipalPrefix { id: USER }));
    assert!(prefix.is_some(), "logout narrows the read surface, it does not close it");

    let rej = rejected(ex(&fx.febe, fx.user, Op::Delete { doc: d, p: vp(1, 1), width: nat(1), as_of: head(&fx) }));
    assert_eq!(rej.code, RejectCode::Unauthenticated, "a write is gated where a read is masked");
}

// ──────────── 6. which predicate answers — the fork beneath all five ────────

/// The default front door — `OperationSurface::new` with no predicate
/// supplied, the LIVE DAEMON's configuration — answers the WORLD's own
/// `ReadableWorld::readable`. Every other test in this file supplies a
/// predicate, so this is the arm no other door test takes: a front door that
/// stopped consulting the world would serve every private draft to every
/// caller with the rest of this file green.
#[test]
fn the_worlds_own_predicate_masks_when_none_is_supplied() {
    let fx = setup(); // NO supplied predicate
    let d = filled_doc(&fx);
    seed_unreadable_world(vec![d.clone()]);
    let other = fx.febe.open_session(OTHER);

    let (set, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpan { doc: d.clone() }));
    assert_ne!(set, SpanSet::empty(), "the owner reads its own document");
    assert_withheld(
        ex(&fx.febe, other, Op::RetrieveDocVSpan { doc: d.clone() }),
        OpKind::RetrieveDocVSpan,
        &d,
    );
}

/// …and a SUPPLIED predicate OVERRIDES that world rather than narrowing it
/// (`with_read_predicate`): the historical door supplies the HEAD's predicate
/// precisely because the world it reconstructs would answer differently
/// (PUB-6.48), so a door that conjoined the two would withhold exactly what
/// `/op-at N` exists to disclose.
#[test]
fn a_supplied_predicate_overrides_the_world_rather_than_narrowing_it() {
    let (fx, unreadable) = setup_with_unreadable(); // the SUPPLIED arm
    let d = filled_doc(&fx);
    // The world refuses this document to the stranger; the supplied predicate
    // admits it — its own list stays empty.
    seed_unreadable_world(vec![d.clone()]);
    assert!(unreadable.lock().expect("no poisoning").is_empty());
    let other = fx.febe.open_session(OTHER);

    let (set, _) = spanset(ex(&fx.febe, other, Op::RetrieveDocVSpan { doc: d }));
    assert_ne!(set, SpanSet::empty(), "the supplied predicate is the whole answer");
}

/// An `image` past M8's ispan budget is answered in pages through the door,
/// never refused: the page under its own shape, the go-on naming the draft
/// and the position `doc_metadata` serves as its `arranged_at`; the
/// continuation under `Ispans`; and an image that fits under `Ispans` alone. A
/// continuation of a draft written since is refused `PageMoved`, permanent,
/// naming the document, and one naming another arrangement `BadRegion`. The
/// doc-argument consult stands ahead of both: a continuation of a document
/// the caller may not read is withheld, whatever its go-on names.
#[test]
fn an_image_past_the_ispan_budget_is_answered_in_pages_through_the_door() {
    let (fx, unreadable) = setup_with_unreadable();
    let other = fx.febe.open_session(skep_febe::PrincipalId(USER.0 + 1));
    let at_budget: u32 = 1 << 12;
    let d = fragmented_doc(&fx, at_budget);
    let image = |region: Span, cur: Option<GoOn>| {
        ex(&fx.febe, fx.user, Op::Image { d: d.clone(), region: vec![region], own: false, cur })
    };
    assert_eq!(ispans(image(vspan(1, 1, at_budget), None)).len(), at_budget as usize);

    // The draft doubled: twice the budget, every position its own ispan.
    let doubled = Op::Copy {
        doc: d.clone(),
        at: vp(1, at_budget + 1),
        specs: vec![vspec(&d, 1, at_budget)],
        as_of: head(&fx),
    };
    let copied_at = ack(ex(&fx.febe, fx.user, doubled));
    let whole = vspan(1, 1, 2 * at_budget);
    let Response::ImagePage { ispans: first, next, as_of } = image(whole, None) else {
        panic!("a region past the ispan budget answers a page");
    };
    assert_eq!(first.len(), at_budget as usize);
    assert_eq!(as_of, head(&fx));
    assert_eq!(
        next,
        GoOn { at: nat(at_budget + 1), surface: d.clone(), arranged_at: Some(copied_at) },
        "the next ordinal, the draft, and the position it last changed at"
    );
    let rest = vspan(1, at_budget + 1, at_budget);
    let second = ispans(image(rest.clone(), Some(next.clone())));
    assert_eq!(second.len(), at_budget as usize, "the rest, and no go-on");

    // Another arrangement than the draft's own is no continuation of it.
    let elsewhere = GoOn { surface: fx.account.clone(), ..next.clone() };
    let refused = rejected(image(rest.clone(), Some(elsewhere)));
    assert_eq!((refused.op, refused.code), (OpKind::Image, RejectCode::BadRegion));

    // Unreadable to another principal: withheld ahead of the continuation.
    unreadable.lock().expect("no poisoning").push(d.clone());
    let continued = Op::Image { d: d.clone(), region: vec![rest.clone()], own: false, cur: Some(next.clone()) };
    assert_withheld(ex(&fx.febe, other, continued), OpKind::Image, &d);

    // The draft written: the continuation names a state it has left.
    insert3(&fx, &d);
    let moved = rejected(image(rest, Some(next)));
    assert_eq!((moved.op, moved.code), (OpKind::Image, RejectCode::PageMoved));
    assert_eq!(moved.disposition, Disposition::Permanent);
    assert_eq!(moved.site.expect("the document rides the site").addr, Some(d));
    assert!(moved.detail.is_none());
}

/// The two pointwise reads past one page's ispans are answered in pages
/// through the door, never refused: `project` a page's footprint under its
/// own shape beside the go-on, the last under `SpanSet`, the pages' sets
/// the projection over the halves they read; `discoverable_from` a page
/// that found nothing under its own shape with the go-on alone, a region of
/// content and then link positions read a subspace at a time where one page
/// cannot hold it, `Bool` from the page that finds a touch and from the
/// last. A continuation whose region begins elsewhere is `BadRegion`, and
/// one of a draft written since `PageMoved`, permanent, naming it.
#[test]
fn the_pointwise_reads_past_a_page_are_answered_in_pages_through_the_door() {
    let fx = setup();
    let at_budget: u32 = 1 << 12;
    let d = fragmented_doc(&fx, at_budget);
    let doubled = Op::Copy { doc: d.clone(), at: vp(1, at_budget + 1), specs: vec![vspec(&d, 1, at_budget)], as_of: head(&fx) };
    let copied_at = ack(ex(&fx.febe, fx.user, doubled));
    // One link over `d`'s first address, which every odd position holds,
    // homed in `d`; and one over another document's words alone.
    let over = link_over(&fx, &d, &d);
    let elsewhere = filled_doc(&fx);
    let apart = link_over(&fx, &elsewhere, &elsewhere);
    let rest = |subspace: u32, from: u32| vspan(subspace, from, (1 << 20) - (from - 1));
    let go_on = |at: u32| GoOn { at: nat(at), surface: d.clone(), arranged_at: Some(copied_at) };

    // project: two pages of 4,096 ispans, half of each covered.
    let project = |region: Vec<Span>, cur: Option<GoOn>| ex(&fx.febe, fx.user, Op::Project { a: over.clone(), slot: 1, d: d.clone(), region, cur });
    let Response::ProjectPage { set: first, next, as_of } = project(whole_content(), None) else {
        panic!("a region past one page of ispans answers a page");
    };
    assert_eq!((first.len(), next.clone(), as_of), (at_budget as usize / 2, go_on(at_budget + 1), head(&fx)));
    let (second, _) = spanset(project(vec![rest(1, at_budget + 1)], Some(next.clone())));
    assert_eq!(second.len(), at_budget as usize / 2, "the rest, and no go-on");
    let half = |from: u32| spanset(project(vec![vspan(1, from, at_budget)], None)).0;
    assert_eq!((first, second), (half(1), half(at_budget + 1)), "each page is the projection over the ispans it read");
    let refused = rejected(project(vec![rest(1, at_budget)], Some(next.clone())));
    assert_eq!((refused.op, refused.code), (OpKind::Project, RejectCode::BadRegion), "a region that begins elsewhere");

    // discoverable_from: true at the first touch; false only after the
    // content's two pages and the link positions' one.
    let reachable = |a: &Address, region: Vec<Span>, cur: Option<GoOn>| ex(&fx.febe, fx.user, Op::DiscoverableFrom { a: a.clone(), d: d.clone(), region, cur });
    assert!(bool_val(reachable(&over, whole_surface(), None)), "found on the first page");
    let page = |r: Response| match r {
        Response::DiscoverablePage { next, .. } => next,
        other => panic!("expected a page that found nothing, got {other:?}"),
    };
    let first = page(reachable(&apart, whole_surface(), None));
    assert_eq!(first, go_on(at_budget + 1));
    let second = page(reachable(&apart, vec![rest(1, at_budget + 1), vspan(2, 1, 1 << 20)], Some(first)));
    assert_eq!(second, go_on(1), "the content read, the rest begins at the link span's own start");
    assert!(!bool_val(reachable(&apart, vec![vspan(2, 1, 1 << 20)], Some(second.clone()))), "the last page says false");
    let refused = rejected(reachable(&apart, vec![vspan(2, 2, 5)], Some(second)));
    assert_eq!((refused.op, refused.code), (OpKind::DiscoverableFrom, RejectCode::BadRegion));

    // The draft written: each continuation names a state it has left.
    insert3(&fx, &d);
    for (moved, kind) in [
        (rejected(project(vec![rest(1, at_budget + 1)], Some(next.clone()))), OpKind::Project),
        (rejected(reachable(&apart, vec![rest(1, at_budget + 1), vspan(2, 1, 1 << 20)], Some(next))), OpKind::DiscoverableFrom),
    ] {
        assert_eq!((moved.op, moved.code, moved.disposition), (kind, RejectCode::PageMoved, Disposition::Permanent));
        assert_eq!(moved.site.expect("the document rides the site").addr, Some(d.clone()));
        assert!(moved.detail.is_none());
    }
}

/// A `compare` whose operand resolves more blocks than M6's operand budget
/// is answered in pages through the door: a page of each operand joined
/// under its own shape, one go-on an operand beside it, the last page under
/// `Compare`, and the pages' pairs together the report. A continuation
/// whose go-on names no place of its operand is `BadRegion`; one after an
/// operand's draft is written is `PageMoved`, permanent, naming that draft.
#[test]
fn a_compare_past_the_operand_budget_is_answered_in_pages_through_the_door() {
    let fx = setup();
    let blocks: u32 = (1 << 12) + 4;
    // A source of one ispan, and a draft holding every second position of
    // it: 4,100 ispans, no address twice.
    let source = create_doc(&fx);
    ack_addr(ex(&fx.febe, fx.user, insert_op(&source, 1, &vec![b'w'; 2 * blocks as usize], head(&fx))));
    let scattered = create_doc(&fx);
    let specs = (0..blocks).map(|k| vspec(&source, 2 * k + 1, 1)).collect();
    let placed_at = ack(ex(&fx.febe, fx.user, Op::Copy { doc: scattered.clone(), at: vp(1, 1), specs, as_of: head(&fx) }));
    let operand = |doc: &Address, width: u32| vec![CompareRegion { region: RegionSpec { doc: doc.clone(), spans: vec![vspan(1, 1, width)] }, own: false }];
    let (rho1, rho2) = (operand(&source, 2 * blocks), operand(&scattered, blocks));
    let ask = |cur: Option<CompareGoOn>| ex(&fx.febe, fx.user, Op::Compare { rho1: rho1.clone(), rho2: rho2.clone(), cur });

    let Response::ComparePage { rep: first, next, as_of } = ask(None) else {
        panic!("an operand past the operand budget answers a page");
    };
    assert_eq!((first.len(), as_of), (1 << 12, head(&fx)), "the first page of the draft, joined");
    assert_eq!((next.rho1.at.clone(), next.rho2.at.clone()), (nat(1), nat((1 << 12) + 1)), "the source's one block again, the draft's next page");
    assert_eq!((next.rho2.surface.clone(), next.rho2.arranged_at), (scattered.clone(), Some(placed_at)));
    let last = compare(ask(Some(next.clone())));
    assert_eq!(last.len(), 4, "the rest, and no go-on");
    let report = CompareReport::of_pages([first, last]);
    assert_eq!(report.len(), blocks as usize);
    assert!(report.iter().enumerate().all(|(k, pair)| pair.u1.ordinal == nat(2 * k as u32 + 1) && pair.u2.ordinal == nat(k as u32 + 1)), "every position of the draft against its place in the source");

    let nowhere = CompareGoOn { rho2: OperandGoOn { at: nat(blocks + 1), ..next.rho2.clone() }, ..next.clone() };
    let refused = rejected(ask(Some(nowhere)));
    assert_eq!((refused.op, refused.code), (OpKind::Compare, RejectCode::BadRegion), "a place past the positions the operand names");

    insert3(&fx, &scattered);
    let moved = rejected(ask(Some(next)));
    assert_eq!((moved.op, moved.code, moved.disposition), (OpKind::Compare, RejectCode::PageMoved, Disposition::Permanent));
    assert_eq!(moved.site.expect("the document rides the site").addr, Some(scattered));
}

// ───────────────────────────── 7. the list reads ────────────────────────────

/// `doc`'s address with the components `tail` after it.
fn child(doc: &Address, tail: &[u32]) -> Address {
    let comps = doc.tumbler().iter().cloned().chain(tail.iter().map(|&c| nat(c)));
    validate(Tumbler::new(comps).expect("nonempty")).unwrap_or_else(|_| panic!("a T4-valid child address"))
}

/// A `read_link` answer's entries, one an address asked.
fn link_reads(r: Response) -> Vec<LinkRead> {
    match r {
        Response::LinkValue { links, .. } => links,
        Response::Rejected(rej) => panic!("rejected whole: {rej:?}"),
        other => panic!("expected LinkValue, got {other:?}"),
    }
}

/// The one entry a `read_link` list of `a` alone answers `session`.
#[track_caller]
fn link_read(fx: &Fixture, session: SessionId, a: &Address) -> LinkRead {
    let mut one = link_reads(ex(&fx.febe, session, Op::ReadLink { links: vec![a.clone()] }));
    assert_eq!(one.len(), 1, "a list of one answers one entry");
    one.pop().expect("the entry")
}

/// A `doc_metadata` answer's entries, one a document asked.
fn doc_entries(r: Response) -> Vec<Result<DocumentMetadata, Rejection>> {
    match r {
        Response::DocMetadata { docs, .. } => docs,
        Response::Rejected(rej) => panic!("rejected whole: {rej:?}"),
        other => panic!("expected DocMetadata, got {other:?}"),
    }
}

/// A `read_link` list answers each address in its place: over one snapshot,
/// a list mixing a link the stranger may see, a link homed in a document it
/// may not read and a never-deposited address answers, entry for entry and
/// in the request's order, what a list of that one address answers — the
/// hidden link and the absent address `link: None` and no age, one absence,
/// the list never refused whole. An address named twice is answered twice,
/// an empty list answers an empty list, and the owner reads the hidden link
/// in its place: the rule is per principal, per entry.
#[test]
fn a_link_list_answers_each_address_in_its_place_as_a_list_of_one_does() {
    let (fx, unreadable) = setup_with_unreadable();
    let shown = filled_doc(&fx);
    let hidden_home = create_doc(&fx);
    let seen = link_over(&fx, &shown, &shown);
    let hidden = link_over(&fx, &hidden_home, &shown);
    let never = child(&shown, &[0, 2, 99]);
    unreadable.lock().expect("no poisoning").push(hidden_home);
    let other = fx.febe.open_session(OTHER);
    let list = vec![seen.clone(), hidden.clone(), never, seen];
    let listed = link_reads(ex(&fx.febe, other, Op::ReadLink { links: list.clone() }));
    let alone: Vec<LinkRead> = list.iter().map(|a| link_read(&fx, other, a)).collect();
    assert_eq!(listed, alone, "entry for entry, in order, what a list of one answers");
    assert!(listed[0].link.is_some() && listed[0].at.is_some(), "the link it may see, with its age");
    assert_eq!((listed[1].link.is_none(), listed[1].at, listed[1].time), (true, None, None), "a hidden link reads absent, its age with it");
    assert_eq!(listed[1], listed[2], "a hidden link and a never-deposited address are one absence");
    assert_eq!(listed[3], listed[0], "an address named twice is answered twice");
    assert!(link_reads(ex(&fx.febe, other, Op::ReadLink { links: Vec::new() })).is_empty(), "an empty list answers an empty list");
    let owners = link_reads(ex(&fx.febe, fx.user, Op::ReadLink { links: list }));
    assert!(owners[1].link.is_some(), "the owner reads the hidden link in its place");
    assert_eq!(owners[1].link, link_value(ex(&fx.febe, fx.user, Op::ReadLink { links: vec![hidden] })));
}

/// Checks a `read_link` entry carries its link's earliest retraction.
///
/// It is served for the links its reader may read: the link's own state,
/// the tombstone the store's plan reads, by the link's address. An active
/// link answers none.
/// A link retracted from two homes answers the earlier commit's position,
/// whichever home that retraction sits in. A retraction that was itself
/// retracted leaves its target's answer where it stood, and answers its own
/// retraction's position. A link typed by an ancestor of the retraction
/// type — the type's document, its account, its node — and aimed at an
/// active link retracts nothing, though the four-set search over the
/// retraction type answers it. A retracted link homed where the reader may
/// not read answers every member `None`, the entry of an address no link
/// was ever deposited at, so the state is asked past the home rule and says
/// nothing a link's presence would; its owner reads its state. And over
/// every link of the board, as their owner reads them, the member is `Some`
/// exactly where the store's own test, `is_active`, is false.
#[test]
fn a_link_reads_entry_carries_its_earliest_retraction_for_the_links_its_reader_may_read() {
    use skep_links::HasLinks;
    let k = kernel();
    let (fx, unreadable) = setup_with_unreadable_over(std::sync::Arc::clone(&k));
    let shown = filled_doc(&fx);
    let second_home = create_doc(&fx);
    let hidden_home = create_doc(&fx);
    let active = link_over(&fx, &shown, &shown);
    let target = link_over(&fx, &shown, &shown);
    let aimed_at = link_over(&fx, &shown, &shown);
    let hidden = link_over(&fx, &hidden_home, &shown);
    let never = child(&shown, &[0, 2, 99]);
    let retract = |home: &Address, target: &Address| ack_addr(ex(&fx.febe, fx.user, Op::Nullify { home: home.clone(), target: target.clone() }));
    // Two homes retract the one target, the second home first.
    let (first_record, first_at) = retract(&second_home, &target);
    let (_, second_at) = retract(&shown, &target);
    assert!(first_at < second_at, "the premise: two retractions, two commits");
    retract(&hidden_home, &hidden);
    // The look-alikes: typed by each ancestor of the retraction type and
    // aimed at an active link, homed where every reader reads.
    let retraction_type = validate(Tumbler::new([1, 1, 0, 1, 0, 1, 0, 1, 5].map(nat)).expect("nonempty")).expect("the retraction type's address");
    for ancestor in [&[1, 1, 0, 1, 0, 1][..], &[1, 1, 0, 1], &[1, 1]] {
        let ty = validate(Tumbler::new(ancestor.iter().map(|&c| nat(c))).expect("nonempty")).expect("an ancestor's address");
        make_link(&fx, &shown, SlotArg::Addrs(vec![]), SlotArg::Addrs(vec![aimed_at.clone()]), SlotArg::Addrs(vec![ty]));
    }
    unreadable.lock().expect("no poisoning").push(hidden_home);
    let other = fx.febe.open_session(OTHER);
    let read = |session, a: &Address| link_read(&fx, session, a);
    assert_eq!(read(other, &active).retracted_at, None, "an active link");
    assert_eq!(read(other, &target).retracted_at, Some(first_at), "the earliest of two homes' retractions");
    let search = FourSet { to: SlotSpec::Spans(enc([&aimed_at])), ty: SlotSpec::Spans(enc([&retraction_type])), ..FourSet::any() };
    assert_eq!(addrs(ex(&fx.febe, other, Op::FindLinksFtt { q: search })).len(), 3, "the premise: the search over the retraction type answers each look-alike");
    assert_eq!(read(other, &aimed_at).retracted_at, None, "a link typed by an ancestor of the retraction type retracts nothing");
    // Hidden: one absence with a never-deposited address, in every member.
    assert_eq!(read(other, &hidden), LinkRead { link: None, at: None, time: None, retracted_at: None }, "a retracted link the reader may not read");
    assert_eq!(read(other, &hidden), read(other, &never), "…is an address no link holds");
    assert!(read(fx.user, &hidden).retracted_at.is_some(), "…and its owner reads its state");
    // A retracted retraction restores nothing, and has a state of its own.
    let (_, undone_at) = retract(&second_home, &first_record);
    assert_eq!(read(fx.user, &first_record).retracted_at, Some(undone_at), "the retraction record, itself retracted");
    assert_eq!(read(other, &target).retracted_at, Some(first_at), "its target's tombstone stands where it stood");
    // The oracle: the store's own test, over every link, as the owner reads.
    let snap = k.snapshot();
    let links = snap.world().links();
    let every = links.match_links(&[], View::Audit);
    let listed = link_reads(ex(&fx.febe, fx.user, Op::ReadLink { links: every.iter().cloned().collect() }));
    let (mut retracted, mut standing) = (0, 0);
    for (a, entry) in every.iter().zip(&listed) {
        assert!(entry.link.is_some(), "the owner reads every link: {a:?}");
        assert_eq!(entry.retracted_at.is_some(), !links.is_active(a), "retracted exactly where the store's `is_active` is false: {a:?}");
        if entry.retracted_at.is_some() { retracted += 1 } else { standing += 1 }
    }
    assert_eq!((retracted, standing), (3, every.len() - 3), "the target, the hidden link and the first retraction record; every other link stands");
}

/// A `doc_metadata` list answers each document in its place: a list mixing
/// a document the stranger may read, one it may not and an address no
/// document holds answers, entry for entry and in the request's order, what
/// a list of that one document answers — the read one its metadata, the
/// unreadable one `withheld` naming it and the unregistered one
/// `doc_not_registered`, each in its place, the list never refused whole. A
/// document named twice is answered twice; an empty list answers an empty
/// list.
#[test]
fn a_metadata_list_answers_each_document_in_its_place_as_a_list_of_one_does() {
    let (fx, unreadable) = setup_with_unreadable();
    let shown = filled_doc(&fx);
    let kept = create_doc(&fx);
    let ghost = ghost_doc(&fx.account, 91);
    unreadable.lock().expect("no poisoning").push(kept.clone());
    let other = fx.febe.open_session(OTHER);
    let list = vec![shown.clone(), kept.clone(), ghost, shown.clone()];
    let listed = doc_entries(ex(&fx.febe, other, Op::DocMetadata { docs: list.clone() }));
    let alone: Vec<_> = list.iter().map(|doc| sole_doc(ex(&fx.febe, other, Op::DocMetadata { docs: vec![doc.clone()] }))).collect();
    assert_eq!(listed, alone, "entry for entry, in order, what a list of one answers");
    assert_eq!(listed[0].as_ref().map(|meta| &meta.doc), Ok(&shown), "the document it may read");
    assert_withheld_entry(listed[1].clone(), &kept);
    let unregistered = listed[2].clone().expect_err("no document there");
    assert_eq!((unregistered.op, unregistered.code, unregistered.site), (OpKind::DocMetadata, RejectCode::DocNotRegistered, None));
    assert_eq!(listed[3], listed[0], "a document named twice is answered twice");
    assert!(doc_entries(ex(&fx.febe, other, Op::DocMetadata { docs: Vec::new() })).is_empty(), "an empty list answers an empty list");
}

/// A thousand documents' metadata is one request: the list of a thousand
/// documents answers a thousand entries, each the answer its list of one
/// answers.
#[test]
fn a_thousand_documents_metadata_is_one_request() {
    let fx = setup();
    let docs: Vec<Address> = (0..1_000).map(|_| create_doc(&fx)).collect();
    let listed = doc_entries(ex(&fx.febe, fx.user, Op::DocMetadata { docs: docs.clone() }));
    assert_eq!(listed.len(), 1_000, "an entry a document");
    for (doc, entry) in docs.iter().zip(&listed) {
        assert_eq!(*entry, sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![doc.clone()] })), "{doc:?}");
    }
}

/// A `read_link` list is bounded as a delivery is: one whose link values
/// carry exactly `MAX_DELIVERY_ITEMS` spans in all — a link of 4,096 spans
/// named 32 times — is answered; one span more refuses the list whole,
/// `too_many_items`, nothing answered; and an entry answered absent — a link
/// homed where the reader may not read, an address no link holds — counts
/// nothing.
#[test]
fn a_link_list_past_the_delivery_budget_on_the_spans_its_values_carry_is_refused_whole() {
    let (fx, unreadable) = setup_with_unreadable();
    let home = create_doc(&fx);
    let hidden_home = create_doc(&fx);
    let ty = child(&home, &[0, 3, 1]);
    // `from` holds `spans − 1` addresses, `ty` one, `to` none.
    let link_of = |home: &Address, spans: u32| {
        let from = (1..spans).map(|k| child(home, &[0, 1, k])).collect();
        make_link(&fx, home, SlotArg::Addrs(from), SlotArg::Addrs(vec![]), SlotArg::Addrs(vec![ty.clone()]))
    };
    let wide = link_of(&home, 4_096);
    let narrow = link_of(&home, 1);
    let hidden = link_of(&hidden_home, 4_096);
    unreadable.lock().expect("no poisoning").push(hidden_home);
    let other = fx.febe.open_session(OTHER);
    let spans = |reads: &[LinkRead]| reads.iter().filter_map(|read| read.link.as_ref()).flat_map(|link| link.slots()).map(|slot| slot.len()).sum::<usize>();
    let at_budget = vec![wide; MAX_DELIVERY_ITEMS / 4_096];
    let answered = link_reads(ex(&fx.febe, other, Op::ReadLink { links: at_budget.clone() }));
    assert_eq!(spans(&answered), MAX_DELIVERY_ITEMS, "the premise: the list carries the budget exactly");
    let past = [at_budget.clone(), vec![narrow]].concat();
    let refused = rejected(ex(&fx.febe, other, Op::ReadLink { links: past }));
    assert_eq!((refused.op, refused.code), (OpKind::ReadLink, RejectCode::TooManyItems), "one span past the budget refuses the list whole");
    let absent = [at_budget, vec![hidden, child(&home, &[0, 2, 99])]].concat();
    let answered = link_reads(ex(&fx.febe, other, Op::ReadLink { links: absent }));
    assert_eq!((answered.len(), spans(&answered)), (MAX_DELIVERY_ITEMS / 4_096 + 2, MAX_DELIVERY_ITEMS), "an absent entry counts nothing");
    assert!(answered[MAX_DELIVERY_ITEMS / 4_096].link.is_none(), "the hidden link reads absent in its place");
}

/// The doc-metadata list's twin of the consult a transport runs itself: a
/// transport answering a historical list read runs the entry consult over
/// the head's predicate before any reconstruction, and its verdict for each
/// entry is the one `execute` answers in that entry's place — a refused
/// document's rejection field for field, a readable one passing — one
/// verdict an entry in the list's order, a document named twice judged
/// twice; every other read is the whole request's consult's, judged by
/// none here.
#[test]
fn a_transport_running_the_entry_consult_itself_gets_the_verdict_execute_answers_in_place() {
    let (fx, unreadable) = setup_with_unreadable();
    let readable_doc = create_doc(&fx);
    let unreadable_doc = create_doc(&fx);
    unreadable.lock().expect("no poisoning").push(unreadable_doc.clone());
    let other = fx.febe.open_session(OTHER);
    let unreadable_to_other = unreadable.lock().expect("no poisoning").clone();
    let readable = |doc: &Address| !unreadable_to_other.contains(doc);
    let list = Op::DocMetadata { docs: vec![unreadable_doc.clone(), readable_doc.clone(), unreadable_doc.clone()] };
    let direct = consult_entries(&list, &readable);
    let answered = doc_entries(ex(&fx.febe, other, list));
    assert_eq!(direct.len(), 3, "one verdict an entry");
    assert_eq!(direct[0].clone().expect_err("withheld"), answered[0].clone().expect_err("withheld in its place"), "one entry, one verdict");
    assert!(direct[1].is_ok() && answered[1].is_ok(), "a readable document passes, and is answered");
    assert_eq!(direct[2], direct[0], "a document named twice is judged twice");
    assert!(consult_entries(&Op::RetrieveDocVSpan { doc: unreadable_doc }, &readable).is_empty(), "another read is the request's consult's");
}

// ── WHAT AN ANSWER MAY WEIGH: THE LINK LIST AND THE PAGE OF VALUES ────────

/// The wide links of one depth: `count` links of 4,096 spans apiece —
/// 4,095 `from` addresses and a type, no two links equal — homed in a fresh
/// draft, every address at `8 + fill` components.
fn wide_links(fx: &Fixture, fill: usize, count: u32) -> (Address, Vec<Address>) {
    let home = create_doc(fx);
    let deep = child(&home, &vec![1; fill]);
    let ty = child(&deep, &[0, 3, 1]);
    let links = (0..count)
        .map(|j| {
            let from = (1..4_095).map(|k| child(&deep, &[0, 1, 100_000 + k])).chain([child(&deep, &[0, 1, 105_000 + j])]).collect();
            make_link(fx, &home, SlotArg::Addrs(from), SlotArg::Addrs(vec![]), SlotArg::Addrs(vec![ty.clone()]))
        })
        .collect();
    (home, links)
}

/// A `read_link` list is answered where its answer weighs no more than an
/// answer may, and refused whole past it, whatever its spans count: thirty-two
/// links of 4,096 spans apiece — the most spans a list may carry — are
/// answered at eight components, and at ten the same thirty-two are refused
/// `too_many_items`, their answer past what a client reads; at forty
/// components and at 256, fewer still are answered. At every depth the
/// longest list answered weighs inside the budget and one link more is
/// refused; and a list refused whole is read as its halves, in order, to
/// its end, every link answered.
///
/// A page of the same links' values is held to the same weight and is never
/// refused for it: a page ENDS before the row that would take it past the
/// budget — at forty components before its spans would — says it is not
/// exhausted, and the next page begins with that row, so a pass reads every
/// link once and ends, each page inside the budget. One page is refused:
/// the one that would begin with a link whose value alone weighs more than
/// an answer may, as a list of that one link is; the plain window steps
/// past it, and the pass goes on.
///
/// The cells below are a depth in components, the components it adds, and as
/// many links as show the bound there: the most a list may name at eight and
/// ten components, a dozen at forty, three at 256.
fn held_to_what_an_answer_may_weigh(cells: &[(usize, usize, u32)]) -> Vec<(usize, usize, u32)> {
    let fx = setup();
    let weigh = |links: &[Address]| list_weight(&fx, links);
    // What a list of no link weighs: the answer's own frame.
    let empty = Response::LinkValue { links: Vec::new(), as_of: head(&fx) }.weight().expect("a link list is weighed");
    let mut admitted = Vec::new();
    for &(depth, fill, count) in cells {
        let (home, links) = wide_links(&fx, fill, count);
        // Every link of a depth weighs alike, so the longest list the
        // budget admits follows from one link's weight.
        let one = weigh(&links[..1]).expect("one link alone is answered at every depth") - empty;
        let longest = ((Response::MAX_ANSWER_BYTES - empty) / one).min(links.len());
        let weight = weigh(&links[..longest]).expect("the longest list the budget admits is answered");
        assert!(weight <= Response::MAX_ANSWER_BYTES, "{depth} components: {longest} links weigh {weight} B");
        if longest < links.len() {
            assert!(weight + one > Response::MAX_ANSWER_BYTES, "{depth} components: one link more would weigh past the budget");
            assert_eq!(weigh(&links[..longest + 1]), Err(RejectCode::TooManyItems), "{depth} components: one link more is refused whole");
            assert_eq!(weigh(&links), Err(RejectCode::TooManyItems), "{depth} components: and so is every link of the depth");
        }
        // A list refused whole, read as its halves in order down to lists
        // the budget admits: every link is answered.
        let (mut lists, mut read): (Vec<&[Address]>, usize) = (vec![&links[..]], 0);
        while let Some(list) = lists.pop() {
            match weigh(list) {
                Ok(_) => read += list.len(),
                Err(_) => {
                    let (first, second) = list.split_at(list.len() / 2);
                    lists.extend([second, first]);
                }
            }
        }
        assert_eq!(read, links.len(), "{depth} components: the halves read every link");
        println!("B-MEASURE a list of 4,096-span links at {depth} components: {longest} of {count} answered, weighing {weight} B; one link weighs {one} B");
        admitted.push((depth, longest, count));
        // The home's links as pages of values: every page inside the
        // budget, none refused, the pass reading each link once.
        let q = homed_in(&home);
        let (mut cur, mut rows, mut pages) = (None, Vec::new(), Vec::new());
        loop {
            let answer = ex(&fx.febe, fx.user, Op::WindowFtt { q: q.clone(), cur: cur.clone(), n: 64, values: true });
            let page_weight = answer.weight().expect("a page of values is weighed");
            let Response::LinkValuePage { links: page, next, exhausted, .. } = answer else { panic!("{depth} components: a page is never refused for what the home weighs") };
            assert!(page_weight <= Response::MAX_ANSWER_BYTES, "{depth} components: a page weighs {page_weight} B");
            assert!(!page.is_empty(), "{depth} components: a page carries a row");
            assert_eq!(next.as_ref(), page.last().map(|row| &row.a), "{depth} components: the cursor is the last row carried");
            pages.push(page.len());
            rows.extend(page.into_iter().map(|row| row.a));
            if exhausted {
                break;
            }
            cur = next;
        }
        assert_eq!(rows, links, "{depth} components: the pages read every link once, in order");
        println!("B-MEASURE the same links as pages of values at {depth} components: pages of {pages:?} rows");
        match depth {
            // Sixteen such links are a page's spans; the weight admits more.
            8 | 10 => assert_eq!(pages, [16, 16], "{depth} components: the span budget ends each page"),
            // The weight ends the page first: ten rows, as the list's ten.
            40 => assert_eq!(pages, [longest, links.len() - longest], "the weight ends the page before its spans would"),
            _ => assert_eq!(pages, [1, 1, 1], "at 256 components a page is one such link"),
        }
    }
    admitted
}

/// Returns the bytes a list read of `links` weighs, or the code it is refused
/// with.
fn list_weight(fx: &Fixture, links: &[Address]) -> Result<usize, RejectCode> {
    match ex(&fx.febe, fx.user, Op::ReadLink { links: links.to_vec() }) {
        answer @ Response::LinkValue { .. } => {
            let Response::LinkValue { links: entries, .. } = &answer else { unreachable!("matched above") };
            assert_eq!(entries.len(), links.len(), "an entry an address");
            assert!(entries.iter().all(|entry| entry.link.is_some()), "every link reads");
            Ok(answer.weight().expect("a link list is weighed"))
        }
        Response::Rejected(rej) => {
            assert_eq!(rej.op, OpKind::ReadLink);
            Err(rej.code)
        }
        other => panic!("expected a link list or its refusal, got {other:?}"),
    }
}

#[test]
fn a_list_and_a_page_of_values_are_held_to_what_an_answer_may_weigh_at_eight_components() {
    assert_eq!(held_to_what_an_answer_may_weigh(&[(8, 0, 32)]), [(8, 32, 32)], "the most spans a list may carry are answered at eight components");
}

#[test]
fn a_list_and_a_page_of_values_are_held_to_what_an_answer_may_weigh_at_ten_components() {
    let admitted = held_to_what_an_answer_may_weigh(&[(10, 2, 32)]);
    assert!(admitted[0].1 < 32, "and refused whole from ten components on: {admitted:?}");
}

#[test]
fn a_list_and_a_page_of_values_are_held_to_what_an_answer_may_weigh_at_forty_components() {
    let admitted = held_to_what_an_answer_may_weigh(&[(40, 32, 12)]);
    assert!(admitted[0].1 < 12, "refused whole: {admitted:?}");
}

#[test]
fn a_list_and_a_page_of_values_are_held_to_what_an_answer_may_weigh_at_256_components() {
    assert_eq!(held_to_what_an_answer_may_weigh(&[(256, 248, 3)]), [(256, 1, 3)], "one such link is a list's whole answer");
}

/// One link whose value alone weighs more than an answer may is refused as a
/// list and as the page that would begin with it, and the pass steps past it.
#[test]
fn a_link_heavier_than_an_answer_is_refused_and_a_pass_steps_past_it() {
    let fx = setup();
    let weigh = |links: &[Address]| list_weight(&fx, links);
    // One link whose value alone weighs more than an answer may: three
    // slots of 4,096 addresses at 256 components, between two small links.
    let home = create_doc(&fx);
    let deep = child(&home, &[1; 248]);
    let small = |k: u32| make_link(&fx, &home, SlotArg::Addrs(vec![child(&deep, &[0, 1, k])]), SlotArg::Addrs(vec![]), SlotArg::Addrs(vec![child(&deep, &[0, 3, 1])]));
    let slot = |subspace: u32| SlotArg::Addrs((1..=4_096).map(|k| child(&deep, &[0, subspace, 200_000 + k])).collect());
    let before = small(1);
    let heavy = make_link(&fx, &home, slot(1), slot(1), slot(3));
    let after = small(2);
    assert_eq!(weigh(std::slice::from_ref(&heavy)), Err(RejectCode::TooManyItems), "a list of the one link is refused: its value alone is past the budget");
    let q = homed_in(&home);
    let values = |cur: Option<Address>| ex(&fx.febe, fx.user, Op::WindowFtt { q: q.clone(), cur, n: 64, values: true });
    let Response::LinkValuePage { links: first, next, exhausted, .. } = values(None) else { panic!("the first page") };
    assert_eq!((first.iter().map(|row| row.a.clone()).collect::<Vec<_>>(), next.clone(), exhausted), (vec![before.clone()], Some(before.clone()), false), "the page ends before the link it cannot carry");
    let refused = rejected(values(next.clone()));
    assert_eq!((refused.op, refused.code), (OpKind::WindowFtt, RejectCode::TooManyItems), "the page that would begin with it is refused, as its list of one is");
    let stepped = page(ex(&fx.febe, fx.user, Op::WindowFtt { q: q.clone(), cur: next, n: 1, values: false }));
    assert_eq!(stepped.batch, vec![heavy.clone()], "the plain window steps past it");
    let Response::LinkValuePage { links: last, exhausted, .. } = values(Some(heavy)) else { panic!("the page past it") };
    assert_eq!((last.iter().map(|row| row.a.clone()).collect::<Vec<_>>(), exhausted), (vec![after], true), "and the pass goes on");
}

/// A window's page of values answers what a list read of its addresses
/// answers the same caller at the same position, under the home rule: over
/// both windows, each row is the link and the position `read_link` answers
/// for its address; the rows are the plain page's addresses, in order; a
/// link homed where the caller may not read is no row; and the caller who
/// may read it is answered it.
#[test]
fn a_windows_page_of_values_answers_what_a_list_read_of_its_addresses_answers() {
    let (fx, unreadable) = setup_with_unreadable();
    let (home, hidden_home) = (create_doc(&fx), create_doc(&fx));
    insert3(&fx, &home);
    let on_the_words = |at: &Address, k: u32| {
        let from = SlotArg::Resolve(vec![vspec(&home, 1, 2)]);
        make_link(&fx, at, from, SlotArg::Addrs(vec![child(at, &[0, 1, 900 + k])]), SlotArg::Addrs(vec![child(&home, &[0, 3, 1])]))
    };
    let seen: Vec<Address> = (0..3).map(|k| on_the_words(&home, k)).collect();
    let hidden: Vec<Address> = (0..2).map(|k| on_the_words(&hidden_home, k)).collect();
    unreadable.lock().expect("no poisoning").push(hidden_home.clone());
    let other = fx.febe.open_session(OTHER);
    let from_the_words = FourSet { ty: SlotSpec::Spans(enc([&child(&home, &[0, 3, 1])])), ..FourSet::any() };
    for (session, want) in [(other, seen.clone()), (fx.user, [seen.clone(), hidden.clone()].concat())] {
        let windows: [(&str, Box<dyn Fn(Option<Address>, usize, bool) -> Op>); 2] = [
            ("window_v", Box::new(|cur, n, values| Op::WindowV { d: home.clone(), region: whole_content(), cur, n, values })),
            ("window_ftt", Box::new(|cur, n, values| Op::WindowFtt { q: from_the_words.clone(), cur, n, values })),
        ];
        for (window, frame) in &windows {
            for n in [1usize, 2, 64] {
                let (mut cur, mut rows) = (None, Vec::new());
                loop {
                    let plain = page(ex(&fx.febe, session, frame(cur.clone(), n, false)));
                    let Response::LinkValuePage { links, next, exhausted, as_of } = ex(&fx.febe, session, frame(cur.clone(), n, true)) else { panic!("{window}: a page of values") };
                    assert_eq!(as_of, head(&fx), "{window}: the page is of the head it read");
                    assert_eq!(links.iter().map(|row| row.a.clone()).collect::<Vec<_>>(), plain.batch, "{window}: the plain page's addresses, in order");
                    assert_eq!((next.clone(), exhausted), (plain.next, plain.exhausted), "{window}: the plain page's cursor and terminal signal");
                    let listed = link_reads(ex(&fx.febe, session, Op::ReadLink { links: plain.batch.clone() }));
                    for (row, entry) in links.iter().zip(&listed) {
                        assert_eq!((Some(&row.link), row.at), (entry.link.as_ref(), entry.at), "{window}: the row at {:?} is the list read's entry", row.a);
                    }
                    rows.extend(links.into_iter().map(|row| row.a));
                    if exhausted {
                        break;
                    }
                    cur = next;
                }
                assert_eq!(rows, want, "{window}, n = {n}: a pass reads the links this caller may read, each once");
            }
        }
    }
}

// ─────────────────────── 8. what a delivery may weigh ───────────────────────

/// The two reads of content: by position, and by identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    Position,
    Identity,
}

const BOTH: [By; 2] = [By::Position, By::Identity];

/// A draft of USER's whose values were minted in one write, in V-order: so
/// position `k` of it is I-position `k` of `first`'s stretch.
struct Values {
    doc: Address,
    first: Address,
}

/// Mints `values` into a fresh draft of USER's.
fn minted(fx: &Fixture, values: Vec<Val>) -> Values {
    let doc = create_doc(fx);
    let op = Op::Insert { doc: doc.clone(), at: vp(1, 1), values, deposit: Deposit::Undeclared, as_of: head(fx) };
    let (first, _) = ack_addr(ex(&fx.febe, fx.user, op));
    Values { doc, first }
}

/// A composite value of `bytes` bytes.
fn composite(bytes: usize) -> Val {
    Val::new(vec![b'v'; bytes])
}

/// Single-byte values, `bytes` of them.
fn run(bytes: usize) -> Vec<Val> {
    vec![Val::new(vec![b'r']); bytes]
}

/// Reads the spans of `values`, each from a position (1 the first) for so
/// many, by `by`, the longest value wanted `longest`.
fn read(fx: &Fixture, values: &Values, by: By, spans: &[(u32, u32)], longest_value: Option<u64>) -> Response {
    let op = match by {
        By::Position => Op::RetrieveV {
            specs: spans.iter().map(|&(from, width)| Spec { doc: values.doc.clone(), span: vspan(1, from, width) }).collect(),
            longest_value,
        },
        By::Identity => {
            let start = |from: u32| validate(skep_address::shift(values.first.tumbler(), &nat(from - 1))).expect("an element address");
            Op::RetrieveI { spans: spans.iter().map(|&(from, width)| AskedIspan { start: start(from), width: nat(width) }).collect(), longest_value }
        }
    };
    ex(&fx.febe, fx.user, op)
}

/// How many positions an answer holds, and what it weighs; or the refusal's
/// budget and what it says fits.
fn weighed(answer: Response) -> Result<(u64, usize), (u64, u64)> {
    let positions = match &answer {
        Response::Delivery { items, .. } => items
            .iter()
            .map(|item| match item {
                DeliveryItem::Bytes(run) => run.len() as u64,
                DeliveryItem::Withheld { width, .. } => u64::try_from(width).expect("small"),
                DeliveryItem::Content(_) | DeliveryItem::Ref(_) | DeliveryItem::LongValue { .. } => 1,
            })
            .sum(),
        Response::IDelivery { items, .. } => items.iter().map(|item| u64::try_from(&item.width).expect("small")).sum(),
        Response::Rejected(rejection) => {
            assert_eq!((rejection.code, rejection.disposition), (RejectCode::TooManyItems, Disposition::Permanent), "{rejection:?}");
            let site = rejection.site.clone().expect("a refused delivery says what fits");
            assert_eq!(site, FaultSite { budget: site.budget, fits: site.fits, ..FaultSite::default() }, "the two numbers and no place");
            return Err((site.budget.expect("the budget"), site.fits.expect("what fits")));
        }
        other => panic!("expected a delivery or its refusal, got {other:?}"),
    };
    Ok((positions, answer.weight().expect("a delivery is weighed")))
}

/// The budget in bytes, as a refusal says it.
const BYTES: u64 = Response::MAX_ANSWER_BYTES as u64;

/// A delivery past the byte budget is refused whole, and what it says fits is
/// answered: by position and by identity.
///
/// Several composites, each under the budget and past it together; two that
/// weigh exactly the budget, and the same with one byte more; and a run after
/// a composite, of which as many bytes as still fit are counted.
#[test]
fn a_delivery_past_what_an_answer_may_weigh_is_refused_whole_and_what_fits_is_answered() {
    let fx = setup();
    let three = minted(&fx, vec![composite(2_000_000); 3]);
    for by in BOTH {
        assert_eq!(weighed(read(&fx, &three, by, &[(1, 3)], None)), Err((BYTES, 2)), "{by:?}: the third passes");
        assert_eq!(weighed(read(&fx, &three, by, &[(1, 1), (2, 1), (3, 1)], None)), Err((BYTES, 2)), "{by:?}: and so in three spans");
        let (positions, weight) = weighed(read(&fx, &three, by, &[(1, 2)], None)).expect("what fits is answered");
        assert_eq!(positions, 2, "{by:?}");
        assert!((8_000_000..=Response::MAX_ANSWER_BYTES).contains(&weight), "{by:?}: two bytes a byte and a frame: {weight} B");
    }

    // What two composites weigh beside their bytes, read off two small ones,
    // says how long two are that weigh the budget exactly.
    let small = minted(&fx, vec![composite(2); 2]);
    for by in BOTH {
        let (_, weight) = weighed(read(&fx, &small, by, &[(1, 2)], None)).expect("two small values");
        let bytes = (Response::MAX_ANSWER_BYTES - (weight - 8)) / 2;
        let at_it = minted(&fx, vec![composite(2_000_000), composite(bytes - 2_000_000)]);
        let past_it = minted(&fx, vec![composite(2_000_000), composite(bytes - 2_000_000 + 1)]);
        assert_eq!(small.doc.tumbler().len(), at_it.doc.tumbler().len(), "addresses of one length");
        let (_, weight) = weighed(read(&fx, &at_it, by, &[(1, 2)], None)).unwrap_or_else(|refused| panic!("{by:?}: at the budget: {refused:?}"));
        assert!(Response::MAX_ANSWER_BYTES - weight < 2, "{by:?}: {weight} B, the budget or the byte under it");
        assert_eq!(weighed(read(&fx, &past_it, by, &[(1, 2)], None)), Err((BYTES, 1)), "{by:?}: a byte more, and the second passes");
    }

    // A run past what is left is refused with the bytes of it that fit
    // counted: that many are answered, and one more is not.
    let then_a_run = minted(&fx, std::iter::once(composite(4_226_000)).chain(run(1_000)).collect());
    for by in BOTH {
        let Err((BYTES, fits)) = weighed(read(&fx, &then_a_run, by, &[(1, 1_001)], None)) else { panic!("{by:?}: refused for its bytes") };
        assert!((100..1_000).contains(&fits), "{by:?}: the composite and part of the run: {fits}");
        let fits = u32::try_from(fits).expect("small");
        assert_eq!(weighed(read(&fx, &then_a_run, by, &[(1, fits)], None)).expect("what fits").0, u64::from(fits), "{by:?}");
        assert_eq!(weighed(read(&fx, &then_a_run, by, &[(1, fits + 1)], None)), Err((BYTES, u64::from(fits))), "{by:?}: and one more is refused");
    }
}

/// The first position is let in whatever it weighs (ENG-2474), and nothing
/// after it once it has passed the budget.
///
/// A text value of 5,000,000 bytes weighs 10,000,000, and a codec sends it in
/// about 5,000,000: alone it is answered, whole; before others it is refused
/// with itself counted; and after another it is refused, and answered alone.
#[test]
fn a_deliverys_first_position_is_let_in_whatever_it_weighs() {
    let fx = setup();
    let values = minted(&fx, vec![composite(5_000_000), composite(3), composite(5_000_000)]);
    for by in BOTH {
        let (positions, weight) = weighed(read(&fx, &values, by, &[(1, 1)], None)).expect("the first position");
        assert_eq!(positions, 1, "{by:?}");
        assert!(weight > Response::MAX_ANSWER_BYTES, "{by:?}: past the budget alone: {weight} B");
        assert_eq!(weighed(read(&fx, &values, by, &[(1, 3)], None)), Err((BYTES, 1)), "{by:?}: before others, itself is what fits");
        assert_eq!(weighed(read(&fx, &values, by, &[(2, 2)], None)), Err((BYTES, 1)), "{by:?}: it is let in first and nowhere else");
        assert_eq!(weighed(read(&fx, &values, by, &[(3, 1)], None)).expect("alone").0, 1, "{by:?}");
    }
}

/// What fits counts the positions a request names, whatever ends the read
/// (ENG-2472): a withheld ispan at its width, a position that holds nothing,
/// and every span before at the width it names. At the positions' budget the
/// refusal says so too, and the read by identity, which sums its spans before
/// it reads a byte, says that budget itself (ENG-2344).
#[test]
fn what_fits_counts_the_positions_the_request_names_at_both_budgets() {
    let (fx, unreadable) = setup_with_unreadable();
    let values = minted(&fx, vec![composite(2_000_000); 5]);
    // Twenty positions of another document's before them, which the stranger
    // may not read.
    let origin = create_doc(&fx);
    ack_addr(ex(&fx.febe, fx.user, insert_op(&origin, 1, &[b'o'; 20], head(&fx))));
    ack(ex(&fx.febe, fx.user, Op::Copy { doc: values.doc.clone(), at: vp(1, 1), specs: vec![vspec(&origin, 1, 20)], as_of: head(&fx) }));
    unreadable.lock().expect("no poisoning").push(origin);
    let other = fx.febe.open_session(OTHER);
    let specs = |spans: &[(u32, u32)]| spans.iter().map(|&(from, width)| Spec { doc: values.doc.clone(), span: vspan(1, from, width) }).collect::<Vec<_>>();
    let by_position = |session, spans: &[(u32, u32)]| weighed(ex(&fx.febe, session, Op::RetrieveV { specs: specs(spans), longest_value: None }));
    assert_eq!(by_position(other, &[(1, 25)]), Err((BYTES, 22)), "one withheld item, twenty positions, and two values");
    assert_eq!(by_position(fx.user, &[(1, 25)]), Err((BYTES, 22)), "a refusal tells nothing of what is withheld");
    assert_eq!(by_position(fx.user, &[(20, 100), (21, 5)]), Err((BYTES, 3)), "the third value ends it inside the first span");
    assert_eq!(by_position(fx.user, &[(25, 100), (21, 5)]), Err((BYTES, 101)), "ninety-nine positions past the end count");
    assert_eq!(by_position(fx.user, &[(1_000, 7), (21, 5)]), Err((BYTES, 9)), "a span that holds nothing counts whole");
    // By identity, a position nothing was minted at counts too: five values,
    // then positions 6 to 105 which hold none.
    assert_eq!(weighed(read(&fx, &values, By::Identity, &[(5, 101), (1, 5)], None)), Err((BYTES, 102)));

    // The budget in positions, by a document of one more than it.
    let most = u32::try_from(MAX_DELIVERY_ITEMS).expect("the budget fits a u32");
    let positions = MAX_DELIVERY_ITEMS as u64;
    let text = minted(&fx, run(MAX_DELIVERY_ITEMS + 1));
    for by in BOTH {
        assert_eq!(weighed(read(&fx, &text, by, &[(1, most + 1)], None)), Err((positions, positions)), "{by:?}: one past it");
        assert_eq!(weighed(read(&fx, &text, by, &[(1, most)], None)).expect("the budget's positions").0, positions, "{by:?}: at it");
        assert_eq!(weighed(read(&fx, &text, by, &[(1, 10), (1, most)], None)), Err((positions, positions)), "{by:?}: in two spans");
    }
    // A span of nothing costs a delivery by position nothing and counts; by
    // identity its width is a width as any other, summed first.
    assert_eq!(weighed(read(&fx, &text, By::Position, &[(most + 2, 10), (1, most + 1)], None)), Err((positions, positions + 10)));
    assert_eq!(weighed(read(&fx, &text, By::Identity, &[(most + 2, 10), (1, most)], None)), Err((positions, positions)));
}

/// What fits is said at 2^53 − 1 at most, the largest whole number every
/// client reads as written (DAEMON-1099).
///
/// A span may name any number of positions past a document's end and is
/// answered with nothing, so one before a stretch that is refused makes the
/// count as wide as the request says. At a count under that number the count
/// is said.
#[test]
fn what_fits_is_said_at_two_to_the_fifty_third_less_one_at_most() {
    const MOST: u64 = 9_007_199_254_740_991;
    assert_eq!(FaultSite::MOST_FITS, MOST);
    let fx = setup();
    let values = minted(&fx, vec![composite(2_000_000); 3]);
    let past_the_end = |positions: &str| {
        let width = Tumbler::new([nat(0), positions.parse().expect("a natural")]).expect("nonempty");
        Spec { doc: values.doc.clone(), span: Span::new(tum(&[1, 1_000]), width).expect("a span") }
    };
    let content = || Spec { doc: values.doc.clone(), span: vspan(1, 1, 3) };
    let fits = |positions: &str| {
        let specs = vec![past_the_end(positions), content()];
        weighed(ex(&fx.febe, fx.user, Op::RetrieveV { specs, longest_value: None })).expect_err("the third value passes")
    };
    assert_eq!(fits(&format!("1{}", "0".repeat(30))), (BYTES, MOST));
    for (positions, said) in [(MOST - 3, MOST - 1), (MOST - 2, MOST), (MOST - 1, MOST), (MOST, MOST), (u64::MAX - 1, MOST), (u64::MAX, MOST)] {
        assert_eq!(fits(&positions.to_string()), (BYTES, said), "{positions} positions past the end, and two values");
    }
    let past = vec![past_the_end(&format!("1{}", "0".repeat(30))), Spec { doc: values.doc.clone(), span: vspan(1, 1, 2) }];
    assert_eq!(weighed(ex(&fx.febe, fx.user, Op::RetrieveV { specs: past, longest_value: None })).expect("what fits is answered").0, 2);
}

/// A read may name the longest value whose bytes it wants (DAEMON-1248): one
/// at that length comes whole, one past it by its length, at its one
/// position; a run of single bytes comes whole whatever is wanted; and a read
/// that says nothing is answered every value whole.
///
/// A length weighs as the mark it is (ENG-2475): many long values in one
/// answer are each answered so, where the same read of their bytes is refused
/// at the second.
#[test]
fn a_read_names_the_longest_value_it_wants_and_a_longer_one_is_given_by_its_length() {
    let fx = setup();
    let values = minted(&fx, vec![Val::new(b"a".to_vec()), Val::new(b"b".to_vec()), Val::new(b"chunk".to_vec()), Val::new(b"c".to_vec())]);
    let at = |ordinal: u32| validate(skep_address::shift(values.first.tumbler(), &nat(ordinal - 1))).expect("an element address");
    let item = |ordinal: u32, value: IValue| match &value {
        IValue::Bytes(bytes) => IItem { at: at(ordinal), width: nat(bytes.len() as u32), value },
        _ => IItem { at: at(ordinal), width: nat(1), value },
    };
    for longest in [None, Some(5), Some(6), Some(4), Some(2), Some(1), Some(0)] {
        let whole = longest.is_none_or(|longest| longest >= 5);
        let (by_position, _) = delivery(read(&fx, &values, By::Position, &[(1, 4)], longest));
        let chunk = if whole { DeliveryItem::Content(Val::new(b"chunk".to_vec())) } else { DeliveryItem::LongValue { bytes: 5 } };
        assert_eq!(by_position.0, [DeliveryItem::Bytes(b"ab"[..].into()), chunk, DeliveryItem::Bytes(b"c"[..].into())], "{longest:?}");
        let Response::IDelivery { items, .. } = read(&fx, &values, By::Identity, &[(1, 4)], longest) else { panic!("an i_delivery") };
        let chunk = if whole { IValue::Atom(Val::new(b"chunk".to_vec())) } else { IValue::LongValue { bytes: 5 } };
        assert_eq!(items, [item(1, IValue::Bytes(b"ab".to_vec())), item(3, chunk), item(4, IValue::Bytes(b"c".to_vec()))], "{longest:?}");
    }

    // One long value named a thousand times: by its bytes the second naming
    // passes; by its length a thousand marks are one small answer.
    let long = minted(&fx, vec![composite(4_000_000)]);
    let thousand = vec![(1, 1); 1_000];
    for by in BOTH {
        assert_eq!(weighed(read(&fx, &long, by, &thousand, None)), Err((BYTES, 1)), "{by:?}");
        assert_eq!(weighed(read(&fx, &long, by, &thousand, Some(4_000_000))), Err((BYTES, 1)), "{by:?}: it is no longer than that");
        let (positions, weight) = weighed(read(&fx, &long, by, &thousand, Some(3_999_999))).expect("a thousand marks");
        assert_eq!(positions, 1_000, "{by:?}");
        assert!(weight < 1_000 * 150, "{by:?}: each weighs as itself: {weight} B");
    }
}
