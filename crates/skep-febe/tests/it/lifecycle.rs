//! End-to-end lifecycle tests over the public surface only: bootstrap →
//! delegate → create → edit → link → query, all through
//! `OperationSurface::execute`. What they pin: the namespace reads and the
//! owner-of-address read, node admission under any bound session, the
//! document and link families end to end with the response shape each `Op`
//! answers, a link slot index answered at either extreme, the version-chain
//! refusals, and the typed, classified, localized rejections (§5). The
//! publication reads, the retry memo and EDITLINK's successor each have a file
//! of their own.

use crate::common;

use common::*;
use skep_address::{elem_addr, ElemPos, SpanSet};
use skep_discovery::{FourSet, SlotSpec};
use skep_febe::{
    Deposit, Disposition, Op, OpKind, RejectCode, Ispan, SessionId, ShotIspan, SlotArg,
    SuccessorSpec, FROM,
};
use skep_links::{enc, View};
use skep_namespace::{PrincipalId, BOOTSTRAP_PRINCIPAL};
use skep_retrieval::{DeliveryItem, RegionSpec, Spec};

/// A link-subspace element address under `doc` that no MAKELINK ever minted.
fn ghost_link(doc: &skep_address::Address, ordinal: u32) -> skep_address::Address {
    elem_addr(ElemPos { doc: doc.clone(), subspace: nat(2), ordinal: nat(ordinal) })
        .unwrap_or_else(|_| panic!("valid element position"))
}

/// Bootstrap provisioning and the two namespace-structure reads (§2/§6):
/// NextAccountPrefix feeds Delegate; PrincipalPrefix resolves any principal's
/// public prefix (None = absent); RegisterNode runs under the bootstrap
/// session with no principal semantics.
#[test]
fn the_namespace_reads_answer_the_registry_and_absence_is_not_a_refusal() {
    let fx = setup();

    // The delegated account is the prefix the read handed out (setup used it).
    let (mine, _) = maybe_addr(ex(&fx.febe, fx.user, Op::PrincipalPrefix { id: USER }));
    assert_eq!(mine.expect("registered principal has a prefix"), fx.account);

    // An unknown principal is None — absence, not a rejection.
    let (absent, _) = maybe_addr(ex(&fx.febe, fx.user, Op::PrincipalPrefix { id: PrincipalId(99) }));
    assert!(absent.is_none(), "an unregistered principal is answered absent, never refused");

    // The frontier advanced past the delegated prefix: the next peek differs.
    let (next, _) = maybe_addr(ex(&fx.febe, fx.boot, Op::NextAccountPrefix { parent: node1() }));
    assert_ne!(next.expect("node still delegable"), fx.account);

    // Node provisioning: supplied address, bootstrap session, AckAddr echo.
    let (node, _) = ack_addr(ex(&fx.febe, fx.boot, Op::RegisterNode { addr: tum(&[1, 2]) }));
    assert_eq!(node, addr(&[1, 2]));
}

/// THE OWNER-OF-ADDRESS READ (AUTH-6.37) over the surface: ω UNPROJECTED —
/// the longest registered prefix containing `addr` and the principal seated
/// at it, as ONE entry — and the four cells every caller of it stands on.
/// An ACCOUNT is ALLOCATED iff `prefix == addr`: a seat answers itself. An
/// UNALLOCATED `inc(X, 1)` answers `X`'s OWN seat — never none under the node
/// — so `Some` alone is not the allocation test (AUTH-5.87 op (1)'s resume
/// reads the equality and nothing else), and the SAME address answers itself
/// once a `delegate` seats it. At every other tier the equality says nothing
/// about allocation: a minted document and a node `register_node` admitted
/// are allocated and seated nowhere, so each answers the seat above it.
/// Under no registered prefix, both halves are absent TOGETHER. And the read
/// is SESSION-BLIND: the GUEST is answered exactly what the bound principal
/// is.
#[test]
fn the_owner_of_address_read_answers_omega_unprojected() {
    let fx = setup();
    let owner_of = |session, a: &skep_address::Address| {
        effective_owner(ex(&fx.febe, session, Op::EffectiveOwner { addr: a.clone() }))
    };

    // A seat of its own: the prefix IS the address asked, at both tiers.
    assert_eq!(owner_of(fx.user, &fx.account), Some((fx.account.clone(), USER)));
    assert_eq!(owner_of(fx.user, &node1()), Some((node1(), BOOTSTRAP_PRINCIPAL)));

    // `inc(X, 1)`, peeked and NOT delegated: X's own principal at X's own
    // prefix — the nearest seat above it — and so NOT allocated.
    let (first_child, _) =
        maybe_addr(ex(&fx.febe, fx.user, Op::NextAccountPrefix { parent: fx.account.clone() }));
    let first_child = first_child.expect("a fresh account's first child is delegable");
    let unallocated = owner_of(fx.user, &first_child).expect("never none under a seat");
    assert_eq!(unallocated, (fx.account.clone(), USER), "the unallocated child answers X");
    assert_ne!(unallocated.0, first_child, "prefix != addr: the address is not a seat");

    // A document-tier address asked about is a registry probe like any other:
    // no consult, no registration check, the owning seat — and a MINTED
    // document is allocated yet seated nowhere, so the equality is an
    // account's allocation test and no other tier's. A node `register_node`
    // admitted is the same: allocated, seating no one, answered the seat above.
    let doc = create_doc(&fx);
    assert_eq!(
        owner_of(fx.user, &doc),
        Some((fx.account.clone(), USER)),
        "a minted document is allocated yet no seat: it answers its account's"
    );
    let unminted = addr(&[1, 0, 1, 0, 99]);
    assert_eq!(owner_of(fx.user, &unminted), Some((fx.account.clone(), USER)));
    let (admitted, _) = ack_addr(ex(&fx.febe, fx.boot, Op::RegisterNode { addr: tum(&[1, 3]) }));
    assert_eq!(
        owner_of(fx.user, &admitted),
        Some((node1(), BOOTSTRAP_PRINCIPAL)),
        "an admitted node is allocated and seats no one: it answers the genesis node's seat"
    );

    // Seated by a `delegate`, the same address answers ITSELF and the
    // principal that delegate registered; beneath it the longest prefix wins.
    let child_principal = PrincipalId(31);
    ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Delegate { new_prefix: first_child.tumbler().clone(), new_id: child_principal },
    ));
    assert_eq!(owner_of(fx.user, &first_child), Some((first_child.clone(), child_principal)));
    let (grandchild, _) =
        maybe_addr(ex(&fx.febe, fx.user, Op::NextAccountPrefix { parent: first_child.clone() }));
    assert_eq!(
        owner_of(fx.user, &grandchild.expect("the new seat is delegable under")),
        Some((first_child.clone(), child_principal)),
        "an unallocated grandchild answers the NEAREST seat, not the account above it"
    );

    // Under no registered principal's prefix: both halves absent, TOGETHER.
    assert_eq!(owner_of(fx.user, &addr(&[2])), None);
    assert_eq!(owner_of(fx.user, &addr(&[2, 0, 7])), None);

    // SESSION-BLIND: the guest is answered what the bound principal is, at
    // every cell above — public, immutable registry data, nothing withheld.
    let guest = SessionId::GUEST;
    for probe in [fx.account.clone(), first_child.clone(), doc, admitted, addr(&[2, 0, 7])] {
        assert_eq!(
            owner_of(guest, &probe),
            owner_of(fx.user, &probe),
            "the guest and the bound principal are answered alike"
        );
    }
}

/// §6/`Op::RegisterNode`: a bound session is the ONLY gate M10 and M3 hold
/// on node admission — `Namespace::register_node` takes no principal and
/// `RegisterNodeError` carries no authority variant — so at this surface an
/// ordinary delegated principal registers a node; confining the op to the
/// board's registrar is the daemon's admission, ahead of `execute`
/// (REG-2.1), and no part of this path. Pinned so the claim is executable
/// rather than a paragraph: a check added anywhere on this path turns this
/// red, which is the conversation such a check owes.
#[test]
fn a_node_registers_under_any_bound_session_not_only_bootstrap() {
    let fx = setup();
    assert_ne!(USER, BOOTSTRAP_PRINCIPAL, "fx.user speaks for an ordinary delegated principal");
    let (node, at) = ack_addr(ex(&fx.febe, fx.user, Op::RegisterNode { addr: tum(&[1, 8]) }));
    assert_eq!(node, addr(&[1, 8]));
    assert_eq!(at, fx.febe.log_position(), "and it committed, like any other write");
}

/// The document family end-to-end: create/insert/retrieve with the V1
/// coordinates (§1/§3), Fork ≠ Version (§3), origin attribution, COMPARE,
/// FINDDOCSCONTAINING, COPY, DELETE + SHOWDELETIONS, REARRANGE.
///
/// Under the version-chain model a document is either edited in place (a
/// draft) or versioned (a published edition), never both (PUB-2.9,
/// PUB-2.11): the content lives in an EDITION it was deposited into
/// (PUB-2.59), the version is the edition's, and the in-place edits run in a
/// DRAFT that transcludes the edition's content (PUB-2.27's own staging
/// shape) — so SHOWDELETIONS still has an address the version holds.
#[test]
fn the_document_family_answers_end_to_end() {
    let fx = setup();
    let edition = create_edition(&fx);
    let (_start, at) = deposit3(&fx, &edition);

    // Read-your-writes for a sequential client (G0): the later snapshot's
    // as_of is ≥ the write's committed coordinate.
    let (items, as_of) = delivery(ex(
        &fx.febe,
        fx.user,
        Op::RetrieveV { specs: vec![Spec { doc: edition.clone(), span: vspan(1, 1, 3) }] },
    ));
    // Three per-byte positions, one deposit: one byte-run item of three.
    assert_eq!(items.0.len(), 1);
    assert!(
        matches!(&items.0[0], DeliveryItem::Bytes(run) if run.len() == 3),
        "one run of three positions: {items:?}"
    );
    assert!(as_of >= at, "a later read sees at least the coordinate the write committed at");

    let (bound, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpan { doc: edition.clone() }));
    assert_ne!(bound, SpanSet::empty());
    let (exact, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpanSet { doc: edition.clone() }));
    assert_ne!(exact, SpanSet::empty());

    // Fork mints an EMPTY document (shares no content); Version is the
    // content-sharing fork (§3) — the two must not be conflated.
    let (fork, _) = ack_addr(ex(&fx.febe, fx.user, Op::Fork { published: None }));
    let (fork_set, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpanSet { doc: fork.clone() }));
    assert_eq!(fork_set, SpanSet::empty());
    let (version, _) = ack_addr(ex(&fx.febe, fx.user, Op::Version { d_src: edition.clone(), published: None }));
    let (version_set, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpanSet { doc: version.clone() }));
    assert_ne!(version_set, SpanSet::empty());

    // The version's content originated in the edition (SHOWORIGIN reports
    // allocators).
    let origins = addrs(ex(&fx.febe, fx.user, Op::ShowOrigin { doc: version.clone(), span: vspan(1, 1, 1) }));
    assert_eq!(origins, vec![edition.clone()]);

    // COMPARE finds address-equal correspondences between the edition and its
    // version.
    let rep = compare(ex(
        &fx.febe,
        fx.user,
        Op::Compare {
            rho1: vec![RegionSpec { doc: edition.clone(), spans: vec![vspan(1, 1, 2)] }.into()],
            rho2: vec![RegionSpec { doc: version.clone(), spans: vec![vspan(1, 1, 2)] }.into()],
            cur: None,
        },
    ));
    assert!(!rep.0.is_empty(), "the edition and its version share address-equal content");

    // Present-tense containers of the edition's first element: at least the
    // edition and its version.
    let holders = addrs(ex(
        &fx.febe,
        fx.user,
        Op::FindDocsContaining {
            regions: vec![RegionSpec { doc: edition.clone(), spans: vec![vspan(1, 1, 1)] }],
        },
    ));
    assert!(holders.contains(&edition), "the document that allocated the element contains it");
    assert!(holders.contains(&version), "the version that shares it contains it too");

    // COPY transcludes into the empty fork; its arrangement is now non-empty.
    ack(ex(&fx.febe, fx.user, Op::Copy { doc: fork.clone(), at: vp(1, 1), specs: vec![vspec(&edition, 1, 1)], as_of: head(&fx) }));
    let (fork_set, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpanSet { doc: fork.clone() }));
    assert_ne!(fork_set, SpanSet::empty());

    // The in-place edits run in a DRAFT staged from the edition (PUB-2.27):
    // the edition itself refuses them (PUB-2.11).
    let rej = rejected(ex(&fx.febe, fx.user, Op::Delete { doc: edition.clone(), p: vp(1, 3), width: nat(1), as_of: head(&fx) }));
    assert_eq!(rej.code, RejectCode::PublishedTarget);
    let draft = create_doc(&fx);
    ack(ex(&fx.febe, fx.user, Op::Copy { doc: draft.clone(), at: vp(1, 1), specs: vec![vspec(&edition, 1, 3)], as_of: head(&fx) }));

    // DELETE closes the gap in the draft; the removed I-address is still current
    // in the version — exactly SHOWDELETIONS' a-with-b half.
    ack(ex(&fx.febe, fx.user, Op::Delete { doc: draft.clone(), p: vp(1, 3), width: nat(1), as_of: head(&fx) }));
    let rep = deletions(ex(&fx.febe, fx.user, Op::ShowDeletions { d_a: draft.clone(), d_b: version.clone() }));
    assert_eq!(rep.deleted_from_a_with_b.len(), 1);
    assert!(rep.deleted_from_b_with_a.is_empty(), "nothing was deleted from the version");

    // REARRANGE (pivot, 3 cuts) over the remaining two elements.
    ack(ex(
        &fx.febe,
        fx.user,
        Op::Rearrange { doc: draft.clone(), cuts: vec![vp(1, 1), vp(1, 2), vp(1, 3)], as_of: head(&fx) },
    ));

    assert!(fx.febe.log_position() >= at, "the log never regresses past a committed write (G0)");
}

/// The version-chain model's three refusals, as M10 surfaces them (owner
/// ruling D2b: the crates refuse, M10 lowers): each is its own permanent
/// code, none carries a site, and the declared deposit is the one insert a
/// published document admits (PUB-2.11, PUB-2.7, PUB-2.9, PUB-2.59).
#[test]
fn the_version_chain_refusals_surface_as_their_own_permanent_codes() {
    let fx = setup();
    let edition = create_edition(&fx);
    deposit3(&fx, &edition);
    let draft = create_doc(&fx);
    let (draft_start, _) = insert3(&fx, &draft);
    let before = fx.febe.log_position();

    // PUB-2.11: the five in-place edits on the edition.
    let undeclared = Op::Insert {
        doc: edition.clone(),
        at: vp(1, 4),
        values: vec![skep_content::Val::new(vec![b'x'])],
        deposit: Deposit::Undeclared,
        as_of: head(&fx),
    };
    let refusals = vec![
        (OpKind::Insert, ex(&fx.febe, fx.user, undeclared)),
        (
            OpKind::Copy,
            ex(
                &fx.febe,
                fx.user,
                Op::Copy { doc: edition.clone(), at: vp(1, 4), specs: vec![vspec(&draft, 1, 1)], as_of: head(&fx) },
            ),
        ),
        // The write by identity is an in-place edit as `copy` is: an ispan of
        // the draft's own bytes, named by address, into the edition.
        (
            OpKind::Reinstate,
            ex(
                &fx.febe,
                fx.user,
                Op::Reinstate {
                    doc: edition.clone(),
                    at: vp(1, 4),
                    ispans: vec![ShotIspan {
                        origin: draft.clone(),
                        ispan: Ispan::new(draft_start.clone(), nat(1)).expect("a content ispan"),
                    }],
                    as_of: head(&fx),
                },
            ),
        ),
        (
            OpKind::Delete,
            ex(&fx.febe, fx.user, Op::Delete { doc: edition.clone(), p: vp(1, 1), width: nat(1), as_of: head(&fx) }),
        ),
        (
            OpKind::Rearrange,
            ex(
                &fx.febe,
                fx.user,
                Op::Rearrange { doc: edition.clone(), cuts: vec![vp(1, 1), vp(1, 2), vp(1, 3)], as_of: head(&fx) },
            ),
        ),
        // PUB-2.7: an explicit private member of the owner's published edition.
        (
            OpKind::Version,
            ex(&fx.febe, fx.user, Op::Version { d_src: edition.clone(), published: Some(false) }),
        ),
        // PUB-2.9: any version of the owner's private draft.
        (
            OpKind::Version,
            ex(&fx.febe, fx.user, Op::Version { d_src: draft.clone(), published: None }),
        ),
    ];
    let expected = [
        RejectCode::PublishedTarget,
        RejectCode::PublishedTarget,
        RejectCode::PublishedTarget,
        RejectCode::PublishedTarget,
        RejectCode::PublishedTarget,
        RejectCode::PrivateVersionOfPublished,
        RejectCode::PrivateSourceVersionless,
    ];
    for ((kind, r), code) in refusals.into_iter().zip(expected) {
        let rej = rejected(r);
        assert_eq!(rej.op, kind);
        assert_eq!(rej.code, code, "{kind:?}");
        assert_eq!(rej.disposition, Disposition::Permanent, "{kind:?}: a permanent class");
        assert!(rej.site.is_none(), "{kind:?}: the face keys on the code alone");
    }
    assert_eq!(fx.febe.log_position(), before, "a refusal commits nothing");

    // The declared deposit at the edition's fresh position lands (PUB-2.59);
    // declared but touching an arranged position, it is refused the same way
    // (the declaration is not a bypass).
    ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Insert {
            doc: edition.clone(),
            at: vp(1, 4),
            values: vec![skep_content::Val::new(vec![b'r'])],
            deposit: declared(),
            as_of: head(&fx),
        },
    ));
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::Insert {
            doc: edition.clone(),
            at: vp(1, 2),
            values: vec![skep_content::Val::new(vec![b'r'])],
            deposit: declared(),
            as_of: head(&fx),
        },
    ));
    assert_eq!(rej.code, RejectCode::PublishedTarget);
    // The declaration NAMES the class and M5 tests it (PUB-2.11, RES-249):
    // declared under a type the deposit class does not hold — the edition's
    // own address, no class type at all — the fresh position a member is
    // admitted at is refused the same way, and M10 lowers M5's verdict
    // unchanged.
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::Insert {
            doc: edition.clone(),
            at: vp(1, 5),
            values: vec![skep_content::Val::new(vec![b'r'])],
            deposit: Deposit::Declared(edition.clone()),
            as_of: head(&fx),
        },
    ));
    assert_eq!(rej.code, RejectCode::PublishedTarget);
    // The inherited version of the edition is admitted (PUB-2.8).
    ack_addr(ex(&fx.febe, fx.user, Op::Version { d_src: edition, published: None }));
}

/// The link family end-to-end: MAKELINK (no dedup), raw reads with the
/// in-band ⟨⟩ ≠ ⊥ FOLLOWLINK contract (§2), the M8 region/descriptor/
/// pointwise/lineage reads, EDITLINK's read-assembled successor (§4),
/// idempotent zero-step EMIT (§3), and the active-view consequences of
/// NULLIFY.
#[test]
fn the_link_family_answers_end_to_end() {
    let fx = setup();
    let d = create_doc(&fx);
    let (start, _) = insert3(&fx, &d);
    let region = vec![vspan(1, 1, 3)];

    let make = || Op::MakeLink {
        home: d.clone(),
        from: SlotArg::Resolve(vec![vspec(&d, 1, 1)]),
        to: SlotArg::Resolve(vec![vspec(&d, 2, 1)]),
        ty: SlotArg::Resolve(vec![vspec(&d, 3, 1)]),
        replaces: None,
    };
    let (l1, _) = ack_addr(ex(&fx.febe, fx.user, make()));
    let (l2, _) = ack_addr(ex(&fx.febe, fx.user, make()));
    assert_ne!(l1, l2); // MAKELINK never dedups — distinct links always

    // Raw reads: value-or-None, and FOLLOWLINK's in-band Result — absence is
    // Err(Invalid) INSIDE Response::Follow, never a Rejection (§2).
    assert!(
        link_value(ex(&fx.febe, fx.user, Op::ReadLink { links: vec![l1.clone()] })).is_some(),
        "a resident link reads back as a value"
    );
    assert!(
        link_value(ex(&fx.febe, fx.user, Op::ReadLink { links: vec![ghost_link(&d, 99)] })).is_none(),
        "an address no MAKELINK minted reads back as ⊥"
    );
    let cov = follow(ex(&fx.febe, fx.user, Op::FollowLink { a: l1.clone(), slot: FROM }));
    assert_ne!(cov.expect("the FROM slot exists"), SpanSet::empty());
    assert!(
        follow(ex(&fx.febe, fx.user, Op::FollowLink { a: ghost_link(&d, 99), slot: FROM })).is_err(),
        "following a non-link answers Invalid in band"
    );
    assert!(
        follow(ex(&fx.febe, fx.user, Op::FollowLink { a: l1.clone(), slot: 9 })).is_err(),
        "following a slot past the arity answers Invalid in band"
    );

    // Region family (foundation ∩ active).
    assert!(
        !ispans(ex(
            &fx.febe,
            fx.user,
            Op::Image { d: d.clone(), region: region.clone(), own: false, cur: None }
        ))
        .is_empty(),
        "the region has a V→I image"
    );
    assert_eq!(count(ex(&fx.febe, fx.user, Op::CountV { d: d.clone(), region: region.clone() })), 2);
    let found = addrs(ex(&fx.febe, fx.user, Op::FindLinksV { d: d.clone(), region: region.clone() }));
    assert!(found.contains(&l1), "the first link is discovered from the region");
    assert!(found.contains(&l2), "the second link is discovered from the region");
    let w = page(ex(
        &fx.febe,
        fx.user,
        Op::WindowV { d: d.clone(), region: region.clone(), cur: None, n: 1, values: false },
    ));
    assert_eq!(w.batch.len(), 1);
    assert!(!w.exhausted, "a window of one over two links has a next page");
    assert!(
        !endsets(ex(&fx.febe, fx.user, Op::RetrieveEndsets { d: d.clone(), region: region.clone() }))
            .is_empty(),
        "the region's links report their endsets"
    );

    // Descriptor family (address-keyed, home-projected, total).
    let home_q = || FourSet {
        home: SlotSpec::Spans(enc([&d])),
        from: SlotSpec::Any,
        to: SlotSpec::Any,
        ty: SlotSpec::Any,
    };
    let ftt = addrs(ex(&fx.febe, fx.user, Op::FindLinksFtt { q: home_q() }));
    assert!(ftt.contains(&l1), "the first link is homed in d");
    assert!(ftt.contains(&l2), "the second link is homed in d");
    assert!(
        count(ex(&fx.febe, fx.user, Op::CountFtt { q: home_q() })) >= 2,
        "the descriptor census counts at least the two links just made"
    );
    let w = page(ex(&fx.febe, fx.user, Op::WindowFtt { q: home_q(), cur: None, n: 1, values: false }));
    assert_eq!(w.batch.len(), 1);

    // Pointwise projection & discoverability.
    let (proj, _) = spanset(ex(&fx.febe, fx.user, Op::Project { a: l1.clone(), slot: FROM, d: d.clone(), region: whole_content(), cur: None }));
    assert_ne!(proj, SpanSet::empty());
    assert!(
        bool_val(ex(&fx.febe, fx.user, Op::DiscoverableFrom { a: l1.clone(), d: d.clone(), region: whole_surface(), cur: None })),
        "an active link over d's arrangement is discoverable from d"
    );

    // EDITLINK: content successor assembled by M10 off a prior snapshot (§4).
    let (succ, claim1, _) = ack_edit(ex(
        &fx.febe,
        fx.user,
        Op::EditLink {
            original: l1.clone(),
            successor: SuccessorSpec {
                from: vec![vspec(&d, 1, 1)].into(),
                to: vec![vspec(&d, 2, 1)].into(),
                ty: SlotArg::Resolve(vec![vspec(&d, 3, 1)]),
            },
            d_s: d.clone(),
            d_a: d.clone(),
        },
    ));
    assert_ne!(succ, l1);

    // AssertSup + archival lineage (flipped slot convention: old ⇐ FROM).
    let (claim2, _) =
        ack_addr(ex(&fx.febe, fx.user, Op::AssertSup { home: d.clone(), old: l1.clone(), new: l2.clone() }));
    let in_claims = claims(ex(&fx.febe, fx.user, Op::InClaims { y: l1.clone(), view: View::Active }));
    assert_eq!(in_claims.len(), 2); // editlink's claim + the explicit assert_sup claim
    assert!(
        in_claims.iter().any(|c| c.claim == claim1 && c.new == succ),
        "editlink's own claim names its successor as what supersedes l1"
    );
    assert!(
        in_claims.iter().any(|c| c.claim == claim2 && c.new == l2 && c.active),
        "the explicit assert_sup claim names l2, and is active"
    );
    let out_claims = claims(ex(&fx.febe, fx.user, Op::OutClaims { x: l2.clone(), view: View::Active }));
    assert_eq!(out_claims.len(), 1);
    assert_eq!(out_claims[0].claim, claim2);

    // Idempotent zero-step EMIT (§3): a dedup hit returns (incumbent,
    // base_seq) with no commit — marshaled identically to the miss.
    let emit = || Op::Emit { home: d.clone(), ty: pred_def_ty(), from: start.clone(), to: vec![] };
    let (e1, at1) = ack_addr(ex(&fx.febe, fx.user, emit()));
    let before = fx.febe.log_position();
    let (e2, at2) = ack_addr(ex(&fx.febe, fx.user, emit()));
    assert_eq!(e2, e1);
    assert_eq!(at2, at1);
    assert_eq!(fx.febe.log_position(), before);

    // Pre-edit survival preview (the last-witness condition over the active
    // view): l1/l2/succ keep witnesses at ordinals 2–3, but the pred-def
    // tuple's only content anchor IS the element being deleted — it alone
    // is reported dropped from d.
    let rep = orphans(ex(&fx.febe, fx.user, Op::DeleteOrphans { d: d.clone(), p: vp(1, 1), width: nat(1) }));
    assert_eq!(rep.orphaned, vec![e1.clone()]);

    // NULLIFY retracts l2: present-state reads are active-filtered
    // (foundation ∩ active — the region family stabs the link-store index,
    // so the unseated editlink successor and the pred-def tuple, whose
    // endsets cover these I-extents, still surface), and discoverable_from
    // is compound "reachable AND active". The retraction tuple itself
    // surfaces too: nullify deposits [enc({home}), enc({target}), [R]], and
    // enc is the subtree-span encoding (AD), so a document-homed FROM covers
    // every content I-extent under d — and the retraction is active.
    let (retraction, _) =
        ack_addr(ex(&fx.febe, fx.user, Op::Nullify { home: d.clone(), target: l2.clone() }));
    assert!(
        !bool_val(ex(&fx.febe, fx.user, Op::DiscoverableFrom { a: l2.clone(), d: d.clone(), region: whole_surface(), cur: None })),
        "a retracted link is no longer discoverable: the compound is reachable AND active"
    );
    let found = addrs(ex(&fx.febe, fx.user, Op::FindLinksV { d: d.clone(), region: region.clone() }));
    assert!(found.contains(&l1), "l1 survives its own supersession — a claim is not a retraction");
    assert!(found.contains(&succ), "the unseated editlink successor still stabs the index");
    assert!(found.contains(&e1), "the pred-def tuple's endsets still cover these I-extents");
    assert!(found.contains(&retraction), "the retraction tuple is itself an active link over d");
    assert!(!found.contains(&l2), "the nullified link is filtered out of the active view");
    assert_eq!(count(ex(&fx.febe, fx.user, Op::CountV { d: d.clone(), region })), 4);
}

/// The wire's slot index is a client-chosen `usize` that M10 hands straight to
/// a 1-based lookup — `Op::FollowLink` to M7's `followlink`, `Op::Project`
/// through M8's `project_on` to the same — and both are a GUEST's reads. At
/// either extreme, 0 and `usize::MAX`, each is ANSWERED exactly as a slot past
/// the arity is: FOLLOWLINK's in-band `Err(Invalid)`, PROJECT's `NotALink`. A
/// lookup rewritten to subtract before it range-checks makes slot 0 a remote
/// panic, and this is what turns red.
#[test]
fn a_slot_index_at_either_extreme_is_answered_never_faulted() {
    let fx = setup();
    let (d, l) = linked_doc(&fx);
    for slot in [0, usize::MAX] {
        assert!(
            follow(ex(&fx.febe, SessionId::GUEST, Op::FollowLink { a: l.clone(), slot })).is_err(),
            "slot {slot}: Invalid, in band"
        );
        let rej = rejected(ex(
            &fx.febe,
            SessionId::GUEST,
            Op::Project { a: l.clone(), slot, d: d.clone(), region: whole_content(), cur: None },
        ));
        assert_eq!(rej.code, RejectCode::NotALink, "slot {slot}");
    }
}

/// §5/§6: every failure arrives as a typed, classified, localized rejection —
/// the session gate, the Reorder/Permanent disposition policy, M6's threaded
/// FaultSite vs the fieldless M5/M8 lowerings, the M10-side editlink guard,
/// and the as-built supersession fence.
#[test]
fn refusals_arrive_typed_classified_and_localized() {
    let fx = setup();
    let d = create_doc(&fx);
    let (start, _) = insert3(&fx, &d);

    // Write on an unbound (closed) session: Unauthenticated, pre-transaction.
    let retired = fx.febe.open_session(PrincipalId(9));
    fx.febe.close_session(retired);
    let rej = rejected(ex(
        &fx.febe,
        retired,
        Op::Insert {
            doc: d.clone(),
            at: vp(1, 1),
            values: vec![skep_content::Val::new(vec![1u8])],
            deposit: Deposit::Undeclared,
            as_of: head(&fx),
        },
    ));
    assert_eq!(rej.op, OpKind::Insert);
    assert_eq!(rej.code, RejectCode::Unauthenticated);
    assert_eq!(rej.disposition, Disposition::Permanent);

    // M6's DocNotRegistered carries the offending document into the site;
    // ambiguous registration codes are hinted Reorder (§5).
    let ghost = addr(&[1, 0, 1, 0, 77]);
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::RetrieveV { specs: vec![Spec { doc: ghost.clone(), span: vspan(1, 1, 1) }] },
    ));
    assert_eq!(rej.code, RejectCode::DocNotRegistered);
    assert_eq!(rej.disposition, Disposition::Reorder);
    assert_eq!(rej.site.expect("M6 localizes").addr, Some(ghost.clone()));

    // M5's same-named code is fieldless — site None (§5).
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::Delete { doc: ghost, p: vp(1, 1), width: nat(1), as_of: head(&fx) },
    ));
    assert_eq!(rej.code, RejectCode::DocNotRegistered);
    assert_eq!(rej.disposition, Disposition::Reorder);
    assert!(rej.site.is_none(), "M5's DocNotRegistered is fieldless, so nothing localizes it");

    // The canonical out-of-order retraction: BadTarget ⇒ Reorder (§5).
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::Nullify { home: d.clone(), target: ghost_link(&d, 99) },
    ));
    assert_eq!(rej.code, RejectCode::BadTarget);
    assert_eq!(rej.disposition, Disposition::Reorder);

    // M10's own editlink guard: an ill-formed (link-subspace) content VSpec
    // is a typed IllFormedSpec, never M5's silent ⟨⟩ clip (§4). A good spec
    // rides ahead of it, so the reported `site.index` is the offender's
    // position and not the only position there was.
    let ill_formed = skep_arrangement::VSpec { source: d.clone(), span: vspan(2, 1, 1) };
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::EditLink {
            original: ghost_link(&d, 99),
            successor: SuccessorSpec {
                from: vec![vspec(&d, 1, 1), ill_formed].into(),
                to: vec![].into(),
                ty: SlotArg::Addrs(vec![d.clone()]),
            },
            d_s: d.clone(),
            d_a: d.clone(),
        },
    ));
    assert_eq!(rej.op, OpKind::EditLink);
    assert_eq!(rej.code, RejectCode::IllFormedSpec);
    assert_eq!(rej.disposition, Disposition::Permanent);
    assert_eq!(
        rej.site.expect("M10 localizes its own successor faults").index,
        Some(1),
        "the second spec is the offender, and the rejection says which"
    );

    // The same guard on the other fault a successor spec can carry: a source
    // M3 does not know resolves to ⟨⟩, so it is refused instead of committed
    // as an empty slot — and hinted Reorder, since a client that arrives
    // ahead of its own CREATENEWDOCUMENT may reissue (§4).
    let unregistered =
        skep_arrangement::VSpec { source: addr(&[1, 0, 1, 0, 78]), span: vspan(1, 1, 1) };
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::EditLink {
            original: ghost_link(&d, 99),
            successor: SuccessorSpec {
                from: vec![vspec(&d, 1, 1), unregistered].into(),
                to: vec![].into(),
                ty: SlotArg::Addrs(vec![d.clone()]),
            },
            d_s: d.clone(),
            d_a: d.clone(),
        },
    ));
    assert_eq!(rej.op, OpKind::EditLink);
    assert_eq!(rej.code, RejectCode::SourceNotRegistered);
    assert_eq!(rej.disposition, Disposition::Reorder);
    assert_eq!(rej.site.expect("M10 localizes its own successor faults").index, Some(1));

    // The as-built [K_sup] emit fence lowers to DcViolation (report: drift):
    // supersession claims write only via AssertSup/EditLink.
    let make = || Op::MakeLink {
        home: d.clone(),
        from: SlotArg::Resolve(vec![vspec(&d, 1, 1)]),
        to: SlotArg::Resolve(vec![vspec(&d, 2, 1)]),
        ty: SlotArg::Resolve(vec![vspec(&d, 3, 1)]),
        replaces: None,
    };
    let (l1, _) = ack_addr(ex(&fx.febe, fx.user, make()));
    let (l2, _) = ack_addr(ex(&fx.febe, fx.user, make()));
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::Emit { home: d.clone(), ty: supersedes_ty(), from: l1.clone(), to: vec![l2] },
    ));
    assert_eq!(rej.code, RejectCode::DcViolation);
    assert_eq!(rej.disposition, Disposition::Permanent);

    // Contrast with FOLLOWLINK's in-band Invalid: Project's non-link IS a
    // precondition failure and IS lowered (§2).
    let rej = rejected(ex(&fx.febe, fx.user, Op::Project { a: start, slot: FROM, d: d.clone(), region: whole_content(), cur: None }));
    assert_eq!(rej.code, RejectCode::NotALink);
    assert_eq!(rej.disposition, Disposition::Permanent);

    // A link-subspace region is BadRegion (M8 gates; M10 forwards verbatim).
    let rej = rejected(ex(
        &fx.febe,
        fx.user,
        Op::WindowV { d: d.clone(), region: vec![vspan(2, 1, 1)], cur: None, n: 1, values: false },
    ));
    assert_eq!(rej.code, RejectCode::BadRegion);
    assert_eq!(rej.disposition, Disposition::Permanent);

    // Append-only allocations: a re-registered node is NotFresh — Permanent,
    // steering to re-derivation, never reissue-polling (§5).
    ack_addr(ex(&fx.febe, fx.boot, Op::RegisterNode { addr: tum(&[1, 7]) }));
    let rej = rejected(ex(&fx.febe, fx.boot, Op::RegisterNode { addr: tum(&[1, 7]) }));
    assert_eq!(rej.code, RejectCode::NotFresh);
    assert_eq!(rej.disposition, Disposition::Permanent);

    // Re-delegating an already-delegated prefix: ω(new_prefix) now names the
    // delegated principal, so M3's pinned gate order rejects NotAuthorized
    // (Permanent) before freshness is even checked.
    let rej = rejected(ex(
        &fx.febe,
        fx.boot,
        Op::Delegate { new_prefix: fx.account.tumbler().clone(), new_id: PrincipalId(8) },
    ));
    assert_eq!(rej.code, RejectCode::NotAuthorized);
    assert_eq!(rej.disposition, Disposition::Permanent);
}

/// THE WELL-KNOWN CREATION (the mailbox design §2, §3; REG-4.131):
/// `create_well_known_document` creates the account's document at the slot
/// it names — `ack_addr`, in the slot's own state: the mailbox at 2 a
/// PRIVATE document, the bio at 3, the link page at 4 and the policy
/// document at 5 each PUBLISHED, and each holding nothing, no member on its
/// chain. A second call at a slot is answered `ack_addr` with the SAME
/// address at the position it was judged at and commits nothing, the log
/// position unmoved, and a document at one slot answers nothing for another;
/// and the store's refusals arrive lowered as `create_new_document`'s are,
/// nothing committed, at every slot — `not_owner`, PERMANENT, for every
/// caller who is not the account's effective owner, whether the account is
/// registered or not, and `not_an_account`, REORDER, for an address that is
/// no registered account, asked by the principal that owns the space it
/// names — with the store's own refusal of the system account,
/// `system_account_no_well_known`, PERMANENT, whoever asks. M10 holds
/// neither of the daemon's two refusals of its own: the account here has no
/// home page when its mailbox is minted, and its next flagless create is
/// still its home, born published.
#[test]
fn a_well_known_creation_lands_once_per_slot_and_the_stores_refusals_arrive_lowered() {
    use skep_namespace::{well_known_address, WellKnownSlot};
    let fx = setup();
    let create = |account: &skep_address::Address, slot: WellKnownSlot| {
        Op::CreateWellKnownDocument { account: account.clone(), slot }
    };
    let mint = |account: &skep_address::Address| create(account, WellKnownSlot::Mailbox);

    let before = fx.febe.log_position();
    let (mailbox, minted_at) = ack_addr(ex(&fx.febe, fx.user, mint(&fx.account)));
    assert_eq!(Some(&mailbox), skep_namespace::mailbox_address(&fx.account).as_ref(), "slot 2");
    assert!(minted_at > before, "the mint commits a transaction of its own");
    assert_eq!(fx.febe.log_position(), minted_at);
    let (doc, published, ..) =
        doc_metadata(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![mailbox.clone()] }));
    assert_eq!(doc, mailbox);
    assert!(!published, "born private");

    // The home, after it: the mint moved no count.
    let (home, home_at) = ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::CreateNewDocument { account: fx.account.clone(), published: None },
    ));
    assert_eq!(Some(&home), skep_namespace::first_document_address(&fx.account).as_ref());
    assert!(home_at > minted_at);

    // A second call: the same address, nothing committed, and its position
    // the one it was judged at — the home's, not the mint's.
    let (again, judged_at) = ack_addr(ex(&fx.febe, fx.user, mint(&fx.account)));
    assert_eq!(again, mailbox, "the same address");
    assert_eq!(fx.febe.log_position(), home_at, "nothing committed");
    assert_eq!(judged_at, home_at, "the position the call read");

    // The three published slots, with the mailbox standing: each is created
    // at its own address, published and holding nothing, and once.
    for slot in [WellKnownSlot::Bio, WellKnownSlot::Policy, WellKnownSlot::LinkPage] {
        let expected = well_known_address(&fx.account, slot).expect("an account's slot");
        let before = fx.febe.log_position();
        let (created, at) = ack_addr(ex(&fx.febe, fx.user, create(&fx.account, slot)));
        assert_eq!(created, expected, "{slot:?}: its own address, whatever stands at another slot");
        assert!(at > before, "{slot:?}: the creation commits a transaction of its own");
        let (doc, published, _owner, birth, ..) =
            doc_metadata(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![created.clone()] }));
        assert_eq!(doc, created);
        assert!(published, "{slot:?}: created published, the slot's own state");
        assert_eq!(birth, None, "{slot:?}: it holds no version");
        let standing = fx.febe.log_position();
        let (again, judged_at) = ack_addr(ex(&fx.febe, fx.user, create(&fx.account, slot)));
        assert_eq!((again, judged_at), (created, standing), "{slot:?}: the second call");
        assert_eq!(fx.febe.log_position(), standing, "{slot:?}: nothing committed");
    }

    // Not the owner: a seated stranger, the principal seated above the
    // account, and anyone naming an address that is no account at all.
    let (prefix, _) = maybe_addr(ex(&fx.febe, fx.boot, Op::NextAccountPrefix { parent: node1() }));
    let prefix = prefix.expect("the genesis node has a delegable next-form prefix");
    let (other_account, _) = ack_addr(ex(
        &fx.febe,
        fx.boot,
        Op::Delegate { new_prefix: prefix.tumbler().clone(), new_id: PrincipalId(8) },
    ));
    let stranger = fx.febe.open_session(PrincipalId(8));
    let unregistered = addr(&[1, 0, 77]);
    let standing = fx.febe.log_position();
    for slot in WellKnownSlot::ALL {
        for (session, account, who) in [
            (stranger, &fx.account, "a seated stranger"),
            (fx.boot, &fx.account, "the principal seated above the account"),
            (fx.user, &other_account, "an owner naming another's account"),
            (fx.user, &unregistered, "a non-owner naming an unregistered account"),
        ] {
            let rej = rejected(ex(&fx.febe, session, create(account, slot)));
            assert_eq!(rej.op, OpKind::CreateWellKnownDocument, "{who} at {slot:?}");
            assert_eq!(rej.code, RejectCode::NotOwner, "{who} at {slot:?}");
            assert_eq!(rej.disposition, Disposition::Permanent, "{who} at {slot:?}");
            assert!(rej.site.is_none(), "{who}: M3's refusal is fieldless");
        }
        // No account: an unregistered address, and a registered document's,
        // each asked by its effective owner.
        for (session, account, what) in [
            (fx.boot, &unregistered, "an unregistered account address"),
            (fx.user, &mailbox, "a document's address"),
        ] {
            let rej = rejected(ex(&fx.febe, session, create(account, slot)));
            assert_eq!(rej.op, OpKind::CreateWellKnownDocument, "{what} at {slot:?}");
            assert_eq!(rej.code, RejectCode::NotAnAccount, "{what} at {slot:?}");
            assert_eq!(rej.disposition, Disposition::Reorder, "{what} at {slot:?}");
        }
        // The system account: the store's own refusal, under the name the
        // daemon's door refuses the same request by, whoever asks — its own
        // principal, which the store would otherwise answer, among them.
        let system = fx.febe.open_session(skep_namespace::SYSTEM_PRINCIPAL);
        for (session, who) in [(system, "the system principal"), (fx.boot, "the bootstrap principal"), (fx.user, "a user")] {
            let rej = rejected(ex(&fx.febe, session, create(&skep_namespace::system_account(), slot)));
            assert_eq!(rej.op, OpKind::CreateWellKnownDocument, "{who} at {slot:?}");
            assert_eq!(rej.code, RejectCode::SystemAccountNoWellKnown, "{who} at {slot:?}");
            assert_eq!(rej.disposition, Disposition::Permanent, "{who} at {slot:?}");
            assert!(rej.site.is_none(), "{who}: M3's refusal is fieldless");
        }
    }
    assert_eq!(fx.febe.log_position(), standing, "no refusal commits");
}

/// THE STAGING ACT (B3-S10): where `version` refuses a private member of
/// the owner's published edition and any version of the owner's draft, a
/// `stage` of either lands — a PRIVATE document of the owner's account
/// sharing the source's surface, its base recorded. `doc_metadata` serves
/// the draft's `base` and `base_copied` (the member or bare document copied
/// and the count the copy took) with `source` the surface copied, as for a
/// version; the bare edition stages its head; an alternative of the staged
/// draft inherits the base, one hop; an alternative of an unrecorded draft
/// records none; the source itself answers no base; and the base MOVES to
/// the member the draft renders at its shot, the source kept — and stands
/// at a shot keeping it (`keep_base`, skep #944).
#[test]
fn a_stage_lands_private_where_version_refuses_and_doc_metadata_serves_its_base() {
    let fx = setup();
    let edition = create_edition(&fx);
    let (start, _) = deposit3(&fx, &edition);
    let draft = create_doc(&fx);
    insert3(&fx, &draft);
    let (member, _) =
        ack_addr(ex(&fx.febe, fx.user, Op::Version { d_src: edition.clone(), published: None }));
    let (of_edition, _) = ack_addr(ex(&fx.febe, fx.user, Op::Stage { from: edition.clone() }));
    let (of_member, _) = ack_addr(ex(&fx.febe, fx.user, Op::Stage { from: member.clone() }));
    let (of_draft, _) = ack_addr(ex(&fx.febe, fx.user, Op::Stage { from: draft.clone() }));
    let (of_alternative, _) = ack_addr(ex(&fx.febe, fx.user, Op::Stage { from: of_member.clone() }));
    let meta = |doc: &skep_address::Address| {
        let m = sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![doc.clone()] })).expect("doc_metadata answers");
        (m.doc, m.published, m.source, m.base, m.base_copied)
    };
    let (d, published, source, base, copied) = meta(&of_member);
    assert_eq!(d, of_member, "its own trunk");
    assert!(!published, "born private");
    assert_eq!(
        (source, base, copied),
        (Some(member.clone()), Some(member.clone()), Some(nat(3))),
        "the member copied, the base, the three positions the copy took"
    );
    let (_, published, source, base, copied) = meta(&of_edition);
    assert!(!published);
    assert_eq!(
        (source, base, copied),
        (Some(member.clone()), Some(member.clone()), Some(nat(3))),
        "the bare edition stages its head"
    );
    let (_, _, source, base, copied) = meta(&of_draft);
    assert_eq!(
        (source, base, copied),
        (Some(draft.clone()), None, None),
        "an alternative of an unrecorded draft: its source noted, no base"
    );
    let (_, _, source, base, copied) = meta(&of_alternative);
    assert_eq!(
        (source, base, copied),
        (Some(of_member.clone()), Some(member.clone()), Some(nat(3))),
        "inherited, one hop: the source the draft, the base the member"
    );
    let (_, _, source, base, copied) = meta(&member);
    assert_eq!((source, base, copied), (Some(edition.clone()), None, None), "the source answers no base");
    let (set, _) = spanset(ex(&fx.febe, fx.user, Op::RetrieveDocVSpanSet { doc: of_member.clone() }));
    assert_ne!(set, SpanSet::empty(), "the surface, shared");
    // The base moves at the shot the draft renders.
    let shot = skep_febe::Shot {
        base: Some(skep_febe::Base { member: member.clone(), extent: nat(3) }),
        draft: Some(of_member.clone()),
        also: vec![],
        keep_base: false,
        ispans: vec![skep_febe::ShotIspan {
            origin: edition.clone(),
            ispan: skep_febe::Ispan::new(start.clone(), nat(3)).expect("a content ispan"),
        }],
        stretches: Vec::new(),
    };
    let publish = |shot: skep_febe::Shot| {
        ack_addr(ex(
            &fx.febe,
            fx.user,
            Op::Publish {
                target: skep_febe::PublishTarget::Document(edition.clone()),
                shot,
                places: Vec::new(),
                also_places: Vec::new(),
                deposits: skep_febe::PublishDeposits::default(),
            },
        ))
        .0
    };
    let next = publish(shot.clone());
    let (_, _, source, base, copied) = meta(&of_member);
    assert_eq!(
        (source, base, copied),
        (Some(member.clone()), Some(next.clone()), Some(nat(3))),
        "moved to the member rendered, the source kept"
    );
    // A shot keeping the draft's base (skep #944) reaches the store as sent:
    // the member lands, and the base stands where the last publication of
    // the draft moved it.
    let kept = skep_febe::Shot { base: Some(skep_febe::Base { member: next.clone(), extent: nat(3) }), keep_base: true, ..shot };
    let after = publish(kept);
    assert_ne!(after, next, "a member of its own");
    let (_, _, source, base, copied) = meta(&of_member);
    assert_eq!((source, base, copied), (Some(member), Some(next), Some(nat(3))), "the base kept");
}
