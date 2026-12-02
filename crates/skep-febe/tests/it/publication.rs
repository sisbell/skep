//! The three publication reads — the reads M10 composes rather than forwards
//! (PUB-8.12, PUB-8.46, PUB-8.47) — over the public surface: the doc-metadata
//! read answers what a client admits an edition by, its birth version checked
//! against the address `Op::Version` minted; the two reads that take a
//! document demand a registered DOCUMENT and refuse every other tier, ahead of
//! the edition-claim lookup; the three-valued publication flag reaches the
//! store unresolved, each explicit arm as sent; and the any-principal read
//! hands a client the answer set and never the index — every served row
//! carrying the one issuer ω answers for its prefix, the guest answered empty
//! without the index being walked, which a principal's answer walks once.
//! And THE PUBLICATION's dispatch (the link-sets design §5.7): a drafted
//! `publish` is M7's composite — the member and the shot's correspondence
//! records in one commit, the twin fence lowered to `already_published`
//! with the member as its site, and a same-id retry replaying its ack ahead
//! of every fence.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::common;

use common::*;
use skep_arrangement::HasM5;
use skep_febe::{
    Address, Base, CompareRegion, DeliveryItem, Op, OpKind, PublishDeposits, PublishTarget, RegionSpec,
    RejectCode, Ispan, SessionId, Shot, ShotIspan, Spec, UniversalGrant, UniversalIndexRow, Val, FROM,
    TO, TYPE,
};
use skep_namespace::{PrincipalId, BOOTSTRAP_PRINCIPAL};

/// THE PUBLICATION THROUGH THE FRONT DOOR (the link-sets design §5.7): a
/// drafted shot's dispatch is M7's composite — the member minted and, per
/// piece of draft identity re-inserted, one correspondence record homed in
/// the draft, in ONE commit (the ack's `at` is the log position after it,
/// no commit between) — the record readable through `read_link`, typed the
/// correspondence class, `from` the draft's ispan and `to` the member's. A
/// second shot naming the same ispan is lowered `already_published`,
/// permanent, `site.addr` the member, committing nothing. THE MEMO AHEAD OF
/// THE FENCE: `execute` reads the retry memo before it dispatches, and the
/// fence sits inside the transaction, so a retry of the committed shot
/// under the same session and `id` replays its ack — the same member, the
/// same position — and never meets the fence; a fresh `id` does.
#[test]
fn a_drafted_shot_mints_its_records_in_one_commit_and_the_fence_refuses_a_second_naming_the_ispan() {
    let fx = setup();
    let edition = create_edition(&fx);
    let draft = create_doc(&fx);
    let (draft_start, _) = insert3(&fx, &draft);
    let shot = |width: u32| Shot {
        base: None,
        draft: Some(draft.clone()),
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan {
            origin: draft.clone(),
            ispan: Ispan::new(draft_start.clone(), nat(width)).expect("a content ispan"),
        }],
        stretches: Vec::new(),
    };
    let before = fx.febe.log_position();
    let (member, at) = ack_addr(ex_id(&fx.febe, fx.user, b"shot", Op::Publish { target: PublishTarget::Document(edition.clone()), shot: shot(3), places: vec![], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(at, fx.febe.log_position(), "the ack names the one commit's position");
    assert!(at > before);
    // The record, in the draft's link subspace: the draft's first link.
    let record = link_value(ex(&fx.febe, fx.user, Op::ReadLink { links: vec![under(&draft, &[0, 2, 1])] })).expect("the shot's record");
    let one_span = |slot: usize| record.slot(slot).expect("a slot").spans().next().expect("one span").clone();
    assert_eq!(one_span(FROM), Ispan::new(draft_start.clone(), nat(3)).expect("an ispan").iextent(), "`from` the draft's ispan");
    assert_eq!(
        one_span(TO),
        Ispan::new(under(&edition, &[0, 1, 1]), nat(3)).expect("an ispan").iextent(),
        "`to` the member's fresh ispan: the edition's content chain from its first address"
    );
    assert_eq!(
        one_span(TYPE),
        skep_febe::enc([&addr(&[1, 1, 0, 1, 0, 1, 0, 3, 102, 1])]).spans().next().expect("a span").clone(),
        "typed the correspondence class"
    );

    // The twin fence through the lowering: the code, the site, the class.
    let before = fx.febe.log_position();
    let rej = rejected(ex(&fx.febe, fx.user, Op::Publish { target: PublishTarget::Document(edition.clone()), shot: Shot { base: Some(Base { member: member.clone(), extent: nat(3) }), ..shot(1) }, places: vec![], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(rej.code, RejectCode::AlreadyPublished, "{rej}");
    assert_eq!(rej.disposition, skep_febe::Disposition::Permanent);
    assert_eq!(rej.site.expect("the member rides the site").addr.as_ref(), Some(&member));
    assert_eq!(fx.febe.log_position(), before, "the fence commits nothing");

    // The memo ahead of the fence: the same id replays the ack.
    let (replayed, at2) = ack_addr(ex_id(&fx.febe, fx.user, b"shot", Op::Publish { target: PublishTarget::Document(edition.clone()), shot: shot(3), places: vec![], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!((replayed, at2), (member.clone(), at), "the committed shot's ack, replayed; no fence read");
    assert_eq!(fx.febe.log_position(), before, "a replayed ack commits nothing");
    // A fresh id meets the fence.
    let rej = rejected(ex_id(&fx.febe, fx.user, b"shot-again", Op::Publish { target: PublishTarget::Document(edition), shot: Shot { base: Some(Base { member: member.clone(), extent: 3u32.into() }), ..shot(3) }, places: vec![], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(rej.code, RejectCode::AlreadyPublished, "{rej}");
}

/// THE CLAIM AT THE DOCUMENT FORM THROUGH THE FRONT DOOR (skep #692): a
/// drafted shot into an EMPTY edition with `claim: true` and no mint writes
/// the edition claim homed in the edition — its first link, typed the
/// edition class, `from` the edition, `to` the draft — in the one commit
/// with the member; a second claiming publication off that member is
/// lowered `claim_refused`, permanent, `site.addr` the edition and `detail`
/// `member_stands`, committing nothing; the same shot without its claim
/// lands.
#[test]
fn a_first_version_into_an_empty_edition_carries_its_claim_and_a_second_claim_is_refused() {
    let fx = setup();
    let edition = create_edition(&fx);
    let draft = create_doc(&fx);
    let (draft_start, _) = insert3(&fx, &draft);
    let first = Shot {
        base: None,
        draft: Some(draft.clone()),
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan { origin: draft.clone(), ispan: Ispan::new(draft_start.clone(), nat(3)).expect("a content ispan") }],
        stretches: Vec::new(),
    };
    let claimed = PublishDeposits { claim: true, ..PublishDeposits::default() };
    let before = fx.febe.log_position();
    let (member, at) = ack_addr(ex(&fx.febe, fx.user, Op::Publish { target: PublishTarget::Document(edition.clone()), shot: first, places: vec![], also_places: vec![], deposits: claimed.clone() }));
    assert_eq!(member, under(&edition, &[1]), "the edition's first member");
    assert_eq!(at, fx.febe.log_position(), "one commit");
    assert!(at > before);
    let claim = link_value(ex(&fx.febe, fx.user, Op::ReadLink { links: vec![under(&edition, &[0, 2, 1])] })).expect("the edition claim, the edition's first link");
    let one_span = |slot: usize| claim.slot(slot).expect("a slot").spans().next().expect("one span").clone();
    let unit = |a: &skep_address::Address| skep_febe::enc([a]).spans().next().expect("a span").clone();
    assert_eq!(one_span(FROM), unit(&edition), "`from` the edition");
    assert_eq!(one_span(TO), unit(&draft), "`to` the draft");
    assert_eq!(one_span(TYPE), unit(&addr(&[1, 1, 0, 1, 0, 1, 0, 3, 14])), "typed the edition class");
    // A member stands: a claiming shot off it is refused naming the edition,
    // the cause as its detail, nothing committed; without the claim it lands.
    let before = fx.febe.log_position();
    let off_member = Shot { base: Some(Base { member: member.clone(), extent: nat(3) }), draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() };
    let rej = rejected(ex(&fx.febe, fx.user, Op::Publish { target: PublishTarget::Document(edition.clone()), shot: off_member.clone(), places: vec![], also_places: vec![], deposits: claimed }));
    assert_eq!(rej.code, RejectCode::ClaimRefused, "{rej}");
    assert_eq!(rej.disposition, skep_febe::Disposition::Permanent);
    let site = rej.site.expect("the edition rides the site");
    assert_eq!((site.addr.as_ref(), site.index), (Some(&edition), None));
    assert_eq!(rej.detail.as_deref(), Some("member_stands"));
    assert_eq!(fx.febe.log_position(), before, "nothing committed");
    let (second, _) = ack_addr(ex(&fx.febe, fx.user, Op::Publish { target: PublishTarget::Document(edition.clone()), shot: off_member, places: vec![], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(second, under(&edition, &[2]), "the same shot without its claim lands");
}

/// The address `doc` followed by `tail`: `doc.0.1.1` for its first content
/// element, `doc.0.2.1` for its first link.
fn under(doc: &skep_address::Address, tail: &[u32]) -> skep_address::Address {
    let comps = doc.tumbler().iter().cloned().chain(tail.iter().map(|&c| nat(c)));
    skep_address::validate(skep_address::Tumbler::new(comps).expect("nonempty")).expect("T4-valid")
}

/// The two publication reads that take a document (PUB-8.12, PUB-8.46),
/// payload and all.
///
/// The birth version is ONE value, and both halves of it are load-bearing.
/// Its address is a RECONSTRUCTION of M3's version-chain encoding, which
/// fails SILENTLY if that encoding moves — a wrong `D.1` is a well-formed
/// address whose content count is `0` — so the answer is checked against the
/// address `Op::Version` actually minted, and its extent against the content
/// that version shares. A document whose chain has no member reports no
/// birth at all: absent, never zero, which is why the two travel together.
#[test]
fn the_publication_reads_answer_the_metadata_a_client_admits_an_edition_by() {
    let fx = setup();

    // A draft with no chain member: private, owned, and unborn.
    let draft = create_doc(&fx);
    let (doc, published, owner, birth) =
        doc_metadata(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![draft.clone()] }));
    assert_eq!(doc, draft);
    assert!(!published, "an explicit-`false` mint is a draft");
    assert_eq!(owner.expect("ω is total over the registered space"), fx.account);
    assert!(birth.is_none(), "no member, so no extent is read: absent, not zero");

    // A published edition with three deposited positions, versioned once.
    let edition = create_edition(&fx);
    deposit3(&fx, &edition);
    let (member, _) =
        ack_addr(ex(&fx.febe, fx.user, Op::Version { d_src: edition.clone(), published: None }));

    let (doc, published, _, birth) =
        doc_metadata(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![edition.clone()] }));
    assert_eq!(doc, edition);
    assert!(published);
    let birth = birth.expect("a document whose chain has a member reports its birth version");
    assert_eq!(
        birth.addr, member,
        "the reported `D.1` is the address the first `version` minted — the one check that \
         catches a reconstruction which has fallen out of step with M3's encoding"
    );
    assert_eq!(birth.extent, nat(3), "the birth extent PUB-3.19's edition test images over");

    // A VERSION MEMBER answers its DOCUMENT's state (PUB-2.15), birth included.
    let (doc, published, _, birth) =
        doc_metadata(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![member.clone()] }));
    assert_eq!(doc, edition, "the argument projects to its trunk document");
    assert!(published);
    assert_eq!(birth.expect("the document's own birth").addr, member);

    // The audit-view lookup answers the class its world composes — this
    // miniature world carries no edition type, so the class is empty — and
    // both reads refuse an unregistered argument rather than inventing one.
    assert!(
        edition_claims(ex(&fx.febe, fx.user, Op::EditionClaims { target: edition })).is_empty()
    );
    let ghost = addr(&[1, 0, 1, 0, 91]);
    let refused = sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![ghost.clone()] })).expect_err("refused in its place");
    assert_eq!(refused.code, RejectCode::DocNotRegistered, "the metadata list's entry");
    let rej = rejected(ex(&fx.febe, fx.user, Op::EditionClaims { target: ghost }));
    assert_eq!(rej.code, RejectCode::DocNotRegistered, "the edition lookup");
}

/// THE COUNT A COPY TOOK AND THE BASE A SHOT RECORDED (skep #1111), on the
/// doc-metadata read. A draft staged off the memberless edition answers
/// `source_copied` beside `source`: the three positions its copy took, and
/// still three after a deposit grows the edition to four — the count noted
/// at the mint, never the source's count read now. An owned `version` of a
/// member answers that member's count; the trunk, a member a shot minted
/// and a document `create_new_document` minted answer none, exactly where
/// they answer no source. A member a shot minted answers in its terms the
/// base its request named — the head it was made off — and the birth shape
/// answers no base.
#[test]
fn doc_metadata_serves_the_count_a_copy_took_and_the_base_a_shot_recorded() {
    let fx = setup();
    let meta = |doc: &skep_address::Address| {
        let m = sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![doc.clone()] })).expect("doc_metadata answers");
        (m.source, m.source_copied, m.terms)
    };
    let edition = create_edition(&fx);
    let (start, _) = deposit3(&fx, &edition);
    let (staged, _) = ack_addr(ex(&fx.febe, fx.user, Op::Stage { from: edition.clone() }));
    assert_eq!(meta(&staged).0.as_ref(), Some(&edition), "the source: the memberless edition");
    assert_eq!(meta(&staged).1, Some(nat(3)), "the three positions the copy took");
    // A deposit into the memberless edition after the copy grows it to four.
    ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Insert {
            doc: edition.clone(),
            at: vp(1, 4),
            values: vec![skep_febe::Val::new(vec![b'd'])],
            deposit: declared(),
            as_of: head(&fx),
        },
    ));
    assert_eq!(
        meta(&staged).1,
        Some(nat(3)),
        "noted at the mint: the edition's four are not the copy's"
    );
    // The birth shape, off the memberless edition: no base recorded.
    let birth = Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan {
            origin: edition.clone(),
            ispan: Ispan::new(start.clone(), nat(4)).expect("a content ispan"),
        }],
        stretches: Vec::new(),
    };
    let publish = |shot: Shot| {
        ack_addr(ex(
            &fx.febe,
            fx.user,
            Op::Publish {
                target: PublishTarget::Document(edition.clone()),
                shot,
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits::default(),
            },
        ))
        .0
    };
    let first = publish(birth);
    let terms = meta(&first).2.expect("a shot member answers its terms");
    assert_eq!((terms.base, terms.base_extent), (None, None), "the birth shape: no base");
    // A shot off the head: its base the head, as its request named it.
    let off_head = Shot {
        base: Some(Base { member: first.clone(), extent: nat(4) }),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan {
            origin: edition.clone(),
            ispan: Ispan::new(start.clone(), nat(4)).expect("a content ispan"),
        }],
        stretches: Vec::new(),
    };
    let second = publish(off_head);
    let terms = meta(&second).2.expect("a shot member answers its terms");
    assert_eq!(
        (terms.base, terms.base_extent),
        (Some(first.clone()), Some(nat(4))),
        "the head it was made off"
    );
    // An owned `version` of a member: the member's count, as its source's.
    let (versioned, _) =
        ack_addr(ex(&fx.febe, fx.user, Op::Version { d_src: second.clone(), published: None }));
    assert_eq!(meta(&versioned).0.as_ref(), Some(&second));
    assert_eq!(meta(&versioned).1, Some(nat(4)), "the member's four");
    // None where no source is: the trunk, a shot member, a created document.
    let created = create_doc(&fx);
    for (what, doc) in
        [("the trunk", &edition), ("a shot member", &second), ("a created document", &created)]
    {
        let (source, copied, _) = meta(doc);
        assert_eq!((source, copied), (None, None), "{what}: no source and no count");
    }
}

/// THE ARRANGEMENT A PUBLISHED DOCUMENT HELD BEFORE ITS FIRST VERSION
/// (PUB-2.66), served un-floated where a request asks. An edition takes
/// `a b c` while memberless, a draft is staged off it, and the birth shot
/// mints version 1 holding `a b` alone. Named the edition, `image` and a
/// `compare` region float to the head; with `own` set they read the
/// edition's own three — what the draft was copied from — and
/// `doc_metadata` answers that count as `own_count`. A later deposit naming
/// the edition lands in the head and leaves the edition's own arrangement
/// where it was. Wherever the address named is its own reading surface —
/// version 1, the draft — the flag changes nothing.
#[test]
fn a_published_documents_arrangement_from_before_version_1_is_read_where_a_request_asks() {
    let fx = setup();
    let own_count = |doc: &Address| {
        sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![doc.clone()] })).expect("doc_metadata answers").own_count
    };
    let image = |d: &Address, own: bool| {
        ispans(ex(&fx.febe, fx.user, Op::Image { d: d.clone(), region: vec![vspan(1, 1, 3)], own, cur: None }))
    };
    let edition = create_edition(&fx);
    let (start, _) = deposit3(&fx, &edition);
    let (draft, _) = ack_addr(ex(&fx.febe, fx.user, Op::Stage { from: edition.clone() }));
    let ispan_of = |width: u32| Ispan::new(start.clone(), nat(width)).expect("a content ispan");
    let birth = Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan { origin: edition.clone(), ispan: ispan_of(2) }],
        stretches: Vec::new(),
    };
    let (version, _) = ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Publish {
            target: PublishTarget::Document(edition.clone()),
            shot: birth,
            places: vec![],
            also_places: vec![],
            deposits: PublishDeposits::default(),
        },
    ));
    assert_eq!(image(&edition, false), vec![ispan_of(2)], "the head's `a b`");
    assert_eq!(image(&edition, true), vec![ispan_of(3)], "the edition's own `a b c`");
    for doc in [&version, &draft] {
        assert_eq!(image(doc, true), image(doc, false), "{doc:?} is its own reading surface");
    }
    let covered = |own: bool| {
        let edition = CompareRegion {
            region: RegionSpec { doc: edition.clone(), spans: vec![vspan(1, 1, 3)] },
            own,
        };
        let draft = RegionSpec { doc: draft.clone(), spans: vec![vspan(1, 1, 3)] };
        compare(ex(
            &fx.febe,
            fx.user,
            Op::Compare { rho1: vec![edition], rho2: vec![draft.into()], cur: None },
        ))
        .iter()
        .fold(nat(0), |sum, pair| sum + &pair.width)
    };
    assert_eq!(covered(true), nat(3), "the draft's `c` pairs the edition's own");
    assert_eq!(covered(false), nat(2), "and not the head's");
    assert_eq!(
        (own_count(&edition), own_count(&version), own_count(&draft)),
        (nat(3), nat(2), nat(3))
    );
    // A deposit naming the edition lands in the head alone.
    ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Insert {
            doc: edition.clone(),
            at: vp(1, 3),
            values: vec![Val::new(vec![b'd'])],
            deposit: declared(),
            as_of: head(&fx),
        },
    ));
    assert_eq!(
        (own_count(&edition), own_count(&version)),
        (nat(3), nat(3)),
        "the edition's own arrangement stays frozen; the head grows"
    );
}

/// WHEN THE TEXT A READER READS LAST CHANGED (skep #1109), on the
/// doc-metadata read: `arranged_at` is the entry of the arrangement a reader
/// of the address named reads (PUB-2.49, PUB-2.50, PUB-2.53). A fresh
/// edition answers none; a deposit while memberless, its own entry. Once
/// `Op::Version` mints its first member the edition answers that member's —
/// the head's, never its own entry, which M5 still holds at the deposit — and
/// a declared deposit naming the edition, landing in the head, moves both. A
/// second `Op::Version` makes a new head: the edition and the new head answer
/// its position, while the older member, a version address reading itself,
/// keeps the deposit's — the one address where what its readers read and
/// what a deposit naming it lands in are two arrangements.
#[test]
fn doc_metadata_says_when_the_arrangement_its_readers_read_last_changed() {
    let kernel = kernel();
    let fx = fixture_on(surface_over(Arc::clone(&kernel)));
    let arranged_at = |doc: &Address| {
        sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![doc.clone()] })).expect("doc_metadata answers").arranged_at
    };
    let own_entry = |doc: &Address| kernel.snapshot().world().m5().arranged_at(doc);
    let edition = create_edition(&fx);
    assert_eq!(arranged_at(&edition), None, "born empty and never arranged");
    let (_, deposited_at) = deposit3(&fx, &edition);
    assert_eq!(arranged_at(&edition), Some(deposited_at), "memberless: its own entry");
    let version = |fx: &Fixture| {
        ack_addr(ex(&fx.febe, fx.user, Op::Version { d_src: edition.clone(), published: None }))
    };
    let (first, first_at) = version(&fx);
    assert_eq!(
        (arranged_at(&edition), arranged_at(&first)),
        (Some(first_at), Some(first_at)),
        "the head's entry"
    );
    assert_eq!(own_entry(&edition), Some(deposited_at), "the edition's own entry, frozen");
    // A declared deposit naming the edition lands in the head.
    let (_, landed_at) = ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Insert {
            doc: edition.clone(),
            at: vp(1, 4),
            values: vec![Val::new(vec![b'd'])],
            deposit: declared(),
            as_of: head(&fx),
        },
    ));
    assert_eq!(
        (arranged_at(&edition), arranged_at(&first)),
        (Some(landed_at), Some(landed_at)),
        "the deposit moved the head"
    );
    // A second version: a new head, and the first member pinned.
    let (second, second_at) = version(&fx);
    assert_eq!(
        (arranged_at(&edition), arranged_at(&second)),
        (Some(second_at), Some(second_at)),
        "the new head's entry"
    );
    assert_eq!(arranged_at(&first), Some(landed_at), "an older member reads itself");
    assert_eq!(own_entry(&edition), Some(deposited_at), "and the edition's own stays put");
}

/// PUB-8.46 and the registration refusal M10 ORIGINATES: the two publication
/// reads that take a document — the only reads whose registration refusal
/// comes from no store — demand a registered DOCUMENT, and the TIER half of
/// that demand is what bounds the edition-claim seam, since the world narrows
/// its `to` range by no level: an account-tier target would ask after every
/// document under it and a node-tier one after the whole store. A registered
/// account, the genesis node and a content element are refused exactly as an
/// unregistered document is, and the registered document beside them is
/// answered. And the refusal comes BEFORE the lookup: the test world's
/// `edition_claims` refuses to answer a target that is not a registered
/// document — the precondition the seam lets an implementer assume — so a
/// front door that asked first and refused after fails here, in the double.
#[test]
fn doc_metadata_and_edition_claims_demand_a_registered_document_not_merely_an_entity() {
    let fx = setup();
    let d = create_doc(&fx);
    let (element, _) = insert3(&fx, &d);
    let ghost = ghost_doc(&fx.account, 91);

    for named in [&fx.account, &node1(), &element, &ghost] {
        let refused = sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![named.clone()] })).expect_err("refused in its place");
        assert_eq!(refused.op, OpKind::DocMetadata);
        assert_eq!(refused.code, RejectCode::DocNotRegistered, "the metadata list's entry on {named:?}");
        let rej = rejected(ex(&fx.febe, fx.user, Op::EditionClaims { target: named.clone() }));
        assert_eq!(rej.op, OpKind::EditionClaims);
        assert_eq!(rej.code, RejectCode::DocNotRegistered, "the edition lookup on {named:?}");
    }
    // The registered document beside them is answered, so the eight refusals
    // are about the ARGUMENT and not about the reads being broken.
    assert_eq!(doc_metadata(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![d.clone()] })).0, d);
    assert!(edition_claims(ex(&fx.febe, fx.user, Op::EditionClaims { target: d })).is_empty());
}

/// PUB-8.16 / PUB-8.21: the three-valued flag rides through UNRESOLVED — M10
/// decides nothing about it, and M3's create path resolves the absent arm. A
/// fresh account's FIRST flagless mint is born PUBLISHED and the next is
/// private, which an M10 that collapsed absent to the wire default could not
/// produce. FORK reduces to a create in the caller's OWN account and resolves
/// the same flag at the same path.
#[test]
fn the_absent_publication_flag_reaches_the_store_unresolved() {
    let fx = setup();
    let published_of = |doc: skep_address::Address| {
        doc_metadata(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![doc] })).1
    };
    let flagless = || Op::CreateNewDocument { account: fx.account.clone(), published: None };

    let (first, _) = ack_addr(ex(&fx.febe, fx.user, flagless()));
    assert!(
        published_of(first),
        "the account's first flagless mint is born published (PUB-8.21)"
    );
    let (second, _) = ack_addr(ex(&fx.febe, fx.user, flagless()));
    assert!(!published_of(second), "every later flagless mint is private (PUB-1.1)");

    // A principal whose account is empty forks that account's published home.
    let (prefix, _) = maybe_addr(ex(&fx.febe, fx.boot, Op::NextAccountPrefix { parent: node1() }));
    ack_addr(ex(
        &fx.febe,
        fx.boot,
        Op::Delegate {
            new_prefix: prefix.expect("a second delegable prefix").tumbler().clone(),
            new_id: PrincipalId(21),
        },
    ));
    let fresh = fx.febe.open_session(PrincipalId(21));
    let (home, _) = ack_addr(ex(&fx.febe, fresh, Op::Fork { published: None }));
    assert!(
        doc_metadata(ex(&fx.febe, fresh, Op::DocMetadata { docs: vec![home] })).1,
        "a fork into an empty account mints that account's published home"
    );
}

/// PUB-8.16 on FORK's EXPLICIT arms: the flag rides through verbatim, and
/// M3's create path honors it as sent. Each cell is one where the explicit
/// flag and the ABSENT one disagree, so a fork that dropped or defaulted the
/// flag answers the other bit — `Some(true)` into an account that already
/// has a document mints a PUBLISHED one where absent mints a draft;
/// `Some(false)` as an empty account's first mint mints a DRAFT where absent
/// mints the published home. (The daemon refuses that explicit-false first
/// mint, PUB-8.20; below the daemon it mints, which is what makes the cell
/// observable here.)
#[test]
fn an_explicit_fork_flag_reaches_the_store_verbatim() {
    let fx = setup();
    let published_of = |session: SessionId, doc: skep_address::Address| {
        doc_metadata(ex(&fx.febe, session, Op::DocMetadata { docs: vec![doc] })).1
    };
    let _ = create_doc(&fx); // the account is no longer empty
    let (fork, _) = ack_addr(ex(&fx.febe, fx.user, Op::Fork { published: Some(true) }));
    assert!(published_of(fx.user, fork), "Some(true) into a non-empty account: published");

    let (prefix, _) = maybe_addr(ex(&fx.febe, fx.boot, Op::NextAccountPrefix { parent: node1() }));
    ack_addr(ex(
        &fx.febe,
        fx.boot,
        Op::Delegate {
            new_prefix: prefix.expect("a second delegable prefix").tumbler().clone(),
            new_id: PrincipalId(22),
        },
    ));
    let fresh = fx.febe.open_session(PrincipalId(22));
    let (first, _) = ack_addr(ex(&fx.febe, fresh, Op::Fork { published: Some(false) }));
    assert!(!published_of(fresh, first), "Some(false) as the first mint: a draft, not the home");
}

/// The any-principal read's served guarantee (PUB-8.47; RES-231, RES-298),
/// asked of the registry through the surface's own owner-of-address read:
/// every served row carries ONE issuer, and it is the seat ω answers for the
/// row's prefix — the answer set, never the index. Vacuous over no rows.
fn assert_served_rows_are_omega_owned(fx: &Fixture, served: &[UniversalGrant]) {
    for r in served {
        let seat =
            effective_owner(ex(&fx.febe, fx.user, Op::EffectiveOwner { addr: r.prefix.clone() }))
                .map(|(seat, _)| seat);
        assert_eq!(r.issuers.len(), 1, "ω is a function: one issuer per served row, {r:?}");
        for issuer in &r.issuers {
            assert_eq!(
                seat.as_ref(),
                Some(issuer),
                "{issuer} does not ω-own {}: the row is the index, not the answer",
                r.prefix
            );
        }
    }
}

/// THE ANY-PRINCIPAL DISCOVERY READ (PUB-8.47) over the surface: the world
/// hands M10 the fold's live universal INDEX, raw, and M10 serves the ANSWER
/// SET — never the index (RES-258). Seeded RAW through the miniature world, so
/// what is exercised is the door's own narrowing (RES-231, RES-264, RES-273,
/// RES-298) and the ruled shape (RES-224), nothing of the engine's fold. THE
/// COMPARE IS ω's, so `X.1` and `Y` are REGISTERED — by the surface's own
/// `delegate` — for the registry to answer them: a stored prefix ω answers
/// the issuer for is served unchanged; one WIDER than the issuer's account
/// (an agent's share over its hirer's prefix) is served as the issuer's own
/// account; a hirer's share over its registered sub-account is NO row, the
/// issuer not the owner, and neither is a stranger's record over a
/// stranger's document — each dropped issuer by issuer, while the record
/// stands in the index; rows GROUP by the served prefix — two stored rows
/// narrowing to one — in prefix order, and every served row carries ONE
/// issuer, the seat ω answers for its prefix. The GUEST is answered EMPTY, an
/// answer and never a refusal (PUB-5.109); every bound principal, the same
/// rows; and nothing is consulted, there being no document argument.
#[test]
fn the_any_principal_discovery_read_hands_a_client_the_answer_set_never_the_index() {
    let fx = setup();
    let read = |session| universal_grants(ex(&fx.febe, session, Op::UniversalGrants));
    let sub = |a: &skep_address::Address, k: u32| -> skep_address::Address {
        let comps = a.tumbler().iter().cloned().chain([nat(k)]);
        skep_address::validate(skep_address::Tumbler::new(comps).expect("nonempty"))
            .unwrap_or_else(|_| panic!("a sub-account of a T4-valid account is T4-valid"))
    };

    // The empty index: zero rows, as_of the head — the shape, not a refusal.
    let r = ex(&fx.febe, fx.user, Op::UniversalGrants);
    assert_eq!(as_of(&r), fx.febe.log_position());
    assert!(universal_grants(r).is_empty(), "no universal grant stands");

    // X, the fixture's account; X.1 beneath it (the agent space); Y, a
    // stranger's account, disjoint from both; and documents under each. X.1
    // and Y are SEATED, each by a `delegate`, so ω answers them: the compare
    // is the registry's (RES-298), and an unseated X.1 would answer X.
    let x = fx.account.clone();
    let x1 = sub(&x, 1);
    ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Delegate { new_prefix: x1.tumbler().clone(), new_id: PrincipalId(31) },
    ));
    let (y, _) = maybe_addr(ex(&fx.febe, fx.boot, Op::NextAccountPrefix { parent: node1() }));
    let y = y.expect("a second top-level account is delegable");
    ack_addr(ex(
        &fx.febe,
        fx.boot,
        Op::Delegate { new_prefix: y.tumbler().clone(), new_id: PrincipalId(21) },
    ));
    assert!(!x.tumbler().to_string().starts_with(&y.tumbler().to_string()));
    let dx = ghost_doc(&x, 5); // X's document
    let dx1 = ghost_doc(&x1, 1); // X.1's document
    let dy = ghost_doc(&y, 1); // Y's document
    let dy2 = ghost_doc(&y, 2); // another of Y's

    // Two row types, one per side of the seam.
    let stored_row = |content_prefix: &skep_address::Address, issuers: &[&skep_address::Address]| {
        UniversalIndexRow {
            content_prefix: content_prefix.clone(),
            issuers: issuers.iter().map(|a| (*a).clone()).collect(),
        }
    };
    let served_row = |prefix: &skep_address::Address, issuers: &[&skep_address::Address]| {
        UniversalGrant {
            prefix: prefix.clone(),
            issuers: issuers.iter().map(|a| (*a).clone()).collect(),
        }
    };
    // The STORED index, deliberately out of prefix order: what each row
    // narrows to is stated beside it.
    seed_universal_grant_index(vec![
        stored_row(&x, &[&x1]),      // RES-264: X.1's share over X, wider ⇒ served at X.1
        stored_row(&dy, &[&x, &y]),  // RES-231: X's record over Y's document ⇒ X dropped; Y's stands
        stored_row(&dx1, &[&x1]),    // ω answers X.1 for its own document ⇒ unchanged
        stored_row(&x1, &[&x, &x1]), // RES-298: X's share over its SEATED X.1 ⇒ X dropped; X.1's own stands
        stored_row(&dy2, &[&x1]),    // X.1's record over Y's other document ⇒ no row at all
        stored_row(&dx, &[&x]),      // ω answers X for its own document ⇒ unchanged
    ]);

    let served = read(fx.user);
    assert_eq!(
        served,
        vec![
            served_row(&dx, &[&x]),
            served_row(&x1, &[&x1]),
            served_row(&dx1, &[&x1]),
            served_row(&dy, &[&y]),
        ],
        "the answer set: covered prefixes, grouped, in prefix order"
    );
    assert!(served.is_sorted_by_key(|r| r.prefix.clone()), "prefix order");
    assert!(served.iter().all(|r| r.prefix != dy2), "a disjoint pair contributes no row");
    // RES-231 and RES-298 in one sentence: the served set never names an
    // issuer who is not the owner, whatever the index holds.
    assert_served_rows_are_omega_owned(&fx, &served);

    // THE GUEST is answered EMPTY, never refused (PUB-5.109); a SECOND bound
    // principal is handed the same rows: the set is a board population, not
    // the requester's.
    let r = ex(&fx.febe, SessionId::GUEST, Op::UniversalGrants);
    assert_eq!(as_of(&r), fx.febe.log_position(), "an answer, stamped like any read");
    assert!(universal_grants(r).is_empty(), "the guest is outside every grant");
    let other = fx.febe.open_session(OTHER);
    assert_eq!(read(other), served, "every bound principal, the same rows");

    // Nothing is consulted: a document this world refuses to every principal
    // but USER changes no answer, the read naming no document.
    seed_unreadable_world(vec![dx.clone(), dx1.clone(), dy.clone()]);
    assert_eq!(read(other), served, "no document argument, so no consult and nothing withheld");
}

/// THE WIDER ARM's "AND IS NOT IT" (PUB-8.47; RES-298): the served prefix is
/// the issuer's own account where the stored prefix CONTAINS that account and
/// is not it — and the second half is what this pins, at the one cell it
/// bites: an issuer that is NO SEAT. The engine's fold cannot mint one (its
/// issuer is ω of the grant's home, a seat by construction), so the row is
/// seeded RAW, as the vector above seeds its own: `(Z, [Z])` over a top-level
/// `Z` no `delegate` has seated, which ω answers the NODE for. The exact arm
/// passes the pair by, ω not answering `Z`; containment ALONE would serve it
/// — `Z` contains `Z` — as `(Z, [Z])`, an issuer the registry seats nowhere
/// listed as the owner of what is the node's; "and is not it" makes the pair
/// NO row. The check is `assert_served_rows_are_omega_owned` — vacuous over
/// the empty answer and RED at `(Z, [Z])` the moment the clause goes. THE
/// CONTROL: seated by a `delegate`, `Z` answers itself and the SAME stored
/// row is served unchanged, by the exact arm — so what dropped it was the
/// missing seat, and the seeded row did reach the narrowing.
///
/// The seeded row's issuer is no seat, so it lies outside the obligation
/// [`UniversalIndexRow`] states for every row the world hands over —
/// deliberately: an unseated issuer is the only input at which the strict
/// reading of WIDER can be observed at all.
#[test]
fn an_unseated_issuer_over_its_own_prefix_is_no_row() {
    let fx = setup();
    let read = || universal_grants(ex(&fx.febe, fx.user, Op::UniversalGrants));
    let owner_of = |a: &skep_address::Address| {
        effective_owner(ex(&fx.febe, fx.user, Op::EffectiveOwner { addr: a.clone() }))
    };

    // Z: the node's next top-level account, peeked and NOT delegated — no
    // seat, so ω answers the NODE for it, the bootstrap principal's own.
    let (z, _) = maybe_addr(ex(&fx.febe, fx.boot, Op::NextAccountPrefix { parent: node1() }));
    let z = z.expect("a second top-level account is delegable");
    assert_eq!(owner_of(&z), Some((node1(), BOOTSTRAP_PRINCIPAL)), "no seat: ω(Z) is the node");

    // The ONE stored row, seeded RAW: Z's universal share over Z itself.
    seed_universal_grant_index(vec![UniversalIndexRow {
        content_prefix: z.clone(),
        issuers: vec![z.clone()],
    }]);

    // NO row: ω answers the node, so the exact arm passes the pair by, and Z
    // is not WIDER than Z. Without `prefix != issuer` the read serves
    // (Z, [Z]) and the served-row check is red at it.
    let served = read();
    assert_served_rows_are_omega_owned(&fx, &served);
    assert!(served.is_empty(), "an unseated issuer over its own prefix is no row: {served:?}");

    // THE CONTROL: seat Z and ω answers Z for Z — the same stored row is
    // served unchanged at the next read, and the check holds over a row.
    ack_addr(ex(
        &fx.febe,
        fx.boot,
        Op::Delegate { new_prefix: z.tumbler().clone(), new_id: PrincipalId(21) },
    ));
    assert_eq!(owner_of(&z), Some((z.clone(), PrincipalId(21))), "seated, Z answers itself");
    let served = read();
    assert_eq!(
        served,
        vec![UniversalGrant { prefix: z.clone(), issuers: BTreeSet::from([z.clone()]) }],
        "ω answers the issuer for the stored prefix: unchanged"
    );
    assert_served_rows_are_omega_owned(&fx, &served);
}

/// THE EXACT ARM's named residue (PUB-8.47; RES-298), as `Op::UniversalGrants`
/// states it: a stored prefix that is a sub-prefix of the issuer's account no
/// delegation has seated is served UNCHANGED — ω answers the issuer there —
/// and the row drops at the first read after a delegation seats it, ω then
/// answering the new seat while the issuer's account is no wider than the
/// stored prefix. Each read holds the served guarantee: the one issuer listed
/// is the seat ω answers for its prefix, asked through the surface's own
/// owner-of-address read.
#[test]
fn an_unseated_sub_prefix_is_served_until_a_delegation_seats_it() {
    let fx = setup();
    let read = || universal_grants(ex(&fx.febe, fx.user, Op::UniversalGrants));
    let seat_of = |a: &skep_address::Address| {
        effective_owner(ex(&fx.febe, fx.user, Op::EffectiveOwner { addr: a.clone() }))
            .map(|(seat, _)| seat)
    };

    // `inc(X, 1)`, peeked and NOT delegated: a sub-prefix of X, and no seat.
    let (child, _) =
        maybe_addr(ex(&fx.febe, fx.user, Op::NextAccountPrefix { parent: fx.account.clone() }));
    let child = child.expect("a fresh account's first child is delegable");
    assert_eq!(seat_of(&child), Some(fx.account.clone()), "no seat: ω answers X at the child");

    // X's universal share over its unseated child, seeded RAW.
    seed_universal_grant_index(vec![UniversalIndexRow {
        content_prefix: child.clone(),
        issuers: vec![fx.account.clone()],
    }]);
    let served = read();
    assert_eq!(
        served,
        vec![UniversalGrant {
            prefix: child.clone(),
            issuers: BTreeSet::from([fx.account.clone()]),
        }],
        "ω answers X at the unseated child: the stored prefix is served unchanged"
    );
    assert_served_rows_are_omega_owned(&fx, &served);

    // Seated by X's own `delegate`: ω answers the child itself, and X's
    // account is no wider than the child, so X's share over it is no row.
    ack_addr(ex(
        &fx.febe,
        fx.user,
        Op::Delegate { new_prefix: child.tumbler().clone(), new_id: PrincipalId(41) },
    ));
    assert_eq!(seat_of(&child), Some(child.clone()), "seated, the child answers itself");
    assert!(read().is_empty(), "the row drops at the first read after the delegation");
}

/// PUB-8.47 / PUB-5.109, at the seam's cost: the GUEST is answered before the
/// index is enumerated — grants reach principals alone, so a requester no
/// grant reaches never pays for the store-sized walk, and an unauthenticated
/// request cannot drive it — while a bound principal's answer is ONE
/// enumeration off its snapshot (`PublicationWorld::universal_grant_index`:
/// "enumerated once per request").
#[test]
fn the_universal_index_is_enumerated_once_for_a_principal_and_never_for_the_guest() {
    let fx = setup();
    seed_universal_grant_index(vec![UniversalIndexRow {
        content_prefix: fx.account.clone(),
        issuers: vec![fx.account.clone()],
    }]);

    let r = ex(&fx.febe, SessionId::GUEST, Op::UniversalGrants);
    assert!(universal_grants(r).is_empty(), "the guest is answered empty");
    assert_eq!(universal_grant_index_enumerations(), 0, "the guest's empty answer walked no index");

    let served = universal_grants(ex(&fx.febe, fx.user, Op::UniversalGrants));
    assert_eq!(served.len(), 1, "premise: a principal is served the seeded row");
    assert_eq!(universal_grant_index_enumerations(), 1, "one enumeration per request");
}

/// THE RE-WINDOW THROUGH THE FRONT DOOR (the link-sets design §5.7; lane
/// S2): a drafted shot carrying, beside its ispans, the place a draft-native
/// ispan held in the draft has the draft re-windowed in the shot's ONE commit
/// — the ack's `at` the position after it, the draft reading the same bytes
/// and imaging the member's fresh ispan where its own words were, its own ispan
/// before them at its own address — and a place the draft no longer
/// honours, the ispan rearranged since the place was read, is lowered
/// `kept_place_moved`, permanent, `site.index` the `ispans` entry and
/// `site.addr` the draft that no longer honours it, committing nothing. The
/// places pass through M10 verbatim: what is pinned here is the surface's
/// dispatch and the lowering's shape.
#[test]
fn a_shot_with_kept_places_re_windows_the_draft_and_a_moved_place_is_refused_with_its_entry() {
    let fx = setup();
    let edition = create_edition(&fx);
    let draft = create_doc(&fx);
    let (draft_start, _) = insert3(&fx, &draft); // a b c at ordinals 1..3, one ispan
    let image = |d: &skep_address::Address| {
        ispans(ex(
            &fx.febe,
            fx.user,
            Op::Image { d: d.clone(), region: vec![vspan(1, 1, 3)], own: false, cur: None },
        ))
    };
    let text = |d: &skep_address::Address| -> Vec<u8> {
        let spec = Spec { doc: d.clone(), span: vspan(1, 1, 3) };
        let (items, _) = delivery(ex(&fx.febe, fx.user, Op::RetrieveV { specs: vec![spec] }));
        items
            .iter()
            .flat_map(|item| match item {
                DeliveryItem::Content(v) => v.as_bytes().to_vec(),
                DeliveryItem::Bytes(run) => run.to_vec(),
                other => panic!("arranged content: {other:?}"),
            })
            .collect()
    };
    assert_eq!(image(&draft), vec![Ispan::new(draft_start.clone(), nat(3)).expect("one ispan")]);
    // `b c`, at ordinal 2 of the draft — the client's reading.
    let bc = Ispan::new(under(&draft, &[0, 1, 2]), nat(2)).expect("b c");
    let shot = Shot { base: None, draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![ShotIspan { origin: draft.clone(), ispan: bc }], stretches: Vec::new() };
    let before = fx.febe.log_position();
    let (member, at) = ack_addr(ex(&fx.febe, fx.user, Op::Publish { target: PublishTarget::Document(edition.clone()), shot, places: vec![Some(vp(1, 2))], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(at, fx.febe.log_position(), "the ack names the one commit's position");
    assert!(at > before);
    let fresh = Ispan::new(under(&edition, &[0, 1, 1]), nat(2)).expect("the member's fresh ispan");
    assert_eq!(image(&member), vec![fresh.clone()], "the member's one ispan");
    assert_eq!(
        image(&draft),
        vec![Ispan::new(draft_start, nat(1)).expect("a"), fresh],
        "the draft arranges the member's identity where b c were, its own a before it"
    );
    assert_eq!(text(&draft), b"abc", "the draft reads the same bytes");

    // A second draft, `b` and `a` swapped after the place of `b` was read.
    let draft2 = create_doc(&fx);
    insert3(&fx, &draft2);
    ack(ex(&fx.febe, fx.user, Op::Rearrange { doc: draft2.clone(), cuts: vec![vp(1, 1), vp(1, 2), vp(1, 3)], as_of: head(&fx) }));
    assert_eq!(text(&draft2), b"bac");
    let b = Ispan::new(under(&draft2, &[0, 1, 2]), nat(1)).expect("b");
    let stale = Shot {
        base: Some(Base { member: member.clone(), extent: nat(2) }),
        draft: Some(draft2.clone()),
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan { origin: draft2.clone(), ispan: b }],
        stretches: Vec::new(),
    };
    let before = fx.febe.log_position();
    let rej = rejected(ex(&fx.febe, fx.user, Op::Publish { target: PublishTarget::Document(edition), shot: stale, places: vec![Some(vp(1, 2))], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(rej.code, RejectCode::KeptPlaceMoved, "{rej}");
    assert_eq!(rej.disposition, skep_febe::Disposition::Permanent, "the same request can never land");
    let site = rej.site.expect("the entry rides the site");
    assert_eq!((site.index, site.addr.as_ref()), (Some(0), Some(&draft2)), "the entry, and the draft that no longer honours the place");
    assert!(site.slot.is_none(), "nothing else rides the code: {site:?}");
    assert!(rej.detail.is_none());
    assert_eq!(fx.febe.log_position(), before, "nothing committed");
    assert_eq!(text(&draft2), b"bac", "the draft as the rearrangement left it");
}

/// THE STRAY PLACES THROUGH THE FRONT DOOR (the link-sets design §5.7, "AND
/// THE STRAY PLACES WITH THEM"; lane F4): a draft published with `b c` at
/// its place, a raw `reinstate` of the draft's own `b c` after them — the
/// record's draft words back as private text — and a second drafted shot
/// whose `ispans` re-compose them BY REFERENCE to the record's published
/// words, E's own identity, with their place beside: ONE commit (the ack's
/// `at` the position after it) after which the draft images E's identity at
/// the place and the member holds the ispan by reference, twice. Then
/// identity of E minted from another draft's words, recorded there alone,
/// re-composed from this draft with a place: the record is FOUND wherever
/// homed (the same user's draft), and the draft does not arrange the
/// other's words at the place — lowered `kept_place_moved`; and a window
/// onto the other draft's own private words with a place, which no record
/// names, is admitted by the codec and lowered `stray_place_unrecorded`,
/// permanent, `site.index` the `ispans` entry and `site.addr` the draft being
/// re-windowed, nothing else, committing nothing. The places pass through
/// M10 verbatim: what is pinned here is the surface's dispatch and the
/// lowering's shape.
#[test]
fn a_stray_ispan_re_composed_by_reference_to_its_record_is_re_windowed_and_an_unrecorded_one_is_refused_with_its_entry() {
    let fx = setup();
    let edition = create_edition(&fx);
    let draft = create_doc(&fx);
    let (draft_start, _) = insert3(&fx, &draft); // a b c, one ispan
    // The image of `[from, from + width)`: every placement, in V-order, so an
    // ispan the member holds twice is answered twice.
    let image_at = |d: &skep_address::Address, from: u32, width: u32| {
        ispans(ex(
            &fx.febe,
            fx.user,
            Op::Image { d: d.clone(), region: vec![vspan(1, from, width)], own: false, cur: None },
        ))
    };
    let image = |d: &skep_address::Address, width: u32| image_at(d, 1, width);
    let a = Ispan::new(draft_start.clone(), nat(1)).expect("a");
    let bc = Ispan::new(under(&draft, &[0, 1, 2]), nat(2)).expect("b c");
    let into_e = PublishTarget::Document(edition.clone());
    let first = Shot { base: None, draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![ShotIspan { origin: draft.clone(), ispan: bc.clone() }], stretches: Vec::new() };
    let (member, _) = ack_addr(ex(&fx.febe, fx.user, Op::Publish { target: into_e.clone(), shot: first, places: vec![Some(vp(1, 2))], also_places: vec![], deposits: PublishDeposits::default() }));
    let fresh = Ispan::new(under(&edition, &[0, 1, 1]), nat(2)).expect("the member's fresh ispan");
    assert_eq!(image(&draft, 3), vec![a.clone(), fresh.clone()], "the premise: the draft re-windowed");
    // The stray act.
    ack(ex(&fx.febe, fx.user, Op::Reinstate { doc: draft.clone(), at: vp(1, 4), ispans: vec![ShotIspan { origin: draft.clone(), ispan: bc.clone() }], as_of: head(&fx) }));
    assert_eq!(image(&draft, 5), vec![a.clone(), fresh.clone(), bc.clone()], "the record's draft words, back at 4");
    // The second shot: the head's ispan by reference, then the stray ispan by
    // reference to the record's `to`, its place beside it.
    let by_reference = ShotIspan { origin: edition.clone(), ispan: fresh.clone() };
    let second = Shot { base: Some(Base { member: member.clone(), extent: nat(2) }), draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![by_reference.clone(), by_reference.clone()], stretches: Vec::new() };
    let before = fx.febe.log_position();
    let (second, at) = ack_addr(ex(&fx.febe, fx.user, Op::Publish { target: into_e.clone(), shot: second, places: vec![None, Some(vp(1, 4))], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(at, fx.febe.log_position(), "the ack names the one commit's position");
    assert!(at > before);
    assert_eq!(image(&draft, 5), vec![a, fresh.clone(), fresh.clone()], "the draft holds its own `a` and E's identity at both places, nothing else");
    assert_eq!(image_at(&draft, 4, 2), vec![fresh.clone()], "E's identity at the place");
    assert_eq!(image_at(&draft, 2, 2), vec![fresh.clone()], "and where S2 put it");
    assert_eq!(image_at(&draft, 6, 1), vec![], "five positions: the draft's own words nowhere");
    assert_eq!(image_at(&second, 1, 4), vec![fresh.clone(), fresh.clone()], "the member holds the ispan by reference, twice");
    // Recorded elsewhere: another draft's words minted into E, recorded
    // there alone — found by the widened read, and then the draft arranges
    // its own `a` where the other's words are asked for.
    let other = create_doc(&fx);
    let (other_start, _) = insert3(&fx, &other);
    let others = ShotIspan { origin: other.clone(), ispan: Ispan::new(other_start.clone(), nat(3)).expect("x y z") };
    let third = Shot { base: Some(Base { member: second.clone(), extent: nat(4) }), draft: Some(other.clone()), also: vec![], keep_base: false, ispans: vec![by_reference.clone(), by_reference.clone(), others.clone()], stretches: Vec::new() };
    let (third, _) = ack_addr(ex(&fx.febe, fx.user, Op::Publish { target: into_e.clone(), shot: third, places: vec![], also_places: vec![], deposits: PublishDeposits::default() }));
    let others_fresh = ShotIspan { origin: edition.clone(), ispan: Ispan::new(under(&edition, &[0, 1, 3]), nat(3)).expect("the other's fresh ispan") };
    let stale = Shot { base: Some(Base { member: third.clone(), extent: nat(7) }), draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![by_reference.clone(), by_reference.clone(), others_fresh], stretches: Vec::new() };
    let before = fx.febe.log_position();
    let rej = rejected(ex(&fx.febe, fx.user, Op::Publish { target: into_e.clone(), shot: stale, places: vec![None, None, Some(vp(1, 1))], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(rej.code, RejectCode::KeptPlaceMoved, "the other draft's record is found, and the check asks this draft for its words: {rej}");
    assert_eq!(rej.site.as_ref().and_then(|s| s.index), Some(2));
    assert_eq!(fx.febe.log_position(), before, "nothing committed");
    // Unrecorded: a window onto the other draft's own private words — which
    // no record names as its `to` — with a place.
    let window = Shot { base: Some(Base { member: third, extent: nat(7) }), draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![by_reference.clone(), by_reference, others], stretches: Vec::new() };
    let rej = rejected(ex(&fx.febe, fx.user, Op::Publish { target: into_e, shot: window, places: vec![None, None, Some(vp(1, 1))], also_places: vec![], deposits: PublishDeposits::default() }));
    assert_eq!(rej.code, RejectCode::StrayPlaceUnrecorded, "{rej}");
    assert_eq!(rej.disposition, skep_febe::Disposition::Permanent);
    let site = rej.site.expect("the entry rides the site");
    assert_eq!((site.index, site.addr.as_ref()), (Some(2), Some(&draft)), "the entry, and the draft being re-windowed");
    assert!(site.slot.is_none(), "nothing else rides the code: {site:?}");
    assert!(rej.detail.is_none());
    assert_eq!(fx.febe.log_position(), before, "nothing committed");
}

/// THE PRICE READ through the front door. `Op::PublishCost` carries a
/// publication's members and answers M7's price of them over the snapshot
/// the read pins — the one function the daemon's refusal ahead of its lock
/// calls — whole: the draft's one ispan and its one placed piece, the fence's
/// stab, and, where the request names daughters, an entry and a staged
/// claim for each. It is read at the head and moves no position. The drafts
/// it names are consulted, and the home of each original by derivation: a
/// caller that may not read one is answered `withheld` naming it. A frame
/// naming no draft is answered for every caller, the guest — which holds no
/// account — with no homes.
#[test]
fn the_price_read_answers_the_price_the_one_function_computes_and_writes_nothing() {
    use skep_arrangement::Caller;
    use skep_febe::{OpKind, Response};

    let k = kernel();
    let fx = fixture_on(surface_over(Arc::clone(&k)));
    let edition = create_edition(&fx);
    let draft = create_doc(&fx);
    let (draft_start, _) = insert3(&fx, &draft);
    let shot = Shot {
        base: None,
        draft: Some(draft.clone()),
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan { origin: draft.clone(), ispan: Ispan::new(draft_start, nat(3)).expect("a content ispan") }],
        stretches: Vec::new(),
    };
    let target = PublishTarget::Document(edition.clone());
    let places = vec![Some(vp(1, 1))];
    let daughters = PublishDeposits { supersede: vec![under(&edition, &[1, 1]), under(&edition, &[1, 2])], ..PublishDeposits::default() };
    let before = fx.febe.log_position();
    let mut staged = Vec::new();
    for deposits in [PublishDeposits::default(), daughters] {
        let op = Op::PublishCost { target: target.clone(), shot: shot.clone(), places: places.clone(), also_places: vec![], deposits: deposits.clone() };
        assert!(op.is_read() && op.kind() == OpKind::PublishCost);
        let Response::PublishCost { price, as_of } = ex(&fx.febe, fx.user, op) else { panic!("no price answered") };
        let snap = k.snapshot();
        // The class the door prices at: this request's own read predicate.
        let class = |world: &World, doc: &Address| skep_febe::ReadableWorld::readable(world, Some(USER), doc);
        let direct = skep_links::price_publication_reads(snap.world(), Caller::Principal(USER), &class, &target, &shot, &places, &[], &deposits, &mut |_| {});
        assert_eq!(price, direct, "the read answers the one function's price, whole");
        assert_eq!(price.units, 1, "the draft's three typed bytes: one unit, counted off the snapshot the read pins");
        assert_eq!(as_of, before, "read at the head");
        assert_eq!((price.rewindow, price.fence, price.by_reference, price.entries), (60, 1, 0, deposits.supersede.len()), "the draft's one place, in a list of one leaf; the fence's stab; no ispan placed by reference; an entry a daughter");
        staged.push(price.staged_bytes);
    }
    // A daughter's address holds two ordinals beneath its document, each
    // priced at five bytes, so its unit span is two bytes past the link's
    // the claim's figure holds.
    assert_eq!(staged[1] - staged[0], 2 * (skep_links::CLAIM_BYTES + 2), "a claim staged a daughter, at the daughter's own address");
    assert_eq!(fx.febe.log_position(), before, "a read moves no position");

    // The consult: the named drafts, then each original's home.
    let (fx, unreadable) = setup_with_unreadable();
    let edition = create_edition(&fx);
    let (draft, also, notes) = (create_doc(&fx), create_doc(&fx), create_doc(&fx));
    let naming = |draft: Option<&Address>, also: Vec<Address>, originals: Vec<skep_links::OriginalEntry>| Op::PublishCost {
        target: PublishTarget::Document(edition.clone()),
        shot: Shot { base: None, draft: draft.cloned(), also, keep_base: false, ispans: vec![], stretches: Vec::new() },
        places: vec![],
        also_places: vec![],
        deposits: PublishDeposits { originals, ..PublishDeposits::default() },
    };
    let original = skep_links::OriginalEntry { old: under(&notes, &[0, 2, 1]), rest: vec![] };
    let stranger = fx.febe.open_session(OTHER);
    for reader in [stranger, SessionId::GUEST] {
        *unreadable.lock().expect("no poisoning") = vec![draft.clone()];
        assert_withheld(ex(&fx.febe, reader, naming(Some(&draft), vec![also.clone()], vec![])), OpKind::PublishCost, &draft);
        *unreadable.lock().expect("no poisoning") = vec![also.clone()];
        assert_withheld(ex(&fx.febe, reader, naming(Some(&draft), vec![also.clone()], vec![])), OpKind::PublishCost, &also);
        *unreadable.lock().expect("no poisoning") = vec![notes.clone()];
        assert_withheld(ex(&fx.febe, reader, naming(Some(&draft), vec![also.clone()], vec![original.clone()])), OpKind::PublishCost, &notes);
        // Nothing named that this caller may not read: answered.
        let Response::PublishCost { price, .. } = ex(&fx.febe, reader, naming(Some(&draft), vec![also.clone()], vec![])) else { panic!("no price answered") };
        assert_eq!((price.homes, price.entries), (0, 0), "no home of this caller's holds a link");
    }
    let Response::PublishCost { price, .. } = ex(&fx.febe, fx.user, naming(Some(&draft), vec![also], vec![original])) else { panic!("no price answered") };
    assert_eq!(price.entries, 1, "the owner reads its own: the original an entry");
}

/// A document's metadata answers its head: the newest member of the trunk's
/// own chain.
///
/// Over a published document versioned to one member, two, a hundred and
/// 4,097, the entry's `head` is the member a probe of the trunk's members
/// finds last — the last address the chain registers, found by doubling and
/// then bisecting as a client without the member would — whichever address
/// of the document is named: the bare document, its first member, its
/// newest, and a daughter under its first. A document with no member
/// answers none, and so does a draft; and a document the reader may not
/// read answers its refusal in its place, which carries no head.
#[test]
fn a_documents_metadata_answers_the_newest_member_of_its_trunk() {
    let (fx, unreadable) = setup_with_unreadable();
    let head_of = |doc: &Address| sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![doc.clone()] })).map(|meta| meta.head);
    let member = |doc: &Address, k: u64| -> Address {
        let comps = doc.tumbler().iter().cloned().chain([skep_address::Nat::from(k)]);
        skep_address::validate(skep_address::Tumbler::new(comps).expect("nonempty")).expect("a member's address")
    };
    let edition = create_edition(&fx);
    deposit3(&fx, &edition);
    assert_eq!(head_of(&edition), Ok(None), "a chain with no member has no head");
    let draft = create_doc(&fx);
    assert_eq!(head_of(&draft), Ok(None), "a draft has no member to head it");
    // The probe a reader without the member makes: the last registered
    // trunk member, found by doubling to the first unregistered and
    // bisecting between the two.
    let registered = |k: u64| sole_doc(ex(&fx.febe, fx.user, Op::DocMetadata { docs: vec![member(&edition, k)] })).is_ok();
    let probed = || -> Option<Address> {
        if !registered(1) {
            return None;
        }
        let (mut lo, mut hi) = (1u64, 2u64);
        while registered(hi) {
            lo = hi;
            hi *= 2;
        }
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if registered(mid) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Some(member(&edition, lo))
    };
    let (mut minted, mut daughter) = (0u64, None);
    for members in [1u64, 2, 100, 4_097] {
        let mut newest = None;
        while minted < members {
            newest = Some(ack_addr(ex(&fx.febe, fx.user, Op::Version { d_src: edition.clone(), published: None })).0);
            minted += 1;
        }
        let newest = newest.expect("a member was minted");
        assert_eq!(newest, member(&edition, members), "the chain is dense: the newest member is the {members}th");
        assert_eq!(probed(), Some(newest.clone()), "{members} members: the probe finds the newest");
        assert_eq!(head_of(&edition), Ok(Some(newest.clone())), "{members} members: the bare document answers its head");
        for named in [member(&edition, 1), newest.clone()] {
            assert_eq!(head_of(&named), Ok(Some(newest.clone())), "{members} members: {named:?} answers its trunk's head, never itself");
        }
        if members == 2 {
            // A daughter under the first member: a chain of its own, which
            // heads nothing of the trunk's.
            daughter = Some(ack_addr(ex(&fx.febe, fx.user, Op::Version { d_src: member(&edition, 1), published: None })).0);
        }
        if let Some(daughter) = &daughter {
            assert_eq!(head_of(daughter), Ok(Some(newest.clone())), "{members} members: a daughter answers its trunk's head");
        }
    }
    // A document its reader may not read answers its refusal in its place
    // — a refused entry is no metadata, so it carries no head — beside the
    // head of the document the same list reads.
    unreadable.lock().expect("no poisoning").push(draft.clone());
    let other = fx.febe.open_session(OTHER);
    let skep_febe::Response::DocMetadata { mut docs, .. } = ex(&fx.febe, other, Op::DocMetadata { docs: vec![draft.clone(), edition.clone()] }) else { panic!("a list answer") };
    assert_eq!(docs.pop().expect("the edition's entry").map(|meta| meta.head), Ok(Some(member(&edition, 4_097))));
    assert_withheld_entry(docs.pop().expect("the draft's entry"), &draft);
}
