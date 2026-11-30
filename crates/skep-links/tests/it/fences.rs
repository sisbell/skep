//! The sole-writer fences over a real kernel: the `[R]` and `[K_sup]` fences
//! on the open surface beside the classes they do not name, the `replaces`
//! class's fence on all three open writes beside that class's one writer, and
//! the correspondence class's fence on the same three writes — a class whose
//! one writer, the publish shot's record mint, is not yet built.

use crate::common;

use common::*;
use skep_address::{subtree_of, Address};
use skep_arrangement::HasM5;
use skep_kernel::{Attestation, HistoryError, Seq, TxnError};
use skep_links::{
    correspondence_type, coverage_class, enc, is_correspondence_class, is_replaces_class,
    replaces_type, EditLinkError, EmitError, Endset, HasLinks, Link, LinkWriter, MakeLinkError,
    SlotArg, View, TYPE,
};

// ---- the sole-writer fences, on the open surface ----

#[test]
fn makelink_cannot_forge_a_retraction_of_a_foreign_link() {
    // The hint fold recognizes a deposit by its type slot's CLASS, so the
    // K ≁ R fence has to hold on every surface that deposits, not only on
    // the one whose gate states it. Without it, a principal owning any one
    // document names the shipped `[R]` address in an `Addrs` type slot and
    // tombstones every link its TO slot denotes — with no ownership check on
    // any of them, and irreversibly, the tombstone set being monotone and
    // re-derived at every replay.
    let k = kernel();
    let w = writer(&k);
    let victim = w
        .emit(P1, &doc1(), &pred_def_ty(), &ca(1), &[])
        .expect("P1's own tuple")
        .fresh();
    let before = k.current_seq();
    assert!(matches!(
        w.makelink(
            P2,
            &sib_doc(), // a home P2 does own — the ω gate is satisfied
            SlotArg::Addrs(vec![sib_doc()]),
            SlotArg::Addrs(vec![victim.clone()]),
            SlotArg::Addrs(vec![reserved().retraction]),
        ),
        Err(TxnError::Rejected(MakeLinkError::RetractionClass))
    ));
    assert_eq!(k.current_seq(), before, "the refusal is pre-deposit");
    let snap = k.snapshot();
    let links = snap.world().links();
    assert!(links.is_active(&victim));
    assert!(!links.is_nullified(&victim));
    assert!(links.type_slice(&pred_def_ty(), View::Active).contains(&victim));
    // The owner's own retraction is the one path that reaches the tombstone.
    w.nullify(P1, &doc1(), &victim).expect("owner retraction");
    assert!(k.snapshot().world().links().is_nullified(&victim));
}

#[test]
fn makelink_cannot_forge_a_supersession_claim() {
    // The `[K_sup]` fence, the exact parallel. assert_sup and editlink both
    // establish the Df-DISC(ii) schema — resident endpoints, single denoted
    // addresses, irreflexivity — before a claim enters the adjacency the
    // walk family reads back as fact; the open surface establishes none of
    // it, and its slots are lists, so one deposit would fold |F|×|G| edges.
    let k = kernel();
    let w = writer(&k);
    let before = k.current_seq();
    assert!(matches!(
        w.makelink(
            P1,
            &doc1(),
            SlotArg::Addrs(vec![la(90), la(91)]), // ghosts: neither is resident
            SlotArg::Addrs(vec![la(92), la(93)]),
            SlotArg::Addrs(vec![reserved().supersedes]),
        ),
        Err(TxnError::Rejected(MakeLinkError::SupersessionClass))
    ));
    assert_eq!(k.current_seq(), before, "the refusal is pre-deposit");
    let snap = k.snapshot();
    let links = snap.world().links();
    let sup = supersedes_ty();
    assert!(links.succs(&sup, &la(90)).is_empty());
    // The ghost is its own sink with nothing claiming it: no forged edge
    // entered the adjacency, and no forged claim entered the disclosure.
    let cur = links.current(&la(90));
    assert_eq!(cur.len(), 1);
    assert_eq!(cur[0].member, la(90));
    assert!(cur[0].claims.is_empty());
    // A self-superseding claim over one ghost is refused by the same fence,
    // so irreflexivity is not reachable around it either.
    assert!(matches!(
        w.makelink(
            P1,
            &doc1(),
            SlotArg::Addrs(vec![la(90)]),
            SlotArg::Addrs(vec![la(90)]),
            SlotArg::Addrs(vec![reserved().supersedes]),
        ),
        Err(TxnError::Rejected(MakeLinkError::SupersessionClass))
    ));
}

#[test]
fn makelink_still_admits_every_class_the_fences_do_not_name() {
    // The control for the fences: they name four classes, not the registry
    // and not the commons. A shipped class with no sole writer (Retired), a
    // second shipped class, a class outside the registry, and the commons
    // types a client writes by `make_link` — the counterpart `3.102` (the
    // correspondence's parent, which the subtype-exact fence leaves alone),
    // a read-with `3.71`, a held removal `3.24` and a bold `3.23.2` — all
    // deposit through the open surface as before.
    let k = kernel();
    let w = writer(&k);
    let commons = |path: &[u32]| a(&[&[1u32, 1, 0, 1, 0, 1, 0, 3][..], path].concat());
    for ty in [
        reserved().retired,
        reserved().pred_def,
        unregistered_ta(10),
        commons(&[102]),
        commons(&[71]),
        commons(&[24]),
        commons(&[23, 2]),
    ] {
        w.makelink(
            P1,
            &doc1(),
            SlotArg::Addrs(vec![ca(1)]),
            SlotArg::Addrs(vec![ca(2)]),
            SlotArg::Addrs(vec![ty.clone()]),
        )
        .unwrap_or_else(|e| panic!("open surface admits {ty:?}: {e:?}"));
    }
}

// ---- the `replaces` class: its one writer, and the fence around it ----

/// THE `replaces` FENCE, the `[K_sup]` fence's twin (PUB-5.15; RES-309/310):
/// the authority successor has ONE writer — the MAKELINK that carries the
/// member, in its record's own transaction — so no open write deposits one
/// by itself. A `replaces` link at a record's next address is what the grant
/// fold reads as the state that record replaces; minted by any other act it
/// would name a state for a record whose signed bytes named none. So the
/// class is refused on all three open writes — `makelink`, alone and beside
/// a subtype of its own (one coverage class), `emit` (pre-transact) and an
/// `editlink` successor — and at `makelink_replacing` itself where its
/// RECORD is of the class, which would make the record a `replaces` link of
/// its own. Nothing commits, and the class's slice stays empty.
#[test]
fn makelink_cannot_forge_an_authority_successor() {
    let k = kernel();
    let w = writer(&k);
    let record = open_deposit(&w, &[ca(1)], &[ca(2)], &[unregistered_ta(10)]);
    let replaces = replaces_type().clone();
    let subtype = a(&[1, 1, 0, 1, 0, 1, 0, 3, 12, 1]);
    let before = k.current_seq();
    for ty in [vec![replaces.clone()], vec![replaces.clone(), subtype.clone()]] {
        assert!(
            matches!(
                w.makelink(
                    P1,
                    &doc1(),
                    SlotArg::Addrs(vec![record.clone()]),
                    SlotArg::Addrs(vec![la(9)]),
                    SlotArg::Addrs(ty.clone()),
                ),
                Err(TxnError::Rejected(MakeLinkError::ReplacesClass))
            ),
            "a bare makelink typed {ty:?}"
        );
    }
    assert!(matches!(
        w.emit(P1, &doc1(), &enc([&replaces]), &record, &[la(9)]),
        Err(TxnError::Rejected(EmitError::ReplacesClass))
    ));
    let successor = Link::triple(enc([&record]), enc([&la(9)]), enc([&replaces]));
    assert!(matches!(
        w.editlink(P1, &record, successor, &doc1(), &doc1()),
        Err(TxnError::Rejected(EditLinkError::DcViolation))
    ));
    assert!(matches!(
        w.makelink_replacing(
            P1,
            &doc1(),
            SlotArg::Addrs(vec![record.clone()]),
            SlotArg::Addrs(vec![]),
            SlotArg::Addrs(vec![replaces.clone()]),
            &la(9),
        ),
        Err(TxnError::Rejected(MakeLinkError::ReplacesClass))
    ));
    assert_eq!(k.current_seq(), before, "every refusal is pre-deposit");
    let snap = k.snapshot();
    assert!(
        snap.world().links().type_slice(&enc([&replaces]), View::Audit).is_empty(),
        "no `replaces` link was deposited"
    );
    // The one predicate every fence above reads: the class, never a subtype
    // alone — the grant fold reads the class by its exact address.
    assert!(is_replaces_class(&enc([&replaces])));
    assert!(is_replaces_class(&enc([&replaces, &subtype])));
    assert!(!is_replaces_class(&enc([&subtype])), "a subtype alone is not the class");
    assert!(!is_replaces_class(&Endset::from_spans([iext(1, 3)])), "content is not the class");
}

/// THE CORRESPONDENCE FENCE, the `replaces` fence's twin (the link-sets
/// design §5.7: "the CLASS HAS ONE WRITER and is refused elsewhere by
/// coverage-class equality"): the publish shot's own record — that a draft
/// ispan's identity became the member's — has ONE writer, the shot's record
/// mint, which is not yet built, so TODAY nothing deposits the class at all.
/// The class `3.102.1` is refused on all three open writes — `makelink`,
/// alone and beside a subtype of its own (one coverage class), `emit`
/// (pre-transact) and an `editlink` successor — and at `makelink_replacing`
/// where its RECORD is of the class; the I-span form never reaches the
/// fence, a subspace-3 address being no content I-span (the content clause
/// refuses it first, by slot and index). Nothing commits, and the class's
/// slice stays empty. The rule is subtype-exact: a slot naming the PARENT
/// `counterpart` `3.102` — alone, or beside the subtype, which it then
/// covers — is not the class and deposits, and the two sole-writer classes
/// are disjoint.
#[test]
fn makelink_cannot_forge_a_correspondence_record() {
    let k = kernel();
    let w = writer(&k);
    let record = open_deposit(&w, &[ca(1)], &[ca(2)], &[unregistered_ta(10)]);
    let correspondence = correspondence_type().clone();
    let parent = a(&[1, 1, 0, 1, 0, 1, 0, 3, 102]);
    let subtype = a(&[1, 1, 0, 1, 0, 1, 0, 3, 102, 1, 1]);
    let before = k.current_seq();
    for ty in [vec![correspondence.clone()], vec![correspondence.clone(), subtype.clone()]] {
        assert!(
            matches!(
                w.makelink(
                    P1,
                    &doc1(),
                    SlotArg::Addrs(vec![ca(1)]),
                    SlotArg::Addrs(vec![ca(2)]),
                    SlotArg::Addrs(ty.clone()),
                ),
                Err(TxnError::Rejected(MakeLinkError::CorrespondenceClass))
            ),
            "a bare makelink typed {ty:?}"
        );
    }
    assert!(matches!(
        w.emit(P1, &doc1(), &enc([&correspondence]), &record, &[la(9)]),
        Err(TxnError::Rejected(EmitError::CorrespondenceClass))
    ));
    let successor = Link::triple(enc([&ca(1)]), enc([&ca(2)]), enc([&correspondence]));
    assert!(matches!(
        w.editlink(P1, &record, successor, &doc1(), &doc1()),
        Err(TxnError::Rejected(EditLinkError::DcViolation))
    ));
    assert!(matches!(
        w.makelink_replacing(
            P1,
            &doc1(),
            SlotArg::Addrs(vec![ca(1)]),
            SlotArg::Addrs(vec![]),
            SlotArg::Addrs(vec![correspondence.clone()]),
            &la(9),
        ),
        Err(TxnError::Rejected(MakeLinkError::CorrespondenceClass))
    ));
    assert!(matches!(
        w.makelink(
            P1,
            &doc1(),
            SlotArg::Addrs(vec![ca(1)]),
            SlotArg::Addrs(vec![]),
            SlotArg::Spans(vec![subtree_of(correspondence.tumbler())]),
        ),
        Err(TxnError::Rejected(MakeLinkError::NotContentSpan { slot: TYPE, index: 0 }))
    ));
    assert_eq!(k.current_seq(), before, "every refusal is pre-deposit");
    assert!(
        k.snapshot().world().links().type_slice(&enc([&correspondence]), View::Audit).is_empty(),
        "no correspondence record was deposited"
    );
    // The one predicate every fence above reads, and its subtype-exactness.
    assert!(is_correspondence_class(&enc([&correspondence])));
    assert!(is_correspondence_class(&enc([&correspondence, &subtype])));
    assert!(!is_correspondence_class(&enc([&subtype])), "a subtype of the class alone is not the class");
    assert!(!is_correspondence_class(&enc([&parent])), "the parent is not the class");
    assert!(!is_correspondence_class(&enc([&parent, &correspondence])), "the parent covers its subtype: counterpart's class");
    assert!(!is_correspondence_class(&Endset::from_spans([iext(1, 3)])), "content is not the class");
    assert!(!is_replaces_class(&enc([&correspondence])) && !is_correspondence_class(&enc([replaces_type()])), "disjoint");
    // The parent deposits — the counterpart a picker lists — alone and
    // beside the subtype it covers.
    for ty in [vec![parent.clone()], vec![parent.clone(), correspondence.clone()]] {
        w.makelink(P1, &doc1(), SlotArg::Addrs(vec![ca(1)]), SlotArg::Addrs(vec![ca(2)]), SlotArg::Addrs(ty.clone()))
            .unwrap_or_else(|e| panic!("the parent counterpart deposits as {ty:?}: {e:?}"));
    }
}

/// THE ONE WRITER (PUB-5.15 (iii); RES-308/309): `makelink_replacing` stages
/// the record exactly as `makelink` does, then its `replaces` link — `from`
/// the record, `to` the state named, typed the class — in ONE transaction
/// under ONE attestation, and answers the RECORD. The link sits at the
/// record's own NEXT address, which is where the grant fold reads a record's
/// `replaces`; both are seated in the home's link subspace, the record and
/// then its link, as ONE ispan; and a later plain `makelink` lands past both. ONE
/// transaction, and not two that happen to be adjacent: the attestation
/// rides the one commit marker, and every position the two deposits took
/// below it is interior — no boundary a reader could stop between them at.
#[test]
fn makelink_replacing_commits_record_and_link_together() {
    let k = journaled();
    seed_content(&k, &doc1(), 2);
    let tag1 = Attestation::new(1, vec![0x22; 3_373]).expect("tag 1");
    let w = LinkWriter::attested(&k, &ALL_VISIBLE, Some(&tag1));
    // The state the record names: a NAME, checked for nothing here — whether
    // it is current is the fold's question, never the write's.
    let named = la(7);
    let before = k.current_seq();
    let (record, at) = w
        .makelink_replacing(
            P1,
            &doc1(),
            SlotArg::Addrs(vec![ca(1)]),
            SlotArg::Addrs(vec![ca(2)]),
            SlotArg::Addrs(vec![unregistered_ta(11)]),
            &named,
        )
        .expect("the record and its replaces link commit");
    assert_eq!(record, la(1), "the ack is the record's, at the home's next address");
    {
        let snap = k.snapshot();
        let links = snap.world().links();
        let value = links.readlink(&record).expect("the record is resident");
        assert_eq!(
            value,
            Link::triple(enc([&ca(1)]), enc([&ca(2)]), enc([&unregistered_ta(11)])),
            "the record is the plain makelink's deposit"
        );
        let pair =
            links.readlink(&la(2)).expect("the replaces link sits at the record's next address");
        assert_eq!(
            pair,
            Link::triple(enc([&record]), enc([&named]), enc([replaces_type()])),
            "from the record, to the state it names, typed the class"
        );
        assert_eq!(snap.world().m5().link_count(&doc1()), n(2), "both seated: the record and its link");
        let mut ispans = snap.world().m5().link_ispans(&doc1());
        assert_eq!(
            ispans.next().expect("a seated link ispan").i_start(),
            record,
            "one ispan, starting at the record, its link seated right after it"
        );
        assert!(ispans.next().is_none(), "the pair seats as ONE ispan — no fragment per re-share");
    }
    assert_eq!(k.attestation_at(at).unwrap(), Some(tag1), "one marker carries the attestation");
    assert!(at.0 > before.0 + 1, "the pair takes more than one position");
    for interior in before.0 + 1..at.0 {
        assert!(
            matches!(k.attestation_at(Seq(interior)), Err(HistoryError::NotABoundary { .. })),
            "position {interior} is interior to the one commit"
        );
    }
    let (next, _) = writer(&k)
        .makelink(
            P1,
            &doc1(),
            SlotArg::Addrs(vec![ca(1)]),
            SlotArg::Addrs(vec![]),
            SlotArg::Addrs(vec![unregistered_ta(12)]),
        )
        .expect("a later makelink");
    assert_eq!(next, la(3), "a later deposit lands past both");
}

// ---- the fences over the I-span form (W6 (a)) ----

/// THE THREE FENCES HOLD OVER A `Spans` TYPE SLOT. A content extent never
/// classes: a type slot of content I-spans wider than one position classes
/// as an extent, none of the three fenced classes, and deposits — the
/// fences read the class, never the form. The two reserved ghost tumblers
/// with a sole writer are content positions, so a width-1 I-span at either
/// IS its unit span and classes as its class: the same fence refuses it in
/// this form as in the address form, and the fold never meets a forged
/// retraction or claim. The `replaces` type and the correspondence type are
/// subspace-3 addresses no I-span can spell: the content clause refuses each
/// ahead of the fence, by slot and index. A reserved class with no sole
/// writer (`retired`) deposits in this form as in the address form — the
/// control.
#[test]
fn the_fences_hold_over_an_ispan_type_slot() {
    let k = kernel();
    seed_content(&k, &doc1(), 3);
    let w = writer(&k);
    let unit = |addr: &Address| SlotArg::Spans(vec![subtree_of(addr.tumbler())]);
    let before = k.current_seq();
    assert!(matches!(
        w.makelink(P1, &doc1(), SlotArg::Addrs(vec![ca(1)]), SlotArg::Addrs(vec![ca(2)]), unit(&reserved().retraction)),
        Err(TxnError::Rejected(MakeLinkError::RetractionClass))
    ));
    assert!(matches!(
        w.makelink(P1, &doc1(), SlotArg::Addrs(vec![la(90)]), SlotArg::Addrs(vec![la(91)]), unit(&reserved().supersedes)),
        Err(TxnError::Rejected(MakeLinkError::SupersessionClass))
    ));
    assert!(matches!(
        w.makelink(P1, &doc1(), SlotArg::Addrs(vec![ca(1)]), SlotArg::Addrs(vec![]), unit(replaces_type())),
        Err(TxnError::Rejected(MakeLinkError::NotContentSpan { slot: TYPE, index: 0 }))
    ));
    assert!(matches!(
        w.makelink(P1, &doc1(), SlotArg::Addrs(vec![ca(1)]), SlotArg::Addrs(vec![]), unit(correspondence_type())),
        Err(TxnError::Rejected(MakeLinkError::NotContentSpan { slot: TYPE, index: 0 }))
    ));
    assert_eq!(k.current_seq(), before, "every refusal is pre-deposit");
    {
        let snap = k.snapshot();
        let links = snap.world().links();
        assert!(!links.is_nullified(&ca(2)), "no forged tombstone");
        assert!(links.succs(&supersedes_ty(), &la(90)).is_empty(), "no forged edge");
    }

    // A content extent types a link: an extents class, never a denoted one.
    let (l, _) = w
        .makelink(P1, &doc1(), SlotArg::Addrs(vec![ca(1)]), SlotArg::Addrs(vec![]), SlotArg::Spans(vec![iext(1, 3)]))
        .expect("a content extent is none of the fenced classes");
    let snap = k.snapshot();
    let ty = snap.world().links().readlink(&l).expect("resident").type_slot().clone();
    assert_eq!(ty, Endset::from_spans([iext(1, 3)]));
    assert!(coverage_class(&ty).denoted().is_none(), "an extent classes as an extent, not as a denoted set");
    assert!(!is_replaces_class(&ty));
    assert!(!is_correspondence_class(&ty));
    // The control: a reserved class with no sole writer deposits in this
    // form as in the address form.
    w.makelink(P1, &doc1(), SlotArg::Addrs(vec![ca(1)]), SlotArg::Addrs(vec![]), unit(&reserved().retired))
        .expect("retired has no sole writer");
}
