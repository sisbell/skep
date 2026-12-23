use super::*;
use crate::reject::Disposition;
use skep_address::{validate, Nat, Tumbler};
use skep_links::{OldCause, OriginalCause, ReadWithCause, RetractCause, SupersedeCause, FROM, TO};
use skep_retrieval::{Operand, SpanFault};

/// The standard test document address.
fn doc() -> skep_address::Address {
    validate(Tumbler::new([1u32, 0, 1, 0, 1].map(Nat::from)).expect("nonempty"))
        .unwrap_or_else(|_| panic!("T4-valid"))
}

/// §5 nested-error rule: wrappers recurse into the leaf's own impl.
#[test]
fn wrappers_recurse() {
    let (code, site) = CreateDocumentError::Mint(MintError::NotAnAccount).lower();
    assert_eq!(code, RejectCode::NotAnAccount);
    assert!(site.is_none());
    let (code, _) = InsertError::Mint(MintError::HomeNotRegistered).lower();
    assert_eq!(code, RejectCode::HomeNotRegistered);
    let (code, _) = MakeLinkError::Seat(SeatError::AlreadySeated).lower();
    assert_eq!(code, RejectCode::AlreadySeated);
    let (code, _) = PublishError::Mint(MintError::SourceNotRegistered).lower();
    assert_eq!(code, RejectCode::SourceNotRegistered);
    let (code, _) = PublishError::Content(ContentError::AlreadyStored(
        Tumbler::new([1u32].map(Nat::from)).expect("nonempty"),
    ))
    .lower();
    assert_eq!(code, RejectCode::Content);
    // The publication's re-window: its gate's verdict recurses into M5's
    // own table, so a published draft reads as `reinstate`'s
    // `published_target`.
    let (code, site) = PublicationError::Reinstate(ReinstateError::PublishedTarget).lower();
    assert_eq!((code, site), (RejectCode::PublishedTarget, None));
    let (code, _) = PublicationError::Reinstate(ReinstateError::TooManyIspans).lower();
    assert_eq!(code, RejectCode::TooManyIspans);
    // The deposit plan's refusal recurses into `PlanFault`'s own table.
    let (code, site) =
        PublicationError::Plan(PlanFault::Retract { index: 2, cause: RetractCause::NotOwner }).lower();
    assert_eq!(code, RejectCode::RetractRefused);
    assert_eq!(site.and_then(|s| s.index), Some(2));
}

/// The deposit plan's lowering (the link-sets design §5.7; lane S3): every
/// refusal of a `links`, `retract`, `originals`, `read_with` or `supersede`
/// entry carries the entry's index in `site.index` — the content clause its
/// slot beside it, and nothing else — save ω's, which rides `not_owner` with
/// the home as `site.addr`, and a `supersede` list's at a moved head, which
/// rides the trunk's head as `site.addr` beside the first entry. Two faults
/// name no entry: the moved head under `require_head`, its own code with the
/// trunk's head as `site.addr` alone, and the claim-without-draft shape,
/// with no site. The codes whose fault has a cause carry its token as
/// `detail` through `lower_txn` (`Lower::lower_with_detail`); every other
/// carries none.
#[test]
fn a_plan_refusal_names_its_entry_and_the_content_clause_its_slot() {
    let faults: Vec<(PlanFault, RejectCode, Option<&str>)> = vec![
        (PlanFault::LinkHome { index: 4 }, RejectCode::LinkHomeRefused, None),
        (PlanFault::DuplicateOriginal { index: 4 }, RejectCode::DuplicateOriginal, None),
        (PlanFault::ReadWithInLinks { index: 4 }, RejectCode::ReadWithInLinks, None),
        (PlanFault::Old { index: 4, cause: OldCause::Superseded }, RejectCode::OldRefused, Some("superseded")),
        (PlanFault::Old { index: 4, cause: OldCause::WholeWork }, RejectCode::OldRefused, Some("whole_work")),
        (PlanFault::SlotTooLarge { index: 4 }, RejectCode::SlotTooLarge, None),
        (PlanFault::EmptyType { index: 4 }, RejectCode::EmptyTypeResolution, None),
        (PlanFault::RetractionClass { index: 4 }, RejectCode::RetractionClass, None),
        (PlanFault::SupersessionClass { index: 4 }, RejectCode::DcViolation, None),
        (PlanFault::ReplacesClass { index: 4 }, RejectCode::DcViolation, None),
        (PlanFault::CorrespondenceClass { index: 4 }, RejectCode::DcViolation, None),
        (PlanFault::MemberSpan { index: 4 }, RejectCode::Malformed, None),
        (PlanFault::Retract { index: 4, cause: RetractCause::NotPublished }, RejectCode::RetractRefused, Some("not_published")),
        // The private rider's (the link-sets design §5.7 (vi′)), each cause
        // its token.
        (PlanFault::Original { index: 4, cause: OriginalCause::Absent }, RejectCode::OriginalRefused, Some("absent")),
        (PlanFault::Original { index: 4, cause: OriginalCause::NotOwner }, RejectCode::OriginalRefused, Some("not_owner")),
        (PlanFault::Original { index: 4, cause: OriginalCause::Public }, RejectCode::OriginalRefused, Some("public")),
        (PlanFault::Original { index: 4, cause: OriginalCause::Duplicate }, RejectCode::OriginalRefused, Some("duplicate")),
        (PlanFault::Original { index: 4, cause: OriginalCause::NotContentSpan }, RejectCode::OriginalRefused, Some("not_content_span")),
        (PlanFault::Original { index: 4, cause: OriginalCause::TooLarge }, RejectCode::OriginalRefused, Some("too_large")),
        (PlanFault::Original { index: 4, cause: OriginalCause::FencedType }, RejectCode::OriginalRefused, Some("fenced_type")),
        (PlanFault::Original { index: 4, cause: OriginalCause::RestOutside }, RejectCode::OriginalRefused, Some("rest_outside")),
        (PlanFault::Original { index: 4, cause: OriginalCause::Unclaimed }, RejectCode::OriginalRefused, Some("unclaimed")),
        (PlanFault::ReadWith { index: 4, cause: ReadWithCause::NotDocument }, RejectCode::ReadWithRefused, Some("not_document")),
        // The merge bridge lane's (brief A), each cause its token.
        (PlanFault::Supersede { index: 4, cause: SupersedeCause::NotMember }, RejectCode::SupersedeRefused, Some("not_member")),
        (PlanFault::Supersede { index: 4, cause: SupersedeCause::Base }, RejectCode::SupersedeRefused, Some("base")),
        (PlanFault::Supersede { index: 4, cause: SupersedeCause::Duplicate }, RejectCode::SupersedeRefused, Some("duplicate")),
    ];
    for (fault, expected, detail) in faults {
        let name = format!("{fault:?}");
        let rej = lower_txn(OpKind::Publish, TxnError::Rejected(PublicationError::Plan(fault)));
        assert_eq!(rej.code, expected, "{name}");
        assert_eq!(rej.disposition, Disposition::Permanent, "{name}: the same request never lands");
        let site = rej.site.expect("the entry rides the site");
        assert_eq!(site.index, Some(4), "{name}: the entry's index");
        assert!(site.addr.is_none() && site.slot.is_none() && site.fault.is_none(), "{name}");
        assert!(site.operand.is_none() && site.region.is_none(), "{name}");
        assert_eq!(rej.detail.as_deref(), detail, "{name}: the cause's token, or none");
    }
    // A moved head: the first entry, the trunk's head beside it, and the
    // cause's token — permanent, the head never moving back.
    let head_moved = PlanFault::Supersede { index: 0, cause: SupersedeCause::HeadMoved(doc()) };
    let rej = lower_txn(OpKind::Publish, TxnError::Rejected(PublicationError::Plan(head_moved)));
    assert_eq!((rej.code, rej.disposition), (RejectCode::SupersedeRefused, Disposition::Permanent));
    let site = rej.site.expect("the entry and the head ride the site");
    assert_eq!((site.index, site.addr), (Some(0), Some(doc())), "the first entry and the trunk's head");
    assert!(site.slot.is_none() && site.fault.is_none() && site.operand.is_none() && site.region.is_none());
    assert_eq!(rej.detail.as_deref(), Some("head_moved"));
    // The same fact under `require_head` is the request's own: its own code,
    // permanent, the trunk's head alone in the site, no entry and no detail.
    let rej = lower_txn(OpKind::Publish, TxnError::Rejected(PublicationError::Plan(PlanFault::HeadMoved(doc()))));
    assert_eq!((rej.code, rej.disposition), (RejectCode::HeadMoved, Disposition::Permanent));
    let site = rej.site.expect("the head rides the site");
    assert_eq!((site.addr, site.index), (Some(doc()), None), "the trunk's head, and no entry");
    assert!(site.slot.is_none() && site.fault.is_none() && site.operand.is_none() && site.region.is_none());
    assert!(site.as_of.is_none() && site.current.is_none());
    assert_eq!(rej.detail, None, "no detail rides the code");
    // The content clause names the slot beside the entry.
    let (code, site) = PlanFault::NotContentSpan { index: 1, slot: TO }.lower();
    assert_eq!(code, RejectCode::NotContentSubspace);
    let site = site.expect("site");
    assert_eq!((site.index, site.slot), (Some(1), Some(TO)));
    // ω: the home, not an entry.
    let (code, site) = PlanFault::NotOwner(doc()).lower();
    assert_eq!(code, RejectCode::NotOwner);
    let site = site.expect("site");
    assert_eq!((site.addr, site.index), (Some(doc()), None));
    // The claim-without-draft shape names nothing.
    assert_eq!(PlanFault::ClaimWithoutDraft.lower(), (RejectCode::Malformed, None));
}

/// The re-window's refusal (the link-sets design §5.7), at the lowering:
/// `kept_place_moved` carries the `ispans` entry in `site.index` and the
/// draft that no longer honours the place in `site.addr` — the rendering
/// draft's, or an `also` draft's whose `also_places` entry failed — and
/// NOTHING else: permanent, no detail, no other site field. The shape is
/// what `wire.md` pins and `tests/publish.rs` reads back over the wire; this
/// is where it is decided.
#[test]
fn kept_place_moved_names_its_ispans_entry_and_its_draft_and_nothing_else() {
    let rej = lower_txn(
        OpKind::Publish,
        TxnError::Rejected(PublicationError::KeptPlaceMoved { index: 3, draft: doc() }),
    );
    assert_eq!(rej.code, RejectCode::KeptPlaceMoved);
    assert_eq!(rej.disposition, Disposition::Permanent, "the same request can never land");
    let site = rej.site.expect("the entry rides the site");
    assert_eq!((site.index, site.addr), (Some(3), Some(doc())), "the entry and the draft");
    assert!(site.slot.is_none() && site.fault.is_none());
    assert!(site.operand.is_none() && site.region.is_none());
    assert!(rej.detail.is_none(), "no detail rides the code");
    // The stray places' record read (lane F4), the same shape: the entry in
    // `site.index`, the draft being re-windowed in `site.addr`, permanent,
    // nothing else.
    let rej = lower_txn(
        OpKind::Publish,
        TxnError::Rejected(PublicationError::StrayPlaceUnrecorded { index: 2, draft: doc() }),
    );
    assert_eq!(rej.code, RejectCode::StrayPlaceUnrecorded);
    assert_eq!(rej.disposition, Disposition::Permanent, "a record names fresh identity once");
    let site = rej.site.expect("the entry rides the site");
    assert_eq!((site.index, site.addr), (Some(2), Some(doc())), "the entry and the draft");
    assert!(site.slot.is_none() && site.fault.is_none());
    assert!(rej.detail.is_none(), "no detail rides the code");
}

/// §5's nested-error rule as a LAW over every wrapper: each wrapper variant
/// lowers exactly as the leaf it wraps — code and site — for EVERY leaf of
/// that leaf's enum, so no wrapper arm can be the constant its one sampled
/// leaf happens to lower to (a `Gate` corruption lowered as a registration
/// code would lose its operator detail and advise a reorder).
#[test]
fn every_wrapper_lowers_as_the_leaf_it_wraps_for_every_leaf() {
    for leaf in [
        MintError::HomeNotRegistered,
        MintError::SourceNotRegistered,
        MintError::NotAnAccount,
        MintError::Gate(skep_address::GateViolation),
    ] {
        for (wrapper, lowered) in [
            ("CreateDocumentError::Mint", CreateDocumentError::Mint(leaf).lower()),
            ("InsertError::Mint", InsertError::Mint(leaf).lower()),
            ("VersionError::Mint", VersionError::Mint(leaf).lower()),
            ("StageError::Mint", StageError::Mint(leaf).lower()),
            ("PublishError::Mint", PublishError::Mint(leaf).lower()),
            ("MakeLinkError::Mint", MakeLinkError::Mint(leaf).lower()),
            ("EmitError::Mint", EmitError::Mint(leaf).lower()),
            ("NullifyError::Mint", NullifyError::Mint(leaf).lower()),
            ("AssertSupError::Mint", AssertSupError::Mint(leaf).lower()),
            ("EditLinkError::Mint", EditLinkError::Mint(leaf).lower()),
        ] {
            assert_eq!(lowered, leaf.lower(), "{wrapper}({leaf:?})");
        }
    }
    for leaf in [SeatError::NotLinkAddress, SeatError::NotHomeLink, SeatError::AlreadySeated, SeatError::ListTooLong { doc: doc(), ispans: 9 }] {
        let lowered = MakeLinkError::Seat(leaf.clone()).lower();
        assert_eq!(lowered, leaf.clone().lower(), "MakeLinkError::Seat({leaf:?})");
    }
    let content = || {
        ContentError::AlreadyStored(Tumbler::new([1u32].map(Nat::from)).expect("nonempty"))
    };
    let lowered = InsertError::Content(content()).lower();
    assert_eq!(lowered, content().lower(), "InsertError::Content");
    let lowered = PublishError::Content(content()).lower();
    assert_eq!(lowered, content().lower(), "PublishError::Content");
}

/// §5: `Content(ContentError)` collapses wholesale to `Content`
/// (Permanent), discarding M4's structure — the flagged best-effort.
#[test]
fn content_error_collapses_wholesale() {
    let e = InsertError::Content(ContentError::AlreadyStored(
        Tumbler::new([1u32].map(Nat::from)).expect("nonempty"),
    ));
    let (code, site) = e.lower();
    assert_eq!(code, RejectCode::Content);
    assert!(site.is_none());
    assert_eq!(code.disposition(), Disposition::Permanent);
}

/// §5: M6's variant-carried localization survives into the site — `index`
/// and `fault` from RETRIEVEV's spec fault, `operand`/`region`/`index` from
/// COMPARE's, `addr` from a multi-document `DocNotRegistered(Address)`, and
/// `index` alone from the line read's two position faults — and `slot`,
/// which only M10's successor guard fills, stays empty.
#[test]
fn m6_faults_thread_their_site() {
    let (code, site) =
        RetrieveError::MalformedSpec { index: 3, fault: SpanFault::StartTooShallow }.lower();
    assert_eq!(code, RejectCode::MalformedSpan);
    let site = site.expect("localized");
    assert_eq!(site.index, Some(3));
    assert!(matches!(site.fault, Some(SpanFault::StartTooShallow)));
    assert!(site.operand.is_none() && site.region.is_none() && site.addr.is_none());
    assert!(site.slot.is_none(), "a slot localizes an M10 successor fault, never an M6 one");

    let (code, site) = CompareError::MalformedSpan {
        operand: Operand::Second,
        region: 1,
        index: 2,
        fault: SpanFault::NotLevelUniform,
    }
    .lower();
    assert_eq!(code, RejectCode::MalformedSpan);
    let site = site.expect("localized");
    assert!(matches!(site.operand, Some(Operand::Second)));
    assert_eq!(site.region, Some(1));
    assert_eq!(site.index, Some(2));

    let (code, site) = FindError::DocNotRegistered(doc()).lower();
    assert_eq!(code, RejectCode::DocNotRegistered);
    assert_eq!(site.expect("localized").addr, Some(doc()));

    // The line read's position faults name their entry of `positions` and
    // nothing else; its registry and budget refusals carry no site.
    let at_4 = Some(FaultSite { index: Some(4), ..FaultSite::default() });
    assert_eq!(
        LinesError::NotContentSubspace { index: 4 }.lower(),
        (RejectCode::NotContentSubspace, at_4.clone())
    );
    assert_eq!(
        LinesError::RangeNotPresent { index: 4 }.lower(),
        (RejectCode::RangeNotPresent, at_4)
    );
    assert_eq!(LinesError::DocNotRegistered.lower(), (RejectCode::DocNotRegistered, None));
    assert_eq!(LinesError::TooManyItems.lower(), (RejectCode::TooManyItems, None));
}

/// PUB-8.4/PUB-8.5, at the lowering: the shot's `withheld` carries the
/// withheld document in `site.addr` and NOTHING else — the code, the
/// `reorder` disposition, and the site; `detail` stays empty. The
/// shape is what `wire.md` pins and `tests/publish.rs` reads back over
/// the wire; this is where it is decided.
#[test]
fn withheld_names_the_document_and_carries_no_detail() {
    let rej = lower_txn(
        OpKind::Publish,
        TxnError::Rejected(PublishError::Withheld(doc())),
    );
    assert_eq!(rej.code, RejectCode::Withheld);
    assert_eq!(rej.disposition, Disposition::Reorder, "a later grant is the one filling event");
    assert_eq!(rej.site.expect("the withheld document rides the site").addr, Some(doc()));
    assert!(rej.detail.is_none(), "PUB-8.5: detail is ABSENT on this code, always");
}

/// Ownership ruling (2026-08-16): every gated write enum's
/// `NotOwner(Address)` lowers to the `NotOwner` code with the failing
/// address threaded into `site.addr`.
#[test]
fn not_owner_threads_the_failing_address() {
    for (code, site) in [
        InsertError::NotOwner(doc()).lower(),
        CopyError::NotOwner(doc()).lower(),
        DeleteError::NotOwner(doc()).lower(),
        RearrangeError::NotOwner(doc()).lower(),
        PublishError::NotOwner(doc()).lower(),
        MakeLinkError::NotOwner(doc()).lower(),
        EmitError::NotOwner(doc()).lower(),
        NullifyError::NotOwner(doc()).lower(),
        AssertSupError::NotOwner(doc()).lower(),
        EditLinkError::NotOwner(doc()).lower(),
    ] {
        assert_eq!(code, RejectCode::NotOwner);
        assert_eq!(site.expect("localized").addr, Some(doc()));
        assert_eq!(code.disposition(), Disposition::Permanent);
    }
}

/// §5: M2's transaction-level outcomes take M10's own codes, each with
/// the disposition its remedy calls for, and a typed `Rejected(E)`
/// lowers verbatim through the store's own impl.
#[test]
fn txn_errors_carry_their_remedy() {
    let rej = lower_txn::<InsertError>(
        OpKind::Insert,
        TxnError::Durability(std::io::Error::other("disk gone")),
    );
    assert_eq!(rej.code, RejectCode::Durability);
    assert_eq!(rej.disposition, Disposition::Retry);
    assert!(rej.detail.as_deref().is_some_and(|d| d.contains("disk gone")));

    // Unencodable: its own code, never Malformed — the frame the client
    // presented parsed, and the records M2 refused are the store's.
    let rej = lower_txn::<InsertError>(
        OpKind::Insert,
        TxnError::Unencodable("record too large".into()),
    );
    assert_eq!(rej.code, RejectCode::TxnUnencodable);
    assert_eq!(
        rej.disposition,
        Disposition::Permanent,
        "a record M2 cannot journal must never be advertised as retryable"
    );
    assert!(rej.detail.as_deref().is_some_and(|d| d.contains("record too large")));

    // OverBudget: its own code (the records all encode — only the
    // transaction is too big), Permanent per the 2026-08-21 ruling, with
    // the accounted size and the split remedy threaded for the operator.
    let rej = lower_txn::<InsertError>(OpKind::Insert, TxnError::OverBudget { bytes: 99 });
    assert_eq!(rej.code, RejectCode::TxnOverBudget);
    assert_eq!(rej.disposition, Disposition::Permanent);
    assert!(rej.detail.as_deref().is_some_and(|d| d.contains("99") && d.contains("split")));

    let rej = lower_txn::<InsertError>(OpKind::Insert, TxnError::Poisoned);
    assert_eq!(rej.code, RejectCode::Poisoned);
    assert_eq!(rej.disposition, Disposition::Halt);

    let rej = lower_txn(OpKind::Insert, TxnError::Rejected(InsertError::EmptyContent));
    assert_eq!(rej.code, RejectCode::EmptyContent);
    assert_eq!(rej.disposition, Disposition::Permanent);
}

/// §5: M8's fieldless `DocNotRegistered` lowers with no site — unlike
/// M6's — and the as-built fence/split variants map to their documented
/// nearest leaves.
#[test]
fn m8_lowers_with_no_site_and_as_built_variants_take_near_leaves() {
    let (code, site) = QueryError::DocNotRegistered.lower();
    assert_eq!(code, RejectCode::DocNotRegistered);
    assert!(site.is_none());
    let (code, _) = EmitError::SupersessionClass.lower();
    assert_eq!(code, RejectCode::DcViolation);
    let (code, _) = CopyError::SourceNotContentSubspace.lower();
    assert_eq!(code, RejectCode::NotContentSubspace);
}

// ─────────────── the nested-error rule as a law, not examples ───────────

/// The variant's own name, as its `Debug` spells it, up to whatever
/// punctuation its payload starts with.
fn variant_name<E: std::fmt::Debug>(e: &E) -> String {
    let rendered = format!("{e:?}");
    rendered.split(['(', ' ', '{']).next().unwrap_or_default().to_string()
}

/// The §5 rule for one flat variant: it lowers to the leaf of its own name,
/// read off its `Debug` ([`variant_name`]).
fn same_name<E: Lower + std::fmt::Debug>(e: E) {
    let name = variant_name(&e);
    let (code, _) = e.lower();
    assert_eq!(
        name,
        format!("{code:?}"),
        "a flat variant lowers to the same-named leaf (§5); {name} lowered to {code:?}"
    );
}

/// The exceptions, and the whole list of them: a flat variant whose
/// documented leaf is NOT its own name. Asserting the names differ is
/// what keeps this a list of deviations — a variant that stops deviating
/// belongs with the mechanical ones above.
fn deviates<E: Lower>(name: &str, e: E, expected: RejectCode) {
    let (code, _) = e.lower();
    assert_eq!(code, expected, "{name} lowers to the documented near leaf");
    assert_ne!(
        name,
        format!("{code:?}"),
        "{name} no longer deviates — move it to the same-named list"
    );
}

/// §5's mechanical claim over the whole table rather than a sample of it:
/// EVERY flat variant of EVERY upstream error enum lowers to the leaf
/// with its own name, and the documented deviations — nine, the list cap's
/// one arm in each of M5's nine write errors, and the deposit plan's
/// thirteen — are the only ones. Wrapper variants belong to
/// `wrappers_recurse`.
#[test]
fn flat_variants_lower_to_the_same_named_code() {
    // ── M3 (namespace) ──
    same_name(MintError::HomeNotRegistered);
    same_name(MintError::SourceNotRegistered);
    same_name(MintError::NotAnAccount);
    same_name(MintError::Gate(skep_address::GateViolation));
    same_name(CreateDocumentError::SystemAccountNoWellKnown);
    same_name(CreateDocumentError::NotOwner);
    same_name(DelegateError::NotValid);
    same_name(DelegateError::NotAccountTier);
    same_name(DelegateError::TooDeep);
    same_name(DelegateError::DelegatorUnknown);
    same_name(DelegateError::NotAncestor);
    same_name(DelegateError::NotAuthorized);
    same_name(DelegateError::NotTopDown);
    same_name(DelegateError::NotFresh);
    same_name(DelegateError::DuplicateId);
    same_name(DelegateError::ParentNotRegistered);
    same_name(DelegateError::NotNextForm);
    same_name(RegisterNodeError::NotValid);
    same_name(RegisterNodeError::NotNode);
    same_name(RegisterNodeError::TooDeep);
    same_name(RegisterNodeError::NotFresh);
    same_name(RegisterNodeError::NotDescendantOfBootstrap);

    // ── M4 (content) — the wholesale collapse, Open build decision 8.
    //    M4's variant set is feature-dependent and `#[non_exhaustive]`,
    //    which the collapse makes moot: whatever the variant, the code is
    //    `Content`.
    deviates(
        "AlreadyStored",
        ContentError::AlreadyStored(Tumbler::new([1u32].map(Nat::from)).expect("nonempty")),
        RejectCode::Content,
    );

    // ── M5 (arrangement) ──
    same_name(SeatError::NotLinkAddress);
    same_name(SeatError::NotHomeLink);
    same_name(SeatError::AlreadySeated);
    // The list cap: one arm of its own name in every write error that can
    // grow an ispan list, each lowering to `too_many_ispans`, the placement
    // budget's code — which `the_list_caps_refusal_…` holds to its site
    // and its detail.
    let cap = || (doc(), 262_145usize);
    deviates("ListTooLong", SeatError::ListTooLong { doc: cap().0, ispans: cap().1 }, RejectCode::TooManyIspans);
    deviates("ListTooLong", InsertError::ListTooLong { doc: cap().0, ispans: cap().1 }, RejectCode::TooManyIspans);
    deviates("ListTooLong", CopyError::ListTooLong { doc: cap().0, ispans: cap().1 }, RejectCode::TooManyIspans);
    deviates("ListTooLong", ReinstateError::ListTooLong { doc: cap().0, ispans: cap().1 }, RejectCode::TooManyIspans);
    deviates("ListTooLong", DeleteError::ListTooLong { doc: cap().0, ispans: cap().1 }, RejectCode::TooManyIspans);
    deviates("ListTooLong", RearrangeError::ListTooLong { doc: cap().0, ispans: cap().1 }, RejectCode::TooManyIspans);
    deviates("ListTooLong", EditError::ListTooLong { doc: cap().0, ispans: cap().1 }, RejectCode::TooManyIspans);
    deviates("ListTooLong", PublishError::ListTooLong { doc: cap().0, ispans: cap().1 }, RejectCode::TooManyIspans);
    same_name(InsertError::DocNotRegistered);
    same_name(InsertError::NotOwner(doc()));
    same_name(InsertError::PublishedTarget);
    same_name(InsertError::NotContentSubspace);
    same_name(InsertError::OutOfBounds);
    same_name(InsertError::EmptyContent);
    same_name(CopyError::DocNotRegistered);
    same_name(CopyError::NotOwner(doc()));
    same_name(CopyError::PublishedTarget);
    same_name(CopyError::NotContentSubspace);
    same_name(CopyError::OutOfBounds);
    same_name(CopyError::SourceNotRegistered);
    same_name(CopyError::EmptySource);
    same_name(CopyError::NotOrdinalVSpan);
    same_name(CopyError::DanglingSource);
    same_name(CopyError::TooManyIspans);
    same_name(CopyError::EmptyResult);
    // As-built M5 split the source-residence guard out; the design's
    // union carries no same-named leaf.
    deviates(
        "SourceNotContentSubspace",
        CopyError::SourceNotContentSubspace,
        RejectCode::NotContentSubspace,
    );
    same_name(DeleteError::DocNotRegistered);
    same_name(DeleteError::NotOwner(doc()));
    same_name(DeleteError::PublishedTarget);
    same_name(DeleteError::NotContentSubspace);
    same_name(DeleteError::NotArranged);
    same_name(DeleteError::OutOfBounds);
    same_name(DeleteError::EmptyWidth);
    same_name(RearrangeError::DocNotRegistered);
    same_name(RearrangeError::NotOwner(doc()));
    same_name(RearrangeError::PublishedTarget);
    same_name(RearrangeError::BadCutCount);
    same_name(RearrangeError::NotAscending);
    same_name(RearrangeError::NotContentSubspace);
    same_name(RearrangeError::OutOfBounds);
    same_name(RearrangeError::EmptyContentSubspace);
    same_name(VersionError::SourceNotRegistered);
    same_name(VersionError::NotAPrincipal);
    same_name(VersionError::NodeTierCrossOwner);
    same_name(VersionError::PrivateSourceVersionless);
    same_name(VersionError::PrivateVersionOfPublished);
    // The staging act's three pre-transaction refusals, `version`'s codes.
    same_name(StageError::SourceNotRegistered);
    same_name(StageError::NotAPrincipal);
    same_name(StageError::NodeTierCrossOwner);
    // The publish shot (lane 3.2): every flat verdict same-named, the
    // withheld one threading its document through the site.
    same_name(PublishError::DocNotRegistered);
    same_name(PublishError::NotOwner(doc()));
    same_name(PublishError::SourceNotRegistered);
    same_name(PublishError::BadIspan);
    same_name(PublishError::BaseNotInChain);
    same_name(PublishError::BaseSuperseded);
    same_name(PublishError::BaseExtentTooLarge);
    same_name(PublishError::PrivateSourceVersionless);
    same_name(PublishError::Withheld(doc()));
    same_name(PublishError::DanglingSource);
    same_name(PublishError::TooManyIspans);
    same_name(PublishError::TooManyValues);
    // The re-insert's second cause, the units past their budget: the one
    // wire code a shot's re-insert is refused under, whichever budget it
    // passes; the store's own message tells the two apart.
    deviates("TooManyUnits", PublishError::TooManyUnits, RejectCode::TooManyValues);
    assert_ne!(PublishError::TooManyUnits.to_string(), PublishError::TooManyValues.to_string(), "two causes, two messages");
    // The edition claim's refusal (skep #692), threading the edition.
    same_name(PublishError::ClaimRefused(doc()));
    // The edit, under either of its wire names (the landing lane, skep #764,
    // #870; the one-commit edit): the destination's four, the head's three,
    // the landing's own three — the fork's source threaded through the site
    // — each change's shape and REINSTATE's per-ispan verdicts, every one
    // same-named, and each verdict about one change naming it in the site.
    same_name(EditError::DocNotRegistered);
    same_name(EditError::NotOwner(doc()));
    same_name(EditError::PublishedTarget);
    same_name(EditError::BaseNotInChain);
    same_name(EditError::BaseExtentTooLarge);
    same_name(EditError::ForkBaseMoved(doc()));
    same_name(EditError::NoBaseToRecord);
    same_name(EditError::MarkerNotRestorable);
    same_name(EditError::TooManyIspans);
    for (error, code) in [
        (EditError::SourceNotRegistered { change: Some(3) }, RejectCode::SourceNotRegistered),
        (EditError::EmptyResult { change: Some(3) }, RejectCode::EmptyResult),
        (EditError::NotContentSubspace { change: 3 }, RejectCode::NotContentSubspace),
        (EditError::NotAscending { change: 3 }, RejectCode::NotAscending),
        (EditError::NotArranged { change: 3 }, RejectCode::NotArranged),
        (EditError::OutOfBounds { change: 3 }, RejectCode::OutOfBounds),
        (EditError::BadIspan { change: 3 }, RejectCode::BadIspan),
        (EditError::DanglingSource { change: 3 }, RejectCode::DanglingSource),
    ] {
        let (lowered, site) = error.clone().lower();
        assert_eq!(lowered, code, "{error:?}");
        assert_eq!(site.and_then(|s| s.index), Some(3), "{error:?}: the change rides the site's index");
    }
    // A verdict about the request, not one change of it, names no site.
    for (error, code) in [
        (EditError::SourceNotRegistered { change: None }, RejectCode::SourceNotRegistered),
        (EditError::EmptyResult { change: None }, RejectCode::EmptyResult),
    ] {
        assert_eq!(error.lower(), (code, None));
    }
    // The mint's and the write's wrappers recurse, as INSERT's do.
    assert_eq!(EditError::Mint(MintError::HomeNotRegistered).lower().0, RejectCode::HomeNotRegistered);
    let (code, site) = EditError::ForkBaseMoved(doc()).lower();
    assert_eq!(code, RejectCode::ForkBaseMoved);
    assert_eq!(site.and_then(|s| s.addr), Some(doc()), "the fork's source rides the site");
    let (code, site) = EditError::ArrangementMoved { as_of: Seq(3), current: Seq(5) }.lower();
    assert_eq!(code, RejectCode::ArrangementMoved);
    assert_eq!(site.map(|s| (s.as_of, s.current)), Some((Some(Seq(3)), Some(Seq(5)))), "the two positions ride the site");

    // ── M7 (links) ──
    same_name(MakeLinkError::HomeNotRegistered);
    same_name(MakeLinkError::NotOwner(doc()));
    same_name(MakeLinkError::IllFormedSpec);
    same_name(MakeLinkError::SlotTooLarge);
    same_name(MakeLinkError::EmptyTypeResolution);
    same_name(MakeLinkError::RetractionClass);
    // The `[K_sup]` sole-writer fence, on both enums that carry it.
    deviates(
        "SupersessionClass",
        MakeLinkError::SupersessionClass,
        RejectCode::DcViolation,
    );
    // …and the `replaces` class's, the same leaf on both enums.
    deviates("ReplacesClass", MakeLinkError::ReplacesClass, RejectCode::DcViolation);
    // …and the correspondence class's, the `replaces` fence's twin, the
    // same leaf on both enums (the daemon's own token speaks over the wire).
    deviates("CorrespondenceClass", MakeLinkError::CorrespondenceClass, RejectCode::DcViolation);
    same_name(EmitError::HomeNotRegistered);
    same_name(EmitError::NotOwner(doc()));
    same_name(EmitError::NotRegistered);
    same_name(EmitError::RetractionClass);
    same_name(EmitError::ShapeViolation);
    same_name(EmitError::NonAddressDenotingType);
    same_name(EmitError::SlotTooLarge);
    deviates("SupersessionClass", EmitError::SupersessionClass, RejectCode::DcViolation);
    deviates("ReplacesClass", EmitError::ReplacesClass, RejectCode::DcViolation);
    deviates("CorrespondenceClass", EmitError::CorrespondenceClass, RejectCode::DcViolation);
    same_name(NullifyError::HomeNotRegistered);
    same_name(NullifyError::NotOwner(doc()));
    same_name(NullifyError::BadTarget);
    same_name(AssertSupError::HomeNotRegistered);
    same_name(AssertSupError::NotOwner(doc()));
    same_name(AssertSupError::EndpointNotResident);
    same_name(AssertSupError::SelfSupersession);
    same_name(EditLinkError::OriginalNotResident);
    same_name(EditLinkError::HomeNotRegistered);
    same_name(EditLinkError::NotOwner(doc()));
    same_name(EditLinkError::SlotTooLarge);
    same_name(EditLinkError::IllFormedSuccessor);
    same_name(EditLinkError::DcViolation);
    // The publication's own (the link-sets design §5.7): the twin fence and
    // the re-window's check, each threading its site.
    same_name(PublicationError::HomeNotRegistered);
    same_name(PublicationError::NotOwner(doc()));
    same_name(PublicationError::AlreadyPublished { site: doc() });
    same_name(PublicationError::KeptPlaceMoved { index: 0, draft: doc() });
    same_name(PublicationError::StrayPlaceUnrecorded { index: 0, draft: doc() });
    // The deposit plan's (lane S3): the six of the lane's own, the
    // slot-form and class-fence verdicts `make_link` answers — the three
    // fenced classes deviating as `make_link`'s do — and the two shape
    // verdicts the codec would have refused, lowered `malformed`.
    same_name(PlanFault::NotOwner(doc()));
    same_name(PlanFault::DuplicateOriginal { index: 0 });
    same_name(PlanFault::ReadWithInLinks { index: 0 });
    same_name(PlanFault::SlotTooLarge { index: 0 });
    same_name(PlanFault::RetractionClass { index: 0 });
    deviates("LinkHome", PlanFault::LinkHome { index: 0 }, RejectCode::LinkHomeRefused);
    deviates(
        "Old",
        PlanFault::Old { index: 0, cause: OldCause::Absent },
        RejectCode::OldRefused,
    );
    deviates(
        "NotContentSpan",
        PlanFault::NotContentSpan { index: 0, slot: FROM },
        RejectCode::NotContentSubspace,
    );
    deviates("EmptyType", PlanFault::EmptyType { index: 0 }, RejectCode::EmptyTypeResolution);
    deviates(
        "SupersessionClass",
        PlanFault::SupersessionClass { index: 0 },
        RejectCode::DcViolation,
    );
    deviates("ReplacesClass", PlanFault::ReplacesClass { index: 0 }, RejectCode::DcViolation);
    deviates(
        "CorrespondenceClass",
        PlanFault::CorrespondenceClass { index: 0 },
        RejectCode::DcViolation,
    );
    deviates("MemberSpan", PlanFault::MemberSpan { index: 0 }, RejectCode::Malformed);
    deviates("ClaimWithoutDraft", PlanFault::ClaimWithoutDraft, RejectCode::Malformed);
    deviates(
        "Retract",
        PlanFault::Retract { index: 0, cause: RetractCause::Absent },
        RejectCode::RetractRefused,
    );
    deviates(
        "Original",
        PlanFault::Original { index: 0, cause: OriginalCause::Absent },
        RejectCode::OriginalRefused,
    );
    deviates(
        "ReadWith",
        PlanFault::ReadWith { index: 0, cause: ReadWithCause::NotRegistered },
        RejectCode::ReadWithRefused,
    );
    deviates(
        "Supersede",
        PlanFault::Supersede { index: 0, cause: SupersedeCause::NotMember },
        RejectCode::SupersedeRefused,
    );

    // ── M6 (retrieval) ──
    same_name(RetrieveError::DocNotRegistered(doc()));
    // `MalformedSpan` covers RETRIEVEV's differently-named fault (§5).
    deviates(
        "MalformedSpec",
        RetrieveError::MalformedSpec { index: 0, fault: SpanFault::NotOrdinalLevel },
        RejectCode::MalformedSpan,
    );
    same_name(RetrieveError::TooManyItems { budget: 1, fits: Nat::from(0u32) });
    same_name(LinesError::DocNotRegistered);
    same_name(LinesError::NotContentSubspace { index: 0 });
    same_name(LinesError::RangeNotPresent { index: 0 });
    same_name(LinesError::TooManyItems);
    same_name(ExtentError::DocNotRegistered);
    same_name(OriginError::DocNotRegistered);
    same_name(OriginError::NoSuchSubspace);
    same_name(OriginError::EmptySubspace);
    same_name(OriginError::DepthIncompatible);
    same_name(OriginError::RangeNotPresent);
    same_name(OriginError::MalformedSpan(SpanFault::NotLevelUniform));
    same_name(DeletionsError::DocNotRegistered(doc()));
    same_name(CompareError::DocNotRegistered(doc()));
    same_name(CompareError::NotContentSubspace {
        operand: Operand::First,
        region: 0,
        index: 0,
    });
    same_name(CompareError::MalformedSpan {
        operand: Operand::First,
        region: 0,
        index: 0,
        fault: SpanFault::StartNotZeroFree,
    });
    same_name(CompareError::TooManyBlocks { operand: Operand::First });
    same_name(CompareError::TooManyPairs);
    same_name(FindError::DocNotRegistered(doc()));
    same_name(FindError::MalformedSpan {
        region: 0,
        index: 0,
        fault: SpanFault::StartTooShallow,
    });
    same_name(FindError::TooMuchCoverage);

    // ── M8 (discovery) ──
    same_name(QueryError::DocNotRegistered);
    same_name(QueryError::NotALink);
    same_name(QueryError::BadRegion);
    same_name(QueryError::PageMoved);
    same_name(QueryError::ImageTooLarge);
    same_name(QueryError::EndsetsTooLarge);
    same_name(OrphanError::DocNotRegistered);
    same_name(OrphanError::NotContentSubspace);
    same_name(OrphanError::EmptyWidth);
    same_name(OrphanError::OutOfBounds);
    same_name(OrphanError::ImageTooLarge);
}

// ─────────────── the I/O kind, and the door the daemon lowers through ───────

/// A durability failure as the kernel's barrier reports a full volume: the
/// OS kind, and the OS text as its `Display`.
fn storage_full() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::StorageFull, "no space left on device")
}

/// The operations design §1.1 m1, THE KIND TRAVELS: the `Durability` arm
/// carries the `io::Error`'s kind in `io_kind` beside its text in `detail`,
/// so the daemon tells a full volume from the barrier's other failures
/// without parsing an OS message; the other four arms carry no kind, and
/// neither does a read's lowering — the member is `Some` on a durability
/// refusal alone.
#[test]
fn the_durability_arm_carries_the_io_kind_and_no_other_arm_does() {
    let rej = lower_txn::<InsertError>(OpKind::Insert, TxnError::Durability(storage_full()));
    assert_eq!(rej.code, RejectCode::Durability);
    assert_eq!(rej.detail.as_deref(), Some("no space left on device"), "the text, as before");
    assert_eq!(rej.io_kind, Some(std::io::ErrorKind::StorageFull), "and now the kind");

    let other = std::io::Error::other("entropy refused");
    let rej = lower_txn::<InsertError>(OpKind::Insert, TxnError::Durability(other));
    assert_eq!(rej.io_kind, Some(std::io::ErrorKind::Other), "the kind is whatever the error's is");

    for (arm, e) in [
        ("Rejected", TxnError::Rejected(InsertError::EmptyContent)),
        ("Unencodable", TxnError::Unencodable("record too large".into())),
        ("OverBudget", TxnError::OverBudget { bytes: 99 }),
        ("Poisoned", TxnError::Poisoned),
    ] {
        let rej = lower_txn(OpKind::Insert, e);
        assert_eq!(rej.io_kind, None, "{arm} is no I/O failure and carries no kind");
    }
    let rej = lower_read(OpKind::RetrieveV, RetrieveError::TooManyItems { budget: 1, fits: Nat::from(0u32) });
    assert_eq!(rej.io_kind, None, "a read's refusal carries no kind");
}

/// The operations design §1.1 row 38, THE DOOR LOWERS AS THE FRONT DOOR
/// DOES: for each of the two store errors the daemon's head writer holds —
/// the arrangement's `InsertError` and `PublishError`, at the head atom's
/// insert and publish — a `TxnError::Rejected(e)` through the door is the
/// rejection the dispatch table would answer: the store's own refusal
/// through the one table (its code and site) and the code's standing
/// explanation as detail, `Gate`'s included, which an insert carries up
/// from M3's mint; a `TxnError::Durability` through it carries the kind;
/// and no detail is a `Debug` rendering — the error's own words, no variant
/// name, no braces.
///
/// The door is reached as a dependent reaches it, through the crate root:
/// `crate::lower_txn` resolves only through `lib.rs`'s re-export, which the
/// compiler admits only for a `pub` item — so a door narrowed to the crate,
/// or its re-export dropped, fails this build.
#[test]
fn the_door_lowers_the_head_writer_s_two_errors_as_the_table_does() {
    fn as_the_table_does<E: Lower + Clone + std::fmt::Debug>(kind: OpKind, e: E) {
        let rendered = format!("{e:?}");
        let name = variant_name(&e);
        let (code, site) = e.clone().lower();
        let through_the_door = crate::lower_txn(kind, TxnError::Rejected(e));
        assert_eq!(
            through_the_door,
            Rejection::classified(kind, code, site),
            "{rendered} through the door is the table's own classification"
        );
        assert_eq!(through_the_door.op, kind, "under the kind the caller named");
        assert_eq!(through_the_door.io_kind, None, "{rendered}: a store's refusal has no kind");
        if let Some(d) = &through_the_door.detail {
            assert!(
                !d.contains(&name) && !d.contains(['{', '}', '(', ')']),
                "{rendered}: the detail is a standing explanation, never Debug: {d}"
            );
        }
    }

    // The head atom's insert: a site-carrying refusal, a flat one, and the
    // wrapper's `Gate` — M3's mint refusal, carrying the one standing
    // explanation in the table.
    as_the_table_does(OpKind::Insert, InsertError::NotOwner(doc()));
    as_the_table_does(OpKind::Insert, InsertError::PublishedTarget);
    as_the_table_does(
        OpKind::Insert,
        InsertError::Mint(MintError::Gate(skep_address::GateViolation)),
    );
    let not_owner =
        crate::lower_txn(OpKind::Insert, TxnError::Rejected(InsertError::NotOwner(doc())));
    assert_eq!(not_owner.site.expect("the failing document rides the site").addr, Some(doc()));
    let gate = crate::lower_txn(
        OpKind::Insert,
        TxnError::Rejected(InsertError::Mint(MintError::Gate(skep_address::GateViolation))),
    );
    assert_eq!(gate.code, RejectCode::Gate);
    assert!(gate.detail.as_deref().is_some_and(|d| d.contains("operator condition")));

    // The head's publish: the shot's withheld origin and a budget refusal.
    as_the_table_does(OpKind::Publish, PublishError::Withheld(doc()));
    as_the_table_does(OpKind::Publish, PublishError::TooManyValues);
    as_the_table_does(OpKind::Publish, PublishError::TooManyUnits);

    // A full volume at either commit: the code, the OS text as the detail
    // — never `Custom { kind: StorageFull, … }` — and the kind.
    for rej in [
        crate::lower_txn::<InsertError>(OpKind::Insert, TxnError::Durability(storage_full())),
        crate::lower_txn::<PublishError>(OpKind::Publish, TxnError::Durability(storage_full())),
    ] {
        assert_eq!(rej.code, RejectCode::Durability);
        assert_eq!(rej.io_kind, Some(std::io::ErrorKind::StorageFull));
        let d = rej.detail.expect("the I/O text rides the detail");
        assert_eq!(d, storage_full().to_string(), "the error's Display");
        assert!(!d.contains("StorageFull") && !d.contains('{'), "never its Debug: {d}");
    }
}

/// THE LIST CAP's REFUSAL, lowered: `too_many_ispans` from every write that
/// can grow an ispan list — the five in-place edits, the edit, the shot, a
/// link's seat, and the publication's re-window and its records' seats
/// through their wrappers — each with the document whose list it is as
/// `site.addr` and one `detail` naming the count the write would leave and
/// the cap. A placement past the placed-ispans budget is the same code with
/// neither: the site and the detail tell the two causes apart.
#[test]
fn the_list_caps_refusal_names_its_document_and_its_count_whichever_write_met_it() {
    let (d, ispans) = (doc(), skep_arrangement::MAX_LIST_ISPANS + 1);
    let detail = format!("the write would leave the document's ispan list {ispans} ispans long, past the cap of {} ispans on one list", skep_arrangement::MAX_LIST_ISPANS);
    let site = Some(FaultSite { addr: Some(d.clone()), ..FaultSite::default() });
    let lowered = [
        ("insert", InsertError::ListTooLong { doc: d.clone(), ispans }.lower_with_detail()),
        ("copy", CopyError::ListTooLong { doc: d.clone(), ispans }.lower_with_detail()),
        ("reinstate", ReinstateError::ListTooLong { doc: d.clone(), ispans }.lower_with_detail()),
        ("delete", DeleteError::ListTooLong { doc: d.clone(), ispans }.lower_with_detail()),
        ("rearrange", RearrangeError::ListTooLong { doc: d.clone(), ispans }.lower_with_detail()),
        ("edit", EditError::ListTooLong { doc: d.clone(), ispans }.lower_with_detail()),
        ("publish", PublishError::ListTooLong { doc: d.clone(), ispans }.lower_with_detail()),
        ("seat", SeatError::ListTooLong { doc: d.clone(), ispans }.lower_with_detail()),
        ("make_link's seat", MakeLinkError::Seat(SeatError::ListTooLong { doc: d.clone(), ispans }).lower_with_detail()),
        ("the publication's shot", PublicationError::Publish(PublishError::ListTooLong { doc: d.clone(), ispans }).lower_with_detail()),
        ("the publication's re-window", PublicationError::Reinstate(ReinstateError::ListTooLong { doc: d.clone(), ispans }).lower_with_detail()),
        ("the publication's record's seat", PublicationError::Seat(SeatError::ListTooLong { doc: d.clone(), ispans }).lower_with_detail()),
    ];
    for (write, answer) in lowered {
        assert_eq!(answer, (RejectCode::TooManyIspans, site.clone(), Some(detail.clone())), "{write}");
    }
    let rejection = lower_txn(OpKind::Insert, TxnError::Rejected(InsertError::ListTooLong { doc: d.clone(), ispans }));
    assert_eq!((rejection.code, rejection.disposition, rejection.detail.as_deref(), rejection.site.as_ref().and_then(|site| site.addr.clone())), (RejectCode::TooManyIspans, Disposition::Permanent, Some(detail.as_str()), Some(d)));
    // The placement's cause: the same code, no site and no detail.
    for placed in [CopyError::TooManyIspans.lower_with_detail(), ReinstateError::TooManyIspans.lower_with_detail(), EditError::TooManyIspans.lower_with_detail(), PublishError::TooManyIspans.lower_with_detail()] {
        assert_eq!(placed, (RejectCode::TooManyIspans, None, None));
    }
}
