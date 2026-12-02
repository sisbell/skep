use super::*;
use skep_address::{validate, Nat, Span, Tumbler};
use skep_arrangement::{Base, Change, Placed, Ispan, SetMerge};
use skep_discovery::SlotSpec;

fn tum(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty")
}
fn addr(comps: &[u32]) -> Address {
    validate(tum(comps)).unwrap_or_else(|_| panic!("T4-valid test address"))
}
fn vspan() -> Span {
    Span::new(tum(&[1, 1]), tum(&[0, 1])).unwrap_or_else(|_| panic!("well-formed test span"))
}
fn vpos() -> VPos {
    VPos { subspace: Nat::from(1u32), ordinal: Nat::from(1u32) }
}
fn vspec() -> VSpec {
    VSpec { source: addr(&[1, 0, 1, 0, 1]), span: vspan() }
}
fn q() -> FourSet {
    FourSet { home: SlotSpec::Any, from: SlotSpec::Any, to: SlotSpec::Any, ty: SlotSpec::Any }
}
fn doc() -> Address {
    addr(&[1, 0, 1, 0, 1])
}
fn asked_ispan(start: &[u32], width: u32) -> AskedIspan {
    AskedIspan { start: addr(start), width: Nat::from(width) }
}
/// One content ispan of `origin`'s I-space from `start`, as a shot or a
/// reinstate states it.
fn ispan_of(origin: &Address, start: &[u32]) -> ShotIspan {
    ShotIspan {
        origin: origin.clone(),
        ispan: Ispan::new(addr(start), Nat::from(1u32)).expect("a content ispan"),
    }
}

/// Every variant, paired with its documented partition side (§1's
/// `is_read` grouping): `(op, is_read)`. Crate-visible: the dispatch
/// tables' agreement with this partition is checked against the same
/// fixture, in `operation/tests.rs`, and the write door's three pairing laws
/// in `operation/door.rs`.
pub(crate) fn all_ops() -> Vec<(Op, bool)> {
    vec![
        (Op::CreateNewDocument { account: addr(&[1, 0, 1]), published: None }, false),
        (Op::Delegate { new_prefix: tum(&[1, 0, 1]), new_id: PrincipalId(1) }, false),
        (Op::RegisterNode { addr: tum(&[1, 1]) }, false),
        (Op::Fork { published: None }, false),
        (
            Op::CreateWellKnownDocument {
                account: addr(&[1, 0, 1]),
                slot: skep_namespace::WellKnownSlot::Mailbox,
            },
            false,
        ),
        (Op::NextAccountPrefix { parent: addr(&[1]) }, true),
        (Op::PrincipalPrefix { id: PrincipalId(1) }, true),
        (Op::EffectiveOwner { addr: addr(&[1, 0, 1, 1]) }, true),
        (Op::DocMetadata { docs: vec![doc()] }, true),
        (
            Op::Insert {
                doc: doc(),
                at: vpos(),
                values: vec![Val::new(vec![1u8])],
                deposit: Deposit::Undeclared,
                as_of: Seq(7),
            },
            false,
        ),
        (Op::Delete { doc: doc(), p: vpos(), width: Nat::from(1u32), as_of: Seq(7) }, false),
        (Op::Copy { doc: doc(), at: vpos(), specs: vec![vspec()], as_of: Seq(7) }, false),
        (
            Op::Reinstate {
                doc: doc(),
                at: vpos(),
                ispans: vec![ispan_of(&addr(&[1, 0, 1, 0, 64]), &[1, 0, 1, 0, 64, 0, 1, 1])],
                as_of: Seq(7),
            },
            false,
        ),
        (Op::Rearrange { doc: doc(), cuts: vec![vpos()], as_of: Seq(7) }, false),
        (
            Op::SetArrangement {
                doc: doc(),
                arrangement: Edit {
                    changes: vec![Change {
                        at: vpos(),
                        width: Nat::from(1u32),
                        placed: Placed::Ispans(vec![ispan_of(&addr(&[1, 0, 1, 0, 64]), &[1, 0, 1, 0, 64, 0, 1, 1])]),
                    }],
                    head: Some(Base { member: addr(&[1, 0, 1, 0, 64, 1]), extent: Nat::from(1u32) }),
                    base: Some(Base { member: addr(&[1, 0, 1, 0, 64, 1]), extent: Nat::from(1u32) }),
                    merge: Some(SetMerge { sides: vec![addr(&[1, 0, 1, 0, 64, 1, 1])], at: None }),
                },
                as_of: Seq(7),
            },
            false,
        ),
        (
            // One change that mints and one that places an ispan by identity:
            // the operation takes either in any change, whatever a frame of
            // its name carries off the wire.
            Op::Edit {
                doc: doc(),
                edit: Edit {
                    changes: vec![
                        Change { at: vpos(), width: Nat::from(1u32), placed: Placed::Values(vec![Val::new(vec![b'x'])]) },
                        Change {
                            at: VPos { subspace: Nat::from(1u32), ordinal: Nat::from(2u32) },
                            width: Nat::from(0u32),
                            placed: Placed::Ispans(vec![ispan_of(&addr(&[1, 0, 1, 0, 64]), &[1, 0, 1, 0, 64, 0, 1, 1])]),
                        },
                    ],
                    head: None,
                    base: None,
                    merge: None,
                },
                as_of: Seq(7),
            },
            false,
        ),
        (Op::Version { d_src: doc(), published: None }, false),
        (Op::Stage { from: doc() }, false),
        (
            Op::Publish {
                target: PublishTarget::Document(doc()),
                shot: Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() },
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits::default(),
            },
            false,
        ),
        (
            Op::MakeLink {
                home: doc(),
                from: SlotArg::Resolve(vec![vspec()]),
                to: SlotArg::Addrs(vec![doc()]),
                ty: SlotArg::Resolve(vec![vspec()]),
                replaces: None,
            },
            false,
        ),
        (Op::Emit { home: doc(), ty: Endset::empty(), from: doc(), to: vec![] }, false),
        (Op::Nullify { home: doc(), target: doc() }, false),
        (Op::AssertSup { home: doc(), old: doc(), new: doc() }, false),
        (
            Op::EditLink {
                original: doc(),
                successor: SuccessorSpec {
                    from: vec![vspec()].into(),
                    to: vec![vspec()].into(),
                    ty: SlotArg::Addrs(vec![doc()]),
                },
                d_s: doc(),
                d_a: doc(),
            },
            false,
        ),
        (Op::ReadLink { links: vec![doc()] }, true),
        (Op::FollowLink { a: doc(), slot: 1 }, true),
        (Op::RetrieveV { specs: vec![Spec { doc: doc(), span: vspan() }] }, true),
        (Op::RetrieveI { spans: vec![asked_ispan(&[1, 0, 1, 0, 1, 0, 1, 1], 2)] }, true),
        (Op::ContentFrontier { doc: doc() }, true),
        (Op::RetrieveDocVSpan { doc: doc() }, true),
        (Op::RetrieveDocVSpanSet { doc: doc() }, true),
        (
            Op::LineNumbers { doc: doc(), positions: vec![vpos()], lines: vec![Nat::from(1u32)] },
            true,
        ),
        (Op::ShowOrigin { doc: doc(), span: vspan() }, true),
        (Op::ShowDeletions { d_a: doc(), d_b: doc() }, true),
        (
            Op::Compare {
                rho1: vec![CompareRegion {
                    region: RegionSpec { doc: doc(), spans: vec![vspan()] },
                    own: true,
                }],
                rho2: vec![],
                cur: None,
            },
            true,
        ),
        (
            Op::FindDocsContaining {
                regions: vec![RegionSpec { doc: doc(), spans: vec![vspan()] }],
            },
            true,
        ),
        (Op::Image { d: doc(), region: vec![vspan()], own: false, cur: None }, true),
        (Op::FindLinksV { d: doc(), region: vec![vspan()] }, true),
        (Op::FindLinksFtt { q: q() }, true),
        (Op::CountV { d: doc(), region: vec![vspan()] }, true),
        (Op::CountFtt { q: q() }, true),
        (Op::WindowV { d: doc(), region: vec![vspan()], cur: None, n: 1, values: false }, true),
        (Op::WindowFtt { q: q(), cur: None, n: 1, values: true }, true),
        (Op::CountVByHome { d: doc(), region: vec![vspan()], n: 64, except: vec![doc()] }, true),
        (Op::FindLinksVHistory { d: doc(), region: vec![vspan()], cur: None, n: 64 }, true),
        (Op::RetrieveEndsets { d: doc(), region: vec![vspan()] }, true),
        (Op::Project { a: doc(), slot: 1, d: doc(), region: Vec::new(), cur: None }, true),
        (Op::DiscoverableFrom { a: doc(), d: doc(), region: Vec::new(), cur: None }, true),
        (Op::DeleteOrphans { d: doc(), p: vpos(), width: Nat::from(1u32) }, true),
        (Op::InClaims { y: doc(), view: View::Active }, true),
        (Op::OutClaims { x: doc(), view: View::Active }, true),
        (Op::EditionClaims { target: doc() }, true),
        (Op::UniversalGrants, true),
        // The price read: a publication's members, its rendering draft and
        // an `also` draft named, an original among its deposits.
        (
            Op::PublishCost {
                target: PublishTarget::Document(doc()),
                shot: Shot {
                    base: None,
                    draft: Some(addr(&[1, 0, 1, 0, 2])),
                    also: vec![addr(&[1, 0, 1, 0, 3])],
                    keep_base: false,
                    ispans: vec![],
                    stretches: Vec::new(),
                },
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits {
                    originals: vec![skep_links::OriginalEntry { old: addr(&[1, 0, 1, 0, 4, 0, 2, 1]), rest: vec![] }],
                    ..PublishDeposits::default()
                },
            },
            true,
        ),
    ]
}

/// §1: the read/write partition is exhaustive and two-sided
/// (`is_write == !is_read`), with 34 reads and 20 writes (the publish
/// shot joining the fourteen of the design, lane 3.2; the write by
/// identity, `reinstate`, the sixteenth — the replacement act's record;
/// the staging act, `stage`, the seventeenth — B3-S10; the landing,
/// `set_arrangement`, the eighteenth — the landing lane, skep #764;
/// the well-known creation, `create_well_known_document`, the nineteenth —
/// the mailbox design §3; the edit under its own name, `edit`, the
/// twentieth, one operation with `set_arrangement`;
/// the doc-metadata read and the edition-claim lookup joining the
/// twenty-four reads, lane 3.4; the owner-of-address read the
/// twenty-seventh, AUTH-6.37; the any-principal discovery read the
/// twenty-eighth, PUB-8.47; the read by identity and the content-frontier
/// read the twenty-ninth and thirtieth, AUTH-6.38–6.40; the count by home
/// the thirty-first, the link-sets design's W10 (a); the retracted-links
/// read the thirty-second, the design's lane 7; the line read the
/// thirty-third, skep #1075; the price read the thirty-fourth).
#[test]
fn partition_matches_the_design_grouping() {
    let ops = all_ops();
    assert_eq!(ops.len(), 54);
    let reads = ops.iter().filter(|(_, r)| *r).count();
    assert_eq!(reads, 34);
    for (op, expect_read) in &ops {
        assert_eq!(op.is_read(), *expect_read);
        assert_eq!(op.is_write(), !*expect_read);
    }
}

/// `Op::kind` is injective over the variants and never yields
/// `Unparseable`. Injectivity is read off a [`HashSet`], which is the
/// same shape a transport keying per-operation counters uses, so the
/// `Hash` a caller depends on is exercised here rather than merely
/// derived.
///
/// [`HashSet`]: std::collections::HashSet
#[test]
fn kind_is_injective_and_never_unparseable() {
    let mut seen = std::collections::HashSet::new();
    for (op, _) in all_ops() {
        let kind = op.kind();
        assert_ne!(kind, OpKind::Unparseable);
        assert!(seen.insert(kind), "{kind:?} is produced by two variants");
    }
    assert_eq!(seen.len(), 54);
}

/// [`SuccessorSpec`] is a VALUE, and the comparison macros are what a
/// caller writes with one — a harness pinning a built successor against a
/// parsed one, a client rendering the successor a slot-localized
/// `IllFormedSpec` refused. `assert_eq!`/`assert_ne!` require `Debug` on
/// both operands, so the derive a caller depends on is exercised here
/// rather than merely written.
#[test]
fn a_successor_spec_is_a_value_the_comparison_macros_accept() {
    let spec = |ordinal: u32| SuccessorSpec {
        from: vec![vspec()].into(),
        to: vec![].into(),
        ty: SlotArg::Addrs(vec![addr(&[1, 0, 1, 0, ordinal])]),
    };
    assert_eq!(spec(1), spec(1), "a rebuilt successor is the same successor");
    assert_ne!(spec(1), spec(64), "…and one with another type slot is a different one");
    assert_eq!(spec(1).clone(), spec(1), "a clone is the same successor too");
}

/// C-DEBUG on the request model. `Op` writes its `Debug` by hand: an
/// `Insert`'s values render as their COUNT and never a byte, and every
/// variant under the name [`Op::kind`] echoes — the two tables are kept by
/// hand, and this pins them to each other. A [`Request`]
/// derives `Debug` over it, so the comparison macros a harness writes over a
/// parsed request compile, which this test's own `assert_eq!` witnesses.
#[test]
fn an_op_renders_its_values_by_count_and_every_variant_by_its_kind() {
    let insert = Op::Insert {
        doc: doc(),
        at: vpos(),
        values: vec![Val::new(b"secret".to_vec()), Val::new(vec![0xA5])],
        deposit: Deposit::Undeclared,
        as_of: Seq(7),
    };
    let rendered = format!("{insert:?}");
    assert!(rendered.contains("values: 2 values"), "the values render as their count: {rendered}");
    assert!(!rendered.contains("secret"), "no content byte renders: {rendered}");
    assert!(!rendered.contains("115, 101, 99"), "nor the bytes as a list: {rendered}");

    for (op, _) in all_ops() {
        let rendered = format!("{op:?}");
        let name = rendered.split(' ').next().unwrap_or_default();
        assert_eq!(name, format!("{:?}", op.kind()), "{rendered}");
    }

    let request = Request { id: Some(ReqId(b"r".to_vec())), op: insert, attest: None };
    assert_eq!(request.clone(), request, "a request is a value the comparison macros accept");
}

/// `From<Op>`: an op alone is a request carrying neither companion — no
/// idempotency key and no attestation — which is what an in-process caller
/// with neither builds, and the base a caller with one writes over.
#[test]
fn a_request_of_an_op_alone_carries_neither_companion() {
    let op = Op::RetrieveDocVSpan { doc: doc() };
    assert_eq!(Request::from(op.clone()), Request { id: None, op: op.clone(), attest: None });
    let keyed = Request { id: Some(ReqId(b"r".to_vec())), ..Request::from(op.clone()) };
    assert_eq!(keyed, Request { id: Some(ReqId(b"r".to_vec())), op, attest: None });
}

/// PUB-6.4: the doc-argument list runs in DECLARATION order across an
/// op's lists and by index within each — `d_a` before `d_b`, ρ₁'s regions
/// before ρ₂'s, the dual row's `d` alone (PUB-6.8) — and a read that
/// names no document to withhold (the FTT family, the raw link reads,
/// the lineage probes, the namespace reads) answers the empty list, as
/// every write does.
#[test]
fn doc_arguments_run_in_declaration_order() {
    let d1 = addr(&[1, 0, 1, 0, 1]);
    let d2 = addr(&[1, 0, 1, 0, 64]);
    let d3 = addr(&[1, 0, 1, 0, 65]);
    let op = Op::ShowDeletions { d_a: d1.clone(), d_b: d2.clone() };
    assert_eq!(op.doc_arguments(), vec![&d1, &d2]);
    let op = Op::Compare {
        rho1: vec![RegionSpec { doc: d2.clone(), spans: vec![vspan()] }.into()],
        rho2: vec![
            CompareRegion { region: RegionSpec { doc: d3.clone(), spans: vec![] }, own: true },
            RegionSpec { doc: d1.clone(), spans: vec![] }.into(),
        ],
        cur: None,
    };
    assert_eq!(
        op.doc_arguments(),
        vec![&d2, &d3, &d1],
        "a region read as named is consulted as a floating one is"
    );
    let op = Op::Image { d: d3.clone(), region: vec![vspan()], own: true, cur: None };
    assert_eq!(op.doc_arguments(), vec![&d3], "the image read as named consults `d`");
    let op = Op::Project { a: d1.clone(), slot: 1, d: d3.clone(), region: Vec::new(), cur: None };
    assert_eq!(op.doc_arguments(), vec![&d3], "the dual row consults `d`, never the link");
    // The edition lookup consults its one document — the H1 row's "target
    // unreadable ⟹ withheld" — and the doc-metadata list none for the whole
    // request: each of its documents is judged in its own entry's place.
    let op = Op::DocMetadata { docs: vec![d2.clone(), d3.clone()] };
    assert!(op.doc_arguments().is_empty(), "a doc-metadata list's documents are its entries'");
    let op = Op::EditionClaims { target: d3.clone() };
    assert_eq!(op.doc_arguments(), vec![&d3], "the target is a named document, not a probe key");
    // AUTH-6.37: the owner-of-address read has NO document argument — its
    // `addr` is a registry probe — so the consult is never asked about it
    // and nothing is withheld, whatever the address names.
    let op = Op::EffectiveOwner { addr: d1.clone() };
    assert!(
        op.doc_arguments().is_empty(),
        "a DOCUMENT address asked about is still a probe, never a doc-argument"
    );
    // PUB-8.47: the any-principal discovery read takes no argument, so
    // there is nothing to consult; its rows are fold-filtered at its arm.
    assert!(Op::UniversalGrants.doc_arguments().is_empty());
    // AUTH-6.38: the frontier read names its document; the read by identity
    // names none — its documents are DERIVED (the test below).
    let op = Op::ContentFrontier { doc: d2.clone() };
    assert_eq!(op.doc_arguments(), vec![&d2]);
    // The price read names its drafts: the rendering draft, then each
    // `also` draft, in the request's order — and no draft named, none.
    let priced = |draft: Option<Address>, also: Vec<Address>| Op::PublishCost {
        target: PublishTarget::Document(doc()),
        shot: Shot { base: None, draft, also, keep_base: false, ispans: vec![], stretches: Vec::new() },
        places: vec![],
        also_places: vec![],
        deposits: PublishDeposits::default(),
    };
    assert_eq!(priced(Some(d2.clone()), vec![d3.clone(), d1.clone()]).doc_arguments(), vec![&d2, &d3, &d1]);
    assert!(priced(None, vec![]).doc_arguments().is_empty(), "a shot naming no draft names no document");
    for (op, is_read) in all_ops() {
        let names_a_document = !op.doc_arguments().is_empty();
        let expects = is_read
            && !matches!(
                op,
                Op::NextAccountPrefix { .. }
                    | Op::PrincipalPrefix { .. }
                    | Op::EffectiveOwner { .. }
                    | Op::DocMetadata { .. }
                    | Op::ReadLink { .. }
                    | Op::FollowLink { .. }
                    | Op::RetrieveI { .. }
                    | Op::FindLinksFtt { .. }
                    | Op::CountFtt { .. }
                    | Op::WindowFtt { .. }
                    | Op::InClaims { .. }
                    | Op::OutClaims { .. }
                    | Op::UniversalGrants
            );
        assert_eq!(names_a_document, expects, "{:?}: the doc-argument row", op.kind());
    }
}

/// THE DERIVED-ARGUMENT LIST (the media record's "EACH I-SPAN CONFINED TO
/// ONE DERIVED DOCUMENT"; PUB-6.38; M-I2 (a)), pinned over the whole `Op`
/// domain: the read by identity derives documents — `document_of` of
/// each span's start, in span order, one per span, a version member's
/// element deriving the member — and so does the price read, the home of
/// each of its `originals` entries, in the list's order — and every other
/// op, read or write,
/// derives none. THE SHAPE REFUSAL rides the derivation: a start that is no
/// element position — a node's, an account's, a document's own — and a zero
/// width are each refused by the span's INDEX, the first fault in span
/// order speaking, and the list is never built past it.
#[test]
fn the_read_by_identity_and_the_price_read_derive_documents_and_a_spans_shape_is_refused_by_index() {
    let d1 = addr(&[1, 0, 1, 0, 1]);
    let d2 = addr(&[1, 0, 1, 0, 64]);
    let member = addr(&[1, 0, 1, 0, 64, 1]);
    let op = Op::RetrieveI {
        spans: vec![
            asked_ispan(&[1, 0, 1, 0, 64, 0, 1, 7], 3),
            asked_ispan(&[1, 0, 1, 0, 1, 0, 1, 1], 1),
            asked_ispan(&[1, 0, 1, 0, 64, 1, 0, 1, 2], 2),
            // A link position derives its document too: M4 answers `None`
            // there, but the consult is the document's.
            asked_ispan(&[1, 0, 1, 0, 1, 0, 2, 1], 1),
        ],
    };
    assert_eq!(
        op.derived_doc_arguments(),
        Ok(vec![d2.clone(), d1.clone(), member, d1.clone()]),
        "one derived document per span, in span order"
    );
    for (start, fault) in [
        (&[1][..], AskedIspanFault::NoElementPosition),
        (&[1, 0, 1][..], AskedIspanFault::NoElementPosition),
        (&[1, 0, 1, 0, 1][..], AskedIspanFault::NoElementPosition),
        (&[1, 0, 1, 0, 64, 1][..], AskedIspanFault::NoElementPosition),
    ] {
        let op =
            Op::RetrieveI { spans: vec![asked_ispan(&[1, 0, 1, 0, 1, 0, 1, 1], 1), asked_ispan(start, 1)] };
        assert_eq!(op.derived_doc_arguments(), Err((1, fault)), "{start:?}: by the span's index");
    }
    let op = Op::RetrieveI { spans: vec![asked_ispan(&[1, 0, 1, 0, 1, 0, 1, 1], 0)] };
    assert_eq!(op.derived_doc_arguments(), Err((0, AskedIspanFault::EmptyWidth)));
    // The first fault in span order speaks, whichever kind it is.
    let op = Op::RetrieveI { spans: vec![asked_ispan(&[1, 0, 1, 0, 1, 0, 1, 1], 0), asked_ispan(&[1], 1)] };
    assert_eq!(op.derived_doc_arguments(), Err((0, AskedIspanFault::EmptyWidth)));
    // The price read derives each original's home, an address that is no
    // element's deriving none.
    let original = |old: &[u32]| skep_links::OriginalEntry { old: addr(old), rest: vec![] };
    let op = Op::PublishCost {
        target: PublishTarget::Document(doc()),
        shot: Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() },
        places: vec![],
        also_places: vec![],
        deposits: PublishDeposits {
            originals: vec![original(&[1, 0, 1, 0, 64, 0, 2, 7]), original(&[1, 0, 1]), original(&[1, 0, 1, 0, 1, 0, 2, 1])],
            ..PublishDeposits::default()
        },
    };
    assert_eq!(op.derived_doc_arguments(), Ok(vec![d2.clone(), d1.clone()]), "each original's home, in the list's order");
    for (op, _) in all_ops() {
        let derives = !matches!(op.derived_doc_arguments(), Ok(ref v) if v.is_empty());
        assert_eq!(
            derives,
            matches!(op, Op::RetrieveI { .. } | Op::PublishCost { .. }),
            "{:?}: the derived-argument row",
            op.kind()
        );
    }
}

/// PUB-6.23 / PUB-6.24 / PUB-6.4, lane 3.3c: the source-argument list
/// runs in DECLARATION order — `copy`'s specs by index, `reinstate`'s and
/// `set_arrangement`'s DISTINCT ispan origins in ispan order with the
/// destination's own I-space left out (the shot's rule, the replacement
/// act's record), `version`'s `d_src`, `stage`'s `from`, and the two link
/// writes' RESOLVE-form slots in the wire's declared order `from`, `to`,
/// `ty` with specs by index inside a slot — while an ADDRESS-FORM or an
/// I-SPAN slot is ungated and names nothing (the read check's door channel,
/// W6 (a)). Exactly the seven source-reading writes answer a non-empty
/// list; `fork`, every other write and every read answer the empty one.
#[test]
fn source_arguments_run_in_declaration_order_and_skip_address_form_slots() {
    let d1 = addr(&[1, 0, 1, 0, 1]);
    let d2 = addr(&[1, 0, 1, 0, 64]);
    let d3 = addr(&[1, 0, 1, 0, 65]);
    let spec = |d: &Address| VSpec { source: d.clone(), span: vspan() };
    // A content I-span inside d2: positions the writer may or may not read,
    // and a slot the door consults nothing for either way.
    let ispan_in_d2 = Span::new(tum(&[1, 0, 1, 0, 64, 0, 1, 1]), tum(&[0, 0, 0, 0, 0, 0, 0, 2]))
        .expect("a content I-span");

    let op = Op::Copy { doc: d1.clone(), at: vpos(), specs: vec![spec(&d2), spec(&d3)], as_of: Seq(7) };
    assert_eq!(op.source_arguments(), vec![&d2, &d3], "copy: each spec's source, by index");
    // `reinstate`: each origin ONCE, at its first ispan, in ispan order; an ispan
    // of the destination's own I-space — stated as the document or as a
    // member of its chain — is nobody else's to withhold and is left out.
    let member_of_d1 = addr(&[1, 0, 1, 0, 1, 1]);
    let op = Op::Reinstate {
        doc: d1.clone(),
        at: vpos(),
        ispans: vec![
            ispan_of(&d3, &[1, 0, 1, 0, 65, 0, 1, 1]),
            ispan_of(&d1, &[1, 0, 1, 0, 1, 0, 1, 1]),
            ispan_of(&d2, &[1, 0, 1, 0, 64, 0, 1, 4]),
            ispan_of(&d3, &[1, 0, 1, 0, 65, 0, 1, 7]),
            ispan_of(&member_of_d1, &[1, 0, 1, 0, 1, 1, 0, 1, 1]),
        ],
        as_of: Seq(7),
    };
    assert_eq!(
        op.source_arguments(),
        vec![&d3, &d2],
        "reinstate: each distinct origin once, in ispan order, the destination's own excepted"
    );
    let own_only = Op::Reinstate {
        doc: d1.clone(),
        at: vpos(),
        ispans: vec![ispan_of(&d1, &[1, 0, 1, 0, 1, 0, 1, 2])],
        as_of: Seq(7),
    };
    assert!(own_only.source_arguments().is_empty(), "a document's own I-space needs no consult");
    // The edit, under either of its names: REINSTATE's rule over the ispans
    // its changes place, in the changes' order, a change that mints naming
    // no source; and the head, the base and the sides — names, not sources
    // — contribute nothing.
    let placing = |ispans: Vec<ShotIspan>| Change { at: vpos(), width: Nat::from(0u32), placed: Placed::Ispans(ispans) };
    let landing = Edit {
        changes: vec![
            placing(vec![ispan_of(&d3, &[1, 0, 1, 0, 65, 0, 1, 1]), ispan_of(&d1, &[1, 0, 1, 0, 1, 0, 1, 1])]),
            Change { at: vpos(), width: Nat::from(0u32), placed: Placed::Values(vec![Val::new(vec![b'x'])]) },
            placing(vec![ispan_of(&d2, &[1, 0, 1, 0, 64, 0, 1, 4]), ispan_of(&d3, &[1, 0, 1, 0, 65, 0, 1, 7])]),
        ],
        head: Some(Base { member: addr(&[1, 0, 1, 0, 71, 1]), extent: Nat::from(1u32) }),
        base: Some(Base { member: addr(&[1, 0, 1, 0, 71, 1]), extent: Nat::from(1u32) }),
        merge: Some(SetMerge { sides: vec![addr(&[1, 0, 1, 0, 70]), addr(&[1, 0, 1, 0, 69])], at: None }),
    };
    for op in [
        Op::SetArrangement { doc: d1.clone(), arrangement: landing.clone(), as_of: Seq(7) },
        Op::Edit { doc: d1.clone(), edit: landing.clone(), as_of: Seq(7) },
    ] {
        assert_eq!(
            op.source_arguments(),
            vec![&d3, &d2],
            "{op:?}: each distinct origin once, in the changes' order, the destination's own excepted; the names consulted for nothing"
        );
    }
    let op = Op::Version { d_src: d2.clone(), published: None };
    assert_eq!(op.source_arguments(), vec![&d2]);
    let op = Op::MakeLink {
        home: d1.clone(),
        from: SlotArg::Resolve(vec![spec(&d3)]),
        to: SlotArg::Addrs(vec![d2.clone()]),
        ty: SlotArg::Resolve(vec![spec(&d2), spec(&d1)]),
        replaces: Some(d3.clone()),
    };
    assert_eq!(
        op.source_arguments(),
        vec![&d3, &d2, &d1],
        "make_link: from, then ty — the address-form `to` and the `replaces` member name \
         no source"
    );
    let op = Op::MakeLink {
        home: d1.clone(),
        from: SlotArg::Spans(vec![ispan_in_d2.clone()]),
        to: SlotArg::Resolve(vec![spec(&d3)]),
        ty: SlotArg::Spans(vec![ispan_in_d2.clone()]),
        replaces: None,
    };
    assert_eq!(
        op.source_arguments(),
        vec![&d3],
        "make_link: an I-span slot names no source, in the `from` and in the `ty` alike"
    );
    let op = Op::EditLink {
        original: d1.clone(),
        successor: SuccessorSpec {
            from: vec![spec(&d3)].into(),
            to: vec![spec(&d2)].into(),
            ty: SlotArg::Addrs(vec![d1.clone()]),
        },
        d_s: d1.clone(),
        d_a: d1.clone(),
    };
    assert_eq!(op.source_arguments(), vec![&d3, &d2], "edit_link: the successor's slots in order");
    let op = Op::EditLink {
        original: d1.clone(),
        successor: SuccessorSpec {
            from: SlotArg::Spans(vec![ispan_in_d2.clone()]),
            to: vec![spec(&d2)].into(),
            ty: SlotArg::Spans(vec![ispan_in_d2]),
        },
        d_s: d1.clone(),
        d_a: d1.clone(),
    };
    assert_eq!(
        op.source_arguments(),
        vec![&d2],
        "edit_link: an I-span end and an I-span type slot name no source"
    );

    for (op, is_read) in all_ops() {
        let reads_a_source = !op.source_arguments().is_empty();
        let expects = !is_read
            && matches!(
                op,
                Op::Copy { .. }
                    | Op::Reinstate { .. }
                    | Op::SetArrangement { .. }
                    | Op::Edit { .. }
                    | Op::Version { .. }
                    | Op::Stage { .. }
                    | Op::MakeLink { .. }
                    | Op::EditLink { .. }
            );
        assert_eq!(reads_a_source, expects, "{:?}: the source-reading-writes row", op.kind());
    }
}
