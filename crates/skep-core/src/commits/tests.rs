use super::*;
use skep_arrangement::AsOf;
use skep_content::Val;
use skep_namespace::PrincipalId;

/// Returns an engine over `dir` under this suite's own kernel config.
///
/// The config is an fsync journal retaining two checkpoints, its cadence a
/// deferred count of 1,024 commits that no test here crosses, so a test
/// that needs a checkpoint takes it by hand (`kernel().checkpoint()`). It
/// is not the daemon's: `skepd` bounds its cadence by journal bytes as well,
/// which no test here reaches.
pub(super) fn fsync_engine(dir: &std::path::Path) -> Engine {
    use skep_kernel::{
        BurnedSeqPolicy, CheckpointPolicy, Durability, KernelConfig, Reclaim, SaltSource,
    };
    Engine::open(KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.to_path_buf(),
            retain_checkpoints: 2,
            reclaim: Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::Deferred(Box::new(CheckpointPolicy::EveryN(1024))),
        salt: SaltSource::Os,
    })
    .expect("a fresh engine")
}

/// A producer's condition reads its cause apart as the wire spells a
/// rejection: the code up to the first `: `, the detail past it, and the
/// code alone where no detail rides — so `/health` carries the two members
/// the line joins, and a detail holding `: ` of its own stays whole.
#[test]
fn a_producer_refusal_reads_its_code_and_detail_off_the_rendered_cause() {
    let refusal = |cause: &str| ProducerRefusal {
        producer: "head",
        act: "insert",
        cause: cause.to_string(),
        position: 42,
        attempts: 3,
    };
    let seam = refusal("durability: the test seam's refusal");
    assert_eq!((seam.code(), seam.detail()), ("durability", Some("the test seam's refusal")));
    let bare = refusal("base_superseded");
    assert_eq!((bare.code(), bare.detail()), ("base_superseded", None));
    let full = refusal("durability: the volume is full (No space left on device (os error 28))");
    assert_eq!(full.code(), "durability");
    assert_eq!(full.detail(), Some("the volume is full (No space left on device (os error 28))"));
    let nested = refusal("bad_ispan: its ispan is malformed: the width is zero");
    assert_eq!((nested.code(), nested.detail()), ("bad_ispan", Some("its ispan is malformed: the width is zero")));
    let memo = RefusalMemo { act: "make_link", cause: "poisoned".to_string(), position: 7, attempts: 1 };
    assert_eq!(
        memo.condition("registry"),
        ProducerRefusal { producer: "registry", act: "make_link", cause: "poisoned".to_string(), position: 7, attempts: 1 }
    );
}

/// Reads are exactly the ops the change feed records nothing for —
/// M10's partition and this table's answer, agreeing on both sides.
#[test]
fn reads_are_exactly_the_ops_with_no_change_feed_entry() {
    let write = Op::Fork { published: None };
    assert!(!write.is_read(), "fork commits");
    assert!(write_meta(&write).is_some());
    let read = Op::PrincipalPrefix { id: PrincipalId(1) };
    assert!(read.is_read(), "principal_prefix reads");
    assert!(write_meta(&read).is_none());
}

/// THE PUBLISH ROW's DRAFTS (the Nelson way, B3-S10; wire.md §The change
/// feed): the rendering draft ALWAYS, first, whether or not the commit
/// writes it — an ispan of its identity re-inserted, a kept place sent (a stray
/// re-window's among them), or nothing written in it — then each `also`
/// draft where an ispan of its identity is re-inserted, in the request's order;
/// none where the request names no draft; request arithmetic off the shot.
#[test]
fn a_publish_rows_drafts_lead_with_the_rendering_draft_then_the_also_drafts_written() {
    use skep_address::Nat;
    use skep_febe::{PublishDeposits, PublishTarget, Ispan, Shot, ShotIspan, VPos};

    let addr = |text: &str| crate::codec::wire_address(text).expect("a test address");
    let (edition, d, a1, b) = (addr("1.0.1.0.1"), addr("1.0.1.0.67"), addr("1.0.1.0.68"), addr("1.0.1.0.69"));
    let ispan_of = |doc: &str, k: u32| ShotIspan {
        origin: addr(doc),
        ispan: Ispan::new(addr(&format!("{doc}.0.1.{k}")), Nat::from(1u32)).expect("an ispan"),
    };
    let drafts_of = |shot: Shot, places: Vec<Option<VPos>>| {
        let op = Op::Publish {
            target: PublishTarget::Document(edition.clone()),
            shot,
            places,
            also_places: Vec::new(),
            deposits: PublishDeposits::default(),
        };
        match write_meta(&op).expect("a write").docs {
            AffectedDocs::Published { drafts, .. } => drafts,
            _ => panic!("a publication's row"),
        }
    };
    // D's and A's ispans re-inserted: both named, in the request's order; B,
    // with no ispan of its identity, not.
    assert_eq!(
        drafts_of(
            Shot { base: None, draft: Some(d.clone()), also: vec![a1.clone(), b.clone()], keep_base: false, ispans: vec![ispan_of("1.0.1.0.67", 1), ispan_of("1.0.1.0.68", 1)], stretches: Vec::new() },
            vec![]
        ),
        vec![d.clone(), a1.clone()]
    );
    // A's ispan alone: the rendering draft first all the same, though nothing
    // is written in it, then A — never A where the rendering draft stands.
    assert_eq!(
        drafts_of(Shot { base: None, draft: Some(d.clone()), also: vec![a1.clone()], keep_base: false, ispans: vec![ispan_of("1.0.1.0.68", 1)], stretches: Vec::new() }, vec![]),
        vec![d.clone(), a1.clone()]
    );
    // A kept place beside a trunk ispan — a stray re-window — names the
    // rendering draft, and never an `also` draft.
    assert_eq!(
        drafts_of(
            Shot { base: None, draft: Some(d.clone()), also: vec![a1.clone()], keep_base: false, ispans: vec![ispan_of("1.0.1.0.1", 1)], stretches: Vec::new() },
            vec![Some(VPos::content(Nat::from(1u32)))]
        ),
        vec![d.clone()]
    );
    // A shot that writes nothing in any draft — the trunk's own words by
    // reference, no kept place, as a publication that only removes words
    // sends — names the rendering draft alone.
    assert_eq!(
        drafts_of(Shot { base: None, draft: Some(d.clone()), also: vec![a1.clone()], keep_base: false, ispans: vec![ispan_of("1.0.1.0.1", 1)], stretches: Vec::new() }, vec![]),
        vec![d.clone()]
    );
    // No draft named: none.
    assert!(drafts_of(Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![ispan_of("1.0.1.0.1", 1)], stretches: Vec::new() }, vec![]).is_empty());
}

/// A publication's row names an `also` draft the commit RE-WINDOWS though
/// no ispan of its identity is re-inserted — its `also_places` entry carrying
/// a place — AFTER the rendering draft, in the request's order (H5: the
/// recorded row and the bare row's witness, a draft whose arrangement the
/// commit moved, agree); an entry whose list carries no place names
/// nothing, an entry for a draft `also` does not name names nothing, and
/// the rendering draft stands first whether or not either list places it.
#[test]
fn a_publish_row_names_an_also_draft_re_windowed_without_an_ispan_of_its_own_after_the_rendering_draft() {
    use skep_address::Nat;
    use skep_febe::{AlsoPlaces, PublishDeposits, PublishTarget, Ispan, Shot, ShotIspan, VPos};

    let addr = |text: &str| crate::codec::wire_address(text).expect("a test address");
    let (edition, d, a1, b) = (addr("1.0.1.0.1"), addr("1.0.1.0.67"), addr("1.0.1.0.68"), addr("1.0.1.0.69"));
    let trunk_ispan = ShotIspan {
        origin: edition.clone(),
        ispan: Ispan::new(addr("1.0.1.0.1.0.1.1"), Nat::from(1u32)).expect("an ispan"),
    };
    let place = Some(VPos::content(Nat::from(1u32)));
    let drafts_of = |also_places: Vec<AlsoPlaces>| {
        let op = Op::Publish {
            target: PublishTarget::Document(edition.clone()),
            // The trunk's own ispan by reference: no draft's identity re-inserted.
            shot: Shot { base: None, draft: Some(d.clone()), also: vec![a1.clone(), b.clone()], keep_base: false, ispans: vec![trunk_ispan.clone()], stretches: Vec::new() },
            places: vec![],
            also_places,
            deposits: PublishDeposits::default(),
        };
        match write_meta(&op).expect("a write").docs {
            AffectedDocs::Published { drafts, .. } => drafts,
            _ => panic!("a publication's row"),
        }
    };
    // B re-windowed at a stray place, nothing re-inserted: D first, then B;
    // A, placed nowhere and re-inserting nothing, not.
    assert_eq!(
        drafts_of(vec![AlsoPlaces { draft: b.clone(), places: vec![place.clone()] }]),
        vec![d.clone(), b.clone()],
        "the re-windowed `also` draft after the rendering draft"
    );
    // Both entries carrying a place: the request's order, D first.
    assert_eq!(
        drafts_of(vec![AlsoPlaces { draft: b.clone(), places: vec![place.clone()] }, AlsoPlaces { draft: a1.clone(), places: vec![place.clone()] }]),
        vec![d.clone(), a1.clone(), b.clone()],
        "in `also`'s order, whatever the entries' order"
    );
    // An entry with no place, and one for a draft `also` does not name: nothing.
    assert_eq!(
        drafts_of(vec![AlsoPlaces { draft: a1.clone(), places: vec![None] }, AlsoPlaces { draft: addr("1.0.1.0.71"), places: vec![place] }]),
        vec![d.clone()],
        "no place, or no named draft: the rendering draft alone"
    );
}

/// The index's entry hint, decided off the frame in each arm: an insert
/// names the indices of its values that pass the prefix test and nothing
/// of the rest; a publish carries the shot's re-inserted count; a copy and
/// a version share identity and mint no cell, as every other write.
#[test]
fn each_write_states_which_addresses_may_hold_a_cell() {
    use skep_address::Nat;
    use skep_febe::{Deposit, PublishDeposits, PublishTarget, Shot, VPos};

    let doc = crate::codec::wire_address("1.0.1.0.1").expect("a test address");
    let cell = format!(
        r#"{{"type":"{}","hash":"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262","size":5}}"#,
        skep_cell::KIND
    );
    let insert = Op::Insert {
        doc: doc.clone(),
        at: VPos::content(Nat::from(1u32)),
        values: vec![
            Val::new(b"a".as_slice()),
            Val::new(cell.as_bytes()),
            Val::new(b"b".as_slice()),
        ],
        deposit: Deposit::Undeclared,
        as_of: Seq(7),
    };
    let minting = write_meta(&insert).expect("a write").minting;
    assert!(matches!(&minting, Minting::Insert { naming } if naming == &[1]), "{minting:?}");
    let prose = Op::Insert {
        doc: doc.clone(),
        at: VPos::content(Nat::from(1u32)),
        values: vec![Val::new(b"ab".as_slice())],
        deposit: Deposit::Undeclared,
        as_of: Seq(7),
    };
    assert!(
        matches!(write_meta(&prose).expect("a write").minting, Minting::Insert { naming } if naming.is_empty())
    );
    // A `copy`, a `reinstate`, a `version` and a `stage` share identity:
    // each arm states no cell.
    let copy =
        Op::Copy { doc: doc.clone(), at: VPos::content(Nat::from(1u32)), specs: Vec::new(), as_of: Seq(7) };
    let reinstate =
        Op::Reinstate { doc: doc.clone(), at: VPos::content(Nat::from(1u32)), ispans: Vec::new(), as_of: Seq(7) };
    let version = Op::Version { d_src: doc.clone(), published: None };
    let stage = Op::Stage { from: doc.clone() };
    for op in [copy, reinstate, version, stage] {
        assert!(matches!(write_meta(&op).expect("a write").minting, Minting::None));
    }
    // A stage's row names the draft it minted — known only from the ack —
    // and never the source it copied.
    let stage = write_meta(&Op::Stage { from: doc.clone() }).expect("a write");
    assert_eq!(stage.kind, OpKind::Stage);
    assert!(matches!(stage.docs, AffectedDocs::Minted), "the minted draft, off the ack");
    // A well-known creation's row names the document it created — known only
    // from the ack, never the account the frame names — with no term and no
    // cell, at every slot.
    let account = crate::codec::wire_address("1.0.1").expect("a test address");
    for slot in skep_namespace::WellKnownSlot::ALL {
        let created = write_meta(&Op::CreateWellKnownDocument { account: account.clone(), slot })
            .expect("a write");
        assert_eq!(created.kind, OpKind::CreateWellKnownDocument, "{slot:?}");
        assert!(
            matches!(created.docs, AffectedDocs::Minted),
            "{slot:?}: the created document, off the ack: {:?}",
            created.docs
        );
        assert!(matches!(created.terms, RowTerms::Absent), "{slot:?}: {:?}", created.terms);
        assert!(matches!(created.minting, Minting::None), "{slot:?}: {:?}", created.minting);
    }
    let publish = Op::Publish {
        target: PublishTarget::Document(doc),
        shot: Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: Vec::new(), stretches: Vec::new() },
        places: Vec::new(),
        also_places: Vec::new(),
        deposits: PublishDeposits::default(),
    };
    assert!(matches!(
        write_meta(&publish).expect("a write").minting,
        Minting::Publish { reinserted: 0 }
    ));
    assert!(matches!(
        write_meta(&Op::Fork { published: None }).expect("a write").minting,
        Minting::None
    ));
}

/// The write by identity's row (the replacement act's record): `op`
/// `reinstate`, `docs` its DESTINATION — never an ispan's origin, which the
/// row would otherwise disclose to a reader the origin is withheld from —
/// no term, no cell.
#[test]
fn a_reinstate_row_names_its_destination_and_never_an_ispans_origin() {
    use skep_address::Nat;
    use skep_febe::{Ispan, ShotIspan, VPos};

    let addr = |s: &str| crate::codec::wire_address(s).expect("a test address");
    let (doc, origin) = (addr("1.0.1.0.1"), addr("1.0.1.0.64"));
    let op = Op::Reinstate {
        doc: doc.clone(),
        at: VPos::content(Nat::from(1u32)),
        ispans: vec![ShotIspan {
            origin: origin.clone(),
            ispan: Ispan::new(addr("1.0.1.0.64.0.1.1"), Nat::from(1u32)).expect("a content ispan"),
        }],
        as_of: Seq(7),
    };
    let meta = write_meta(&op).expect("a write");
    assert_eq!(meta.kind, OpKind::Reinstate);
    assert!(
        matches!(&meta.docs, AffectedDocs::Named(docs) if docs == &vec![doc.clone()]),
        "the destination alone: {:?}",
        meta.docs
    );
    assert!(matches!(meta.terms, RowTerms::Absent), "{:?}", meta.terms);
    assert!(matches!(meta.minting, Minting::None), "{:?}", meta.minting);
}

/// Checks that each write's arm of the table states the terms its row carries.
///
/// The arm states them beside the row's documents, and no default decides
/// them: `delegate` carries the principal it seats, from the request;
/// `make_link` and `publish` carry theirs, completed from the ack; every
/// other write carries none — `emit`, `assert_sup` and `edit_link` among
/// them, though each mints a link (r6-2a and link-sets sweep 5 S3 name
/// `make_link` alone).
#[test]
fn each_write_states_the_terms_its_row_carries() {
    use skep_address::Nat;
    use skep_febe::{Deposit, Endset, PublishDeposits, PublishTarget, Shot, SlotArg, SuccessorSpec, VPos};

    let addr = |s: &str| crate::codec::wire_address(s).expect("a test address");
    let doc = addr("1.0.1.0.1");
    let terms = |op: Op| write_meta(&op).expect("a write").terms;
    let no_slot = || SlotArg::Addrs(Vec::new());

    let delegate = Op::Delegate {
        new_prefix: crate::codec::wire_tumbler("1.0.2").expect("a tumbler"),
        new_id: PrincipalId(41),
    };
    let seated = terms(delegate);
    assert!(matches!(seated, RowTerms::Delegate { new_id: 41 }), "{seated:?}");
    let make_link = Op::MakeLink {
        home: doc.clone(),
        from: no_slot(),
        to: no_slot(),
        ty: no_slot(),
        replaces: None,
    };
    assert!(matches!(terms(make_link), RowTerms::MakeLink));
    let publish = Op::Publish {
        target: PublishTarget::Document(doc.clone()),
        shot: Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: Vec::new(), stretches: Vec::new() },
        places: Vec::new(),
        also_places: Vec::new(),
        deposits: PublishDeposits::default(),
    };
    assert!(matches!(terms(publish), RowTerms::Publish));

    let emit =
        Op::Emit { home: doc.clone(), ty: Endset::empty(), from: doc.clone(), to: Vec::new() };
    let assert_sup = Op::AssertSup {
        home: doc.clone(),
        old: addr("1.0.1.0.1.0.2.1"),
        new: addr("1.0.1.0.1.0.2.2"),
    };
    let edit_link = Op::EditLink {
        original: addr("1.0.1.0.1.0.2.1"),
        successor: SuccessorSpec { from: Vec::new().into(), to: Vec::new().into(), ty: no_slot() },
        d_s: doc.clone(),
        d_a: doc.clone(),
    };
    let insert = Op::Insert {
        doc: doc.clone(),
        at: VPos::content(Nat::from(1u32)),
        values: Vec::new(),
        deposit: Deposit::Undeclared,
        as_of: Seq(7),
    };
    let well_known = Op::CreateWellKnownDocument {
        account: addr("1.0.1"),
        slot: skep_namespace::WellKnownSlot::Policy,
    };
    for (op, name) in [
        (emit, "emit"),
        (assert_sup, "assert_sup"),
        (edit_link, "edit_link"),
        (Op::Fork { published: None }, "fork"),
        (well_known, "create_well_known_document"),
        (insert, "insert"),
    ] {
        let carried = terms(op);
        assert!(matches!(carried, RowTerms::Absent), "{name} carries no term: {carried:?}");
    }
}

/// The landing's row (the landing lane; skep #764): `op` `set_arrangement`,
/// `docs` the draft alone — never an ispan's origin, as `reinstate`'s row — no
/// cell, and its two terms off the request: `base` the base named, `merge`
/// the sides and the head named beside them, each `None` where the frame
/// named none — a merge named beside no base a term all the same, the row
/// being where a landing into a document with no recorded base is found
/// (N4) though the store records no marker of it (N3); and the terms
/// complete with nothing of the ack or the world.
#[test]
fn a_set_arrangement_row_names_its_draft_and_carries_the_base_and_merge_it_named() {
    use skep_address::Nat;
    use skep_febe::{Base, Change, Edit, Placed, Ispan, SetMerge, ShotIspan, VPos};

    let addr = |s: &str| crate::codec::wire_address(s).expect("a test address");
    let (draft, origin, head) = (addr("1.0.1.0.67"), addr("1.0.1.0.64"), addr("1.0.1.0.1.2"));
    let at = |ordinal: u32| VPos { subspace: Nat::from(1u32), ordinal: Nat::from(ordinal) };
    let landed = |head_: Option<&Address>, base: Option<&Address>, merge: Option<SetMerge>| Edit {
        changes: vec![Change {
            at: at(1),
            width: Nat::from(2u32),
            placed: Placed::Ispans(vec![ShotIspan {
                origin: origin.clone(),
                ispan: Ispan::new(addr("1.0.1.0.64.0.1.1"), Nat::from(1u32)).expect("a content ispan"),
            }]),
        }],
        head: head_.map(|h| Base { member: h.clone(), extent: Nat::from(3u32) }),
        base: base.map(|b| Base { member: b.clone(), extent: Nat::from(3u32) }),
        merge,
    };
    let request = |head_: Option<&Address>, base: Option<&Address>, merge: Option<SetMerge>| Op::SetArrangement {
        doc: draft.clone(),
        arrangement: landed(head_, base, merge),
        as_of: Seq(7),
    };
    let sides = |sides: Vec<Address>, at: Option<Seq>| Some(SetMerge { sides, at });
    let landing = write_meta(&request(Some(&head), Some(&head), sides(vec![addr("1.0.1.0.1.1.1")], None))).expect("a write");
    assert_eq!(landing.kind, OpKind::SetArrangement);
    assert!(matches!(&landing.docs, AffectedDocs::Named(docs) if docs == &vec![draft.clone()]), "the draft alone: {:?}", landing.docs);
    assert!(matches!(landing.minting, Minting::None), "{:?}", landing.minting);
    assert!(
        matches!(&landing.terms, RowTerms::Edit { base: Some(b), merge: Some((sides, h, None)) } if b == &head && h == &head && sides == &vec![addr("1.0.1.0.1.1.1")]),
        "the base and the merge named: {:?}",
        landing.terms
    );
    // A merge put back (skep #870): the position it restored rides the term.
    let put_back = write_meta(&request(Some(&head), Some(&head), sides(vec![addr("1.0.1.0.1.1.1")], Some(Seq(5))))).expect("a write");
    assert!(
        matches!(&put_back.terms, RowTerms::Edit { merge: Some((_, _, Some(Seq(5)))), .. }),
        "the position put back: {:?}",
        put_back.terms
    );
    let undo = write_meta(&request(None, Some(&head), None)).expect("a write");
    assert!(matches!(&undo.terms, RowTerms::Edit { base: Some(b), merge: None } if b == &head), "{:?}", undo.terms);
    let plain = write_meta(&request(None, None, None)).expect("a write");
    assert!(matches!(&plain.terms, RowTerms::Edit { base: None, merge: None }), "{:?}", plain.terms);
    let baseless = write_meta(&request(Some(&head), None, sides(vec![], None))).expect("a write");
    assert!(
        matches!(&baseless.terms, RowTerms::Edit { base: None, merge: Some((sides, h, None)) } if sides.is_empty() && h == &head),
        "a merge named beside no base is the row's term, its head the frame's: {:?}",
        baseless.terms
    );
    // Completed off nothing: the request's own, rendered as the row spells
    // them.
    let world = World::genesis();
    let completed = landing.terms.complete(None, &world).expect("the terms resolve off the request");
    assert_eq!(
        completed,
        OpTerms::Edit {
            base: Some("1.0.1.0.1.2".into()),
            merge: Some(MergeTerms { sides: vec!["1.0.1.0.1.1.1".into()], head: "1.0.1.0.1.2".into(), at: None }),
        }
    );
    assert_eq!(
        put_back.terms.complete(None, &world),
        Some(OpTerms::Edit {
            base: Some("1.0.1.0.1.2".into()),
            merge: Some(MergeTerms { sides: vec!["1.0.1.0.1.1.1".into()], head: "1.0.1.0.1.2".into(), at: Some(5) }),
        })
    );
    assert_eq!(
        undo.terms.complete(None, &world),
        Some(OpTerms::Edit { base: Some("1.0.1.0.1.2".into()), merge: None })
    );
    assert_eq!(
        baseless.terms.complete(None, &world),
        Some(OpTerms::Edit {
            base: None,
            merge: Some(MergeTerms { sides: vec![], head: "1.0.1.0.1.2".into(), at: None }),
        })
    );
    // The same operation under its other name: the row is the frame's own
    // name's, and carries the same two terms from the same request.
    let renamed = write_meta(&Op::Edit {
        doc: draft.clone(),
        edit: landed(Some(&head), Some(&head), sides(vec![addr("1.0.1.0.1.1.1")], None)),
        as_of: Seq(7),
    })
    .expect("a write");
    assert_eq!(renamed.kind, OpKind::Edit);
    assert!(matches!(&renamed.docs, AffectedDocs::Named(docs) if docs == &vec![draft.clone()]));
    assert_eq!(renamed.terms.complete(None, &world), Some(completed));
    // A text edit names neither term, and its row carries the pair as two
    // nulls. Its values are counted over the changes, in the changes' order,
    // for the cell index: the third value of the call, the second change's
    // first, names the kind by its prefix.
    let cell = format!(
        r#"{{"type":"{}","hash":"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262","size":5}}"#,
        skep_cell::KIND
    );
    let cell = skep_febe::Val::new(cell.as_bytes());
    let prose = |bytes: &[u8]| bytes.iter().map(|b| skep_febe::Val::new(vec![*b])).collect::<Vec<_>>();
    let text = write_meta(&Op::Edit {
        doc: draft.clone(),
        edit: Edit {
            changes: vec![
                Change { at: at(1), width: Nat::from(0u32), placed: Placed::Values(prose(b"ab")) },
                Change { at: at(4), width: Nat::from(1u32), placed: Placed::Values(vec![cell, skep_febe::Val::new(vec![b'c'])]) },
            ],
            head: None,
            base: None,
            merge: None,
        },
        as_of: Seq(7),
    })
    .expect("a write");
    assert_eq!(text.kind, OpKind::Edit);
    assert!(matches!(&text.minting, Minting::Insert { naming } if naming == &vec![2]), "{:?}", text.minting);
    assert_eq!(text.terms.complete(None, &world), Some(OpTerms::Edit { base: None, merge: None }));
}

/// The commit stream only ever moves forward, and a burst between wakes
/// coalesces onto one step — the property `next` answers "anything past
/// what I last sent" for, rather than queueing.
#[test]
fn the_commit_stream_is_monotone_and_coalesces() {
    let stream = CommitStream::at(Seq(4));
    let step = stream.next(Seq(3));
    assert!(
        matches!(step, StreamStep::Commit(Seq(4))),
        "the opening position on connect: {step:?}"
    );
    stream.announce(Seq(9));
    stream.announce(Seq(7)); // an idempotency replay's older position
    let step = stream.next(Seq(4));
    assert!(
        matches!(step, StreamStep::Commit(Seq(9))),
        "an older position never displaces the announced one, and the burst is one \
         step: {step:?}"
    );
    stream.shutdown();
    let step = stream.next(Seq(0));
    assert!(matches!(step, StreamStep::Shutdown), "shutdown outranks a commit: {step:?}");
}

/// Checks that wire.md's keepalive sentence names the stream's own interval.
///
/// §The commit stream tells a client how long a stream is silent before the
/// daemon writes its `:ka` comment, the figure a client times a dead stream
/// by. It is read here through [`KEEPALIVE_INTERVAL`], which no other suite
/// can reach, so an interval that moves without its sentence fails here.
#[test]
fn wire_md_names_the_keepalive_interval_the_stream_waits() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/wire.md");
    let wire = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let wire = wire.split_whitespace().collect::<Vec<_>>().join(" ");
    let sentence = format!(
        "After {} seconds of silence the daemon writes the comment line `:ka`",
        KEEPALIVE_INTERVAL.as_secs()
    );
    assert!(wire.contains(&sentence), "wire.md says {sentence:?}");
}

/// `signal.wait()` on a detached thread, its answer on the returned channel —
/// never joined, so a mutation that leaves the waiter parked fails the
/// assertion reading the channel rather than hanging the suite.
fn waiter(signal: &Arc<CheckpointSignal>) -> std::sync::mpsc::Receiver<Woken> {
    let (tx, rx) = std::sync::mpsc::channel();
    let signal = Arc::clone(signal);
    std::thread::spawn(move || {
        let _ = tx.send(signal.wait());
    });
    rx
}

/// THE CHECKPOINT THREAD's SIGNAL, its card's four claims (jw-R2: the
/// deferred cadence's wake): a raise no wait saw is KEPT, answered at once
/// by the next wait, so a crossing is never lost to a thread that was busy;
/// two raises before one wait COALESCE into one, so the wait after that one
/// parks — the thread reads the kernel's flag, not a count; the stop WAKES
/// every parked wait; and once asked it answers every later wait, a raise
/// beside it outranked — so no thread blocks a shutdown.
#[test]
fn the_checkpoint_signal_keeps_a_raise_coalesces_a_burst_and_stops_every_wait_for_good() {
    let (long, short) = (Duration::from_secs(5), Duration::from_millis(100));
    let signal = Arc::new(CheckpointSignal::new());
    signal.raise();
    signal.raise();
    assert_eq!(
        waiter(&signal).recv_timeout(long).ok(),
        Some(Woken::Due),
        "a raise no wait saw is kept"
    );
    let first = waiter(&signal);
    assert_eq!(
        first.recv_timeout(short).ok(),
        None,
        "two raises before one wait are one: this wait parks"
    );
    let second = waiter(&signal);
    std::thread::sleep(short);
    assert!(!signal.is_stopped(), "no stop asked yet");
    signal.stop();
    assert!(signal.is_stopped(), "the stop, once asked, is read");
    assert_eq!(first.recv_timeout(long).ok(), Some(Woken::Stop), "the stop wakes every parked wait");
    assert_eq!(second.recv_timeout(long).ok(), Some(Woken::Stop), "…every one");
    signal.raise();
    assert_eq!(
        waiter(&signal).recv_timeout(long).ok(),
        Some(Woken::Stop),
        "…and a later wait answers Stop, a raise beside it outranked"
    );
}

/// THE HEAD RETRY on the checkpoint thread's signal (`head.rs`, the claim's
/// head, owed), each claim on a signal of its own. THE PERIOD, read with no
/// wait: 5, 10, 20, 40, 60, 60 s across six arms — doubling from
/// `HEAD_RETRY_FIRST` to the cap — and 5 s again at the disarm, which takes
/// the deadline. Every timed claim on the seam's millisecond clock: an arm
/// WAKES a wait parked on the hour's tick alone, which answers `Retry` once
/// the deadline passes and not before, and once — the deadline cleared as
/// it is answered; a raise standing beside a passed deadline is answered
/// first and the retry at the next wait; the retry beside a passed tick
/// first and the tick at the next; the stop outranks it; a disarmed retry
/// and a held one answer no wait; and the tick answers on its own deadline
/// with a retry armed past it.
#[test]
fn the_head_retry_doubles_to_its_cap_and_answers_once_past_its_deadline_behind_a_raise() {
    let (long, short) = (Duration::from_secs(5), Duration::from_millis(100));
    let ms = Duration::from_millis;

    let signal = Arc::new(CheckpointSignal::new());
    assert!(!signal.retry_armed(), "a new signal arms no retry");
    let periods: Vec<u64> = (0..6)
        .map(|_| {
            let period = signal.retry_period().as_secs();
            signal.arm_head_retry();
            period
        })
        .collect();
    assert_eq!(periods, [5, 10, 20, 40, 60, 60], "the period each arm waits, doubling to the cap");
    assert!(signal.retry_armed(), "armed");
    signal.disarm_head_retry();
    assert!(!signal.retry_armed(), "the disarm takes the deadline");
    assert_eq!(signal.retry_period(), HEAD_RETRY_FIRST, "…and sets the first period back");

    let signal = Arc::new(CheckpointSignal::new());
    signal.set_retry_period(ms(1_000));
    let parked = waiter(&signal);
    std::thread::sleep(short);
    signal.arm_head_retry();
    assert_eq!(parked.recv_timeout(short).ok(), None, "an armed retry answers no wait before its deadline");
    assert_eq!(
        parked.recv_timeout(long).ok(),
        Some(Woken::Retry),
        "the arm woke a wait parked on the hour's tick, which answers once the deadline passes"
    );
    assert!(!signal.retry_armed(), "the deadline cleared as it is answered");
    let next = waiter(&signal);
    assert_eq!(next.recv_timeout(short).ok(), None, "answered once: the next wait parks");
    signal.stop();
    assert_eq!(next.recv_timeout(long).ok(), Some(Woken::Stop));

    let signal = Arc::new(CheckpointSignal::new());
    signal.set_retry_period(ms(1));
    signal.arm_head_retry();
    signal.raise();
    std::thread::sleep(ms(20));
    assert_eq!(
        waiter(&signal).recv_timeout(long).ok(),
        Some(Woken::Due),
        "a raise beside a passed deadline is answered first"
    );
    assert_eq!(waiter(&signal).recv_timeout(long).ok(), Some(Woken::Retry), "…the retry at the next wait");
    signal.arm_head_retry();
    signal.set_tick_interval(ms(1));
    std::thread::sleep(ms(20));
    assert_eq!(
        waiter(&signal).recv_timeout(long).ok(),
        Some(Woken::Retry),
        "a retry beside a passed tick is answered first"
    );
    assert_eq!(waiter(&signal).recv_timeout(long).ok(), Some(Woken::Tick), "…the tick at the next wait");
    signal.arm_head_retry();
    std::thread::sleep(ms(20));
    signal.stop();
    assert_eq!(waiter(&signal).recv_timeout(long).ok(), Some(Woken::Stop), "the stop outranks a passed retry");

    let signal = Arc::new(CheckpointSignal::new());
    signal.set_retry_period(ms(1));
    signal.arm_head_retry();
    signal.disarm_head_retry();
    std::thread::sleep(ms(20));
    let parked = waiter(&signal);
    assert_eq!(parked.recv_timeout(short).ok(), None, "a disarmed retry answers no wait");
    signal.stop();
    assert_eq!(parked.recv_timeout(long).ok(), Some(Woken::Stop));

    let signal = Arc::new(CheckpointSignal::new());
    signal.set_retry_period(ms(1));
    signal.hold_retry();
    signal.arm_head_retry();
    std::thread::sleep(ms(20));
    let parked = waiter(&signal);
    assert_eq!(parked.recv_timeout(short).ok(), None, "a held retry answers no wait, its deadline passed");
    assert!(signal.retry_armed(), "…the deadline standing");
    signal.stop();
    assert_eq!(parked.recv_timeout(long).ok(), Some(Woken::Stop));

    let signal = Arc::new(CheckpointSignal::new());
    signal.set_retry_period(ms(60_000));
    signal.arm_head_retry();
    signal.set_tick_interval(ms(50));
    assert_eq!(
        waiter(&signal).recv_timeout(long).ok(),
        Some(Woken::Tick),
        "the tick answers on its own deadline, a retry armed past it"
    );
    assert!(signal.retry_armed(), "…the retry still armed");
    signal.stop();
}

/// Checks the walk thread's two lines at fixed inputs, in the ruled words.
///
/// The catch's consequence (row 41) carries the panic caught — the site its
/// hook noted, and the literal — and what the walk left: the region, the
/// bare positions the index lost, or both. The OS's refusal of the thread
/// carries the cause and what ispans instead.
#[test]
fn the_feed_walks_catch_and_refusal_lines_render_the_ruled_words() {
    let region = FeedPending { region: Some((24, 30)), unsorted: None };
    let set = Some(Unsorted { count: 5, first: 3, last: 19 });
    // The hook's part, played by the body: this suite's process runs std's
    // own hook, which notes no site.
    let at = std::panic::Location::caller();
    let died = caught::catch(|| {
        caught::note_site(Some(at));
        panic!("the test seam's fault in the feed walk");
    });
    let caught = &died.expect_err("the body panics");
    let said =
        format!("the feed walk ended: a panic at {at}: the test seam's fault in the feed walk;");
    assert_eq!(
        FeedWalkEndedLine { caught, pending: region }.to_string(),
        format!(
            "{said} positions (24, 30] stay uncovered — /changes refuses pages into them until a \
             restart, which walks again; until that restart commits.log takes no line: every write \
             since this open is held in memory alone, and the restart's walk re-covers each as a \
             bare entry, its key and its time lost, the journal held back for that walk and \
             growing — restart soon"
        )
    );
    assert_eq!(
        FeedWalkEndedLine { caught, pending: FeedPending { region: Some((24, 30)), unsorted: set } }
            .to_string(),
        format!(
            "{said} positions (24, 30] stay uncovered and 5 bare positions the index lost stay \
             unsorted — /changes refuses pages into them until a restart, which walks again; until \
             that restart commits.log takes no line: every write since this open is held in \
             memory alone, and the restart's walk re-covers each as a bare entry, its key and its \
             time lost, the journal held back for that walk and growing \
             — restart soon"
        )
    );
    assert_eq!(
        FeedWalkEndedLine { caught, pending: FeedPending { region: None, unsorted: set } }
            .to_string(),
        format!(
            "{said} 5 bare positions the index lost stay unsorted — /changes refuses pages \
             reaching them until a restart, which sorts them again; until that restart the change \
             feed's index files take no line: every write since this open enters the feed's \
             memory alone, which the restart's open re-derives from commits.log, the journal held \
             back for the sort and growing — restart soon"
        )
    );
    let e = io::Error::other("Resource temporarily unavailable");
    assert_eq!(
        FeedWalkRefusedLine { error: &e, pending: region }.to_string(),
        "the feed walk: the OS refused its thread (Resource temporarily unavailable); positions \
         (24, 30] are walked at the open instead, the board serving once the walk lands"
    );
    assert_eq!(
        FeedWalkRefusedLine { error: &e, pending: FeedPending { region: None, unsorted: set } }
            .to_string(),
        "the feed walk: the OS refused its thread (Resource temporarily unavailable); 5 bare \
         positions the index lost are walked at the open instead, the board serving once the \
         walk lands"
    );
}

/// Checks m1's two lines and their close in the ruled words.
///
/// They are (`operations.md` §1.1 m1; §4 row 1) a full volume's with the
/// kernel's account after the position; every other kind's with its cause
/// and the acts that clear it; each with what a restart before the cause
/// clears meets at its open; the account left out where the refusal
/// carried none; the kernel's halt with its own cause, and with the three
/// classes where it kept none; and the stretch's close with the landed
/// position, the count and the first refused one. The door they go through
/// keeps them in the record under their class words.
#[test]
fn the_durability_and_halt_lines_render_the_ruled_words_and_the_door_records_them() {
    let refused = |full, detail| DurabilityRefusedLine { at: Seq(1204), full, detail }.to_string();
    let room = "no write lands until room is freed on the volume; reads serve; the next write \
                succeeds by itself once room stands, and no restart is owed — a restart before \
                room stands runs its open into the full volume, and where the open refuses, reads \
                stop with it";
    assert_eq!(
        refused(true, Some("seg-3.wal: append: No space left on device (os error 28)")),
        format!(
            "a write was refused at a full volume at position 1204 (seg-3.wal: append: No space \
             left on device (os error 28)): {room}"
        )
    );
    assert_eq!(
        refused(true, None),
        format!("a write was refused at a full volume at position 1204: {room}")
    );
    assert_eq!(
        refused(false, Some("seg-3.wal: append: Disk quota exceeded (os error 69)")),
        "a write was refused durability at position 1204 (seg-3.wal: append: Disk quota exceeded \
         (os error 69)): no write lands until its cause clears; reads serve; check the volume, \
         its device and the board user's quota — the next write succeeds by itself once the \
         cause clears; a restart before then runs its open into the same cause, and where the \
         open refuses, reads stop with it"
    );
    let landed =
        WritesLandAgainLine { at: Seq(1206), refused: 3, elapsed_ms: 912, since: Seq(1204) };
    assert_eq!(
        landed.to_string(),
        "writes land again at position 1206, 3 refused over 912 ms since position 1204"
    );
    let halt = |cause| KernelHaltLine { at: Seq(1203), cause }.to_string();
    assert_eq!(
        halt(Some("the commit of position 1204 failed (seg-3.wal: barrier: Input/output error)")),
        "the kernel halted its write paths at position 1203: the commit of position 1204 failed \
         (seg-3.wal: barrier: Input/output error); every write is refused poisoned until a \
         restart; reads serve; check the volume and the device, then restart",
        "the kernel's own cause rides the line"
    );
    assert_eq!(
        halt(None),
        "the kernel halted its write paths at position 1203: every write is refused poisoned \
         until a restart; reads serve. The cause is one of three the kernel did not report — a \
         commit that could not be rolled back durably, an unwind past the durability barrier, or \
         the sequence order exhausted; check the volume and the device, then restart",
        "with no cause kept, the three classes"
    );
    let lines = Lines::new();
    let shared = lines.clone();
    lines.say(Class::Failure, DurabilityRefusedLine { at: Seq(7), full: true, detail: None });
    assert_eq!(
        shared.said().lock().as_slice(),
        [format!("failure: a write was refused at a full volume at position 7: {room}")],
        "a clone shares the one record, the class word ahead of the line"
    );
}

/// m1 AT THE DOOR: durability refusals through the session door — a full
/// volume, a quota, the full volume again — say each kind's line once, the
/// position the first refused write would have taken named, and nothing
/// for a kind already said in the stretch; an idempotency replay between
/// them lands nothing and closes nothing; the write that lands next closes
/// the stretch with ONE landing line counting all three; and a refusal
/// after it is news again. The refusals are M10's own lowering of
/// the kernel's `TxnError::Durability`, so `io_kind` and `detail` ride as a
/// real refusal's do.
#[test]
fn durability_refusals_are_said_once_per_kind_and_the_landing_closes_the_stretch() {
    use skep_arrangement::InsertError;
    use skep_febe::lower_txn;
    use skep_kernel::TxnError;
    use skep_namespace::{system_account, SYSTEM_PRINCIPAL};

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = Commits::open(dir.path(), &engine, Arc::new(CellIndex::new())).expect("open");
    let stores = engine.stores();
    let account = system_account();
    let mint_meta = || {
        let op = Op::CreateNewDocument { account: account.clone(), published: Some(false) };
        write_meta(&op).expect("a write").attributed("bare".to_string(), None)
    };
    let refuse = |kind: io::ErrorKind, words: &str| {
        let serial = wp.serial_lock();
        let error = io::Error::new(kind, words.to_string());
        let refusal = lower_txn::<InsertError>(OpKind::Insert, TxnError::Durability(error));
        let resp = wp.commit_under(&serial, mint_meta(), || Response::Rejected(refusal));
        assert!(matches!(resp, Response::Rejected(_)), "the refusal is answered as it came");
    };
    let mint = || {
        let serial = wp.serial_lock();
        let resp = wp.commit_under(&serial, mint_meta(), || {
            let (addr, at) = stores
                .namespace()
                .create_new_document(SYSTEM_PRINCIPAL, &account, Some(false))
                .expect("the mint commits");
            Response::AckAddr { addr, at, committed: true, head_moved: None }
        });
        assert!(matches!(resp, Response::AckAddr { .. }), "the mint is acked");
    };
    let durability_lines = || -> Vec<String> {
        wp.lines_said()
            .lock()
            .iter()
            .filter(|l| l.contains("a write was refused") || l.contains("writes land again"))
            .cloned()
            .collect()
    };
    let first = engine.kernel().current_seq().0 + 1;
    refuse(io::ErrorKind::StorageFull, "no room");
    refuse(io::ErrorKind::QuotaExceeded, "over quota");
    // An idempotency replay's ack names an old position and lands nothing:
    // the kernel's seq, not the answer, is what closes the stretch.
    let replayed = {
        let serial = wp.serial_lock();
        let at = engine.kernel().current_seq();
        wp.commit_under(&serial, mint_meta(), || Response::AckAddr { addr: account.clone(), at, committed: true, head_moved: None })
    };
    assert!(matches!(replayed, Response::AckAddr { .. }), "the replay is answered as it came");
    refuse(io::ErrorKind::StorageFull, "no room");
    let said = durability_lines();
    let all = said.join("\n");
    assert_eq!(said.len(), 2, "one line per kind, and no landing for a replay:\n{all}");
    assert!(said[0].starts_with(&format!(
        "failure: a write was refused at a full volume at position {first} (no room): "
    )));
    assert!(said[1].starts_with(&format!(
        "failure: a write was refused durability at position {first} (over quota): "
    )));
    mint();
    let landed = engine.kernel().current_seq().0;
    let said = durability_lines();
    let all = said.join("\n");
    assert_eq!(said.len(), 3, "the stretch closes once:\n{all}");
    let (head, tail) = said[2]
        .split_once(" ms since position ")
        .unwrap_or_else(|| panic!("the stretch's length and its first position: {}", said[2]));
    let ms = head
        .strip_prefix(&format!("landing: writes land again at position {landed}, 3 refused over "))
        .unwrap_or_else(|| panic!("the landed position and every refusal counted: {}", said[2]));
    assert!(ms.parse::<u128>().is_ok(), "the stretch's length in whole ms: {}", said[2]);
    assert_eq!(tail, first.to_string(), "the first refused position: {}", said[2]);
    mint();
    assert_eq!(durability_lines().len(), 3, "a landing with no stretch standing says nothing");
    let again = engine.kernel().current_seq().0 + 1;
    refuse(io::ErrorKind::StorageFull, "no room");
    assert_eq!(
        durability_lines().last().map(String::as_str),
        Some(
            format!(
                "failure: a write was refused at a full volume at position {again} (no room): no \
                 write lands until room is freed on the volume; reads serve; the next write \
                 succeeds by itself once room stands, and no restart is owed — a restart before \
                 room stands runs its open into the full volume, and where the open refuses, \
                 reads stop with it"
            )
            .as_str()
        ),
        "a refusal after the landing is a fresh stretch, said again"
    );
}

/// A raise WAKES a wait already parked — the thread asleep on the signal
/// between two crossings runs the checkpoint the next crossing calls for.
#[test]
fn a_raise_wakes_a_parked_wait() {
    let signal = Arc::new(CheckpointSignal::new());
    let parked = waiter(&signal);
    std::thread::sleep(Duration::from_millis(100));
    signal.raise();
    assert_eq!(
        parked.recv_timeout(Duration::from_secs(5)).ok(),
        Some(Woken::Due),
        "the raise reached the parked wait"
    );
}

/// THE THIRD ARM's COMPARE (`operations.md` §4 row 34): `commit_recorded`
/// holds the pre-commit snapshot across `execute` and, on an unwind, records
/// the position ONLY where the kernel's seq moved. Driven here WITHOUT the
/// kernel's checkpoint seam — an `execute` closure that commits a real op and
/// then panics is the committed-then-panic case, one that panics before
/// committing the unmoved case: the committed position is recorded BARE (no
/// op/docs/time/key on its line), the unmoved one records nothing.
#[test]
fn a_panic_after_the_commit_records_the_position_bare_and_an_unmoved_one_records_nothing() {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use skep_namespace::{system_account, SYSTEM_PRINCIPAL};

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = Commits::open(dir.path(), &engine, Arc::new(CellIndex::new())).expect("open");
    let stores = engine.stores();
    let account = system_account();

    // COMMITTED THEN PANICKED: the closure commits a real mint, then panics —
    // the kernel's seq moves, so the catch records the position BARE.
    let op = Op::CreateNewDocument { account: account.clone(), published: Some(false) };
    let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
    let before = engine.kernel().current_seq().0;
    let serial = wp.serial_lock();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        wp.commit_under(&serial, meta, || {
            stores
                .namespace()
                .create_new_document(SYSTEM_PRINCIPAL, &account, Some(false))
                .expect("the mint commits");
            panic!("after the commit, before the answer");
        })
    }));
    drop(serial);
    assert!(caught.is_err(), "the panic rode out of the door");
    let at = engine.kernel().current_seq().0;
    assert_eq!(at, before + 1, "the mint committed before the panic");
    assert_eq!(wp.announced().0, at, "the committed position was announced");
    assert!(wp.head_time().is_none(), "the head's record is bare, so head_time is None");
    let line = commits_log_entry(dir.path(), at).expect("the committed position has a line");
    for k in ["op", "docs", "time", "key"] {
        assert!(line.get(k).is_none(), "a bare line carries no `{k}`: {line}");
    }

    // UNMOVED: the closure panics before committing anything — the seq does
    // not move, so the catch records nothing.
    let op = Op::CreateNewDocument { account: account.clone(), published: Some(false) };
    let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
    let before = engine.kernel().current_seq().0;
    let serial = wp.serial_lock();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        wp.commit_under(&serial, meta, || -> Response { panic!("before any commit") })
    }));
    drop(serial);
    assert!(caught.is_err());
    assert_eq!(engine.kernel().current_seq().0, before, "nothing committed");
    assert!(
        commits_log_entry(dir.path(), before + 1).is_none(),
        "no bare entry is invented for a write that committed nothing"
    );
}

/// The parsed `commits.log` line for position `at`, read off the data dir as
/// an operator would — `None` where the file holds no line for it.
fn commits_log_entry(dir: &std::path::Path, at: u64) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(dir.join("commits.log")).ok()?;
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|v| v.get("at").and_then(serde_json::Value::as_u64) == Some(at))
}

/// Holds the feed's three journal reads to their refusal lines, end to end.
///
/// A kernel that keeps no journal refuses every history read, so one open
/// over commits the feed never saw meets all three: the bare positions the
/// index lost (`commits.log` holds two, `feed-index.log` nothing), which the
/// walk thread sorts behind the listener, the attest store's rebuild above
/// its empty file, and the walk of the region the log does not cover — the
/// sort and the walk one pass of the one thread. Each is said once in the
/// kernel's words, the walk's where it meets it, with the fence the refusal
/// moved — and `/changes` answers 410 below that fence once the walk lands,
/// as the line says. The walk's `open:` and `landing:` lines for the set
/// bracket the sort, and the open closes with how far back the feed answers
/// and what waits on the walk. A second open over what the first wrote has
/// nothing uncovered and says none of the three; its report names the attest
/// store's size and its slots, the figures `Commits::attest_store_figures`
/// reads, and that the journal was not asked, the store covering the head.
#[test]
fn every_journal_refusal_the_feeds_open_meets_is_said_in_the_kernels_words() {
    use skep_kernel::{CheckpointPolicy, Durability, HistoryError, KernelConfig, SaltSource};
    use skep_namespace::{system_account, SYSTEM_PRINCIPAL};

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = Engine::open(KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    })
    .expect("in-memory genesis cannot fail");
    let account = system_account();
    while engine.kernel().current_seq().0 < 5 {
        engine
            .stores()
            .namespace()
            .create_new_document(SYSTEM_PRINCIPAL, &account, Some(false))
            .expect("the mint commits");
    }
    let head = engine.kernel().current_seq().0;
    std::fs::write(dir.path().join("commits.log"), "{\"at\":1}\n{\"at\":2}\n").expect("the log");
    let wp = Commits::open(dir.path(), &engine, Arc::new(CellIndex::new())).expect("open");
    let deadline = Instant::now() + Duration::from_secs(30);
    while wp.feed_walk_pending() {
        assert!(Instant::now() < deadline, "the walk lands");
        thread::sleep(Duration::from_millis(5));
    }
    let refused = HistoryError::Unjournaled.to_string();
    let fence = head - 1;
    let said = wp.lines_said().lock().clone();
    let all = said.join("\n");
    for line in [
        "open: feed-index.log covers to position 0: 2 bare positions are classified from the \
         journal behind the listener, 3 world reconstructions in all"
            .to_string(),
        format!(
            "failure: feed-index.log: the journal refused to classify 2 bare positions, the \
             first at position 1 ({refused}): each is served to every class, its position alone"
        ),
        format!(
            "failure: feed-attest.log: the journal refused the rebuild above position 0 \
             ({refused}): any attested commit in (0, {head}] serves attest: null, its line LOST \
             at this store and not retried — restore this file and the segment the account \
             names from a copy taken before this open (RUNBOOK §2)"
        ),
        format!(
            "failure: commits.log's walk: the journal refused the boundaries above position 2 \
             ({refused}): once the walk lands the change feed answers 410 history_reclaimed for \
             every since below position {fence}; the walk goes on, and its landing writes that \
             fence into commits.log, which a segment restored alone does not move — to \
             re-cover the positions, stop the daemon, put back the segment the account names \
             and commits.log from a copy taken before this open, and start again (RUNBOOK §2)"
        ),
    ] {
        assert_eq!(said.iter().filter(|l| **l == line).count(), 1, "{line}\n--\n{all}");
    }
    // The walk's landing line for the set — no reconstruction answered — and
    // the open's own closing line: how far back the feed answers, with the
    // region and the set the walk has yet to land.
    let classified = "landing: feed-index.log: 0 of 2 bare positions classified from the \
                      journal, 0 world reconstructions, in ";
    let reach = format!(
        "open: the change feed answers from position 1 to position {head}: commits.log 2 \
         entries, 2 of them bare; positions (2, {head}] and 2 bare positions the index lost wait \
         on the walk, in "
    );
    for (prefix, what) in [(classified, "the sort's landing"), (reach.as_str(), "the feed")] {
        let found = said.iter().filter(|l| l.starts_with(prefix) && l.ends_with(" ms")).count();
        assert_eq!(found, 1, "{what}'s closing line, once:\n{all}");
    }
    assert!(
        !all.contains("before the board serves"),
        "nothing is classified before the board serves:\n{all}"
    );
    let landing = format!(
        "landing: commits.log re-covered positions (2, {head}]: 1 boundaries walked, 1 of them \
         unclassifiable and served to every class, in "
    );
    let fenced = format!(
        "; the fence stands at position {fence}: /changes answers 410 history_reclaimed for \
         every since below it"
    );
    assert!(
        said.iter().any(|l| l.starts_with(&landing) && l.ends_with(&fenced)),
        "the landing names the region and the fence:\n{all}"
    );
    let snap = engine.kernel().snapshot();
    let class = FeedClass::of(snap.world(), None);
    let query = |since| ChangesQuery {
        since,
        limit: std::num::NonZeroUsize::new(16).expect("non-zero"),
        under: None,
        drafts_only: false,
    };
    let below = wp.changes(&class, &query(0));
    assert!(
        matches!(below, ChangesAnswer::Reclaimed { floor: Some(f) } if f == head),
        "below the fence, 410: {below:?}"
    );
    let at = served(wp.changes(&class, &query(fence)));
    assert_eq!(at.keys().copied().collect::<Vec<_>>(), [head], "at the fence, the head's row");
    drop(wp);

    let wp = Commits::open(dir.path(), &engine, Arc::new(CellIndex::new())).expect("reopen");
    assert_eq!(wp.feed_pending_region(), None, "the log covers the head");
    let said = wp.lines_said().lock().clone();
    let all = said.join("\n");
    // The hole the walk's fence left is said once at the reopen, and no
    // refusal is: nothing is uncovered, nothing asked of the journal.
    let hole = format!(
        "open: the change feed can tell nothing at or below position {fence}: an earlier build's \
         compaction, or a walk the journal refused, left the fence there, and what the files \
         still hold below it is served by no page; /changes answers 410 history_reclaimed for \
         every since below position {fence}, and serves every row from position {head} on"
    );
    assert_eq!(said.iter().filter(|l| **l == hole).count(), 1, "the hole, said once:\n{all}");
    assert!(
        !said
            .iter()
            .filter(|l| **l != hole)
            .any(|l| l.contains("the journal refused") || l.contains("bare positions")),
        "nothing uncovered, nothing asked:\n{all}"
    );
    let figures = wp.attest_store_figures();
    let bytes = figures.bytes.expect("the store's size");
    let on_disk = std::fs::metadata(dir.path().join("feed-attest.log")).expect("the store").len();
    assert_eq!((bytes, figures.slots), (on_disk, 0), "the size is the file's; nothing attested");
    let report = format!(
        "open: feed-attest.log: {bytes} bytes, never compacted, 0 slots resident; the journal not \
         asked: no line of commits.log above position {head} records a filled slot, in "
    );
    assert!(said.iter().any(|l| l.starts_with(&report)), "the open's report:\n{all}");
    let reach = format!(
        "open: the change feed answers from position {head} to position {head}: commits.log 1 \
         entries, 1 of them bare, in "
    );
    assert!(
        said.iter().any(|l| l.starts_with(&reach)),
        "the walked head alone above the fence, nothing pending:\n{all}"
    );
}

/// The feed walk's hold and its seams are process-wide.
///
/// A test here that opens the write path over a pending region, or arms a
/// seam, takes this for its span, so under plain `cargo test` no walk parks
/// behind another test's hold or meets another test's seam.
static WALKS: Mutex<()> = Mutex::new(());

/// The walks taken for one test's span ([`WALKS`]).
///
/// Its drop releases the hold, pass or fail, so a red leaves no later walk
/// parked.
pub(super) struct OneWalk(#[allow(dead_code)] parking_lot::MutexGuard<'static, ()>);

impl Drop for OneWalk {
    fn drop(&mut self) {
        FEED_WALK_HOLD.release();
    }
}

/// Takes the walks for a test's span.
pub(super) fn one_walk_at_a_time() -> OneWalk {
    OneWalk(WALKS.lock())
}

/// Opens the write path over `dir`, as the daemon's open does.
///
/// # Panics
///
/// Panics where the open fails.
pub(super) fn open_the_write_path(dir: &std::path::Path, engine: &Engine) -> Commits {
    Commits::open(dir, engine, Arc::new(CellIndex::new())).expect("the write path opens")
}

/// Mints one draft under the system account through the session door.
///
/// It is minted as the system principal and is one record, so the position
/// advances by one; the answer is the draft and its position.
///
/// # Panics
///
/// Panics where the mint is refused.
pub(super) fn mint_a_draft(wp: &Commits, stores: &EngineStores) -> (Address, u64) {
    mint_a_draft_attested(wp, stores, None)
}

/// Mints one draft as [`mint_a_draft`] does, attested by `slot` where given.
///
/// With a slot the mint is attested as the plain sequence attests an
/// admitted write: the kernel writes `slot` into the commit's marker
/// (`Stores::namespace_attested`), and the write path records the entry
/// signed by it, its testimony a fingerprint's hex; with none it is
/// [`mint_a_draft`]'s bare mint.
///
/// # Panics
///
/// Panics where the mint is refused.
fn mint_a_draft_attested(
    wp: &Commits,
    stores: &EngineStores,
    slot: Option<&Attestation>,
) -> (Address, u64) {
    use skep_namespace::{system_account, SYSTEM_PRINCIPAL};

    let account = system_account();
    let op = Op::CreateNewDocument { account: account.clone(), published: Some(false) };
    let (testimony, signed) = match slot {
        Some(slot) => ("cd".repeat(32), Some(Signed::Marker(slot.clone()))),
        None => ("bare".to_string(), None),
    };
    let meta = write_meta(&op).expect("a write").attributed(testimony, signed);
    let serial = wp.serial_lock();
    let resp = wp.commit_under(&serial, meta, || {
        let (addr, at) = stores
            .namespace_attested(slot)
            .create_new_document(SYSTEM_PRINCIPAL, &account, Some(false))
            .expect("the mint commits");
        Response::AckAddr { addr, at, committed: true, head_moved: None }
    });
    let Response::AckAddr { addr, at, .. } = resp else { panic!("the mint is acked") };
    (addr, at.0)
}

/// Checks that the head and time writers write into the seeded documents.
///
/// The board is one whose registry seed never ran, so no commit of the
/// system principal's stands before the writers' own: one commit of the
/// test's, then the claim's step writes `H.1`
/// (`Commits::write_first_head`), and an hour on, by the clock seam, the
/// next commit's turn writes `H.2` and the time writer's `T.1` after it.
/// The entries testifying `system` are then, in order, an insert and a
/// publish for each of the three and never a `create_new_document`: each
/// insert's `docs` the staging draft alone, each publish's the member it
/// minted — `H.1`, `H.2`, `T.1` — and the staging draft it shot from. And
/// the documents under the system account are the four genesis seeds with
/// the bits genesis gave them, read off M3's own map, the test's two mints
/// set aside. A writer handed any other address fails here: its insert is
/// refused and no head lands, or its member is minted in another
/// document's chain.
#[test]
fn the_head_and_time_writers_write_into_the_seeded_documents_and_mint_none() {
    use skep_namespace::{
        ghost_home_document, head_document, prefix_contains, staging_draft, system_account,
        time_document, HasM3,
    };

    use super::head::{SYSTEM_TESTIMONY, TIME_BOUND_MILLIS};
    use super::sidecar::{wall_clock_millis, CommitMeta};

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    assert_eq!(engine.kernel().current_seq().0, 0, "a fresh board, and no seed run on it");

    // One commit of the test's own: a head names a position that moved.
    let (first_mint, _) = mint_a_draft(&wp, &stores);
    // The claim's step: `H.1`, whatever the cadence says.
    {
        let serial = wp.serial_lock();
        assert_eq!(wp.write_first_head(&serial), FirstHead::Written, "H.1 lands at the claim's step");
    }
    // An hour on, on the one clock both writers read: the next commit's
    // turn finds the head due by its hour, and the time writer after it.
    wp.set_head_writer_clock_millis(wall_clock_millis() + 2 * TIME_BOUND_MILLIS);
    let (second_mint, _) = mint_a_draft(&wp, &stores);

    let draft = staging_draft().to_string();
    let member = |doc: Address, k: u32| format!("{doc}.{k}");
    let mut own = Vec::new();
    let mut system = Vec::new();
    for (at, meta) in wp.feed.entries_above(0) {
        match meta {
            CommitMeta::Recorded { op, docs, key, .. } if key.as_deref() == Some(SYSTEM_TESTIMONY) => {
                system.push((op, docs));
            }
            CommitMeta::Recorded { op, docs, .. } => own.push((op, docs)),
            other @ CommitMeta::Bare { .. } => {
                panic!("a bare entry at {at} on a fresh board's own feed: {other:?}")
            }
        }
    }
    let mint = |doc: &Address| ("create_new_document".to_string(), vec![doc.to_string()]);
    assert_eq!(own, [mint(&first_mint), mint(&second_mint)], "the test's own two mints, and no other");
    let insert = || ("insert".to_string(), vec![draft.clone()]);
    let publish = |minted: String| ("publish".to_string(), vec![minted, draft.clone()]);
    assert_eq!(
        system,
        [
            insert(),
            publish(member(head_document(), 1)),
            insert(),
            publish(member(head_document(), 2)),
            insert(),
            publish(member(time_document(), 1)),
        ],
        "H.1's two commits, then the hour's two pairs — H.2's and T.1's: each insert into the \
         staging draft alone, each publish from it into H or T, and no document minted"
    );

    let snap = engine.kernel().snapshot();
    let account = system_account();
    let documents: Vec<(Address, bool)> = snap
        .world()
        .m3()
        .documents()
        .filter(|(doc, _)| prefix_contains(&account, doc) && trunk_of(doc) == **doc)
        .filter(|(doc, _)| **doc != first_mint && **doc != second_mint)
        .map(|(doc, published)| (doc.clone(), published))
        .collect();
    assert_eq!(
        documents,
        [
            (ghost_home_document(), true),
            (head_document(), true),
            (staging_draft(), false),
            (time_document(), true),
        ],
        "the system account's documents are the four genesis seeds: the writers minted none"
    );
}

/// Checks that a mailbox's mint leaves one row, however often it is asked.
///
/// Over this suite's own kernel config ([`fsync_engine`]), every write
/// through the session door: an account delegated to a principal of its own,
/// its home, then `create_well_known_document` at the mailbox's slot, a
/// draft, and the same call again, each ack built as M10's dispatch builds
/// it, `committed` the store's answer. The home's commit creates the mailbox
/// (M3's mailbox rule), and its one row says so: `op` the wire name, `docs`
/// the home then the mailbox, no term. Each slot-2 call after it is acked
/// the mailbox — the account's document 2 — at the position it read, the
/// home's and then the draft's, and commits nothing, saying so: the
/// journal's position stands, the row there stays the write's that made it,
/// and no row is added, so the mailbox has one row, its home's. The owner's
/// page carries that row whole, and a stranger's and a guest's carry it
/// reduced to the home, the mailbox being private; the draft's, a later
/// mint's, names the draft alone. The bio, the link page and the policy
/// document are created published, so the row of each creation is served to
/// every class — the owner's page, a stranger's and a guest's alike — one
/// row apiece, a second call at each adding none.
#[test]
fn a_mailboxs_mint_is_one_row_however_often_it_is_asked() {
    use skep_namespace::{
        mailbox_address, well_known_address, WellKnown, WellKnownSlot, BOOTSTRAP_PRINCIPAL,
        SYSTEM_PRINCIPAL,
    };

    use super::sidecar::CommitMeta;

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let owner = PrincipalId(41);
    // One write through the session door, bare, answering its ack and
    // whether it committed.
    let through_the_door =
        |op: Op, execute: &dyn Fn() -> (Address, Seq, bool)| -> (Address, u64, bool) {
            let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
            let serial = wp.serial_lock();
            let resp = wp.commit_under(&serial, meta, || {
                let (addr, at, committed) = execute();
                Response::AckAddr { addr, at, committed, head_moved: None }
            });
            let Response::AckAddr { addr, at, committed, .. } = resp else { panic!("the write is acked") };
            (addr, at.0, committed)
        };
    let prefix = crate::codec::wire_tumbler("1.0.1").expect("a tumbler");
    let (account, ..) =
        through_the_door(Op::Delegate { new_prefix: prefix.clone(), new_id: owner }, &|| {
            let (addr, at) = stores
                .namespace()
                .delegate(BOOTSTRAP_PRINCIPAL, prefix.clone(), owner)
                .expect("the delegation commits");
            (addr, at, true)
        });
    let create = |published: Option<bool>| {
        through_the_door(Op::CreateNewDocument { account: account.clone(), published }, &|| {
            let (addr, at) = stores
                .namespace()
                .create_new_document(owner, &account, published)
                .expect("the mint commits");
            (addr, at, true)
        })
    };
    let create_at = |slot: WellKnownSlot| {
        through_the_door(Op::CreateWellKnownDocument { account: account.clone(), slot }, &|| {
            let (document, at) = stores
                .namespace()
                .create_well_known_document(owner, &account, slot)
                .expect("the owner's call is answered");
            let committed = matches!(document, WellKnown::Minted(_));
            (document.into_address(), at, committed)
        })
    };
    let create_the_mailbox = || create_at(WellKnownSlot::Mailbox);
    let (home, home_at, _) = create(None);
    assert_eq!(engine.kernel().current_seq().0, home_at, "the home committed at its ack's position");
    let mailbox = mailbox_address(&account).expect("the account's document 2");
    let (standing, judged_at, committed) = create_the_mailbox();
    assert_eq!(standing, mailbox, "the call answers the account's document 2");
    assert!(!committed, "the mailbox stands from the home's commit, and the call says so");
    assert_eq!(judged_at, home_at, "at the position it read, the home's");
    assert_eq!(engine.kernel().current_seq().0, home_at, "and commits nothing");
    let (draft, draft_at, _) = create(Some(false));
    assert!(draft_at > home_at, "the premise: a commit between the two calls");
    let rows_before = wp.feed.entries_above(0).len();

    let (again, judged_at, committed) = create_the_mailbox();
    assert_eq!(again, mailbox, "the second call answers the same address");
    assert!(!committed, "and says it committed nothing");
    assert_eq!(judged_at, draft_at, "at the position it read, the draft's");
    assert_eq!(engine.kernel().current_seq().0, draft_at, "and commits nothing");
    assert_eq!(wp.feed.entries_above(0).len(), rows_before, "no row is added");

    let rows: Vec<(u64, String, Vec<String>)> = wp
        .feed
        .entries_above(0)
        .into_iter()
        .map(|(at, meta)| match meta {
            CommitMeta::Recorded { op, docs, .. } => (at, op, docs),
            other @ CommitMeta::Bare { .. } => panic!("a bare entry at {at}: {other:?}"),
        })
        .collect();
    let naming_the_mailbox: Vec<_> =
        rows.iter().filter(|(.., docs)| docs.contains(&mailbox.to_string())).collect();
    assert_eq!(
        naming_the_mailbox,
        [&(home_at, "create_new_document".to_string(), vec![home.to_string(), mailbox.to_string()])],
        "one row, the home's, naming the home and then the mailbox: {rows:?}"
    );
    assert!(
        !rows.iter().any(|(_, op, _)| op == "create_well_known_document"),
        "no call at the mailbox's slot left a row: {rows:?}"
    );
    assert!(
        rows.contains(&(draft_at, "create_new_document".to_string(), vec![draft.to_string()])),
        "the position the second call read keeps the draft's row, a later mint's: {rows:?}"
    );

    let snap = engine.kernel().snapshot();
    let page = |principal: Option<PrincipalId>| {
        served(page_from(&wp, &FeedClass::of(snap.world(), principal), 0))
    };
    let row = page(Some(owner)).remove(&home_at).expect("the owner's page carries the home's row");
    assert_eq!(row["op"], "create_new_document", "{row}");
    assert_eq!(row["docs"], serde_json::json!([home.to_string(), mailbox.to_string()]), "{row}");
    assert_eq!(row["key"], "bare", "{row}");
    for member in ["attest", "link", "new_prefix", "new_id", "placed", "base", "merge"] {
        assert!(row.get(member).is_none(), "the row carries no `{member}`: {row}");
    }
    for stranger in [Some(SYSTEM_PRINCIPAL), None] {
        let row = page(stranger)
            .remove(&home_at)
            .unwrap_or_else(|| panic!("{stranger:?}: the home's row is served"));
        assert_eq!(
            row["docs"],
            serde_json::json!([home.to_string()]),
            "{stranger:?}: the row reduced to the home, the private mailbox withheld"
        );
    }

    // The three published slots: each creation is one row, served to every
    // class, and a second call at the slot adds none.
    for slot in [WellKnownSlot::Bio, WellKnownSlot::LinkPage, WellKnownSlot::Policy] {
        let (document, created_at, committed) = create_at(slot);
        assert!(committed, "{slot:?}: the creation committed, and says so");
        assert_eq!(Some(&document), well_known_address(&account, slot).as_ref(), "{slot:?}");
        let rows_before = wp.feed.entries_above(0).len();
        let (again, judged_at, committed) = create_at(slot);
        assert_eq!((again, judged_at, committed), (document.clone(), created_at, false), "{slot:?}");
        assert_eq!(wp.feed.entries_above(0).len(), rows_before, "{slot:?}: no row is added");

        let snap = engine.kernel().snapshot();
        assert!(snap.world().published(&document), "{slot:?}: created published");
        for reader in [Some(owner), Some(SYSTEM_PRINCIPAL), None] {
            let row = served(page_from(&wp, &FeedClass::of(snap.world(), reader), 0))
                .remove(&created_at)
                .unwrap_or_else(|| panic!("{slot:?}: {reader:?}'s page carries the creation's row"));
            assert_eq!(row["op"], "create_well_known_document", "{slot:?} {reader:?}: {row}");
            assert_eq!(row["docs"], serde_json::json!([document.to_string()]), "{slot:?}: {row}");
        }
    }
}

/// Checks that an ack that committed nothing records nothing (skep #1043).
///
/// A write whose `ack_addr` says `committed: false` — here a
/// `create_well_known_document` that finds the mailbox standing — names the
/// position its call was judged at, another write's. `record` declines it as
/// it declines a refusal: no row is entered there and nothing is announced,
/// though no row holds that position yet. The account and its home — whose
/// commit creates its mailbox — are committed off the door, so the feed's
/// own refusal of a recorded position is not what declines it (the mutant
/// that records the ack enters a row naming this call's op and testimony at
/// another write's position, and announces it).
#[test]
fn an_ack_that_committed_nothing_records_nothing_at_the_position_it_names() {
    use skep_namespace::{mailbox_address, WellKnown, BOOTSTRAP_PRINCIPAL};

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let owner = PrincipalId(41);
    // Off the door: the account and its home, the mailbox minted in the
    // home's own commit, so the feed holds no row at the head the call below
    // is judged at.
    let prefix = crate::codec::wire_tumbler("1.0.1").expect("a tumbler");
    let (account, _) =
        stores.namespace().delegate(BOOTSTRAP_PRINCIPAL, prefix, owner).expect("the delegation commits");
    let (_, head) = stores
        .namespace()
        .create_new_document(owner, &account, None)
        .expect("the account's home, its mailbox beside it");
    let mailbox = mailbox_address(&account).expect("the account's document 2");
    assert!(
        engine.kernel().snapshot().world().m3().is_registered_document(&mailbox),
        "the premise: the mailbox stands"
    );
    let mailbox_slot = skep_namespace::WellKnownSlot::Mailbox;
    let rows_before = wp.feed.entries_above(0).len();
    let announced = wp.announced();

    // Through the door, as M10's dispatch acks it: the mailbox standing.
    let op = Op::CreateWellKnownDocument { account: account.clone(), slot: mailbox_slot };
    let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
    let serial = wp.serial_lock();
    let resp = wp.commit_under(&serial, meta, || {
        let (answer, at) = stores
            .namespace()
            .create_well_known_document(owner, &account, mailbox_slot)
            .expect("answered");
        let committed = matches!(answer, WellKnown::Minted(_));
        Response::AckAddr { addr: answer.into_address(), at, committed, head_moved: None }
    });
    drop(serial);
    let Response::AckAddr { addr, at, committed: false, .. } = resp else {
        panic!("acked as committing nothing")
    };
    assert_eq!(addr, mailbox, "the mailbox standing");
    assert_eq!(at, head, "at the position the call was judged at");
    assert_eq!(engine.kernel().current_seq(), head, "nothing committed");
    assert_eq!(wp.feed.entries_above(0).len(), rows_before, "no row is entered at another write's position");
    assert_eq!(wp.announced(), announced, "and nothing is announced");
}

/// Checks that a bare home entry names the home, then the mailbox.
///
/// An account's first mint creates its mailbox in its own commit (M3's
/// mailbox rule), and the recorded row names the two `[home, mailbox]`
/// (`AffectedDocs::MintedWithMailbox`). With that position's testimony lost
/// the journal answers the same documents in the same order and names no
/// op: `derived_journal` over the commit's two worlds answers the home —
/// published, so no draft witness names it, and the witness that reads a
/// home off its mailbox does — and then the mailbox, and no term. Over this
/// suite's own kernel config ([`fsync_engine`]): a draft minted, then an
/// account and its home through the session door, the owner's and a
/// guest's pages read, `commits.log` torn back to the draft, and the walk's
/// reconstruction read again. A bare row serves its `docs` as `null`, so
/// what the classification decides shows in what each class is served: the
/// owner and a guest are each served the bare row, as each was served the
/// recorded one, and a guest's page `under=` the home carries it — reduced
/// to the home, where a bare row naming the mailbox alone would be masked
/// from the guest whole.
#[test]
fn a_bare_home_entry_names_the_home_then_the_mailbox() {
    use skep_namespace::{mailbox_address, BOOTSTRAP_PRINCIPAL};

    use super::classify::derived_journal;

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let (_, low) = mint_a_draft(&wp, &stores);
    let owner = PrincipalId(41);
    let door = |op: Op, execute: &dyn Fn() -> (Address, Seq)| -> (Address, u64) {
        let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
        let serial = wp.serial_lock();
        let resp = wp.commit_under(&serial, meta, || {
            let (addr, at) = execute();
            Response::AckAddr { addr, at, committed: true, head_moved: None }
        });
        let Response::AckAddr { addr, at, .. } = resp else { panic!("the write is acked") };
        (addr, at.0)
    };
    let prefix = crate::codec::wire_tumbler("1.0.1").expect("a tumbler");
    let (account, _) = door(Op::Delegate { new_prefix: prefix.clone(), new_id: owner }, &|| {
        stores
            .namespace()
            .delegate(BOOTSTRAP_PRINCIPAL, prefix.clone(), owner)
            .expect("the delegation commits")
    });
    let before = engine.kernel().snapshot();
    let (home, home_at) =
        door(Op::CreateNewDocument { account: account.clone(), published: None }, &|| {
            stores.namespace().create_new_document(owner, &account, None).expect("the home commits")
        });
    let after = engine.kernel().snapshot();
    let mailbox = mailbox_address(&account).expect("the account's document 2");

    // The journal's answer over the commit's two worlds.
    let (docs, journal) = derived_journal(before.world(), after.world());
    assert_eq!(docs, [home.clone(), mailbox.clone()], "the home, then the mailbox");
    assert_eq!(journal, super::sidecar::JournalTerms::default(), "no op named, and no term");

    // The recorded row, as the owner and a guest are served it.
    let row_at = |wp: &Commits, principal: Option<PrincipalId>| {
        served(page_from(wp, &FeedClass::of(after.world(), principal), low))
            .remove(&home_at)
            .unwrap_or_else(|| panic!("{principal:?}'s page carries the home's row"))
    };
    let (recorded_owner, recorded_guest) = (row_at(&wp, Some(owner)), row_at(&wp, None));
    assert_eq!(
        recorded_owner["docs"],
        serde_json::json!([home.to_string(), mailbox.to_string()]),
        "the premise: the recorded row, whole"
    );
    assert_eq!(recorded_guest["docs"], serde_json::json!([home.to_string()]), "the premise: reduced");
    drop(wp);

    // The home's testimony lost: the walk reconstructs its position bare.
    tear_to(dir.path(), low);
    let wp = open_the_write_path(dir.path(), &engine);
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    for principal in [Some(owner), None] {
        let bare = row_at(&wp, principal);
        assert!(
            bare["op"].is_null() && bare["docs"].is_null(),
            "{principal:?}: the row is served, and bare: {bare}"
        );
    }
    let limit = std::num::NonZeroUsize::new(4096).expect("non-zero");
    let under_the_home = ChangesQuery { since: low, limit, under: Some(home.tumbler().clone()), drafts_only: false };
    let guest_under_the_home = served(wp.changes(&FeedClass::of(after.world(), None), &under_the_home));
    assert!(
        guest_under_the_home.contains_key(&home_at),
        "a guest's page under the home carries the bare row: its class reduces to the home"
    );
}

/// Mints four drafts and tears `commits.log` back to the first.
///
/// The answer is the four positions; the next open's region is the three
/// above the first.
///
/// # Panics
///
/// Panics where the write path does not open or a mint is refused.
fn a_torn_board(dir: &std::path::Path, engine: &Engine) -> Vec<u64> {
    let wp = open_the_write_path(dir, engine);
    let stores = engine.stores();
    let board: Vec<u64> = (0..4).map(|_| mint_a_draft(&wp, &stores).1).collect();
    drop(wp);
    tear_to(dir, board[0]);
    board
}

/// Tears `commits.log` back to the entry at `low`.
///
/// Every line whose `at` lies above `low` is dropped, so the next open's
/// region is `(low, head]`; the answer is the file's bytes after the tear.
///
/// # Panics
///
/// Panics where the file cannot be read or written, or a line is no JSON.
pub(super) fn tear_to(dir: &std::path::Path, low: u64) -> Vec<u8> {
    let path = dir.join("commits.log");
    let text = std::fs::read_to_string(&path).expect("commits.log");
    let kept: String = text
        .lines()
        .filter(|line| {
            let v: serde_json::Value = serde_json::from_str(line).expect("a line is JSON");
            v.get("at").and_then(serde_json::Value::as_u64).is_none_or(|at| at <= low)
        })
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&path, &kept).expect("tear the file");
    kept.into_bytes()
}

/// Polls until `done`, within a minute.
///
/// # Panics
///
/// Panics where `done` has not held within the minute, naming `what`.
pub(super) fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Returns `class`'s page from `since`: every visible entry above it.
pub(super) fn page_from(wp: &Commits, class: &FeedClass<'_>, since: u64) -> ChangesAnswer {
    let limit = std::num::NonZeroUsize::new(4096).expect("non-zero");
    wp.changes(class, &ChangesQuery { since, limit, under: None, drafts_only: false })
}

/// Returns a served page's object, parsed from the bytes the feed marshaled.
///
/// # Panics
///
/// Panics where the feed refused the page, or its body is no JSON.
fn page_object(answer: ChangesAnswer) -> serde_json::Value {
    let ChangesAnswer::Page { body } = answer else {
        panic!("the feed serves the page: {answer:?}")
    };
    serde_json::from_slice(&body).expect("the page's body is JSON")
}

/// Returns a served page's entries by position.
///
/// # Panics
///
/// Panics where the feed refused the page.
pub(super) fn served(answer: ChangesAnswer) -> std::collections::BTreeMap<u64, serde_json::Value> {
    let page = page_object(answer);
    let entries = page["changes"].as_array().expect("the page's changes").clone();
    entries.into_iter().map(|e| (e["at"].as_u64().expect("at"), e)).collect()
}

/// Checks that a derived file whose landing rewrite fails takes no line.
///
/// At the walk's landing a derived file rewritten from memory carries the
/// region and every write the walk held; where its rewrite fails before the
/// rename it stands fenced at the region's lower edge without them, so it
/// stops there, as `commits.log` does on the same failure. An append after
/// the landing would raise its coverage over the region, and the next open
/// would read the region's draft writes as touching no document, which no
/// class's mask withholds (PUB-6.45). Over this suite's own kernel config
/// ([`fsync_engine`]): four draft mints with `commits.log` torn back to the
/// first, a draft minted while the walk is held, a directory on the index's
/// and the bitmap's temp names, the landing, and a draft minted after it.
/// Each refusal is said once with the fence the file stands at, and both
/// files are stopped since it; the next open pends the region's bare
/// positions, which the walk sorts behind the listener — its `open:` line
/// naming them — and, landed, the guest's page from the fence carries none
/// of the drafts and the owner's names each recorded draft by its document.
#[test]
fn a_derived_file_whose_landing_rewrite_fails_takes_no_line_after_it() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let board = a_torn_board(dir.path(), &engine);
    let (low, head) = (board[0], board[3]);
    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(wp.feed_pending_region(), Some((low, head)), "the region pends");
    let (held_doc, held_at) = mint_a_draft(&wp, &stores);
    let obstacles = ["feed-index.log", "feed-masked.log"].map(|name| {
        let obstacle = dir.path().join(format!("{name}.compact"));
        std::fs::create_dir(&obstacle).expect("a directory on the temp's name");
        obstacle
    });
    FEED_WALK_HOLD.release();
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    let said = wp.lines_said().lock().clone();
    let all = said.join("\n");
    let tail = format!(
        "; the file stands fenced at position {low}, short of what the walk landed, and takes no \
         further line, so the next open re-derives above it — the board serves from memory, and \
         nothing is lost; check the volume, its device and the board user's quota before that \
         restart: its open writes this file"
    );
    for name in ["feed-index.log", "feed-masked.log"] {
        let head =
            format!("failure: {name}: the walk's landing rewrite failed before its rename: ");
        let found = said.iter().filter(|l| l.starts_with(&head) && l.ends_with(&tail)).count();
        assert_eq!(found, 1, "{name}'s refusal, once:\n{all}");
    }
    assert_eq!(
        wp.stopped_feed_files(),
        [
            StoppedFile { name: "feed-index.log", since: low },
            StoppedFile { name: "feed-masked.log", since: low },
        ],
        "both files stopped at the fence they stand at"
    );
    let (after_doc, after_at) = mint_a_draft(&wp, &stores);
    drop(wp);
    for obstacle in &obstacles {
        std::fs::remove_dir(obstacle).expect("the obstacle goes");
    }
    // Held, so that the walk has sorted none of them as the set is read.
    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(
        wp.feed_pending_set(),
        [board[1], board[2], board[3]],
        "the next open pends the region's bare positions, which the stopped index never took"
    );
    FEED_WALK_HOLD.release();
    wait_until("the sort's landing", || !wp.feed_walk_pending());
    let classifying = format!(
        "open: feed-index.log covers to position {low}: 3 bare positions are classified from the \
         journal behind the listener, 4 world reconstructions in all"
    );
    let said = wp.lines_said().lock().clone();
    assert!(
        said.contains(&classifying),
        "the walk sorts them behind the listener:\n{}",
        said.join("\n")
    );
    let snap = engine.kernel().snapshot();
    let guest = served(page_from(&wp, &FeedClass::of(snap.world(), None), low));
    assert!(guest.is_empty(), "no draft reaches the guest: {guest:?}");
    let owner = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    let owner = served(page_from(&wp, &owner, low));
    let positions: Vec<u64> = owner.keys().copied().collect();
    assert_eq!(positions, [board[1], board[2], board[3], held_at, after_at]);
    for (at, doc) in [(held_at, &held_doc), (after_at, &after_doc)] {
        let docs = serde_json::json!([doc.to_string()]);
        assert_eq!(owner[&at]["docs"], docs, "position {at} names its draft");
    }
}

/// Checks that `commits.log`'s landing refusal leaves the region to walk.
///
/// The landing writes the region into `commits.log` by one rewrite; where
/// that rewrite fails before its rename the file stands torn at the region's
/// lower edge and stops there, so no later write's line raises its highest
/// entry over the region and the next open walks the region again, the
/// writes held in memory since among it. Driven as the derived files' case:
/// a directory on the log's temp name during the held walk. The refusal is
/// said once, and the walk's landing says the region is re-covered in
/// memory alone; the log is stopped since the fence, a later write is served
/// from memory with its testimony and the file stands as the open found it.
/// The next open pends from the fence to the head; once it lands that write
/// is a bare entry, and the guest's page from the fence carries no draft.
#[test]
fn commits_logs_landing_refusal_leaves_the_region_to_the_next_opens_walk() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let board = a_torn_board(dir.path(), &engine);
    let (low, head) = (board[0], board[3]);
    let torn = std::fs::read(dir.path().join("commits.log")).expect("the torn file");
    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(wp.feed_pending_region(), Some((low, head)), "the region pends");
    let (_, held_at) = mint_a_draft(&wp, &stores);
    let obstacle = dir.path().join("commits.log.compact");
    std::fs::create_dir(&obstacle).expect("a directory on the temp's name");
    FEED_WALK_HOLD.release();
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    let said = wp.lines_said().lock().clone();
    let all = said.join("\n");
    let tail = format!(
        "; the file stands as it was and takes no further line, so the next open walks again from \
         position {low}; every write since this open is held in memory alone, its key and its \
         time lost at that open, the journal held back for the walk and growing — restart soon; check the volume, its device and the board user's quota \
         before that restart: the walk behind its listener writes this file, and where the cause \
         stands the file stops again"
    );
    let head_words = "failure: commits.log: the walk's landing rewrite failed before its rename: ";
    let refused = said.iter().filter(|l| l.starts_with(head_words) && l.ends_with(&tail)).count();
    assert_eq!(refused, 1, "the landing's refusal, once:\n{all}");
    let in_memory =
        format!("landing: commits.log re-covered positions ({low}, {head}] in memory alone: ");
    assert!(said.iter().any(|l| l.starts_with(&in_memory)), "the landing's line:\n{all}");
    assert_eq!(wp.stopped_feed_files(), [StoppedFile { name: "commits.log", since: low }]);
    let (later_doc, later_at) = mint_a_draft(&wp, &stores);
    let snap = engine.kernel().snapshot();
    let owner = served(page_from(&wp, &FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL)), low));
    assert_eq!(owner[&later_at]["key"], "bare", "served from memory with its testimony");
    assert_eq!(owner[&later_at]["docs"], serde_json::json!([later_doc.to_string()]));
    let file = std::fs::read(dir.path().join("commits.log")).expect("commits.log");
    assert_eq!(file, torn, "the file stands as the open found it");
    drop(wp);
    std::fs::remove_dir(&obstacle).expect("the obstacle goes");
    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(wp.feed_pending_region(), Some((low, later_at)), "the region pends again");
    FEED_WALK_HOLD.release();
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    let snap = engine.kernel().snapshot();
    let owner = served(page_from(&wp, &FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL)), low));
    let positions: Vec<u64> = owner.keys().copied().collect();
    assert_eq!(positions, [board[1], board[2], board[3], held_at, later_at]);
    for field in ["key", "time", "docs"] {
        let lost = &owner[&later_at][field];
        assert_eq!(*lost, serde_json::Value::Null, "the later write comes back bare: {field}");
    }
    let guest = served(page_from(&wp, &FeedClass::of(snap.world(), None), low));
    assert!(guest.is_empty(), "the journal's classification masks every draft: {guest:?}");
}

/// Checks that a walk whose thread the OS refuses ispans at the open.
///
/// The walk's thread is spawned fallibly, as the daemon's other threads
/// are: where the OS refuses it the region is walked inline before the open
/// returns, the board serving once the walk lands, and the refusal is said
/// with its cause. Over `commits.log` torn back three entries, the seam's
/// refusal: the line said once, the walk's landing said before the open
/// returns, nothing pending when it does, no thread to have ended, and the
/// region's positions served.
#[test]
fn a_walk_whose_thread_the_os_refuses_is_walked_at_the_open() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let board = a_torn_board(dir.path(), &engine);
    let (low, head) = (board[0], board[3]);
    REFUSE_THE_FEED_WALKS_THREAD.store(true, Ordering::Release);
    let wp = open_the_write_path(dir.path(), &engine);
    assert!(!REFUSE_THE_FEED_WALKS_THREAD.load(Ordering::Acquire), "the seam fired once");
    assert_eq!(wp.feed_pending_region(), None, "the open walked the region before it returned");
    let said = wp.lines_said().lock().clone();
    let all = said.join("\n");
    let refused = format!(
        "failure: the feed walk: the OS refused its thread (test seam: the walk's thread \
         refused); positions ({low}, {head}] are walked at the open instead, the board serving \
         once the walk lands"
    );
    assert_eq!(said.iter().filter(|l| **l == refused).count(), 1, "the refusal, once:\n{all}");
    let landing =
        format!("landing: commits.log re-covered positions ({low}, {head}]: 3 boundaries walked");
    assert!(said.iter().any(|l| l.starts_with(&landing)), "the walk landed at the open:\n{all}");
    assert_eq!(wp.feed_walk_gone(), None, "no thread was there to end");
    let snap = engine.kernel().snapshot();
    let owner = served(page_from(&wp, &FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL)), low));
    let positions: Vec<u64> = owner.keys().copied().collect();
    assert_eq!(positions, board[1..]);
}

/// Checks that a panic in the walk run at the open is caught, and said.
///
/// Where the OS refuses the walk's thread the region is walked at the open,
/// and a panic there would end the process with the open. It runs under the
/// thread's own catch instead: the open returns, the walk's end is said in
/// the operator's terms with the region it left uncovered, the liveness flag
/// the standing line reads is set, and the region pends for the uptime —
/// the board serving.
#[test]
fn a_panic_in_the_walk_run_at_the_open_is_caught_and_the_open_goes_on() {
    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let board = a_torn_board(dir.path(), &engine);
    let (low, head) = (board[0], board[3]);
    REFUSE_THE_FEED_WALKS_THREAD.store(true, Ordering::Release);
    arm_the_feed_walks_fault();
    let wp = open_the_write_path(dir.path(), &engine);
    assert!(!REFUSE_THE_FEED_WALKS_THREAD.load(Ordering::Acquire), "the seam fired once");
    assert_eq!(wp.feed_pending_region(), Some((low, head)), "the region pends for the uptime");
    let pending = FeedPending { region: Some((low, head)), unsorted: None };
    assert_eq!(wp.feed_walk_gone(), Some(pending), "the flag the standing line reads");
    let said = wp.lines_said().lock().clone();
    let all = said.join("\n");
    // No hook in this suite's process notes a site, so the walk's catch
    // reads `an unknown location`, as a catch of the same panic here does.
    let unnoted = caught::catch(|| panic!("the test seam's fault in the feed walk"));
    let ended = FeedWalkEndedLine { caught: &unnoted.expect_err("the body panics"), pending }
        .to_string();
    assert_eq!(
        said.iter().filter(|l| **l == format!("failure: {ended}")).count(),
        1,
        "the walk's end, said once in the operator's terms:\n{all}"
    );
    assert!(
        said.iter().any(|l| l.contains("the OS refused its thread")),
        "the refusal said before it:\n{all}"
    );
}

/// Checks that a landing cut between its rewrites leaves the region pending.
///
/// The landing rewrites the classified files first and `commits.log` after
/// them, so a kill between the two leaves `commits.log` as the open found it
/// and the next open walks the region again behind the listener. The other
/// order would leave the log whole over derived files fenced below the
/// region, and the next open would find every bare position of it unsorted,
/// a world reconstruction each for the walk thread. The seam ends the
/// landing between its rewrites, leaving the files as a kill there leaves
/// them; opened again with the walk held, the region pends from its lower
/// edge, no bare position is left for the sort, and the walk lands it.
#[test]
fn a_landing_cut_between_its_rewrites_leaves_the_region_to_walk_again() {
    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let board = a_torn_board(dir.path(), &engine);
    let (low, head) = (board[0], board[3]);
    feed::CUT_THE_NEXT_LANDING.store(true, Ordering::Release);
    let wp = open_the_write_path(dir.path(), &engine);
    wait_until("the landing's cut", || !feed::CUT_THE_NEXT_LANDING.load(Ordering::Acquire));
    drop(wp);
    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(wp.feed_pending_region(), Some((low, head)), "the region pends from its edge");
    assert!(wp.feed_pending_set().is_empty(), "no bare position is left for the sort");
    let said = wp.lines_said().lock().clone();
    assert!(
        !said.iter().any(|l| l.contains("bare positions are classified from the journal")),
        "no sort is announced:\n{}",
        said.join("\n")
    );
    FEED_WALK_HOLD.release();
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
}

/// Checks that the walk's fence over damage lifts once its two files return.
///
/// A walk the journal refuses below the head fences the feed at the
/// position below the head, and its landing writes that fence into
/// `commits.log`, which every later open reads back: the damaged segment
/// restored alone moves nothing, and `commits.log` put back beside it from
/// the copy taken before the open re-covers the region. Over this suite's
/// own kernel config ([`fsync_engine`]): a checkpoint inside the first
/// segment and one past the segment it closes, so the walk's base lies
/// below the damage and the open's start point above it; that segment
/// damaged and `commits.log` torn back below the damage. The walk's list is
/// refused and said with the act, and the landing fences the feed; the
/// segment restored alone, the feed still answers `410` below the fence;
/// `commits.log` restored too, the region pends again and, landed, the feed
/// answers every position it answered before.
#[test]
fn the_walks_fence_over_damage_lifts_once_the_segment_and_the_log_return() {
    use skep_address::Nat;
    use skep_arrangement::Caller;
    use skep_febe::{Deposit, VPos};
    use skep_namespace::SYSTEM_PRINCIPAL;

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let (doc, low) = mint_a_draft(&wp, &stores);
    engine.kernel().checkpoint().expect("the checkpoint inside the first segment");
    // Five inserts of the codec's whole cap, each one stretch: the fifth
    // rotates the journal's segment, closing the first.
    let bulk: Vec<Val> = "z".repeat(262_144).bytes().map(|b| Val::new([b])).collect();
    let at = || VPos::content(Nat::from(1u32));
    for _ in 0..5 {
        let op = Op::Insert {
            doc: doc.clone(),
            at: at(),
            values: bulk.clone(),
            deposit: Deposit::Undeclared,
            as_of: Seq(7),
        };
        let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
        let serial = wp.serial_lock();
        let resp = wp.commit_under(&serial, meta, || {
            let (addr, at) = stores
                .vstream()
                .insert(
                    Caller::Principal(SYSTEM_PRINCIPAL),
                    &doc,
                    at(),
                    bulk.clone(),
                    Deposit::Undeclared,
                    AsOf::Unchecked,
                )
                .expect("the insert commits");
            Response::AckAddr { addr, at, committed: true, head_moved: None }
        });
        assert!(matches!(resp, Response::AckAddr { .. }), "the insert is acked");
    }
    engine.kernel().checkpoint().expect("the checkpoint past the closed segment");
    let head = engine.kernel().current_seq().0;
    let snap = engine.kernel().snapshot();
    let owner = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    let before: Vec<u64> = served(page_from(&wp, &owner, low)).into_keys().collect();
    drop(wp);
    let mut segments: Vec<(u64, std::path::PathBuf)> = std::fs::read_dir(dir.path())
        .expect("the journal directory")
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            let first: u64 = name.strip_prefix("seg-")?.strip_suffix(".wal")?.parse().ok()?;
            Some((first, entry.path()))
        })
        .collect();
    segments.sort();
    assert!(segments.len() >= 2, "the fifth insert rotated the segment: {segments:?}");
    let newest = engine.kernel().newest_checkpoint().expect("a checkpoint").seq.0;
    assert!(newest >= segments[1].0, "the open's start point lies past the closed segment");
    let closed = &segments[0].1;
    let whole = std::fs::read(closed).expect("the closed segment");
    let flip = (whole.len() / 2..whole.len()).find(|&i| whole[i] == b'z').expect("a stretch byte");
    let mut damaged = whole.clone();
    damaged[flip] = b'y';
    std::fs::write(closed, &damaged).expect("damage the segment");
    let torn = tear_to(dir.path(), low);
    let fence = head - 1;
    let reclaimed = |wp: &Commits| {
        let snap = engine.kernel().snapshot();
        page_from(wp, &FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL)), low)
    };

    // The walk's list refused: said with the act, and the fence landed.
    let wp = open_the_write_path(dir.path(), &engine);
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    let said = wp.lines_said().lock().clone();
    let all = said.join("\n");
    let head_words = format!(
        "failure: commits.log's walk: the journal refused the boundaries above position {low} \
         (journal corrupt at rest; "
    );
    let tail = format!(
        "): once the walk lands the change feed answers 410 history_reclaimed for every since \
         below position {fence}; the walk goes on, and its landing writes that fence into \
         commits.log, which a segment restored alone does not move — to re-cover the positions, \
         stop the daemon, put back the segment the account names and commits.log from a copy \
         taken before this open, and start again (RUNBOOK §2)"
    );
    let refused = said.iter().filter(|l| l.starts_with(&head_words) && l.ends_with(&tail)).count();
    assert_eq!(refused, 1, "the walk's refusal, with the act:\n{all}");
    let answer = reclaimed(&wp);
    assert!(
        matches!(answer, ChangesAnswer::Reclaimed { floor: Some(f) } if f == head),
        "410 below the fence: {answer:?}"
    );
    drop(wp);
    // The fence is written after the lines the file held — none dropped,
    // the record of events kept whole — and ahead of what the walk landed.
    let text = std::fs::read(dir.path().join("commits.log")).expect("commits.log");
    assert!(text.starts_with(&torn), "the torn file's own lines first, verbatim");
    let fence_line = format!("{{\"min_since\":{fence}}}\n");
    assert!(
        text[torn.len()..].starts_with(fence_line.as_bytes()),
        "the fence is written right after them: {}",
        String::from_utf8_lossy(&text[torn.len()..])
    );

    // The segment restored alone: the fence the file holds stands.
    std::fs::write(closed, &whole).expect("restore the segment");
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(wp.feed_pending_region(), None, "the file covers the head");
    let answer = reclaimed(&wp);
    assert!(
        matches!(answer, ChangesAnswer::Reclaimed { floor: Some(f) } if f == head),
        "still 410 below the fence: {answer:?}"
    );
    drop(wp);

    // `commits.log` put back beside it: the region pends and lands again.
    std::fs::write(dir.path().join("commits.log"), &torn).expect("restore the log");
    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(wp.feed_pending_region(), Some((low, head)), "the region pends again");
    FEED_WALK_HOLD.release();
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    let after: Vec<u64> = served(reclaimed(&wp)).into_keys().collect();
    assert_eq!(after, before, "the feed answers every position it answered before");
}

/// Checks that the attest store's resident slots are bounded by the window.
///
/// The slots resident are one per attested position inside the feed's
/// resident window, so as the window rises with each record the slots
/// below it leave the twins (`Inner::drop_below_the_window`), and the
/// store's file, primary state (BW-01), keeps every line — each read back
/// by position for a row below the window. Over this suite's own kernel
/// config ([`fsync_engine`]), the window set to four positions for this
/// board alone: six attested bulk inserts into one draft, a checkpoint
/// taken by hand that moves the reclaim floor past some of them and trims
/// nothing, the slots resident those of the window alone, the file's bytes
/// and lines unchanged; the system principal's page from genesis serves
/// every row's `attest`, the ones below the window off the file; one more
/// attested write adds its slot, and the page serves that row's `attest`.
#[test]
fn the_attest_stores_resident_slots_are_bounded_by_the_window_and_its_file_kept() {
    use skep_address::Nat;
    use skep_arrangement::Caller;
    use skep_febe::{Deposit, VPos};
    use skep_namespace::SYSTEM_PRINCIPAL;

    let dir = tempfile::tempdir().expect("tempdir");
    set_feed_resident_window(dir.path(), 4);
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let (doc, _) = mint_a_draft(&wp, &stores);
    let slot = Attestation::new(1, vec![0xab; 8]).expect("tag 1 and a non-empty blob");
    // One attested insert through the session door, the kernel writing the
    // slot into its marker and the write path mirroring it.
    let insert = |value: &str| -> u64 {
        let values: Vec<Val> = value.bytes().map(|b| Val::new([b])).collect();
        let at = VPos::content(Nat::from(1u32));
        let op = Op::Insert {
            doc: doc.clone(),
            at: at.clone(),
            values: values.clone(),
            deposit: Deposit::Undeclared,
            as_of: Seq(7),
        };
        let signed = Some(Signed::Marker(slot.clone()));
        let meta = write_meta(&op).expect("a write").attributed("cd".repeat(32), signed);
        let serial = wp.serial_lock();
        let resp = wp.commit_under(&serial, meta, || {
            let (addr, at) = stores
                .vstream_attested(Some(&slot))
                .insert(
                    Caller::Principal(SYSTEM_PRINCIPAL),
                    &doc,
                    at,
                    values,
                    Deposit::Undeclared,
                    AsOf::Unchecked,
                )
                .expect("the insert commits");
            Response::AckAddr { addr, at, committed: true, head_moved: None }
        });
        let Response::AckAddr { at, .. } = resp else { panic!("the insert is acked") };
        at.0
    };
    let bulk = "z".repeat(262_144);
    let attested: Vec<u64> = (0..6).map(|_| insert(&bulk)).collect();
    let lines_of_the_file = || {
        std::fs::read_to_string(dir.path().join("feed-attest.log"))
            .expect("the attest store's file")
            .lines()
            .filter(|l| l.contains(r#""at":"#))
            .count()
    };
    let held = wp.attest_store_figures();
    let head = engine.kernel().current_seq().0;
    let inside = |at: u64| at + 4 > head;
    let resident = attested.iter().filter(|&&at| inside(at)).count();
    assert!(resident < attested.len(), "the premise: the window passed an attested position");
    assert_eq!(
        (held.slots, lines_of_the_file()),
        (resident, 6),
        "a slot per attested insert inside the window, a line per insert"
    );
    let expect_attest = |page: &std::collections::BTreeMap<u64, serde_json::Value>| {
        for at in &attested {
            assert_eq!(
                page[at]["attest"],
                serde_json::json!({"alg": "mldsa65-ed25519", "sig": "ab".repeat(8)}),
                "the page serves {at}'s slot, off the file below the window"
            );
        }
    };
    let snap = engine.kernel().snapshot();
    expect_attest(&served(page_from(&wp, &FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL)), 0)));

    // The checkpoint thread's act: the checkpoint, then the feed's figures —
    // the reclaim floor moves past attested positions and trims nothing.
    engine.kernel().checkpoint().expect("the checkpoint lands");
    let figures = wp.feed_figures();
    assert_eq!(figures.first, Some(1), "the feed holds every line from its first");
    let after = wp.attest_store_figures();
    assert_eq!(after.slots, held.slots, "the floor moved and no slot left: the window bounds them");
    assert_eq!(after.bytes, held.bytes, "the file is never compacted");
    assert_eq!(lines_of_the_file(), 6, "every line kept: primary state");

    let at = insert("q");
    // The head writer takes its turn after the write, so the window's edge
    // is the head's as it then stands.
    let head = engine.kernel().current_seq().0;
    let expected = attested.iter().chain([&at]).filter(|&&p| p + 4 > head).count();
    assert_eq!(
        wp.attest_store_figures().slots,
        expected,
        "the slots inside the window as the head stands, the next attested write's among them"
    );
    let snap = engine.kernel().snapshot();
    let page = served(page_from(&wp, &FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL)), 0));
    expect_attest(&page);
    assert_eq!(
        page[&at]["attest"],
        serde_json::json!({"alg": "mldsa65-ed25519", "sig": "ab".repeat(8)}),
        "the page from genesis serves the new slot"
    );
}

/// Checks that a supersession claim's row reads alike wherever it is read.
///
/// An `assert_sup` row carries no op term — no `link` (link-sets sweep 5
/// S3) — so the row the record step serves, the row the open's scan
/// replays after a restart and the row a page reads off `commits.log`
/// below the resident window are one byte string, which `feed.rs`'s card
/// on the window promises of every row. Over this suite's own kernel config
/// ([`fsync_engine`]), the window set to four positions for this board
/// alone: a draft, two links in it and a claim that the second supersedes
/// the first, all as the system principal; the claim's row read at once,
/// again after a reopen over the same engine, and again once four more
/// drafts carry it below the window.
#[test]
fn a_supersession_claims_row_reads_alike_after_a_restart_and_below_the_window() {
    use skep_arrangement::Caller;
    use skep_febe::SlotArg;
    use skep_namespace::SYSTEM_PRINCIPAL;

    let dir = tempfile::tempdir().expect("tempdir");
    set_feed_resident_window(dir.path(), 4);
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let (doc, _) = mint_a_draft(&wp, &stores);
    let caller = Caller::Principal(SYSTEM_PRINCIPAL);
    let visibility = World::visible_to(caller);
    // One link write through the session door, typed `{doc}.0.3.6.{n}`.
    let make_link = |n: u32| -> Address {
        let ty = crate::codec::wire_address(&format!("{doc}.0.3.6.{n}")).expect("a type address");
        let empty = || SlotArg::Addrs(Vec::new());
        let op = Op::MakeLink {
            home: doc.clone(),
            from: empty(),
            to: empty(),
            ty: SlotArg::Addrs(vec![ty.clone()]),
            replaces: None,
        };
        let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
        let serial = wp.serial_lock();
        let resp = wp.commit_under(&serial, meta, || {
            let (addr, at) = stores
                .linkstore(&visibility)
                .makelink(caller, &doc, empty(), empty(), SlotArg::Addrs(vec![ty]))
                .expect("the link commits");
            Response::AckAddr { addr, at, committed: true, head_moved: None }
        });
        let Response::AckAddr { addr, .. } = resp else { panic!("the link is acked") };
        addr
    };
    let (old, new) = (make_link(1), make_link(2));
    let op = Op::AssertSup { home: doc.clone(), old: old.clone(), new: new.clone() };
    let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
    let serial = wp.serial_lock();
    let resp = wp.commit_under(&serial, meta, || {
        let (claim, at) = stores
            .linkstore(&visibility)
            .assert_sup(caller, &doc, &old, &new)
            .expect("the claim commits");
        let committed = matches!(claim, skep_links::Deposited::Fresh(_));
        Response::AckAddr { addr: claim.into_address(), at, committed, head_moved: None }
    });
    drop(serial);
    let Response::AckAddr { at, .. } = resp else { panic!("the claim is acked") };
    let at = at.0;
    assert_eq!(engine.kernel().current_seq().0, at, "the premise: the claim is the head");
    let claim_row = |wp: &Commits| {
        let snap = engine.kernel().snapshot();
        let class = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
        served(page_from(wp, &class, 0)).remove(&at).expect("the claim's row is served")
    };
    let recorded = claim_row(&wp);
    assert_eq!(recorded["op"], "assert_sup", "{recorded}");

    drop(wp);
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(claim_row(&wp), recorded, "after the reopen, the row is the recorded one");

    for _ in 0..4 {
        mint_a_draft(&wp, &stores);
    }
    assert!(
        engine.kernel().current_seq().0 >= at + 4,
        "the premise: four positions above the claim carry it below the window"
    );
    assert_eq!(claim_row(&wp), recorded, "below the window, the row is the recorded one");
    assert!(recorded.get("link").is_none(), "the claim's row carries no link: {recorded}");
}

/// Checks that a baseless landing's row reads alike after a restart and
/// below the window.
///
/// A landing into a document with no recorded base names a `head` and a
/// `merge` beside no `base`: the store records neither (the owner's ruling
/// N3), and the row keeps the request's `merge` beside a `null` `base`, the
/// one place the landing's position is kept (N4) — a line the open's scan
/// and the reader below the window read back as it was written. Over this
/// suite's own kernel config ([`fsync_engine`]), the window set to four
/// positions for this board alone: two drafts as the system principal, one
/// value typed into the second, and the landing that sets the second's
/// arrangement to that value, one commit of one record, naming the first
/// draft as its head — on a draft with no chain the head is asked its
/// registration alone — and an empty side list; its row and its line read
/// at once, the row again after a reopen over the same engine, and again
/// once four more drafts carry it below the window.
#[test]
fn a_baseless_landings_row_reads_alike_after_a_restart_and_below_the_window() {
    use skep_address::Nat;
    use skep_arrangement::Caller;
    use skep_febe::{Base, Change, Deposit, Edit, Placed, Ispan, SetMerge, ShotIspan, VPos};
    use skep_namespace::SYSTEM_PRINCIPAL;

    let dir = tempfile::tempdir().expect("tempdir");
    set_feed_resident_window(dir.path(), 4);
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let caller = Caller::Principal(SYSTEM_PRINCIPAL);
    let (head, _) = mint_a_draft(&wp, &stores);
    let (draft, _) = mint_a_draft(&wp, &stores);
    // One value typed into the draft through the session door.
    let first = VPos::content(Nat::from(1u32));
    let values = vec![Val::new(b"x".as_slice())];
    let op = Op::Insert {
        doc: draft.clone(),
        at: first.clone(),
        values: values.clone(),
        deposit: Deposit::Undeclared,
        as_of: Seq(7),
    };
    let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
    let serial = wp.serial_lock();
    let resp = wp.commit_under(&serial, meta, || {
        let (addr, at) = stores
            .vstream()
            .insert(caller, &draft, first, values, Deposit::Undeclared, AsOf::Unchecked)
            .expect("the insert commits");
        Response::AckAddr { addr, at, committed: true, head_moved: None }
    });
    let Response::AckAddr { addr: typed, .. } = resp else { panic!("the insert is acked") };
    // The landing: the head and an empty side list, no base, its one
    // change the draft's one position replaced by the value it holds.
    let arrangement = Edit {
        changes: vec![Change {
            at: VPos::content(Nat::from(1u32)),
            width: Nat::from(1u32),
            placed: Placed::Ispans(vec![ShotIspan {
                origin: draft.clone(),
                ispan: Ispan::new(typed, Nat::from(1u32)).expect("a content ispan"),
            }]),
        }],
        head: Some(Base { member: head.clone(), extent: Nat::from(0u32) }),
        base: None,
        merge: Some(SetMerge { sides: Vec::new(), at: None }),
    };
    let op =
        Op::SetArrangement { doc: draft.clone(), arrangement: arrangement.clone(), as_of: Seq(7) };
    let meta = write_meta(&op).expect("a write").attributed("bare".to_string(), None);
    let before = engine.kernel().current_seq().0;
    let resp = wp.commit_under(&serial, meta, || {
        let edited = stores
            .vstream()
            .edit(caller, &draft, arrangement.clone(), AsOf::Unchecked)
            .expect("the landing commits");
        Response::Ack { at: edited.at, head_moved: edited.head_moved }
    });
    drop(serial);
    let Response::Ack { at, .. } = resp else { panic!("the landing is acked") };
    let at = at.0;
    assert_eq!(at, before + 1, "the premise: one commit of one record, the edit's own, nothing recorded");
    assert_eq!(engine.kernel().current_seq().0, at, "the premise: the landing is the head");
    let landing_row = |wp: &Commits| {
        let snap = engine.kernel().snapshot();
        let class = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
        served(page_from(wp, &class, 0)).remove(&at).expect("the landing's row is served")
    };
    let recorded = landing_row(&wp);
    let merge = serde_json::json!({"head": head.to_string(), "sides": []});
    assert_eq!(recorded["op"], "set_arrangement", "{recorded}");
    assert_eq!(recorded["docs"], serde_json::json!([draft.to_string()]), "{recorded}");
    assert_eq!(recorded["base"], serde_json::Value::Null, "no base named: {recorded}");
    assert_eq!(recorded["merge"], merge, "the request's merge beside no base: {recorded}");
    let line = commits_log_entry(dir.path(), at).expect("the landing has a line");
    assert_eq!(
        (&line["base"], &line["merge"]),
        (&serde_json::Value::Null, &merge),
        "the file's line spells the pair as the row does: {line}"
    );

    drop(wp);
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(landing_row(&wp), recorded, "after the reopen, the row is the recorded one");

    for _ in 0..4 {
        mint_a_draft(&wp, &stores);
    }
    assert!(
        engine.kernel().current_seq().0 >= at + 4,
        "the premise: four positions above the landing carry it below the window"
    );
    assert_eq!(landing_row(&wp), recorded, "below the window, the row is the recorded one");
}

/// Checks that a principal's page merges one stream per owner account.
///
/// PUB-7.28 prices a page by the streams it merges, and PUB-7.24 rules out
/// one list per visible draft document, so the merge's width
/// ([`Feed::merge_width`]) is a function of the accounts a class opens and
/// never of how many drafts they hold. The system principal opens its own
/// account's stream beside the published walk: two sources over three
/// drafts, and two again over six, every draft on the page.
#[test]
fn a_principals_page_merges_one_stream_per_owner_account_whatever_its_drafts() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let limit = std::num::NonZeroUsize::new(4096).expect("non-zero");
    let query = ChangesQuery { since: 0, limit, under: None, drafts_only: false };
    let mut drafts = Vec::new();
    for _ in 0..2 {
        drafts.extend((0..3).map(|_| mint_a_draft(&wp, &stores)));
        let snap = engine.kernel().snapshot();
        let class = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
        assert_eq!(
            wp.feed.merge_width(&class, &query),
            2,
            "the published walk and the account's one stream, over {} drafts",
            drafts.len()
        );
        let page = served(page_from(&wp, &class, 0));
        for (doc, at) in &drafts {
            assert_eq!(page[at]["docs"], serde_json::json!([doc.to_string()]), "{doc} on the page");
        }
    }
}

/// Checks that a landing's waits hold up no page and no write.
///
/// The landing reads the feed under its lock and waits for its files with
/// that lock released (`Feed::needed_above`). With a landing held at its
/// first wait by the feed's test seam, an attested write is recorded and
/// acked — a write waits for the journal alone — and `head_time` and a page
/// answer, the page serving the write's row with its `attest`; and, the hold
/// released, the landing lands and gives nothing up that the write's row is
/// needed for.
#[test]
fn a_landings_waits_hold_up_no_page_and_no_write() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let slot = Attestation::new(1, vec![0xab; 8]).expect("tag 1 and a non-empty blob");
    let (_, first) = mint_a_draft_attested(&wp, &stores, Some(&slot));
    let hold = wp.feed.wait_hold();
    hold.hold();
    let (answered, landed) = thread::scope(|s| {
        let landing = s.spawn(|| engine.kernel().checkpoint());
        wait_until("the landing parks at its first wait", || hold.parked());
        let (tx, rx) = std::sync::mpsc::channel();
        let (wp, engine, stores, slot) = (&wp, &engine, &stores, &slot);
        let writer = s.spawn(move || {
            let (_, at) = mint_a_draft_attested(wp, stores, Some(slot));
            let snap = engine.kernel().snapshot();
            let class = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
            let _ = tx.send((at, wp.head_time(), page_from(wp, &class, 0)));
        });
        let answered = rx.recv_timeout(Duration::from_secs(10));
        hold.release();
        writer.join().expect("the writer returns");
        (answered, landing.join().expect("the landing returns"))
    });
    let (at, head_time, page) = answered.expect("a write and a page answer while a landing waits");
    assert!(head_time.is_some(), "the write is the head, its time recorded");
    assert_eq!(
        served(page)[&at]["attest"],
        serde_json::json!({"alg": "mldsa65-ed25519", "sig": "ab".repeat(8)}),
        "its row, served"
    );
    assert_eq!(landed.expect("the checkpoint lands"), Seq(first));
    assert_eq!(wp.held_for(), [], "and every row it embodied was safe");
}

/// Returns the positions `feed-attest.log` holds a line for, off the data dir.
fn attest_store_positions(dir: &std::path::Path) -> Vec<u64> {
    let text = std::fs::read_to_string(dir.join("feed-attest.log")).unwrap_or_default();
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v.get("at").and_then(serde_json::Value::as_u64))
        .collect()
}

/// Checks that a reopen after unattested commits asks the journal nothing.
///
/// The attest store's fence moves at an attested commit and at each open's
/// end, never at an unattested commit, so after four unattested mints the
/// reopen finds it below the head — and every `commits.log` line above it
/// names its slot empty, so the store's open loads no base: the reopen loads
/// what the reopen after it loads, the fence then at the head
/// (`Kernel::bases_loaded`). Each open says it asked nothing, naming the
/// fence it measured from.
#[test]
fn a_reopen_after_unattested_commits_asks_the_journal_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    for _ in 0..4 {
        mint_a_draft(&wp, &stores);
    }
    let head = engine.kernel().current_seq().0;
    drop(wp);
    // One reopen: the bases it loaded, and its report of the store.
    let reopen = || -> (u64, Vec<String>) {
        let before = engine.kernel().bases_loaded();
        let wp = open_the_write_path(dir.path(), &engine);
        let loaded = engine.kernel().bases_loaded() - before;
        let said = wp.lines_said().lock().clone();
        let reports = said.into_iter().filter(|l| l.starts_with("open: feed-attest.log: "));
        (loaded, reports.collect())
    };
    let not_asked = |fence: u64| {
        format!(
            "; the journal not asked: no line of commits.log above position {fence} records a \
             filled slot, in "
        )
    };
    let (below_the_head, below) = reopen();
    let (at_the_head, at) = reopen();
    assert_eq!(
        below_the_head, at_the_head,
        "four unattested positions above the store's fence: no base loaded for the store, as at \
         the head"
    );
    assert!(
        below.len() == 1 && below[0].contains(&not_asked(0)),
        "the fence below the head, where the fresh open left it: {below:?}"
    );
    assert!(
        at.len() == 1 && at[0].contains(&not_asked(head)),
        "the fence at the head, where the reopen left it: {at:?}"
    );
}

/// Checks that a slot whose store line was never written is rebuilt.
///
/// The record step writes `commits.log`'s line, recording the `marker`
/// carrier, ahead of the store's: with the store's next write refused, an
/// attested mint commits and halts the write path, its slot in the journal's
/// marker and in no store line. The reopen finds that marker line above the
/// store's fence, asks the journal and writes the line back: the row serves
/// its `attest` again, and the open says the position it rebuilt.
#[test]
fn a_marker_line_whose_store_line_was_never_written_is_rebuilt_at_the_reopen() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let slot = Attestation::new(1, vec![0xab; 8]).expect("tag 1 and a non-empty blob");
    mint_a_draft(&wp, &stores);
    wp.fail_the_attest_stores_next_write();
    let (_, at) = mint_a_draft_attested(&wp, &stores, Some(&slot));
    assert_eq!(wp.halted_at(), Some(Seq(at)), "the premise: the store's line failed, writes halt");
    let line = commits_log_entry(dir.path(), at).expect("the attested mint has a line");
    assert_eq!(line["signed"], "marker", "its commits.log line records the marker: {line}");
    assert!(!attest_store_positions(dir.path()).contains(&at), "no store line holds its slot");
    drop(wp);
    let wp = open_the_write_path(dir.path(), &engine);
    assert!(attest_store_positions(dir.path()).contains(&at), "the reopen wrote the line back");
    let snap = engine.kernel().snapshot();
    let class = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    assert_eq!(
        served(page_from(&wp, &class, at - 1))[&at]["attest"],
        serde_json::json!({"alg": "mldsa65-ed25519", "sig": "ab".repeat(8)}),
        "the row serves its attest again"
    );
    let said = wp.lines_said().lock().clone();
    let rebuilt =
        format!("; 1 lines rebuilt from the journal's markers (positions {at}–{at}), in ");
    assert!(
        said.iter().any(|l| l.starts_with("open: feed-attest.log: ") && l.contains(&rebuilt)),
        "the open says the position it rebuilt:\n{}",
        said.join("\n")
    );
}

/// Checks that a slot lost beside a bare line is rebuilt at the reopen.
///
/// A write that panics past its commit is recorded bare at once, its slot
/// mirrored from the marker the write admitted (`Commits::commit_recorded`'s
/// catch): with the store's next write refused, that store line is never
/// written, and `commits.log`'s bare line, its carrier lost with its
/// testimony, is the one witness. The reopen asks the journal and writes the
/// line back, so the bare row serves its `attest`.
#[test]
fn a_bare_line_whose_store_line_was_never_written_is_rebuilt_at_the_reopen() {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use skep_namespace::{system_account, SYSTEM_PRINCIPAL};

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let account = system_account();
    let slot = Attestation::new(1, vec![0xab; 8]).expect("tag 1 and a non-empty blob");
    wp.fail_the_attest_stores_next_write();
    let op = Op::CreateNewDocument { account: account.clone(), published: Some(false) };
    let signed = Some(Signed::Marker(slot.clone()));
    let meta = write_meta(&op).expect("a write").attributed("cd".repeat(32), signed);
    let serial = wp.serial_lock();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        wp.commit_under(&serial, meta, || {
            stores
                .namespace_attested(Some(&slot))
                .create_new_document(SYSTEM_PRINCIPAL, &account, Some(false))
                .expect("the mint commits");
            panic!("after the commit, before the answer");
        })
    }));
    drop(serial);
    assert!(caught.is_err(), "the panic rode out of the door");
    let at = engine.kernel().current_seq().0;
    assert_eq!(wp.halted_at(), Some(Seq(at)), "the premise: the store's line failed, writes halt");
    let line = commits_log_entry(dir.path(), at).expect("the committed position has a line");
    assert!(line.get("op").is_none() && line.get("signed").is_none(), "a bare line: {line}");
    assert!(!attest_store_positions(dir.path()).contains(&at), "no store line holds its slot");
    drop(wp);
    let wp = open_the_write_path(dir.path(), &engine);
    assert!(attest_store_positions(dir.path()).contains(&at), "the reopen wrote the line back");
    let snap = engine.kernel().snapshot();
    let class = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    assert_eq!(
        served(page_from(&wp, &class, at - 1))[&at]["attest"],
        serde_json::json!({"alg": "mldsa65-ed25519", "sig": "ab".repeat(8)}),
        "the bare row serves its attest"
    );
}

/// Checks that a slot lost with `commits.log` too is rebuilt at the reopen.
///
/// With the store's next write refused, an attested mint commits and halts
/// the write path; then `commits.log` is lost, taking the marker line with
/// it. No line witnesses the slot, but the open finds the region pending —
/// a position the file does not cover can hold any slot — so the store's
/// open asks the journal and writes the line back before the walk lands,
/// and once it has landed the walked row serves its `attest`.
#[test]
fn a_slot_lost_with_commits_log_is_rebuilt_while_the_region_pends() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let slot = Attestation::new(1, vec![0xab; 8]).expect("tag 1 and a non-empty blob");
    mint_a_draft(&wp, &stores);
    wp.fail_the_attest_stores_next_write();
    let (_, at) = mint_a_draft_attested(&wp, &stores, Some(&slot));
    assert_eq!(wp.halted_at(), Some(Seq(at)), "the premise: the store's line failed, writes halt");
    drop(wp);
    std::fs::remove_file(dir.path().join("commits.log")).expect("lose commits.log");
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(wp.feed_pending_region(), Some((0, at)), "the region pends, no line left in it");
    assert!(attest_store_positions(dir.path()).contains(&at), "the open wrote the line back");
    wait_until("the walk's landing", || !wp.feed_walk_pending());
    let snap = engine.kernel().snapshot();
    let class = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    assert_eq!(
        served(page_from(&wp, &class, at - 1))[&at]["attest"],
        serde_json::json!({"alg": "mldsa65-ed25519", "sig": "ab".repeat(8)}),
        "the walked row serves its attest"
    );
}

/// Checks that a page is marshaled once into the bytes the wire carries.
///
/// `Feed::page` writes each row into the page object's bytes as it measures
/// it, so the body is the object `obj` would build — compact, its keys and
/// every row's sorted — and is its own parse marshaled again: a whole page
/// (`more` false, `last` its final row), a page cut at its limit (`more`
/// true), and the two empty pages, `since` at the head and at the top of the
/// range, spelled out byte for byte.
#[test]
fn a_page_is_marshaled_once_into_the_bytes_the_wire_carries() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let wp = open_the_write_path(dir.path(), &engine);
    let stores = engine.stores();
    let board: Vec<u64> = (0..3).map(|_| mint_a_draft(&wp, &stores).1).collect();
    let snap = engine.kernel().snapshot();
    let class = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    let body = |since: u64, limit: usize| -> Vec<u8> {
        let limit = std::num::NonZeroUsize::new(limit).expect("non-zero");
        match wp.changes(&class, &ChangesQuery { since, limit, under: None, drafts_only: false }) {
            ChangesAnswer::Page { body } => body,
            other => panic!("the feed serves the page: {other:?}"),
        }
    };
    let canonical = |body: Vec<u8>| -> serde_json::Value {
        let page: serde_json::Value = serde_json::from_slice(&body).expect("the body is JSON");
        let again = crate::codec::to_bytes(&page);
        assert_eq!(
            String::from_utf8(again).expect("utf-8"),
            String::from_utf8(body).expect("utf-8"),
            "the body is its own parse marshaled again"
        );
        page
    };
    let at = |page: &serde_json::Value| -> Vec<u64> {
        let rows = page["changes"].as_array().expect("the page's changes");
        rows.iter().map(|row| row["at"].as_u64().expect("at")).collect()
    };
    let whole = canonical(body(0, 4096));
    assert_eq!(at(&whole), board, "every row, oldest first");
    assert_eq!((&whole["last"], &whole["more"]), (&board[2].into(), &false.into()));
    let cut = canonical(body(0, 1));
    assert_eq!(at(&cut), board[..1], "the first row alone");
    assert_eq!((&cut["last"], &cut["more"]), (&board[0].into(), &true.into()));
    let head = board[2];
    assert_eq!(
        String::from_utf8(body(head, 4096)).expect("utf-8"),
        format!(r#"{{"changes":[],"last":{head},"more":false}}"#),
        "the empty page at the head"
    );
    assert_eq!(
        String::from_utf8(body(u64::MAX, 1)).expect("utf-8"),
        format!(r#"{{"changes":[],"last":{},"more":false}}"#, u64::MAX),
        "the empty page at the top of the range"
    );
}

/// Checks that the walk loads one base per boundary it proves.
///
/// `operations.md` §3.3 step 2 prices the walk behind the listener at one
/// world reconstruction per boundary, and a reconstruction's cost is the
/// base its history read loads, which the kernel counts at its one site
/// (`Kernel::bases_loaded`). Over eight draft mints with `commits.log` torn
/// back to the second, the walk proves six boundaries, held past its `open:`
/// line, where the list's one scan is already paid: released, it loads the
/// world at the region's edge, one per boundary but the head, whose world is
/// the open's own snapshot, and the landing's floor probe — one more base
/// than the boundaries it proves.
#[test]
fn the_walk_loads_one_base_per_boundary_it_proves() {
    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let board: Vec<u64> = (0..8).map(|_| mint_a_draft(&wp, &stores).1).collect();
    drop(wp);
    let (low, head) = (board[1], board[7]);
    tear_to(dir.path(), low);
    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    let walking = format!(
        "open: commits.log covers to position {low}; walking 6 boundaries to position {head}"
    );
    wait_until("the walk's open line", || wp.lines_said().lock().contains(&walking));
    let before = engine.kernel().bases_loaded();
    FEED_WALK_HOLD.release();
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    assert_eq!(
        engine.kernel().bases_loaded() - before,
        6,
        "one base per boundary proved: the region's edge, five boundaries but the head — the \
         landing probes no floor, the feed's files being kept whole"
    );
}

/// Checks that the walk rebuilds each bare position's world once.
///
/// Where `feed-index.log` is lost, the walk thread classifies every bare
/// position from the journal behind the listener (PUB-6.45), the open
/// paying no reconstruction. An ispan of them is what a walk's landing writes,
/// and the world at one is the world below the next, so the sort carries it
/// forward as the region's walk does: the ispan costs one reconstruction a
/// position and one below its first, and the head's world is the open's
/// snapshot. Over eight draft mints with `commits.log` torn back to the
/// second, the walk lands six bare positions; with the index lost, the
/// reopen loads the floor probe's base alone and returns at once with the
/// six pending; the sort then loads six for the ispan — the seven the region's
/// walk loads for the same six, less the landing's probe — classifies each
/// position as the walk did, and says the six it will pay ahead of paying
/// them and the six it paid once done, the landing's probe one more base.
#[test]
fn a_lost_feed_index_reconstructs_each_bare_position_once() {
    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let board: Vec<u64> = (0..8).map(|_| mint_a_draft(&wp, &stores).1).collect();
    drop(wp);
    tear_to(dir.path(), board[1]);
    let wp = open_the_write_path(dir.path(), &engine);
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    drop(wp);
    // The index's records by position, the fence line skipped.
    let index_path = dir.path().join("feed-index.log");
    let index = || -> std::collections::BTreeMap<u64, serde_json::Value> {
        std::fs::read_to_string(&index_path)
            .expect("feed-index.log")
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a line is JSON"))
            .filter_map(|record| Some((record.get("at")?.as_u64()?, record.get("docs")?.clone())))
            .collect()
    };
    let walked = index();
    assert!(
        board[2..].iter().all(|at| walked.contains_key(at)),
        "the premise: the walk classified the six bare positions it landed: {walked:?}"
    );
    std::fs::remove_file(&index_path).expect("lose the index");
    let before = engine.kernel().bases_loaded();
    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(engine.kernel().bases_loaded() - before, 1, "the open pays the floor probe alone");
    assert_eq!(wp.feed_pending_set(), board[2..], "the six pend for the walk");
    FEED_WALK_HOLD.release();
    wait_until("the sort's landing", || !wp.feed_walk_pending());
    assert_eq!(
        engine.kernel().bases_loaded() - before,
        1 + 6,
        "the open's probe; the world below the ispan and one a bare position but the head — the \
         landing probes no floor, the feed's files being kept whole"
    );
    assert_eq!(index(), walked, "each position classified as the walk classified it");
    let said = wp.lines_said().lock().clone();
    let all = said.join("\n");
    // The index's coverage as the open left it: rewritten fenced below the
    // first unsorted position, at the second mint.
    let planned = format!(
        "open: feed-index.log covers to position {}: 6 bare positions are classified from the \
         journal behind the listener, 6 world reconstructions in all",
        board[1]
    );
    let found = said.iter().filter(|l| **l == planned).count();
    assert_eq!(found, 1, "the reconstructions counted ahead of paying them:\n{all}");
    let paid = "landing: feed-index.log: 6 of 6 bare positions classified from the journal, 6 \
                world reconstructions, in ";
    let found = said.iter().filter(|l| l.starts_with(paid) && l.ends_with(" ms")).count();
    assert_eq!(found, 1, "the reconstructions paid:\n{all}");
}

/// Checks that a lost index is sorted behind the listener, the open serving.
///
/// Over eight draft mints with `commits.log` torn back to the second and
/// walked, the index lost: the reopen returns at once with the six bare
/// positions pending and the four files fenced below the first of them —
/// the walk held. A page that would reach an unsorted position is refused
/// as the region's pages are, naming the set; a page whose rows all lie
/// below the first unsorted position serves with `more: true`; a page from
/// the head serves. A draft minted while the set pends takes its line in
/// `commits.log` and in no index file. Released, the walk lands: the pages
/// equal a never-lost board's, the write among them, every index file
/// covering the head and agreeing with the twins.
#[test]
fn a_lost_feed_index_is_sorted_behind_the_listener_and_pages_reaching_it_wait() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let board: Vec<u64> = (0..8).map(|_| mint_a_draft(&wp, &stores).1).collect();
    drop(wp);
    tear_to(dir.path(), board[1]);
    let wp = open_the_write_path(dir.path(), &engine);
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    let snap = engine.kernel().snapshot();
    let owner = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    let before = page_object(page_from(&wp, &owner, 0));
    drop(wp);
    std::fs::remove_file(dir.path().join("feed-index.log")).expect("lose the index");
    let log_before = std::fs::read(dir.path().join("commits.log")).expect("commits.log");

    FEED_WALK_HOLD.hold();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(wp.feed_pending_set(), board[2..], "every bare position the index lost pends");
    assert_eq!(wp.feed_pending_region(), None, "the log covers the head");
    let coverage = |name: &str| -> u64 {
        std::fs::read_to_string(dir.path().join(name))
            .expect(name)
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a line is JSON"))
            .filter_map(|r| r.get("covered").or(r.get("at"))?.as_u64())
            .max()
            .unwrap_or(0)
    };
    for name in ["feed-index.log", "feed-offsets.log", "feed-masked.log", "feed-streams.log"] {
        assert_eq!(coverage(name), board[1], "{name} is fenced below the set");
    }
    let snap = engine.kernel().snapshot();
    let owner = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    let limit = |n: usize| std::num::NonZeroUsize::new(n).expect("non-zero");
    let page = |since: u64, n: usize| {
        wp.changes(
            &owner,
            &ChangesQuery { since, limit: limit(n), under: None, drafts_only: false },
        )
    };
    let refused = |answer: ChangesAnswer| match answer {
        ChangesAnswer::Rebuilding { pending } => pending,
        other => panic!("refused, naming the set: {other:?}"),
    };
    let pending = refused(page(board[1], 1));
    assert_eq!(
        pending,
        FeedPending {
            region: None,
            unsorted: Some(Unsorted { count: 6, first: board[2], last: board[7] }),
        },
        "a page reaching the first unsorted position is refused, the set named"
    );
    refused(page(0, 3));
    let below = page_object(page(0, 2));
    assert_eq!(
        below["changes"].as_array().expect("rows").len(),
        2,
        "a page whose rows lie below the set serves"
    );
    assert_eq!(below["more"], serde_json::Value::Bool(true), "and says more follows");
    let above = page_object(page(board[7], 4));
    assert!(above["changes"].as_array().expect("rows").is_empty(), "from the head: nothing yet");

    // A write while the set pends: the log takes its line, no index file does.
    let (held_doc, held_at) = mint_a_draft(&wp, &stores);
    let log_now = std::fs::read(dir.path().join("commits.log")).expect("commits.log");
    assert!(log_now.len() > log_before.len(), "commits.log keeps appending");
    for name in ["feed-index.log", "feed-offsets.log", "feed-masked.log", "feed-streams.log"] {
        assert_eq!(coverage(name), board[1], "{name} takes no line while the set pends");
    }
    let served = served(page(board[7], 4));
    assert_eq!(served.keys().copied().collect::<Vec<_>>(), [held_at], "served from memory");

    FEED_WALK_HOLD.release();
    wait_until("the sort's landing", || !wp.feed_walk_pending());
    let after = page_object(page(0, 4096));
    let before_rows = before["changes"].as_array().expect("rows");
    let after_rows = after["changes"].as_array().expect("rows");
    assert_eq!(&after_rows[..before_rows.len()], before_rows.as_slice(), "as never lost");
    let last = after_rows.last().expect("the write");
    assert_eq!(last["at"].as_u64(), Some(held_at));
    assert_eq!(last["docs"], serde_json::json!([held_doc.to_string()]), "the write, whole");
    for name in ["feed-index.log", "feed-offsets.log", "feed-masked.log", "feed-streams.log"] {
        assert_eq!(coverage(name), held_at, "{name} covers the head after the landing");
    }
    let said = wp.lines_said().lock().clone();
    assert!(
        said.iter().any(|l| l.starts_with("landing: feed-index.log: 6 of 6 bare positions")),
        "the landing line:\n{}",
        said.join("\n")
    );
}

/// Checks that a kill mid-sort keeps the positions sorted so far.
///
/// Over the same board, the hold armed after the third position: the walk
/// sorts three and parks, each landed and appended to the index as it was
/// sorted; the write path dropped there — the stop ends the walk with
/// nothing further written, a kill's shape — and reopened with the walk
/// held, the next open pends the three left and never the three sorted,
/// pays no reconstruction itself, and the released walk lands the rest: the
/// pages equal the never-lost board's, and each position's index record
/// stands once.
#[test]
fn a_kill_mid_sort_keeps_the_positions_sorted_so_far() {
    use skep_namespace::SYSTEM_PRINCIPAL;

    let _walks = one_walk_at_a_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let board: Vec<u64> = (0..8).map(|_| mint_a_draft(&wp, &stores).1).collect();
    drop(wp);
    tear_to(dir.path(), board[1]);
    let wp = open_the_write_path(dir.path(), &engine);
    wait_until("the walk's landing", || wp.feed_pending_region().is_none());
    let snap = engine.kernel().snapshot();
    let owner = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    let before = served(page_from(&wp, &owner, 0));
    drop(wp);
    let index_path = dir.path().join("feed-index.log");
    std::fs::remove_file(&index_path).expect("lose the index");

    FEED_WALK_HOLD.hold_after_sorting(3);
    let wp = open_the_write_path(dir.path(), &engine);
    wait_until("three sorted", || wp.feed_pending_set() == board[5..]);
    let index_ats = || -> Vec<u64> {
        std::fs::read_to_string(&index_path)
            .expect("feed-index.log")
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a line is JSON"))
            .filter_map(|r| r.get("at")?.as_u64())
            .collect()
    };
    assert_eq!(
        index_ats(),
        board[..5],
        "the two recorded positions the open wrote, then each sorted position appended as it \
         was sorted"
    );
    drop(wp);
    FEED_WALK_HOLD.release();

    FEED_WALK_HOLD.hold();
    let probes = engine.kernel().bases_loaded();
    let wp = open_the_write_path(dir.path(), &engine);
    assert_eq!(engine.kernel().bases_loaded() - probes, 1, "the open pays its floor probe alone");
    assert_eq!(wp.feed_pending_set(), board[5..], "the three left pend, the three sorted do not");
    FEED_WALK_HOLD.release();
    wait_until("the sort's landing", || !wp.feed_walk_pending());
    let snap = engine.kernel().snapshot();
    let owner = FeedClass::of(snap.world(), Some(SYSTEM_PRINCIPAL));
    assert_eq!(served(page_from(&wp, &owner, 0)), before, "the pages as never lost");
    let ats = index_ats();
    let mut once = ats.clone();
    once.sort_unstable();
    once.dedup();
    assert_eq!(ats, once, "each position's record stands once: {ats:?}");
    assert_eq!(ats, board, "every position classified, the bare ones among them");
    let said = wp.lines_said().lock().clone();
    assert!(
        said.iter().any(|l| l.starts_with("landing: feed-index.log: 3 of 3 bare positions")),
        "the second open's walk lands the three left:\n{}",
        said.join("\n")
    );
}

/// MEASUREMENT (#461), run by hand: the open over a lost `feed-index.log`.
///
/// Seeds `SKEP_MEASURE_N` draft mints (256 by default — the gate re-admits
/// every ignored test, so the default is a smoke run; the figures of record
/// were taken at 4,096), a checkpoint by hand every 1,024 as the daemon's
/// cadence takes one; writes every position bare into `commits.log`, as a
/// walk's landing writes them; loses the index; and times the open — which
/// returns at once — then the walk's sort behind the listener until nothing
/// pends. Prints the figures and the lines said.
#[test]
#[ignore = "measurement - run by hand"]
fn measure_the_open_over_a_lost_feed_index() {
    let _walks = one_walk_at_a_time();
    let n: usize =
        std::env::var("SKEP_MEASURE_N").ok().and_then(|s| s.parse().ok()).unwrap_or(256);
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = fsync_engine(dir.path());
    let stores = engine.stores();
    let wp = open_the_write_path(dir.path(), &engine);
    let seeding = Instant::now();
    let mut positions = Vec::with_capacity(n);
    for i in 1..=n {
        positions.push(mint_a_draft(&wp, &stores).1);
        if i % 1024 == 0 {
            engine.kernel().checkpoint().expect("a checkpoint lands");
        }
    }
    let seeded = seeding.elapsed();
    drop(wp);
    let mut log = String::from("{\"min_since\":0}\n");
    for at in &positions {
        log.push_str(&format!("{{\"at\":{at}}}\n"));
    }
    std::fs::write(dir.path().join("commits.log"), log).expect("the bare log");
    let index = dir.path().join("feed-index.log");
    if index.exists() {
        std::fs::remove_file(&index).expect("lose the index");
    }
    let opening = Instant::now();
    let wp = open_the_write_path(dir.path(), &engine);
    let opened = opening.elapsed();
    let pending = wp.feed_pending_set().len();
    let walking = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(7_200);
    while wp.feed_walk_pending() {
        assert!(Instant::now() < deadline, "the walk lands within two hours");
        thread::sleep(Duration::from_millis(5));
    }
    let walked = walking.elapsed();
    let said = wp.lines_said().lock().clone();
    println!(
        "MEASURE after n={n} seeded={seeded:?} ({:.2} ms per commit) open={opened:?} \
         pending_at_open={pending} walk={walked:?} ({:.2} ms per position)",
        seeded.as_secs_f64() * 1000.0 / n as f64,
        walked.as_secs_f64() * 1000.0 / pending.max(1) as f64
    );
    for l in &said {
        println!("  {l}");
    }
}
