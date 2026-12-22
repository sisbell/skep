//! THE FAMILY (the Nelson way, B3-S10; the link-sets design §5.7, THE
//! REQUEST): one shot re-minting the identity of more than one private draft
//! of the caller's own — `draft`, the rendering draft, and `also`, the
//! family's other drafts — every ispan of a named draft fresh identity in the
//! member, each draft identity once across them, the address forms agreeing
//! over two homes as the body spells them, `also` outside the preimage, and
//! the re-insert count over both drafts' distinct positions.

use skep_address::{document_of, Address};
use skep_arrangement::{trunk_of, HasM5, SegmentIspan, Shot, ShotIspan, Vstream};
use skep_content::HasContent;
use skep_kernel::Kernel;
use skep_namespace::HasM3;

use crate::common::*;

/// Leave doc2 — P1's second private draft, the family's other draft —
/// holding `x`, `y` at ca2(1..2).
fn insert_xy(k: &Kernel<World>) {
    type_into(k, &doc2(), 1, b"xy").expect("doc2 holds x y");
}

/// A family shot off the edition's three: the rendering draft doc1, `also`
/// as given, the ispans as given.
fn family(also: Vec<Address>, ispans: Vec<ShotIspan>) -> Shot {
    Shot { draft: Some(doc1()), also, ..shot_off(&pdoc(), 3, ispans) }
}

#[test]
fn a_shot_naming_also_re_inserts_the_other_drafts_ispans_as_fresh_identity() {
    // The family rule's one spelling: `named_drafts` is the rendering draft
    // then each of `also`, `is_draft_native` the test over them, and the
    // ispans a shot re-inserts are the ispans of every named draft, per draft
    // through `reinserted_ispans_of`. The commit re-inserts doc2's words as it
    // re-inserts doc1's: fresh identity under the edition's own I-space, one
    // stretch apiece, so no address of either draft survives in the member
    // and the member reads every placed byte.
    let k = edition_and_draft();
    insert_xy(&k); // doc2, the family's other draft: x y at ca2(1..2)
    let shot = family(
        vec![doc2()],
        vec![from_pdoc(1, 3), from_doc1(1, 3), from_doc2(1, 2)],
    );
    assert_eq!(shot.named_drafts().collect::<Vec<_>>(), vec![doc1(), doc2()], "the rendering draft first, then `also`");
    assert!(shot.is_draft_native(&doc1()) && shot.is_draft_native(&doc2()));
    assert!(!shot.is_draft_native(&pdoc()), "the document's own I-space is no draft's");
    assert_eq!(
        shot.reinserted_ispans().cloned().collect::<Vec<_>>(),
        vec![ispan(&ca(1), 3), ispan(&ca2(1), 2)],
        "both drafts' ispans, in the order given"
    );
    assert_eq!(shot.reinserted_ispans_of(&doc1()).cloned().collect::<Vec<_>>(), vec![ispan(&ca(1), 3)]);
    assert_eq!(shot.reinserted_ispans_of(&doc2()).cloned().collect::<Vec<_>>(), vec![ispan(&ca2(1), 2)]);
    assert_eq!(shot.reinserted_ispans_of(&pdoc()).count(), 0, "a document that is no named draft has no re-inserted ispan");
    assert_eq!(shot.reinserted_values(), n(5), "both drafts' distinct positions");
    let stored = k.snapshot().world().content().len();
    let (member, _) = shoot(&k, &shot).expect("the family shot commits");
    let s = k.snapshot();
    assert_eq!(s.world().content().len() - stored, 2, "two stretches: doc1's a b c and doc2's x y, each minted once");
    assert_eq!(
        s.world().m3().next_content_address(&pdoc()),
        Some(pca(9)),
        "five fresh identities past the edition's three, nothing else minted under its chain"
    );
    assert_eq!(
        bytes_of(&s, &member),
        [b"a", b"b", b"c", b"a", b"b", b"c", b"x", b"y"].map(|b| b.to_vec()).to_vec(),
        "the member reads every placed byte"
    );
    assert_eq!(
        content_ispans_of(&s, &member),
        vec![ispan(&pca(1), 8)],
        "one ispan: the edition's own three and the two drafts' fresh identity, I-adjacent"
    );
    for placed in s.world().m5().content_ispans(&member) {
        assert_eq!(
            document_of(&placed.i_start()).map(|d| trunk_of(&d)),
            Some(pdoc()),
            "no address of either draft survives in the member"
        );
    }
    assert_eq!(bytes_of(&s, &doc1()), [b"a", b"b", b"c"].map(|b| b.to_vec()).to_vec(), "doc1 untouched");
    assert_eq!(bytes_of(&s, &doc2()), [b"x", b"y"].map(|b| b.to_vec()).to_vec(), "doc2 untouched");
}

/// THE GROUPING: `reinserted_ispans_by_draft` is the named drafts in order,
/// each once — two entries projecting to one document one draft, at its
/// first place — each with exactly `reinserted_ispans_of` of it, the groups
/// together holding every re-inserted ispan once; and over 4,097 named drafts
/// and 4,096 ispans, every ispan of the last draft's identity, it answers in
/// one pass, inside the house's two seconds, where asking each draft for its
/// ispans would test every named draft per ispan per draft.
#[test]
fn the_reinserted_ispans_group_by_named_draft_in_one_pass() {
    let doc1_member = a(&[1, 0, 1, 0, 1, 1]);
    assert_eq!(trunk_of(&doc1_member), doc1(), "the premise: a member address under doc1 projects to doc1");
    let shot = family(
        vec![doc2(), doc1_member],
        vec![
            from_doc2(1, 2),
            from_pdoc(1, 3),
            from_doc1(1, 3),
            from_doc2(2, 1),
        ],
    );
    let groups = shot.reinserted_ispans_by_draft();
    assert_eq!(
        groups.iter().map(|(draft, _)| draft.clone()).collect::<Vec<_>>(),
        vec![doc1(), doc2()],
        "the rendering draft first, then `also`; doc1 once though named twice"
    );
    for (draft, ispans) in &groups {
        assert_eq!(
            *ispans,
            shot.reinserted_ispans_of(draft).collect::<Vec<_>>(),
            "{draft}: the ispans of its identity, in the order given"
        );
    }
    assert_eq!(
        groups.iter().map(|(_, ispans)| ispans.len()).sum::<usize>(),
        shot.reinserted_ispans().count(),
        "every re-inserted ispan in exactly one group"
    );
    // 4,096 `also` drafts beside doc1, and 4,096 ispans of the last one's.
    let also: Vec<Address> = (0..4096u32).map(|k| a(&[1, 0, 2, 0, 1 + k])).collect();
    let last = also.last().cloned().expect("the drafts");
    let ispans: Vec<ShotIspan> = (0..4096u32).map(|k| shot_ispan(&last, &a(&[1, 0, 2, 0, 4096, 0, 1, 1 + k]), 1)).collect();
    let wide = Shot { draft: Some(doc1()), also, ..birth_shot(ispans) };
    let started = std::time::Instant::now();
    let groups = wide.reinserted_ispans_by_draft();
    let elapsed = started.elapsed();
    assert_eq!(groups.len(), 4097, "every named draft once");
    assert_eq!(
        groups.last().map(|(draft, ispans)| (draft.clone(), ispans.len())),
        Some((last, 4096)),
        "every ispan in the last draft's group"
    );
    assert!(groups[..4096].iter().all(|(_, ispans)| ispans.is_empty()), "no ispan of any other draft's identity");
    assert!(elapsed < std::time::Duration::from_secs(2), "one pass over 4,097 drafts and 4,096 ispans: {elapsed:?}");
}

#[test]
fn an_identity_two_named_drafts_share_is_minted_once_and_placed_by_reference_after() {
    // The alternative holds the staging draft's words BY IDENTITY (a
    // placement by identity into doc2 of doc1's `b c`) and words of its own.
    // A shot rendering doc1's `a b c` and then the alternative's `b c` names
    // doc1's identity twice: EACH DRAFT IDENTITY ONCE PER SHOT holds across
    // the family — minted at the first ispan, placed by reference at the
    // second — and doc2's own `x` is minted once beside it.
    let k = edition_and_draft();
    let vs = Vstream::new(&k);
    vs.reinstate(P1, &doc2(), vp(1, 1), &[from_doc1(2, 2)], now(&k))
        .expect("doc2 holds doc1's b c by identity");
    type_into(&k, &doc2(), 3, b"x").expect("doc2 holds x of its own at ca2(1)");
    let shot = family(
        vec![doc2()],
        vec![
            from_pdoc(1, 3),
            from_doc1(1, 3),
            from_doc1(2, 2), // the alternative's copy: the same identity
            from_doc2(1, 1),
        ],
    );
    assert_eq!(shot.reinserted_values(), n(4), "a b c once, and x: the shared identity counted once");
    let stored = k.snapshot().world().content().len();
    let (member, _) = shoot(&k, &shot).expect("the family shot commits");
    let s = k.snapshot();
    assert_eq!(s.world().content().len() - stored, 2, "two stretches: a b c, and x — the shared b c written once");
    assert_eq!(s.world().m3().next_content_address(&pdoc()), Some(pca(8)));
    assert_eq!(
        content_ispans_of(&s, &member),
        vec![ispan(&pca(1), 6), ispan(&pca(5), 3)],
        "the fresh a b c merged with the edition's own; then b c by reference to it and x, I-adjacent, as one ispan"
    );
    assert_eq!(
        bytes_of(&s, &member),
        [b"a", b"b", b"c", b"a", b"b", b"c", b"b", b"c", b"x"].map(|b| b.to_vec()).to_vec()
    );
}

#[test]
fn the_address_forms_agree_as_the_body_spells_them_over_two_homes() {
    // l6-A4 over the family: the request names the edition's own `a`, doc2's
    // `x y`, a window onto the sub-account's draft and doc1's `a b`; the
    // member holds the two drafts' text at fresh addresses under the
    // edition's own I-space. Spelled — a value ispan by its values, a window
    // by its ispan — the two sides read alike, the window in the same V-place.
    let k = edition_and_draft();
    insert_xy(&k);
    let (w, _) = type_as(&k, P3, &subdoc(), 1, b"w").expect("the sub-account's draft holds w");
    let shot = family(
        vec![doc2()],
        vec![
            from_pdoc(1, 1),
            from_doc2(1, 2),
            shot_ispan(&subdoc(), &w, 1),
            from_doc1(1, 2),
        ],
    );
    let requested = shot.address_form(&pdoc());
    let anyone = |_: &World, _: &Address| true;
    let (member, _) = shoot_under(&k, &shot, &anyone).expect("the shot commits");
    let s = k.snapshot();
    let (m5, content) = (s.world().m5(), s.world().content());
    assert!(m5.shot_terms(&member).is_some(), "the member carries its terms");
    let at_member = m5.address_form_of(&member);
    assert_eq!(requested.len(), 4, "{requested:?}");
    assert_eq!(at_member.len(), 4, "{at_member:?}");
    assert_eq!(requested[1], SegmentIspan::Value(ispan(&ca2(1), 2)), "doc2's ispan is a value ispan of the request");
    assert_eq!(at_member[1], SegmentIspan::Value(ispan(&pca(4), 2)), "and fresh identity at the member");
    assert_eq!(requested[3], SegmentIspan::Value(ispan(&ca(1), 2)));
    assert_eq!(at_member[3], SegmentIspan::Value(ispan(&pca(6), 2)));
    let spelled_at_member = spelled(&at_member, content);
    assert_eq!(spelled(&requested, content), spelled_at_member, "spelled, the two sides agree");
    assert_eq!(
        spelled_at_member,
        vec![
            Spelled::Value(b"a".to_vec()),
            Spelled::Value(b"x".to_vec()),
            Spelled::Value(b"y".to_vec()),
            Spelled::Window(ispan(&w, 1)),
            Spelled::Value(b"a".to_vec()),
            Spelled::Value(b"b".to_vec()),
        ]
    );
}

#[test]
fn also_lies_outside_the_preimage_the_body_differing_only_where_ispans_became_values() {
    // The body spells the member and names no draft: a shot WITH `also`
    // differs from the same shot WITHOUT it exactly in the ispans that became
    // values — doc2's ispan a value stretch here, a window there — and a shot
    // naming no draft at all makes a window of both drafts' ispans. Request
    // arithmetic, reading no world.
    let with = family(
        vec![doc2()],
        vec![
            from_pdoc(1, 1),
            from_doc1(1, 2),
            from_doc2(1, 2),
            from_doc1(3, 1),
        ],
    );
    let without = Shot { also: vec![], ..with.clone() };
    let (f_with, f_without) = (with.address_form(&pdoc()), without.address_form(&pdoc()));
    assert_eq!((f_with.len(), f_without.len()), (4, 4));
    for (k, (a, b)) in f_with.iter().zip(&f_without).enumerate() {
        if k == 2 {
            assert_eq!(a, &SegmentIspan::Value(ispan(&ca2(1), 2)), "doc2's ispan: a value with `also`");
            assert_eq!(b, &SegmentIspan::Window(ispan(&ca2(1), 2)), "a window without it");
        } else {
            assert_eq!(a, b, "every other segment the same: {k}");
        }
    }
    let draftless = Shot { draft: None, also: vec![], ..with.clone() };
    assert!(
        draftless.address_form(&pdoc())[1..].iter().all(|s| matches!(s, SegmentIspan::Window(_))),
        "with no draft named, both drafts' ispans are windows"
    );
    assert_eq!(draftless.reinserted_values(), n(0));
}

#[test]
fn the_reinsert_count_is_the_distinct_positions_over_every_named_draft() {
    // `reinserted_values` merges each ispan's I-extent: a position two ispans
    // name counts once, and the same ordinals on two drafts' chains are two
    // addresses, so each draft's positions count on their own.
    let shot = family(
        vec![doc2()],
        vec![
            from_doc1(1, 3),
            from_doc1(2, 2),
            from_doc2(1, 2),
            from_doc2(2, 2),
            from_doc2(1, 1),
        ],
    );
    assert_eq!(shot.reinserted_values(), n(6), "doc1's three and doc2's three, overlaps counted once");
    let same_ordinals = family(vec![doc2()], vec![from_doc1(1, 2), from_doc2(1, 2)]);
    assert_eq!(same_ordinals.reinserted_values(), n(4), "the same ordinals on two chains are distinct addresses");
    let one_draft = Shot { also: vec![], ..shot.clone() };
    assert_eq!(one_draft.reinserted_values(), n(3), "without `also`, doc2's ispans are windows and count nothing");
}
