//! The publish shot (PUB round 2, lane 3.2), through the op.
//!
//! The member it appends from the client's ispans, the windows it keeps, the
//! deposits it carries, the birth extent and terms it records, the values it
//! re-inserts and where they land, past a key off a draft ispan's chain, its
//! address form on both sides, and the draft whose base it moves, judged as
//! the document it projects to.

use skep_address::{Address, SpanSet};
use skep_arrangement::{
    head_lock_key, reading_surface, seat_link, stage_publish, trunk_head, Base, Deposit, DraftBase,
    HasM5, M5State, MintedIspan, PublishError, Ispan, SegmentIspan, Shot, ShotIspan, ShotStretch,
    ShotTerms, VSpec, Vstream,
};
use skep_content::{ContentStore, HasContent};
use skep_namespace::{HasM3, M3State, PrincipalId};

use crate::common::*;

/// The addresses a document's content ispans start at, in V-order — what "no
/// address of the draft" is asserted over.
fn ispan_starts(m5: &M5State, doc: &Address) -> Vec<Address> {
    m5.content_ispans(doc).map(|r| r.i_start().clone()).collect()
}

/// One item of a shot's signed body as it spells the address form: a
/// position of a VALUE ispan by its value, and a WINDOW by its ispan — so the
/// ispans a value stretch was named by, and the addresses they name, are
/// spelled by nothing, and consecutive value ispans read as the ONE stretch
/// the body's segments make of them.
#[derive(Debug, PartialEq)]
enum Spelled {
    Value(Vec<u8>),
    Window(Ispan),
}

/// `form` as the signed body spells it, each value ispan's values read off
/// `content`.
fn spelled(form: &[SegmentIspan], content: &ContentStore) -> Vec<Spelled> {
    let mut out = Vec::new();
    for segment_ispan in form {
        match segment_ispan {
            SegmentIspan::Value(ispan) => out.extend(ispan.addrs().map(|a| {
                let value = content
                    .value_at(a.tumbler())
                    .expect("a value ispan's position holds a value");
                Spelled::Value(value.as_bytes().to_vec())
            })),
            SegmentIspan::Window(ispan) => out.push(Spelled::Window(ispan.clone())),
        }
    }
    out
}

#[test]
fn a_shot_appends_the_next_trunk_member_from_the_clients_ispans() {
    // PUB-2.33/2.37/2.40/2.41: the ordinary shot. The staging draft (doc1)
    // holds the edition's three positions by `copy` (PUB-2.27) and two
    // draft-native bytes; the client supplies that whole arrangement as
    // ispans; the member born is the trunk's first, holding the edition's own
    // addresses by reference and the draft-native text as FRESH identity
    // under the edition's own I-space — no address of the draft survives.
    let k = mem_kernel();
    let vs = deposit_abc(&k);
    vs.copy(P1, &doc1(), vp(1, 1), &[VSpec { source: pdoc(), span: vspan(1, 1, 3) }], now(&k))
        .expect("the staging copy shares identity");
    vs.insert(P1, &doc1(), vp(1, 4), vec![val(b"d"), val(b"e")], Deposit::Undeclared, now(&k))
        .expect("the stager types");
    // A home link seated in the base: the shot places content alone, so it
    // stays the base's (CL-OWN, PUB-2.12) and the member is born with an
    // empty link subspace.
    seat_link(&k, &pdoc(), &a(&[1, 0, 1, 0, nth_doc(3), 0, 2, 1]))
        .expect("a home link seats into the edition");
    let readable = readable_by(PrincipalId(1));
    let shot = Shot {
        base: Some(base(&pdoc(), 3)),
        draft: Some(doc1()),
        also: vec![],
        keep_base: false,
        ispans: vec![shot_ispan(&pdoc(), &pca(1), 3), shot_ispan(&doc1(), &ca(1), 2)],
        stretches: Vec::new(),
    };
    let before = k.current_seq();
    let (member, seq) = vs.publish(P1, &pdoc(), &shot, &readable).expect("the shot commits");
    assert_eq!(member, vdoc(), "the chain's first member");
    assert_eq!(seq, k.current_seq(), "one commit");
    assert!(seq > before);
    let s = k.snapshot();
    let m5 = s.world().m5();
    assert!(s.world().m3().published(&member), "born published (PUB-2.5)");
    assert_eq!(m5.content_count(&member), n(5));
    assert_eq!(m5.link_count(&member), n(0), "the shot places content alone");
    assert_eq!(m5.link_count(&pdoc()), n(1), "the base keeps its link");
    // The re-inserted text continues the edition's own content chain, so it
    // coalesces with the by-reference ispan: ONE ispan under pdoc.
    assert_eq!(
        m5.content_ispans(&member).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![Ispan::new(pca(1), n(5)).expect("an ispan")]
    );
    assert_eq!(read_v(&s, &member, 4), b"d".to_vec());
    assert_eq!(read_v(&s, &member, 5), b"e".to_vec());
    assert!(
        ispan_starts(m5, &member).iter().all(|a| skep_arrangement::trunk_of(
            &skep_address::document_of(a).expect("an element")
        ) == pdoc()),
        "nothing in the member resolves through the draft (PUB-2.41)"
    );
    // The fresh identities are R-recorded for the member (J1★), as COPY's
    // by-reference placements are — read the way FINDDOCSCONTAINING reads R
    // (§9): `docs_ever_containing` is the overlap SUPERSET, and it admits an
    // ADJACENT recorded span — the edition's and the draft's `[pca1, pca4)`
    // touches the fresh `[pca4, pca6)` — so the member is asserted a
    // candidate rather than the only one, and the present-containment
    // narrowing `project` picks it out alone: neither the edition's pre-chain
    // arrangement nor the draft arranges a fresh address.
    let fresh = SpanSet::singleton(Ispan::new(pca(4), n(2)).expect("an ispan").iextent());
    let candidates = m5.docs_ever_containing(&fresh);
    assert!(candidates.contains(&member), "the member placed the fresh ispan: {candidates:?}");
    assert!(!m5.project(&member, &fresh).is_empty(), "the member arranges the fresh ispan");
    assert!(m5.project(&pdoc(), &fresh).is_empty(), "the pre-chain arrangement holds no fresh address");
    assert!(m5.project(&doc1(), &fresh).is_empty(), "nor does the draft");
    // Head-float: the bare address now answers the member; the draft and the
    // edition's own arrangement are what they were.
    assert_eq!(trunk_head(s.world().m3(), &pdoc()), Some(member.clone()));
    assert_eq!(reading_surface(s.world().m3(), &pdoc()), member);
    assert_eq!(m5.content_count(&pdoc()), n(3));
    assert_eq!(m5.content_count(&doc1()), n(5));
}

#[test]
fn a_shot_places_the_ispans_the_client_rendered_not_what_the_draft_holds_at_commit() {
    // PUB-8.1: the member's arrangement comes from the CLIENT-SUPPLIED ispans
    // "and from nothing any draft holds at commit" — draft-native bytes are
    // read at the draft's addresses, "a byte read, never an arrangement
    // read". So a draft edited between the render and the shot changes
    // nothing the shot places: the client rendered `a b c`, the stager then
    // un-arranged `b`, and the member is still born `a b c`, `b` re-inserted
    // from the bytes the permascroll keeps (P0). Judged against what the
    // draft arranges at commit — for existence or for the re-insert — the
    // shot would be refused `DanglingSource`, or born `a c`.
    let k = mem_kernel();
    let vs = deposit_abc(&k); // pdoc: a b c, memberless
    insert_abc(&k); // the draft doc1: a b c at ca(1..3)
    vs.delete(P1, &doc1(), vp(1, 2), n(1), now(&k))
        .expect("the stager un-arranges b after the render");
    let (member, _) = vs
        .publish(
            P1,
            &pdoc(),
            &Shot {
                base: Some(base(&pdoc(), 3)),
                draft: Some(doc1()),
                also: vec![],
                keep_base: false,
                ispans: vec![shot_ispan(&doc1(), &ca(1), 3)],
                stretches: Vec::new(),
            },
            &readable_by(PrincipalId(1)),
        )
        .expect("the shot places what the client rendered");
    let s = k.snapshot();
    let got: Vec<Vec<u8>> = (1..=3).map(|i| read_v(&s, &member, i)).collect();
    assert_eq!(got, vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
    assert_eq!(s.world().m5().content_count(&member), n(3));
    assert_eq!(
        s.world().m5().content_count(&doc1()),
        n(2),
        "the draft stays as its stager left it"
    );
}

#[test]
fn a_window_stays_a_window_and_a_daughter_lands_under_its_base() {
    // PUB-2.40 (c), PUB-2.39/2.44/2.55: an ispan onto ANOTHER document stays a
    // window answering its origin; two shots staged off one head both
    // commit, the first advancing the trunk and the second landing as the
    // head's DAUGHTER in the nested form — and the bare address floats to
    // the trunk alone (PUB-2.53).
    let k = mem_kernel();
    let vs = deposit_abc(&k);
    let readable = readable_by(PrincipalId(1));
    let (member1, _) = vs
        .publish(
            P1,
            &pdoc(),
            &Shot { base: Some(base(&pdoc(), 3)), draft: None, also: vec![], keep_base: false, ispans: vec![shot_ispan(&pdoc(), &pca(1), 3)], stretches: Vec::new() },
            &readable,
        )
        .expect("the first member");
    assert_eq!(member1, vdoc());
    // The window's origin: doc2, P1's own private draft (readable to P1).
    vs.insert(P1, &doc2(), vp(1, 1), vec![val(b"w")], Deposit::Undeclared, now(&k)).expect("doc2 holds a byte");
    let w = a(&[1, 0, 1, 0, nth_doc(2), 0, 1, 1]);
    let staged = |member: &Address| Shot {
        base: Some(base(member, 3)),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![shot_ispan(&pdoc(), &pca(1), 3), shot_ispan(&doc2(), &w, 1)],
        stretches: Vec::new(),
    };
    // Shot A off the head member1 → the trunk's next member.
    let (member2, _) = vs.publish(P1, &pdoc(), &staged(&member1), &readable).expect("A commits");
    assert_eq!(member2, a(&[1, 0, 1, 0, nth_doc(3), 2]));
    // Shot B, ALSO staged off member1, after A landed → member1's daughter,
    // and no refusal (PUB-2.38: the gesture never fails for want of a base).
    let (daughter, _) = vs.publish(P1, &pdoc(), &staged(&member1), &readable).expect("B commits");
    assert_eq!(daughter, a(&[1, 0, 1, 0, nth_doc(3), 1, 1]), "the nested form (PUB-2.55)");
    let s = k.snapshot();
    let m5 = s.world().m5();
    for member in [&member2, &daughter] {
        assert_eq!(m5.content_count(member), n(4));
        assert_eq!(m5.point(member, &vp(1, 4)), Some(w.clone()), "the window answers doc2");
        assert_eq!(read_v(&s, member, 4), b"w".to_vec());
    }
    // The bare address floats to the trunk head; the daughter is reached by
    // its own address alone; every version address answers itself.
    assert_eq!(reading_surface(s.world().m3(), &pdoc()), member2);
    assert_eq!(trunk_head(s.world().m3(), &daughter), Some(member2.clone()));
    assert_eq!(reading_surface(s.world().m3(), &daughter), daughter);
    assert_eq!(reading_surface(s.world().m3(), &member1), member1);
    // And a member is itself a base: a shot off the daughter nests again.
    let (granddaughter, _) = vs
        .publish(P1, &pdoc(), &staged(&daughter), &readable)
        .expect("nests again");
    assert_eq!(granddaughter, a(&[1, 0, 1, 0, nth_doc(3), 1, 1, 1]));
    // A shot may name a member as `doc`: it is the document's shot.
    let (member3, _) = vs
        .publish(P1, &member2, &staged(&member2), &readable)
        .expect("named by a member");
    assert_eq!(member3, a(&[1, 0, 1, 0, nth_doc(3), 3]));
}

#[test]
fn a_declared_deposit_in_the_staging_interval_is_carried_by_the_shot() {
    // PUB-2.42/2.43/2.45 (F22): a declared deposit lands at the HEAD's fresh
    // position while a draft is staged from it; the shot supplies the whole
    // rendered arrangement with the extent the copy took, and the composite
    // APPENDS the deposit the render post-dates — no positional apply,
    // nothing lost.
    let k = mem_kernel();
    let vs = deposit_abc(&k);
    let readable = readable_by(PrincipalId(1));
    let (member1, _) = vs
        .publish(
            P1,
            &pdoc(),
            &Shot { base: Some(base(&pdoc(), 3)), draft: None, also: vec![], keep_base: false, ispans: vec![shot_ispan(&pdoc(), &pca(1), 3)], stretches: Vec::new() },
            &readable,
        )
        .expect("the head");
    // The stager copies the head's three positions and drops the middle one.
    vs.copy(P1, &doc1(), vp(1, 1), &[VSpec { source: member1.clone(), span: vspan(1, 1, 3) }], now(&k))
        .expect("staged");
    vs.delete(P1, &doc1(), vp(1, 2), n(1), now(&k)).expect("the stager un-arranges b");
    // The interval's deposit: into the BARE address, landing in the head.
    let (start, _) = vs
        .insert(P1, &pdoc(), vp(1, 4), vec![val(b"z")], declared(), now(&k))
        .expect("a deposit at the head's fresh position");
    assert_eq!(start, pca(4), "minted under the document's own content chain");
    assert_eq!(k.snapshot().world().m5().content_count(&member1), n(4), "it landed in the HEAD (PUB-2.66)");
    assert_eq!(k.snapshot().world().m5().content_count(&pdoc()), n(3), "not in the pre-chain arrangement");
    // The shot: the client's rendering (a, c) with the extent its copy took.
    let (member2, _) = vs
        .publish(
            P1,
            &pdoc(),
            &Shot {
                base: Some(base(&member1, 3)),
                draft: None,
                also: vec![],
                keep_base: false,
                ispans: vec![shot_ispan(&pdoc(), &pca(1), 1), shot_ispan(&pdoc(), &pca(3), 1)],
                stretches: Vec::new(),
            },
            &readable,
        )
        .expect("the shot commits");
    let s = k.snapshot();
    let got: Vec<Vec<u8>> = (1..=3).map(|i| read_v(&s, &member2, i)).collect();
    assert_eq!(got, vec![b"a".to_vec(), b"c".to_vec(), b"z".to_vec()], "the delta, then the deposit");
    assert_eq!(s.world().m5().content_count(&member2), n(3));
    // A pinned base never grows, so a daughter shot with the full extent
    // carries nothing extra; an extent one past the base's count is refused.
    let daughter_shot = Shot {
        base: Some(base(&member1, 4)),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![shot_ispan(&pdoc(), &pca(1), 4)],
        stretches: Vec::new(),
    };
    let (daughter, _) = vs.publish(P1, &pdoc(), &daughter_shot, &readable).expect("a daughter");
    assert_eq!(daughter, a(&[1, 0, 1, 0, nth_doc(3), 1, 1]));
    assert_eq!(k.snapshot().world().m5().content_count(&daughter), n(4));
    assert!(matches!(
        rejected(vs.publish(
            P1,
            &pdoc(),
            &Shot { base: Some(base(&member1, 5)), draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() },
            &readable
        )),
        PublishError::BaseExtentTooLarge
    ));
}

#[test]
fn the_birth_shape_carries_no_tail_and_a_memberless_base_carries_its_deposits() {
    // PUB-2.34 against PUB-2.42/2.66: the base absent and the base naming the
    // memberless document itself are ONE destination — the chain's first
    // member — and not one arrangement. A deposit lands in the memberless
    // edition after the client's render took its three positions. A birth
    // shot naming the document as its base carries it; one with no base has
    // no extent and so no tail, and leaves the deposit in the pre-chain
    // arrangement the member supersedes, where no reader of the bare address
    // sees it.
    let birth = |base_named: Option<Base>| {
        let k = mem_kernel();
        let vs = deposit_abc(&k); // pdoc: a b c, memberless
        vs.insert(P1, &pdoc(), vp(1, 4), vec![val(b"z")], declared(), now(&k))
            .expect("a deposit into the memberless edition, after the render");
        let (member, _) = vs
            .publish(
                P1,
                &pdoc(),
                &Shot { base: base_named, draft: None, also: vec![], keep_base: false, ispans: vec![shot_ispan(&pdoc(), &pca(1), 3)], stretches: Vec::new() },
                &readable_by(PrincipalId(1)),
            )
            .expect("the birth shot commits");
        assert_eq!(member, vdoc(), "the chain's first member, either way");
        let s = k.snapshot();
        assert_eq!(reading_surface(s.world().m3(), &pdoc()), member, "readers float to it");
        assert_eq!(
            s.world().m5().content_count(&pdoc()),
            n(4),
            "the pre-chain arrangement keeps the deposit either way"
        );
        s.world().m5().content_count(&member)
    };
    assert_eq!(birth(Some(base(&pdoc(), 3))), n(4), "the memberless base carries the deposit");
    assert_eq!(birth(None), n(3), "the birth shape carries no tail");
}

#[test]
fn the_birth_extent_of_a_shot_born_version_counts_its_whole_placement_and_no_later_deposit() {
    // BIRTH★ through the ops (PUB-3.19, RES-276): the extent the doc-metadata
    // read serves for `D.1` is the count its MINTING commit left, and the
    // fold knows that count only because the shot journals the member's
    // whole arrangement — the ispans by reference, the draft's re-inserted text
    // and the base's carried tail — as ONE placement, the record that mints
    // it. A shot that staged any family as a placement of its own would note
    // as the birth only what its minting record carries, while every content
    // read and R answered as they do now; this read alone sees it.
    let k = mem_kernel();
    let vs = deposit_abc(&k); // pdoc: a b c at pca(1..3), memberless
    insert_abc(&k); // the staging draft doc1: a b c at ca(1..3)
    vs.insert(P1, &pdoc(), vp(1, 4), vec![val(b"z")], declared(), now(&k))
        .expect("a deposit into the memberless edition, after the render took three");
    let (member, _) = vs
        .publish(
            P1,
            &pdoc(),
            &Shot {
                base: Some(base(&pdoc(), 3)),
                draft: Some(doc1()),
                also: vec![],
                keep_base: false,
                ispans: vec![shot_ispan(&pdoc(), &pca(1), 3), shot_ispan(&doc1(), &ca(1), 1)],
                stretches: Vec::new(),
            },
            &readable_by(PrincipalId(1)),
        )
        .expect("the birth version");
    assert_eq!(member, vdoc(), "the chain's first member");
    {
        let s = k.snapshot();
        let m5 = s.world().m5();
        // a b c by reference, the draft's a re-inserted at pca(5), z carried
        // from pca(4): three families, none I-adjacent to the next.
        assert_eq!(m5.content_ispan_count(&member), 3, "the fixture places three families");
        assert_eq!(m5.content_count(&member), n(5));
        assert_eq!(m5.birth_extent(&member), Some(&n(5)), "born with all five");
        // Minted off its memberless document as its base, the birth version
        // carries that base and its extent — the birth bit is the birth
        // SHAPE's, not every birth version's — and a `placed` short of its
        // birth extent by the tail it carried. The base recorded is the
        // document the request named, which the member's address `D.1`
        // does not spell.
        assert_eq!(
            m5.shot_terms(&member),
            Some(&ShotTerms {
                placed: n(4),
                base_extent: Some(n(3)),
                base: Some(pdoc()),
                stretches: Vec::new(),
                chain_depth: 0,
            }),
            "the client placed four; the fifth is the carried deposit"
        );
    }
    // A deposit into the head grows the member and not its birth.
    vs.insert(P1, &pdoc(), vp(1, 6), vec![val(b"y")], declared(), now(&k))
        .expect("a deposit landing in the head D.1");
    let s = k.snapshot();
    assert_eq!(s.world().m5().content_count(&member), n(6));
    assert_eq!(
        s.world().m5().birth_extent(&member),
        Some(&n(5)),
        "the deposit is no part of the birth"
    );
}

#[test]
fn a_birth_version_the_shot_minted_empty_is_noted_at_zero_and_carries_its_terms() {
    // BIRTH★ through the shot (D25's (c′)): the shot journals its placing
    // record for every member it mints, an empty placement included — the
    // record carries the shot's terms, which exist whatever the placement
    // holds — so a birth version born empty is noted at zero by its own
    // mint, and its first deposit, which notes nothing, grows the count
    // alone. The terms are read off the member: the count zero, and no base
    // and no base extent — the birth bit.
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    let (member, _) = vs
        .publish(
            P1,
            &pdoc(),
            &Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() },
            &readable_by(PrincipalId(1)),
        )
        .expect("an empty birth version, in the birth shape");
    assert_eq!(member, vdoc(), "the chain's first member");
    {
        let s = k.snapshot();
        assert_eq!(s.world().m5().birth_extent(&member), Some(&n(0)), "noted at zero by the mint");
        assert_eq!(
            s.world().m5().shot_terms(&member),
            Some(&ShotTerms { placed: n(0), base_extent: None, base: None, stretches: Vec::new(), chain_depth: 0 }),
            "the terms: nothing placed, no base — the birth bit"
        );
    }
    vs.insert(P1, &pdoc(), vp(1, 1), vec![val(b"z")], declared(), now(&k))
        .expect("a deposit landing in the head the shot minted");
    let s = k.snapshot();
    assert_eq!(s.world().m5().content_count(&member), n(1), "the head took the deposit");
    assert_eq!(
        s.world().m5().birth_extent(&member),
        Some(&n(0)),
        "born empty, whatever it took since"
    );
}

#[test]
fn the_address_form_of_a_request_is_the_address_form_read_at_the_member() {
    // l6-A4 = r6-4 on both sides of the commit: `Shot::address_form` for the
    // request and `M5State::address_form_of` for the member it minted agree
    // as the signed body spells them — every window the same ispan, and the
    // positions spelled by value the same values in the same places; this
    // fixture's value ispans fall on the same boundaries on both sides, so they
    // are compared pair by pair, class and width with them — over a shot
    // holding all three families with the two seams the member's ispan-list
    // erases: two I-ADJACENT WINDOWS the placement merges into one, and the
    // base's CARRIED TAIL merged into the client's last own-origin ispan, which
    // the member side CLIPS back at `placed`. And the terms the member carries
    // are the request's: `placed` the ispans' Σ width, `base` and `base_extent`
    // the base's.
    let k = mem_kernel();
    let vs = deposit_abc(&k); // pdoc: a b c at pca(1..3), memberless
    insert_abc(&k); // the staging draft doc1: a b c at ca(1..3)
    vs.insert(P1, &doc2(), vp(1, 1), vec![val(b"d"), val(b"e")], Deposit::Undeclared, now(&k))
        .expect("doc2, the window's source: d e at its first two addresses");
    let doc2_ca = |ordinal: u32| a(&[1, 0, 1, 0, nth_doc(2), 0, 1, ordinal]);
    // Two windows onto doc2, adjacent; the draft's `a` re-inserted; the
    // edition's own `a b` by reference — with the base taken at two, so `c`
    // is the carried tail, I-adjacent to that last ispan.
    let shot = Shot {
        base: Some(base(&pdoc(), 2)),
        draft: Some(doc1()),
        also: vec![],
        keep_base: false,
        ispans: vec![
            shot_ispan(&doc2(), &doc2_ca(1), 1),
            shot_ispan(&doc2(), &doc2_ca(2), 1),
            shot_ispan(&doc1(), &ca(1), 1),
            shot_ispan(&pdoc(), &pca(1), 2),
        ],
        stretches: Vec::new(),
    };
    let requested = shot.address_form(&pdoc());
    assert_eq!(
        shot.address_form(&vdoc()),
        requested,
        "named by a member of the chain, the form is the document's (PUB-2.15)"
    );
    let (member, _) = vs
        .publish(P1, &pdoc(), &shot, &readable_by(PrincipalId(1)))
        .expect("the shot commits");
    assert_eq!(member, vdoc());
    let s = k.snapshot();
    let (m5, content) = (s.world().m5(), s.world().content());
    let terms = m5.shot_terms(&member).expect("the shot's member carries its terms");
    assert_eq!(*terms, ShotTerms { placed: n(5), base_extent: Some(n(2)), base: Some(pdoc()), stretches: Vec::new(), chain_depth: 0 });
    // The member: [doc2 d e][pdoc a′ (fresh)][pdoc a b c] — the tail merged
    // into the last own ispan, so three ispans where the client named four.
    assert_eq!(m5.content_ispan_count(&member), 3);
    assert_eq!(m5.content_count(&member), n(6));
    let at_member = m5.address_form_of(&member);
    let values_of = |segment_ispan: &SegmentIspan| -> Vec<Vec<u8>> {
        segment_ispan
            .ispan()
            .addrs()
            .map(|a| content.value_at(a.tumbler()).expect("a placed value").as_bytes().to_vec())
            .collect()
    };
    assert_eq!(requested.len(), 3, "the two windows merged, then two value ispans");
    assert_eq!(at_member.len(), 3, "read back the same, the last clipped at `placed`");
    for (r, m) in requested.iter().zip(&at_member) {
        match (r, m) {
            (SegmentIspan::Window(x), SegmentIspan::Window(y)) => {
                assert_eq!(x, y, "a window is the same ispan on both sides")
            }
            (SegmentIspan::Value(x), SegmentIspan::Value(y)) => {
                assert_eq!(x.width(), y.width(), "a value ispan keeps its width");
                assert_eq!(values_of(r), values_of(m), "…and spells the same values");
            }
            other => panic!("the classes differ: {other:?}"),
        }
    }
    assert!(
        matches!(&at_member[0], SegmentIspan::Window(w) if *w.i_start() == doc2_ca(1) && *w.width() == n(2)),
        "the merged window: {at_member:?}"
    );
    assert!(
        matches!(&at_member[2], SegmentIspan::Value(v) if *v.i_start() == pca(1) && *v.width() == n(2)),
        "the last own ispan clipped from three to the two the client placed: {at_member:?}"
    );
    // The positions read are the member's own terms': a document no shot
    // minted carries none, and answers nothing.
    assert!(m5.address_form_of(&doc2()).is_empty());
    assert!(m5.address_form_of(&pdoc()).is_empty(), "the trunk answers its own terms, never its head's");
}

#[test]
fn the_address_forms_agree_as_the_body_spells_them_where_their_ispans_do_not() {
    // l6-A4: the two sides of the address form agree AS THE SIGNED BODY
    // SPELLS THEM, and not ispan for ispan. The request names the edition's own
    // `a` and `b` as two ispans and the draft's `a b` at the draft's addresses;
    // the member holds the first two as ONE ispan and the draft's text at FRESH
    // addresses under the edition's own I-space. Spelled — a value ispan by
    // its values, a window by its ispan — the two read alike, the window in the
    // same V-place between them.
    let k = mem_kernel();
    let vs = deposit_abc(&k); // pdoc: a b c at pca(1..3), memberless
    insert_abc(&k); // the staging draft doc1: a b c at ca(1..3)
    vs.insert(P1, &doc2(), vp(1, 1), vec![val(b"w")], Deposit::Undeclared, now(&k))
        .expect("doc2, the window's source, holds w");
    let w = a(&[1, 0, 1, 0, nth_doc(2), 0, 1, 1]);
    let shot = Shot {
        base: Some(base(&pdoc(), 3)),
        draft: Some(doc1()),
        also: vec![],
        keep_base: false,
        ispans: vec![
            shot_ispan(&pdoc(), &pca(1), 1),
            shot_ispan(&pdoc(), &pca(2), 1),
            shot_ispan(&doc2(), &w, 1),
            shot_ispan(&doc1(), &ca(1), 2),
        ],
        stretches: Vec::new(),
    };
    let requested = shot.address_form(&pdoc());
    let (member, _) = vs
        .publish(P1, &pdoc(), &shot, &readable_by(PrincipalId(1)))
        .expect("the shot commits");
    let s = k.snapshot();
    let (m5, content) = (s.world().m5(), s.world().content());
    assert!(m5.shot_terms(&member).is_some(), "the shot's member carries its terms");
    let at_member = m5.address_form_of(&member);
    // The ispans differ: four ispans asked for, three held — the own `a b`
    // merged, and the draft's text re-inserted at pca(4..5).
    assert_eq!(requested.len(), 4, "{requested:?}");
    assert_eq!(at_member.len(), 3, "{at_member:?}");
    assert_ne!(
        requested[3], at_member[2],
        "the draft's addresses here, fresh ones there"
    );
    // Spelled, they agree.
    let spelled_at_member = spelled(&at_member, content);
    assert_eq!(spelled(&requested, content), spelled_at_member);
    assert_eq!(
        spelled_at_member,
        vec![
            Spelled::Value(b"a".to_vec()),
            Spelled::Value(b"b".to_vec()),
            Spelled::Window(Ispan::new(w, n(1)).expect("an ispan")),
            Spelled::Value(b"a".to_vec()),
            Spelled::Value(b"b".to_vec()),
        ]
    );
}

#[test]
fn the_values_a_shot_says_it_reinserts_are_the_values_its_commit_writes() {
    // `Shot::reinserted_ispans` names the ispans the commit re-inserts and
    // `Shot::reinserted_values` counts their DISTINCT positions — THE count
    // `publish` holds to MAX_REINSERTED_VALUES, and the one a caller pricing
    // a shot ahead of its transaction asks — so they must be exactly the
    // values the commit writes: the draft-native ispans' positions, EACH DRAFT
    // IDENTITY ONCE PER SHOT (the link-sets design §5.7) — an ispan the client
    // names twice re-inserted once, its second occurrence placed by
    // reference to the fresh ispan the first became — and no position of the
    // document's own I-space or of a window. And WHERE it writes them, as
    // `publish` states it: in that order, as the last addresses of the
    // trunk's content chain, nothing else minted there — which is how
    // skep-media's cell index, told only the member by the ack, finds the
    // reference cells among the values a shot re-inserts.
    let k = mem_kernel();
    let vs = deposit_abc(&k); // pdoc: a b c at pca(1..3), memberless
    insert_abc(&k); // the staging draft doc1: a b c at ca(1..3)
    vs.insert(P1, &doc2(), vp(1, 1), vec![val(b"w")], Deposit::Undeclared, now(&k))
        .expect("doc2, a window's source, holds w");
    let w = a(&[1, 0, 1, 0, nth_doc(2), 0, 1, 1]);
    let shot = Shot {
        base: Some(base(&pdoc(), 3)),
        draft: Some(doc1()),
        also: vec![],
        keep_base: false,
        ispans: vec![
            shot_ispan(&pdoc(), &pca(1), 3),
            shot_ispan(&doc1(), &ca(2), 2),
            shot_ispan(&doc2(), &w, 1),
            shot_ispan(&doc1(), &ca(2), 1),
        ],
        stretches: Vec::new(),
    };
    assert_eq!(
        shot.reinserted_ispans().cloned().collect::<Vec<_>>(),
        vec![
            Ispan::new(ca(2), n(2)).expect("an ispan"),
            Ispan::new(ca(2), n(1)).expect("an ispan"),
        ],
        "the draft's two ispans, in the order given"
    );
    assert_eq!(
        shot.reinserted_values(),
        n(2),
        "the DISTINCT positions, ca(2) and ca(3): the second ispan names ca(2) again, counted once"
    );
    let no_draft = Shot {
        draft: None,
        ..shot.clone()
    };
    assert_eq!(
        no_draft.reinserted_ispans().count(),
        0,
        "with no draft named, no ispan is draft-native"
    );
    assert_eq!(no_draft.reinserted_values(), n(0));
    let draft_named_by_its_member = Shot {
        draft: Some(a(&[1, 0, 1, 0, 1, 1])),
        ..shot.clone()
    };
    assert_eq!(
        draft_named_by_its_member.draft_document(),
        Some(doc1()),
        "a draft named by a member of its chain is judged as its document (PUB-2.15)"
    );
    assert_eq!(draft_named_by_its_member.reinserted_values(), n(2));
    // The draft whose base the shot moves is request arithmetic too: the
    // rendering draft's document, none with no draft or with the base kept.
    assert_eq!(shot.moves_base_of(), Some(doc1()));
    assert_eq!(draft_named_by_its_member.moves_base_of(), Some(doc1()), "the document, never the member address");
    assert_eq!(no_draft.moves_base_of(), None);
    assert_eq!(Shot { keep_base: true, ..shot.clone() }.moves_base_of(), None, "the base kept, no base moves");
    let stored = k.snapshot().world().content().len();
    let (member, _) = vs
        .publish(P1, &pdoc(), &shot, &readable_by(PrincipalId(1)))
        .expect("the shot commits");
    let s = k.snapshot();
    let content = s.world().content();
    // One minted piece of single-byte values, one stretch: the two distinct
    // values the shot re-inserts, as one entry — the second ispan, naming an
    // identity the first minted, writes nothing.
    assert_eq!(
        content.len() - stored,
        1,
        "the commit wrote one stretch for the one piece of draft identity it minted"
    );
    assert_eq!(
        s.world().m3().next_content_address(&pdoc()),
        Some(pca(6)),
        "two fresh identities past the edition's three, and nothing else minted under its content chain"
    );
    let value = |address: &Address| {
        content
            .value_at(address.tumbler())
            .expect("a stored value")
            .as_bytes()
            .to_vec()
    };
    let landed: Vec<Vec<u8>> = (4..=5).map(|ordinal| value(&pca(ordinal))).collect();
    assert_eq!(
        landed,
        vec![b"b".to_vec(), b"c".to_vec()],
        "the content chain's last two addresses, in the order the shot names them"
    );
    // The member names the fresh ispan twice: once as it was minted, merged
    // with the edition's own three it is I-adjacent to, and once by
    // reference for the ispan's second occurrence — a window between them.
    assert_eq!(
        s.world().m5().content_ispans(&member).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![
            Ispan::new(pca(1), n(5)).expect("an ispan"),
            Ispan::new(w.clone(), n(1)).expect("an ispan"),
            Ispan::new(pca(4), n(1)).expect("an ispan"),
        ],
        "the placement names the fresh ispan twice, the second time by reference"
    );
    assert_eq!(
        bytes_of(&s, &member),
        [b"a", b"b", b"c", b"b", b"c", b"w", b"b"].map(|b| b.to_vec()).to_vec(),
        "the member reads every occurrence the client placed"
    );
}

#[test]
fn an_ispan_overlapping_an_earlier_one_in_part_is_split_into_a_referenced_piece_and_a_minted_piece() {
    // EACH DRAFT IDENTITY ONCE PER SHOT, at the partial overlap (the
    // link-sets design §5.7): "an ispan that overlaps an earlier one in part
    // splits into a referenced piece and a minted piece, one record per
    // minted piece". The draft holds a b c as one ispan; the shot names b c,
    // then a b c. The first ispan is minted whole; of the second, a — the one
    // position no earlier ispan minted — is minted, and b c placed by
    // reference to the fresh ispan the first ispan became. The pairing
    // `stage_publish` returns is every piece placed, in placement order,
    // each under its `ispans` entry and beside the fresh ispan it stands as: the
    // two minted pieces — the correspondence a composite records in the
    // draft, one record per minted piece — and the referenced piece, paired
    // with the same piece of the first ispan's fresh ispan, which no second
    // record names; and the member reads every occurrence the client placed.
    // Staged through the public staging function under a transaction of the
    // test's own, the one way to read the pairing.
    let k = mem_kernel();
    deposit_abc(&k); // pdoc: a b c at pca(1..3), memberless
    insert_abc(&k); // the staging draft doc1: a b c at ca(1..3)
    let shot = Shot {
        base: Some(base(&pdoc(), 3)),
        draft: Some(doc1()),
        also: vec![],
        keep_base: false,
        ispans: vec![
            shot_ispan(&pdoc(), &pca(1), 3),
            shot_ispan(&doc1(), &ca(2), 2),
            shot_ispan(&doc1(), &ca(1), 3),
        ],
        stretches: Vec::new(),
    };
    assert_eq!(shot.reinserted_values(), n(3), "three distinct positions over the two ispans");
    let readable = readable_by(PrincipalId(1));
    let stored = k.snapshot().world().content().len();
    let keys = [head_lock_key(&pdoc()), M3State::content_lock_key(&pdoc())];
    let ((member, pairing), _) = k
        .transact(&keys, |stg| stage_publish(stg, P1, &pdoc(), &shot, &readable))
        .expect("the shot commits");
    let ispan = |start: &Address, width: u32| Ispan::new(start.clone(), n(width)).expect("an ispan");
    assert_eq!(
        pairing,
        vec![
            MintedIspan { from: ispan(&ca(2), 2), to: ispan(&pca(4), 2), home: doc1(), index: 1, minted: true },
            MintedIspan { from: ispan(&ca(1), 1), to: ispan(&pca(6), 1), home: doc1(), index: 2, minted: true },
            MintedIspan { from: ispan(&ca(2), 2), to: ispan(&pca(4), 2), home: doc1(), index: 2, minted: false },
        ],
        "every placed piece in placement order under its entry: the two minted pieces beside \
         the fresh ispans they became, and the referenced piece beside the first's fresh ispan"
    );
    let s = k.snapshot();
    assert_eq!(
        s.world().content().len() - stored,
        2,
        "two stretches: the first ispan's two bytes, then the one byte the second ispan adds"
    );
    assert_eq!(s.world().m3().next_content_address(&pdoc()), Some(pca(7)));
    assert_eq!(
        s.world().m5().content_ispans(&member).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(),
        vec![ispan(&pca(1), 6), ispan(&pca(4), 2)],
        "the edition's three, the fresh b c and the fresh a as one ispan; then b c by reference"
    );
    assert_eq!(
        bytes_of(&s, &member),
        [b"a", b"b", b"c", b"b", b"c", b"a", b"b", b"c"].map(|b| b.to_vec()).to_vec(),
        "a b c, then b c, then a b c — every occurrence the client placed"
    );
}

#[test]
fn a_shot_reinserts_a_draft_ispan_whose_extent_holds_a_key_off_its_chain() {
    // The existence check and the re-insert both walk M4's run read, which
    // passes over a key off a draft-native ispan's chain inside its I-extent —
    // `D·0·1·1·7`, under the atom at ca(1), stored by M4's stage door alone
    // since no mint issues one — for it holds none of the ispan's addresses.
    // So the shot commits and re-inserts the ispan's two atoms, and only them,
    // as the next two identities on the edition's content chain.
    let k = mem_kernel();
    let vs = deposit_abc(&k); // pdoc: a b c at pca(1..3), memberless
    vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"XY"), val(b"UV")], Deposit::Undeclared, now(&k))
        .expect("the staging draft doc1: two atoms at ca(1..2)");
    store_unminted(&k, &a(&[1, 0, 1, 0, 1, 0, 1, 1, 7]), b"i");
    let shot = Shot {
        base: Some(base(&pdoc(), 3)),
        draft: Some(doc1()),
        also: vec![],
        keep_base: false,
        ispans: vec![shot_ispan(&pdoc(), &pca(1), 3), shot_ispan(&doc1(), &ca(1), 2)],
        stretches: Vec::new(),
    };
    let stored = k.snapshot().world().content().len();
    let (member, _) = vs
        .publish(P1, &pdoc(), &shot, &readable_by(PrincipalId(1)))
        .expect("every address of every ispan holds a value");
    let s = k.snapshot();
    assert_eq!(s.world().m5().content_count(&member), n(5));
    assert_eq!(read_v(&s, &member, 4), b"XY".to_vec());
    assert_eq!(read_v(&s, &member, 5), b"UV".to_vec());
    assert_eq!(
        s.world().content().len() - stored,
        2,
        "the commit wrote the ispan's two atoms and not the key it passed over"
    );
    assert_eq!(s.world().m3().next_content_address(&pdoc()), Some(pca(6)));
}

#[test]
fn a_shot_judges_every_address_it_names_as_the_document_it_projects_to() {
    // PUB-2.15, at every site the shot applies it, each where the projection
    // MOVES an address: the shot is named by the head; its draft by a member
    // address of the draft — judged, as `Shot`'s card says, as the document it
    // projects to, which must be registered; and one own ispan is a deposit the
    // head took NAMED BY THE HEAD, so minted under the member's content chain.
    // Judged as documents, the draft's ispan is re-inserted — the one value the
    // count says, and no address of the draft in the member (PUB-2.41) — the
    // value it re-inserts lands under the TRUNK's content chain, not the
    // head's, and the ispan minted under the member's content chain is the
    // document's own on BOTH sides of the address form, spelled by value as
    // the client's body is.
    let k = mem_kernel();
    let vs = deposit_abc(&k); // pdoc: a b c at pca(1..3), memberless
    insert_abc(&k); // the staging draft doc1: a b c at ca(1..3)
    vs.insert(P1, &doc2(), vp(1, 1), vec![val(b"w")], Deposit::Undeclared, now(&k))
        .expect("doc2, the window's source, holds w");
    let w = a(&[1, 0, 1, 0, nth_doc(2), 0, 1, 1]);
    let readable = readable_by(PrincipalId(1));
    let head_shot = Shot {
        base: Some(base(&pdoc(), 3)),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: vec![shot_ispan(&pdoc(), &pca(1), 3)],
        stretches: Vec::new(),
    };
    let (head, _) = vs
        .publish(P1, &pdoc(), &head_shot, &readable)
        .expect("the head");
    let (z, _) = vs
        .insert(P1, &head, vp(1, 4), vec![val(b"z")], declared(), now(&k))
        .expect("a deposit named by the head");
    assert_eq!(
        z,
        vca(1),
        "the premise: minted under the member's content chain, not the trunk's"
    );
    let shot = Shot {
        base: Some(base(&head, 4)),
        draft: Some(a(&[1, 0, 1, 0, 1, 1])), // a member address of doc1
        also: vec![],
        keep_base: false,
        ispans: vec![
            shot_ispan(&pdoc(), &pca(1), 2),
            shot_ispan(&head, &z, 1),
            shot_ispan(&doc2(), &w, 1),
            shot_ispan(&doc1(), &ca(3), 1),
        ],
        stretches: Vec::new(),
    };
    assert_eq!(
        shot.reinserted_values(),
        n(1),
        "the draft's one ispan, judged as doc1's"
    );
    let requested = shot.address_form(&head);
    let stored = k.snapshot().world().content().len();
    let (member, _) = vs
        .publish(P1, &head, &shot, &readable)
        .expect("the shot commits");
    let s = k.snapshot();
    let (m5, content) = (s.world().m5(), s.world().content());
    assert_eq!(
        content.len() - stored,
        1,
        "the commit re-inserted the one value the count says"
    );
    assert!(
        ispan_starts(m5, &member).iter().all(|start| {
            let origin = skep_address::document_of(start).expect("an element");
            skep_arrangement::trunk_of(&origin) != doc1()
        }),
        "no address of the draft in the member (PUB-2.41)"
    );
    // WHERE the fresh identity lands, the shot named by the head: under the
    // content chain of the document the head projects to — the trunk's
    // fourth address, past the edition's three — and nothing under the
    // head's own content chain, which holds `z` alone. skep-media's cell
    // index reads the trunk's content chain for it; minted under the head's,
    // the index would read the edition's own last address in its place.
    assert_eq!(
        ispan_starts(m5, &member),
        vec![pca(1), vca(1), w.clone(), pca(4)],
        "the draft's `c` re-inserted at the trunk's next address"
    );
    assert_eq!(s.world().m3().next_content_address(&pdoc()), Some(pca(5)));
    assert_eq!(s.world().m3().next_content_address(&head), Some(vca(2)));
    assert!(m5.shot_terms(&member).is_some(), "the shot's member carries its terms");
    let at_member = spelled(&m5.address_form_of(&member), content);
    assert_eq!(
        at_member,
        vec![
            Spelled::Value(b"a".to_vec()),
            Spelled::Value(b"b".to_vec()),
            Spelled::Value(b"z".to_vec()),
            Spelled::Window(Ispan::new(w, n(1)).expect("an ispan")),
            Spelled::Value(b"c".to_vec()),
        ],
        "the member's own ispans, of either content chain, by value; the window by address"
    );
    assert_eq!(
        spelled(&requested, content),
        at_member,
        "the request spells the member's body"
    );
    // The draft's recorded base moves for the document the member address
    // projects to, never for the member address itself: doc1, never staged,
    // gains its record at this, its own publication (BASE★).
    assert_eq!(
        m5.draft_base(&doc1()),
        Some(&DraftBase { base: member.clone(), extent: m5.content_count(&member), source: member.clone(), merge: None, stamped: vec![] }),
        "the base is the document's"
    );
    assert_eq!(m5.draft_base(&a(&[1, 0, 1, 0, 1, 1])), None, "no record under the address as spelled");
}

#[test]
fn the_address_forms_agree_as_the_body_spells_them_over_every_short_shot() {
    // l6-A4 as the LAW it is, over shots no one chose: every sequence of up
    // to three ispans from a menu of all three families — the edition's own
    // I-space by either content chain, the staging draft's text, windows onto
    // another document, I-adjacent and not — off one base at three extents:
    // where the carried tail merges into a last own ispan, where it merges into
    // a last window, and where nothing is carried. For each, the member
    // carries the shot's terms and the base's positions past the extent, and
    // the request's address form spells the member's body. 186 of the shots
    // end on a window, which the request side still holds when its ispans run
    // out.
    let k = mem_kernel();
    let vs = deposit_abc(&k); // pdoc: a b c at pca(1..3), memberless
    insert_abc(&k); // the staging draft doc1: a b c at ca(1..3)
    vs.insert(
        P1,
        &doc2(),
        vp(1, 1),
        vec![val(b"w"), val(b"x")],
        Deposit::Undeclared,
        now(&k),
    )
    .expect("doc2, the windows' source, holds w x");
    let doc2_ca = |ordinal: u32| a(&[1, 0, 1, 0, nth_doc(2), 0, 1, ordinal]);
    let readable = readable_by(PrincipalId(1));
    // The base, five positions: a b c by reference, a window onto doc2's x,
    // and a deposit z it took while the head, under its own content chain.
    let (base_member, _) = vs
        .publish(
            P1,
            &pdoc(),
            &Shot {
                base: Some(base(&pdoc(), 3)),
                draft: None,
                also: vec![],
                keep_base: false,
                ispans: vec![
                    shot_ispan(&pdoc(), &pca(1), 3),
                    shot_ispan(&doc2(), &doc2_ca(2), 1),
                ],
                stretches: Vec::new(),
            },
            &readable,
        )
        .expect("the base");
    let (z, _) = vs
        .insert(P1, &base_member, vp(1, 5), vec![val(b"z")], declared(), now(&k))
        .expect("a deposit the base took while the head");
    assert_eq!(
        z,
        vca(1),
        "the premise: minted under the base's own content chain"
    );
    // Each ispan, its name, and the positions it places.
    let menu = [
        ("a b (own)", shot_ispan(&pdoc(), &pca(1), 2), 2u32),
        (
            "z (own, the member's content chain)",
            shot_ispan(&base_member, &z, 1),
            1,
        ),
        ("b c (the draft's)", shot_ispan(&doc1(), &ca(2), 2), 2),
        ("w (window)", shot_ispan(&doc2(), &doc2_ca(1), 1), 1),
        (
            "x (window, I-adjacent to w)",
            shot_ispan(&doc2(), &doc2_ca(2), 1),
            1,
        ),
    ];
    // The menu closes on its two windows.
    let first_window = menu.len() - 2;
    let mut sequences: Vec<Vec<usize>> = vec![Vec::new()];
    let mut longest: Vec<Vec<usize>> = vec![Vec::new()];
    for _ in 0..3 {
        longest = longest
            .iter()
            .flat_map(|prefix| {
                (0..menu.len()).map(move |item| {
                    let mut sequence = prefix.clone();
                    sequence.push(item);
                    sequence
                })
            })
            .collect();
        sequences.extend(longest.iter().cloned());
    }
    assert_eq!(
        sequences.len(),
        1 + 5 + 25 + 125,
        "every sequence of up to three ispans"
    );
    let mut ending_on_a_window = 0usize;
    for extent in [2u32, 3, 5] {
        for sequence in &sequences {
            let names: Vec<&str> = sequence.iter().map(|&i| menu[i].0).collect();
            let label = format!("[{}] off the base at {extent}", names.join(", "));
            let shot = Shot {
                base: Some(base(&base_member, extent)),
                draft: Some(doc1()),
                also: vec![],
                keep_base: false,
                ispans: sequence.iter().map(|&i| menu[i].1.clone()).collect(),
                stretches: Vec::new(),
            };
            let placed: u32 = sequence.iter().map(|&i| menu[i].2).sum();
            let requested = shot.address_form(&pdoc());
            let (member, _) = vs
                .publish(P1, &pdoc(), &shot, &readable)
                .unwrap_or_else(|refusal| panic!("{label}: {refusal:?}"));
            let s = k.snapshot();
            let (m5, content) = (s.world().m5(), s.world().content());
            assert_eq!(
                m5.shot_terms(&member),
                Some(&ShotTerms {
                    placed: n(placed),
                    base_extent: Some(n(extent)),
                    base: Some(base_member.clone()),
                    stretches: Vec::new(),
                    chain_depth: 0,
                }),
                "{label}"
            );
            assert_eq!(
                m5.content_count(&member),
                n(placed + 5 - extent),
                "{label}: the client's positions, then the base's past the extent"
            );
            assert_eq!(
                spelled(&requested, content),
                spelled(&m5.address_form_of(&member), content),
                "{label}: the request spells the member's body"
            );
            ending_on_a_window += usize::from(sequence.last().is_some_and(|&i| i >= first_window));
        }
    }
    assert_eq!(
        ending_on_a_window,
        3 * (2 + 10 + 50),
        "the family ends shots on windows"
    );
}

/// The positions an ispan-list holds, an address a position.
fn positions_of(ispans: &[Ispan]) -> Vec<Address> {
    ispans.iter().flat_map(Ispan::addrs).collect()
}

/// `positions` as a shot's ispans: consecutive positions that are I-adjacent
/// joined, each ispan stated with the origin its own start settles.
fn shot_ispans_over(positions: &[Address]) -> Vec<ShotIspan> {
    // An address as its chain and its ordinal: the next position of an ispan
    // shares the chain and follows the ordinal.
    let split = |address: &Address| {
        let mut chain: Vec<skep_address::Nat> = address.tumbler().iter().cloned().collect();
        let ordinal = chain.pop().expect("a tumbler is nonempty");
        (chain, ordinal)
    };
    let mut ispans: Vec<(Address, u32)> = Vec::new();
    for position in positions {
        let (chain, ordinal) = split(position);
        match ispans.last_mut() {
            Some((start, width)) if split(start) == (chain, ordinal - n(*width)) => *width += 1,
            _ => ispans.push((position.clone(), 1)),
        }
    }
    ispans.iter()
        .map(|(start, width)| {
            let origin = skep_address::document_of(start).expect("a content address has a document");
            shot_ispan(&skep_arrangement::trunk_of(&origin), start, *width)
        })
        .collect()
}

/// One change to a list of positions: `width` positions from the 1-based
/// `start` on replaced by `placed`.
type Hunk = (u32, u32, Vec<ShotIspan>);

/// `base` with every hunk made, the hunks ascending and apart in `base`'s
/// own coordinates: what a member born from `base` by those stretches holds.
fn with_hunks(base: &[Address], hunks: &[Hunk]) -> Vec<Address> {
    let mut out: Vec<Address> = Vec::new();
    let mut at = 0usize;
    for (start, width, placed) in hunks {
        let from = *start as usize - 1;
        out.extend_from_slice(&base[at..from]);
        out.extend(placed.iter().flat_map(|stated| stated.ispan.addrs()));
        at = from + *width as usize;
    }
    out.extend_from_slice(&base[at..]);
    out
}

/// A shot off `base` at `extent` that names `hunks` as its stretch list.
fn places_shot(base_member: &Address, extent: u32, hunks: &[Hunk]) -> Shot {
    Shot {
        base: Some(base(base_member, extent)),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: hunks.iter().flat_map(|(_, _, placed)| placed.iter().cloned()).collect(),
        stretches: hunks
            .iter()
            .map(|(start, width, placed)| ShotStretch { start: n(*start), width: n(*width), count: placed.len() })
            .collect(),
    }
}

/// pdoc with a first member of `count` ispans, none I-adjacent to the next —
/// the edition's own values at every second ordinal, placed by a birth shot
/// — and doc2, a private draft of the same owner, holding eight values a
/// window can name. Returns the stream and the member.
fn fragmented_edition(k: &skep_kernel::Kernel<World>, count: u32) -> (Vstream<'_, World>, Address) {
    let vs = Vstream::new(k);
    let values = |many: u32| -> Vec<skep_content::Val> { (0..many).map(|_| val(b"x")).collect() };
    vs.insert(P1, &pdoc(), vp(1, 1), values(2 * count + 8), declared(), now(k))
        .expect("the edition's own values, deposited while it holds no member");
    vs.insert(P1, &doc2(), vp(1, 1), values(8), Deposit::Undeclared, now(k)).expect("doc2's values");
    let birth = Shot {
        base: None,
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: (1..=count).map(|i| shot_ispan(&pdoc(), &pca(2 * i), 1)).collect(),
        stretches: Vec::new(),
    };
    let (member, _) = vs.publish(P1, &pdoc(), &birth, &readable_by(PrincipalId(1))).expect("the birth shot");
    assert_eq!(k.snapshot().world().m5().content_ispan_count(&member), count as usize);
    (vs, member)
}

#[test]
fn a_member_born_by_stretches_is_ispan_for_ispan_the_member_the_whole_form_mints() {
    // The two forms of one shot mint one member. Over a first member of
    // 5,000 ispans, each change is published twice off that one base — as a
    // stretch list with the ispans of the change alone, and as the whole
    // arrangement with no list — and the two members are compared ispan for
    // ispan. The stretch member's record carries the change's ispans and
    // nothing of the base; its fold builds the member from the base's own
    // list. The cases: one stretch; several — a placement before a
    // position, a replacement, a removal alone; a stretch reaching the
    // base's last position and a placement past it; and a base that took a
    // deposit after the copy, whose position past the extent stands in both
    // members where the base holds it.
    let k = mem_kernel();
    let count = 5_000u32;
    let (vs, first) = fragmented_edition(&k, count);
    let readable = readable_by(PrincipalId(1));
    let doc2_ca = |ordinal: u32| a(&[1, 0, 1, 0, nth_doc(2), 0, 1, ordinal]);
    // The deposit the render post-dates: the head takes one position past
    // the extent every shot below names.
    vs.insert(P1, &pdoc(), vp(1, count + 1), vec![val(b"z")], declared(), now(&k))
        .expect("a declared deposit lands in the head");
    let base_positions = positions_of(&content_ispans_of(&k.snapshot(), &first));
    assert_eq!(base_positions.len(), count as usize + 1, "the head holds its ispans and the deposit");
    let cases: Vec<(&str, Vec<Hunk>)> = vec![
        ("one stretch", vec![(10, 2, vec![shot_ispan(&doc2(), &doc2_ca(1), 1)])]),
        (
            "several stretches",
            vec![
                (5, 0, vec![shot_ispan(&pdoc(), &pca(1), 1)]),
                (100, 3, vec![shot_ispan(&doc2(), &doc2_ca(3), 2), shot_ispan(&pdoc(), &pca(3), 1)]),
                (2_000, 10, vec![]),
            ],
        ),
        (
            "a stretch at the base's end, and a placement past it",
            vec![
                (count - 1, 2, vec![shot_ispan(&doc2(), &doc2_ca(5), 1)]),
                (count + 1, 0, vec![shot_ispan(&doc2(), &doc2_ca(7), 2)]),
            ],
        ),
    ];
    for (label, hunks) in cases {
        let by_places = places_shot(&first, count, &hunks);
        assert_eq!(by_places.stretch_fault(), None, "{label}");
        let expected = with_hunks(&base_positions[..count as usize], &hunks);
        let whole = Shot {
            base: Some(base(&first, count)),
            draft: None,
            also: vec![],
            keep_base: false,
            ispans: shot_ispans_over(&expected),
            stretches: Vec::new(),
        };
        let (placed_member, _) = vs.publish(P1, &pdoc(), &by_places, &readable).expect("the stretch form commits");
        let (whole_member, _) = vs.publish(P1, &pdoc(), &whole, &readable).expect("the whole form commits");
        let s = k.snapshot();
        let m5 = s.world().m5();
        let (by_stretches, by_whole) = (content_ispans_of(&s, &placed_member), content_ispans_of(&s, &whole_member));
        assert_eq!(by_stretches.len(), by_whole.len(), "{label}: one ispan count");
        assert_eq!(by_stretches, by_whole, "{label}: one member, ispan for ispan");
        // …and that member is the base with its stretches replaced, the
        // deposit past the extent standing after it.
        let mut held = expected.clone();
        held.push(base_positions[count as usize].clone());
        assert_eq!(positions_of(&by_stretches), held, "{label}: the base, its stretches replaced");
        // The record's terms: the stretches in positions, and the depth —
        // one stretch member over a whole-form base.
        let terms = m5.shot_terms(&placed_member).expect("terms");
        assert_eq!(terms.stretches, by_places.stretch_terms(), "{label}");
        assert_eq!(terms.chain_depth, 1, "{label}");
        assert_eq!(m5.shot_terms(&whole_member).expect("terms").chain_depth, 0, "{label}");
        assert!(m5.shot_terms(&whole_member).expect("terms").stretches.is_empty(), "{label}");
        // The request's address form is the member's, read at its images.
        assert_eq!(
            spelled(&by_places.address_form(&pdoc()), s.world().content()),
            spelled(&m5.address_form_of(&placed_member), s.world().content()),
            "{label}: the request spells the member's body"
        );
    }
}

#[test]
fn two_i_adjacent_windows_of_two_stretches_stay_two_ispans_in_the_record_and_land_where_each_was_placed() {
    // One edition's words placed at two places of a file are I-adjacent
    // wherever a change has two hunks: doc2's first two values, each a
    // window, in two stretches hundreds of positions apart. The placement's
    // accumulator restarts at the stretch boundary, so the record holds two
    // ispans and each stretch's count of positions finds its own; joined into
    // one ispan they would both land at the first stretch and none at the
    // second. And where two stretches touch, the member's list holds the two
    // windows as ONE ispan across the seam — the fold's merge — while the
    // address form still answers two, one a stretch, on both sides.
    let k = mem_kernel();
    let count = 5_000u32;
    let (vs, first) = fragmented_edition(&k, count);
    let readable = readable_by(PrincipalId(1));
    let doc2_ca = |ordinal: u32| a(&[1, 0, 1, 0, nth_doc(2), 0, 1, ordinal]);
    let base_positions = positions_of(&content_ispans_of(&k.snapshot(), &first));
    let hunks: Vec<Hunk> = vec![
        (20, 1, vec![shot_ispan(&doc2(), &doc2_ca(1), 1)]),
        (400, 1, vec![shot_ispan(&doc2(), &doc2_ca(2), 1)]),
        // Two stretches that touch: a placement before position 600, then
        // position 600 replaced.
        (600, 0, vec![shot_ispan(&doc2(), &doc2_ca(5), 1)]),
        (600, 1, vec![shot_ispan(&doc2(), &doc2_ca(6), 1)]),
    ];
    let by_places = places_shot(&first, count, &hunks);
    let expected = with_hunks(&base_positions, &hunks);
    let whole = Shot {
        base: Some(base(&first, count)),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: shot_ispans_over(&expected),
        stretches: Vec::new(),
    };
    let (placed_member, _) = vs.publish(P1, &pdoc(), &by_places, &readable).expect("the stretch form commits");
    let (whole_member, _) = vs.publish(P1, &pdoc(), &whole, &readable).expect("the whole form commits");
    let s = k.snapshot();
    let m5 = s.world().m5();
    let by_stretches = content_ispans_of(&s, &placed_member);
    assert_eq!(positions_of(&by_stretches), expected, "each window at the stretch that placed it");
    assert_eq!(by_stretches, content_ispans_of(&s, &whole_member), "and the whole form's member, ispan for ispan");
    assert!(
        by_stretches.contains(&Ispan::new(doc2_ca(5), n(2)).expect("an ispan")),
        "the touching stretches' two windows are one ispan of the member"
    );
    // The address form answers a window a stretch — four, never three or
    // two — for the request and for the member alike.
    let requested = by_places.address_form(&pdoc());
    assert_eq!(requested.len(), 4, "no window joined across a stretch boundary: {requested:?}");
    assert_eq!(requested, m5.address_form_of(&placed_member), "the member reads back the same four");
    assert_eq!(
        m5.shot_terms(&placed_member).expect("terms").images(),
        vec![(n(20), n(1)), (n(400), n(1)), (n(600), n(1)), (n(601), n(1))],
        "each stretch's image, moved by what the stretches before it added and removed"
    );
}

#[test]
fn the_depth_of_a_chain_of_bases_counts_the_stretch_shots_back_to_a_whole_arrangement() {
    // The depth a member carries is how many shots that named a stretch
    // list stand between it and a base none minted: one more than its
    // base's at each such shot, and zero again at a shot that sends its
    // whole arrangement, whatever it was made against.
    let k = mem_kernel();
    let (vs, first) = fragmented_edition(&k, 8);
    let readable = readable_by(PrincipalId(1));
    let depth = |member: &Address| k.snapshot().world().m5().shot_terms(member).expect("terms").chain_depth;
    assert_eq!(depth(&first), 0, "a birth names no list");
    let one_word = |base_member: &Address, extent: u32| {
        places_shot(base_member, extent, &[(1, 0, vec![shot_ispan(&pdoc(), &pca(1), 1)])])
    };
    let mut head = first;
    for expected in 1..=3u64 {
        let extent = 8 + expected as u32 - 1;
        let (next, _) = vs.publish(P1, &pdoc(), &one_word(&head, extent), &readable).expect("a stretch shot");
        assert_eq!(depth(&next), expected);
        head = next;
    }
    let whole = Shot {
        base: Some(base(&head, 11)),
        draft: None,
        also: vec![],
        keep_base: false,
        ispans: shot_ispans_over(&positions_of(&content_ispans_of(&k.snapshot(), &head))),
        stretches: Vec::new(),
    };
    let (anchored, _) = vs.publish(P1, &pdoc(), &whole, &readable).expect("the whole form, with its base");
    assert_eq!(depth(&anchored), 0, "a whole arrangement ends the chain");
    assert_eq!(content_ispans_of(&k.snapshot(), &anchored), content_ispans_of(&k.snapshot(), &head));
    let (after, _) = vs.publish(P1, &pdoc(), &one_word(&anchored, 11), &readable).expect("a stretch shot");
    assert_eq!(depth(&after), 1, "and the count starts again from it");
}
