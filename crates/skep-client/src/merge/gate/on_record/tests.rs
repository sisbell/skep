//! A gap of a record held against the words that go out, no board asked and nothing
//! composed: what shows that it is closed, and what does not.

use super::*;

/// The page, the head's draft, the other side, the merger's draft and the merged draft.
const DOCS: [&str; 4] = ["1.0.1.0.1", "1.0.1.0.2", "1.0.1.0.3", "1.0.1.0.4"];

fn of(doc: usize, from: u64, width: u64) -> Ispan {
    Ispan::new(parse_address(DOCS[doc]).unwrap(), from, width)
}

fn anchor(at: u64) -> Option<Address> {
    parse_address(&format!("{}.0.1.{at}", DOCS[0]))
}

/// "every Friday" of the head and "once a year" of the other side, laid between the page's
/// tenth word and its eleventh.
fn collision() -> Gap {
    Gap {
        id: GapId(1),
        kind: GapKind::Collision,
        after: anchor(10),
        before: anchor(11),
        ispans: vec![(SideIx(0), of(1, 1, 5)), (SideIx(1), of(2, 1, 5))],
        placed: Placement::Order(vec![SideIx(0), SideIx(1)]),
        settled: false,
        resolved_by: None,
        spots: Vec::new(),
        removed: Vec::new(),
    }
}

fn answered(placed: Placement) -> Gap {
    Gap { placed, settled: true, resolved_by: Some(ResolvedBy::Agent), ..collision() }
}

/// The page with `middle` at the gap.
fn text(middle: &[Ispan]) -> Vec<Ispan> {
    [&[of(0, 1, 10)], middle, &[of(0, 11, 10)]].concat()
}

fn closed(gap: &Gap, now: &Now) -> bool {
    is_closed(&OnRecord::of(gap, &Typed::default()), now)
}

fn standing(text: Vec<Ispan>) -> Now {
    Now { text, stands: true, ..Now::default() }
}

/// Nobody chose, and both sides' words stand: whatever is typed beside or between them, it is
/// not known to be closed. One side's words alone, and none at all, are a choice.
#[test]
fn a_gap_that_nobody_answered_is_closed_by_the_words_alone() {
    let (head, side, own) = (of(1, 1, 5), of(2, 1, 5), of(3, 1, 3));
    for middle in [vec![head.clone(), side.clone()], vec![side.clone(), head.clone()], vec![head.clone(), own.clone(), side.clone()], vec![of(1, 1, 2), side.clone()], vec![head.clone(), of(2, 5, 1)]] {
        assert!(!closed(&collision(), &standing(text(&middle))), "{middle:?}");
    }
    for middle in [vec![head.clone()], vec![side.clone()], vec![own.clone(), side.clone()], vec![own], vec![]] {
        assert!(closed(&collision(), &standing(text(&middle))), "{middle:?}");
    }
    // Of a gap with one side's words nothing shows which was chosen.
    let line = Gap { kind: GapKind::Line, ispans: vec![(SideIx(1), side.clone())], placed: Placement::After, ..collision() };
    assert!(!closed(&line, &standing(text(&[side]))));
    let unknown = Gap { resolved_by: Some(ResolvedBy::Unknown), settled: true, ..collision() };
    assert!(!closed(&unknown, &standing(text(&[head, of(2, 1, 5)]))));
}

/// An answer closes a gap for as long as its words stand as it laid them, or while the draft
/// is as the landing left it.
#[test]
fn an_answer_on_record_holds_while_the_words_do() {
    let (head, side) = (of(1, 1, 5), of(2, 1, 5));
    let both = answered(Placement::Order(vec![SideIx(1), SideIx(0)]));
    assert!(closed(&both, &standing(text(&[side.clone(), head.clone()]))));
    let mixed = text(&[head.clone(), side.clone()]);
    assert!(!closed(&both, &standing(mixed.clone())), "the other order is another choice");
    assert!(!closed(&both, &standing(text(&[side.clone(), of(1, 2, 4)]))), "a letter of it is gone");
    let whole = answered(Placement::Whole(SideIx(1)));
    assert!(closed(&whole, &standing(text(&[of(0, 40, 2), side.clone()]))));
    assert!(!closed(&whole, &standing(mixed.clone())), "the head's words were put back");
    let own = answered(Placement::Own);
    assert!(!closed(&own, &standing(mixed.clone())));
    assert!(closed(&own, &Now { unwritten: true, ..standing(mixed) }));
    let pieces = answered(Placement::Order(vec![SideIx(1)]));
    let kept = |line: Vec<Ispan>| Now { unwritten: true, sides: vec![None, Some(line)], ..standing(text(std::slice::from_ref(&side))) };
    assert!(!closed(&pieces, &kept(text(&[of(0, 40, 2), side.clone()]))), "nobody was shown what one side's pieces make");
    assert!(closed(&pieces, &kept(text(std::slice::from_ref(&side)))), "they are that side's whole line");
}

/// What a version has as it reads is asked no more, and a mixture that it has not is.
#[test]
fn a_place_that_a_version_has_so_is_closed() {
    let (head, side, own) = (of(1, 1, 5), of(2, 1, 5), of(3, 1, 3));
    let mixed = text(&[head.clone(), side.clone()]);
    let parted = text(&[head.clone(), own.clone(), side.clone()]);
    let written_on = [vec![of(3, 50, 4)], mixed.clone()].concat();
    assert!(closed(&collision(), &Now { since: vec![mixed.clone()], ..standing(written_on.clone()) }));
    assert!(!closed(&collision(), &Now { since: vec![parted.clone()], ..standing(written_on) }));
    // Typed in alone since that version: words between are no new mixture, and what was
    // taken out between the two is.
    assert!(closed(&collision(), &Now { public: Some(mixed.clone()), ..standing(parted.clone()) }));
    assert!(!closed(&collision(), &Now { public: Some(parted), ..standing(mixed.clone()) }));
    // The version that a draft goes on from tells of words that were quoted alone.
    let base = Now { base: Some(mixed.clone()), ..standing(mixed) };
    assert!(!closed(&collision(), &base));
    assert!(closed(&collision(), &Now { stands: false, ..base }));
}

/// Published words are read as those that were typed: a gap's never seem to be gone.
#[test]
fn words_that_were_published_are_the_same_words() {
    let typed = Typed(vec![(of(0, 101, 5), of(2, 1, 5))]);
    let gap = OnRecord::of(&collision(), &typed);
    let now = |text: Vec<Ispan>| standing(typed.of(&text));
    assert!(!is_closed(&gap, &now(text(&[of(1, 1, 5), of(0, 101, 5)]))));
    assert!(is_closed(&gap, &now(text(&[of(0, 101, 5)]))));
    assert_eq!(typed.of(&[of(0, 99, 10)]), [of(0, 99, 2), of(2, 1, 5), of(0, 106, 3)]);
}

/// What a side took out is told by the words around it. Where one of them is gone from what
/// goes out, or it lay at the merge's own end, a version that has the lines that are left
/// does not show that nobody has to choose.
#[test]
fn a_removal_is_told_closed_by_a_version_only_where_both_its_ends_stand() {
    let side = of(2, 1, 5);
    let removed = |before: Option<Address>| crate::merge::compose::Removed { side: SideIx(0), after: anchor(11), before };
    let gap = |before: Option<Address>| Gap { kind: GapKind::Line, ispans: vec![(SideIx(1), side.clone())], placed: Placement::After, removed: vec![removed(before)], ..collision() };
    let merged = vec![of(0, 1, 10), side.clone(), of(0, 11, 1), of(0, 16, 5)];
    let quoted = |text: Vec<Ispan>, base: Vec<Ispan>| Now { text, base: Some(base), ..Now::default() };
    assert!(closed(&gap(anchor(16)), &quoted(merged.clone(), merged.clone())));
    let written_on = vec![of(0, 1, 10), side.clone(), of(0, 11, 1), of(0, 17, 4)];
    let writer = vec![of(0, 1, 10), side.clone(), of(0, 11, 10)];
    assert!(!closed(&gap(anchor(16)), &quoted(written_on, writer.clone())), "a letter behind it is gone");
    assert!(!closed(&gap(None), &quoted(vec![of(0, 1, 10), side.clone(), of(0, 11, 1)], writer)), "it lay at the end");
}
