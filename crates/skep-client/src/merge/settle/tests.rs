//! The readings of a gap over texts that are spelled here, with no board.

use std::collections::BTreeMap;

use skep_address::Address;

use super::*;
use crate::address::parse_address;
use crate::merge::gate::Came;
use crate::merge::reads::Merged;

pub(in crate::merge) fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

/// The page, and the drafts that the head, the side and the merger typed in.
pub(in crate::merge) const PAGE: &str = "1.1.0.1.0.2";
pub(in crate::merge) const HEAD: &str = "1.1.0.1.0.3";
pub(in crate::merge) const SIDE: &str = "1.1.0.1.0.4";
pub(in crate::merge) const HAND: &str = "1.1.0.1.0.5";

/// Texts whose every word is known by its address.
pub(in crate::merge) struct Texts {
    words: BTreeMap<String, String>,
}

impl Texts {
    pub(in crate::merge) fn of(page: &str) -> (Texts, Vec<Ispan>) {
        let words = BTreeMap::from([(PAGE.to_string(), page.to_string())]);
        (Texts { words }, vec![Ispan::new(addr(PAGE), 1, page.len() as u64)])
    }

    /// Has the document `by` read `words`.
    pub(in crate::merge) fn know(&mut self, by: &str, words: &str) {
        self.words.insert(by.to_string(), words.to_string());
    }

    pub(in crate::merge) fn spell(&self, text: &[Ispan]) -> String {
        text.iter().map(|r| &self.words[&r.origin.to_string()][r.i_start as usize - 1..r.reach() as usize - 1]).collect()
    }

    /// Writes `new` over `old` in `text` as the tools do: what the two begin and end
    /// with alike stays.
    pub(in crate::merge) fn write(&mut self, text: &[Ispan], by: &str, old: &str, new: &str) -> Vec<Ispan> {
        let whole = self.spell(text);
        let at = whole.find(old).unwrap_or_else(|| panic!("{old:?} in {whole:?}"));
        let same = old.bytes().zip(new.bytes()).take_while(|(a, b)| a == b).count();
        let tail = old[same..].bytes().rev().zip(new[same..].bytes().rev()).take_while(|(a, b)| a == b).count();
        let put = &new[same..new.len() - tail];
        let typed = self.words.entry(by.to_string()).or_default();
        let first = typed.len() as u64 + 1;
        typed.push_str(put);
        let words = [Ispan::new(addr(by), first, put.len() as u64)];
        let from = (at + same) as u64 + 1;
        spliced(text, from, from + (old.len() - same - tail) as u64, if put.is_empty() { &[] } else { &words })
    }

    /// Puts the lines `first` to `last` of `text` before the line `before`.
    pub(in crate::merge) fn put_lines(&self, text: &[Ispan], first: usize, last: usize, before: usize) -> Vec<Ispan> {
        let whole = self.spell(text);
        let starts: Vec<u64> = std::iter::once(1).chain(whole.match_indices('\n').map(|(at, _)| at as u64 + 2)).collect();
        let (from, to, at) = (starts[first - 1], starts[last], starts[before - 1]);
        let lines = clipped(text, from, to);
        let taken = |from: u64, to: u64| clipped(text, from, to);
        let end = width(text) + 1;
        let pieces = if at <= from { [taken(1, at), lines, taken(at, from), taken(to, end)] } else { [taken(1, from), taken(to, at), lines, taken(at, end)] };
        let mut out = Vec::new();
        pieces.concat().into_iter().for_each(|piece| push(&mut out, piece));
        out
    }

    pub(in crate::merge) fn merged(&self, base: &[Ispan], head: Vec<Ispan>, side: Vec<Ispan>, dedup: bool) -> Merged {
        let spelled = |ispan: &Ispan| self.spell(std::slice::from_ref(ispan)).bytes().map(|b| vec![b]).collect();
        Merged::of_texts(&addr(PAGE), base, &[head, side], dedup, &spelled)
    }

    pub(in crate::merge) fn laid(&self, merged: &Merged) -> Vec<Ispan> {
        merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect()
    }

    /// Returns how each choice of the gap `ix` reads.
    fn choices(&self, reading: &Reading<'_>, ix: usize) -> Vec<(Answer, String)> {
        reading.choices(ix).iter().map(|laid| (laid.answer.clone(), self.spell(&laid.reads))).collect()
    }
}

fn open(reading: &Reading<'_>, ix: usize) -> bool {
    reading.state(ix).expect("read") == State::Open
}

fn settled(reading: &Reading<'_>, ix: usize) -> Placement {
    match reading.state(ix).expect("read") {
        State::Settled { placed, by: None } => placed,
        other => panic!("{other:?}"),
    }
}

/// Two drafts that changed one line, as the merge of them stands.
fn one_line() -> (Texts, Merged) {
    let (mut t, base) = Texts::of("Shelf 5: count it on the first of the month.\nShelf 6: dust it.\n");
    let head = t.write(&base, HEAD, "count it on the first of the month.", "count it every Friday.");
    let side = t.write(&base, SIDE, "count it on the first of the month.", "count it once a year.");
    let merged = t.merged(&base, head, side, true);
    (t, merged)
}

#[test]
fn each_choice_reads_as_a_side_reads_and_no_line_is_of_neither() {
    let (t, merged) = one_line();
    let laid = t.laid(&merged);
    assert_eq!(t.spell(&laid), "Shelf 5: count it every Fridayce a year.\nShelf 6: dust it.\n");
    let reading = Reading::of(&merged, laid, &Recorded::default()).expect("read");
    let choices = t.choices(&reading, 0);
    let says = |answer: Answer, reads: &str| (answer, reads.to_string());
    let expected = [
        says(Answer::Both, "every Fridayce a year"),
        says(Answer::Keep(SideIx(0)), "every Friday"),
        says(Answer::Keep(SideIx(1)), "once a year"),
        says(Answer::Order(vec![SideIx(1), SideIx(0)]), "ce a yearevery Friday"),
        says(Answer::Omit, ""),
    ];
    assert_eq!(choices, expected);
    assert_eq!(reading.choices(0)[2].placed, Placement::Whole(SideIx(1)), "text the head took out came back with it");
}

#[test]
fn an_edit_settles_a_gap_only_where_it_shows_a_choice() {
    let (mut t, merged) = one_line();
    let laid = t.laid(&merged);
    let mut edited = |old: &str, new: &str| {
        let text = t.write(&laid, HAND, old, new);
        let reading = Reading::of(&merged, text, &Recorded::default()).expect("read");
        reading.state(0).expect("read")
    };
    let by_the_words = |placed| State::Settled { placed, by: None };
    assert_eq!(edited("dust it", "wash it"), State::Open, "an edit elsewhere");
    assert_eq!(edited("Friday", "Frida"), State::Open, "a letter taken out");
    assert_eq!(edited("Fridayce", "Friday, ce"), State::Open, "a word put between the two");
    assert_eq!(edited("ce a year", ""), by_the_words(Placement::Order(vec![SideIx(0)])), "one side's words taken out");
    assert_eq!(edited("every Friday", ""), by_the_words(Placement::Own), "the other's, whose line had more there than the words it typed");
    assert_eq!(edited("every Fridayce a year", ""), by_the_words(Placement::Omitted), "both");
    assert_eq!(edited("every Fridayce a year", "twice in May"), by_the_words(Placement::Own), "words of the merger's own");
    assert_eq!(edited("every Fridayce a year", "once a year"), by_the_words(Placement::Own), "words typed beside one side's");
}

#[test]
fn what_stands_is_taken_as_it_reads_and_a_choice_only_where_it_stands() {
    let (mut t, merged) = one_line();
    let laid = t.laid(&merged);
    let held = |text: Vec<Ispan>, answer: Answer| Reading::of(&merged, text, &Recorded::default()).expect("read").held(0, &answer).expect("read");
    assert_eq!(held(laid.clone(), Answer::Both), Some(Placement::Order(vec![SideIx(0), SideIx(1)])));
    assert_eq!(held(laid.clone(), Answer::AsItReads), Some(Placement::Order(vec![SideIx(0), SideIx(1)])));
    assert_eq!(held(laid.clone(), Answer::Keep(SideIx(1))), None, "the words are still both sides'");
    let joined = t.write(&laid, HAND, "Fridayce", "Friday, and in full ce");
    assert_eq!(held(joined.clone(), Answer::AsItReads), Some(Placement::Own));
    assert_eq!(held(joined, Answer::Both), None, "it no longer reads as that answer was shown");
}

#[test]
fn an_answer_is_laid_at_its_gap_and_every_other_edit_stays() {
    let (mut t, merged) = one_line();
    let text = t.write(&t.laid(&merged).clone(), HAND, "dust it", "dust it twice");
    let reading = Reading::of(&merged, text, &Recorded::default()).expect("read");
    let relaid = reading.relaid(&BTreeMap::new(), &BTreeMap::from([(0, Answer::Keep(SideIx(1)))])).expect("read").expect("a choice");
    assert_eq!(t.spell(&relaid.text), "Shelf 5: count it once a year.\nShelf 6: dust it twice.\n");
    assert_eq!(relaid.placed, BTreeMap::from([(0, Placement::Whole(SideIx(1)))]));
}

#[test]
fn an_answer_on_record_stands_while_the_words_hold_it() {
    let (mut t, merged) = one_line();
    let laid = t.laid(&merged);
    let both = (Placement::Order(vec![SideIx(0), SideIx(1)]), ResolvedBy::Person);
    let recorded = Recorded { gaps: BTreeMap::from([(GapId(1), both.clone())]), ..Recorded::default() };
    let state = |text: Vec<Ispan>, recorded: &Recorded| Reading::of(&merged, text, recorded).expect("read").state(0).expect("read");
    assert_eq!(state(laid.clone(), &recorded), State::Settled { placed: both.0, by: Some(both.1) });
    let joined = t.write(&laid, HAND, "Fridayce", "Friday, ce");
    assert_eq!(state(joined.clone(), &recorded), State::Open, "the words changed since");
    let own = Recorded { gaps: BTreeMap::from([(GapId(1), (Placement::Own, ResolvedBy::Agent))]), left: Some(joined.clone()), ..Recorded::default() };
    assert_eq!(state(joined.clone(), &own), State::Settled { placed: Placement::Own, by: Some(ResolvedBy::Agent) });
    let again = t.write(&joined, HAND, "Friday, ce", "Friday; ce");
    assert_eq!(state(again, &own), State::Open, "what was taken then stands no more");
}

/// Two drafts that moved the same lines apart.
fn moved() -> (Texts, Merged) {
    let (t, base) = Texts::of("One.\nTwo.\nThree.\nFour.\nFive.\n");
    let head = t.put_lines(&base, 1, 2, 5);
    let side = t.put_lines(&base, 2, 3, 6);
    let merged = t.merged(&base, head, side, true);
    (t, merged)
}

#[test]
fn moved_lines_are_read_by_their_order() {
    let (mut t, merged) = moved();
    let laid = t.laid(&merged);
    assert_eq!(t.spell(&laid), "Three.\nFour.\nOne.\nTwo.\nFive.\n");
    let reading = Reading::of(&merged, laid.clone(), &Recorded::default()).expect("read");
    let choices = t.choices(&reading, 0);
    assert_eq!(choices[0], (Answer::Keep(SideIx(0)), "Three.\nFour.\nOne.\nTwo.\nFive.\n".to_string()));
    assert_eq!(choices[1], (Answer::Keep(SideIx(1)), "One.\nFour.\nFive.\nTwo.\nThree.\n".to_string()));
    assert!(open(&reading, 0));
    // The order of the side, put there by hand.
    let by_hand = t.put_lines(&t.put_lines(&t.put_lines(&laid, 1, 1, 6), 2, 2, 1), 3, 3, 5);
    assert_eq!(t.spell(&by_hand), "One.\nFour.\nFive.\nTwo.\nThree.\n");
    assert_eq!(settled(&Reading::of(&merged, by_hand, &Recorded::default()).expect("read"), 0), Placement::Order(vec![SideIx(1)]));
    // A third order is no choice, and is kept as it reads.
    let third = t.put_lines(&laid, 1, 1, 5);
    let reading = Reading::of(&merged, third.clone(), &Recorded::default()).expect("read");
    assert!(open(&reading, 0));
    assert_eq!(reading.held(0, &Answer::AsItReads).expect("read"), Some(Placement::Own));
    assert_eq!(reading.held(0, &Answer::Keep(SideIx(1))).expect("read"), None);
    // The side's order laid over a draft with a line of its own at the end.
    let edited = t.write(&laid, HAND, "Five.\n", "Five.\nSix.\n");
    let reading = Reading::of(&merged, edited, &Recorded::default()).expect("read");
    let relaid = reading.relaid(&BTreeMap::new(), &BTreeMap::from([(0, Answer::Keep(SideIx(1)))])).expect("read").expect("a choice");
    assert_eq!(t.spell(&relaid.text), "One.\nFour.\nFive.\nTwo.\nThree.\nSix.\n");
}

#[test]
fn a_gap_of_every_other_kind_offers_each_side_as_it_reads() {
    // (the page, the head's edit, the side's edit, the kinds, each choice at the first)
    type Case = (&'static str, (&'static str, &'static str), (&'static str, &'static str), GapKind, &'static [&'static str]);
    let cases: [Case; 5] = [
        ("Tea.\nEnd.\n", ("Tea.\n", "Tea.\nMilk.\n"), ("Tea.\n", "Tea.\nBread.\n"), GapKind::Order, &["Milk.\nBread.\n", "Milk.\n", "Bread.\n", "Bread.\nMilk.\n", ""]),
        ("Tea.\nJam.\nOil.\nEnd.\n", ("Jam.\nOil.\n", ""), ("Jam.\n", "Jam, two.\n"), GapKind::Corner, &[", two", "", "Jam, two.\nOil.\n"]),
        ("a b c d e f\n", (" b c d", ""), (" c d e", ""), GapKind::Collision, &["", " e", " b"]),
        ("Tea.\nEnd.\n", ("Tea.\n", "Tea.\nMilk.\n"), ("Tea", "Tea, hot"), GapKind::Line, &[", hot", ""]),
        ("One.\nTwo.\nEnd.\n", ("One.\nTwo.\n", "Two.\nOne.\n"), ("One.\n", "One.\nNew.\n"), GapKind::Cut, &["New.\n", ""]),
    ];
    for (page, head, side, kind, reads) in cases {
        let (mut t, base) = Texts::of(page);
        let head = if kind == GapKind::Cut { t.put_lines(&base, 2, 2, 1) } else { t.write(&base, HEAD, head.0, head.1) };
        let side = t.write(&base, SIDE, side.0, side.1);
        let merged = t.merged(&base, head, side, true);
        let laid = t.laid(&merged);
        let reading = Reading::of(&merged, laid.clone(), &Recorded::default()).expect("read");
        let at = reading.gaps().iter().position(|g| g.kind == kind).unwrap_or_else(|| panic!("{kind:?} in {:?}", reading.gaps()));
        assert!(open(&reading, at), "{kind:?}");
        let choices: Vec<String> = t.choices(&reading, at).into_iter().map(|(_, reads)| reads).collect();
        assert_eq!(choices, reads, "{kind:?}: {:?}", t.spell(&laid));
        for laid in reading.choices(at).iter().skip(1) {
            let answers = BTreeMap::from([(at, laid.answer.clone())]);
            let relaid = reading.relaid(&BTreeMap::new(), &answers).expect("read").expect("a choice");
            let after = Reading::of(&merged, relaid.text, &Recorded::default()).expect("read");
            assert_eq!(after.reads(at), laid.reads, "{kind:?}: {:?}", laid.answer);
            assert!(!open(&after, at), "{kind:?}: {:?}", laid.answer);
        }
    }
}

#[test]
fn lines_added_alike_are_open_where_the_merge_was_told_to_keep_both() {
    let (mut t, base) = Texts::of("Tea.\nEnd.\n");
    let head = t.write(&base, HEAD, "Tea.\n", "Tea.\nMilk.\n");
    let side = t.write(&base, SIDE, "Tea.\n", "Tea.\nMilk.\n");
    let once = t.merged(&base, head.clone(), side.clone(), true);
    assert_eq!(Reading::of(&once, t.laid(&once), &Recorded::default()).expect("read").state(0).expect("read"), State::Rule);
    let twice = t.merged(&base, head, side, false);
    let laid = t.laid(&twice);
    assert_eq!(t.spell(&laid), "Tea.\nMilk.\nMilk.\nEnd.\n");
    assert!(open(&Reading::of(&twice, laid, &Recorded::default()).expect("read"), 0));
}

/// Words that the merger moved to another place by a choice of the command's stand there on
/// the landing's record. A draft that still has them there is read with them there, so the
/// next record says what was chosen; one that has them elsewhere is asked again.
#[test]
fn words_moved_to_another_place_are_read_where_the_record_has_them() {
    let (mut texts, page) = Texts::of("a\nb\nc\n");
    let head = texts.write(&page, HEAD, "a\n", "a\nN\n");
    let head = texts.write(&head, HEAD, "b\n", "b\nM\n");
    let side = texts.write(&page, SIDE, "b\n", "b\nB\n");
    let merged = texts.merged(&page, head, side, true);
    let gap = merged.composed.gaps.iter().find(|gap| !gap.settled).expect("both put a line in after b").clone();
    let behind_a = addr(&format!("{PAGE}.0.1.2"));
    let moved = Resolution { gap: gap.id, choice: Choice::After(behind_a.clone()), by: ResolvedBy::Agent };
    let moved = merged.answered(vec![moved]).expect("composed");
    let text = texts.laid(&moved);
    assert_eq!(texts.spell(&text), "a\nN\nM\nB\nb\nc\n");

    let mut landed = Came::landed(merged, addr(HAND), 1);
    landed.recorded = Recorded::of(&moved.composed.gaps);
    let read_in = |text: Vec<Ispan>| {
        let came = landed.with_text(text).as_chosen().expect("composed with what it holds");
        let reading = came.reading().expect("read");
        let ix = reading.gaps().iter().position(|g| g.id == gap.id).expect("the same gap");
        (reading.gaps()[ix].after.clone(), reading.state(ix).expect("its state"))
    };
    let settled = State::Settled { placed: Placement::Order(vec![SideIx(0), SideIx(1)]), by: Some(ResolvedBy::Agent) };
    assert_eq!(read_in(text), (Some(behind_a), settled));
    let as_laid = texts.laid(&landed.merged);
    assert_eq!(read_in(as_laid), (gap.after.clone(), State::Open));
}

/// A place that stands in the text more than once is read at each: the page's own line
/// says nothing of the merged one that is quoted beside it, wherever that stands, and an
/// answer at one of two leaves the other open.
#[test]
fn a_place_that_stands_twice_is_read_at_each() {
    let (mut t, merged) = one_line();
    let laid = t.laid(&merged);
    let page = merged.side_ispans().expect("the sides")[0].clone();
    let line = clipped(&laid, 1, t.spell(&laid).find('\n').expect("a line") as u64 + 2);
    let heading = t.write(&page, HAND, "Shelf 6: dust it.\n", "Shelf 6: dust it.\nA heading of my own.\n");
    for (what, text) in [("before it", [line.clone(), page.clone()].concat()), ("behind it", [page.clone(), line.clone()].concat()), ("behind a heading", [heading, line.clone()].concat())] {
        let reading = Reading::of(&merged, text, &Recorded::default()).expect("read");
        assert!(open(&reading, 0), "{what}");
        let sites: Vec<String> = reading.sites(0).iter().map(|site| t.spell(&site.reading.reads(0))).collect();
        assert_eq!(sites.iter().filter(|reads| *reads == "every Fridayce a year").count(), 1, "{what}: {sites:?}");
        assert_eq!(reading.held(0, &Answer::Both).expect("read"), Some(Placement::Order(vec![SideIx(0), SideIx(1)])), "{what}: what is asked is held to the answer, not the page's own line");
    }

    // The merged line copied in its own draft: an answer is laid at both.
    let twice = [line.clone(), laid].concat();
    let reading = Reading::of(&merged, twice.clone(), &Recorded::default()).expect("read");
    let relaid = reading.relaid(&BTreeMap::new(), &BTreeMap::from([(0, Answer::Keep(SideIx(1)))])).expect("read").expect("a choice");
    assert_eq!(t.spell(&relaid.text), "Shelf 5: count it once a year.\nShelf 5: count it once a year.\nShelf 6: dust it.\n");
    let by_hand = t.write(&twice, HAND, "every Fridayce a year", "every Friday");
    let reading = Reading::of(&merged, by_hand, &Recorded::default()).expect("read");
    assert!(open(&reading, 0), "one of the two was settled by hand: {:?}", t.spell(reading.text()));
}

/// Two drafts that each put a line in at the same place.
fn two_lines() -> (Texts, Merged) {
    let (mut t, base) = Texts::of("One.\nTwo.\nThree.\n");
    let head = t.write(&base, HEAD, "Two.\n", "Two.\nMine.\n");
    let side = t.write(&base, SIDE, "Two.\n", "Two.\nYours.\n");
    let merged = t.merged(&base, head, side, true);
    (t, merged)
}

/// Words that were moved are never taken for left out. Both lines moved together show no
/// choice, and neither does one moved away from the other; an answer that was given for
/// their order holds wherever they stand together, and one that is given now is laid
/// without taking anything else out.
#[test]
fn words_that_were_moved_are_not_taken_for_left_out() {
    let (t, merged) = two_lines();
    let laid = t.laid(&merged);
    assert_eq!(t.spell(&laid), "One.\nTwo.\nMine.\nYours.\nThree.\n");
    let both = (Placement::Order(vec![SideIx(0), SideIx(1)]), ResolvedBy::Agent);
    let answered = Recorded { gaps: BTreeMap::from([(GapId(1), both.clone())]), ..Recorded::default() };
    for (first, last, before, reads) in [(3, 4, 1, "Mine.\nYours.\nOne.\nTwo.\nThree.\n"), (3, 4, 6, "One.\nTwo.\nThree.\nMine.\nYours.\n")] {
        let moved = t.put_lines(&laid, first, last, before);
        assert_eq!(t.spell(&moved), reads);
        let reading = Reading::of(&merged, moved.clone(), &Recorded::default()).expect("read");
        assert!(open(&reading, 0), "{reads:?}");
        assert_eq!(t.spell(&reading.reads(0)), "Mine.\nYours.\n");
        assert_eq!(reading.held(0, &Answer::Both).expect("read"), Some(both.0.clone()));
        let state = Reading::of(&merged, moved, &answered).expect("read").state(0).expect("read");
        assert_eq!(state, State::Settled { placed: both.0.clone(), by: Some(ResolvedBy::Agent) }, "the order that was chosen stands there: {reads:?}");
    }
    // One of them moved away: the page holds both, so neither is what was kept.
    let apart = t.put_lines(&laid, 4, 4, 1);
    assert_eq!(t.spell(&apart), "Yours.\nOne.\nTwo.\nMine.\nThree.\n");
    assert!(open(&Reading::of(&merged, apart.clone(), &answered).expect("read"), 0), "the order that was chosen is gone");
    let first = t.put_lines(&laid, 3, 3, 1);
    assert_eq!(t.spell(&first), "Mine.\nOne.\nTwo.\nYours.\nThree.\n");
    assert!(!open(&Reading::of(&merged, first.clone(), &answered).expect("read"), 0) && open(&Reading::of(&merged, first, &Recorded::default()).expect("read"), 0), "it stands there still, and without an answer it shows none");
    let reading = Reading::of(&merged, apart, &Recorded::default()).expect("read");
    assert!(open(&reading, 0));
    assert_eq!(reading.held(0, &Answer::AsItReads).expect("read"), Some(Placement::Own));
    for (answer, reads) in [(Answer::Both, "One.\nTwo.\nMine.\nYours.\nThree.\n"), (Answer::Keep(SideIx(1)), "One.\nTwo.\nYours.\nThree.\n"), (Answer::Omit, "One.\nTwo.\nThree.\n")] {
        let relaid = reading.relaid(&BTreeMap::new(), &BTreeMap::from([(0, answer.clone())])).expect("read").expect("a choice");
        assert_eq!(t.spell(&relaid.text), reads, "{answer:?} takes nothing else out");
    }
}

/// One side's pieces alone make a line that neither side wrote. An earlier version laid
/// them for an answer that kept that side, and its record says so: nobody was shown that
/// line, so it is asked.
#[test]
fn pieces_that_an_earlier_version_laid_for_a_side_are_asked() {
    let (mut t, merged) = one_line();
    let laid = t.laid(&merged);
    let pieces = t.write(&laid, HAND, "every Fridayce a year", "ce a year");
    assert_eq!(t.spell(&pieces), "Shelf 5: count it ce a year.\nShelf 6: dust it.\n");
    let earlier = Recorded { gaps: BTreeMap::from([(GapId(1), (Placement::Order(vec![SideIx(1)]), ResolvedBy::Person))]), ..Recorded::default() };
    assert!(open(&Reading::of(&merged, pieces.clone(), &earlier).expect("read"), 0));
    assert_eq!(settled(&Reading::of(&merged, pieces, &Recorded::default()).expect("read"), 0), Placement::Own, "taken out by hand they are the merger's own");
}

/// Words of the merger's own that take the place of a gap together with what stood behind
/// it are the merger's own, and not a gap left out.
#[test]
fn own_words_that_take_the_next_line_too_are_the_mergers_own() {
    let (mut t, base) = Texts::of("One.\nTwo.\nThree.\n");
    let head = t.write(&base, HEAD, "Two.\n", "");
    let side = t.write(&base, SIDE, "Two.", "Two and more.");
    let merged = t.merged(&base, head, side, true);
    let laid = t.laid(&merged);
    assert_eq!((t.spell(&laid).as_str(), merged.composed.gaps[0].kind), ("One.\n and moreThree.\n", GapKind::Corner));
    let by_hand = t.write(&laid, HAND, " and moreThree.\n", "Words of mine");
    assert_eq!(settled(&Reading::of(&merged, by_hand, &Recorded::default()).expect("read"), 0), Placement::Own);

    let (mut t, base) = Texts::of("One.\nTwo.\nThree.\nFour.\nFive.\n");
    let (head, side) = (t.put_lines(&base, 1, 2, 5), t.put_lines(&base, 2, 3, 6));
    let merged = t.merged(&base, head, side, true);
    let laid = t.laid(&merged);
    assert_eq!(merged.composed.gaps[0].kind, GapKind::Moves);
    let whole = t.spell(&laid);
    let by_hand = t.write(&laid, HAND, &whole, "Words of mine");
    assert_eq!(settled(&Reading::of(&merged, by_hand, &Recorded::default()).expect("read"), 0), Placement::Own);
}
