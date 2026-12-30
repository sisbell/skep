//! Runs of a merge's words held against what each side and each version has, no board asked.

use super::*;
use crate::merge::compose::SideIx;

/// The page, a side's draft and the draft that quotes.
const DOCS: [&str; 3] = ["1.0.1.0.1", "1.0.1.0.2", "1.0.1.0.3"];

fn of(doc: usize, from: u64, width: u64) -> Ispan {
    Ispan::new(crate::address::parse_address(DOCS[doc]).unwrap(), from, width)
}

/// The page is 40 words. One side wrote five behind the tenth; the other took out those from
/// the eleventh to the twentieth.
fn composed() -> Vec<Ispan> {
    vec![of(0, 1, 10), of(1, 1, 5), of(0, 21, 20)]
}

fn writer() -> Vec<Ispan> {
    vec![of(0, 1, 10), of(1, 1, 5), of(0, 11, 30)]
}

fn remover() -> Vec<Ispan> {
    vec![of(0, 1, 10), of(0, 21, 20)]
}

fn known(versions: Vec<Vec<Ispan>>) -> Known {
    Known { composed: composed(), sides: vec![remover(), writer()], first: vec![of(0, 1, 40)], versions }
}

/// Returns whether each run of `text` is one that somebody has so, nobody's hand in it.
fn had(known: &Known, text: &[Ispan]) -> bool {
    let whole = Zone { from: 1, to: width(&known.composed) + 1, start: false, end: false };
    let runs = runs(known, text, &whole, None).unwrap();
    runs.iter().all(|run| known.each().any(|other| has_so(run, other, &known.composed, text, &|_, _, _| Ok(false)).unwrap()))
}

/// What one side wrote and the other's removal are nobody's together, however a letter was
/// taken out around them or a word typed. Each side's own stretch is that side's.
#[test]
fn a_run_is_undecided_where_nobody_has_it_so() {
    let none = known(Vec::new());
    for text in [composed(), vec![of(1, 1, 5), of(0, 21, 1)], vec![of(1, 1, 4), of(0, 23, 2)], vec![of(1, 1, 5), of(2, 1, 3), of(0, 21, 2)]] {
        assert!(!had(&none, &text), "{text:?}");
    }
    for text in [writer(), remover(), vec![of(0, 5, 6), of(1, 1, 5)], vec![of(1, 2, 2)], vec![of(0, 3, 2), of(1, 1, 5)], vec![of(1, 1, 5), of(0, 15, 2), of(0, 21, 5)], vec![of(0, 30, 2), of(1, 1, 5)]] {
        assert!(had(&none, &text), "{text:?}");
    }
    assert!(had(&known(vec![composed()]), &composed()), "a version has it so");
    let parted = vec![of(0, 1, 10), of(1, 1, 5), of(2, 50, 9), of(0, 21, 20)];
    assert!(!had(&known(vec![parted.clone()]), &composed()), "the version has a word more between them");
    assert!(had(&known(vec![parted.clone()]), &parted));
}

/// A whole line with a word in it is told from a word, an empty line and a line's end.
#[test]
fn a_line_of_somebodys_own_has_a_word_and_both_its_ends() {
    use Sort::{Blank, Break, Mark, Word};
    for (sorts, behind, ahead, whole) in [
        (vec![Word, Break], true, false, true),
        (vec![Word, Break], false, false, false),
        (vec![Word], true, true, true),
        (vec![Break, Mark, Break], false, false, true),
        (vec![Break, Blank, Break], false, false, false),
        (vec![Break], true, true, false),
        (vec![Break, Word], false, false, false),
    ] {
        assert_eq!(has_a_line(&sorts, behind, ahead), whole, "{sorts:?}, behind {behind}, ahead {ahead}");
    }
}

/// Words that were put in are found by the states around the write, and the two that can have
/// come together are looked for wherever the write can have put them.
#[test]
fn what_a_quotation_put_in_is_told_by_the_draft_before_it_and_after_it() {
    let put = |before: Vec<Ispan>, then: Vec<Ispan>| Put { before, then, whole: false };
    let plain = put(vec![of(2, 1, 9)], vec![of(2, 1, 4), of(0, 1, 6), of(2, 5, 5)]);
    assert_eq!((plain.words(), plain.window()), (vec![of(0, 1, 6)], vec![of(0, 1, 6)]));
    // What follows begins as the quotation does: it can stand before that or behind it.
    let again = put(vec![of(0, 1, 3), of(2, 1, 5)], vec![of(0, 1, 3), of(0, 7, 2), of(0, 1, 3), of(2, 1, 5)]);
    assert_eq!(again.window(), vec![of(0, 1, 3), of(0, 7, 2), of(0, 1, 3)]);
    let zone = Zone { from: 1, to: 36, start: false, end: false };
    let (missing, seam) = ([of(0, 11, 10)], (15, 16));
    let meet = |text: &[Ispan]| meet_in(text, &missing, seam, &zone, &composed());
    assert!(meet(&composed()) && meet(&[of(1, 5, 1), of(2, 1, 2), of(0, 22, 3)]));
    assert!(!meet(&writer()) && !meet(&[of(1, 1, 5)]) && !meet(&[of(1, 5, 1), of(0, 12, 1), of(0, 21, 3)]));
    assert!(stood_between(&writer(), &missing, seam, &composed()) && !stood_between(&remover(), &missing, seam, &composed()));
}

/// What stands in a text in its version's order is told from what was put there besides.
#[test]
fn the_words_of_a_version_are_told_from_what_was_quoted_beside_them() {
    let base = [of(0, 1, 40)];
    assert_eq!(in_order(&[of(0, 1, 10), of(0, 21, 20)], &base), Some(vec![(11, 31), (1, 11)]));
    assert_eq!(in_order(&[of(0, 30, 5), of(0, 1, 40)], &base).map(|kept| kept.iter().map(|(from, to)| to - from).sum()), Some(40));
    assert_eq!(in_order(&[of(1, 1, 5), of(0, 1, 4)], &base), Some(vec![(6, 10)]));
}

/// One choice is asked once, whichever merges leave it. The same words beside another change
/// are another choice.
#[test]
fn a_choice_of_two_merges_is_one_where_the_words_meet_the_same() {
    let removed = |after: u64| Removed { side: SideIx(0), after: of(0, 1, 40).address_at(after - 1), before: of(0, 1, 40).address_at(20) };
    let gap = |removed: Vec<Removed>| Gap {
        id: GapId(1),
        kind: GapKind::Line,
        after: None,
        before: None,
        ispans: vec![(SideIx(1), of(1, 1, 5))],
        placed: Placement::After,
        settled: false,
        resolved_by: None,
        spots: Vec::new(),
        removed,
    };
    assert!(is_the_same(&gap(vec![removed(10)]), &gap(vec![removed(9)])) && is_the_same(&gap(Vec::new()), &gap(Vec::new())));
    assert!(!is_the_same(&gap(vec![removed(10)]), &gap(Vec::new())));
    assert!(!is_the_same(&gap(vec![removed(10)]), &gap(vec![Removed { before: None, ..removed(9) }])));
}

// ── a merge of spelled texts, quoted ──────────────────────────────────────

use crate::merge::settle::tests::{Texts, HAND, HEAD, PAGE, SIDE};

const NUMBERS: &str = "One.\nTwo here.\nThree.\nFour.\nFive.\n";

/// Two versions of a page and their merge, whose gap somebody quotes.
struct Quoted {
    t: Texts,
    head: Vec<Ispan>,
    side: Vec<Ispan>,
    merged: Merged,
}

impl Quoted {
    /// Each side with the edits it made, the text that stood and the text in its place.
    fn of(head: &[(&str, &str)], side: &[(&str, &str)]) -> Quoted {
        let (mut t, page) = Texts::of(NUMBERS);
        let head = head.iter().fold(page.clone(), |text, (old, new)| t.write(&text, HEAD, old, new));
        let side = side.iter().fold(page.clone(), |text, (old, new)| t.write(&text, SIDE, old, new));
        Quoted::between(t, &page, head, side)
    }

    fn between(t: Texts, page: &[Ispan], head: Vec<Ispan>, side: Vec<Ispan>) -> Quoted {
        let merged = t.merged(page, head.clone(), side.clone(), true);
        assert_eq!(merged.composed.gaps.iter().filter(|gap| !by_the_rules(gap)).count(), 1, "the premise: {:?}", merged.composed.gaps);
        Quoted { t, head, side, merged }
    }

    /// The head took the third line out, and the side wrote on at the end of the second.
    fn line_below() -> Quoted {
        Quoted::of(&[("Three.\n", "")], &[("here.", "here. Or never.")])
    }

    fn laid(&self) -> Vec<Ispan> {
        self.t.laid(&self.merged)
    }

    /// The merged text with `new` written over `old`.
    fn written(&mut self, old: &str, new: &str) -> Vec<Ispan> {
        let laid = self.laid();
        self.t.write(&laid, HAND, old, new)
    }

    /// The words of `text` from `first` up to the end of `last`.
    fn from(&self, text: &[Ispan], first: &str, last: &str) -> Vec<Ispan> {
        let whole = self.t.spell(text);
        clipped(text, whole.find(first).unwrap() as u64 + 1, (whole.find(last).unwrap() + last.len()) as u64 + 1)
    }

    /// The merge as it is only quoted, in a draft that reads `text`.
    fn came(&self, text: Vec<Ispan>) -> Came {
        let page = crate::address::parse_address(PAGE).unwrap();
        Came { stands: false, text, ..Came::landed(self.merged.clone(), page, 1) }
    }

    fn asked(&self, came: &Came) -> Result<bool, Refusal> {
        let sorts = |text: &[Ispan]| Ok(self.t.spell(text).bytes().map(|b| Sort::of(Some(&vec![b]))).collect());
        Ok(!came.open(&came.reading()?, &sorts)?.is_empty())
    }

    fn holds(&self, what: &str, came: &Came, asked: bool) {
        assert_eq!(self.asked(came), Ok(asked), "{what}: {:?}", self.t.spell(&came.text));
    }
}

fn told(puts: Vec<Put>) -> History {
    History::Told { puts, only_quoted: false, made_of: None }
}

fn put(before: &[Ispan], then: &[Ispan]) -> Put {
    Put { before: before.to_vec(), then: then.to_vec(), whole: false }
}

/// What is typed at the place and what is taken out there: while words of the one side and
/// the removal of the other still stand together it is asked, whatever kind of gap it is.
#[test]
fn an_edit_of_the_quoted_place_decides_only_what_it_takes_apart_or_writes_anew() {
    let mut q = Quoted::line_below();
    for (what, old, new, asked) in [
        ("as it was quoted", "One.", "One.", true),
        ("a letter behind it gone", "Four.", "our.", true),
        ("the whole line behind it gone", "Four.\n", "", false),
        ("a word more", "never.", "never. Really.", true),
        ("the line's end written anew with a word", "never.\nFour", "never. So.\nFour", true),
        ("a letter for another", "never", "nevur", true),
        ("an empty line between", "never.\n", "never.\n\n", true),
        ("a word before the next line", "\nFour", "\nSo Four", true),
        ("a line between", "never.\n", "never.\nThree and a half.\n", false),
        ("one side's words gone", " Or never.", "", false),
        ("the line written anew", "Two here. Or never.", "Count to three.", false),
        ("one word of the side's left", "Or never.", "Or in spring.", true),
    ] {
        let text = if old == new { q.laid() } else { q.written(old, new) };
        q.holds(what, &q.came(text), asked);
    }
    // Of each word a letter is gone, and nobody wrote another.
    let short = q.written("Or ", "r ");
    let short = q.t.write(&short, HAND, "never", "ever");
    q.holds("no word of the side's whole", &q.came(short), true);
    // What the other side took out is put back, whole or in part.
    let laid = q.laid();
    let four = q.t.spell(&laid).find("Four").unwrap() as u64 + 1;
    for piece in ["Three.\n", "ree.\n"] {
        let back = q.from(&q.side, piece, piece);
        q.holds("put back", &q.came(spliced(&laid, four, four, &back)), false);
    }
    // Two additions that meet at a line's edge, and words beside a move, a removal around
    // them, and two removals.
    let mut adds = Quoted::two_additions();
    for (old, new) in [("Half", "alf"), ("never", "neve"), ("Half", "So Half")] {
        let text = adds.written(old, new);
        adds.holds("two additions", &adds.came(text), true);
    }
    let (mut t, page) = Texts::of(NUMBERS);
    let head = t.put_lines(&page, 4, 4, 3);
    let side = t.write(&page, SIDE, "Three.\n", "Three.\nHalf more.\n");
    let mut cut = Quoted::between(t, &page, head, side);
    let at_the_seam = cut.t.spell(&cut.laid()).find("Half more.\n").unwrap() + "Half more.\n".len();
    let laid = cut.laid();
    let next = cut.t.spell(&clipped(&laid, at_the_seam as u64 + 1, at_the_seam as u64 + 5));
    let text = cut.written(&format!("more.\n{next}"), &format!("more.\nSo {next}"));
    cut.holds("a cut", &cut.came(text), true);
    let mut removals = Quoted::of(&[("Two here.\nThree.\n", "")], &[("Three.\nFour.\n", "")]);
    for (old, new) in [("Five", "Fives"), ("Five", "ive"), ("One.\nFive", "One.ive"), ("\nFive", "\nSo Five")] {
        let text = removals.written(old, new);
        removals.holds("two removals", &removals.came(text), true);
    }
}

impl Quoted {
    /// The head put a line in below the one that the side wrote on at the end of.
    fn two_additions() -> Quoted {
        let (mut t, page) = Texts::of(NUMBERS);
        let head = t.write(&page, HEAD, "Three.", "Half more.\nThree.");
        let side = t.write(&page, SIDE, "here.", "here. Or never.");
        let merged = t.merged(&page, head.clone(), side.clone(), true);
        assert!(merged.composed.gaps.len() == 2 && merged.composed.gaps.iter().all(|gap| gap.kind == GapKind::Line), "{:?}", merged.composed.gaps);
        Quoted { t, head, side, merged }
    }
}

/// One side's own line is that side's, a letter taken out of it too; so is a part that takes
/// it alone. A version that has the place so, a word of its own in it, has it public.
#[test]
fn what_a_side_or_a_version_has_so_is_asked_nothing() {
    let mut q = Quoted::line_below();
    let laid = q.laid();
    let line = q.from(&laid, "Two here", "never.\n");
    q.holds("the line alone", &q.came(line.clone()), false);
    q.holds("the line before the page", &q.came([line.clone(), q.head.clone()].concat()), false);
    q.holds("the line behind the page", &q.came([q.head.clone(), line.clone()].concat()), false);
    let short = q.t.write(&line, HAND, "never", "nver");
    q.holds("a letter of it gone", &q.came(short), false);
    let both = q.from(&laid, "Two here", "Four.\n");
    for (part, asked) in [(line, false), (both, true)] {
        q.holds("a part", &Came { part: Some(part), ..q.came(laid.clone()) }, asked);
    }
    let version = q.written("\nFour", "\nHence Four");
    for (text, asked) in [(version.clone(), false), (laid.clone(), true)] {
        q.holds("a version with a word between", &Came { since: vec![version.clone()], ..q.came(text) }, asked);
    }
    q.holds("a version has it", &Came { base: Some(laid.clone()), ..q.came(laid) }, false);
}

/// A removal at the end of the merged text, or at its beginning, has nothing behind it: it is
/// asked where the lines stand in their own place, or where all of the merge was quoted.
#[test]
fn a_removal_at_an_end_is_asked_in_its_place_and_not_where_a_line_was_put() {
    let last = Quoted::of(&[("Five.\n", "")], &[("Four.", "Four. Or never.")]);
    let first = Quoted::of(&[("One.\n", "")], &[("here.", "here. Or never.")]);
    for (q, line, at_the_end) in [(last, "Four. Or never.\n", true), (first, "Two here. Or never.\n", false)] {
        let laid = q.laid();
        let line = q.from(&laid, line, line);
        let beside = |other: &[Ispan]| if at_the_end { [other, &line].concat() } else { [&line, other].concat() };
        q.holds("the whole merge", &q.came(laid.clone()), true);
        q.holds("the line alone", &q.came(line.clone()), false);
        let on = |text: Vec<Ispan>| Came { base: Some(q.head.clone()), ..q.came(text) };
        q.holds("in its place in the page", &on(laid.clone()), true);
        q.holds("the rest of the page gone", &on(line.clone()), true);
        q.holds("beside the page's own", &on(beside(&q.head)), false);
    }
}

/// The version that a draft goes on from has the line, and the draft has not. Who took it out
/// is told by the draft before and after each write that put words into it.
#[test]
fn who_took_the_line_out_is_told_by_what_was_put_into_the_draft() {
    let q = Quoted::line_below();
    let (laid, own) = (q.laid(), q.side.clone());
    let went_on = |history: History| Came { base: Some(own.clone()), history, ..q.came(laid.clone()) };
    let without = |text: &[Ispan], piece: &str| {
        let at = q.t.spell(text).find(piece).unwrap() as u64 + 1;
        spliced(text, at, at + piece.len() as u64, &[])
    };
    let both_out = without(&own, "Two here. Or never.\nThree.\n");
    let elsewhere = without(&laid, "One.\n");
    let place = q.from(&laid, "never.\n", "Four.\n");
    let whole = |put: Put| Put { whole: true, ..put };
    for (what, puts, asked) in [
        ("nothing was put in", vec![], false),
        ("the place was quoted", vec![put(&[], &laid)], true),
        ("another line was, once it was out", vec![put(&elsewhere, &laid)], false),
        ("another line was, before it was out", vec![put(&without(&own, "One.\n"), &own)], false),
        ("the line was put back, the one below out already", vec![put(&both_out, &laid)], false),
        ("a merge set the draft so", vec![whole(put(&own, &laid))], true),
        ("a merge set it so, without the words around", vec![whole(put(&own, &place))], true),
        ("a merge set the draft so, once both lines were out", vec![whole(put(&both_out, &laid))], true),
        ("a merge set the draft, and it was out already", vec![whole(put(&laid, &laid))], false),
        ("it was out, then the place was quoted too", vec![put(&elsewhere, &laid), put(&[], &laid)], true),
    ] {
        let came = went_on(told(puts));
        assert_eq!(came.asks_its_history(), Ok(true), "{what}");
        q.holds(what, &came, asked);
    }
    q.holds("nobody asked", &went_on(History::Unasked), true);
    assert_eq!(q.came(q.from(&laid, "Two here", "never.\n")).asks_its_history(), Ok(false), "one side has it so");
    // Quoted before the line that it is a part of, it can stand at either end of what is alike.
    let place = q.from(&laid, "Two here", "Four.\n");
    let twice = [q.from(&own, "One", "One.\n"), place, q.from(&own, "Two here", "Five.\n")].concat();
    q.holds("quoted before the page's own", &Came { text: twice.clone(), ..went_on(told(vec![put(&own, &twice)])) }, true);
    // On a page of its own nothing but a quotation can have brought the line.
    for (what, puts, asked) in [("the writer's text was quoted", vec![put(&[], &own)], false), ("the place was", vec![put(&[], &laid)], true), ("nothing had the line", vec![put(&elsewhere, &laid)], true)] {
        q.holds(what, &Came { history: told(puts), ..q.came(laid.clone()) }, asked);
    }
    // A draft that is to be a page of its own goes on from no version, and was made of one.
    let elsewhere = History::Told { puts: vec![put(&elsewhere, &laid)], only_quoted: false, made_of: Some(own.clone()) };
    q.holds("made of the writer's version", &Came { history: elsewhere, ..q.came(laid.clone()) }, false);
    // Of a line that words were taken out of, the quotation brings that.
    let q = Quoted::of(&[("here.", "here. Or never.")], &[("Three", "ree")]);
    let laid = q.laid();
    let at = q.t.spell(&laid).find("ree.\n").unwrap() as u64 + 1;
    let before = spliced(&laid, at, at + 5, &[]);
    q.holds("the shortened line was put in the place of its own", &Came { base: Some(q.head.clone()), history: told(vec![put(&before, &laid)]), ..q.came(laid) }, true);
}

/// Where the past is gone, the owner is taken for whoever took the line out only if other
/// words of the text account for each quotation; and where the board is busy that is said.
#[test]
fn without_the_past_a_removal_is_the_owners_where_each_quotation_is_accounted_for() {
    let q = Quoted::line_below();
    let (laid, own) = (q.laid(), q.side.clone());
    let doc = |text: &str| crate::address::parse_address(text).unwrap();
    let (page, typed) = ([Ispan::new(doc("1.1.0.1.0.9"), 1, 6)], [Ispan::new(doc(HAND), 500, 4)]);
    let gone = |quotations: Option<usize>| History::Gone { quotations, drafts: vec![doc(HAND)], made_of: None };
    let with = |other: &[Ispan]| [other, &laid].concat();
    let place = q.from(&laid, "Two here", "Four.\n");
    let moved = [q.from(&laid, "never", "Four.\n"), q.from(&laid, "One", "Or "), q.from(&laid, "Five", "Five.\n")].concat();
    for (what, text, quotations, asked) in [
        ("none can be of the merge", laid.clone(), Some(0), false),
        ("none, and the owner moved the lines", moved, Some(0), false),
        ("one that nothing shows", laid.clone(), Some(1), true),
        ("one of another page", with(&page), Some(1), false),
        ("two, and one other passage", with(&page), Some(2), true),
        ("one, and words that were typed", with(&typed), Some(1), true),
        ("the draft was set whole", with(&page), None, true),
        ("the place itself behind the page", [own.clone(), place].concat(), Some(1), true),
    ] {
        let mut q = Quoted::line_below();
        q.t.know("1.1.0.1.0.9", "Other.");
        q.t.know(HAND, &" ".repeat(600));
        q.holds(what, &Came { base: Some(own.clone()), history: gone(quotations), ..q.came(text) }, asked);
    }
    let made = History::Gone { quotations: Some(0), drafts: Vec::new(), made_of: Some(own.clone()) };
    q.holds("made of the writer's version", &Came { history: made, ..q.came(laid.clone()) }, false);
    // The words around the place were put in, and other words account for the quotation.
    let split = [q.from(&own, "One", "never.\n"), page.to_vec(), q.from(&own, "Three", "Five.\n"), q.from(&laid, "Two here", "Four.\n")].concat();
    let mut two = Quoted::line_below();
    two.t.know("1.1.0.1.0.9", "Other.");
    two.holds("the place behind it, another page within", &Came { base: Some(own.clone()), history: gone(Some(1)), ..two.came(split) }, true);
    let busy = |base: &[Ispan]| q.asked(&Came { base: Some(base.to_vec()), history: History::Unread { busy: Refusal::HistoryBusy, made_of: None }, ..q.came(laid.clone()) });
    assert_eq!((busy(&own), busy(&q.head)), (Err(Refusal::HistoryBusy), Ok(true)));
}
