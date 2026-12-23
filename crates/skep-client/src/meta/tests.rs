//! The three forms against the wire's spelling and the signed body's own
//! composer, the recognition against every near miss, and the words of many
//! names over a board that answers from one record.

use std::cell::RefCell;

use serde_json::{json, Value};
use skep_identity::{entry_body_make_link, unit_span, EntrySlot, LinkSlots};

use super::*;
use crate::address::parse_address;
use crate::board::frames::T_PIECE;

const TREE: &str = "1.0.1.0.9";
const FILE: &str = "1.0.1.0.7";
const RECORD: &str = "1.0.1.0.8";

/// Returns `width` positions of the record's own words from `first` on.
fn said(first: u64, width: u64) -> StoredIspan {
    StoredIspan { chain: format!("{RECORD}.0.1"), first, width }
}

/// Returns the span the board stores for `width` positions at `start`.
fn span(start: &str, width: u64) -> LinkSpan {
    LinkSpan { start: start.to_string(), width: format!("{}{width}", "0.".repeat(start.split('.').count() - 1)) }
}

/// Returns a link's value with these slots.
fn link(from: Vec<LinkSpan>, to: Vec<LinkSpan>, ty: Vec<LinkSpan>) -> LinkValue {
    LinkValue { from, to, ty, at: Some(9), retracted_at: None }
}

/// Returns the stored span `width` wide at `start`, as the entry's composer
/// takes it.
fn entry_span(start: &str, width: u32) -> Span {
    let start = parse_address(start).unwrap().tumbler().clone();
    let width = (1..start.len()).map(|_| Nat::from(0u32)).chain([Nat::from(width)]).collect::<Vec<_>>();
    Span::new(start, Tumbler::new(width).unwrap()).unwrap()
}

#[test]
fn each_form_is_the_wires_frame_and_the_body_over_the_spans_it_names() {
    let (file, words, target) = (parse_address(FILE).unwrap(), entry_span("1.0.1.0.8.0.1.3", 5), entry_span("1.0.1.0.8.0.1.20", 4));
    let ty = |ty: &str| unit_span(&parse_address(ty).unwrap());
    let to_file = [unit_span(&file)];

    let named = path(TREE, &[said(3, 5)], FILE, Some("n")).unwrap();
    assert_eq!(
        named.frame,
        json!({"op": "make_link", "home": TREE, "id": "n",
            "from": {"spans": [{"start": "1.0.1.0.8.0.1.3", "width": "5"}]},
            "to": {"addrs": [FILE]},
            "ty": {"addrs": ["1.1.0.1.0.1.0.3.27.1"]}})
    );
    assert_eq!(named.body, entry_body_make_link(LinkSlots { from: EntrySlot(std::slice::from_ref(&words)), to: EntrySlot(&to_file), ty: EntrySlot(&[ty(T_PATH)]) }));

    let run = executable(TREE, FILE, None).unwrap();
    assert_eq!(
        run.frame,
        json!({"op": "make_link", "home": TREE, "from": {"addrs": []}, "to": {"addrs": [FILE]}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.27.2.1"]}})
    );
    assert_eq!(run.body, entry_body_make_link(LinkSlots { from: EntrySlot(&[]), to: EntrySlot(&to_file), ty: EntrySlot(&[ty(T_EXECUTABLE)]) }));

    let pointed = symlink(TREE, &[said(3, 5)], &[said(20, 4)], None).unwrap();
    assert_eq!(
        pointed.frame,
        json!({"op": "make_link", "home": TREE,
            "from": {"spans": [{"start": "1.0.1.0.8.0.1.3", "width": "5"}]},
            "to": {"spans": [{"start": "1.0.1.0.8.0.1.20", "width": "4"}]},
            "ty": {"addrs": ["1.1.0.1.0.1.0.3.27.3"]}})
    );
    assert_eq!(pointed.body, entry_body_make_link(LinkSlots { from: EntrySlot(&[words]), to: EntrySlot(&[target]), ty: EntrySlot(&[ty(T_SYMLINK)]) }));
}

#[test]
fn a_form_that_would_name_nothing_or_no_document_is_not_composed() {
    let words = [said(1, 4)];
    assert_eq!(path("1.0.1.0.9.1", &words, FILE, None), Err(FormFault::Home("1.0.1.0.9.1".into())), "a version is no tree");
    assert_eq!(path(TREE, &[], FILE, None), Err(FormFault::NoWords));
    assert_eq!(path(TREE, &[said(1, 0)], FILE, None), Err(FormFault::Span(said(1, 0))));
    let elsewhere = StoredIspan { chain: format!("{RECORD}.0.2"), first: 1, width: 1 };
    assert_eq!(path(TREE, std::slice::from_ref(&elsewhere), FILE, None), Err(FormFault::Span(elsewhere)), "a link is no word");
    for no_document in ["1.0.1.0.7.1", "1.0.1", "1.0.1.0.7.0.2.1", "seven", ""] {
        assert_eq!(path(TREE, &words, no_document, None), Err(FormFault::Document(no_document.into())));
        assert_eq!(executable(TREE, no_document, None), Err(FormFault::Document(no_document.into())));
    }
    assert_eq!(symlink(TREE, &words, &[], None), Err(FormFault::NoTarget));
    assert_eq!(symlink(TREE, &[], &words, None), Err(FormFault::NoWords));
}

#[test]
fn a_stored_link_is_one_of_the_three_only_in_its_kinds_own_shape() {
    let (words, target, file) = (span("1.0.1.0.8.0.1.3", 5), span("1.0.1.0.8.0.1.20", 4), span(FILE, 1));
    let kind = |ty: &str| vec![span(ty, 1)];
    let of = |from: &[&LinkSpan], to: &[&LinkSpan], ty: Vec<LinkSpan>| Link::of(&link(from.iter().map(|s| (*s).clone()).collect(), to.iter().map(|s| (*s).clone()).collect(), ty));

    assert_eq!(of(&[&words], &[&file], kind(T_PATH)), Some(Link::Path { words: vec![said(3, 5)], document: FILE.into() }));
    assert_eq!(of(&[], &[&file], kind(T_EXECUTABLE)), Some(Link::Executable { document: FILE.into() }));
    assert_eq!(of(&[&words], &[&target], kind(T_SYMLINK)), Some(Link::Symlink { words: vec![said(3, 5)], target: vec![said(20, 4)] }));

    // Another kind, a parent of one, and a slot of two kinds.
    let regular = "1.1.0.1.0.1.0.3.27.2.2";
    for other in [kind(T_PIECE), kind("1.1.0.1.0.1.0.3.27"), kind("1.1.0.1.0.1.0.3.27.2"), kind(regular), vec![span(T_PATH, 1), span(T_SYMLINK, 1)], vec![span(T_PATH, 2)], vec![]] {
        assert_eq!(of(&[&words], &[&file], other.clone()), None, "{other:?}");
        assert_eq!(of(&[], &[&file], other.clone()), None, "{other:?}");
    }
    // A path to two documents, to a version, to words, and to a wider span.
    for to in [vec![&file, &file], vec![&span("1.0.1.0.7.1", 1)], vec![&target], vec![&span(FILE, 2)], vec![]] {
        assert_eq!(of(&[&words], &to, kind(T_PATH)), None, "{to:?}");
        assert_eq!(of(&[], &to, kind(T_EXECUTABLE)), None, "{to:?}");
    }
    assert_eq!(of(&[&file], &[&file], kind(T_PATH)), None, "a path's words are words");
    assert_eq!(of(&[&words], &[&file], kind(T_EXECUTABLE)), None, "an executable link has no words");
    assert_eq!(of(&[&words], &[], kind(T_SYMLINK)), None, "a symlink points somewhere");
    assert_eq!(of(&[&words], &[&file], kind(T_SYMLINK)), None, "and at words");
}

// ── the words of many names ───────────────────────────────────────────────

/// The dial of these tests: what a read of too long an answer, or a refusal,
/// makes of a request.
#[derive(Debug, Clone, PartialEq)]
struct TooLong;

/// A record's values, answered as the board answers `retrieve_i`.
struct Words {
    values: Vec<Option<Vec<u8>>>,
    /// The most positions one request is answered for; past it `refuse`
    /// says how it is met.
    most: u64,
    refuse: fn(&Value) -> Result<Value, TooLong>,
    asked: RefCell<Vec<Vec<(String, u64)>>>,
}

impl Words {
    fn of(text: &str) -> Words {
        Words { values: text.bytes().map(|b| Some(vec![b])).collect(), most: u64::MAX, refuse: |_| Err(TooLong), asked: RefCell::default() }
    }

    fn read(&self, frame: &Value) -> Result<Value, TooLong> {
        let spans: Vec<(String, u64)> = frame["spans"].as_array().unwrap().iter().map(|s| (s["start"].as_str().unwrap().to_string(), s["width"].as_str().unwrap().parse().unwrap())).collect();
        let positions: u64 = spans.iter().map(|(_, width)| width).sum();
        assert!(spans.len() <= 4096 && positions <= 131_072, "a request past the board's budget: {} spans, {positions} positions", spans.len());
        self.asked.borrow_mut().push(spans.clone());
        if positions > self.most {
            return (self.refuse)(frame);
        }
        let mut items = Vec::new();
        for (start, width) in spans {
            let first: usize = start.rsplit_once('.').unwrap().1.parse().unwrap();
            for k in 0..width as usize {
                let value = self.values.get(first - 1 + k).cloned().flatten().map(|value| json!({"atom_hex": crate::hex::encode(&value)}));
                items.push(json!({"at": format!("{RECORD}.0.1.{}", first + k), "width": "1", "value": value}));
            }
        }
        Ok(json!({"resp": "i_delivery", "as_of": 9, "items": items}))
    }

    fn words(&self, names: &[Vec<StoredIspan>]) -> Result<Vec<String>, WordsFault<TooLong>> {
        self.within(names, u64::MAX)
    }

    /// Reads the names, keeping `most` bytes of them at most.
    fn within(&self, names: &[Vec<StoredIspan>], most: u64) -> Result<Vec<String>, WordsFault<TooLong>> {
        let slots: Vec<&[StoredIspan]> = names.iter().map(Vec::as_slice).collect();
        words(&slots, most, |frame| self.read(frame), |_| true).map(|texts| texts.into_iter().map(|text| String::from_utf8(text).unwrap()).collect())
    }

    fn requests(&self) -> usize {
        self.asked.borrow().len()
    }
}

/// Returns the board's refusal of a list past its budget.
fn too_many(_: &Value) -> Result<Value, TooLong> {
    Ok(json!({"resp": "rejected", "code": "too_many_items", "op": "retrieve_i", "disposition": "permanent"}))
}

#[test]
fn names_whose_words_stand_side_by_side_come_back_apart() {
    // `a.txt` and `b.txt` on addresses that follow one another, `c\nd` with a
    // line break in it, `src/e.rs` of two spans, and a name of no words.
    let board = Words::of("a.txtb.txtc\ndsrc/.rse");
    let names = [vec![said(1, 5)], vec![said(6, 5)], vec![said(11, 3)], vec![said(14, 4), said(21, 1), said(18, 3)], vec![]];
    assert_eq!(board.words(&names).unwrap(), ["a.txt", "b.txt", "c\nd", "src/e.rs", ""]);
    assert_eq!(board.requests(), 1);
    assert_eq!(board.asked.borrow()[0].len(), 6, "each span is asked by itself");
}

#[test]
fn a_wide_set_of_names_goes_by_lists_and_a_refused_list_as_its_halves() {
    let names: Vec<Vec<StoredIspan>> = (0..4097).map(|k| vec![said(1 + k % 5, 1)]).collect();
    let board = Words::of("hello");
    let texts = board.words(&names).unwrap();
    assert_eq!((texts.len(), &texts[0], &texts[4096]), (4097, &"h".to_string(), &"e".to_string()));
    assert_eq!(board.asked.borrow().iter().map(Vec::len).collect::<Vec<_>>(), [4096, 1]);

    // The same names read whole however the list is refused, and one name of
    // many positions down to the most a request is answered for.
    for refuse in [too_many as fn(&Value) -> Result<Value, TooLong>, |_: &Value| Err(TooLong)] {
        let board = Words { most: 2, refuse, ..Words::of("hello") };
        assert_eq!(board.words(&[vec![said(1, 5)], vec![said(4, 2)]]).unwrap(), ["hello", "lo"]);
        let asked: Vec<Vec<(String, u64)>> = board.asked.borrow().clone();
        let span = |first: u64, width: u64| (format!("{RECORD}.0.1.{first}"), width);
        assert_eq!(asked, [vec![span(1, 5), span(4, 2)], vec![span(1, 5)], vec![span(1, 2)], vec![span(3, 3)], vec![span(3, 1)], vec![span(4, 2)], vec![span(4, 2)]]);
    }
}

#[test]
fn a_read_of_words_that_fails_says_what_failed() {
    let refused = |v: Value| move |_: &Value| Ok::<Value, TooLong>(v.clone());
    let slot = [said(1, 5)];

    let withheld = json!({"resp": "rejected", "code": "withheld", "op": "retrieve_i", "site": {"addr": RECORD}});
    let fault = words(&[&slot], u64::MAX, refused(withheld), |_| true).unwrap_err();
    assert!(matches!(&fault, WordsFault::Read(fault) if matches!(&**fault, ListFault::Refused { about, rejection, .. } if about == "1.0.1.0.8.0.1.1" && rejection.code() == "withheld")), "{fault:?}");

    // One position refused for its size is the read's refusal: no half is
    // left to ask for.
    let one = [said(1, 1)];
    assert_eq!(words(&[&one], u64::MAX, |_| Err(TooLong), |_| true), Err(ListFault::Read(TooLong).into()));
    let short = json!({"resp": "i_delivery", "items": [{"at": "1.0.1.0.8.0.1.1", "width": "4", "value": {"content": "four"}}]});
    assert!(matches!(words(&[&slot], u64::MAX, refused(short), |_| true), Err(WordsFault::Read(fault)) if matches!(*fault, ListFault::Shape { .. })), "fewer positions than were asked");

    // A position that holds nothing is named by its address.
    let board = Words { values: vec![Some(b"a".to_vec()), None], ..Words::of("") };
    assert_eq!(board.words(&[vec![said(1, 1)], vec![said(1, 2)]]), Err(WordsFault::Nothing { address: format!("{RECORD}.0.1.2") }));
}

/// What names weigh is told by the answers alone.
///
/// One position may hold a long value, and many names may cover it. So the
/// read ends at the value that passes the bound, and no part after it is
/// asked for.
#[test]
fn a_read_of_words_stops_at_the_value_that_passes_its_bound() {
    let long = "x".repeat(10);
    let board = || Words { values: vec![Some(long.clone().into_bytes()), Some(b"b".to_vec())], ..Words::of("") };
    // Two requests: 4,096 names of the one long value, then one of a byte.
    let mut names = vec![vec![said(1, 1)]; 4096];
    names.push(vec![said(2, 1)]);
    let weight = 4096 * 10 + 1;

    let at_it = board();
    let texts = at_it.within(&names, weight).unwrap();
    assert_eq!((&texts[0], &texts[4095], &texts[4096], at_it.requests()), (&long, &long, &"b".to_string(), 2), "at the bound every name is read");
    for (most, requests) in [(weight - 1, 2), (weight - 2, 1), (10, 1), (9, 1), (0, 1)] {
        let board = board();
        assert_eq!(board.within(&names, most), Err(WordsFault::TooHeavy { most }));
        assert_eq!(board.requests(), requests, "at a bound of {most}");
    }
    assert_eq!(board().within(&[vec![], vec![]], 0).unwrap(), ["", ""], "a name of no words weighs nothing");
}

#[test]
fn a_read_in_parts_holds_the_boards_budget_and_the_dialers_cap() {
    let shape = |parts: Vec<Vec<Stretch>>| parts.into_iter().map(|part| part.into_iter().map(|s| (s.span, s.into, s.width)).collect::<Vec<_>>()).collect::<Vec<_>>();
    assert_eq!(shape(cut(&[], |_| 0)), Vec::<Vec<_>>::new());
    assert_eq!(shape(cut(&[0], |_| 0)), Vec::<Vec<_>>::new(), "no position is asked for nothing");
    assert_eq!(shape(cut(&[131_072], |_| 0)), [[(0, 0, 131_072)]]);
    assert_eq!(shape(cut(&[131_073], |_| 0)), [[(0, 0, 131_072)], [(0, 131_072, 1)]]);
    assert_eq!(shape(cut(&[3, 0, 131_071], |_| 0)), [vec![(0, 0, 3), (2, 0, 131_069)], vec![(2, 131_069, 2)]]);
    // No more positions than an answer within the cap has room for, and one
    // at least.
    let room = (MAX_ANSWER_BYTES - frames::I_DELIVERY_ENVELOPE) as u64;
    assert_eq!(shape(cut(&[5], |_| room / 2)), [[(0, 0, 2)], [(0, 2, 2)], [(0, 4, 1)]]);
    assert_eq!(shape(cut(&[2], |_| u64::MAX)), [[(0, 0, 1)], [(0, 1, 1)]]);
}
