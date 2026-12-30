//! The unit suite of an edit: what its plan sends, and what a person is told.
//!
//! The plan against a scripted board, its frame, its caps and its answers to a
//! call are held in the shell's suite of `text.edit`.

use super::super::draft::tests::{text_of, DOC, READ_AT};
use super::*;

/// New bytes that are no text go as hex, a value a byte.
#[test]
fn new_bytes_that_are_no_text_go_as_hex() {
    let text = text_of(json!([{"content": "ab"}, {"hex": "c328"}, {"content": "cd"}]));
    let cut = Net { at: 3, width: 1, new: 3..5 };
    assert_eq!(cut.frame(&text), json!({"at": frames::place(3), "width": "1", "values": [{"hex": "c328"}]}));
    let whole = Net { at: 1, width: 0, new: 5..7 };
    assert_eq!(whole.frame(&text), frames::minted(1, 0, "cd"));
    assert_eq!((cut.minted(), whole.minted()), (2, 2));
}

/// Returns whether a draft that reads `now` has `edits` already.
fn has(now: &str, edits: &[(&str, &str)]) -> bool {
    let (mut text, before) = (text_of(json!([{"content": now}])), text_of(json!([{"content": now}])));
    let pairs: Vec<Pair<'_>> = edits.iter().map(|&(old, new)| Pair { old, new }).collect();
    let plan = plan(DOC, &mut text, READ_AT, &pairs).unwrap_or_else(|refused| panic!("a plan: {}", refused.value));
    has_it(DOC, &before, &text, &net(&plan.pieces), &pairs)
}

/// A draft that reads as an edit leaves it is told, by its whole text.
///
/// The old words stand once within the new ones there, so that the edit would
/// be made again: at their start, at their end, between two parts, and over two
/// pairs of which the second changes what the first brought.
#[test]
fn an_edit_that_a_draft_has_already_is_told() {
    assert!(has("a cat and a dog.", &[("cat", "cat and a dog")]));
    assert!(has("the big cat", &[("cat", "big cat")]));
    assert!(has("say (it) now", &[("it", "(it)")]));
    assert!(has("a new red door, shut", &[("red", "new red door, shut")]));
    assert!(has("(one) or (six)", &[("one", "(one)"), ("six", "(six)")]));
    assert!(has("one\ntwo\n", &[("one\n", "one\ntwo\n")]));
    assert!(has("x z", &[("x", "x y"), ("y", "z")]));
}

/// An edit that the draft does not have is never taken for one that it has.
///
/// The bytes that it adds stand beside their place, and the draft reads
/// otherwise than the edit would have left any text; and one that takes words
/// out, or puts others in their place, is none that stands.
#[test]
fn an_edit_that_a_draft_lacks_is_not_taken_for_one_it_has() {
    assert!(!has("a bok", &[("bok", "book")]));
    assert!(!has("a cat, and a dog", &[("cat", "cat and a dog")]));
    assert!(!has("a cat", &[("cat", "dog")]));
    assert!(!has("(one) or six", &[("one", "(one)"), ("six", "(six)")]), "one of two is not both");
    assert!(!has("a cat and a dog", &[(" and a dog", "")]));
    assert!(!has("a cat and a dog", &[("cat", "cat and a dog"), ("a cat", "one cat")]));
    let same = text_of(json!([{"content": "a"}]));
    assert!(!has_it(DOC, &same, &same, &[], &[Pair { old: "a", new: "a" }]), "no change is none that it has");
}

/// Returns the lines that a person is told, where `old` is to be made `new` in a
/// draft that reads `now` and holds `old` more than once.
fn told(now: &str, old: &str, new: &str) -> Value {
    let read = Read { text: text_of(json!([{"content": now}])), as_of: READ_AT };
    let answer = prepare(DOC, read, &[Pair { old, new }], To::Person).expect_err("old words that stand more than once").value;
    assert_eq!(answer["cause"], "not_unique", "{answer}");
    answer["new_at"].clone()
}

/// Where the new words hold the old ones more than once, an edit that is made is
/// told by its line when it is typed again.
///
/// It is not told where the old words would stand more than once without it too:
/// the edit was never made there, since it would have been refused.
#[test]
fn an_edit_whose_new_words_hold_the_old_twice_is_told_where_it_stands() {
    assert_eq!(told("one\na red and red door\n", "red", "a red and red"), json!([2]));
    assert_eq!(told("red red", "red", "red red"), json!([1]));
    for (now, new) in [("a red door, a red wall", "a red and red"), ("red, or a red and red door", "a red and red"), ("red red blue", "blue"), ("red red", "")] {
        assert_eq!(told(now, "red", new), json!([]), "{now}");
    }
}

/// The rows of an edit show what went beside what came, whole.
#[test]
fn an_edits_rows_show_what_went_and_what_came() {
    let (mut text, before) = (text_of(json!([{"content": "one\ntwo\nthree\n"}])), text_of(json!([{"content": "one\ntwo\nthree\n"}])));
    let long: String = (0..40).map(|n| format!("line {n}\n")).collect();
    let plan = plan(DOC, &mut text, READ_AT, &[Pair { old: "two\n", new: &long }]).unwrap_or_else(|_| panic!("a plan"));
    let (rows, masked) = compared(&before, &text, &plan.pieces).expect("rows");
    assert_eq!((rows.len(), masked), (1 + 1 + 1 + 40 + 1, false), "{rows:?}");
    assert_eq!((rows[2].as_str(), rows[3].as_str()), ("-2\ttwo", "+2\tline 0"));
}

/// The search for an edit that a draft has already is one walk of the text.
///
/// Words of one letter, a quarter of a million of them, and an edit whose new
/// words are as many: every place of the text is nearly theirs.
#[test]
fn a_text_of_one_letter_is_searched_in_one_walk() {
    let many = "a".repeat(MAX_NEW_BYTES - 1);
    let began = std::time::Instant::now();
    assert!(has(&format!("{many}{many}b"), &[("b", &format!("{many}b"))]));
    assert!(began.elapsed() < std::time::Duration::from_secs(20), "{:?}", began.elapsed());
}
