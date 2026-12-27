//! The owner's lines, read and folded: the fingerprint and the written key as
//! another program would work them out, which line counts for a value, and what a
//! list of values holds. What a board gives is `tests/it/allow.rs`'s.

use skep_registry::Hex64;

use super::*;
use crate::address::parse_address;
use crate::allow::values::Values;
use crate::leak_gate::{values_in, Matter, OwnSecrets};

fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

fn key(byte: u8) -> Key {
    Key::of([byte; 32])
}

/// A line at the `n`th link of a first document, for `value` under `key`, which
/// takes the place of the line at `replaces`: read, signed and standing.
fn line(n: u64, value: &[u8], key: Option<Key>, replaces: Option<u64>) -> Line {
    let print = key.as_ref().map_or([0; 32], |key| key.fingerprint(value));
    let at = |n: u64| addr(&format!("1.0.1.0.1.0.2.{n}"));
    Line {
        link: at(n),
        says: AllowLine { fingerprint: Hex64::new(crate::hex::encode(&print)).expect("hex"), key: addr("1.0.1.0.70.0.1.1"), dead_since: None, replaces: replaces.map(at) },
        key,
        taken_back: false,
        signed: true,
    }
}

fn lines(lines: Vec<Line>) -> Lines {
    Lines { read: LinesRead::default(), lines }
}

/// The link that lets `value` pass, by its last number.
fn by(lines: &Lines, value: &[u8]) -> Option<u64> {
    lines.by(value).map(|line| line.to_string().rsplit('.').next().and_then(|n| n.parse().ok()).expect("a number"))
}

/// THE FINGERPRINT IS FOR GOOD, so it is held to a value that was worked out from
/// BLAKE3's paper by another program: keyed by the thirty-two bytes, over the tag
/// and the value behind its length. The written key reads back, and nothing near
/// it does.
#[test]
fn the_fingerprint_and_the_written_key_are_as_another_program_makes_them() {
    let bytes: [u8; 32] = std::array::from_fn(|n| n as u8);
    let print = Key::of(bytes).fingerprint(b"a made-up value, two lines\nand no secret");
    assert_eq!(crate::hex::encode(&print), "3c92b7f3647050ee07c1d6de111c0f09b9403e61670d301b288e29708b9109ba");
    let text = Key::of(bytes).text();
    assert_eq!((text.len() as u64, &text[..18], &text[18..24]), (KEY_WIDTH, "skep-allow-key-v1:", "000102"));
    assert_eq!(Key::parse(text.as_bytes()), Some(Key::of(bytes)));
    let (cut, long, high) = (&text[..81], format!("{text}0"), text.to_uppercase());
    for other in [cut, &long, &high, &text[18..], &format!(" {text}")] {
        assert_eq!(Key::parse(other.as_bytes()), None);
    }
    assert_eq!(format!("{:?}", Key::of(bytes)), "Key(…)", "and it prints as none of itself");
}

/// ONE LINE COUNTS FOR ONE VALUE: the latest, by what each says it replaces, and
/// only where it stands. An older one never counts again, whatever became of the
/// newer.
#[test]
fn the_latest_line_for_a_value_counts_where_it_stands_and_no_older_one_does() {
    let (a, b): (&[u8], &[u8]) = (b"one value", b"another one");
    let first = || line(3, a, Some(key(1)), None);
    assert_eq!(by(&lines(vec![first()]), a), Some(3));
    assert_eq!(by(&lines(vec![first()]), b), None);
    assert_eq!(by(&lines(vec![first()]), b"one valu"), None, "no part of it");
    assert_eq!(by(&lines(vec![first()]), b"one value "), None, "and nothing longer");
    let newer = || line(5, a, Some(key(1)), Some(3));
    assert_eq!(by(&lines(vec![first(), newer()]), a), Some(5));

    let taken_back = |line: Line| Line { taken_back: true, ..line };
    let unsigned = |line: Line| Line { signed: false, ..line };
    let unread = |line: Line| Line { key: None, ..line };
    for (what, newer) in [("taken back", taken_back(newer())), ("signed by a key that is gone", unsigned(newer())), ("its key unread", unread(newer()))] {
        assert_eq!(by(&lines(vec![first(), newer]), a), None, "{what}: the older one stays away");
    }
    assert_eq!(by(&lines(vec![taken_back(first())]), a), None);
    assert_eq!(by(&lines(vec![unsigned(first())]), a), None);
    assert_eq!(by(&lines(vec![unread(first())]), a), None);

    // A copy of the first, sent again, names nothing, and so counts for nothing;
    // one that names an older line is no newer one either.
    let gone = || vec![first(), taken_back(newer())];
    let after = |more: Vec<Line>| lines(gone().into_iter().chain(more).collect());
    assert_eq!(by(&after(vec![line(7, a, Some(key(1)), None)]), a), None);
    assert_eq!(by(&after(vec![line(7, a, Some(key(1)), Some(3))]), a), None);
    assert_eq!(by(&after(vec![line(7, a, Some(key(1)), Some(5))]), a), Some(7), "one that names the latest is the next");
    assert_eq!(after(Vec::new()).latest(a).map(|line| line.link.to_string()), Some("1.0.1.0.1.0.2.5".into()), "and it is the one to name");
    // Under another key the same value is the same value.
    assert_eq!(by(&lines(vec![first(), line(9, a, Some(key(2)), Some(3))]), a), Some(9));
    // A line for another value that names this one takes its place, and lets
    // that other one pass not at all: it is no first line of its own.
    let crossed = lines(vec![first(), line(9, b, Some(key(1)), Some(3))]);
    assert_eq!((by(&crossed, a), by(&crossed, b)), (None, None));
}

/// WHICH LINE COUNTS FOR THE VALUE OF ANOTHER is told by the lines alone: the
/// latest that took its place, from an older one, from a copy of one, and from a
/// second one written at the same moment, whose fingerprint is the same. Under
/// another key that cannot be told, so the line is named and not taken for it.
#[test]
fn the_line_that_counts_is_found_from_one_that_does_not() {
    let (a, b): (&[u8], &[u8]) = (b"one value", b"another one");
    let of = |lines: &Lines, named: u64| {
        let same = lines.of_the_value_of(&addr(&format!("1.0.1.0.1.0.2.{named}")))?;
        let last = |link: &Address| link.to_string().rsplit('.').next().and_then(|n| n.parse::<u64>().ok()).expect("a number");
        Some((last(&same.latest.link), same.unlike.iter().map(last).collect::<Vec<_>>()))
    };
    let first = || line(3, a, Some(key(1)), None);
    let held = lines(vec![first(), line(4, b, Some(key(1)), None), line(5, a, Some(key(1)), Some(3)), line(7, a, Some(key(1)), None), line(8, a, Some(key(1)), Some(3))]);
    for named in [3, 5, 7, 8] {
        assert_eq!(of(&held, named), Some((5, vec![])), "from {named}");
    }
    assert_eq!((of(&held, 4), of(&held, 9)), (Some((4, vec![])), None));
    assert_eq!(by(&held, a), Some(5), "which is the one that lets it pass");

    let two_keys = || vec![first(), line(6, a, Some(key(2)), None)];
    assert_eq!(of(&lines(two_keys()), 3), Some((3, vec![6])));
    assert_eq!(of(&lines(two_keys()), 6), Some((6, vec![3])));
    let gone = |n: usize| lines(two_keys().into_iter().enumerate().map(|(at, line)| Line { taken_back: at == n, ..line }).collect());
    assert_eq!(of(&gone(1), 3), Some((3, vec![])), "one that is taken back lets nothing pass");
    let unread = lines(vec![Line { key: None, ..first() }, line(4, b, Some(key(1)), None)]);
    assert_eq!(of(&unread, 3), Some((3, vec![4])), "with its own key unread, any other may be its value's");
}

/// AN ANSWER THAT NO LONGER STANDS KEEPS WHAT IT LET PASS: a send before the look
/// that failed may have given the value out, and then the answer is what says so.
#[test]
fn an_answer_whose_line_is_gone_still_names_what_it_let_out() {
    let token = ["gh", "p_", "a1B2c3d4E5f6g7H8i9J0k1L2m3N4o5P6q7R8"].concat();
    let own = OwnSecrets::none();
    let held = lines(vec![line(3, token.as_bytes(), Some(key(1)), None)]);
    let mut answer = crate::leak_gate::look_past(Matter::of_text("the page", format!("x {token} y").as_bytes(), &own), || held).expect("let pass");
    let before = answer.said();
    for gone in [Lines::none(), Lines::not_read("the board does not answer")] {
        let stopped = answer.still(&gone).expect_err("no line lets it pass");
        assert_eq!((stopped.matches.len(), stopped.lines.unread.is_some()), (1, gone.read().unread.is_some()));
        assert_eq!(answer.said(), before);
        assert!(answer.said().none_found().is_none() && answer.said().told()[1].contains("let pass by the owner's line 1.0.1.0.1.0.2.3"));
    }
    let newer = lines(vec![line(3, token.as_bytes(), Some(key(1)), None), line(5, token.as_bytes(), Some(key(1)), Some(3))]);
    assert!(answer.still(&newer).is_ok());
    assert_eq!(answer.let_pass()[0].by, addr("1.0.1.0.1.0.2.5"), "told by the line that lets it pass by then");
}

/// WHAT COULD NOT BE LOOKED INTO IS NAMED BESIDE WHAT IS LET PASS, in an answer that
/// lets the act go on as in one that stops it.
#[test]
fn words_the_board_withholds_are_named_beside_a_value_let_pass() {
    use crate::leak_gate::{Passage, Unlooked};
    use crate::publication::Ispan;
    let token = |end: &str| ["gh", "p_", &"a1B2c3d4E5f6g7H8i9J0k1L2m3N4o5P6q7R8"[..36 - end.len()], end].concat();
    let (draft, theirs, own) = (addr("1.0.1.0.70"), addr("1.0.2.0.64"), OwnSecrets::none());
    let session = Token::parse(&"5e".repeat(16)).expect("a token");
    let judged = |text: &str| {
        let words: Vec<Vec<u8>> = text.bytes().map(|byte| vec![byte]).collect();
        let passages = vec![Passage::new_words(Ispan::new(draft.clone(), 1, words.len() as u64), Some(1), &words), Passage::withheld(Ispan::new(theirs.clone(), 1, 9))];
        let held = lines(vec![line(3, token("one").as_bytes(), Some(key(1)), None)]);
        crate::leak_gate::look_past(Matter::of_version(&draft, passages, &own, &session), || held)
    };
    let said = judged(&format!("x {} y ", token("one"))).expect("let pass").said();
    assert_eq!((said.let_pass.len(), &said.unlooked[..], said.none_found()), (1, &[Unlooked::Withheld(theirs.clone())][..], None));
    assert!(said.told().iter().any(|line| line.contains("words of document 1.0.2.0.64")), "{:?}", said.told());
    let stopped = judged(&format!("x {} {} ", token("one"), token("two"))).expect_err("another stops it");
    assert_eq!((stopped.matches.len(), stopped.let_pass.len(), stopped.unlooked.len()), (1, 1, 1));
}

/// THE NUMBER OF ONE AMONG SEVERAL IS WHERE IT STANDS, from the left on its own
/// line: whatever is let pass already, whichever order another line has them in,
/// and though one of them stands there twice.
#[test]
fn values_on_one_line_are_numbered_as_they_stand_there() {
    let token = |end: &str| ["gh", "p_", &"a1B2c3d4E5f6g7H8i9J0k1L2m3N4o5P6q7R8"[..36 - end.len()], end].concat();
    let own = OwnSecrets::none();
    let (a, b, c) = (token("aaa"), token("bbb"), token("ccc"));
    let page = format!("{a} {b} {c}\nplain\n{c} {a} {c} {b}\n{b}\n");
    let listed = |passes: &[&String]| {
        let held = lines(passes.iter().zip(3..).map(|(value, n)| line(n, value.as_bytes(), Some(key(1)), None)).collect());
        Values::of(values_in(Matter::of_text("t", page.as_bytes(), &own), &held), &held)
    };
    let told = |found: &Values, value: &str| found.values.iter().find(|one| one.whole() == Some(value.as_bytes())).expect("listed").places.iter().map(ToString::to_string).collect::<Vec<_>>();
    let nth = |line: u64, n: usize, of: usize| format!("t, line {line} (number {n} of {of} there, from the left)");
    for passes in [vec![], vec![&a], vec![&b], vec![&c, &a], vec![&a, &b, &c]] {
        let found = listed(&passes);
        assert_eq!(told(&found, &a), [nth(1, 1, 3), nth(3, 2, 4)]);
        assert_eq!(told(&found, &b), [nth(1, 2, 3), nth(3, 4, 4), "t, line 4".to_string()]);
        assert_eq!(told(&found, &c), [nth(1, 3, 3), nth(3, 1, 4), nth(3, 3, 4)]);
        let order = |found: &Values| found.values.iter().map(|one| one.whole().expect("whole").to_vec()).collect::<Vec<_>>();
        assert_eq!(order(&found), [a.as_bytes(), b.as_bytes(), c.as_bytes()], "in the order of the text, whatever passes");
        let mut third = listed(&passes);
        third.on_lines(3, 3);
        assert_eq!(order(&third), [c.as_bytes(), a.as_bytes(), b.as_bytes()], "and of the lines asked for");
    }
}

/// ONE VALUE IS LISTED ONCE, by every place it stands at, whichever lines were
/// asked for; and one whose end was not seen has no line to be made.
#[test]
fn a_value_is_listed_once_with_every_place() {
    let token = |end: &str| ["gh", "p_", &"a1B2c3d4E5f6g7H8i9J0k1L2m3N4o5P6q7R8"[..36 - end.len()], end].concat();
    let (one, two) = (token("one"), token("two"));
    let page = format!("a {one}\nb {two}\nc {one} {one}\n");
    let own = OwnSecrets::none();
    let held = lines(vec![line(3, two.as_bytes(), Some(key(1)), None)]);
    let listed = |page: &str| Values::of(values_in(Matter::of_text("the page", page.as_bytes(), &own), &held), &held);
    let mut found = listed(&page);
    let told = |found: &Values| found.values.iter().map(|value| (value.places.iter().map(ToString::to_string).collect::<Vec<_>>(), value.by.is_some())).collect::<Vec<_>>();
    let twice = |n: usize| format!("the page, line 3 (number {n} of 2 there, from the left)");
    let first = (vec!["the page, line 1".to_string(), twice(1), twice(2)], false);
    assert_eq!(told(&found), [first.clone(), (vec!["the page, line 2".to_string()], true)]);
    found.on_lines(3, 9);
    assert_eq!(told(&found), [first], "the other places are told all the same");
    assert!(!format!("{found:?}").contains(&one[4..30]), "and nothing prints it");
}

/// NOTHING HIDES BEHIND A VALUE THAT IS LET PASS, nor in it: one that begins inside
/// it is a secret of its own, of whichever kind, and is stopped until a line lets it
/// pass by itself; and so is one that reaches out of it or stands beside it.
#[test]
fn what_stands_in_or_beside_a_value_let_pass_is_judged_by_itself() {
    let token = |end: &str| ["gh", "p_", &"a1B2c3d4E5f6g7H8i9J0k1L2m3N4o5P6q7R8"[..36 - end.len()], end].concat();
    let address = |password: &str| format!("postgres://admin:{password}@db.example.net");
    let own = OwnSecrets::none();
    let judged = |page: &str, passes: &[&str]| {
        let held = lines(passes.iter().zip(3..).map(|(value, n)| line(n, value.as_bytes(), Some(key(1)), None)).collect());
        match crate::leak_gate::look_past(Matter::of_text("the page", page.as_bytes(), &own), || held) {
            Ok(answer) => (Vec::new(), answer.let_pass().len()),
            Err(stopped) => (stopped.matches.iter().map(|one| one.kind.told()).collect(), stopped.let_pass.len()),
        }
    };
    let (one, two) = (token("one"), token("two"));
    let (of_an_address, of_github) = ("an address with a password in it", "a token of GitHub's");
    let both = address(&one);
    assert_eq!(judged(&both, &[]), (vec![of_an_address, of_github], 0));
    assert_eq!(judged(&both, &[&both]), (vec![of_github], 1), "the token in the address is a secret of its own");
    assert_eq!(judged(&both, &[&one]), (vec![of_an_address], 1));
    assert_eq!(judged(&both, &[&both, &one]), (vec![], 2));
    assert_eq!(judged(&format!("{one} {two}"), &[&one]), (vec![of_github], 1));
    assert_eq!(judged(&format!("{two}\n{one}\n{two}"), &[&one]), (vec![of_github, of_github], 1));
    assert_eq!(judged(&format!("{one}{two}"), &[&one]), (vec![of_github, of_github], 0), "two run together are another value");
    let row = format!("{one}{two}");
    assert_eq!(judged(&row, &[&row]), (vec![of_github], 1), "and the second in it is one more, which nobody chose");
    assert_eq!(judged(&row, &[&row, &two]), (vec![], 2));
}
