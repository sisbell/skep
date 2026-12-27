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
    let first = (vec!["the page, line 1".to_string(), "the page, line 3".to_string()], false);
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
