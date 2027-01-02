use std::time::Duration;

use skep_identity::{canonical_record, Enrollment, Fingerprint, MAX_RECORD_BYTES};

use super::*;
use crate::sign::{signer_from_seed, signer_from_seed_under};

// What two programs that share no code with skep made: seven lines, each with
// its answer, its check and its signs, over the two numbers below; and what was
// taken and what refused of 58 lines and answers.
const SIGNS: &str = include_str!("worked/signs.txt");
const ANSWERS: &str = include_str!("worked/answers.txt");
const READINGS: &str = include_str!("worked/readings.txt");

const NUMBER: [u8; 16] = [0x5a, 0x1c, 0x93, 0xe0, 0x7b, 0x42, 0xd8, 0xf6, 0x1e, 0x09, 0xc4, 0xa7, 0x35, 0x2f, 0xb8, 0x6d];
const OWN: [u8; 16] = [0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0];
const NUMBER_TEXT: &str = "B8E97-R3V8B-CFC7G-9RJKK-ABXRD-M";

fn number() -> Result<[u8; 16], NoChance> {
    Ok(NUMBER)
}

fn own() -> Result<[u8; 16], NoChance> {
    Ok(OWN)
}

fn no_chance() -> Result<[u8; 16], NoChance> {
    Err(NoChance)
}

fn memory() -> Memory {
    Memory::take().expect("128 MB")
}

/// One published case: its title, the line, the answer and what is said of them.
struct Case {
    title: &'static str,
    line: &'static str,
    answer: &'static str,
    check: &'static str,
    signs: &'static str,
    four: &'static str,
}

impl Case {
    fn record(&self) -> Vec<u8> {
        spelling::from_base64(&self.rows()[1..self.rows().len() - 1].concat().into_bytes()).unwrap()[48..].to_vec()
    }

    fn rows(&self) -> Vec<&'static str> {
        self.answer.lines().collect()
    }
}

fn cases() -> Vec<Case> {
    let blocks = |text: &'static str| text.strip_prefix("== ").unwrap().split("\n== ").map(|block| block.split_once('\n').unwrap()).collect::<Vec<_>>();
    let cases: Vec<Case> = blocks(SIGNS)
        .into_iter()
        .zip(blocks(ANSWERS))
        .map(|((title, said), (of, answer))| {
            assert_eq!(title, of);
            let value = |name: &str| said.lines().find_map(|row| row.trim_start().strip_prefix(name)?.trim_start().strip_prefix(": ")).unwrap();
            Case { title, line: value("line"), answer, check: value("check"), signs: value("signs"), four: value("beside «In»") }
        })
        .collect();
    assert_eq!(cases.len(), 7);
    cases
}

fn line(text: &str) -> Line {
    Line::read(text.as_bytes()).unwrap_or_else(|refused| panic!("{text}: {refused}"))
}

/// An answer over the fixed number with a check that fits `line`, whatever `record` is.
fn fitting(line: &Line, record: &[u8]) -> String {
    use hmac::Mac;
    answer::spelled(&OWN, &signs::check(line, &OWN, record).finalize().into_bytes(), record)
}

fn key(seed: u8, anchor: bool, label: &str) -> Enrollment {
    Enrollment::new(signer_from_seed(&[seed; 32]).public_key().clone(), anchor, Some(label.into())).unwrap()
}

fn record(keys: &[Enrollment]) -> Vec<u8> {
    canonical_record(keys, None).into_bytes()
}

/// A line of `kind` with the fixed number.
fn of_kind(kind: Kind) -> Line {
    let name = if kind == Kind::Hire { " \"scribe\"" } else { "" };
    line(&format!("skep-line-1 {} https://board.example 1.0.1 1 {NUMBER_TEXT} 2026-12-31T14:32Z{name}", kind.word()))
}

/// A source of numbers that is the same at each run.
struct Chance(u64);

impl Chance {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % n
    }
}

/// CLIENT-3014 to CLIENT-3017, CLIENT-3081 to CLIENT-3089: each published case,
/// made on both machines to the last sign, and read back.
#[test]
fn the_worked_values_come_out_on_both_machines() {
    for case in cases() {
        let read = line(case.line);
        // Made 59 seconds into its minute, which are left off.
        let until = UNIX_EPOCH + Duration::from_secs(1_798_727_579);
        let made = Line::make_by(read.act.clone(), &read.origin, &read.account, read.principal, until, number).unwrap();
        assert_eq!(made.text().as_str(), case.line, "{}", case.title);
        assert_eq!(read.text().as_str(), case.line, "{}", case.title);
        assert_eq!(read.number.0, NUMBER);

        let record = case.record();
        let answer = read.answer_by(&record, memory(), own).unwrap();
        // The file's blocks were split at the line end that closes each.
        assert_eq!(answer.text(), format!("{}\n", case.answer.trim_end()), "{}", case.title);
        assert_eq!(answer.signs().to_string(), case.signs, "{}", case.title);
        let bytes = spelling::from_base64(case.rows()[1..case.rows().len() - 1].concat().as_bytes()).unwrap();
        assert_eq!((&bytes[..16], crate::hex::encode(&bytes[16..48]).as_str()), (&OWN[..], case.check), "{}", case.title);

        let memory = memory();
        let arrived = made.fit(case.answer.as_bytes(), &memory).unwrap().arrived(memory);
        let let_in = arrived.signs_typed(case.signs).expect(case.title);
        assert_eq!((let_in.record.as_bytes(), let_in.four.to_string().as_str()), (&record[..], case.four), "{}", case.title);
        assert!(answer.four_typed(case.four), "{}", case.title);
        // Neither stands for the other.
        assert!(!answer.four_typed(case.signs) && arrived.signs_typed(case.four).is_none(), "{}", case.title);
    }
}

/// What `readings.txt` says was done to an answer's rows.
fn done_to(rows: &[&str], what: &str) -> String {
    let mut r: Vec<String> = rows.iter().map(ToString::to_string).collect();
    let last = r.len() - 1;
    match what {
        "as it is" | "given to the line for another's place" | "given to a line for another account" => {}
        "blanks around every row" => r.iter_mut().for_each(|row| *row = format!("  {row} \r")),
        "the third row lost" => drop(r.remove(2)),
        "the last row lost" => drop(r.pop()),
        "the first row lost" => drop(r.remove(0)),
        "one sign lost in the middle" => {
            r[9].remove(20);
        }
        "one sign changed in the middle" => {
            let other = if r[9].as_bytes()[20] == b'A' { "B" } else { "A" };
            r[9].replace_range(20..21, other);
        }
        "two rows joined into one" => {
            let next = r.remove(4);
            r[3].push_str(&next);
        }
        "all in one row" => r = vec![r[0].clone(), r[1..last].concat(), r[last].clone()],
        "another version" => r[0] = r[0].replace("skep-answer-1", "skep-answer-2"),
        "empty rows before, between and behind" => {
            r.insert(last, " ".into());
            r.insert(5, String::new());
            r.splice(0..0, [String::new(), " ".into()]);
            r.extend([String::new(), String::new()]);
        }
        "one empty row behind the last" => r.push(String::new()),
        "a line end of CR LF behind every row" => r.iter_mut().for_each(|row| row.push('\r')),
        "twelve signs as one row behind the last" => r.push("PGP5 FVXK Z3W4".into()),
        "the same behind an empty row" => r.extend([String::new(), "PGP5 FVXK Z3W4".into()]),
        "a second answer behind the first" => r.extend(r.clone()),
        "a word before the first row" => r.insert(0, "Here it is:".into()),
        "a tab behind a row" => r[4].push('\t'),
        other => panic!("nobody knows how to do {other:?}"),
    }
    r.join("\n") + "\n"
}

/// CLIENT-3086, CLIENT-3087, CLIENT-3121, CLIENT-3122: each published reading,
/// and of each answer that is refused the reason.
#[test]
fn what_the_published_readings_take_and_refuse_is_taken_and_refused() {
    let cases = cases();
    let join = line(cases[0].line);
    let memory = memory();
    let mut reasons = Vec::new();
    for row in READINGS.lines() {
        let (due, what) = row.split_once(" | ").unwrap();
        let taken = if let Some(text) = what.strip_prefix("line | «") {
            Line::read(text.strip_suffix('»').unwrap().replace('⏎', "\n").as_bytes()).is_ok()
        } else {
            let what = what.strip_prefix("answer | ").unwrap();
            let (to, text) = match (what, what.strip_prefix("a full last row, ")) {
                (_, Some(what)) => (line(cases[6].line), done_to(&cases[6].rows(), what)),
                ("given to the line for another's place", _) => (line(cases[1].line), cases[0].answer.to_string()),
                ("given to a line for another account", _) => (line(&cases[0].line.replace(" 1.0.1 ", " 1.0.7 ")), cases[0].answer.to_string()),
                ("a record with a line end", _) => (line(cases[0].line), fitting(&join, &[cases[0].record(), b"\n".to_vec()].concat())),
                _ => (line(cases[0].line), done_to(&cases[0].rows(), what)),
            };
            let said = to.fit(text.as_bytes(), &memory);
            if let Err(refused) = &said {
                reasons.push((what.to_string(), *refused));
            }
            said.is_ok()
        };
        assert_eq!(taken, due == "taken", "{row}");
    }
    assert_eq!(READINGS.lines().count(), 58);
    let reason = |what: &str| reasons.iter().find(|(of, _)| of == what).unwrap_or_else(|| panic!("{what} was refused")).1;
    for what in ["the third row lost", "the last row lost", "the first row lost", "one sign lost in the middle"] {
        assert_eq!(reason(what), AnswerRefused::NotWhole, "{what}");
    }
    for what in ["twelve signs as one row behind the last", "the same behind an empty row", "a second answer behind the first"] {
        assert_eq!(reason(what), AnswerRefused::CameAlong, "{what}");
    }
    for what in ["two rows joined into one", "all in one row", "a tab behind a row", "a word before the first row"] {
        assert!(matches!(reason(what), AnswerRefused::Misspelled(_)), "{what}");
    }
    for what in ["one sign changed in the middle", "given to the line for another's place", "given to a line for another account"] {
        assert_eq!(reason(what), AnswerRefused::NotThisLine, "{what}");
    }
    assert_eq!(reason("another version"), AnswerRefused::OtherVersion(2));
    assert_eq!(reason("a record with a line end"), AnswerRefused::NoRecord);
}

/// CLIENT-3087: a line that is taken is written again as it came, whatever was
/// done to it, and each change of it but the moment's makes the check another.
#[test]
fn a_changed_line_is_refused_or_read_as_what_it_says_and_makes_another_check() {
    use hmac::Mac;
    let texts = [cases()[0].line, cases()[4].line, r#"skep-line-1 hire http://[2001:db8::1]:8080 1.0.1.1.4 54 B8E97-R3V8B-CFC7G-9RJKK-ABXRD-M 2026-12-31T14:32Z "a\\b\u001b c""#];
    let signs = [" ", "\t", "\r", "\n", "\"", "\\", "/", "-", ".", ":", "0", "1", "2", "9", "a", "b", "f", "u", "O", "I", "Z", "T", "[", "]", "\u{a0}", "\u{2028}", "\u{301}", "\u{7f}", "\u{85}", "\u{feff}", "\0", "é", "\\n", "\\u000b", "\\u000B", "\\ud800", "+"];
    let mut chance = Chance(20_270_101);
    let (mut taken, mut refused) = (0, 0);
    for _ in 0..20_000 {
        let from = texts[chance.below(3)];
        let mut text: Vec<String> = from.chars().map(String::from).collect();
        for _ in 0..=chance.below(3) {
            let at = chance.below(text.len());
            match chance.below(4) {
                0 => text.insert(at, signs[chance.below(signs.len())].into()),
                1 => drop(text.remove(at)),
                2 => text[at] = signs[chance.below(signs.len())].into(),
                _ => text.insert(at, text[at].clone()),
            }
        }
        let text = text.concat();
        let Ok(read) = Line::read(text.as_bytes()) else {
            refused += 1;
            continue;
        };
        taken += 1;
        assert_eq!(read.text().as_str(), text.trim_matches([' ', '\r', '\n']), "another spelling was taken");
        let was = line(from);
        let same_but_the_moment = text.trim_matches([' ', '\r', '\n']).replace(&read.until, &was.until) == from;
        let check = |line: &Line| signs::check(line, &OWN, b"record").finalize().into_bytes();
        assert_eq!(check(&read) == check(&was), same_but_the_moment, "{text:?}");
    }
    assert!(taken > 500 && refused > 10_000, "{taken} taken, {refused} refused");
}

/// CLIENT-3000, CLIENT-3081 to CLIENT-3084: what the rules leave out of each
/// field.
#[test]
fn every_field_of_a_line_has_one_spelling() {
    let whole = cases()[3].line;
    let with = |from: &str, to: &str| {
        assert!(whole.contains(from), "{from}");
        Line::read(whole.replace(from, to).as_bytes())
    };
    for (from, to, wherein) in [
        ("1.0.1.1.4", "1.0.+1.1.4", "its account"),
        ("1.0.1.1.4", "1.0.1.0.1", "its account"),
        ("1.0.1.1.4", "1", "its account"),
        ("1.0.1.1.4", "1.0.18446744073709551616", "its account"),
        (" 54 ", " +54 ", "its principal"),
        (" 54 ", " -54 ", "its principal"),
        (" 54 ", " 18446744073709551616 ", "its principal"),
        ("ABXRD-M", "ABXR-DM", "its number"),
        ("ABXRD-M", "ABXRD-N", "its number"),
        ("ABXRD-M", "ABXRD-MM", "its number"),
        ("B8E97", "B8EO7", "its number"),
        ("12-31T", "02-29T", "the moment it runs out"),
        ("T14:32Z", "T24:00Z", "the moment it runs out"),
        ("T14:32Z", "T14:60Z", "the moment it runs out"),
        ("T14:32Z", "T14:32:00Z", "the moment it runs out"),
        ("2026-", "0000-", "the moment it runs out"),
        ("\"scribe\"", "\"scr\\/ibe\"", "the agent's name"),
        ("\"scribe\"", "\"a\\nb\"", "the agent's name"),
        ("\"scribe\"", "\"a\\u001Bb\"", "the agent's name"),
        ("\"scribe\"", "\"a\" \"b\"", "the agent's name"),
        (" hire ", " join ", "more stands in it than its kind has"),
    ] {
        assert_eq!(with(from, to).unwrap_err(), LineRefused::Misspelled(wherein), "{from} → {to}");
    }
    for (from, to) in [(" 54 ", " 18446744073709551615 "), (" 54 ", " 0 "), ("2026-12-31T", "2028-02-29T"), ("\"scribe\"", "\" \""), ("\"scribe\"", "\"a\\rb\"")] {
        assert!(with(from, to).is_ok(), "{from} → {to}");
    }
    // A name is as long as a key's may be, in bytes.
    assert!(with("scribe", &"é".repeat(64)).is_ok());
    assert!(with("scribe", &"é".repeat(65)).is_err());
}

/// Each reason a line is refused for, told by its kind; none repeats the row.
#[test]
fn a_refused_line_says_why_and_shows_nothing_of_its_number() {
    let whole = cases()[0].line;
    let of = |text: &str| Line::read(text.as_bytes()).unwrap_err();
    assert_eq!(of(&whole.replace("line-1", "line-2")), LineRefused::OtherVersion(2));
    // Another version is never half read: it may have more rows.
    assert_eq!(of("skep-line-12 what it likes\nin two rows"), LineRefused::OtherVersion(12));
    assert_eq!(of(&whole.replace("join", "deputy")), LineRefused::UnknownKind("deputy".into()));
    assert_eq!(of(&whole.replace("join", "jo\u{202e}in\u{1b}")), LineRefused::UnknownKind("jo<U+202E>in<U+001B>".into()));
    assert_eq!(of(&whole.replace("join", &"x".repeat(5000))), LineRefused::UnknownKind("x".repeat(32)));
    for behind in ["\nno", "\r\n\r\nwork laptop", "\n \n\u{a0}", &format!("\n{whole}")] {
        assert_eq!(of(&format!("{whole}{behind}")), LineRefused::CameAlong, "{behind:?}");
    }
    assert_eq!(of(&" ".repeat(MAX_INPUT_BYTES + 1)), LineRefused::TooLong);
    for cut in 1..whole.len() {
        assert!(Line::read(&whole.as_bytes()[..cut]).is_err(), "cut at {cut}");
    }
    // The number in the place of each other field, and of the version.
    let fields: Vec<&str> = whole.split(' ').collect();
    for at in 0..fields.len() {
        let mut moved = fields.clone();
        moved.swap(at, 5);
        let refused = if at == 5 { of(&whole.replace("-M ", "-N ")) } else { of(&moved.join(" ")) };
        let said = format!("{refused} {refused:?}");
        assert!(!said.contains("B8E97") && !said.contains("XRD"), "{said}");
    }
}

/// CLIENT-3120: a name that a screen shows as its code points is told.
#[test]
fn a_line_says_whether_a_screen_shows_it_as_it_is_spelled() {
    for (name, shows) in [("scribe", true), ("\"Zoé\" ", true), ("a\u{7}", true), ("a\r", true), ("a\u{7f}", false), ("a\u{85}", false), ("a\u{202e}b", false), ("\u{200f}", false)] {
        let line = Line::make(Act::Hire(Label::new(name).unwrap()), &Origin::parse("https://board.example").unwrap(), "1.0.1.1.4", 54, SystemTime::now()).unwrap();
        assert_eq!(line.shows_as_spelled(), shows, "{name:?}");
        // And it is given on byte for byte all the same.
        assert_eq!(*Line::read(line.text().as_str().as_bytes()).unwrap().act(), *line.act());
    }
}

/// CLIENT-3083: the moment is the one the line was made with, its seconds left
/// off and never rounded up, in UTC.
#[test]
fn the_moment_is_never_later_than_the_true_one() {
    let origin = Origin::parse("https://board.example").unwrap();
    let until = |seconds: u64| Line::make(Act::Join, &origin, "1.0.1", 1, UNIX_EPOCH + Duration::new(seconds, 999_999_999)).map(|line| line.until().to_string());
    assert_eq!(until(1_798_727_520).as_deref(), Ok("2026-12-31T14:32Z"));
    assert_eq!(until(1_798_727_579).as_deref(), Ok("2026-12-31T14:32Z"));
    assert_eq!(until(1_798_761_599).as_deref(), Ok("2026-12-31T23:59Z"));
    assert_eq!(until(1_798_761_600).as_deref(), Ok("2027-01-01T00:00Z"));
    assert_eq!(until(1_835_438_400).as_deref(), Ok("2028-02-29T12:00Z"));
    assert_eq!(until(253_402_300_799).as_deref(), Ok("9999-12-31T23:59Z"));
    assert_eq!(until(253_402_300_800), Err(NotMade::NoMoment));
    assert_eq!(until(u64::MAX >> 1), Err(NotMade::NoMoment));
    assert_eq!(Line::make(Act::Join, &origin, "1.0.1", 1, UNIX_EPOCH - Duration::from_secs(1)).unwrap_err(), NotMade::NoMoment);
    assert_eq!(Line::make(Act::Join, &origin, "1.0.01", 1, UNIX_EPOCH).unwrap_err(), NotMade::NoAccount);
}

/// Each byte of an answer changed by itself: no answer to this line, or not
/// spelled as one.
#[test]
fn a_changed_answer_does_not_fit() {
    let case = &cases()[0];
    let (line, memory) = (line(case.line), memory());
    let signs = case.rows()[1].len() * (case.rows().len() - 3);
    // Every sign of the two numbers and the check and some of the record's, and
    // every sixtieth after that.
    for at in (0..130).chain((130..signs).step_by(61)) {
        let mut rows: Vec<String> = case.rows().iter().map(ToString::to_string).collect();
        let (row, sign) = (1 + at / 64, at % 64);
        let other = if rows[row].as_bytes()[sign] == b'A' { "B" } else { "A" };
        rows[row].replace_range(sign..=sign, other);
        assert_eq!(line.fit(rows.join("\n").as_bytes(), &memory).unwrap_err(), AnswerRefused::NotThisLine, "sign {at}");
        rows[row].replace_range(sign..=sign, "!");
        assert_eq!(line.fit(rows.join("\n").as_bytes(), &memory).unwrap_err(), AnswerRefused::Misspelled("a sign that no answer has"), "sign {at}");
    }
    // Each row lost in turn, and each there twice: it is to be copied again.
    for at in 0..case.rows().len() {
        let (mut lost, mut twice) = (case.rows(), case.rows());
        lost.remove(at);
        twice.insert(at, case.rows()[at]);
        assert_eq!(line.fit(lost.join("\n").as_bytes(), &memory).unwrap_err(), AnswerRefused::NotWhole, "row {at} lost");
        let due = if at + 1 == case.rows().len() { AnswerRefused::CameAlong } else { AnswerRefused::NotWhole };
        assert_eq!(line.fit(twice.join("\n").as_bytes(), &memory).unwrap_err(), due, "row {at} twice");
    }
}

/// CLIENT-3009: an answer to one kind of act is none to another.
#[test]
fn an_answer_serves_the_kind_it_was_made_for_alone() {
    let memory = memory();
    for made_for in Kind::ALL {
        // A record that both kinds would take, where there is one.
        let keys = record(&[key(1, made_for == Kind::Officer, "scribe")]);
        let answer = fitting(&of_kind(made_for), &keys);
        for given_to in Kind::ALL {
            let fits = of_kind(given_to).fit(answer.as_bytes(), &memory).map(|fitting| fitting.keys());
            assert_eq!(fits.is_ok(), made_for == given_to, "{made_for:?} → {given_to:?}");
            assert!(fits.is_ok() || fits == Err(AnswerRefused::NotThisLine), "{made_for:?} → {given_to:?}");
        }
    }
}

/// A stranger who has read the line makes the check anew for what they changed:
/// it fits, and every sign that is typed is another.
#[test]
fn a_stranger_who_knows_the_number_gets_other_signs() {
    let truly = of_kind(Kind::Join).answer_by(&record(&[key(1, false, "laptop")]), memory(), own).unwrap();
    let due = truly.signs().to_string();
    for keys in [vec![key(2, false, "laptop")], vec![key(1, false, "laptop ")]] {
        let line = of_kind(Kind::Join);
        let memory = memory();
        let theirs = line.fit(fitting(&line, &record(&keys)).as_bytes(), &memory).unwrap().arrived(memory);
        assert!(theirs.signs_typed(&due).is_none());
    }
    // A line whose board was changed, answered, and its check made anew.
    let text = of_kind(Kind::Join).text().as_str().replace("board.example", "board.examp1e");
    let changed = line(&text).answer_by(&record(&[key(1, false, "laptop")]), memory(), own).unwrap();
    assert_ne!(changed.signs().to_string(), due);
}

/// CLIENT-3010: which keys each kind takes. What is said of the rest is how
/// many came and of which kind, and no name and no fingerprint.
#[test]
fn an_answer_that_fits_and_brings_something_else_is_refused_whole_and_spends_the_line() {
    let memory = memory();
    let (device, paper) = (|seed| key(seed, false, "In"), |seed| key(seed, true, "In"));
    let sets = [vec![device(1)], vec![device(1), device(2)], vec![paper(3)], vec![device(1), paper(3)], vec![paper(3), device(1), paper(4)], vec![paper(3), paper(4)], vec![device(1), paper(3), paper(4), paper(5)], vec![device(1), device(2), paper(3), paper(4)]];
    for kind in Kind::ALL {
        let line = of_kind(kind);
        let taken: &[(usize, usize)] = match kind {
            Kind::Handoff => &[(1, 0), (1, 2)],
            Kind::Officer => &[(0, 1)],
            _ => &[(1, 0)],
        };
        for keys in &sets {
            let papers = keys.iter().filter(|key| key.anchor).count();
            let brings = Keys { devices: keys.len() - papers, papers };
            let record = record(keys);
            let answer = fitting(&line, &record);
            if taken.contains(&(brings.devices, brings.papers)) {
                assert_eq!(line.fit(answer.as_bytes(), &memory).unwrap().keys(), brings);
                continue;
            }
            let refused = line.fit(answer.as_bytes(), &memory).unwrap_err();
            assert_eq!(refused, AnswerRefused::WrongKeys { kind, keys: brings });
            assert!(!refused.line_waits());
            let said = format!("{refused} {refused:?}");
            assert!(!said.contains("\"In\"") && !said.contains("«In»") && keys.iter().all(|key| !said.contains(&Fingerprint::of(&key.key).to_hex()[..8])), "{said}");
            // The new machine makes no such answer.
            assert_eq!(line.answer_by(&record, super::tests::memory(), no_chance).unwrap_err(), NotAnswered::WrongKeys { kind, keys: brings });
        }
        let good = record(&sets[if kind == Kind::Officer { 2 } else { 0 }]);
        for bad in [[&good[..], b"\n"].concat(), [&good[..], b"\r"].concat(), [&b" "[..], &good].concat(), Vec::new(), b"x".to_vec(), vec![0xff; 40], b"{\"type\":\"skep-enroll\",\"keys\":[]}".to_vec()] {
            let refused = line.fit(fitting(&line, &bad).as_bytes(), &memory).unwrap_err();
            assert_eq!(refused, AnswerRefused::NoRecord);
            assert!(!refused.line_waits());
            // Where the check does not fit, nothing is said of the record.
            let to_another = fitting(&of_kind(if kind == Kind::Join { Kind::Hire } else { Kind::Join }), &bad);
            assert_eq!(line.fit(to_another.as_bytes(), &memory).unwrap_err(), AnswerRefused::NotThisLine);
        }
    }
}

/// CLIENT-2878: a key of the preview kind is the board's to refuse.
#[test]
fn a_preview_key_is_let_by() {
    let preview = signer_from_seed_under(3, &[9; 32]).expect("the preview kind").public_key().clone();
    let record = record(&[Enrollment::new(preview, false, None).unwrap()]);
    let line = of_kind(Kind::Join);
    assert_eq!(line.fit(fitting(&line, &record).as_bytes(), &memory()).unwrap().keys(), Keys { devices: 1, papers: 0 });
}

/// CLIENT-3098: the longest answer is read, and no longer one.
#[test]
fn an_answer_is_read_to_its_cap_and_no_further() {
    let (line, memory) = (of_kind(Kind::Join), memory());
    let of = |bytes: usize| fitting(&line, &vec![b'x'; bytes]);
    assert_eq!(MAX_ANSWER_SIGNS, 174_828);
    let longest = of(MAX_RECORD_BYTES);
    assert!(longest.starts_with("skep-answer-1 174828\n"));
    assert_eq!(line.fit(longest.as_bytes(), &memory).unwrap_err(), AnswerRefused::NoRecord, "its length is no reason");
    // Blanks and empty rows do not count towards it.
    assert_eq!(line.fit(longest.replace('\n', "  \r\n\r\n").as_bytes(), &memory).unwrap_err(), AnswerRefused::NoRecord);
    let longer = of(MAX_RECORD_BYTES + 3);
    assert!(longer.starts_with("skep-answer-1 174832\n"));
    assert_eq!(line.fit(longer.as_bytes(), &memory).unwrap_err(), AnswerRefused::TooLong);
    assert_eq!(line.fit(longer.replace("174832", &"9".repeat(400)).as_bytes(), &memory).unwrap_err(), AnswerRefused::TooLong);
    // What goes on without end is read to one byte past the bound.
    let endless = read_whole(std::io::repeat(b'\n')).unwrap();
    assert_eq!(endless.len(), MAX_INPUT_BYTES + 1);
    assert_eq!(line.fit(&endless, &memory).unwrap_err(), AnswerRefused::TooLong);
    assert_eq!(read_whole(longest.as_bytes()).unwrap().as_slice(), longest.as_bytes());
}

/// CLIENT-3016, CLIENT-3019: the signs as a person types them, and nothing near
/// them.
#[test]
fn the_signs_are_read_as_a_person_types_them() {
    let (twelve, four) = Signs::of(&[0b0000_1000; 32], Kind::Join);
    let (all, _) = Signs::of(&[0x5a; 32], Kind::Officer);
    assert_eq!(twelve.to_string(), "1040 G208 1040");
    for typed in ["1040 G208 1040", "1040G2081040", "1040-G208-1040", " 10 40-G208--1040 \r\n", "lo4o g2o8 io4o", "IO4O G2O8 LO4O", "1040\u{a0}G208\u{202f}1040"] {
        assert!(twelve.are(typed), "{typed:?}");
    }
    for typed in ["", "no", "1040 G208 104", "1040 G208 10400", "1040 G208 1040 0", "1040.G208.1040", "1040\tG208\t1040", "1040\nG208\n1040", "１040 G208 1040", "1040 G208", &four.to_string(), &format!("1040 G208 1040 {four}")] {
        assert!(!twelve.are(typed), "{typed:?}");
    }
    for signs in [&twelve, &all] {
        let text = signs.to_string();
        for at in (0..text.len()).filter(|at| text.as_bytes()[*at] != b' ') {
            let mut wrong = text.clone();
            wrong.replace_range(at..=at, if text.as_bytes()[at] == b'7' { "8" } else { "7" });
            assert!(!signs.are(&wrong), "{wrong}");
            assert!(!signs.are(&text[..at]), "{}", &text[..at]);
        }
        assert!(signs.are(&text.to_lowercase()));
    }
}

/// CLIENT-3002, CLIENT-3075: each number is fresh, and none comes from anywhere
/// else.
#[test]
fn without_chance_nothing_is_made() {
    let origin = Origin::parse("https://board.example").unwrap();
    assert_eq!(Line::make_by(Act::Join, &origin, "1.0.1", 1, UNIX_EPOCH, no_chance).unwrap_err(), NotMade::NoChance);
    let record = record(&[key(1, false, "laptop")]);
    assert_eq!(of_kind(Kind::Join).answer_by(&record, memory(), no_chance).unwrap_err(), NotAnswered::NoChance);

    let make = || Line::make(Act::Join, &origin, "1.0.1", 1, UNIX_EPOCH).unwrap().number.0;
    assert_ne!(make(), make());
    let line = of_kind(Kind::Join);
    let answer = || line.answer(&record, memory()).unwrap().text().to_string();
    assert_ne!(answer(), answer());
}

/// SP-15: no debug form shows the line's number or a sign that is waited for.
#[test]
fn no_debug_form_shows_the_number_or_a_sign() {
    let case = &cases()[0];
    let line = line(case.line);
    let answer = line.answer_by(&case.record(), memory(), own).unwrap();
    let held = memory();
    let mut shown = format!("{line:?} {:?} {answer:?} {:?} {held:?}", line.text(), answer.signs());
    let fitting = line.fit(case.answer.as_bytes(), &held).unwrap();
    shown += &format!("{fitting:?}");
    let arrived = fitting.arrived(held);
    shown += &format!("{arrived:?} {:?} {:?}", arrived.signs_typed("7"), arrived.signs_typed(case.signs).unwrap().four);
    let listed = format!("{NUMBER:?}");
    for secret in ["B8E97", "BXRD", "5a1c93", "5A1C93", &listed[1..12], "PGP5", "FVXK", "Z3W4", "2HKQ"] {
        assert!(!shown.contains(secret), "{secret}: {shown}");
    }
    let answer = [answer.text().as_bytes().to_vec(), case.record()].concat();
    assert!(!answer.windows(16).any(|bytes| bytes == NUMBER));
}
