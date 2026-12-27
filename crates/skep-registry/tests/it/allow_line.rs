//! The owner's line at its one parser: its form, member by member, and the
//! canonical rule.

use skep_address::{validate, Address, Nat, Tumbler};
use skep_registry::{
    definition_at, encode_allow_line, parse_allow_line, row_at, t_allow_line, AllowLine, Day,
    Hex64, Member, ParseRefusal, ALLOW_LINE_TYPE, MAX_REGISTRY_RECORD_BYTES,
};

fn address(s: &str) -> Address {
    let comps = s.split('.').map(|c| c.parse::<Nat>().expect("a component"));
    validate(Tumbler::new(comps).expect("nonempty")).expect("T4-valid")
}

const PRINT: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const KEY: &str = "1.1.0.1.0.2.0.1.1";
const OLD: &str = "1.1.0.1.0.1.0.2.7";

/// A line that says the least, and one that says all a line can.
#[test]
fn a_line_is_read_as_it_is_written() {
    let least = AllowLine { fingerprint: Hex64::new(PRINT).unwrap(), key: address(KEY), dead_since: None, replaces: None };
    let all = AllowLine { dead_since: Day::new("2026-02-28"), replaces: Some(address(OLD)), ..least.clone() };
    assert_eq!(encode_allow_line(&least, None), format!(r#"{{"type":"allow-line","fingerprint":"{PRINT}","key":"{KEY}"}}"#));
    assert_eq!(
        encode_allow_line(&all, Some("ab")),
        format!(r#"{{"type":"allow-line","fingerprint":"{PRINT}","key":"{KEY}","dead_since":"2026-02-28","replaces":"{OLD}","sig":"ab"}}"#)
    );
    for line in [least, all] {
        for sig in [None, Some("ab"), Some("")] {
            let text = encode_allow_line(&line, sig);
            let read = parse_allow_line(text.as_bytes()).expect("a line");
            assert_eq!((&read.line, read.sig.as_deref()), (&line, sig));
            assert_eq!(read.canonical_sigless(), encode_allow_line(&line, None));
        }
    }
}

/// Every fault of the form names its cause; no other spelling is a line.
#[test]
fn what_is_no_line_is_refused_by_its_cause() {
    let print = format!(r#""fingerprint":"{PRINT}""#);
    let key = format!(r#""key":"{KEY}""#);
    let refused = [
        (format!(r#"{{"type":"endpoint",{print},{key}}}"#), ParseRefusal::WrongType),
        (format!(r#"{{{print},{key}}}"#), ParseRefusal::WrongType),
        (format!(r#"{{"type":"allow-line",{print},{key},"kind":"a token"}}"#), ParseRefusal::UnknownMember),
        (format!(r#"{{"type":"allow-line",{print},{key},"dead_since":20260228}}"#), ParseRefusal::Number),
        (format!(r#"{{"type":"allow-line",{key}}}"#), ParseRefusal::MissingMember(Member::Fingerprint)),
        (format!(r#"{{"type":"allow-line",{print}}}"#), ParseRefusal::MissingMember(Member::Key)),
        (format!(r#"{{"type":"allow-line","fingerprint":"{}",{key}}}"#, PRINT.to_uppercase()), ParseRefusal::NotHex(Member::Fingerprint)),
        (format!(r#"{{"type":"allow-line","fingerprint":"{}",{key}}}"#, &PRINT[1..]), ParseRefusal::NotHex(Member::Fingerprint)),
        (format!(r#"{{"type":"allow-line",{print},"key":"1.0.0.1"}}"#), ParseRefusal::NotAnAddress(Member::Key)),
        (format!(r#"{{"type":"allow-line",{print},{key},"dead_since":"yesterday"}}"#), ParseRefusal::NotADay(Member::DeadSince)),
        (format!(r#"{{"type":"allow-line",{print},{key},"replaces":"01.1"}}"#), ParseRefusal::NotAnAddress(Member::Replaces)),
        (format!(r#"{{"type":"allow-line",{print},{key},"sig":true}}"#), ParseRefusal::NotAString(Member::Sig)),
        (format!(r#"{{"type":"allow-line",{key},{print}}}"#), ParseRefusal::NotCanonical),
        (format!(r#"{{"type":"allow-line",{print},{key}}}"#).replace("\":\"", "\": \""), ParseRefusal::NotCanonical),
        (format!("{{\"type\":\"allow-line\",{print},{key}}}\n"), ParseRefusal::NotCanonical),
        ("a line that lets a value pass".to_string(), ParseRefusal::NotJson),
    ];
    for (text, cause) in refused {
        assert_eq!(parse_allow_line(text.as_bytes()), Err(cause), "{text}");
    }
    let long = format!(r#"{{"type":"allow-line",{print},{key},"sig":"{}"}}"#, "a".repeat(MAX_REGISTRY_RECORD_BYTES));
    assert_eq!(parse_allow_line(long.as_bytes()), Err(ParseRefusal::PastCap));
    assert_eq!(ParseRefusal::NotADay(Member::DeadSince).token(), "not_a_day:dead_since");
}

/// A day is one of the calendar, in one spelling.
#[test]
fn a_day_is_one_of_the_calendar() {
    for day in ["2026-12-26", "2024-02-29", "2000-02-29", "0001-01-01", "2026-04-30"] {
        assert_eq!(Day::new(day).map(|day| day.to_string()).as_deref(), Some(day));
    }
    for none in ["2026-02-29", "1900-02-29", "2026-13-01", "2026-00-10", "2026-04-31", "2026-1-1", "26-01-01", "0000-01-01", "2026-12-26 ", "2026/12/26", ""] {
        assert_eq!(Day::new(none), None, "{none}");
    }
}

/// The type stands in the vocabulary under the record's own name, and is no
/// row of the registry's.
#[test]
fn the_type_is_named_and_is_no_row_of_the_registrys() {
    assert_eq!(t_allow_line().to_string(), "1.1.0.1.0.1.0.3.64");
    assert_eq!(definition_at(t_allow_line()).map(|row| row.name), Some(ALLOW_LINE_TYPE));
    assert!(row_at(t_allow_line()).is_none());
}
