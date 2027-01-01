//! The one spelling, held to the bytes that a second program worked out, and every way in
//! which a statement can depart from it.

use sha2::{Digest, Sha256};

use super::*;

/// A statement as another program spells it, from the text of the design alone. It shares no
/// code with this one.
const WORKED_OUT: &[u8] = b"{\"type\":\"snapshot\",\"act\":\"landing\",\"schema\":1,\"base\":\"1.0.1.0.64.0.2.8\",\"base_statement_sha256\
    \":\"1786bc4061f340d0b5c94f77b57b7f586397452d09b958d57ca5216336264791\",\"base_held\":\"follows\",\"read\":\"c\
    af98df6d64f00dfe74b19b85f2d03fd76616c17ec56edb3238409c02df11c03\",\"read_at\":51,\"files\":[{\"path\":\"bin-ol\
    d\",\"taken_out\":true,\"beneath\":\"kept\"},{\"path\":\"bin/new\",\"executable\":false,\"sha256\":\"e3b0c4429\
    8fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"beneath\":\"none\"},{\"path\":\"bin/run\",\"execut\
    able\":true,\"sha256\":\"a8076d3d28d21e02012b20eaf7dbf75409a6277134439025f282e368e3305abf\",\"beneath\":\"reco\
    rded\"},{\"path\":\"z\xc3\xbc/\xc3\xa9 \\\"quoted\\\"\\t\\u0001\x7f.txt\",\"executable\":false,\"sha256\":\"ee\
    feabce9a2687ecae740bf791ad4e768b642ec837cc05e9677b25de098e2547\",\"beneath\":\"not_looked_at\"}],\"exclude\":[\
    \"*.log\",{\"exclude_hex\":\"ff2a\"}],\"per_byte\":[],\"per_file_cap\":10485760,\"ran\":\"nothing\",\"by\":\"s\
    kep-client 0.1.0 (of no commit)\"}";

/// The SHA-256 of those bytes, by that program.
const ITS_SHA256: &str = "3ab5f6d09a1aaac131075227f791407fc506ec6c91d612da1ba88b423859ac94";

fn sum(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn landed() -> Landed {
    let file = |path: &str, now: Option<(bool, &[u8])>, beneath| FileLanded { path: path.to_string(), now: now.map(|(executable, bytes)| FileNow { executable, sha256: sum(bytes) }), beneath: Some(beneath) };
    Landed {
        base: "1.0.1.0.64.0.2.8".to_string(),
        base_statement: Some(sum(br#"{"type":"snapshot","act":"first_import"}"#)),
        base_held: BaseHeld::Follows,
        read: sum(b"a seal"),
        read_at: 51,
        files: vec![
            file("bin-old", None, Beneath::Kept),
            file("bin/new", Some((false, b"")), Beneath::None),
            file("bin/run", Some((true, b"#!/bin/sh\n")), Beneath::Recorded),
            file("z\u{fc}/\u{e9} \"quoted\"\t\u{1}\u{7f}.txt", Some((false, b"umlaut\n")), Beneath::NotLookedAt),
        ],
        exclude: vec![b"*.log".to_vec(), vec![0xff, b'*']],
        per_byte: Vec::new(),
        per_file_cap: Some(10_485_760),
        by: "skep-client 0.1.0 (of no commit)".to_string(),
    }
}

/// The bytes are those that a program worked out which shares no code with this one, in
/// whatever order the files are handed in, and they read back as what they say.
#[test]
fn the_spelling_is_the_one_that_a_second_program_works_out() {
    let mut landed = landed();
    assert_eq!(String::from_utf8(landed.bytes()), String::from_utf8(WORKED_OUT.to_vec()));
    assert_eq!(hex::encode(&sum(&landed.bytes())), ITS_SHA256);
    assert_eq!(Landed::of(WORKED_OUT), Ok(landed.clone()));
    landed.files.reverse();
    assert_eq!(landed.bytes(), WORKED_OUT);
    let over_none = Landed { base_statement: None, per_file_cap: None, ..super::tests::landed() };
    assert_eq!(Landed::of(&over_none.bytes()), Ok(over_none.clone()));
    assert!(Landed::of(&Landed { per_file_cap: None, ..super::tests::landed() }.bytes()).is_err(), "there was a record to go on from");
}

/// Whatever departs from the one spelling holds nothing: a member twice, in another place,
/// too many or missing; a path twice, or out of its order; a number, a text, a hash or a
/// space spelled otherwise; a word that the form does not have.
#[test]
fn a_statement_that_is_spelled_otherwise_holds_nothing() {
    let text = String::from_utf8(WORKED_OUT.to_vec()).unwrap();
    let swapped = |one: &str, other: &str| text.replace(one, "@").replace(other, one).replace('@', other);
    let first = &text[text.find("{\"path\"").unwrap()..=text.find("},{\"path\":\"bin/new").unwrap()];
    let cases = [
        ("a member twice", text.replace("\"schema\":1,", "\"schema\":1,\"schema\":1,")),
        ("a member twice, the second another", text.replace("\"read_at\":51,", "\"read_at\":50,\"read_at\":51,")),
        ("two members in the other order", swapped("\"read_at\":51", "\"base_held\":\"follows\"")),
        ("a member too many", text.replace(",\"by\":", ",\"flags\":[],\"by\":")),
        ("one too many at the end", format!("{},\"z\":1}}", &text[..text.len() - 1])),
        ("a member less", text.replace("\"per_byte\":[],", "")),
        ("a path twice", text.replacen("{\"path\"", &format!("{first},{{\"path\""), 1)),
        ("two paths in the other order", swapped("bin-old", "zzz")),
        ("a file's members in the other order", text.replace("\"path\":\"bin-old\",\"taken_out\":true", "\"taken_out\":true,\"path\":\"bin-old\"")),
        ("a file with a member more", text.replace("\"taken_out\":true,", "\"taken_out\":true,\"executable\":false,")),
        ("a file without `beneath`", text.replace(",\"beneath\":\"kept\"", "")),
        ("taken out, and not", text.replace("\"taken_out\":true", "\"taken_out\":false")),
        ("an unknown word for how it was held", text.replace("\"kept\"", "\"seen\"")),
        ("an unknown word for the base", text.replace("\"follows\"", "\"followed\"")),
        ("something else that was run", text.replace("\"nothing\"", "\"cargo test\"")),
        ("a number with a point", text.replace(":51,", ":51.0,")),
        ("a number with a zero ahead", text.replace(":51,", ":051,")),
        ("a number with an exponent", text.replace(":51,", ":51e0,")),
        ("a number below nought", text.replace(":51,", ":-51,")),
        ("a number as a text", text.replace(":51,", ":\"51\",")),
        ("a hash in capitals", text.replace(&hex::encode(&sum(b"a seal")), &hex::encode(&sum(b"a seal")).to_uppercase())),
        ("a short hash", text.replace(&hex::encode(&sum(b"a seal")), &hex::encode(&sum(b"a seal"))[..62])),
        ("a letter escaped that need not be", text.replace("bin-old", "b\\u0069n-old")),
        ("a slash escaped", text.replace("bin/new", "bin\\/new")),
        ("a control byte in capitals", text.replace("\\u0001", "\\U0001")),
        ("the long form where there is a short one", text.replace("\\t", "\\u0009")),
        ("bytes as hex that are a text", text.replace("ff2a", "6162")),
        ("a space", text.replace(",\"ran\"", ", \"ran\"")),
        ("a line behind it", format!("{text}\n")),
        ("an address that is none", text.replace("1.0.1.0.64.0.2.8", "01.0.1.0.64.0.2.8")),
        ("the form nought", text.replace("\"schema\":1", "\"schema\":0")),
        ("another act", text.replace("\"landing\"", "\"undo\"")),
        ("no object", "[]".to_string()),
        ("cut short", text[..text.len() - 1].to_string()),
        ("nothing", String::new()),
    ];
    for (what, spelled) in cases {
        assert_ne!(spelled, text, "{what}: the premise");
        assert!(matches!(Landed::of(spelled.as_bytes()), Err(Misread::Misspelt(_))), "{what}: {:?}", Landed::of(spelled.as_bytes()));
    }
    for cut in 0..WORKED_OUT.len() {
        assert!(Landed::of(&WORKED_OUT[..cut]).is_err(), "cut at {cut}");
    }
}

/// A later form is this build's limit and no fault of the record's, whatever else it has.
#[test]
fn a_later_form_is_told_as_one() {
    let text = String::from_utf8(WORKED_OUT.to_vec()).unwrap();
    for later in [text.replace("\"schema\":1", "\"schema\":2"), text.replace("\"schema\":1", "\"schema\":2,\"flags\":[]")] {
        assert_eq!(Landed::of(later.as_bytes()), Err(Misread::LaterForm(2)));
    }
}

/// The record of another act is read for what it gives of the same, and held to the spelling
/// only where it gives the record before it.
#[test]
fn the_record_of_another_act_is_read_for_the_same_members() {
    let hash = hex::encode(&sum(b"x"));
    let an_import = br#"{ "act": "first_import", "type": "snapshot", "base": null }"#;
    assert_eq!(Other::of(an_import), Ok(Other { act: Some("first_import".to_string()), base: None, base_statement: None, files: Vec::new() }));
    let file = |beneath: &str| format!(r#"{{"path":"a","executable":true,"sha256":"{hash}"{beneath}}}"#);
    let undo = |files: &str| format!(r#"{{"type":"snapshot","act":"undo","base":"1.0.1.0.9.0.2.3","base_statement_sha256":"{hash}","files":[{files}],"by":"x"}}"#);
    let read = Other::of(undo(&file("")).as_bytes()).unwrap();
    assert_eq!((read.base_statement, read.files.len(), read.files[0].beneath), (Some(Some(sum(b"x"))), 1, None));
    let read = Other::of(undo(&format!("{},{}", file(r#","beneath":"not_looked_at""#), r#"{"path":"b","taken_out":true}"#)).as_bytes()).unwrap();
    assert_eq!((read.files[0].beneath, read.files[1].now), (Some(Beneath::NotLookedAt), None));
    for wrong in [undo(&format!("{0},{0}", file(""))), undo(&file("")).replace("\"by\"", " \"by\""), undo(&file("")).replace("\"by\":\"x\"", "\"files\":[]"), undo(&file(r#","mode":1"#)), undo(&file("")).replace("undo", "und\\u006f"), undo(&file("")).replace("snapshot", "words")] {
        assert!(matches!(Other::of(wrong.as_bytes()), Err(Misread::Misspelt(_))), "{wrong}");
    }
}
