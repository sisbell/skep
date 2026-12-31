use super::document::{Kind, Met, Place, SCHEMA};
use super::*;

fn a_title() -> StoredIspan {
    StoredIspan { chain: "1.0.1.0.70.0.1".to_string(), first: 14, width: 13 }
}

fn a_document() -> Document {
    let file = |n: u64| File { file: format!("1.0.1.0.{n}"), draft: format!("1.0.1.0.{}", n + 100), position: 400 + n };
    Document { state: "1.0.1.0.64.0.2.9".to_string(), title: a_title(), edition: None, places: Vec::new(), files: vec![file(66), file(67)] }
}

fn values(document: &Document) -> Vec<Option<Vec<u8>>> {
    document.values().into_iter().map(|value| Some(value.into_bytes())).collect()
}

/// The form is the README's, word for word: each value opens with its kind. One of a
/// change that was handed in is of the second schema, and names the edition.
#[test]
fn a_document_is_spelled_as_the_readme_shows_and_reads_back_the_same() {
    let readme = include_str!("../../README.md");
    let shown = Document { title: StoredIspan { first: 1, ..a_title() }, files: vec![File { file: "1.0.1.0.66".to_string(), draft: "1.0.1.0.72".to_string(), position: 412 }], ..a_document() };
    assert!(readme.contains(&format!("```json\n{}\n```\n", shown.values().join("\n"))), "{:?}", shown.values());
    assert!(readme.contains(&format!("| `schema` | number | `{SCHEMA}` |")));
    let handed_in = Document { edition: Some("1.0.1.0.75".to_string()), ..shown.clone() };
    assert!(readme.contains(&format!("```json\n{}\n```\n", handed_in.values()[0])), "{:?}", handed_in.values()[0]);
    for document in [shown, handed_in, a_document(), Document { files: Vec::new(), ..a_document() }] {
        assert_eq!(Document::of(&values(&document)), Ok(document));
    }
}

/// A change that a move left something out of is of the third schema, handed in or not, its
/// places ahead of its files, as the README shows it; and it is `1` or `2` again once none
/// is left. What is not so in a place is named.
#[test]
fn a_place_that_a_move_left_out_is_spelled_by_addresses_alone() {
    let span = |document: u64, first: u64, width: u64| StoredIspan { chain: format!("1.0.1.0.{document}.0.1"), first, width };
    let place = Place {
        file: "1.0.1.0.66".to_string(),
        kind: Kind::Met,
        state: "1.0.1.0.64.0.2.9".to_string(),
        draft: "1.0.1.0.72".to_string(),
        before: vec![span(65, 32, 14)],
        change: vec![span(65, 32, 4), span(70, 14, 9)],
        project: vec![span(66, 1, 15)],
        above: Some(vec![span(65, 18, 14)]),
        below: None,
        copy: (1, 1),
    };
    let file = File { file: "1.0.1.0.66".to_string(), draft: "1.0.1.0.74".to_string(), position: 433 };
    let moved = Document { state: "1.0.1.0.64.0.2.12".to_string(), title: StoredIspan { first: 1, ..a_title() }, places: vec![place.clone()], files: vec![file], edition: None };
    let readme = include_str!("../../README.md");
    assert!(readme.contains(&format!("```json\n{}\n```\n", moved.values().join("\n"))), "{:?}", moved.values());
    let handed_in = Document { edition: Some("1.0.1.0.75".to_string()), ..moved.clone() };
    let several = Document { places: vec![place.clone(), Place { kind: Kind::Twice, below: Some(vec![span(65, 46, 3)]), before: Vec::new(), copy: (2, 3), ..place.clone() }], ..moved.clone() };
    for document in [&moved, &handed_in, &several] {
        assert_eq!(Document::of(&values(document)).as_ref(), Ok(document));
        assert!(document.values()[0].contains("\"schema\":3,"));
        assert_eq!(document.position_of(0), document.places.len() as u64 + 2);
    }
    let settled = |document: &Document| Document { places: Vec::new(), ..document.clone() }.values()[0].clone();
    assert!(settled(&moved).contains("\"schema\":1,") && settled(&handed_in).contains("\"schema\":2,"));

    let [head, entry, file] = &moved.values()[..] else { panic!("three values") };
    let met = |values: &[&str]| Document::of(&values.iter().map(|value| Some(value.as_bytes().to_vec())).collect::<Vec<_>>()).map_err(|fault| (fault.position, fault.met)).unwrap_err();
    assert_eq!(met(&[head, file]), (1, Met::Value("schema")), "it names no place");
    assert_eq!(met(&[&settled(&moved), entry, file]), (2, Met::Type(Some("place".to_string()))));
    assert_eq!(met(&[head, entry, file, entry]), (4, Met::Type(Some("place".to_string()))), "the places stand first");
    assert_eq!(met(&[head, entry]), (2, Met::Value("file")), "of a file that the change does not edit");
    for (from, to, what) in [(r#""kind":"met""#, r#""kind":"other""#, Met::Value("kind")), (r#""copy":[1,1]"#, r#""copy":[2,1]"#, Met::Value("copy")), (r#""below":null"#, r#""below":[]"#, Met::Value("below")), (r#",14]],"change""#, r#",0]],"change""#, Met::Value("before")), (r#""above""#, r#""words":"x","above""#, Met::Member("words".to_string())), (r#","below":null"#, "", Met::Lacks("below"))] {
        assert!(entry.contains(from), "{from}");
        assert_eq!(met(&[head, &entry.replacen(from, to, 1), file]), (2, what), "{to}");
    }
}

/// Whatever is not known is met at its position and named, and nothing is passed over.
#[test]
fn what_is_not_known_in_a_document_is_named() {
    let document = a_document();
    let [head, entry, other] = &document.values()[..] else { panic!("three values") };
    let met = |values: &[&str]| Document::of(&values.iter().map(|value| Some(value.as_bytes().to_vec())).collect::<Vec<_>>()).map_err(|fault| (fault.position, fault.met));
    let of_head = |from: &str, to: &str| {
        assert!(head.contains(from), "{from}");
        met(&[&head.replacen(from, to, 1), entry]).unwrap_err()
    };
    let of_entry = |from: &str, to: &str| {
        assert!(entry.contains(from), "{from}");
        met(&[head, &entry.replacen(from, to, 1)]).unwrap_err()
    };
    assert_eq!(of_head(r#""works-on""#, r#""snapshot""#), (1, Met::Type(Some("snapshot".to_string()))));
    assert_eq!(of_head(r#""schema":1"#, r#""schema":4,"more":true"#), (1, Met::Schema(Some("4".to_string()))), "another schema says what its members are");
    assert_eq!(of_head(r#""schema":1"#, r#""schema":2"#), (1, Met::Lacks("edition")));
    assert_eq!(of_head(r#""schema":1"#, r#""schema":2,"edition":"1.0.1.0.75.1""#), (1, Met::Value("edition")), "a version is no document");
    assert_eq!(of_head(r#""schema":1"#, r#""schema":"1""#), (1, Met::Schema(Some("\"1\"".to_string()))));
    assert_eq!(of_head(r#""schema":1,"#, ""), (1, Met::Schema(None)));
    assert_eq!(of_head(r#""state":"#, r#""edition":null,"state":"#), (1, Met::Member("edition".to_string())));
    assert_eq!(of_head(r#""1.0.1.0.64.0.2.9""#, r#""1.0.1.0.64""#), (1, Met::Value("state")), "a project is no state of one");
    assert_eq!(of_head(r#""1.0.1.0.64.0.2.9""#, "9"), (1, Met::Value("state")));
    for (from, to) in [(r#""width":13"#, r#""width":0"#), (r#""width":13"#, r#""width":"13""#), (r#""width":13"#, r#""width":13,"more":1"#), ("1.0.1.0.70.0.1.14", "1.0.1.0.70.0.2.14"), ("1.0.1.0.70.0.1.14", "1.0.1.0.70")] {
        assert_eq!(of_head(from, to), (1, Met::Value("title")), "{to}");
    }
    assert_eq!(of_head(r#""type""#, r#" "type""#), (1, Met::Spelling));
    assert_eq!(of_head(r#""schema":1"#, r#""schema":2,"schema":1"#), (1, Met::Spelling), "a member that is given twice");
    assert_eq!(of_entry(r#""file","#, r#""name","#), (2, Met::Type(Some("name".to_string()))));
    assert_eq!(of_entry(r#""position":466"#, r#""position":-1"#), (2, Met::Value("position")));
    assert_eq!(of_entry(r#","position":466"#, ""), (2, Met::Lacks("position")));
    assert_eq!(of_entry("1.0.1.0.66", "1.0.1.0.66.1"), (2, Met::Value("file")), "a version is no document");
    assert_eq!(met(&[head, entry, entry]), Err((3, Met::Twice("1.0.1.0.66".to_string()))));
    assert_eq!(met(&[head, entry, &other.replace("1.0.1.0.167", "1.0.1.0.166")]), Err((3, Met::Twice("1.0.1.0.166".to_string()))));
    assert_eq!(met(&[]), Err((1, Met::Nothing)));
    assert_eq!(met(&["[]"]), Err((1, Met::NoObject)));
    assert_eq!(Document::of(&[None]).map_err(|fault| fault.met), Err(Met::NoValue));
    // What a stranger wrote gives no line of its own.
    let said = Document::of(&[Some(br#"{"type":"a\nnext: skep share"}"#.to_vec())]).unwrap_err().to_string();
    assert!(!said.contains('\n'), "{said}");
}

/// A title is one line of words, and its ends are not kept.
#[test]
fn a_title_is_one_line() {
    assert_eq!(title(" Mend the door\t"), Ok("Mend the door"));
    for text in ["", " \n"] {
        assert_eq!(title(text), Err(TitleFault::Empty));
    }
    for text in ["a\nb", "a\u{1b}[2J", "a\u{2028}b"] {
        assert_eq!(title(text), Err(TitleFault::Control));
    }
    assert_eq!(title(&"é".repeat(MAX_TITLE_BYTES / 2)).map(str::len), Ok(MAX_TITLE_BYTES));
    assert_eq!(title(&"é".repeat(MAX_TITLE_BYTES / 2 + 1)), Err(TitleFault::TooLong));
}
