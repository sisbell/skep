use super::document::{Left, What, Added, Kind, Met, Place, Removed, SCHEMA};
use super::*;

fn a_title() -> StoredIspan {
    StoredIspan { chain: "1.0.1.0.70.0.1".to_string(), first: 14, width: 13 }
}

fn a_document() -> Document {
    let file = |n: u64| File { file: format!("1.0.1.0.{n}"), draft: format!("1.0.1.0.{}", n + 100), position: 400 + n, imported: Vec::new() };
    Document { state: "1.0.1.0.64.0.2.9".to_string(), title: a_title(), edition: None, places: Vec::new(), left: Vec::new(), removed: Vec::new(), added: Vec::new(), files: vec![file(66), file(67)] }
}

fn values(document: &Document) -> Vec<Option<Vec<u8>>> {
    document.values().into_iter().map(|value| Some(value.into_bytes())).collect()
}

/// The form is the README's, word for word: each value opens with its kind. One of a
/// change that was handed in is of the second schema, and names the edition.
#[test]
fn a_document_is_spelled_as_the_readme_shows_and_reads_back_the_same() {
    let readme = include_str!("../../README.md");
    let shown = Document { title: StoredIspan { first: 1, ..a_title() }, files: vec![File { file: "1.0.1.0.66".to_string(), draft: "1.0.1.0.72".to_string(), position: 412, imported: Vec::new() }], ..a_document() };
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
    let file = File { file: "1.0.1.0.66".to_string(), draft: "1.0.1.0.74".to_string(), position: 433, imported: Vec::new() };
    let moved = Document { state: "1.0.1.0.64.0.2.12".to_string(), title: StoredIspan { first: 1, ..a_title() }, places: vec![place.clone()], left: Vec::new(), removed: Vec::new(), added: Vec::new(), files: vec![file], edition: None };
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

/// A change that brings a file in and takes one out is of the fourth schema, whatever else is
/// so of it, and each of the two has an entry of its own between the places and the files, as
/// the README shows it. It reads back whole; and what does not go together in it is named.
#[test]
fn what_a_change_brings_in_and_takes_out_reads_back_whole() {
    let typed = |first: u64, width: u64| StoredIspan { chain: "1.0.1.0.70.0.1".to_string(), first, width };
    let added = Added { path: "src/new.rs".to_string(), draft: "1.0.1.0.78".to_string(), position: 440, imported: vec![typed(40, 120), typed(200, 6)] };
    let removed = Removed { file: "1.0.1.0.68".to_string(), path: "src/old.rs".to_string(), draft: Some("1.0.1.0.73".to_string()) };
    let file = File { file: "1.0.1.0.66".to_string(), draft: "1.0.1.0.72".to_string(), position: 412, imported: Vec::new() };
    let document = Document { title: StoredIspan { first: 1, ..a_title() }, removed: vec![removed.clone()], added: vec![added.clone()], files: vec![file.clone()], ..a_document() };
    let readme = include_str!("../../README.md");
    assert!(readme.contains(&format!("```json\n{}\n```\n", document.values().join("\n"))), "{:?}", document.values());

    let place = Place { file: file.file.clone(), kind: Kind::Met, state: document.state.clone(), draft: "1.0.1.0.71".to_string(), before: vec![typed(1, 2)], change: Vec::new(), project: Vec::new(), above: None, below: None, copy: (1, 1) };
    let of_one_path = Document { added: vec![Added { path: removed.path.clone(), imported: Vec::new(), ..added.clone() }], ..document.clone() };
    for document in [
        document.clone(),
        Document { removed: Vec::new(), ..document.clone() },
        Document { added: Vec::new(), removed: vec![Removed { draft: None, ..removed.clone() }], files: Vec::new(), ..document.clone() },
        Document { edition: Some("1.0.1.0.75".to_string()), places: vec![place.clone()], ..document.clone() },
        of_one_path,
    ] {
        assert_eq!(Document::of(&values(&document)).as_ref(), Ok(&document));
        assert!(document.values()[0].contains("\"schema\":4,") && document.has_paths());
        assert!(document.files.iter().enumerate().all(|(k, file)| document.values()[document.position_of(k) as usize - 1] == file.value()));
        assert!(document.added.iter().enumerate().all(|(k, added)| document.values()[document.position_of_added(k) as usize - 1] == added.value()));
    }
    // Every draft that it holds is told of, the one that was brought in by itself.
    assert_eq!(document.drafts().collect::<Vec<_>>(), [file.clone(), File { file: added.draft.clone(), draft: added.draft.clone(), position: 440, imported: added.imported.clone() }]);
    assert_eq!((document.held(&added.draft).map(|own| own.position), document.held(&removed.file)), (Some(440), None));

    let met = |document: &Document| Document::of(&values(document)).map_err(|fault| (fault.position, fault.met)).unwrap_err();
    let with = |more: Added| met(&Document { added: vec![added.clone(), more], ..document.clone() });
    let other = Added { path: "b".to_string(), draft: "1.0.1.0.79".to_string(), ..added.clone() };
    assert_eq!(with(Added { path: added.path.clone(), ..other.clone() }), (4, Met::Twice("src/new.rs".to_string())));
    assert_eq!(with(Added { path: "src/new.rs/mod.rs".to_string(), ..other.clone() }), (4, Met::Inside { path: "src/new.rs/mod.rs".to_string(), within: "src/new.rs".to_string() }));
    assert_eq!(with(Added { draft: file.draft.clone(), ..other.clone() }), (5, Met::Twice(file.draft.clone())));
    assert_eq!(with(Added { imported: vec![typed(1, 5), typed(5, 1)], ..other.clone() }), (4, Met::Value("imported")), "one word, typed twice");
    for path in ["", "/a", "a/", "a//b", "../a", "a/./b", "a\0b"] {
        assert_eq!(with(Added { path: path.to_string(), ..other.clone() }), (4, Met::Value("path")), "{path:?}");
    }
    assert_eq!(met(&Document { files: vec![File { file: removed.file.clone(), ..file.clone() }], ..document.clone() }), (4, Met::Twice(removed.file.clone())), "it is edited and taken out");
    assert_eq!(met(&Document { removed: vec![removed.clone(), Removed { file: "1.0.1.0.69".to_string(), draft: None, ..removed.clone() }], ..document.clone() }), (3, Met::Twice(removed.path.clone())));
    assert_eq!(met(&Document { places: vec![Place { file: removed.file.clone(), ..place }], ..document.clone() }), (2, Met::Value("file")), "a place of a file that goes");

    // Neither stands at an earlier number, nor out of its order; and a number with none is no
    // document.
    let of = |values: &[&str]| Document::of(&values.iter().map(|value| Some(value.as_bytes().to_vec())).collect::<Vec<_>>()).map_err(|fault| (fault.position, fault.met)).unwrap_err();
    let values = document.values();
    let [head, out, into, edited] = &values[..] else { panic!("four values") };
    for schema in [1, 2, 3] {
        let edition = if schema == 2 { r#","edition":"1.0.1.0.75"}"# } else { "}" };
        let head = format!("{}{edition}", head.replacen("\"schema\":4", &format!("\"schema\":{schema}"), 1).strip_suffix('}').unwrap());
        assert!(matches!(of(&[&head, out, into, edited]), (1, Met::Value("schema")) | (2, Met::Type(Some(_)))), "{schema}");
    }
    assert_eq!(of(&[head, edited]), (1, Met::Value("schema")));
    assert_eq!(of(&[head, into, out, edited]), (3, Met::Type(Some("removed".to_string()))));
    assert_eq!(of(&[head, out, edited, into]), (4, Met::Type(Some("added".to_string()))));
    assert_eq!(of(&[head, out, &into.replacen("\"imported\"", "\"runs\":true,\"imported\"", 1), edited]), (3, Met::Member("runs".to_string())));
    assert_eq!(of(&[head, &out.replacen(",\"draft\":\"1.0.1.0.73\"", "", 1), into, edited]), (2, Met::Lacks("draft")));
}

/// A change that a move left a whole file out of is of the fifth schema, whatever else it
/// holds, each such file behind the places and ahead of the rest, as the README shows it; and
/// it is of a lower one again once none is left. What is not so in one is named.
#[test]
fn a_file_that_a_move_left_out_whole_is_spelled_as_the_readme_shows() {
    let span = |document: u64, first: u64, width: u64| StoredIspan { chain: format!("1.0.1.0.{document}.0.1"), first, width };
    let state = "1.0.1.0.64.0.2.9".to_string();
    let edited = Left { what: What::Edited, path: "src/gone.rs".to_string(), file: Some("1.0.1.0.68".to_string()), state: state.clone(), draft: Some("1.0.1.0.73".to_string()), change: vec![span(69, 1, 40), span(70, 14, 9)] };
    let added = Left { what: What::Added, path: "src/new.rs".to_string(), file: None, draft: Some("1.0.1.0.78".to_string()), change: vec![span(70, 40, 120)], ..edited.clone() };
    let removed = Left { what: What::Removed, path: "src/old.rs".to_string(), file: Some("1.0.1.0.67".to_string()), draft: None, change: Vec::new(), ..edited.clone() };
    let moved = Document { state: "1.0.1.0.64.0.2.12".to_string(), title: StoredIspan { first: 1, ..a_title() }, left: vec![edited.clone(), added.clone(), removed.clone()], files: vec![File { file: "1.0.1.0.66".to_string(), draft: "1.0.1.0.74".to_string(), position: 433, imported: Vec::new() }], ..a_document() };
    let readme = include_str!("../../README.md");
    assert!(readme.contains(&format!("```json\n{}\n```\n", moved.values().join("\n"))), "{:?}", moved.values());
    let handed_in = Document { edition: Some("1.0.1.0.75".to_string()), ..moved.clone() };
    let with_paths = Document { removed: vec![Removed { file: "1.0.1.0.99".to_string(), path: "x".to_string(), draft: None }], ..moved.clone() };
    for document in [&moved, &handed_in, &with_paths] {
        assert_eq!(Document::of(&values(document)).as_ref(), Ok(document));
        assert!(document.values()[0].contains("\"schema\":5,") && document.has_left_out());
        assert_eq!(document.position_of(0), document.values().len() as u64);
    }
    assert!(Document { left: Vec::new(), ..with_paths.clone() }.head().contains("\"schema\":4,") && Document { left: Vec::new(), ..moved.clone() }.head().contains("\"schema\":1,"));
    assert_eq!([&edited, &added, &removed].map(Left::key), ["1.0.1.0.68", "1.0.1.0.78", "1.0.1.0.67"]);

    let met = |left: Left| Document::of(&values(&Document { left: vec![left], ..moved.clone() })).map_err(|fault| (fault.position, fault.met));
    assert_eq!(met(Left { file: None, ..edited.clone() }), Err((2, Met::Value("file"))));
    assert_eq!(met(Left { file: edited.file.clone(), ..added.clone() }), Err((2, Met::Value("file"))));
    assert_eq!(met(Left { draft: None, ..edited.clone() }), Err((2, Met::Value("draft"))));
    assert_eq!(met(Left { change: edited.change.clone(), ..removed }), Err((2, Met::Value("change"))));
    assert_eq!(met(Left { path: "../x".to_string(), ..added }), Err((2, Met::Value("path"))));
    let twice = Document { left: vec![edited.clone(), edited.clone()], ..moved.clone() };
    assert_eq!(Document::of(&values(&twice)).map_err(|fault| (fault.position, fault.met)), Err((3, Met::Twice("1.0.1.0.68".to_string()))));
    // None without the schema, and no such schema without one.
    let of = |document: &Document, from: &str, to: &str| {
        let mut values = values(document);
        values[0] = Some(String::from_utf8(values[0].clone().unwrap()).unwrap().replacen(from, to, 1).into_bytes());
        Document::of(&values).map_err(|fault| (fault.position, fault.met))
    };
    assert_eq!(of(&moved, "\"schema\":5", "\"schema\":1"), Err((2, Met::Type(Some("left".to_string())))));
    assert_eq!(of(&Document { left: Vec::new(), ..with_paths }, "\"schema\":4", "\"schema\":5"), Err((1, Met::Value("schema"))));
}

/// A file that an import brought in, and that a landing made the project's since, keeps which
/// of its words the import typed: the change is then of the sixth schema, whatever else it
/// holds, as the README shows it, and the member stands at no other.
#[test]
fn an_edited_file_keeps_what_an_import_typed_of_it() {
    let typed = |first: u64, width: u64| StoredIspan { first, width, ..a_title() };
    let edited = File { file: "1.0.1.0.68".to_string(), draft: "1.0.1.0.80".to_string(), position: 451, imported: vec![typed(40, 120), typed(200, 6)] };
    let plain = File { file: "1.0.1.0.66".to_string(), draft: "1.0.1.0.72".to_string(), position: 412, imported: Vec::new() };
    let document = Document { title: StoredIspan { first: 1, ..a_title() }, edition: Some("1.0.1.0.75".to_string()), files: vec![edited.clone(), plain.clone()], ..a_document() };
    let readme = include_str!("../../README.md");
    assert!(readme.contains(&format!("```json\n{}\n```\n", document.values().join("\n"))), "{:?}", document.values());
    let removed = Removed { file: "1.0.1.0.99".to_string(), path: "x".to_string(), draft: None };
    for document in [document.clone(), Document { edition: None, ..document.clone() }, Document { removed: vec![removed], ..document.clone() }] {
        assert_eq!(Document::of(&values(&document)).as_ref(), Ok(&document));
        assert!(document.values()[0].contains("\"schema\":6,"));
    }
    assert!(Document { files: vec![plain.clone()], ..document.clone() }.head().contains("\"schema\":2,"));
    let of = |k: usize, from: &str, to: &str| {
        let mut values = values(&document);
        values[k] = Some(String::from_utf8(values[k].clone().unwrap()).unwrap().replacen(from, to, 1).into_bytes());
        Document::of(&values).map_err(|fault| (fault.position, fault.met))
    };
    assert_eq!(of(0, "\"schema\":6", "\"schema\":2"), Err((2, Met::Member("imported".to_string()))));
    assert_eq!(of(1, "[[\"1.0.1.0.70.0.1.40\",120],", "[[\"1.0.1.0.70.0.1.40\",170],"), Err((2, Met::Value("imported"))), "one word, typed twice");
    assert_eq!(of(1, ",\"imported\":[[\"1.0.1.0.70.0.1.40\",120],[\"1.0.1.0.70.0.1.200\",6]]", ""), Err((1, Met::Value("schema"))));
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
    assert_eq!(of_head(r#""schema":1"#, r#""schema":7,"more":true"#), (1, Met::Schema(Some("7".to_string()))), "another schema says what its members are");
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

/// What is written of a list that is another by now is what differs, each stretch where it
/// stands in the old one, and put in there it makes the new one.
#[test]
fn a_list_is_written_again_only_where_it_differs() {
    let list = |values: &str| values.split_whitespace().map(str::to_string).collect::<Vec<String>>();
    for (stood, next, out) in [
        ("h a b c", "h a b c", vec![]),
        ("h a b c", "h a c", vec![(3, 1, "")]),
        ("h a b c", "h a b x y c z", vec![(4, 0, "x y"), (5, 0, "z")]),
        ("h p q r f g", "i p q n f", vec![(1, 1, "i"), (4, 1, "n"), (6, 1, "")]),
        ("h a", "i", vec![(1, 2, "i")]),
    ] {
        let (stood, next) = (list(stood), list(next));
        let made = super::stretches(&stood, &next);
        assert_eq!(made, out.into_iter().map(|(at, width, values)| (at, width, list(values))).collect::<Vec<_>>(), "{stood:?} {next:?}");
        let mut now = stood.clone();
        for (at, width, values) in made.into_iter().rev() {
            now.splice(at as usize - 1..(at + width) as usize - 1, values);
        }
        assert_eq!(now, next);
    }
}
