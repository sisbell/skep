//! Landings that bring files in and take files out (CHANGE-SETS-1330,
//! CHANGE-SETS-1389), in a project whose files have names and folders.
//!
//! [`Project`] is a board with such a project, and the hand that lands in it:
//! [`Project::plan`] composes one landing from what it is to do, and
//! [`Project::lands`] sends it, holds the word to what was written, and has
//! the new state read by skep's own reader with no account, byte for byte.
//! [`shuffled`] puts the parts of a landing into another order in which each
//! still stands behind what it names.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{json, Value};
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader as Trees;
use skep_client::{Board, Origin, PlainHttp};

use super::read::reads_signed;
use super::signed::{from_request, from_what_stands, is_good, land_frame};
use super::*;

const T_PATH: &str = "1.1.0.1.0.1.0.3.27.1";
const T_TREE_DESIGNATION: &str = "1.1.0.1.0.1.0.3.28";

/// A file of the project as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stands {
    doc: String,
    version: String,
    name: String,
    text: String,
}

type Files = BTreeMap<String, Stands>;

/// What one landing does: each path with its words.
#[derive(Debug, Clone, Default)]
struct Plan {
    added: Vec<(&'static str, &'static str)>,
    changed: Vec<(&'static str, &'static str)>,
    removed: Vec<&'static str>,
}

/// A landing that is composed: its parts, and where each new file stands
/// among them.
#[derive(Debug, Clone)]
struct Composed {
    parts: Vec<Value>,
    /// The new files' paths, in the request's order.
    added: Vec<&'static str>,
    /// Where the change's words stand: each text's start.
    words: BTreeMap<&'static str, String>,
}

struct Project {
    /// The board, its `tree` and `state` this project's.
    ready: Ready,
    files: Files,
}

fn part(at: usize) -> Value {
    json!({ "part": at })
}

fn link(home: &str, from: Value, to: Vec<Value>, ty: &str) -> Value {
    json!({"make": "link", "home": home, "from": from, "to": {"addrs": to}, "ty": {"addrs": [ty]}})
}

/// The place of the one part that `is` picks.
fn place(parts: &[Value], is: impl Fn(&Value) -> bool) -> usize {
    parts.iter().position(is).unwrap_or_else(|| panic!("no such part: {}", json!(parts)))
}

fn is_typed(ty: &'static str) -> impl Fn(&Value) -> bool {
    move |part| part["ty"]["addrs"][0] == json!(ty)
}

/// The places that `v` names, each replaced by what `to` gives for it.
fn replaced(v: &mut Value, to: &mut dyn FnMut(usize) -> usize) {
    match v {
        Value::Object(m) => {
            for key in ["part", "document"] {
                if let Some(at) = m.get(key).and_then(Value::as_u64) {
                    m.insert(key.into(), json!(to(at as usize)));
                }
            }
            m.values_mut().for_each(|v| replaced(v, to));
        }
        Value::Array(all) => all.iter_mut().for_each(|v| replaced(v, to)),
        _ => {}
    }
}

/// The same parts in an order drawn by lot, each behind all that it names.
fn shuffled(parts: &[Value], lot: &mut dyn FnMut(u64) -> u64) -> Vec<Value> {
    let needs: Vec<Vec<usize>> = parts.iter().map(|part| {
        let mut named = Vec::new();
        replaced(&mut part.clone(), &mut |at| { named.push(at); at });
        named
    }).collect();
    let mut order: Vec<usize> = Vec::new();
    while order.len() < parts.len() {
        let free: Vec<usize> = (0..parts.len()).filter(|at| !order.contains(at) && needs[*at].iter().all(|n| order.contains(n))).collect();
        order.push(free[lot(free.len() as u64) as usize]);
    }
    order.iter().map(|at| {
        let mut part = parts[*at].clone();
        replaced(&mut part, &mut |named| order.iter().position(|o| *o == named).expect("it stands"));
        part
    }).collect()
}

/// `parts` with the lander's document of links made in it, ahead of all else:
/// the link by which it is found, and the one to what was sealed in it.
fn with_links_document(tree: &str, parts: &[Value]) -> Vec<Value> {
    let mut read_with = link(tree, json!({"addrs": [tree]}), vec![part(0)], T_READ_WITH);
    read_with["home"] = part(0);
    let mut out = vec![json!({"make": "links_document"}), read_with];
    out.extend(parts.iter().cloned());
    out[2..].iter_mut().for_each(|part| replaced(part, &mut |at| at + 2));
    let seal = place(&out, is_typed(T_SEALED_FOR));
    out[seal]["home"] = part(0);
    out
}

/// `width` words of `origin` from `start` on, as a part quotes them.
fn ispan(origin: &str, start: &str, width: u64) -> Value {
    json!({"origin": origin, "i_start": start, "width": width.to_string()})
}

/// A text as `ispans` from `start` on, cut into runs of at most `run` words.
fn cut(edition: &str, start: &str, len: usize, run: usize) -> Vec<Value> {
    let (chain, first) = start.rsplit_once('.').expect("an address");
    let first: usize = first.parse().expect("a number");
    (0..len).step_by(run).map(|at| json!({"origin": edition, "i_start": format!("{chain}.{}", first + at), "width": run.min(len - at).to_string()})).collect()
}

impl Project {
    fn new() -> Project {
        Project::of(&[("a.txt", "alpha"), ("b.txt", "beta"), ("sub/c.txt", "gamma")])
    }

    fn of(files: &[(&'static str, &'static str)]) -> Project {
        let (dir, sd, port, signed, bare) = claimant_sessions();
        let tree = published_edition(port, &signed);
        acked_addr(&typed_link(port, &signed, CLAIMANT_DOC1, &[CLAIMANT_DOC1], &[&tree], T_TREE_DESIGNATION));
        let mut stand = Files::new();
        for (path, text) in files {
            let doc = published(port, &signed, &bare, text);
            let words = published(port, &signed, &bare, path);
            let frame = json!({"op": "make_link", "home": tree, "from": [{"source": format!("{words}.1"), "span": {"start": "1.1", "width": format!("0.{}", path.len())}}],
                "to": {"addrs": [doc]}, "ty": {"addrs": [T_PATH]}});
            let name = acked_addr(&op(port, Some(&signed), &frame.to_string()));
            stand.insert(path.to_string(), Stands { version: format!("{doc}.1"), doc, name, text: text.to_string() });
        }
        let named: Vec<&str> = stand.values().flat_map(|file| [file.version.as_str(), file.name.as_str()]).collect();
        let piece = acked_addr(&typed_link(port, &signed, &tree, &[], &named, T_PIECE));
        let state = acked_addr(&typed_link(port, &signed, &tree, &[], &[&piece], T_SNAPSHOT));
        // Each landing seals a change of its own and stages its own record.
        let none = String::new;
        let ready = Ready { dir, sd, port, signed, bare, tree, state, piece, files: Vec::new(), edition: none(), sealed: none(), words: none(), draft: none(), record: none() };
        Project { ready, files: stand }
    }

    /// Seals the words that `plan` needs, its paths among them, and answers
    /// the edition and where each text begins.
    fn seal(&self, plan: &Plan) -> (String, BTreeMap<&'static str, String>) {
        let (mut page, mut at) = (String::from("sealed "), BTreeMap::new());
        for text in plan.added.iter().flat_map(|(path, text)| [*path, *text]).chain(plan.changed.iter().map(|(_, text)| *text)) {
            at.entry(text).or_insert(page.len() + 1);
            page += text;
        }
        let edition = published(self.ready.port, &self.ready.signed, &self.ready.bare, &page);
        let at = at.into_iter().map(|(text, first)| (text, format!("{edition}.0.1.{first}"))).collect();
        (edition, at)
    }

    /// Composes the landing of `plan`: the record, the new files, the next
    /// versions, the names, one piece that names the whole state, the state
    /// and the link to what was sealed.
    fn plan(&self, plan: &Plan) -> Composed {
        let (edition, words) = self.seal(plan);
        let tree = &self.ready.tree;
        let draft = draft_with(self.ready.port, &self.ready.bare, RECORD);
        let mut parts = vec![json!({"make": "record", "draft": draft, "ispans": [ispan(&draft, &format!("{draft}.0.1.1"), RECORD.len() as u64)]})];
        let mut named: Vec<Value> = Vec::new();
        for (_, text) in &plan.added {
            named.push(part(parts.len()));
            parts.push(json!({"make": "file", "ispans": cut(&edition, &words[text], text.len(), usize::MAX)}));
        }
        for (path, text) in &plan.changed {
            let file = &self.files[*path];
            named.push(part(parts.len()));
            let ispans = cut(&edition, &words[text], text.len(), usize::MAX);
            let extent = file.text.len().to_string();
            parts.push(json!({"make": "version", "doc": file.doc, "base": file.version, "base_extent": extent,
                "stretches": [{"start": "1", "width": extent, "count": ispans.len().to_string()}], "ispans": ispans}));
        }
        for (n, (path, _)) in plan.added.iter().enumerate() {
            named.push(part(parts.len()));
            parts.push(link(tree, json!({"spans": [{"start": words[path], "width": path.len().to_string()}]}), vec![json!({"document": n + 1})], T_PATH));
        }
        for (path, file) in self.files.iter().filter(|(path, _)| !plan.removed.contains(&path.as_str())) {
            named.push(json!(file.name));
            if !plan.changed.iter().any(|(changed, _)| changed == path) {
                named.push(json!(file.version));
            }
        }
        let piece = parts.len();
        parts.push(link(tree, json!({"addrs": []}), named, T_PIECE));
        let of_record = |width: u64| json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": width.to_string()}]}});
        let mut state = link(tree, of_record(7), vec![part(piece)], T_SNAPSHOT);
        state["replaces"] = json!(self.ready.state);
        parts.push(state);
        parts.push(link(tree, of_record(1), vec![json!(format!("{edition}.1"))], T_SEALED_FOR));
        Composed { parts, added: plan.added.iter().map(|(path, _)| *path).collect(), words }
    }

    /// The project's files once `plan` has landed as `word` tells it, `added`
    /// the new files in the request's order.
    fn after(&self, plan: &Plan, word: &Value, added: &[&str]) -> Files {
        let mut files = self.files.clone();
        files.retain(|path, _| !plan.removed.contains(&path.as_str()));
        for (path, text) in &plan.changed {
            let file = files.get_mut(*path).expect("it stands");
            let told = list(&word["versions"]).iter().find(|v| v["doc"] == json!(file.doc)).expect("its next version");
            (file.version, file.text) = (text_of(&told["version"]), text.to_string());
        }
        let new: Vec<&Value> = list(&word["versions"]).iter().filter(|v| v["base"].is_null()).collect();
        assert_eq!(new.len(), added.len(), "each new file, and no other: {word}");
        for (told, path) in new.iter().zip(added) {
            let doc = text_of(&told["doc"]);
            assert_eq!(told["version"], json!(format!("{doc}.1")));
            let name = list(&word["links"]).iter().find(|l| l["ty"] == unit(T_PATH) && l["to"] == unit(&doc)).expect("its name");
            let text = plan.added.iter().find(|(p, _)| p == path).expect("planned").1;
            files.insert(path.to_string(), Stands { version: format!("{doc}.1"), doc, name: text_of(&name["a"]), text: text.to_string() });
        }
        files
    }

    /// Lands `parts`, which do `plan`, and holds all that came of it to the
    /// plan, to the word and to the signature. Answers the position.
    fn lands(&mut self, plan: &Plan, parts: &[Value], added: &[&str]) -> u64 {
        let port = self.ready.port;
        let word = self.ready.ask(parts);
        expect_resp(&word, "land_preview");
        let after = self.after(plan, &word, added);
        let (state, at) = self.ready.land(parts);
        stands_as_told(port, &word);
        assert_eq!(read_by_skep(port, &self.ready.tree, None), texts(&after), "{}", json!(parts));
        let row = self.ready.row(None, at);
        let bytes = from_what_stands(port, None, &row).unwrap_or_else(|e| panic!("{e}: {}", json!(parts)));
        assert!(bytes == from_request(&self.ready, &self.ready.tree, parts, &[]), "{}", json!(parts));
        assert!(is_good(&row, &bytes, &device_key()));
        reads_signed(port, None, &row, parts);
        self.files = after;
        self.ready.state = state;
        at
    }

    /// Composes `plan` and lands it, with the parts as they come.
    fn does(&mut self, plan: &Plan) -> u64 {
        let composed = self.plan(plan);
        self.lands(plan, &composed.parts, &composed.added)
    }

    /// The word and the write on the same parts, which both have to refuse,
    /// as `(code or detail, part)`.
    fn both_refuse(&self, parts: &[Value]) -> (String, Option<u64>) {
        let mut told = self.ready.ask(parts);
        let mut frame: Value = serde_json::from_str(&with_unverifiable_attest(&frame(&self.ready.tree, parts))).expect("a frame");
        frame["op"] = json!("land");
        let mut done = self.ready.send(&frame);
        assert_eq!((told["op"].take(), done["op"].take()), (json!("land_preview"), json!("land")), "{told}\n{done}");
        assert_eq!(told, done);
        let code = if told["code"] == json!("landing_refused") { &told["detail"] } else { &told["code"] };
        (text_of(code), told["part"].as_u64())
    }
}

fn text_of(v: &Value) -> String {
    super::text(v)
}

fn texts(files: &Files) -> BTreeMap<String, String> {
    files.iter().map(|(path, file)| (path.clone(), file.text.clone())).collect()
}

/// Each path of a state of `tree` with its words, read by skep's own reader
/// with no account: the newest state, or the one at `state`.
fn read_by_skep(port: u16, tree: &str, state: Option<&str>) -> BTreeMap<String, String> {
    let board = Board::new(Origin::parse(&format!("http://127.0.0.1:{port}")).expect("an origin"), PlainHttp::patient());
    let mut reader = Trees::new(&board, None);
    let found = match state {
        None => reader.current(tree),
        Some(state) => reader.at_address(state),
    };
    let found = found.unwrap_or_else(|e| panic!("skep's reader takes the state: {e:?}"));
    found.state.names().iter().map(|entry| {
        let Entry::File(file) = entry else { panic!("{entry:?}") };
        let bytes = reader.bytes(&found, &file.path, 1 << 20).unwrap_or_else(|e| panic!("{}: {e:?}", file.path)).bytes;
        (file.path.clone(), String::from_utf8(bytes).expect("text"))
    }).collect()
}

/// Checks that all that `word` told of stands, address for address: each
/// document, each version over all its words, and each link with its ends.
fn stands_as_told(port: u16, word: &Value) {
    for version in list(&word["versions"]) {
        let (address, extent) = (text_of(&version["version"]), text_of(&version["extent"]).parse::<u64>().expect("a length"));
        let terms = op(port, None, &json!({"op": "doc_metadata", "docs": [address]}).to_string())["docs"][0].clone();
        assert_eq!(terms["shot_base"], version["base"], "{terms}");
        for change in list(&version["changes"]) {
            let (told, first) = (quoted(&change["ispans"]), text_of(&change["at"]).parse::<u64>().expect("a position"));
            let stands = if told.is_empty() { Vec::new() } else { expand_ispans(&image_ispans(port, None, &address, first, told.len() as u64)) };
            assert_eq!(stands, told, "{version}");
            if version["base"].is_null() {
                assert_eq!((first, told.len() as u64), (1, extent), "a new file is told over all its words: {version}");
            }
        }
    }
    for document in list(&word["documents"]) {
        let stands = op(port, None, &json!({"op": "doc_metadata", "docs": [document["doc"]]}).to_string());
        assert_eq!(stands["docs"][0]["published"], json!(true), "{stands}");
    }
    for told in list(&word["links"]) {
        let read = op(port, None, &json!({"op": "read_link", "links": [told["a"]]}).to_string());
        assert_eq!(read["links"][0]["link"]["slots"], json!([told["from"], told["to"], told["ty"]]), "{read}");
    }
}

/// Three new files, one in a new folder and one with no words, beside two
/// changed ones.
fn three_beside_two() -> Plan {
    Plan {
        added: vec![("new/deep/d.txt", "delta one"), ("empty.txt", ""), ("e.txt", "epsilon")],
        changed: vec![("a.txt", "alpha and more"), ("sub/c.txt", "g")],
        removed: vec![],
    }
}

/// Moves the record of `parts` behind the new files, where it stands first.
fn record_behind(parts: &[Value]) -> Vec<Value> {
    let files = parts.iter().filter(|part| part["make"] == "file").count();
    let mut out = parts.to_vec();
    out[..=files].rotate_left(1);
    for part in &mut out {
        replaced(part, &mut |at| if at == 0 { files } else if at <= files { at - 1 } else { at });
    }
    out
}

/// Checks that new files go in by one commit with the rest, ahead of the
/// record and behind it, and that whoever reads the project with no account
/// finds each at its path; that a later landing changes one of them, takes it
/// out again and brings it back as the same document; and that each older
/// state reads as it did.
#[test]
fn new_files_go_in_with_the_rest_and_everybody_can_read_them() {
    for behind in [false, true] {
        let mut project = Project::new();
        let port = project.ready.port;
        let plan = three_beside_two();
        let composed = project.plan(&plan);
        let parts = if behind { record_behind(&composed.parts) } else { composed.parts };
        assert!(!json!(parts).to_string().contains("delta one"), "no word is sent");
        let mut states = vec![(project.ready.state.clone(), texts(&project.files))];
        let at = project.lands(&plan, &parts, &composed.added);
        states.push((project.ready.state.clone(), texts(&project.files)));

        // The row: the project, every version by its address, and the rest.
        let row = project.ready.row(Some(&project.ready.signed), at);
        let docs: Vec<String> = list(&row["docs"]).iter().map(text_of).collect();
        let number = |doc: &String| doc.split('.').map(|n| n.parse::<u64>().unwrap()).collect::<Vec<_>>();
        let (versions, others): (Vec<_>, Vec<_>) = docs[1..].iter().cloned().partition(|doc| trunk_of_str(doc) != *doc);
        assert_eq!((&row["op"], &docs[0]), (&json!("land"), &project.ready.tree));
        assert_eq!(docs[1..], [versions.clone(), others.clone()].concat(), "{row}");
        assert!(versions.is_sorted_by_key(number) && others.is_sorted_by_key(number), "{row}");
        for path in ["a.txt", "sub/c.txt", "new/deep/d.txt", "empty.txt", "e.txt"] {
            assert!(versions.contains(&project.files[path].version), "{path}: {row}");
            assert_eq!(others.contains(&project.files[path].doc), composed.added.contains(&path), "{path}: {row}");
        }
        assert_eq!((versions.len(), others.len()), (6, 5), "the record's two and the draft beside them: {row}");
        // Whoever may not read the draft is given the same without it.
        let stranger = seat_stranger(port, 951);
        for token in [Some(stranger.session.as_str()), None] {
            let cut = project.ready.row(token, at);
            assert_eq!(list(&cut["docs"]).len(), docs.len() - 1, "{cut}");
            assert_eq!(cut["attest"], row["attest"]);
        }

        let first = project.files["e.txt"].clone();
        project.does(&Plan { changed: vec![("e.txt", "epsilon, changed"), ("empty.txt", "no more")], ..Plan::default() });
        states.push((project.ready.state.clone(), texts(&project.files)));
        assert_eq!(project.files["e.txt"].version, format!("{}.2", first.doc));
        let taken = project.files["e.txt"].clone();
        project.does(&Plan { removed: vec!["e.txt"], ..Plan::default() });
        states.push((project.ready.state.clone(), texts(&project.files)));
        assert_eq!(read_whole(port, &taken.version), "epsilon, changed", "what was taken out stands");
        assert_eq!(read_whole(port, &first.version), "epsilon");

        // Named again, by its addresses, it is back.
        project.files.insert("e.txt".into(), taken);
        project.does(&Plan::default());
        for (state, files) in &states {
            assert_eq!(read_by_skep(port, &project.ready.tree, Some(state)), *files, "an older state reads as it did");
        }
        // And all of it after a restart.
        let Project { ready: Ready { dir, sd, tree, .. }, files } = project;
        drop(sd);
        let sd = spawn(dir.path());
        assert_eq!(read_by_skep(sd.port(), &tree, None), texts(&files));
        let again = row_at(sd.port(), None, at);
        assert!(is_good(&again, &from_what_stands(sd.port(), None, &again).unwrap(), &device_key()));
    }
}

fn read_whole(port: u16, doc: &str) -> String {
    let v = op(port, None, &retrieve_frame(doc, 1, 100));
    v["items"].as_array().into_iter().flatten().filter_map(|item| item["content"].as_str()).collect()
}

fn row_at(port: u16, token: Option<&str>, at: u64) -> Value {
    let (status, body) = http(port, "GET", &format!("/changes?since={}&limit=1", at - 1), token, b"");
    assert_eq!(status, 200);
    json(&body)["changes"][0].clone()
}

/// Checks the landings that bring in alone or take out alone: new files and
/// nothing else, one that is empty, two of the same words; a file out alone,
/// every file at once, and one out with another in at its path.
#[test]
fn files_come_and_go_alone_and_all_at_once() {
    let mut project = Project::new();
    let port = project.ready.port;
    project.does(&Plan { added: vec![("empty", "")], ..Plan::default() });
    project.does(&Plan { added: vec![("one", "the same"), ("two", "the same")], ..Plan::default() });
    assert_ne!(project.files["one"].doc, project.files["two"].doc);
    project.does(&Plan { removed: vec!["b.txt"], ..Plan::default() });
    // Another file at the path of one that goes, in one landing.
    let old = project.files["a.txt"].clone();
    let plan = Plan { added: vec![("a.txt", "quite another")], removed: vec!["a.txt"], ..Plan::default() };
    let composed = project.plan(&plan);
    project.lands(&plan, &composed.parts, &composed.added);
    assert_ne!(project.files["a.txt"].doc, old.doc);
    assert_eq!(read_whole(port, &old.doc), "alpha", "the old one stands by itself");
    let before = (project.ready.state.clone(), texts(&project.files));
    let all: Vec<&'static str> = project.files.keys().map(|path| &*String::leak(path.clone())).collect();
    project.does(&Plan { removed: all, ..Plan::default() });
    assert!(project.files.is_empty());
    assert_eq!(read_by_skep(port, &project.ready.tree, Some(&before.0)), before.1);
    // And a first file in a project that has none.
    project.does(&Plan { added: vec![("again.txt", "begun anew")], ..Plan::default() });
}

/// Checks that a file which is taken out goes out though it has a newer
/// version than the state names, and that nothing tells of it.
#[test]
fn a_file_that_has_moved_is_taken_out_all_the_same() {
    let mut project = Project::new();
    let (port, file) = (project.ready.port, project.files["b.txt"].clone());
    expect_resp(&op(port, Some(&project.ready.signed), &publish_frame_by_stretches(&file.doc, (&file.version, 4), None, &[(1, 1, 0)], &[])), "ack_addr");
    project.does(&Plan { removed: vec!["b.txt"], ..Plan::default() });
    assert_eq!(read_whole(port, &file.doc), "eta");
}

/// Checks the word of a new file whose owner made a document in between, in
/// whose place the written ones are numbered on, and nothing else differs.
#[test]
fn a_document_made_in_between_moves_only_the_numbers_of_new_files() {
    let mut project = Project::new();
    let plan = three_beside_two();
    let composed = project.plan(&plan);
    let before = project.ready.ask(&composed.parts);
    let frame = land_frame(&project.ready.tree, &composed.parts, &from_request(&project.ready, &project.ready.tree, &composed.parts, &[]), &device_key());
    published_edition(project.ready.port, &project.ready.signed);
    let after = project.ready.ask(&composed.parts);
    // Each made document one further on, wherever its address begins one.
    let mut moved = before.to_string();
    for document in list(&before["documents"]).iter().rev() {
        let old = text_of(&document["doc"]);
        let (account, number) = old.rsplit_once('.').expect("an address");
        moved = moved.replace(&format!("{old}\""), &format!("{account}.{}\"", number.parse::<u64>().unwrap() + 1))
            .replace(&format!("{old}."), &format!("{account}.{}.", number.parse::<u64>().unwrap() + 1));
    }
    let mut moved: Value = serde_json::from_str(&moved).expect("JSON");
    moved["as_of"] = after["as_of"].clone();
    assert_eq!(moved, after);
    // The signature holds no number that moved.
    let v = project.ready.send(&frame);
    expect_resp(&v, "ack_addr");
    stands_as_told(project.ready.port, &after);
    project.files = project.after(&plan, &after, &composed.added);
    assert_eq!(read_by_skep(project.ready.port, &project.ready.tree, None), texts(&project.files));
}

/// Checks that the word gives every address of a new file that is cut into
/// many runs, with one run twice, and shows a run or a name that is quoted
/// from the lander's private draft by that draft.
#[test]
fn every_word_of_a_new_file_is_told_by_its_true_address() {
    let project = Project::new();
    let ready = &project.ready;
    let plan = Plan { added: vec![("d.txt", "delta one two three")], ..Plan::default() };
    let composed = project.plan(&plan);
    let start = &composed.words["delta one two three"];
    let edition = start.rsplit_once(".0.1.").expect("a word of a document").0.to_string();
    let mut runs = cut(&edition, start, 19, 2);
    runs.swap(0, 5);
    runs.push(runs[3].clone());
    runs.push(runs[3].clone());
    let of_file = |parts: &[Value]| {
        let word = ready.ask(parts);
        expect_resp(&word, "land_preview");
        let version = &list(&word["versions"])[0];
        assert_eq!(list(&version["changes"]).len(), 1, "{version}");
        (version["changes"][0]["at"].clone(), quoted(&version["changes"][0]["ispans"]), version["extent"].clone(), word)
    };
    let mut parts = composed.parts.clone();
    parts[1]["ispans"] = json!(runs);
    let (at, told, extent, _) = of_file(&parts);
    let meant = quoted(&json!(runs));
    assert_eq!((at, &told, extent), (json!("1"), &meant, json!("23")));

    let copy = draft_with(ready.port, &ready.bare, "delta one two threed.txt");
    runs[2] = ispan(&copy, &format!("{copy}.0.1.5"), 2);
    parts[1]["ispans"] = json!(runs);
    let (_, told, _, _) = of_file(&parts);
    assert_eq!(told[4..6], [format!("{copy}.0.1.5"), format!("{copy}.0.1.6")]);
    let name = place(&parts, is_typed(T_PATH));
    parts[name]["from"] = json!({"spans": [{"start": format!("{copy}.0.1.20"), "width": "5"}]});
    let (_, _, _, word) = of_file(&parts);
    let told = list(&word["links"]).iter().find(|l| l["ty"] == unit(T_PATH)).expect("the name");
    assert_eq!(told["from"][0]["start"], json!(format!("{copy}.0.1.20")));
    assert_eq!(told["to"], unit(&text_of(&word["versions"][0]["doc"])));
}

/// How many documents the lander's account has, by the number that the next
/// one gets in a landing's word.
fn next_document(project: &Project) -> String {
    let plan = project.plan(&Plan::default());
    text_of(&project.ready.ask(&plan.parts)["documents"][0]["doc"])
}

/// Checks each way in which a landing would leave a new file broken, one at a
/// time in a landing that is sound: the word and the write refuse it by one
/// name and part, and nothing of it is left.
#[test]
fn a_landing_that_would_leave_a_new_file_broken_is_refused_by_name() {
    let project = Project::new();
    let ready = &project.ready;
    let port = ready.port;
    let plan = Plan { added: vec![("d.txt", "delta"), ("e.txt", "epsilon")], changed: vec![("a.txt", "x")], removed: vec![] };
    // The places: the record 0, the files 1 and 2, the version 3, the names
    // 4 and 5, the piece 6, the state 7, the seal 8.
    let Composed { parts: sound, words, .. } = project.plan(&plan);
    assert_eq!((place(&sound, is_typed(T_PATH)), place(&sound, is_typed(T_PIECE)), sound.len()), (4, 6, 9));
    let copy = edition_with(port, &ready.signed, "say d.txt");
    let next = next_document(&project);
    let word = ready.ask(&sound);
    expect_resp(&word, "land_preview");
    let unnamed = |p: &mut Vec<Value>, gone: Value| list_mut(&mut p[6]["to"]["addrs"]).retain(|named| *named != gone);
    // Into the piece, which then stands one further on.
    let with_part = |p: &mut Vec<Value>, part: Value| {
        p.insert(6, part);
        for part in &mut p[7..] {
            replaced(part, &mut |at| if at >= 6 { at + 1 } else { at });
        }
        list_mut(&mut p[7]["to"]["addrs"]).push(json!({"part": 6}));
    };
    let halves = json!({"spans": [{"start": format!("{copy}.0.1.5"), "width": "2"}, {"start": format!("{copy}.0.1.7"), "width": "3"}]});
    let made = text_of(&word["versions"][0]["doc"]);
    // The record's words "ten files", and the same ones where they were typed.
    let of_record = json!({"words": {"part": 0, "spans": [{"ordinal": "9", "width": "9"}]}});
    let typed = json!({"spans": [{"start": format!("{}.0.1.9", text_of(&sound[0]["draft"])), "width": "9"}]});
    type Change<'a> = Box<dyn Fn(&mut Vec<Value>) + 'a>;
    let cases: Vec<(&str, Option<u64>, Change)> = vec![
        ("version_not_in_state", Some(1), Box::new(|p| unnamed(p, json!({"part": 1})))),
        ("version_not_in_state", Some(2), Box::new(|p| unnamed(p, json!({"part": 2})))),
        // Named by something that is no piece, or by one that no reader takes.
        ("version_not_in_state", Some(1), Box::new(|p| {
            unnamed(p, json!({"part": 1}));
            with_part(p, link(&ready.tree, json!({"addrs": []}), vec![json!({"part": 1})], T_FIXES));
        })),
        ("version_not_in_state", Some(1), Box::new(|p| p[6]["from"] = json!({"addrs": [ready.tree]}))),
        ("version_not_in_state", Some(1), Box::new(|p| p[6]["ty"] = json!({"addrs": [T_PIECE, T_FIXES]}))),
        ("version_not_in_state", Some(1), Box::new(|p| p[6]["home"] = json!(CLAIMANT_DOC1))),
        ("no_name", Some(2), Box::new(|p| unnamed(p, json!({"part": 5})))),
        ("no_name", Some(1), Box::new(|p| p[4]["to"] = json!({"addrs": [project.files["b.txt"].doc]}))),
        ("no_name", Some(1), Box::new(|p| p[4]["to"] = json!({"addrs": [{"part": 1}]}))),
        ("no_name", Some(1), Box::new(|p| p[4]["to"] = json!({"addrs": [{"document": 1}, {"document": 1}]}))),
        ("no_name", Some(1), Box::new(|p| p[4]["ty"] = json!({"addrs": [T_FIXES]}))),
        ("no_name", Some(1), Box::new(|p| p[4]["home"] = json!(CLAIMANT_DOC1))),
        ("second_name", Some(6), Box::new(|p| with_part(p, link(&ready.tree, json!({"addrs": [ready.tree]}), vec![json!({"document": 1})], T_PATH)))),
        ("second_name", Some(5), Box::new(|p| p[5]["to"] = json!({"addrs": [{"document": 1}]}))),
        ("same_path", Some(5), Box::new(|p| p[5]["from"] = p[4]["from"].clone())),
        ("same_path", Some(5), Box::new(|p| p[5]["from"] = halves.clone())),
        ("same_path", Some(5), Box::new(|p| { p[4]["from"] = of_record.clone(); p[5]["from"] = typed.clone() })),
        ("no_first_version", Some(1), Box::new(|p| p[1] = json!({"make": "file"}))),
        ("version_sent_whole", Some(3), Box::new(|p| { p[3].as_object_mut().unwrap().remove("stretches"); })),
        ("address_of_made", Some(4), Box::new(|p| p[4]["to"] = json!({"addrs": [made]}))),
        ("address_of_made", Some(6), Box::new(|p| list_mut(&mut p[6]["to"]["addrs"]).push(json!(format!("{made}.1"))))),
        ("address_of_made", Some(4), Box::new(|p| p[4]["from"] = json!({"addrs": [format!("{made}.1")]}))),
        ("place_of_another_kind", Some(4), Box::new(|p| p[4]["to"] = json!({"addrs": [{"document": 0}]}))),
        ("place_of_another_kind", Some(4), Box::new(|p| p[4]["to"] = json!({"addrs": [{"document": 3}]}))),
        ("place_of_another_kind", Some(4), Box::new(|p| p[4]["home"] = json!({"document": 1}))),
        ("place_of_another_kind", Some(4), Box::new(|p| p[4]["home"] = json!({"part": 1}))),
        ("place_not_ahead", Some(4), Box::new(|p| p[4]["to"] = json!({"addrs": [{"document": 4}]}))),
        ("place_empty", Some(4), Box::new(|p| p[4]["to"] = json!({"addrs": [{"document": 99}]}))),
    ];
    for (n, (expected, part, change)) in cases.iter().enumerate() {
        let mut parts = sound.clone();
        change(&mut parts);
        assert_eq!(project.both_refuse(&parts), (expected.to_string(), *part), "case {n}: {}", json!(parts));
        // What has moved is told ahead of it.
        let state = place(&parts, |part| part.get("replaces").is_some());
        parts[state]["replaces"] = json!(format!("{}.0.2.1", ready.tree));
        assert_eq!(project.both_refuse(&parts).0, "landing_moved", "case {n}");
    }
    assert!(words.contains_key("d.txt"));
    // A name may be the record's own words.
    let mut named = sound.clone();
    named[4]["from"] = of_record.clone();
    expect_resp(&ready.ask(&named), "land_preview");
    // Nothing is left: what this look itself makes stands between the two.
    let number = |doc: &str| doc.rsplit('.').next().unwrap().parse::<u64>().unwrap();
    assert_eq!(number(&next_document(&project)), number(&next) + 3, "the change's edition, its draft and the record's alone");
    assert_eq!(read_by_skep(port, &ready.tree, None), texts(&project.files));
    expect_resp(&ready.ask(&sound), "land_preview");
}

/// Checks a name that was written before its document was: where the new state
/// leads to it beside the landing's own, the file has two names, and where the
/// state does not, it stops nothing.
#[test]
fn a_name_that_was_there_ahead_of_its_file_is_counted() {
    let project = Project::new();
    let (ready, port) = (&project.ready, project.ready.port);
    let plan = Plan { added: vec![("d.txt", "delta")], ..Plan::default() };
    let mut parts = project.plan(&plan).parts;
    let made = text_of(&ready.ask(&parts)["versions"][0]["doc"]);
    let ghost = acked_addr(&typed_link(port, &ready.signed, &ready.tree, &[&ready.tree], &[&made], T_PATH));
    let deep = acked_addr(&typed_link(port, &ready.signed, &ready.tree, &[], &[&ghost], T_PIECE));
    let deeper = acked_addr(&typed_link(port, &ready.signed, &ready.tree, &[], &[&deep], T_PIECE));
    assert_eq!(text_of(&ready.ask(&parts)["versions"][0]["doc"]), made, "the premise, and it stops nothing");
    let (name, piece) = (place(&parts, is_typed(T_PATH)) as u64, place(&parts, is_typed(T_PIECE)));
    for address in [ghost, deeper] {
        list_mut(&mut parts[piece]["to"]["addrs"]).push(json!(address));
        assert_eq!(project.both_refuse(&parts), ("second_name".into(), Some(name)), "{address}");
        list_mut(&mut parts[piece]["to"]["addrs"]).pop();
    }
}

/// Checks what the board does not look at, and `docs/wire.md` says that it
/// does not: each is taken by the word and by the write alike. And that more
/// new files than one list of another request holds are taken.
#[test]
fn what_the_board_leaves_to_the_lander_is_taken_by_both() {
    let t_executable = "1.1.0.1.0.1.0.3.27.2.1";
    let changes: [(&str, fn(&Project, &mut Vec<Value>)); 6] = [
        ("a path that stands", |_, _| ()),
        ("a path inside another", |_, _| ()),
        ("a path that no folder can have", |_, _| ()),
        ("words that are private", |project, p| {
            let ready = &project.ready;
            let copy = draft_with(ready.port, &ready.bare, "delta");
            p[1]["ispans"] = json!([ispan(&copy, &format!("{copy}.0.1.1"), 5)]);
        }),
        ("a name that is private", |project, p| {
            let ready = &project.ready;
            let copy = draft_with(ready.port, &ready.bare, "d.txt");
            p[2]["from"] = json!({"spans": [{"start": format!("{copy}.0.1.1"), "width": "5"}]});
        }),
        ("the link that lets it be run", |project, p| {
            p.insert(3, link(&project.ready.tree, json!({"addrs": []}), vec![json!({"document": 1})], "1.1.0.1.0.1.0.3.27.2.1"));
            p[4..].iter_mut().for_each(|part| replaced(part, &mut |at| if at >= 3 { at + 1 } else { at }));
            list_mut(&mut p[4]["to"]["addrs"]).push(json!({"part": 3}));
        }),
    ];
    let mut project = Project::new();
    for (what, change) in changes {
        let path = match what { "a path that stands" => "a.txt", "a path inside another" => "a.txt/inside", "a path that no folder can have" => "../.git/", _ => "d.txt" };
        let mut parts = project.plan(&Plan { added: vec![(path, "delta")], ..Plan::default() }).parts;
        change(&project, &mut parts);
        let word = project.ready.ask(&parts);
        expect_resp(&word, "land_preview");
        // The project's own files alone are named again in the next one.
        let (state, at) = project.ready.land(&parts);
        project.ready.state = state;
        let row = project.ready.row(None, at);
        assert!(is_good(&row, &from_what_stands(project.ready.port, None, &row).unwrap(), &device_key()), "{what}");
        reads_signed(project.ready.port, None, &row, &parts);
        if what == "the link that lets it be run" {
            assert!(list(&word["links"]).iter().any(|l| l["ty"] == unit(t_executable)));
            read_by_skep(project.ready.port, &project.ready.tree, None);
        }
    }
}

/// Checks that what somebody else's draft holds tells in nothing: neither in
/// the word of a new file or a name that quotes it, nor in a refusal, nor in a
/// figure. Whether two paths are the same is among it.
#[test]
fn a_new_file_tells_nothing_of_what_anothers_draft_holds() {
    let project = Project::new();
    let (ready, port) = (&project.ready, project.ready.port);
    let stranger = seat_stranger(port, 952);
    // The same letters twice, and other ones, in two drafts of one shape.
    let theirs = ["same.same.", "same.othr."].map(|words| {
        let doc = create_doc(port, &stranger.session, &stranger.account);
        expect_resp(&insert_text(port, &stranger.session, &doc, 1, words), "ack_addr");
        doc
    });
    let plan = Plan { added: vec![("d.txt", "delta"), ("e.txt", "epsilon")], ..Plan::default() };
    let sound = project.plan(&plan).parts;
    let names = [3, 4];
    assert!(names.iter().all(|at| is_typed(T_PATH)(&sound[*at])));
    let asks = |doc: &str| -> Vec<String> {
        let at = |first: u64| json!({"start": format!("{doc}.0.1.{first}"), "width": "5"});
        let with = |change: &dyn Fn(&mut Vec<Value>)| { let mut parts = sound.clone(); change(&mut parts); parts };
        let quote = ispan(doc, &format!("{doc}.0.1.1"), 5);
        [
            with(&|p| { p[3]["from"] = json!({"spans": [at(1)]}); p[4]["from"] = json!({"spans": [at(6)]}) }),
            with(&|p| { p[3]["from"] = json!({"spans": [at(1)]}); p[4]["from"] = json!({"spans": [at(1)]}) }),
            with(&|p| p[1]["ispans"] = json!([quote])),
            with(&|p| p[3]["from"] = json!({"spans": vec![at(1); 5_000]})),
        ].iter().map(|parts| {
            let mut v = ready.ask(parts);
            v.as_object_mut().unwrap().remove("as_of");
            v.to_string().replace(doc, "THEIRS")
        }).collect()
    };
    let [same, other] = theirs.each_ref().map(|doc| asks(doc));
    assert_eq!(same, other);
    assert!(same[0].contains(r#""resp":"land_preview""#), "{}", same[0]);
    assert!(same[1].contains("same_path"), "the same places are one path, whatever stands there: {}", same[1]);
    assert!(same[2].contains("withheld") && same[3].contains("landing_over_budget"));
    // And nobody but the owner is told a thing, whatever the landing brings.
    for token in [Some(stranger.session.as_str()), None] {
        let answers = [&sound[..], &project.plan(&Plan::default()).parts[..]].map(|parts| ask(port, token, &ready.tree, parts));
        assert_eq!(answers[0], answers[1], "{}", answers[0]);
    }
}

/// Checks that a signature which was made for other new files lets none in:
/// with another word quoted, with two names changed about, with the files in
/// another order.
#[test]
fn a_signature_for_other_new_files_is_refused() {
    let project = Project::new();
    let ready = &project.ready;
    let plan = Plan { added: vec![("d.txt", "delta"), ("e.txt", "gamma")], ..Plan::default() };
    let sound = project.plan(&plan).parts;
    let others: [fn(&mut Vec<Value>); 3] = [
        |p| p[1]["ispans"][0]["width"] = json!("4"),
        |p| { let first = p[3]["from"].take(); p[3]["from"] = p[4]["from"].take(); p[4]["from"] = first },
        |p| p.swap(1, 2),
    ];
    for other in others {
        let mut meant = sound.clone();
        other(&mut meant);
        expect_resp(&ready.ask(&meant), "land_preview");
        let frame = land_frame(&ready.tree, &sound, &from_request(ready, &ready.tree, &meant, &[]), &device_key());
        assert_eq!(verdict(&ready.send(&frame)), "credential_refused:attestation_invalid:signature");
    }
    ready.land(&sound);
}

/// Checks landings drawn by lot: files brought in, changed and taken out, cut
/// into runs, the parts in any order that a request may have. Each is read and
/// checked with no account, one after a restart too.
#[test]
fn landings_that_bring_in_and_take_out_by_lot_can_each_be_checked() {
    bring_in_and_take_out_by_lot(11, 12);
}

pub fn bring_in_and_take_out_by_lot(seed: u64, rounds: usize) {
    const PATHS: [&str; 8] = ["a.txt", "b.txt", "sub/c.txt", "d", "new/e", "new/f", "g/h/i", "j"];
    const TEXTS: [&str; 6] = ["", "one", "some words in a line", "one", "x", "a longer text of some words"];
    let mut state = seed;
    let mut lot = move |n: u64| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) % n
    };
    let mut project = Project::new();
    for round in 0..rounds {
        let mut plan = Plan::default();
        for path in PATHS {
            let text = TEXTS[lot(TEXTS.len() as u64) as usize];
            match (project.files.get(path), lot(3)) {
                (None, 0) => plan.added.push((path, text)),
                (Some(_), 0) => plan.removed.push(path),
                // One that stands with no words and gets none has no change.
                (Some(file), 1) if !(file.text.is_empty() && text.is_empty()) => plan.changed.push((path, text)),
                _ => {}
            }
        }
        let Composed { mut parts, added, .. } = project.plan(&plan);
        for part in &mut parts {
            if part["make"] == "file" && !list(&part["ispans"]).is_empty() {
                let whole = part["ispans"][0].clone();
                let run = 1 + lot(5) as usize;
                part["ispans"] = json!(cut(&text_of(&whole["origin"]), &text_of(&whole["i_start"]), text_of(&whole["width"]).parse().unwrap(), run));
            }
        }
        // Each new file by its name, to tell them in the order drawn.
        let named = |parts: &[Value]| -> Vec<(usize, Value)> {
            let mut names: Vec<_> = parts.iter().filter(|p| is_typed(T_PATH)(p)).map(|p| (p["to"]["addrs"][0]["document"].as_u64().unwrap() as usize, p["from"].clone())).collect();
            names.sort_by_key(|(at, _)| *at);
            names
        };
        let paths: Vec<(Value, &'static str)> = named(&parts).into_iter().map(|(_, from)| from).zip(added).collect();
        // The first of them makes the document of links too.
        let parts = if round == 0 { with_links_document(&project.ready.tree, &parts) } else { parts };
        let parts = shuffled(&parts, &mut lot);
        let added: Vec<&str> = named(&parts).iter().map(|(_, from)| paths.iter().find(|(f, _)| f == from).unwrap().1).collect();
        println!("seed {seed}, round {round}: {plan:?}");
        project.lands(&plan, &parts, &added);
    }
}

/// Checks that however much of such a landing's bytes a stop leaves in the
/// journal, the next start has every new file with its version and its name,
/// or none, and nothing in the staging draft either.
#[test]
fn a_journal_cut_anywhere_opens_with_every_new_file_or_none() {
    let project = Project::new();
    let ready = &project.ready;
    let mut plan = three_beside_two();
    plan.removed.push("b.txt");
    let composed = project.plan(&plan);
    let (word, draft) = (ready.ask(&composed.parts), text_of(&composed.parts[0]["draft"]));
    let after = project.after(&plan, &word, &composed.added);
    let copies = tempfile::tempdir().expect("tempdir");
    let (old, new) = (copies.path().join("before"), copies.path().join("after"));
    copy_board(ready.dir.path(), &old);
    ready.land(&composed.parts);
    copy_board(ready.dir.path(), &new);
    let sizes = |dir: &Path| -> BTreeMap<String, u64> {
        on_disk(dir).into_iter().filter(|(path, _)| path.ends_with(".wal")).map(|(path, bytes)| (path[dir.display().to_string().len() + 1..].to_string(), bytes.len() as u64)).collect()
    };
    let was = sizes(&old);
    let grown: Vec<(String, u64, u64)> = sizes(&new).into_iter().map(|(name, len)| { let before = was.get(&name).copied().unwrap_or(0); (name, before, len) }).filter(|(_, was, len)| was != len).collect();
    let [(segment, was, len)] = grown.as_slice() else { panic!("one segment holds it: {grown:?}") };
    let cuts = (0..8).map(|n| was + n * (len - was) / 8).chain([was + 1, len - 1, *len]);
    for (n, cut) in cuts.enumerate() {
        let dir = copies.path().join(format!("cut-{n}"));
        copy_board(&new, &dir);
        for file in ["commits.log", "feed-attest.log"] {
            std::fs::copy(old.join(file), dir.join(file)).expect("the line behind the journal taken back");
        }
        std::fs::OpenOptions::new().write(true).open(dir.join(segment)).unwrap().set_len(cut).unwrap();
        let sd = spawn(&dir);
        let whole = cut == *len;
        assert_eq!(read_by_skep(sd.port(), &ready.tree, None), texts(if whole { &after } else { &project.files }), "cut {cut} of {was} to {len}");
        for document in list(&word["documents"]) {
            let v = op(sd.port(), None, &json!({"op": "doc_metadata", "docs": [document["doc"]]}).to_string());
            assert_eq!(v["docs"][0]["published"] == json!(true), whole, "{v}");
        }
        let signed = open_signed_session(sd.port(), CLAIMANT_PRINCIPAL, &device_key());
        let q = json!({"home": unit(&draft), "from": "any", "to": "any", "ty": "any"});
        let noted = op(sd.port(), Some(&signed), &json!({"op": "find_links_ftt", "q": q}).to_string());
        assert_eq!(list(&noted["addrs"]).len(), usize::from(whole), "the staging draft: {noted}");
    }
}

/// Checks that whoever reads beside a stream of such landings finds each new
/// document with its first version, its name and a state that leads to it.
#[test]
fn whoever_reads_meanwhile_never_meets_a_new_file_by_half() {
    let mut project = Project::new();
    let (port, tree) = (project.ready.port, project.ready.tree.clone());
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let reader = s.spawn(|| {
            let mut looks = 0;
            while !done.load(Ordering::Relaxed) {
                // Every name in the project, and then each file that one
                // leads to: a name is never ahead of its document.
                let q = json!({"home": unit(&tree), "from": "any", "to": "any", "ty": unit(T_PATH)});
                let names = op(port, None, &json!({"op": "find_links_ftt", "q": q}).to_string());
                let last = list(&names["addrs"]).last().expect("a name").clone();
                let name = op(port, None, &json!({"op": "read_link", "links": [last]}).to_string())["links"][0].clone();
                let doc = name["link"]["slots"][1][0]["start"].clone();
                let meta = op(port, None, &json!({"op": "doc_metadata", "docs": [doc]}).to_string())["docs"][0].clone();
                assert!(meta["head"].is_string(), "its first version stands: {meta}");
                let files = read_by_skep(port, &tree, None);
                assert!(files.len() >= 3, "{files:?}");
                looks += 1;
            }
            looks
        });
        let landed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for path in ["n/1", "n/2", "n/3", "n/4", "n/5", "n/6"] {
                project.does(&Plan { added: vec![(path, "new words")], ..Plan::default() });
            }
        }));
        done.store(true, Ordering::Relaxed);
        assert!(reader.join().expect("the reader") > 0);
        landed.expect("the landings");
    });
}

/// Checks that a picture which the record holds counts as used from the commit
/// on, where two new files and the document of links stand ahead of the record
/// in the list, and that the next start counts alike.
#[test]
fn a_picture_in_a_record_behind_new_files_is_used_from_the_commit_on() {
    let project = Project::new();
    let (ready, port) = (&project.ready, project.ready.port);
    let picture = seeded_bytes(3_000, 6);
    put_whole(port, &ready.bare, &picture);
    let draft = owner_draft(port, &ready.bare);
    assert_eq!(insert_cell(port, &ready.bare, &draft, &picture, 3_000), "ok");
    let before = ready.sd.daemon().index_counts();
    let plan = Plan { added: vec![("d.txt", "delta"), ("empty", "")], ..Plan::default() };
    let mut parts = project.plan(&plan).parts;
    parts[0]["draft"] = json!(draft);
    parts[0]["ispans"] = json!([ispan(&draft, &format!("{draft}.0.1.1"), 1)]);
    let state = place(&parts, is_typed(T_SNAPSHOT));
    parts[state]["from"]["words"]["spans"][0]["width"] = json!("1");
    let parts = with_links_document(&ready.tree, &record_behind(&parts));
    assert!(place(&parts, |part| part["make"] == "record") > place(&parts, |part| part["make"] == "file") + 1);
    ready.land(&parts);
    let after = ready.sd.daemon().index_counts();
    assert_ne!(after, before, "the record's own cell is entered with the commit");
    ready.sd.daemon().advance_media_clock_ms(30 * 24 * 3600 * 1000);
    expect_resp(&op(port, Some(&ready.bare), &delete_frame(&draft, 1, 1, head_position(port))), "ack");
    wait_until("the board's own first pass", WAIT, || ready.sd.daemon().prune_now().is_some());
    let file = ready.dir.path().join("blobs").join("blake3").join(blob_hex(&picture));
    assert!(file.is_file(), "a picture in use is kept");
    let Ready { dir, sd, .. } = project.ready;
    drop(sd);
    let sd = spawn(dir.path());
    wait_until("the index to be made again", WAIT, || sd.daemon().index_rebuild_report().is_some());
    assert_eq!(sd.daemon().index_counts(), after);
}

/// Checks a private project: a new file goes in there too, signed as any, and
/// it is public from then on, though the project is not.
#[test]
fn a_new_file_in_a_private_project_is_public() {
    let mut project = Project::new();
    let (port, bare) = (project.ready.port, project.ready.bare.clone());
    let tree = owner_draft(port, &bare);
    project.ready.state = acked_addr(&typed_link(port, &bare, &tree, &[], &[], T_SNAPSHOT));
    project.ready.tree = tree.clone();
    project.files.clear();
    let parts = project.plan(&Plan { added: vec![("d.txt", "delta")], ..Plan::default() }).parts;
    let word = project.ready.ask(&parts);
    let (_, at) = project.ready.land(&parts);
    assert_eq!(read_whole(port, &text_of(&word["versions"][0]["version"])), "delta", "to somebody with no account");
    let hidden = op(port, None, &json!({"op": "doc_metadata", "docs": [tree]}).to_string());
    assert_eq!(hidden["docs"][0]["code"], json!("withheld"), "{hidden}");
    let signed = Some(project.ready.signed.as_str());
    let row = project.ready.row(signed, at);
    assert!(is_good(&row, &from_what_stands(port, signed, &row).unwrap(), &device_key()));
    reads_signed(port, signed, &row, &parts);
}

/// Checks that whoever follows the board hears of such a landing once, and
/// that its row, once it has lost its record, names no operation.
#[test]
fn a_landing_with_new_files_is_told_once_and_never_as_a_publication() {
    let project = Project::new();
    let (ready, port) = (&project.ready, project.ready.port);
    let parts = project.plan(&Plan { added: vec![("d.txt", "delta"), ("e.txt", "epsilon")], removed: vec!["a.txt"], ..Plan::default() }).parts;
    let before = head_position(port);
    let mut told = Sse::connect(port);
    assert_eq!(told.expect_commit(), before);
    let (_, at) = ready.land(&parts);
    assert_eq!(told.expect_commit(), at);
    let page = json(&http(port, "GET", &format!("/changes?since={before}"), None, b"").1);
    assert_eq!(list(&page["changes"]).len(), 1, "{page}");

    let Ready { dir, sd, .. } = project.ready;
    drop(sd);
    let log = dir.path().join("commits.log");
    let lines = std::fs::read_to_string(&log).expect("the log");
    let kept: String = lines.lines().filter(|line| serde_json::from_str::<Value>(line).unwrap()["at"].as_u64() != Some(at)).map(|l| format!("{l}\n")).collect();
    assert_ne!(kept.len(), lines.len(), "the premise: the landing has its line");
    std::fs::write(&log, kept).expect("written");
    let sd = spawn(dir.path());
    let page = || http(sd.port(), "GET", &format!("/changes?since={}&limit=1", at - 1), None, b"");
    wait_until("the feed to be made again", WAIT, || page().0 == 200);
    let row = json(&page().1)["changes"][0].clone();
    assert!(row["op"].is_null() && row["docs"].is_null() && row["at"].as_u64() == Some(at), "{row}");
}

/// Checks that links which the board notes in a public staging document are
/// signed in the order in which they are made, where the request gives a link
/// into that document ahead of the record and one behind it.
#[test]
fn notes_in_a_public_staging_document_are_numbered_where_the_record_stands() {
    let project = Project::new();
    let (ready, port) = (&project.ready, project.ready.port);
    let public = edition_with(port, &ready.signed, RECORD);
    let mut parts = project.plan(&Plan { added: vec![("d.txt", "delta")], ..Plan::default() }).parts;
    parts[0]["draft"] = json!(public);
    parts[0]["ispans"] = json!([ispan(&public, &format!("{public}.0.1.1"), 7), ispan(&public, &format!("{public}.0.1.9"), 3)]);
    // One link into it ahead of the record, and one at the end.
    parts.insert(0, link(&public, json!({"addrs": []}), vec![json!(ready.tree)], T_FIXES));
    parts[1..].iter_mut().for_each(|part| replaced(part, &mut |at| at + 1));
    parts.push(link(&public, json!({"addrs": []}), vec![part(1)], T_FIXES));
    let word = ready.ask(&parts);
    expect_resp(&word, "land_preview");
    let there: Vec<&Value> = list(&word["links"]).iter().filter(|l| l["home"] == json!(public)).collect();
    let types: Vec<String> = there.iter().map(|l| text_of(&l["ty"][0]["start"])).collect();
    assert_eq!(types, [T_FIXES, T_CORRESPONDENCE, T_CORRESPONDENCE, T_FIXES]);
    let noted: Vec<Value> = there[1..3].iter().map(|l| (*l).clone()).collect();
    let v = ready.send(&land_frame(&ready.tree, &parts, &from_request(ready, &ready.tree, &parts, &noted), &device_key()));
    expect_resp(&v, "ack_addr");
    let row = ready.row(None, v["at"].as_u64().unwrap());
    assert!(is_good(&row, &from_what_stands(port, None, &row).unwrap(), &device_key()));
    reads_signed(port, None, &row, &parts);
}
