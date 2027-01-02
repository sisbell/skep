//! `land_preview` on a served board: what the board says a landing would make
//! (CHANGE-SETS-1299), held to a plan worked out here, to the same writes sent
//! one by one, and to a board that is left as it was.
//!
//! [`Ready`] is a board with a tree of ten files, one state over them, a
//! sealed change whose words the files' next versions quote, and a staging
//! draft with the words of the landing's record. [`Ready::parts`] is a
//! landing of all ten that nothing is wrong with; a test changes one thing in
//! it and looks at the answer. The write itself, `land`, is the child module
//! `written`'s.

use std::collections::BTreeSet;
use std::io::{ErrorKind, Write};
use std::net::TcpStream;
use std::path::Path;

use serde_json::{json, Value};
use skep_kernel::Step;
use skepd::{Daemon, Skepd};

use crate::common::*;

mod files;
mod older_seal;
mod read;
pub mod signed;
mod written;

const T_PIECE: &str = "1.1.0.1.0.1.0.3.31.2";
const T_SNAPSHOT: &str = "1.1.0.1.0.1.0.3.31.1";
const T_READ_WITH: &str = "1.1.0.1.0.1.0.3.71";
const T_SEALED_FOR: &str = "1.1.0.1.0.1.0.3.67.1";
const T_FIXES: &str = "1.1.0.1.0.1.0.3.63.1";
const T_REPLACES: &str = "1.1.0.1.0.1.0.3.12";
const T_CORRESPONDENCE: &str = "1.1.0.1.0.1.0.3.102.1";
const T_EDITION: &str = "1.1.0.1.0.1.0.3.14";

/// What a landing does to one file of ten words, `abcdefghij`: each stretch
/// is its first position, how many words go out, and where the ones that come
/// in stand among the sealed change's words, by the first and how many.
type Change = &'static [(u64, u64, u64, u64)];

/// The ten changes, and each file's words afterwards. The change's words are
/// the digits and capitals of [`SEALED`].
const CHANGES: [(Change, &str); 10] = [
    (&[(1, 2, 1, 3)], "012cdefghij"),        // at the start
    (&[(5, 1, 4, 2)], "abcd34fghij"),        // in the middle
    (&[(11, 0, 6, 2)], "abcdefghij56"),      // at the end
    (&[(3, 2, 8, 1), (5, 1, 9, 1)], "ab78fghij"), // two that touch
    (&[(4, 3, 0, 0)], "abcghij"),            // words out alone
    (&[(1, 10, 0, 0)], ""),                  // all of them out
    (&[(1, 1, 10, 1), (10, 1, 11, 1)], "9bcdefghiA"), // both ends
    (&[(2, 0, 12, 1)], "aBbcdefghij"),       // words in alone
    (&[(6, 5, 13, 2)], "abcdeCD"),           // up to the end
    (&[(1, 10, 15, 1)], "E"),                // all of it new
];

const SEALED: &str = "0123456789ABCDE";
const RECORD: &str = "landed: ten files";

struct Ready {
    dir: tempfile::TempDir,
    sd: Skepd,
    port: u16,
    signed: String,
    bare: String,
    tree: String,
    state: String,
    piece: String,
    files: Vec<String>,
    /// The sealed change's edition, and its version.
    edition: String,
    sealed: String,
    /// Where the edition's words were first written.
    words: String,
    draft: String,
    /// Where the record's words stand in the draft.
    record: String,
}

/// Publishes `text` as the first version of a new document, through a draft.
fn published(port: u16, signed: &str, bare: &str, text: &str) -> String {
    let edition = published_edition(port, signed);
    let draft = draft_with(port, bare, text);
    let words = ispan(&draft, &format!("{draft}.0.1.1"), text.len() as u64);
    shot(port, signed, &edition, None, Some(&draft), &[words]);
    edition
}

impl Ready {
    fn new() -> Ready {
        let (dir, sd, port, signed, bare) = claimant_sessions();
        let tree = published_edition(port, &signed);
        let files: Vec<String> = CHANGES.iter().map(|_| published(port, &signed, &bare, "abcdefghij")).collect();
        let first: Vec<String> = files.iter().map(|file| format!("{file}.1")).collect();
        let names: Vec<&str> = first.iter().map(String::as_str).collect();
        let piece = acked_addr(&typed_link(port, &signed, &tree, &[], &names, T_PIECE));
        let state = acked_addr(&typed_link(port, &signed, &tree, &[], &[&piece], T_SNAPSHOT));
        let edition = published(port, &signed, &bare, SEALED);
        let draft = draft_with(port, &bare, RECORD);
        Ready {
            sealed: format!("{edition}.1"),
            words: format!("{edition}.0.1"),
            record: format!("{draft}.0.1.1"),
            dir, sd, port, signed, bare, tree, state, piece, files, edition, draft,
        }
    }

    fn version(&self, n: usize) -> Value {
        let mut ispans = Vec::new();
        let stretches: Vec<Value> = CHANGES[n].0.iter().map(|&(start, out, first, count)| {
            if count > 0 {
                ispans.push(json!({"origin": self.edition, "i_start": format!("{}.{first}", self.words), "width": count.to_string()}));
            }
            json!({"start": start.to_string(), "width": out.to_string(), "count": u64::from(count > 0).to_string()})
        }).collect();
        json!({"make": "version", "doc": self.files[n], "base": format!("{}.1", self.files[n]), "base_extent": "10",
               "stretches": stretches, "ispans": ispans})
    }

    /// The landing of all ten files, with the document of links made in it.
    ///
    /// The places: the record 0, the document of links 1, the link by which it
    /// is found 2, the files 3 to 12, the piece 13, the snapshot 14, the link
    /// to what was sealed 15, and one more of the change's links 16.
    fn parts(&self) -> Vec<Value> {
        let mut parts = vec![
            json!({"make": "record", "draft": self.draft,
                   "ispans": [{"origin": self.draft, "i_start": self.record, "width": RECORD.len().to_string()}]}),
            json!({"make": "links_document"}),
            json!({"make": "link", "home": {"part": 1}, "from": {"addrs": [self.tree]}, "to": {"addrs": [{"part": 1}]},
                   "ty": {"addrs": [T_READ_WITH]}}),
        ];
        parts.extend((0..CHANGES.len()).map(|n| self.version(n)));
        let versions: Vec<Value> = (3..13).map(|at| json!({"part": at})).collect();
        let words = |first: u64, width: u64| json!({"words": {"part": 0, "spans": [{"ordinal": first.to_string(), "width": width.to_string()}]}});
        parts.push(json!({"make": "link", "home": self.tree, "from": {"addrs": []}, "to": {"addrs": versions}, "ty": {"addrs": [T_PIECE]}}));
        parts.push(json!({"make": "link", "home": self.tree, "from": words(1, 7), "to": {"addrs": [{"part": 13}]},
                          "ty": {"addrs": [T_SNAPSHOT]}, "replaces": self.state}));
        parts.push(json!({"make": "link", "home": {"part": 1}, "from": words(1, 1), "to": {"addrs": [self.sealed]}, "ty": {"addrs": [T_SEALED_FOR]}}));
        parts.push(json!({"make": "link", "home": {"part": 1}, "from": words(9, 3), "to": {"addrs": [CLAIMANT_DOC1]}, "ty": {"addrs": [T_FIXES]}}));
        parts
    }

    fn ask(&self, parts: &[Value]) -> Value {
        ask(self.port, Some(&self.signed), &self.tree, parts)
    }

    /// Asks with one part changed.
    fn ask_with(&self, change: impl FnOnce(&mut Vec<Value>)) -> Value {
        let mut parts = self.parts();
        change(&mut parts);
        self.ask(&parts)
    }

    fn addresses(&self, version: &str, from: u64, width: u64) -> Vec<String> {
        expand_ispans(&image_ispans(self.port, Some(&self.signed), version, from, width))
    }
}

fn frame(tree: &str, parts: &[Value]) -> String {
    json!({"op": "land_preview", "tree": tree, "parts": parts}).to_string()
}

fn ask(port: u16, token: Option<&str>, tree: &str, parts: &[Value]) -> Value {
    let (status, body) = http(port, "POST", "/op", token, frame(tree, parts).as_bytes());
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    json(&body)
}

/// Checks that `v` is a refusal by `code`, `detail` and the part at fault.
fn refused(v: &Value, detail: &str, part: Option<u64>) {
    let said = (v["resp"].as_str(), v["op"].as_str(), v["code"].as_str(), v["detail"].as_str(), v["part"].as_u64());
    assert_eq!(said, (Some("rejected"), Some("land_preview"), Some("landing_refused"), Some(detail), part), "{v}");
}

fn unit(address: &str) -> Value {
    json!([{"start": address, "width": format!("{}1", "0.".repeat(address.split('.').count() - 1))}])
}

/// The addresses that a list of `{i_start, width}` covers.
fn quoted(ispans: &Value) -> Vec<String> {
    let ispans = ispans.as_array().expect("a list").iter();
    expand_ispans(&ispans.map(|i| (text(&i["i_start"]), text(&i["width"]).parse().expect("a width"))).collect::<Vec<_>>())
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_else(|| panic!("a string: {v}")).to_string()
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("a list: {v}"))
}

/// Every file under a board's directory with its bytes, but for its logs of
/// what the daemon says.
fn on_disk(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(dir) = open.pop() {
        for entry in std::fs::read_dir(dir).expect("the board lists") {
            let path = entry.expect("an entry").path();
            if path.is_dir() { open.push(path) } else { found.push((path.display().to_string(), std::fs::read(&path).expect("a file"))) }
        }
    }
    found.sort();
    found
}

/// Checks the whole answer for ten files against the plan (CHANGE-SETS-1343,
/// CHANGE-SETS-1406), once where the landing makes the document of links and
/// once where that stands already.
#[test]
fn a_landing_of_ten_files_is_told_whole_and_address_for_address() {
    let ready = Ready::new();
    let parts = ready.parts();
    let v = ready.ask(&parts);
    expect_resp(&v, "land_preview");
    assert_eq!(v["as_of"].as_u64(), Some(head_position(ready.port)));

    // The next two documents of the account, in the request's order.
    let next: u64 = ready.draft.rsplit('.').next().and_then(|n| n.parse().ok()).expect("a number");
    let (record, links) = (format!("{CLAIMANT_ACCOUNT}.0.{}", next + 1), format!("{CLAIMANT_ACCOUNT}.0.{}", next + 2));
    assert_eq!(v["documents"], json!([{"part": 0, "doc": record}, {"part": 1, "doc": links}]));

    // Each file: its version, its length, and every address at each stretch
    // and at one position on either side, by a plan made here.
    let versions = list(&v["versions"]);
    assert_eq!(versions.len(), 10);
    for (n, (told, (change, after))) in versions.iter().zip(CHANGES).enumerate() {
        let file = &ready.files[n];
        assert_eq!(told["part"], json!(n + 3));
        assert_eq!(told["doc"], json!(file));
        assert_eq!(told["base"], json!(format!("{file}.1")));
        assert_eq!(told["version"], json!(format!("{file}.2")));
        assert_eq!(told["extent"], json!(after.len().to_string()), "file {n}");
        // The file's words afterwards, by their addresses.
        let mut plan = ready.addresses(&format!("{file}.1"), 1, 10);
        for &(start, out, first, count) in change.iter().rev() {
            let new = (0..count).map(|k| format!("{}.{}", ready.words, first + k));
            plan.splice(start as usize - 1..(start + out) as usize - 1, new).for_each(drop);
        }
        let mut moved = 0i64;
        assert_eq!(list(&told["changes"]).len(), change.len());
        for (told, &(start, out, _, count)) in list(&told["changes"]).iter().zip(change) {
            let first = (start as i64 + moved) as usize;
            moved += count as i64 - out as i64;
            let at = first.saturating_sub(1).max(1);
            let end = (first + count as usize).min(plan.len());
            assert_eq!(told["at"], json!(at.to_string()), "file {n}");
            let expected = if end < at { &[][..] } else { &plan[at - 1..end] };
            assert_eq!(quoted(&told["ispans"]), expected, "file {n}, at {at}");
        }
    }
    // Two of them by hand: `ab78fghij`, and the file that ends empty.
    let base = ready.addresses(&format!("{}.1", ready.files[3]), 1, 10);
    let w = |k: u64| format!("{}.{k}", ready.words);
    assert_eq!(quoted(&versions[3]["changes"][0]["ispans"]), [base[1].clone(), w(8), w(9)]);
    assert_eq!(quoted(&versions[3]["changes"][1]["ispans"]), [w(8), w(9), base[5].clone()]);
    assert_eq!(versions[5]["changes"], json!([{"at": "1", "ispans": []}]));

    // The record whole, each word with the address that it would have.
    let told = &v["record"];
    assert_eq!((&told["doc"], &told["version"], &told["part"]), (&json!(record), &json!(format!("{record}.1")), &json!(0)));
    assert_eq!(told["words"], json!([{"i_start": format!("{record}.0.1.1"), "width": RECORD.len().to_string(), "items": [{"content": RECORD}]}]));

    // Every public link, as stored, in the request's order within each home.
    let in_tree: u64 = ready.state.rsplit('.').next().and_then(|n| n.parse().ok()).expect("a number");
    let (piece, state) = (format!("{}.0.2.{}", ready.tree, in_tree + 1), format!("{}.0.2.{}", ready.tree, in_tree + 2));
    let of_record = |first: u64, width: u64| json!([{"start": format!("{record}.0.1.{first}"), "width": format!("0.0.0.0.0.0.0.{width}")}]);
    let all: Value = versions.iter().map(|told| unit(&text(&told["version"]))[0].clone()).collect();
    let link = |part: u64, home: &str, n: u64, from: Value, to: Value, ty: &str| {
        json!({"part": part, "a": format!("{home}.0.2.{n}"), "home": home, "from": from, "to": to, "ty": unit(ty)})
    };
    assert_eq!(v["links"], json!([
        link(2, &links, 1, unit(&ready.tree), unit(&links), T_READ_WITH),
        link(13, &ready.tree, in_tree + 1, json!([]), all, T_PIECE),
        link(14, &ready.tree, in_tree + 2, of_record(1, 7), unit(&piece), T_SNAPSHOT),
        link(14, &ready.tree, in_tree + 3, unit(&state), unit(&ready.state), T_REPLACES),
        link(15, &links, 2, of_record(1, 1), unit(&ready.sealed), T_SEALED_FOR),
        link(16, &links, 3, of_record(9, 3), unit(CLAIMANT_DOC1), T_FIXES),
    ]));
    assert_eq!(v["draft"], json!({"doc": ready.draft, "links": 1}), "one private link for the record's one piece");

    // With a document of links standing: the landing makes one document, and
    // its links go into that one.
    let standing = published_edition(ready.port, &ready.signed);
    acked_addr(&typed_link(ready.port, &ready.signed, &standing, &[&ready.tree], &[&standing], T_READ_WITH));
    refused(&ready.ask(&parts), "links_document_stands", Some(1));
    let v = ready.ask(&into_standing(&parts, &standing));
    assert_eq!(list(&v["documents"]).len(), 1, "{v}");
    let homes: BTreeSet<String> = list(&v["links"]).iter().map(|link| text(&link["home"])).collect();
    assert_eq!(homes, BTreeSet::from([standing, ready.tree.clone()]));
}

/// The landing `parts` without its own document of links, its links in
/// `home`, each place moved up by the two parts that are gone.
fn into_standing(parts: &[Value], home: &str) -> Vec<Value> {
    fn moved(v: &mut Value, home: &str) {
        match v {
            Value::Object(m) if m.len() == 1 && m.get("part") == Some(&json!(1)) => *v = json!(home),
            Value::Object(m) => {
                if let Some(at) = m.get("part").and_then(Value::as_u64).filter(|at| *at > 1) {
                    m.insert("part".into(), json!(at - 2));
                }
                m.values_mut().for_each(|v| moved(v, home));
            }
            Value::Array(all) => all.iter_mut().for_each(|v| moved(v, home)),
            _ => {}
        }
    }
    let mut parts = parts.to_vec();
    parts.drain(1..3);
    parts.iter_mut().for_each(|part| moved(part, home));
    parts
}

/// Checks the word against the same writes sent one by one: the same words in
/// each file, and the same links between the same things.
#[test]
fn the_same_writes_one_by_one_make_the_same_files_and_links() {
    let ready = Ready::new();
    let word = ready.ask(&ready.parts());
    expect_resp(&word, "land_preview");
    let (port, signed) = (ready.port, ready.signed.as_str());
    let publish = |frame: Value| acked_addr(&op(port, Some(signed), &frame.to_string()));

    let record = publish(json!({"op": "publish", "mint": true, "account": CLAIMANT_ACCOUNT, "draft": ready.draft, "keep_base": true,
        "ispans": [{"origin": ready.draft, "i_start": ready.record, "width": RECORD.len().to_string()}]}));
    let links = published_edition(port, signed);
    acked_addr(&typed_link(port, signed, &links, &[&ready.tree], &[&links], T_READ_WITH));
    let mut versions = Vec::new();
    for n in 0..CHANGES.len() {
        let mut frame = ready.version(n);
        frame.as_object_mut().expect("a part").remove("make");
        frame["op"] = json!("publish");
        frame["require_head"] = json!(true);
        versions.push(publish(frame));
    }
    let names: Vec<&str> = versions.iter().map(String::as_str).collect();
    let piece = acked_addr(&typed_link(port, signed, &ready.tree, &[], &names, T_PIECE));
    let words = |first: u64, width: u64| json!([{"source": record, "span": {"start": format!("1.{first}"), "width": format!("0.{width}")}}]);
    let make = |home: &str, from: Value, to: &str, ty: &str, replaces: Option<&str>| {
        let mut frame = json!({"op": "make_link", "home": home, "from": from, "to": {"addrs": [to]}, "ty": {"addrs": [ty]}});
        if let Some(state) = replaces {
            frame["replaces"] = json!(state);
        }
        publish(frame)
    };
    let state = make(&ready.tree, words(1, 7), &piece, T_SNAPSHOT, Some(&ready.state));
    let sealed = make(&links, words(1, 1), &ready.sealed, T_SEALED_FOR, None);
    let fixes = make(&links, words(9, 3), CLAIMANT_DOC1, T_FIXES, None);

    // Nothing else was made on the way, so the numbers agree too.
    let by_part = |part: u64| list(&word["links"]).iter().filter(|link| link["part"] == json!(part)).cloned().collect::<Vec<_>>();
    for (part, stored) in [(13, vec![piece]), (14, vec![state.clone(), next_link_address(&state)]), (15, vec![sealed]), (16, vec![fixes])] {
        for (told, address) in by_part(part).iter().zip(&stored) {
            assert_eq!(told["a"], json!(address));
            let read = op(port, None, &json!({"op": "read_link", "links": [address]}).to_string());
            assert_eq!(read["links"][0]["link"]["slots"], json!([told["from"], told["to"], told["ty"]]), "{read}");
        }
    }
    for ((told, version), (_, after)) in list(&word["versions"]).iter().zip(&versions).zip(CHANGES) {
        assert_eq!(told["version"], json!(version));
        let words = op(port, None, &retrieve_frame(version, 1, 20));
        let read: String = words["items"].as_array().into_iter().flatten().filter_map(|item| item["content"].as_str()).collect();
        assert_eq!(read, after, "{words}");
        for change in list(&told["changes"]) {
            let ispans = quoted(&change["ispans"]);
            if !ispans.is_empty() {
                let at = text(&change["at"]).parse().expect("a position");
                assert_eq!(ready.addresses(version, at, ispans.len() as u64), ispans);
            }
        }
    }
    assert_eq!(word["record"]["version"], json!(record));
}

/// Checks that a word quoted from the lander's private draft shows as that,
/// though its letters are the sealed ones, and that a removed file asks
/// nothing: its version is simply not named.
#[test]
fn a_word_from_a_draft_shows_the_drafts_address() {
    let ready = Ready::new();
    let copy = draft_with(ready.port, &ready.bare, SEALED);
    let from_draft = format!("{copy}.0.1.1");
    let v = ready.ask_with(|parts| {
        parts[3]["ispans"][0] = json!({"origin": copy, "i_start": from_draft, "width": "3"});
    });
    assert_eq!(quoted(&v["versions"][0]["changes"][0]["ispans"])[0], from_draft, "{v}");

    // One file out of the tree: nothing is made of it, and nothing names it.
    let v = ready.ask_with(|parts| {
        parts[5] = json!({"make": "link", "home": ready.tree, "from": {"addrs": []}, "to": {"addrs": []}, "ty": {"addrs": [T_PIECE]}});
        list_mut(&mut parts[13]["to"]["addrs"]).remove(2);
    });
    expect_resp(&v, "land_preview");
    assert_eq!(list(&v["versions"]).len(), 9);
    assert!(!v["versions"].to_string().contains(&ready.files[2]) && !v["links"].to_string().contains(&ready.files[2]));
}

fn list_mut(v: &mut Value) -> &mut Vec<Value> {
    v.as_array_mut().expect("a list")
}

/// Checks each fault of a landing that is otherwise sound (CHANGE-SETS-1330,
/// 1332, 1333, 1383, 1407, 1410, 1411), and that the answer names its part.
#[test]
fn each_fault_refuses_the_whole_and_names_its_part() {
    let ready = Ready::new();
    let (tree, file) = (ready.tree.as_str(), ready.files[0].as_str());
    let faults: Vec<(&str, Option<u64>, Box<dyn Fn(&mut Vec<Value>)>)> = vec![
        ("second_version", Some(13), Box::new(|p| p.insert(13, p[3].clone()))),
        ("version_not_in_state", Some(5), Box::new(|p| drop(list_mut(&mut p[13]["to"]["addrs"]).remove(2)))),
        ("no_state", None, Box::new(|p| p[14]["ty"] = json!({"addrs": [T_PIECE]}))),
        ("second_state", Some(17), Box::new(|p| p.push(p[14].clone()))),
        ("state_elsewhere", Some(14), Box::new(|p| p[14]["home"] = json!(CLAIMANT_DOC1))),
        ("state_replaces_nothing", Some(14), Box::new(|p| drop(p[14].as_object_mut().map(|m| m.remove("replaces"))))),
        ("state_type_not_alone", Some(16), Box::new(|p| p[16]["ty"] = json!({"addrs": [T_FIXES, T_SNAPSHOT]}))),
        ("replaces_without_state", Some(16), Box::new(|p| p[16]["replaces"] = json!(tree))),
        ("place_empty", Some(16), Box::new(|p| p[16]["to"] = json!({"addrs": [{"part": 99}]}))),
        ("place_not_ahead", Some(13), Box::new(|p| p[13]["to"]["addrs"][0] = json!({"part": 14}))),
        ("place_not_ahead", Some(16), Box::new(|p| p[16]["to"] = json!({"addrs": [{"part": 16}]}))),
        ("place_of_another_kind", Some(16), Box::new(|p| p[16]["home"] = json!({"part": 3}))),
        ("place_of_another_kind", Some(16), Box::new(|p| p[16]["from"]["words"]["part"] = json!(3))),
        ("words_outside_record", Some(16), Box::new(|p| p[16]["from"]["words"]["spans"][0]["width"] = json!("10"))),
        ("no_seal", None, Box::new(|p| p[15]["ty"] = json!({"addrs": [T_FIXES]}))),
        ("second_seal", Some(17), Box::new(|p| p.push(p[15].clone()))),
        ("seal_not_a_version", Some(15), Box::new(|p| p[15]["to"] = json!({"addrs": [ready.edition]}))),
        ("seal_not_from_record", Some(15), Box::new(|p| p[15]["from"] = json!({"addrs": [tree]}))),
        ("no_record", None, Box::new(|p| {
            p[0] = json!({"make": "link", "home": tree, "from": {"addrs": []}, "to": {"addrs": []}, "ty": {"addrs": [T_FIXES]}});
            p[14]["from"] = json!({"addrs": []});
            p[15]["from"] = json!({"addrs": []});
        })),
        ("second_record", Some(17), Box::new(|p| p.push(p[0].clone()))),
        ("second_links_document", Some(17), Box::new(|p| p.push(p[1].clone()))),
        ("links_document_not_found", Some(1), Box::new(|p| p[2]["ty"] = json!({"addrs": [T_FIXES]}))),
        ("base_not_a_version", Some(3), Box::new(|p| p[3]["base"] = json!(format!("{}.1", ready.files[1])))),
        ("version_sent_whole", Some(3), Box::new(|p| drop(p[3].as_object_mut().map(|m| m.remove("stretches"))))),
        ("no_first_version", Some(17), Box::new(|p| p.push(json!({"make": "file"})))),
        ("version_not_in_state", Some(17), Box::new(|p| p.push(json!({"make": "file", "ispans": []})))),
    ];
    for (fault, part, change) in &faults {
        let v = ready.ask_with(change);
        // The missing record is met first at the seal's own end.
        let expected = if *fault == "no_record" { ("seal_not_from_record", Some(15)) } else { (*fault, *part) };
        refused(&v, expected.0, expected.1);
    }
    // One file named by its document, and once more by a version of it.
    refused(&ready.ask_with(|p| { let mut again = p[3].clone(); again["doc"] = json!(format!("{file}.1")); p.insert(13, again) }), "second_version", Some(13));
    // The types that one write alone may make.
    for ty in [
        T_ENROLL, T_RETIRE, T_CLAIM, T_BINDING, T_ENDPOINT, T_ALLOW_LINE,
        T_REQUEST_FRESH, T_REQUEST_BOARD_CARRIES_ON, T_REPLY_APPROVED, T_REPLY_REFUSED, T_REPLY_DENIED, T_VOUCH,
        T_RETRACTION, T_SUPERSEDES, T_REPLACES, T_CORRESPONDENCE, T_EDITION, T_READ_WITH,
    ] {
        for types in [json!([ty]), json!([T_FIXES, ty])] {
            refused(&ready.ask_with(|p| p[16]["ty"] = json!({ "addrs": types })), "gated_type", Some(16));
        }
    }
    // What the landing itself makes, given by the address that it gets.
    let word = ready.ask(&ready.parts());
    let made = [text(&word["links"][1]["a"]), text(&word["versions"][0]["version"]), text(&word["record"]["doc"]), text(&word["record"]["version"])];
    for address in made {
        refused(&ready.ask_with(|p| p[16]["to"] = json!({"addrs": [address]})), "address_of_made", Some(16));
    }
    let words = format!("{}.0.1.1", text(&word["record"]["doc"]));
    refused(&ready.ask_with(|p| p[16]["to"] = json!({"spans": [{"start": words, "width": "1"}]})), "address_of_made", Some(16));
    // A store's own refusal of a part keeps its code, with the part.
    let v = ready.ask_with(|p| p[3]["base_extent"] = json!("11"));
    assert_eq!((v["code"].as_str(), v["part"].as_u64()), (Some("base_extent_too_large"), Some(3)), "{v}");
    // And the form alone: a signature, an unknown member, an unknown part.
    for (key, value) in [("attest", json!({"alg": "mldsa65-ed25519", "sig": "00"})), ("skip", json!(["state"]))] {
        let mut asked: Value = serde_json::from_str(&frame(tree, &ready.parts())).expect("a frame");
        asked[key] = value;
        let v = op_as_written(ready.port, Some(&ready.signed), &asked.to_string());
        assert_eq!(v["code"], json!("malformed"), "{v}");
    }
}

/// Checks what is sound though it looks odd: a record whose words have moved
/// in the draft since, and the links of one home in the request's order.
#[test]
fn a_record_is_taken_wherever_its_words_stand_in_the_draft_now() {
    let ready = Ready::new();
    let before = ready.ask(&ready.parts());
    expect_resp(&insert_text(ready.port, &ready.bare, &ready.draft, 4, "other words"), "ack_addr");
    let after = ready.ask(&ready.parts());
    assert_eq!(before["record"], after["record"], "{after}");
    // The two links of the document of links, the other way about.
    let swapped = ready.ask_with(|p| p.swap(15, 16));
    let types = |v: &Value| list(&v["links"]).iter().map(|l| text(&l["ty"][0]["start"])).collect::<Vec<_>>();
    assert_eq!(types(&swapped)[4..], [T_FIXES, T_SEALED_FOR]);
    let rises: Vec<_> = list(&swapped["links"])[4..].iter().map(|l| text(&l["a"])).collect();
    assert!(rises[0] < rises[1], "{rises:?}");
}

/// Checks that a record whose words are taken from a public document has the
/// link that this writes there told whole: only a private draft's links are
/// counted and not shown (CHANGE-SETS-1343).
#[test]
fn a_link_into_a_public_draft_is_told_whole() {
    let ready = Ready::new();
    let public = edition_with(ready.port, &ready.signed, RECORD);
    let v = ready.ask_with(|p| {
        p[0]["draft"] = json!(public);
        p[0]["ispans"][0]["origin"] = json!(public);
        p[0]["ispans"][0]["i_start"] = json!(format!("{public}.0.1.1"));
    });
    expect_resp(&v, "land_preview");
    assert_eq!(v["draft"], json!({"doc": public, "links": 0}));
    let there: Vec<&Value> = list(&v["links"]).iter().filter(|link| link["home"] == json!(public)).collect();
    assert_eq!(there.len(), 1, "{v}");
    assert_eq!((&there[0]["part"], &there[0]["ty"]), (&json!(0), &unit(T_CORRESPONDENCE)));
}

/// Checks that all that has moved is told, each alone, each two and all three
/// (CHANGE-SETS-1347), and ahead of a part that is bad in itself.
#[test]
fn all_that_has_moved_is_told() {
    let mut seen = BTreeSet::new();
    for moves in 1..8u8 {
        let ready = Ready::new();
        let (port, signed) = (ready.port, ready.signed.as_str());
        let mut expected = json!({});
        if moves & 1 != 0 {
            // A state that lost its race, and then the one that won.
            let frame = |to: &str| {
                let mut frame: Value = serde_json::from_str(&typed_link_frame(&ready.tree, &[], &[to], T_SNAPSHOT)).expect("a frame");
                frame["replaces"] = json!(ready.state);
                frame.to_string()
            };
            let won = acked_addr(&op(port, Some(signed), &frame(&ready.piece)));
            acked_addr(&op(port, Some(signed), &frame(&ready.piece)));
            expected["state"] = json!(won);
        }
        if moves & 2 != 0 {
            let newer = [2usize, 7].map(|n| {
                let file = &ready.files[n];
                let version = acked_addr(&op(port, Some(signed), &publish_frame_by_stretches(file, (&format!("{file}.1"), 10), None, &[(1, 1, 0)], &[])));
                json!({"part": n + 3, "doc": file, "newest": version})
            });
            expected["files"] = json!(newer);
        }
        if moves & 4 != 0 {
            let version = op(port, Some(signed), &publish_frame_by_stretches(&ready.edition, (&ready.sealed, 15), None, &[(1, 1, 0)], &[]));
            expected["sealed"] = json!(acked_addr(&version));
        }
        for bad in [false, true] {
            let v = ready.ask_with(|p| if bad { p[16]["ty"] = json!({"addrs": [T_RETRACTION]}) });
            assert_eq!((v["code"].as_str(), v["disposition"].as_str()), (Some("landing_moved"), Some("permanent")), "{v}");
            assert_eq!(v["moved"], expected, "moves {moves}");
        }
        // One of the three that cannot be read is refused for that.
        refused(&ready.ask_with(|p| p[15]["to"] = json!({"addrs": []})), "seal_not_a_version", Some(15));
        seen.insert(expected.as_object().expect("an object").len());
    }
    assert_eq!(seen, BTreeSet::from([1, 2, 3]));

    // Planned over a state that lost, or over one that never counted.
    let ready = Ready::new();
    let lost = acked_addr(&typed_link(ready.port, &ready.signed, &ready.tree, &[], &[&ready.piece], T_SNAPSHOT));
    for state in [lost, ready.piece.clone()] {
        let v = ready.ask_with(|p| p[14]["replaces"] = json!(state));
        assert_eq!(v["moved"], json!({"state": ready.state}), "{v}");
    }
}

/// Checks that any number of questions leaves the board as it was: its
/// position, every file on its disk, the staging draft, and the addresses that
/// the next writes get, also after a restart.
#[test]
fn nothing_is_written() {
    let ready = Ready::new();
    let twin = tempfile::tempdir().expect("tempdir");
    let port = ready.port;
    let at = head_position(port);
    let (page, before) = (get(port, "/changes?since=0"), on_disk(ready.dir.path()));
    copy_board(ready.dir.path(), &twin.path().join("board"));
    let first = ready.ask(&ready.parts());
    for _ in 0..3 {
        assert_eq!(ready.ask(&ready.parts()), first);
        refused(&ready.ask_with(|p| p.push(p[0].clone())), "second_record", Some(17));
    }
    assert_eq!(head_position(port), at);
    assert_eq!(get(port, "/changes?since=0"), page);
    assert!(on_disk(ready.dir.path()) == before, "a file of the board has changed");

    let next = |port: u16| {
        let signed = open_signed_session(port, CLAIMANT_PRINCIPAL, &device_key());
        [published_edition(port, &signed), acked_addr(&typed_link(port, &signed, &ready.tree, &[], &[], T_FIXES))]
    };
    let other = spawn(&twin.path().join("board"));
    assert_eq!(next(other.port()), next(port), "a board that nobody asked gives the same addresses");
}

/// Checks who may ask, and that nobody else learns anything: the same answer
/// from a private tree where all three have moved as from one where none has.
#[test]
fn only_the_owner_is_answered_and_a_stranger_learns_nothing() {
    let ready = Ready::new();
    let port = ready.port;
    let stranger = seat_stranger(port, 941);
    let beneath = seat_sub_account(port, &ready.bare, 942);
    let above = open_session(port, 0);
    let private = owner_draft(port, &ready.bare);
    let parts = ready.parts();
    // Before and after the moves, by every caller who does not own the tree.
    let answers = |tree: &str| {
        [Some(stranger.session.as_str()), Some(beneath.session.as_str()), Some(above.as_str()), None].map(|token| {
            let (status, body) = http(port, "POST", "/op", token, frame(tree, &parts).as_bytes());
            (status, String::from_utf8(body).expect("text"))
        })
    };
    let before = [answers(&ready.tree), answers(&private)];
    let file = &ready.files[0];
    expect_resp(&op(port, Some(&ready.signed), &publish_frame_by_stretches(file, (&format!("{file}.1"), 10), None, &[(1, 1, 0)], &[])), "ack_addr");
    acked_addr(&typed_link(port, &ready.bare, &private, &[], &[], T_SNAPSHOT));
    assert_eq!([answers(&ready.tree), answers(&private)], before);
    for (answers, tree) in before.iter().zip([&ready.tree, &private]) {
        for (status, body) in &answers[..3] {
            assert_eq!(*status, 200);
            let v: Value = serde_json::from_str(body).expect("JSON");
            assert_eq!(v, json!({"resp": "rejected", "op": "land_preview", "code": "not_owner", "disposition": "permanent", "site": {"addr": tree}}));
        }
        assert!(answers[3].1.contains(r#""code":"unauthenticated""#), "{}", answers[3].1);
    }
    // Owning the tree is not enough: every document that is written into.
    let theirs = create_doc(port, &stranger.session, &stranger.account);
    for (at, change) in [
        (4u64, Box::new(|p: &mut Vec<Value>| p[4]["doc"] = json!(theirs)) as Box<dyn Fn(&mut Vec<Value>)>),
        (16, Box::new(|p| p[16]["home"] = json!(theirs))),
        (0, Box::new(|p| p[0]["draft"] = json!(theirs))),
    ] {
        let v = ready.ask_with(change);
        assert_eq!((v["code"].as_str(), v["part"].as_u64(), v["site"]["addr"].as_str()), (Some("not_owner"), Some(at), Some(theirs.as_str())), "{v}");
    }
    // What was sealed, in a draft of somebody else's.
    let v = ready.ask_with(|p| p[15]["to"] = json!({"addrs": [format!("{theirs}.1")]}));
    assert_eq!((v["code"].as_str(), v["part"].as_u64()), (Some("withheld"), Some(15)), "{v}");
    // Without a key: told only once the caller is found to own it all.
    let v = ask(port, Some(&ready.bare), &ready.tree, &parts);
    assert_eq!(verdict(&v), "credential_refused:signed_session_required", "{v}");
}

/// Checks that what somebody else's draft holds moves nothing of the owner's
/// answer, neither its figures nor its refusals.
#[test]
fn what_anothers_draft_holds_changes_nothing() {
    let ready = Ready::new();
    let port = ready.port;
    let stranger = seat_stranger(port, 943);
    let theirs = create_doc(port, &stranger.session, &stranger.account);
    expect_resp(&insert_text(port, &stranger.session, &theirs, 1, "xy"), "ack_addr");
    let quote = json!({"origin": theirs, "i_start": format!("{theirs}.0.1.1"), "width": "2"});
    let many: Vec<Value> = (0..70_000).map(|_| quote.clone()).collect();
    let ask = |part: usize, ispans: Value, count: usize| ready.ask_with(|p| {
        p[part]["ispans"] = ispans;
        if part == 3 { p[3]["stretches"] = json!([{"start": "1", "width": "0", "count": count.to_string()}]) }
    });
    let all = || [ask(3, json!([quote]), 1), ask(0, json!([quote]), 0), ask(3, json!(many), many.len()), ask(0, json!(many), 0),
        ready.ask_with(|p| p[16]["to"] = json!({"addrs": [format!("{theirs}.0.2.1")]})),
        ready.ask_with(|p| p[3]["base"] = json!(format!("{theirs}.1")))];
    let before = all();
    assert_eq!(before[0]["code"], json!("withheld"), "{}", before[0]);
    assert_eq!(before[2]["code"], json!("landing_over_budget"), "{}", before[2]);
    expect_resp(&insert_text(port, &stranger.session, &theirs, 3, &"longer ".repeat(4000)), "ack_addr");
    for n in 1..=20 {
        ghost_link(port, &stranger.session, &theirs, n);
    }
    let mut after = all();
    for (before, after) in before.iter().zip(&mut after) {
        // The word that is given is of a later position.
        if before.get("as_of").is_some() {
            after["as_of"] = before["as_of"].clone();
        }
        assert_eq!(before, after);
    }
}

/// Checks the three boards that take no such write, by the answer that a
/// publication into a public tree gets there, and a past position.
#[test]
fn a_board_that_takes_no_landing_says_so_as_to_any_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn_unclaimed(dir.path());
    let boot = open_session(sd.port(), 0);
    let v = ask(sd.port(), Some(&boot), "1.0.1.0.1", &[]);
    assert_eq!(verdict(&v), "credential_refused:claim_first", "{v}");

    let ready = Ready::new();
    let port = ready.port;
    let parts = ready.parts();
    let at = head_position(port);
    let frame: Value = serde_json::from_str(&frame(&ready.tree, &parts)).expect("a frame");
    for at in [at, at - 1] {
        let asked = json!({"at": at, "frame": frame}).to_string();
        let (status, body) = http(port, "POST", "/op-at", Some(&ready.signed), asked.as_bytes());
        assert_eq!((status, json(&body)), (400, json!({"error": "head_only"})));
    }
    ready.sd.daemon().fail_the_next_checkpoint_step(Step::JournalBarrier, ErrorKind::StorageFull);
    ready.sd.daemon().fail_the_next_checkpoint_step(Step::JournalRepair, ErrorKind::Other);
    assert_eq!(op(port, Some(&ready.bare), &create_frame(CLAIMANT_ACCOUNT, None))["code"], json!("poisoned"), "the premise");
    let v = ready.ask(&parts);
    assert_eq!((v["code"].as_str(), v["disposition"].as_str()), (Some("poisoned"), Some("halt")), "{v}");
}

/// Checks the one place (CHANGE-SETS-1342): a second question is told at once
/// that the board is busy, other pools neither take it nor lose theirs to it,
/// a stranger never takes it, and it comes back after an answer, a refusal, a
/// caller that hangs up, and a panic.
#[test]
fn one_question_at_a_time_and_the_place_always_comes_back() {
    let ready = Ready::new();
    let (port, daemon) = (ready.port, ready.sd.daemon());
    let parts = ready.parts();
    let stranger = seat_stranger(port, 944);
    let held = daemon.try_hold_landing_permit().expect("the one place is free");
    let (status, body) = http(port, "POST", "/op", Some(&ready.signed), frame(&ready.tree, &parts).as_bytes());
    assert_eq!((status, json(&body)), (503, json!({"error": "landing_busy", "op": "land_preview", "detail": "another landing is being worked out; retry shortly"})));
    // Whoever may not ask hears the same as ever, and no «busy».
    assert_eq!(ask(port, Some(&stranger.session), &ready.tree, &parts)["code"], json!("not_owner"));
    drop(held);
    assert_eq!(daemon.lines_said().iter().filter(|line| line.contains("the landing pool")).count(), 1, "said once");

    // Every other place taken: the question is answered all the same.
    let mut others = Vec::new();
    for hold in [Daemon::try_hold_write_permit, Daemon::try_hold_scan_permit, Daemon::try_hold_reconstruction_permit] {
        while let Some(permit) = hold(daemon) {
            others.push(permit);
        }
    }
    expect_resp(&ready.ask(&parts), "land_preview");
    drop(others);

    let free = |after: &str| drop(daemon.try_hold_landing_permit().unwrap_or_else(|| panic!("the place is taken after {after}")));
    free("an answer");
    refused(&ready.ask_with(|p| p.truncate(1)), "no_state", None);
    free("a refusal");
    let at = head_position(port);
    daemon.fail_the_next_landing();
    let (status, body) = http(port, "POST", "/op", Some(&ready.signed), frame(&ready.tree, &parts).as_bytes());
    assert_eq!((status, json(&body)["error"].clone()), (500, json!("internal_panic")));
    free("a panic");
    assert_eq!(head_position(port), at);
    commit(port, &ready.bare);
    // A caller that sends the question and is gone.
    let body = frame(&ready.tree, &parts);
    let head = format!("POST /op HTTP/1.1\r\nHost: 127.0.0.1\r\nSkepd-Session: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", ready.signed, body.len());
    let mut gone = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    gone.write_all(head.as_bytes()).and_then(|()| gone.write_all(body.as_bytes())).expect("sent");
    drop(gone);
    // It may still be at work, and then the next is told that it is busy.
    wait_until("the place to come back after a caller that hung up", WAIT, || {
        http(port, "POST", "/op", Some(&ready.signed), body.as_bytes()).0 == 200
    });
}
