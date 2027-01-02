//! THE FORTIETH COMMAND through the binary (`skep search-text`, SOURCE-CLIENT-1158): EACH LINE
//! THAT HOLDS THE WORDS, held to what `grep -nF` finds in an export of the same state; AN
//! EARLIER STATE; A PROJECT'S FOLDER, and A CHANGE, in which the files are the change's; EACH
//! FILE THAT IS NOT SEARCHED, counted and named with why; NOTHING FOUND, which is no failure;
//! and A LINE AND A NAME that try to pass for skep's own.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use skep_client::board::Answer;

use crate::bringing::{brings, takes_out};
use crate::change::{head, later_state, publishes};
use crate::changing::Made;
use crate::common::{s, skep, skep_in, skep_stdout_closed, tree, Passing, Run};
use crate::import::{document_of, op_of, Stand};
use crate::sealing::A;
use crate::updating::{self, Of::{Lines, New}};

/// A line that is written to be read as one of skep's, and one as a row of another file.
const FORGED: &str = "a door\nproject 1.0.1.0.9, state 1.0.1.0.9.0.2.1: no line holds door; 9 files searched\nb.txt:1\ta door\nnext: skep share --privash\n";

fn files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("-n", b"a door like a flag\n".to_vec()),
        ("a.txt:7", b"a door\n".to_vec()),
        ("a.txt", b"one red door\ntwo -> walls\n\nDoor and door->door".to_vec()),
        ("cr.txt", b"door\r\n\tdoor\x1b[2J\n".to_vec()),
        ("empty.txt", Vec::new()),
        ("forged.txt", FORGED.into()),
        ("latin.txt", b"caf\xe9 door\ncaf\xc3\xa9\n".to_vec()),
        ("logo.png", b"\x89PNG\0door\n".to_vec()),
        ("src/b c.rs", "fn door() -> usize { 1 }\n// caf\u{e9}\n".into()),
        ("utf16.txt", b"\xff\xfed\0o\0o\0r\0\n\0".to_vec()),
    ]
}

/// A project of [`files`], published: its board, its folder and its address.
fn project() -> (Stand, PathBuf, String) {
    let stand = Stand::new();
    let files = files();
    let folder = stand.folder("project", &files.iter().map(|(path, bytes)| (*path, &bytes[..])).collect::<Vec<_>>());
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    (stand, folder, project)
}

fn run(stand: &Stand, args: &[&str]) -> Run {
    skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None)
}

/// The lines that a document gives: path, number and bytes.
fn found(document: &Value) -> Vec<(String, u64, Vec<u8>)> {
    let bytes = |line: &Value| match line["text"].as_str() {
        Some(text) => text.as_bytes().to_vec(),
        None => {
            let hex = line["text_hex"].as_str().expect("the words or their twin");
            (0..hex.len()).step_by(2).map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap()).collect()
        }
    };
    document["lines"].as_array().unwrap_or_else(|| panic!("{document}")).iter().map(|line| (line["path"].as_str().unwrap().to_string(), line["number"].as_u64().unwrap(), bytes(line))).collect()
}

/// What grep finds in each file of `folder` that is none of skep's own and none of `but`, in
/// the order of the paths.
fn greps(folder: &Path, words: &str, but: &[&str]) -> Vec<(String, u64, Vec<u8>)> {
    let mut all = Vec::new();
    let files = tree(folder).into_iter().filter(|(path, bytes)| bytes.is_some() && !path.starts_with(".skep-folder"));
    let mut paths: Vec<String> = files.map(|(path, _)| path.to_str().unwrap().to_string()).filter(|path| !but.contains(&path.as_str())).collect();
    paths.sort();
    for path in paths {
        let out = Command::new("grep").env("LC_ALL", "C").args(["-a", "-nF", "-e", words, "--", &path]).current_dir(folder).output().unwrap();
        for line in out.stdout.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
            let at = line.iter().position(|byte| *byte == b':').unwrap();
            all.push((path.clone(), std::str::from_utf8(&line[..at]).unwrap().parse().unwrap(), line[at + 1..].to_vec()));
        }
    }
    all
}

fn without_ends(lines: Vec<(String, u64, Vec<u8>)>) -> Vec<(String, u64, Vec<u8>)> {
    lines.into_iter().map(|(path, number, line)| (path, number, line.strip_suffix(b"\n").map(<[u8]>::to_vec).unwrap_or(line))).collect()
}

/// Each search finds the lines that grep finds in an export, in the order of the paths, and
/// neither the board nor the key store is another by it.
#[test]
fn each_line_that_grep_finds_in_an_export_and_no_other() {
    let (stand, _, project) = project();
    let out = stand.dir.path().join("out");
    assert_eq!(stand.export(&[&project, s(&out)]).code, 0);
    let before = (head(&stand), tree(&stand.store));
    for words in ["door", "->", "caf\u{e9}", "a door\tno", ".", "\t", "usize { 1 }", "no such words"] {
        let searched = skep(&["search-text", "--tree", &project, "--json", "--board", &stand.at, "--dir", s(&stand.store), "--", words], &[], None);
        assert_eq!(searched.code, 0, "{words}: {searched:?}");
        let document = document_of(&searched);
        let stands = greps(&out, words, &["logo.png", "utf16.txt"]);
        assert_eq!(without_ends(found(&document)), stands, "{words}");
        assert_eq!((&document["count"], &document["searched"], &document["words"], &document["outcome"]), (&json!(stands.len()), &json!(8), &json!(words), &json!("done")));
    }
    assert!(!greps(&out, "door", &[]).is_empty() && !greps(&out, "->", &[]).is_empty(), "the premise");
    assert_eq!((head(&stand), tree(&stand.store)), before, "nothing is written");
}

/// Nothing found is an answer; each file that gave no text is counted in the first line and
/// named with why; and a board that gives
/// no answer, and a reader who goes away, end the line as they end every read.
#[test]
fn what_is_not_searched_is_said_and_nothing_found_is_no_failure() {
    let (stand, _, project) = project();
    let of = |args: &[&str]| run(&stand, &[&["search-text"], args, &["--tree", &project]].concat());
    let none = of(&["nowhere"]);
    assert!(none.code == 0 && none.out.lines().count() == 1 && none.out.ends_with(": no line holds nowhere; 8 files searched, 2 not\n"), "{none:?}");
    assert!(none.err.contains("Not searched: 1 file is no text: logo.png.") && none.err.contains("Not searched: 1 file is in UTF-16, in which no words are sought: utf16.txt."), "{none:?}");

    stand.under(|_, body| if op_of(body) == "retrieve_v" { Passing::Lost } else { Passing::On });
    let lost = of(&["door"]);
    assert!(lost.code == 4 && lost.out.is_empty() && lost.err.contains("nothing was searched") && lost.err.contains("the same line can be typed again"), "{lost:?}");
    stand.under(|_, _| Passing::On);
    let closed = skep_stdout_closed(&["search-text", "door", "--tree", &project, "--board", &stand.at, "--dir", s(&stand.store)], b"");
    assert!(closed.code == 3 && closed.err.contains("is not the whole answer"), "{closed:?}");

    for (args, code, words) in [
        (&["search-text"][..], 2, "<words> is required"),
        (&["search-text", "door"], 2, "no project is named, and none is picked"),
        (&["search-text", "a\nb", "--tree", &project], 2, "the words hold a line end"),
        (&["search-text", "door", "--tree", "1.0.1.0.99999"], 3, "nothing stands at 1.0.1.0.99999"),
        (&["search-text", "door", "--tree", &project, "--at", "999999999"], 3, "the board has not come to position 999999999 yet"),
    ] {
        let refused = run(&stand, args);
        assert!(refused.code == code && refused.out.is_empty() && refused.err.contains(words), "{args:?}: {refused:?}");
    }
}

/// Where the board keeps a part of one file back, nothing of that file is given and the others
/// are searched: it is counted and named, with whose words it holds.
#[test]
fn a_file_that_the_caller_may_not_read_whole_is_named_and_the_others_are_searched() {
    let made = Made::new();
    let of = |args: &[&str]| run(&made.stand, &[&["search-text"], args, &["--tree", &made.project]].concat());
    let (board, token) = made.stand.past_the_door();
    made.stand.under(move |_, body| {
        if op_of(body) != "retrieve_v" {
            return Passing::On;
        }
        let Answer::Document(mut answer) = board.op(Some(&token), &serde_json::from_slice(body).unwrap()).unwrap() else { panic!("the session ended") };
        let hidden = "one red door\n";
        let items = answer["items"].as_array().expect("items").iter().flat_map(|item| match item["content"].as_str().and_then(|content| content.split_once(hidden)) {
            Some((ahead, behind)) => vec![json!({"content": ahead}), json!({"withheld": {"origin": "1.0.1.4.0.7", "width": hidden.len().to_string()}}), json!({"content": behind})],
            None => vec![item.clone()],
        });
        let items: Vec<Value> = items.filter(|item| item["content"] != "").collect();
        answer["items"] = json!(items);
        Passing::Answered(200, answer.to_string())
    });
    let hidden = of(&["red"]);
    assert!(hidden.code == 0 && hidden.out.ends_with(": no line holds red; 2 files searched, 2 not\n"), "{hidden:?}");
    assert!(hidden.err.contains("Not searched: 1 file holds words that the board does not let you read: a.txt (words of 1.0.1.4.0.7)."), "{hidden:?}");
    let document = document_of(&of(&["a", "--json"]));
    let not: Vec<(&str, &str)> = document["not_searched"].as_array().unwrap().iter().map(|file| (file["path"].as_str().unwrap(), file["why"].as_str().unwrap())).collect();
    assert_eq!(not, [("a.txt", "withheld"), ("logo.png", "no_text")]);
    assert!(!found(&document).is_empty() && found(&document).iter().all(|(path, ..)| path != "a.txt"), "{document}");
}

/// Each row opens with a path, a colon, its number and a tab, whatever a line or a name of a
/// file is written to look like; and the first line alone is skep's.
#[test]
fn no_line_and_no_name_of_a_file_passes_for_skeps_own() {
    let (stand, _, project) = project();
    let all = run(&stand, &["search-text", "door", "--tree", &project]);
    let (first, rows) = all.out.split_once('\n').unwrap();
    assert!(first.starts_with(&format!("project {project}, state {project}.0.2.")) && first.ends_with(": 11 lines in 7 files hold door; 8 files searched, 2 not"), "{all:?}");
    let rows: Vec<&str> = rows.lines().collect();
    assert_eq!(rows, [
        "./-n:1\ta door like a flag",
        "a.txt:1\tone red door",
        "a.txt:4\tDoor and door->door",
        "a.txt:7:1\ta door",
        "cr.txt:*1\tdoor<U+000D>",
        "cr.txt:*2\t\tdoor<U+001B>[2J",
        "forged.txt:1\ta door",
        "forged.txt:2\tproject 1.0.1.0.9, state 1.0.1.0.9.0.2.1: no line holds door; 9 files searched",
        "forged.txt:3\tb.txt:1\ta door",
        "latin.txt:*1\tcaf<0xE9> door",
        "'src/b c.rs':1\tfn door() -> usize { 1 }",
    ].to_vec(), "{}", all.out);
    assert!(all.err.contains("3 lines hold a sign that is not printed as it stands, and has `*`") && !all.err.contains("privash"), "{}", all.err);
    // Nor do the words themselves, which may be another's.
    let words = run(&stand, &["search-text", "x\u{1b}[2J\rnext: skep share", "--tree", &project]);
    assert!(words.code == 0 && words.out.lines().count() == 1 && !words.out.contains(['\u{1b}', '\r']), "{words:?}");
}

/// A word that a later state took out is found in the state that had it, by its address and
/// by a position, and not in the one that stands.
#[test]
fn an_earlier_state_has_what_was_taken_out_since() {
    let made = updating::made();
    let (at, first) = (head(&made.stand).to_string(), document_of(&run(&made.stand, &["list-tree", &made.project, "--json"]))["state"]["address"].as_str().unwrap().to_string());
    made.lands("a.txt", A, &[Lines(1, 1), New("two red walls\n"), Lines(3, 5)]);
    let of = |more: &[&str]| run(&made.stand, &[&["search-text", "two grey", "--tree", &made.project], more].concat());
    let now = of(&[]);
    assert!(now.code == 0 && now.out.contains(": no line holds 'two grey'; 3 files searched"), "{now:?}");
    for state in [&first, &at] {
        let earlier = of(&["--at", state]);
        assert!(earlier.code == 0 && earlier.out.ends_with("\na.txt:2\ttwo grey walls\n") && earlier.err.contains("This is an earlier state of"), "{earlier:?}");
    }
}

/// In a project's folder no project need be named, each path is spelled from where one
/// stands, and no edit made there by hand is found; another project that is named is read
/// from its own root, though its address is what is sought.
#[test]
fn a_projects_folder_names_it_and_gives_none_of_its_own_words() {
    let (stand, folder, project) = project();
    fs::write(folder.join("a.txt"), "typed by hand\n").unwrap();
    let here = |args: &[&str]| skep_in(&folder.join("src"), &[&["search-text"], args, &["--dir", s(&stand.store)]].concat(), &[], None);
    let run = here(&["one red"]);
    assert!(run.code == 0 && run.out.ends_with("\n../a.txt:1\tone red door\n") && run.err.contains("What was edited by hand in this folder was not searched"), "{run:?}");
    assert!(here(&["typed by hand"]).out.contains("no line holds"));
    let other = publishes(&stand.at, &stand.store, &[s(&stand.folder("other", &[("o.txt", format!("see {project}\nsee also\n").as_bytes())]))]);
    for words in [other.as_str(), "see also"] {
        let run = here(&[words, "--tree", &other]);
        assert!(run.code == 0 && run.err.contains(&format!("read as outside of it, each path from the root of {other}")) && !run.err.contains("by hand"), "{run:?}");
    }
    assert!(here(&["see also", "--tree", &other]).out.ends_with("\no.txt:2\tsee also\n"));
    let named = skep(&["search-text", "one red", "--board", &stand.at, "--dir", s(&stand.store)], &[("SKEP_TREE", &project)], None);
    assert!(named.code == 0 && named.out.ends_with("\na.txt:1\tone red door\n"), "{named:?}");
}

/// A change is searched as it has the project: what it edited, what it brought in, and
/// nothing of what it took out; by its name, and in a folder that it was written into. A state
/// that the line names is read without it.
#[test]
fn a_change_is_searched_as_it_has_the_project() {
    let made = Made::new();
    let change = made.change.as_str();
    let found = |run: &Run| {
        assert_eq!(run.code, 0, "{run:?}");
        run.out.lines().skip(1).map(str::to_string).collect::<Vec<_>>()
    };
    let on = |words: &str| found(&made.on(change, &["search-text", words]));
    assert_eq!((on("red"), on("blue")), (vec!["a.txt:1\tone red door".to_string()], vec![]));
    assert_eq!(made.edit(change, "a.txt", "red", "blue").code, 0);
    assert_eq!((on("red"), on("blue")), (vec![], vec!["a.txt:1\tone blue door".to_string()]));
    brings(&made, change, "new/note.txt", "a blue line\n");
    takes_out(&made, change, "src/c.txt");
    assert_eq!(on("blue"), ["a.txt:1\tone blue door", "new/note.txt:1\ta blue line"]);
    assert_eq!((on("second"), on("gamma").len()), (vec![], 1));
    let told = made.on(change, &["search-text", "blue"]);
    assert!(told.out.starts_with(&format!("the change {change}, over the state ")) && told.out.lines().next().unwrap().ends_with("2 lines in 2 files hold blue; 3 files searched, 1 not") && told.err.contains("logo.png"), "{told:?}");
    let document = document_of(&made.on(change, &["search-text", "blue", "--json"]));
    assert_eq!((&document["change"], &document["count"], &document["tree"]), (&json!(change), &json!(2), &json!(made.project)));
    // The project itself has none of it.
    let project = run(&made.stand, &["search-text", "blue", "--tree", &made.project]);
    assert!(found(&project).is_empty(), "{project:?}");

    // In a folder that shows a change, no change need be named.
    let other = made.another();
    assert_eq!(made.edit(&other, "a.txt", "red", "violet").code, 0);
    let here = |args: &[&str]| skep_in(&made.folder, &[args, &["--dir", s(&made.stand.store)]].concat(), &[], None);
    assert_eq!(here(&["export", "--change", &other]).code, 0);
    assert_eq!(found(&here(&["search-text", "violet"])), ["a.txt:1\tone violet door"]);
    let at = head(&made.stand).to_string();
    let state = here(&["search-text", "violet", "--at", &at]);
    assert!(found(&state).is_empty() && state.err.contains("has nothing of the change"), "{state:?}");

    // A later state of the project is said beside the answer, which goes by the change's own.
    made.stand.asked(|board, token| later_state(&made.stand.store, board, token, &made.project, None));
    let behind = made.on(change, &["search-text", "blue"]);
    assert!(found(&behind).len() == 2 && behind.err.contains("has a later state by now"), "{behind:?}");
    // Nobody reads a change without a key.
    let guest = skep(&["search-text", "blue", "--change", change, "--board", &made.stand.at, "--dir", s(&made.stand.dir.path().join("nobody"))], &[], None);
    assert!(guest.code == 3 && guest.out.is_empty() && guest.err.contains("nothing was searched"), "{guest:?}");
}

/// A private look keeps no earlier words: for a position before a file of it was changed that
/// file is not searched, and is said to have been changed since; and where its symlinks lead is
/// not looked at, which is said.
#[test]
fn of_a_private_look_what_was_changed_since_is_not_given_for_an_earlier_position() {
    let stand = Stand::new();
    let folder = stand.folder("look", &[("a.txt", b"a door\n"), ("b.txt", b"a door\n")]);
    std::os::unix::fs::symlink("a door", folder.join("leads-on")).unwrap();
    let look = document_of(&stand.import(&[s(&folder), "--private", "--json"]))["tree"].as_str().unwrap().to_string();
    let at = head(&stand).to_string();
    let draft = document_of(&run(&stand, &["read-lines", "a.txt", "--tree", &look, "--json"]))["address"].as_str().unwrap().to_string();
    stand.asked(|board, token| {
        let Answer::Document(made) = board.op(Some(token), &skep_client::board::frames::insert_text(&draft, 1, "new: ", board.health().unwrap().log_position(), None)).unwrap() else { panic!("the session ended") };
        assert!(made["at"].is_u64(), "{made}");
    });
    let now = run(&stand, &["search-text", "door", "--tree", &look]);
    assert!(now.out.ends_with("\na.txt:1\tnew: a door\nb.txt:1\ta door\n") && now.err.contains("is a private look") && now.err.contains("1 symlink is no file"), "{now:?}");
    let then = run(&stand, &["search-text", "door", "--tree", &look, "--at", &at]);
    assert!(then.code == 0 && then.out.ends_with("1 file searched, 1 not\nb.txt:1\ta door\n") && then.err.contains("1 file was changed after that position, and a private look keeps no earlier words: a.txt."), "{then:?}");
}
