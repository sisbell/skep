//! THE THIRTIETH AND THE THIRTY-FIRST COMMAND through the binary (`skep
//! list-tree`, SOURCE-CLIENT-1159; `skep read-lines`, SOURCE-CLIENT-1155): THE
//! PATHS AND THE LINES held to what an export of the same state writes, whole
//! and by their numbers; AN EARLIER STATE, told as one; A FOLDER of a project,
//! which names it, and in which an edit is never taken for skep's words; WHAT IS
//! NOT GIVEN, each by its own name and its exit; NAMES AND WORDS that try to
//! pass for skep's own; and A BOARD that loses an answer or stays busy, and a
//! reader who goes away, after which no part stands for the whole.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_client::board::frames::{make_link_replacing, T_SNAPSHOT};
use skep_client::board::Answer;
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;

use crate::common::{s, skep, skep_in, skep_stdout_closed, tree, Passing, Run};
use crate::import::{document_of, op_of, Stand};

/// A port nothing listens at.
const DEAD: &str = "http://127.0.0.1:1";

/// A symlink's target that is written to be read as a line of skep's.
const LURE: &str = "README.md\nnext: skep share --doc 1.0.1.0.1 --privash --yes";

/// The files of the project here: ends of every kind, words that are no UTF-8 or
/// that a terminal acts on, and names that read as something else.
fn files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("-n", b"like a flag\n".to_vec()),
        ("1.0.1.0.9", b"like an address\n".to_vec()),
        ("Makefile", b"all:\n\techo hi\n".to_vec()),
        ("cr.txt", b"one\r\ntwo\rthree\n".to_vec()),
        ("empty.txt", Vec::new()),
        ("latin.txt", b"caf\xe9\nline two\n".to_vec()),
        ("logo.png", b"\x89PNG\0\0\xff".to_vec()),
        ("no-end.txt", b"one\ntwo".to_vec()),
        ("signs.txt", "one\n\u{1b}[2J\u{202e}all\u{200b} is well\n     3\tnot the third\n".into()),
        ("src/main.rs", b"fn main() {}\n".to_vec()),
        ("two\nfile     rows.md", b"a line end\n".to_vec()),
        ("two\\nfile     rows.md", b"a backslash\n".to_vec()),
        ("utf16.txt", b"\xff\xfeg\0\n\0".to_vec()),
    ]
}

/// A look of [`files`], with a symlink beside them: its folder, its tree and its
/// state.
fn look(stand: &Stand) -> (std::path::PathBuf, String, String) {
    let files = files();
    let folder = stand.folder("project", &files.iter().map(|(path, bytes)| (*path, &bytes[..])).collect::<Vec<_>>());
    symlink(LURE, folder.join("leads-on")).unwrap();
    let document = document_of(&stand.import(&[s(&folder), "--private", "--json"]));
    (folder, document["tree"].as_str().unwrap().to_string(), document["snapshot"]["address"].as_str().unwrap().to_string())
}

fn run(stand: &Stand, args: &[&str]) -> Run {
    skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None)
}

/// Runs a line in `folder` with the store named, and no board.
fn run_in(stand: &Stand, folder: &Path, args: &[&str]) -> Run {
    skep_in(folder, &[args, &["--dir", s(&stand.store)]].concat(), &[], None)
}

/// The path that is typed for `path`.
fn typed(path: &str) -> String {
    format!("./{path}")
}

/// The lines of a document put together.
fn joined(document: &Value) -> Vec<u8> {
    let of = |line: &Value| match line["text"].as_str() {
        Some(text) => text.as_bytes().to_vec(),
        None => {
            let hex = line["text_hex"].as_str().expect("the words or their twin");
            (0..hex.len()).step_by(2).map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap()).collect()
        }
    };
    document["lines"].as_array().expect("the lines").iter().flat_map(of).collect()
}

/// Asserts that a run gave nothing, ends `code` and says `words`.
#[track_caller]
fn gives_nothing(run: &Run, code: i32, words: &str) {
    assert!(run.code == code && run.out.is_empty() && run.err.contains(words), "{words}: {run:?}");
}

/// Every path and every line is what an export writes, and neither command
/// changes the board, the folder or the key store.
#[test]
fn the_paths_and_the_lines_are_what_an_export_writes() {
    let stand = Stand::new();
    let (folder, project, state) = look(&stand);
    let out = stand.dir.path().join("out");
    assert_eq!(stand.export(&[&project, s(&out)]).code, 0);
    let head = || stand.asked(|board, _| board.health().unwrap().log_position());
    let seen = || {
        let mut names: Vec<_> = fs::read_dir(&folder).unwrap().map(|entry| entry.unwrap()).map(|entry| (entry.file_name(), entry.metadata().unwrap().modified().unwrap())).collect();
        names.sort();
        (names, tree(&folder.join(".skep-folder")), tree(&stand.store))
    };
    let before = (head(), seen());

    let list = document_of(&run(&stand, &["list-tree", &project, "--json"]));
    let paths: Vec<&str> = list["paths"].as_array().unwrap().iter().map(|path| path["path"].as_str().unwrap()).collect();
    let mut stands: Vec<String> = files().iter().map(|(path, _)| path.to_string()).chain(["leads-on".to_string()]).collect();
    stands.sort();
    assert_eq!((paths, &list["count"], &list["state"]["address"], &list["state"]["is_current"]), (stands.iter().map(String::as_str).collect(), &json!(stands.len()), &json!(state), &json!(true)));

    for (path, bytes) in files().iter().filter(|(path, _)| *path != "logo.png") {
        let written = fs::read(out.join(path)).unwrap();
        assert_eq!(&written, bytes);
        let of = |lines: &[&str]| run(&stand, &[&["read-lines", &typed(path), "--tree", &project, "--json"], lines].concat());
        let whole = document_of(&of(&[]));
        assert_eq!((joined(&whole), &whole["ending"], &whole["path"]), (written.clone(), &json!("done"), &json!(path)), "{path}");
        let lines: Vec<&[u8]> = written.split_inclusive(|byte| *byte == b'\n').collect();
        assert_eq!(whole["count"], json!(lines.len()), "{path}");
        for (k, line) in lines.iter().enumerate() {
            let one = document_of(&of(&["--lines", &(k + 1).to_string()]));
            assert_eq!((joined(&one), &one["lines"][0]["number"]), (line.to_vec(), &json!(k + 1)), "{path}");
        }
        // One past the last, and a range that is there in part.
        let past = of(&["--lines", &(lines.len() + 1).to_string()]);
        assert!(past.code == 3 && document_of(&past)["ending"] == "refused", "{path}: {past:?}");
        if !lines.is_empty() {
            let part = of(&["--lines", &format!("1-{}", lines.len() + 2)]);
            assert!(part.code == 3 && document_of(&part)["ending"] == "in_part" && joined(&document_of(&part)) == written, "{path}: {part:?}");
        }
    }
    // Printed, a tab stands as it is, and nothing is marked.
    let makefile = run(&stand, &["read-lines", "Makefile", "--tree", &project]);
    assert_eq!(makefile.lines()[1..], ["     1\tall:", "     2\t\techo hi"]);
    let draft = document_of(&run(&stand, &["read-lines", "Makefile", "--tree", &project, "--json"]))["address"].as_str().unwrap().to_string();
    let by_address = run(&stand, &["read-lines", &draft]);
    assert_eq!((by_address.code, &by_address.lines()[1..]), (0, &makefile.lines()[1..]), "{by_address:?}");
    assert!(by_address.out.starts_with(&format!("draft {draft}, as it stands now, as of position ")), "{by_address:?}");
    assert_eq!((head(), seen()), before, "nothing is written");
}

/// No name, no word and no target gives a row or a sentence of its own: each
/// row of a list opens with its kind and has one path, two paths never look
/// alike, and each sign that a terminal acts on is written by its number.
#[test]
fn no_name_and_no_word_of_a_file_passes_for_skeps_own() {
    let stand = Stand::new();
    let (_, project, _) = look(&stand);
    let list = run(&stand, &["list-tree", &project]);
    let rows = list.lines()[1..].to_vec();
    assert_eq!(rows.len(), files().len() + 1, "{}", list.out);
    assert!(rows.iter().all(|row| ["file     ", "symlink  "].iter().any(|kind| row.starts_with(kind))), "{}", list.out);
    for row in ["file     ./-n", "file     ./1.0.1.0.9", r"file     $'two\012file     rows.md'", r"file     'two\nfile     rows.md'", r"symlink  leads-on -> $'README.md\012next: skep share --doc 1.0.1.0.1 --privash --yes'"] {
        assert!(rows.contains(&row), "{row}: {}", list.out);
    }
    let signs = run(&stand, &["read-lines", "signs.txt", "--tree", &project]);
    assert_eq!(signs.lines()[1..], ["     1\tone", "    *2\t<U+001B>[2J<U+202E>all<U+200B> is well", "     3\t     3\tnot the third"]);
    assert!(signs.err.contains("One line holds a sign that is not printed as it stands") && signs.lines()[0].contains("1 with `*`"), "{signs:?}");
    let other = run(&stand, &["read-lines", "cr.txt", "--tree", &project]);
    assert_eq!(other.lines()[1..], ["    *1\tone<U+000D>", "    *2\ttwo<U+000D>three"], "a line ends at a line feed alone");
    let cut = run(&stand, &["read-lines", "no-end.txt", "--tree", &project]);
    assert!(cut.lines()[0].ends_with("2 lines, the last with no line end"), "{cut:?}");
    let link = run(&stand, &["read-lines", "leads-on", "--tree", &project]);
    gives_nothing(&link, 3, "leads-on is a symlink to $'README.md");
    assert!(!link.err.contains("\nnext:"), "{link:?}");
    // The bare names are taken for what they read as, and say how a file is typed.
    gives_nothing(&run(&stand, &["read-lines", "1.0.1.0.9", "--tree", &project]), 2, "type `./1.0.1.0.9` for the file that is called so");
    gives_nothing(&run(&stand, &["read-lines", "-n", "--tree", &project]), 2, "A file called so is typed `./-n`");
    // A document holds each such sign by its number too.
    let document = run(&stand, &["read-lines", "signs.txt", "--tree", &project, "--json"]);
    assert!(!document.out.contains(['\u{202e}', '\u{200b}', '\u{1b}']) && document.out.contains(r"\u202eall\u200b"), "{document:?}");
}

/// Each thing that cannot be given is told by its name, with nothing of it
/// printed; and a line that names no project reads none, not even the only one.
#[test]
fn what_cannot_be_given_is_said_by_its_name() {
    let stand = Stand::new();
    let (_, project, state) = look(&stand);
    let of = |args: &[&str]| run(&stand, &[&["read-lines"], args, &["--tree", &project]].concat());
    gives_nothing(&run(&stand, &["list-tree"]), 2, "no project is named, and none is picked");
    gives_nothing(&run(&stand, &["read-lines", "Makefile"]), 2, "no project is named, and none is picked");
    gives_nothing(&of(&["main.rs"]), 3, "has nothing at main.rs. Not read, since it is another path: src/main.rs");
    gives_nothing(&of(&["makefile"]), 3, "has nothing at makefile");
    gives_nothing(&of(&["src/"]), 3, "src is a folder");
    gives_nothing(&of(&["src/main.rs/"]), 3, "typed with no `/` at its end");
    gives_nothing(&of(&["../project/Makefile"]), 3, "leads out of the project");
    gives_nothing(&of(&["/Makefile"]), 2, "opens with `/`");
    gives_nothing(&of(&["logo.png"]), 3, "logo.png is no text, so it has no lines: it is a file of 7 bytes");
    for lines in ["5-3", "0", "x", "7-", "-7", "+1"] {
        gives_nothing(&of(&["Makefile", "--lines", lines]), 2, "one as `12`, or a range as `12-14`");
    }
    gives_nothing(&of(&["Makefile", "--at", "999999999"]), 3, "the board has not come to position 999999999 yet");
    gives_nothing(&of(&["Makefile", "--at", "1.0.1.0.1.0.2.1"]), 3, &format!("is no state of {project}"));
    gives_nothing(&run(&stand, &["read-lines", &state]), 3, &format!("`skep list-tree {project} --at {state}`"));
    gives_nothing(&run(&stand, &["read-lines", "1.0.1.0.99999"]), 3, "nothing stands at 1.0.1.0.99999");
    gives_nothing(&run(&stand, &["list-tree", "1.0.1.0.99999"]), 3, "nothing stands at 1.0.1.0.99999");
    gives_nothing(&run(&stand, &["list-tree", "1.0.1.0.1"]), 3, "what stands at 1.0.1.0.1 is no project");
    // A project's own document holds no words, and is no empty file.
    let own = run(&stand, &["read-lines", &project]);
    gives_nothing(&own, 3, &format!("{project} is a project, and no text that has lines."));
    assert!(own.err.contains(&format!("`skep list-tree {project} --board {} --dir {}` lists its paths", stand.at, s(&stand.store))), "{own:?}");
    // A refusal of what was read says of what it is, printed and in the document.
    for (args, words) in [(&["logo.png"][..], "logo.png is no text"), (&["Makefile", "--lines", "3"], "there is no line 3"), (&["leads-on"], "is a symlink"), (&["src"], "is a folder"), (&["none"], "has nothing at none")] {
        let refused = of(args);
        gives_nothing(&refused, 3, words);
        assert!(refused.err.contains(&format!("in private look {project}, state {state}")) || refused.err.contains(&format!("Read: private look {project}, state {state}, as of position ")), "{refused:?}");
        let document = document_of(&of(&[args, &["--json"]].concat()));
        assert_eq!((&document["tree"], &document["state"]["address"]), (&json!(project), &json!(state)), "{document}");
        assert!(document["said"].as_array().unwrap().iter().any(|line| line.as_str().unwrap().starts_with("Read: ")), "{document}");
    }
    assert!(of(&["Makefile", "--lines", "3"]).err.contains("these are the words as they stand now"));
    // The board keeps a look from a guest, and nothing of it is told.
    let nobody = stand.dir.path().join("nobody");
    for args in [&["list-tree", &project][..], &["read-lines", "Makefile", "--tree", &project]] {
        let guest = skep(&[args, &["--json", "--board", &stand.at, "--dir", s(&nobody)]].concat(), &[], None);
        let document = document_of(&guest);
        assert_eq!((guest.code, &document["ending"], &document["count"]), (1, &json!("refused"), &Value::Null), "{guest:?}");
        assert!(!guest.err.contains("project\n") && !guest.out.contains("paths"), "{guest:?}");
    }
}

/// A project that has a later state is read at the one that is named: its own
/// paths, and said to be an earlier one; and a look keeps no earlier words, so
/// none of today's are given for a position before a change.
#[test]
fn an_earlier_state_is_read_as_it_stood_and_told_as_one() {
    let stand = Stand::new();
    let (folder, project, first) = look(&stand);
    // A second state, which lacks one file.
    let (at, second) = stand.asked(|board, token| {
        let found = Reader::new(board, Some(token)).current(&project).unwrap();
        let names: Vec<String> = found.state.names().iter().filter(|entry| entry.path() != "src/main.rs").flat_map(|entry| match entry {
            Entry::File(file) => vec![file.document.clone(), file.link.clone()],
            Entry::Symlink(link) => vec![link.link.clone()],
        }).collect();
        let to: Vec<&str> = names.iter().map(String::as_str).collect();
        let Answer::Document(made) = board.op(Some(token), &make_link_replacing(&project, &[], &to, T_SNAPSHOT, Some(&first), None)).unwrap() else { panic!("the session ended") };
        (found.state.at().unwrap(), made["addr"].as_str().unwrap_or_else(|| panic!("{made}")).to_string())
    });
    gives_nothing(&run(&stand, &["read-lines", "src/main.rs", "--tree", &project]), 3, &format!("the state {second} of {project} has nothing at src/main.rs"));
    let count = |args: &[&str]| run(&stand, &[&["list-tree", &project], args].concat()).lines().len();
    assert_eq!((count(&[]), count(&["--at", &first]), count(&["--at", &at.to_string()])), (files().len() + 1, files().len() + 2, files().len() + 2));
    let earlier = run(&stand, &["read-lines", "src/main.rs", "--tree", &project, "--at", &first]);
    assert_eq!((earlier.code, earlier.lines()[1]), (0, "     1\tfn main() {}"), "{earlier:?}");
    assert!(earlier.lines()[0].contains(&format!("state {first}, an earlier one (the current one is {second})")) && earlier.err.contains(&format!("The current one is {second}.")), "{earlier:?}");
    // Refused, it is told as an earlier one all the same.
    let past = run(&stand, &["read-lines", "src/main.rs", "--tree", &project, "--at", &first, "--lines", "9"]);
    gives_nothing(&past, 3, &format!("state {first}, an earlier one (the current one is {second}), draft "));
    let same = run(&stand, &["read-lines", "Makefile", "--tree", &project, "--at", &at.to_string()]);
    assert_eq!(same.code, 0, "nothing of it changed since: {same:?}");

    // One draft is written on.
    let draft = document_of(&run(&stand, &["read-lines", "Makefile", "--tree", &project, "--json"]))["address"].as_str().unwrap().to_string();
    stand.asked(|board, token| {
        let head = board.health().unwrap().log_position();
        let Answer::Document(made) = board.op(Some(token), &skep_client::board::frames::insert_text(&draft, 1, "new:\n", head, None)).unwrap() else { panic!("the session ended") };
        assert!(made["at"].is_u64(), "{made}");
    });
    gives_nothing(&run(&stand, &["read-lines", "Makefile", "--tree", &project, "--at", &at.to_string()]), 3, "a private look keeps no earlier words");
    let now = run_in(&stand, &folder, &["read-lines", "Makefile"]);
    assert_eq!((now.code, now.lines()[1]), (0, "     1\tnew:"), "{now:?}");
    assert!(now.err.contains("these are the words as they stand now") && now.err.contains("The file Makefile in this folder holds other words"), "{now:?}");
}

/// In a project's folder no project need be named, a path is taken from where
/// one stands, and the lines are skep's though the file there was edited; and at
/// a board that the folder's record alone names nobody signs in.
#[test]
fn a_projects_folder_names_it_and_never_gives_its_own_words() {
    let stand = Stand::new();
    let (_, project, state) = look(&stand);
    let out = stand.dir.path().join("out");
    assert_eq!(stand.export(&[&project, s(&out)]).code, 0);
    let out = fs::canonicalize(out).unwrap();
    let src = out.join("src");
    let list = run_in(&stand, &src, &["list-tree"]);
    assert!(list.code == 0 && list.lines().contains(&"file     main.rs") && list.lines().contains(&"file     ../Makefile"), "{list:?}");
    for args in [&["read-lines", "main.rs"][..], &["read-lines", "main.rs", "--board", &stand.at], &["read-lines", "./main.rs", "--at", &state]] {
        let read = run_in(&stand, &src, args);
        assert!(read.code == 0 && read.lines()[1] == "     1\tfn main() {}" && !read.err.contains("this folder"), "{read:?}");
    }
    gives_nothing(&run_in(&stand, &src, &["read-lines", "../../other"]), 3, "leads out of the project's folder");
    fs::write(src.join("main.rs"), "fn typed_here() {}\n").unwrap();
    let edited = run_in(&stand, &src, &["read-lines", "main.rs"]);
    assert!(edited.lines()[1] == "     1\tfn main() {}" && edited.err.contains("The file main.rs in this folder holds other words"), "{edited:?}");
    // A line that the edited file has, and skep's has not.
    fs::write(src.join("main.rs"), "one\ntwo\n").unwrap();
    gives_nothing(&run_in(&stand, &src, &["read-lines", "main.rs", "--lines", "2"]), 3, "The file main.rs in this folder holds other words than skep does there.");
    fs::write(src.join("new.rs"), "new\n").unwrap();
    gives_nothing(&run_in(&stand, &src, &["read-lines", "new.rs"]), 3, "Something stands there in this folder all the same");
    fs::remove_file(src.join("main.rs")).unwrap();
    assert!(run_in(&stand, &src, &["read-lines", "main.rs"]).err.contains("No file stands at main.rs in this folder."));
    // Named by the line, another project is read from its own root.
    let other = document_of(&stand.import(&[s(&stand.folder("other", &[("main.rs", b"another\n")])), "--private", "--json"]))["tree"].as_str().unwrap().to_string();
    let read = run_in(&stand, &src, &["read-lines", "main.rs", "--tree", &other]);
    assert!(read.code == 0 && read.lines()[1] == "     1\tanother" && read.err.contains("read as outside of it"), "{read:?}");

    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    stand.under({
        let asked = Arc::clone(&asked);
        move |line, _| {
            asked.lock().unwrap().push(line.to_string());
            Passing::On
        }
    });
    let key = fs::read_dir(stand.store.join("keys")).unwrap().map(|key| key.unwrap().path()).find(|path| path.extension().is_some_and(|end| end == "key")).expect("a key");
    for args in [&["list-tree"][..], &["read-lines", "main.rs"]] {
        let stranger = skep_in(&src, &[args, &["--dir", s(&stand.dir.path().join("nobody"))]].concat(), &[("SKEP_KEY", s(&key))], None);
        gives_nothing(&stranger, 1, "this folder's record alone names the board");
    }
    let asked = asked.lock().unwrap();
    assert!(!asked.is_empty() && asked.iter().all(|line| line.starts_with("POST /op")), "no session is asked for: {asked:?}");
}

/// Whichever request gets no answer, nothing is printed and nothing is told as
/// absent: a lost one ends 4 and is asked once, a board that stays busy ends 3
/// and is asked four times. A reader who goes away ends it 3.
#[test]
fn no_part_stands_for_the_whole_where_an_answer_does_not_come() {
    let stand = Stand::new();
    let (_, project, _) = look(&stand);
    for args in [&["list-tree", &project][..], &["read-lines", "Makefile", "--tree", &project]] {
        // The reads alone: how a session is opened is every command's.
        let judged = |hits: Option<(usize, bool)>| {
            let asked: Arc<Mutex<BTreeMap<&str, usize>>> = Arc::default();
            let counted = Arc::clone(&asked);
            stand.under(move |line, body| {
                if !line.starts_with("POST /op") || ["principal_prefix", "key_set"].contains(&op_of(body).as_str()) {
                    return Passing::On;
                }
                let mut counted = counted.lock().unwrap();
                let n = counted.entry("reads").or_default();
                *n += 1;
                match hits {
                    Some((at, false)) if *n == at => Passing::Lost,
                    Some((at, true)) if *n >= at => Passing::Answered(503, r#"{"error":"scan_busy"}"#.to_string()),
                    _ => Passing::On,
                }
            });
            let run = run(&stand, args);
            let reads = asked.lock().unwrap().get("reads").copied().unwrap_or_default();
            (run, reads)
        };
        let (whole, reads) = judged(None);
        assert!(whole.code == 0 && (5..20).contains(&reads), "{reads}: {whole:?}");
        for at in 1..=reads {
            let (lost, asked) = judged(Some((at, false)));
            gives_nothing(&lost, 4, "Nothing was changed: the same line can be typed again.");
            assert!(asked == at && !lost.err.contains("fingerprint") && !lost.err.contains("nothing at"), "{at}: {lost:?}");
        }
        let (busy, asked) = judged(Some((reads, true)));
        gives_nothing(&busy, 3, "It was asked again 3 times, to the same end.");
        assert_eq!(asked, reads + 3);
        stand.under(|_, _| Passing::On);
        let closed = skep_stdout_closed(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), b"");
        assert!(closed.code == 3 && closed.err.contains("is not the whole answer") && !closed.err.contains("that act stands"), "{closed:?}");
    }
    let nowhere = skep(&["read-lines", "Makefile", "--tree", &project, "--board", DEAD, "--json", "--dir", s(&stand.dir.path().join("nobody"))], &[], None);
    assert_eq!((nowhere.code, &document_of(&nowhere)["ending"]), (4, &json!("no_answer")), "{nowhere:?}");
}
