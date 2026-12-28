//! THE TWENTY-SEVENTH COMMAND through the binary (`skep trees`;
//! SOURCE-CLIENT-1129): THE USAGE FORMS refused before a board is read, exit
//! 2; THE LIST of an account that holds none, and of one that holds a finished
//! look, one whose import stopped and one that is titled by nothing, a row
//! each in text and in the one document, with what each list asks of the
//! board; THE READERS, a guest and the account's owner; and a read that fails,
//! which leaves no list.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::ceremonies::claim_board;
use crate::common::{canned, s, skep, spawn_behind_a_door, Passing, Run};

/// A port nothing listens at.
const DEAD: &str = "http://127.0.0.1:1";

/// The members of a tree's row.
const OF_A_ROW: [&str; 9] = ["label", "newest_write", "published", "reached", "record", "snapshot", "started", "tree", "ways"];

/// The rows of a list's document.
fn rows_of(list: &Value) -> &Vec<Value> {
    list["trees"].as_array().expect("the rows")
}

/// What a request asks: its route, or its `op` where it is a frame.
fn asked(line: &str, body: &[u8]) -> String {
    let route = line.split(' ').take(2).collect::<Vec<&str>>().join(" ").split('?').next().unwrap_or_default().to_string();
    let op = serde_json::from_slice::<Value>(body).ok().and_then(|frame| frame["op"].as_str().map(str::to_string));
    op.unwrap_or(route)
}

/// What opens and closes a session, and is none of the list's own.
fn of_the_session(asked: &str) -> bool {
    ["GET /health", "principal_prefix", "key_set", "GET /challenge", "POST /session", "POST /session/close"].contains(&asked)
}

#[test]
fn a_line_that_names_no_account_asks_nothing() {
    for (args, words) in [
        (&["trees"][..], "--board (or SKEP_BOARD) is required"),
        (&["trees", "--board", DEAD, "mine"], "'mine' is no account's address"),
        (&["trees", "--board", DEAD, "1.0.1.0.7"], "'1.0.1.0.7' is no account's address"),
        (&["trees", "--board", DEAD, "--account", "1.0.1"], "`--account` is not a flag of `trees`: the account is typed as the first argument"),
        (&["trees", "--board", DEAD, "--private"], "`--private` is not a flag of `trees`"),
    ] {
        let run = skep(args, &[], None);
        assert!(run.code == 2 && run.err.contains(words) && run.out.is_empty(), "{args:?}: {run:?}");
    }
}

/// The list grows with the account's trees, one row each by the address, and
/// says of each that has no state how far its import came; and who may not
/// read a private tree is told of none, by its absence and by no word.
#[test]
fn the_trees_of_an_account_are_listed_a_row_each_to_whoever_may_read_them() {
    let dir = tempfile::tempdir().unwrap();
    let (log, lost): (Arc<Mutex<Vec<String>>>, Arc<Mutex<&str>>) = Default::default();
    let (_daemon, at) = spawn_behind_a_door(&dir.path().join("board"), {
        let (log, lost) = (Arc::clone(&log), Arc::clone(&lost));
        move |line, body| {
            let asked = asked(line, body);
            let loses = *lost.lock().unwrap() == asked;
            log.lock().unwrap().push(asked);
            if loses { Passing::Lost } else { Passing::On }
        }
    });
    let store = dir.path().join("store");
    claim_board(&at, &store, &dir.path().join("anchors"));
    let run = |args: &[&str]| skep(&[args, &["--board", &at, "--dir", s(&store)]].concat(), &[], None);
    let listed = |args: &[&str]| {
        log.lock().unwrap().clear();
        let listed = run(&[&["trees"], args].concat());
        assert_eq!(listed.code, 0, "{listed:?}");
        let mut asked = log.lock().unwrap().clone();
        asked.retain(|asked| !of_the_session(asked));
        (listed, asked)
    };
    let document = |run: &Run| serde_json::from_str::<Value>(&run.out).unwrap_or_else(|e| panic!("{e}: {run:?}"));

    let (none, asked) = listed(&[]);
    let at_position = |run: &Run| run.lines()[0].strip_prefix("as of ").unwrap_or_else(|| panic!("the position comes first: {run:?}")).parse::<u64>().expect("a position");
    let position = at_position(&none);
    assert_eq!((none.lines().len(), none.err.as_str(), &asked[..]), (1, "1.0.1 holds no tree.\n", &["window_ftt".to_string()][..]));
    let (none, _) = listed(&["--json"]);
    assert_eq!(document(&none), json!({"account": "1.0.1", "as_of": position, "trees": [], "outcome": "done", "ending": "done"}));

    // A finished look; one whose files stopped coming in; and one that stopped
    // before it had a title.
    let made = |name: &str, loses: &'static str| -> (PathBuf, Value) {
        let folder = dir.path().join(name);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a.txt"), "one\n").unwrap();
        *lost.lock().unwrap() = loses;
        let run = run(&["import", s(&folder), "--private", "--json"]);
        *lost.lock().unwrap() = "";
        (folder, document(&run))
    };
    let (_, finished) = made("finished", "");
    let (_, finished_alone) = listed(&[]);
    let (_, short) = made("short", "reinstate");
    let (_, bare) = made("bare", "insert");
    assert_eq!((&finished["ending"], &short["ending"], &bare["ending"]), (&json!("landed"), &json!("unknown"), &json!("unknown")));

    let (text, asked) = listed(&[]);
    assert!(at_position(&text) > position, "{}", text.out);
    let rows = text.lines()[1..].to_vec();
    assert_eq!(rows.len(), 3, "{}", text.out);
    for (row, of, words) in [
        (rows[0], &finished, ["private", "finished", "finished"]),
        (rows[1], &short, ["private", "label", "short  (its import stopped while its files came in, or still goes on)"]),
        (rows[2], &bare, ["private", "tree", "(no name)  (its import stopped before its files came in, or still goes on)"]),
    ] {
        let cells: Vec<&str> = row.split("  ").map(str::trim).filter(|cell| !cell.is_empty()).collect();
        assert_eq!((cells[0], cells[1], cells[2]), (of["tree"].as_str().unwrap(), words[0], words[1]), "{row}");
        assert!(cells[3].len() == 10 && row.ends_with(words[2]), "{row}");
    }
    // Of each that stopped the ways on, as lines to type: both where the tree
    // is tied to its files, with the folder that the one is typed in; and the
    // giving up alone where it is not.
    let behind = format!("--board {at} --dir {}", s(&store));
    let (short_tree, bare_tree) = (short["tree"].as_str().unwrap(), bare["tree"].as_str().unwrap());
    let said: Vec<&str> = text.err.lines().collect();
    assert_eq!(said[..], [
        "1.0.1 holds 3 trees.".to_string(),
        format!("{short_tree} has no state: its import stopped while its files came in, or still goes on. To go on with it, type `skep import . --continue {behind}` in the folder called short that it was made of, with the files that it still needs as they were; to give it up, `skep import --abandon --tree {short_tree} {behind}`."),
        format!("{bare_tree} has no state: its import stopped before its files came in, or still goes on. Nothing ties it to the files it was made of, so no import goes on with it. To give it up: `skep import --abandon --tree {bare_tree} {behind}`."),
    ]);
    // A list of finished trees asks for the designations, for the trees as the
    // board describes them, for their snapshots and titles, and for the labels:
    // four requests, however many trees there are. Each that stopped has its
    // names, its pieces and what was taken back looked for besides; and, once
    // for them all, their links, the newest write that the feed tells behind
    // those, and what their records state.
    assert_eq!(finished_alone, ["window_ftt", "doc_metadata", "window_ftt", "retrieve_i"]);
    let count = |what: &str| asked.iter().filter(|asked| *asked == what).count();
    assert_eq!((asked.len(), count("window_ftt"), count("retrieve_i"), count("GET /changes")), (16, 9, 2, 1), "{asked:?}");

    let (list, _) = listed(&["--json"]);
    let list = document(&list);
    assert_eq!(list.as_object().unwrap().keys().collect::<Vec<_>>(), ["account", "as_of", "ending", "outcome", "trees"]);
    let rows = list["trees"].as_array().unwrap();
    for (row, of) in rows.iter().zip([&finished, &short, &bare]) {
        assert_eq!(row.as_object().unwrap().keys().collect::<Vec<_>>(), OF_A_ROW);
        assert_eq!((&row["tree"], &row["snapshot"], &row["published"]), (&of["tree"], &of["snapshot"], &json!(false)));
        assert!(row["started"]["position"].is_u64() && row["started"]["time"].is_u64(), "{row}");
    }
    assert_eq!(rows.iter().map(|row| (&row["label"], &row["reached"])).collect::<Vec<_>>(), [(&json!("finished"), &json!("finished")), (&json!("short"), &json!("label")), (&json!(null), &json!("tree"))]);
    assert_eq!(rows.iter().map(|row| row["newest_write"].is_null()).collect::<Vec<_>>(), [true, false, false], "a stop is told from an import at work by its newest write");
    assert_eq!((&rows[0]["record"], &rows[1]["record"], &rows[2]["record"]), (&finished["record"], &short["record"], &json!(null)));

    // A guest, and the account by its name.
    let guest = skep(&["trees", "1.0.1", "--board", &at, "--dir", s(&dir.path().join("empty"))], &[], None);
    assert_eq!((guest.code, guest.lines().len()), (0, 1), "{guest:?}");
    assert_eq!(guest.err, "1.0.1 holds no tree that a guest may read. The board was asked as a guest: no key was named.\n");
    let (named, _) = listed(&["1.0.1"]);
    assert_eq!(named.lines()[1..], text.lines()[1..]);
    let (other, _) = listed(&["1.0.1.2"]);
    assert_eq!((other.lines().len(), other.err.as_str()), (1, "1.0.1.2 holds no tree that 1.0.1 may read.\n"));

    // In the folder of a look the line needs neither the board nor the person;
    // a variable that names another is told, and one that this store has never
    // signed in at is read as a guest.
    let in_the_folder = |envs: &[(&str, &str)], store: &Path| {
        let mut run = std::process::Command::new(env!("CARGO_BIN_EXE_skep"));
        run.args(["trees", "--dir", s(store)]).current_dir(dir.path().join("finished")).env_remove("SKEP_BOARD").env_remove("SKEP_PRINCIPAL").envs(envs.iter().copied());
        let out = run.output().unwrap();
        Run { code: out.status.code().unwrap(), out: String::from_utf8(out.stdout).unwrap(), err: String::from_utf8(out.stderr).unwrap() }
    };
    let here = in_the_folder(&[], &store);
    assert_eq!((here.code, &here.lines()[1..]), (0, &text.lines()[1..]), "{here:?}");
    let here = in_the_folder(&[("SKEP_BOARD", DEAD), ("SKEP_PRINCIPAL", "9")], &store);
    assert!(here.code == 0 && here.err.contains("SKEP_BOARD names another board than this folder does.") && here.err.contains("SKEP_PRINCIPAL names another principal"), "{here:?}");
    let stranger = in_the_folder(&[], &dir.path().join("empty"));
    assert!((stranger.code, stranger.lines().len()) == (0, 1) && stranger.err.contains("The board was asked as a guest: this folder's record alone names the board"), "{stranger:?}");

    // An export of the one with no name says that it has no state, and gives the one line
    // that does anything for it: with a folder named it would be refused all the same.
    for of_a_state in [&[][..], &["--at", "7"]] {
        let unnamed = run(&[&["export", bare_tree], of_a_state].concat());
        assert!(unnamed.code == 3 && unnamed.err.contains("Nothing ties it to the files it was made of") && unnamed.err.contains(&format!("`skep import --abandon --tree {bare_tree} {behind}`")), "{unnamed:?}");
        assert!(!unnamed.err.contains("Name the folder") && !unnamed.err.contains("skep trees"), "{unnamed:?}");
    }

    // The ways on do what is said of them, typed where it is said.
    *lost.lock().unwrap() = "";
    let typed = |line: &str, at: &Path| {
        let line = line.replacen("skep ", &format!("{} ", crate::common::shell_word(env!("CARGO_BIN_EXE_skep"))), 1);
        let out = std::process::Command::new("/bin/sh").args(["-c", &line]).current_dir(at).env_remove("SKEP_BOARD").env_remove("SKEP_KEYSTORE").output().unwrap();
        (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
    };
    let ways = &rows_of(&list)[1]["ways"];
    let (code, out) = typed(ways["goes_on"]["command"].as_str().unwrap(), &dir.path().join(ways["goes_on"]["in_folder"].as_str().unwrap()));
    assert!(code == 0 && out.starts_with(&format!("landed {short_tree}.0.2.")), "{out}");
    let (code, out) = typed(rows_of(&list)[2]["ways"]["gives_up"].as_str().unwrap(), dir.path());
    assert_eq!((code, out.as_str()), (0, "done\n"));
    assert_eq!(rows_of(&list)[2]["ways"]["goes_on"], json!(null));
    assert_eq!(rows_of(&list)[0]["ways"], json!(null));
    // The rows' own figures for what follows: one more that stopped.
    made("another", "reinstate");
    // And with neither a key nor an account there is no one to ask for.
    let nobody = skep(&["trees", "--board", &at, "--dir", s(&dir.path().join("empty"))], &[], None);
    assert!(nobody.code == 3 && nobody.err.contains("--principal (or SKEP_PRINCIPAL) is absent") && nobody.out.is_empty(), "{nobody:?}");

    // A read that fails leaves no list, however far it got.
    for loses in ["window_ftt", "doc_metadata", "retrieve_i", "GET /changes"] {
        *lost.lock().unwrap() = loses;
        let run = run(&["trees"]);
        assert!(run.code == 4 && run.out.is_empty(), "{loses}: {run:?}");
    }
}

/// What answers and is no board gives no list, and no word that there is none.
#[test]
fn a_board_that_does_not_answer_gives_no_list() {
    let nowhere = tempfile::tempdir().unwrap();
    let listed = |at: &str, dir: &Path| skep(&["trees", "1.0.1", "--board", at, "--dir", s(dir)], &[], None);
    for at in [DEAD.to_string(), canned(500, b"{}"), canned(200, b"[]"), canned(200, b"{}")] {
        let run = listed(&at, nowhere.path());
        assert!([1, 3, 4].contains(&run.code) && run.out.is_empty() && !run.err.contains("holds no tree"), "{run:?}");
    }
}

/// A BOARD THAT STAYS BUSY refuses nothing: the list ends 3 once it was asked
/// four times, at whichever request; and what a gateway says in the board's
/// place is no refusal of the board's either, and ends 4. No list stands.
#[test]
fn a_busy_board_ends_a_list_by_three() {
    let stand = crate::import::Stand::new();
    for (request, status, body, code, says) in [
        ("GET /challenge", 503, r#"{"error":"index_rebuilding"}"#, 3, "the board is busy"),
        ("POST /op", 503, r#"{"error":"scan_busy"}"#, 3, "It was asked again 3 times, to the same end."),
        ("POST /op", 504, "<html>", 4, "in the place of the board's answer came a 504 that is not its own"),
        ("POST /op", 500, r#"{"error":"internal_panic"}"#, 4, "the board failed on a request: it answered 500 `internal_panic`"),
    ] {
        let asked = Arc::new(Mutex::new(0));
        let counted = Arc::clone(&asked);
        stand.under(move |line, _| {
            if !line.starts_with(request) {
                return Passing::On;
            }
            *counted.lock().unwrap() += 1;
            Passing::Answered(status, body.to_string())
        });
        let run = skep(&["trees", "--board", &stand.at, "--dir", s(&stand.store)], &[], None);
        assert!(run.code == code && run.out.is_empty() && run.err.contains(says) && !run.err.contains("refused"), "{request} {status}: {run:?}");
        if code == 3 {
            assert_eq!(*asked.lock().unwrap(), 4, "{request}");
        }
    }
}
