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
const OF_A_ROW: [&str; 8] = ["label", "newest_write", "published", "reached", "record", "snapshot", "started", "tree"];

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
        (&["trees", "--board", DEAD, "--account", "mine"], "--account: 'mine' is no account's address"),
        (&["trees", "--board", DEAD, "--account", "1.0.1.0.7"], "--account: '1.0.1.0.7' is no account's address"),
        (&["trees", "--board", DEAD, "1.0.1"], "unknown argument `1.0.1`"),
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
    assert_eq!((none.out.as_str(), none.err.as_str(), &asked[..]), ("", "1.0.1 holds no tree.\n", &["window_ftt".to_string()][..]));
    let (none, _) = listed(&["--json"]);
    assert_eq!(document(&none), json!({"account": "1.0.1", "trees": [], "outcome": "done", "ending": "done"}));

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
    let rows = text.lines();
    assert_eq!(rows.len(), 3, "{}", text.out);
    for (row, of, words) in [
        (rows[0], &finished, ["private", "finished", "finished"]),
        (rows[1], &short, ["private", "label", "short  (its import stopped while its files came in)"]),
        (rows[2], &bare, ["private", "tree", "(no name)  (its import stopped before its files came in)"]),
    ] {
        let cells: Vec<&str> = row.split("  ").map(str::trim).filter(|cell| !cell.is_empty()).collect();
        assert_eq!((cells[0], cells[1], cells[2]), (of["tree"].as_str().unwrap(), words[0], words[1]), "{row}");
        assert!(cells[3].len() == 10 && row.ends_with(words[2]), "{row}");
    }
    assert!(text.err.starts_with("1.0.1 holds 3 trees. The import of 2 stopped: ") && text.err.contains("`skep import --abandon --tree <address>`"), "{}", text.err);
    assert_eq!(text.err.lines().count(), 1, "{}", text.err);
    // A list of finished trees asks for the designations, for the trees as the
    // board describes them, for their snapshots and titles, and for the labels:
    // four requests, however many trees there are. Each that stopped has its
    // names, its pieces and what was taken back looked for besides; and the
    // newest write of them all is read of the feed once.
    assert_eq!(finished_alone, ["window_ftt", "doc_metadata", "window_ftt", "retrieve_i"]);
    let count = |what: &str| asked.iter().filter(|asked| *asked == what).count();
    assert_eq!((asked.len(), count("window_ftt"), count("retrieve_i"), count("GET /changes")), (14, 8, 1, 1), "{asked:?}");

    let (list, _) = listed(&["--json"]);
    let list = document(&list);
    assert_eq!(list.as_object().unwrap().keys().collect::<Vec<_>>(), ["account", "ending", "outcome", "trees"]);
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
    let guest = skep(&["trees", "--account", "1.0.1", "--board", &at, "--dir", s(&dir.path().join("empty"))], &[], None);
    assert_eq!((guest.code, guest.out.as_str()), (0, ""), "{guest:?}");
    assert_eq!(guest.err, "1.0.1 holds no tree that a guest may read: no key was named, and the board was asked as a guest.\n");
    let (named, _) = listed(&["--account", "1.0.1"]);
    assert_eq!(named.out, text.out);
    let (other, _) = listed(&["--account", "1.0.1.2"]);
    assert_eq!((other.out.as_str(), other.err.as_str()), ("", "1.0.1.2 holds no tree that 1.0.1 may read.\n"));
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
    let listed = |at: &str, dir: &Path| skep(&["trees", "--account", "1.0.1", "--board", at, "--dir", s(dir)], &[], None);
    for at in [DEAD.to_string(), canned(500, b"{}"), canned(200, b"[]"), canned(200, b"{}")] {
        let run = listed(&at, nowhere.path());
        assert!([1, 3, 4].contains(&run.code) && run.out.is_empty() && !run.err.contains("holds no tree"), "{run:?}");
    }
}
