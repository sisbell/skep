//! A PROJECT'S FILE IN A CHANGE, through the binary (`skep edit-text`, `skep diff` and
//! `skep read-lines` with `--change`; CODE-ORGANIZATION-1117 to CODE-ORGANIZATION-1129):
//! THE EDITS, in the change and nowhere else, held to git's own comparison, each word
//! that nobody touched at the address that it had; WHERE AN EDIT IS REFUSED, with the
//! board as it was; THE STATE that a change goes by, where the folder shows an older one
//! and where the project has a later one; AN EDIT CUT OFF at each of its writes, and
//! finished by its own line, once; TWO PROGRAMS AT ONE MOMENT; and A CHANGE THAT IS NOT
//! KNOWN WHOLE, into which nothing goes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Barrier;

use serde_json::{json, Value};
use skep_client::board::{frames, Board, ChangesQuery, Token};
use skep_client::change::{doubts, read};
use skep_client::tree::names::File;
use skep_client::tree::read::Reader;

use crate::change::{asked, begun, head, later_state, lines_of, new, publishes, stranger};
use crate::common::{s, skep, skep_in, skep_stdout_closed, Passing, Run};
use crate::editing::{addresses, text};
use crate::hire::{agent_keygen, claimed, hired};
use crate::import::{document_of, op_of, typed, Stand};
use crate::merge::{Rig, Staged};

pub const A: &str = "one red door\ntwo grey walls\nthree green trees\nfour black cats\nfive white clouds\n";
const FILES: [(&str, &[u8]); 4] = [("a.txt", A.as_bytes()), ("src/b.txt", b"alpha\nbeta\ngamma\n"), ("src/c.txt", b"first\nsecond\nthird\n"), ("logo.png", b"\x89PNG\0\0")];

/// A project of [`FILES`], its folder, and a change of it.
pub struct Made {
    pub stand: Stand,
    pub folder: PathBuf,
    pub project: String,
    pub change: String,
}

impl Made {
    pub fn new() -> Made {
        let stand = Stand::new();
        let folder = stand.folder("project", &FILES);
        let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
        let change = begun(&new(&stand, &["--hidden", "-m", "x", "--tree", &project]));
        Made { stand, folder, project, change }
    }

    /// Another change of the same project.
    pub fn another(&self) -> String {
        begun(&new(&self.stand, &["--hidden", "-m", "x", "--tree", &self.project]))
    }

    /// Runs a line outside of any folder, in the change `change`.
    pub fn on(&self, change: &str, args: &[&str]) -> Run {
        skep(&[args, &["--change", change, "--tree", &self.project, "--board", &self.stand.at, "--dir", s(&self.stand.store)]].concat(), &[], None)
    }

    pub fn edit(&self, change: &str, path: &str, old: &str, new: &str) -> Run {
        self.on(change, &["edit-text", path, "--old", old, "--new", new])
    }

    /// The file at `path` as `change` has it, by `read-lines`.
    pub fn reads(&self, change: &str, path: &str) -> String {
        let document = document_of(&self.on(change, &["read-lines", path, "--json"]));
        document["lines"].as_array().unwrap_or_else(|| panic!("{document}")).iter().map(|line| line["text"].as_str().unwrap()).collect()
    }

    pub fn is_whole(&self, change: &str) -> bool {
        self.stand.asked(|board, token| {
            let reader = Reader::new(board, Some(token));
            doubts(&reader, &read(&reader, change).unwrap()).unwrap().is_empty()
        })
    }

    /// The file at `path` as the project's current state names it.
    pub fn file(&self, path: &str) -> File {
        self.stand.asked(|board, token| file_of(board, token, &self.project, path))
    }

    /// The draft that `change` names for the file at `path`.
    pub fn draft(&self, change: &str, path: &str) -> String {
        let file = self.file(path).document;
        self.stand.asked(|board, token| read(&Reader::new(board, Some(token)), change).unwrap().document().files.iter().find(|own| own.file == file).expect("an entry").draft.clone())
    }
}

fn file_of(board: &Board, token: &Token, project: &str, path: &str) -> File {
    let found = Reader::new(board, Some(token)).current(project).unwrap();
    let Some(skep_client::tree::names::Entry::File(file)) = found.state.names().at(path) else { panic!("{path}") };
    file.clone()
}

/// The lines that a comparison shows as new and as gone, with their signs.
fn changed(out: &str) -> Vec<String> {
    out.lines().filter(|row| row.starts_with(['+', '-'])).map(|row| format!("{}{}", &row[..1], row.split_once('\t').unwrap().1)).collect()
}

/// What git shows as new and as gone between two texts.
fn gits(dir: &Path, before: &str, after: &str) -> Vec<String> {
    fs::write(dir.join("before"), before).unwrap();
    fs::write(dir.join("after"), after).unwrap();
    let out = Command::new("git").args(["diff", "--no-index", "--no-color", "before", "after"]).current_dir(dir).output().unwrap();
    String::from_utf8(out.stdout).unwrap().lines().skip(4).filter(|row| row.starts_with(['+', '-'])).map(str::to_string).collect()
}

/// Edits of two files, one of them twice, are in the change and nowhere else: the
/// project is written out as it was, nobody else finds a word, and no file of the folder
/// is touched. What is shown is what git shows, and each word that nobody touched is
/// still the project's own.
#[test]
fn edits_are_in_the_change_and_nowhere_else() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.as_str());
    let since = head(stand);
    let was = crate::common::tree(&made.folder);
    assert_eq!(made.reads(change, "a.txt"), A);
    // In the folder, from where one stands.
    let here = |at: &Path, args: &[&str]| skep_in(at, &[args, &["--change", change, "--dir", s(&stand.store)]].concat(), &[], None);
    let first = here(&made.folder, &["edit-text", "a.txt", "--old", "red door\ntwo", "--new", "quincunx door\ntwo"]);
    assert_eq!(first.code, 0, "{first:?}");
    for words in ["The edit is in the change alone, and private.", "stays as it is, for everybody, and the file in this folder was not touched", "To take it out again: `skep edit-text a.txt"] {
        assert!(first.err.contains(words), "`{words}`: {}", first.err);
    }
    assert!(first.lines()[0].starts_with(&format!("a.txt in the change {change}, over the state ")) && first.out.contains("-1\tone red door\n+1\tone quincunx door\n") && !first.err.contains("NOT whole"), "{first:?}");
    let second = made.edit(change, "a.txt", "four black cats\n", "");
    let third = here(&made.folder.join("src"), &["edit-text", "b.txt", "--old", "beta", "--new", "beta and a half"]);
    assert_eq!((second.code, third.code), (0, 0), "{second:?} {third:?}");
    assert_eq!(crate::common::tree(&made.folder), was, "the folder");

    let now = "one quincunx door\ntwo grey walls\nthree green trees\nfive white clouds\n";
    assert_eq!((made.reads(change, "a.txt"), made.reads(change, "src/c.txt")), (now.to_string(), "first\nsecond\nthird\n".to_string()));
    let (edited, not) = (made.on(change, &["read-lines", "a.txt"]), made.on(change, &["read-lines", "src/c.txt"]));
    assert!(edited.err.contains("is given as the change") && not.err.contains("has not edited src/c.txt"), "{edited:?} {not:?}");
    // Without the change, the project's own.
    let own = skep(&["read-lines", "a.txt", "--tree", &made.project, "--board", &stand.at, "--dir", s(&stand.store)], &[], None);
    assert!(own.out.contains("one red door") && own.err.is_empty(), "{own:?}");
    let out = stand.dir.path().join("out");
    let exported = stand.export(&[&made.project, s(&out)]);
    assert_eq!((exported.code, fs::read_to_string(out.join("a.txt")).unwrap()), (0, A.to_string()), "{exported:?}");

    // What the change did, as git has it; one file, and all.
    let one = made.on(change, &["diff", "a.txt"]);
    assert_eq!((one.code, changed(&one.out)), (0, gits(stand.dir.path(), A, now)), "{one:?}");
    let all = here(&made.folder, &["diff"]);
    assert!(all.lines()[0].ends_with("it edits 2 files") && all.out.contains("\na.txt in the change, ") && all.out.contains("\nsrc/b.txt in the change, ") && all.err.contains("nothing is told here of files that were edited in a folder by hand"), "{all:?}");
    assert_eq!(changed(&all.out), [gits(stand.dir.path(), A, now), gits(stand.dir.path(), "alpha\nbeta\ngamma\n", "alpha\nbeta and a half\ngamma\n")].concat());
    let none = made.on(change, &["diff", "src/c.txt"]);
    assert!(none.code == 0 && none.out.contains("src/c.txt is not edited in the change"), "{none:?}");
    let document = document_of(&made.on(change, &["diff", "--json"]));
    assert_eq!((&document["whole"], &document["edits"], &document["files"][1]["path"], &document["outcome"]), (&json!(true), &json!(2), &json!("src/b.txt"), &json!("diffed")), "{document}");

    // Each word that was left alone stands at the address that it has in the project's
    // version, and a link on it leads there; the new ones are of the staging draft.
    let (file, draft) = (made.file("a.txt"), made.draft(change, "a.txt"));
    stand.asked(|board, token| {
        let version = file.version.unwrap();
        let (before, after) = (addresses(board, token, &version, A.len()), addresses(board, token, &draft, now.len()));
        for words in ["one ", " door\ntwo grey walls\nthree green trees\n", "five white clouds\n"] {
            let (old, new) = (A.find(words).unwrap(), now.find(words).unwrap());
            assert_eq!(after[new..new + words.len()], before[old..old + words.len()], "{words}");
        }
        let staging = read(&Reader::new(board, Some(token)), change).unwrap().document().title.document().unwrap();
        let typed = now.find("quincunx").unwrap();
        assert!(after[typed..typed + 8].iter().all(|address| address.starts_with(&format!("{staging}.0.1."))), "{after:?}");
        let origin = |doc: &str, at: usize| asked(board, Some(token), &json!({"op": "show_origin", "doc": doc, "span": {"start": format!("1.{}", at + 1), "width": "0.5"}}))["addrs"].clone();
        assert_eq!(origin(&draft, now.find("trees").unwrap()), origin(&version, A.find("trees").unwrap()));
        assert_eq!(text(board, token, &version), A);
    });

    // Nobody else finds a word of it.
    let board = Board::new(skep_client::Origin::parse(&stand.at).unwrap(), skep_client::dial::PlainHttp::new());
    let refused = asked_of(&board, None, &frames::retrieve_v(&draft, 1, 9));
    assert_eq!(refused["code"], "withheld", "{refused}");
    for drafts in [false, true] {
        let page = format!("{:?}", board.changes(None, &ChangesQuery { since, drafts, ..Default::default() }).unwrap());
        assert!(!page.contains(&draft) && !page.contains(change) && !page.contains("quincunx"), "{page}");
    }

    // The line that takes an edit out again does so.
    let back = lines_of(&third.err).into_iter().find(|line| line.starts_with("skep edit-text")).expect("the way back");
    assert_eq!(typed(&back, &made.folder.join("src"), &[]).code, 0, "{back}");
    assert_eq!(made.reads(change, "src/b.txt"), "alpha\nbeta\ngamma\n");
}

fn asked_of(board: &Board, token: Option<&Token>, frame: &Value) -> Value {
    let skep_client::board::Answer::Document(answer) = board.op(token, frame).unwrap() else { panic!("closed") };
    answer
}

/// Another account finds no word of an edit, and no draft of it.
#[test]
fn another_account_learns_nothing_of_an_edit() {
    let dir = tempfile::tempdir().unwrap();
    let rig = crate::share::Rig::new(dir.path());
    let folder = dir.path().join("project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.txt"), A).unwrap();
    let project = publishes(&rig.origin, &rig.store, &[s(&folder)]);
    let stranger = stranger(&rig);
    let run = |args: &[&str]| skep(&[args, &["--tree", &project, "--board", &rig.origin, "--dir", s(&rig.store)]].concat(), &[], None);
    let change = begun(&run(&["change", "new", "--hidden", "-m", "x"]));
    let since = rig.position();
    let seen = || {
        let find = |frame: Value| {
            let mut answer = asked_of(&rig.board, Some(&stranger), &frame);
            answer.as_object_mut().unwrap().remove("as_of");
            answer
        };
        let version = file_of(&rig.board, &stranger, &project, "a.txt").version.unwrap();
        [find(frames::find_docs_containing(&version, 1, A.len() as u64)), find(frames::doc_metadata(&[&version]))]
    };
    let before = seen();
    let document = document_of(&run(&["edit-text", "a.txt", "--change", &change, "--old", "red", "--new", "quincunx", "--json"]));
    assert_eq!((&document["outcome"], &document["whole"], &document["ending"]), (&json!("edited"), &json!(true), &json!("done")), "{document}");
    assert_eq!(seen(), before);
    let draft = document["draft"].as_str().unwrap();
    assert_eq!(asked_of(&rig.board, Some(&stranger), &frames::retrieve_v(draft, 1, 9))["code"], "withheld");
    let page = format!("{:?}", rig.board.changes(Some(&stranger), &ChangesQuery { since, drafts: true, ..Default::default() }).unwrap());
    assert!(!page.contains(draft) && !page.contains("quincunx"), "{page}");
}

/// Where an edit cannot go it goes nowhere: the board's position and the change are as
/// they were, and it is said why. In a folder whose record names the change it can be
/// left out.
#[test]
fn an_edit_that_cannot_go_where_it_was_meant_goes_nowhere() {
    let made = Made::new();
    let (stand, change, project) = (&made.stand, made.change.as_str(), made.project.as_str());
    let other = stand.folder("other", &[("a.txt", b"another\n")]);
    let elsewhere = publishes(&stand.at, &stand.store, &[s(&other)]);
    let flags = ["--board", &stand.at, "--dir", s(&stand.store)];
    let outside = |args: &[&str]| skep(&[args, &flags].concat(), &[], None);
    let edit = |path: &str, more: &[&str]| outside(&[&["edit-text", path, "--old", "red", "--new", "blue"], more].concat());
    let stood = head(stand);
    let of = ["--change", change, "--tree", project];
    let page = made.file("a.txt").document;
    for (run, code, words) in [
        (edit("a.txt", &["--tree", project]), 2, format!("begun by `skep change new --hidden -m <title> --tree {project} ")),
        (edit("a.txt", &[]), 2, "no change is named".to_string()),
        (outside(&["diff", "a.txt", "--tree", project]), 2, "no change is named".to_string()),
        (skep_in(&made.folder, &["diff", "--dir", s(&stand.store)], &[], None), 2, "begun by `skep change new --hidden -m <title> --board".to_string()),
        (edit("gone.txt", &of), 3, "has nothing at gone.txt".to_string()),
        (edit("src", &of), 3, "src is a folder in the state".to_string()),
        (edit("logo.png", &of), 3, "is no text".to_string()),
        (edit("a.txt", &["--change", "door"]), 2, "is no change's address".to_string()),
        (edit("a.txt", &["--change", "1.0.1.0.9999"]), 3, "nothing stands at 1.0.1.0.9999".to_string()),
        (edit("a.txt", &["--change", &page]), 3, "is no change of a project".to_string()),
        (edit("a.txt", &["--change", "1.0.7.0.64"]), 3, "is no change of yours: it stands under the account 1.0.7, and this line is typed as 1.0.1".to_string()),
        (edit("a.txt", &["--change", change, "--tree", &elsewhere]), 3, format!("is a change of the project {project}, and this line is on {elsewhere}")),
        (skep_in(&other, &["edit-text", "a.txt", "--old", "another", "--new", "x", "--change", change, "--dir", s(&stand.store)], &[], None), 3, format!("With `--tree {project}` it is on that one")),
        (edit(change, &["--change", change]), 2, "reads as an address, which names one text by itself, and `--change` belongs to a path".to_string()),
        (outside(&["read-lines", "a.txt", "--change", change, "--at", "9"]), 2, "`--at` and `--change`".to_string()),
        (outside(&["diff", "a.txt", "--change", change, "--since", &page]), 2, "`--since` belongs to a draft's address".to_string()),
        (made.edit(change, "a.txt", "mouse", "x"), 3, "the old words stand 0 times in a.txt".to_string()),
        (made.edit(change, "a.txt", "e", "x"), 3, "times in a.txt, and are to stand once".to_string()),
        (skep_in(&made.folder.join("src"), &["edit-text", "../../a.txt", "--old", "a", "--new", "b", "--change", change, "--dir", s(&stand.store)], &[], None), 3, "leads out of the project's folder".to_string()),
    ] {
        assert!(run.code == code && run.out.is_empty() && run.err.contains(&words), "`{words}`: {run:?}");
        if code == 3 {
            assert!(run.err.contains("Nothing was "), "`{words}`: {run:?}");
        }
    }
    assert_eq!(head(stand), stood, "nothing is written");
    let same = made.edit(change, "a.txt", "red", "red");
    assert!(same.code == 0 && same.out.contains("nothing to change") && head(stand) == stood, "{same:?}");

    // By the folder's record.
    let record = made.folder.join(".skep-folder/config");
    let mut config: Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    config["change"] = json!(change);
    fs::write(&record, config.to_string()).unwrap();
    let here = |args: &[&str]| skep_in(&made.folder, &[args, &["--dir", s(&stand.store)]].concat(), &[], None);
    let edited = here(&["edit-text", "a.txt", "--old", "red", "--new", "blue"]);
    assert_eq!(edited.code, 0, "{edited:?}");
    assert!(here(&["read-lines", "a.txt"]).out.contains("one blue door") && here(&["diff"]).out.contains("+1\tone blue door"));
    let state = stand.asked(|board, token| Reader::new(board, Some(token)).current(project).unwrap().acted.snapshot);
    assert!(here(&["read-lines", "a.txt", "--at", &state]).out.contains("one red door"), "a state that is named is read as it is");
    // The answer that nobody reads says that the edit is in.
    let closed = skep_stdout_closed(&["edit-text", "a.txt", "--old", "grey", "--new", "pink", "--change", change, "--tree", project, "--board", &stand.at, "--dir", s(&stand.store)], b"");
    assert!(closed.code == 3 && closed.err.contains("the edit is in a.txt") && made.reads(change, "a.txt").contains("pink"), "{closed:?}");
}

/// A change goes by its own state: where the folder shows an older one, and where the
/// project has a later one by then, which is said with the file that is another there.
#[test]
fn a_change_goes_by_its_own_state() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let folder = dir.path().join("project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.txt"), A).unwrap();
    fs::write(folder.join("b.txt"), "alpha\n").unwrap();
    let project = publishes(&rig.origin, &rig.store, &[s(&folder)]);
    let folder = fs::canonicalize(folder).unwrap();
    let run = |args: &[&str]| skep_in(&folder, &[args, &["--dir", s(&rig.store)]].concat(), &[], None);
    // A version more of a.txt, and a state that names it.
    let lands = |words: &str| {
        let file = file_of(&rig.board, &rig.bare, &project, "a.txt");
        let of = |address: &str| skep_client::address::parse_address(address).unwrap();
        let old = file.version.unwrap();
        let count = asked(&rig.board, Some(&rig.bare), &frames::doc_metadata(&[&old]))["docs"][0]["own_count"].as_str().unwrap().parse().unwrap();
        let session = rig.session();
        let next = rig.shot(&session, &of(&file.document), Some((&of(&old), count)), &[Staged::Fresh { text: words }]).to_string();
        let states = later_state(&rig.store, &rig.board, session.token(), &project, Some((&old, &next)));
        session.close().unwrap();
        states
    };
    let (shown, over) = lands("one brown door\ntwo grey walls\n");
    let change = begun(&run(&["change", "new", "--hidden", "-m", "x"]));
    let edited = run(&["edit-text", "a.txt", "--change", &change, "--old", "brown", "--new", "blue"]);
    assert!(edited.code == 0 && edited.lines()[0].contains(&format!("over the state {over}")) && edited.err.contains(&format!("This folder shows another state of the project, {shown}")), "{edited:?}");
    let gone = run(&["edit-text", "a.txt", "--change", &change, "--old", "red", "--new", "blue"]);
    assert!(gone.code == 3 && gone.err.contains("stand 0 times") && gone.err.contains(&over), "{gone:?}");
    assert_eq!(run(&["edit-text", "b.txt", "--change", &change, "--old", "alpha", "--new", "omega"]).code, 0);

    let rows = |run: &Run| run.out.lines().filter(|row| row.contains('\t')).map(str::to_string).collect::<Vec<_>>();
    let before = run(&["diff", "--change", &change]);
    assert!(!before.err.contains("by now"), "{before:?}");
    let (_, later) = lands("one yellow door\ntwo grey walls\n");
    let after = run(&["diff", "--change", &change]);
    assert_eq!((after.code, rows(&after)), (0, rows(&before)));
    assert!(after.err.contains(&format!("has a later state by now, {later}. This change is over {over}, and goes by that one. Of what is shown here this is another there: a.txt.")), "{}", after.err);
    let same = run(&["read-lines", "b.txt", "--change", &change]);
    assert!(same.out.contains("omega") && same.err.contains("a later state by now") && same.err.contains("What is shown here is the same there."), "{same:?}");
    let second = run(&["edit-text", "a.txt", "--change", &change, "--old", "grey", "--new", "pink"]);
    assert!(second.code == 0 && second.err.contains("a later state by now") && run(&["read-lines", "a.txt", "--change", &change]).out.contains("one blue door"), "{second:?}");
}

/// The writes of an edit, by their names on the wire.
fn is_a_write(body: &[u8]) -> bool {
    ["stage", "edit", "insert", "set_arrangement"].contains(&op_of(body).as_str())
}

/// Lets `count - 1` writes on, and cuts everything off at the next: before the board has
/// it, or with its answer lost.
pub fn cut(stand: &Stand, count: usize, lost_answer: bool) {
    let mut met = 0;
    stand.under(move |_, body| {
        met += usize::from(is_a_write(body));
        match met {
            n if n < count => Passing::On,
            n if n == count && lost_answer && is_a_write(body) => Passing::AnswerLost,
            _ => Passing::Lost,
        }
    });
}

/// Cuts an edit of a.txt off at each of its `count` writes, in a change with edits before
/// it. It loses none of those and is not hidden: where the change is not whole each
/// command says so with the file. The same line finishes it, and it stands there once.
fn cut_off_at_each_write(old: &str, new: &str, count: usize) {
    let made = Made::new();
    let (stand, path) = (&made.stand, "a.txt");
    let (b, c) = ("alpha\nbeta\nand more\ngamma\n", "first\nthird\n");
    // Its first edit of the file writes five times.
    let was = if count == 5 { A.to_string() } else { A.replace("red", "blue") };
    for at in 1..=count {
        for lost_answer in [false, true] {
            let what = format!("{new:?}, {count}, write {at}, {lost_answer}");
            let change = made.another();
            for (path, old, new) in [("a.txt", "red", "blue"), ("src/b.txt", "beta\n", "beta\nand more\n"), ("src/c.txt", "second\n", "")] {
                if path != "a.txt" || count != 5 {
                    assert_eq!(made.edit(&change, path, old, new).code, 0);
                }
            }
            cut(stand, at, lost_answer);
            let stopped = made.edit(&change, path, old, new);
            stand.under(|_, _| Passing::On);
            assert!(stopped.code == 3 || stopped.code == 4, "{what}: {stopped:?}");
            let after = was.replacen(old, new, 1);
            let is_in = at == count || (at == count - 1 && lost_answer);
            let is_whole = !is_in || (at == count && lost_answer);
            assert_eq!((made.reads(&change, "a.txt"), made.reads(&change, "src/b.txt"), made.reads(&change, "src/c.txt")), (if is_in { after.clone() } else { was.clone() }, b.to_string(), c.to_string()), "{what}");
            assert_eq!(made.is_whole(&change), is_whole, "{what}");
            for run in [made.on(&change, &["diff"]), made.on(&change, &["read-lines", "src/b.txt"]), made.edit(&change, "src/b.txt", "gamma", "gamma")] {
                assert_eq!(run.err.contains(&format!("The change {change} is NOT whole.")) && run.err.contains("in a.txt (written at position "), !is_whole, "{what}: {run:?}");
                // The line that was stopped is named first, and then the one that needs none.
                let (own, mend) = (run.err.find("The line that wrote it, typed again, finishes it"), run.err.find("`skep change mend --change "));
                assert!(if is_whole { (own, mend) == (None, None) } else { own.is_some() && own < mend }, "{what}: {run:?}");
            }
            if is_in {
                assert!(!stopped.err.contains("Nothing was written") && !stopped.err.contains("Nothing of this edit"), "{what}: {stopped:?}");
            }
            let again = made.edit(&change, path, old, new);
            if is_whole && is_in {
                assert!(again.code == 3 && again.err.contains(if new.is_empty() { "the old words stand 0 times in a.txt" } else { "where this line was typed before, it is in" }), "{what}: {again:?}");
            } else {
                assert!(again.code == 0 && !again.err.contains("NOT whole") && again.err.contains("made its edit before") != is_whole, "{what}: {again:?}");
            }
            assert!(made.is_whole(&change) && made.reads(&change, "a.txt") == after, "{what}: {again:?}");
        }
    }
}

/// A session that the board ends is told with what the line wrote by then: nothing where
/// nothing was, and behind a write the draft that stands.
#[test]
fn a_session_that_ends_behind_a_write_is_told_with_what_stands() {
    let made = Made::new();
    for behind_a_write in [false, true] {
        let mut ends = false;
        made.stand.under(move |line, body| {
            let ended = ends && !is_a_write(body);
            ends |= if behind_a_write { op_of(body) == "stage" } else { line.starts_with("POST /session ") };
            if ended { Passing::SessionEnded } else { Passing::On }
        });
        let run = made.edit(&made.change, "a.txt", "red", "blue");
        assert!(run.code == 3 && run.err.contains("the board ended the session meanwhile"), "{run:?}");
        assert_eq!((run.err.contains("Nothing was changed"), run.err.contains("standing: a private draft, ")), (!behind_a_write, behind_a_write), "{run:?}");
    }
}

/// A word that is replaced, by one that holds the old.
#[test]
fn a_replaced_word_cut_off_at_any_write_is_said_and_finished() {
    cut_off_at_each_write("grey", "(grey)", 3);
}

/// A line that is added.
#[test]
fn an_added_line_cut_off_at_any_write_is_said_and_finished() {
    cut_off_at_each_write("three green trees\n", "three green trees\nand a bush\n", 3);
}

/// A line that is taken out, for which no word is typed.
#[test]
fn a_line_taken_out_cut_off_at_any_write_is_said_and_finished() {
    cut_off_at_each_write("four black cats\n", "", 2);
}

/// The first edit of a file, whose draft is made and named by it.
#[test]
fn a_first_edit_cut_off_at_any_write_is_said_and_finished() {
    cut_off_at_each_write("grey", "pink", 5);
}

/// An answer that is lost once is asked for again, and the edit is made once.
#[test]
fn an_edit_whose_answer_is_lost_once_is_made_once() {
    let made = Made::new();
    let stand = &made.stand;
    for at in 1..=5 {
        let change = made.another();
        let mut met = 0;
        stand.under(move |_, body| {
            met += usize::from(is_a_write(body));
            if met == at && is_a_write(body) { Passing::AnswerLost } else { Passing::On }
        });
        let run = made.edit(&change, "a.txt", "grey", "(grey)");
        stand.under(|_, _| Passing::On);
        assert!(run.code == 0 && made.is_whole(&change) && made.reads(&change, "a.txt") == A.replace("grey", "(grey)"), "{at}: {run:?}");
    }
}

/// Of two edits that were stopped in one file each is finished by its own line, the first
/// one first; and an edit behind a stopped one is not told as one that the change counts.
#[test]
fn an_edit_behind_a_stopped_one_is_said_and_both_are_finished_in_their_order() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.as_str());
    assert_eq!(made.edit(change, "a.txt", "red", "blue").code, 0);
    cut(stand, 3, false);
    made.edit(change, "a.txt", "grey", "pink");
    stand.under(|_, _| Passing::On);
    let behind = made.edit(change, "a.txt", "black", "white");
    assert!(behind.code == 3 && behind.out.contains("+4\tfour white cats") && behind.err.contains("the change does not count it: ahead of it stands an edit that another line left unfinished") && behind.err.contains("NOT whole") && !behind.err.contains("take it out again"), "{behind:?}");
    let document = document_of(&made.on(change, &["diff", "--json"]));
    assert_eq!((&document["whole"], &document["not_whole"][0]["path"], &document["ending"]), (&json!(false), &json!("a.txt"), &json!("done")), "{document}");
    let first = made.edit(change, "a.txt", "grey", "pink");
    assert!(first.code == 3 && first.err.contains("another run has written in a.txt since"), "{first:?}");
    let second = made.edit(change, "a.txt", "black", "white");
    assert!(second.code == 0 && second.err.contains("made its edit before") && made.is_whole(change), "{second:?}");
    assert_eq!(made.reads(change, "a.txt"), A.replace("red", "blue").replace("grey", "pink").replace("black", "white"));
}

/// Where the board keeps no state so old that a stopped edit can be told by it, that is
/// said, and the edit is not taken for this line's.
#[test]
fn a_stopped_edit_that_the_boards_past_no_longer_tells_is_said() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.as_str());
    assert_eq!(made.edit(change, "a.txt", "red", "blue").code, 0);
    cut(stand, 3, false);
    made.edit(change, "a.txt", "grey", "pink");
    stand.under(|line, _| if line.starts_with("POST /op-at ") { Passing::Answered(410, r#"{"error":"history_reclaimed","floor":1000000}"#.to_string()) } else { Passing::On });
    let again = made.edit(change, "a.txt", "grey", "pink");
    assert!(again.code == 3 && again.err.contains("NOT whole") && again.err.contains("The board no longer keeps a.txt as it stood when the change was whole"), "{again:?}");
    stand.under(|_, _| Passing::On);
    assert!(!made.is_whole(change) && made.edit(change, "a.txt", "grey", "pink").code == 0 && made.is_whole(change));
}

/// A list goes in whole or not at all, into names and words of every kind: the bytes
/// that a comparison with the project's own gives are those that were asked for.
#[test]
fn a_list_is_made_in_files_with_names_and_words_of_every_kind() {
    let stand = Stand::new();
    let words = "na\u{ef}ve caf\u{e9}\r\ntwo \u{1f980} crabs\r\nno end";
    let names = ["-n", "1.0.1.0.9", "it's here/a b.txt"];
    let folder = stand.folder("project", &names.map(|name| (name, words.as_bytes())));
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = begun(&new(&stand, &["--hidden", "-m", "x", "--tree", &project]));
    let made = Made { stand, folder, project, change };
    let list = json!([{"old": "caf\u{e9}", "new": "caf\u{e8}"}, {"old": "\u{1f980} crabs\r\n", "new": "\u{1f99e} lobsters\r\nand\r\n"}, {"old": "no end", "new": "an end\n"}, {"old": "lobsters\r\nand", "new": "lobsters\r\nor"}]);
    let now = "na\u{ef}ve caf\u{e8}\r\ntwo \u{1f99e} lobsters\r\nor\r\nan end\n";
    let bad = [list.as_array().unwrap().clone(), vec![json!({"old": "crabs", "new": "x"})]].concat();
    let edits = |path: &str, list: &Value| skep(&["edit-text", path, "--edits", "-", "--change", &made.change, "--tree", &made.project, "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], Some(list.to_string().as_bytes()));
    for path in ["./-n", "./1.0.1.0.9", "it's here/a b.txt"] {
        let stood = head(&made.stand);
        let refused = edits(path, &json!(bad));
        assert!(refused.code == 3 && refused.err.contains("pair 5 of 5: the old words stand 0 times") && head(&made.stand) == stood, "{refused:?}");
        let edited = edits(path, &list);
        assert_eq!((edited.code, made.reads(&made.change, path)), (0, now.to_string()), "{edited:?}");
        assert_eq!(made.on(&made.change, &["diff", path]).code, 0);
    }
    assert!(made.is_whole(&made.change));
}

/// Behind `--` a file is named by its path whatever it is called: like a flag, like a
/// number, or like an address, which without it names another text. So is a folder that is
/// brought in or written to.
#[test]
fn behind_two_dashes_a_file_is_named_whatever_it_is_called() {
    let stand = Stand::new();
    let names = ["-x", "3.14", "1.0.1.0.9", "--json"];
    let folder = stand.folder("-x", &names.map(|name| (name, b"one red door\n".as_slice())));
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = begun(&new(&stand, &["--hidden", "-m", "x", "--tree", &project]));
    let settings = ["--change", &change, "--tree", &project, "--board", &stand.at, "--dir", s(&stand.store)];
    for (n, name) in names.into_iter().enumerate() {
        let now = format!("green {n}");
        let edited = skep(&[&["edit-text", "--old", "red", "--new", &now], &settings[..], &["--", name]].concat(), &[], None);
        assert_eq!(edited.code, 0, "{name}: {edited:?}");
        for verb in ["read-lines", "diff"] {
            let shown = skep(&[&[verb], &settings[..], &["--", name]].concat(), &[], None);
            assert!(shown.code == 0 && shown.out.contains(&format!("one {now} door")), "{verb} {name}: {shown:?}");
        }
    }
    let another = skep(&[&["read-lines"], &settings[..], &["--", "-y"]].concat(), &[], None);
    assert!(another.code == 3 && another.err.contains("-y"), "{another:?}");
    let parent = folder.parent().unwrap();
    stand.folder("-y", &[("3.14", b"alpha\n")]);
    let plan = skep_in(parent, &["import", "--private", "--dry-run", "--board", &stand.at, "--dir", s(&stand.store), "--", "-y"], &[], None);
    assert!(plan.code == 0 && plan.out.contains("3.14"), "{plan:?}");
    for out in ["-out", "3.15"] {
        let written = skep_in(parent, &["export", "--board", &stand.at, "--dir", s(&stand.store), "--", &project, out], &[], None);
        assert!(written.code == 0 && parent.join(out).join("3.14").exists(), "{written:?}");
    }
}

/// A file of which no word is left is shown whole, as it was and as it is.
#[test]
fn a_file_written_all_anew_is_shown_whole() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("c.txt", b"abc")]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = begun(&new(&stand, &["--hidden", "-m", "x", "--tree", &project]));
    let made = Made { stand, folder, project, change };
    assert_eq!(made.edit(&made.change, "c.txt", "abc", "xyz\nuvw").code, 0);
    let shown = made.on(&made.change, &["diff"]);
    assert_eq!((shown.code, changed(&shown.out)), (0, vec!["-abc".to_string(), "+xyz".to_string(), "+uvw".to_string()]), "{shown:?}");
    assert_eq!(made.edit(&made.change, "c.txt", "xyz\nuvw", "").code, 0);
    let gone = made.on(&made.change, &["diff"]);
    assert!(changed(&gone.out) == ["-abc"] && made.reads(&made.change, "c.txt").is_empty(), "{gone:?}");
}

/// Programs that edit one file of one change at one moment lose no edit unsaid: each
/// that ends 0 is in, and where the change is not whole in the end one of them said so.
#[test]
fn edits_of_one_file_at_one_moment_are_none_lost_unsaid() {
    let made = Made::new();
    let pairs = [("red", "blue"), ("grey", "pink"), ("black", "white")];
    for round in 0..4 {
        let change = made.another();
        // In half of them the file has a draft already.
        if round % 2 == 1 {
            assert_eq!(made.edit(&change, "a.txt", "green", "brown").code, 0);
        }
        let begins = Barrier::new(pairs.len());
        let runs: Vec<Run> = std::thread::scope(|scope| {
            let each = pairs.map(|(old, new)| {
                let (begins, made, change) = (&begins, &made, change.as_str());
                scope.spawn(move || {
                    begins.wait();
                    made.edit(change, "a.txt", old, new)
                })
            });
            each.into_iter().map(|run| run.join().unwrap()).collect()
        });
        let now = made.reads(&change, "a.txt");
        for ((_, new), run) in pairs.iter().zip(&runs) {
            assert!(run.code == 0 || run.code == 3, "{run:?}");
            // One that was not made says that nothing of it is there.
            assert_eq!(now.contains(new), !run.out.is_empty(), "{new}: {run:?} {now}");
        }
        assert!(made.is_whole(&change) || runs.iter().any(|run| run.code == 3 && run.err.contains("NOT whole")), "{runs:?}");
        // The lines typed again leave each edit there once, and the change whole.
        for _ in 0..pairs.len() {
            if !made.is_whole(&change) || pairs.iter().any(|(_, new)| !made.reads(&change, "a.txt").contains(new)) {
                pairs.iter().for_each(|(old, new)| drop(made.edit(&change, "a.txt", old, new)));
            }
        }
        let trees = if round % 2 == 1 { A.replace("green", "brown") } else { A.to_string() };
        assert_eq!((made.reads(&change, "a.txt"), made.is_whole(&change)), (pairs.iter().fold(trees, |text, (old, new)| text.replace(old, new)), true));
    }
}

/// Nothing goes into a change that holds something this build does not know: it is
/// refused by what was met, and no draft and no word is written.
#[test]
fn no_edit_goes_into_a_change_that_is_not_known_whole() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.as_str());
    assert_eq!(made.edit(change, "a.txt", "red", "blue").code, 0);
    let draft = made.draft(change, "a.txt");
    let values = stand.asked(|board, token| read(&Reader::new(board, Some(token)), change).unwrap().document().values());
    let put = |at: u64, value: &str| stand.asked(|board, token| asked(board, Some(token), &frames::edit(change, &[frames::minted_atoms(at, 1, &[value.to_string()])], board.health().unwrap().log_position(), None)));
    for (at, other, met) in [
        (1, values[0].replace("\"schema\":1", "\"schema\":7"), "its schema is `7`, and this build knows 1, 2, 3, 4, 5 and 6 alone"),
        (1, values[0].replace("\"title\"", "\"given_up\":true,\"title\""), "it has a member `given_up`"),
        (2, values[1].replace("\"type\":\"file\"", "\"type\":\"removed\""), "it holds a record of the type `removed`"),
        (2, values[1].replace("\"draft\":\"", "\"draft\":\"x"), "its member `draft` has a value of another kind"),
    ] {
        put(at, &other);
        let stood = (head(stand), stand.asked(|board, token| text(board, token, &draft)));
        for run in [made.edit(change, "a.txt", "grey", "pink"), made.edit(change, "src/b.txt", "beta", "x"), made.on(change, &["diff"]), made.on(change, &["read-lines", "a.txt"])] {
            assert!(run.code == 3 && run.out.is_empty() && run.err.contains(met) && run.err.contains("writes nothing in it"), "{met}: {run:?}");
        }
        assert_eq!((head(stand), stand.asked(|board, token| text(board, token, &draft))), stood);
        put(at, &values[at as usize - 1]);
    }
    let edited = made.edit(change, "a.txt", "grey", "pink");
    assert_eq!(edited.code, 0, "{edited:?}");
}

/// An agent's change is its own: its person reads it, and edits nothing in it.
#[test]
fn a_change_is_edited_by_its_maker_and_read_by_who_stands_above() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::common::spawn(&dir.path().join("board"), false);
    let at = crate::common::origin(daemon.port());
    let (owner, agent) = (dir.path().join("owner"), dir.path().join("agent"));
    let board = claimed(&at, &owner, &dir.path().join("anchors"));
    let (payload, _) = agent_keygen(&agent, "scribe");
    let principal = hired(&board, &owner, &payload, &dir.path().join("custody")).facts.principal.to_string();
    let folder = dir.path().join("project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.txt"), A).unwrap();
    let project = publishes(&at, &owner, &[s(&folder)]);
    let by = |store: &Path, who: &str, args: &[&str]| skep(&[args, &["--tree", &project, "--board", &at, "--dir", s(store), "--principal", who]].concat(), &[], None);
    let change = begun(&by(&agent, &principal, &["change", "new", "--hidden", "-m", "x"]));
    let edited = by(&agent, &principal, &["edit-text", "a.txt", "--change", &change, "--old", "red", "--new", "blue"]);
    assert_eq!(edited.code, 0, "{edited:?}");
    let shown = by(&owner, "1", &["diff", "--change", &change]);
    assert!(shown.code == 0 && shown.out.contains("+1\tone blue door"), "{shown:?}");
    let refused = by(&owner, "1", &["edit-text", "a.txt", "--change", &change, "--old", "grey", "--new", "pink"]);
    assert!(refused.code == 3 && refused.err.contains("is no change of yours") && refused.err.contains("Nothing was written."), "{refused:?}");
}
