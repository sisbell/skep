//! WHAT IS SAID BEFORE A CHANGE IS HANDED IN, by the thirty-fifth command (`skep seal
//! --dry-run`, SOURCE-CLIENT-1144, SOURCE-CLIENT-1235; the act itself is `handing_in`'s): WHAT WOULD GO OUT, held to git's own
//! comparison, with the board and the folder as they were; A SECRET in a new word, in
//! the title and in the summary, named and never spelled; WHAT SPEAKS AGAINST A SEAL,
//! each case and none of them; WHAT A SEAL WOULD REFUSE, each by its cause; and THE
//! DIGEST, which moves with what would go public and with nothing else.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use serde_json::{json, Value};
use skep_client::board::frames;
use skep_client::board::Token;
use skep_client::change::document::File;
use skep_client::change::{read, works_on};
use skep_client::tree::read::Reader;

use crate::change::{asked, begun, head, later_state, lines_of, new, publishes};
use crate::common::{s, skep, skep_in, skep_stdout_closed, Passing, Run};
use crate::import::{a_token, committed, document_of, op_of, typed, Stand};

pub const A: &str = "one red door\ntwo grey walls\nthree green trees\nfour black cats\nfive white clouds\n";
pub const B: &str = "alpha\nbeta\ngamma\n";
const FILES: [(&str, &[u8]); 4] = [("a.txt", A.as_bytes()), ("src/b.txt", B.as_bytes()), ("src/c.txt", b"first\nsecond\nthird\n"), ("logo.png", b"\x89PNG\0\0")];

/// A project of [`FILES`], its folder in a change of it, and the change.
pub struct Made {
    pub stand: Stand,
    pub folder: PathBuf,
    pub project: String,
    pub change: String,
}

impl Made {
    pub fn new() -> Made {
        Made::over(Stand::new())
    }

    /// The same on the board of `stand`.
    pub fn over(stand: Stand) -> Made {
        let folder = stand.folder("project", &FILES);
        let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
        let change = begun(&new(&stand, &["--hidden", "-m", "Mend the door", "--tree", &project]));
        let made = Made { stand, folder, project, change };
        assert_eq!(made.here(&["export", "--change", &made.change]).code, 0);
        made
    }

    pub fn here(&self, args: &[&str]) -> Run {
        skep_in(&self.folder, &[args, &["--dir", s(&self.stand.store)]].concat(), &[], None)
    }

    /// Runs a line outside of any folder, on `change`.
    pub fn on(&self, change: &str, args: &[&str]) -> Run {
        skep(&[args, &["--change", change, "--board", &self.stand.at, "--dir", s(&self.stand.store)]].concat(), &[], None)
    }

    #[track_caller]
    pub fn edit(&self, path: &str, old: &str, new: &str) {
        let run = self.on(&self.change, &["edit-text", path, "--old", old, "--new", new]);
        assert_eq!(run.code, 0, "{run:?}");
    }

    fn seal(&self) -> Run {
        self.here(&["seal", "--dry-run", "-m", "It stuck in winter."])
    }

    #[track_caller]
    fn told(&self) -> Value {
        document_of(&self.here(&["seal", "--dry-run", "-m", "It stuck in winter.", "--json"]))
    }

    #[track_caller]
    fn digest(&self) -> String {
        self.told()["digest"].as_str().expect("a digest").to_string()
    }

    /// Every file and folder of the project's folder with its bytes and its times.
    fn seen(&self) -> Vec<(PathBuf, SystemTime, u32, Vec<u8>)> {
        fn walk(at: &Path, seen: &mut Vec<(PathBuf, SystemTime, u32, Vec<u8>)>) {
            let kept = fs::symlink_metadata(at).unwrap();
            seen.push((at.to_path_buf(), kept.modified().unwrap(), kept.permissions().mode(), fs::read(at).unwrap_or_default()));
            for entry in fs::read_dir(at).into_iter().flatten() {
                walk(&entry.unwrap().path(), seen);
            }
        }
        let mut seen = Vec::new();
        walk(&self.folder, &mut seen);
        seen.sort();
        seen
    }
}

/// What speaks against a seal by a statement, a line each.
fn against(run: &Run) -> Vec<String> {
    let (_, last) = run.out.split_once("\nWhat speaks against a seal now:\n").unwrap_or_else(|| panic!("{run:?}"));
    last.lines().map(|line| line.strip_prefix("  - ").unwrap_or_else(|| panic!("{line}")).to_string()).collect()
}

/// The lines that git counts as come and as gone between two texts.
pub fn gits(dir: &Path, before: &str, after: &str) -> (u64, u64) {
    fs::write(dir.join("before"), before).unwrap();
    fs::write(dir.join("after"), after).unwrap();
    let out = Command::new("git").args(["diff", "--no-index", "--numstat", "before", "after"]).current_dir(dir).output().unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    let mut figures = out.split('\t').map(|figure| figure.parse().unwrap_or_default());
    (figures.next().unwrap_or_default(), figures.next().unwrap_or_default())
}

/// The statement gives all that would go out, each file with the lines that git counts,
/// a moved one among them; twice the same; and neither the board nor the folder has
/// anything of it.
#[test]
fn what_would_go_out_is_shown_as_git_has_it_and_nothing_is_written() {
    let made = Made::new();
    let stand = &made.stand;
    made.edit("a.txt", "one red door\ntwo grey walls\n", "two grey walls\none red door\n");
    made.edit("a.txt", "four black cats\n", "");
    made.edit("src/b.txt", "beta\n", "beta\nand more\nand yet more\n");
    // Edited and put back: nothing of it goes out.
    made.edit("src/c.txt", "second", "2nd");
    made.edit("src/c.txt", "2nd", "second");
    assert_eq!(made.here(&["export"]).code, 0);
    let state = stand.asked(|board, token| Reader::new(board, Some(token)).current(&made.project).unwrap().acted.snapshot);

    let (stood, seen) = (head(stand), made.seen());
    let run = made.seal();
    let again = made.on(&made.change, &["seal", "--dry-run", "-m", "It stuck in winter."]);
    let (one, two) = (made.told(), made.told());
    assert_eq!((head(stand), made.seen()), (stood, seen), "nothing is written");
    assert_eq!((run.code, again.code, run.err.as_str()), (0, 0, ""), "{run:?} {again:?}");
    let lines = run.lines();
    for line in [
        "  account:  1.0.1, principal 1, whose name it would bear".to_string(),
        "  title:    Mend the door".to_string(),
        "  summary:  It stuck in winter.".to_string(),
        format!("  project:  project, {}", made.project),
        format!("  over:     the state {state}"),
        "  2 files:".to_string(),
        "    a.txt: 1 line comes in, 2 out, 1 of them moves".to_string(),
        "    src/b.txt: 2 lines come in, 0 out, none moves".to_string(),
        "Edited in the change, and reading as the state beneath has it, so nothing of it goes out: src/c.txt.".to_string(),
    ] {
        assert!(lines.contains(&line.as_str()), "`{line}`: {}", run.out);
    }
    for words in ["readable by everybody who can reach this board, with an account or with none, for good, in one publication", "none of the kinds of secret that skep looks for was found", "for no issue", "a link on the old does not lead there", &format!("What each of them changes, line by line: `skep diff --change {} ", made.change)] {
        assert!(run.out.contains(words), "`{words}`: {}", run.out);
    }
    // No act that this build lacks is named by a line.
    for lacks in ["skep land", "skep change update", "skep change list", "give-up", "revert", "skep judge", "skep send-back"] {
        assert!(!run.out.contains(lacks), "{lacks}: {}", run.out);
    }
    for (file, before) in one["files"].as_array().unwrap().iter().zip([A, B]) {
        let now = fs::read_to_string(made.folder.join(file["path"].as_str().unwrap())).unwrap();
        assert_eq!((file["lines"]["in"].as_u64().unwrap(), file["lines"]["out"].as_u64().unwrap()), gits(stand.dir.path(), before, &now), "{file}");
    }
    assert_eq!((&one["outcome"], &one["ending"], &one["publications"], &one["files"][0]["lines"]["moved"], &one["as_beneath"]), (&json!("foreseen"), &json!("done"), &json!(1), &json!(1), &json!(["src/c.txt"])), "{one}");
    assert_eq!((&one["title"], &one["summary"], &one["state"]["address"], &one["account"]), (&json!("Mend the door"), &json!("It stuck in winter."), &json!(state), &json!("1.0.1")));
    assert_eq!(one["digest"], two["digest"]);
    assert!(run.out.contains(&format!("The digest of this statement: {}.", one["digest"].as_str().unwrap())) && again.out.contains(one["digest"].as_str().unwrap()), "by the folder's change and by its name");
    // With nothing beside it in the folder, two things alone speak against it.
    let said = against(&run);
    assert!(said.len() == 2 && said[0].starts_with("This build lands no change, so nobody can let this one in with it yet. And any other change of the project that lands first") && said[1].starts_with("skep itself ran nothing over it"), "{said:?}");
    assert!(against(&again).last().unwrap().starts_with("No folder was looked at"), "{again:?}");
    // A statement that nobody reads whole is none.
    let closed = skep_stdout_closed(&["seal", "--dry-run", "-m", "x", "--change", &made.change, "--board", &stand.at, "--dir", s(&stand.store)], b"");
    assert_eq!(closed.code, 3, "{closed:?}");
}

/// A line that is wrong is told so before a board is asked, and hands nothing in.
#[test]
fn a_wrong_line_is_told_so_and_nothing_is_written() {
    let made = Made::new();
    let stood = head(&made.stand);
    for (args, words) in [
        (&["seal", "--dry-run"][..], "a summary is required, by `-m`"),
        (&["seal", "--dry-run", "-m", " \n"], "the summary is empty"),
        (&["seal", "--dry-run", "-m", "a\u{1b}[2J"], "holds a control"),
        (&["seal", "--dry-run", "-m", &"x".repeat(16 * 1024 + 1)], "longer than 16384 bytes"),
        (&["seal", "--dry-run", "-m", "x", "--change", "door"], "is no change's address"),
        (&["seal", "-m", "x", "--yes"], "it names the statement that it answers, as `--yes=<digest>`"),
        (&["seal", "--dry-run", "-m", "x", "--yes=ab"], "--dry-run"),
    ] {
        let run = made.here(args);
        assert!(run.code == 2 && run.out.is_empty() && run.err.contains(words), "`{words}`: {run:?}");
    }
    let nowhere = skep(&["seal", "--dry-run", "-m", "x", "--tree", &made.project, "--board", &made.stand.at, "--dir", s(&made.stand.store)], &[], None);
    assert!(nowhere.code == 2 && nowhere.err.contains("no change is named, and what is sealed is one"), "{nowhere:?}");
    assert_eq!(head(&made.stand), stood);
    // A summary of several lines stands under itself.
    made.edit("a.txt", "red", "blue");
    let run = made.here(&["seal", "--dry-run", "-m", "One line.\n\nAnd another."]);
    assert!(run.out.contains("  summary:  One line.\n            \n            And another.\n"), "{run:?}");
}

/// A key in a new word, in the title and in the summary is named by its kind and its
/// place, in words and as a document, and spelled nowhere; the statement says that a seal
/// would refuse, and has no digest.
#[test]
fn a_secret_in_a_word_the_title_or_the_summary_is_named_and_never_spelled() {
    let made = Made::new();
    let token = a_token();
    made.edit("a.txt", "three green trees", &format!("three {token} trees"));
    let titled = begun(&new(&made.stand, &["--hidden", "-m", &format!("Mend {token}"), "--tree", &made.project]));
    assert_eq!(made.on(&titled, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]).code, 0);
    let clean = begun(&new(&made.stand, &["--hidden", "-m", "Mend", "--tree", &made.project]));
    assert_eq!(made.on(&clean, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]).code, 0);
    let summary = format!("It stuck.\nThe key is {token}");
    let stood = head(&made.stand);
    let out = "(not spelled here, since what looks like a secret stands in it)";
    for (change, summary, place, unspelled, act) in [
        (&made.change, "x", "a.txt, line 3", None, "skep edit-text <path> --change"),
        (&titled, "x", "the title", Some(format!("  title:    {out}")), "begin another change by `skep change new`"),
        (&clean, summary.as_str(), "the summary, line 2", Some(format!("  summary:  {out}")), "give another summary by `-m`"),
    ] {
        let run = made.on(change, &["seal", "--dry-run", "-m", summary]);
        let line = format!("  {place}: a token of GitHub's");
        assert!(run.code == 3 && run.lines().contains(&line.as_str()), "{place}: {run:?}");
        assert!(run.out.contains("`skep seal` would refuse this: the check for secrets found one in it. Nothing of it was published.") && run.out.contains("It has no digest") && run.out.contains(act), "{place}: {}", run.out);
        assert!(run.err.contains("a seal would refuse the change") && run.err.contains("Nothing was written."), "{}", run.err);
        assert_eq!(unspelled.as_ref().is_some_and(|line| run.lines().contains(&line.as_str())), unspelled.is_some(), "{}", run.out);
        let json = made.on(change, &["seal", "--dry-run", "-m", summary, "--json"]);
        let document = document_of(&json);
        assert_eq!((json.code, &document["digest"], &document["outcome"], &document["checked"]["matches"]), (3, &Value::Null, &json!("secret"), &json!([{"kind": "a token of GitHub's", "place": place}])), "{document}");
        for said in [&run.out, &run.err, &json.out, &json.err] {
            assert!(!said.contains(&token) && !said.contains(&token[6..20]), "{place}: {said}");
        }
    }
    assert_eq!(head(&made.stand), stood);
    // Taken out of the file again it stops nothing.
    made.edit("a.txt", &token, "green");
    made.edit("a.txt", "red", "blue");
    assert_eq!(made.seal().code, 0);
}

/// Two ways in which the folder is not what goes out are told apart, both on one file
/// too; the line that is given brings the folder level, and none of it moves the digest.
#[test]
fn what_the_folder_holds_otherwise_is_told_apart_and_moves_no_digest() {
    let made = Made::new();
    let at = |path: &str| made.folder.join(path);
    made.edit("a.txt", "red", "blue");
    assert_eq!(made.here(&["export"]).code, 0);
    let digest = made.digest();
    assert_eq!(against(&made.seal()).len(), 2);

    // By hand alone: in a file that the change edits, and in others.
    fs::write(at("a.txt"), format!("{}mine\n", A.replace("red", "blue"))).unwrap();
    fs::write(at("src/b.txt"), "mine\n").unwrap();
    fs::remove_file(at("src/c.txt")).unwrap();
    fs::write(at("new.txt"), "new\n").unwrap();
    let run = made.seal();
    let said = against(&run);
    assert!(run.code == 0 && said.len() == 4 && said[3] == "Edited by hand in this folder, and not so in the change, so it would not go out: a.txt, src/b.txt. Words are put into the change by `skep edit-text`.", "{said:?}");
    assert!(said[2].starts_with("Deleted by hand in this folder, and not taken out in the change, so the project would keep it: src/c.txt. `skep rm <path> --change ") && said[2].contains("only once that is taken back"), "{said:?}");
    assert!(run.out.contains("Files that are new in this folder were not looked for, and none is in the change") && !run.out.contains("new.txt"), "{}", run.out);
    assert_eq!(made.digest(), digest);

    // The change goes on behind it, in another file and in the same one.
    made.edit("src/b.txt", "beta", "BETA");
    made.edit("a.txt", "grey", "pink");
    let moved = made.digest();
    assert_ne!(moved, digest);
    let run = made.seal();
    let said = against(&run);
    assert!(said.len() == 5 && said[2].contains("would keep it: src/c.txt.") && said[3].contains("go out: a.txt, src/b.txt.") && said[4].starts_with("Edited in the change since skep last wrote it into this folder, so what was tested here is not what goes out: a.txt, src/b.txt. `skep export --change "), "{said:?}");
    let told = made.told();
    assert_eq!((&told["folder"]["behind_the_change"], &told["folder"]["edited_by_hand"][2]), (&json!(["a.txt", "src/b.txt"]), &json!({"path": "src/c.txt", "is": "taken_away"})), "{told}");
    // From beneath the root the paths are as they are typed there.
    let beneath = skep_in(&at("src"), &["seal", "--dry-run", "-m", "x", "--dir", s(&made.stand.store)], &[], None);
    assert!(against(&beneath)[4].contains("goes out: ../a.txt, b.txt."), "{beneath:?}");

    let level = lines_of(&said[4]).remove(0);
    assert_eq!(told["folder"]["level"], json!(level));
    assert_eq!(typed(&level, &made.folder, &[]).code, 0, "{level}");
    let run = made.seal();
    assert!(!run.out.contains("since skep last wrote it") && fs::read_to_string(at("a.txt")).unwrap() == A.replace("red", "blue").replace("grey", "pink"), "{run:?}");
    assert_eq!(made.digest(), moved, "brought level");

    // The same words by hand as in the change are neither.
    made.edit("src/b.txt", "gamma", "GAMMA");
    fs::write(at("src/b.txt"), "alpha\nBETA\nGAMMA\n").unwrap();
    fs::write(at("src/c.txt"), "first\nsecond\nthird\n").unwrap();
    assert_eq!(against(&made.seal()).len(), 2);
}

/// A folder that shows the project without the change, or another change, is said to: what
/// was tested there is not what goes out. Only a line that works there is given for it.
#[test]
fn a_folder_that_is_not_in_the_change_is_said_to_be_behind_it() {
    let made = Made::new();
    let stand = &made.stand;
    made.edit("a.txt", "red", "blue");
    let other = stand.dir.path().join("other");
    assert_eq!(stand.export(&[&made.project, s(&other)]).code, 0);
    let seal = |at: &Path| skep_in(at, &["seal", "--dry-run", "-m", "x", "--change", &made.change, "--dir", s(&stand.store)], &[], None);
    let said = against(&seal(&other));
    assert!(said.len() == 3 && said[2].contains("is not what goes out: a.txt."), "{said:?}");
    let second = begun(&new(stand, &["--hidden", "-m", "x", "--tree", &made.project]));
    assert_eq!(skep_in(&other, &["export", "--change", &second, "--dir", s(&stand.store)], &[], None).code, 0);
    let said = against(&seal(&other));
    assert!(said[2] == format!("This folder shows another change, {second}. So what was tested here is not what goes out.") && said[3].contains(&format!("This folder is in the change {second}, and a folder is in one change: write the project into a new one")), "{said:?}");
}

/// A later state of the project is said first of all that speaks against a seal, and
/// moves no digest; an edit and another summary each do, and what is taken back brings the
/// first one back.
#[test]
fn the_digest_moves_with_what_would_go_public_and_with_nothing_else() {
    let made = Made::new();
    made.edit("a.txt", "red", "blue");
    let first = made.digest();
    assert_eq!(made.digest(), first);
    let other = document_of(&made.here(&["seal", "--dry-run", "-m", "Another.", "--json"]));
    assert_ne!(other["digest"], json!(first));
    made.edit("src/b.txt", "beta", "BETA");
    let second = made.digest();
    assert_ne!(second, first);
    // Typed again to the same end.
    made.edit("a.txt", "blue", "green and blue");
    made.edit("a.txt", "green and blue", "blue");
    assert_eq!(made.digest(), second);
    let (_, later) = made.stand.asked(|board, token| later_state(&made.stand.store, board, token, &made.project, None));
    let run = made.seal();
    let said = against(&run);
    assert!(run.code == 0 && said[0].starts_with(&format!("The project has a later state by now, {later}.")) && said[0].contains("sealed as it is, could not land"), "{said:?}");
    assert_eq!(made.digest(), second);
}

/// What a seal would refuse is refused by its cause, exit 3, with the board as it was.
#[test]
fn what_a_seal_would_refuse_is_refused_and_named() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.as_str());
    let refused = |change: &str, is: &[&str]| {
        let stood = head(stand);
        let run = made.on(change, &["seal", "--dry-run", "-m", "x"]);
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains("Nothing was written."), "{run:?}");
        for words in is {
            assert!(run.err.contains(words), "`{words}`: {}", run.err);
        }
        assert_eq!(head(stand), stood);
        run
    };
    refused(change, &["since there is nothing in it: it edits no file"]);
    made.edit("a.txt", "red", "blue");
    made.edit("a.txt", "blue", "red");
    refused(change, &["there is nothing in it: each file that was edited in it reads as the state beneath has it, a.txt"]);
    refused("1.0.7.0.64", &["is no change of yours: it stands under the account 1.0.7, and this line is typed as 1.0.1"]);
    refused("1.0.1.0.9999", &["nothing stands at 1.0.1.0.9999"]);

    // An edit whose last write is cut off.
    let mut met = 0;
    stand.under(move |_, body| {
        met += usize::from(["insert", "edit", "set_arrangement"].contains(&op_of(body).as_str()));
        if met < 3 { Passing::On } else { Passing::Lost }
    });
    assert_ne!(made.on(change, &["edit-text", "a.txt", "--old", "grey", "--new", "pink"]).code, 0);
    stand.under(|_, _| Passing::On);
    refused(change, &["a seal takes no change that is not whole", "NOT whole", "in a.txt (written at position "]);
    made.edit("a.txt", "grey", "pink");
    assert_eq!(made.seal().code, 0);

    let (board, token) = stand.past_the_door();
    let kept = |change: &str| read(&Reader::new(&board, Some(&token)), change).unwrap();
    let now = || board.health().unwrap().log_position();
    let put = |change: &str, value: &str| drop(asked(&board, Some(&token), &frames::edit(change, &[frames::minted_atoms(1, 1, &[value.to_string()])], now(), None)));
    let head_of = kept(change).document().values().remove(0);

    // Something of a later build's.
    put(change, &head_of.replace("\"schema\":1", "\"schema\":5"));
    refused(change, &["is not one that this build of skep knows whole", "its schema is `5`"]);
    put(change, &head_of);

    // Words of a private draft that is none of the change's.
    let quoting = begun(&new(stand, &["--hidden", "-m", "x", "--tree", &made.project]));
    assert_eq!(made.on(&quoting, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]).code, 0);
    let own = kept(&quoting).document().files[0].clone();
    let private = asked(&board, Some(&token), &frames::create_document("1.0.1", false, None))["addr"].as_str().unwrap().to_string();
    asked(&board, Some(&token), &frames::insert_values(&private, 1, &[frames::Content::Text("mine alone\n")], now(), None));
    let at = asked(&board, Some(&token), &frames::copy(&own.draft, 1, &[(&private, 1, 11)], now(), None))["at"].as_u64().unwrap();
    kept(&quoting).enter(&board, &token, &[File { position: at, ..own }]).unwrap();
    let run = refused(&quoting, &["would put out words of a document that is not public", &format!("a.txt holds words of {private}")]);
    assert!(!run.err.contains("mine alone"), "{run:?}");

    // A project that has come to follow a branch.
    let repository = stand.folder("repository", &[("a.txt", A.as_bytes())]);
    committed(&repository);
    let follows = publishes(&stand.at, &stand.store, &[s(&repository), "--git", "main"]);
    let state = stand.asked(|board, token| Reader::new(board, Some(token)).current(&follows).unwrap().acted.snapshot);
    let moved = begun(&new(stand, &["--hidden", "-m", "x", "--tree", &made.project]));
    of_another_project(&board, &token, &kept(&moved), &state, &follows, &put);
    assert_eq!(made.on(&moved, &["edit-text", "a.txt", "--old", "red", "--new", "blue"]).code, 0);
    refused(&moved, &["has come to follow the branch refs/heads/main of a git repository"]);
}

/// Makes of `kept` a change of the project `tree`, over its state `state`: no command
/// begins one on a project that follows a branch, and one that was begun before stands on.
fn of_another_project(board: &skep_client::board::Board, token: &Token, kept: &skep_client::change::Kept, state: &str, tree: &str, put: &dyn Fn(&str, &str)) {
    put(kept.address(), &kept.document().values().remove(0).replace(&kept.document().state, state));
    let staging = kept.document().title.document().unwrap();
    asked(board, Some(token), &works_on(&staging, kept.address(), tree, None).unwrap().frame);
}

/// A change with more new words than one publication takes is refused by that.
#[test]
fn a_change_that_needs_more_than_one_publication_is_refused() {
    let made = Made::new();
    let line = "a line of new words, sixty-four bytes long with its line end..\n\n";
    assert_eq!(line.len(), 64);
    let words = line.repeat((1 << 18) / 64);
    let list = made.stand.dir.path().join("edits.json");
    let mark = |n: u64| format!("<<{n}>>\n");
    for n in 0..5 {
        let old = if n == 0 { "gamma\n".to_string() } else { mark(n) };
        let new = format!("{}{}", &words[..words.len() - 64], mark(n + 1));
        fs::write(&list, json!([{"old": old, "new": new}]).to_string()).unwrap();
        let run = made.on(&made.change, &["edit-text", "src/b.txt", "--edits", s(&list)]);
        assert_eq!(run.code, 0, "{}", &run.err[..run.err.len().min(600)]);
        let run = made.seal();
        assert_eq!(run.code, if n < 4 { 0 } else { 3 }, "{n}: {}", run.err);
        if n == 4 {
            assert!(run.err.contains("needs more than one publication, and a seal in several is not built yet") && run.err.contains("one publication takes 1048576"), "{}", run.err);
        }
    }
    // What the statement says will fit does fit: the largest that does is handed in. The
    // words that are public by then count no more, so what was too much goes by a further
    // seal.
    let edit = |old: String, new: String| {
        fs::write(&list, json!([{"old": old, "new": new}]).to_string()).unwrap();
        let run = made.on(&made.change, &["edit-text", "src/b.txt", "--edits", s(&list)]);
        assert_eq!(run.code, 0, "{}", &run.err[..run.err.len().min(600)]);
    };
    let last = format!("{}{}", &words[..words.len() - 64], mark(5));
    edit(last.clone(), mark(4));
    for back in [false, true] {
        if back {
            edit(mark(4), last.clone());
        }
        // A megabyte can take the board longer than the line waits: then it says that this
        // is not known, and the same line goes on, and never makes a second seal.
        let yes = format!("--yes={}", made.digest());
        let line = || made.here(&["seal", "-m", "It stuck in winter.", &yes]);
        let mut handed_in = line();
        for _ in 0..5 {
            if handed_in.code == 3 {
                handed_in = line();
            }
        }
        assert!(handed_in.code == 0 && handed_in.out.trim_end().ends_with(if back { ".2" } else { ".1" }), "{handed_in:?}");
    }
}
