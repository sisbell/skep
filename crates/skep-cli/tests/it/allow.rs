//! THE TWENTY-NINTH COMMAND through the binary (`skep allow`;
//! SOURCE-CLIENT-1687): THE USAGE FORMS refused before a board is dialed; THE
//! PERSON'S DOOR, checked before anything is read; THE WALK of an owner who was
//! just stopped, over a draft, a file, a folder and a commit, with one value and
//! with twelve of one kind; what is said before the word is typed, and that any
//! other answer writes nothing; THE TAKE-BACK by the line's address and by what
//! holds the value, at a terminal and off one; and that no run shows, prints or
//! writes a word of the value, nor of the key its line is made under.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use skep_client::board::{frames, Answer, Board, Token};

use crate::common::{on_a_terminal_typing, s, shell_word, skep, spawn_tapped, Run};
use crate::merge::Rig as Ground;

const HOME: &str = "1.0.1.0.1";
const T_ALLOW_LINE: &str = "1.1.0.1.0.1.0.3.64";

/// A made token of GitHub's, the `n`th.
fn token(n: usize) -> String {
    ["gh", "p_", &format!("{:0>36}", format!("Qw7{n}x9Zr{n}"))].concat().replace("00", "aB")
}

struct Rig {
    dir: tempfile::TempDir,
    ground: Ground,
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let ground = Ground::new(dir.path());
        Rig { dir, ground }
    }

    fn settings(&self) -> [String; 4] {
        ["--board".into(), self.ground.origin.clone(), "--dir".into(), s(&self.ground.store).into()]
    }

    /// The line that takes back the line at `line`, as each answer gives it.
    fn undoes(&self, line: &str) -> String {
        format!("skep allow --undo {line} {}", self.settings().join(" "))
    }

    /// `skep allow <args>` on pipes.
    fn piped(&self, args: &[&str]) -> Run {
        let settings = self.settings();
        skep(&[&["allow"], args, &settings.each_ref().map(String::as_str)[..]].concat(), &[], None)
    }

    /// `skep <verb> <args>` at a pseudo-terminal, from the folder `cwd`, `typed`
    /// typed at it: the exit code, stdout, and what the terminal showed.
    fn at_a_terminal(&self, cwd: &Path, verb: &str, args: &[&str], typed: &str) -> (i32, String, String) {
        let (out, code) = (self.dir.path().join("stdout"), self.dir.path().join("code"));
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&code);
        let settings = self.settings();
        let words: Vec<String> = args.iter().copied().chain(settings.iter().map(String::as_str)).map(shell_word).collect();
        let command = format!("cd {}; {} {verb} {} > {}; echo $? > {}", shell_word(s(cwd)), shell_word(env!("CARGO_BIN_EXE_skep")), words.join(" "), shell_word(s(&out)), shell_word(s(&code)));
        let seen = on_a_terminal_typing(&command, typed, &code);
        let exit = std::fs::read_to_string(&code).unwrap_or_else(|e| panic!("the run's exit code: {e}: {seen}"));
        (exit.trim().parse().unwrap(), std::fs::read_to_string(&out).unwrap_or_default(), seen)
    }

    fn allow(&self, args: &[&str], typed: &str) -> (i32, String, String) {
        self.at_a_terminal(self.dir.path(), "allow", args, typed)
    }

    fn head(&self) -> u64 {
        self.ground.board.health().unwrap().log_position()
    }

    fn draft(&self, text: &str) -> String {
        let draft = self.ground.draft().to_string();
        let frame = json!({"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": [text], "as_of": self.head()});
        Ground::acked(self.ground.board.op(Some(&self.ground.bare), &frame));
        draft
    }

    /// Every line in the owner's first document: its address and whether it
    /// stands.
    fn lines(&self) -> Vec<(String, bool)> {
        lines(&self.ground.board, &self.ground.bare)
    }

    /// Asserts that no part of a secret stands in what a run said, nor any key of
    /// a line, and that nothing of either was written beside the store.
    fn keeps(&self, said: &str, secrets: &[String]) {
        for secret in secrets {
            for part in [&secret[..], &secret[4..20], &secret[24..]] {
                assert!(!said.contains(part), "a part of a secret is shown: {said}");
            }
        }
        assert!(!said.contains("skep-allow-key-v1:") && !said.contains("fingerprint\":"), "{said}");
    }
}

fn lines(board: &Board, token: &Token) -> Vec<(String, bool)> {
    let links: Vec<String> = (1..100).map(|n| format!("{HOME}.0.2.{n}")).collect();
    let Answer::Document(v) = board.op(Some(token), &frames::read_link(&links)).expect("read") else { panic!("closed") };
    let is_line = |(_, entry): &(&String, &Value)| entry["link"]["slots"][2][0]["start"] == T_ALLOW_LINE;
    links.iter().zip(v["links"].as_array().expect("links")).filter(is_line).map(|(link, entry)| (link.clone(), entry["retracted_at"].is_null())).collect()
}

fn document(out: &str) -> Value {
    assert_eq!(out.lines().count(), 1, "one document: {out}");
    serde_json::from_str(out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

/// EACH FORM IS JUDGED BEFORE A BOARD IS DIALED: no operand, a line with no
/// number, a day that is none or is to come, a flag of another form, `--yes`,
/// an operand with two readings and one that is in a document.
#[test]
fn each_form_is_refused_before_a_board_is_dialed() {
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, tap) = spawn_tapped(&dir.path().join("board"));
    std::fs::write(dir.path().join("1.0.1.0.64"), "x").unwrap();
    let run = |args: &[&str]| crate::common::skep_in(dir.path(), &[&["allow", "--board", &tap.origin, "--dir", s(&dir.path().join("store"))], args].concat(), &[], None);
    for (args, says) in [
        (&[][..], "never the value itself"),
        (&["1.0.1.0.65", "--lines", "x"], "names no lines"),
        (&["1.0.1.0.65", "--lines", "9-3"], "names no lines"),
        (&["1.0.1.0.65", "--dead-since", "yesterday"], "is no day"),
        (&["1.0.1.0.65", "--dead-since", "2999-01-01"], "still to come"),
        (&["1.0.1.0.65", "--dead-since"], "--dead-since"),
        (&["1.0.1.0.65", "--undo", "--dead-since", "2026-01-01"], "two forms"),
        (&["1.0.1.0.65", "--yes"], "`--yes` is not a flag of `allow`"),
        (&["1.0.1.0.64"], "is an address and the name of a file"),
        (&["1.0.1.0.64.0.1.7"], "name the draft, 1.0.1.0.64"),
        (&["1.0.1"], "the address of no document"),
        (&["--undo", "1.0.1.0.1.0.2.3", "--lines", "3"], "names one already"),
    ] {
        let run = run(args);
        assert_eq!((run.code, run.out.as_str()), (2, ""), "{args:?}: {run:?}");
        assert!(run.err.contains(says), "{args:?}: {says}: {}", run.err.lines().next().unwrap_or_default());
    }
    // And the door, ahead of anything read: no terminal, no request.
    let off = run(&["1.0.1.0.65"]);
    assert!(off.code == 3 && off.err.contains("`allow` is a person door and requires a controlling terminal"), "{off:?}");
    assert_eq!(tap.requests(), []);
}

/// THE WALK WITH ONE VALUE, over a draft: what is found is told by its kind and
/// its place; everything that follows is said before the word; any other answer
/// writes nothing; and the line is named, with the command that takes it back.
#[test]
fn an_owner_who_was_stopped_lets_one_value_pass_and_takes_it_back() {
    let rig = Rig::new();
    let secret = [token(1)];
    let draft = rig.draft(&format!("one\ntwo {}\nthree\n", secret[0]));
    let before = rig.head();
    for (typed, says) in [("no\n", "the answer was not `allow`"), ("yes\n", "the answer was not `allow`"), ("\n", "the answer was not `allow`"), ("allow it\n", "the answer was not `allow`")] {
        let (exit, out, seen) = rig.allow(&[&draft], typed);
        assert_eq!((exit, out.as_str(), rig.head()), (3, "", before), "{typed:?}: {seen}");
        assert!(seen.contains(says) && seen.contains("Nothing was written"), "{seen}");
    }
    let (exit, out, seen) = rig.allow(&[&draft], "allow\n");
    assert_eq!(exit, 0, "{seen}");
    let statement = seen.find("Let this one value pass").expect("the question");
    for said in [
        "1. a token of GitHub's",
        &format!("at draft {draft}, line 2, position 9"),
        "every agent of yours, can publish that value for good",
        "It is a public record, signed by you with key",
        "in your document 1.0.1.0.1, and it stands there for good",
        "that you let a value pass",
        "in which private draft of yours the key of its fingerprint stands",
        "Whoever can read that draft can try guesses against it, for good: you, your agents, whoever holds an account above or beneath yours, one that you gave away among them",
        "anything running on the machine this board runs on and whoever runs this board",
        "That stops only what comes after: what was published stays public",
        "once your last one is gone the line lets the value through for good",
        "retire that key, and the value is stopped again until you write another line",
        "If this is a secret that still opens something, answer `no`",
    ] {
        assert!(seen.find(said).is_some_and(|at| at < statement), "said before the word: {said:?}: {seen}");
    }
    let answer = document(&out);
    let line = answer["line"].as_str().expect("a line").to_string();
    assert_eq!((&answer["outcome"], &answer["kind"], &answer["undo"]), (&json!("done"), &json!("a token of GitHub's"), &json!(rig.undoes(&line))));
    assert!(seen.contains(&format!("To take it back: `{}`.", rig.undoes(&line))), "{seen}");
    assert_eq!(rig.lines(), [(line.clone(), true)]);
    // Run again: nothing more is written, and no word is asked for.
    let head = rig.head();
    let (exit, again, seen) = rig.allow(&[&draft], "");
    assert_eq!((exit, &document(&again)["outcome"], rig.head()), (0, &json!("unchanged"), head), "{seen}");
    // Dead since a day: a new line that names the one before it.
    let (exit, out, seen) = rig.allow(&[&draft, "--dead-since", "2026-11-02"], "allow\n");
    let dead = document(&out);
    assert_eq!((exit, dead["replaces"].as_str()), (0, Some(line.as_str())), "{seen}");
    assert!(seen.contains("that the secret is dead, and since when: 2026-11-02") && seen.contains(&format!("takes the place of your line {line}")), "{seen}");
    let line = dead["line"].as_str().expect("a line").to_string();

    // Taken back off a terminal, by what holds it, and by its address after; and by
    // the address of the line it took the place of, which counts no more.
    let undone = rig.piped(&[&draft, "--undo"]);
    assert_eq!(undone.code, 0, "{undone:?}");
    let answer = document(&undone.out);
    assert_eq!((&answer["taken_back"], &answer["stopped"], &answer["kind"], &answer["places"][0]), (&json!(line), &json!(true), &json!("a token of GitHub's"), &json!(format!("draft {draft}, line 2, position 9"))));
    let again = crate::import::typed(dead["undo"].as_str().expect("the line that takes it back"), Path::new("/"), &[]);
    assert_eq!((again.code, &document(&again.out)["outcome"]), (0, &json!("unchanged")), "{again:?}");
    let kept = answer_of(&rig, &draft);
    let (exit, out, _) = rig.allow(&[&draft, "--dead-since", "2026-11-03"], "allow\n");
    let newer = document(&out)["line"].as_str().expect("a line").to_string();
    let by_the_older = rig.piped(&["--undo", &kept]);
    let answer = document(&by_the_older.out);
    assert_eq!((exit, by_the_older.code, &answer["outcome"], &answer["taken_back"], &answer["named"]), (0, 0, &json!("done"), &json!(newer), &json!(kept)), "{by_the_older:?}");
    assert!(by_the_older.err.contains(&format!("The line {kept} counts no more: your line {newer} is the one that counts for its value")), "{}", by_the_older.err);
    assert_eq!(rig.lines().iter().find(|(line, _)| *line == newer), Some(&(newer.clone(), false)));
    let gone = rig.piped(&["--undo", &draft]);
    assert_eq!((gone.code, gone.out.as_str()), (3, ""), "{gone:?}");
    assert!(gone.err.contains("takes the line's own address too") && gone.err.contains("nothing was written"), "{}", gone.err);
    let none = rig.piped(&["--undo", &format!("{HOME}.0.2.1")]);
    assert!(none.code == 3 && none.err.contains("no owner's line stands at"), "{none:?}");
    let nowhere = rig.piped(&["--undo", "1.0.1.0.999"]);
    assert!(nowhere.code == 3 && nowhere.err.contains("check the address") && !nowhere.err.contains("run the same line again"), "{nowhere:?}");
    assert_eq!(rig.lines().iter().filter(|(_, stands)| *stands).count(), 2, "the older ones stand as links and count for nothing");
    for said in [&seen, &undone.err, &undone.out, &gone.err, &again.err, &by_the_older.err] {
        rig.keeps(said, &secret);
    }
}

/// Lets the one value of `draft` pass, and answers the line.
fn answer_of(rig: &Rig, draft: &str) -> String {
    let (exit, out, seen) = rig.allow(&[draft], "allow\n");
    assert_eq!(exit, 0, "{seen}");
    document(&out)["line"].as_str().expect("a line").to_string()
}

/// THE WORDS AROUND EACH VALUE say which it is, before the word is typed, with every
/// value left out of them: two keys of one kind, one of them let pass already; and two
/// that nothing but their place parts, which is said. They stand at the terminal and in
/// no document, and with no terminal nothing of them is said.
#[test]
fn an_owner_is_shown_the_words_around_each_value_and_no_part_of_one() {
    let rig = Rig::new();
    let secrets = [token(41), token(42), token(43)];
    let draft = rig.draft(&format!("Set up.\n\nThe key for the test box, gone on Friday:\n{}\n\nThe shop's, in use: {} # ask Ana\nthe end\n", secrets[0], secrets[1]));
    let shown = ["above | The key for the test box, gone on Friday:", "there | ███ this value ███", "there | The shop's, in use: ███ this value ███ # ask Ana", "below | the end"];
    let (exit, out, seen) = rig.allow(&[&draft], "1\nallow\n");
    assert_eq!(exit, 0, "{seen}");
    let picked = seen.find("Which one may pass?").expect("the question");
    for words in shown {
        assert!(seen.find(words).is_some_and(|at| at < picked), "{words}: {seen}");
        assert!(!out.contains(words.split_once("| ").unwrap().1), "{out}");
    }
    assert!(!seen.contains("LOOK TWICE"), "{seen}");
    rig.keeps(&seen, &secrets);
    // The one alone, and beside the one that passes already.
    let (_, _, alone) = rig.allow(&[&draft, "--lines", "6"], "no\n");
    assert!(alone.contains("finds one value there") && alone.contains(shown[2]), "{alone}");
    let (exit, _, seen) = rig.allow(&[&draft], "2\nallow\n");
    assert!(exit == 0 && seen.contains("let pass already") && seen.contains(shown[0]), "{seen}");
    // Which line to take back is asked by the same list; with no terminal none of it is said.
    let (exit, _, seen) = rig.allow(&[&draft, "--undo"], "no\n");
    assert!(exit == 3 && shown.iter().all(|words| seen.contains(words)), "{seen}");
    let piped = rig.piped(&[&draft, "--undo"]);
    assert!(piped.code == 3 && !piped.err.contains("test box") && !piped.out.contains("test box") && !piped.err.contains("███"), "{piped:?}");
    // Alike but for their place.
    let alike = rig.draft(&format!("key: {}\n\nkey: {}\n", secrets[0], secrets[2]));
    let (_, _, seen) = rig.allow(&[&alike], "no\n");
    assert!(seen.contains("LOOK TWICE: 1 and 2") && seen.contains("line 1, position 6; 2 stands at"), "{seen}");
    let folder = rig.dir.path().join("two");
    std::fs::create_dir(&folder).unwrap();
    for (name, secret) in [("a.txt", &secrets[0]), ("b.txt", &secrets[2])] {
        std::fs::write(folder.join(name), format!("key: {secret}\n")).unwrap();
    }
    let (_, _, seen) = rig.allow(&[s(&folder)], "no\n");
    assert!(seen.contains("LOOK TWICE: 1 and 2 have no words around them that part them") && seen.contains("1 stands at a.txt, line 1; 2 stands at b.txt, line 1"), "{seen}");
    rig.keeps(&seen, &secrets);
}

/// TWO PASSWORDS THAT ARE ONE VALUE to a line: the owner is told, at the list and
/// before the word, that both would pass (PUB-2889, PUB-3017).
#[test]
fn an_owner_is_told_where_another_password_would_pass_too() {
    let rig = Rig::new();
    let address = |rest: &str| ["postgres", "://admin:hunter@20.ab/", rest, "@db.example.net/app"].concat();
    let draft = rig.draft(&format!("The box for tests:\n{}\nThe shop, in use:\n{}\n", address("cd24"), address("zz99Xk")));
    let (_, _, seen) = rig.allow(&[&draft], "no\n");
    let asked = seen.find("Let this one value pass").expect("the question");
    for said in ["finds one value there", "above | The box for tests:", "above | The shop, in use:", "is the same value to it", "But two passwords can be one value to it"] {
        assert!(seen.find(said).is_some_and(|at| at < asked), "{said}: {seen}");
    }
    assert!(["hunter", "cd24", "zz99"].iter().all(|part| !seen.contains(part)), "{seen}");
    let plain = rig.draft("db ").to_string();
    let ends = ["postgres", "://admin:hunter2024@db.example.net/app"].concat();
    let frame = json!({"op": "insert", "doc": plain, "at": {"subspace": "1", "ordinal": "4"}, "values": [ends], "as_of": rig.head()});
    Ground::acked(rig.ground.board.op(Some(&rig.ground.bare), &frame));
    let (_, _, seen) = rig.allow(&[&plain], "no\n");
    assert!(seen.contains("there | db ███ this value ███") && !seen.contains("two passwords"), "{seen}");
}

/// SEVERAL ON ONE LINE are told by where each stands there, from the left, after one
/// of them was let pass as before it; and the one that is picked by that number is
/// the one that passes. What git leaves out of the folder is named, since nobody
/// looked through it; and one that is named by itself is.
#[test]
fn the_number_on_the_list_is_the_value_that_stands_there() {
    let rig = Rig::new();
    let secrets: Vec<String> = (60..64).map(token).collect();
    let folder = rig.dir.path().join("project");
    std::fs::create_dir(&folder).unwrap();
    let row = |of: [usize; 4]| format!("[{}]", of.map(|n| format!("\"{}\"", secrets[n])).join(","));
    std::fs::write(folder.join("conf.json"), format!("{}\n\n{}\n", row([0, 1, 2, 3]), row([3, 2, 1, 0]))).unwrap();
    let pick = |of_the_line: &str, n: usize| {
        let (exit, _, list) = rig.at_a_terminal(&folder, "allow", &["conf.json", "--lines", of_the_line], "no\n");
        assert_eq!(exit, 3, "{list}");
        // The number of the entry whose place on that line says it is the `n`th there.
        let there = format!("at conf.json, line {of_the_line} (number {n} of 4 there, from the left)");
        let before = &list[..list.find(&there).unwrap_or_else(|| panic!("{there}: {list}"))];
        let entry = before.lines().rev().find_map(|line| line.trim().split_once(". a token of GitHub's").map(|(n, _)| n.to_string())).expect("its entry");
        let (exit, out, seen) = rig.at_a_terminal(&folder, "allow", &["conf.json", "--lines", of_the_line], &format!("{entry}\nallow\n"));
        assert_eq!(exit, 0, "{seen}");
        rig.keeps(&seen, &secrets);
        document(&out)["line"].as_str().expect("a line").to_string()
    };
    let passes = |n: usize| {
        let file = folder.join("one.txt");
        std::fs::write(&file, &secrets[n]).unwrap();
        let undone = rig.at_a_terminal(&folder, "allow", &["one.txt"], "no\n").2;
        std::fs::remove_file(&file).unwrap();
        undone.contains("let pass already, by the line")
    };
    pick("1", 1);
    assert_eq!([0, 1, 2, 3].map(passes), [true, false, false, false]);
    pick("1", 3);
    assert_eq!([0, 1, 2, 3].map(passes), [true, false, true, false]);
    pick("3", 1);
    assert_eq!([0, 1, 2, 3].map(passes), [true, false, true, true]);

    std::fs::write(folder.join(".skepignore"), "local.env\n").unwrap();
    std::fs::write(folder.join("conf.json"), "{}\n").unwrap();
    std::fs::write(folder.join("local.env"), format!("K={}\n", secrets[1])).unwrap();
    let (exit, _, none) = rig.at_a_terminal(&folder, "allow", &["."], "");
    assert!(exit == 3 && none.contains("left out, as an import would — local.env: .skepignore:1: local.env") && none.contains("was not looked through"), "{none}");
    let undone = rig.piped(&["--undo", s(&folder)]);
    assert!(undone.code == 3 && undone.err.contains("local.env") && undone.err.contains("was not looked through"), "{undone:?}");
    let (exit, _, found) = rig.at_a_terminal(&folder, "allow", &["local.env"], "no\n");
    assert!(exit == 3 && found.contains("finds one value there"), "{found}");
}

/// TWELVE OF ONE KIND: each is listed once, by every place it stands at; two on
/// one line of a file are told apart; `--lines` leaves the ones that start there;
/// and one line lets one pass. With several let pass and no terminal, none is
/// taken back, each has its own command, and none is `next`.
#[test]
fn twelve_of_one_kind_are_told_apart_and_one_is_picked() {
    let rig = Rig::new();
    let secrets: Vec<String> = (0..12).map(token).collect();
    let folder = rig.dir.path().join("project");
    std::fs::create_dir(&folder).unwrap();
    let rows: Vec<String> = secrets.iter().map(|secret| format!("key = {secret}")).collect();
    std::fs::write(folder.join("keys.txt"), rows.join("\n")).unwrap();
    std::fs::write(folder.join("pair.txt"), format!("{} {}\n{}\n", token(20), token(21), secrets[3])).unwrap();
    let mut secrets = secrets;
    secrets.extend([token(20), token(21)]);

    let (exit, _, seen) = rig.at_a_terminal(&folder, "allow", &["."], "no\n");
    assert_eq!(exit, 3, "{seen}");
    assert!(seen.contains("finds 14 values there") && seen.contains(" 14. a token of GitHub's"), "{seen}");
    let fourth = seen.find("  4. a token of GitHub's").expect("the fourth");
    let its = &seen[fourth..seen[fourth..].find("  5. ").map(|at| fourth + at).expect("the fifth")];
    assert!(its.contains("at keys.txt, line 4") && its.contains("at pair.txt, line 2"), "every place: {its}");
    assert!(seen.contains("(number 1 of 2 there, from the left)") && seen.contains("(number 2 of 2 there, from the left)"), "{seen}");
    let (exit, out, cut) = rig.at_a_terminal(&folder, "allow", &["keys.txt", "--lines", "4-5"], "2\nallow\n");
    assert_eq!(exit, 0, "{cut}");
    assert!(cut.contains("finds 2 values there"), "{cut}");
    assert_eq!(document(&out)["places"], json!(["keys.txt, line 5"]));
    for typed in ["15\nallow\n", "0\nallow\n", "all\nallow\n", "\nallow\n"] {
        let head = rig.head();
        let (exit, out, seen) = rig.at_a_terminal(&folder, "allow", &["keys.txt"], typed);
        assert_eq!((exit, out.as_str(), rig.head()), (3, "", head), "{typed:?}: {seen}");
    }
    std::fs::write(folder.join("big.p12"), [&b"\x30\x82\x0a\x10\x02\x01\x03\x30\x82"[..], &vec![0x41; (1 << 20) + 1]].concat()).unwrap();
    let (exit, _, long) = rig.at_a_terminal(&folder, "allow", &["big.p12"], "allow\n");
    assert!(exit == 3 && long.contains("its end was not seen or it is longer than 1 MiB") && long.contains("Nothing was written"), "{long}");
    let (exit, _, more) = rig.at_a_terminal(&folder, "allow", &["keys.txt"], "1\nallow\n");
    assert_eq!(exit, 0, "{more}");
    assert!(more.contains("let pass already, by the line"), "{more}");
    let several = rig.piped(&["--undo", s(&folder.join("keys.txt"))]);
    assert_eq!(several.code, 3, "{several:?}");
    let answer = document(&several.out);
    assert_eq!((answer["let_pass"].as_array().map(Vec::len), &answer["next"]), (Some(2), &Value::Null), "{answer}");
    assert_eq!(rig.lines().iter().filter(|(_, stands)| *stands).count(), 2, "none was taken back");
    for (line, _) in rig.lines() {
        assert!(several.err.contains(&rig.undoes(&line)) && several.out.contains(&rig.undoes(&line)), "{several:?}");
    }
    let (exit, out, picked) = rig.at_a_terminal(&folder, "allow", &["--undo", "keys.txt"], "2\n");
    assert_eq!((exit, &document(&out)["places"]), (0, &json!([format!("keys.txt, line 5")])), "{picked}");
    assert_eq!(rig.lines().iter().filter(|(_, stands)| *stands).count(), 1);
    for said in [&seen, &cut, &more, &several.err, &several.out, &picked] {
        rig.keeps(said, &secrets);
    }
}

/// A PATH IN A COMMIT is read as git stores it and from the repository's root,
/// whatever the working folder holds by then; and one that the commit does not
/// hold is refused.
#[test]
fn a_path_in_a_commit_is_read_as_git_stores_it() {
    let rig = Rig::new();
    let repo = rig.dir.path().join("repo");
    std::fs::create_dir_all(repo.join("sub")).unwrap();
    let git = |args: &[&str]| {
        let run = Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"]).args(args).current_dir(&repo).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
        assert!(run.status.success(), "{args:?}: {run:?}");
        String::from_utf8(run.stdout).unwrap().trim().to_string()
    };
    git(&["init", "-q"]);
    let secret = [token(30)];
    std::fs::write(repo.join("sub/a.txt"), format!("x\n{}\n", secret[0])).unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "one"]);
    let commit = git(&["rev-parse", "HEAD"]);
    std::fs::write(repo.join("sub/a.txt"), "clean\n").unwrap();
    let (exit, _, clean) = rig.at_a_terminal(&repo, "allow", &["sub/a.txt"], "");
    assert!(exit == 3 && clean.contains("nothing to let pass was found"), "{clean}");
    let (exit, _, none) = rig.at_a_terminal(&repo, "allow", &["a.txt", "--git", "HEAD"], "");
    assert!(exit == 3 && none.contains("holds no `a.txt`"), "{none}");
    let (exit, out, seen) = rig.at_a_terminal(&repo.join("sub"), "allow", &["sub/a.txt", "--git", "HEAD"], "allow\n");
    assert_eq!(exit, 0, "{seen}");
    assert_eq!(document(&out)["places"], json!([format!("sub/a.txt, line 2, at commit {commit}")]));
    rig.keeps(&seen, &secret);
}

/// A PRIVATE IMPORT AND ITS PLAN say what a line lets pass, by the line; and say
/// that none was found only where that is so.
#[test]
fn an_import_and_its_plan_say_what_is_let_pass() {
    let rig = Rig::new();
    let folder = rig.dir.path().join("project");
    std::fs::create_dir(&folder).unwrap();
    let secret = [token(40)];
    std::fs::write(folder.join("a.txt"), format!("one {}\n", secret[0])).unwrap();
    let settings = rig.settings();
    let import = |extra: &[&str]| skep(&[&["import", s(&folder), "--private"], extra, &settings.each_ref().map(String::as_str)[..]].concat(), &crate::import::NO_GIT_SETTINGS, None);
    let stopped = import(&["--dry-run", "--json"]);
    let plan = document(&stopped.out);
    assert_eq!((plan["matches"].as_array().map(Vec::len), plan["let_pass"].as_array().map(Vec::len)), (Some(1), Some(0)));
    let (exit, out, seen) = rig.allow(&[s(&folder.join("a.txt"))], "allow\n");
    assert_eq!(exit, 0, "{seen}");
    let line = document(&out)["line"].clone();
    let plan = document(&import(&["--dry-run", "--json"]).out);
    assert_eq!((&plan["matches"], &plan["let_pass"]), (&json!([]), &json!([{"path": "a.txt", "line": 1, "commit": null, "kind": "a token of GitHub's", "by": line}])));
    assert!(!plan["said"].to_string().to_lowercase().contains("was found: "), "{}", plan["said"]);
    let landed = import(&[]);
    assert_eq!(landed.code, 0, "{landed:?}");
    let named = format!("a.txt, line 1: a token of GitHub's, let pass by the owner's line {}", line.as_str().unwrap());
    assert_eq!(landed.err.matches(&named).count(), 2, "ahead of the act, and in its answer: {}", landed.err);
    assert!(landed.err.contains("this import gives it to nobody but whoever can read the tree") && !landed.err.contains("goes out all the same"), "a private one publishes nothing: {}", landed.err);
    let looked = import(&["--dry-run"]);
    assert_eq!([&looked.out, &looked.err].map(|said| said.matches(&named).count()).iter().sum::<usize>(), 1, "and a plan says it once: {looked:?}");
    for said in [&stopped.err, &stopped.out, &landed.err, &plan.to_string()] {
        rig.keeps(said, &secret);
    }
}

/// THE POLICY: a file with a value let pass is published, and the line is named
/// before the yes and in the answer; stopped, its owner is told how; and where
/// the same words stand published already that is said, and that their secret is
/// to be made useless first.
#[test]
fn a_policy_says_what_is_let_pass_before_the_yes_and_after() {
    let rig = Rig::new();
    let secret = [token(50)];
    let file: PathBuf = rig.dir.path().join("policy.json");
    let digits = |text: &str| skep_registry::Digits::new(text).unwrap();
    let policy = skep_registry::encode_policy(&skep_registry::AdmissionPolicy {
        admission: skep_registry::Admission::Open,
        approval: "officer".into(),
        intake: Vec::new(),
        intake_rate: digits("60"),
        intake_window: digits("3600"),
        intake_per_device: digits("3"),
        collection_interval: digits("1209600"),
        stale_request_interval: digits("2592000"),
        transcription_interval: digits("3600"),
        contact: format!("registrar {}", secret[0]),
        sponsors: None,
        grounds: vec!["One.".into()],
    });
    std::fs::write(&file, policy).unwrap();
    let cwd = rig.dir.path().to_path_buf();
    let set = |typed: &str| rig.at_a_terminal(&cwd, "set-policy", &[s(&file)], typed);
    let (exit, _, stopped) = set("publish\n");
    assert!(exit == 3 && stopped.contains("nothing was published: the check for secrets found one in it") && stopped.contains(&format!("by `skep allow {}`", s(&file))), "{stopped}");
    let (exit, out, seen) = rig.allow(&[s(&file)], "allow\n");
    assert_eq!(exit, 0, "{seen}");
    let line = document(&out)["line"].as_str().unwrap().to_string();
    let named = format!("a token of GitHub's, let pass by the owner's line {line}");
    let (exit, out, seen) = set("publish\n");
    assert_eq!((exit, out.as_str()), (0, "policy 1.0.1.0.5.1\n"), "{seen}");
    let yes = seen.find("type `publish`").expect("the question");
    assert!(seen.find(&named).is_some_and(|at| at < yes) && seen.rfind(&named).is_some_and(|at| at > yes), "before the yes and after: {seen}");
    assert_eq!(rig.piped(&["--undo", &line]).code, 0);
    let (exit, _, again) = set("publish\n");
    assert!(exit == 3 && again.contains("the same words are public already, at 1.0.1.0.5.1") && again.contains("that it is public already"), "{again}");
    assert!(again.find("1. make the secret useless").is_some(), "{again}");
    for said in [&stopped, &seen, &again] {
        rig.keeps(said, &secret);
    }
}
