//! WHICH CHANGE A LANDING BROUGHT IN, through the binary: an edit that met lines of a change
//! which somebody else landed is shown with that change and its maker (CHANGE-SETS-1063), and
//! the link that says which seal landed counts only where the landing's signature covers it
//! (CHANGE-SETS-1395), for `skep change update`, `skep change show` and `skep to-git` alike.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use serde_json::{json, Value};
use skep_client::board::frames::T_SEALED_FOR;
use skep_client::tree::read::Reader;

use crate::change::{asked, begun, publishes};
use crate::common::{s, skep, skep_in, Passing, Run};
use crate::handing_in::sealed_at;
use crate::import::{committed, document_of, git, typed, Stand, NO_GIT_SETTINGS};
use crate::judging::{agent, Agent};
use crate::landed::{lands, lands_with};
use crate::showing::{as_a_guest, causes, Hand};

const A: &str = "one red door\ntwo grey walls\nthree\nfour\n";

/// A project of two files that came from a commit, with its repository.
struct Bench {
    stand: Stand,
    repo: std::path::PathBuf,
    project: String,
}

impl Bench {
    fn new() -> Bench {
        let stand = Stand::new();
        let repo = stand.folder("repo", &[("a.txt", A.as_bytes()), ("b.txt", b"alpha\nbeta\n")]);
        let first = committed(&repo);
        git(&repo, &["config", "user.name", "The Owner"]);
        git(&repo, &["config", "user.email", "owner@example.invalid"]);
        let project = publishes(&stand.at, &stand.store, &[s(&repo), "--git", &first]);
        git(&repo, &["branch", "landings", &first]);
        Bench { stand, repo, project }
    }

    /// Runs a line as `by`, as the project's owner where that is `None`.
    fn on(&self, by: Option<&Agent>, args: &[&str]) -> Run {
        match by {
            Some(agent) => agent.runs(&self.stand, args),
            None => skep(&[args, &["--board", &self.stand.at, "--dir", s(&self.stand.store)]].concat(), &[], None),
        }
    }

    #[track_caller]
    fn begins(&self, by: Option<&Agent>, title: &str, path: &str, old: &str, new: &str) -> String {
        let change = begun(&self.on(by, &["change", "new", "--hidden", "-m", title, "--tree", &self.project]));
        let run = self.on(by, &["edit-text", path, "--old", old, "--new", new, "--change", &change]);
        assert_eq!(run.code, 0, "{run:?}");
        change
    }

    #[track_caller]
    fn seals(&self, by: Option<&Agent>, change: &str) -> String {
        let told = document_of(&self.on(by, &["seal", "-m", "So.", "--change", change, "--dry-run", "--json"]));
        sealed_at(&self.on(by, &["seal", "-m", "So.", "--change", change, &format!("--yes={}", told["digest"].as_str().unwrap_or_else(|| panic!("{told}")))]))
    }

    fn updates(&self, by: Option<&Agent>, change: &str) -> (Run, Value) {
        let run = self.on(by, &["change", "update", "--change", change, "--tree", &self.project, "--json"]);
        let told = document_of(&run);
        (run, told)
    }

    fn into_git(&self) -> Run {
        skep_in(&self.repo, &["to-git", &self.project, "--branch", "landings", "--dry-run", "--board", &self.stand.at, "--dir", s(&self.stand.store)], &NO_GIT_SETTINGS, None)
    }

    /// The position at which the state or the link at `address` was made.
    fn at(&self, address: &str) -> u64 {
        let (board, _) = self.stand.past_the_door();
        asked(&board, None, &skep_client::board::frames::read_link(&[address]))["links"][0]["at"].as_u64().unwrap()
    }

    /// The first word of the record of the state at `state`, as an end of a link.
    fn record_of(&self, state: &str) -> (String, u64) {
        let (board, _) = self.stand.past_the_door();
        let record = Reader::new(&board, None).made(state).unwrap().record.unwrap();
        (format!("{record}.0.1.1"), 1)
    }

    /// Has the board serve the link at `link` as one that was made at the position `at`.
    fn serves_as_made_at(&self, link: &str, at: u64) {
        let ((board, token), link) = (self.stand.past_the_door(), link.to_string());
        self.stand.under(move |_, body| {
            let Ok(frame) = serde_json::from_slice::<Value>(body) else { return Passing::On };
            let names = |list: &Value| list.as_array().and_then(|all| all.iter().position(|one| *one == link.as_str()));
            let Some(k) = names(&frame["links"]).filter(|_| frame["op"] == "read_link") else { return Passing::On };
            let mut told = asked(&board, Some(&token), &frame);
            told["links"][k]["at"] = json!(at);
            Passing::Answered(200, told.to_string())
        });
    }

    /// Has the board serve the row at `at` with no signature.
    fn serves_unsigned(&self, at: u64) {
        let port = self.stand._daemon.port();
        self.stand.under(move |line, _| {
            let Some(path) = line.strip_prefix("GET ").and_then(|line| line.split(' ').next()).filter(|path| path.starts_with(&format!("/changes?since={}&", at - 1))) else { return Passing::On };
            let mut server = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(server, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").unwrap();
            let mut answer = String::new();
            server.read_to_string(&mut answer).unwrap();
            let body = &answer[answer.find('{').unwrap()..=answer.rfind('}').unwrap()];
            let mut told: Value = serde_json::from_str(body).unwrap_or_else(|_| panic!("{answer}"));
            for row in told["changes"].as_array_mut().unwrap().iter_mut().filter(|row| row["at"] == at) {
                let row = row.as_object_mut().unwrap();
                row.remove("attest");
                row.insert("key".to_string(), json!({"testimony": "the board's word"}));
            }
            Passing::Answered(200, told.to_string())
        });
    }
}

/// A change by one agent, landed by the person, is met by another agent's: what stands on the
/// project's side is the change of that maker, by its title, and the person landed it. So it is
/// in a later session, in a document, and of a file that was left out whole.
#[test]
fn a_line_that_met_is_named_by_the_change_that_brought_it_and_its_maker() {
    let bench = Bench::new();
    let (maker, other) = (agent(&bench.stand, "maker"), agent(&bench.stand, "other"));
    let theirs = bench.begins(Some(&maker), "Paint \"the\" door", "a.txt", "red", "blue");
    let own = bench.begins(Some(&other), "Paint it green", "a.txt", "red", "green");
    let taken = bench.on(Some(&other), &["change", "new", "--hidden", "-m", "Without it", "--tree", &bench.project]);
    let taken = begun(&taken);
    assert_eq!(bench.on(Some(&other), &["rm", "a.txt", "--change", &taken, "--tree", &bench.project]).code, 0);
    let seal = bench.seals(Some(&maker), &theirs);
    let state = lands(&bench.stand, &bench.project, &seal);

    let (run, told) = bench.updates(Some(&other), &own);
    let act = &told["places"][0]["acts"][0];
    let page = seal.rsplit_once('.').unwrap().0;
    let change = json!({"seal": seal, "page": page, "title": "Paint \"the\" door", "account": maker.account});
    assert_eq!((run.code, &act["change"], &act["account"], &act["state"]), (3, &change, &json!("1.0.1"), &json!(state)), "{told}");
    let side = format!("the project's side, which the file has now, by the change \"Paint \"the\" door\", made by the account {} and sealed as {seal}; the account 1.0.1 landed it", maker.account);
    let shown = bench.on(Some(&other), &["change", "mend", "--change", &own, "--tree", &bench.project]);
    assert!(shown.out.contains(&side) && shown.out.contains(&format!("the change's side: this change, \"Paint it green\", made by the account {}", other.account)), "{shown:?}");
    assert!(!shown.out.contains("made by the account 1.0.1 ") && !shown.out.contains("made by the account 1.0.1,"), "{shown:?}");

    let whole = bench.on(Some(&other), &["change", "update", "--change", &taken, "--tree", &bench.project]);
    assert!(whole.code == 3 && whole.out.contains(&format!("the project's side: by the change \"Paint \"the\" door\", made by the account {}", maker.account)), "{whole:?}");
}

/// A landing whose record is of a later form, or that reads unsigned, says of no change that
/// it brought it in: whoever met it is told that, by the state, and that who wrote the lines is
/// not known. The change that it names as its own is not moved, and the state is named.
#[test]
fn what_cannot_be_told_of_a_landing_is_said_by_its_state() {
    let bench = Bench::new();
    let maker = agent(&bench.stand, "maker");
    let theirs = bench.begins(Some(&maker), "Paint the door", "a.txt", "red", "blue");
    let own = bench.begins(None, "Paint it green", "a.txt", "red", "green");
    let seal = bench.seals(Some(&maker), &theirs);
    let state = lands(&bench.stand, &bench.project, &seal);
    bench.serves_unsigned(bench.at(&state));
    let (run, told) = bench.updates(None, &own);
    let act = &told["places"][0]["acts"][0];
    assert!(run.code == 3 && act["change"].is_null() && act["change_not_known"].as_str().unwrap().contains("reads unsigned"), "{told}");
    let (run, told) = bench.updates(Some(&maker), &theirs);
    assert!(run.code == 3 && told["causes"][0]["is"] == "landing_not_known" && told["causes"][0]["state"] == json!(state), "{told}");
    // No landing is kept out of git for the word of its signature, and that word is said.
    let run = bench.into_git();
    assert!(run.code == 0 && run.out.contains(&format!("The signature of the landing {state} reads: unsigned.")), "{run:?}");

    let bench = Bench::new();
    let theirs = bench.begins(None, "Paint the door", "a.txt", "red", "blue");
    let own = bench.begins(None, "Paint it green", "a.txt", "red", "green");
    let seal = bench.seals(None, &theirs);
    let later = lands_of_a_later_form(&bench, &seal);
    let run = bench.on(None, &["change", "update", "--change", &own, "--tree", &bench.project]);
    assert!(run.code == 3 && run.out.contains("(whose change it was, and so who wrote the lines, is not known, for the statement of its record is of a later form, 2, which this build does not know"), "{run:?}");
    let (run, told) = bench.updates(None, &theirs);
    assert!(run.code == 3 && told["causes"][0]["state"] == json!(later) && told["causes"][0]["why"].as_str().unwrap().contains("of a later form, 2"), "{told}");
    let shown = document_of(&as_a_guest(&bench.stand, &[&seal, "--json"]));
    let landed = &shown["landed"];
    assert!(causes(&shown) == ["landed_not_known"] && landed["state"] == json!(later) && landed["why"].as_str().unwrap().contains("of a later form, 2"), "{shown}");
    let run = bench.into_git();
    assert!(run.code == 3 && run.err.contains(&later) && run.err.contains("of a later form, 2"), "{run:?}");
}

/// Lands `seal` with a record of a later form: the state.
fn lands_of_a_later_form(bench: &Bench, seal: &str) -> String {
    let (board, token) = bench.stand.past_the_door();
    let base = Reader::new(&board, Some(&token)).current(&bench.project).unwrap().acted.snapshot;
    let says = json!({"type": "snapshot", "act": "landing", "schema": 2, "base": base, "of_a_later_build": true}).to_string();
    lands_with(&bench.stand, &bench.project, seal, &says)
}

/// That a change landed is said by no link of a stranger's, by none that the owner wrote
/// afterwards, and by none that the board serves at the landing's own position with no
/// signature over it: the change is moved with all that it has, is shown as one that did not
/// land, and no commit has its words.
#[test]
fn only_a_link_that_the_landings_signature_covers_says_what_landed() {
    let bench = Bench::new();
    let landed = bench.begins(None, "Paint the door", "a.txt", "red", "blue");
    let waits = bench.begins(None, "Mend b", "b.txt", "beta", "BETA");
    let (seal, other) = (bench.seals(None, &landed), bench.seals(None, &waits));
    let state = lands(&bench.stand, &bench.project, &seal);
    let record = bench.record_of(&state);

    let holds = |what: &str| {
        let shown = document_of(&as_a_guest(&bench.stand, &[&other, "--json"]));
        assert!(!causes(&shown).contains(&"recorded_by_the_owner") && shown["turn"]["is"] != "not_known" && shown["landed"].is_null(), "{what}: {shown}");
        let run = bench.into_git();
        assert!(run.code == 0 && run.out.contains("Paint the door") && !run.out.contains("Mend b"), "{what}: {run:?}");
        let (run, told) = bench.updates(None, &waits);
        assert_eq!((run.code, &told["landed"], &told["files"][0]["let_go"]), (0, &Value::Null, &json!(false)), "{what}: {told}");
        bench.stand.under(|_, _| Passing::On);
        let back = typed(told["back"].as_str().unwrap(), Path::new("/"), &[]);
        assert_eq!(back.code, 0, "{what}: {back:?}");
    };
    holds("as it is");
    let stranger = Hand::given_away(&bench.stand, &bench.stand.dir.path().join("theirs"));
    let theirs = stranger.says(&record, &[&other], T_SEALED_FOR);
    holds("a stranger's");
    bench.serves_as_made_at(&theirs, bench.at(&state));
    holds("a stranger's, served as the landing's");
    let owner = Hand::of(&bench.stand, &bench.stand.store, 1, "1.0.1");
    let later = owner.says(&record, &[&other], T_SEALED_FOR);
    holds("one that was written later");
    bench.serves_as_made_at(&later, bench.at(&state));
    holds("one that nobody signed with the landing");

    // The one that did land is told so, and goes past it.
    let shown = document_of(&as_a_guest(&bench.stand, &[&seal, "--json"]));
    assert_eq!((causes(&shown), &shown["landed"]["state"]), (vec![], &json!(state)), "{shown}");
    let (run, told) = bench.updates(None, &landed);
    assert_eq!((run.code, &told["landed"]["seal"], &told["files"][0]["let_go"]), (0, &json!(seal), &json!(true)), "{told}");
}

/// A change that was handed in and landed twice, and then stands as it stood before the first
/// move, goes past both landings by one line, which names both.
#[test]
fn a_change_goes_past_two_of_its_landings_at_once() {
    let bench = Bench::new();
    let change = bench.begins(None, "Paint the door", "a.txt", "red", "blue");
    let first = bench.seals(None, &change);
    let one = lands(&bench.stand, &bench.project, &first);
    let run = bench.on(None, &["change", "update", "--change", &change, "--tree", &bench.project, "--json"]);
    let back = document_of(&run)["back"].as_str().unwrap().to_string();
    let edited = bench.on(None, &["edit-text", "a.txt", "--old", "grey", "--new", "white", "--change", &change]);
    assert_eq!(edited.code, 0, "{edited:?}");
    let second = bench.seals(None, &change);
    let two = lands(&bench.stand, &bench.project, &second);
    // As it stood before the first move, by the position that the line of the way back names.
    let at = back.split("--at ").nth(1).unwrap().split(' ').next().unwrap();
    let restored = bench.on(None, &["restore", &change, "--at", at, "--as-of", &crate::change::head(&bench.stand).to_string()]);
    assert_eq!(restored.code, 0, "{restored:?}");

    let (run, told) = bench.updates(None, &change);
    let landing = |seal: &str, state: &str| json!({"seal": seal, "state": state, "undone_since": []});
    assert_eq!((run.code, &told["landings"], &told["landed"]), (0, &json!([landing(&first, &one), landing(&second, &two)]), &landing(&second, &two)), "{told}");
    assert!(told["said"].to_string().contains(&format!("2 seals of this change have landed, the oldest first: {first}, which made the state {one}; then {second}, which made the state {two}.")) && told["files"][0]["let_go"] == true && told["places"] == json!([]), "{told}");
    let run = bench.on(None, &["read-lines", "a.txt", "--change", &change, "--tree", &bench.project]);
    assert!(run.out.contains("one blue door") && run.out.contains("two white walls"), "{run:?}");
}
