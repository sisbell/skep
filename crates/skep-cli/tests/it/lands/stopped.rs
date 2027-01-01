//! HOWEVER A RUN IS STOPPED, what it says is so, and the change goes in once at the most: an
//! answer that is lost, one that never comes, a board that is busy, that could not store or that
//! has halted, one that refuses, and none at all; the program ended at each of its writes; two
//! runs at once. Each ending is held to its exit, to its words and to its document.

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::common::{scrub, Passing};
use crate::import::op_of;

/// A project with a judge, and a change of it that they said yes to.
fn accepted() -> (Bench, Agent, String) {
    let bench = Bench::new();
    let judge = agent(&bench.stand, "judge");
    bench.gets_its_judge(&judge);
    let seal = bench.sealed(&|args| bench.on(args), "Mend the door", "a.txt", "red", "blue");
    bench.accepts(&judge, &seal);
    (bench, judge, seal)
}

const REJECTED: &str = r#"{"resp":"rejected","op":"land","code":"CODE","disposition":"permanent"}"#;

fn rejects(code: &str) -> Passing {
    Passing::Answered(200, REJECTED.replace("CODE", code))
}

/// Every ending that lands nothing, or of which that is not known, over one seal: in words and as
/// a document. The seal stays good, and in the end it lands once.
#[test]
fn each_ending_says_what_is_so() {
    let (bench, _, seal) = accepted();
    let stand = &bench.stand;
    let states = bench.states_back();
    type Door = fn(&str) -> Passing;
    type Case<'c> = (&'c str, Door, i32, &'c str, &'c str, &'c [&'c str]);
    let cases: [Case<'_>; 6] = [
        ("no answer ever comes", |op| if op == "land" { Passing::Lost } else { Passing::On }, 3, "unknown", "unknown", &["not known: whether ", "This line typed again looks first too, and lands nothing twice"]),
        ("the board has halted", |op| if op == "land" { rejects("poisoned") } else { Passing::On }, 3, "unknown", "unknown", &["not known: whether ", "Do not type this line again before that read"]),
        ("it cannot store", |op| if op == "land" { rejects("durability") } else { Passing::On }, 3, "stopped", "stopped", &["stopped: ", "The same line can be typed again", "The request went out with your signature"]),
        ("it refuses by another word", |op| if op == "land" { rejects("a_new_word") } else { Passing::On }, 3, "refused", "refused", &["refused: ", "a_new_word", "nothing of it stands at this look", "The request went out with your signature"]),
        ("it has halted before", |op| if op == "land_preview" { rejects("poisoned") } else { Passing::On }, 3, "refused", "stopped", &["stopped: ", "Nothing public was written", "has to start it again first"]),
        ("the question is never answered", |op| if op == "land_preview" { Passing::Lost } else { Passing::On }, 3, "stopped", "stopped", &["stopped: ", "left in your private draft "]),
    ];
    for (name, door, code, outcome, ending, words) in cases {
        stand.under(move |_, body| door(&op_of(body)));
        let run = bench.on(&["land", &seal]);
        let (as_a_document, told) = bench.lands_as_a_document(&seal);
        stand.under(|_, _| Passing::On);
        assert_eq!((run.code, as_a_document.code, &told["outcome"], &told["ending"]), (code, code, &json!(outcome), &json!(ending)), "{name}: {run:?} {told}");
        assert!(run.out.is_empty() && words.iter().all(|words| run.err.contains(words)), "{name}: {}", run.err);
        for line in told["said"].as_array().unwrap().iter().filter_map(Value::as_str).filter(|line| line.contains("What to do") || line.contains("typed again")) {
            assert!(run.err.contains(line.trim()), "{name}: `{line}` is said in words too: {}", run.err);
        }
        let next = told["next"]["command"].as_str();
        assert_eq!(next.map(|line| line.starts_with(&format!("skep {} {seal}", if outcome == "unknown" { "change show" } else { "land" }))), (outcome != "refused").then_some(true), "{name}: {told}");
        assert!(!run.err.contains("never") && !run.err.contains("has landed"), "{name}: {}", run.err);
        assert_eq!(bench.states_back(), states, "{name}");
        assert_eq!(look(stand, &seal)["landed"], json!(null), "{name}");
    }
    landed(&bench.on(&["land", &seal]));
    assert_eq!(bench.states_back().len(), states.len() + 1);
}

/// No board answers at all: nothing was written, which alone ends 4.
#[test]
fn a_board_that_is_not_there_ends_four_and_only_where_nothing_was_written() {
    let (bench, _, seal) = accepted();
    let nobody = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let run = skep(&["land", &seal, "--board", &format!("http://127.0.0.1:{nobody}"), "--dir", s(&bench.stand.store)], &[], None);
    assert!(run.code != 0 && run.out.is_empty(), "{run:?}");
    // Gone behind the private draft: that was written.
    bench.stand.under(|_, body| if op_of(body) == "insert" || op_of(body) == "insert_bulk" { Passing::Last } else { Passing::On });
    let run = bench.on(&["land", &seal]);
    assert!(run.code == 3 && run.err.contains("stopped: "), "{run:?}");
}

/// The answer to the commit is lost, once; or it is busy, once; or it says that the landing failed
/// where it stands: the run finds the landing, or sends the same request again, and the change is
/// in once.
#[test]
fn a_lost_answer_is_looked_for_before_anything_is_sent_again() {
    let (bench, judge, seal) = accepted();
    let stand = &bench.stand;
    let mut seal = seal;
    for (n, (name, sends, was_found)) in [("lost behind the commit", 1, true), ("lost ahead of it", 2, false), ("it could not store", 2, false)].into_iter().enumerate() {
        let (count, states) = (Arc::new(AtomicUsize::new(0)), bench.states_back().len());
        let met = count.clone();
        stand.under(move |_, body| {
            if op_of(body) != "land" || met.fetch_add(1, Ordering::SeqCst) > 0 {
                return Passing::On;
            }
            match n { 0 => Passing::AnswerLost, 1 => Passing::Lost, _ => rejects("durability") }
        });
        let (run, told) = bench.lands_as_a_document(&seal);
        stand.under(|_, _| Passing::On);
        assert_eq!((run.code, &told["ending"], &told["was_found"], count.load(Ordering::SeqCst), bench.states_back().len()), (0, &json!("landed"), &json!(was_found), sends, states + 1), "{name}: {told}");
        assert_eq!(bench.on(&["land", &seal]).out, format!("unchanged {}\n", told["state_now"].as_str().unwrap()));
        seal = bench.sealed(&|args| bench.on(args), "Mend it", "a.txt", "green", &format!("green {n}"));
        bench.accepts(&judge, &seal);
    }
}

/// What the board says in its answers acts on no terminal: the word for a refusal, and the
/// address of a state that is none.
#[test]
fn what_a_board_says_acts_on_no_terminal() {
    let (bench, _, seal) = accepted();
    for answer in [json!({"resp": "rejected", "op": "land", "code": "\u{1b}[2Jgone\u{202e}", "disposition": "permanent"}), json!({"resp": "ack_addr", "addr": "\u{1b}[2J1.0.1.0.65.0.2.99", "at": 9})] {
        let answer = answer.to_string();
        bench.stand.under(move |_, body| if op_of(body) == "land" { Passing::Answered(200, answer.clone()) } else { Passing::On });
        let run = bench.on(&["land", &seal]);
        bench.stand.under(|_, _| Passing::On);
        assert!(run.code == 3 && run.out.is_empty() && !run.err.contains(['\u{1b}', '\u{202e}']), "{run:?}");
    }
    landed(&bench.on(&["land", &seal]));
}

/// The moment at which a run is ended.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    /// Ahead of its first request of this name: the board never gets it.
    Ahead(&'static str),
    /// In the midst of the commit: the board has it, and its answer finds nobody.
    InTheCommit,
    /// Ahead of the first request behind the commit.
    BehindTheCommit,
}

/// Runs `skep land` and ends the program at `at`, by the signal that none can catch.
#[track_caller]
fn ended_at(bench: &Bench, seal: &str, at: At) {
    let (pid, is_over, mut was_sent) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicUsize::new(0)), false);
    let (of, over) = (pid.clone(), is_over.clone());
    let ends = move |after: u64| {
        std::thread::sleep(std::time::Duration::from_millis(after));
        assert!(Command::new("kill").args(["-KILL", &of.load(Ordering::SeqCst).to_string()]).status().unwrap().success());
    };
    bench.stand.under(move |_, body| {
        let op = op_of(body);
        let is_now = match at {
            At::Ahead(own) => op == own,
            At::InTheCommit => op == "land",
            At::BehindTheCommit => was_sent,
        };
        was_sent |= op == "land";
        if !is_now || over.fetch_add(1, Ordering::SeqCst) > 0 {
            return Passing::On;
        }
        if at == At::InTheCommit {
            let ends = ends.clone();
            std::thread::spawn(move || ends(150));
            return Passing::AnswerLost;
        }
        ends(0);
        Passing::Lost
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_skep"));
    scrub(&mut command).args(["land", seal, "--board", &bench.stand.at, "--dir", s(&bench.stand.store)]).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    pid.store(child.id(), Ordering::SeqCst);
    let ended = child.wait().unwrap();
    bench.stand.under(|_, _| Passing::On);
    assert!(is_over.load(Ordering::SeqCst) > 0 && ended.code().is_none(), "{at:?}: ended by the signal: {ended:?}");
}

/// The program is ended ahead of each of its writes and of the question, in the midst of the
/// commit, and just behind it. Each time the line is typed again: it lands the change, or says
/// that it is in; and never twice.
#[test]
fn a_program_that_is_ended_at_any_write_leaves_a_line_that_ends_it_well() {
    let (bench, judge, seal) = accepted();
    let mut seal = seal;
    for (n, at) in [At::Ahead("insert"), At::Ahead("land_preview"), At::Ahead("land"), At::InTheCommit, At::BehindTheCommit].into_iter().enumerate() {
        let states = bench.states_back().len();
        ended_at(&bench, &seal, at);
        // A commit that the board has goes on, whoever asked for it.
        let is_sent = matches!(at, At::InTheCommit | At::BehindTheCommit);
        for _ in 0..100 {
            if !is_sent || bench.states_back().len() > states {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(bench.states_back().len() > states, is_sent, "{at:?}");
        let run = bench.on(&["land", &seal]);
        assert!(run.code == 0 && run.out.starts_with(if is_sent { "unchanged " } else { "landed " }), "{at:?}: {run:?}");
        assert_eq!(bench.states_back().len(), states + 1, "{at:?}: once");
        seal = bench.sealed(&|args| bench.on(args), "Mend it", "a.txt", "green", &format!("green {n}"));
        bench.accepts(&judge, &seal);
    }
}

/// Two lines at once: of one seal it is in once, and both say so; of two seals over one state one
/// is in, and the other is told that the project has moved.
#[test]
fn of_two_runs_at_once_one_lands() {
    let (bench, judge, seal) = accepted();
    let other = bench.sealed(&|args| bench.on(args), "Mend the gate", "src/b.txt", "alpha", "omega");
    bench.accepts(&judge, &other);
    let third = bench.sealed(&|args| bench.on(args), "Mend the roof", "a.txt", "green", "grey");
    bench.accepts(&judge, &third);
    let states = bench.states_back().len();
    let both = |one: &str, two: &str| std::thread::scope(|scope| {
        let runs = [one, two].map(|seal| { let (bench, seal) = (&bench, seal.to_string()); scope.spawn(move || bench.on(&["land", &seal])) });
        runs.map(|run| run.join().unwrap())
    });
    let runs = both(&seal, &seal);
    let (words, count): (Vec<&str>, usize) = (runs.iter().map(|run| run.out.split(' ').next().unwrap()).collect(), bench.states_back().len());
    assert!(runs.iter().all(|run| run.code == 0) && words.contains(&"landed") && words.contains(&"unchanged"), "one landed it, and one says that it is in: {runs:?}");
    assert_eq!((count, runs.iter().map(|run| run.out.split_once(' ').unwrap().1).collect::<std::collections::BTreeSet<_>>().len()), (states + 1, 1), "{runs:?}");

    // Both of these were made over the state before.
    for seal in [&other, &third] {
        assert_eq!(bench.on(&["land", seal]).code, 3);
    }
    let fresh: Vec<String> = [("a.txt", "green", "white"), ("src/b.txt", "alpha", "omega")].into_iter().map(|(path, old, new)| {
        let seal = bench.sealed(&|args| bench.on(args), "Mend", path, old, new);
        bench.accepts(&judge, &seal);
        seal
    }).collect();
    let runs = both(&fresh[0], &fresh[1]);
    let mut codes: Vec<i32> = runs.iter().map(|run| run.code).collect();
    codes.sort_unstable();
    assert_eq!((codes, bench.states_back().len()), (vec![0, 3], states + 2), "{runs:?}");
    let (landed, refused) = (landed(runs.iter().find(|run| run.code == 0).unwrap()), runs.iter().find(|run| run.code == 3).unwrap());
    // By its last look, or by the board's word: either way the new state is named, and whose line
    // comes next.
    assert!(refused.err.contains("skep: refused: ") && refused.err.contains(&landed) && refused.err.contains("`skep change update`"), "{landed}: {refused:?}");
}
