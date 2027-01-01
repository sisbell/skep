//! WHAT OTHERS SAY WHILE SOMEBODY READS A STATEMENT, at `skep judge` and at `skep seal`: A NO
//! AND AN ASKING, written at the first time of saying whoever talks meanwhile
//! (CHANGE-SETS-1530); THE YES TO LET A CHANGE IN, void by a word that counts on an earlier
//! seal and by no other; THE YES TO A NEW SEAL, good whatever is said of the last one
//! (CHANGE-SETS-1364), but for A NO THAT COUNTS, looked for at the last moment
//! (CHANGE-SETS-1225); WHAT THE ANSWER THEN TELLS (CHANGE-SETS-1529, CHANGE-SETS-1248); and
//! WHAT A VOID YES SAYS has changed (SOURCE-CLIENT-1293).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use skep_client::board::frames::{T_ACCEPTED, T_ASKED, T_COMMENT, T_DECLINED};

use crate::change::head;
use crate::common::{s, skep, Passing, Run};
use crate::handing_in::{meets, sealed_at, second_program, Met};
use crate::import::{document_of, op_of, Stand};
use crate::judging::{agent, digest_in, judged, look, Agent};
use crate::publish::at_a_terminal;
use crate::sealing::Made;
use crate::showing::{causes, words_of, Hand};

const SAYS: &str = "It stuck in winter.";

fn hand(stand: &Stand, of: &Agent) -> Hand {
    Hand::of(stand, &of.store, of.principal.parse().unwrap(), &of.account)
}

/// The claimant, who made the change and whose project it is.
fn person(stand: &Stand) -> Hand {
    Hand::of(stand, &stand.store, 1, "1.0.1")
}

/// A change that was handed in twice, with an edit since.
struct Twice {
    made: Made,
    first: String,
    second: String,
    /// Public words, for a reason.
    why: (String, u64),
}

impl Twice {
    fn new() -> Twice {
        let made = Made::new();
        made.edit("a.txt", "red", "blue");
        let first = sealed_at(&made.yes(&made.change, SAYS));
        made.edit("a.txt", "grey", "pink");
        let second = sealed_at(&made.yes(&made.change, SAYS));
        made.edit("a.txt", "white", "black");
        let why = words_of(&made.stand, &made.project, "a.txt", 1, 7);
        Twice { made, first, second, why }
    }

    /// The line that hands the change in again.
    fn seals(&self, more: &[&str]) -> Run {
        self.made.on(&self.made.change, &[&["seal", "-m", SAYS], more].concat())
    }

    fn digest(&self) -> String {
        format!("--yes={}", digest_in(&document_of(&self.seals(&["--dry-run", "--json"]))))
    }

    /// The same typed at a terminal by its maker.
    fn typed(&self, keys: &str) -> (i32, String, String) {
        at_a_terminal(&self.made.stand, &["seal", "-m", SAYS, "--change", &self.made.change], keys)
    }

    /// The line of a word on the second seal.
    fn judges(&self, word: &'static str) -> Vec<String> {
        let read = digest_in(&look(&self.made.stand, &self.second));
        ["judge", &self.second, word, "-m", "So I say.", "--read", &read].map(str::to_string).to_vec()
    }

    fn is_the_newest(&self, seal: &str) -> bool {
        !causes(&look(&self.made.stand, seal)).contains(&"newer_seal")
    }
}

fn refs(line: &[String]) -> Vec<&str> {
    line.iter().map(String::as_str).collect()
}

/// Has `act` done at the door as the request `op` comes by, the number `n` of its kind.
fn at_the(stand: &Stand, op: &'static str, n: usize, mut act: impl FnMut() + Send + 'static) -> Arc<AtomicUsize> {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    stand.under(move |_, body| {
        if op_of(body) == op && count.fetch_add(1, Ordering::SeqCst) == n {
            act();
        }
        Passing::On
    });
    seen
}

/// An agent puts another asking on the first seal at every look that is made, and the maker
/// hands the change in again behind the first: the person's no is asked for once and stands,
/// and its answer tells of both. It holds over the newer seal too.
#[test]
fn the_persons_no_is_written_at_the_first_time_of_saying() {
    let twice = Twice::new();
    let stand = &twice.made.stand;
    let (agents, second, change) = (hand(stand, &agent(stand, "reader")), second_program(stand), twice.made.change.clone());
    let digest = digest_in(&document_of(&second(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"])));
    let (why, first, account) = (twice.why.clone(), twice.first.clone(), agents.account.clone());
    let (mut last, mut looks) = (None::<String>, 0);
    stand.under(move |line, _| {
        // The last thing that each look asks the board.
        if line.contains("/kept") {
            let to: Vec<&str> = std::iter::once(first.as_str()).chain(last.as_deref()).collect();
            last = Some(agents.says(&why, &to, T_ASKED));
            looks += 1;
            if looks == 1 {
                let run = second(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={digest}")]);
                assert_eq!(run.code, 0, "{run:?}");
            }
        }
        Passing::On
    });
    let (code, out, seen) = at_a_terminal(stand, &refs(&twice.judges("--decline")), "decline\nno\n");
    stand.under(|_, _| Passing::On);
    assert!(code == 0 && out.starts_with("judged ") && seen.matches("Type `decline`").count() == 1, "{seen}");
    assert!(seen.contains("SAID MEANWHILE by others, since you were shown the statement") && seen.contains(&format!("{account} asks for another seal")) && seen.contains("That word does NOT count"), "{seen}");
    assert!(seen.contains("This came meanwhile, and was not in what you said yes to: A newer seal has taken its place") && seen.contains("Your no holds over that one too"), "{seen}");
    let third = format!("{}.3", twice.first.rsplit_once('.').unwrap().0);
    assert_eq!(causes(&look(stand, &third))[0], "declined");
}

/// What others say on an earlier seal voids no digest of an agent's no or asking, and neither
/// does the person's no of the seal that is judged. All that stands is told then, with when it
/// was said.
#[test]
fn an_agents_no_and_asking_wait_on_nobodys_word() {
    for word in ["--decline", "--ask"] {
        let twice = Twice::new();
        let stand = &twice.made.stand;
        let (reader, other) = (agent(stand, "reader"), agent(stand, "other"));
        let line = twice.judges(word);
        let owed = reader.runs(stand, &refs(&line));
        assert_eq!(owed.out.contains("the maker's next seal can go out, for good, before they have read what you say here. Only a no that counts stops that"), word == "--ask", "{owed:?}");
        let digest = digest_in(&document_of(&reader.runs(stand, &[&refs(&line)[..], &["--json"]].concat())));
        let asked = hand(stand, &other).says(&twice.why, &[&twice.first], T_ASKED);
        let declined = person(stand).says(&twice.why, &[&twice.second], T_DECLINED);
        let run = reader.runs(stand, &[&refs(&line)[..], &[&format!("--yes={digest}"), "--json"]].concat());
        let told = document_of(&run);
        assert_eq!((run.code, &told["outcome"]), (0, &json!("done")), "{word}: {run:?}");
        let words = &told["came_meanwhile"]["words"];
        let links: Vec<(&Value, &Value)> = words["said"].as_array().unwrap().iter().map(|one| (&one["link"], &one["counts"])).collect();
        assert_eq!((links, &words["since_the_statement"]), (vec![(&json!(declined), &json!(true)), (&json!(asked), &json!(false))], &json!(false)), "{told}");
        assert!(words["said"][0]["time"].is_null() && words["said"][0]["at"].is_u64() && told["said"].to_string().contains("cannot tell which of it is new"), "{told}");
    }
}

/// The yes to let a change in falls where a word that counts has come on an earlier seal, or
/// gone from one, and stays good under any word that does not count.
#[test]
fn an_accept_is_void_by_a_word_that_counts_and_by_no_other() {
    let twice = Twice::new();
    let stand = &twice.made.stand;
    let (reader, other) = (agent(stand, "reader"), hand(stand, &agent(stand, "other")));
    let line = twice.judges("--accept");
    let digest = || digest_in(&document_of(&reader.runs(stand, &[&refs(&line)[..], &["--json"]].concat())));
    let says = |digest: &str| reader.runs(stand, &[&refs(&line)[..], &[&format!("--yes={digest}")]].concat());
    let plain = digest();
    let by_hand = person(stand);
    let asked = by_hand.says(&twice.why, &[&twice.first], T_ASKED);
    let stood = head(stand);
    let void = says(&plain);
    assert!(void.code == 3 && void.err.contains("is that of another statement") && void.out.contains(&asked) && head(stand) == stood, "{void:?}");
    let with_it = digest();
    by_hand.says(&twice.why, &[&twice.first, &asked], T_ACCEPTED);
    let gone = says(&with_it);
    assert!(gone.code == 3 && gone.err.contains("is that of another statement"), "{gone:?}");
    assert_eq!(digest(), plain);

    let theirs = other.says(&twice.why, &[&twice.first], T_ASKED);
    assert_eq!(digest(), plain, "it is shown, and moves nothing");
    let given = says(&plain);
    judged(&given);
    assert!(given.err.contains(&format!("by the link {theirs}. That was of an earlier seal, {}. That word does NOT count", twice.first)), "{given:?}");
}

/// The person reads a yes to a statement that something came behind: they are told what it
/// was, ahead of the statement as it is now.
#[test]
fn a_void_yes_at_a_terminal_says_what_has_changed() {
    let twice = Twice::new();
    let (stand, change) = (&twice.made.stand, twice.made.change.clone());
    let second = second_program(stand);
    let digest = digest_in(&document_of(&second(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"])));
    let mut done = false;
    stand.under(move |line, _| {
        if line.contains("/kept") && !std::mem::replace(&mut done, true) {
            assert_eq!(second(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={digest}")]).code, 0);
        }
        Passing::On
    });
    let (code, out, seen) = at_a_terminal(stand, &refs(&twice.judges("--accept")), "accept\nno\n");
    assert!(code == 3 && out.is_empty() && seen.contains("nothing was written. What has changed:") && seen.contains("  - This keeps the change out now, and did not: A newer seal has taken its place"), "{seen}");

    // And at a seal: the second program edits behind the first statement, or hands it in.
    for hands_in in [false, true] {
        let twice = Twice::new();
        let (stand, change, second) = (&twice.made.stand, twice.made.change.clone(), second_program(&twice.made.stand));
        // The first look has asked for the price, and the next begins with the change itself.
        let (mut is_shown, begins) = (false, format!("\"docs\":[\"{change}\"]"));
        stand.under(move |_, body| {
            is_shown |= op_of(body) == "publish_cost";
            if is_shown && String::from_utf8_lossy(body).contains(&begins) {
                is_shown = false;
                let run = if hands_in {
                    let line = ["seal", "-m", "By the other.", "--change", &change];
                    let digest = digest_in(&document_of(&second(&[&line[..], &["--dry-run", "--json"]].concat())));
                    second(&[&line[..], &[&format!("--yes={digest}")]].concat())
                } else {
                    second(&["edit-text", "src/b.txt", "--change", &change, "--old", "beta", "--new", "BETA"])
                };
                assert_eq!(run.code, 0, "{run:?}");
            }
            Passing::On
        });
        let (code, out, seen) = twice.typed("seal\nno\n");
        stand.under(|_, _| Passing::On);
        let changed = if hands_in { "  - the change was handed in meanwhile, by the seal " } else { "  - src/b.txt is changed now, and was not." };
        assert!(code == 3 && out.is_empty() && seen.contains("nothing was handed in. What has changed:") && seen.contains(changed), "{seen}");
    }
}

/// Words of two agents and of the person come, and one is replaced, between the
/// statement and a yes by its digest: the seal goes out. Its answer gives each that stands, the
/// one that counts first. The same line again finds the seal, and tells of them too.
#[test]
fn what_is_said_of_the_last_seal_voids_no_yes_to_the_next() {
    let twice = Twice::new();
    let stand = &twice.made.stand;
    let (reader, by_hand, other) = (hand(stand, &agent(stand, "reader")), person(stand), agent(stand, "other"));
    let yes = twice.digest();
    let asked = reader.says(&twice.why, &[&twice.second], T_ASKED);
    assert_eq!(twice.digest(), yes);
    let told = twice.seals(&["--dry-run"]);
    assert!(told.out.contains(&format!("The last seal of this change, {}, was judged: {} asks", twice.second, reader.account)), "the words are shown: {told:?}");
    let declined = reader.says(&twice.why, &[&twice.second, &asked], T_DECLINED);
    let counts = by_hand.says(&twice.why, &[&twice.second], T_ASKED);
    let comment = reader.says(&twice.why, &[&twice.second], T_COMMENT);
    // One that `skep judge` wrote, whose words went out with its link: the board says when.
    let line = twice.judges("--accept");
    let digest = digest_in(&document_of(&other.runs(stand, &[&refs(&line)[..], &["--json"]].concat())));
    let accepted = judged(&other.runs(stand, &[&refs(&line)[..], &[&format!("--yes={digest}")]].concat()));
    assert_eq!(twice.digest(), yes);

    let run = twice.seals(&[&yes, "--json"]);
    let told = document_of(&run);
    assert_eq!((run.code, &told["outcome"]), (0, &json!("sealed")), "{run:?}");
    let said = &told["said_meanwhile"];
    let links: Vec<&Value> = said["words"].as_array().unwrap().iter().map(|one| &one["link"]).collect();
    assert_eq!((links, &said["since_the_statement"], &said["comments"][0]["link"]), (vec![&json!(counts), &json!(declined), &json!(accepted)], &json!(false), &json!(comment)), "{said}");
    assert!(said["words"][2]["time"].is_u64() && run.err.contains(&format!("Z, at position {}, by the link {accepted}", said["words"][2]["at"])), "{run:?}");
    assert!(run.err.contains("cannot tell which of it is new") && run.err.contains("  | one red\n"), "{}", run.err);
    let third = told["seal"].as_str().unwrap();
    let again = twice.seals(&[&yes]);
    assert!(again.code == 0 && again.out == format!("stands {third}\n") && again.err.contains(&format!("by the link {counts}")), "{again:?}");
}

/// What comes behind a statement that is read at a terminal is told as new, and what the
/// statement had is not told again. With nothing new that is said.
#[test]
fn at_a_terminal_the_answer_of_a_seal_tells_what_is_new() {
    let twice = Twice::new();
    let stand = &twice.made.stand;
    let (reader, other, by_hand) = (hand(stand, &agent(stand, "reader")), hand(stand, &agent(stand, "other")), person(stand));
    let shown = reader.says(&twice.why, &[&twice.second], T_ASKED);
    let (why, second) = (twice.why.clone(), twice.second.clone());
    at_the(stand, "insert", 0, move || {
        other.says(&why, &[&second], T_ASKED);
        by_hand.says(&why, &[&second], T_ASKED);
        other.says(&why, &[&second], T_COMMENT);
    });
    let (code, out, seen) = twice.typed("seal\n");
    stand.under(|_, _| Passing::On);
    assert!(code == 0 && out.starts_with("sealed "), "{seen}");
    let (_, answer) = seen.split_once("SAID MEANWHILE of the seal before it").unwrap_or_else(|| panic!("{seen}"));
    assert!(!answer.contains(&shown) && answer.contains("has written a comment"), "{answer}");
    let (persons, others) = (answer.find("the person whose project it is) asks for another seal").unwrap(), answer.find("That word does NOT count").unwrap());
    assert!(persons < others, "{answer}");

    twice.made.edit("a.txt", "cats", "dogs");
    let (code, _, seen) = twice.typed("seal\n");
    assert!(code == 0 && seen.contains("Nobody has said anything more of the seal before it"), "{seen}");
}

/// A no of the person's that comes as the run writes stops the seal ahead of its publication,
/// also where the yes came by its digest; and so does a board that does not answer that look.
/// With the no taken back the same line hands the change in.
#[test]
fn a_no_in_the_last_second_stops_a_seal() {
    let twice = Twice::new();
    let stand = &twice.made.stand;
    let yes = twice.digest();
    let by_hand = person(stand);
    let (why, first) = (twice.why.clone(), twice.first.clone());
    at_the(stand, "insert", 0, move || {
        by_hand.says(&why, &[&first], T_DECLINED);
    });
    let run = twice.seals(&[&yes]);
    stand.under(|_, _| Passing::On);
    assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("said no to the seal {}", twice.first)) && run.err.contains("It was met at the last look") && run.err.contains("Two ways lead out"), "{run:?}");
    assert!(twice.is_the_newest(&twice.second), "nothing went out");

    // Their yes to the later seal takes it back.
    let link = look(stand, &twice.first)["judged"][0]["judgments"][0]["link"].as_str().unwrap().to_string();
    person(stand).says(&twice.why, &[&twice.second, &link], T_ACCEPTED);
    let mut is_writing = false;
    stand.under(move |_, body| {
        is_writing |= op_of(body) == "insert";
        if is_writing && op_of(body) == "window_ftt" { Passing::Lost } else { Passing::On }
    });
    let run = twice.seals(&[&yes]);
    stand.under(|_, _| Passing::On);
    assert!(run.code == 3 && run.out.is_empty() && run.err.contains("could not be read, just before the seal would have been published") && run.err.contains("Nothing of the change"), "{run:?}");
    assert!(twice.is_the_newest(&twice.second), "nothing went out");
    sealed_at(&twice.seals(&[&yes]));
}

/// A no of the person's that comes behind the last look, with the publication itself, keeps
/// nothing from going out. The answer says that it holds over the new seal. Of many comments of
/// one agent a few are given, behind every word, and the others by their number.
#[test]
fn a_no_that_comes_with_the_publication_is_told_to_hold_over_the_new_seal() {
    let twice = Twice::new();
    let stand = &twice.made.stand;
    let (reader, by_hand) = (hand(stand, &agent(stand, "reader")), person(stand));
    let (why, second) = (twice.why.clone(), twice.second.clone());
    at_the(stand, "publish", 0, move || {
        for _ in 0..7 {
            reader.says(&why, &[&second], T_COMMENT);
        }
        reader.says(&why, &[&second], T_ACCEPTED);
        by_hand.says(&why, &[&second], T_DECLINED);
    });
    let (code, _, seen) = twice.typed("seal\n");
    stand.under(|_, _| Passing::On);
    assert_eq!(code, 0, "{seen}");
    let (_, answer) = seen.split_once("SAID MEANWHILE of the seal before it").unwrap_or_else(|| panic!("{seen}"));
    let at = |words: &str| answer.find(words).unwrap_or_else(|| panic!("`{words}`: {answer}"));
    assert!(at("THIS NO HOLDS OVER THE NEW SEAL TOO") < at(" says yes, ") && at(" says yes, ") < at("has written a comment"), "{answer}");
    assert!(answer.matches("has written a comment").count() == 5 && answer.contains("2 comments more of accounts"), "{answer}");
    assert_eq!(causes(&look(stand, &format!("{}.3", twice.first.rsplit_once('.').unwrap().0)))[0], "declined");
}

/// A board that answers no read behind the publication leaves a seal that stands, and an answer
/// that says what was not read.
#[test]
fn where_the_words_cannot_be_read_behind_a_seal_that_is_said() {
    let twice = Twice::new();
    let stand = &twice.made.stand;
    let yes = twice.digest();
    let mut is_out = false;
    stand.under(move |_, body| {
        let op = op_of(body);
        is_out |= op == "publish";
        if is_out && op == "window_ftt" { Passing::Lost } else { Passing::On }
    });
    let run = twice.seals(&[&yes, "--json"]);
    stand.under(|_, _| Passing::On);
    let told = document_of(&run);
    assert!(run.code == 0 && told["outcome"] == "sealed" && told["said_meanwhile"]["not_read"].is_string() && run.err.contains("in the meantime was not read"), "{run:?}");
}

/// A run that was stopped behind its seal leaves a change whose own document names no page:
/// its maker is told of a word on that seal all the same.
#[test]
fn after_a_stop_the_words_are_found_by_the_title() {
    let made = Made::new();
    let stand = &made.stand;
    let reader = agent(stand, "reader");
    made.edit("a.txt", "red", "blue");
    let digest = digest_in(&document_of(&made.here(&["seal", "-m", SAYS, "--dry-run", "--json"])));
    // The fifth write is the one that names it.
    let seen = meets(stand, 4, Met::Lost);
    let run = made.on(&made.change, &["seal", "-m", SAYS, &format!("--yes={digest}")]);
    stand.under(|_, _| Passing::On);
    assert!(seen.load(Ordering::SeqCst) > 4 && run.err.contains("could not be brought to name its public page"), "{run:?}");
    let seal = sealed_at(&run);
    hand(stand, &reader).says(&words_of(stand, &made.project, "a.txt", 1, 7), &[&seal], T_ASKED);
    let heard = format!("The last seal of this change, {seal}, was judged: {} asks for another seal", reader.account);
    for args in [&["diff"][..], &["export"], &["seal", "--dry-run", "-m", "Other words."]] {
        let run = made.here(args);
        assert!(run.code == 0 && format!("{}{}", run.out, run.err).contains(&heard), "{args:?}: {run:?}");
    }
    let guest = skep(&["change", "show", &seal, "--board", &stand.at, "--dir", s(&stand.dir.path().join("nobody"))], &[], None);
    assert_eq!(guest.code, 0);
}
