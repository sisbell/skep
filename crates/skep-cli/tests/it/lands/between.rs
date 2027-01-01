//! What comes between the looks of a run, and behind the last one, as the command tells it: a
//! judge's no keeps the change out, by the last look; one that comes later is told beside
//! «landed», and again beside «unchanged».

use std::sync::{Arc, Mutex};

use super::*;
use crate::common::Passing;
use crate::import::op_of;

/// What somebody types, straight at the board: the door is at work while they do.
fn types(at: &str, judge: &Agent, args: &[&str]) -> Run {
    skep(&[args, &["--board", at, "--dir", s(&judge.store), "--principal", &judge.principal]].concat(), &[], None)
}

/// The line by which `judge` says no to `seal` at the board itself, with the yes to its statement,
/// which names the board by where it is asked.
fn a_no(stand: &Stand, judge: &Agent, seal: &str) -> Vec<String> {
    let read = digest_in(&look(stand, seal));
    let line = ["judge", seal, "--decline", "-m", "It sticks still.", "--read", &read];
    let owed = document_of(&types(&stand.at_the_board(), judge, &[&line[..], &["--json"]].concat()));
    line.iter().map(ToString::to_string).chain([format!("--yes={}", digest_in(&owed))]).collect()
}

/// Types `line` once, when the door meets what `is_then` tells it by: the request, and whether the
/// run asks it a second time.
fn once_then(stand: &Stand, judge: &Agent, line: Vec<String>, is_then: impl Fn(&str, bool) -> bool + Send + 'static) -> Arc<Mutex<Option<Run>>> {
    let (at, ran) = (stand.at_the_board(), Arc::new(Mutex::new(None)));
    let (said, judge) = (ran.clone(), Agent { store: judge.store.clone(), principal: judge.principal.clone(), account: judge.account.clone() });
    let mut seen = std::collections::HashSet::new();
    stand.under(move |_, body| {
        let again = !seen.insert(body.to_vec());
        let mut said = said.lock().unwrap();
        if said.is_none() && is_then(&op_of(body), again) {
            *said = Some(types(&at, &judge, &line.iter().map(String::as_str).collect::<Vec<_>>()));
        }
        Passing::On
    });
    ran
}

#[test]
fn a_no_keeps_it_out_up_to_the_last_look_and_is_told_behind_it() {
    let bench = Bench::new();
    let (stand, maker, judge) = (&bench.stand, agent(&bench.stand, "maker"), agent(&bench.stand, "judge"));
    bench.gets_its_judge(&judge);
    let agents = |args: &[&str]| maker.runs(stand, args);

    // Between the two looks: the first request that is asked a second time is the last look's.
    let seal = bench.sealed(&agents, "Mend the door", "a.txt", "red", "blue");
    bench.accepts(&judge, &seal);
    let ran = once_then(stand, &judge, a_no(stand, &judge, &seal), |op, again| again && op == "read_link");
    let run = bench.on(&["land", &seal]);
    stand.under(|_, _| Passing::On);
    let said = ran.lock().unwrap().take().expect("the word was typed");
    assert_eq!(said.code, 0, "{said:?}");
    assert!(run.code == 3 && run.out.is_empty() && run.err.contains("not yet: 'Mend the door', ") && run.err.contains("Nothing was written.") && run.err.contains("It was met at the last look") && run.err.contains(&judge.account), "{run:?}");
    let (_, told) = bench.lands(&seal, 3);
    assert!(causes(&told).contains(&"declined"), "{told}");

    // Behind the last look, as the board is asked what the landing would make.
    let seal = bench.sealed(&agents, "Mend the gate", "a.txt", "red", "blue");
    bench.accepts(&judge, &seal);
    let ran = once_then(stand, &judge, a_no(stand, &judge, &seal), |op, _| op == "land_preview");
    let run = bench.on(&["land", &seal]);
    stand.under(|_, _| Passing::On);
    assert_eq!(ran.lock().unwrap().take().expect("the word was typed").code, 0);
    landed(&run);
    let (behind, late) = run.err.split_once("CAME MEANWHILE").unwrap_or_else(|| panic!("{}", run.err));
    assert!(!behind.contains("It sticks still.") && late.contains("It sticks still.") && late.contains(&judge.account) && late.contains("The change is in the project all the same") && late.contains("came too late to keep the change out"), "{}", run.err);
    for args in [&["land", &seal][..], &["land", &seal, "--dry-run"]] {
        let again = bench.on(args);
        assert!(again.code == 0 && again.out.starts_with("unchanged ") && again.err.contains("CAME BEHIND THE LAST LOOK") && again.err.contains("It sticks still."), "{again:?}");
    }
    let (_, told) = bench.lands_as_a_document(&seal);
    assert_eq!((&told["came_meanwhile"]["words"][0]["account"], told["came_meanwhile"]["words"].as_array().unwrap().len()), (&json!(judge.account), 1), "{told}");
}

/// The owner lets a value past the check for secrets on this machine, and stops it again between
/// the two looks: nothing lands, the value is told by its kind and its place alone, and it is the
/// maker's to hand the change in without it.
#[test]
fn a_secret_that_is_stopped_again_between_the_looks_keeps_it_out() {
    let bench = Bench::new();
    let (stand, judge) = (&bench.stand, agent(&bench.stand, "judge"));
    bench.gets_its_judge(&judge);
    let (token, file) = (crate::import::a_token(), stand.dir.path().join("value.txt"));
    std::fs::write(&file, format!("{token}\n")).unwrap();
    let (code, _, seen) = crate::publish::at_a_terminal(stand, &["allow", s(&file)], "allow\n");
    assert_eq!(code, 0, "{}", seen.replace(&token, "<the token>"));
    let seal = bench.sealed(&|args| bench.on(args), "Mend the door", "a.txt", "red", &token);
    bench.accepts(&judge, &seal);
    bench.lands(&seal, 0);
    let owner = Agent { store: stand.store.clone(), principal: "1".to_string(), account: "1.0.1".to_string() };
    let ran = once_then(stand, &owner, ["allow", "--undo", s(&file)].map(str::to_string).to_vec(), |op, again| again && op == "read_link");
    let run = bench.on(&["land", &seal]);
    stand.under(|_, _| Passing::On);
    assert_eq!(ran.lock().unwrap().take().expect("the line was typed").code, 0);
    assert!(!format!("{}{}", run.out, run.err).contains(&token), "the value is never told");
    assert!(run.code == 3 && run.err.contains("refused: 'Mend the door', ") && run.err.contains("Nothing was written.") && run.err.contains("It was met at the last look") && run.err.contains("Whose turn it is: that of its maker, 1.0.1: "), "{run:?}");
    assert_eq!(look(stand, &seal)["landed"], json!(null));
}

/// An asking on an earlier seal that nobody took back is shown ahead of the act and in the dry
/// run, with whose it is and the line that shows what was altered since.
#[test]
fn what_was_said_of_an_earlier_seal_is_shown_ahead_of_the_act() {
    let bench = Bench::new();
    let (judge, other) = (agent(&bench.stand, "judge"), agent(&bench.stand, "other"));
    let list = bench.sealed(&|args| bench.on(args), "Who judges", PATH, "\"judges\": []", &format!("\"judges\": [\n    \"{}\",\n    \"{}\"\n  ]", judge.account, other.account));
    bench.person_accepts(&list);
    landed(&bench.on(&["land", &list]));
    let owner = |args: &[&str]| bench.on(args);
    let change = Change::begins(&bench, &owner, "Mend the door");
    change.edits("a.txt", "red", "blue");
    let first = change.seals();
    bench.says(&judge, &first, "--ask", "Say why it is blue.");
    change.edits("a.txt", "blue", "white");
    let second = change.seals();
    bench.accepts(&other, &second);
    let (dry, _) = bench.lands(&second, 0);
    let run = bench.on(&["land", &second]);
    landed(&run);
    let ahead = run.err.split("has landed").next().unwrap();
    for told in [&dry.out[..], ahead] {
        for words in ["The change was handed in before.", "Say why it is blue.", &judge.account, &format!("--since {first}")] {
            assert!(told.contains(words), "`{words}`: {told}");
        }
    }
}
