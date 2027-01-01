//! A LANDING BY THE COMMAND (`skep land`, SOURCE-CLIENT-1146), with no act written by hand:
//! A PROJECT's FIRST JUDGE, whose list lands on the person's typed yes, and the next change on
//! that judge's; a second list, by which another judges; WHAT STANDS THEN, held to what was
//! judged, file by file; A SEAL THAT LANDED, as `land`, `change show` and `judge` tell it, and
//! the yes to a further seal, which a landing voids; the change MOVED PAST ITS OWN LANDING, by
//! the line that a refusal names. How a run is stopped stands in `stopped`, and what comes
//! between its looks in `between`; what this machine keeps of it in `known`.

use serde_json::{json, Value};
use skep_client::change::judges::PATH;
use skep_client::tree::landed::{BaseHeld, Beneath, Landed};

use crate::change::{begun, head};
use crate::common::{s, skep, Run};
use crate::handing_in::sealed_at;
use crate::import::{document_of, Stand};
use crate::judging::{agent, digest_in, judged, look, Agent};
use crate::landing::{Bench, SAYS};
use crate::showing::causes;

mod between;
mod known;
mod stopped;

/// The one line on stdout of a landing: the new state.
#[track_caller]
pub fn landed(run: &Run) -> String {
    assert!(run.code == 0 && run.out.lines().count() == 1, "{run:?}");
    run.out.trim_end().strip_prefix("landed ").unwrap_or_else(|| panic!("{run:?}")).to_string()
}

/// A change of somebody's, edited and handed in again and again.
struct Change<'b> {
    bench: &'b Bench,
    by: &'b dyn Fn(&[&str]) -> Run,
    at: String,
}

impl<'b> Change<'b> {
    fn begins(bench: &'b Bench, by: &'b dyn Fn(&[&str]) -> Run, title: &str) -> Change<'b> {
        Change { bench, by, at: begun(&by(&["change", "new", "--hidden", "-m", title, "--tree", &bench.project])) }
    }

    fn edits(&self, path: &str, old: &str, new: &str) {
        let run = (self.by)(&["edit-text", path, "--change", &self.at, "--old", old, "--new", new]);
        assert_eq!(run.code, 0, "{run:?}");
    }

    /// The digest of what a seal of it states.
    fn states(&self) -> String {
        digest_in(&document_of(&(self.by)(&["seal", "-m", SAYS, "--change", &self.at, "--dry-run", "--json"])))
    }

    fn seals_on(&self, yes: &str) -> Run {
        (self.by)(&["seal", "-m", SAYS, "--change", &self.at, &format!("--yes={yes}")])
    }

    fn seals(&self) -> String {
        sealed_at(&self.seals_on(&self.states()))
    }

    fn moves(&self) -> Run {
        let run = (self.by)(&["change", "update", "--change", &self.at]);
        assert!(run.code == 0 && head(&self.bench.stand) > 0, "{run:?}");
        run
    }
}

impl Bench {
    /// Has `judge` say `word` of the seal, by their own command: the link of that word.
    #[track_caller]
    pub fn says(&self, judge: &Agent, seal: &str, word: &str, why: &str) -> String {
        let line = ["judge", seal, word, "-m", why, "--read", &digest_in(&look(&self.stand, seal))];
        let owed = document_of(&judge.runs(&self.stand, &[&line[..], &["--json"]].concat()));
        judged(&judge.runs(&self.stand, &[&line[..], &[&format!("--yes={}", digest_in(&owed))]].concat()))
    }

    #[track_caller]
    pub fn accepts(&self, judge: &Agent, seal: &str) -> String {
        self.says(judge, seal, "--accept", "Good.")
    }

    /// Has the person say yes to the list of judges that was sealed as `seal`.
    #[track_caller]
    fn person_accepts(&self, seal: &str) {
        crate::landed::says_yes(&self.stand, seal, &digest_in(&look(&self.stand, seal)));
    }

    /// The project's first judge: `judge`, by a list that the person says yes to and that lands
    /// by the command. Its seal, and the state.
    #[track_caller]
    pub fn gets_its_judge(&self, judge: &Agent) -> (String, String) {
        let list = self.sealed(&|args| self.on(args), "Who judges", PATH, "\"judges\": []", &format!("\"judges\": [\n    \"{}\"\n  ]", judge.account));
        self.person_accepts(&list);
        let state = landed(&self.on(&["land", &list]));
        (list, state)
    }

    /// `skep land` of `seal` under `--json`: the run, and its document.
    fn lands_as_a_document(&self, seal: &str) -> (Run, Value) {
        let run = self.on(&["land", seal, "--json"]);
        let document = document_of(&run);
        (run, document)
    }

    /// The project as somebody with no account writes it out: each file, and whether it may be
    /// run.
    fn written_out(&self, name: &str) -> std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
        let (folder, nobody) = (self.stand.dir.path().join(name), self.stand.dir.path().join("nobody"));
        let run = skep(&["export", &self.project, s(&folder), "--board", &self.stand.at, "--dir", s(&nobody)], &[], None);
        assert_eq!(run.code, 0, "{run:?}");
        crate::common::tree(&folder).into_iter().filter(|(path, _)| !path.starts_with(".skep-folder")).collect()
    }

    /// The states of the project that a landing made, by what the record of each gives as the
    /// state beneath it.
    fn states_back(&self) -> Vec<String> {
        self.stand.asked(|board, _| {
            let mut all = vec![skep_client::tree::read::Reader::new(board, None).current(&self.project).unwrap().acted.snapshot];
            while let Some(base) = record_of(board, all.last().unwrap()) {
                all.push(base);
            }
            all
        })
    }
}

/// The state beneath the one at `state`, by the record of the landing that made it.
fn record_of(board: &skep_client::board::Board, state: &str) -> Option<String> {
    let link = crate::change::asked(board, None, &skep_client::board::frames::read_link(&[state]))["links"][0]["link"]["slots"][0][0]["start"].as_str().unwrap().to_string();
    let words = crate::change::asked(board, None, &skep_client::board::frames::retrieve_i(&[(&link, 1)]));
    Landed::of(words["items"][0]["value"]["atom"].as_str().unwrap_or_else(|| panic!("{words}")).as_bytes()).ok().map(|record| record.base)
}

/// Nobody judges yet: a list lands on the person's typed yes alone, and no judge's stands in its
/// place; the next change lands on the yes of the judge that it named, and not without. A second
/// list is handed in again after the person's yes, and that yes lets neither in; what the board
/// is asked never asks it to let an older seal in. From its landing on the first judge lets
/// nothing in, and the second does.
#[test]
fn a_project_gets_its_judges_and_changes_land_on_their_word() {
    let bench = Bench::new();
    let stand = &bench.stand;
    let [maker, first, second] = ["maker", "first", "second"].map(|name| agent(stand, name));
    let asked: std::sync::Arc<std::sync::Mutex<Vec<Value>>> = std::sync::Arc::default();
    let heard = asked.clone();
    stand.under(move |_, body| {
        if matches!(crate::import::op_of(body).as_str(), "land" | "land_preview") {
            heard.lock().unwrap().push(serde_json::from_slice(body).unwrap());
        }
        crate::common::Passing::On
    });

    let owner = |args: &[&str]| bench.on(args);
    let list = bench.sealed(&owner, "Who judges", PATH, "\"judges\": []", &format!("\"judges\": [\n    \"{}\"\n  ]", first.account));
    bench.accepts(&first, &list);
    let (run, told) = bench.lands_as_a_document(&list);
    assert_eq!((run.code, causes(&told), &told["ending"]), (3, vec!["no_yes_of_the_person"], &json!("not_yet")), "{told}");
    bench.person_accepts(&list);
    let run = bench.on(&["land", &list]);
    let state = landed(&run);
    for words in ["About to land 'Who judges', made by 1.0.1, as it was sealed at ", "what goes out is public for good, and where the project gets another state first, nothing lands", "This line asks for no yes before it lands the change; with `--dry-run` it looks for the same, and writes nothing.", "No build and no test was run over the change", "does not hold the person's yes to that yet", "It was read back: the landing reads signed", "This machine keeps the new state, as it was sent", &format!("'Who judges', made by 1.0.1, as it was sealed at {list}, has landed: it is in the project {} now, by the state {state}", bench.project)] {
        assert!(run.err.contains(words), "`{words}`: {}", run.err);
    }
    assert_eq!(run.err.matches("does not hold the person's yes").count(), 1, "{}", run.err);

    // The next change, by the judge whom the list names.
    let agents = |args: &[&str]| maker.runs(stand, args);
    let seal = bench.sealed(&agents, "Mend the door", "a.txt", "red", "blue");
    bench.accepts(&second, &seal);
    let (run, told) = bench.lands_as_a_document(&seal);
    assert_eq!((run.code, causes(&told), &told["turn"]), (3, vec!["no_yes_of_a_judge"], &json!({"is": "judge", "accounts": [first.account]})), "{told}");
    bench.accepts(&first, &seal);
    landed(&bench.on(&["land", &seal]));

    // A second list, handed in again behind the person's yes.
    let change = Change::begins(&bench, &owner, "Another judges");
    change.edits(PATH, &first.account, "1.0.1.1.9");
    let older = change.seals();
    bench.person_accepts(&older);
    change.edits(PATH, "1.0.1.1.9", &second.account);
    let newer = change.seals();
    let waits = bench.sealed(&agents, "Mend the gate", "a.txt", "green", "yellow");
    bench.accepts(&first, &waits);
    for (seal, causes_of) in [(&older, "newer_seal"), (&newer, "no_yes_of_the_person")] {
        let (run, told) = bench.lands_as_a_document(seal);
        assert!(run.code == 3 && causes(&told).contains(&causes_of), "{told}");
    }
    bench.person_accepts(&newer);
    let (run, told) = bench.lands_as_a_document(&waits);
    assert_eq!((run.code, causes(&told)), (3, vec!["list_of_judges_goes_first"]), "a change that could land waits: {told}");
    landed(&bench.on(&["land", &newer]));

    let seal = bench.sealed(&agents, "Mend the gate again", "a.txt", "green", "yellow");
    bench.accepts(&first, &seal);
    let (run, told) = bench.lands_as_a_document(&seal);
    assert_eq!((run.code, causes(&told), &told["turn"]), (3, vec!["no_yes_of_a_judge"], &json!({"is": "judge", "accounts": [second.account]})), "the one who was taken out lets nothing in: {told}");
    bench.accepts(&second, &seal);
    landed(&bench.on(&["land", &seal]));
    assert_eq!(bench.states_back().len(), 5, "four landings, one after the other, over the import's");

    let asked = asked.lock().unwrap();
    assert_eq!(asked.iter().map(|one| one["op"].as_str().unwrap()).collect::<Vec<_>>(), ["land_preview", "land"].repeat(4));
    assert!(asked.iter().all(|one| one.get("allow_older_seal").is_none()));
}

/// A change lands whole: each file is as the seal gives it, by bytes and by whether it may be
/// run, for somebody with no account, and no other file is touched. The record is the one that
/// the dry run showed. Said once more, the line names that landing and ends 0; `change show` and
/// `judge` say so too, and nobody asks for a move, also once others have landed.
#[test]
fn what_landed_is_what_was_judged_and_everybody_is_told() {
    let bench = Bench::new();
    let (stand, maker, judge) = (&bench.stand, agent(&bench.stand, "maker"), agent(&bench.stand, "judge"));
    bench.gets_its_judge(&judge);
    let agents = |args: &[&str]| maker.runs(stand, args);
    let seal = bench.sealed(&agents, "Mend the door", "a.txt", "red", "blue");
    bench.accepts(&judge, &seal);
    let sealed = stand.dir.path().join("sealed");
    assert_eq!(skep(&["export", "--seal", &seal, s(&sealed), "--board", &stand.at, "--dir", s(&stand.dir.path().join("nobody"))], &[], None).code, 0);
    let (before, (_, planned)) = (bench.written_out("before"), bench.lands(&seal, 0));

    let (run, told) = bench.lands_as_a_document(&seal);
    let state = told["state_now"].as_str().unwrap().to_string();
    assert_eq!((run.code, &told["ending"], &told["outcome"], &told["was_landed_by_this_line"], &told["kept_here"], &told["read_back"]), (0, &json!("landed"), &json!("done"), &json!(true), &json!(true), &json!(true)), "{told}");
    let after = bench.written_out("after");
    let of_the_seal: std::collections::BTreeMap<_, _> = crate::common::tree(&sealed).into_iter().filter(|(path, _)| !path.starts_with(".skep-folder")).collect();
    assert_eq!(after, of_the_seal, "each file as the seal gives it");
    let changed: Vec<_> = after.iter().filter(|(path, text)| before.get(*path) != Some(text)).map(|(path, _)| path.to_str().unwrap().to_string()).collect();
    assert_eq!((changed, after.len()), (vec!["a.txt".to_string()], before.len()));
    let of = |told: &Value| Landed::of(told["record"]["statement"].as_str().unwrap().as_bytes()).expect("the one spelling");
    let (record, shown) = (of(&told), of(&planned));
    assert_eq!(Landed { read_at: shown.read_at, ..record.clone() }, shown, "the record is the one that the dry run shows, at the position of the last look");
    assert!(record.read_at >= shown.read_at && record.base_held == BaseHeld::Kept && record.files[0].beneath != Some(Beneath::NotLookedAt), "{record:?}");

    for n in 0..2 {
        let run = bench.on(&["land", &seal]);
        assert!(run.code == 0 && run.out == format!("unchanged {state}\n") && run.err.contains("it is in the project, since ") && run.err.contains("wrote nothing."), "{run:?}");
        let (_, told) = bench.lands_as_a_document(&seal);
        assert_eq!((&told["ending"], &told["outcome"], &told["landed"]["state"], &told["was_landed_by_this_line"]), (&json!("unchanged"), &json!("unchanged"), &json!(state), &json!(false)), "{told}");
        let (_, told) = bench.lands(&seal, 0);
        assert_eq!((&told["ending"], &told["dry_run"]), (&json!("unchanged"), &json!(true)));
        let shown = look(stand, &seal);
        assert_eq!((causes(&shown), &shown["turn"]["is"], &shown["landed"]["state"]), (vec![], &json!("landed"), &json!(state)), "{shown}");
        for words in ["it is in the project, since ", "Whose turn it is: nobody's. The change is in the project"] {
            assert!(shown["said"].to_string().contains(words), "`{words}`: {shown}");
        }
        for of in [&shown, &told] {
            assert!(!of["said"].to_string().contains("change update") && !of["said"].to_string().contains("is not known"), "{of}");
        }
        let word = judge.runs(stand, &["judge", &seal, "--decline", "-m", "Too late.", "--read", &digest_in(&shown)]);
        assert!(word.code == 3 && word.out.contains("THE CHANGE HAS LANDED: it is in the project, since ") && word.out.contains("No word on it takes it out again"), "{word:?}");
        if n == 0 {
            for (old, new) in [("green", "pink"), ("pink", "green")] {
                let next = bench.sealed(&agents, "Another", "a.txt", old, new);
                bench.accepts(&judge, &next);
                landed(&bench.on(&["land", &next]));
            }
        }
    }
}

/// A yes to hand in a further seal that was given before the last one landed is not taken after
/// it: the statement is given anew, and its digest is another.
#[test]
fn a_landing_voids_the_yes_to_a_further_seal() {
    let bench = Bench::new();
    let owner = |args: &[&str]| bench.on(args);
    let judge = agent(&bench.stand, "judge");
    let change = Change::begins(&bench, &owner, "Who judges");
    change.edits(PATH, "\"judges\": []", &format!("\"judges\": [\n    \"{}\"\n  ]", judge.account));
    let list = change.seals();
    bench.person_accepts(&list);
    change.edits(PATH, &judge.account, "1.0.1.1.9");
    let yes = change.states();
    assert_eq!(change.states(), yes, "nothing moved");
    let state = landed(&bench.on(&["land", &list]));
    let stood = head(&bench.stand);
    let run = change.seals_on(&yes);
    assert!(run.code == 3 && run.out.contains(&state) && run.err.contains("something of it has changed") && head(&bench.stand) == stood, "{run:?}");
    assert_ne!(change.states(), yes);
}

/// The change goes on past its own landing: it is moved, edited and handed in over the state
/// that it made, with what it did before taken for done.
#[test]
fn a_change_moves_past_its_own_landing() {
    let bench = Bench::new();
    let (owner, judge) = (|args: &[&str]| bench.on(args), agent(&bench.stand, "judge"));
    let change = Change::begins(&bench, &owner, "Who judges");
    change.edits(PATH, "\"judges\": []", &format!("\"judges\": [\n    \"{}\"\n  ]", judge.account));
    let list = change.seals();
    bench.person_accepts(&list);
    let state = landed(&bench.on(&["land", &list]));
    change.edits(PATH, &judge.account, "1.0.1.1.9");
    let run = change.moves();
    let all = format!("{}{}", run.out, run.err);
    assert!(all.contains(&format!("The seal {list} of this change has landed: it made the state {state}")) && all.contains("1 edit that was made went along since the seal that has landed"), "{all}");
    let second = change.seals();
    let shown = look(&bench.stand, &second);
    assert_eq!((&shown["state"], shown["files"].as_array().unwrap().len()), (&json!(state), 1), "{shown}");
    bench.person_accepts(&second);
    landed(&bench.on(&["land", &second]));
}

/// The line that a refusal names, typed: the change moves, and lands over the newer state.
#[test]
fn the_next_line_of_another_state_mends_it() {
    let bench = Bench::new();
    let (stand, judge) = (&bench.stand, agent(&bench.stand, "judge"));
    bench.gets_its_judge(&judge);
    let owner = |args: &[&str]| bench.on(args);
    let change = Change::begins(&bench, &owner, "Mend the door");
    change.edits("a.txt", "red", "blue");
    let first = change.seals();
    bench.accepts(&judge, &first);
    // Another change lands first.
    let other = bench.sealed(&owner, "Mend the gate", "src/b.txt", "alpha", "omega");
    bench.accepts(&judge, &other);
    let was = look(stand, &first)["state"].as_str().unwrap().to_string();
    let now = landed(&bench.on(&["land", &other]));
    let stood = head(stand);
    let (run, told) = bench.lands_as_a_document(&first);
    assert_eq!((run.code, causes(&told), &told["ending"], &told["outcome"], &told["next"]), (3, vec!["another_state"], &json!("refused"), &json!("refused"), &json!({"command": "skep change update", "same": false, "whose": "1.0.1"})), "{told}");
    assert_eq!(head(stand), stood, "nothing was sent back, and no record of the refusal is left");
    let run = bench.on(&["land", &first]);
    assert!(run.code == 3 && run.err.contains(&was) && run.err.contains(&now) && run.err.contains("No record is left of this refusal"), "{run:?}");
    change.moves();
    let second = change.seals();
    bench.accepts(&judge, &second);
    landed(&bench.on(&["land", &second]));
}

/// The project was made of a folder, and a change lands in it. With skep's own record taken out
/// of the folder, the line that imported it finds the project all the same and plans no second
/// one: with the files as they were, the one that landed is behind; once an export wrote it, each
/// is as the project has it; and one that was edited by hand is named.
#[test]
fn the_folder_finds_its_project_behind_a_landing_of_the_command() {
    let bench = Bench::new();
    let (stand, judge) = (&bench.stand, agent(&bench.stand, "judge"));
    bench.gets_its_judge(&judge);
    let seal = bench.sealed(&|args| bench.on(args), "Mend the door", "a.txt", "red", "blue");
    bench.accepts(&judge, &seal);
    landed(&bench.on(&["land", &seal]));
    let folder = stand.dir.path().join("project");
    let without = |name: &str| std::fs::rename(folder.join(".skep-folder"), stand.dir.path().join(name)).unwrap();
    let plans = || {
        let stood = head(stand);
        let run = stand.import(&[s(&folder), "--published", "--dry-run"]);
        assert_eq!(head(stand), stood, "{run:?}");
        run
    };
    without("as-imported");
    let run = plans();
    assert!(run.code == 0 && run.out.starts_with("unchanged ") && run.err.contains("behind the project, which has a newer version by what has landed in it since: .skep-judges.json, a.txt."), "{run:?}");
    // Its record back in its place, an export brings what landed.
    std::fs::rename(stand.dir.path().join("as-imported"), folder.join(".skep-folder")).unwrap();
    assert_eq!(stand.export(&[&bench.project, s(&folder)]).code, 0);
    assert!(std::fs::read_to_string(folder.join("a.txt")).unwrap().contains("blue"));
    without("as-landed");
    let run = plans();
    assert!(run.code == 0 && run.out.starts_with("unchanged ") && run.err.contains("Every file here is as the project has it."), "{run:?}");
    std::fs::write(folder.join("a.txt"), "by hand\n").unwrap();
    let run = plans();
    assert!(run.code == 3 && run.err.contains("a.txt (changed)") && !run.err.contains("would bring in"), "{run:?}");
}

/// Whoever does not own the project lands nothing, and is told who does; the page of a change is
/// no seal; and neither writes.
#[test]
fn nobody_but_the_owner_lands() {
    let bench = Bench::new();
    let (stand, maker) = (&bench.stand, agent(&bench.stand, "maker"));
    let seal = bench.sealed(&|args| maker.runs(stand, args), "Mend the door", "a.txt", "red", "blue");
    let stood = head(stand);
    let run = maker.runs(stand, &["land", &seal]);
    assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("the project {} is owned by 1.0.1, and that account alone lands a change in it.", bench.project)) && run.err.contains("Nothing was written."), "{run:?}");
    let page = seal.rsplit_once('.').unwrap().0;
    let run = bench.on(&["land", page]);
    assert!(run.code == 3 && run.err.contains(&format!("Its newest is {seal}: `skep change show {seal} ")), "{run:?}");
    assert_eq!(head(stand), stood);
}

