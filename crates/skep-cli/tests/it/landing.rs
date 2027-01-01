//! WHAT A LANDING WOULD DO, AND WHY IT CANNOT BE (`skep land --dry-run`, SOURCE-CLIENT-1146),
//! by the command alone: a change that waits, with the same causes as `change show` and
//! `judge` give; THE PROJECT's FIRST JUDGE, whose list lands on the person's typed yes; each
//! file and each word of the record, held to what `change show` showed; WHOEVER IS NOT THE
//! OWNER, told who is; ANOTHER STATE, with the maker's next line; A SECRET that another
//! program handed in; WHOSE TURN IT IS, which names nobody whose word is not taken; and nothing
//! written at any of them. What the board takes of it stands in
//! the library's own tests.

use serde_json::{json, Value};
use skep_client::change::judges::{Judges, PATH};
use skep_client::tree::landed::{BaseHeld, Beneath, Landed};

use crate::change::{begun, head, later_state, publishes};
use crate::common::{s, skep, Passing, Run};
use crate::handing_in::sealed_at;
use crate::import::{a_token, document_of, op_of, Stand};
use crate::judging::{agent, digest_in, look};
use crate::sealing::A;
use crate::showing::causes;

const SAYS: &str = "It stuck in winter.";

/// A project of the claimant's with a list of judges that an import brought and that names
/// nobody, and a change of it that an agent of theirs handed in.
struct Bench {
    stand: Stand,
    project: String,
}

impl Bench {
    fn new() -> Bench {
        let stand = Stand::new();
        let folder = stand.folder("project", &[("a.txt", A.as_bytes()), ("src/b.txt", b"alpha\nbeta\n"), (PATH, Judges::default().text().as_bytes())]);
        let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
        Bench { stand, project }
    }

    fn on(&self, args: &[&str]) -> Run {
        skep(&[args, &["--board", &self.stand.at, "--dir", s(&self.stand.store)]].concat(), &[], None)
    }

    /// Hands in a change by `by`: `path` with `new` in the place of `old`.
    #[track_caller]
    fn sealed(&self, by: &dyn Fn(&[&str]) -> Run, title: &str, path: &str, old: &str, new: &str) -> String {
        let change = begun(&by(&["change", "new", "--hidden", "-m", title, "--tree", &self.project]));
        assert_eq!(by(&["edit-text", path, "--change", &change, "--old", old, "--new", new]).code, 0);
        let told = document_of(&by(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"]));
        sealed_at(&by(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={}", digest_in(&told))]))
    }

    /// The dry run of a landing by the owner, in words and as a document: neither writes.
    #[track_caller]
    fn lands(&self, seal: &str, code: i32) -> (Run, Value) {
        let stood = head(&self.stand);
        let (run, document) = (self.on(&["land", seal, "--dry-run"]), self.on(&["land", seal, "-n", "--json"]));
        assert_eq!((run.code, document.code, head(&self.stand)), (code, code, stood), "{run:?} {document:?}");
        (run, document_of(&document))
    }
}

/// A change waits while nobody judges: whoever lands is told what `change show` tells, and
/// what would mend it; and whoever does not own the project, the maker among them, who does.
#[test]
fn a_change_that_waits_says_what_for_and_others_are_told_who_lands() {
    let bench = Bench::new();
    let (stand, maker) = (&bench.stand, agent(&bench.stand, "maker"));
    let seal = bench.sealed(&|args| maker.runs(stand, args), "Mend the door", "a.txt", "red", "blue");
    let (run, told) = bench.lands(&seal, 3);
    assert!(run.out.is_empty() && run.err.starts_with(&format!("skep: not yet: 'Mend the door', made by {}, as it was sealed at {seal}, would not land. Nothing was written.", maker.account)), "{run:?}");
    let shown = look(stand, &seal);
    assert_eq!((&told["ending"], &told["outcome"], &told["next"], &told["signed"]), (&json!("not_yet"), &json!("refused"), &Value::Null, &json!("signed")), "{told}");
    assert_eq!([causes(&told), vec!["build_lands_nothing"]].concat(), causes(&shown));
    assert_eq!((&told["turn"], &told["digest"], &shown["signed"]), (&shown["turn"], &shown["digest"], &json!("signed")));
    for cause in told["causes"].as_array().unwrap() {
        let said = cause["said"].as_str().unwrap();
        assert!(run.err.contains(said) && shown["said"].to_string().contains(&json!(said).to_string()[1..40]), "{said}");
    }

    let nobody = stand.dir.path().join("nobody");
    let guest = skep(&["land", &seal, "--dry-run", "--board", &stand.at, "--dir", s(&nobody)], &[], None);
    for (run, words) in [(maker.runs(stand, &["land", &seal, "--dry-run"]), "You made the change, and your part ended when you handed it in."), (guest, "This line names no account")] {
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("the project {} is owned by 1.0.1, and that account alone lands a change in it.", bench.project)) && run.err.contains(words), "{run:?}");
    }
    let stranger = agent(stand, "stranger");
    let told = document_of(&stranger.runs(stand, &["land", &seal, "--dry-run", "--json"]));
    assert_eq!((&told["is"], &told["owner"], &told["maker"]), (&json!("not_the_owners"), &json!("1.0.1"), &json!(maker.account)), "{told}");

    // Without the dry run, and of what is no seal.
    let real = bench.on(&["land", &seal]);
    assert!(real.code == 3 && real.err.contains("this build lands no change yet. Nothing was written.") && real.err.contains(&format!("`skep land {seal} --dry-run ")), "{real:?}");
    let page = seal.rsplit_once('.').unwrap().0;
    let run = bench.on(&["land", page, "--dry-run"]);
    assert!(run.code == 3 && run.err.contains(&format!("Its newest is {seal}: `skep change show {seal} ")), "{run:?}");
}

/// The project gets its first judge: the list waits for the person's word alone, and would
/// land with it. Every file and every word of the record is told, as `change show` showed the
/// change; and while it could land another change waits behind it.
#[test]
fn the_list_of_judges_would_land_on_the_persons_word_and_goes_first() {
    let bench = Bench::new();
    let (stand, reader) = (&bench.stand, agent(&bench.stand, "reader"));
    let other = bench.sealed(&|args| bench.on(args), "Mend the door", "a.txt", "red", "blue");
    let list = bench.sealed(&|args| bench.on(args), "Who judges", PATH, "\"judges\": []", &format!("\"judges\": [\n    \"{}\"\n  ]", reader.account));
    let read = digest_in(&look(stand, &list));
    let judge = ["judge", &list, "--accept", "-m", "It is right.", "--read", &read];

    // A judge's yes in its place lets nothing in.
    let owed = document_of(&reader.runs(stand, &[&judge[..], &["--json"]].concat()));
    assert_eq!(reader.runs(stand, &[&judge[..], &[&format!("--yes={}", digest_in(&owed))]].concat()).code, 0);
    let (_, told) = bench.lands(&list, 3);
    assert_eq!((causes(&told), &told["turn"]), (vec!["no_yes_of_the_person"], &json!({"is": "person", "accounts": ["1.0.1"]})), "{told}");
    assert_eq!(causes(&bench.lands(&other, 3).1), ["no_judge"]);

    let (code, _, seen) = crate::publish::at_a_terminal(stand, &judge, "accept\n");
    assert_eq!(code, 0, "{seen}");
    let (run, told) = bench.lands(&list, 0);
    assert!(run.err.is_empty() && run.out.starts_with(&format!("would land: 'Who judges', made by 1.0.1, as it was sealed at {list}, into ")), "{run:?}");
    let shown = look(stand, &list);
    let paths = |told: &Value| told["files"].as_array().unwrap().iter().map(|file| file["path"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!((paths(&told), &told["digest"], &told["ending"]), (paths(&shown), &shown["digest"], &json!("would_land")));
    let statement = told["record"]["statement"].as_str().unwrap();
    assert!(run.out.contains(&format!("  {}\"read\":\"{}\"", statement.split("\"read\":").next().unwrap(), shown["digest"].as_str().unwrap())), "the words of the record: {}", run.out);
    let record = Landed::of(statement.as_bytes()).expect("the one spelling");
    assert_eq!((&json!(record.base), record.base_held, record.files.len(), record.files[0].beneath), (&shown["state"], BaseHeld::Kept, 1, Some(Beneath::Kept)), "the import stands here: {statement}");
    assert_eq!(told["links"].as_array().unwrap().last().unwrap()["names"], json!([list]));
    for words in ["The board was not asked what it would make of this landing", "No build and no test was run over the change", "does not hold your yes to that yet", "A landing asks for no yes", "The board could have kept back a decline", "the next version of ", "it was held to the SHA-256 that this machine has of it"] {
        assert!(run.out.contains(words), "`{words}`: {}", run.out);
    }

    let (_, behind) = bench.lands(&other, 3);
    assert_eq!((causes(&behind), &behind["causes"][1]["seal"]), (vec!["no_judge", "list_of_judges_goes_first"], &json!(list)), "{behind}");
    assert_eq!(causes(&look(stand, &other)), ["no_judge", "list_of_judges_goes_first", "build_lands_nothing"]);
}

/// Over another state it is refused with both states and the maker's next line; and a token
/// that the maker's program let out is told by its kind and its place alone.
#[test]
fn another_state_and_a_secret_are_refused_and_no_wait_helps() {
    let bench = Bench::new();
    let (stand, token) = (&bench.stand, a_token());
    let seal = bench.sealed(&|args| bench.on(args), "Mend the door", "a.txt", "red", "KEYS");
    let (board, _) = stand.past_the_door();
    // The board gives another word than the maker's, as if their program had let it out.
    let (from, to) = ("KEYS", token.clone());
    stand.under(move |_, body| {
        if !["retrieve_v", "retrieve_i"].contains(&op_of(body).as_str()) {
            return Passing::On;
        }
        let skep_client::board::Answer::Document(answer) = board.op(None, &serde_json::from_slice(body).unwrap()).unwrap() else { panic!("closed") };
        let answer = answer.to_string();
        if answer.contains(from) { Passing::Answered(200, answer.replace(from, &to)) } else { Passing::On }
    });
    let run = bench.on(&["land", &seal, "--dry-run"]);
    assert!(run.code != 0 && !format!("{}{}", run.out, run.err).contains(&token), "{run:?}");
    stand.under(|_, _| Passing::On);

    let (was, now) = stand.asked(|board, token| later_state(&stand.store, board, token, &bench.project, None));
    let (run, told) = bench.lands(&seal, 3);
    assert!(run.err.starts_with("skep: refused: ") && run.err.contains(&was) && run.err.contains(&now) && run.err.contains("No record is left of this refusal"), "{run:?}");
    assert_eq!((&told["ending"], &told["next"]), (&json!("refused"), &json!({"command": "skep change update", "same": false, "whose": "1.0.1"})), "{told}");
    assert!(causes(&told).contains(&"another_state"), "{told}");
}

/// Whose turn it is names nobody whose word is not taken, and the maker where their act alone
/// helps: where the list of judges lists a folder for the person no judge is next, by `land`
/// and by `change show`; and what looks like a secret in the words is the maker's to take out.
#[test]
fn whose_turn_it_is_names_who_can_act() {
    let stand = Stand::new();
    let of = |judge: &str| Judges { judges: vec![judge.to_string()], person_folders: vec!["src".to_string()], ..Judges::default() }.text();
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), ("src/b.txt", b"alpha\n"), (PATH, of("1.0.1.1.9").as_bytes())]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let bench = Bench { stand, project };
    let (stand, maker, judge) = (&bench.stand, agent(&bench.stand, "maker"), agent(&bench.stand, "judge"));
    let list = bench.sealed(&|args| bench.on(args), "Who judges", PATH, "1.0.1.1.9", &judge.account);
    crate::landed::says_yes(stand, &list, &digest_in(&look(stand, &list)));
    let (_, planned) = bench.lands(&list, 0);
    crate::landed::lands_with(stand, &bench.project, &list, planned["record"]["statement"].as_str().unwrap());

    // The person lets the value past on this machine, and stops it again once it is handed in.
    let (token, file) = (a_token(), stand.dir.path().join("value.txt"));
    std::fs::write(&file, format!("{token}\n")).unwrap();
    let (code, _, seen) = crate::publish::at_a_terminal(stand, &["allow", s(&file)], "allow\n");
    assert_eq!(code, 0, "{}", seen.replace(&token, "<the token>"));
    let seal = bench.sealed(&|args| maker.runs(stand, args), "Mend the door", "a.txt", "red", &token);

    let (run, told) = bench.lands(&seal, 3);
    let shown = look(stand, &seal);
    for told in [&told, &shown] {
        assert_eq!(causes(told)[..2], ["no_yes_of_a_judge", "files_wait_for_the_person"], "{told}");
        assert_eq!(told["turn"], json!({"is": "person", "accounts": ["1.0.1"]}), "{told}");
    }
    let turn = "Whose turn it is: that of the person whose project it is, 1.0.1: to say yes to a change of the list of its judges that names no file.";
    assert!(run.err.contains(turn) && run.err.contains("One of those judges mends that. But no word is taken on this change while"), "{run:?}");
    assert!(shown["said"].to_string().contains(turn), "{shown}");
    let refused = judge.runs(stand, &["judge", &seal, "--accept", "-m", "Good.", "--read", &digest_in(&shown)]);
    assert!(refused.code == 3 && refused.err.contains("no word is taken on any other"), "{refused:?}");

    let undone = bench.on(&["allow", "--undo", s(&file)]);
    assert_eq!(undone.code, 0, "{}", undone.err.replace(&token, "<the token>"));
    let (run, told) = bench.lands(&seal, 3);
    assert!(!format!("{}{}{told}", run.out, run.err).contains(&token), "the value is never told");
    assert!(causes(&told).contains(&"secret") && run.err.contains(&format!("Whose turn it is: that of its maker, {}: ", maker.account)), "{run:?}");
    assert_eq!((&told["turn"], &told["ending"]), (&json!({"is": "maker", "accounts": [maker.account]}), &json!("refused")));
}
