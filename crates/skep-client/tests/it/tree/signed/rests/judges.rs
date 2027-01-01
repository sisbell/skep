//! The record of the judges names somebody only where its landing put in what the person had
//! said yes to, and each thing that tells so reads signed.

use super::lies::{gone, letters, unsigned};
use super::*;

/// How the record came, over `board`, where nobody is named by it.
#[track_caller]
pub(super) fn nobody(case: &Case, board: &Board, what: &str) -> Brought {
    let rests = case.over(board, &case.seal);
    match rests.whose.as_ref().expect("whose").judges() {
        Err(Nobody::NotBrought(brought)) => brought,
        other => panic!("{what}: {other:?}"),
    }
}

/// The seal, the yes and the record, each spoiled in turn: nobody is named, and it is told
/// which it was, apart from what could not be determined.
#[test]
fn a_record_whose_landing_is_lied_about_names_nobody() {
    let case = Case::new();
    let (seal, yes, state) = &case.record;
    let rig = &case.files.rig;
    let sealed_for = sealed_for(&case, seal);
    let statement = document_of(&rig.link(yes).from[0].start).unwrap() + ".1";
    let version = case.files.held[PATH].version.clone();
    let rows: [(&str, &str); 6] = [("the seal", seal), ("the yes", yes), ("what the yes says", &statement), ("the record", &version), ("the snapshot", state), ("the link to the seal", &sealed_for)];
    for (what, act) in rows {
        let at = case.at(act);
        assert!(matches!(nobody(&case, &case.lying(unsigned(at)), what), Brought::Otherwise { .. }) || what == "the snapshot", "{what}");
        let lost = row(at, |one| one["attest"] = Value::Null);
        assert!(matches!(nobody(&case, &case.lying(lost), what), Brought::Unknown { .. }), "{what}, its signature lost");
    }
    for (what, act) in [("the seal", seal), ("the record", &version)] {
        let whose = case.over(&case.lying(gone(act)), &case.seal).whose.unwrap();
        assert!(!matches!(whose.judges(), Ok(_) | Err(Nobody::NoRecord)), "{what}: {whose:?}");
    }
    // With other words, a judge more.
    let board = case.lying(letters(&case.files.held[PATH].file, "\"1.0.1.1.3\"", "\"1.0.1.1.7\""));
    assert!(!matches!(nobody(&case, &board, "other words"), Brought::Landed { .. }));
    // What the commands are told is the same.
    let mut reader = skep_client::tree::read::Reader::new(rig.board, None);
    let found = reader.at_address(case.files.now()).unwrap();
    let whose = skep_client::change::whose::Whose::read(&mut reader, &found).unwrap();
    assert_eq!(whose.judges().ok(), case.honest().whose.unwrap().judges().ok());
    assert!(whose.judges().is_ok());
}

/// A judge is taken out by a landing, and the older record is put back by an undo: nobody
/// counts, also where the board calls the undo a landing, gives it the link to the older
/// seal and leaves out the landing between.
#[test]
fn a_judge_who_was_taken_out_does_not_come_back() {
    let mut case = Case::new();
    let (both_named, one) = (naming(&[&case.judge.account, &case.other.account]), naming(&[&case.other.account]));
    let old = case.files.held[PATH].clone();
    let home = case.homes[0].clone();
    let seal = case.files.rig.seals(None, case.files.now(), &[case.files.changes(PATH, vec![Part::New(&one)])]);
    case.files.rig.judges(&home, &seal, Verdict::Accepted, &[]);
    case.files.puts(PATH, &one);
    let between = case.files.state(statement::ACT_LANDING, &[&seal]);
    case.seal = case.seals(None);
    assert_eq!(case.honest().whose.unwrap().judges().map(|says| says.judges.clone()), Ok(vec![case.other.account.clone()]));

    case.files.held.insert(PATH.to_string(), old);
    let undone = case.files.state(statement::ACT_UNDO, &[]);
    case.seal = case.seals(None);
    assert_eq!(nobody(&case, case.files.rig.board, "honest"), Brought::Replaced { landed: between.clone() });

    // The lies, one behind another: what the undo calls itself, its link, and the landing
    // between, which the board says was never replaced.
    let record = case.files.record.clone();
    let called = letters_of_the_statement(&record, statement::ACT_UNDO, statement::ACT_LANDING);
    assert!(!matches!(nobody(&case, &case.lying(called), "called a landing"), Brought::Landed { .. }));
    let (older, first) = (case.record.0.clone(), format!("{record}.0.1.1"));
    let sealed_for = read(case.files.rig.board, None, &frames::find_links_ftt(frames::T_SEALED_FOR, &older))["addrs"][0].as_str().unwrap().to_string();
    let linked: Told = Box::new({
        let (sealed_for, first) = (sealed_for.clone(), first.clone());
        move |_, asked, told| {
            if asked["op"] == "window_ftt" && asked.to_string().contains(&first) && asked.to_string().contains(frames::T_SEALED_FOR) {
                told["window"]["batch"] = json!([sealed_for]);
            }
        }
    });
    let from = json!([{"start": first, "width": "0.0.0.0.0.0.0.0.1"}]);
    let moved = link(&sealed_for, move |one| one["link"]["slots"][0] = from.clone());
    let replaces = {
        let (number, state) = (undone.rsplit_once('.').unwrap().1.parse::<u64>().unwrap() + 1, case.record.2.clone());
        link(&format!("{}.0.2.{number}", case.files.tree), move |one| one["link"]["slots"][1][0]["start"] = json!(state))
    };
    let all = both(vec![letters_of_the_statement(&record, statement::ACT_UNDO, statement::ACT_LANDING), linked, moved, replaces, gone(&between)]);
    assert!(!matches!(nobody(&case, &case.lying(all), "all of it"), Brought::Landed { .. }));
    assert!(both_named.contains(&case.judge.account));
}

fn letters_of_the_statement(record: &str, from: &'static str, to: &'static str) -> Told {
    told_otherwise(record, move |atom| atom.replace(&format!("\"{from}\""), &format!("\"{to}\"")))
}

/// A landing with no yes of the person's that is undone leaves those counting who counted;
/// one whose yes the board spoils names nobody, and no older record comes back by that.
#[test]
fn a_spoiled_yes_brings_no_older_record_back() {
    let mut case = Case::new();
    let (old, home) = (case.files.held[PATH].clone(), case.homes[0].clone());
    let only = naming(&[&case.other.account]);
    // By a no of theirs that was spoiled none comes back either: what it was is not told.
    {
        let seal = case.files.rig.seals(None, case.files.now(), &[case.files.changes(PATH, vec![Part::New(&only)])]);
        let no = case.files.rig.judges(&home, &seal, Verdict::Declined, &[]);
        case.files.puts(PATH, &only);
        case.files.state(statement::ACT_LANDING, &[&seal]);
        case.files.held.insert(PATH.to_string(), old.clone());
        case.files.state(statement::ACT_UNDO, &[]);
        case.seal = case.seals(None);
        assert!(case.honest().whose.unwrap().judges().is_ok(), "on their no it never landed by their word");
        assert!(!matches!(nobody(&case, &case.lying(unsigned(case.at(&no))), "a spoiled no"), Brought::Landed { .. }));
    }
    for says_yes in [false, true] {
        let seal = case.files.rig.seals(None, case.files.now(), &[case.files.changes(PATH, vec![Part::New(&only)])]);
        let yes = says_yes.then(|| case.files.rig.judges(&home, &seal, Verdict::Accepted, &[]));
        case.files.puts(PATH, &only);
        case.files.state(statement::ACT_LANDING, &[&seal]);
        case.files.held.insert(PATH.to_string(), old.clone());
        case.files.state(statement::ACT_UNDO, &[]);
        case.seal = case.seals(None);
        let honest = case.honest().whose.unwrap();
        assert_eq!(honest.judges().is_ok(), !says_yes, "{honest:?}");
        if let Some(yes) = yes {
            for board in [case.lying(unsigned(case.at(&yes))), case.lying(unsigned(case.at(&seal)))] {
                assert!(matches!(nobody(&case, &board, "spoiled"), Brought::Otherwise { .. }));
            }
            // The link of the landing to its seal, which the board says was written later.
            let own = read(case.files.rig.board, None, &frames::find_links_ftt(frames::T_SEALED_FOR, &seal))["addrs"][0].as_str().unwrap().to_string();
            let later = case.at(case.files.now());
            let board = case.lying(link(&own, move |one| one["at"] = json!(later)));
            assert!(matches!(nobody(&case, &board, "a link said to be later"), Brought::Unknown { .. } | Brought::Otherwise { .. }));
        }
    }
}

/// A record that quotes words of somebody else's document counts while the publication in
/// which those first went out reads signed; and a no of the person's that crosses their yes
/// keeps it from counting, signed or not.
#[test]
fn the_words_of_the_record_and_a_crossing_no_are_held_to() {
    let mut case = Case::new();
    let home = case.homes[0].clone();
    let text = naming(&[&case.other.account, &case.judge.account]);
    let (theirs, first) = case.other.file(&text);
    let width = text.len() as u64;
    let quotes = || vec![Part::Quoted(format!("{theirs}.0.1.1"), width)];
    let seal = case.files.rig.seals(None, case.files.now(), &[case.files.changes(PATH, quotes())]);
    case.files.rig.judges(&home, &seal, Verdict::Accepted, &[]);
    let held = case.files.held[PATH].clone();
    let version = case.files.rig.publishes(&Publishes { doc: Some(&held.file), base: Some((&held.version, held.text.len() as u64)), runs: vec![Placed::Quoted(format!("{theirs}.0.1.1"), width)], ..Publishes::default() });
    case.files.held.insert(PATH.to_string(), crate::tree::by_hand::Held { version, text, ..held });
    case.files.state(statement::ACT_LANDING, &[&seal]);
    case.seal = case.seals(None);
    assert!(case.honest().whose.unwrap().judges().is_ok());
    assert!(matches!(nobody(&case, &case.lying(unsigned(case.at(&first))), "its words"), Brought::Otherwise { .. }));
    let why = case.files.rig.says_why(None, "No.");
    let no = case.files.rig.names(&home, &[why], &[&seal], T_DECLINED, None);
    assert!(!matches!(nobody(&case, case.files.rig.board, "a crossing no"), Brought::Landed { .. }));
    assert!(matches!(nobody(&case, &case.lying(unsigned(case.at(&no))), "one that nobody signed"), Brought::Otherwise { .. }));
}

/// A landing that puts another list in, under a seal that the person accepted for something
/// else, names nobody: beside the honest one, which counts.
#[test]
fn a_yes_to_something_else_names_nobody() {
    let mut case = Case::new();
    let home = case.homes[0].clone();
    let elsewhere = case.maker.seals(None, case.files.now(), &[case.files.changes("README.md", vec![Part::New("# b\n")])]);
    case.files.rig.judges(&home, &elsewhere, Verdict::Accepted, &[]);
    case.files.puts("README.md", "# b\n");
    case.files.state(statement::ACT_LANDING, &[&elsewhere]);
    case.seal = case.seals(None);
    assert!(case.honest().whose.unwrap().judges().is_ok(), "a landing of another file changes nothing of it");
    case.files.puts(PATH, &naming(&[&case.maker.account]));
    let state = case.files.state(statement::ACT_LANDING, &[&elsewhere]);
    case.seal = case.seals(None);
    assert_eq!(nobody(&case, case.files.rig.board, "honest"), Brought::Otherwise { snapshot: state, what: Otherwise::NotInTheSeal { seal: elsewhere } });
}

/// A landing that goes by a seal which the person accepted for another project of theirs
/// names nobody, though that seal holds the very record that the landing put in.
#[test]
fn a_yes_to_the_record_of_another_project_names_nobody() {
    let person = Rig::new();
    let judge = nth_agent_of(&person, 1, 1, 791, 91);
    let (home, text) = (person.document(), naming(&[&judge.account]));
    let files = [("a.txt", "a\n", false), (PATH, &*naming(&[]), false)];
    let mut first = Files::new(person, &files);
    let seal = first.rig.seals(None, first.now(), &[first.changes(PATH, vec![Part::New(&text)])]);
    first.rig.judges(&home, &seal, Verdict::Accepted, &[]);
    let judges = |files: &Files| {
        let seal = files.rig.seals(None, files.now(), &[files.changes("a.txt", vec![Part::New("b\n")])]);
        Asks::new(files.rig.board, None).about(&seal, files.now()).unwrap().whose.unwrap().judges().map(|says| says.judges.clone())
    };
    first.puts(PATH, &text);
    first.state(statement::ACT_LANDING, &[&seal]);
    assert_eq!(judges(&first), Ok(vec![judge.account.clone()]), "in its own project it counts");

    let mut second = Files::new(first.rig, &files);
    second.puts(PATH, &text);
    let snapshot = second.state(statement::ACT_LANDING, &[&seal]);
    assert_eq!(judges(&second), Err(Nobody::NotBrought(Brought::Otherwise { snapshot, what: Otherwise::AnotherProjects { seal } })));
}
