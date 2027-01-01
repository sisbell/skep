//! What stands behind a state tells how its record of the judges came there: each landing that
//! changed it, the link to what was sealed for that, and the states between.

use super::judges::nobody;
use super::lies::{gone, link_signed, unsigned};
use super::*;

/// Lands `text` as the record, where the person `says` so of its seal: the seal, and the state.
fn lands(case: &mut Case, text: &str, says: Option<Verdict>) -> (String, String) {
    let seal = sealed(case, vec![Part::New(text)]);
    if let Some(verdict) = says {
        case.files.rig.judges(&case.homes[0], &seal, verdict, &[]);
    }
    case.files.puts(PATH, text);
    let state = case.files.state(statement::ACT_LANDING, &[&seal]);
    case.seal = case.seals(None);
    (seal, state)
}

fn sealed(case: &Case, parts: Vec<Part<'_>>) -> String {
    case.files.rig.seals(None, case.files.now(), &[case.files.changes(PATH, parts)])
}

fn names_somebody(case: &Case) -> bool {
    case.honest().whose.unwrap().judges().is_ok()
}

/// Whether a landing changed the record is told by the state that it made and by the one
/// before it: what leads to the record in either has to be signed.
#[test]
fn both_states_of_a_landing_are_held_to() {
    let mut case = Case::new();
    let before = case.files.piece_of(&case.files.held[PATH].path).to_string();
    let only = naming(&[&case.other.account]);
    lands(&mut case, &only, Some(Verdict::Accepted));
    assert!(names_somebody(&case));
    assert!(matches!(nobody(&case, &case.lying(unsigned(case.at(&before))), "the state before"), Brought::Otherwise { what: Otherwise::NotSigned(_), .. }));

    // A landing without their yes that an undo took back: those count who counted, where all
    // of it is signed.
    let mut case = Case::new();
    let old = case.files.held[PATH].clone();
    lands(&mut case, &naming(&[]), None);
    let made = case.files.piece_of(&case.files.held[PATH].path).to_string();
    case.files.held.insert(PATH.to_string(), old);
    case.files.state(statement::ACT_UNDO, &[]);
    case.seal = case.seals(None);
    assert!(names_somebody(&case));
    assert!(matches!(nobody(&case, &case.lying(unsigned(case.at(&made))), "the state that it made"), Brought::Otherwise { what: Otherwise::NotSigned(_), .. }));
}

/// The link from a landing's record to what was sealed for it: one that is kept back, that
/// names two versions, that came later than the landing or that is another landing's.
#[test]
fn the_link_to_what_was_sealed_is_the_landings_own() {
    let mut case = Case::new();
    let board = case.lying(gone(&sealed_for(&case, &case.record.0)));
    assert!(matches!(nobody(&case, &board, "kept back"), Brought::Unknown { why, .. } if why.contains("does not serve it")));

    // The seal of the record that landed first, for a landing that had no yes of its own.
    let (both, only) = (case.files.held[PATH].text.clone(), naming(&[&case.other.account]));
    let (_, second) = lands(&mut case, &only, Some(Verdict::Accepted));
    lands(&mut case, &both, None);
    assert_eq!(nobody(&case, case.files.rig.board, "honest"), Brought::Replaced { landed: second.clone() });
    let lie = listed(&format!("{}.0.1.1", case.files.record), &sealed_for(&case, &case.record.0));
    assert_eq!(nobody(&case, &case.lying(lie), "another landing's"), Brought::Replaced { landed: second });

    // Written once the landing was made.
    let text = naming(&[&case.judge.account]);
    let seal = sealed(&case, vec![Part::New(&text)]);
    case.files.rig.judges(&case.homes[0], &seal, Verdict::Accepted, &[]);
    case.files.puts(PATH, &text);
    case.files.state(statement::ACT_LANDING, &[]);
    case.files.rig.names(&case.files.tree, &[words(&case.files.record, 1, 1)], &[&seal], frames::T_SEALED_FOR, None);
    case.seal = case.seals(None);
    assert!(matches!(nobody(&case, case.files.rig.board, "later"), Brought::Replaced { .. }));

    // To two versions at once.
    let text = naming(&[&case.maker.account]);
    let seal = sealed(&case, vec![Part::New(&text)]);
    case.files.rig.judges(&case.homes[0], &seal, Verdict::Accepted, &[]);
    case.files.puts(PATH, &text);
    let record = case.files.rig.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_LANDING}), "");
    case.files.rig.names(&case.files.tree, &[words(&record, 1, 1)], &[&seal, &case.seal], frames::T_SEALED_FOR, None);
    case.files.writes(&record);
    case.seal = case.seals(None);
    assert!(matches!(nobody(&case, case.files.rig.board, "two"), Brought::Unknown { why, .. } if why.contains("does not name one version")));
}

/// A yes that came once the change had landed mends none that did not count when it did.
#[test]
fn a_yes_that_came_after_the_landing_brings_nothing_in() {
    let mut case = Case::new();
    let (text, home) = (naming(&[&case.other.account]), case.homes[0].clone());
    let seal = sealed(&case, vec![Part::New(&text)]);
    let rig = &case.files.rig;
    let why = rig.says_why(Some(&Rig::statement_of(&seal, Verdict::Accepted, &"0a".repeat(32))), "Yes.");
    rig.names(&home, &[why], &[&seal], T_ACCEPTED, None);
    case.files.puts(PATH, &text);
    case.files.state(statement::ACT_LANDING, &[&seal]);
    case.files.rig.judges(&home, &seal, Verdict::Accepted, &[]);
    case.seal = case.seals(None);
    assert!(matches!(nobody(&case, case.files.rig.board, "after"), Brought::Otherwise { what: Otherwise::NoYes { .. }, .. }));
}

/// The words that the landing put in are held to their signatures, also where the same text
/// was written anew since; and a record that is longer than one is read names nobody.
#[test]
fn the_words_that_landed_are_held_to_their_own_signatures() {
    let mut case = Case::new();
    let text = naming(&[&case.other.account]);
    let (theirs, first) = case.other.file("older\n");
    case.other.version(&theirs, Some((&first, 6)), None, &[Run::New { atom: None, text: &text }]);
    let (start, width) = (format!("{theirs}.0.1.7"), text.len() as u64);
    let seal = sealed(&case, vec![Part::Quoted(start.clone(), width)]);
    case.files.rig.judges(&case.homes[0], &seal, Verdict::Accepted, &[]);
    let held = case.files.held[PATH].clone();
    let version = case.files.rig.publishes(&Publishes { doc: Some(&held.file), base: Some((&held.version, held.text.len() as u64)), runs: vec![Placed::Quoted(start, width)], ..Publishes::default() });
    case.files.held.insert(PATH.to_string(), crate::tree::by_hand::Held { version, text: text.clone(), ..held });
    case.files.state(statement::ACT_LANDING, &[&seal]);
    case.files.puts(PATH, &text);
    case.files.state(statement::ACT_COMMIT, &[]);
    case.seal = case.seals(None);
    assert!(names_somebody(&case));
    assert!(matches!(nobody(&case, &case.lying(unsigned(case.at(&first))), "a version before"), Brought::Otherwise { .. }));

    let long = format!("{text}{}", " ".repeat(skep_client::change::whose::MAX_BYTES as usize));
    case.files.puts(PATH, &long);
    case.files.state(statement::ACT_COMMIT, &[]);
    case.seal = case.seals(None);
    let told = case.honest().whose.unwrap().record.unwrap().brought;
    assert!(matches!(&told, Brought::Otherwise { what: Otherwise::NotSigned(why), .. } if why.contains("it is longer than")), "{told:?}");
}

/// In an older state those count who counted there, whatever the person said since: by the
/// signed state that followed it, and by no other.
#[test]
fn an_older_state_is_told_as_it_stood() {
    let mut case = Case::new();
    let (older, seal) = (case.files.now().to_string(), case.seal.clone());
    let follower = case.files.state(statement::ACT_COMMIT, &[]);
    case.files.rig.judges(&case.homes[0], &case.record.0, Verdict::Declined, &[&case.record.1]);
    let judges = |board: &Board| Asks::new(board, None).about(&seal, &older).unwrap().whose.unwrap().judges().is_ok();
    assert!(judges(case.files.rig.board));
    assert!(!judges(&case.lying(unsigned(case.at(&follower)))));

    // One that no state led to, out of the very record of the landing.
    let case = Case::new();
    let names = case.files.pieces.last().unwrap().1.clone();
    let apart = case.files.rig.names(&case.files.tree, &[words(&case.files.record, 1, 1)], &names.iter().map(String::as_str).collect::<Vec<_>>(), T_SNAPSHOT, None);
    let seal = case.maker.seals(None, &apart, &[case.files.changes(MAIN, vec![Part::New("x\n")])]);
    let whose = Asks::new(case.files.rig.board, None).about(&seal, &apart).unwrap().whose.unwrap();
    assert_eq!(whose.judges(), Err(Nobody::NotBrought(Brought::NeverCurrent)));
}

/// Two states that name each other, each signed by the owner, who works with whoever runs the
/// board: the look at what is behind ends, and nobody is named.
#[test]
fn states_that_lead_in_a_ring_end_the_look() {
    let mut case = Case::new();
    let one = case.files.state(statement::ACT_COMMIT, &[]);
    let two = case.files.state(statement::ACT_COMMIT, &[]);
    case.seal = case.seals(None);
    assert!(names_somebody(&case));
    let rig = &case.files.rig;
    let word = rig.word(&one);
    let skep_client::verify::word::Covers::Link(own) = &signed(&word).covers else { panic!("a snapshot alone") };
    let attest = link_signed(rig, own, Some(&two));
    let (home, number) = one.rsplit_once('.').unwrap();
    let behind = format!("{home}.{}", number.parse::<u64>().unwrap() + 1);
    let board = case.lying(both(vec![row(case.at(&one), move |row| row["attest"] = attest.clone()), link(&behind, move |link| link["link"]["slots"][1][0]["start"] = json!(two))]));
    // Beside this test, so that one that never ends is told and not waited for.
    let (says, hears) = std::sync::mpsc::channel();
    let (seal, state) = (case.seal.clone(), case.files.now().to_string());
    std::thread::spawn(move || says.send(Asks::new(&board, None).about(&seal, &state).expect("an answer").whose));
    let whose = hears.recv_timeout(std::time::Duration::from_secs(120)).expect("it ends").expect("whose");
    let Err(Nobody::NotBrought(told)) = whose.judges() else { panic!("{whose:?}") };
    assert!(matches!(&told, Brought::Unknown { snapshot, why } if *snapshot == one && why.contains("does not stand before it")), "{told:?}");
}
