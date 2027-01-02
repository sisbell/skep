//! States that are written by hand otherwise than skep cuts them, or that are none, and a board
//! that gives one link in two ways.

use super::*;

const OTHER: &str = "1.1.0.1.0.1.0.3.13";

fn project() -> Files {
    Files::new(Rig::new(), &[("a.txt", "a\n", false), ("b.txt", "b\n", false), ("src/run.sh", "c\n", true)])
}

fn piece(files: &Files, names: &[&str]) -> String {
    files.rig.names(&files.tree, &[], names, T_PIECE, None)
}

/// A state that names `names`, and what a landing of a change of the file at `path` over it
/// would rest on, on `board`.
fn state_of(files: &mut Files, names: &[&str]) -> String {
    let state = files.rig.names(&files.tree, &[words(&files.record, 1, 1)], names, T_SNAPSHOT, files.last.as_deref());
    files.last = Some(state.clone());
    state
}

fn over(files: &Files, board: &Board, path: &str) -> Rests {
    let seal = files.rig.seals(None, files.now(), &[files.changes(path, vec![Part::New("x\n")])]);
    Asks::new(board, None).about(&seal, files.now()).unwrap()
}

/// That a project has no record of its judges is said only where what was read tells it.
#[test]
fn what_could_have_named_the_record_is_told_or_it_is_not_known() {
    let mut files = project();
    let (a, run) = (files.held["a.txt"].clone(), files.held["src/run.sh"].clone());
    let runs = run.runs.clone().unwrap();
    let none = |rests: Rests| rests.whose.unwrap().none;
    assert_eq!(none(over(&files, files.rig.board, "a.txt")), NoRecord::Signed);

    // Pieces of no folder in particular: every name of them is shown, and none is the record's.
    let parts = [piece(&files, &[&run.version]), piece(&files, &[&run.path]), piece(&files, &[&runs])];
    state_of(&mut files, &[&parts[0], &parts[1], &parts[2]]);
    assert_eq!(none(over(&files, files.rig.board, "src/run.sh")), NoRecord::Signed, "a leave to be run alone");

    // A file of the top folder with no name.
    state_of(&mut files, &[&a.version, &parts[1], &parts[0], &parts[2]]);
    assert!(matches!(none(over(&files, files.rig.board, "src/run.sh")), NoRecord::NotTold(_)), "a file with no name");

    // A symlink at the record's path, in a part of the top folder's names that no file leads
    // to: the board gives it another name.
    let (target, text) = ("elsewhere", format!("{PATH}elsewhere"));
    let names = files.rig.record(&json!({statement::TYPE: "words"}), &text);
    let at = PATH.len() as u64;
    let symlink = files.rig.name(meta::symlink(&files.tree, &[words(&names, 2, at)], &[words(&names, 2 + at, target.len() as u64)], None));
    let (own, beside) = (piece(&files, &[&a.path]), piece(&files, &[&symlink]));
    let all = piece(&files, &[&own, &beside]);
    state_of(&mut files, &[&a.version, &all]);
    assert_eq!(none(over(&files, files.rig.board, "a.txt")), NoRecord::HasOne);
    let lying = files.rig.lying(told_otherwise(&names, |text| text.replace(".skep-judges.json", ".skep-judged.json")));
    assert!(matches!(none(over(&files, &lying, "a.txt")), NoRecord::NotTold(_)), "a symlink with another name");
}

/// What is asked about in a state's place is told as what it is.
#[test]
fn what_is_no_state_is_told() {
    let mut case = Case::new();
    let board = case.files.rig.board;
    let asks = |state: &str| Asks::new(board, None).about(&case.quoted, state).unwrap();
    // The link to what was sealed leads from a record, and makes no state of it.
    let rests = asks(&sealed_for(&case, &case.record.0));
    assert!(rests.record.is_none() && !rests.is_signed(), "{:?}", rests.record);
    assert!(wrong(&rests).iter().any(|what| what.contains("the state does not read")), "{:?}", wrong(&rests));
    // A piece that names the record as a state would.
    let held = &case.files.held[PATH];
    let whole = piece(&case.files, &[&held.version, &held.path]);
    let told = asks(&whole).whose.unwrap().record.unwrap().brought;
    assert!(matches!(&told, Brought::Unknown { why, .. } | Brought::Otherwise { what: Otherwise::NotSigned(why), .. } if why.contains("link of another type")), "{told:?}");

    // A state that names a link which says nothing of a file.
    let held = case.files.held["README.md"].clone();
    let odd = case.files.rig.names(&case.files.tree, &[], &[&held.file], OTHER, None);
    state_of(&mut case.files, &[&held.version, &held.path, &odd]);
    let rests = over(&case.files, board, "README.md");
    assert!(!rests.is_signed() && wrong(&rests).iter().any(|what| what.contains("says nothing that a state knows")), "{:?}", wrong(&rests));
}

/// A link that the board gives in one way to whoever verifies and in another to whoever looks
/// for the files: what it says is not gone by. Here another file could be run by it.
#[test]
fn a_link_that_is_given_in_two_ways_makes_no_state() {
    let files = project();
    let (rig, b) = (&files.rig, files.held["b.txt"].clone());
    let runs = files.held["src/run.sh"].runs.clone().unwrap();
    // The seal is one act with a link in the project's own document, so the links there are
    // read for its signature before the state is.
    let change = crate::tree::by_hand::Changes { executable: true, ..files.changes("b.txt", vec![Part::New("x\n")]) };
    let (statement, text) = rig.page_of(files.now(), &[change]);
    let to = [b.file.as_str()];
    let seal = rig.publishes(&Publishes { runs: vec![Placed::New(Some(&statement), &text)], links: vec![Out { home: &files.tree, from: At::Addresses(&[]), to: At::Addresses(&to), ty: OTHER }], ..Publishes::default() });
    let honest = Asks::new(rig.board, None).about(&seal, files.now()).unwrap();
    assert!(honest.is_signed() && !honest.files[0].before.executable, "{:?}", wrong(&honest));

    let (met, leads) = (Arc::new(AtomicUsize::new(0)), frames::unit_span(&b.file));
    let counted = met.clone();
    let lie = link(&runs, move |one| if counted.fetch_add(1, Ordering::SeqCst) > 0 { one["link"]["slots"][1] = leads.clone() });
    let rests = Asks::new(&rig.lying(lie), None).about(&seal, files.now()).unwrap();
    assert_eq!(met.load(Ordering::SeqCst), 2, "it was asked for by each of the two");
    assert!(!rests.is_signed() && wrong(&rests).iter().any(|what| what.contains("in two ways")), "{:?}", wrong(&rests));
}

/// A snapshot that is given otherwise by its address than among those of its project.
#[test]
fn a_snapshot_is_the_same_by_its_address_and_among_the_others() {
    let case = Case::new();
    let docs = &case.files.held["docs/a.md"];
    let without = [&docs.version, &docs.path].map(|name| case.files.piece_of(name).to_string());
    let names = &case.files.pieces.last().unwrap().1;
    let fewer: Vec<Value> = names.iter().filter(|name| !without.contains(name)).flat_map(|name| frames::unit_span(name).as_array().unwrap().clone()).collect();
    assert!(fewer.len() < names.len());
    let rests = case.over(&case.lying(link(case.files.now(), move |one| one["link"]["slots"][1] = json!(fewer))), &case.seal);
    assert!(!rests.is_signed() && wrong(&rests).iter().any(|what| what.contains("asked for among others")), "{:?}", wrong(&rests));
}
