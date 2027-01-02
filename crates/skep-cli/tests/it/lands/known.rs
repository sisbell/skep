//! WHAT THIS MACHINE REMEMBERS of a project, and that nothing lands past it: a second machine
//! that knows nothing lands what the first one imported, and keeps it from then on; a board that
//! was put back to a copy from before the last landing is shown beside what was kept, and
//! nothing is written to it.

use std::fs;
use std::path::Path;

use super::*;
use crate::common::{spawn_behind_a_door, Passing};

/// Copies the folder at `from` to `to`.
fn copied(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        // What a board has open can be gone again by now.
        if entry.file_type().unwrap().is_dir() {
            copied(&entry.path(), &to.join(entry.file_name()));
        } else if let Ok(bytes) = fs::read(entry.path()) {
            fs::write(to.join(entry.file_name()), bytes).unwrap();
            fs::set_permissions(to.join(entry.file_name()), entry.metadata().unwrap().permissions()).unwrap();
        }
    }
    fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
}

fn record_in(told: &Value) -> Landed {
    Landed::of(told["record"]["statement"].as_str().unwrap().as_bytes()).expect("the one spelling")
}

#[test]
fn a_second_machine_that_knows_nothing_lands_and_remembers() {
    let bench = Bench::new();
    let (stand, judge) = (&bench.stand, agent(&bench.stand, "judge"));
    bench.gets_its_judge(&judge);
    let second = stand.dir.path().join("second");
    copied(&stand.store, &second);
    fs::remove_dir_all(second.join("states")).expect("what the first machine kept");
    let there = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&second)]].concat(), &[], None);
    let owner = |args: &[&str]| bench.on(args);
    let lands = |old: &str, new: &str, by: &dyn Fn(&[&str]) -> Run| {
        let seal = bench.sealed(&owner, "Mend the door", "a.txt", old, new);
        bench.accepts(&judge, &seal);
        let run = by(&["land", &seal, "--json"]);
        let told = document_of(&run);
        assert_eq!((run.code, &told["ending"], &told["kept_here"]), (0, &json!("landed"), &json!(true)), "{told}");
        told
    };
    let told = lands("red", "blue", &there);
    let record = record_in(&told);
    assert_eq!((record.base_held, record.files[0].beneath), (BaseHeld::NothingKept, Some(Beneath::NotLookedAt)), "{told}");
    assert!(told["said"].to_string().contains("This machine had kept nothing that the state beneath could be held to") && told["said"].to_string().contains("In these files, whose text was held to the SHA-256 that the seal gives and to nothing else"), "{told}");
    let record = record_in(&lands("blue", "pink", &there));
    assert_eq!((record.base_held, record.files[0].beneath), (BaseHeld::Kept, Some(Beneath::Recorded)));
    // The first machine goes on from what the second one landed.
    let record = record_in(&lands("pink", "black", &owner));
    assert_eq!(record.base_held, BaseHeld::Follows);
}

#[test]
fn a_board_that_was_put_back_to_an_older_copy_lands_nothing() {
    let bench = Bench::new();
    let (stand, judge) = (&bench.stand, agent(&bench.stand, "judge"));
    bench.gets_its_judge(&judge);
    let owner = |args: &[&str]| bench.on(args);
    let [first, second] = [("a.txt", "red", "blue"), ("src/b.txt", "alpha", "omega")].map(|(path, old, new)| {
        let seal = bench.sealed(&owner, "Mend", path, old, new);
        bench.accepts(&judge, &seal);
        seal
    });
    // The board as it stands before the last landing, with two changes that could land.
    let older = stand.dir.path().join("put-back");
    copied(&stand.dir.path().join("board"), &older);
    let state = landed(&bench.on(&["land", &first]));
    let (_daemon, at) = spawn_behind_a_door(&older, |_, _| Passing::On);
    let there = |args: &[&str]| skep(&[args, &["--board", &at, "--dir", s(&stand.store), "--principal", "1"]].concat(), &[], None);
    for seal in [&first, &second] {
        let run = there(&["land", seal]);
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains("not yet: ") && run.err.contains("Nothing was written."), "{run:?}");
        for words in ["The board shows the project otherwise than this machine last knew it", &state, "put back to an older copy", "states/"] {
            assert!(run.err.contains(words), "`{words}`: {}", run.err);
        }
        let told = document_of(&there(&["land", seal, "--json"]));
        assert_eq!((causes(&told), &told["known_here"].is_string()), (vec!["known_otherwise_here"], &true), "{told}");
    }
    // No word and no option lets it past; what was kept is moved away by hand.
    let help = crate::common::skep(&["land", "--help"], &[], None);
    assert!(!format!("{}{}", help.out, help.err).contains("--force"));
}
