//! The files of what was kept: read back as written, refused whatever is wrong with them,
//! and written by one of two at a time.

use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Barrier;

use tempfile::TempDir;

use super::file::{bytes_of, kept_of};
use super::*;
use crate::tree::record;

const TREE: &str = "1.0.1.0.9";

fn board() -> String {
    "ab".repeat(32)
}

fn state(address: &str) -> Kept {
    let file = |version: &str, executable, text| Entry::File { version: version.to_string(), executable, text };
    let entries = [
        ("a.txt".to_string(), file("1.0.1.0.11.1", false, Text::Held([1; 32]))),
        ("b \"\n\u{fc}".to_string(), file("1.0.1.0.12.1", true, Text::Served([2; 32]))),
        ("c".to_string(), file("1.0.1.0.13.2", false, Text::NotHad)),
        ("link".to_string(), Entry::Symlink([3; 32])),
    ];
    Kept { board: board(), origin: "http://127.0.0.1:1".to_string(), tree: TREE.to_string(), state: Some(address.to_string()), statement: Some([4; 32]), entries: Some(entries.into()), held: true }
}

/// A key store with a state kept in it.
fn stands() -> (TempDir, Known, Kept, PathBuf) {
    let dir = TempDir::new().unwrap();
    let known = Known::in_store(&dir.path().join("store"));
    let kept = state("1.0.1.0.9.0.2.5");
    known.keep(&kept, None).unwrap();
    let path = known.path_of(&board(), TREE);
    (dir, known, kept, path)
}

#[test]
fn what_is_kept_reads_back_as_it_was_written() {
    let (_dir, known, kept, _) = stands();
    assert_eq!(known.kept(&board(), TREE), Ok(Some(kept.clone())));
    for kept in [Kept { state: None, ..kept.clone() }, Kept { state: None, entries: None, ..kept.clone() }, Kept { statement: None, ..kept.clone() }, Kept { held: false, ..kept }] {
        assert_eq!(kept_of(&bytes_of(&kept)), Ok(kept));
    }
}

/// NO WAY LEADS FROM A DAMAGED FILE TO NOTHING KEPT: cut short at any length, with any byte
/// of it another, and with anything else at its name or on the way there, it is named; and
/// nothing is written over it.
#[test]
fn whatever_is_wrong_with_a_kept_file_it_is_named_and_never_nothing() {
    let (dir, known, kept, path) = stands();
    let whole = fs::read(&path).unwrap();
    for cut in 0..whole.len() {
        assert!(kept_of(&whole[..cut]).is_err(), "cut at {cut}");
        let mut altered = whole.clone();
        altered[cut] ^= 1;
        assert!(kept_of(&altered).is_err(), "altered at {cut}");
    }
    let refused = |what: &str, at: &Path| {
        for asked in [known.kept(&board(), TREE).map(drop), known.found(&board(), "http://127.0.0.1:1", TREE).map(drop)] {
            assert!(matches!(&asked, Err(Fault::Unread { path, .. }) if path == at), "{what}: {asked:?}");
        }
        assert!(matches!(known.keep(&kept, Some(&kept)), Err(NotKept::Fault(Fault::Unread { .. }))), "{what}");
    };
    fs::write(&path, b"").unwrap();
    refused("empty", &path);
    assert_eq!(fs::read(&path).unwrap(), b"");
    let sealed = |line: &str| format!("{line}\nsha256 {}\n", hex::encode(&sha256(line.as_bytes())));
    let line = String::from_utf8(whole.clone()).unwrap().lines().next().unwrap().to_string();
    fs::write(&path, sealed(&line.replace("\"form\":1", "\"form\":2"))).unwrap();
    refused("of a later form", &path);
    fs::write(&path, sealed(&line.replace(TREE, "1.0.1.0.8"))).unwrap();
    refused("of another project", &path);
    fs::write(&path, sealed(&line.replace("\"state\":", "\"stat\":"))).unwrap();
    refused("without a member", &path);
    fs::write(&path, sealed(&line.replace("\"held\":true,", ""))).unwrap();
    refused("without a word of whether it was held", &path);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    refused("a folder", &path);
    fs::remove_dir(&path).unwrap();
    symlink("nowhere", &path).unwrap();
    refused("a symlink that leads nowhere", &path);
    fs::remove_file(&path).unwrap();
    assert_eq!(known.kept(&board(), TREE), Ok(None), "taken away it is nothing kept");

    let (of_board, states) = (path.parent().unwrap(), dir.path().join("store").join(FOLDER));
    fs::remove_dir(of_board).unwrap();
    symlink("nowhere", of_board).unwrap();
    refused("the board's folder leads nowhere", of_board);
    fs::remove_file(of_board).unwrap();
    fs::write(of_board, b"").unwrap();
    refused("a file for the board's folder", &path);
    fs::remove_dir_all(&states).unwrap();
    symlink("nowhere", &states).unwrap();
    refused("the folder of the states leads nowhere", &states);
}

/// A NAME THAT IS NO ADDRESS leads nowhere: not out of the folder, and to no "nothing".
#[test]
fn a_name_that_is_no_address_reads_and_writes_nothing() {
    let (dir, known, kept, _) = stands();
    for (chain, tree) in [(board(), "../../../out"), (board(), ""), (board(), "1.0.01"), ("..".to_string(), TREE), (String::new(), TREE)] {
        assert!(matches!(known.kept(&chain, tree), Err(Fault::Unread { .. })), "{chain}/{tree}");
        assert!(known.keep(&Kept { board: chain, tree: tree.to_string(), ..kept.clone() }, None).is_err());
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "nothing beside the store");
}

/// A BOARD THAT SAYS IT IS ANOTHER ONE, at the origin that the state was kept of, does not
/// get rid of what was kept; a board elsewhere that gave out the same address has nothing
/// to do with it.
#[test]
fn what_was_kept_of_an_origin_stands_under_another_chain_too() {
    let (_dir, known, kept, path) = stands();
    let other = "cd".repeat(32);
    assert_eq!(known.found(&other, "http://127.0.0.1:1", TREE), Ok((path.clone(), Some(kept))));
    assert_eq!(known.found(&other, "http://127.0.0.1:2", TREE), Ok((known.path_of(&other, TREE), None)));
    fs::write(&path, b"half").unwrap();
    assert!(matches!(known.found(&other, "http://127.0.0.1:2", TREE), Err(Fault::Unread { .. })), "whose it is nobody can tell");
}

/// WHO DID NOT KNOW WHAT STANDS DOES NOT WRITE OVER IT; a state that was only on its way
/// gives way to any.
#[test]
fn only_whoever_knew_what_stands_replaces_it() {
    let (_dir, known, kept, path) = stands();
    let (bytes, next) = (fs::read(&path).unwrap(), state("1.0.1.0.9.0.2.6"));
    for over in [None, Some(&next)] {
        assert_eq!(known.keep(&next, over), Err(NotKept::Another { path: path.clone(), stands: Box::new(kept.clone()) }));
    }
    assert_eq!(fs::read(&path).unwrap(), bytes);
    known.keep(&Kept { origin: "http://localhost:1".to_string(), ..kept.clone() }, None).expect("it says the same");
    known.keep(&next, Some(&kept)).unwrap();
    assert_eq!(known.kept(&board(), TREE), Ok(Some(next)));

    fs::remove_file(&path).unwrap();
    known.keep(&Kept { state: None, entries: None, ..kept.clone() }, None).unwrap();
    known.keep(&Kept { state: None, ..kept.clone() }, None).unwrap();
    known.keep(&kept, None).unwrap();
    assert_eq!(known.kept(&board(), TREE), Ok(Some(kept)));
}

/// OF ONE STATE, WHAT WAS HELD STANDS OVER WHAT WAS ONLY SERVED: it takes that one's place
/// with nobody asked, and gives it up to none, not even to who knew it. Of two states
/// neither does.
#[test]
fn a_state_that_was_held_is_never_kept_as_one_that_was_only_served() {
    let (_dir, known, kept, path) = stands();
    let served = Kept { held: false, ..kept.clone() };
    known.keep(&served, Some(&kept)).unwrap();
    assert_eq!(known.kept(&board(), TREE), Ok(Some(kept.clone())));
    fs::remove_file(&path).unwrap();
    known.keep(&served, None).unwrap();
    assert_eq!(known.kept(&board(), TREE), Ok(Some(served.clone())));
    let other = Kept { statement: Some([9; 32]), ..kept.clone() };
    assert_eq!(known.keep(&other, None), Err(NotKept::Another { path, stands: Box::new(served) }), "another record is another state");
    known.keep(&kept, None).unwrap();
    assert_eq!(known.kept(&board(), TREE), Ok(Some(kept)));
}

/// TWO PROGRAMS THAT WRITE AT ONE MOMENT, over nothing and over a state that both knew:
/// one is kept, whole, and the other is told of it.
#[test]
fn of_two_that_write_at_one_moment_one_is_kept_and_the_other_told() {
    let (_dir, known, kept, path) = stands();
    for round in 0..40 {
        let over = (round % 2 == 1).then(|| kept.clone());
        fs::remove_file(&path).unwrap();
        if let Some(over) = &over {
            known.keep(over, None).unwrap();
        }
        let states = [state("1.0.1.0.9.0.2.6"), state("1.0.1.0.9.0.2.7")];
        let barrier = Barrier::new(2);
        let came: Vec<Result<(), NotKept>> = std::thread::scope(|scope| {
            let at_work: Vec<_> = states.iter().map(|state| scope.spawn(|| {
                barrier.wait();
                known.keep(state, over.as_ref())
            })).collect();
            at_work.into_iter().map(|one| one.join().unwrap()).collect()
        });
        let won = came.iter().position(Result::is_ok).expect("one is kept");
        assert_eq!(came[1 - won], Err(NotKept::Another { path: path.clone(), stands: Box::new(states[won].clone()) }), "round {round}");
        assert_eq!(known.kept(&board(), TREE), Ok(Some(states[won].clone())));
    }
}

/// NO WORKING FOLDER HOLDS IT, by whichever path it is reached.
#[test]
fn a_store_in_a_working_folder_keeps_nothing() {
    let dir = TempDir::new().unwrap();
    let folder = dir.path().join("project");
    fs::create_dir_all(folder.join(record::FOLDER)).unwrap();
    fs::create_dir_all(folder.join("deep/store")).unwrap();
    symlink(folder.join("deep"), dir.path().join("aside")).unwrap();
    for store in [folder.join("store"), folder.join("deep/store"), dir.path().join("aside/store")] {
        let known = Known::in_store(&store);
        assert!(matches!(known.outside_every_folder(), Err(Fault::InAFolder { .. })), "{}", store.display());
        assert!(matches!(known.keep(&state("1.0.1.0.9.0.2.5"), None), Err(NotKept::Fault(Fault::InAFolder { .. }))));
        assert!(!store.join(FOLDER).exists());
    }
    assert_eq!(Known::in_store(&dir.path().join("store")).outside_every_folder(), Ok(()));
}
