//! Things of the tree's that somebody moves away and back while a run is at
//! work, or while one that stopped waits for the next; and names that this disk
//! takes for one, over runs that were killed: what stands in the folder in the
//! end, and what is said of it.

use super::*;

/// A folder that goes, beside one file by itself, and enough that comes for the
/// run to go on writing for a while.
const HERE: State<'static> = &[("alone.txt", Is::Text("alone\n")), ("keep", Is::Text("k\n")), ("old/a.txt", Is::Text("old a\n")), ("old/deep/b.txt", Is::Text("old b\n")), ("old/mine.txt", Is::Text("old mine\n"))];
const ELSEWHERE: State<'static> = &[("keep", Is::Text("k\n")), ("new/a.txt", Is::Text("new a\n")), ("new/b.txt", Is::Text("new b\n"))];
/// The same with a file in the folder that goes.
const BESIDE: State<'static> = &[("keep", Is::Text("k\n")), ("new/a.txt", Is::Text("new a\n")), ("old/new.txt", Is::Text("in the old folder\n"))];

/// Runs `rounds` of `round`, by their numbers, several side by side: most of a
/// run is waiting for the disk.
fn side_by_side(rounds: usize, round: impl Fn(usize) + Sync) {
    let next = Mutex::new(0);
    std::thread::scope(|scope| {
        let hands: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| loop {
                    let one = {
                        let mut next = next.lock().expect("no hand failed");
                        *next += 1;
                        *next - 1
                    };
                    if one >= rounds {
                        return;
                    }
                    round(one);
                })
            })
            .collect();
        hands.into_iter().for_each(|hand| hand.join().unwrap_or_else(|failed| resume_unwind(failed)));
    });
}

/// How many steps a run into the `k`th state takes in a copy of `from`.
fn steps_of(states: &States, k: usize, from: &Path) -> usize {
    let folder = states.folder("counted");
    copied(from, &folder);
    let counts = Hooked::by(|_, _, _: &Path| Ok(()));
    let answer = export(states.rig.board, None, &states.at(k, &folder), &mut Unattended, &counts);
    assert_eq!(answer.ending, Ending::Done, "{:?}", answer.said);
    fs::remove_dir_all(&folder).expect("the test's own");
    counts.steps()
}

/// Moves `what` away at one step of a run and back at a later one, at every pair
/// of them. A run that ends well leaves nothing of the older state, no folder
/// that it emptied, and an edit made meanwhile set aside and named; one that
/// stops, since the state lacks a file then, is finished by the same line, and
/// that by nothing more.
fn away_and_back(k: usize, wants: State<'_>, what: &str, edited: Option<&str>) {
    let states = States::of(&[HERE, wants]);
    let from = states.folder("from");
    states.exported(0, &from);
    let steps = steps_of(&states, k, &from);
    let well = Mutex::new(0);
    side_by_side(steps * 3, |round| {
        let (away_at, back_at) = (round / 3, round / 3 + [1, 4, 12][round % 3]);
        let (folder, elsewhere) = (states.folder(&format!("out-{round}")), states.folder(&format!("away-{round}")));
        copied(&from, &folder);
        let mut moved = false;
        let moves = Hooked::by(|step, _, _: &Path| {
            if step == away_at {
                moved = fs::rename(folder.join(what), &elsewhere).is_ok();
                if let (true, Some(edited)) = (moved, edited) {
                    // It may have been taken out by then.
                    let at = elsewhere.join(edited);
                    moved = !at.exists() || fs::write(at, b"mine\n").is_ok();
                }
            }
            // Not over what the run has made there since.
            if step == back_at && moved && !folder.join(what).exists() {
                moved = fs::rename(&elsewhere, folder.join(what)).is_err();
            }
            Ok(())
        });
        let answer = export(states.rig.board, None, &states.at(k, &folder), &mut Unattended, &moves);
        drop(moves);
        let told = format!("{what} away before step {away_at} of {steps} and back before {back_at}: {:?}", answer.said);
        let mut kept: Vec<String> = answer.kept_files.iter().filter_map(|row| row.copy.path.clone()).collect();
        if matches!(answer.ending, Ending::Done | Ending::Unchanged) {
            *well.lock().expect("no hand failed") += 1;
            // One that is still away was taken after the run had looked last.
            assert!(moved || (on_disk(&folder), empty_folders(&folder)) == (of_state(wants), Vec::new()), "{told}: {:?} {:?}", on_disk(&folder), empty_folders(&folder));
        }
        for line in ["the same line", "once more"] {
            // What came back only once the run had ended is somebody's own.
            if moved {
                break;
            }
            let answer = states.exported(k, &folder);
            assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(wants), Vec::new()), "{line}, {told}: {:?}", answer.said);
            kept.extend(answer.kept_files.iter().filter_map(|row| row.copy.path.clone()));
        }
        let mine = aside(&folder);
        assert!(mine.iter().all(|bytes| bytes == b"mine\n") && mine.is_empty() == kept.is_empty(), "each edit is kept and named, {told}: {mine:?} {kept:?}");
        fs::remove_dir_all(&folder).expect("the test's own");
    });
    assert!(*well.lock().expect("they ended") > steps, "most runs end well");
}

#[test]
fn a_folder_moved_away_and_back_while_a_run_is_at_work_leaves_nothing_there() {
    away_and_back(1, ELSEWHERE, "old", None);
}

#[test]
fn a_folder_edited_while_it_was_away_loses_nothing() {
    away_and_back(1, ELSEWHERE, "old", Some("mine.txt"));
}

#[test]
fn a_folder_that_the_next_state_has_files_in_comes_back_to_that_state() {
    away_and_back(1, BESIDE, "old", Some("mine.txt"));
}

#[test]
fn a_file_moved_away_and_back_while_a_run_is_at_work_goes() {
    away_and_back(1, ELSEWHERE, "alone.txt", None);
}

/// A run is killed at any of its steps with the folder away, from its start or
/// since that step; the folder comes back only then. The same line leaves
/// nothing of skep's there, and a file that somebody put there meanwhile is set
/// aside, whole and named.
#[test]
fn what_comes_back_after_a_killed_run_goes_with_the_next() {
    let states = States::of(&[HERE, ELSEWHERE]);
    let from = states.folder("from");
    states.exported(0, &from);
    let steps = steps_of(&states, 1, &from);
    side_by_side(steps * 2, |round| {
        let (at, first) = (round / 2, round % 2 == 0);
        let (folder, elsewhere) = (states.folder(&format!("out-{round}")), states.folder(&format!("away-{round}")));
        copied(&from, &folder);
        let kills = Hooked::by(|step, _, _: &Path| {
            if step == if first { 0 } else { at } {
                let _ = fs::rename(folder.join("old"), &elsewhere);
            }
            if step == at { resume_unwind(Box::new(Killed)) } else { Ok(()) }
        });
        let killed = catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills)));
        drop(kills);
        if killed.is_ok() {
            return;
        }
        let mut mine = 0;
        if elsewhere.exists() {
            if elsewhere.join("a.txt").exists() {
                fs::write(elsewhere.join("a.txt"), b"mine\n").expect("a file of theirs");
                mine = 1;
            }
            fs::rename(&elsewhere, folder.join("old")).expect("back");
        }
        let answer = states.exported(1, &folder);
        let told = format!("killed before step {at}, away {}: {:?}", if first { "from the start" } else { "since then" }, answer.said);
        assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(ELSEWHERE), Vec::new()), "{told}");
        assert_eq!((aside(&folder).len(), answer.kept_files.len()), (mine, mine), "{told}");
        assert_eq!(states.exported(1, &folder).ending, Ending::Unchanged, "{told}");
        fs::remove_dir_all(&folder).expect("the test's own");
    });
}

/// The folder is still away as the run after a killed one begins, and comes back
/// while that one is at work, or once it was killed as well: what the first run
/// did not come to is not taken for gone.
#[test]
fn what_is_still_away_when_the_next_run_begins_is_not_taken_for_gone() {
    let states = States::of(&[HERE, ELSEWHERE]);
    let from = states.folder("from");
    states.exported(0, &from);
    // Killed as it takes its first file out: of the folder all are to go yet.
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::TakeOut { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &from), &mut Unattended, &kills))).is_err());
    drop(kills);
    let away = states.folder("away");
    fs::rename(from.join("old"), &away).expect("away");
    let steps = steps_of(&states, 1, &from);
    side_by_side(steps * 2, |round| {
        let (at, kill) = (round / 2, round % 2 == 0);
        let (folder, elsewhere) = (states.folder(&format!("out-{round}")), states.folder(&format!("away-{round}")));
        copied(&from, &folder);
        copied(&away, &elsewhere);
        let hook = Hooked::by(|step, _, _: &Path| {
            if step == at && kill {
                resume_unwind(Box::new(Killed));
            }
            if step == at {
                fs::rename(&elsewhere, folder.join("old")).expect("back");
            }
            Ok(())
        });
        let second = catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &hook)));
        drop(hook);
        if kill && second.is_err() {
            fs::rename(&elsewhere, folder.join("old")).expect("back");
        }
        let told = format!("the second run {} before step {at} of {steps}", if kill { "killed" } else { "met it" });
        if let (Ok(answer), false) = (&second, elsewhere.exists()) {
            assert_eq!((answer.ending, on_disk(&folder), empty_folders(&folder)), (Ending::Done, of_state(ELSEWHERE), Vec::new()), "{told}: {:?}", answer.said);
        }
        let answer = states.exported(1, &folder);
        assert_eq!((on_disk(&folder), empty_folders(&folder), aside(&folder).len()), (of_state(ELSEWHERE), Vec::new(), 0), "{told}: {:?}", answer.said);
        fs::remove_dir_all(&folder).expect("the test's own");
    });
}

/// Once a run has ended well, a file at a path where one of the tree's was gone
/// is somebody's own: the next run leaves it.
#[test]
fn a_file_put_later_where_one_was_gone_is_left_alone() {
    let states = States::of(&[HERE, ELSEWHERE, BESIDE]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    for gone in ["alone.txt", "old/a.txt"] {
        fs::remove_file(folder.join(gone)).expect("deleted by hand");
    }
    states.exported(1, &folder);
    assert!(recorded(&folder).files.expect("a list").iter().all(|entry| !["alone.txt", "old/a.txt"].contains(&entry.path.as_str())));
    for theirs in ["alone.txt", "old/a.txt"] {
        put(&folder.join(theirs), b"mine\n");
    }
    let answer = states.exported(2, &folder);
    assert_eq!((answer.kept_files.len(), fs::read(folder.join("alone.txt")).ok(), fs::read(folder.join("old/a.txt")).ok()), (0, Some(b"mine\n".to_vec()), Some(b"mine\n".to_vec())), "{:?}", answer.said);
}

// ── two names for one ─────────────────────────────────────────────────────

/// Two states whose files and folders are called otherwise in case alone, and in
/// how an accent is written alone, each a rename in the tree.
const SAID_ONE_WAY: State<'static> = &[("Lib/One.txt", Is::Text("one\n")), ("Lib/two.txt", Is::Text("two\n")), ("Read.me", Is::Text("read\n")), ("caf\u{e9}/x", Is::Text("x\n")), ("keep", Is::Text("k\n"))];
const SAID_ANOTHER: State<'static> = &[("README", Is::Text("new\n")), ("cafe\u{301}/x", Is::Was("caf\u{e9}/x", "x\n")), ("keep", Is::Text("k two\n")), ("lib/one.txt", Is::Was("Lib/One.txt", "one\n")), ("lib/two.txt", Is::Was("Lib/two.txt", "two, now\n")), ("read.me", Is::Was("Read.me", "read\n"))];

/// Whatever was killed on the way between the two, once or twice, the run that is
/// left alone ends well at once, each name as its state has it, and says of
/// nobody that they took something away: forward, and back to the older state
/// too. On a disk that tells the names apart it holds as well.
fn names_after_kills(route: [usize; 3]) {
    let states = States::of(&[SAID_ONE_WAY, SAID_ANOTHER]);
    let from = states.folder("from");
    states.exported(0, &from);
    let steps = steps_of(&states, 1, &from);
    let wants = [SAID_ONE_WAY, SAID_ANOTHER][route[2]];
    side_by_side(steps, |one| {
        let base = states.folder(&format!("one-{one}"));
        copied(&from, &base);
        if killed_at(one, states.rig.board, None, &states.at(route[0], &base)).is_none() {
            return;
        }
        // Which third of the second run's steps goes round with the first.
        for two in (one % 3..).step_by(3) {
            let folder = states.folder(&format!("two-{one}-{two}"));
            copied(&base, &folder);
            let second = killed_at(two, states.rig.board, None, &states.at(route[1], &folder));
            let answer = states.exports(route[2], &folder);
            let told = format!("killed before {one} and then at {second:?}: {:?}", answer.said);
            assert!(matches!(answer.ending, Ending::Done | Ending::Unchanged) && !answer.said.iter().any(|line| line.contains("took away")), "{told}");
            assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(wants), Vec::new()), "{told}");
            assert_eq!((aside(&folder).len(), answer.left.len()), (0, 0), "{told}");
            assert_eq!(recorded(&folder).files.expect("a list").len(), wants.len(), "{told}");
            fs::remove_dir_all(&folder).expect("the test's own");
            if second.is_none() {
                break;
            }
        }
        fs::remove_dir_all(&base).expect("the test's own");
    });
}

#[test]
fn names_that_this_disk_takes_for_one_are_the_states_after_two_kills() {
    names_after_kills([1, 1, 1]);
}

#[test]
fn names_that_this_disk_takes_for_one_are_the_older_states_after_a_turn_back() {
    names_after_kills([1, 1, 0]);
}

#[test]
fn names_that_this_disk_takes_for_one_are_the_states_after_a_turn_back_that_was_killed() {
    names_after_kills([1, 0, 0]);
}
