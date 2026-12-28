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

/// A folder that goes with folders in it, each left empty in its turn.
const DEEP: State<'static> = &[("keep", Is::Text("k\n")), ("old/a.txt", Is::Text("old a\n")), ("old/deep/b.txt", Is::Text("old b\n")), ("old/deep/er/c.txt", Is::Text("old c\n"))];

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

/// The paths at which a file was left that the state has none at.
fn apart(answer: &Ended) -> BTreeSet<String> {
    answer.left.iter().filter(|left| left.apart).map(|left| left.path.clone()).collect()
}

/// What stands in `folder` beside the files at `left`, each of which is theirs.
fn beside(folder: &Path, left: &BTreeSet<String>) -> BTreeMap<String, (String, Vec<u8>)> {
    let mut stands = on_disk(folder);
    for path in left {
        assert_eq!(stands.remove(path).map(|(_, bytes)| bytes), Some(b"mine\n".to_vec()), "{path}");
    }
    stands
}

/// Moves `what` away at one step of a run and back at a later one, at every pair
/// of them. A run that ends well leaves nothing of the older state, no folder
/// that it emptied, and an edit made meanwhile set aside or left, and named; one that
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
        // An edit that came back while the run was at work stays, and is named.
        let mut left: BTreeSet<String> = apart(&answer);
        if matches!(answer.ending, Ending::Done | Ending::Unchanged) {
            *well.lock().expect("no hand failed") += 1;
            // One that is still away was taken after the run had looked last.
            assert!(moved || (beside(&folder, &left), empty_folders(&folder)) == (of_state(wants), Vec::new()), "{told}: {:?} {:?}", on_disk(&folder), empty_folders(&folder));
        }
        for line in ["the same line", "once more"] {
            // What came back only once the run had ended is somebody's own.
            if moved {
                break;
            }
            let answer = states.exported(k, &folder);
            left.retain(|path| folder.join(path).exists());
            left.extend(apart(&answer));
            assert_eq!((beside(&folder, &left), empty_folders(&folder)), (of_state(wants), Vec::new()), "{line}, {told}: {:?}", answer.said);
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

/// A run is killed at any of its steps, the folder away since any earlier one,
/// and put back only then: the same line leaves neither a file of skep's nor a
/// folder that it emptied, however far the killed run had come with clearing up.
#[test]
fn what_went_away_before_a_kill_leaves_no_empty_folder() {
    let states = States::of(&[DEEP, ELSEWHERE]);
    let from = states.folder("from");
    states.exported(0, &from);
    let steps = steps_of(&states, 1, &from);
    let pairs: Vec<(usize, usize)> = (0..steps).flat_map(|away| (away..steps).map(move |at| (away, at))).filter(|(away, at)| (away + at) % 2 == 0).collect();
    side_by_side(pairs.len(), |round| {
        let (away_at, at) = pairs[round];
        let (folder, elsewhere) = (states.folder(&format!("out-{round}")), states.folder(&format!("away-{round}")));
        copied(&from, &folder);
        let kills = Hooked::by(|step, _, _: &Path| {
            if step == away_at {
                let _ = fs::rename(folder.join("old"), &elsewhere);
            }
            if step == at { resume_unwind(Box::new(Killed)) } else { Ok(()) }
        });
        let killed = catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills)));
        drop(kills);
        if elsewhere.exists() {
            fs::rename(&elsewhere, folder.join("old")).expect("back");
        }
        if killed.is_err() {
            let answer = states.exported(1, &folder);
            let told = format!("away before step {away_at} and killed before {at} of {steps}: {:?}", answer.said);
            assert_eq!((on_disk(&folder), empty_folders(&folder), aside(&folder).len()), (of_state(ELSEWHERE), Vec::new(), 0), "{told}");
            assert_eq!((states.exported(1, &folder).ending, folder.join(".skep-folder/goes").exists()), (Ending::Unchanged, false), "{told}");
        }
        fs::remove_dir_all(&folder).expect("the test's own");
    });
}

/// The same where the run after the killed one is killed too, with the folder
/// away till then: the folders that the first one emptied are still known.
#[test]
fn a_folder_emptied_two_kills_ago_goes() {
    let states = States::of(&[DEEP, ELSEWHERE]);
    let from = states.folder("from");
    states.exported(0, &from);
    // Killed as it takes away the first folder that it emptied.
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::RemoveFolder { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &from), &mut Unattended, &kills))).is_err());
    drop(kills);
    let away = states.folder("away");
    fs::rename(from.join("old"), &away).expect("away");
    let steps = steps_of(&states, 1, &from);
    side_by_side(steps, |at| {
        let folder = states.folder(&format!("out-{at}"));
        copied(&from, &folder);
        let second = killed_at(at, states.rig.board, None, &states.at(1, &folder));
        copied(&away, &folder.join("old"));
        let answer = states.exported(1, &folder);
        if second.is_some() {
            assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(ELSEWHERE), Vec::new()), "killed at {second:?}: {:?}", answer.said);
        }
        fs::remove_dir_all(&folder).expect("the test's own");
    });
}

/// What a killed run had put in is skep's as much as what stood there before:
/// where its folder is away as the next run begins, which goes to a state
/// without it, and comes back while that one is at work or once it was killed
/// too, none of it stays.
#[test]
fn what_a_killed_run_had_put_in_goes_when_it_comes_back() {
    let states = States::of(&[&[("keep", Is::Text("k\n"))], &[("keep", Is::Text("k one\n")), ("src/a.txt", Is::Text("put a\n")), ("src/deep/b.txt", Is::Text("put b\n")), ("zz/z.txt", Is::Text("z\n"))], ELSEWHERE]);
    for first in [false, true] {
        let from = states.folder(&format!("from-{first}"));
        if !first {
            states.exported(0, &from);
        }
        // Killed once all is in its place and nothing of it entered.
        let mut placed = 0;
        let kills = Hooked::by(|_, doing, path: &Path| {
            placed += usize::from(doing == Doing::Place && !path.starts_with(from.join(".skep-folder")));
            if placed >= 3 && doing == Doing::Enter { resume_unwind(Box::new(Killed)) } else { Ok(()) }
        });
        assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &from), &mut Unattended, &kills))).is_err());
        drop(kills);
        let away = states.folder(&format!("away-{first}"));
        fs::rename(from.join("src"), &away).expect("it was put in");
        let steps = steps_of(&states, 2, &from);
        side_by_side(steps * 2, |round| {
            let (at, kill) = (round / 2, round % 2 == 0);
            let folder = states.folder(&format!("out-{first}-{round}"));
            copied(&from, &folder);
            let hook = Hooked::by(|step, _, _: &Path| {
                if step == at && kill {
                    resume_unwind(Box::new(Killed));
                }
                if step == at {
                    copied(&away, &folder.join("src"));
                }
                Ok(())
            });
            let second = catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(2, &folder), &mut Unattended, &hook)));
            drop(hook);
            let told = format!("the second run {} before step {at} of {steps}", if kill { "killed" } else { "met it" });
            match &second {
                Err(_) => copied(&away, &folder.join("src")),
                Ok(answer) => assert_eq!((answer.ending, on_disk(&folder), empty_folders(&folder)), (Ending::Done, of_state(ELSEWHERE), Vec::new()), "{told}: {:?}", answer.said),
            }
            let answer = states.exported(2, &folder);
            assert_eq!((on_disk(&folder), empty_folders(&folder), aside(&folder).len()), (of_state(ELSEWHERE), Vec::new(), 0), "{told}: {:?}", answer.said);
            fs::remove_dir_all(&folder).expect("the test's own");
        });
    }
}

/// Skep's own file is away with its folder, and what a run takes out at its path
/// is another: a file of somebody's, put there meanwhile, or one that a run wrote
/// before it was killed, with the same text or a newer one. The first comes back at any later step of
/// that run, or once it was killed there: it goes all the same, and what
/// somebody wrote is kept, once and named.
#[test]
fn the_first_of_two_files_at_a_path_goes_when_it_comes_back() {
    let changed: State<'_> = &[("keep", Is::Text("k\n")), ("old/a.txt", Is::Text("a changed\n")), ("old/deep/b.txt", Is::Text("b changed\n"))];
    let states = States::of(&[HERE, ELSEWHERE, changed]);
    let first = states.folder("first");
    states.exported(0, &first);
    for (theirs, to) in [(true, 0), (false, 0), (false, 2)] {
        let (from, away) = (states.folder(&format!("from-{theirs}-{to}")), states.folder(&format!("away-{theirs}-{to}")));
        copied(&first, &from);
        fs::rename(from.join("old"), &away).expect("away");
        if theirs {
            put(&from.join("old/a.txt"), b"mine\n");
        } else {
            // Killed once each is written again, ahead of its end.
            let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::Configure && from.join("old/deep/b.txt").exists() { resume_unwind(Box::new(Killed)) } else { Ok(()) });
            assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(to, &from), &mut Unattended, &kills))).is_err());
        }
        let steps = steps_of(&states, 1, &from);
        side_by_side(steps * 2, |round| {
            let (at, kill) = (round / 2, round % 2 == 0);
            let folder = states.folder(&format!("out-{theirs}-{to}-{round}"));
            copied(&from, &folder);
            // Only where nothing stands in its place.
            let back = || {
                let stands = folder.join("old").exists();
                if !stands {
                    copied(&away, &folder.join("old"));
                }
                !stands
            };
            let hook = Hooked::by(|step, _, _: &Path| {
                if step == at && kill {
                    resume_unwind(Box::new(Killed));
                }
                if step == at {
                    back();
                }
                Ok(())
            });
            let ended = catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &hook)));
            drop(hook);
            let told = format!("{} before step {at} of {steps}, another {}", if kill { "killed" } else { "back" }, if theirs { "of theirs".to_string() } else { format!("of skep's, of state {to}") });
            match &ended {
                Err(_) => drop(back()),
                Ok(answer) => assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(ELSEWHERE), Vec::new()), "{told}: {:?}", answer.said),
            }
            let answer = states.exported(1, &folder);
            assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(ELSEWHERE), Vec::new()), "{told}: {:?}", answer.said);
            let mine: Vec<Vec<u8>> = theirs.then(|| b"mine\n".to_vec()).into_iter().collect();
            assert_eq!((aside(&folder), answer.kept_files.len()), (mine.clone(), mine.len()), "{told}: {:?}", answer.said);
            fs::remove_dir_all(&folder).expect("the test's own");
        });
    }
}

/// An older text of skep's own that comes back in the place of a newer one, after
/// a run that was killed, is no edit of anybody's: the state's text is written.
#[test]
fn an_older_text_that_comes_back_is_nobodys_edit() {
    let changed: State<'_> = &[("alone.txt", Is::Text("changed\n")), ("keep", Is::Text("k\n")), ("old/a.txt", Is::Text("a changed\n"))];
    let states = States::of(&[HERE, changed]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let away = states.folder("away");
    fs::rename(folder.join("alone.txt"), &away).expect("away");
    // Killed once the newer is entered.
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::Configure && folder.join("alone.txt").exists() { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills))).is_err());
    drop(kills);
    fs::rename(&away, folder.join("alone.txt")).expect("back, over the newer");
    let answer = states.exported(1, &folder);
    assert_eq!((on_disk(&folder), aside(&folder).len(), answer.left.len()), (of_state(changed), 0, 0), "{:?}", answer.said);
}

/// A run fails at the disk at any of its steps while a folder is away and comes
/// back: that the folder holds the state is said only where it does.
#[test]
fn a_run_that_stops_at_its_end_says_what_the_folder_holds() {
    let states = States::of(&[DEEP, ELSEWHERE]);
    let from = states.folder("from");
    states.exported(0, &from);
    let steps = steps_of(&states, 1, &from);
    let holds = Mutex::new((0, 0));
    side_by_side(steps * 12, |round| {
        let (fails_at, away_at) = (round / 12, (round % 12) * steps / 12);
        let (folder, elsewhere) = (states.folder(&format!("out-{round}")), states.folder(&format!("away-{round}")));
        copied(&from, &folder);
        let hook = Hooked::by(|step, _, _: &Path| {
            if step == away_at {
                let _ = fs::rename(folder.join("old"), &elsewhere);
            }
            // It comes back just as the disk fails.
            if step == fails_at && elsewhere.exists() {
                fs::rename(&elsewhere, folder.join("old")).expect("back");
            }
            if step == fails_at { Err(io::Error::from(io::ErrorKind::StorageFull)) } else { Ok(()) }
        });
        let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &hook);
        drop(hook);
        let told = format!("away before step {away_at}, failed before {fails_at} of {steps}: {:?}", answer.said);
        let is_whole = (on_disk(&folder), empty_folders(&folder)) == (of_state(ELSEWHERE), Vec::new());
        if answer.said.last().is_some_and(|line| line.starts_with("The folder holds the state")) {
            assert!(is_whole && !answer.halfway, "{told}: {:?}", on_disk(&folder));
            holds.lock().expect("no hand failed").0 += 1;
        } else if answer.halfway && fails_at > away_at {
            holds.lock().expect("no hand failed").1 += 1;
        }
        fs::remove_dir_all(&folder).expect("the test's own");
        let _ = fs::remove_dir_all(&elsewhere);
    });
    let (whole, halfway) = *holds.lock().expect("they ended");
    assert!(whole > 0 && halfway > 0, "both are said: {whole} {halfway}");
}

/// A run has taken a file out, and at any later step somebody writes one of
/// their own there, once or whenever none stands, with other text or with the
/// very same: it stays, the run ends well and says nothing of it, and so does
/// the same line.
#[test]
fn a_file_written_where_the_run_took_one_out_stays() {
    let states = States::of(&[HERE, ELSEWHERE]);
    let from = states.folder("from");
    states.exported(0, &from);
    let steps = steps_of(&states, 1, &from);
    for (text, always) in [("mine\n", false), ("alone\n", false), ("mine\n", true), ("alone\n", true)] {
        let wrote = Mutex::new(0);
        side_by_side(steps, |at| {
            let folder = states.folder(&format!("out-{}-{always}-{at}", text.trim()));
            copied(&from, &folder);
            let mut writes = 0;
            let hook = Hooked::by(|step, _, _: &Path| {
                if (step == at || always && step > at) && !folder.join("alone.txt").exists() {
                    put(&folder.join("alone.txt"), text.as_bytes());
                    writes += 1;
                }
                Ok(())
            });
            let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &hook);
            drop(hook);
            let told = format!("{text:?} before step {at} of {steps}: {:?}", answer.said);
            assert_eq!((answer.ending, answer.kept_files.len(), answer.left.len(), aside(&folder).len()), (Ending::Done, 0, 0, 0), "{told}");
            if writes > 0 {
                assert_eq!((writes, fs::read(folder.join("alone.txt")).ok()), (1, Some(text.as_bytes().to_vec())), "{told}");
                *wrote.lock().expect("no hand failed") += 1;
            }
            let again = states.exported(1, &folder);
            assert_eq!((again.ending, again.left.len(), folder.join("alone.txt").exists()), (Ending::Unchanged, 0, writes > 0), "{told}");
            fs::remove_dir_all(&folder).expect("the test's own");
        });
        assert!(*wrote.lock().expect("they ended") > steps / 4, "it was written at many steps");
    }
}

/// A file was deleted by hand before the run, and one stands there by its end: it
/// may be the first with an edit, or another. It stays, and is named once.
#[test]
fn a_file_written_where_one_had_been_deleted_stays_and_is_named() {
    let states = States::of(&[HERE, ELSEWHERE]);
    let from = states.folder("from");
    states.exported(0, &from);
    fs::remove_file(from.join("alone.txt")).expect("deleted by hand");
    fs::remove_dir_all(from.join("old")).expect("deleted by hand");
    let steps = steps_of(&states, 1, &from);
    side_by_side(steps * 2, |round| {
        let (at, text) = (round / 2, ["mine\n", "old a\n"][round % 2]);
        let folder = states.folder(&format!("out-{round}"));
        copied(&from, &folder);
        // Ahead of the plan it stands there as any file that was edited does.
        let mut begun = false;
        let mut wrote = false;
        let hook = Hooked::by(|step, doing, _: &Path| {
            begun |= doing == Doing::Place;
            if begun && step >= at && !wrote {
                put(&folder.join("old/a.txt"), text.as_bytes());
                wrote = true;
            }
            Ok(())
        });
        let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &hook);
        drop(hook);
        let told = format!("{text:?} before step {at} of {steps}: {:?}", answer.said);
        assert_eq!((answer.ending, aside(&folder).len(), fs::read(folder.join("old/a.txt")).ok()), (Ending::Done, 0, Some(text.as_bytes().to_vec())), "{told}");
        // The last steps come after the run has looked.
        assert!(apart(&answer).len() == 1 || at + 4 > steps, "{told}");
        assert_eq!(answer.said.iter().filter(|line| line.starts_with("old/a.txt is left as it stands.")).count(), apart(&answer).len(), "{told}");
        assert!(answer.said.iter().any(|line| line.contains(" holds the state ") && !line.contains("but for")), "{told}");
        let again = states.exported(1, &folder);
        assert_eq!((again.ending, again.left.len(), folder.join("old/a.txt").exists()), (Ending::Unchanged, 0, true), "{told}");
        fs::remove_dir_all(&folder).expect("the test's own");
    });
}

/// The same where the run that took the file out was killed, and somebody writes
/// theirs ahead of the next.
#[test]
fn a_file_written_after_a_killed_run_took_one_out_stays_and_is_named() {
    let states = States::of(&[HERE, ELSEWHERE]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::Place { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills))).is_err());
    drop(kills);
    assert!(!folder.join("alone.txt").exists(), "it was taken out");
    put(&folder.join("alone.txt"), b"mine\n");
    let answer = states.exported(1, &folder);
    assert_eq!((apart(&answer), aside(&folder).len(), fs::read(folder.join("alone.txt")).ok()), (BTreeSet::from(["alone.txt".to_string()]), 0, Some(b"mine\n".to_vec())), "{:?}", answer.said);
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

/// A person deletes a file or a folder of the tree's, and the tree has since
/// come to call it otherwise in case alone, or in how an accent is written: the
/// one run that follows, which nobody disturbs, takes nothing of what it writes
/// for the old one come back.
#[test]
fn what_a_person_deleted_is_not_found_again_under_the_states_new_spelling() {
    let states = States::of(&[SAID_ONE_WAY, SAID_ANOTHER]);
    let from = states.folder("from");
    states.exported(0, &from);
    for gone in ["Lib", "Lib/One.txt", "Lib/two.txt", "Read.me", "caf\u{e9}", "caf\u{e9}/x"] {
        let folder = states.folder("out");
        copied(&from, &folder);
        let at = folder.join(gone);
        if at.is_dir() { fs::remove_dir_all(&at) } else { fs::remove_file(&at) }.expect("deleted by hand");
        let answer = states.exported(1, &folder);
        assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(SAID_ANOTHER), Vec::new()), "{gone}: {:?}", answer.said);
        assert_eq!((answer.kept_files.len(), recorded(&folder).files.expect("a list").len()), (0, SAID_ANOTHER.len()), "{gone}: {:?}", answer.said);
        assert_eq!(states.exported(1, &folder).ending, Ending::Unchanged, "{gone}");
        fs::remove_dir_all(&folder).expect("the test's own");
    }
}

/// A folder of the older state that is put back into one which the state spells
/// otherwise is none of the state's, whatever the disk takes for one, and goes.
#[test]
fn what_comes_back_under_a_folders_new_spelling_goes() {
    let wants: State<'_> = &[("keep", Is::Text("k\n")), ("lib/a.txt", Is::Was("Lib/a.txt", "a two\n")), ("lib/z.txt", Is::Text("z\n"))];
    let states = States::of(&[&[("Lib/a.txt", Is::Text("a\n")), ("Lib/deep/b.txt", Is::Text("b\n")), ("keep", Is::Text("k\n"))], wants]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let away = states.folder("away");
    fs::rename(folder.join("Lib/deep"), &away).expect("away");
    let back = Hooked::by(|_, doing, _: &Path| {
        if doing == Doing::Configure && folder.join("lib/z.txt").exists() && away.exists() {
            // Where the disk tells the two apart, the older one is made again.
            fs::create_dir_all(folder.join("Lib")).expect("it stands, or is made");
            fs::rename(&away, folder.join("Lib/deep")).expect("back");
        }
        Ok(())
    });
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &back);
    drop(back);
    assert!(!away.exists(), "it came back");
    assert_eq!((answer.ending, on_disk(&folder), empty_folders(&folder), aside(&folder).len()), (Ending::Done, of_state(wants), Vec::new(), 0), "{:?}", answer.said);
}

/// A name that was deleted by hand, and one that a killed run had put in under
/// another spelling: on the way to a state that has neither, the file goes as
/// skep's own, whichever of the two finds it.
#[test]
fn two_names_for_one_file_that_both_go_are_nobodys_edit() {
    let states = States::of(&[SAID_ONE_WAY, SAID_ANOTHER, &[("keep", Is::Text("k\n"))]]);
    let from = states.folder("from");
    states.exported(0, &from);
    for gone in ["Lib", "Read.me", "caf\u{e9}"] {
        let at = from.join(gone);
        if at.is_dir() { fs::remove_dir_all(&at) } else { fs::remove_file(&at) }.expect("deleted by hand");
    }
    let steps = steps_of(&states, 1, &from);
    side_by_side(steps, |at| {
        let folder = states.folder(&format!("out-{at}"));
        copied(&from, &folder);
        let killed = killed_at(at, states.rig.board, None, &states.at(1, &folder));
        let answer = states.exported(2, &folder);
        assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(&[("keep", Is::Text("k\n"))]), Vec::new()), "killed at {killed:?}: {:?}", answer.said);
        assert_eq!((aside(&folder).len(), answer.left.len()), (0, 0), "killed at {killed:?}: {:?}", answer.said);
        fs::remove_dir_all(&folder).expect("the test's own");
    });
}

/// A folder was deleted by hand, a killed run put the file in under another
/// spelling of its name, and somebody edits that: on the way to a state that has
/// neither, the edit is kept with the text that it was made from.
#[test]
fn an_edit_under_a_folders_new_spelling_keeps_its_own_base() {
    let states = States::of(&[&[("LIB/util.py", Is::Text("one\n")), ("keep", Is::Text("k\n"))], &[("Lib/util.py", Is::Text("two\n")), ("keep", Is::Text("k two\n"))], &[("keep", Is::Text("k two\n"))]]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::remove_dir_all(folder.join("LIB")).expect("deleted by hand");
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::Enter && folder.join("Lib/util.py").exists() { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills))).is_err());
    drop(kills);
    put(&folder.join("Lib/util.py"), b"two\nmine\n");
    let answer = states.exported(2, &folder);
    let bases: Vec<_> = answer.kept_files.iter().map(|row| row.copy.base.as_ref().map(|made| made.entry.path.clone())).collect();
    assert_eq!((bases, aside(&folder)), (vec![Some("Lib/util.py".to_string())], vec![b"two\nmine\n".to_vec()]), "{:?}", answer.said);
}

/// A folder comes back after the plan was made, into one that the state spells
/// otherwise: what stands in the way of the state's file is then skep's own older
/// one, and nobody's; and an edit made in it meanwhile is kept with its base, or left and
/// named where nothing of the state's stands at its path.
#[test]
fn what_comes_back_in_the_way_of_a_new_spelling_is_skeps_own() {
    let states = States::of(&[SAID_ONE_WAY, SAID_ANOTHER]);
    let from = states.folder("from");
    states.exported(0, &from);
    let away = states.folder("away");
    fs::rename(from.join("Lib"), &away).expect("away");
    let steps = steps_of(&states, 1, &from);
    side_by_side(steps * 2, |round| {
        let (at, edited) = (round / 2, round % 2 == 0);
        let folder = states.folder(&format!("out-{round}"));
        copied(&from, &folder);
        let back = Hooked::by(|step, _, _: &Path| {
            if step == at && !folder.join("Lib").exists() {
                copied(&away, &folder.join("Lib"));
                if edited {
                    fs::write(folder.join("Lib/two.txt"), b"mine\n").expect("theirs");
                }
            }
            Ok(())
        });
        let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &back);
        drop(back);
        let told = format!("back before step {at} of {steps}: {:?}", answer.said);
        assert_eq!((answer.ending, beside(&folder, &apart(&answer)), empty_folders(&folder)), (Ending::Done, of_state(SAID_ANOTHER), Vec::new()), "{told}");
        assert!(aside(&folder).iter().all(|bytes| edited && bytes == b"mine\n"), "{told}");
        assert!(answer.kept_files.iter().all(|row| row.copy.base.is_some()), "{told}");
        fs::remove_dir_all(&folder).expect("the test's own");
    });
}
