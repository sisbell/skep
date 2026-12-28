//! What the system will not let a run move: a file or a folder mounted by
//! itself, and another user's in a folder with the sticky bit. Whether the
//! system says so of one is asked by stand-ins here, since no test may mount or
//! act as another user: they hold what a run makes of the answer, and not that
//! Linux gives it.

use skep_client::tree::record::Keeps;

use super::*;

/// The system's own filesystem, in which these paths are kept where they stand.
struct Stays(BTreeMap<PathBuf, Keeps>);

impl Stays {
    fn at(folder: &Path, paths: &[(&str, Keeps)]) -> Stays {
        Stays(paths.iter().map(|(path, keeps)| (folder.join(path), *keeps)).collect())
    }
}

impl Filesystem for Stays {
    fn keeps(&self, path: &Path, seen: Option<Keeps>) -> Option<Keeps> {
        self.0.get(path).copied().or(seen)
    }
    fn exchange(&self, one: Spot<'_>, other: Spot<'_>) -> io::Result<()> {
        assert!([one, other].iter().all(|spot| !self.0.contains_key(&spot.path())), "it is exchanged");
        System.exchange(one, other)
    }
    fn place(&self, from: Spot<'_>, to: Spot<'_>) -> io::Result<()> {
        assert!(!self.0.contains_key(&from.path()), "it is moved");
        System.place(from, to)
    }
}

const THEIRS: Keeps = Keeps::Sticky { owner: 4711 };

fn exports(states: &States, k: usize, folder: &Path, stays: &Stays) -> Ended {
    export(states.rig.board, None, &states.at(k, folder), &mut Unattended, stays)
}

/// Everything that has to be moved and is kept where it stands is named at once,
/// each with its cause and with a way on that asks no right to unmount: a file
/// that changes, one that goes, one that gives way to a folder, the folder that
/// the state leaves empty, and an empty one where it has a file.
#[test]
fn what_is_kept_where_it_stands_is_refused_all_at_once() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::create_dir(folder.join("new name.txt")).expect("an empty folder of theirs");
    let kept = [("changes.txt", Keeps::Mounted), ("deep", THEIRS), ("deep/er/goes.txt", THEIRS), ("file", Keeps::Unnumbered), ("new name.txt", Keeps::Mounted)];
    for _ in 0..2 {
        let answer = refused("kept", &folder, || exports(&states, 1, &folder, &Stays::at(&folder, &kept)));
        let why: BTreeMap<&str, &str> = answer.refused_paths.iter().map(|refused| (refused.path.as_str(), refused.why.as_str())).collect();
        assert_eq!(why.keys().copied().collect::<Vec<_>>(), kept.map(|(path, _)| path), "{:?}", answer.refused_paths);
        for (path, says) in [("changes.txt", "mounted by itself"), ("deep", "holds nothing once this state is written"), ("deep/er/goes.txt", "has the sticky bit, and this file is another user's, whose number is 4711"), ("file", "no number in this container"), ("new name.txt", "mounted by itself")] {
            assert!(why[path].contains(says) && why[path].contains("or export the tree into a new folder instead"), "{path}: {}", why[path]);
        }
        // Nobody but root gives a file away on Linux.
        assert!(why["deep/er/goes.txt"].contains("Have root give it to you, by `chown`, or have that bit taken off the folder, by `chmod -t`"), "{}", why["deep/er/goes.txt"]);
        assert_eq!(answer.document(None)["refused_paths"].as_array().map(Vec::len), Some(5));
    }
    // And that way on ends well.
    states.exported(1, &states.folder("another"));
    assert_eq!(on_disk(&states.folder("another")), of_state(SECOND));
}

/// Where the run need not move it, it stops nothing: a file that the state leaves
/// as it is, one that holds already what the state gives it, a symlink and a
/// stored file among them, and one of somebody's own.
#[test]
fn what_is_kept_where_it_stands_and_need_not_move_stops_nothing() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::write(folder.join("changes.txt"), b"two\n").expect("the next text already");
    fs::write(folder.join("logo.png"), b"\x89PNG\0two").expect("the next file already");
    fs::remove_file(folder.join("latest")).expect("a symlink");
    symlink("stays.txt", folder.join("latest")).expect("where the next leads");
    put(&folder.join("own/own.txt"), b"mine\n");
    let stays = Stays::at(&folder, &["changes.txt", "logo.png", "latest", "stays.txt", "own", "own/own.txt"].map(|path| (path, Keeps::Mounted)));
    let ids = |folder: &Path| ["changes.txt", "logo.png", "latest", "stays.txt"].map(|path| fs::symlink_metadata(folder.join(path)).expect("it stands").ino());
    let before = ids(&folder);
    let answer = exports(&states, 1, &folder, &stays);
    assert_eq!((answer.ending, ids(&folder)), (Ending::Done, before), "{:?}", answer.said);
    let mut wants = of_state(SECOND);
    wants.insert("own/own.txt".into(), ("100644".into(), b"mine\n".to_vec()));
    assert_eq!(on_disk(&folder), wants);
    // The text alone told: another in one of them is refused, and no other is.
    let answer = refused("back", &folder, || exports(&states, 0, &folder, &stays));
    assert_eq!(answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect::<Vec<_>>(), ["changes.txt", "latest", "logo.png"], "{:?}", answer.refused_paths);
}

/// A folder that a killed run emptied, and that is kept where it stands, is told
/// of by its name in the plan of the next, and does not stop it at a step.
#[test]
fn a_folder_that_a_killed_run_left_to_go_is_refused_by_its_name() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    // As the system answers of a folder that is mounted, at the step itself.
    let busy = |at: PathBuf| Hooked::by(move |_, doing, path: &Path| if doing == Doing::RemoveFolder && path == at { Err(io::ErrorKind::ResourceBusy.into()) } else { Ok(()) });
    let stopped = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &busy(folder.join("deep")));
    assert_eq!(stopped.ending, Ending::Stopped, "{:?}", stopped.said);

    struct Both<'b>(Hooked<'b>, Stays);
    impl Filesystem for Both<'_> {
        fn before(&self, doing: Doing, path: &Path) -> io::Result<()> {
            self.0.before(doing, path)
        }
        fn keeps(&self, path: &Path, seen: Option<Keeps>) -> Option<Keeps> {
            self.1.keeps(path, seen)
        }
    }
    let both = Both(busy(folder.join("deep")), Stays::at(&folder, &[("deep", Keeps::Mounted)]));
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &both);
    assert_eq!((answer.ending, answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect::<Vec<_>>()), (Ending::Refused, vec!["deep"]), "{:?}", answer.said);
    states.exported(1, &folder);
    assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(SECOND), Vec::new()));
}

/// What is kept in the folders that stage a run is open to their owner alone,
/// whatever the umask leaves of the tree's own files.
#[test]
fn what_is_staged_and_what_is_set_aside_is_open_to_its_owner_alone() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::write(folder.join("changes.txt"), b"mine\n").expect("an edit");
    let mut met = BTreeSet::new();
    let looks = Hooked::by(|_, _, _: &Path| {
        for own in ["staging", "aside", "aside/1"] {
            if let Ok(seen) = fs::metadata(folder.join(".skep-folder").join(own)) {
                assert_eq!(seen.mode() & 0o777, 0o700, "{own}");
                met.insert(own);
            }
        }
        Ok(())
    });
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &looks);
    drop(looks);
    assert_eq!((answer.ending, met.len(), aside(&folder).len()), (Ending::Done, 3, 1), "{:?}", answer.said);
    assert_eq!(fs::metadata(folder.join(".skep-folder/aside")).expect("it stands").mode() & 0o777, 0o700);
}

/// What was kept with a copy that somebody took away stays while another copy of
/// the same path stands, and goes with that one (SOURCE-CLIENT-1665).
#[test]
fn what_was_kept_with_a_copy_stays_beside_another_of_its_path() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    for (k, mine) in [(1, "mine\n"), (0, "mine again\n")] {
        fs::write(folder.join("changes.txt"), mine).expect("an edit");
        states.exported(k, &folder);
    }
    let kept = |number: &str| folder.join(".skep-folder/aside").join(number);
    assert!(kept("1/changes.txt").exists() && kept("2/changes.txt").exists());
    fs::remove_file(kept("1/changes.txt")).expect("a person's to take away");
    states.exported(1, &folder);
    assert!(kept("1.json").exists() && kept("2.json").exists(), "by it a copy put back is known for what it was made from");
    fs::remove_file(kept("2/changes.txt")).expect("a person's to take away");
    states.exported(0, &folder);
    assert!(!kept("1.json").exists() && !kept("2.json").exists());
}
