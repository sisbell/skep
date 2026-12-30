//! The steps of a run, one by one: what the disk holds before what follows from
//! it, what a plan meets before any write, the name that a file stands under,
//! and what an answer says of a run that stopped.

use super::*;

// ── what stands on the disk before what follows ───────────────────────────

/// A filesystem that asks, as a run goes, that the disk was waited for: for each
/// staged file before anything tells of it, and for each folder in which a name
/// changed before the change is entered.
#[derive(Default)]
struct Waits(Mutex<Waited>);

#[derive(Default)]
struct Waited {
    files: BTreeSet<PathBuf>,
    folders: BTreeSet<PathBuf>,
    synced: BTreeSet<PathBuf>,
    staged: usize,
    /// What had been waited for as each batch was entered.
    entered: Vec<BTreeSet<PathBuf>>,
}

impl Filesystem for Waits {
    fn sync(&self, path: &Path, handle: &fs::File) -> io::Result<()> {
        let mut waited = self.0.lock().expect("one run");
        waited.files.remove(path);
        waited.folders.remove(path);
        waited.synced.insert(path.to_path_buf());
        System.sync(path, handle)
    }
    fn before(&self, doing: Doing, path: &Path) -> io::Result<()> {
        let mut waited = self.0.lock().expect("one run");
        let around = || path.parent().expect("above it").to_path_buf();
        match doing {
            Doing::Stage if path.extension().is_some_and(|ending| ending == "part") => {
                waited.staged += 1;
                waited.files.insert(path.to_path_buf());
            }
            Doing::Tell => {
                // A symlink has no bytes of its own to wait for.
                waited.files.retain(|part| fs::symlink_metadata(part).is_ok_and(|seen| seen.is_file()));
                assert_eq!(waited.files, BTreeSet::new(), "told of before the disk held them");
            }
            Doing::Exchange | Doing::Place | Doing::TakeOut | Doing::MakeFolder | Doing::Respell => drop(waited.folders.insert(around())),
            Doing::RemoveFolder => {
                // It takes what changed in it along.
                waited.folders.insert(around());
                waited.folders.retain(|folder| !folder.starts_with(path));
            }
            Doing::Enter => {
                assert_eq!(waited.folders, BTreeSet::new(), "entered before the disk held them");
                let synced = waited.synced.clone();
                waited.entered.push(synced);
            }
            _ => {}
        }
        Ok(())
    }
}

/// Every file is safe on the disk before anything tells of it, and every folder
/// in which a name changed before the change is entered: an entry never runs
/// ahead of its file. So it is where a run enters what a killed one had done.
#[test]
fn nothing_is_told_of_or_entered_before_the_disk_holds_it() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    for k in [0, 1, 0] {
        let waits = Waits::default();
        let answer = export(states.rig.board, None, &states.at(k, &folder), &mut Unattended, &waits);
        assert_eq!(answer.ending, Ending::Done, "{:?}", answer.said);
        let waited = waits.0.into_inner().expect("it ended");
        assert!(waited.staged > 5 && !waited.entered.is_empty());
    }
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::Enter && folder.join("new/comes.txt").exists() { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills))).is_err());
    drop(kills);
    let waits = Waits::default();
    assert_eq!(export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &waits).ending, Ending::Done);
    let synced = waits.0.into_inner().expect("it ended").entered.remove(0);
    for within in [folder.clone(), folder.join("new"), folder.join("file")] {
        assert!(synced.contains(&within), "{}: nobody knows whether the killed run came to wait for it", within.display());
    }
}

/// What a copy was made from is written before the copy moves: once it has left
/// the staging folder nothing else says it.
#[test]
fn the_base_of_a_copy_is_written_before_the_copy_moves() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    worked_in(&folder);
    let mut moves = 0;
    let looks = Hooked::by(|_, doing, path: &Path| {
        let aside = folder.join(".skep-folder/aside");
        if doing == Doing::SetAside && path.parent().is_some_and(|number| number.parent() == Some(&aside)) {
            moves += 1;
            assert!(!path.exists(), "{}: it has not moved", path.display());
            let told: Value = serde_json::from_slice(&fs::read(path.parent().expect("its folder").with_extension("json")).expect("what is kept with it")).expect("json");
            assert_eq!(told["at"], path.strip_prefix(&folder).expect("beneath it").to_str().expect("text"));
            assert_eq!(told["base"].is_null(), told["path"] == "new", "{told}");
        }
        Ok(())
    });
    export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &looks);
    drop(looks);
    assert_eq!(moves, mine().len());
}

// ── what changes in the last moment ───────────────────────────────────────

/// A filesystem in which `does` is done in the last moment before two files are
/// exchanged at `path`.
struct Meets<'m>(PathBuf, Mutex<Option<Box<dyn FnOnce() + 'm>>>);

impl Filesystem for Meets<'_> {
    fn exchange(&self, one: Spot<'_>, other: Spot<'_>) -> io::Result<()> {
        if other.path() == self.0 {
            if let Some(does) = self.1.lock().expect("one run").take() {
                does();
            }
        }
        System.exchange(one, other)
    }
}

/// A file that comes to hold the new text just as that is put in, as where git
/// brings it there, came out as skep's own text: it is nobody's edit.
#[test]
fn a_file_that_came_out_holding_the_new_text_is_skeps_own() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let at = folder.join("changes.txt");
    let brought = Meets(at.clone(), Mutex::new(Some(Box::new(|| fs::write(&at, b"two\n").expect("the new text")))));
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &brought);
    assert!(brought.1.into_inner().expect("it ended").is_none(), "it was brought there");
    assert_eq!((answer.ending, answer.kept_files.len(), answer.left.len(), on_disk(&folder)), (Ending::Done, 0, 0, of_state(SECOND)), "{:?}", answer.said);
}

/// A folder that comes to stand at a file's path in the last moment, with files
/// in it, goes back to its place whole, and the run ends by saying so.
#[test]
fn a_folder_that_came_to_stand_at_a_files_path_goes_back() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let at = folder.join("changes.txt");
    let stands = Meets(at.clone(), Mutex::new(Some(Box::new(|| {
        fs::remove_file(&at).expect("a file deleted");
        put(&at.join("theirs.txt"), b"mine\n");
    }))));
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &stands);
    assert_eq!((answer.ending, fs::read(at.join("theirs.txt")).ok()), (Ending::Stopped, Some(b"mine\n".to_vec())), "{:?}", answer.said);
    assert!(answer.said[0].starts_with("A folder that holds files has come to stand at changes.txt") && aside(&folder).is_empty(), "{:?}", answer.said);
    fs::remove_dir_all(&at).expect("out of the way");
    states.exported(1, &folder);
    assert_eq!(on_disk(&folder), of_state(SECOND));
}

/// A file that somebody puts where the state needs a folder, after the plan was
/// made and before the folder is, is set aside like any other: their own new
/// one with no base, and one put where skep's own had been gone with that one's.
#[test]
fn a_file_put_in_the_way_after_the_plan_is_set_aside() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::remove_file(folder.join("file")).expect("skep's own, deleted");
    let mut done = false;
    let puts = Hooked::by(|_, doing, _: &Path| {
        if doing == Doing::Stage && !std::mem::replace(&mut done, true) {
            for path in ["new", "file"] {
                fs::write(folder.join(path), format!("mine: {path}\n")).expect("a file of theirs");
            }
        }
        Ok(())
    });
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &puts);
    drop(puts);
    assert_eq!((answer.ending, on_disk(&folder), aside(&folder)), (Ending::Done, of_state(SECOND), vec![b"mine: file\n".to_vec(), b"mine: new\n".to_vec()]), "{:?}", answer.said);
    let based: BTreeMap<_, _> = answer.kept_files.iter().map(|row| (row.copy.path.clone().expect("a path"), row.copy.base.is_some())).collect();
    assert_eq!(based, BTreeMap::from([("file".to_string(), true), ("new".to_string(), false)]));
}

/// A file of the tree's that this run had no cause to touch may be edited or
/// taken away while it is at work: the answer names the edit, and does not say
/// that a folder holds the state which lacks a file of it.
#[test]
fn what_a_run_did_not_touch_is_looked_at_once_more() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let meanwhile = |k: usize, does: &dyn Fn()| {
        let mut done = false;
        let hook = Hooked::by(|_, doing, _: &Path| {
            if doing == Doing::Enter && !std::mem::replace(&mut done, true) {
                does();
            }
            Ok(())
        });
        export(states.rig.board, None, &states.at(k, &folder), &mut Unattended, &hook)
    };
    let answer = meanwhile(1, &|| fs::remove_file(folder.join("empty")).expect("a file deleted"));
    assert_eq!((answer.ending, answer.next), (Ending::Stopped, Some(Next::Same)), "{:?}", answer.said);
    assert!(answer.said[0].contains("somebody took away empty"), "{:?}", answer.said);
    assert_eq!(states.exported(1, &folder).again, ["empty"]);
    let answer = meanwhile(0, &|| fs::write(folder.join("stays.txt"), b"mine\n").expect("an edit"));
    assert_eq!((answer.ending, answer.left.iter().map(|left| left.path.as_str()).collect::<Vec<_>>()), (Ending::Done, vec!["stays.txt"]), "{:?}", answer.said);
}

// ── what a plan meets ─────────────────────────────────────────────────────

/// A folder in which another filesystem is mounted is refused by the paths that
/// stand there, before any write: no two files are exchanged between two.
#[test]
fn a_path_on_another_filesystem_is_refused_by_name() {
    struct Mounted(PathBuf);
    impl Filesystem for Mounted {
        fn device(&self, path: &Path, seen: u64) -> u64 {
            if path == self.0 { seen + 1 } else { seen }
        }
    }
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let answer = refused("a mount", &folder, || export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &Mounted(folder.join("deep/er"))));
    assert_eq!(answer.refused_paths.iter().map(|refused| (refused.path.as_str(), refused.why.contains("another filesystem"))).collect::<Vec<_>>(), [("deep/er/goes.txt", true)], "{:?}", answer.refused_paths);
    // A folder with nothing to change in it is in nobody's way there.
    assert_eq!(export(states.rig.board, None, &states.at(0, &folder), &mut Unattended, &Mounted(folder.join("deep/er"))).ending, Ending::Unchanged);
}

/// A file that is locked, one that would be written over and one that goes, is
/// met in the plan: the run is refused with nothing touched, each time, by
/// their names and with what unlocks them. One that stays as it is stops
/// nothing.
#[test]
fn a_locked_file_is_refused_before_any_write() {
    struct Locks(Vec<PathBuf>);
    impl Filesystem for Locks {
        fn locked(&self, path: &Path, seen: bool) -> bool {
            seen || self.0.iter().any(|locked| locked == path)
        }
    }
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let locks = Locks(["changes.txt", "deep/er/goes.txt", "deep", "stays.txt"].map(|path| folder.join(path)).to_vec());
    for _ in 0..2 {
        let answer = refused("locked", &folder, || export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &locks));
        assert_eq!(answer.refused_paths.iter().map(|refused| (refused.path.as_str(), refused.why.contains("it is locked"))).collect::<BTreeSet<_>>(), BTreeSet::from([("changes.txt", true), ("deep", true), ("deep/er/goes.txt", true)]), "{:?}", answer.refused_paths);
        assert!(answer.said[0].contains("at 3 paths"), "{:?}", answer.said);
    }
}

/// The system's own word on a locked file, where a person can lock one.
#[cfg(target_os = "macos")]
#[test]
fn a_file_locked_in_finder_is_refused_before_any_write() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let locks = |flag: &str, path: &str| assert!(std::process::Command::new("chflags").arg(flag).arg(folder.join(path)).status().expect("it runs").success());
    for path in ["changes.txt", "deep/er"] {
        locks("uchg", path);
        let answer = refused(path, &folder, || states.exports(1, &folder));
        locks("nouchg", path);
        assert!(!answer.refused_paths.is_empty() && answer.refused_paths.iter().all(|refused| refused.path.starts_with(path)), "{:?}", answer.refused_paths);
    }
    // A list of who may do what with a file can say the same.
    let lists = |args: &[&str]| assert!(std::process::Command::new("chmod").args(args).arg(folder.join("changes.txt")).status().expect("it runs").success());
    lists(&["+a", "everyone deny delete"]);
    let answer = refused("a list", &folder, || states.exports(1, &folder));
    lists(&["-N"]);
    assert_eq!(answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect::<Vec<_>>(), ["changes.txt"], "{:?}", answer.refused_paths);
    states.exported(1, &folder);
    assert_eq!(on_disk(&folder), of_state(SECOND));
}

/// Whoever may write everywhere is told nothing by a folder's rights.
fn may_write_everywhere(states: &States) -> bool {
    let at = states.folder("rights");
    fs::create_dir(&at).expect("a folder");
    rights(&at, 0o555);
    let writes = fs::write(at.join("x"), b"").is_ok();
    rights(&at, 0o755);
    writes
}

fn rights(at: &Path, mode: u32) {
    fs::set_permissions(at, std::os::unix::fs::PermissionsExt::from_mode(mode)).expect("its mode");
}

/// A folder that takes no write is met in the plan too where what is to go is a
/// folder in it, left with nothing; and a working folder that lets nothing be
/// made in it, or that cannot be made, is refused and no stop: the same line
/// would meet that again.
#[test]
fn a_folder_that_takes_no_write_is_refused_and_never_stopped_at() {
    let one: State<'_> = &[("ro/in/x.txt", Is::Text("x\n")), ("ro/keep.txt", Is::Text("k\n"))];
    let states = States::of(&[one, &[("ro/keep.txt", Is::Text("k\n"))]]);
    if may_write_everywhere(&states) {
        return;
    }
    let folder = states.folder("out");
    states.exported(0, &folder);
    rights(&folder.join("ro"), 0o555);
    let answer = refused("a folder left empty", &folder, || states.exports(1, &folder));
    rights(&folder.join("ro"), 0o755);
    assert_eq!(answer.refused_paths.iter().map(|refused| (refused.path.as_str(), refused.why.contains("ro, takes no write"))).collect::<Vec<_>>(), [("ro/in", true)], "{:?}", answer.refused_paths);
    states.exported(1, &folder);
    assert!(!folder.join("ro/in").exists());

    let shut = states.folder("shut");
    fs::create_dir(&shut).expect("a folder");
    rights(&shut, 0o555);
    for (what, at) in [("it", shut.clone()), ("the one around it", shut.join("new/deep"))] {
        let answer = refused(what, &shut, || states.exports(0, &at));
        assert!(answer.said[0].contains("nothing can be written into") && answer.said[0].contains("name another"), "{what}: {:?}", answer.said);
    }
    rights(&shut, 0o755);
    assert_eq!(fs::read_dir(&shut).expect("it lists").count(), 0);
}

/// Runs that begin at once make one new folder, and the folders above it, between
/// them: none is stopped by what another made first, one writes the state, and
/// the others find it there.
#[test]
fn exports_that_make_one_new_folder_at_once_all_end_well() {
    let states = States::of(&[&[("a.txt", Is::Text("a\n"))]]);
    let origin = states.rig.board.dialed();
    for round in 0..12 {
        let wanted = states.at(0, &states.folder(&format!("new-{round}/deep/er/out")));
        let begin = std::sync::Barrier::new(6);
        let ends: Vec<(Ending, Vec<String>)> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..6)
                .map(|_| {
                    scope.spawn(|| {
                        let board = Board::new(origin.clone(), PlainHttp::patient());
                        begin.wait();
                        let answer = export(&board, None, &wanted, &mut Unattended, &System);
                        (answer.ending, answer.said)
                    })
                })
                .collect();
            runs.into_iter().map(|run| run.join().expect("it ends")).collect()
        });
        let done = ends.iter().filter(|(ending, _)| *ending == Ending::Done).count();
        assert!(done == 1 && ends.iter().all(|(ending, _)| matches!(ending, Ending::Done | Ending::Unchanged)), "round {round}: {ends:?}");
    }
}

/// A folder that is skep's own, or stands in one, is no place for a tree's
/// files, by whatever way it is named; nor is one with no name.
#[test]
fn no_tree_is_written_into_a_folder_of_skeps_own() {
    let states = States::of(&[FIRST]);
    let home = states.folder("home");
    put(&home.join(".skep-folder/keys/one.key"), b"not to be touched");
    symlink(home.join(".skep-folder"), home.join("leads")).expect("a symlink");
    for at in [home.join(".skep-folder/new"), home.join(".SKEP"), home.join("leads")] {
        let answer = refused("skep's own", &home, || states.exports(0, &at));
        assert!(answer.said[0].contains("Name a folder elsewhere") || answer.said[0].contains("holds files already"), "{:?}", answer.said);
    }
    assert_eq!(fs::read_dir(home.join(".skep-folder")).expect("it lists").count(), 1);
    // A symlink that leads nowhere, and a file on the way, are met again by the
    // same line too.
    symlink("nowhere", home.join("dangles")).expect("a symlink");
    put(&home.join("file"), b"theirs\n");
    for (at, says) in [("dangles", "leads nowhere"), ("file", "is no folder"), ("file/new", "is no folder that can be looked at")] {
        let answer = refused(at, &home, || states.exports(0, &home.join(at)));
        assert!(answer.said[0].contains(says), "{at}: {:?}", answer.said);
    }
    assert!(refused("no name", &home, || states.exports(0, Path::new(""))).said[0].contains("has no name"));
}

/// Where a person put a file, or a symlink, in the place of a folder that the
/// next state has nothing in, the run ends with that state at once: the files
/// that stood there are gone already.
#[test]
fn a_file_where_a_folder_stood_stops_nothing() {
    let one: State<'_> = &[("a.txt", Is::Text("a\n")), ("docs/old/notes.txt", Is::Text("n\n")), ("keep", Is::Text("k\n"))];
    let two: State<'_> = &[("a.txt", Is::Text("a two\n")), ("keep", Is::Text("k\n"))];
    let states = States::of(&[one, two]);
    for (k, leads) in [false, true].into_iter().enumerate() {
        let folder = states.folder(&format!("out-{k}"));
        states.exported(0, &folder);
        fs::remove_dir_all(folder.join("docs")).expect("a folder deleted");
        if leads {
            symlink(states.folder(""), folder.join("docs")).expect("a symlink");
        } else {
            fs::write(folder.join("docs"), b"my docs\n").expect("a file of theirs");
        }
        let answer = states.exported(1, &folder);
        assert_eq!((answer.ending, answer.kept_files.len(), &answer.written[..]), (Ending::Done, 0, &["a.txt".to_string()][..]), "{:?}", answer.said);
        assert!(fs::symlink_metadata(folder.join("docs")).is_ok_and(|seen| seen.is_symlink() == leads), "it stays");
        settled(&folder, &states.snapshots[1]);
    }
}

/// A folder of a person's that holds nothing gives way to a file, and is said
/// to have gone.
#[test]
fn an_empty_folder_at_a_files_path_goes_and_is_said_to() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::create_dir_all(folder.join("new name.txt/deep")).expect("folders");
    let answer = states.exported(1, &folder);
    assert_eq!((on_disk(&folder), &answer.emptied[..]), (of_state(SECOND), &["new name.txt".to_string()][..]));
    assert!(answer.said.iter().any(|line| line.starts_with("The folder new name.txt held nothing")) && answer.document(None)["emptied"] == json!(["new name.txt"]), "{:?}", answer.said);
}

/// The folder of a file that is left out for a kind this build does not know is
/// left out with it: a folder that holds nothing is none of the state's.
#[test]
fn the_folder_of_a_file_that_is_left_out_goes_with_its_older_text() {
    let states = States::of(&[&[("keep", Is::Text("k\n")), ("only/one.txt", Is::Text("one\n"))], &[("keep", Is::Text("k\n")), ("only/one.txt", Is::Text("two\n"))]]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let board = Alters::board(states.rig.board.dialed(), |op, _, answer| if op == "retrieve_v" { with_item(answer, "two\n", &json!({"ink": {"width": "4"}})) } else { answer }, |_| None);
    let answer = export(&board, None, &states.at(1, &folder), &mut Unattended, &System);
    assert_eq!((answer.ending, answer.not_rendered.len(), &answer.removed[..], folder.join("only").exists()), (Ending::Done, 1, &["only/one.txt".to_string()][..], false), "{:?}", answer.said);
}

// ── the name a file stands under ──────────────────────────────────────────

/// On a disk that takes two spellings for one name, a file of the state's stands
/// under the state's, where a person's own stood under another: theirs is set
/// aside, or was the state's text already. So it is after a kill at any step,
/// the one between the two files' exchange and the new name among them. On a
/// disk that tells the two apart both stand.
#[test]
fn a_file_stands_under_the_name_that_the_state_gives_it() {
    let one: State<'_> = &[("keep", Is::Text("k\n"))];
    let two: State<'_> = &[("Docs/Guide.md", Is::Text("guide\n")), ("README.md", Is::Text("the tree's\n")), ("Same.txt", Is::Text("same\n")), ("keep", Is::Text("k\n"))];
    let states = States::of(&[one, two]);
    let from = states.folder("from");
    states.exported(0, &from);
    let theirs = [("docs/guide.md", "mine: guide\n"), ("readme.md", "mine: readme\n"), ("same.TXT", "same\n")];
    for (path, bytes) in theirs {
        put(&from.join(path), bytes.as_bytes());
    }
    let folds = folds_case(&states.folder(""));
    let mut respelled = 0;
    for step in 0.. {
        let folder = states.folder(&format!("killed-{step}"));
        copied(&from, &folder);
        let killed = killed_at(step, states.rig.board, None, &states.at(1, &folder));
        let answer = states.exported(1, &folder);
        let mut holds = of_state(two);
        if !folds {
            holds.extend(theirs.map(|(path, bytes)| (path.to_string(), ("100644".to_string(), bytes.as_bytes().to_vec()))));
        }
        assert_eq!(on_disk(&folder), holds, "by the names that a listing gives, {killed:?}: {:?}", answer.said);
        assert_eq!(aside(&folder).len(), if folds { 2 } else { 0 }, "{killed:?}");
        assert_eq!(answer.left.len(), 0, "{killed:?}");
        respelled += answer.respelled.len();
        if killed.is_none() {
            break;
        }
        fs::remove_dir_all(&folder).expect("the test's own");
    }
    assert_eq!(respelled > 0, folds);
}

// ── what a run says ───────────────────────────────────────────────────────

/// A run that stops among its writes names each path it wrote and each it
/// removed by then.
#[test]
fn a_stopped_run_names_what_it_did() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let fails = Hooked::by(|_, doing, path: &Path| if doing == Doing::Place && path.ends_with("comes.txt") { Err(io::ErrorKind::StorageFull.into()) } else { Ok(()) });
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &fails);
    drop(fails);
    assert_eq!((answer.ending, &answer.next), (Ending::Stopped, &Some(Next::Same)), "{:?}", answer.said);
    let (stands, first, second) = (on_disk(&folder), of_state(FIRST), of_state(SECOND));
    let wrote: Vec<&String> = second.iter().filter(|(path, row)| stands.get(*path) == Some(row) && first.get(*path) != Some(row)).map(|(path, _)| path).collect();
    let went: BTreeSet<&String> = first.keys().filter(|path| !second.contains_key(*path)).collect();
    assert!(wrote.len() > 2);
    assert_eq!((answer.written.iter().collect::<Vec<_>>(), answer.removed.iter().collect::<BTreeSet<_>>()), (wrote, went));
    assert_eq!(states.exported(1, &folder).written, ["new/comes.txt"], "the next one writes the rest");
}

/// Whatever ends a run before the board has said a word of the tree, its answer
/// has the tree and the folder that the line named: the line that comes next is
/// made of them.
#[test]
fn a_run_that_the_board_never_answered_has_its_tree_and_its_folder() {
    let board = Board::new("http://127.0.0.1:1".parse().expect("an origin"), PlainHttp::patient());
    let wanted = Wanted { tree: Some("1.0.1.0.64".into()), at: At::Current, change: None, into: Where::Folder("wanted/there".into()), settings: Settings::default() };
    let whole = std::path::absolute("wanted/there").expect("a path");
    let halt = board.board_term().expect_err("nobody listens");
    for answer in [export(&board, None, &wanted, &mut Unattended, &System), skep_client::tree::export::halted(halt, &wanted)] {
        assert_eq!((answer.ending, answer.exit_code(), answer.tree, answer.folder), (Ending::Stopped, 4, wanted.tree.clone(), Some(whole.clone())), "{:?}", answer.said);
    }
}

/// The folder's list holds a line for each thing that was done, and is written
/// shorter once those have come to outnumber the paths that stand there.
#[test]
fn a_list_that_has_grown_long_is_written_shorter() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let list = folder.join(".skep-folder/files");
    let text = fs::read_to_string(&list).expect("text");
    let (head, entries) = text.split_once('\n').expect("lines");
    let line = entries.lines().next().expect("an entry");
    fs::write(&list, format!("{head}\n{}{entries}", format!("{line}\n").repeat(400))).expect("it is long");
    states.exported(1, &folder);
    assert_eq!(fs::read_to_string(&list).expect("text").lines().count(), 1 + SECOND.len());
    settled(&folder, &states.snapshots[1]);
    // It says the same as before.
    assert_eq!(states.exported(1, &folder).ending, Ending::Unchanged);
}
