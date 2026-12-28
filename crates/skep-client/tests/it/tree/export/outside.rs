//! Nothing outside the folder is written, moved or removed: whatever symlink
//! stands in the way, whatever the folder's `.skep-folder` holds, and whatever is
//! swapped while a run is at work.

use super::*;

/// Each path of a folder with its type, its links' count and its bytes or its
/// target.
type Whole = BTreeMap<PathBuf, (u32, u64, Vec<u8>)>;

/// Everything that stands in a folder, skep's own among it.
fn whole(folder: &Path) -> Whole {
    let mut found = BTreeMap::new();
    let mut folders = vec![folder.to_path_buf()];
    while let Some(at) = folders.pop() {
        for entry in fs::read_dir(&at).expect("it lists") {
            let path = entry.expect("an entry").path();
            let seen = fs::symlink_metadata(&path).expect("it stands");
            let bytes = match seen.mode() & 0o170_000 {
                0o040_000 => {
                    folders.push(path.clone());
                    Vec::new()
                }
                0o120_000 => fs::read_link(&path).expect("a symlink").into_os_string().into_encoded_bytes(),
                _ => fs::read(&path).expect("it reads"),
            };
            found.insert(path, (seen.mode(), if seen.is_dir() { 0 } else { seen.nlink() }, bytes));
        }
    }
    found
}

/// A folder of somebody's beside the working folder, with what a run could do
/// harm to: files, folders with nothing in them, and names that skep gives its
/// own.
fn beyond(states: &States, name: &str) -> PathBuf {
    let beyond = states.folder(name);
    for (path, bytes) in [("diary.txt", &b"a day's work\n"[..]), ("12", b"a file called 12\n"), ("trial-one", b"theirs\n"), ("1.json", b"{}\n"), ("list", b"their own list\n")] {
        put(&beyond.join(path), bytes);
    }
    fs::create_dir_all(beyond.join("void/deep")).expect("folders");
    beyond
}

const HERE: State<'static> = &[("keep", Is::Text("keep\n")), ("src/deep/a.txt", Is::Text("a\n")), ("src/void/b.txt", Is::Text("b\n")), ("text.txt", Is::Text("one\n"))];
const THERE: State<'static> = &[("keep", Is::Text("keep\n")), ("src/new.txt", Is::Text("new\n")), ("text.txt", Is::Text("two\n"))];
const NEITHER: State<'static> = &[("keep", Is::Text("keep\n"))];

/// A folder of the tree's that somebody moved elsewhere, a symlink led to it, is
/// theirs: a file of a later state goes into a new folder in the symlink's
/// place, which is set aside, and a state that has nothing there takes nothing
/// away behind it, the folders with nothing in them among it.
#[test]
fn what_a_symlink_leads_to_is_not_touched() {
    let states = States::of(&[HERE, THERE, NEITHER]);
    for (k, state) in [(1, THERE), (2, NEITHER)] {
        let (folder, beyond) = (states.folder(&format!("out-{k}")), beyond(&states, &format!("beyond-{k}")));
        states.exported(0, &folder);
        fs::rename(folder.join("src"), beyond.join("src")).expect("it is moved");
        for path in ["deep/a.txt", "void/b.txt"] {
            fs::remove_file(beyond.join("src").join(path)).expect("a file deleted");
        }
        symlink(beyond.join("src"), folder.join("src")).expect("a symlink");
        let before = whole(&beyond);
        let answer = states.exported(k, &folder);
        assert_eq!(whole(&beyond), before, "{:?}", answer.said);
        let mut holds = of_state(state);
        if k == 2 {
            // It stands in nobody's way.
            holds.insert("src".into(), ("120000".into(), beyond.join("src").into_os_string().into_encoded_bytes()));
        }
        assert_eq!((on_disk(&folder), answer.kept_files.len()), (holds, usize::from(k == 1)), "{:?}", answer.said);
    }
}

/// A folder may come from somebody else with its `.skep-folder` in it. No path that is
/// written there leads a run out of the folder, or to what skep keeps: the list
/// that holds one is damaged, and made again.
#[test]
fn a_record_that_names_a_path_elsewhere_leads_nowhere() {
    let states = States::of(&[HERE, THERE]);
    let given = states.folder("given");
    let known = b"a text whose bytes somebody knows\n";
    for (k, path) in ["../beyond/diary.txt", "../beyond/void/deep/gone.txt", "/ABSOLUTE", ".skep-folder/aside/7/copy", ".SKEP/config", "src/../../beyond/diary.txt", "", "."].into_iter().enumerate() {
        let folder = given.join(k.to_string());
        fs::create_dir_all(&given).expect("a folder");
        states.exported(0, &folder);
        let beyond = given.join("beyond");
        let _ = fs::remove_dir_all(&beyond);
        put(&beyond.join("diary.txt"), known);
        fs::create_dir_all(beyond.join("void/deep")).expect("folders");
        put(&folder.join(".skep-folder/aside/7/copy"), known);
        let path = path.replace("/ABSOLUTE", beyond.join("diary.txt").to_str().expect("text"));
        // The line of a file that stands, for that path, with the hash of what
        // is there and with another.
        let list = folder.join(".skep-folder/files");
        let text = fs::read_to_string(&list).expect("text");
        let line: Value = serde_json::from_str(text.lines().nth(1).expect("an entry")).expect("json");
        for hash in [blake3::hash(known).to_hex().to_string(), "00".repeat(32)] {
            let mut bad = line.clone();
            (bad["path"], bad["hash"], bad["size"], bad["modified"], bad["changed"], bad["looked"]) = (json!(path), json!({"blake3": hash}), Value::Null, Value::Null, Value::Null, Value::Null);
            let staged = json!({"number": 1, "path": path, "brings": null, "takes": bad});
            let gone = json!({"path": path, "gone": true});
            for (what, name, added) in [("a file", "files", bad.to_string()), ("one gone", "files", gone.to_string()), ("one staged", "staged", staged.to_string()), ("folders", "goes", json!({"folders": [path]}).to_string())] {
                fs::write(&list, &text).expect("as it was");
                let at = folder.join(".skep-folder").join(name);
                let before_it = fs::read_to_string(&at).unwrap_or_default();
                fs::write(&at, format!("{before_it}{added}\n")).expect("it is written");
                let before = (whole(&beyond), whole(&folder.join(".skep-folder/aside")));
                let answer = states.exports(0, &folder);
                assert_eq!((whole(&beyond), whole(&folder.join(".skep-folder/aside"))), before, "{what} at {path:?}: {:?}", answer.said);
                assert_eq!((answer.ending == Ending::Stopped, answer.removed.len(), on_disk(&folder)), (false, 0, of_state(HERE)), "{what} at {path:?}: {:?}", answer.said);
            }
        }
        // So with a copy that is said to stand elsewhere: it is not named, and an
        // edit with the same bytes is kept all the same.
        let elsewhere = json!({"version": 1, "at": ".skep-folder/aside/9/../../../../beyond/diary.txt", "path": "text.txt", "when": [0, 0], "base": null, "unknown": false, "executable": false, "target_hex": null, "hash": {"blake3": blake3::hash(known).to_hex().to_string()}});
        put(&folder.join(".skep-folder/aside/9.json"), elsewhere.to_string().as_bytes());
        fs::create_dir(folder.join(".skep-folder/aside/9")).expect("a folder");
        fs::write(folder.join("text.txt"), known).expect("an edit");
        let before = whole(&beyond);
        let answer = states.exported(1, &folder);
        assert_eq!((whole(&beyond), on_disk(&folder)), (before, of_state(THERE)), "{path:?}");
        assert_eq!(answer.kept_files.iter().map(|row| row.copy.at.as_str()).collect::<Vec<_>>(), [".skep-folder/aside/10/text.txt", ".skep-folder/aside/7/copy"], "{path:?}");
        fs::remove_dir_all(&folder).expect("the test's own");
    }
}

/// A chain, a tree or a state in the folder's record that is of no such form
/// ends the run with the record's own refusal: each is shown to a person, in
/// lines to copy.
#[test]
fn a_record_whose_names_are_none_is_refused() {
    let states = States::of(&[HERE]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let config = folder.join(".skep-folder/config");
    let as_it_was: Value = serde_json::from_slice(&fs::read(&config).expect("it reads")).expect("json");
    let state = |address: &str| json!({"address": address, "position": 1});
    for (member, value) in [("chain", json!("a\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}")), ("chain", json!("ab")), ("tree", json!("1.0.1.0.7`touch x`")), ("base", state("1.0.1.0.7; touch x")), ("going", state("x")), ("passed", json!([state("x")]))] {
        let mut odd = as_it_was.clone();
        odd[member] = value.clone();
        fs::write(&config, odd.to_string()).expect("it is written");
        let answer = refused(member, &folder, || states.exports(0, &folder));
        assert!(answer.said[0].contains(&format!("its `{member}` does not read")), "{value}: {:?}", answer.said);
    }
}

/// Each name that skep keeps for itself in the folder may lead elsewhere by a
/// symlink, or be another thing than skep makes: the run is refused then, by
/// that name, and nothing is written through it. An import stops at them too.
#[test]
fn a_symlink_at_a_name_of_skeps_own_is_written_through_by_nobody() {
    let states = States::of(&[HERE, THERE]);
    for (k, name) in ["staging", "aside", "files", "staged", "cleared", "goes", "lock", "staging/trial-one", "staging/trial-other"].into_iter().enumerate() {
        let (folder, beyond) = (states.folder(&format!("out-{k}")), beyond(&states, &format!("beyond-{k}")));
        states.exported(0, &folder);
        fs::write(folder.join("text.txt"), b"mine\n").expect("an edit");
        let at = folder.join(".skep-folder").join(name);
        fs::create_dir_all(at.parent().expect("above it")).expect("a folder");
        if at.exists() {
            fs::remove_file(&at).expect("skep's own");
        }
        let to = if ["staging", "aside"].contains(&name) { beyond.clone() } else { beyond.join("diary.txt") };
        symlink(&to, &at).expect("a symlink");
        let (before, stood) = (whole(&beyond), on_disk(&folder));
        let answer = states.exports(1, &folder);
        assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Refused, 3, &None), "{name}: {:?}", answer.said);
        assert!(answer.said[0].contains(at.to_str().expect("text")) && answer.said[0].contains("move it out of the folder"), "{name}: {:?}", answer.said);
        assert_eq!((whole(&beyond), on_disk(&folder)), (before.clone(), stood), "{name}");
        // With it out of the way the same line goes on.
        fs::remove_file(&at).expect("a symlink");
        let answer = states.exported(1, &folder);
        assert_eq!((on_disk(&folder), aside(&folder)), (of_state(THERE), vec![b"mine\n".to_vec()]), "{name}: {:?}", answer.said);
        assert_eq!(whole(&beyond), before, "{name}");
    }

    // One in the place of a copy's own folder is passed by, and so is a number
    // that has none after it.
    let (folder, beyond) = (states.folder("numbers"), beyond(&states, "beyond-numbers"));
    states.exported(0, &folder);
    fs::write(folder.join("text.txt"), b"mine\n").expect("an edit");
    fs::create_dir(folder.join(".skep-folder/aside")).expect("a folder");
    symlink(&beyond, folder.join(".skep-folder/aside/1")).expect("a symlink");
    fs::write(folder.join(".skep-folder/aside").join(format!("{}.json", u64::MAX)), b"{}").expect("a file");
    let before = whole(&beyond);
    states.exported(1, &folder);
    assert_eq!((whole(&beyond), fs::read(folder.join(".skep-folder/aside/2/text.txt")).expect("the copy")), (before, b"mine\n".to_vec()));
}

/// A folder copied by links, as some tools make a backup, shares its files with
/// the copy; a run changes none of the copy's.
#[test]
fn a_copy_made_of_links_is_not_written_in() {
    let states = States::of(&[HERE, THERE]);
    let (folder, copy) = (states.folder("out"), states.folder("copy"));
    states.exported(0, &folder);
    fs::write(folder.join("text.txt"), b"mine\n").expect("an edit");
    let links = |from: &Path, to: &Path| {
        for (path, (mode, ..)) in whole(from) {
            let to = to.join(path.strip_prefix(from).expect("beneath it"));
            fs::create_dir_all(to.parent().expect("above it")).expect("folders");
            if mode & 0o170_000 == 0o040_000 {
                fs::create_dir_all(&to).expect("a folder");
            } else {
                fs::hard_link(&path, &to).expect("a link");
            }
        }
    };
    links(&folder, &copy);
    let bytes = |at: &Path| whole(at).into_iter().map(|(path, (_, _, bytes))| (path, bytes)).collect::<BTreeMap<_, _>>();
    let times = |at: &Path| whole(at).into_keys().map(|path| fs::symlink_metadata(&path).and_then(|seen| seen.modified()).expect("its time")).collect::<Vec<_>>();
    let before = (bytes(&copy), times(&copy));
    states.exported(1, &folder);
    assert_eq!((bytes(&copy), times(&copy)), before);
    assert_eq!((on_disk(&folder), aside(&folder)), (of_state(THERE), vec![b"mine\n".to_vec()]));
}

/// A filesystem in which `swaps` is done once, in the last moment before a step
/// that moves something at `path`: the folder it is made in is open by then.
struct Last<'l> {
    path: PathBuf,
    swaps: Mutex<Option<Box<dyn FnOnce() + 'l>>>,
}

impl Last<'_> {
    fn moment(&self, one: Spot<'_>, other: Spot<'_>) {
        if [one, other].iter().any(|spot| spot.path() == self.path) {
            if let Some(swaps) = self.swaps.lock().expect("one run").take() {
                swaps();
            }
        }
    }
}

impl Filesystem for Last<'_> {
    fn exchange(&self, one: Spot<'_>, other: Spot<'_>) -> io::Result<()> {
        self.moment(one, other);
        System.exchange(one, other)
    }
    fn place(&self, from: Spot<'_>, to: Spot<'_>) -> io::Result<()> {
        self.moment(from, to);
        System.place(from, to)
    }
}

/// A folder of the tree's is moved away while the run is at work, and a symlink
/// led to it: ahead of any step of the run, and in the last moment of one that
/// puts a file in its place, exchanges two or takes one out. What stands beyond
/// is then as it was moved there, and the folder is said not to be whole where
/// it is not; the next run makes it so.
#[test]
fn a_folder_swapped_while_a_run_is_at_work_is_not_written_through() {
    let one: State<'_> = &[("keep", Is::Text("keep\n")), ("src/a.txt", Is::Text("a\n")), ("src/gone.txt", Is::Text("gone\n")), ("src/z.txt", Is::Text("z\n"))];
    let two: State<'_> = &[("keep", Is::Text("keep\n")), ("src/a.txt", Is::Text("a two\n")), ("src/new.txt", Is::Text("new\n")), ("src/z.txt", Is::Text("z\n"))];
    let states = States::of(&[one, two]);
    let swap = |folder: &Path, beyond: &Path| {
        fs::rename(folder.join("src"), beyond.join("src")).expect("it is moved");
        symlink(beyond.join("src"), folder.join("src")).expect("a symlink");
        whole(beyond)
    };
    let judged = |what: &str, folder: &Path, beyond: &Path, moved: &Mutex<Option<Whole>>, answer: &Ended| {
        let Some(moved) = moved.lock().expect("one run").take() else { return false };
        assert_eq!(whole(beyond), moved, "{what}: {:?}", answer.said);
        let done = matches!(answer.ending, Ending::Done | Ending::Unchanged);
        let leads = fs::symlink_metadata(folder.join("src")).is_ok_and(|seen| seen.is_symlink());
        assert!(!done || leads || on_disk(folder) == of_state(two), "{what}: it says that the folder holds the state: {:?}", on_disk(folder));
        assert!(done || answer.next == Some(Next::Same), "{what}: {:?}", answer.said);
        let next = states.exported(1, folder);
        assert_eq!((on_disk(folder), whole(beyond)), (of_state(two), moved), "{what}: {:?}", next.said);
        true
    };
    for step in 0.. {
        let (folder, beyond) = (states.folder(&format!("out-{step}")), beyond(&states, &format!("beyond-{step}")));
        states.exported(0, &folder);
        let moved = Mutex::new(None);
        let met = Mutex::new(None);
        let swaps = Hooked::by(|now, doing, path: &Path| {
            if now == step {
                *met.lock().expect("one run") = Some(format!("{doing:?} {}", path.display()));
                *moved.lock().expect("one run") = Some(swap(&folder, &beyond));
            }
            Ok(())
        });
        let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &swaps);
        drop(swaps);
        let what = format!("ahead of step {step}, {:?}", met.lock().expect("one run"));
        if !judged(&what, &folder, &beyond, &moved, &answer) {
            assert!(step > 10);
            break;
        }
    }
    for path in ["src/a.txt", "src/new.txt", "src/gone.txt"] {
        let name = path.replace('/', "-");
        let (folder, beyond) = (states.folder(&format!("last-{name}")), beyond(&states, &format!("beyond-{name}")));
        states.exported(0, &folder);
        let moved = Mutex::new(None);
        let last = Last { path: folder.join(path), swaps: Mutex::new(Some(Box::new(|| *moved.lock().expect("one run") = Some(swap(&folder, &beyond))))) };
        let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &last);
        drop(last);
        assert!(judged(&format!("in the last moment, at {path}"), &folder, &beyond, &moved, &answer), "it was swapped");
    }
}

/// Somebody takes the lock's file away while a run is at work, for a stale one,
/// and a second run begins beside the first and ends: the first stops where it
/// meets that, and undoes the step it was at. No edit is lost between them, none
/// goes unnamed, and the next run ends with its state.
#[test]
fn a_run_whose_lock_was_taken_away_stops() {
    let states = States::of(&[FIRST, SECOND]);
    let from = states.folder("from");
    states.exported(0, &from);
    worked_in(&from);
    let mut stopped = 0;
    for step in 0.. {
        let folder = states.folder(&format!("out-{step}"));
        copied(&from, &folder);
        let mut second = None;
        let beside = Hooked::by(|now, _, _: &Path| {
            if now == step {
                fs::remove_file(folder.join(".skep-folder/lock")).expect("a stale lock, as they think");
                second = Some(states.exports(1, &folder).ending);
            }
            Ok(())
        });
        let first = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &beside);
        drop(beside);
        let Some(second) = second else { break };
        assert_eq!(second, Ending::Done, "ahead of step {step}");
        stopped += usize::from(first.ending == Ending::Stopped);
        let third = states.exported(1, &folder);
        assert_eq!((on_disk(&folder), aside(&folder)), (second_beside_mine(), mine()), "ahead of step {step}: {:?}, {:?}", first.said, third.said);
        assert_eq!((third.kept_files.len(), third.left.len()), (mine().len(), 1), "ahead of step {step}");
        settled(&folder, &states.snapshots[1]);
        fs::remove_dir_all(&folder).expect("the test's own");
    }
    assert!(stopped > 20, "{stopped}");
}

/// So with the folder that skep keeps there, at any step, and with the working
/// folder itself: what a run then says is that it did not end.
#[test]
fn skeps_own_folder_swapped_while_a_run_is_at_work_is_not_written_through() {
    let states = States::of(&[HERE, THERE]);
    for (which, inner) in [("skep", ".skep-folder"), ("staging", ".skep-folder/staging"), ("whole", "")] {
        for step in 0.. {
            let (within, beyond) = (states.folder(&format!("{which}-{step}")), beyond(&states, &format!("beyond-{which}-{step}")));
            let folder = within.join("out");
            fs::create_dir(&within).expect("a folder");
            states.exported(0, &folder);
            fs::write(folder.join("text.txt"), b"mine\n").expect("an edit");
            let mut done = false;
            let mut before = BTreeMap::new();
            let mut stood = false;
            let swaps = Hooked::by(|now, _, _: &Path| {
                let at = if inner.is_empty() { folder.clone() } else { folder.join(inner) };
                if now >= step && !done && at.exists() {
                    done = true;
                    stood = fs::read(folder.join("text.txt")).is_ok_and(|bytes| bytes == b"mine\n");
                    fs::rename(&at, within.join("moved")).expect("it is moved");
                    symlink(&beyond, &at).expect("a symlink");
                    before = whole(&beyond);
                }
                Ok(())
            });
            let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &swaps);
            drop(swaps);
            if !done {
                assert!(step > 10, "{which}");
                break;
            }
            assert_eq!(whole(&beyond), before, "{which}, ahead of step {step}: {:?}", answer.said);
            // Their text is kept, wherever it was then.
            let everywhere = [&within, &beyond].iter().flat_map(|at| whole(at).into_values()).any(|(_, _, bytes)| bytes == b"mine\n");
            assert!(everywhere, "{which}, ahead of step {step}: {:?}", answer.said);
            // And one that stood in the folder then is not moved out of it.
            assert!(!stood || inner.is_empty() || on_disk(&folder)["text.txt"].1 == b"mine\n", "{which}, ahead of step {step}: {:?}", answer.said);
        }
    }
}
