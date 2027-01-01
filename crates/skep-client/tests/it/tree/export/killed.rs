//! Runs killed one after another, and what the one that is left alone makes of
//! it: the state it names, with every edit of the person's kept and named, and
//! no text of skep's taken for theirs.

use super::*;

/// The least states that have each thing a run does in them: a text that
/// changes, one that a person edited, a file that goes with its folder, and one
/// that comes in a new folder, where a person has a file of their own.
const BEFORE: State<'static> = &[("away/gone.txt", Is::Text("gone\n")), ("mine.txt", Is::Text("one\n")), ("text.txt", Is::Text("one\n"))];
const AFTER: State<'static> = &[("made/new.txt", Is::Text("new\n")), ("mine.txt", Is::Text("two\n")), ("text.txt", Is::Text("two\n"))];
const LATER: State<'static> = &[("made/new.txt", Is::Text("newer\n")), ("mine.txt", Is::Text("three\n")), ("text.txt", Is::Text("three\n"))];

/// Runs an export of the `k`th state that is killed before its `step`th change;
/// what it was about to do, or nothing where it ended first.
fn killed(states: &States, k: usize, folder: &Path, step: usize) -> Option<String> {
    killed_at(step, states.rig.board, None, &states.at(k, folder)).map(|(doing, path)| format!("{step} {doing:?} {}", path.strip_prefix(folder).unwrap_or(&path).display()))
}

/// Kills a run into the state `route[0]` before each of its steps, and the next
/// one, into `route[1]`, before every third of its own, which third going round
/// with the first; and asks of a third run, into `route[2]`, that it ends with
/// that state, with `copies` set aside, all of them named, and nothing taken for
/// an edit.
///
/// `from` is a folder that a person worked in, or none: a first export is
/// killed then.
fn killed_twice(states: &States, from: Option<&Path>, route: [usize; 3], wants: State<'_>, copies: &[&[u8]]) {
    let next = Mutex::new(0);
    let met = Mutex::new(BTreeSet::new());
    // Most of a run is waiting for the disk, so several go side by side.
    std::thread::scope(|scope| {
        let hands: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| loop {
                    let one = {
                        let mut next = next.lock().expect("no hand failed");
                        *next += 1;
                        *next - 1
                    };
                    let base = states.folder(&format!("one-{one}"));
                    if let Some(from) = from {
                        copied(from, &base);
                    }
                    let Some(first) = killed(states, route[0], &base, one) else { return };
                    for two in (one % 3..).step_by(3) {
                        let folder = states.folder(&format!("two-{one}-{two}"));
                        if base.exists() {
                            copied(&base, &folder);
                        }
                        let Some(second) = killed(states, route[1], &folder, two) else { break };
                        let what = format!("killed at {first}, and then at {second}");
                        let answer = states.exports(route[2], &folder);
                        assert!(matches!(answer.ending, Ending::Done | Ending::Unchanged), "{what}: {:?}", answer.said);
                        assert_eq!((on_disk(&folder), empty_folders(&folder)), (of_state(wants), Vec::new()), "{what}: {:?}", answer.said);
                        assert_eq!((aside(&folder), answer.left.len()), (copies.iter().map(|bytes| bytes.to_vec()).collect(), 0), "{what}: {:?}", answer.said);
                        assert!(answer.kept_files.len() == copies.len() && answer.kept_files.iter().all(|row| row.copy.path.is_some()), "{what}: each copy is named, whichever run set it aside: {:?}", answer.kept_files);
                        settled(&folder, &states.snapshots[route[2]]);
                        met.lock().expect("no hand failed").insert(second.split(' ').nth(1).expect("what it did").to_string());
                        fs::remove_dir_all(&folder).expect("the test's own");
                    }
                })
            })
            .collect();
        // The first that failed says why.
        hands.into_iter().for_each(|hand| hand.join().unwrap_or_else(|failed| resume_unwind(failed)));
    });
    for doing in ["Remove", "Tell", "Enter", "Configure"] {
        assert!(met.lock().expect("they ended").contains(doing), "no second run was killed at {doing}");
    }
}

/// A folder at the first state, in which a person edited one file and made one.
fn worked(states: &States) -> PathBuf {
    let from = states.folder("from");
    states.exported(0, &from);
    fs::write(from.join("mine.txt"), b"mine\n").expect("an edit");
    fs::write(from.join("made"), b"mine too\n").expect("a file of theirs");
    from
}

/// The second run is killed among all it does, its judging and its clearing of
/// what the first left there among them.
#[test]
fn runs_killed_twice_are_finished_by_the_one_left_alone() {
    let states = States::of(&[BEFORE, AFTER]);
    let from = worked(&states);
    killed_twice(&states, Some(&from), [1, 1, 1], AFTER, &[b"mine\n", b"mine too\n"]);
}

/// So it is where the tree moves on after the first of them.
#[test]
fn runs_killed_on_the_way_to_two_states_are_finished_by_the_one_left_alone() {
    let states = States::of(&[BEFORE, AFTER, LATER]);
    let from = worked(&states);
    killed_twice(&states, Some(&from), [1, 2, 2], LATER, &[b"mine\n", b"mine too\n"]);
}

/// And of a first export, which has no record of what stood there before.
#[test]
fn first_exports_killed_twice_are_finished_by_the_one_left_alone() {
    let states = States::of(&[BEFORE, AFTER]);
    killed_twice(&states, None, [0, 1, 1], AFTER, &[]);
}

/// One kill is enough where the run was giving up: refused for a file that the
/// board lost, it takes its staged files away, and is killed among that. The
/// next one, the file back, writes them all.
#[test]
fn a_run_killed_while_it_gives_up_leaves_nothing_to_mistake() {
    let states = States::of(&[FIRST, SECOND]);
    let from = states.folder("from");
    states.exported(0, &from);
    let lost = || Alters::board(states.rig.board.dialed(), |_, _, answer| answer, |_| Some(Ok(Response { status: 410, headers: Headers::default(), body: json!({"error": "blob_missing"}).to_string().into_bytes() })));
    let mut removes = 0;
    for step in 0.. {
        let folder = states.folder(&format!("killed-{step}"));
        copied(&from, &folder);
        let at = Mutex::new(None);
        let kills = Hooked::by(|now, doing, path: &Path| {
            if now == step {
                *at.lock().expect("one run") = Some((doing, path.to_path_buf()));
                resume_unwind(Box::new(Killed));
            }
            Ok(())
        });
        if let Ok(answer) = catch_unwind(AssertUnwindSafe(|| export(&lost(), None, &states.at(1, &folder), &mut Unattended, &kills))) {
            assert_eq!((answer.ending, on_disk(&folder), folder.join(".skep-folder/staging").exists()), (Ending::Refused, of_state(FIRST), false), "{:?}", answer.said);
            break;
        }
        drop(kills);
        let (doing, path) = at.into_inner().expect("one run").expect("where it was killed");
        removes += usize::from(doing == Doing::Remove);
        let answer = states.exported(1, &folder);
        assert_eq!((on_disk(&folder), answer.left.len(), answer.kept_files.len()), (of_state(SECOND), 0, 0), "killed before step {step}, {doing:?} {}: {:?}", path.display(), answer.said);
        fs::remove_dir_all(&folder).expect("the test's own");
    }
    assert!(removes > 5, "it was killed among the files it took away");
}

/// Of a run that is killed after it moved an edit aside nobody was told. Each
/// later one names the copy, however it ends, until somebody has taken it away.
#[test]
fn a_copy_that_a_killed_run_set_aside_is_named_by_every_run_after_it() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::write(folder.join("changes.txt"), b"mine\n").expect("an edit");
    let kills = Hooked::by(|_, _, _: &Path| if aside(&folder).is_empty() { Ok(()) } else { resume_unwind(Box::new(Killed)) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills))).is_err());
    drop(kills);

    let names = |what: &str, answer: &Ended| {
        let [row] = &answer.kept_files[..] else { panic!("{what}: one copy: {:?}", answer.kept_files) };
        assert_eq!((row.earlier, row.copy.path.as_deref(), row.copy.at.as_str()), (true, Some("changes.txt"), ".skep-folder/aside/1/changes.txt"), "{what}");
        assert!(answer.said.iter().any(|line| line.starts_with("Set aside before: changes.txt, which somebody wrote, still stands at .skep-folder/aside/1/changes.txt")), "{what}: {:?}", answer.said);
        assert_eq!(answer.document(None)["kept_files"][0]["copy"], ".skep-folder/aside/1/changes.txt", "{what}");
        assert!(answer.rows(str::to_string).iter().any(|row| row.starts_with("set aside  changes.txt")), "{what}");
    };
    let gone = Alters::board(states.rig.board.dialed(), |_, _, answer| answer, |_| Some(Err(DialError::Connect("no connection".into()))));
    let answer = export(&gone, None, &states.at(1, &folder), &mut Unattended, &System);
    assert_eq!(answer.ending, Ending::Stopped, "{:?}", answer.said);
    names("the board lost", &answer);
    let another = Wanted { tree: Some("1.0.1.0.77".into()), ..states.at(1, &folder) };
    let answer = export(states.rig.board, None, &another, &mut Unattended, &System);
    assert_eq!(answer.ending, Ending::Refused, "{:?}", answer.said);
    names("a refusal that reads no state", &answer);
    let done = states.exported(1, &folder);
    names("done", &done);
    assert_eq!((done.ending, done.kept_files[0].acts.is_empty(), done.kept_files[0].lacks.is_some_and(|lacks| lacks.contains("`skep edit-text`"))), (Ending::Done, true, true));
    names("unchanged", &states.exported(1, &folder));

    // One that nothing is kept with is told of by its place.
    fs::remove_file(folder.join(".skep-folder/aside/1.json")).expect("it is lost");
    let answer = states.exported(1, &folder);
    assert!(answer.said[0].starts_with("Set aside before: a file of which nothing says where it stood still stands at .skep-folder/aside/1/changes.txt. What it was made from is not known"), "{:?}", answer.said);
    fs::remove_dir_all(folder.join(".skep-folder/aside/1")).expect("a person's to take away");
    assert_eq!(states.exported(1, &folder).kept_files.len(), 0);
}

/// What a run made for a copy and was killed before it had written what is kept
/// with it is cleared by the next, and what somebody put beside it is not.
#[test]
fn a_copy_that_was_only_begun_leaves_nothing() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let aside = folder.join(".skep-folder/aside");
    put(&aside.join("1.json.tmp"), b"{\"at\":");
    fs::create_dir(aside.join("1")).expect("a folder");
    put(&aside.join("2/theirs.txt"), b"mine\n");
    let answer = states.exported(1, &folder);
    let names: BTreeSet<String> = fs::read_dir(&aside).expect("it lists").map(|entry| entry.expect("an entry").file_name().into_string().expect("text")).collect();
    assert_eq!((names, answer.kept_files.len()), (BTreeSet::from(["2".to_string()]), 1), "{:?}", answer.said);
}

/// A path that a killed run took out, an edit there set aside, is none that
/// somebody deleted: where the next state has it, it is written, and not said to
/// have been gone.
#[test]
fn what_a_killed_run_took_out_is_not_said_to_be_deleted_by_a_person() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::write(folder.join("deep/er/goes.txt"), b"mine\n").expect("an edit");
    let kills = Hooked::by(|_, _, _: &Path| if aside(&folder).is_empty() { Ok(()) } else { resume_unwind(Box::new(Killed)) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills))).is_err());
    drop(kills);
    let answer = states.exported(0, &folder);
    assert_eq!((on_disk(&folder), &answer.written[..], answer.again.len()), (of_state(FIRST), &["deep/er/goes.txt".to_string()][..], 0), "{:?}", answer.said);
}

/// A board that is lost after a run has set aside what an earlier one left in
/// the staging folder was not lost before anything was written, and the exit
/// says so.
#[test]
fn a_board_lost_after_a_copy_was_set_aside_is_no_run_that_wrote_nothing() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::write(folder.join("changes.txt"), b"mine\n").expect("an edit");
    // Killed as it moves the edit aside: it stands in the staging folder.
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::SetAside { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills))).is_err());
    drop(kills);
    let gone = || Alters::board(states.rig.board.dialed(), |_, _, answer| answer, |_| Some(Err(DialError::Connect("no connection".into()))));
    let run = || export(&gone(), None, &states.at(1, &folder), &mut Unattended, &System);
    let answer = run();
    assert_eq!((answer.ending, answer.exit_code(), answer.wrote, aside(&folder)), (Ending::Stopped, 3, true, vec![b"mine\n".to_vec()]), "{:?}", answer.said);
    assert!(answer.said.last().is_some_and(|line| line.contains("An earlier export had not ended")), "{:?}", answer.said);
    let answer = run();
    assert_eq!((answer.ending, answer.exit_code(), answer.wrote), (Ending::Stopped, 4, false), "this one wrote nothing: {:?}", answer.said);
}

/// Where the folder's list is lost after runs that stopped on the way to
/// several states, it is made again from each of them: a file of any is skep's.
/// One that is none of them is known for that by every later run, and not by the
/// first alone.
#[test]
fn a_list_lost_after_several_stops_is_made_again_from_every_state_they_went_to() {
    let states = States::of(&[BEFORE, AFTER, LATER, BEFORE]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    // Each is killed as it enters what it put there.
    for k in [1, 2] {
        let holds = [&b"two\n"[..], b"three\n"][k - 1];
        let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::Enter && fs::read(folder.join("text.txt")).is_ok_and(|bytes| bytes == holds) { resume_unwind(Box::new(Killed)) } else { Ok(()) });
        // `made/new.txt` stays the second state's.
        let edited = fs::read(folder.join("made/new.txt"));
        assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(k, &folder), &mut Unattended, &kills))).is_err());
        drop(kills);
        if let Ok(bytes) = edited {
            fs::write(folder.join("made/new.txt"), bytes).expect("as it stood");
        }
    }
    let record = recorded(&folder).config;
    assert_eq!((record.passed.iter().map(|state| state.snapshot.as_str()).collect::<Vec<_>>(), record.going.map(|going| going.snapshot)), (vec![states.snapshots[1].as_str()], Some(states.snapshots[2].clone())));
    for name in ["files", "staged"] {
        let _ = fs::remove_file(folder.join(".skep-folder").join(name));
    }
    fs::remove_dir_all(folder.join(".skep-folder/staging")).expect("lost with the list");
    fs::write(folder.join("mine.txt"), b"mine\n").expect("an edit");

    let answer = states.exported(1, &folder);
    assert_eq!((on_disk(&folder), aside(&folder), answer.left.len()), (of_state(AFTER), vec![b"mine\n".to_vec()], 0), "{:?}", answer.said);
    assert!(recorded(&folder).config.passed.is_empty(), "the folder is whole");

    fs::write(folder.join("text.txt"), b"mine as well\n").expect("an edit");
    fs::remove_file(folder.join(".skep-folder/files")).expect("it is lost");
    for run in 0..3 {
        let answer = states.exported(1, &folder);
        assert_eq!((answer.ending, answer.left.iter().map(|left| (left.path.as_str(), left.unknown)).collect::<Vec<_>>()), (Ending::Unchanged, vec![("text.txt", true)]), "run {run}: {:?}", answer.said);
    }
}

/// An old file of skep's that a killed run left in the staging folder is still
/// open in some program, which writes on into it after it was judged: that is
/// kept, as it is where the run that brought the file out goes on to its end.
#[test]
fn what_is_written_on_into_an_old_file_after_a_kill_is_kept() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let came = || fs::read(folder.join("changes.txt")).is_ok_and(|bytes| bytes == b"two\n");
    let kills = Hooked::by(|_, doing, _: &Path| if doing == Doing::Enter && came() { resume_unwind(Box::new(Killed)) } else { Ok(()) });
    assert!(catch_unwind(AssertUnwindSafe(|| export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &kills))).is_err());
    drop(kills);
    let mut writes = 0;
    let writes_on = Hooked::by(|_, doing, path: &Path| {
        // It is judged by then, and what was told of it is about to say no more.
        if doing == Doing::Tell && path.ends_with(record::CLEARED) && writes == 0 {
            for old in fs::read_dir(folder.join(".skep-folder/staging")).expect("it lists").flatten() {
                if fs::read(old.path()).is_ok_and(|bytes| bytes == b"one\n") {
                    fs::write(old.path(), b"one\nand on\n").expect("a program holds it open");
                    writes += 1;
                }
            }
        }
        Ok(())
    });
    let answer = export(states.rig.board, None, &states.at(1, &folder), &mut Unattended, &writes_on);
    drop(writes_on);
    assert_eq!((writes, answer.ending, on_disk(&folder), aside(&folder)), (1, Ending::Done, of_state(SECOND), vec![b"one\nand on\n".to_vec()]), "{:?}", answer.said);
    assert_eq!(answer.kept_files[0].copy.path.as_deref(), Some("changes.txt"));
}
