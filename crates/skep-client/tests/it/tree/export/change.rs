//! A change laid over its own state, in a folder that shows the project: what the
//! folder then holds and what is written for it; what a person edited there; a change
//! that is not whole, or that moves while it is read; a run killed at each of its
//! steps; and each thing that keeps a change out of a folder.

use skep_client::change::document::File as Entry;
use skep_client::change::{begin, plan, read as read_change, Kept};
use skep_client::tree::export::Change;
use skep_client::tree::names::Names;

use super::*;

mod paths;

/// A change of the project of some [`States`], with its drafts by path.
struct Changing<'s> {
    states: &'s States,
    names: Names,
    address: String,
    title: &'static str,
}

impl<'s> Changing<'s> {
    /// Begins one over the `k`th state.
    fn over(states: &'s States, k: usize, title: &'static str) -> Changing<'s> {
        let rig = &states.rig;
        let mut reader = Reader::new(rig.board, Some(&rig.token));
        let found = reader.at_address(&states.snapshots[k]).expect("the state");
        let plan = plan(rig.board, &rig.token, &mut reader, ACCOUNT, &found, title).expect("a plan");
        let address = begin(rig.board, &rig.token, &reader, &plan).expect("begun").address;
        Changing { states, names: found.state.names().clone(), address, title }
    }

    fn reads(&self) -> Reads {
        Reads { token: self.states.rig.token.clone(), principal: 1, account: ACCOUNT.to_string() }
    }

    fn kept(&self) -> Kept {
        read_change(&Reader::new(self.states.rig.board, Some(&self.states.rig.token)), &self.address).expect("the change")
    }

    fn document(&self, path: &str) -> (String, String) {
        match self.names.at(path).expect("a path of the state") {
            skep_client::tree::names::Entry::File(file) => (file.document.clone(), file.version.clone().expect("a version")),
            other => panic!("{other:?}"),
        }
    }

    /// Enters where the draft of the file at `path` stands now.
    fn notes(&self, path: &str, draft: &str) {
        let meta = self.states.rig.metadata(draft);
        let position = meta["arranged_at"].as_u64().or(meta["at"].as_u64()).expect("a position");
        let entry = Entry { file: self.document(path).0, draft: draft.to_string(), position, imported: Vec::new() };
        self.kept().enter(self.states.rig.board, &self.states.rig.token, &[entry]).expect("entered");
    }

    /// Returns the draft of the file at `path`, made and named at its first touch.
    fn draft(&self, path: &str) -> String {
        let (document, version) = self.document(path);
        if let Some(entry) = self.kept().document().files.iter().find(|entry| entry.file == document) {
            return entry.draft.clone();
        }
        let draft = address_of(&self.states.rig.plain(&frames::stage(&version, None)));
        self.notes(path, &draft);
        draft
    }

    /// Gives the draft of the file at `path` another text, and the change's document
    /// no word of it: as an edit that was stopped leaves it.
    fn types(&self, path: &str, text: &str) -> String {
        let draft = self.draft(path);
        types_in(&self.states.rig, &draft, text);
        draft
    }

    /// Makes a whole edit of the file at `path`.
    fn edits(&self, path: &str, text: &str) {
        let draft = self.types(path, text);
        self.notes(path, &draft);
    }

    /// The line `skep export --change`, for `folder`.
    fn enters(&self, folder: &Path) -> Wanted {
        Wanted { change: Some(self.address.clone()), ..self.goes_on(folder) }
    }

    /// The line `skep export` alone, typed in `folder`.
    fn goes_on(&self, folder: &Path) -> Wanted {
        Wanted { tree: None, at: At::Current, change: None, into: Where::Folder(folder.to_path_buf()), settings: Settings::default() }
    }

    fn run(&self, wanted: &Wanted) -> Ended {
        export(self.states.rig.board, Some(&self.reads()), wanted, &mut Unattended, &System)
    }

    /// Runs `wanted`, and asks that it ended as `ending` and that the folder then shows
    /// the change over the `k`th state.
    fn shows(&self, wanted: &Wanted, ending: Ending, folder: &Path, k: usize) -> Ended {
        let answer = self.run(wanted);
        assert_eq!(answer.ending, ending, "{:?}", answer.said);
        self.is_shown(folder, k);
        assert_eq!(answer.change, Some(Change { address: self.address.clone(), title: Some(self.title.as_bytes().to_vec()), edition: None }));
        let says = format!("holds the change \"{}\" ({}), laid over the state {} of the published tree {}", self.title, self.address, self.states.snapshots[k], self.states.tree);
        assert!(answer.said.iter().any(|line| line.contains(&says)), "{:?}", answer.said);
        answer
    }

    fn is_shown(&self, folder: &Path, k: usize) {
        settled(folder, &self.states.snapshots[k]);
        let config = recorded(folder).config;
        assert_eq!((config.change.as_deref(), config.tree.as_str()), (Some(self.address.as_str()), self.states.tree.as_str()));
        assert_eq!(config.base.expect("a base").change, None);
    }
}

fn types_in(rig: &Rig, draft: &str, text: &str) {
    let count = rig.metadata(draft)["own_count"].as_str().expect("a count").parse().expect("a number");
    let now = rig.board.health().expect("it answers").log_position();
    rig.plain(&frames::edit(draft, &[frames::minted(1, count, text)], now, None));
}

/// A state with other texts at some of its paths.
fn with(state: State<'_>, texts: &[(&str, &str)]) -> BTreeMap<String, (String, Vec<u8>)> {
    let mut holds = of_state(state);
    for (path, text) in texts {
        holds.get_mut(*path).expect("a path of the state").1 = text.as_bytes().to_vec();
    }
    holds
}

/// Which file stands at each path, and when it last changed.
fn times(folder: &Path) -> BTreeMap<PathBuf, (u64, i64, i64)> {
    let figures = |path: &Path| fs::symlink_metadata(path).map(|seen| (seen.ino(), seen.ctime(), seen.ctime_nsec())).expect("it stands");
    all_of(folder).into_keys().filter(|path| !path.is_dir() || path.is_symlink()).map(|path| (path.clone(), figures(&path))).collect()
}

/// The paths at which another file stands than before, or a changed one.
fn touched(before: &BTreeMap<PathBuf, (u64, i64, i64)>, folder: &Path) -> Vec<String> {
    let name = |path: &Path| path.strip_prefix(folder).expect("in it").to_str().expect("text").to_string();
    times(folder).iter().filter(|(path, figures)| before.get(*path) != Some(figures)).map(|(path, _)| name(path)).collect()
}

/// Everything of a folder, and what skep's record in it says, but for when each
/// file was looked at: one that was written in the same tick of the clock as it was
/// looked at is read once more by the next run, which then says so.
fn as_it_stands(folder: &Path) -> (BTreeMap<PathBuf, (u64, i64, i64)>, BTreeMap<String, (String, Vec<u8>)>, record::Record, Vec<Vec<u8>>) {
    let mut record = recorded(folder);
    for file in record.files.iter_mut().flatten() {
        if let Some((stat, looked)) = &mut file.stat {
            *looked = stat.changed;
        }
    }
    (times(folder), on_disk(folder), record, aside(folder))
}

/// A folder that shows the change's state, an older one or a later one comes to the
/// change over its own state, and to no later one. Each export after that writes what
/// the change did since and touches no other file, and nothing where it did nothing.
#[test]
fn a_folder_holds_the_change_over_its_own_state_and_nothing_of_a_later() {
    let states = States::of(&[FIRST, SECOND, FIRST]);
    let change = Changing::over(&states, 1, "Mend the door");
    change.edits("changes.txt", "changed\n");
    change.edits("run.sh", "#!/bin/sh\nexit 1\n");
    let holds = with(SECOND, &[("changes.txt", "changed\n"), ("run.sh", "#!/bin/sh\nexit 1\n")]);
    for k in 0..3 {
        let folder = states.folder(&format!("from-{k}"));
        states.exported(k, &folder);
        let before = times(&folder);
        let answer = change.shows(&change.enters(&folder), Ending::Done, &folder, 1);
        assert_eq!(on_disk(&folder), holds, "from {k}");
        assert_eq!(touched(&before, &folder).into_iter().collect::<BTreeSet<_>>(), answer.written.iter().cloned().collect(), "from {k}");
        if k == 1 {
            assert_eq!(answer.written, ["changes.txt", "run.sh"]);
        }
        let says = |what: &str| answer.said.iter().any(|line| line.contains(what));
        assert!(says(&format!("The project has a later state, {}. The change is made over {}", states.snapshots[2], states.snapshots[1])) && says("From here on the folder is in the change"), "{:?}", answer.said);
        assert_eq!((answer.before.as_ref().map(|before| &before.snapshot), says(&format!("It was at {} before.", states.snapshots[k]))), (Some(&states.snapshots[k]), k != 1));
    }

    // A file of the change that a later state does not have is named, with the line that moves
    // the change there.
    let gone = States::of(&[FIRST, &[("stays.txt", Is::Text("stays\n"))]]);
    let left = Changing::over(&gone, 0, "x");
    left.edits("run.sh", "#!/bin/sh\nexit 1\n");
    let folder = gone.folder("left");
    gone.exported(0, &folder);
    let answer = left.run(&left.enters(&folder));
    assert!(answer.said.iter().any(|line| line.contains("these are another there: run.sh (not there). `skep change update") && line.contains("moves the change there")), "{:?}", answer.said);

    // The line alone goes on with it; and it writes what differs.
    let folder = states.folder("from-1");
    let entry = |path: &str| recorded(&folder).files.expect("a list").into_iter().find(|file| file.path == path).expect("an entry");
    let own = entry("changes.txt");
    assert_eq!((own.document, own.version, own.change), (Some(change.draft("changes.txt")), None, Some(change.address.clone())));
    assert_eq!(entry("stays.txt").change, None);
    for wanted in [change.goes_on(&folder), change.enters(&folder)] {
        let before = as_it_stands(&folder);
        let answer = change.shows(&wanted, Ending::Unchanged, &folder, 1);
        assert!(answer.said.iter().any(|line| line.contains("Nothing was to be written.")) && !answer.wrote, "{:?}", answer.said);
        assert_eq!(as_it_stands(&folder), before);
    }
    let before = times(&folder);
    change.edits("run.sh", "#!/bin/sh\nexit 2\n");
    assert_eq!(change.shows(&change.goes_on(&folder), Ending::Done, &folder, 1).written, ["run.sh"]);
    assert_eq!((touched(&before, &folder), fs::read(folder.join("run.sh")).expect("it reads")), (vec!["run.sh".to_string()], b"#!/bin/sh\nexit 2\n".to_vec()));
    // An edit that was taken back gives the state's own text; and a draft that was
    // written over with the text that it had is no reason to write.
    change.edits("run.sh", "#!/bin/sh\n");
    assert_eq!(change.shows(&change.goes_on(&folder), Ending::Done, &folder, 1).written, ["run.sh"]);
    let before = times(&folder);
    change.edits("changes.txt", "changed\n");
    let answer = change.shows(&change.goes_on(&folder), Ending::Unchanged, &folder, 1);
    assert_eq!((answer.written.len(), touched(&before, &folder)), (0, Vec::new()));
    assert_eq!(on_disk(&folder), with(SECOND, &[("changes.txt", "changed\n")]));
}

/// A change with no edit yet, and one whose file was made executable by the state, are
/// shown as they are: the folder is in the change though no file of it differs.
#[test]
fn a_change_with_no_edit_yet_is_entered_too() {
    let states = States::of(&[SECOND]);
    let change = Changing::over(&states, 0, "Nothing yet");
    let folder = states.folder("out");
    states.exported(0, &folder);
    let before = times(&folder);
    let answer = change.shows(&change.enters(&folder), Ending::Done, &folder, 0);
    assert_eq!((answer.written.len(), touched(&before, &folder)), (0, Vec::new()));
    assert!(!answer.said.iter().any(|line| line.contains("later state")), "{:?}", answer.said);
}

/// What a person typed is still there after each export, where the answer says: in the
/// way of the change's text it is set aside, whether the change had touched the file
/// before or not; in nobody's way it is left.
#[test]
fn an_edit_by_hand_is_never_lost_to_a_change() {
    let states = States::of(&[FIRST]);
    let change = Changing::over(&states, 0, "Mend the door");
    change.edits("changes.txt", "changed\n");
    let folder = states.folder("out");
    states.exported(0, &folder);
    fs::write(folder.join("changes.txt"), "mine, before\n").expect("an edit");
    fs::write(folder.join("stays.txt"), "mine, stays\n").expect("an edit");
    let answer = change.shows(&change.enters(&folder), Ending::Done, &folder, 0);
    let holds = |texts| with(FIRST, texts);
    assert_eq!(on_disk(&folder), holds(&[("changes.txt", "changed\n"), ("stays.txt", "mine, stays\n")]));
    assert_eq!((aside(&folder), answer.left.iter().map(|left| left.path.as_str()).collect::<Vec<_>>()), (vec![b"mine, before\n".to_vec()], vec!["stays.txt"]));
    let row = &answer.kept_files[0];
    assert_eq!((row.copy.path.as_deref(), row.copy.base.as_ref().and_then(|made| made.entry.version.clone())), (Some("changes.txt"), Some(change.document("changes.txt").1)));
    assert!(row.acts.is_empty() && row.lacks.is_some_and(|lacks| lacks.contains("`skep edit-text`")), "the state has the file still: {:?}", row.acts);
    assert!(answer.said[0].contains("changes.txt") && answer.said[0].contains(&row.copy.at), "{:?}", answer.said);

    // Over the change's own text, in the moment after it was put there.
    change.edits("changes.txt", "changed twice\n");
    let mut typed = false;
    let hand = Hooked::by(|_, doing, _: &Path| {
        if doing == Doing::Enter && !typed && fs::read(folder.join("changes.txt")).is_ok_and(|bytes| bytes == b"changed twice\n") {
            typed = true;
            fs::write(folder.join("changes.txt"), "mine, at once\n")?;
        }
        Ok(())
    });
    let answer = export(states.rig.board, Some(&change.reads()), &change.goes_on(&folder), &mut Unattended, &hand);
    drop(hand);
    assert!(typed && answer.ending == Ending::Done, "{:?}", answer.said);
    assert_eq!(fs::read(folder.join("changes.txt")).expect("it reads"), b"mine, at once\n");
    let answer = change.shows(&change.goes_on(&folder), Ending::Unchanged, &folder, 0);
    assert_eq!(answer.left.iter().map(|left| left.path.as_str()).collect::<Vec<_>>(), ["changes.txt", "stays.txt"]);
    change.edits("changes.txt", "changed thrice\n");
    change.edits("stays.txt", "it does not stay\n");
    let answer = change.shows(&change.goes_on(&folder), Ending::Done, &folder, 0);
    assert_eq!(on_disk(&folder), holds(&[("changes.txt", "changed thrice\n"), ("stays.txt", "it does not stay\n")]));
    assert_eq!(aside(&folder), [&b"mine, at once\n"[..], b"mine, before\n", b"mine, stays\n"]);
    let of_the_change = answer.kept_files.iter().find(|row| row.copy.path.as_deref() == Some("changes.txt") && !row.earlier).expect("set aside now");
    assert_eq!(of_the_change.copy.base.as_ref().and_then(|made| made.entry.change.clone()), Some(change.address.clone()));
    assert!(answer.said.iter().any(|line| line.contains(&format!(", the text of the change {}", change.address))), "{:?}", answer.said);
}

/// A change that an edit was stopped in is written by nobody, into a folder that is in
/// it or not: the file is named, with what finishes it, and the folder is as it was.
/// Once the edit is finished the same line writes it.
#[test]
fn a_change_that_is_not_whole_is_not_written() {
    let states = States::of(&[FIRST]);
    let change = Changing::over(&states, 0, "Mend the door");
    change.edits("changes.txt", "changed\n");
    let [shows, enters] = ["shows", "enters"].map(|name| states.folder(name));
    for folder in [&shows, &enters] {
        states.exported(0, folder);
    }
    change.shows(&change.enters(&shows), Ending::Done, &shows, 0);
    let draft = change.types("run.sh", "#!/bin/sh\nhalf\n");
    for (folder, wanted) in [(&shows, change.goes_on(&shows)), (&enters, change.enters(&enters))] {
        let before = as_it_stands(folder);
        let answer = change.run(&wanted);
        assert_eq!((answer.ending, answer.exit_code(), answer.wrote, &answer.next), (Ending::Refused, 3, false, &None), "{:?}", answer.said);
        assert_eq!(answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect::<Vec<_>>(), ["run.sh"]);
        for words in [format!("The change \"Mend the door\" ({}) is not whole: an edit of one file was stopped", change.address), "The line of that edit, typed again, finishes it".to_string(), "No file of the folder was changed.".to_string()] {
            assert!(answer.said.iter().any(|line| line.contains(&words)), "`{words}`: {:?}", answer.said);
        }
        assert_eq!(as_it_stands(folder), before);
    }
    change.notes("run.sh", &draft);
    for (folder, wanted) in [(&shows, change.goes_on(&shows)), (&enters, change.enters(&enters))] {
        change.shows(&wanted, Ending::Done, folder, 0);
        assert_eq!(on_disk(folder), with(FIRST, &[("changes.txt", "changed\n"), ("run.sh", "#!/bin/sh\nhalf\n")]));
    }

    // What this build does not know is met before a file is.
    let (kept, before) = (change.kept(), as_it_stands(&shows));
    let head = kept.document().values().remove(0);
    let put = |value: String| {
        let now = states.rig.board.health().expect("it answers").log_position();
        states.rig.plain(&frames::edit(&change.address, &[frames::minted_atoms(1, 1, &[value])], now, None));
    };
    for (other, words) in [(head.replace("\"schema\":1", "\"schema\":7"), "its schema is `7`"), (head.replace("\"title\"", "\"removed\":[],\"title\""), "it has a member `removed`"), ("{\"type\":\"other\"}".to_string(), "is no change that this build of skep knows")] {
        put(other);
        let answer = change.run(&change.goes_on(&shows));
        assert_eq!((answer.ending, answer.wrote), (Ending::Refused, false));
        assert!(answer.said.iter().any(|line| line.contains(words)), "{:?}", answer.said);
        assert_eq!(as_it_stands(&shows), before);
    }
    put(head);
    change.shows(&change.goes_on(&shows), Ending::Unchanged, &shows, 0);
}

/// Another program writes in the change while an export reads it, at each read of a
/// draft or of what the board says of one: the run ends either with the whole change as it
/// was, or with nothing written, and never with a part.
#[test]
fn a_change_that_moves_while_it_is_read_is_not_written() {
    let states = States::of(&[FIRST]);
    let (mut stopped, mut whole) = (0, 0);
    for ends in [false, true] {
        for at in 0..12 {
            let change = Changing::over(&states, 0, "Mend the door");
            change.edits("changes.txt", "changed\n");
            change.edits("run.sh", "#!/bin/sh\nchanged\n");
            let folder = states.folder(&format!("moving-{ends}-{at}"));
            states.exported(0, &folder);
            let before = as_it_stands(&folder);
            let drafts = ["changes.txt", "run.sh"].map(|path| change.draft(path));
            let met = std::sync::Arc::new(Mutex::new(0));
            let answer = std::thread::scope(|scope| {
                let (asks, asked) = std::sync::mpsc::channel::<std::sync::mpsc::Sender<()>>();
                let (own, counted) = (drafts.clone(), met.clone());
                let asks = Mutex::new(asks);
                let board = Alters::board(states.rig.board.dialed(), move |op, frame, answer| {
                    let text = frame.to_string();
                    if ["doc_metadata", "retrieve_v"].contains(&op) && own.iter().any(|draft| text.contains(&format!("\"{draft}\""))) {
                        let mut met = counted.lock().expect("one run");
                        *met += 1;
                        if *met == at + 1 {
                            let (done, waits) = std::sync::mpsc::channel();
                            if asks.lock().expect("one run").send(done).is_ok() {
                                let _ = waits.recv();
                            }
                        }
                    }
                    answer
                }, |_| None);
                let (reads, wanted) = (change.reads(), change.enters(&folder));
                let run = scope.spawn(move || export(&board, Some(&reads), &wanted, &mut Unattended, &System));
                // The other program: one edit of both files, whole or stopped.
                if let Ok(done) = asked.recv() {
                    for (path, text) in [("changes.txt", "changed again\n"), ("run.sh", "#!/bin/sh\nchanged again\n")] {
                        change.types(path, text);
                    }
                    if ends {
                        for (path, draft) in ["changes.txt", "run.sh"].iter().zip(&drafts) {
                            change.notes(path, draft);
                        }
                    }
                    let _ = done.send(());
                }
                run.join().expect("it ended")
            });
            let was_met = *met.lock().expect("it ended") > at;
            let what = format!("read {at}, {}: {:?}", if ends { "a whole edit" } else { "a stopped one" }, answer.said);
            if was_met && answer.ending != Ending::Done {
                stopped += 1;
                assert!(matches!(answer.ending, Ending::Stopped | Ending::Refused) && !answer.wrote, "{what}");
                assert_eq!(as_it_stands(&folder), before, "{what}");
            } else {
                whole += 1;
                change.is_shown(&folder, 0);
                let texts = |more: &str| with(FIRST, &[("changes.txt", &format!("changed{more}\n")), ("run.sh", &format!("#!/bin/sh\nchanged{more}\n"))]);
                let holds = on_disk(&folder);
                assert!(holds == texts("") || ends && holds == texts(" again"), "{what}");
            }
        }
    }
    assert!(stopped > 4 && whole > 0, "{stopped} runs were stopped, {whole} were not");
}

/// Kills the export that `wanted` gives, of a copy of `from`, at each of its steps. In
/// between, the record never says that the folder shows what it does not; and the same
/// line, or `skep export` alone, brings the folder to the change with no edit lost.
fn finished_at_each_step(change: &Changing<'_>, from: &Path, wanted: impl Fn(&Path) -> Wanted, holds: &BTreeMap<String, (String, Vec<u8>)>, mine: &[Vec<u8>]) -> usize {
    let states = change.states;
    let was = recorded(from).config.shows();
    for step in 0.. {
        let folder = states.folder(&format!("{}-{step}", from.file_name().and_then(|name| name.to_str()).expect("a name")));
        copied(from, &folder);
        let Some((doing, path)) = killed_at(step, states.rig.board, Some(&change.reads()), &wanted(&folder)) else { return step };
        let what = format!("killed before step {step}, {doing:?} {}", path.display());
        let config = recorded(&folder).config;
        let stands = on_disk(&folder);
        if config.going.is_some() {
            assert_eq!((config.going.as_ref().and_then(|going| going.change.as_deref()), config.shows()), (Some(change.address.as_str()), was.clone()), "{what}: it says where it was, and where it goes");
        } else {
            assert!(stands == *holds || stands == on_disk(from) && config.shows() == was, "{what}: files of two texts, and the record does not say so");
        }
        // Where the record does not name the change yet, the line does.
        let again = if config.in_change().is_some() && step % 2 == 0 { change.goes_on(&folder) } else { wanted(&folder) };
        let answer = change.run(&again);
        assert!(matches!(answer.ending, Ending::Done | Ending::Unchanged), "{what}: {:?}", answer.said);
        change.is_shown(&folder, 0);
        assert_eq!((&on_disk(&folder), &aside(&folder)[..]), (holds, mine), "{what}");
        assert!(mine.iter().all(|_| !answer.kept_files.is_empty()), "{what}: {:?}", answer.said);
        fs::remove_dir_all(&folder).expect("the test's own");
    }
    unreachable!("a run has an end")
}

#[test]
fn an_export_of_a_change_killed_at_any_step_is_finished_by_the_next() {
    let states = States::of(&[FIRST, SECOND]);
    let change = Changing::over(&states, 0, "Mend the door");
    change.edits("changes.txt", "changed\n");
    change.edits("stays.txt", "changed too\n");
    let folder = states.folder("later");
    states.exported(1, &folder);
    fs::write(folder.join("changes.txt"), "mine\n").expect("an edit");
    let first = with(FIRST, &[("changes.txt", "changed\n"), ("stays.txt", "changed too\n")]);
    assert!(finished_at_each_step(&change, &folder, |folder| change.enters(folder), &first, &[b"mine\n".to_vec()]) > 20);

    // In the change already, after another edit.
    let folder = states.folder("shows");
    states.exported(0, &folder);
    change.shows(&change.enters(&folder), Ending::Done, &folder, 0);
    fs::write(folder.join("stays.txt"), "mine\n").expect("an edit");
    change.edits("changes.txt", "changed again\n");
    change.edits("stays.txt", "changed again too\n");
    let then = with(FIRST, &[("changes.txt", "changed again\n"), ("stays.txt", "changed again too\n")]);
    assert!(finished_at_each_step(&change, &folder, |folder| change.goes_on(folder), &then, &[b"mine\n".to_vec()]) > 10);
}

/// Where the folder's list is lost it is made again from the change's own drafts too:
/// a file that holds the change's text is skep's, and one that holds neither text is
/// somebody's.
#[test]
fn a_lost_list_is_made_again_with_the_changes_text() {
    let states = States::of(&[FIRST]);
    let change = Changing::over(&states, 0, "Mend the door");
    change.edits("changes.txt", "changed\n");
    change.edits("run.sh", "#!/bin/sh\nchanged\n");
    let folder = states.folder("out");
    states.exported(0, &folder);
    change.shows(&change.enters(&folder), Ending::Done, &folder, 0);
    let listed = recorded(&folder).files.expect("a list");
    fs::write(folder.join("run.sh"), "mine\n").expect("an edit");
    fs::remove_file(folder.join(".skep-folder/files")).expect("it is lost");
    let answer = change.shows(&change.goes_on(&folder), Ending::Unchanged, &folder, 0);
    assert_eq!(answer.left.iter().map(|left| (left.path.as_str(), left.unknown)).collect::<Vec<_>>(), [("run.sh", true)]);
    assert_eq!(fs::read(folder.join("run.sh")).expect("it reads"), b"mine\n");
    let again = recorded(&folder).files.expect("a list");
    let texts = |files: &[record::File]| files.iter().map(|file| (file.path.clone(), file.document.clone(), file.version.clone(), file.at, file.change.clone())).collect::<Vec<_>>();
    assert_eq!(texts(&again), texts(&listed));
}

/// What keeps a change out of a folder is said before any of it is touched, with the
/// line that takes it.
#[test]
fn a_change_is_kept_out_where_it_does_not_belong() {
    let states = States::of(&[FIRST, SECOND]);
    let (one, other) = (Changing::over(&states, 0, "One"), Changing::over(&states, 1, "Other"));
    let folder = states.folder("out");
    states.exported(0, &folder);
    one.shows(&one.enters(&folder), Ending::Done, &folder, 0);
    let before = as_it_stands(&folder);
    let guest = export(states.rig.board, None, &one.goes_on(&folder), &mut Unattended, &System);
    let agent = export(states.rig.board, Some(&Reads { account: "1.0.1.2".to_string(), ..one.reads() }), &one.goes_on(&folder), &mut Unattended, &System);
    let anew = format!("`skep export {} <a new folder>", states.tree);
    for (answer, words) in [
        (one.run(&other.enters(&folder)), vec![format!("This folder is in the change {}, and a folder is in one change", one.address), anew.clone(), format!("`skep export --change {}", other.address)]),
        (one.run(&states.at(1, &folder)), vec!["Another state, or the project without the change, goes into a new folder".to_string(), anew.clone()]),
        (guest, vec!["is given to nobody who does not sign in".to_string()]),
        (agent, vec![format!("is a change of {ACCOUNT}'s, and this line is signed in as 1.0.1.2")]),
    ] {
        assert_eq!((answer.ending, answer.wrote), (Ending::Refused, false), "{:?}", answer.said);
        for words in words {
            assert!(answer.said.iter().any(|line| line.contains(&words)), "`{words}`: {:?}", answer.said);
        }
        assert_eq!(as_it_stands(&folder), before);
    }

    // A new folder shows no project yet, and nothing is made there.
    let new = states.folder("new");
    let answer = one.run(&Wanted { tree: Some(states.tree.clone()), ..one.enters(&new) });
    assert!(answer.ending == Ending::Refused && answer.said[0].contains("write the project out first") && !new.exists(), "{:?}", answer.said);
    // Nor does another document of the maker's pass for a change, nor a change of
    // another project.
    let plain = states.folder("plain");
    states.exported(0, &plain);
    let draft = one.draft("changes.txt");
    let answer = one.run(&Wanted { change: Some(draft), ..one.enters(&plain) });
    assert!(answer.ending == Ending::Refused && answer.said[0].contains("is no change that this build of skep knows"), "{:?}", answer.said);
    assert_eq!(recorded(&plain).config.change, None);
}

/// What stands in no change is recorded as it always was: no member of the record says
/// a word of one.
#[test]
fn a_folder_in_no_change_has_the_record_it_always_had() {
    let states = States::of(&[FIRST]);
    let folder = states.folder("out");
    states.exported(0, &folder);
    let config: Value = serde_json::from_slice(&fs::read(folder.join(".skep-folder/config")).expect("it reads")).expect("JSON");
    assert_eq!((config["change"].clone(), config["base"].as_object().expect("a base").len()), (Value::Null, 2));
    let files = fs::read_to_string(folder.join(".skep-folder/files")).expect("it reads");
    assert!(!files.contains("\"change\""), "{files}");
}
