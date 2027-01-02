//! A change that brings files in and takes files out, in a folder: what is written for it
//! and what goes; a path that does not go with the state; and a person's own file at a path
//! of either kind, which no export writes over or takes out, once the change has let it go,
//! from a folder that is not in the change, and where somebody else's text comes to its path.

use skep_client::change::document::{Added, Document, Removed};
use skep_client::change::whole::{whole, NotWhole};

use super::*;

impl Changing<'_> {
    /// Writes the change's document anew, as `alters` leaves it: no act of this build writes
    /// the entries that are tried here.
    fn sets(&self, alters: impl FnOnce(&mut Document)) {
        let kept = self.kept();
        let (stood, mut document) = (kept.document().values().len() as u64, kept.document().clone());
        alters(&mut document);
        let now = self.states.rig.board.health().expect("it answers").log_position();
        self.states.rig.plain(&frames::edit(&self.address, &[frames::minted_atoms(1, stood, &document.values())], now, None));
        assert_eq!(*self.kept().document(), document);
    }

    /// Brings a file in at `path`, in a draft of its own.
    fn brings(&self, path: &str, text: &str) -> String {
        let draft = address_of(&self.states.rig.plain(&frames::create_document(ACCOUNT, false, None)));
        if !text.is_empty() {
            types_in(&self.states.rig, &draft, text);
        }
        let position = self.states.rig.board.health().expect("it answers").log_position();
        self.sets(|document| document.added.push(Added { path: path.to_string(), draft: draft.clone(), position, imported: Vec::new() }));
        draft
    }

    fn takes_out(&self, path: &str) {
        let file = self.document(path).0;
        self.sets(|document| {
            let draft = document.files.iter().find(|own| own.file == file).map(|own| own.draft.clone());
            document.files.retain(|own| own.file != file);
            document.removed.push(Removed { file, path: path.to_string(), draft });
        });
    }

    /// Takes the file at `path` out of the change again, which had brought it in.
    fn lets_go(&self, path: &str) {
        self.sets(|document| document.added.retain(|added| added.path != path));
    }
}

/// A folder of the first state, by an export of its own.
fn folder_of(states: &States, name: &str) -> PathBuf {
    let folder = states.folder(name);
    states.exported(0, &folder);
    folder
}

fn entry(folder: &Path, path: &str) -> Option<record::File> {
    recorded(folder).files.expect("a list").into_iter().find(|file| file.path == path)
}

/// The line of `answer` on a file of the person's own, and what the document says of it.
#[track_caller]
fn stays(answer: &Ended, path: &str) -> (String, Value) {
    let line = answer.said.iter().find(|line| line.starts_with(&format!("{path} stays as it stands"))).unwrap_or_else(|| panic!("{:?}", answer.said));
    let value = answer.document(None)["stays"].as_array().and_then(|all| all.iter().find(|one| one["path"] == path)).cloned().expect("a member");
    (line.clone(), value)
}

/// The folder holds each file that the change brings in, an empty one and one in a new
/// folder among them, and none that it takes out; the project is as it was; and the same
/// export again finds nothing to do. A draft that was written in since keeps it from being
/// written, by its path.
#[test]
fn what_a_change_brings_in_is_written_and_what_it_takes_out_goes() {
    let states = States::of(&[FIRST]);
    let change = Changing::over(&states, 0, "Swap the files");
    change.edits("changes.txt", "changed\n");
    let draft = change.brings("new/deep/a.txt", "one\ntwo\n");
    change.brings("new/empty.txt", "");
    change.takes_out("run.sh");
    let folder = folder_of(&states, "out");
    let answer = change.shows(&change.enters(&folder), Ending::Done, &folder, 0);
    let mut holds = with(FIRST, &[("changes.txt", "changed\n")]);
    holds.remove("run.sh");
    holds.insert("new/deep/a.txt".to_string(), ("100644".to_string(), b"one\ntwo\n".to_vec()));
    holds.insert("new/empty.txt".to_string(), ("100644".to_string(), Vec::new()));
    assert_eq!(on_disk(&folder), holds);
    assert_eq!((answer.removed, answer.stays.len()), (vec!["run.sh".to_string()], 0));
    assert!(answer.said.iter().any(|line| line.contains("The change brings in new/deep/a.txt, new/empty.txt and takes out run.sh")), "{:?}", answer.said);
    assert!(aside(&folder).is_empty());
    let own = entry(&folder, "new/deep/a.txt").expect("an entry");
    assert_eq!((own.document.as_deref(), own.version, own.change.as_deref(), own.somebodys), (Some(draft.as_str()), None, Some(change.address.as_str()), false), "an export put it there");
    change.shows(&change.goes_on(&folder), Ending::Unchanged, &folder, 0);

    types_in(&states.rig, &draft, "one\nthree\n");
    let reader = Reader::new(states.rig.board, Some(&states.rig.token));
    assert!(matches!(whole(&reader, &change.address), Err(NotWhole::Moved(_, files)) if files.len() == 1 && files[0].draft == draft));
    let answer = change.run(&change.goes_on(&folder));
    assert_eq!((answer.ending, answer.refused_paths.iter().map(|refused| refused.path.as_str()).collect::<Vec<_>>()), (Ending::Refused, vec!["new/deep/a.txt"]), "{:?}", answer.said);
    assert_eq!(on_disk(&folder), holds);
    // It is counted as any file's, and the change is whole then.
    let position = states.rig.metadata(&draft)["arranged_at"].as_u64().expect("a position");
    change.kept().enter(states.rig.board, &states.rig.token, &[Entry { file: draft.clone(), draft: draft.clone(), position, imported: Vec::new() }]).expect("entered");
    change.shows(&change.goes_on(&folder), Ending::Done, &folder, 0);
    assert_eq!(fs::read(folder.join("new/deep/a.txt")).expect("it stands"), b"one\nthree\n");

    // What an export wrote goes once the change has it no more, and its folder too.
    change.lets_go("new/deep/a.txt");
    let answer = change.shows(&change.goes_on(&folder), Ending::Done, &folder, 0);
    assert_eq!((answer.removed, folder.join("new/deep").exists(), folder.join("new/empty.txt").exists()), (vec!["new/deep/a.txt".to_string()], false, true));
}

/// A path that does not go with the state is named, and nothing of the change is written.
#[test]
fn a_change_whose_paths_do_not_go_with_its_state_is_not_written() {
    let states = States::of(&[FIRST]);
    let folder = folder_of(&states, "out");
    let before = as_it_stands(&folder);
    for (path, why) in [("run.sh", "has something at that path"), ("run.sh/x", "has a file at run.sh"), (".git/hooks/pre-commit", "under such a name"), (".skep/keys", "under such a name")] {
        let change = Changing::over(&states, 0, "One");
        change.brings(path, "x\n");
        let answer = change.run(&change.enters(&folder));
        assert_eq!((answer.ending, answer.wrote), (Ending::Refused, false), "{path}: {:?}", answer.said);
        assert!(answer.refused_paths.iter().any(|refused| refused.path == path && refused.why.contains(why)), "{path}: {:?}", answer.refused_paths);
        assert_eq!(as_it_stands(&folder), before);
    }
    let change = Changing::over(&states, 0, "One");
    change.sets(|document| document.removed.push(Removed { file: change.document("run.sh").0, path: "walk.sh".to_string(), draft: None }));
    let answer = change.run(&change.enters(&folder));
    assert!(answer.ending == Ending::Refused && answer.refused_paths[0].why.contains("no such file at that path"), "{:?}", answer.refused_paths);
    // What was taken out makes room.
    let change = Changing::over(&states, 0, "One");
    change.takes_out("run.sh");
    change.brings("run.sh", "another\n");
    let answer = change.shows(&change.enters(&folder), Ending::Done, &folder, 0);
    assert!(answer.said.iter().any(|line| line.contains("brings in run.sh and takes out run.sh")), "{:?}", answer.said);
    assert_eq!(fs::read(folder.join("run.sh")).expect("it stands"), b"another\n");
}

/// A file made by hand that a change brings in is the person's own: the export that enters
/// it says so in the folder's list, writes what the change edits of it since, and, once the
/// change has let it go, leaves it, names it and tells of it no more, also where it was
/// edited by hand.
#[test]
fn a_persons_own_file_stays_once_the_change_has_let_it_go() {
    let states = States::of(&[FIRST]);
    for (text, by_hand) in [(None, false), (Some("one\nmore\n"), false), (None, true)] {
        let change = Changing::over(&states, 0, "Bring it in");
        let folder = folder_of(&states, &format!("out-{text:?}-{by_hand}").replace(['"', '\\', '(', ')'], ""));
        fs::write(folder.join("mine.txt"), "one\n").expect("the person's own");
        let draft = change.brings("mine.txt", "one\n");
        let answer = change.shows(&change.enters(&folder), Ending::Done, &folder, 0);
        assert!(!answer.written.contains(&"mine.txt".to_string()));
        assert!(entry(&folder, "mine.txt").expect("an entry").somebodys);
        let mut holds = b"one\n".to_vec();
        if let Some(text) = text {
            types_in(&states.rig, &draft, text);
            let position = states.rig.metadata(&draft)["arranged_at"].as_u64().expect("a position");
            change.sets(|document| document.added[0].position = position);
            change.shows(&change.goes_on(&folder), Ending::Done, &folder, 0);
            assert!(entry(&folder, "mine.txt").expect("an entry").somebodys, "it goes on saying so");
            holds = text.as_bytes().to_vec();
        }
        if by_hand {
            holds = b"one\nby hand\n".to_vec();
            fs::write(folder.join("mine.txt"), &holds).expect("an edit");
        }
        change.lets_go("mine.txt");
        let answer = change.shows(&change.goes_on(&folder), Ending::Done, &folder, 0);
        let (line, value) = stays(&answer, "mine.txt");
        assert!(line.contains("It is your own again") && line.contains(&draft), "{line}");
        assert_eq!((value["change"].as_str(), value["is_in_the_change"].as_bool()), (Some(change.address.as_str()), Some(false)));
        assert!(answer.rows(str::to_string).contains(&"left       mine.txt".to_string()), "{:?}", answer.rows(str::to_string));
        assert_eq!((fs::read(folder.join("mine.txt")).expect("it stands"), answer.removed.len(), entry(&folder, "mine.txt")), (holds.clone(), 0, None));
        // From then on no export speaks of it.
        let answer = change.shows(&change.goes_on(&folder), Ending::Unchanged, &folder, 0);
        assert!(answer.stays.is_empty() && answer.document(None).get("stays").is_none());
        assert_eq!(fs::read(folder.join("mine.txt")).expect("it stands"), holds);
    }
}

/// So it is where the list was lost and made again, since nothing tells by then whose the
/// file was; and where the change took another out at the path, and then let its own go.
#[test]
fn a_lost_list_takes_what_a_change_brings_in_for_somebodys() {
    let states = States::of(&[FIRST]);
    let change = Changing::over(&states, 0, "Bring it in");
    change.takes_out("run.sh");
    change.brings("run.sh", "mine\n");
    let folder = folder_of(&states, "out");
    change.shows(&change.enters(&folder), Ending::Done, &folder, 0);
    assert!(!entry(&folder, "run.sh").expect("an entry").somebodys);
    fs::remove_file(folder.join(".skep-folder/files")).expect("it is lost");
    change.shows(&change.goes_on(&folder), Ending::Unchanged, &folder, 0);
    assert!(entry(&folder, "run.sh").expect("an entry").somebodys && !entry(&folder, "changes.txt").expect("an entry").somebodys);
    change.lets_go("run.sh");
    let answer = change.shows(&change.goes_on(&folder), Ending::Done, &folder, 0);
    stays(&answer, "run.sh");
    assert_eq!(fs::read(folder.join("run.sh")).expect("it stands"), b"mine\n");
}

/// Enters the file at `path` of `folder` as an import into `change` does, with the folder in
/// no change.
fn taken_in(folder: &Path, path: &str, change: &Changing<'_>, draft: &str) {
    let bytes = fs::read(folder.join(path)).expect("it stands");
    let at = change.states.rig.board.health().expect("it answers").log_position();
    let entry = record::File { path: path.to_string(), document: Some(draft.to_string()), version: None, at: Some(at), change: Some(change.address.clone()), sealed: None, kind: Kind::File { executable: false }, stat: None, hash: record::Hash::of(&bytes), somebodys: true, unknown: false };
    record::take(folder, &mut || {}).expect("the lock").enter(&[record::Entered::Stands(entry)]).expect("entered");
}

/// A file that was brought in from a folder which is not in the change stays at each export
/// of the project there, with its entry, for as long as the change has it, and where that is
/// not read; and is the person's own again once the change has not.
#[test]
fn a_file_brought_in_from_a_folder_outside_the_change_stays() {
    let states = States::of(&[FIRST, SECOND]);
    let change = Changing::over(&states, 0, "Bring it in");
    let folder = folder_of(&states, "out");
    fs::write(folder.join("mine.txt"), "one\n").expect("the person's own");
    let draft = change.brings("mine.txt", "one\n");
    taken_in(&folder, "mine.txt", &change, &draft);
    let reads = |k: usize| export(states.rig.board, Some(&change.reads()), &states.at(k, &folder), &mut Unattended, &System);
    for (k, ending) in [(0, Ending::Unchanged), (1, Ending::Done), (1, Ending::Unchanged)] {
        let answer = reads(k);
        assert_eq!(answer.ending, ending, "{:?}", answer.said);
        let (line, value) = stays(&answer, "mine.txt");
        assert!(line.contains(&format!("which the change {} brings in from this folder", change.address)) && value["is_in_the_change"] == true, "{line}");
        assert!(fs::read(folder.join("mine.txt")).expect("it stands") == b"one\n" && entry(&folder, "mine.txt").is_some());
    }
    // A guest is not told whether the change has it, and nothing is taken for let go.
    let answer = states.exports(0, &folder);
    assert!(stays(&answer, "mine.txt").0.contains("was not read") && entry(&folder, "mine.txt").is_some(), "{:?}", answer.said);
    change.lets_go("mine.txt");
    let answer = reads(0);
    assert!(stays(&answer, "mine.txt").0.contains("It is your own again"));
    assert_eq!((fs::read(folder.join("mine.txt")).expect("it stands"), entry(&folder, "mine.txt")), (b"one\n".to_vec(), None));
}

/// Where the state comes to have another text at the path of such a file, or a folder, the
/// file is set aside whole, and never deleted as skep's own; and one that holds the state's
/// text is only entered, and is skep's from then on.
#[test]
fn a_persons_own_file_in_the_way_is_set_aside() {
    const THEIRS: State<'static> = &[("a.txt", Is::Text("a\n")), ("mine.txt", Is::Text("theirs\n")), ("dir/b.txt", Is::Text("b\n")), ("same.txt", Is::Text("same\n"))];
    let states = States::of(&[&[("a.txt", Is::Text("a\n"))], THEIRS]);
    let change = Changing::over(&states, 0, "Bring it in");
    let folder = folder_of(&states, "out");
    for (path, text) in [("mine.txt", "one\n"), ("dir", "no folder\n"), ("same.txt", "same\n")] {
        fs::write(folder.join(path), text).expect("the person's own");
        let draft = change.brings(path, text);
        taken_in(&folder, path, &change, &draft);
    }
    let answer = export(states.rig.board, Some(&change.reads()), &states.at(1, &folder), &mut Unattended, &System);
    assert_eq!(answer.ending, Ending::Done, "{:?}", answer.said);
    assert_eq!(on_disk(&folder), of_state(THEIRS));
    assert_eq!(aside(&folder), [b"no folder\n".to_vec(), b"one\n".to_vec()]);
    assert!(answer.stays.is_empty() && recorded(&folder).files.expect("a list").iter().all(|file| !file.somebodys && file.change.is_none()));
}

/// An export over a person's own file, killed at each of its steps, loses it at none, and
/// the next one finishes it.
#[test]
fn a_persons_own_file_outlives_a_kill_at_any_step() {
    let states = States::of(&[FIRST]);
    let change = Changing::over(&states, 0, "Bring it in");
    let from = folder_of(&states, "from");
    fs::write(from.join("mine.txt"), "one\n").expect("the person's own");
    change.brings("mine.txt", "one\n");
    change.shows(&change.enters(&from), Ending::Done, &from, 0);
    change.lets_go("mine.txt");
    change.edits("changes.txt", "changed\n");
    change.takes_out("run.sh");
    let mut holds = with(FIRST, &[("changes.txt", "changed\n")]);
    holds.remove("run.sh");
    holds.insert("mine.txt".to_string(), ("100644".to_string(), b"one\n".to_vec()));
    let steps = finished_at_each_step(&change, &from, |folder| change.goes_on(folder), &holds, &[]);
    assert!(steps > 5, "{steps}");
}

/// A run that was to write such a file again, since the folder lacked it, tells of it as of
/// what may come back. Killed at any step, it has the next one take nothing of the person's:
/// they have put the file back by then, and the change has let it go.
#[test]
fn a_persons_own_file_that_comes_back_after_a_kill_stays() {
    let states = States::of(&[FIRST]);
    let change = Changing::over(&states, 0, "Bring it in");
    let from = folder_of(&states, "from");
    fs::write(from.join("mine.txt"), "one\n").expect("the person's own");
    change.brings("mine.txt", "one\n");
    change.shows(&change.enters(&from), Ending::Done, &from, 0);
    fs::remove_file(from.join("mine.txt")).expect("moved away for the while");
    let added = change.kept().document().added.clone();
    for step in 0.. {
        let folder = states.folder(&format!("back-{step}"));
        copied(&from, &folder);
        let Some((doing, path)) = killed_at(step, states.rig.board, Some(&change.reads()), &change.goes_on(&folder)) else {
            assert!(step > 5, "{step}");
            return;
        };
        fs::write(folder.join("mine.txt"), "one\n").expect("put back");
        change.lets_go("mine.txt");
        let answer = change.run(&change.goes_on(&folder));
        assert!(matches!(answer.ending, Ending::Done | Ending::Unchanged), "{:?}", answer.said);
        assert_eq!(fs::read(folder.join("mine.txt")).ok(), Some(b"one\n".to_vec()), "killed before step {step}, {doing:?} {}: {:?}", path.display(), answer.said);
        change.sets(|document| document.added.clone_from(&added));
    }
}

/// A list of another build's stops the export with the folder as it was, and names the way
/// on and what a stopped run left; a new folder takes the same state.
#[test]
fn a_list_in_another_builds_form_stops_the_export() {
    let states = States::of(&[FIRST, SECOND]);
    let folder = folder_of(&states, "out");
    fs::write(folder.join("run.sh"), "mine\n").expect("an edit");
    let at = folder.join(".skep-folder/files");
    let list = fs::read_to_string(&at).expect("it reads").replacen("\"unknown\"", "\"lent\":true,\"unknown\"", 1);
    fs::write(&at, &list).expect("another build's");
    let refused = |more: &str| {
        let (before, list) = (all_of(&folder), fs::read_to_string(&at).expect("it reads"));
        let answer = states.exports(1, &folder);
        assert_eq!(answer.ending, Ending::Refused, "{:?}", answer.said);
        for words in [more, "another build of skep", "export the tree into a new folder"] {
            assert!(answer.said[0].contains(words), "`{words}`: {:?}", answer.said);
        }
        assert_eq!(all_of(&folder).keys().collect::<Vec<_>>(), before.keys().collect::<Vec<_>>());
        assert_eq!((fs::read(folder.join("run.sh")).expect("it stands"), fs::read_to_string(&at).expect("it reads")), (b"mine\n".to_vec(), list));
    };
    refused("`lent`");
    assert_eq!(fs::read_to_string(&at).expect("it reads"), list);
    // So does the list of what stands in the staging folder, which can be an edit's only copy.
    fs::write(&at, list.replacen("\"lent\":true,", "", 1)).expect("this build's");
    fs::create_dir(folder.join(".skep-folder/staging")).expect("a folder");
    fs::write(folder.join(".skep-folder/staging/1"), "the only copy\n").expect("a file");
    for list in ["staged", "cleared", "goes"] {
        let at = folder.join(".skep-folder").join(list);
        let line = if list == "goes" { "{\"folders\":[],\"why\":\"x\"}\n" } else { "{\"number\":1,\"path\":\"run.sh\",\"brings\":null,\"takes\":null,\"why\":\"x\"}\n" };
        fs::write(&at, line).expect("another build's");
        refused("`why`");
        assert_eq!((fs::read(&at).expect("it stands"), fs::read(folder.join(".skep-folder/staging/1")).expect("it stands")), (line.as_bytes().to_vec(), b"the only copy\n".to_vec()));
        fs::remove_file(&at).expect("the test's own");
    }
    states.exported(1, &states.folder("new"));
}

/// Where the disk takes two spellings for one name, a person's own file under the one is the
/// file that stands where the state has the other: it is set aside whole, or only entered
/// where it holds that text, and its older entry goes.
#[test]
fn a_persons_own_file_under_another_spelling_is_lost_to_none() {
    const THEIRS: State<'static> = &[("a.txt", Is::Text("a\n")), ("mine.txt", Is::Text("theirs\n")), ("same.txt", Is::Text("same\n"))];
    let states = States::of(&[&[("a.txt", Is::Text("a\n"))], THEIRS]);
    let change = Changing::over(&states, 0, "Bring it in");
    let folder = folder_of(&states, "out");
    if !folds_case(&folder) {
        return;
    }
    for (path, text) in [("Mine.txt", "one\n"), ("Same.txt", "same\n")] {
        fs::write(folder.join(path), text).expect("the person's own");
        let draft = change.brings(path, text);
        taken_in(&folder, path, &change, &draft);
    }
    let answer = export(states.rig.board, Some(&change.reads()), &states.at(1, &folder), &mut Unattended, &System);
    assert_eq!((answer.ending, answer.stays.len()), (Ending::Done, 0), "{:?}", answer.said);
    assert_eq!((on_disk(&folder), aside(&folder)), (of_state(THEIRS), vec![b"one\n".to_vec()]));
    let entries: Vec<String> = recorded(&folder).files.expect("a list").into_iter().map(|file| file.path).collect();
    assert_eq!(entries, ["a.txt", "mine.txt", "same.txt"]);
}
