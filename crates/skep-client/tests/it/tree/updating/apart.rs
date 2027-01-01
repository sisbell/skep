//! A change moved past files that others brought in and took out (CODE-ORGANIZATION-1139,
//! CODE-ORGANIZATION-1415, CHANGE-SETS-1062): THOSE THAT IT DOES NOTHING WITH are counted;
//! AN EDIT IN A FILE THAT IS GONE, A PATH THAT BOTH SIDES HAVE and A REMOVAL OF WHAT WAS
//! EDITED SINCE are left out whole, shown again from the change's document alone, and settled
//! by their maker's word; and WHAT BOTH DID ALIKE is let go.

use skep_client::change::bring;
use skep_client::change::document::{Document, Left, What};
use skep_client::change::mend::NotSettled;
use skep_client::change::take_out;
use skep_client::change::update::apart::{all, Apart, Stands};
use skep_client::change::update::{Became, Others};
use skep_client::change::paths::laid;
use skep_client::tree::import::named::Named;

use super::*;

impl Bench {
    /// Takes files out in the change.
    pub(super) fn takes_out(&self, paths: &[&str]) {
        let (kept, mut reader) = (self.kept(), self.reader());
        let found = reader.at_address(&kept.document().state).unwrap();
        let over = laid(kept.document(), &found).unwrap();
        let goes: Vec<_> = paths.iter().map(|path| (path.to_string(), take_out::weigh(&kept, &found, &over, None, path))).collect();
        take_out::put(self.rig.board, &self.rig.token, &reader, &self.change, &found, &goes).expect("taken out");
    }

    /// Brings files into the change.
    pub(super) fn brings(&self, files: &[(&str, &str)]) {
        let (kept, mut reader) = (self.kept(), self.reader());
        let found = reader.at_address(&kept.document().state).unwrap();
        let files: Vec<Named> = files.iter().map(|(path, text)| Named { path: path.to_string(), at: path.into(), bytes: text.as_bytes().to_vec(), may_run: false }).collect();
        bring::put(self.rig.board, &self.rig.token, &reader, ACCOUNT, &self.change, &found, &files.iter().collect::<Vec<_>>(), &[]).expect("brought in");
    }

    /// Edits a file that the change brings in.
    pub(super) fn edits_own(&self, path: &str, old: &str, new: &str) {
        let kept = self.kept();
        let draft = &kept.document().added.iter().find(|added| added.path == path).expect("brought in").draft;
        let target = Target { change: &self.change, state: &kept.document().state, file: draft, version: draft };
        put(self.rig.board, &self.rig.token, &self.reader(), target, &[Pair { old, new }]).expect("the edit");
    }

    /// Another's file at `path`, in no state yet: its document.
    pub(super) fn comes(&mut self, path: &str, text: &str) -> String {
        let (document, version) = self.rig.file(text);
        let link = self.name(path, &document);
        self.files.push((path.to_string(), link, document.clone(), version));
        document
    }

    pub(super) fn goes(&mut self, path: &str) {
        self.files.retain(|(own, ..)| own != path);
    }

    pub(super) fn apart(&self) -> Vec<Apart> {
        all(&mut self.reader(), &self.kept(), None).expect("the files")
    }

    /// Gives the maker's word on what goes by `key`, as it was shown at `at`.
    pub(super) fn keeps(&self, key: &str, at: u64) -> Result<Option<Left>, NotSettled> {
        settle(self.rig.board, &self.rig.token, &self.reader(), &self.change, key, at, How::Keep).map(|settled| settled.and_then(|settled| settled.whole))
    }

    /// Takes the last move back, and holds the change to `was`.
    #[track_caller]
    pub(super) fn takes_back(&self, was: &Document) {
        let back = way_back(&self.reader(), &self.kept()).unwrap().expect("a way back");
        let past = skep_client::history::past(self.rig.board, &self.rig.token, &addr(&self.change), back.at).expect("it is kept");
        skep_client::history::restore(self.rig.board, &self.rig.token, &past).expect("restored");
        assert_eq!(self.kept().document(), was);
    }
}

fn became(moved: &Moved) -> Vec<(&str, What, Became)> {
    moved.paths.iter().map(|path| (path.path.as_str(), path.what, path.became)).collect()
}

/// Two files that others brought in and two that they took out stop nothing and are counted;
/// what the change edits, brings in and takes out goes along, each draft as it stands; and
/// the way back leaves all as it was.
#[test]
fn files_that_others_brought_in_and_took_out_are_counted_and_stop_nothing() {
    let mut bench = Bench::new(&[("a", TEXT), ("goes/one", "1\n"), ("goes/two", "2\n"), ("out", "o\n"), ("still", "s\n")]);
    bench.edits("a", "two", "2");
    bench.brings(&[("new/own", "mine\n"), ("empty", "")]);
    bench.takes_out(&["out"]);
    let was = bench.kept().document().clone();
    bench.goes("goes/one");
    bench.goes("goes/two");
    bench.comes("comes/one", "1\n");
    bench.comes("new/two", "2\n");
    bench.lands("a", &[Lines(1, 5), New("SIX\n"), Lines(7, 7)]);
    let moved = bench.moves();
    let some = |paths: [&str; 2]| paths.map(str::to_string).to_vec();
    assert_eq!(moved.others, Others { came: some(["comes/one", "new/two"]), went: some(["goes/one", "goes/two"]) });
    assert!(moved.places.is_empty() && moved.apart.is_empty() && moved.landed.is_empty() && !moved.kept.has_left_out());
    assert_eq!(became(&moved), [("empty", What::Added, Became::Along), ("new/own", What::Added, Became::Along), ("out", What::Removed, Became::Along)]);
    let now = bench.kept().document().clone();
    assert_eq!((&now.added, &now.removed, bench.text(&bench.draft("a")).as_str()), (&was.added, &was.removed, "one\n2\nthree\nfour\nfive\nSIX\nseven\n"));
    bench.takes_back(&was);
    // And there and on once more.
    bench.moves();
    bench.goes("still");
    bench.state(statement::ACT_COMMIT, &[]);
    assert_eq!(bench.moves().others, Others { came: Vec::new(), went: vec!["still".to_string()] });
}

/// An edit in a file that is gone is left out with the file, whether another stands at its
/// path or not, and is shown by any later session with who took the file out, whatever the
/// draft holds by then. The change is not whole until its maker drops it, by the file's
/// address; the other files went along. A file that the change had no edit in is let go.
#[test]
fn an_edit_in_a_file_that_is_gone_is_left_out_and_kept_until_it_is_dropped() {
    let mut bench = Bench::new(&[("gone", TEXT), ("other", "b\n"), ("idle", "i\n"), ("a", TEXT)]);
    bench.edits("gone", "two", "2");
    bench.edits("gone", "six\nseven\n", "");
    bench.edits("other", "b", "B");
    bench.edits("idle", "i", "I");
    bench.edits("idle", "I", "i");
    let idle = bench.draft("idle");
    // By its addresses too it has nothing of the change's.
    let (.., document, version) = bench.at("idle").clone();
    let words = frames::shot_ispan(&document, &format!("{document}.0.1.1"), 2);
    bench.rig.plain(&frames::set_arrangement(&idle, &[frames::placed(1, 2, &[words])], bench.head(), None, Some((&version, 2)), None, None));
    settle(bench.rig.board, &bench.rig.token, &bench.reader(), &bench.change, &document, bench.head(), How::Keep).expect("counted");
    bench.edits("a", "two", "2");
    let (was, documents) = (bench.kept().document().clone(), ["gone", "other"].map(|path| bench.at(path).2.clone()));
    let drafts = ["gone", "other"].map(|path| bench.draft(path));
    ["gone", "other", "idle"].into_iter().for_each(|path| bench.goes(path));
    let another = bench.comes("other", "b\n");
    let state = bench.state(statement::ACT_LANDING, &[]);
    let later = bench.lands("a", &[Lines(1, 5), New("SIX\n"), Lines(7, 7)]);
    let moved = bench.moves();
    assert_eq!(became(&moved), [("gone", What::Edited, Became::LeftOut), ("idle", What::Edited, Became::Nothing), ("other", What::Edited, Became::LeftOut)]);
    let kept = bench.kept();
    assert!(kept.has_left_out() && kept.document().state == later && kept.document().files.len() == 1 && moved.others.came == ["other"] && moved.others.went.is_empty(), "{kept:?} {:?}", moved.others);
    let [gone, other] = &moved.apart[..] else { panic!("{:?}", moved.apart) };
    assert_eq!((gone.left.key(), gone.left.draft.as_ref(), gone.left.state == was.state, &gone.stands), (documents[0].as_str(), Some(&drafts[0]), true, &Stands::Nothing));
    assert_eq!(gone.edits.iter().map(|hunk| (says(&hunk.before), says(&hunk.now))).collect::<Vec<_>>(), [("two\n".to_string(), "2\n".to_string()), ("six\nseven\n".to_string(), String::new())]);
    assert!(matches!(&other.stands, Stands::File(file) if file.document == another));
    for apart in [gone, other] {
        assert_eq!(apart.acts.iter().map(|act| (act.state.as_str(), act.act.clone(), act.only_took_out)).collect::<Vec<_>>(), [(state.as_str(), Some(Act::Landing), true)]);
    }

    // It is there again in another session, by the document alone.
    drafts.iter().for_each(|draft| bench.writes_over(draft));
    assert_eq!(bench.apart(), moved.apart);
    assert!(matches!(bench.update(), Err(NotMoved { why: Why::NotWhole(_), wrote: false })));
    // An edit of another file leaves it as it stands.
    bench.edits("a", "five", "5");
    assert_eq!(bench.apart(), moved.apart);
    // A word that was given ahead of the move settles nothing.
    assert!(matches!(bench.keeps(&documents[0], moved.before), Err(NotSettled::Changed(_))));
    assert_eq!(bench.keeps(&documents[0], bench.head()), Ok(Some(gone.left.clone())));
    assert_eq!(bench.kept().document().left, [other.left.clone()]);
    assert_eq!(bench.keeps(&documents[0], bench.head()), Err(NotSettled::NotEdited));
    assert_eq!(bench.keeps(&documents[1], bench.head()), Ok(Some(other.left.clone())));
    assert!(!bench.kept().has_left_out() && matches!(bench.update(), Ok(Came::There(_))));
}

/// The same path brought in by both is left out with both files, where the two are not the
/// same, one that may be run among them; so are two paths of which one would be the other's
/// folder, either way round, and a symlink. The same words at the same path are let go.
#[test]
fn a_path_that_both_sides_brought_in_is_left_out_but_where_both_are_the_same() {
    let mut bench = Bench::new(&[("a", TEXT), ("was", "w\n")]);
    bench.brings(&[("alike", "same\n"), ("both", "mine\nand more\n"), ("conf", "c\n"), ("lib/x/y", "y\n"), ("runs", "r\n"), ("leads", "l\n"), ("free", "f\n"), ("to/be", "another\n")]);
    // A file brought in at the path of one that the change takes out itself meets nothing.
    // No line of this build writes that, so the entry's path is put there by hand.
    bench.takes_out(&["was"]);
    let values = bench.kept().document().values();
    let (at, free) = values.iter().enumerate().find(|(_, value)| value.contains("\"path\":\"to/be\"")).expect("its entry");
    bench.rig.plain(&frames::edit(&bench.change, &[frames::minted_atoms(at as u64 + 1, 1, &[free.replace("to/be", "was")])], bench.head(), None));
    let was = bench.kept().document().clone();
    bench.comes("alike", "same\n");
    let theirs = bench.comes("both", "theirs\n");
    bench.comes("conf/base.toml", "b\n");
    bench.comes("lib/x", "x\n");
    let runs = bench.comes("runs", "r\n");
    let executable = bench.rig.name(meta::executable(&bench.tree, &runs, None));
    bench.more.push(executable);
    let record = bench.rig.record(&json!({statement::TYPE: "words"}), "leadsa");
    let symlink = bench.rig.name(meta::symlink(&bench.tree, &[words(&record, 2, 5)], &[words(&record, 7, 1)], None));
    bench.more.push(symlink);
    let state = bench.state(statement::ACT_COMMIT, &[]);
    let moved = bench.moves();
    let out = |path| (path, What::Added, Became::LeftOut);
    assert_eq!(became(&moved), [("alike", What::Added, Became::Alike), out("both"), out("conf"), ("free", What::Added, Became::Along), out("leads"), out("lib/x/y"), out("runs"), ("was", What::Added, Became::Along), ("was", What::Removed, Became::Along)]);
    assert_eq!(moved.others, Others::default());
    let of = |path: &str| moved.apart.iter().find(|apart| apart.left.path == path).expect("left out");
    let rows = |rows: &Option<Vec<Row>>| rows.as_deref().map(says);
    assert_eq!((rows(&of("both").change).as_deref(), rows(&of("both").project).as_deref()), (Some("mine\nand more\n"), Some("theirs\n")));
    assert!(matches!(&of("both").stands, Stands::File(file) if file.document == theirs));
    assert_eq!((&of("conf").stands, &of("lib/x/y").stands, &of("leads").stands), (&Stands::Folder(vec!["conf/base.toml".to_string()]), &Stands::Inside("lib/x".to_string()), &Stands::Symlink(b"a".to_vec())));
    assert_eq!((rows(&of("runs").change), &of("runs").acts[0].state), (rows(&of("runs").project), &state));
    assert_eq!(bench.apart(), moved.apart);
    let now = bench.kept();
    assert_eq!((now.document().added.iter().map(|added| added.path.as_str()).collect::<Vec<_>>(), now.document().left.len()), (vec!["free", "was"], 5));
    // Each draft stays guarded while the change names it as left out.
    let left = now.document().left[0].draft.clone().unwrap();
    assert_eq!(file_of_a_change(bench.rig.board, &bench.rig.token, ACCOUNT, &addr(&left)).expect("known").map(|(of, _)| (of.path, of.has_left_out)), Some((Some("both".to_string()), true)));
    bench.takes_back(&was);
    // Moved again, and each settled: the change does nothing at those paths.
    let moved = bench.moves();
    for apart in &moved.apart {
        assert_eq!(bench.keeps(apart.left.key(), bench.head()), Ok(Some(apart.left.clone())));
    }
    let now = bench.kept();
    assert!(!now.has_left_out() && now.document().added.len() == 2 && laid(now.document(), &bench.reader().at_address(&state).unwrap()).is_ok());
}

/// A file that the change takes out and that another edited since stays in the change as the
/// project has it, and that edit is shown, until its maker takes the file out once more or
/// drops the removal. One that another took out as well is let go.
#[test]
fn a_removal_of_a_file_that_was_edited_since_waits_for_its_makers_word() {
    let mut bench = Bench::new(&[("a", TEXT), ("b", TEXT), ("c", "c\n"), ("d", TEXT)]);
    bench.edits("a", "one", "1");
    let edits = bench.draft("a");
    bench.takes_out(&["a", "b", "c", "d"]);
    let was = bench.kept().document().clone();
    for path in ["a", "b"] {
        bench.writes(path, &[Lines(1, 1), New("TWO\n"), Lines(3, 7)]);
    }
    bench.goes("c");
    let state = bench.state(statement::ACT_LANDING, &[]);
    let moved = bench.moves();
    assert_eq!(became(&moved), [("a", What::Removed, Became::LeftOut), ("b", What::Removed, Became::LeftOut), ("c", What::Removed, Became::Alike), ("d", What::Removed, Became::Along)]);
    for apart in &moved.apart {
        let [hunk] = &apart.edits[..] else { panic!("{apart:?}") };
        assert_eq!((says(&hunk.before).as_str(), says(&hunk.now).as_str(), apart.acts.len(), apart.acts[0].state.as_str()), ("two\n", "TWO\n", 1, state.as_str()));
    }
    assert_eq!((moved.apart[0].left.draft.as_ref(), moved.apart[1].left.draft.as_ref()), (Some(&edits), None));
    assert_eq!((bench.apart(), bench.kept().document().removed.len()), (moved.apart.clone(), 1));
    bench.takes_back(&was);
    bench.moves();
    // The word that it goes all the same is another removal; that it stays, a `--keep`.
    bench.takes_out(&["a"]);
    let now = bench.kept();
    assert_eq!(now.document().removed.iter().map(|removed| (removed.path.as_str(), removed.draft.as_ref())).collect::<Vec<_>>(), [("d", None), ("a", Some(&edits))]);
    assert_eq!(now.document().left.iter().map(|left| left.path.as_str()).collect::<Vec<_>>(), ["b"]);
    assert!(bench.keeps(&bench.file("b").document, bench.head()).unwrap().is_some());
    let now = bench.kept();
    assert!(!now.has_left_out() && now.document().removed.len() == 2 && now.document().files.is_empty());
}
