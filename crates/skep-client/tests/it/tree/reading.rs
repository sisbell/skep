//! The tree of [`Project`] read back by `skep_client::tree` on the running
//! board that holds it, and a private tree beside it.

use skep_client::board::frames::{self, T_PATH};
use skep_client::board::T_ENROLL;
use skep_client::tree::names::Entry;
use skep_client::tree::read::{Act, Found, Name, Notice, Reader, Refusal, Standing, Where, BUDGET};

use super::*;
use crate::common::{recording_board, wire_nullify};

/// The most bytes a test takes of a file.
const MOST: u64 = 1 << 20;

/// A state as a person sees it: each path, `true` where it is run, and its
/// bytes or, of a symlink, `-> ` and its target.
fn told(reader: &Reader<'_>, found: &Found) -> Vec<(String, bool, String)> {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    let row = |entry: &Entry| match entry {
        Entry::File(file) => {
            let read = reader.bytes(found, &file.path, MOST).expect("the bytes");
            assert_eq!((read.acted, read.address), (&found.acted, file.version.as_deref().unwrap_or(&file.document)), "what the bytes are of");
            (file.path.clone(), file.executable.is_some(), text(&read.bytes))
        }
        Entry::Symlink(link) => (link.path.clone(), false, format!("-> {}", text(&link.target))),
    };
    found.state.names().iter().map(row).collect()
}

/// What each state of a [`Project`] holds.
fn holds(k: usize) -> Vec<(String, bool, String)> {
    let readme = if k == 1 { "READ.txt" } else { "README.md" };
    let main = if k == 0 { "fn main() {}\n" } else { "fn start() {}\n" };
    [(readme, false, "# hello\n"), ("docs/empty", false, ""), ("latest", false, "-> src/main.rs"), ("run.sh", true, "#!/bin/sh\nexec true\n"), ("src/main.rs", false, main)].map(|(path, runs, holds)| (path.into(), runs, holds.into())).to_vec()
}

/// Each state is found by its snapshot's address, by any position it stood
/// at and by its commit; each answer names the snapshot, says whether it is
/// the current one, and gives the same paths, modes, targets and bytes. A
/// guest reads all of it, as anyone may read what is published.
#[test]
fn a_tree_made_by_hand_is_read_back_whole_however_its_states_are_asked_for() {
    let project = Project::new();
    let (tree, snapshots) = (project.tree.as_str(), &project.snapshots);
    let ats: Vec<u64> = snapshots.iter().map(|snapshot| project.rig.link(snapshot).at.expect("a position")).collect();
    let mut reader = Reader::new(project.rig.board, None);
    for k in 0..3 {
        let older = if k == 2 { vec![] } else { vec![Notice::NotCurrent { current: Some(snapshots[2].clone()) }] };
        let last_at = ats.get(k + 1).map_or(u64::MAX, |next| next - 1);
        let ways = [
            ("its address", reader.at_address(&snapshots[k])),
            ("its own position", reader.at_position(tree, ats[k])),
            ("the last position it stood at", reader.at_position(tree, last_at)),
            ("its commit", reader.at_commit(tree, COMMITS[k])),
            ("its commit, shortened", reader.at_commit(tree, &COMMITS[k][..8])),
        ];
        let main = &project.main_versions[usize::from(k > 0)];
        for (way, found) in ways {
            let found = found.unwrap_or_else(|refusal| panic!("state {k} by {way}: {refusal}"));
            assert_eq!((found.acted.snapshot.as_str(), found.acted.tree.address.as_str()), (snapshots[k].as_str(), tree), "state {k} by {way}");
            assert_eq!(found.acted.notices, older, "state {k} by {way}");
            assert_eq!((found.state.at(), found.others.len()), (Some(ats[k]), 0), "state {k} by {way}");
            assert_eq!(told(&reader, &found), holds(k), "state {k} by {way}");
            // A path at the state: its link, its document and its version.
            let at = found.at(["README.md", "READ.txt", "README.md"][k]).expect("the path");
            let Entry::File(file) = at.entry else { panic!("a file") };
            assert_eq!((at.acted.snapshot.as_str(), file.link.as_str(), file.document.as_str(), file.version.as_deref()), (snapshots[k].as_str(), project.readme_names[k].as_str(), project.readme.as_str(), Some(project.readme_1.as_str())));
            let Entry::File(file) = found.at("src/main.rs").expect("the path").entry else { panic!("a file") };
            assert_eq!(file.version.as_ref(), Some(main));
            let absent = found.at(["READ.txt", "README.md", "READ.txt"][k]).unwrap_err();
            assert!(matches!(&absent, Refusal::NoPath { snapshot, .. } if *snapshot == snapshots[k]), "{absent}");
        }
    }
    let current = reader.current(tree).expect("the current state");
    assert_eq!((current.acted.snapshot.as_str(), current.acted.notices.as_slice()), (snapshots[2].as_str(), [].as_slice()));
    assert_eq!(told(&reader, &current), holds(2));

    // Its own document is told from one that holds words, and from a page.
    let home = skep_client::address::doc_1_of(ACCOUNT);
    assert_eq!([tree, &project.readme, &home].map(|address| reader.is_a_tree(address).expect("what it is")), [true, false, false]);

    // Both ends of the tree's line, and a prefix two of its commits share.
    let before = reader.at_position(tree, ats[0] - 1).unwrap_err();
    assert_eq!(before, Refusal::NoStateAt { tree: tree.into(), position: ats[0] - 1, first: snapshots[0].clone(), first_at: ats[0] });
    let shared = reader.at_commit(tree, "1f0c").unwrap_err();
    assert_eq!(shared, Refusal::AmbiguousCommit { prefix: "1f0c".into(), commits: vec![COMMITS[0].into(), COMMITS[1].into()] });

    // What made each: the record's act, and the snapshot that made a version.
    for (k, act) in [Act::FirstImport, Act::Commit, Act::Commit].into_iter().enumerate() {
        let made = reader.made(&snapshots[k]).expect("what made it");
        assert_eq!((made.acted.snapshot.as_str(), made.at, made.account.as_str(), made.record.as_ref()), (snapshots[k].as_str(), Some(ats[k]), ACCOUNT, Some(&project.records[k])));
        assert_eq!(made.statement.and_then(|statement| statement.act), Some(act));
        assert!(made.time.is_some(), "the board has a clock");
        assert_eq!(reader.of_record(&project.records[k]).expect("its state").snapshot, snapshots[k]);
    }
    assert_eq!(reader.of_version(tree, &project.main_versions[0]).expect("its state").snapshot, snapshots[0]);
    assert_eq!(reader.of_version(tree, &project.main_versions[1]).expect("its state").snapshot, snapshots[1]);

    // The second state against the first: one file has another name, and one
    // another version.
    let states = [0, 1].map(|k| reader.at_address(&snapshots[k]).expect("the state").state);
    let difference = states[0].difference(&states[1]);
    let changed: Vec<(&str, &str, bool, bool)> = difference.changed.iter().map(|change| (change.before.path(), change.after.path(), change.renamed(), change.rewritten())).collect();
    assert_eq!((changed, difference.added.len(), difference.removed.len()), (vec![("README.md", "READ.txt", true, false), ("src/main.rs", "src/main.rs", false, true)], 0, 0));

    // A budget one short of what the state names refuses it whole.
    let named = states[1].named();
    assert!(named < BUDGET);
    let mut short = Reader::new(project.rig.board, None).with_budget(named - 1);
    assert_eq!(short.at_address(&snapshots[1]).unwrap_err(), Refusal::PastBudget { snapshot: snapshots[1].clone(), named, budget: named - 1 });
    let mut enough = Reader::new(project.rig.board, None).with_budget(named);
    assert_eq!(enough.at_address(&snapshots[1]).expect("the state").state, states[1]);
}

/// A file renamed and renamed back is named by three links, one of them
/// current, and by no other: a path link to one of its versions, which the
/// board's match by overlap answers too, is no name of the document, and one
/// that no snapshot names is told apart.
#[test]
fn a_file_renamed_and_renamed_back_is_called_what_its_three_links_say() {
    let project = Project::new();
    let (rig, tree) = (&project.rig, project.tree.as_str());
    let said = Said { record: project.records[0].clone(), text: "README.md\nrun.sh\n".into() };
    let beneath = rig.names(tree, &[said.at("run.sh")], &[&project.readme_1], T_PATH, None);
    let stray = rig.name(meta::path(tree, &[said.at("run.sh")], &project.readme, None));
    let answered = read(rig.board, None, &frames::find_links_four(frames::Slot::Any, frames::Slot::Any, frames::Slot::Spans(frames::unit_span(&project.readme).as_array().unwrap()), frames::Slot::Any));
    assert!(answered.to_string().contains(&beneath), "the premise: the board answers the link to a version: {answered}");

    let mut reader = Reader::new(rig.board, None);
    let [a, b, c] = &project.readme_names;
    let name = |path: &str, link: &String, standing| Name { path: path.into(), link: link.clone(), standing };
    let former = |k: usize| Standing::Former { snapshot: project.snapshots[k].clone() };
    for asked in [Where::Tree(tree), Where::Everywhere] {
        let names = reader.names_of(&project.readme, asked).expect("the names");
        let [in_tree] = names.trees.as_slice() else { panic!("one tree names it: {names:?}") };
        assert_eq!(in_tree.names, [name("README.md", a, former(0)), name("READ.txt", b, former(1)), name("README.md", c, Standing::Current { snapshot: project.snapshots[2].clone() })]);
        assert_eq!((in_tree.tree.as_str(), &in_tree.unnamed, in_tree.notices.len(), in_tree.refused.as_ref()), (tree, &vec![stray.clone()], 0, None));
    }
}

/// A value deposited into a published file's head after the version was made
/// is arranged past the version's words, and is no part of the file: the
/// board counts it, and the bytes at every state are what they were.
#[test]
fn a_deposit_in_a_files_head_is_no_part_of_its_bytes() {
    let project = Project::new();
    let rig = &project.rig;
    let deposits = [(&project.readme, &project.readme_1, 8), (&project.main, &project.main_versions[1], 14)];
    for (document, head, extent) in deposits {
        rig.deposit(document, head, extent + 1, T_ENROLL);
        assert_eq!(rig.metadata(head)["own_count"].as_str(), Some((extent + 1).to_string().as_str()), "the premise: the head arranges it");
    }
    let mut reader = Reader::new(rig.board, None);
    for (k, snapshot) in project.snapshots.iter().enumerate() {
        let found = reader.at_address(snapshot).expect("the state");
        assert_eq!(told(&reader, &found), holds(k), "state {k}");
    }
}

/// A path kept by its cell reads as the file it names, in a published tree
/// and in a private one, by its owner and, of the published one, by a guest:
/// one image and one fetch past what a text of one position costs. Asked for
/// the cell alone, a reader gives its hash and its size, and asks for neither.
#[test]
fn a_path_kept_by_its_cell_reads_as_the_file_it_names() {
    let rig = Rig::new();
    let picture: Vec<u8> = (0..200_000u32).map(|n| (n * 7 % 251) as u8).collect();
    let said = Said { record: rig.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT}), "logo.png"), text: "logo.png".into() };
    let (document, version, cell) = rig.stored(&picture);
    assert_eq!(cell.size, picture.len() as u64);
    let tree = rig.document();
    let name = rig.name(meta::path(&tree, &[said.at("logo.png")], &document, None));
    let published = rig.names(&tree, &[said.whole()], &[&version, &name], T_SNAPSHOT, None);

    // The private tree names a draft that holds the same cell.
    let private = || mint(rig.board, &rig.bare, ACCOUNT, false);
    let (own, draft) = (private(), private());
    rig.type_in(&draft, Some(&skep_cell::encode(&cell)), "");
    let name = address_of(&rig.plain(&meta::path(&own, &[said.at("logo.png")], &draft, None).expect("a form").frame));
    let kept = address_of(&rig.plain(&names_frame(&own, &[said.whole()], &[&draft, &name], T_SNAPSHOT, None)));

    let (board, log) = recording_board(rig.board.dialed().clone());
    for (what, snapshot, address, token) in [("published", &published, &version, Some(&rig.token)), ("published, to a guest", &published, &version, None), ("private", &kept, &draft, Some(&rig.token))] {
        let mut reader = Reader::new(&board, token);
        let found = reader.at_address(snapshot).unwrap_or_else(|refusal| panic!("{what}: {refusal}"));
        log.lock().unwrap().clear();
        let read = reader.bytes(&found, "logo.png", MOST).unwrap_or_else(|refusal| panic!("{what}: {refusal}"));
        assert!(read.bytes == picture, "{what}: the file's own bytes, and never the cell's");
        let asked = log.lock().unwrap().clone();
        assert_eq!(asked[..3], ["POST /op doc_metadata", "POST /op retrieve_v", "POST /op image"], "{what}");
        assert!(asked.len() == 4 && asked[3].starts_with("GET /blob?i=") && asked[3].ends_with("(stream)"), "{what}: {asked:?}");
        log.lock().unwrap().clear();
        let alone = reader.cell(&found, "logo.png").unwrap_or_else(|refusal| panic!("{what}: {refusal}"));
        assert_eq!((alone.address, alone.cell.as_ref()), (address.as_str(), Some(&cell)), "{what}");
        assert_eq!(*log.lock().unwrap(), ["POST /op doc_metadata", "POST /op retrieve_v"], "{what}: no image and no fetch");
    }
}

/// A private tree's states name documents, and every answer over one says
/// that it pins nothing.
///
/// A file's bytes are what its document holds when they are read. The last
/// snapshot, taken back between two reads by one reader, is no longer the
/// current one, and by its address is said to be taken back. A guest is
/// refused, and nothing of the tree is kept on disk.
#[test]
fn a_private_trees_state_pins_nothing_and_its_last_can_be_taken_back() {
    let rig = Rig::new();
    let private = || mint(rig.board, &rig.bare, ACCOUNT, false);
    let link = |home: &str, from: &[StoredIspan], to: &[&str], ty: &str, replaces: Option<&str>| address_of(&rig.plain(&names_frame(home, from, to, ty, replaces)));
    let (tree, record, file) = (private(), private(), private());
    let statement = json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_FIRST_IMPORT, statement::COMMIT: COMMITS[0]});
    let said = Said { record: record.clone(), text: "notes.md".into() };
    rig.type_in(&record, Some(&statement.to_string()), &said.text);
    rig.type_in(&file, None, "one");
    let form = meta::path(&tree, &[said.at("notes.md")], &file, None).expect("a form");
    let name = address_of(&rig.plain(&form.frame));
    let first = link(&tree, &[said.whole()], &[&file, &name], T_SNAPSHOT, None);
    let last = link(&tree, &[said.whole()], &[&file, &name], T_SNAPSHOT, Some(&first));
    let at = |snapshot: &str| rig.link(snapshot).at.expect("a position");

    let folder = rig.dir.path().join("kept");
    let mut reader = Reader::new(rig.board, Some(&rig.token)).keeping(&folder);
    let pins_nothing = |found: &Found, snapshot: &str, before: &[Notice]| {
        assert_eq!(found.acted.snapshot, snapshot);
        assert_eq!(found.acted.notices, [before, &[Notice::PinsNothing]].concat());
        assert!(!found.state.pins());
    };
    let older = [Notice::NotCurrent { current: Some(last.clone()) }];
    let current = reader.current(&tree).expect("the current state");
    pins_nothing(&current, &last, &[]);
    pins_nothing(&reader.at_address(&first).unwrap(), &first, &older);
    pins_nothing(&reader.at_position(&tree, at(&first)).unwrap(), &first, &older);
    let of_commit = reader.at_commit(&tree, COMMITS[0]).unwrap();
    pins_nothing(&of_commit, &last, &[]);
    assert_eq!(of_commit.others, [first.as_str()]);

    // The bytes are the document's own, a later edit in them.
    let bytes = |reader: &Reader<'_>| {
        let read = reader.bytes(&current, "notes.md", MOST).expect("the bytes");
        assert_eq!((read.address, read.acted.notices.as_slice()), (file.as_str(), [Notice::PinsNothing].as_slice()));
        read.bytes
    };
    assert_eq!(bytes(&reader), b"one");
    crate::common::insert_text(rig.board, &rig.bare, &file, 4, " and two");
    assert_eq!(bytes(&reader), b"one and two");

    // The owner takes the last one back.
    wire_nullify(rig.board, &rig.token, &rig.signer, ACCOUNT, &tree, &last).expect("the retraction");
    pins_nothing(&reader.current(&tree).expect("the state before it"), &first, &[]);
    let taken = reader.at_address(&last).expect("a link that was taken back still reads");
    pins_nothing(&taken, &last, &[Notice::NotCurrent { current: Some(first.clone()) }, Notice::TakenBack { at: rig.link(&last).retracted_at }]);
    assert!(rig.link(&last).retracted_at.is_some(), "the premise");

    // A version may stand only in a published tree.
    let (_, version) = rig.file("published");
    let pinned = link(&tree, &[said.whole()], &[&version, &name], T_SNAPSHOT, Some(&first));
    assert!(matches!(reader.at_address(&pinned), Err(Refusal::Broken { snapshot, .. }) if snapshot == pinned));

    assert_eq!(reader.save().expect("nothing to write"), Vec::<std::path::PathBuf>::new());
    assert!(!folder.exists(), "nothing of a private tree is on disk");
    let mut guest = Reader::new(rig.board, None);
    for refused in [guest.current(&tree), guest.at_address(&first)] {
        assert_eq!(refused.unwrap_err(), Refusal::Withheld { address: tree.clone() });
    }
}
