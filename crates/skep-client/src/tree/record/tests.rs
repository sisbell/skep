//! What the folder's record says and reads back, whose a folder is, its lock,
//! and the trial of its filesystem.

use std::fs::OpenOptions;

use super::*;

const TREE: &str = "1.0.1.0.9";

fn config() -> Config {
    Config {
        origin: "http://127.0.0.1:8642".into(),
        chain: "ab".repeat(32),
        tree: TREE.into(),
        principal: Some(3),
        change: None,
        sealed: None,
        base: Some(Base { snapshot: format!("{TREE}.0.2.7"), position: Some(410), change: None }),
        going: None,
        passed: vec![Base { snapshot: format!("{TREE}.0.2.8"), position: None, change: None }],
        made_by: MadeBy::Import,
    }
}

/// A file that was looked at, one saved over since, and a symlink whose
/// target is not text.
fn files() -> Vec<File> {
    let stat = Stat { size: 3, modified: (1_700_000_000, 5), changed: (1_700_000_001, 999_999_999) };
    let file = |path: &str, kind: Kind, stat| File { path: path.into(), document: matches!(kind, Kind::File { .. }).then(|| "1.0.1.0.11".into()), version: None, at: Some(410), change: None, sealed: None, kind, stat, hash: Hash::of(path.as_bytes()), somebodys: false, unknown: false };
    vec![
        file("a b/é.txt", Kind::File { executable: true }, Some((stat, (1_700_000_002, 0)))),
        file("b", Kind::File { executable: false }, None),
        file("c", Kind::Symlink { target: b"\xff/x".to_vec() }, Some((stat, (0, 0)))),
    ]
}

/// A folder with its record written.
fn recorded() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("a temp dir");
    take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock").write(&config(), &files()).expect("it is written");
    tmp
}

fn record_of(folder: &Path) -> Record {
    match look(folder).expect("it reads") {
        Standing::Record(record) => record,
        other => panic!("no record: {other:?}"),
    }
}

#[test]
fn a_record_reads_back_as_it_was_written_and_is_its_owners_alone() {
    let tmp = recorded();
    let skeps = tmp.path().join(FOLDER);
    assert_eq!(record_of(tmp.path()), Record { config: config(), files: Some(files()) });
    assert_eq!(fs::read(skeps.join(IGNORE)).expect("the ignore file"), b"*\n");
    let mode = |at: &Path| fs::metadata(at).expect("it is there").mode() & 0o777;
    assert_eq!((mode(&skeps), mode(&skeps.join(CONFIG)), mode(&skeps.join(FILES))), (0o700, 0o600, 0o600));

    // The last line of a path stands, and a line cut short was never one.
    let mut later = files().swap_remove(1);
    later.at = Some(500);
    let line = Entered::Stands(later.clone()).written();
    let mut appended = OpenOptions::new().append(true).open(skeps.join(FILES)).expect("it opens");
    appended.write_all(format!("{line}\n{}", &line[..40]).as_bytes()).expect("it is written");
    assert_eq!(record_of(tmp.path()).files.expect("they read")[1], later);

    // A batch is entered after the cut line, which goes; and a path that
    // is gone is in the record no more.
    let held = take(tmp.path(), &mut || {}).expect("the lock");
    held.enter(&[Entered::Gone("a b/é.txt".into()), Entered::Stands(files().swap_remove(1))]).expect("they are entered");
    assert_eq!(record_of(tmp.path()).files.expect("they read"), files()[1..]);
    assert!(!fs::read_to_string(skeps.join(FILES)).expect("text").contains(&format!("{}{{", &line[..40])));
}

#[test]
fn a_config_that_does_not_read_is_said_and_files_that_do_not_are_none() {
    let tmp = recorded();
    let skeps = tmp.path().join(FOLDER);
    let written = |change: &dyn Fn(&mut Value)| {
        let mut value: Value = serde_json::from_str(&config().written()).expect("it is an object");
        change(&mut value);
        fs::write(skeps.join(CONFIG), value.to_string()).expect("it is written");
        look(tmp.path())
    };
    for (what, change) in [
        ("a member that is not known", (|value: &mut Value| value["note"] = json!("x")) as fn(&mut Value)),
        ("a member of another kind", |value| value["principal"] = json!("3")),
    ] {
        assert!(matches!(written(&change), Err(Fault::Config { .. })), "{what}");
    }
    // One that lacks what this form has, and holds nothing strange, is an
    // older one; one with no chain names no board.
    for (lacked, change) in [
        ("going", (|value: &mut Value| drop(value.as_object_mut().and_then(|members| members.remove("going")))) as fn(&mut Value)),
        ("chain", |value| value["chain"] = Value::Null),
    ] {
        let older = written(&change);
        assert!(matches!(&older, Err(Fault::Older { lacks, .. }) if lacks == lacked), "{lacked}: {older:?}");
    }
    written(&|value| value["principal"] = Value::Null).expect("a guest made it");
    assert_eq!(record_of(tmp.path()).config.principal, None);

    let newer = written(&|value| *value = json!({"version": 2, "of": "another form"}));
    assert!(matches!(newer, Err(Fault::Newer { version: 2, .. })), "{newer:?}");

    written(&|value| value["tree"] = json!("1.0.1.0.12")).expect("it reads");
    assert_eq!(record_of(tmp.path()).files, None, "they are another tree's");
    written(&|_| {}).expect("it reads");
    let lines = fs::read_to_string(skeps.join(FILES)).expect("they are text");
    fs::write(skeps.join(FILES), lines.replace("\"executable\":true", "\"executable\":7")).expect("they are written");
    assert_eq!(record_of(tmp.path()).files, None, "one line does not read");
    fs::remove_file(skeps.join(FILES)).expect("its own file");
    assert_eq!(record_of(tmp.path()).files, None, "none stand");
}

#[test]
fn whose_a_folder_is_is_told_by_what_stands_in_it() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let skeps = tmp.path().join(FOLDER);
    let look = || look(tmp.path()).expect("it reads");
    assert_eq!(look(), Standing::Nothing);
    fs::create_dir(&skeps).expect("a folder");
    assert_eq!(look(), Standing::Unfinished);
    for name in [LOCK, IGNORE, ".gitignore.tmp", FILES, "config.tmp"] {
        fs::write(skeps.join(name), b"").expect("a file");
        assert_eq!(look(), Standing::Unfinished, "{name}");
    }
    // What an import tries the disk with says nothing; a file on its way
    // in is an export's.
    fs::create_dir(skeps.join(STAGING)).expect("a folder");
    for name in TRIALS {
        fs::write(skeps.join(STAGING).join(name), b"").expect("a file");
    }
    assert_eq!(look(), Standing::Unfinished);
    fs::write(skeps.join(STAGING).join("1"), b"").expect("a file");
    assert_eq!(look(), Standing::Exporting);
    // What some filesystems keep beside a file, by its name and `._` before
    // it, is as much skep's as that file; and one beside another's is not.
    for name in ["._lock", "._.gitignore", "._staging", "staging/._trial-one"] {
        fs::write(skeps.join(name), b"\0\x05\x16\x07").expect("a file");
        assert_eq!(look(), Standing::Exporting, "{name}");
    }
    fs::write(skeps.join("._keys"), b"").expect("a file");
    assert_eq!(look(), Standing::Others { holds: "._keys".into() });
    fs::remove_file(skeps.join("._keys")).expect("the test's own");
    fs::create_dir(skeps.join("keys")).expect("a folder");
    assert_eq!(look(), Standing::Others { holds: "keys".into() });
    // Nothing is looked for behind a symlink.
    fs::rename(&skeps, tmp.path().join("other")).expect("it is moved");
    std::os::unix::fs::symlink("other", &skeps).expect("a symlink");
    assert_eq!(look(), Standing::Others { holds: "a symlink".into() });
}

/// A path is a tree's where a state could name it, and leads neither out of
/// the folder nor to what skep keeps there.
#[test]
fn a_path_that_leads_elsewhere_is_no_trees() {
    for path in ["a", "a b/\u{e9}.txt", "deep/er/x", "a/.skepignore", "..a", "a..", "back\\slash"] {
        assert!(is_a_trees(path), "{path}");
    }
    for path in ["", ".", "..", "/a", "a/", "a//b", "../a", "a/../b", "a/./b", ".git/hooks/x", "a/.GIT", ".skep-folder", ".skep-folder/config", "a/.SKEP-Folder/b", ".skep", ".skep/keys/x.key", "a/.SKEP/b", "a\0b"] {
        assert!(!is_a_trees(path), "{path}");
    }
}

/// What an act that wrote nothing leaves is nothing, where the filesystem put
/// files of its own beside skep's too.
#[test]
fn an_act_that_wrote_nothing_leaves_nothing() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let held = take(tmp.path(), &mut || {}).expect("the lock");
    for name in ["._.skep-folder", ".skep-folder/._lock", ".skep-folder/._.gitignore"] {
        fs::write(tmp.path().join(name), b"").expect("a file");
    }
    held.leave();
    assert_eq!(fs::read_dir(tmp.path()).expect("it lists").count(), 0);
}

#[test]
fn the_nearest_record_above_is_the_one() {
    let tmp = recorded();
    let beneath = tmp.path().join("a/b");
    fs::create_dir_all(beneath.join(FOLDER)).expect("folders");
    let found = |at: &Path| nearest(at).map(|found| found.map(|(at, config)| (at, config.tree)));
    assert_eq!(found(&beneath), Ok(Some((tmp.path().to_path_buf(), TREE.to_string()))), "one that names no tree is passed over");
    fs::write(beneath.join(FOLDER).join(CONFIG), b"{").expect("it is written");
    assert!(matches!(found(&beneath), Err(Fault::Config { .. })), "one that does not read is not");
}

/// What a folder says of itself to a walk around it, by the act that made it
/// (TREE-RECORD-1864); what a symlink of skep's name leads to says nothing.
#[test]
fn a_folder_within_says_which_act_made_it() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    assert_eq!(within(tmp.path()), Within::Open);
    let held = take(tmp.path(), &mut || {}).expect("the lock");
    assert_eq!(within(tmp.path()), Within::Open, "the lock's folder alone");
    let going = Some(Base { snapshot: format!("{TREE}.0.2.9"), position: Some(500), change: None });
    for (config, says) in [
        (config(), Within::Open),
        (Config { made_by: MadeBy::Export, ..config() }, Within::Exported),
        (Config { made_by: MadeBy::Export, going: going.clone(), ..config() }, Within::Unfinished { tree: TREE.into(), at: format!("{TREE}.0.2.9") }),
    ] {
        held.configure(&config).expect("it is written");
        assert_eq!(within(tmp.path()), says);
    }
    let around = tempfile::tempdir().expect("a temp dir");
    std::os::unix::fs::symlink(tmp.path().join(FOLDER), around.path().join(FOLDER)).expect("a symlink");
    assert_eq!(within(around.path()), Within::Open);
    fs::write(tmp.path().join(FOLDER).join(CONFIG), b"{").expect("it is written");
    assert_eq!(within(tmp.path()), Within::Unread);
}

/// Whether a run holds a folder is told by its lock alone, and asking makes
/// nothing there.
#[test]
fn a_folder_that_a_run_holds_is_told_and_none_is_made() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    assert_eq!(is_held(tmp.path()), Ok(false));
    assert!(!tmp.path().join(FOLDER).exists());
    let held = take(tmp.path(), &mut || {}).expect("the lock");
    assert_eq!(is_held(tmp.path()), Ok(true));
    held.configure(&config()).expect("it is written");
    drop(held);
    assert_eq!(is_held(tmp.path()), Ok(false), "a lock whose holder is gone");
}

/// A look's record names no file: a list that stood there goes.
#[test]
fn a_config_written_alone_takes_the_list_away() {
    let tmp = recorded();
    assert!(record_of(tmp.path()).files.is_some());
    let alone = Config { base: None, passed: Vec::new(), ..config() };
    for _ in 0..2 {
        take(tmp.path(), &mut || {}).expect("the lock").write_alone(&alone).expect("it is written");
        let record = record_of(tmp.path());
        assert_eq!((record.config, record.files, tmp.path().join(FOLDER).join(FILES).exists()), (alone.clone(), None, false));
    }
}

#[test]
fn a_run_waits_for_the_one_that_holds_the_folder() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let first = take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock");
    std::thread::scope(|scope| {
        let (waits, waited) = std::sync::mpsc::channel();
        let folder = tmp.path();
        let second = scope.spawn(move || {
            let mut told = 0;
            take(folder, &mut || {
                told += 1;
                waits.send(()).expect("the first listens");
            })
            .map(|held| (held.made, told))
        });
        waited.recv().expect("the second says that it waits");
        // It wrote nothing, so its folder goes, the lock's file with it.
        first.leave();
        assert_eq!(second.join().expect("it ends"), Ok((true, 1)), "it holds the file that stands at the name");
    });
    // A lock file whose holder is gone holds back nobody.
    assert!(tmp.path().join(FOLDER).join(LOCK).exists());
    drop(take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock"));
}

/// A filesystem that answers as a test has it.
struct Answers(fn(Spot<'_>, Spot<'_>) -> io::Result<()>, u64);

impl Filesystem for Answers {
    fn exchange(&self, one: Spot<'_>, other: Spot<'_>) -> io::Result<()> {
        (self.0)(one, other)
    }
    fn device(&self, path: &Path, seen: u64) -> u64 {
        if path.ends_with("b") { seen + self.1 } else { seen }
    }
}

/// A filesystem that puts a file over another where it is asked not to.
struct WritesOver;

impl Filesystem for WritesOver {
    fn place(&self, from: Spot<'_>, to: Spot<'_>) -> io::Result<()> {
        fs::rename(from.path(), to.path())
    }
}

#[test]
fn a_folder_is_tried_before_it_is_counted_on() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let held = take(tmp.path(), &mut || {}).expect("the lock");
    fs::create_dir_all(tmp.path().join("d/b")).expect("folders");
    let tried = |filesystem: &dyn Filesystem| held.trial(filesystem, ["a", "d/b/c", "d/b/new/c", "d/e"].into_iter());
    let moves = |one: Spot<'_>, other: Spot<'_>| System.exchange(one, other);
    assert_eq!(tried(&System), Ok(()));
    assert!(matches!(tried(&Answers(|_, _| Err(io::Error::from(io::ErrorKind::Unsupported)), 0)), Err(Fault::NoExchange { .. })));
    assert!(matches!(tried(&Answers(|_, _| Ok(()), 0)), Err(Fault::NoExchange { .. })), "it says so, and moved neither");
    assert!(matches!(tried(&WritesOver), Err(Fault::NoExchange { said, .. }) if said.contains("put a file over another")), "it writes over what stands");
    assert_eq!(tried(&Answers(moves, 1)), Err(Fault::Apart { paths: vec!["d/b/c".into(), "d/b/new/c".into()] }));
    assert_eq!(fs::read_dir(tmp.path().join(FOLDER).join(STAGING)).expect("it is there").count(), 0, "a trial leaves nothing");
    // The moment is the filesystem's own: no file written before it is
    // newer, and none written after it is older.
    fs::write(tmp.path().join("before"), b"").expect("a file");
    let moment = held.moment().expect("the lock's file takes a write");
    fs::write(tmp.path().join("after"), b"").expect("a file");
    let written = |name: &str| fs::metadata(tmp.path().join(name)).map(|seen| (seen.mtime(), seen.mtime_nsec())).expect("it is there");
    assert!(written("before") <= moment && moment <= written("after"));
    // Nothing of the run's stays, and what another put there does.
    fs::write(tmp.path().join(FOLDER).join(STAGING).join("kept"), b"x").expect("a file");
    held.leave();
    assert!(tmp.path().join(FOLDER).join(STAGING).join("kept").exists());
    fs::remove_file(tmp.path().join(FOLDER).join(STAGING).join("kept")).expect("the test's own");
    fs::remove_dir_all(tmp.path().join(FOLDER)).expect("the test's own");
    take(tmp.path(), &mut || {}).expect("the lock").leave();
    assert_eq!(look(tmp.path()), Ok(Standing::Nothing));
}

/// A change stands in the record only where there is one, and reads back; and a member
/// that names none is no form of the record's.
#[test]
fn a_change_is_recorded_beside_what_it_is_laid_over_and_nowhere_else() {
    const CHANGE: &str = "1.0.1.0.72";
    let tmp = recorded();
    let texts = || [CONFIG, FILES].map(|name| fs::read_to_string(tmp.path().join(FOLDER).join(name)).expect("it reads"));
    let [config_as_ever, files_as_ever] = texts();
    assert_eq!((config_as_ever.matches("\"change\"").count(), files_as_ever.contains("\"change\"")), (1, false), "the member it always had");

    let state = |change: Option<&str>| Base { snapshot: format!("{TREE}.0.2.9"), position: Some(500), change: change.map(str::to_string) };
    let going = Config { going: Some(state(Some(CHANGE))), ..config() };
    assert_eq!((going.in_change(), going.shows()), (Some(CHANGE), config().base), "on its way there");
    let arrived = going.arrived();
    assert_eq!((arrived.change.as_deref(), &arrived.base, &arrived.going, arrived.passed.len()), (Some(CHANGE), &Some(state(None)), &None, 0));
    assert_eq!((arrived.in_change(), arrived.shows()), (Some(CHANGE), Some(state(Some(CHANGE)))));
    let entries: Vec<File> = files().into_iter().map(|file| File { change: Some(CHANGE.into()), ..file }).collect();
    for config in [going, arrived] {
        take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock").write(&config, &entries).expect("it is written");
        assert_eq!(record_of(tmp.path()), Record { config, files: Some(entries.clone()) });
    }
    let [config, files] = texts();
    for (name, text) in [(CONFIG, &config), (FILES, &files)] {
        let at = tmp.path().join(FOLDER).join(name);
        fs::write(&at, text.replace(&format!("\"{CHANGE}\""), "\"a door\"")).expect("another's");
        match name {
            CONFIG => assert!(matches!(look(tmp.path()), Err(Fault::Config { .. }))),
            _ => assert_eq!(record_of(tmp.path()).files, None, "it is made again"),
        }
        fs::write(&at, text).expect("as it was");
    }
}

/// A folder of a sealed change names the seal from the first writing on, and holds all of
/// it once nothing is under way; each file of the change names it too.
#[test]
fn a_sealed_change_is_recorded_by_its_seal() {
    const SEAL: &str = "1.0.1.0.72.1";
    let tmp = recorded();
    let going = Config { sealed: Some(SEAL.into()), base: None, going: config().base, passed: Vec::new(), ..config() };
    let arrived = going.arrived();
    assert_eq!((arrived.sealed.as_deref(), &arrived.base, &arrived.going, arrived.in_change()), (Some(SEAL), &config().base, &None, None));
    let entries: Vec<File> = files().into_iter().map(|file| File { sealed: Some(SEAL.into()), ..file }).collect();
    for config in [going, arrived] {
        take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock").write(&config, &entries).expect("it is written");
        assert_eq!(record_of(tmp.path()), Record { config, files: Some(entries.clone()) });
    }
    for (name, other) in [(CONFIG, "1.0.1.0.72"), (CONFIG, "a door"), (FILES, "1.0.1.0.72")] {
        let at = tmp.path().join(FOLDER).join(name);
        let text = fs::read_to_string(&at).expect("it reads");
        fs::write(&at, text.replace(&format!("\"{SEAL}\""), &format!("\"{other}\""))).expect("another's");
        match name {
            CONFIG => assert!(matches!(look(tmp.path()), Err(Fault::Config { .. })), "{other}"),
            _ => assert_eq!(record_of(tmp.path()).files, None, "{other}"),
        }
        fs::write(&at, text).expect("as it was");
    }
}

/// A file that was somebody's is marked so and reads back, and an entry with no mark is
/// spelled as it was before there was one: a build of before reads it still.
#[test]
fn a_file_that_was_somebodys_is_marked_and_no_other_is() {
    let tmp = recorded();
    let text = || fs::read_to_string(tmp.path().join(FOLDER).join(FILES)).expect("it reads");
    assert!(!text().contains("somebodys"));
    let mut entries = files();
    entries[1] = File { change: Some("1.0.1.0.72".into()), somebodys: true, ..entries[1].clone() };
    take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock").write(&config(), &entries).expect("it is written");
    assert_eq!(text().matches("\"somebodys\":true").count(), 1);
    assert_eq!(record_of(tmp.path()).files, Some(entries));
}

/// A list that another build wrote is not lost: what shows it is named, no act reads past it,
/// and it stands as it was. One that is damaged, or of another tree, is made again as ever;
/// and a damaged line beside one of another build's hides that one from nobody.
#[test]
fn a_list_in_another_builds_form_is_not_lost() {
    let tmp = recorded();
    let at = tmp.path().join(FOLDER).join(FILES);
    let good = fs::read_to_string(&at).expect("it reads");
    let b = good.lines().find(|line| line.contains("\"path\":\"b\"")).expect("an entry").to_string();
    let with = |line: &str| good.replace(&b, line);
    for (list, says) in [
        (with(&b.replacen('{', "{\"mark\":\"from a later build\",", 1)), "holds `mark`"),
        (with(&b.replacen('{', "{\"somebodys\":\"lent\",", 1)), "`somebodys` is"),
        (with(&b.replace("\"unknown\":false", "\"unknown\":false,\"unknown2\":1")), "holds `unknown2`"),
        (with(&b.replace(",\"unknown\":false", "")), "holds no `unknown`"),
        (with(&b.replace("\"blake3\"", "\"blake4\"")), "`blake4`"),
        (with("{\"path\":\"b\",\"gone\":true,\"by\":\"a person\"}"), "holds `by`"),
        (good.replacen("\"version\":1", "\"version\":2", 1), "version is 2"),
        (good.replacen("\"version\":1", "\"version\":1,\"of\":\"x\"", 1), "holds `of`"),
        (format!("{}not a line\n", with(&b.replacen('{', "{\"mark\":1,", 1))), "holds `mark`"),
        (format!("{}\n", b.replacen('{', "{\"mark\":1,", 1)), "holds `mark`"),
        (format!("{good}not a line\n{}\n", b.replacen('{', "{\"mark\":1,", 1)), "holds `mark`"),
    ] {
        fs::write(&at, &list).expect("another build's");
        let Err(Fault::List { path, met }) = look(tmp.path()) else { panic!("{says}: {:?}", look(tmp.path())) };
        assert!(path == at && met.contains(says), "{says}: {met}");
        let held = take(tmp.path(), &mut || panic!("nobody holds it")).expect("the lock");
        assert!(matches!(held.shorten(), Err(Fault::List { .. })));
        assert_eq!(fs::read_to_string(&at).expect("it reads"), list, "{says}");
    }
    for (list, why) in [
        (with("not a line"), "garbled"),
        (with(&b.replace("\"unknown\":false", "\"unknown\":7")), "a value of another kind"),
        (good.replacen(TREE, "1.0.1.0.12", 1), "another tree's"),
        (String::new(), "empty"),
        (format!("{b}\n"), "lost, with what a run added since"),
        (format!("{}\n", b.replacen("\"version\":null", "\"version\":\"1.0.1.0.11.1\"", 1)), "so, with a text of a version"),
    ] {
        fs::write(&at, list).expect("it is written");
        assert_eq!(record_of(tmp.path()).files, None, "{why}");
    }
}
