//! A SEALED CHANGE WRITTEN OUT by `skep export --seal` (CHANGE-SETS-1110), for whoever
//! judges it: WHAT WAS HANDED IN, held to the maker's own folder byte for byte with each
//! mode, whatever the maker and the project did since, by a guest and by another account;
//! WHAT IS SAID ahead of the first file; ONE DIGEST for one seal, by this and by `skep change
//! show`, over seals of every kind; EACH FOLDER THAT IS REFUSED, left as it was; WHAT
//! IS TYPED THERE afterwards, none of which writes; A STOP at every step, which the record
//! and the next line tell of; and WHAT NAMES NO SEAL.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use skep_client::board::frames;
use skep_client::change;
use skep_client::change::document::File;
use skep_client::change::sealed::{self, says::Part};
use skep_client::tree::export::{export, At, Ending, Seat, Unattended, Wanted, Where};
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;
use skep_client::tree::record::{self, Doing, Filesystem, Standing, System};
use skep_client::tree::typed::Settings;

use crate::change::{asked, begun, head, later_state, new, publishes};
use crate::common::{s, skep, skep_in, Passing, Run};
use crate::hire::{agent_keygen, hired};
use crate::handing_in::sealed_at;
use crate::import::{document_of, typed, Stand};
use crate::sealing::{A, B};

/// A change of a project that was handed in, with its maker's folder in that change.
struct Handed {
    stand: Stand,
    folder: PathBuf,
    project: String,
    change: String,
    state: String,
    seal: String,
}

impl Handed {
    fn new() -> Handed {
        let stand = Stand::new();
        let folder = stand.folder("project", &[("a.txt", b"one red door\ntwo grey walls\n"), ("src/b.txt", b"beta\n"), ("src/deep/c.txt", b""), ("run.sh", b"#!/bin/sh\necho one\n"), ("logo.png", b"\x89PNG\0\0")]);
        fs::set_permissions(folder.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("a.txt", folder.join("latest")).unwrap();
        let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
        let change = begun(&new(&stand, &["--hidden", "-m", "Mend the door", "--tree", &project]));
        let mut made = Handed { stand, folder, project, change, state: String::new(), seal: String::new() };
        assert_eq!(made.makers(&["export", "--change", &made.change]).code, 0);
        made.edit("a.txt", "red", "naïve ☂");
        made.edit("run.sh", "echo one", "echo two");
        made.edit("src/b.txt", "beta\n", "");
        made.seal = made.seals();
        assert_eq!(made.makers(&["export"]).code, 0);
        made.state = made.stand.asked(|board, token| Reader::new(board, Some(token)).current(&made.project).unwrap().acted.snapshot);
        made
    }

    /// Types a line in the maker's folder.
    fn makers(&self, args: &[&str]) -> Run {
        skep_in(&self.folder, &[args, &["--dir", s(&self.stand.store)]].concat(), &[], None)
    }

    #[track_caller]
    fn edit(&self, path: &str, old: &str, new: &str) {
        let run = self.makers(&["edit-text", path, "--old", old, "--new", new]);
        assert_eq!(run.code, 0, "{run:?}");
    }

    #[track_caller]
    fn seals(&self) -> String {
        let told = document_of(&self.makers(&["seal", "-m", "It stuck.", "--dry-run", "--json"]));
        let run = self.makers(&["seal", "-m", "It stuck.", &format!("--yes={}", told["digest"].as_str().unwrap())]);
        run.out.trim_end().strip_prefix("sealed ").unwrap_or_else(|| panic!("{run:?}")).to_string()
    }

    fn at(&self, name: &str) -> PathBuf {
        fs::canonicalize(self.stand.dir.path()).unwrap().join(name)
    }

    /// Writes the seal into `folder` as somebody with no account.
    fn as_a_guest(&self, folder: &Path, more: &[&str]) -> Run {
        skep(&[&["export", "--seal", &self.seal, s(folder), "--board", &self.stand.at, "--dir", s(&self.at("no-keys"))], more].concat(), &[], None)
    }

    fn wanted(&self, folder: &Path) -> Wanted {
        Wanted { tree: None, at: At::Seal(self.seal.clone()), change: None, into: Where::Folder(folder.to_path_buf()), settings: Settings::default() }
    }
}

/// Every file and symlink of a folder but skep's own, with its mode, and its bytes or its
/// target.
fn files(folder: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    seen(folder).into_iter().filter(|(path, (mode, ..))| !path.starts_with(".skep-folder") && mode & 0o170_000 != 0o040_000).map(|(path, (mode, _, bytes))| (path, (mode, bytes))).collect()
}

/// What stands at a path: its mode, its time, and its bytes or its target.
type Stands = (u32, (i64, i64), Vec<u8>);

/// All that stands in a folder, each with its mode, its time and its bytes.
fn seen(folder: &Path) -> BTreeMap<PathBuf, Stands> {
    fn walk(root: &Path, at: &Path, seen: &mut BTreeMap<PathBuf, Stands>) {
        let kept = fs::symlink_metadata(at).unwrap();
        let bytes = if kept.is_symlink() { s(&fs::read_link(at).unwrap()).as_bytes().to_vec() } else { fs::read(at).unwrap_or_default() };
        seen.insert(at.strip_prefix(root).unwrap().to_path_buf(), (kept.mode(), (kept.mtime(), kept.mtime_nsec()), bytes));
        if kept.is_dir() {
            fs::read_dir(at).unwrap().for_each(|entry| walk(root, &entry.unwrap().path(), seen));
        }
    }
    let mut all = BTreeMap::new();
    walk(folder, folder, &mut all);
    all
}

/// Each file is what the maker's folder had as the change was handed in, for a guest and
/// for another account; and it is so still once the maker went on and the project has a
/// later state, neither of which is in the folder.
#[test]
fn a_seal_is_written_as_it_was_handed_in_whatever_came_since() {
    let made = Handed::new();
    let (stand, seal) = (&made.stand, &made.seal);
    let handed_in = files(&made.folder);
    assert_eq!((handed_in[Path::new("run.sh")].0 & 0o111, handed_in[Path::new("a.txt")].0 & 0o111, handed_in.len()), (0o111, 0, 6));

    let folder = made.at("guest");
    let run = made.as_a_guest(&folder, &[]);
    assert_eq!((run.code, run.lines()[0]), (0, format!("done {} {seal}", made.state).as_str()), "{run:?}");
    assert_eq!(files(&folder), handed_in);
    for words in ["Nobody is signed in here, so the code of the change is taken for another's, 1.0.1's", "holds the sealed change \"Mend the door\""] {
        assert!(run.err.contains(words), "`{words}`: {}", run.err);
    }
    assert!(!run.err.contains("a later state") && !run.err.contains("skep change new"), "{}", run.err);

    // Another account, which signs in with a key of its own.
    let agent = made.at("agent");
    let (payload, _) = agent_keygen(&agent, "judge");
    let (board, _) = stand.past_the_door();
    let principal = hired(&board, &stand.store, &payload, &made.at("custody")).facts.principal.to_string();
    let folder = made.at("agents");
    let run = skep(&["export", "--seal", seal, s(&folder), "--board", &stand.at, "--dir", s(&agent), "--principal", &principal], &[], None);
    assert!(run.code == 0 && run.err.contains("The code of the change is another's, 1.0.1's, and not yours."), "{run:?}");
    assert_eq!(files(&folder), handed_in);

    made.edit("a.txt", "walls", "WALLS");
    let (store, project) = (stand.store.clone(), made.project.clone());
    let (_, later) = stand.asked(|board, token| later_state(&store, board, token, &project, None));
    let folder = made.at("own");
    let run = stand.export(&["--seal", seal, s(&folder)]);
    assert!(run.code == 0 && run.err.contains(&format!("The project has a later state by now, {later}, and nothing of that one is in this folder.")), "{run:?}");
    assert!(run.err.contains("It was handed in by 1.0.1, which is your own account.") && !run.err.contains("another's"), "{}", run.err);
    assert_eq!(files(&folder), handed_in);
}

/// What the folder will hold is told while it has no file, with the digest that any reader
/// of the seal comes to; and `--json` gives the same.
#[test]
fn what_the_folder_will_hold_is_said_ahead_of_its_first_file() {
    let made = Handed::new();
    let folder = made.at("out");
    struct Told<'f>(&'f Path, Vec<String>);
    impl Seat for Told<'_> {
        fn foretold(&mut self, said: &[String]) {
            let stands: Vec<_> = fs::read_dir(self.0).unwrap().map(|entry| entry.unwrap().file_name()).collect();
            assert!(self.1.is_empty() && stands.iter().all(|name| name == ".skep-folder"), "{stands:?}");
            self.1 = said.to_vec();
        }
    }
    let mut told = Told(&folder, Vec::new());
    let answer = made.stand.asked(|board, _| export(board, None, &made.wanted(&folder), &mut told, &System));
    assert_eq!((answer.ending, &answer.foretold), (Ending::Done, &told.1), "{:?}", answer.said);
    let looked = made.stand.asked(|board, _| {
        let mut reader = Reader::new(board, None);
        let sealed = sealed::read(&reader, &made.seal).unwrap().unwrap();
        sealed::look(&mut reader, &sealed).unwrap().unwrap().1
    });
    let said = told.1.join("\n");
    for words in [
        format!("will hold the sealed change \"Mend the door\" ({}). It was handed in by 1.0.1.", made.seal),
        "only where it can read no key of yours".to_string(),
        format!("Beneath the change stands the state {} of the project {}", made.state, made.project),
        format!("The digest of what was read of the seal is {}. It is over the seal and the 3 files that the change changes", looked.digest),
        "Every other file of the folder is there on the board's word alone".to_string(),
        "Nothing at all was held to a signature".to_string(),
    ] {
        assert!(said.contains(&words), "`{words}`: {said}");
    }
    let last = answer.said.last().unwrap();
    assert!(last.contains(&looked.digest) && last.contains("only where it can read no key of yours"), "{last}");
    let run = made.as_a_guest(&made.at("json"), &["--json"]);
    let document = document_of(&run);
    assert_eq!((&document["seal"]["digest"], &document["seal"]["address"], &document["seal"]["maker"], &document["seal"]["own"]), (&json!(looked.digest), &json!(made.seal), &json!("1.0.1"), &json!(null)), "{document}");
    assert_eq!(document["seal"]["changes"], json!(["a.txt", "run.sh", "src/b.txt"]));
    assert!(document["foretold"].as_array().unwrap().iter().all(|line| run.err.contains(line.as_str().unwrap())), "{}", run.err);
}

/// `skep change show` and `skep export --seal` give one digest for one seal, a guest and its
/// maker alike, and another for each other seal: a first and a further one; words that are
/// new, that moved, that another document published, and none at all; a file that is no
/// UTF-8, one that may be run and one that is emptied; another summary alone; and a state
/// beneath that is no longer the project's. The files that are written are those that the
/// digest is of.
#[test]
fn both_commands_give_one_digest_for_a_seal_of_every_kind() {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), ("b.txt", B.as_bytes()), ("gone.txt", b"a line of words\n"), ("latin.txt", b"caf\xe9 one\r\ncaf\xe8 two\r\nno end"), ("run.sh", b"echo one\n")]);
    fs::set_permissions(folder.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let by = |change: &str, args: &[&str]| skep(&[args, &["--change", change, "--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    let edit = |change: &str, path: &str, old: &str, new: &str| assert_eq!(by(change, &["edit-text", path, "--old", old, "--new", new]).code, 0, "{path}");
    let seals = |change: &str, summary: &str| {
        let told = document_of(&by(change, &["seal", "-m", summary, "--dry-run", "--json"]));
        sealed_at(&by(change, &["seal", "-m", summary, &format!("--yes={}", told["digest"].as_str().unwrap_or_else(|| panic!("{told}")))]))
    };
    let begins = |title: &str| begun(&new(&stand, &["--hidden", "-m", title, "--tree", &project]));
    // Writes in the draft of `path` as an agent's tool does, and has the change count it.
    let writes = |change: &str, path: &str, frame: &dyn Fn(&str, u64) -> serde_json::Value| stand.asked(|board, token| {
        let mut reader = Reader::new(board, Some(token));
        let file = reader.current(&project).unwrap().state.names().iter().find_map(|entry| if let Entry::File(file) = entry { (file.path == path).then(|| file.document.clone()) } else { None }).unwrap();
        let kept = change::read(&reader, change).unwrap();
        let own = kept.document().files.iter().find(|own| own.file == file).unwrap().clone();
        let answer = asked(board, Some(token), &frame(&own.draft, board.health().unwrap().log_position()));
        let position = answer["at"].as_u64().unwrap_or_else(|| panic!("{answer}"));
        kept.enter(board, token, &[File { position, ..own }]).unwrap();
    });

    let change = begins("Mend the door");
    edit(&change, "a.txt", "red", "tan");
    let mut all = vec![seals(&change, "It stuck.")];
    let at = |line: &str| A.find(line).unwrap() as u64 + 1;
    writes(&change, "a.txt", &|draft, now| frames::rearrange(draft, &[at("three"), at("four"), A.len() as u64 + 1], now, None));
    edit(&change, "latin.txt", "one\r\n", "1\n");
    edit(&change, "run.sh", "one", "two");
    edit(&change, "gone.txt", "a line of words\n", "");
    all.push(seals(&change, "It stuck."));
    let other = stand.asked(|board, token| Reader::new(board, Some(token)).current(&project).unwrap().state.names().at("b.txt").map(|entry| if let Entry::File(file) = entry { file.version.clone().unwrap() } else { panic!("no file") }).unwrap());
    writes(&change, "run.sh", &|draft, now| frames::copy(draft, 1, &[(&other, 1, 6)], now, None));
    all.push(seals(&change, "It stuck."));
    all.push(seals(&change, "It stuck in winter."));
    let shorter = begins("Take out a line");
    edit(&shorter, "a.txt", "two grey walls\n", "");
    all.push(seals(&shorter, "It is painted."));
    stand.asked(|board, token| later_state(&stand.store, board, token, &project, None));

    let (mut digests, mut parts, mut made) = (Vec::new(), Vec::new(), Vec::new());
    for (k, seal) in all.iter().enumerate() {
        let look = stand.asked(|board, _| {
            let mut reader = Reader::new(board, None);
            let sealed = sealed::read(&reader, seal).unwrap().unwrap();
            parts.push(sealed.says.files.iter().map(|file| file.parts().to_vec()).collect::<Vec<_>>());
            sealed::look(&mut reader, &sealed).unwrap().unwrap().1
        });
        for (who, keys) in [("guest", stand.dir.path().join("no-keys")), ("maker", stand.store.clone())] {
            let types = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&keys)]].concat(), &[], None);
            let text = types(&["change", "show", seal]);
            assert!(text.code == 0 && text.out.contains(&format!("\nThe digest of what was read here: {}\n", look.digest)), "{seal}, {who}: {text:?}");
            assert_eq!(document_of(&types(&["change", "show", seal, "--json"]))["digest"], json!(look.digest), "{seal}, {who}");
            let into = fs::canonicalize(stand.dir.path()).unwrap().join(format!("{who}-{k}"));
            let written = types(&["export", "--seal", seal, s(&into), "--json"]);
            assert_eq!((written.code, &document_of(&written)["seal"]["digest"]), (0, &json!(look.digest)), "{seal}, {who}: {written:?}");
            let stands = files(&into);
            for file in &look.files {
                let (mode, bytes) = &stands[Path::new(&file.path)];
                let after = file.after.as_ref().unwrap();
                assert_eq!((bytes, mode & 0o100 != 0), (&after.bytes, after.executable), "{seal}, {who}: {}", file.path);
            }
        }
        assert!(!digests.contains(&look.digest), "{seal}");
        digests.push(look.digest);
        made.push(look.files);
    }
    // Each kind was there.
    let has = |k: usize, is: &dyn Fn(&[Part]) -> bool| parts[k].iter().any(|parts| is(parts));
    let moves = |parts: &[Part]| parts.iter().filter_map(|part| if let Part::Kept(place) = part { Some(place.at) } else { None }).collect::<Vec<_>>().windows(2).any(|two| two[1] < two[0]);
    assert!(has(0, &|parts| parts.iter().any(|part| matches!(part, Part::New(_)))) && !has(0, &moves));
    assert!(has(1, &moves) && has(1, &<[Part]>::is_empty));
    assert!(has(2, &|parts| parts.iter().any(|part| matches!(part, Part::Public { .. }))));
    assert_eq!(made[2], made[3], "another summary alone");
    assert!(parts[4].iter().flatten().all(|part| matches!(part, Part::Kept(_))));
}

/// A folder with one file in it, that of a project, one beneath it that is new and one that
/// is empty, and one that holds the seal already: each is refused, and is as it was.
#[test]
fn a_folder_that_holds_anything_or_stands_in_a_projects_is_refused_and_left() {
    let made = Handed::new();
    let other = made.stand.folder("other", &[("mine.txt", b"mine\n")]);
    let empty = made.folder.join("empty");
    fs::create_dir(&empty).unwrap();
    let whole = made.at("whole");
    assert_eq!(made.as_a_guest(&whole, &[]).code, 0);
    let led = made.at("led");
    symlink(&empty, &led).unwrap();
    for (folder, root, words) in [
        (other.clone(), &other, "holds files already, mine.txt among them"),
        (made.folder.clone(), &made.folder, "is the folder of the project"),
        (made.folder.join("new/deeper"), &made.folder, "stands in"),
        (empty, &made.folder, "stands in"),
        (led, &made.folder, "stands in"),
        (whole.clone(), &whole, "already, since an export of it ended there"),
        (whole.join("src/judged"), &whole, "stands in"),
    ] {
        let before = seen(root);
        for run in [made.as_a_guest(&folder, &[]), made.stand.export(&["--seal", &made.seal, s(&folder)])] {
            assert!(run.code == 3 && run.out == "refused\n" && run.err.contains(words) && ["a new or an empty folder", "a new folder, or an empty one"].iter().any(|way| run.err.contains(way)), "{}: {run:?}", folder.display());
            assert_eq!(seen(root), before, "{}", folder.display());
        }
    }
}

/// No line typed in the folder takes it for a change that one can edit: each says what it
/// holds, and writes nothing there and nothing on the board. One that names a change of
/// the project goes on.
#[test]
fn a_line_typed_in_a_seals_folder_says_what_it_holds_and_writes_nothing() {
    let made = Handed::new();
    let folder = made.at("out");
    assert_eq!(made.stand.export(&["--seal", &made.seal, s(&folder)]).code, 0);
    let (before, stood) = (seen(&folder), head(&made.stand));
    let types = |within: &Path, args: &[&str]| skep_in(within, &[args, &["--dir", s(&made.stand.store)]].concat(), &[], None);
    let holds = format!("{} holds the sealed change {}, laid over the state {} of the project {}.", folder.display(), made.seal, made.state, made.project);
    for args in [
        &["edit-text", "a.txt", "--old", "grey", "--new", "pink"][..],
        &["diff"],
        &["diff", "a.txt"],
        &["change", "new", "--hidden", "-m", "Another"],
        &["change", "mend"],
        &["change", "show"],
        &["change", "update"],
        &["seal", "-m", "Mine now"],
        &["seal", "-m", "Mine now", "--dry-run"],
        &["export"],
        &["export", "--change", &made.change],
        &["export", "--at", &made.state],
        &["import", ".", "--published"],
    ] {
        for within in [folder.clone(), folder.join("src")] {
            if args[0] == "import" && within != folder {
                continue;
            }
            let run = types(&within, args);
            assert!(run.code == 3 && run.err.contains(&holds), "{args:?} in {}: {run:?}", within.display());
        }
    }
    let read = types(&folder, &["list-tree"]);
    assert!(read.code == 0 && read.err.contains(&holds), "{read:?}");
    let named = types(&folder, &["diff", "--change", &made.change]);
    assert!(named.code == 0 && named.out.contains("it edits 3 files"), "{named:?}");
    assert_eq!((seen(&folder), head(&made.stand)), (before, stood));
}

/// The system's filesystem, on which a run is killed before its `at`th change.
struct Kills {
    at: usize,
    met: AtomicUsize,
}

struct Killed;

impl Filesystem for Kills {
    fn before(&self, _: Doing, _: &Path) -> io::Result<()> {
        if self.met.fetch_add(1, Ordering::SeqCst) == self.at {
            resume_unwind(Box::new(Killed));
        }
        Ok(())
    }
}

/// Kills a run before its `step`th change; whether it came so far.
fn killed(made: &Handed, folder: &Path, step: usize) -> bool {
    let kills = Kills { at: step, met: AtomicUsize::new(0) };
    let ended = made.stand.asked(|board, _| catch_unwind(AssertUnwindSafe(|| export(board, None, &made.wanted(folder), &mut Unattended, &kills))));
    match ended {
        Ok(answer) => {
            assert_eq!(answer.ending, Ending::Done, "{:?}", answer.said);
            false
        }
        Err(cause) => cause.is::<Killed>() || resume_unwind(cause),
    }
}

/// A run that is killed anywhere leaves a folder that is told for one that does not hold
/// all of the change, by its record and by what is typed there, or one that holds all of
/// it; and the same line makes it whole. Not where a file was altered or put there since.
#[test]
fn a_stop_at_any_step_is_told_and_the_same_line_goes_on() {
    let made = Handed::new();
    let handed_in = files(&made.folder);
    let (mut halfway, mut step) = (Vec::new(), 0);
    loop {
        let folder = made.at(&format!("killed-{step}"));
        if !killed(&made, &folder, step) {
            break;
        }
        let stands = files(&folder).len();
        let config = match record::look(&folder).unwrap() {
            Standing::Record(record) => Some(record.config),
            _ => None,
        };
        match &config {
            None => assert_eq!(stands, 0, "step {step}: a file, and no record"),
            Some(config) => {
                assert_eq!(config.sealed.as_deref(), Some(made.seal.as_str()), "step {step}");
                if config.going.is_none() {
                    assert_eq!(files(&folder), handed_in, "step {step}: it is said to be whole");
                } else {
                    halfway.push((step, stands));
                    let typed = skep_in(&folder, &["export", "--dir", s(&made.stand.store)], &[], None);
                    let line = format!("skep export --seal {} {}", made.seal, folder.display());
                    assert!(typed.code == 3 && typed.err.contains("does not hold all of it") && typed.err.contains(&line), "step {step}: {typed:?}");
                }
            }
        }
        if config.is_none_or(|config| config.going.is_some()) {
            let again = made.as_a_guest(&folder, &[]);
            assert_eq!((again.code, files(&folder)), (0, handed_in.clone()), "step {step}: {again:?}");
        }
        let is_empty = fs::read_dir(folder.join(".skep-folder/aside")).map_or(true, |mut copies| copies.next().is_none());
        assert!(is_empty, "step {step}: something was set aside");
        step += 1;
    }
    // After the record and ahead of any file, after the first, and ahead of the last.
    assert!([0, 1, handed_in.len() - 1].iter().all(|n| halfway.iter().any(|(_, stands)| stands == n)), "{halfway:?}");

    let (step, _) = halfway.iter().copied().find(|(_, stands)| *stands == 3).unwrap();
    type Alters = fn(&Path);
    let alters: [(Alters, &str); 3] = [
        (|folder| fs::write(folder.join("a.txt"), "altered\n").unwrap(), "a.txt: it was altered since skep wrote it"),
        (|folder| fs::write(folder.join("build.rs"), "fn main() {}\n").unwrap(), "build.rs: neither the change nor the state beneath it has it"),
        (|folder| fs::remove_file(folder.join(".skep-folder/files")).unwrap(), "list of what it wrote is lost"),
    ];
    for (k, (alter, words)) in alters.into_iter().enumerate() {
        let folder = made.at(&format!("altered-{k}"));
        assert!(killed(&made, &folder, step));
        alter(&folder);
        let before = files(&folder);
        let run = made.as_a_guest(&folder, &[]);
        assert!(run.code == 3 && run.err.contains(words) && run.err.contains("into a new folder"), "{run:?}");
        assert_eq!(files(&folder), before);
        assert!(matches!(record::look(&folder).unwrap(), Standing::Record(record) if record.config.going.is_some()));
    }
}

/// A board that goes away while the change is read leaves no folder, and the line that the
/// answer gives writes it once the board is back. Of two runs at one moment one writes the
/// folder, and the other is told that it is written.
#[test]
fn a_board_that_goes_away_leaves_no_folder_and_two_runs_leave_one_whole() {
    let made = Handed::new();
    let handed_in = files(&made.folder);
    let folder = made.at("out");
    let mut n = 0;
    loop {
        let met = AtomicUsize::new(0);
        made.stand.under(move |_, _| if met.fetch_add(1, Ordering::SeqCst) < n { Passing::On } else { Passing::Lost });
        let run = made.as_a_guest(&folder, &[]);
        made.stand.under(|_, _| Passing::On);
        if run.code == 0 {
            break;
        }
        assert!(run.code == 4 && run.out == "stopped\n" && !folder.exists(), "request {n}: {run:?}");
        let next = run.err.lines().find_map(|line| line.trim().strip_prefix("next: ")).unwrap_or_else(|| panic!("{run:?}"));
        if n % 4 == 0 {
            let again = typed(next, made.stand.dir.path(), &[]);
            assert_eq!((again.code, files(&folder)), (0, handed_in.clone()), "request {n}, `{next}`: {again:?}");
            fs::remove_dir_all(&folder).unwrap();
        }
        n += 1;
    }
    assert!(n > 8 && files(&folder) == handed_in, "{n} requests");

    let both = made.at("both");
    let runs = std::thread::scope(|scope| [0, 1].map(|_| scope.spawn(|| made.as_a_guest(&both, &[]))).map(|run| run.join().unwrap()));
    let mut codes = runs.each_ref().map(|run| run.code);
    codes.sort();
    assert!(codes == [0, 3] && runs.iter().any(|run| run.err.contains("already, since an export of it ended there")), "{runs:?}");
    assert_eq!(files(&both), handed_in);
}

/// The change's page leads to its newest seal by a refusal; what is no seal is said to be
/// none; a line that does not say what it must ends 2. No folder is made by any.
#[test]
fn what_names_no_seal_makes_no_folder() {
    let made = Handed::new();
    made.edit("a.txt", "walls", "WALLS");
    let newest = made.seals();
    let page = made.seal.rsplit_once('.').unwrap().0;
    let folder = made.at("out");
    let draft = format!("{}.1", made.change);
    let version = made.stand.asked(|board, token| Reader::new(board, Some(token)).current(&made.project).unwrap().state.names().iter().find_map(|entry| if let Entry::File(file) = entry { file.version.clone() } else { None }).unwrap());
    let run = |args: &[&str]| made.stand.export(args);
    for (seal, code, words) in [
        (page, 3, format!("The newest is {newest}. Look at that one before you go by it: `skep change show {newest} ")),
        (&format!("{page}.7"), 3, format!("is no seal, and the page that it names is that of a change: a change can be sealed again, so a seal is named by its own address. The newest is {newest}.")),
        (&draft, 3, "so it is no seal".to_string()),
        (&version, 3, "does not say that it is a seal".to_string()),
        ("1.0.1.0.999.1", 3, "No public version stands at 1.0.1.0.999.1".to_string()),
        (made.state.as_str(), 2, "is no seal's address".to_string()),
        ("a.txt", 2, "is no seal's address".to_string()),
    ] {
        let run = run(&["--seal", seal, s(&folder)]);
        assert!(run.code == code && run.err.contains(&words), "{seal}: {run:?}");
        assert!(!folder.exists(), "{seal}");
    }
    for (args, words) in [
        (vec!["--seal", &made.seal], "a folder is required"),
        (vec![made.project.as_str(), "--seal", &made.seal], "is an address, and what is asked for is a folder"),
        (vec![made.project.as_str(), s(&folder), "--seal", &made.seal], "so the folder alone is typed"),
        (vec![s(&folder), "--seal", &made.seal, "--at", "9"], "belong to two forms of `export`"),
        (vec![s(&folder), "--seal", &made.seal, "--change", &made.change], "belong to two forms of `export`"),
    ] {
        let run = run(&args);
        assert!(run.code == 2 && run.err.contains(words), "{args:?}: {run:?}");
    }
    assert!(!folder.exists());
}
