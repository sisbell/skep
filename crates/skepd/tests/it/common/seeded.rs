//! A fresh board, its registry seeded already, for the suites that start a
//! daemon.
//!
//! A daemon started over an empty directory writes the link-type registry,
//! one commit a type and a disk sync a commit. That is most of what a short
//! test took, and nearly every test over a daemon paid it. [`lay`] puts a
//! copy of such a board there instead, made by this very build, so the start
//! reads it back and writes nothing. The suites whose subject is the birth of
//! a board, the seed or the start call for no copy and make their own.
//!
//! A suite that begins with more than that, a board that is claimed say, has
//! it made once in the same way: [`lay_made_by`] names the test that makes it.
//!
//! **Whose board it is.** The daemon that writes it runs in a process of its
//! own, this test binary's, so nothing it does at the start (a line, a hold
//! that a test has armed) is met by the test that asked. It is kept beside the
//! binary, under a name that says which build of it wrote it: another build
//! makes its own.
//!
//! **What two copies share.** Every byte, so the head of a claimed one and its
//! board term too. A test that sets two boards against each other makes one of
//! them itself.
//!
//! **How old it may be.** The daemon counts an hour from a board's first
//! commit and from its last head, and writes a record once it has passed. So
//! a copy is taken for [`GOOD_FOR`] alone, which leaves a test the rest of the
//! hour, as a board of its own does.
//!
//! The suites of the other crates that start a daemon take this file by its
//! path.

// Each suite that takes this file uses a part of it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, io};

use skepd::{embed, AuthOptions, MediaOptions, Skepd, DEFAULT_WORKERS};

/// How long after it was made a board is copied.
const GOOD_FOR: Duration = Duration::from_secs(10 * 60);

/// How long after it was made nobody can still be copying it.
const GONE_AFTER: Duration = Duration::from_secs(40 * 60);

/// What the name of a board that is still being made begins with.
const MAKING: &str = "making-";

/// What the name of one that is made in memory begins with, before that.
const IN_MEMORY: &str = "skep-seeded-";

/// Names the directory to the process that is to make a board there.
const MAKE_AT: &str = "SKEP_TEST_MAKE_A_SEEDED_BOARD_AT";

/// Lays a fresh board, seeded, at `dir`, where nothing stands there yet.
///
/// A directory that holds anything is a board of the caller's and is left as
/// it is.
///
/// # Panics
///
/// Panics where the board cannot be made or copied.
pub fn lay(dir: &Path) {
    let (_, module) = module_path!().split_once("::").expect("a module of a crate");
    lay_made_by(&format!("{module}::a_board_that_was_laid_is_started_as_it_stands"), dir);
}

/// Lays at `dir` a copy of what `test`, a test of this binary by its whole
/// name, makes in the directory that [`made_at`] answers it.
///
/// A directory that holds anything is left as it is.
///
/// # Panics
///
/// Panics where `test` fails or makes nothing, or what it made cannot be
/// copied.
pub fn lay_made_by(test: &str, dir: &Path) {
    if fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()) {
        return;
    }
    let kept = kept(test);
    let from = newest(&kept).unwrap_or_else(|| {
        // Tests of one binary begin side by side: one of them has it made, and
        // the others wait for it and copy it.
        fs::create_dir_all(&kept).unwrap_or_else(|e| panic!("{}: {e}", kept.display()));
        let one = fs::File::create(kept.join("lock")).and_then(|lock| lock.lock().map(|()| lock)).unwrap_or_else(|e| panic!("{}: {e}", kept.display()));
        let from = newest(&kept).unwrap_or_else(|| make(test, &kept));
        drop(one);
        from
    });
    copy(&from, dir).unwrap_or_else(|e| panic!("{} copied to {}: {e}", from.display(), dir.display()));
}

/// Where a test that [`lay_made_by`] started is to make its board, a directory
/// that does not stand yet; `None` in every other run of it.
pub fn made_at() -> Option<PathBuf> {
    std::env::var_os(MAKE_AT).map(PathBuf::from)
}

/// The origin a laid store claimed its board at, in a file of this name beside
/// the two.
const CLAIMED_AT: &str = "claimed-at";

/// Notes in `dir`, which holds a board that `store` claimed at `origin`, where
/// that was: a copy of the board is served at another port.
pub fn note_where_it_was_claimed(dir: &Path, origin: &str) {
    fs::write(dir.join(CLAIMED_AT), origin).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
}

/// Has what was laid with its board in `dir`, the `store` that claimed it and the
/// claim's `anchors`, say that this was at `origin`, where the board is served now.
///
/// # Panics
///
/// Panics where the store's bindings do not name the origin noted there, or no
/// anchor does.
pub fn claimed_at(dir: &Path, store: &Path, anchors: &Path, origin: &str) {
    let was = fs::read_to_string(dir.join(CLAIMED_AT)).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let says_so = |at: &Path| {
        let said = fs::read_to_string(at).unwrap_or_else(|e| panic!("{}: {e}", at.display()));
        assert!(said.contains(&was), "{} names where the claim was made", at.display());
        fs::write(at, said.replace(&was, origin)).unwrap_or_else(|e| panic!("{}: {e}", at.display()));
    };
    says_so(&store.join("bindings"));
    let within = |dir: &Path| -> Vec<PathBuf> { fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())).map(|entry| entry.expect("an entry").path()).collect() };
    let files: Vec<PathBuf> = within(anchors).iter().flat_map(|folder| within(folder)).collect();
    assert_eq!(files.len(), 2, "the claim's two anchors: {files:?}");
    files.iter().for_each(|file| says_so(file));
}

/// Where this build keeps the boards that `test` made.
fn kept(test: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("this binary's path");
    let about = fs::metadata(&exe).expect("this binary");
    let built = about.modified().ok().and_then(|at| at.duration_since(UNIX_EPOCH).ok()).map_or(0, |at| at.as_nanos());
    let name = exe.file_name().expect("its name").to_string_lossy().into_owned();
    exe.with_file_name("seeded-boards").join(format!("{name}-{built:x}-{:x}", about.len())).join(test.replace("::", "."))
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("a clock past 1970")
}

/// When the board of this name was begun: its name is that time, and one in the
/// making says that it is.
fn begun_at(name: &str) -> Option<Duration> {
    name.trim_start_matches(MAKING).split('-').next()?.parse().ok().map(Duration::from_millis)
}

/// The newest board kept, where it is young enough; each that nobody can be
/// copying any more is removed.
fn newest(kept: &Path) -> Option<PathBuf> {
    let mut boards: Vec<(Duration, PathBuf)> = Vec::new();
    for entry in fs::read_dir(kept).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(age) = begun_at(&name).map(|at| now().saturating_sub(at)) else { continue };
        if age > GONE_AFTER {
            // Another test may be removing it too.
            let _ = fs::remove_dir_all(entry.path());
        } else if age < GOOD_FOR && !name.starts_with(MAKING) {
            boards.push((age, entry.path()));
        }
    }
    boards.into_iter().min().map(|(_, path)| path)
}

/// Has `test` make a board in a process of its own, and keeps it under the time
/// it was begun at.
fn make(test: &str, kept: &Path) -> PathBuf {
    remove_what_older_builds_kept();
    let begun = now().as_millis();
    // Made in memory where the system has a folder there: each commit of the seed
    // waits for the disk, and behind other work that is the better part of a
    // minute. The directory itself a daemon makes, for its owner alone.
    let name = format!("{MAKING}{begun}-{}", std::process::id());
    let memory = Path::new("/dev/shm");
    let at = if memory.is_dir() { memory.join(format!("{IN_MEMORY}{name}")) } else { kept.join(&name) };
    // One that a killed process left there is nobody's by now.
    for left in fs::read_dir(memory).into_iter().flatten().flatten() {
        let age = left.file_name().to_string_lossy().strip_prefix(IN_MEMORY).and_then(begun_at).map(|at| now().saturating_sub(at));
        if age.is_some_and(|age| age > GONE_AFTER) {
            let _ = fs::remove_dir_all(left.path());
        }
    }
    let made = Command::new(std::env::current_exe().expect("this binary's path")).args(["--exact", test]).env(MAKE_AT, &at).stdin(Stdio::null()).output().expect("this binary runs");
    let stands = fs::read_dir(&at).is_ok_and(|mut entries| entries.next().is_some());
    assert!(made.status.success() && stands, "{test} made no board at {}: {}{}", at.display(), String::from_utf8_lossy(&made.stdout), String::from_utf8_lossy(&made.stderr));
    let board = kept.join(begun.to_string());
    let whole = kept.join(&name);
    let moved = if at == whole { Ok(()) } else { copy(&at, &whole).and_then(|()| fs::remove_dir_all(&at)) };
    moved.and_then(|()| fs::rename(&whole, &board)).unwrap_or_else(|e| panic!("{} kept as {}: {e}", at.display(), board.display()));
    board
}

/// Removes what earlier builds of this binary kept.
///
/// They stood at the same path, so no test of theirs starts any more; one
/// still at work has as long to end as a copy has.
fn remove_what_older_builds_kept() {
    let ours = kept("");
    let name = std::env::current_exe().ok().and_then(|exe| Some(format!("{}-", exe.file_name()?.to_str()?))).expect("this binary's name");
    let builds = ours.parent().expect("the folder of every build");
    for build in fs::read_dir(builds).into_iter().flatten().flatten() {
        let is_older = build.file_name().to_string_lossy().starts_with(&name) && !ours.starts_with(build.path());
        let unused = build.metadata().and_then(|about| about.modified()).is_ok_and(|at| at.elapsed().is_ok_and(|age| age > GONE_AFTER));
        if is_older && unused {
            let _ = fs::remove_dir_all(build.path());
        }
    }
}

/// Copies the folder `from` to `to` with all that it holds, each with its mode; a
/// `to` that stands already keeps its own.
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    if !to.is_dir() {
        fs::create_dir_all(to)?;
        fs::set_permissions(to, fs::metadata(from)?.permissions())?;
    }
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let at = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy(&entry.path(), &at)?;
        } else {
            fs::copy(entry.path(), &at)?;
        }
    }
    Ok(())
}

/// A daemon started over an empty directory.
fn start(dir: &Path) -> Skepd {
    embed(dir, 0, |_| AuthOptions::default(), MediaOptions::default(), DEFAULT_WORKERS).unwrap_or_else(|e| panic!("daemon start at {}: {e}", dir.display()))
}

/// A board that [`lay`] laid is started as it stands: the daemon finds every
/// type of the registry there, and writes nothing.
///
/// It is also the test that makes the board.
#[test]
fn a_board_that_was_laid_is_started_as_it_stands() {
    if let Some(at) = made_at() {
        start(&at).shutdown();
        return;
    }
    let dir = std::env::temp_dir().join(format!("skep-seeded-boards-{}", std::process::id()));
    let (laid, fresh) = (dir.join("laid"), dir.join("fresh"));
    lay(&laid);
    let positions = [&laid, &fresh].map(|at| {
        let sd = start(at);
        let position = sd.daemon().log_position().0;
        sd.shutdown();
        position
    });
    fs::remove_dir_all(&dir).expect("this test's own folder");
    assert!(positions[0] > 1, "the premise: a board is seeded: {positions:?}");
    assert_eq!(positions[0], positions[1], "a laid board stands where a daemon leaves one that it makes");
}
