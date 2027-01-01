//! The folder that a person's keys stand in, which no import takes
//! (SOURCE-CLIENT-1788).
//!
//! That folder is mostly the home folder: named by itself, or by the folder above
//! it, a private import would send the whole of it to a board with no yes asked.
//!
//! **Whose keys.** Those of whoever imports stand in the store that the run goes
//! by, whatever it is called, and in the one of their home folder, which counts too
//! where the line names another ([`Seat::key_stores`](super::Seat::key_stores)): a
//! folder is refused where such a store stands in it, at its top or deeper, where it
//! is that store itself, and where it lies in it. Of anybody else's keys nothing
//! says where they are, so a folder is refused for a `.skep` at its top alone, where
//! that holds keys or does not open. One that lies deeper, as in a project's test
//! files, stops nothing: it is left out by its name.
//!
//! **By name.** Nothing under a folder called as one of [`NO_TREES`] comes in
//! (TREE-RECORD-1059), so a folder that is called so itself, or lies in one, is
//! refused too, whoever put it there.
//!
//! **Which folder is which, the disk says**, and not the spelling of a path: two
//! paths are of one folder where the system gives them one number, whichever
//! symlink, `..` or capital letter each is spelled with. A store that is reached by a
//! symlink stands in two places, where the symlink is and where it leads.
//!
//! **A commit** holds what git was told to keep, and comes in from a repository
//! whose root is a home folder ([`in_the_commit`]): what it holds under the name
//! `.skep` stays out, and no other file there is a key. It is refused where the
//! repository itself is a key store or lies in one, and where a file that would come
//! in stands in the person's own store.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use super::ended::{shown_all, Stop, Then};
use super::{Next, SourceAt};
use crate::store::STORE_NAME;
use crate::tree::record::{self, FOLDER, NO_TREES};
use crate::tree::source::{commit, shown, Origin, Source};
use crate::tree::typed::pattern_of;

/// What an act that the refusal names is for: nobody whose home folder it is takes it
/// for their own way on.
const THAT_CASE: &str = "That is for this case alone.";

/// What stands at a place where keys may.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Keys {
    /// No key.
    None,
    /// A key at least.
    Stand,
    /// It does not open, for this cause, so nobody can say.
    Closed(String),
}

impl Keys {
    /// Looks for keys in the folder at `store`, by the names that a key store gives
    /// them, and in its `keys`.
    fn at(store: &Path) -> Keys {
        let in_it = Keys::listed(store);
        if in_it != Keys::None { in_it } else { Keys::listed(&store.join("keys")) }
    }

    fn listed(folder: &Path) -> Keys {
        let is_a_key = |name: &[u8]| name.ends_with(b".key") || name.ends_with(b".key.tmp");
        let listed = fs::read_dir(folder).and_then(|names| names.map(|entry| Ok(entry?.file_name())).collect::<std::io::Result<Vec<_>>>());
        match listed {
            Ok(names) if names.iter().any(|name| is_a_key(name.as_encoded_bytes())) => Keys::Stand,
            Ok(_) => Keys::None,
            // A symlink that leads nowhere now may lead to a disk that is away.
            Err(e) if e.kind() == ErrorKind::NotFound && fs::symlink_metadata(folder).is_ok() => Keys::Closed("it is a symlink that leads nowhere".to_string()),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Keys::None,
            Err(e) => Keys::Closed(e.to_string()),
        }
    }
}

/// Returns whether anything of a key store stands at `store`: more than the lock that a
/// store is read under.
fn stands(store: &Path) -> bool {
    match fs::read_dir(store) {
        Ok(names) => names.into_iter().any(|entry| entry.is_err() || entry.is_ok_and(|entry| entry.file_name() != "lock" && !record::is_finders(entry.file_name().as_encoded_bytes()))),
        Err(e) => Keys::at(store) != Keys::None || !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

/// Returns which folder stands at `path`, as the system numbers it.
fn number(path: &Path) -> Option<(u64, u64)> {
    fs::metadata(path).ok().map(|seen| (seen.dev(), seen.ino()))
}

/// Returns the two places of `store`: where it is named, a symlink there not
/// followed, and where it is.
fn places(store: &Path) -> [Option<PathBuf>; 2] {
    let whole = std::path::absolute(store).unwrap_or_else(|_| store.to_path_buf());
    let named = whole.parent().zip(whole.file_name()).map(|(above, name)| fs::canonicalize(above).unwrap_or_else(|_| above.to_path_buf()).join(name));
    [named, fs::canonicalize(&whole).ok()]
}

/// Returns the path of `store` from the folder at `at`, by each of its places that lies
/// in that folder.
fn beneath(at: &Path, store: &Path) -> Vec<PathBuf> {
    let Some(own) = number(at) else { return Vec::new() };
    let from = |place: PathBuf| {
        let above = place.ancestors().skip(1).find(|above| number(above) == Some(own))?;
        place.strip_prefix(above).ok().map(Path::to_path_buf)
    };
    let mut found: Vec<PathBuf> = places(store).into_iter().flatten().filter_map(from).collect();
    found.dedup();
    found
}

fn told(path: &Path) -> String {
    shown(path.as_os_str().as_encoded_bytes())
}

/// Refuses `source` where a person's keys stand in it, or it in what holds them;
/// `stores` are the places where those of whoever imports are kept. Nothing was asked
/// of a board by then.
///
/// # Errors
///
/// [`Stop::Refused`]. A source that is no folder, or no repository, is none of this
/// check's to tell of.
pub(super) fn kept_from(source: &SourceAt, stores: &[PathBuf]) -> Result<(), Stop> {
    let (at, a_folder) = match source {
        SourceAt::Folder(folder) => (fs::canonicalize(folder), true),
        SourceAt::Commit { folder, .. } => (commit::root_of(folder).map_err(|_| ErrorKind::NotFound.into()).and_then(fs::canonicalize), false),
    };
    let Ok(at) = at else { return Ok(()) };
    let refused = |said: Vec<String>| Err(Stop::Refused { said, then: Then::Nothing });
    let here = told(&at);
    let what = if a_folder { "folder" } else { "repository" };
    let stores = || stores.iter().filter(|store| stands(store));
    let above: Vec<(u64, u64)> = at.ancestors().filter_map(number).collect();
    for store in stores() {
        let Some(own) = number(store) else { continue };
        let is_named = told(&fs::canonicalize(store).unwrap_or_else(|_| store.clone()));
        match above.iter().position(|above| *above == own) {
            Some(0) => {
                return refused(vec![
                    format!("{here} is your key store itself, the folder that your keys stand in, and nothing that stands in a key store comes in."),
                    format!("Where this {what} is itself the project, have the key store stand elsewhere: move what is of it here, `keys`, `bindings` and `lock`, into a folder outside this one, and name that folder by `--dir`. {THAT_CASE}"),
                ])
            }
            Some(_) => {
                return refused(vec![
                    format!("{here} lies in {is_named}, your key store, the folder that your keys stand in, and nothing that stands in a key store comes in."),
                    format!("Where this {what} is itself the project, move it to a place outside the key store. {THAT_CASE}"),
                ])
            }
            None => {}
        }
    }
    by_its_name(&at, what)?;
    if !a_folder {
        return Ok(());
    }
    const BENEATH: &str = "A folder beneath this one can be imported, where it holds none.";
    for store in stores() {
        if let Some(path) = beneath(&at, store).first() {
            let place = at.join(path);
            let stands = match Keys::at(store) {
                Keys::Stand => format!("Your keys stand in {here}, in your key store {}, and no import takes a folder that a person's keys stand in.", told(&place)),
                Keys::None => format!("Your key store stands in {here}, at {}: no key stands in it now, but it is where yours are kept, and no import takes a folder that one stands in.", told(&place)),
                Keys::Closed(why) => format!("Your key store stands in {here}, at {}, and does not open now ({why}), and no import takes a folder that a person's keys stand in.", told(&place)),
            };
            return refused(vec![
                format!("{stands} {BENEATH}"),
                format!("Where this folder is itself the project, as in a container whose home folder it is, have the key store stand elsewhere: move {} to a place outside this folder, and name that place by `--dir`. {THAT_CASE}", told(&place)),
            ]);
        }
    }
    let theirs = at.join(STORE_NAME);
    let why = match Keys::at(&theirs) {
        Keys::None => return Ok(()),
        Keys::Stand => format!("A person's keys stand in {here}, in its `{STORE_NAME}`, and no import takes a folder that a person's keys stand in."),
        Keys::Closed(why) => format!("The `{STORE_NAME}` in {here} does not open ({why}), so whether a person's keys stand in it is not known, and no import takes a folder that they stand in."),
    };
    refused(vec![format!("{why} {BENEATH}"), format!("Where this folder is itself the project, move that `{STORE_NAME}` to a place outside it. {THAT_CASE}")])
}

/// Returns the key store among `stores` that the file at `file` lies in, as the system
/// numbers the folders: nothing of one comes in, whatever it is called.
pub(super) fn store_around(file: &Path, stores: &[PathBuf]) -> Option<PathBuf> {
    let above: Vec<(u64, u64)> = file.ancestors().skip(1).filter_map(number).collect();
    stores.iter().find(|store| number(store).is_some_and(|own| above.contains(&own))).cloned()
}

/// Refuses what is called as one of [`NO_TREES`], or lies in a folder that is: nothing
/// there comes in, whatever is named.
fn by_its_name(at: &Path, what: &str) -> Result<(), Stop> {
    let named = |part: Component<'_>| NO_TREES.into_iter().find(|name| part.as_os_str() == *name);
    let Some((depth, name)) = at.components().rev().enumerate().find_map(|(depth, part)| Some((depth, named(part)?))) else { return Ok(()) };
    let here = told(at);
    let which = if depth == 0 { format!("{here} is a folder called `{name}`") } else { format!("{here} lies in a folder called `{name}`") };
    let is = if name == FOLDER { "what skep itself keeps in a project's folder stands in one of that name" } else { "a person's keys stand in one of that name" };
    let holds = match Keys::at(at) {
        Keys::None => String::new(),
        Keys::Stand => " A person's keys stand in this one.".to_string(),
        Keys::Closed(why) => format!(" This one does not open ({why})."),
    };
    let way = if depth == 0 { "give it another name".to_string() } else { format!("move it out of that `{name}`") };
    Err(Stop::Refused { said: vec![format!("{which}, and nothing under such a name comes in: {is}.{holds}"), format!("Where this {what} is itself the project, {way}. {THAT_CASE}")], then: Then::Nothing })
}

/// Refuses a commit of which a file would come in that stands in the person's own key
/// store, as it lies in the repository.
///
/// # Errors
///
/// [`Stop::Refused`], which names those files, and whose next line leaves them out.
pub(super) fn in_the_commit(source: &Source, stores: &[PathBuf]) -> Result<(), Stop> {
    let Origin::Commit(read) = &source.origin else { return Ok(()) };
    for store in stores.iter().filter(|store| stands(store)) {
        for path in beneath(&read.root, store) {
            let folder = path.as_os_str().as_encoded_bytes();
            // Where the disk takes capitals for small letters, git may have either.
            let in_it = |file: &str| file.as_bytes().get(..folder.len()).is_some_and(|start| start.eq_ignore_ascii_case(folder)) && file.as_bytes().get(folder.len()) == Some(&b'/');
            let files: Vec<&String> = source.entries.iter().map(|entry| &entry.path).filter(|file| in_it(file)).collect();
            let Some(first) = files.first() else { continue };
            let spelled = &first.as_bytes()[..folder.len()];
            return Err(Stop::Refused {
                said: vec![
                    format!("Commit {} holds files of your key store, {}, and no import takes one: {}.", read.commit, told(&read.root.join(&path)), shown_all(files.iter().copied())),
                    "The next line leaves that folder out. Whoever has this commit has those files already: where one of them is a key that still opens an account, retire it.".to_string(),
                ],
                then: Then::Next(Next::Without(vec![pattern_of(spelled, true)])),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store is found by the folder that it is, and not by how a path spells it: through
    /// a symlink, by a `..`, and at both places of one that is a symlink itself.
    #[test]
    fn a_store_is_found_wherever_a_path_leads_to_it() {
        let dir = tempfile::tempdir().expect("a folder");
        let top = fs::canonicalize(dir.path()).expect("it resolves");
        for folder in ["home/proj", "far/store/keys"] {
            fs::create_dir_all(top.join(folder)).expect("it is made");
        }
        std::os::unix::fs::symlink(top.join("far/store"), top.join("home/.skep")).expect("a symlink");
        std::os::unix::fs::symlink(top.join("home"), top.join("to-home")).expect("a symlink");
        let store = top.join("to-home/proj/../.skep");
        let of = |at: &str| beneath(&top.join(at), &store);
        assert_eq!(of("home"), [Path::new(".skep")]);
        assert_eq!(of("to-home"), [Path::new(".skep")]);
        assert_eq!(of("far"), [Path::new("store")]);
        assert_eq!(of(""), [Path::new("home/.skep"), Path::new("far/store")]);
        assert!(of("home/proj").is_empty() && of("far/store").is_empty());
    }

    /// What is no key store stops nothing: a folder with a lock in it alone, and one that
    /// holds nothing, as where a line names a store that is still to be made.
    #[test]
    fn a_store_with_nothing_in_it_is_none() {
        let dir = tempfile::tempdir().expect("a folder");
        let store = dir.path().join("store");
        assert!(!stands(&store));
        fs::create_dir(&store).expect("it is made");
        fs::write(store.join("lock"), "").expect("it is written");
        assert!(!stands(&store));
        fs::write(store.join("bindings"), "").expect("it is written");
        assert!(stands(&store));
        assert_eq!(Keys::at(&store), Keys::None);
        fs::create_dir(store.join("keys")).expect("it is made");
        fs::write(store.join("keys/ab.key"), "").expect("it is written");
        assert_eq!(Keys::at(&store), Keys::Stand);
        std::os::unix::fs::symlink(dir.path().join("away"), dir.path().join("link")).expect("a symlink");
        assert!(stands(&dir.path().join("link")) && matches!(Keys::at(&dir.path().join("link")), Keys::Closed(_)));
    }
}
