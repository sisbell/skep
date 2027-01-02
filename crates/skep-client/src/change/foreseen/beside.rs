//! What the folder of a project holds beside a change that is about to be handed in.
//!
//! A change is what stands on the board, and never what stands in a folder alone
//! (SOURCE-CLIENT-1330). A folder can differ from it in several ways, which are told apart
//! (CHANGE-SETS-1021, CHANGE-SETS-1505):
//!
//! - *a file was edited by hand*, or taken away: it is another than what skep put there,
//!   and another than what the change makes of it. The edit is in no change;
//! - *the change went on*: what it makes of a file was never written there, since it was
//!   edited after the last `export`. What was built and tested in the folder is then
//!   not what goes out.
//!
//! One file can be both of these. And of the files that come or go:
//!
//! - *one that the change brings in* is not there, or was deleted there by hand. Where it was
//!   edited there by hand, or in the change since, it is told as an edited one is, and that it
//!   is a new one ([`Beside::new_by_hand`]), since other acts mend it;
//! - *one that the change takes out* is there still, whatever it holds;
//! - *a file is new there*, and in no change ([`new_here`]).
//!
//! A file that reads as the change makes it is neither, however it
//! came to: so an edit that was made by hand and in the change too is named nowhere.
//!
//! **It is a look.** The folder's record says what skep put at each path, by a hash, and
//! each of those files is read and held to it. Nothing is written and no lock is taken.
//! No symlink is followed, neither at the end of a path nor above it. What is new in the
//! folder is found by the walk by which an import finds what comes in (TREE-RECORD-1027,
//! TREE-RECORD-1038), so what git or the project's own patterns leave out is no part of it.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::Is;
use crate::tree::names::Names;
use crate::tree::read::Statement;
use crate::tree::record::{File, Hash, Kind};

/// What a change makes of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// Its path, from the project's root.
    pub path: String,
    /// What the change does to it.
    pub is: Is,
    /// The hash of its bytes; of one that goes, as it was.
    pub hash: Hash,
    /// Whether it may be run.
    pub executable: bool,
}

/// How a file was changed by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// Its words are others, or something else than a file stands there.
    Edited,
    /// Nothing stands there.
    TakenAway,
    /// It may be run and could not be before, or the other way round.
    Mode,
}

/// What a folder holds beside a change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Beside {
    /// The files that were changed there by hand and are not so in the change, by path: none
    /// that the change brings in or takes out.
    pub by_hand: Vec<(String, How)>,
    /// The files that the change brings in and that were edited there by hand since.
    pub new_by_hand: Vec<(String, How)>,
    /// The files that the change brings in and that are not there, each with whether it was
    /// there and was deleted by hand.
    pub lacks: Vec<(String, bool)>,
    /// The files that the change takes out and that are there still.
    pub still_has: Vec<String>,
    /// The files whose words in the change are not in the folder, and were not when skep
    /// last wrote there.
    pub behind: Vec<String>,
    /// The files that could not be read, and why.
    pub unread: Vec<(String, String)>,
}

/// What stands at a path.
enum Stands {
    Nothing,
    One(Kind, Hash),
    Other,
}

/// Looks what the folder at `root` holds beside a change that makes `made` of its files.
/// `record` is what the folder's record says of each path.
///
/// **Cost.** One read of each file that the record names.
pub fn beside(root: &Path, record: &[File], made: &[Made]) -> Beside {
    let mut beside = Beside::default();
    // Of a path that one file leaves and another takes, what is to stand there counts.
    let own = |path: &str| made.iter().filter(|made| made.path == path).max_by_key(|made| made.is);
    let gives = |made: &Made, kind: &Kind, hash: &Hash| *kind == Kind::File { executable: made.executable } && *hash == made.hash;
    for file in record {
        let stands = match look(root, &file.path) {
            Ok(stands) => stands,
            Err(e) => {
                beside.unread.push((file.path.clone(), e.to_string()));
                continue;
            }
        };
        let made = own(&file.path);
        if made.is_some_and(|made| made.is == Is::Gone) {
            continue;
        }
        if let (Stands::One(kind, hash), Some(made)) = (&stands, made) {
            if gives(made, kind, hash) {
                continue;
            }
        }
        let by_hand = changed(&stands, file).map(|how| (file.path.clone(), how));
        match (made.is_some_and(|made| made.is == Is::New), by_hand) {
            (true, Some((path, How::TakenAway))) => {
                beside.lacks.push((path, true));
                continue;
            }
            (true, by_hand) => beside.new_by_hand.extend(by_hand),
            (false, by_hand) => beside.by_hand.extend(by_hand),
        }
        beside.behind.extend(made.filter(|made| !gives(made, &file.kind, &file.hash)).map(|made| made.path.clone()));
    }
    // One that skep never wrote there.
    for made in made.iter().filter(|made| made.is != Is::Gone && !record.iter().any(|file| file.path == made.path)) {
        match look(root, &made.path) {
            Ok(Stands::One(kind, hash)) if gives(made, &kind, &hash) => {}
            Ok(Stands::Nothing) if made.is == Is::New => beside.lacks.push((made.path.clone(), false)),
            Ok(_) => beside.behind.push(made.path.clone()),
            Err(e) => beside.unread.push((made.path.clone(), e.to_string())),
        }
    }
    for gone in made.iter().filter(|made| made.is == Is::Gone && own(&made.path).is_some_and(|own| own.is == Is::Gone)) {
        match look(root, &gone.path) {
            Ok(Stands::Nothing) => {}
            Ok(_) => beside.still_has.push(gone.path.clone()),
            Err(e) => beside.unread.push((gone.path.clone(), e.to_string())),
        }
    }
    beside.by_hand.sort_by(|(one, _), (other, _)| one.cmp(other));
    beside.new_by_hand.sort_by(|(one, _), (other, _)| one.cmp(other));
    beside.lacks.sort();
    beside.still_has.sort();
    beside.behind.sort();
    beside.unread.sort();
    beside
}

/// Returns whether `file`, an entry of the folder's record, is one that some change had brought
/// in and that is no file of this one: it was let go of, or another change holds it. `names` is
/// the state with this change laid over it. To this change it is a new file.
pub fn is_new_again(file: &File, names: &Names) -> bool {
    (file.somebodys || file.change.is_some()) && names.at(&file.path).is_none()
}

/// Finds the files of the folder at `root` that an import would take and that neither the
/// project nor the change has: `names` is the state with the change laid over it, `made` what
/// the change makes of its files, and `statement` the record of that state, whose patterns
/// leave files out.
///
/// **Cost.** The walk of the folder that an import makes. No file is read.
///
/// # Errors
///
/// What keeps the folder from being listed, as a clause.
pub fn new_here(root: &Path, statement: Option<&Statement>, record: &[File], names: &Names, made: &[Made]) -> Result<Vec<Vec<u8>>, String> {
    let known: BTreeSet<&[u8]> = record.iter().filter(|file| !is_new_again(file, names)).map(|file| file.path.as_bytes()).chain(made.iter().map(|made| made.path.as_bytes())).collect();
    let there = crate::tree::import::named::listed_in(root, statement, record).map_err(|refused| refused.to_string())?;
    // No file of a project has a name that is no text.
    let has = |path: &[u8]| std::str::from_utf8(path).is_ok_and(|path| names.at(path).is_some());
    Ok(there.into_iter().filter(|path| !known.contains(path.as_slice()) && !has(path)).collect())
}

/// Returns how what stands is another than what skep put there.
fn changed(stands: &Stands, file: &File) -> Option<How> {
    match stands {
        Stands::Nothing => Some(How::TakenAway),
        Stands::Other => Some(How::Edited),
        Stands::One(kind, hash) if *hash == file.hash && matches!((kind, &file.kind), (Kind::File { .. }, Kind::File { .. })) => (*kind != file.kind).then_some(How::Mode),
        Stands::One(kind, hash) => (*hash != file.hash || *kind != file.kind).then_some(How::Edited),
    }
}

/// Reads what stands at `path` in the folder at `root`.
fn look(root: &Path, path: &str) -> io::Result<Stands> {
    let mut at = root.to_path_buf();
    let mut names = path.split('/').peekable();
    while let Some(name) = names.next() {
        at.push(name);
        let seen = match fs::symlink_metadata(&at) {
            Ok(seen) => seen,
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(Stands::Nothing),
            Err(e) => return Err(e),
        };
        if names.peek().is_some() {
            // What a symlink leads to is no folder of this one's.
            if !seen.is_dir() {
                return Ok(Stands::Nothing);
            }
        } else if seen.is_symlink() {
            let target = fs::read_link(&at)?.as_os_str().as_bytes().to_vec();
            let hash = Hash::of(&target);
            return Ok(Stands::One(Kind::Symlink { target }, hash));
        } else if seen.is_file() {
            let mut hasher = blake3::Hasher::new();
            io::copy(&mut fs::File::open(&at)?, &mut hasher)?;
            return Ok(Stands::One(Kind::File { executable: seen.permissions().mode() & 0o100 != 0 }, Hash::blake3(hasher.finalize().as_bytes())));
        }
    }
    Ok(Stands::Other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, words: &str) -> File {
        File { path: path.to_string(), document: None, version: None, at: None, change: None, sealed: None, kind: Kind::File { executable: false }, stat: None, hash: Hash::of(words.as_bytes()), somebodys: false, unknown: false }
    }

    fn made(path: &str, words: &str) -> Made {
        Made { path: path.to_string(), is: Is::Edited, hash: Hash::of(words.as_bytes()), executable: false }
    }

    /// A file that comes in or goes is told apart from an edited one, whether skep wrote it
    /// there or nobody did; and at a path that one leaves and another takes, the new one counts.
    #[test]
    fn a_file_that_comes_in_or_goes_is_held_to_the_folder_too() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (path, words) in [("new level", "new"), ("new edited", "mine"), ("new behind", "new"), ("goes", "old"), ("goes, edited", "mine"), ("both", "new")] {
            fs::write(root.join(path), words).unwrap();
        }
        let record = ["new level", "new edited", "new behind", "new deleted"].map(|path| file(path, "new")).into_iter().chain(["goes", "goes, edited", "went", "both"].map(|path| file(path, "old"))).collect::<Vec<_>>();
        let of = |is: Is, path: &str, words: &str| Made { is, ..made(path, words) };
        let all = [
            of(Is::New, "new level", "new"),
            of(Is::New, "new edited", "new"),
            of(Is::New, "new behind", "newer"),
            of(Is::New, "new deleted", "new"),
            of(Is::New, "new, never there", "new"),
            of(Is::Gone, "goes", "old"),
            of(Is::Gone, "goes, edited", "old"),
            of(Is::Gone, "went", "old"),
            of(Is::Gone, "both", "old"),
            of(Is::New, "both", "new"),
        ];
        let found = beside(root, &record, &all);
        assert_eq!(found, Beside {
            by_hand: vec![],
            new_by_hand: vec![("new edited".to_string(), How::Edited)],
            lacks: vec![("new deleted".to_string(), true), ("new, never there".to_string(), false)],
            still_has: vec!["goes".to_string(), "goes, edited".to_string()],
            behind: vec!["new behind".to_string()],
            unread: vec![],
        });
    }

    /// The two ways in which a folder differs from a change are told apart, a file can be
    /// both, and one that reads as the change makes it is neither.
    #[test]
    fn an_edit_by_hand_and_a_change_that_went_on_are_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("src")).unwrap();
        for (path, words) in [("level", "new"), ("same by hand", "new"), ("behind", "old"), ("by hand", "mine"), ("both", "mine"), ("run", "old"), ("src/untouched", "old"), ("no record", "old")] {
            fs::write(root.join(path), words).unwrap();
        }
        fs::set_permissions(root.join("run"), fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("src", root.join("a link")).unwrap();
        let link = |path: &str, target: &str| File { kind: Kind::Symlink { target: target.as_bytes().to_vec() }, ..file(path, target) };
        let record = [
            file("level", "new"),
            file("same by hand", "old"),
            file("behind", "old"),
            file("by hand", "old"),
            file("both", "old"),
            file("run", "old"),
            file("src/untouched", "old"),
            file("gone", "old"),
            link("a link", "src"),
            // The folder that it stood in has given way to a symlink.
            file("a link/untouched", "old"),
        ];
        let made = [made("level", "new"), made("same by hand", "new"), made("behind", "new"), made("both", "new"), made("no record", "new"), made("nowhere", "new")];
        let found = beside(root, &record, &made);
        let by_hand: Vec<(&str, How)> = found.by_hand.iter().map(|(path, how)| (path.as_str(), *how)).collect();
        assert_eq!(by_hand, [("a link/untouched", How::TakenAway), ("both", How::Edited), ("by hand", How::Edited), ("gone", How::TakenAway), ("run", How::Mode)]);
        assert_eq!((found.behind.as_slice(), found.unread.len()), (["behind", "both", "no record", "nowhere"].map(str::to_string).as_slice(), 0));
    }
}
