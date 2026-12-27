//! A git commit, read by its committed objects.
//!
//! The commit comes in whole and as git stores it, from whichever folder of
//! its repository is named, a bare one among them (TREE-RECORD-1003,
//! TREE-RECORD-1004, TREE-RECORD-1007). Nothing of a working tree is read and
//! no ignore file is gone by: where the tree holds a `.skepignore` the answer
//! says so, since a person who wrote one may think it was read
//! (TREE-RECORD-1008).
//!
//! The paths are git's listing, ended by NUL and never quoted, and each object
//! is asked for by the id that listing gives and never by a name. Its id is
//! worked out again from the bytes that came. An object past [`HELD`] is read
//! as a stream, so a long file is held no more than a short one is; an object
//! the repository lacks refuses, and is not fetched (TREE-RECORD-1099).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use skep_git::{Answer, Kind, Repository};

use super::class::{Format, LeftOut, Reading, Rule, TargetFault, Why, blob_id};
use super::ignore::{Name, folders_above};
use super::{Content, Entry, Git, Origin, Place, Refused, Source, place};
use crate::leak_gate::kinds::holds_keys_by_name;
use crate::leak_gate::{Own, NO_SECRETS};
use crate::tree::state::name_form;

/// The most bytes of one object that are held at a time.
pub const HELD: u64 = 8 << 20;

/// The name of a folder that holds what skep itself puts in a project
/// (TREE-RECORD-1059).
pub(super) const SKEPS_FOLDER: &[u8] = b".skep";

/// A commit, as a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    /// The root of the repository it was read from: its working tree's, or
    /// the git directory where it has none.
    pub root: PathBuf,
    /// The commit's full id.
    pub commit: String,
    /// The full name of the ref the revision came through, where it is one a
    /// later act may follow: a branch's, and none for a tag, an id, an
    /// expression or a HEAD on no branch (TREE-RECORD-1736).
    pub reference: Option<Vec<u8>>,
    /// The version of the git that read it, where it says one that reads.
    pub git_version: Option<String>,
    /// Whether its tree holds a `.skepignore`, which was not read.
    pub skepignore: bool,
}

/// Reads the commit `revision` names in the repository that `folder` stands
/// in, by `rule`.
///
/// Each path left out is told by itself, but what stands under a `.skep`
/// folder, which is told as that folder.
///
/// # Errors
///
/// - Those of [`place`], and [`Refused::NoRepository`] where none is found.
/// - [`Refused::NoCommit`] where `revision` names no commit.
/// - [`Refused::MayFetch`] in a partial clone under an older git.
/// - [`Refused::Git`] where git fails.
/// - [`Refused::Unread`] where the repository lacks objects, each named by
///   its path.
pub fn read(folder: &Path, revision: &str, rule: &Rule) -> Result<Source, Refused> {
    read_beside(folder, revision, rule, NO_SECRETS.beside(None))
}

/// Reads the commit as [`read`] does, its files compared with `own`, the
/// secrets that the person's own client holds.
///
/// # Errors
///
/// [`read`]'s.
pub fn read_beside(folder: &Path, revision: &str, rule: &Rule, own: Own<'_>) -> Result<Source, Refused> {
    read_within(folder, revision, rule, own, b"")
}

/// Reads what the commit holds at `within`, one file or all beneath a folder,
/// by its path from the repository's root; the whole of it where that is empty.
///
/// # Errors
///
/// [`read`]'s. A path that the commit does not hold gives no entry.
pub(in crate::tree) fn read_within(folder: &Path, revision: &str, rule: &Rule, own: Own<'_>, within: &[u8]) -> Result<Source, Refused> {
    let (real, found, root, format) = match place(folder)? {
        Place::Plain { real } => return Err(Refused::NoRepository { path: real }),
        Place::WorkTree { real, found, root, format, .. } | Place::GitDirectory { real, found, root, format } => (real, found, root, format),
    };
    let git = Git { repository: Repository::at(real), found };
    let git_version = git.version()?;
    git.held_whole(git_version.as_deref())?;
    let commit = id_of(&git, revision)?;
    let reference = git.reference(revision)?;
    let listing = git.repository.listing(&commit).map_err(|failure| git.refusal(failure))?;
    let skepignore = listing.iter().any(|entry| entry.path.rsplit(|b| *b == b'/').next() == Some(Name::Skepignore.as_str().as_bytes()));

    let mut left_out: BTreeMap<Vec<u8>, LeftOut> = BTreeMap::new();
    let mut leave = |path: Vec<u8>, folder: bool, why: Why| {
        left_out.insert(path.clone(), LeftOut { path, folder, why });
    };
    // A symlink's target is judged ahead of the patterns, so it is read
    // whether one takes it or not.
    let mut asked: Vec<(skep_git::Entry, Option<Why>)> = Vec::new();
    let lies_within = |path: &[u8]| within.is_empty() || path.strip_prefix(within).is_some_and(|rest| rest.is_empty() || rest[0] == b'/');
    for entry in listing.into_iter().filter(|entry| lies_within(&entry.path)) {
        if let Some(skeps) = skeps_folder(&entry.path) {
            leave(skeps.to_vec(), true, Why::Skeps);
        } else if let Err(fault) = name_form(&entry.path, is_symlink(&entry)) {
            leave(entry.path, false, Why::Name(fault));
        } else if entry.kind != Kind::Blob {
            leave(entry.path, false, Why::Gitlink);
        } else {
            match excluded(rule, &entry.path) {
                Some(why) if !is_symlink(&entry) => leave(entry.path, false, why),
                excluded => asked.push((entry, excluded)),
            }
        }
    }

    let mut entries = Vec::new();
    let mut unread = Vec::new();
    let ids: Vec<String> = asked.iter().map(|(entry, _)| entry.id.clone()).collect();
    let mut answers = git.repository.objects(ids, HELD).map_err(|failure| git.refusal(failure))?;
    for ((entry, excluded), answer) in asked.into_iter().zip(answers.by_ref()) {
        let content = match content_of(&git, &entry, answer.map_err(|failure| git.refusal(failure))?, rule, format, own)? {
            Ok(content) => content,
            Err(why @ Why::Target(_)) => {
                leave(entry.path, false, why);
                continue;
            }
            Err(why) => {
                leave(entry.path, false, excluded.unwrap_or(why));
                continue;
            }
        };
        match (excluded, content) {
            (Some(why), _) => leave(entry.path, false, why),
            (None, Some(content)) => entries.push(Entry { path: String::from_utf8_lossy(&entry.path).into_owned(), id: entry.id, content, seen: None }),
            (None, None) => unread.push((entry.path, format!("the repository holds no object {}", entry.id))),
        }
    }
    // Git may fail once the last object is answered, and this is its word.
    if let Some(Err(failure)) = answers.next() {
        return Err(git.refusal(failure));
    }
    if !unread.is_empty() {
        return Err(Refused::Unread { paths: unread });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let origin = Origin::Commit(Committed { root, commit, reference, git_version, skepignore });
    Ok(Source { entries, left_out: left_out.into_values().collect(), format, origin })
}

/// Returns the full id of the commit `revision` names in the repository that
/// `folder` stands in, and reads none of it.
///
/// # Errors
///
/// Those of [`place`], [`Refused::NoRepository`], [`Refused::NoCommit`] and
/// [`Refused::Git`].
pub fn named(folder: &Path, revision: &str) -> Result<String, Refused> {
    match place(folder)? {
        Place::Plain { real } => Err(Refused::NoRepository { path: real }),
        Place::WorkTree { real, found, .. } | Place::GitDirectory { real, found, .. } => id_of(&Git { repository: Repository::at(real), found }, revision),
    }
}

fn id_of(git: &Git, revision: &str) -> Result<String, Refused> {
    match git.run(["rev-parse", "--verify", "--end-of-options", &format!("{revision}^{{commit}}")]) {
        Ok(id) => Ok(String::from_utf8_lossy(&id).trim().to_string()),
        Err(Refused::Git { failure: skep_git::Error::Failed { said, .. }, .. }) => Err(Refused::NoCommit { revision: revision.to_string(), said }),
        Err(refused) => Err(refused),
    }
}

/// Returns what `entry` is by git's `answer`: why it is left out, or its
/// content, which is `None` where the repository lacks it.
fn content_of(git: &Git, entry: &skep_git::Entry, answer: Answer, rule: &Rule, format: Format, own: Own<'_>) -> Result<Result<Option<Content>, Why>, Refused> {
    if is_symlink(entry) {
        let target = match answer {
            Answer::Missing { .. } => return Ok(Ok(None)),
            Answer::TooLong { .. } => return Ok(Err(Why::Target(TargetFault::Long))),
            Answer::Object(object) => object.bytes,
        };
        return Ok(match TargetFault::of(&target) {
            Some(fault) => Err(Why::Target(fault)),
            None => {
                held_to(entry, &blob_id(format, &target))?;
                Ok(Some(Content::Symlink { target }))
            }
        });
    }
    let by_byte = rule.per_byte().contains(&entry.path);
    let reading = match answer {
        Answer::Missing { .. } => return Ok(Ok(None)),
        Answer::TooLong { size, .. } => streamed(git, entry, size, format, by_byte, own)?,
        Answer::Object(object) => {
            let size = object.bytes.len() as u64;
            Reading::of(&object.bytes[..], size, format, by_byte, own, holds_keys_by_name(&entry.path, false)).ok().flatten()
        }
    };
    let Some(reading) = reading else {
        return Err(unread(entry, "git answered fewer bytes than it stated"));
    };
    held_to(entry, &reading.id)?;
    Ok(rule.upload(&entry.path, &reading).map(|upload| Some(Content::File { executable: entry.mode & 0o100 != 0, upload, reading })))
}

/// Reads an object of `size` bytes as git writes it, holding a buffer of it.
fn streamed(git: &Git, entry: &skep_git::Entry, size: u64, format: Format, by_byte: bool, own: Own<'_>) -> Result<Option<Reading>, Refused> {
    let command = format!("git cat-file blob {}", entry.id);
    let failed = |said: String| git.refusal(skep_git::Error::Failed { command: command.clone(), said });
    let mut child = git.repository.git().args(["cat-file", "blob", &entry.id]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| failed(e.to_string()))?;
    let reading = child.stdout.take().map(|bytes| Reading::of(bytes, size, format, by_byte, own, holds_keys_by_name(&entry.path, false)));
    // The reader's end is dropped by now, so a git that still writes ends.
    let ended = child.wait().map_err(|e| failed(e.to_string()))?;
    match reading {
        Some(Ok(reading)) if ended.success() => Ok(reading),
        Some(Err(e)) => Err(failed(e.to_string())),
        _ => Err(failed(ended.to_string())),
    }
}

/// Refuses bytes whose own id is not the one the listing gave.
fn held_to(entry: &skep_git::Entry, id: &str) -> Result<(), Refused> {
    if entry.id == id { Ok(()) } else { Err(unread(entry, &format!("git answered other bytes for {}", entry.id))) }
}

/// Returns the refusal over one entry that did not read.
fn unread(entry: &skep_git::Entry, said: &str) -> Refused {
    Refused::Unread { paths: vec![(entry.path.clone(), said.to_string())] }
}

/// Returns whether git lists `entry` as a symlink.
fn is_symlink(entry: &skep_git::Entry) -> bool {
    entry.mode == 0o120_000
}

/// Returns the topmost folder named `.skep` that `path` stands under.
pub(super) fn skeps_folder(path: &[u8]) -> Option<&[u8]> {
    let named = |folder: &&[u8]| folder.rsplit(|b| *b == b'/').next() == Some(SKEPS_FOLDER);
    folders_above(path).filter(named).last()
}

/// Returns the `--exclude` pattern that leaves `path` out, or a folder above
/// it, the topmost first.
fn excluded(rule: &Rule, path: &[u8]) -> Option<Why> {
    let mut above: Vec<&[u8]> = folders_above(path).filter(|folder| !folder.is_empty()).collect();
    above.reverse();
    above.into_iter().find_map(|folder| rule.excludes(folder, true)).or_else(|| rule.excludes(path, false))
}
