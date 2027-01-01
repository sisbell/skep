//! What a folder is beside the project that was made of it, once a change has landed there.
//!
//! An import took the folder's files as they were, and the project has gone on since. So a
//! file that is not as the project has it is one of two things. **It is behind** where
//! nobody touched it here and a landing changed it there ([`Behind`]): an export brings the
//! newer one, and nobody's work is lost by that. **It differs** where it is neither what
//! skep last knew to stand here nor what the project has now (TREE-RECORD-1141,
//! TREE-RECORD-1628). One that is as the project has it is neither, whatever the import
//! took (TREE-RECORD-1626).
//!
//! What skep last knew to stand here is what the folder's record says, where the folder has
//! one: an export since the import may have written a later state. Where it has none, or its
//! list is lost, it is what the import took, by the list in the project's private draft. A
//! file that an export had brought to a state between the first and the newest is then one
//! that differs, since nothing here says that skep wrote it.
//!
//! **What it costs** ([`Run::beside_the_later`]). The two states, the first and the newest,
//! in one reader, which reads once what both name; and the text of each file that stands
//! here and that the two do not have at one version. A project with one state is asked
//! nothing of this.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{json, Value};
use skep_cell::Cell;

use super::ended::{shown_all, Stop};
use super::goes_on::left_out_there;
use super::staging::{Row, Took};
use super::working::{entered, kind_there};
use super::Run;
use crate::tree::export::MAX_TEXT_BYTES;
use crate::tree::home::Listed;
use crate::tree::names::{Entry as Name, File as Named, Names};
use crate::tree::plan::since::{How, Since};
use crate::tree::read::{Came, FileRead, Found};
use crate::tree::record::{self, File, Hash, Standing};
use crate::tree::source::{shown, Content, Entry, Source};

/// What became in the project of a file that is here as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Past {
    /// It has other words there, or another mode.
    Newer,
    /// It came into the project, and never stood here.
    New,
    /// It was taken out of the project.
    TakenOut,
}

impl Past {
    /// Returns its word.
    pub fn word(self) -> &'static str {
        match self {
            Past::Newer => "newer",
            Past::New => "new",
            Past::TakenOut => "taken_out",
        }
    }
}

/// A path at which a folder is behind its project, and holds no edit of anybody's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Behind {
    /// The path.
    pub path: String,
    /// What the project has there by now.
    pub is: Past,
}

impl Behind {
    pub(super) fn value(&self) -> Value {
        json!({"path": self.path, "is": self.is.word()})
    }
}

/// What a folder is beside a project that has come to a later state.
pub(super) struct Later {
    /// The state that the project's import made.
    pub before: Found,
    /// The project's newest state.
    now: Found,
    /// The paths at which it has another thing than the first state has.
    moved: BTreeSet<String>,
    /// The paths among them at which the folder is as the newest state has it.
    as_now: BTreeSet<String>,
    /// The paths at which the folder is behind it.
    pub behind: Vec<Behind>,
}

impl Later {
    /// Returns whether the project has another thing at `path` than its import put there.
    pub(super) fn has_moved(&self, path: &str) -> bool {
        self.moved.contains(path)
    }

    /// Returns the entry of the folder's record for the file at `path`, where it is as the
    /// newest state has it and the first one has it otherwise: at that state's version
    /// (TREE-RECORD-1626).
    pub(super) fn entry_as_now(&self, path: &str, source: &BTreeMap<&str, &Entry>, at: &Path) -> Option<File> {
        let here = source.get(path).filter(|_| self.as_now.contains(path))?;
        let version = if let Name::File(file) = self.now.state.names().at(path)? { file.version.clone() } else { None };
        Some(entered(path, kind_there(at, here), Hash::blake3(&Row::of(here).cell.hash), version))
    }

    /// Returns those paths that the first state does not have.
    pub(super) fn came_as_now<'l>(&'l self, took: &'l Took) -> impl Iterator<Item = &'l String> {
        self.as_now.iter().filter(|path| !took.contains_key(*path))
    }
}

/// Returns whether `here` is what `named`, whose text is `cell`, is.
fn is_as_named(here: &Entry, named: &Name, cell: Option<&Cell>) -> bool {
    match (&here.content, named) {
        (Content::Symlink { target }, Name::Symlink(symlink)) => *target == symlink.target,
        (Content::File { executable, reading, .. }, Name::File(file)) => *executable == file.executable.is_some() && cell == Some(&reading.cell),
        _ => false,
    }
}

/// Returns whether two states name one thing at a path.
fn is_the_same(one: Option<&Name>, other: Option<&Name>) -> bool {
    match (one, other) {
        (Some(Name::File(one)), Some(Name::File(other))) => one.version == other.version && one.executable.is_some() == other.executable.is_some(),
        (Some(Name::Symlink(one)), Some(Name::Symlink(other))) => one.target == other.target,
        (None, None) => true,
        _ => false,
    }
}

/// What skep last knew to stand in a folder.
struct Known<'k> {
    at: &'k Path,
    took: &'k Took,
    /// The entries of the folder's record, where it has a list of this project's.
    entries: Option<BTreeMap<&'k str, &'k File>>,
}

impl Known<'_> {
    fn of<'k>(tree: &str, standing: &'k Standing, took: &'k Took, at: &'k Path) -> Known<'k> {
        let entries = match standing {
            Standing::Record(record) if record.config.tree == tree => record.files.as_ref().map(|files| files.iter().map(|file| (file.path.as_str(), file)).collect()),
            _ => None,
        };
        Known { at, took, entries }
    }

    fn paths(&self) -> impl Iterator<Item = &str> {
        self.took.keys().map(String::as_str).chain(self.entries.iter().flat_map(|entries| entries.keys().copied()))
    }

    /// Returns whether a file of the project stood at `path`.
    fn had(&self, path: &str) -> bool {
        self.entries.as_ref().map_or_else(|| self.took.contains_key(path), |entries| entries.contains_key(path))
    }

    /// Returns whether `here` is what stood at its path. What an entry says of a change's
    /// text, of somebody's own file or of one that is not known is no word on the project's:
    /// what the import took is, then.
    fn is_as_it_stood(&self, here: &Entry) -> bool {
        let (path, row) = (here.path.as_str(), Row::of(here));
        let entry = match &self.entries {
            Some(entries) => match entries.get(path) {
                Some(entry) => Some(entry).filter(|entry| entry.change.is_none() && entry.sealed.is_none() && !entry.somebodys && !entry.unknown),
                None => return false,
            },
            None => None,
        };
        entry.map_or_else(|| self.took.get(path).is_some_and(|took| row.same(took)), |entry| entry.kind == kind_there(self.at, here) && entry.hash == Hash::blake3(&row.cell.hash))
    }
}

impl Run<'_> {
    /// Returns what the folder at `at`, read as `source`, is beside the newest state of the
    /// project `listed`, which was made of it and has come to a later one; `None` where it
    /// has not. `since` is then what differs here from both, and no more.
    ///
    /// **Cost.** As the module says.
    ///
    /// # Errors
    ///
    /// What fails of a read; [`Stop::Refused`] where a file of the project does not come
    /// whole: none of that is taken for a file that differs (SP-14).
    pub(super) fn beside_the_later(&self, listed: &Listed, standing: &Standing, took: &Took, source: &Source, at: &Path, since: &mut Since) -> Result<Option<Later>, Stop> {
        let (Some(first), Some((newest, _))) = (&listed.first, listed.came.snapshot()) else { return Ok(None) };
        let mut reader = self.reader().with_budget(self.bounds.addresses);
        let before = reader.at_address(&first.snapshot)?;
        let now = reader.at_address(newest)?;
        let (first, names) = (before.state.names(), now.state.names());
        let here: BTreeMap<&str, &Entry> = source.entries.iter().map(|entry| (entry.path.as_str(), entry)).collect();
        let cells = self.texts_of(&here, took, first, names)?;
        let known = Known::of(&listed.tree.address, standing, took, at);

        let all: BTreeSet<&str> = known.paths().chain(here.keys().copied()).chain(names.iter().map(Name::path)).collect();
        let (mut moved, mut as_now, mut behind) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
        *since = Since::default();
        for path in all {
            let (there, had) = (names.at(path), known.had(path));
            let has_moved = !is_the_same(first.at(path), there);
            if has_moved {
                moved.insert(path.to_string());
            }
            let is_behind = |is: Past| Behind { path: path.to_string(), is };
            match (here.get(path), there) {
                (Some(here), Some(named)) if is_as_named(here, named, cells.get(path)) => {
                    if has_moved {
                        as_now.insert(path.to_string());
                    }
                }
                (Some(here), _) if had && known.is_as_it_stood(here) => behind.push(is_behind(if there.is_some() { Past::Newer } else { Past::TakenOut })),
                (Some(_), None) if !had => since.new.push(path.to_string()),
                (Some(_), _) => since.changed.push((path.to_string(), How::Changed)),
                (None, None) => {}
                (None, Some(_)) => match (left_out_there(source, at, path), std::fs::symlink_metadata(at.join(path)).is_ok()) {
                    (Some(why), _) => since.left_out.push((path.to_string(), why)),
                    (None, true) => since.changed.push((path.to_string(), How::Changed)),
                    (None, false) if had => since.changed.push((path.to_string(), How::Gone)),
                    (None, false) => behind.push(is_behind(Past::New)),
                },
            }
        }
        Ok(Some(Later { before, now, moved, as_now, behind }))
    }

    /// Returns the hash and the size of each file that `now` names and that stands `here`:
    /// by what the import took, where the first state, `before`, has the same version, and
    /// else by the text itself.
    fn texts_of(&self, here: &BTreeMap<&str, &Entry>, took: &Took, before: &Names, now: &Names) -> Result<BTreeMap<String, Cell>, Stop> {
        let mut cells = BTreeMap::new();
        let mut asked: Vec<&Named> = Vec::new();
        for entry in now.iter() {
            let Name::File(file) = entry else { continue };
            if !here.get(file.path.as_str()).is_some_and(|here| matches!(here.content, Content::File { .. })) {
                continue;
            }
            match (before.at(&file.path), took.get(&file.path)) {
                (Some(Name::File(first)), Some(row)) if first.version == file.version => drop(cells.insert(file.path.clone(), row.cell.clone())),
                _ => asked.push(file),
            }
        }
        self.reader().each_file(&asked, MAX_TEXT_BYTES, |k, Came { read, .. }| -> Result<(), Stop> {
            let path = &asked[k].path;
            let cell = match read {
                FileRead::Whole(bytes) => Cell { hash: *blake3::hash(&bytes).as_bytes(), size: bytes.len() as u64 },
                FileRead::Stored { cell, .. } => cell,
                FileRead::Refused(refusal) => return Err(refusal.into()),
                FileRead::Short(_) | FileRead::Unknown(_) => return Err(Stop::refused(format!("What the project has by now at {} did not come whole, so this build cannot say what this folder is beside it. Nothing was written.", shown(path.as_bytes())))),
            };
            cells.insert(path.clone(), cell);
            Ok(())
        })?;
        Ok(cells)
    }

    /// Says at which paths the folder at `at` is behind the project `tree`, and what brings
    /// the newer files here. `follows` is whether the project follows a branch, and
    /// `owes` whether the folder's record is still to be written.
    pub(super) fn says_what_is_behind(&self, behind: &[Behind], tree: &str, at: &Path, follows: bool, owes: bool) -> Vec<String> {
        if behind.is_empty() {
            return Vec::new();
        }
        let those = |is: Past| behind.iter().filter(|behind| behind.is == is).map(|behind| behind.path.clone()).collect::<Vec<String>>();
        let line = |is: Past, what: &str| Some(those(is)).filter(|paths| !paths.is_empty()).map(|paths| format!("{what}: {}.", shown_all(&paths)));
        let mut said: Vec<String> = [
            line(Past::Newer, "Not edited here, and behind the project, which has a newer version by what has landed in it since"),
            line(Past::New, "Not here yet, and in the project by what has landed in it since"),
            line(Past::TakenOut, "Not edited here, and taken out of the project by what has landed in it since"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let line = self.answer.typed.exports(tree, at, None);
        said.push(match (follows, owes) {
            (true, _) => "No `skep export` brings that here, since git writes the files of this folder.".to_string(),
            (false, true) => format!("Once the folder has its `{}` again, `{line}` brings that here.", record::FOLDER),
            (false, false) => format!("`{line}` brings that here."),
        });
        said
    }
}
