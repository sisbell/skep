//! The states of the tree as git has to hold them.
//!
//! What the commit of a state holds (TREE-RECORD-2052) is each file of the state, by the id
//! that git gives its bytes, and beside them what was left out of that state: of one that
//! was brought in from a commit what the import's rule leaves out of that commit, and of a
//! landing's what was left out of the state beneath, but where the landing's has a file
//! there or in its way. It is made from the board and from those commits alone.
//!
//! A version never changes, so each is read once in a run.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::rc::Rc;

use super::repo::{Paths, Repo, Scratch};
use super::{No, Stop};
use crate::media::fetch::FetchFault;
use crate::media::MAX_FILE_BYTES;
use crate::tree::known::sha256;
use crate::tree::landed::{FileNow, Landed, Misread};
use crate::tree::names::{Entry, File};
use crate::tree::read::{Act, Came, FileRead, Found, Reader, Refusal, Statement};
use crate::tree::source::class::{blob_id, Rule};
use crate::tree::source::{commit, shown};

/// A state of the tree, and what its record says.
pub(super) struct State {
    pub(super) snapshot: String,
    pub(super) at: u64,
    /// What its record states: `None` where it names no record, else the statement as it
    /// reads or why it does not.
    said: Option<Result<Statement, String>>,
    /// The statement's bytes, as the board stores them.
    pub(super) stored: Option<Vec<u8>>,
}

impl State {
    /// Returns the SHA-256 of the statement of its record.
    pub(super) fn hash(&self) -> Option<[u8; 32]> {
        self.stored.as_deref().map(sha256)
    }

    fn act(&self) -> Option<&Act> {
        self.said.as_ref()?.as_ref().ok()?.act.as_ref()
    }

    /// Returns the commit that the whole state was brought in from, where one was.
    pub(super) fn commit(&self) -> Option<&str> {
        let statement = self.said.as_ref()?.as_ref().ok()?;
        statement.commit.as_deref().filter(|_| matches!(statement.act, Some(Act::FirstImport | Act::Commit | Act::Reimport)))
    }

    pub(super) fn is_a_landings(&self) -> bool {
        self.act() == Some(&Act::Landing)
    }
}

/// Why no commit can be made of a state, for good (TREE-RECORD-2047).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Cannot(pub(super) String);

/// A file's bytes, by git's id of them and by their SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    id: String,
    sha256: [u8; 32],
}

/// What the commit of a state has to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Expected {
    /// Every path of it.
    pub(super) paths: Paths,
    /// Each left-out entry that gave way to a file of this very state.
    pub(super) gave_way: Vec<Vec<u8>>,
    /// The id of its tree.
    pub(super) tree: String,
}

pub(super) struct States<'r, 'b> {
    pub(super) reader: &'r mut Reader<'b>,
    pub(super) all: Vec<State>,
    repo: &'r Repo,
    scratch: &'r Scratch,
    folder: &'r Path,
    found: HashMap<usize, Result<Rc<Found>, Cannot>>,
    versions: HashMap<String, Result<Held, Cannot>>,
    /// What was left out of each state that was brought in from a commit.
    left: HashMap<usize, Rc<Paths>>,
    expected: HashMap<usize, Result<Rc<Expected>, Cannot>>,
    /// The ids of the files that the repository is known to hold.
    held: BTreeSet<String>,
}

impl<'r, 'b> States<'r, 'b> {
    /// Reads the states of `tree`, the first one first, and what the record of each says.
    pub(super) fn of(reader: &'r mut Reader<'b>, tree: &str, repo: &'r Repo, scratch: &'r Scratch, folder: &'r Path) -> Result<States<'r, 'b>, Stop> {
        let (_, honored) = reader.honored(tree)?;
        let last = honored.last().cloned().unwrap_or_default();
        let Some((passed, _)) = reader.line_to(&last)? else { return Err(Refusal::NotASnapshot { address: last }.into()) };
        let snapshots: Vec<String> = passed.iter().map(|state| state.snapshot.clone()).collect();
        let stored = reader.statements_as_stored(tree, &snapshots)?;
        let all = passed.into_iter().zip(stored).map(|(state, stored)| State { snapshot: state.snapshot, at: state.at, said: state.said.map(|said| said.map_err(|fault| fault.to_string())), stored }).collect();
        Ok(States { reader, all, repo, scratch, folder, found: HashMap::new(), versions: HashMap::new(), left: HashMap::new(), expected: HashMap::new(), held: BTreeSet::new() })
    }

    /// Returns where the state at `snapshot` stands among them.
    pub(super) fn place(&self, snapshot: &str) -> Option<usize> {
        self.all.iter().position(|state| state.snapshot == snapshot)
    }

    /// Returns the last state at or before `k` that was brought in whole from a commit.
    ///
    /// # Errors
    ///
    /// Where the tree came from no commit; and where a state since was made by an act that
    /// leaves it unknown what was left out (TREE-RECORD-2077).
    pub(super) fn brought(&self, k: usize) -> Result<usize, Stop> {
        for j in (0..=k).rev() {
            let state = &self.all[j];
            let refused = |is: &'static str, said: String| Err(Stop::from(No::new(is, said)));
            let statement = match &state.said {
                None => return refused("no_record", format!("the state {} has no record, so what made it, and what was left out of it, is not known", state.snapshot)),
                Some(Err(why)) => return refused("not_known", format!("the statement of the record of the state {} {why}, so what made it is not known. A build of skep that knows it can go on", state.snapshot)),
                Some(Ok(statement)) => statement,
            };
            let built = statement.by.as_ref().map(|by| format!(", written by {by},")).unwrap_or_default();
            if state.commit().is_some() {
                if !statement.unknown.is_empty() {
                    return refused("not_known", format!("the record of the state {}{built} says what this build of skep does not know: {}. A build that knows it can go on", state.snapshot, statement.unknown.join(", ")));
                }
                return Ok(j);
            }
            let act = match &statement.act {
                Some(Act::Landing) => continue,
                Some(Act::Undo) => "an undo",
                Some(Act::ForwardWrite) => "the writing forward of an earlier state",
                Some(Act::FirstImport | Act::Reimport | Act::Commit) => return Err(No::new("no_commit", format!("the state {} was brought in from a folder and from no commit of git's, so no commit is known that its landings could follow", state.snapshot)).way("Landings go into git where the project was brought in by `skep import --git <commit>`.").into()),
                Some(Act::Import) => "an import of some files into the project",
                Some(Act::Other(act)) => return refused("not_known", format!("the record of the state {}{built} names an act that this build of skep does not know, `{}`. A build that knows it can go on", state.snapshot, shown(act.as_bytes()))),
                None => return refused("not_known", format!("the record of the state {}{built} names no act, so what made it is not known", state.snapshot)),
            };
            // The landings ahead of it are none the worse for it.
            let before = (0..j).rev().find(|before| self.all[*before].is_a_landings()).map(|before| format!("Up to the landing before it they go in: that is {}, named in the project's place.", self.all[before].snapshot));
            let no = No::new("another_act", format!("the state {} was made by {act}, and its record does not say which files of git's stay beside it. This build of skep puts no such state into git, nor one that came after it", state.snapshot));
            return Err(before.into_iter().fold(no, No::way).into());
        }
        Err(No::new("no_commit", "the project was brought in from no commit of git's").into())
    }

    /// Returns the last state at or before `k` that was brought in from a commit which the
    /// repository holds, and that commit.
    pub(super) fn kept_commit(&mut self, k: usize) -> Result<Option<(usize, String)>, Stop> {
        for j in (0..=k).rev() {
            if let Some(id) = self.all[j].commit().map(str::to_string) {
                if !commit::holds(self.folder, &BTreeSet::from([id.clone()]))?.is_empty() {
                    return Ok(Some((j, id)));
                }
            }
        }
        Ok(None)
    }

    /// Reads the state at `k`; an inner error where it is not well formed.
    pub(super) fn found(&mut self, k: usize) -> Result<Result<Rc<Found>, Cannot>, Stop> {
        if !self.found.contains_key(&k) {
            let read = match self.reader.at_address(&self.all[k].snapshot) {
                Ok(found) => Ok(Rc::new(found)),
                Err(Refusal::Broken { fault, .. }) => Err(Cannot(format!("it is not well formed: {fault}"))),
                Err(refusal) => return Err(refusal.into()),
            };
            self.found.insert(k, read);
        }
        Ok(self.found[&k].clone())
    }

    /// Reads each file of `found` that was not read yet, and stores what the repository
    /// lacks in the scratch one.
    fn reads(&mut self, found: &Found) -> Result<(), Stop> {
        let files: Vec<&File> = found.state.names().iter().filter_map(|entry| if let Entry::File(file) = entry { Some(file) } else { None }).collect();
        let wanted: Vec<&File> = files.into_iter().filter(|file| file.version.as_ref().is_some_and(|version| !self.versions.contains_key(version))).collect();
        let (repo, scratch, held) = (self.repo, self.scratch, &self.held);
        let take = |bytes: &[u8]| -> Result<Held, Stop> {
            let id = blob_id(repo.format, bytes);
            if !held.contains(&id) {
                let stored = scratch.blob(bytes)?;
                debug_assert_eq!(stored, id);
            }
            Ok(Held { id, sha256: sha256(bytes) })
        };
        let mut read: Vec<(String, Result<Held, Cannot>)> = Vec::new();
        let mut apart: Vec<&File> = Vec::new();
        self.reader.each_file(&wanted, MAX_FILE_BYTES, |k, Came { read: came, .. }| {
            let file = wanted[k];
            let version = file.version.clone().unwrap_or_default();
            match came {
                FileRead::Whole(bytes) => read.push((version, Ok(take(&bytes)?))),
                FileRead::Stored { .. } => apart.push(file),
                FileRead::Refused(refusal) => return Err(refusal.into()),
                FileRead::Unknown(kinds) => return Err(No::new("not_known", format!("the file {} of the state {} holds what this build of skep does not know: {}. A build that knows it can go on", shown(file.path.as_bytes()), found.acted.snapshot, kinds.join(", "))).into()),
                FileRead::Short(_) => return Err(No::new("not_whole", format!("the board did not give the file {} of the state {} whole, so nothing is made of it", shown(file.path.as_bytes()), found.acted.snapshot)).into()),
            }
            Ok::<(), Stop>(())
        })?;
        for file in apart {
            let version = file.version.clone().unwrap_or_default();
            let came = match self.reader.bytes(found, &file.path, MAX_FILE_BYTES) {
                Ok(file) => Ok(take(&file.bytes)?),
                // What the board itself says it has lost, and nothing that may come yet.
                Err(Refusal::Stored { fault, .. }) if matches!(*fault, FetchFault::Missing | FetchFault::Damaged) => Err(Cannot(format!("the board says that it has lost its file {}", shown(file.path.as_bytes())))),
                Err(refusal) => return Err(refusal.into()),
            };
            read.push((version, came));
        }
        self.versions.extend(read);
        Ok(())
    }

    /// Returns the files of the state at `k` by git's ids, the symlinks among them.
    fn files(&mut self, k: usize) -> Result<Result<Paths, Cannot>, Stop> {
        let found = match self.found(k)? {
            Ok(found) => found,
            Err(cannot) => return Ok(Err(cannot)),
        };
        self.reads(&found)?;
        let mut paths = Paths::new();
        for entry in found.state.names().iter() {
            let of = match entry {
                Entry::Symlink(symlink) => (0o120000, self.scratch.blob(&symlink.target)?),
                Entry::File(file) => match self.versions.get(file.version.as_deref().unwrap_or_default()) {
                    Some(Ok(held)) => (if file.executable.is_some() { 0o100755 } else { 0o100644 }, held.id.clone()),
                    Some(Err(cannot)) => return Ok(Err(cannot.clone())),
                    None => return Err(No::new("not_whole", format!("the file {} of the state {} was not read", shown(file.path.as_bytes()), found.acted.snapshot)).into()),
                },
            };
            paths.insert(entry.path().as_bytes().to_vec(), of);
        }
        Ok(Ok(paths))
    }

    /// Returns what was left out of the state at `k`, which was brought in from a commit:
    /// each path of it that the import's rule leaves out (TREE-RECORD-1631), asked of every
    /// path by itself.
    ///
    /// # Errors
    ///
    /// Where the repository does not hold that commit (TREE-RECORD-2072); and where the
    /// state and the commit differ by anything else.
    fn left(&mut self, k: usize) -> Result<Rc<Paths>, Stop> {
        if let Some(left) = self.left.get(&k) {
            return Ok(left.clone());
        }
        let snapshot = self.all[k].snapshot.clone();
        let id = self.all[k].commit().unwrap_or_default().to_string();
        if commit::holds(self.folder, &BTreeSet::from([id.clone()]))?.is_empty() {
            return Err(No::new("another_repository", format!("the repository at {} does not hold the commit {id}, which the project's state {snapshot} was brought in from: it is another project's, or a clone that was not brought up", self.repo.root.display()))
                .way("In a clone of this project `git fetch` brings it up, or `git fetch --unshallow` where the clone is a shallow one.")
                .into());
        }
        let options = match &self.all[k].said {
            Some(Ok(statement)) => statement.options.clone(),
            _ => Default::default(),
        };
        let cap = options.per_file_cap.unwrap_or_else(|| Rule::default().per_file_cap());
        let rule = Rule::new(options.exclude.unwrap_or_default(), options.per_byte.unwrap_or_default(), cap).map_err(|_| No::new("not_known", format!("the record of the state {snapshot} has a pattern of files left out that this build of skep does not read")))?;
        let holds = self.repo.paths(&id)?;
        self.held.extend(holds.values().map(|(_, id)| id.clone()));
        let source = commit::read(self.folder, &id, &rule)?;
        let (left, brought): (Paths, Paths) = holds.into_iter().partition(|(path, _)| source.leaves_out(path));
        let files = self.files(k)?.map_err(|Cannot(why)| No::new("not_whole", format!("nothing can be made over the state {snapshot}, which was brought in from the commit {id}: {why}")))?;
        if let Some(path) = differing(&brought, &files) {
            return Err(No::new("differs", format!("the project's state {snapshot} was brought in from the commit {id}, and the two differ at {}. So what git has to hold beside a landing is not known", shown(&path))).into());
        }
        let left = Rc::new(left);
        self.left.insert(k, left.clone());
        Ok(left)
    }

    /// Returns what the commit of the state at `k` has to hold.
    ///
    /// # Errors
    ///
    /// The inner one says why no commit of it can be made; the outer one is what stops the
    /// run, those of [`States::brought`] among it.
    pub(super) fn expected(&mut self, k: usize) -> Result<Result<Rc<Expected>, Cannot>, Stop> {
        if let Some(expected) = self.expected.get(&k) {
            return Ok(expected.clone());
        }
        let first = self.brought(k)?;
        let mut left = (*self.left(first)?).clone();
        let mut gave_way = Vec::new();
        for j in first + 1..=k {
            // One that is not well formed names nothing that could stand in the way.
            let Ok(found) = self.found(j)? else { continue };
            let names: BTreeSet<&[u8]> = found.state.names().iter().map(|entry| entry.path().as_bytes()).collect();
            gave_way = left.keys().filter(|path| in_the_way(path, &names)).cloned().collect();
            gave_way.iter().for_each(|path| drop(left.remove(path)));
        }
        let expected = match self.files(k)? {
            Err(cannot) => Err(cannot),
            Ok(mut paths) => {
                paths.extend(left);
                let tree = self.scratch.tree(&paths)?;
                Ok(Rc::new(Expected { paths, gave_way: if k > first { gave_way } else { Vec::new() }, tree }))
            }
        };
        self.expected.insert(k, expected.clone());
        Ok(expected)
    }

    /// Returns whether the commit `id`, whose tree is `tree`, holds what a commit of the
    /// state at `k` has to hold.
    pub(super) fn holds(&mut self, k: usize, id: &str, tree: &str) -> Result<bool, Stop> {
        if self.all[k].commit() == Some(id) {
            // The state was held to it as what was left out was asked.
            return self.left(k).map(|_| true);
        }
        let Ok(expected) = self.expected(k)? else { return Ok(false) };
        // An old commit can spell a mode otherwise, and its tree has another id then.
        Ok(expected.tree == tree || differing(&self.repo.paths(id)?, &expected.paths).is_none())
    }

    /// Reads the record of the landing that made the state at `k`.
    pub(super) fn landed(&self, k: usize) -> Result<Landed, Stop> {
        let state = &self.all[k];
        Landed::of(state.stored.as_deref().unwrap_or_default()).map_err(|misread| {
            let why = match misread {
                Misread::LaterForm(form) => format!("is of a later form, {form}, which this build of skep does not know. A build that knows it can go on"),
                misread => format!("does not read: {misread}"),
            };
            No::new("not_known", format!("the record of the landing that made the state {} {why}", state.snapshot)).into()
        })
    }

    /// Holds the state at `k` to `files`, what the newest record that names it says of each
    /// path (TREE-RECORD-2054).
    pub(super) fn is_as_recorded(&mut self, k: usize, files: &BTreeMap<String, Option<FileNow>>) -> Result<Result<(), Cannot>, Stop> {
        let found = match self.found(k)? {
            Ok(found) => found,
            Err(cannot) => return Ok(Err(cannot)),
        };
        self.reads(&found)?;
        for (path, now) in files {
            let differs = |how: &str| Ok(Err(Cannot(format!("its file {} {how}", shown(path.as_bytes())))));
            match (now, found.state.names().at(path)) {
                (None, None) => {}
                (None, Some(_)) => return differs("stands there, and the record says that it was taken out"),
                (Some(_), None) => return differs("is not there, and the record says that it is"),
                (Some(_), Some(Entry::Symlink(_))) => return differs("is a symlink, and the record says that it is a file"),
                (Some(now), Some(Entry::File(file))) => match self.versions.get(file.version.as_deref().unwrap_or_default()) {
                    Some(Err(cannot)) => return Ok(Err(cannot.clone())),
                    Some(Ok(held)) if held.sha256 == now.sha256 && file.executable.is_some() == now.executable => {}
                    Some(Ok(held)) if held.sha256 == now.sha256 => return differs("is set to run otherwise than the record says"),
                    _ => return differs("has other bytes than the record says"),
                },
            }
        }
        Ok(Ok(()))
    }
}

/// Returns whether one of `names` is `path`, stands beneath it, or is a folder above it.
fn in_the_way(path: &[u8], names: &BTreeSet<&[u8]>) -> bool {
    let beneath = [path, b"/"].concat();
    let mut above = path.iter().enumerate().filter(|(_, b)| **b == b'/').map(|(at, _)| &path[..at]);
    names.contains(path) || names.range(&beneath[..]..).next().is_some_and(|name| name.starts_with(&beneath)) || above.any(|folder| names.contains(folder))
}

/// Returns the first path at which two listings differ.
pub(super) fn differing(one: &Paths, other: &Paths) -> Option<Vec<u8>> {
    let of = |one: &Paths, other: &Paths| one.iter().find(|(path, held)| other.get(*path) != Some(held)).map(|(path, _)| path.clone());
    of(one, other).or_else(|| of(other, one))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A left-out entry gives way to a file at its path, to one beneath it, and to one that
    /// stands where a folder above it has to be; and to no neighbour.
    #[test]
    fn a_left_out_entry_gives_way_to_what_stands_in_its_place() {
        let names = BTreeSet::from([&b"a"[..], b"lib/x/y", b"lib-more", b"z.txt"]);
        for (path, gives_way) in [("a", true), ("a/b/c", true), ("lib", true), ("lib/x", true), ("lib/x/y", true), ("lib/x/z", false), ("li", false), ("lib/", false), ("z", false), ("b", false)] {
            assert_eq!(in_the_way(path.as_bytes(), &names), gives_way, "{path}");
        }
    }
}
