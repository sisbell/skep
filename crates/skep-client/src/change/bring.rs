//! New files brought into a change from a folder, each by its name.
//!
//! **What a path is to the change** ([`weigh`]) is asked of the state that the change is
//! over, with what it brings in and takes out laid over it (SOURCE-CLIENT-1509,
//! TREE-RECORD-1140), and of the folder's own record, which alone knows a path that the
//! project had when the file was written there. A file that the change has with the same
//! words is skipped (TREE-RECORD-1141). One that the change takes out, and that the folder has
//! just as the state beneath has it, takes that removal back: its document is at its path
//! again, and nothing is brought in (SOURCE-CLIENT-1513, TREE-RECORD-1143). One that it has
//! with other words, one that was taken out and is another here, one that the change cannot
//! know yet, and one that holds the bytes of a file which is gone
//! from the folder, and so is most likely that file renamed, each stop the whole line
//! (TREE-RECORD-1143, TREE-RECORD-1144, TREE-RECORD-1146, SOURCE-CLIENT-1859). What a person
//! would want to know of a file that comes in all the same is told beside it ([`Beside`]).
//!
//! **The writes, in their order** ([`put`]; CODE-ORGANIZATION-1125):
//!
//! 1. for each file, its words are typed into the account's staging draft, the one that the
//!    change's title stands in (CODE-ORGANIZATION-1408). From there no act by hand lets them
//!    out, whatever becomes of the rest (SOURCE-CLIENT-1844);
//! 2. a private draft is made for the file, and
//! 3. quotes the words from there. It is read back, and held to what was sent
//!    (SOURCE-CLIENT-1508);
//! 4. once every file has its draft, one write of the change's document names them all
//!    (SOURCE-CLIENT-1524), each with which words an import typed (CODE-ORGANIZATION-1409).
//!    The same write drops the removals that the line takes back.
//!
//! A stop ahead of the last leaves the change as it was, and private words or drafts that
//! no change names. The next run makes its own: that two drafts hold the same words does not
//! say whose either is (SOURCE-CLIENT-1535). So the change names each file once.
//!
//! **Another run of the same change** may write between. The last write is made against what
//! was read of the document (CODE-ORGANIZATION-1126), and where that has moved each path is
//! looked at again: one that another run has brought in with the same words is held, and one
//! that it took with other words ends the line, with nothing named ([`Why::Overtaken`]).
//!
//! **A lost answer.** Each write is asked for once more under its `id`. Where the word on the
//! last is lost for good the document is read: it names these very drafts, or it does not,
//! and then the write is made again against what stands.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::document::{Added, Fault, Removed};
use super::paths::{laid, Clash};
use super::{acked_at, back, id, mint, read, types, write, Kept, NotEntered, Unread, Unwritten, TRIES};
use crate::board::frames::{self, T_PATH};
use crate::board::{Board, Token};
use crate::media::MAX_FILE_BYTES;
use crate::publication::StoredIspan;
use crate::tree::import::named::{now, Named, Now};
use crate::tree::names::{Entry, File as Stood};
use crate::tree::read::{home_of, Asked, FileRead, Found, Reader, Refusal};
use crate::tree::record::{Base, File as Recorded, Hash, Kind};
use crate::unsealed::one_document;

/// The most words that one write types: what a request may hold of values.
const AT_ONCE: usize = 1 << 18;

// ── what a path is to the change ──────────────────────────────────────────

/// The change that files are to come into, as it was read, with the folder that they lie in.
#[derive(Debug, Clone, Copy)]
pub struct Bringing<'i> {
    /// The change.
    pub kept: &'i Kept,
    /// The state that it is over.
    pub found: &'i Found,
    /// The same with what it brings in and takes out laid over it.
    pub laid: &'i Found,
    /// The folder's root, with the state that its files are of and what its record says of
    /// each path; `None` where the files lie in none.
    pub folder: Option<(&'i Path, Option<&'i Base>, &'i [Recorded])>,
}

/// What becomes of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comes {
    /// It comes in, and this is to be known of it.
    New(Beside),
    /// Nothing is to be done: the change has the path already.
    Held(Held),
    /// The change takes the project's file out there, and the one here is just that file: the
    /// removal is taken back.
    Back(Removed),
    /// It stops the line.
    Not(Stops),
}

/// How a path is held, so that there is nothing to bring in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// The change has the same words there: where the change itself brings the file in, by
    /// this draft, as it stood at this position.
    Same(Option<(String, u64)>),
    /// The file here is as skep put it or took it in, and the change has other words by now.
    Older,
}

/// Why a file is not brought in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stops {
    /// Other words stand there: whether the change itself brings the file in, and whether
    /// those are a text.
    Differs {
        /// Whether the change brings it in.
        is_new: bool,
        /// Whether both are a text, so that an edit can make the one of the other.
        is_text: bool,
    },
    /// The same words stand there, and may be run where the file here may not, or the other
    /// way round.
    Mode,
    /// It may be run.
    MayRun,
    /// It is no text.
    NoText,
    /// A symlink stands there.
    Symlink,
    /// A folder of files stands there.
    Folder,
    /// A file stands at this path, where a folder would have to be.
    Inside(String),
    /// The change has taken out the project's file there, and the one here is another.
    TakenOut {
        /// The file's document.
        document: String,
        /// The version that the state beneath the change has.
        version: Option<String>,
        /// Where the change is put back to, and the write that took the file out, while
        /// nothing was written behind that.
        back: Option<(u64, u64)>,
    },
    /// The project has taken out the file of this document since the one here was written.
    TakenOutSince(String),
    /// The folder's file is of a later state than the one that the change is over, which has
    /// no such path yet.
    NotYet(String),
    /// It is the file that this other change brings in, by the folder's record.
    OfAnother(String),
    /// It holds the bytes of these files of the project, each of which is gone from the
    /// folder.
    Renamed(Vec<String>),
}

/// What is to be known of a file that comes in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Beside {
    /// The files of the folder that hold the same bytes (SOURCE-CLIENT-1577).
    pub copies: Vec<String>,
    /// Those that held them when skep put them there, and hold others by now
    /// (TREE-RECORD-1146).
    pub was: Vec<String>,
    /// The names that some disk takes for one with it: of it, or of a folder that it stands
    /// in, each with the one that stands (SOURCE-CLIENT-1848).
    pub alike: Vec<(String, String)>,
    /// The document that the project had at the path in an earlier state (TREE-RECORD-2011).
    pub had: Option<String>,
}

/// Says what becomes of each of `files`, in their order.
///
/// **Cost.** For each path that stands, its text; for one that the folder's record gives to
/// another change, that change's document; and, where any file is new, the project's path
/// links, 4,096 a request, with the words of those that no state beneath the change names.
///
/// # Errors
///
/// What fails of a read.
pub fn weigh(reader: &Reader<'_>, into: &Bringing<'_>, files: &[&Named]) -> Result<Vec<Comes>, Refusal> {
    let mut comes = Vec::with_capacity(files.len());
    for file in files {
        comes.push(into.weighs(reader, file)?);
    }
    let new: Vec<&str> = files.iter().zip(&comes).filter(|(_, comes)| matches!(comes, Comes::New(_))).map(|(file, _)| file.path.as_str()).collect();
    let mut had = if new.is_empty() { BTreeMap::new() } else { had(reader, into, &new)? };
    let line: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    for (file, comes) in files.iter().zip(&mut comes) {
        if let Comes::New(beside) = comes {
            beside.had = had.remove(&file.path);
            beside.alike = into.alike(&file.path, &line);
        }
    }
    Ok(comes)
}

impl Bringing<'_> {
    fn recorded(&self, path: &str) -> Option<&Recorded> {
        self.folder.and_then(|(_, _, entries)| entries.iter().find(|entry| entry.path == path))
    }

    fn weighs(&self, reader: &Reader<'_>, file: &Named) -> Result<Comes, Refusal> {
        let (names, path) = (self.laid.state.names(), file.path.as_str());
        let recorded = self.recorded(path);
        let hash = Hash::of(&file.bytes);
        match names.at(path) {
            Some(Entry::Symlink(_)) => return Ok(Comes::Not(Stops::Symlink)),
            Some(Entry::File(stood)) => return self.stands(reader, file, stood, recorded.is_some_and(|entry| entry.hash == hash && !entry.unknown)),
            None => {}
        }
        if names.has_beneath(path) {
            return Ok(Comes::Not(Stops::Folder));
        }
        if let Some(above) = starts(path).find(|above| names.at(above).is_some()) {
            return Ok(Comes::Not(Stops::Inside(above.to_string())));
        }
        if let Some(removed) = self.kept.document().removed.iter().find(|removed| removed.path == path) {
            return self.out(reader, file, removed);
        }
        if let Some(stops) = recorded.map(|entry| self.once_held(reader, entry)).transpose()?.flatten() {
            return Ok(Comes::Not(stops));
        }
        if !file.is_text() {
            return Ok(Comes::Not(Stops::NoText));
        }
        if file.may_run {
            return Ok(Comes::Not(Stops::MayRun));
        }
        let mut beside = Beside::default();
        if let Some((root, _, entries)) = self.folder.filter(|_| !file.bytes.is_empty()) {
            let mut gone = Vec::new();
            for entry in entries.iter().filter(|entry| entry.path != path && entry.hash == hash && matches!(entry.kind, Kind::File { .. }) && names.at(&entry.path).is_some()) {
                match now(root, entry) {
                    Now::Gone => gone.push(entry.path.clone()),
                    Now::Same => beside.copies.push(entry.path.clone()),
                    Now::Other => beside.was.push(entry.path.clone()),
                }
            }
            if !gone.is_empty() {
                return Ok(Comes::Not(Stops::Renamed(gone)));
            }
        }
        Ok(Comes::New(beside))
    }

    /// Says what becomes of a file where the change takes `removed` out at its path.
    fn out(&self, reader: &Reader<'_>, file: &Named, removed: &Removed) -> Result<Comes, Refusal> {
        let stood = self.found.state.names().of(&removed.file);
        let is_it = match stood {
            Some(stood) => stood.executable.is_some() == file.may_run && holds(reader, stood.version.as_deref().unwrap_or(&stood.document), file)?.0,
            None => false,
        };
        if is_it {
            return Ok(Comes::Back(removed.clone()));
        }
        let back = back::way_back_from_a_removal(reader, self.kept, &[&removed.file])?;
        Ok(Comes::Not(Stops::TakenOut { document: removed.file.clone(), version: stood.and_then(|stood| stood.version.clone()), back }))
    }

    /// Says what becomes of a file where the change has `stood` at its path; `is_as_put`
    /// says that the file here is as the folder's record has it.
    fn stands(&self, reader: &Reader<'_>, file: &Named, stood: &Stood, is_as_put: bool) -> Result<Comes, Refusal> {
        let own = self.kept.document().held(&stood.document);
        let address = own.as_ref().map(|own| own.draft.as_str()).or(stood.version.as_deref()).unwrap_or(&stood.document);
        let (is_same, was_text) = holds(reader, address, file)?;
        let added = self.kept.document().added.iter().find(|added| added.draft == stood.document);
        Ok(if is_same && stood.executable.is_some() != file.may_run {
            Comes::Not(Stops::Mode)
        } else if is_same {
            Comes::Held(Held::Same(added.map(|added| (added.draft.clone(), added.position))))
        } else if is_as_put {
            Comes::Held(Held::Older)
        } else {
            Comes::Not(Stops::Differs { is_new: added.is_some(), is_text: was_text && file.is_text() })
        })
    }

    /// Returns why a path that only the folder's record names is none of a new file; `None`
    /// where it is: a change had brought it in, and has let it go (TREE-RECORD-1140).
    fn once_held(&self, reader: &Reader<'_>, entry: &Recorded) -> Result<Option<Stops>, Refusal> {
        if let Some(other) = entry.change.as_ref() {
            if other == self.kept.address() {
                return Ok(None);
            }
            let has_it = match read(reader, other) {
                Ok(other) => other.document().added.iter().any(|added| added.path == entry.path),
                // One that is not there, or not known whole, may have it still.
                Err(Unread::Unknown(_) | Unread::Refused(Refusal::NoDocument { .. } | Refusal::Withheld { .. })) => true,
                Err(Unread::Refused(refusal)) => return Err(refusal),
            };
            return Ok(has_it.then(|| Stops::OfAnother(other.clone())));
        }
        let document = entry.document.clone().unwrap_or_else(|| entry.path.clone());
        let shows = self.folder.and_then(|(_, base, _)| base).and_then(|base| base.position);
        let is_older = self.found.state.at().zip(shows).is_some_and(|(own, shows)| own < shows);
        Ok(Some(if is_older { Stops::NotYet(document) } else { Stops::TakenOutSince(document) }))
    }

    /// Returns the names that stay or come in and that some disk takes for one with `path`,
    /// or with a folder that it stands in: the topmost that differs, beside each such.
    fn alike(&self, path: &str, line: &[&str]) -> Vec<(String, String)> {
        let standing: Vec<&str> = self.laid.state.names().iter().map(Entry::path).chain(line.iter().copied()).collect();
        for own in starts(path) {
            let (folded, depth) = (fold(own), own.matches('/').count());
            let theirs: BTreeSet<&str> = standing.iter().filter_map(|other| starts(other).nth(depth)).filter(|other| *other != own && fold(other) == folded).collect();
            if !theirs.is_empty() {
                return theirs.into_iter().map(|other| (own.to_string(), other.to_string())).collect();
            }
        }
        Vec::new()
    }
}

/// Returns whether the text at `address` is what `file` holds, and whether it is stored as a
/// text.
fn holds(reader: &Reader<'_>, address: &str, file: &Named) -> Result<(bool, bool), Refusal> {
    Ok(match reader.text_at(address, MAX_FILE_BYTES)?.came.read {
        FileRead::Whole(bytes) => (bytes == file.bytes, true),
        FileRead::Stored { cell, .. } => (cell.size == file.bytes.len() as u64 && Hash::blake3(&cell.hash) == Hash::of(&file.bytes), false),
        FileRead::Refused(refusal) => return Err(refusal),
        FileRead::Short(_) | FileRead::Unknown(_) => return Err(Refusal::shape("retrieve_v")),
    })
}

/// Returns each folder that `path` stands in, the topmost first, and then `path`.
fn starts(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(at, _)| &path[..at]).chain([path])
}

/// Returns `name` as a disk that takes capitals for small letters, and each way to write an
/// accent for the others, tells it.
fn fold(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    name.nfd().collect::<String>().to_lowercase().nfc().collect()
}

/// Returns the document that an earlier state of the project gave each of `paths` to, by
/// path, where that stands at no path of the change any more (TREE-RECORD-2011).
fn had(reader: &Reader<'_>, into: &Bringing<'_>, paths: &[&str]) -> Result<BTreeMap<String, String>, Refusal> {
    let (tree, names) = (into.found.acted.tree.address.as_str(), into.found.state.names());
    let come = into.found.state.at();
    let links = reader.every(Asked { home: Some(tree), ty: &[T_PATH], ..Asked::default() }, |link, value| {
        value.typed_exactly(T_PATH) && home_of(link) == Some(tree) && names.by_link(link).is_none() && come.is_none_or(|come| value.at.is_none_or(|at| at <= come))
    })?;
    let words: Vec<Option<Vec<StoredIspan>>> = links.iter().map(|(_, value)| value.from.iter().map(StoredIspan::of).collect()).collect();
    let told: Vec<(&[StoredIspan], String)> = words.iter().zip(&links).filter_map(|(words, (_, value))| Some((words.as_deref()?, one_document(&value.to)?))).filter(|(_, document)| into.laid.state.names().of(document).is_none()).collect();
    if told.is_empty() {
        return Ok(BTreeMap::new());
    }
    let read = reader.words(tree, 0, &told.iter().map(|(words, _)| *words).collect::<Vec<_>>())?;
    // The last one that had it speaks: the links stand in the order that they were written.
    Ok(read.into_iter().zip(told).filter_map(|(path, (_, document))| Some((String::from_utf8(path).ok().filter(|path| paths.contains(&path.as_str()))?, document))).collect())
}

// ── the writes ────────────────────────────────────────────────────────────

/// Files that are in a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Put {
    /// Each that this run brought in, as the change's document names it.
    pub files: Vec<Added>,
    /// Each that another run had brought in by then with the same words: its path, its draft
    /// and the position of that.
    pub held: Vec<(String, String, u64)>,
    /// The files whose removal was taken back.
    pub returned: Vec<Removed>,
    /// The drafts that this run made for those, which no change names.
    pub spare: Vec<String>,
    /// The position that the change's document is put back to, and that of the write, where
    /// both are known: between them nothing else was written in it.
    pub back: Option<(u64, u64)>,
}

/// Why no file is known to have come in, and what was written all the same: private, and
/// named by no change but where [`Why::NotKnown`] says so.
#[derive(Debug, Clone, PartialEq)]
pub struct NotPut {
    /// Why.
    pub why: Why,
    /// Whether words were typed, or a draft was made.
    pub wrote: bool,
    /// The drafts that hold a file whole, each with its path.
    pub drafts: Vec<(String, String)>,
}

/// What kept the files out.
#[derive(Debug, Clone, PartialEq)]
pub enum Why {
    /// The change was not read, or holds something that this build does not know.
    Unread(Unread),
    /// The change is over another state by now than the one that the paths were looked for
    /// in.
    AnotherState,
    /// Another run has taken this path, or a folder on it, by another act.
    Overtaken(String),
    /// By now the change does not go with the state that it is over.
    Clashes(Vec<Clash>),
    /// The board holds something else in the draft of this path than what was sent: its
    /// draft.
    Mismatched(String, String),
    /// A write was not made, or is not known to have been.
    Unwritten(Unwritten),
    /// The last write may have gone in: why no answer says so.
    NotKnown(String),
    /// Other runs wrote in the change first, as often as it was tried.
    Moving,
}

/// Brings `files` into the change at `change`, over the state `found`, and takes back that it
/// takes out each of `returns`. All of it is done, or nothing.
///
/// **Cost.** For each file three writes, and one more for each 262,144 bytes of it past the
/// first; its text read back; and one read and one write of the change's document, both again
/// where that moved.
///
/// # Errors
///
/// [`NotPut`].
///
/// **Precondition.** `reader` reads under `token`, the change is of `account`, whose session
/// that is, and [`weigh`] says of each file that it comes in, and gives each of `returns`.
#[allow(clippy::too_many_arguments)]
pub fn put(board: &Board, token: &Token, reader: &Reader<'_>, account: &str, change: &str, found: &Found, files: &[&Named], returns: &[&Removed]) -> Result<Put, NotPut> {
    let mut run = Run { board, token, reader, account, change, found, returns, made: BTreeMap::new(), wrote: false };
    run.puts(files).map_err(|why| NotPut { why, wrote: run.wrote, drafts: run.made.iter().map(|(path, added)| (path.clone(), added.draft.clone())).collect() })
}

/// One import under way.
struct Run<'r> {
    board: &'r Board,
    token: &'r Token,
    reader: &'r Reader<'r>,
    account: &'r str,
    change: &'r str,
    found: &'r Found,
    /// The removals that are to be taken back.
    returns: &'r [&'r Removed],
    /// The drafts that were made, by path.
    made: BTreeMap<String, Added>,
    /// Whether anything was written.
    wrote: bool,
}

impl From<Unwritten> for Why {
    fn from(unwritten: Unwritten) -> Why {
        Why::Unwritten(unwritten)
    }
}

impl From<Refusal> for Why {
    fn from(refusal: Refusal) -> Why {
        Why::Unread(Unread::Refused(refusal))
    }
}

impl From<Fault> for Why {
    fn from(fault: Fault) -> Why {
        Why::Unread(Unread::Unknown(fault))
    }
}

impl<'r> Run<'r> {
    fn puts(&mut self, files: &[&Named]) -> Result<Put, Why> {
        // Why the last write of the document has no answer, where one was made.
        let mut lost: Option<String> = None;
        for _ in 0..TRIES {
            let kept = match (read(self.reader, self.change), &lost) {
                (Ok(kept), _) => kept,
                (Err(_), Some(why)) => return Err(Why::NotKnown(why.clone())),
                (Err(unread), None) => return Err(Why::Unread(unread)),
            };
            if let Some(files) = lost.as_ref().and_then(|_| self.named_in(&kept)) {
                return Ok(self.ends(files, files_held(&kept, self), self.returns, self.back_from(&kept)));
            }
            if kept.document().state != self.found.acted.snapshot {
                return Err(Why::AnotherState);
            }
            let goes = self.still_to_go(&kept, files)?;
            let returns = self.still_out(&kept)?;
            let staging = kept.document().title.document().unwrap_or_default();
            for file in &goes {
                if !self.made.contains_key(&file.path) {
                    let added = self.makes(&staging, file)?;
                    self.made.insert(file.path.clone(), added);
                }
            }
            let added: Vec<Added> = goes.iter().map(|file| self.made[&file.path].clone()).collect();
            if added.is_empty() && returns.is_empty() {
                // Where the last write has no answer and nothing is left to do, it went in.
                let returned = if lost.is_some() { self.returns } else { &[] };
                return Ok(self.ends(Vec::new(), self.held_in(&kept, files, &[]), returned, None));
            }
            let mut next = kept.document().clone();
            next.added.extend(added.iter().cloned());
            next.removed.retain(|own| !returns.contains(&own));
            if let Some(clash) = laid(&next, self.found).err().and_then(|clashes| clashes.into_iter().next()) {
                return Err(Why::Overtaken(clash.path));
            }
            match kept.replaced_by(self.board, self.token, next) {
                Ok(next) => return Ok(self.ends(added.clone(), self.held_in(&kept, files, &added), &returns, Some((kept.as_of, next.as_of)))),
                Err(NotEntered::Moved) => {}
                Err(NotEntered::Fault(fault)) => return Err(fault.into()),
                Err(NotEntered::Unwritten(Unwritten::Unknown(why))) => lost = Some(why),
                // What was asked before may have gone in, whatever became of this one.
                Err(NotEntered::Unwritten(why)) => return Err(lost.map_or(Why::Unwritten(why), Why::NotKnown)),
            }
        }
        Err(lost.map_or(Why::Moving, Why::NotKnown))
    }

    /// Returns those of `files` that the change still lacks. One that it has by now with the
    /// same words is held.
    fn still_to_go<'f>(&self, kept: &Kept, files: &[&'f Named]) -> Result<Vec<&'f Named>, Why> {
        let laid = laid(kept.document(), self.found).map_err(Why::Clashes)?;
        let names = laid.state.names();
        let mut goes = Vec::new();
        for file in files {
            let path = file.path.as_str();
            let is_taken = names.has_beneath(path) || path.match_indices('/').any(|(at, _)| names.at(&path[..at]).is_some());
            match names.at(path) {
                None if is_taken || kept.document().removed.iter().any(|removed| removed.path == path) => return Err(Why::Overtaken(path.to_string())),
                None => goes.push(*file),
                Some(Entry::File(stood)) if self.holds(&stood.document, file)? => {}
                Some(_) => return Err(Why::Overtaken(path.to_string())),
            }
        }
        Ok(goes)
    }

    /// Returns those of the removals to be taken back that the change still has. One that
    /// another run has taken back by then is done; where the file was taken out once more
    /// since, or another is brought in at its path, the line ends.
    fn still_out(&self, kept: &Kept) -> Result<Vec<&'r Removed>, Why> {
        let document = kept.document();
        let mut out = Vec::new();
        for own in self.returns.iter().copied() {
            match document.removed.iter().find(|removed| removed.file == own.file) {
                _ if document.added.iter().any(|added| added.path == own.path) => return Err(Why::Overtaken(own.path.clone())),
                Some(removed) if removed == own => out.push(own),
                Some(_) => return Err(Why::Overtaken(own.path.clone())),
                None => {}
            }
        }
        Ok(out)
    }

    /// Returns those of `files` that `kept` has and that are not among `added`.
    fn held_in(&self, kept: &Kept, files: &[&Named], added: &[Added]) -> Vec<(String, String, u64)> {
        let is_one = |own: &&Added| files.iter().any(|file| file.path == own.path) && !added.iter().any(|added| added.path == own.path);
        kept.document().added.iter().filter(is_one).map(|own| (own.path.clone(), own.draft.clone(), own.position)).collect()
    }

    /// Returns the files of this run's own drafts, where the document names any: they went in
    /// by one write.
    fn named_in(&self, kept: &Kept) -> Option<Vec<Added>> {
        let own: Vec<Added> = kept.document().added.iter().filter(|added| self.made.get(&added.path).is_some_and(|made| made.draft == added.draft)).cloned().collect();
        (!own.is_empty()).then_some(own)
    }

    /// Finds the way back from the last write of the document, where that is this run's own.
    fn back_from(&self, kept: &Kept) -> Option<(u64, u64)> {
        let written = back::written_at(self.reader, kept).ok().flatten()?;
        let before = back::ahead_of(self.reader, self.change, written).ok().flatten()?;
        let stood = back::stood(self.reader, self.change, before).ok().flatten()?;
        let is_own = !stood.added.iter().any(|added| self.made.values().any(|made| made.draft == added.draft));
        is_own.then_some((before, written))
    }

    fn ends(&self, files: Vec<Added>, held: Vec<(String, String, u64)>, returned: &[&Removed], back: Option<(u64, u64)>) -> Put {
        let spare = self.made.values().filter(|made| !files.iter().any(|added| added.draft == made.draft)).map(|made| made.draft.clone()).collect();
        Put { files, held, returned: returned.iter().map(|own| (*own).clone()).collect(), spare, back }
    }

    /// Returns whether the text at `address` is what `file` holds.
    fn holds(&self, address: &str, file: &Named) -> Result<bool, Why> {
        Ok(matches!(self.reader.text_at(address, MAX_FILE_BYTES)?.came.read, FileRead::Whole(bytes) if bytes == file.bytes))
    }

    /// Makes the draft of `file`, whose words are typed into the staging draft `staging`
    /// first, and reads it back.
    fn makes(&mut self, staging: &str, file: &Named) -> Result<Added, Why> {
        let mut imported: Vec<StoredIspan> = Vec::new();
        let mut rest = &file.bytes[..];
        while !rest.is_empty() {
            let (part, behind) = rest.split_at(cut(rest));
            let typed = types(self.board, self.token, self.reader, staging, part, &mut self.wrote)?;
            match imported.last_mut().filter(|last| last.chain == typed.chain && last.reach() == typed.first) {
                Some(last) => last.width += typed.width,
                None => imported.push(typed),
            }
            rest = behind;
        }
        let (draft, minted) = mint(self.board, self.token, self.account, &mut self.wrote)?;
        let mut position = minted;
        if !imported.is_empty() {
            let ispans: Vec<serde_json::Value> = imported.iter().map(|words| frames::shot_ispan(staging, &format!("{}.{}", words.chain, words.first), words.width)).collect();
            let frame = frames::set_arrangement(&draft, &[frames::placed(1, 0, &ispans)], minted, None, None, None, Some(&id()));
            match write(self.board, self.token, &frame) {
                Ok(answer) => position = acked_at(&answer).ok_or_else(|| Unwritten::Unknown("its answer names no position".to_string()))?,
                // Nobody else writes in it: what stands there is this write, or nothing.
                Err(Unwritten::Unknown(why)) => match self.reader.text_at(&draft, MAX_FILE_BYTES).map(|text| text.came) {
                    Ok(came) if matches!(&came.read, FileRead::Whole(bytes) if *bytes == file.bytes) => position = came.at.ok_or(Unwritten::Unknown(why))?,
                    _ => return Err(Unwritten::Unknown(why).into()),
                },
                Err(why) => return Err(why.into()),
            }
        }
        if !self.holds(&draft, file)? {
            return Err(Why::Mismatched(file.path.clone(), draft));
        }
        Ok(Added { path: file.path.clone(), draft, position, imported })
    }
}

/// Returns the files that `kept` has beside those of `run`, at the paths of which `run` made
/// a draft.
fn files_held(kept: &Kept, run: &Run<'_>) -> Vec<(String, String, u64)> {
    kept.document().added.iter().filter(|added| run.made.get(&added.path).is_some_and(|made| made.draft != added.draft)).map(|added| (added.path.clone(), added.draft.clone(), added.position)).collect()
}

/// Returns how many of `bytes` one write types: as many as it may, and no letter of a UTF-8
/// text in two.
fn cut(bytes: &[u8]) -> usize {
    if bytes.len() <= AT_ONCE {
        return bytes.len();
    }
    (AT_ONCE - 3..=AT_ONCE).rev().find(|at| bytes[*at] & 0xC0 != 0x80).unwrap_or(AT_ONCE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A letter is typed whole, and a text that is no UTF-8 is cut all the same.
    #[test]
    fn no_letter_is_cut_in_two() {
        let text = format!("{}é", "a".repeat(AT_ONCE - 1));
        assert_eq!((cut(text.as_bytes()), cut(b"abc"), cut(&vec![0x80; AT_ONCE + 9])), (AT_ONCE - 1, 3, AT_ONCE));
    }

    /// Case and the way that an accent is written tell no two names apart on some disks.
    #[test]
    fn names_that_some_disk_takes_for_one_fold_to_one() {
        assert_eq!(fold("Src/CAFE\u{301}.txt"), fold("src/café.txt"));
        assert_ne!(fold("a.txt"), fold("b.txt"));
    }
}
