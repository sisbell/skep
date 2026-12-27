//! The files' drafts, their names and the pieces; the reading back; and what a
//! second look is held against.
//!
//! **A look's words stand once, in the staging draft** (TREE-RECORD-1752 to
//! TREE-RECORD-1754). Each file has a private draft of its own that windows its
//! stretch of the record and holds no word itself; an empty file's holds
//! nothing. So who may read a file needs the staging draft too, and a piece
//! names documents and no version.
//!
//! **What is written is read back before the tree has a state**
//! (TREE-RECORD-1128, TREE-RECORD-1135, TREE-RECORD-1136, TREE-RECORD-1138), as
//! a reader reads it: through the pieces to the names, through each file's
//! draft to its bytes, and through each cell to the stored file, which is
//! fetched once a content whoever sent it (TREE-RECORD-1132). Nothing the plan
//! holds stands in for an answer: what comes back is held to it. A state whose
//! links no reader would take is met here, before its snapshot is sent.
//!
//! **A second look** (TREE-RECORD-1763 to TREE-RECORD-1765). What the source
//! holds now is held to the list of what the look took, and to the options its
//! record states. The same of both, and there is nothing to make.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::Instant;

use skep_cell::Cell;

use super::resume::Found;
use super::staging::{took, Stood, Took};
use super::uploads::uploaded;
use super::{differing, first_line, label_of, Base, Run, Stop, SESSION_ENDED};
use crate::address::parse_address;
use crate::board::answers::{answer_too_large, metadata, read_list};
use crate::board::frames;
use crate::board::{Rejection, Token};
use crate::halt::Halt;
use crate::media::fetch::{FetchFault, Fetcher, TRIES};
use crate::meta::{self, Form, FormFault};
use crate::publication::StoredIspan;
use crate::tree::home::Listed;
use crate::tree::names::Entry as Name;
use crate::tree::plan::said::{bytes, lasted};
use crate::tree::plan::Plan;
use crate::tree::read::{Reader, Refusal, Statement};
use crate::tree::record::{self, Config, Held, MadeBy, Standing};
use crate::tree::snapshot::{piece, read_back, snapshot};
use crate::tree::source::class::{blob_id, Why};
use crate::tree::source::{shown, Content, Source};
use crate::tree::state::divide::Named;
use crate::tree::state::Tree;

/// What a source is beside the look that stands of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Compared {
    /// The same files, by the same options.
    Same,
    /// A file has come, gone or changed, or an option differs.
    Differs,
    /// The look has no list that reads, so nothing says what it took.
    Unread,
}

/// The links of a state that stand, each by the place of its entry in the
/// plan.
#[derive(Debug, Default)]
pub(super) struct Links {
    /// The link that gives a file its path, or a symlink's own.
    pub path: Vec<Option<String>>,
    /// The link that says a file may be run.
    pub executable: Vec<Option<String>>,
}

impl Run<'_> {
    /// Holds `source` to what `look` took.
    ///
    /// A file the look lacks counts as come, though it was left out for want
    /// of an upload; one that only a lower cap, or a board that takes no
    /// uploads now, would leave out does not count as gone.
    pub(super) fn compared(&self, look: &Listed, statement: &Statement, source: &Source, uploads: bool) -> Result<Compared, Stop> {
        if !differing(&self.wanted.rule, statement, &label_of(self.wanted, source), look.label.as_deref()).is_empty() {
            return Ok(Compared::Differs);
        }
        let taken = |entry: &&crate::tree::source::Entry| uploads || uploaded(entry).is_none();
        if matches!(source.origin, crate::tree::source::Origin::Commit(_)) {
            // A commit's files are its id's; what the look can lack is what
            // went by no upload, or was above the cap then.
            let cap = statement.options.per_file_cap.unwrap_or(u64::MAX);
            let lacked = |entry: &crate::tree::source::Entry| uploaded(entry).is_some() && (statement.options.no_uploads == Some(true) || entry.size() > cap);
            return Ok(if source.entries.iter().filter(taken).any(lacked) { Compared::Differs } else { Compared::Same });
        }
        let Some(record) = &look.record else { return Ok(Compared::Unread) };
        let Some(before) = self.opening(record)?.took else { return Ok(Compared::Unread) };
        let now = took(source.entries.iter().filter(taken));
        let untaken: BTreeSet<&str> = source.entries.iter().filter(|entry| !taken(entry)).map(|entry| entry.path.as_str()).collect();
        let capped: BTreeSet<&[u8]> = source.left_out.iter().filter(|left| matches!(left.why, Why::PastCap { .. })).map(|left| &left.path[..]).collect();
        let come = now.iter().any(|(path, file)| before.get(path) != Some(file));
        let gone = before.keys().any(|path| !now.contains_key(path) && !untaken.contains(path.as_str()) && !capped.contains(path.as_bytes()));
        Ok(if come || gone { Compared::Differs } else { Compared::Same })
    }

    /// Makes each file's draft that does not stand, and fills it from the
    /// record's words, one after another in the order of the paths.
    pub(super) fn make_drafts(&mut self, plan: &Plan, words: &Stood, found: &mut Found) -> Result<Vec<Option<String>>, Stop> {
        let entries = &plan.source.entries;
        let of = entries.iter().filter(|entry| matches!(entry.content, Content::File { .. })).count() as u64;
        let mut documents = Vec::with_capacity(entries.len());
        let mut came = 0;
        for (k, entry) in entries.iter().enumerate() {
            if matches!(entry.content, Content::Symlink { .. }) {
                documents.push(None);
                continue;
            }
            if found.documents[k].is_none() {
                let (address, at) = match found.empty.remove(&k) {
                    Some(empty) => {
                        self.kept.files += 1;
                        empty
                    }
                    None => {
                        let id = self.id();
                        let made = self.mint(&frames::create_document(&self.account, false, Some(&id)))?;
                        self.made.files += 1;
                        made
                    }
                };
                let stretch = &plan.words.entries[k].content;
                let ispans = words.of(stretch.start, stretch.end - stretch.start);
                if !ispans.is_empty() {
                    let ispans = ispans.iter().map(|span| frames::shot_ispan(&span.document().unwrap_or_default(), &format!("{}.{}", span.chain, span.first), span.width)).collect::<Vec<_>>();
                    let id = self.id();
                    self.write(&frames::reinstate(&address, 1, &ispans, at, Some(&id)))?;
                }
                found.documents[k] = Some(address);
            }
            documents.push(found.documents[k].clone());
            came += 1;
            self.seat.came(came, of);
        }
        Ok(documents)
    }

    /// Sends one link of the tree, and returns its address.
    pub(super) fn link(&mut self, form: Result<Form, FormFault>) -> Result<String, Stop> {
        let form = form.map_err(|fault| uncomposed(&fault))?;
        Ok(self.mint(&form.frame)?.0)
    }

    /// Writes the links that name the files, those that do not stand.
    pub(super) fn name_files(&mut self, tree: &str, plan: &Plan, words: &Stood, documents: &[Option<String>], found: &mut Found) -> Result<Links, Stop> {
        let mut links = std::mem::take(&mut found.links);
        for (k, entry) in plan.source.entries.iter().enumerate() {
            let own = path_words(plan, words, k);
            match (&entry.content, &documents[k]) {
                (Content::Symlink { .. }, _) => {
                    if links.path[k].is_none() {
                        let target = &plan.words.entries[k].content;
                        let id = self.id();
                        links.path[k] = Some(self.link(meta::symlink(tree, &own, &words.of(target.start, target.end - target.start), Some(&id)))?);
                        self.made.names += 1;
                    }
                }
                (Content::File { executable, .. }, Some(document)) => {
                    if links.path[k].is_none() {
                        let id = self.id();
                        links.path[k] = Some(self.link(meta::path(tree, &own, document, Some(&id)))?);
                        self.made.names += 1;
                    }
                    if *executable && links.executable[k].is_none() {
                        let id = self.id();
                        links.executable[k] = Some(self.link(meta::executable(tree, document, Some(&id)))?);
                        self.made.names += 1;
                    }
                }
                (Content::File { .. }, None) => return Err(Stop::Failed(format!("{} has no draft", entry.path))),
            }
        }
        Ok(links)
    }

    /// Writes the pieces, each after the ones it names, those that do not
    /// stand; and returns what the snapshot is to name.
    pub(super) fn make_pieces(&mut self, tree: &str, plan: &Plan, documents: &[Option<String>], links: &Links, found: &Found) -> Result<Vec<String>, Stop> {
        let mut pieces: Vec<String> = Vec::with_capacity(plan.division.pieces.len());
        let addresses = |names: &[Named], pieces: &[String]| -> Result<Vec<String>, Stop> {
            let address = |name: &Named| match name {
                // A private tree names the files' documents (TREE-RECORD-1755).
                Named::Version(k) => documents[*k].clone(),
                Named::Path(k) | Named::Symlink(k) => links.path[*k].clone(),
                Named::Executable(k) => links.executable[*k].clone(),
                Named::Piece(k) => pieces.get(*k).cloned(),
            };
            names.iter().map(address).collect::<Option<Vec<String>>>().ok_or_else(|| Stop::Failed("a piece names what was not written".to_string()))
        };
        for names in &plan.division.pieces {
            let names = addresses(names, &pieces)?;
            let stands = found.pieces.get(&names).cloned();
            pieces.push(match stands {
                Some(stands) => {
                    self.kept.pieces += 1;
                    stands
                }
                None => {
                    let id = self.id();
                    let made = self.link(piece(tree, &names, Some(&id)))?;
                    self.made.pieces += 1;
                    made
                }
            });
        }
        addresses(&plan.division.snapshot, &pieces)
    }

    // ── the reading back ──────────────────────────────────────────────

    /// Reads the whole state back as a reader would, and holds it to the
    /// source: every path, mode, target and byte (TREE-RECORD-1135).
    ///
    /// # Errors
    ///
    /// [`Stop::Mismatched`] with each path that is not as the source has it;
    /// what no reader would take; what fails of a read.
    fn read_state_back(&self, tree: &Tree, plan: &Plan, words: &Stood, documents: &[Option<String>], names: &[String]) -> Result<(), Stop> {
        let entries = &plan.source.entries;
        let mut reader = Reader::new(self.board, Some(self.token)).with_budget(self.bounds.addresses);
        let state = read_back(&mut reader, tree, names)?;
        let mut wrong: BTreeSet<String> = BTreeSet::new();
        for (entry, document) in entries.iter().zip(documents) {
            let same = match (state.names().at(&entry.path), &entry.content) {
                (Some(Name::File(file)), Content::File { executable, .. }) => Some(&file.document) == document.as_ref() && file.executable.is_some() == *executable,
                (Some(Name::Symlink(symlink)), Content::Symlink { target }) => symlink.target == *target,
                _ => false,
            };
            if !same {
                wrong.insert(entry.path.clone());
            }
        }
        // A name the source does not have is as wrong as one it lacks.
        let held: BTreeSet<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
        wrong.extend(state.names().iter().map(|name| name.path()).filter(|path| !held.contains(path)).map(str::to_string));

        let files: Vec<(usize, &str)> = documents.iter().enumerate().filter_map(|(k, document)| Some((k, document.as_deref()?))).collect();
        let counts = self.counts(&files.iter().map(|(_, document)| *document).collect::<Vec<_>>())?;
        let mut stretches = Vec::new();
        let mut of = Vec::new();
        for ((k, document), count) in files.iter().zip(counts) {
            let width = if uploaded(&entries[*k]).is_some() { 1 } else { entries[*k].size() };
            if count != Some(width) {
                wrong.insert(entries[*k].path.clone());
            } else if width > 0 {
                stretches.push((*document, 0, width));
                of.push(*k);
            }
        }
        let mut judged = Judged { plan, open: None, wrong: &mut wrong };
        self.each_value(&stretches, |stretch, value| judged.take(of[stretch], value))?;
        judged.close();
        if wrong.is_empty() {
            self.fetch_each(plan, words, &mut wrong)?;
        }
        if wrong.is_empty() { Ok(()) } else { Err(Stop::Mismatched(wrong.into_iter().collect())) }
    }

    /// Reads how many positions each of `documents` arranges, by lists.
    pub(super) fn counts(&self, documents: &[&str]) -> Result<Vec<Option<u64>>, Stop> {
        Ok(self.described(documents)?.into_iter().map(|described| described.and_then(|meta| meta.own_count)).collect())
    }

    /// Reads how the board describes each of `documents`, by lists: `None`
    /// where it refuses one.
    pub(super) fn described(&self, documents: &[&str]) -> Result<Vec<Option<crate::board::answers::Metadata>>, Stop> {
        let mut described: Vec<Option<crate::board::answers::Metadata>> = documents.iter().map(|_| None).collect();
        let reader = self.reader();
        let too_large = |refusal: &Refusal| matches!(refusal, Refusal::Halt(halt) if answer_too_large(halt));
        read_list(documents, frames::doc_metadata, |frame| reader.list(frame), too_large, |index, entry, _| {
            if Rejection::of_entry(entry, "doc_metadata").is_some() {
                return true;
            }
            described[index] = metadata(entry);
            described[index].is_some()
        })
        .map_err(|fault| Stop::from(Refusal::from(fault)))?;
        Ok(described)
    }

    /// Fetches each content that the record places, once, and holds it to its
    /// cell: whoever sent it, what the board gives out under it is what a
    /// reader gets.
    fn fetch_each(&self, plan: &Plan, words: &Stood, wrong: &mut BTreeSet<String>) -> Result<(), Stop> {
        let mut seen = BTreeSet::new();
        for (k, entry) in plan.source.entries.iter().enumerate() {
            let Some(cell) = uploaded(entry).filter(|cell| seen.insert((cell.hash, cell.size))) else { continue };
            let at = words.of(plan.words.entries[k].content.start, 1);
            let at = at.first().and_then(|span| parse_address(&format!("{}.{}", span.chain, span.first))).ok_or_else(|| Stop::Failed(format!("the cell of {} has no address", entry.path)))?;
            let began = Instant::now();
            let not_read = |why: &dyn std::fmt::Display| format!("the file {}, {}, was not read back after {}: {}", shown(entry.path.as_bytes()), bytes(cell.size), lasted(began.elapsed()), first_line(&why));
            match self.fetched(self.token, &at, cell) {
                Ok(()) => {}
                Err(FetchFault::Halt(halt @ Halt::Dial(_))) => return Err(Stop::NotRead { why: not_read(&halt), busy: false }),
                Err(FetchFault::Halt(halt)) => return Err(Stop::halt(halt)),
                Err(FetchFault::SessionEnded) => return Err(Stop::Failed(SESSION_ENDED.to_string())),
                // None of these says anything of the file: what landed is gone
                // on with once it can be read back.
                Err(fault) if fault.is_the_line() || matches!(fault, FetchFault::OutOfTime { .. } | FetchFault::StillBusy) => {
                    return Err(Stop::NotRead { why: not_read(&fault), busy: fault == FetchFault::StillBusy });
                }
                Err(fault @ (FetchFault::Unwritten(_) | FetchFault::Withheld)) => {
                    return Err(Stop::Failed(format!("the file {} was not read back: {}", shown(entry.path.as_bytes()), first_line(&fault))));
                }
                Err(_) => {
                    wrong.insert(entry.path.clone());
                }
            }
        }
        Ok(())
    }

    fn fetched(&self, token: &Token, at: &skep_address::Address, cell: &Cell) -> Result<(), FetchFault> {
        // The fetch hashes what comes and holds it to the cell, which the
        // record's words were held to: nothing of it need be kept, and one that
        // the line broke under is made anew.
        let fetcher = Fetcher::new(self.board, Some(token));
        let mut fetched = fetcher.fetch(at, cell, &mut io::sink());
        for _ in 1..TRIES {
            if !fetched.as_ref().is_err_and(FetchFault::is_the_line) {
                break;
            }
            fetched = fetcher.fetch(at, cell, &mut io::sink());
        }
        fetched
    }

    // ── the snapshot ──────────────────────────────────────────────────

    /// Reads the whole state back, and only then writes the snapshot that
    /// makes it one: `names` is what the snapshot is to name.
    ///
    /// # Errors
    ///
    /// As [`Run::read_state_back`]'s, with no snapshot sent; as
    /// [`Run::finish`]'s.
    pub(super) fn seal(&mut self, tree: &str, designation: &str, plan: &Plan, words: &Stood, documents: &[Option<String>], names: &[String]) -> Result<Base, Stop> {
        let made = Tree { address: tree.to_string(), owner: self.account.clone(), published: false };
        self.read_state_back(&made, plan, words, documents, names)?;
        self.finish(tree, designation, words, names)
    }

    /// Writes the snapshot, and reads it back as the tree's current one.
    ///
    /// The designation is read again just before: a tree that was given up
    /// while its import went on is given no state.
    fn finish(&mut self, tree: &str, designation: &str, words: &Stood, names: &[String]) -> Result<Base, Stop> {
        let answer = self.read(&frames::read_link(&[designation]))?;
        let stands = crate::board::answers::sole_entry(&answer).and_then(crate::board::answers::link_value).flatten();
        if stands.is_none_or(|link| link.retracted_at.is_some()) {
            return Err(Stop::GivenUp);
        }
        let id = self.id();
        let form = snapshot(tree, words.all(), names, Some(&id)).map_err(|fault| uncomposed(&fault))?;
        let (address, at) = self.mint(&form.frame)?;
        // Taken by the board, and no state till a reader finds it.
        self.answer.snapshot = Some(Base { snapshot: address.clone(), position: Some(at) });
        let found = Reader::new(self.board, Some(self.token)).with_budget(self.bounds.addresses).current(tree)?;
        if found.acted.snapshot != address {
            return Err(Stop::Failed(format!("the tree's current state is {}, and not the one this run wrote", found.acted.snapshot)));
        }
        let position = found.state.at().or(Some(at));
        let base = Base { snapshot: address, position };
        self.answer.snapshot = Some(base.clone());
        Ok(base)
    }

    // ── the folder's record ───────────────────────────────────────────

    /// Writes the record of the folder for a look that stands already, whose
    /// own import ended before it did.
    pub(super) fn record_of(&mut self, look: &Listed, plan: &Plan, standing: &Standing, held: &Held) -> Result<(), Stop> {
        let mut reader = Reader::new(self.board, Some(self.token));
        let found = reader.current(&look.tree.address)?;
        let base = Base { snapshot: found.acted.snapshot.clone(), position: found.state.at() };
        let documents = plan.source.entries.iter().map(|entry| match found.state.names().at(&entry.path) {
            Some(Name::File(file)) => Some(file.document.clone()),
            _ => None,
        });
        let documents: Vec<Option<String>> = documents.collect();
        self.write_record(&look.tree.address, &base, plan, &documents, standing, held)
    }

    /// Writes the record of the folder: what stood at each path just before it
    /// was read, and the snapshot it is a copy of (TREE-RECORD-1622).
    pub(super) fn write_record(&self, tree: &str, base: &Base, plan: &Plan, documents: &[Option<String>], standing: &Standing, held: &Held) -> Result<(), Stop> {
        let made_by = match standing {
            // No later act changes which one made the folder
            // (TREE-RECORD-1581).
            Standing::Record(record) => record.config.made_by,
            _ => MadeBy::Import,
        };
        let config = Config {
            origin: self.board.dialed().to_string(),
            chain: self.chain.clone().ok_or_else(|| Stop::Failed("the board's chain was not read".to_string()))?,
            tree: tree.to_string(),
            principal: Some(self.principal),
            change: None,
            sealed: None,
            base: Some(base.clone()),
            going: None,
            passed: Vec::new(),
            made_by,
        };
        let files: Vec<record::File> = plan
            .source
            .entries
            .iter()
            .zip(documents)
            .map(|(entry, document)| record::File {
                path: entry.path.clone(),
                document: document.clone(),
                version: None,
                at: base.position,
                kind: match &entry.content {
                    Content::File { executable, .. } => record::Kind::File { executable: *executable },
                    Content::Symlink { target } => record::Kind::Symlink { target: target.clone() },
                },
                stat: entry.seen.map(|seen| (seen.stat, self.looked)),
                hash: match &entry.content {
                    Content::File { reading, .. } => record::Hash::blake3(&reading.cell.hash),
                    Content::Symlink { target } => record::Hash::of(target),
                },
                unknown: false,
            })
            .collect();
        held.write(&config, &files).map_err(|fault| Stop::Failed(format!("the state stands, and the folder's record was not written: {fault}")))
    }
}

/// Returns the stop of a link that is not of a form the board could take.
fn uncomposed(fault: &FormFault) -> Stop {
    Stop::Failed(format!("a link of the tree could not be composed ({fault:?})"))
}

/// Returns where the words of the path of entry `k` stand.
pub(super) fn path_words(plan: &Plan, words: &Stood, k: usize) -> Vec<StoredIspan> {
    match &plan.words.entries[k].path {
        crate::tree::plan::editions::PathWords::Here(at) => words.of(at.start, at.end - at.start),
        // A first import has none.
        crate::tree::plan::editions::PathWords::Published(_) => Vec::new(),
    }
}

/// The files' bytes as they come back, each held to its source as it ends.
struct Judged<'j> {
    plan: &'j Plan,
    /// The file whose values are coming, and the bytes that came.
    open: Option<(usize, Vec<u8>, bool)>,
    wrong: &'j mut BTreeSet<String>,
}

impl Judged<'_> {
    fn take(&mut self, k: usize, value: Vec<u8>) {
        if self.open.as_ref().is_some_and(|(open, ..)| *open != k) {
            self.close();
        }
        let (_, bytes, whole) = self.open.get_or_insert_with(|| (k, Vec::new(), true));
        // A text is a byte a position, and a cell one value.
        *whole &= uploaded(&self.plan.source.entries[k]).is_some() || value.len() == 1;
        bytes.extend(value);
    }

    fn close(&mut self) {
        let Some((k, bytes, whole)) = self.open.take() else { return };
        let entry = &self.plan.source.entries[k];
        let same = match uploaded(entry) {
            Some(cell) => bytes == skep_cell::encode(cell).as_bytes(),
            None => whole && blob_id(self.plan.source.format, &bytes) == entry.id,
        };
        if !same {
            self.wrong.insert(entry.path.clone());
        }
    }
}

/// Returns the first paths in which two lists differ: gone, changed and new.
pub(super) fn apart(before: &Took, now: &Took) -> BTreeMap<String, &'static str> {
    let mut apart = BTreeMap::new();
    for (path, file) in before {
        match now.get(path) {
            None => drop(apart.insert(path.clone(), "gone")),
            Some(other) if other != file => drop(apart.insert(path.clone(), "changed")),
            Some(_) => {}
        }
    }
    apart.extend(now.keys().filter(|path| !before.contains_key(*path)).map(|path| (path.clone(), "new")));
    apart
}
