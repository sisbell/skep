//! The files' drafts, their names and the pieces; the reading back; and the
//! snapshot.
//!
//! **A look's words stand once, in the staging draft** (TREE-RECORD-1752 to
//! TREE-RECORD-1754). Each file has a private draft of its own that windows its
//! stretch of the record and holds no word itself; an empty file's holds
//! nothing. So who may read a file needs the staging draft too, and a piece
//! names documents and no version.
//!
//! **A file is named right behind its draft**, and the draft filled right
//! behind its mint: so whatever write a stop falls behind, one page at the most
//! stands without a name.
//!
//! **What is written is read back before the tree has a state**
//! (TREE-RECORD-1128, TREE-RECORD-1135, TREE-RECORD-1136, TREE-RECORD-1138), as
//! a reader reads it: through the pieces to the names, through each file's
//! draft to its bytes, and through each cell to the stored file, which is
//! fetched once a content whoever sent it (TREE-RECORD-1132). Nothing the plan
//! holds stands in for an answer: what comes back is held to it by its hash and
//! its size. A state whose links no reader would take is met here, before its
//! snapshot is sent. A run that goes on reads back what came in before it too:
//! to be sure wins over to spare requests.
//!
//! **One state, though two runs make it** (TREE-RECORD-1451). Right before the
//! snapshot is sent the tree is asked for one, and behind it which one counts.
//! Where that is another run's, it is held to the source as this run's own is,
//! and is the state that was asked for.
//!
//! **A tree that was given up gets no state** (TREE-RECORD-1434): the
//! designation is read again right before the snapshot, by the same request that asks
//! for another run's state, with no other read between it and the snapshot; and
//! between a look's files once a second.
//!
//! **A published tree is read back here too**, as a stranger reads it, and proven in
//! a folder of its own before its snapshot goes out (`proof`).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use skep_cell::Cell;

use super::goes_on::Found;
use super::proof::Proof;
use super::staging::Stood;
use super::uploads::uploaded;
use super::{first_line, Run, Stop};
use crate::address::parse_address;
use crate::board::answers::{answer_too_large, metadata, read_list};
use crate::board::frames::{self, T_SNAPSHOT, T_TREE_DESIGNATION};
use crate::board::{Rejection, Token};
use crate::halt::Halt;
use crate::media::fetch::{FetchFault, Fetcher, TRIES};
use crate::media::Patience;
use crate::meta::{self, Form, FormFault};
use crate::publication::StoredIspan;
use crate::tree::known::sha256;
use crate::tree::names::Entry as Name;
use crate::tree::plan::said::{bytes, lasted};
use crate::tree::plan::Plan;
use crate::tree::read::{home_of, Refusal};
use crate::tree::record::{Base, Config, Held, MadeBy, Standing};
use crate::tree::snapshot::{piece, read_back, snapshot};
use crate::tree::source::{shown, Content};
use crate::tree::state::divide::Named;
use crate::tree::state::{State, Tree};

/// How often at the most the tree's designation is read between two files.
const LOOKS: Duration = Duration::from_secs(1);

/// Each file's draft, by the place of its entry in the plan; `None` for a
/// symlink.
type Documents = Vec<Option<String>>;

/// The SHA-256 of files' bytes, by the places of their entries in the plan.
type Sums = BTreeMap<usize, [u8; 32]>;

/// Takes a file's bytes as they come, for their SHA-256 alone.
#[derive(Default)]
struct Summed(Sha256);

impl io::Write for Summed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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
    /// Makes each file's draft that does not stand, fills it from the record's
    /// words and names it, one file after another in the order of the paths;
    /// then names the symlinks. It returns the drafts and the links.
    pub(super) fn make_files(&mut self, tree: &str, designation: &str, plan: &Plan, words: &Stood, found: &mut Found) -> Result<(Documents, Links), Stop> {
        let entries = &plan.source.entries;
        let mut links = std::mem::take(&mut found.links);
        let mut documents: Documents = Vec::with_capacity(entries.len());
        let of = entries.iter().filter(|entry| matches!(entry.content, Content::File { .. })).count() as u64;
        let mut came = 0;
        for (k, entry) in entries.iter().enumerate() {
            let Content::File { executable, .. } = &entry.content else {
                documents.push(None);
                continue;
            };
            let document = match found.documents[k].take() {
                Some(document) => document,
                None => {
                    if self.designation_read.is_none_or(|read| read.elapsed() >= LOOKS) {
                        self.not_given_up(designation)?;
                    }
                    self.make_file(plan, words, k)?
                }
            };
            if links.path[k].is_none() {
                let id = self.id();
                links.path[k] = Some(self.link(meta::path(tree, &path_words(plan, words, k), &document, Some(&id)))?);
                self.made.names += 1;
            }
            if *executable && links.executable[k].is_none() {
                let id = self.id();
                links.executable[k] = Some(self.link(meta::executable(tree, &document, Some(&id)))?);
                self.made.names += 1;
            }
            documents.push(Some(document));
            came += 1;
            self.seat.came(came, of);
        }
        for (k, _) in entries.iter().enumerate().filter(|(_, entry)| matches!(entry.content, Content::Symlink { .. })) {
            if links.path[k].is_none() {
                let target = &plan.words.entries[k].content;
                let id = self.id();
                links.path[k] = Some(self.link(meta::symlink(tree, &path_words(plan, words, k), &words.of(target.start, target.end - target.start), Some(&id)))?);
                self.made.names += 1;
            }
        }
        Ok((documents, links))
    }

    /// Makes the draft of the file at `k`, and fills it.
    fn make_file(&mut self, plan: &Plan, words: &Stood, k: usize) -> Result<String, Stop> {
        let id = self.id();
        let (address, at) = self.mint(&frames::create_document(&self.account, false, Some(&id)))?;
        self.made.files += 1;
        let stretch = &plan.words.entries[k].content;
        let ispans = words.of(stretch.start, stretch.end - stretch.start);
        if !ispans.is_empty() {
            let ispans = ispans.iter().map(|span| frames::shot_ispan(&span.document().unwrap_or_default(), &format!("{}.{}", span.chain, span.first), span.width)).collect::<Vec<_>>();
            let id = self.id();
            self.write(&frames::reinstate(&address, 1, &ispans, at, Some(&id)))?;
        }
        Ok(address)
    }

    /// Reads the tree's designation again, and ends the run where it was taken
    /// back.
    ///
    /// # Errors
    ///
    /// [`Stop::GivenUp`]; what fails of the read.
    pub(super) fn not_given_up(&mut self, designation: &str) -> Result<(), Stop> {
        let answer = self.read(&frames::read_link(&[designation]))?;
        let stands = crate::board::answers::sole_entry(&answer).and_then(crate::board::answers::link_value).flatten();
        if stands.is_none_or(|link| link.retracted_at.is_some()) {
            return Err(Stop::GivenUp);
        }
        self.designation_read = Some(Instant::now());
        Ok(())
    }

    /// Sends one link of the tree, signed where the tree is published, and returns
    /// its address.
    pub(super) fn link(&mut self, form: Result<Form, FormFault>) -> Result<String, Stop> {
        let form = form.map_err(|fault| uncomposed(&fault))?;
        if self.answer.public.publishes() {
            return self.signed_link(&form);
        }
        Ok(self.mint(&form.frame)?.0)
    }

    /// Writes the pieces, each after the ones it names, those that do not
    /// stand; and returns what the snapshot is to name. `documents` are the files, by
    /// their versions where the tree is published.
    pub(super) fn make_pieces(&mut self, tree: &str, plan: &Plan, documents: &[Option<String>], links: &Links, found: &Found) -> Result<Vec<String>, Stop> {
        let mut pieces: Vec<String> = Vec::with_capacity(plan.division.pieces.len());
        let addresses = |names: &[Named], pieces: &[String]| -> Result<Vec<String>, Stop> {
            let address = |name: &Named| match name {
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
                    let made = self.link(piece(tree, self.answer.public.publishes(), &names, Some(&id)))?;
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
    fn read_state_back(&self, tree: &Tree, plan: &Plan, words: &Stood, documents: &[Option<String>], names: &[String]) -> Result<Sums, Stop> {
        let mut reader = self.reader().with_budget(self.bounds.addresses);
        let state = read_back(&mut reader, tree, names)?;
        self.hold_state(&state, plan, words, Some(documents), true)
    }

    /// Holds `state` to the source: every path, mode, target and byte. Where
    /// `documents` are given its files are to be those; and where `fetches`,
    /// each stored file is fetched and held to its cell. It returns the SHA-256 of
    /// the bytes of each file that came back, but for a stored one that was not fetched.
    fn hold_state(&self, state: &State, plan: &Plan, words: &Stood, documents: Option<&[Option<String>]>, fetches: bool) -> Result<Sums, Stop> {
        let entries = &plan.source.entries;
        let mut wrong: BTreeSet<String> = BTreeSet::new();
        let mut files: Vec<(usize, String)> = Vec::new();
        // A published state names each file by its version.
        let named = |file: &crate::tree::names::File| file.version.clone().unwrap_or_else(|| file.document.clone());
        for (k, entry) in entries.iter().enumerate() {
            let same = match (state.names().at(&entry.path), &entry.content) {
                (Some(Name::File(file)), Content::File { executable, .. }) => {
                    let own = documents.is_none_or(|documents| documents[k].as_ref() == Some(&named(file)));
                    files.push((k, named(file)));
                    own && file.executable.is_some() == *executable
                }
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

        let counts = self.counts(&files.iter().map(|(_, document)| document.as_str()).collect::<Vec<_>>())?;
        let mut stretches = Vec::new();
        let mut of = Vec::new();
        for ((k, document), count) in files.iter().zip(counts) {
            let width = if uploaded(&entries[*k]).is_some() { 1 } else { entries[*k].size() };
            if count != Some(width) {
                wrong.insert(entries[*k].path.clone());
            } else if width > 0 {
                stretches.push((document.as_str(), 0, width));
                of.push(*k);
            }
        }
        // A file that holds nothing is asked for by no read.
        let mut sums: Sums = files.iter().filter(|(k, _)| uploaded(&entries[*k]).is_none() && entries[*k].size() == 0).map(|(k, _)| (*k, sha256(b""))).collect();
        let mut judged = Judged { plan, open: None, wrong: &mut wrong, sums: &mut sums };
        self.each_value(&stretches, |stretch, value| judged.take(of[stretch], value))?;
        judged.close();
        if wrong.is_empty() && fetches {
            self.fetch_each(plan, words, &mut wrong, &mut sums)?;
        }
        if wrong.is_empty() { Ok(sums) } else { Err(Stop::Mismatched { files: wrong.into_iter().collect(), stands: true }) }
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
    fn fetch_each(&self, plan: &Plan, words: &Stood, wrong: &mut BTreeSet<String>, sums: &mut Sums) -> Result<(), Stop> {
        let mut seen: BTreeMap<([u8; 32], u64), [u8; 32]> = BTreeMap::new();
        for (k, entry) in plan.source.entries.iter().enumerate() {
            let Some(cell) = uploaded(entry) else { continue };
            if let Some(sum) = seen.get(&(cell.hash, cell.size)) {
                sums.insert(k, *sum);
                continue;
            }
            let at = words.of(plan.words.entries[k].content.start, 1);
            let at = at.first().and_then(|span| parse_address(&format!("{}.{}", span.chain, span.first))).ok_or_else(|| Stop::Failed(format!("the cell of {} has no address", entry.path)))?;
            self.goes_on()?;
            let began = Instant::now();
            let not_read = |why: &dyn std::fmt::Display| format!("the file {}, {}, was not read back after {}: {}", shown(entry.path.as_bytes()), bytes(cell.size), lasted(began.elapsed()), first_line(&why));
            match self.fetched(self.reads_by(), &at, cell) {
                Ok(sum) => {
                    seen.insert((cell.hash, cell.size), sum);
                    sums.insert(k, sum);
                }
                Err(FetchFault::Halt(halt @ Halt::Dial(_))) => return Err(Stop::NotRead(not_read(&halt))),
                Err(FetchFault::Halt(halt)) => return Err(Stop::halt(halt)),
                Err(FetchFault::SessionEnded) => return Err(Stop::SessionEnded),
                // None of these says anything of the file: what landed is gone
                // on with once it can be read back.
                Err(FetchFault::StillBusy) => return Err(Stop::Busy(not_read(&FetchFault::StillBusy))),
                Err(fault) if fault.is_the_line() || matches!(fault, FetchFault::OutOfTime { .. }) => return Err(Stop::NotRead(not_read(&fault))),
                Err(fault @ (FetchFault::Unwritten(_) | FetchFault::Withheld)) => {
                    return Err(Stop::Failed(format!("the file {} was not read back: {}", shown(entry.path.as_bytes()), first_line(&fault))));
                }
                Err(_) => {
                    // The content is asked for once, whichever way it ended.
                    seen.insert((cell.hash, cell.size), [0; 32]);
                    wrong.insert(entry.path.clone());
                }
            }
        }
        Ok(())
    }

    fn fetched(&self, token: Option<&Token>, at: &skep_address::Address, cell: &Cell) -> Result<[u8; 32], FetchFault> {
        // The fetch hashes what comes and holds it to the cell, which the
        // record's words were held to: its SHA-256 alone is kept of it, and one that
        // the line broke under is made anew.
        let fetcher = Fetcher::new(self.board, token).with_patience(Patience::of_an_act());
        let mut sum = Summed::default();
        let mut fetched = fetcher.fetch(at, cell, &mut sum);
        for _ in 1..TRIES {
            if !fetched.as_ref().is_err_and(FetchFault::is_the_line) {
                break;
            }
            sum = Summed::default();
            fetched = fetcher.fetch(at, cell, &mut sum);
        }
        fetched.map(|()| sum.0.finalize().into())
    }

    // ── the snapshot ──────────────────────────────────────────────────

    /// Reads the whole state back, and only then writes the snapshot that
    /// makes it one: `names` is what the snapshot is to name. It returns, where
    /// another run's snapshot is the one that counts, when that was made and by
    /// whose hand. A published tree has `proof`, the folder that its files are
    /// written into and held to the source first.
    ///
    /// # Errors
    ///
    /// As [`Run::read_state_back`]'s, with no snapshot sent; [`Stop::GivenUp`];
    /// and what fails of a request.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn seal(&mut self, tree: &str, designation: &str, plan: &Plan, words: &Stood, documents: &[Option<String>], names: &[String], proof: Option<&Proof>) -> Result<Option<String>, Stop> {
        let made = Tree { address: tree.to_string(), owner: self.account.clone(), published: proof.is_some() };
        self.sums = self.read_state_back(&made, plan, words, documents, names).map_err(|stop| match stop {
            // No state is made of it either way. What a second reading does
            // not find again may lie in the first alone.
            Stop::Mismatched { files, .. } => {
                let stands = matches!(self.read_state_back(&made, plan, words, documents, names), Err(Stop::Mismatched { .. }));
                Stop::Mismatched { files, stands }
            }
            stop => stop,
        })?;
        if let Some(proof) = proof {
            self.seat.doing(Some(super::doing::PROVES));
            self.proves(proof, tree, names, plan)?;
        }
        let id = self.id();
        let form = snapshot(tree, proof.is_some(), words.all(), names, Some(&id)).map_err(|fault| uncomposed(&fault))?;
        let frame = if proof.is_some() { self.attested(form.frame, tree, &form.body)? } else { form.frame };
        if self.has_a_state_already(tree, designation)? {
            return self.current(tree, None, plan, words, documents);
        }
        if proof.is_some() {
            // Ahead of the write: where its answer is lost the state is known all the same.
            self.knows_what_it_sends(tree, plan, documents);
        }
        let (address, at) = self.mint(&frame)?;
        // Taken by the board, and no state till a reader finds it.
        self.answer.snapshot = Some(Base { snapshot: address.clone(), position: Some(at), change: None });
        if proof.is_some() {
            // A giving up that landed while the state was on its way kept nothing
            // back: the project is whole, on no list, and is said to be so.
            self.not_given_up(designation)?;
        }
        self.current(tree, Some(&address), plan, words, documents)
    }

    /// Returns whether another run of this import came first and gave the tree a state;
    /// ends the run where the tree was given up.
    ///
    /// It is the last read there is ahead of the state, and one request for both: a giving
    /// up that the board took before it is followed by no state, and a state that another
    /// run made before it by no second one.
    fn has_a_state_already(&mut self, tree: &str, designation: &str) -> Result<bool, Stop> {
        let mut homes = vec![tree.to_string()];
        homes.extend(home_of(designation).filter(|home| *home != tree).map(str::to_string));
        let links = self.reader().every_in(&homes, &[T_SNAPSHOT, T_TREE_DESIGNATION])?;
        if !links.iter().any(|(address, link)| address == designation && link.retracted_at.is_none()) {
            return Err(Stop::GivenUp);
        }
        self.designation_read = Some(Instant::now());
        Ok(links.iter().any(|(address, link)| home_of(address) == Some(tree) && link.typed_exactly(T_SNAPSHOT)))
    }

    /// Reads which snapshot of the tree counts, and holds it to the source
    /// where it is not `own`, the one that this run wrote. Of a published tree this
    /// machine keeps it: its own by the `documents` that it named, and another run's as
    /// it was read and held.
    fn current(&mut self, tree: &str, own: Option<&str>, plan: &Plan, words: &Stood, documents: &[Option<String>]) -> Result<Option<String>, Stop> {
        let found = self.reader().with_budget(self.bounds.addresses).current(tree)?;
        let base = Base { snapshot: found.acted.snapshot.clone(), position: found.state.at(), change: None };
        let others = own != Some(&base.snapshot);
        if others {
            self.hold_state(&found.state, plan, words, None, false).map_err(|stop| match stop {
                Stop::Mismatched { files, .. } => Stop::Failed(format!("another run gave the tree the state {}, which is not what this import brings in, at: {}", base.snapshot, super::ended::shown_all(&files))),
                stop => stop,
            })?;
        }
        let hand = others.then(|| self.witnessed(base.position));
        if found.state.tree().published {
            if others {
                self.knows_anothers(&found, plan);
            } else {
                self.knows_its_own(tree, &base.snapshot, plan, documents);
            }
        }
        self.answer.snapshot = Some(base);
        Ok(hand)
    }

    // ── the folder's record ───────────────────────────────────────────

    /// Writes the record of the folder that a look was made of: the board, the
    /// person, the tree and which act made the folder, and nothing of its files
    /// (TREE-RECORD-1622). It names no state, so an export into it is refused.
    pub(super) fn write_record(&self, tree: &str, standing: &Standing, held: &Held) -> Result<(), Stop> {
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
            base: None,
            going: None,
            passed: Vec::new(),
            made_by,
        };
        held.write_alone(&config).map_err(|fault| Stop::Failed(format!("the state stands, and the folder's record was not written: {fault}")))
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
    /// The SHA-256 of each text that is the source's.
    sums: &'j mut Sums,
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
            None => whole && matches!(&entry.content, Content::File { reading, .. } if reading.cell.size == bytes.len() as u64 && reading.cell.hash == *blake3::hash(&bytes).as_bytes()),
        };
        if !same {
            self.wrong.insert(entry.path.clone());
        } else if uploaded(entry).is_none() {
            self.sums.insert(k, sha256(&bytes));
        }
    }
}
