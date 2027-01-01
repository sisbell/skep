//! A change of a project: begun in private, and found again from the project.
//!
//! A change is one piece of work on a project's files, its maker's alone until it is
//! sealed (`one-change.md`). In this build one is begun, hidden, its files are edited by
//! exact words (the module `edit`), what its seal would make public is told (the module
//! `foreseen`), and it is handed in (the module `sealing`), which alone publishes
//! anything of it: what is asked for by hand lets none of it out
//! ([`unsealed`](crate::unsealed)). What a seal says anybody reads (the module
//! [`sealed`]), with what it does to each file (`shown`), what a newer one does otherwise (`since`) and where the change stands
//! ([`standing`]); and any account can say yes or no to it, or ask for another (the module
//! `judging`).
//!
//! **What a change stands in.** Three things, each a private one of its maker's:
//!
//! - the *staging draft*, one for a project, into which an account types the new
//!   words of its changes, their titles among them, and those of its judgments
//!   (CODE-ORGANIZATION-1129, CHANGE-SETS-1085). One link
//!   leads from it to the project ([`stages_for`], CODE-ORGANIZATION-1130);
//! - the *document of the change* ([`document`]), which names the state that the
//!   change is over, where its title stands, each file that it edits, and each that it
//!   brings in or takes out (CODE-ORGANIZATION-1122, CODE-ORGANIZATION-1123). What those do
//!   to the state is asked in one place (the module [`paths`]);
//! - the link from that document to the project ([`works_on`]), homed in the staging
//!   draft in which the change's title stands (CODE-ORGANIZATION-1142). A change is
//!   listed by it and by nothing else.
//!
//! No change's document names the staging draft among its files' drafts
//! (CODE-ORGANIZATION-1132).
//!
//! **The link goes last** ([`begin`]). The title is staged, then the document is made
//! and filled, and then the link is written: so a start that is stopped leaves
//! nothing that is listed and cannot be read. What it leaves is private, and leads
//! nowhere.
//!
//! **Two starts at one moment** may each make a staging draft. Each change keeps to
//! the one in which its own link stands, and a later start takes the one at the
//! lowest address. Where both write into one draft, the board refuses the second
//! write, and it is made again behind the first.
//!
//! **Found in one's own account alone** ([`open`]). An account reads the drafts of the
//! accounts above it and beneath it too, and can write in none of them, so a link in
//! another's document is passed over.
//!
//! **Whole, or not written out** ([`whole`]). A draft that has changed since the position
//! that the document gives for it holds an edit that was stopped, or is at work.
//!
//! **What is not known stops it** (CODE-ORGANIZATION-1128). [`read`] answers a [`Kept`]
//! only of a document that this build knows whole, and a write into one asks for that
//! value ([`Kept::enter`]), which nothing else makes. So no write goes into a change
//! of which anything was not known.
//!
//! **Whole, or not** ([`doubts`], [`Kept::has_left_out`]). A change is whole while each
//! draft that its document names stands as it did at the position that the document gives
//! for it, and the document names nothing that a move left out (CODE-ORGANIZATION-1125).
//! A draft that has changed since holds what a stopped run left, or what another run is
//! writing. Why each is in doubt, and what of its past the board still keeps, is
//! [`doubt`]'s; the maker's word that settles one is taken by [`mend`].
//!
//! **A new file** is brought in from a folder by the module [`bring`], private as an edit
//! is: its words are typed into the staging draft, its own draft quotes them, and the
//! document names it last.
//!
//! **A file is taken out** by the module [`take_out`]: one of the project by an entry that
//! says so, and one that the change itself brought in by letting that go. Either is one write
//! of the document, and no draft is touched.
//!
//! **Moved to a later state** by an act that does this alone (the module `update`,
//! CHANGE-SETS-1057), which writes the new drafts first and the document last. What takes
//! that write back, and what is said while it left something out, is [`back`]'s. What it
//! left out is shown again by `update::again`, until [`mend`] has its maker's word on it.
//!
//! **What is refused** ([`plan`]). No change is begun in a private look, which takes no
//! act, nor on a project that follows a git branch (CODE-ORGANIZATION-1111). Whether it
//! follows one is read off the record of its current state: an earlier state's may
//! name a branch that the project follows no longer. One whose record does not read is
//! refused too, since it is then not known (SP-14).
//!
//! **Who can read it all the same** ([`Plan::read_at_once_by`], CHANGE-SETS-1361) is
//! read before anything is written: who holds a live grant of the maker's whole
//! account. The accounts above and beneath the maker's read its drafts anyway.
//!
//! **Whose yes would let it in** is a module's of its own, [`whose`]: it reads the
//! project's record of its judges ([`judges`]), and [`judged`] which judgment of one
//! account holds. [`standing`] asks them.
//!
//! **Whether what a landing would rest on was really signed** is [`rests`]'s: the change, the
//! state beneath it, each yes and no, and the record of the judges, by one reading.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::address::{account_of, parent_account};
use crate::board::answers;
use crate::board::frames::{self, Content, MAX_WIRE_LIST, T_STAGES_FOR, T_WORKS_ON};
use crate::board::{acked_addr, acked_at, send_write, Answer, Board, Rejection, Token};
use crate::derive::{agent_space_of, hirer_of};
use crate::halt::{Halt, HALTED};
use crate::hex;
use crate::meta::{self, own_document, End, Form, FormFault};
use crate::publication::StoredIspan;
use crate::share::{issued, GrantState, Grantee};
use crate::sign::fresh_bytes;
use crate::tree::names;
use crate::tree::plan::digest::{Digest, BEGINS_A_CHANGE};
use crate::tree::read::{home_of, too_large, Asked, Found, Reader, Refusal};
use crate::tree::state::order;
use crate::unsealed::{one_document, values_of};

pub use crate::unsealed::document;

pub mod back;
pub mod bring;
pub mod doubt;
#[cfg(feature = "merge")]
pub mod edit;
#[cfg(feature = "merge")]
pub mod foreseen;
pub mod judged;
pub mod judges;
#[cfg(feature = "merge")]
pub mod judging;
pub mod mend;
pub mod paths;
pub mod rests;
pub mod sealed;
#[cfg(feature = "merge")]
pub mod sealing;
#[cfg(feature = "merge")]
pub mod shown;
#[cfg(feature = "merge")]
pub mod since;
pub mod standing;
pub mod take_out;
#[cfg(feature = "merge")]
pub mod update;
pub mod whole;
pub mod whose;

use document::{Document, Fault, File};

#[cfg(test)]
mod tests;

/// The most bytes that a title may have.
///
/// It is one line that a list shows beside others.
pub const MAX_TITLE_BYTES: usize = 500;

/// How often a write into the staging draft is made again where another run of the
/// same account wrote there first.
const TRIES: usize = 8;

// ── the two links ─────────────────────────────────────────────────────────

/// Composes the link from the staging draft `draft` to the project `tree`, homed in
/// the draft (CODE-ORGANIZATION-1130, CODE-ORGANIZATION-1403).
///
/// # Errors
///
/// [`FormFault::Document`] with the first that is no document's own address.
pub fn stages_for(draft: &str, tree: &str, id: Option<&str>) -> Result<Form, FormFault> {
    Ok(meta::form(draft, End::document(draft)?, End::document(tree)?, T_STAGES_FOR, id))
}

/// Composes the link from the change's document `document` to the project `tree`,
/// homed in the staging draft `draft` (CODE-ORGANIZATION-1142,
/// CODE-ORGANIZATION-1403).
///
/// # Errors
///
/// In this order: [`FormFault::Home`], [`FormFault::Document`].
pub fn works_on(draft: &str, document: &str, tree: &str, id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(draft).ok_or_else(|| FormFault::Home(draft.to_string()))?;
    Ok(meta::form(&home, End::document(document)?, End::document(tree)?, T_WORKS_ON, id))
}

/// Reads the links of the type `ty` that `account` keeps in its own documents and
/// that lead from one of those to the project `tree`: the home and the document of
/// each, in the order that they were written.
fn own_links(reader: &Reader<'_>, account: &str, tree: &str, from: Option<&str>, ty: &str) -> Result<Vec<(String, String)>, Refusal> {
    let own = |address: &str| account_of(address).as_deref() == Some(account);
    let mut links = reader.every(Asked { from, to: Some(tree), ty: &[ty], ..Asked::default() }, |link, value| {
        value.typed_exactly(ty) && value.to_exactly(tree) && home_of(link).is_some_and(own)
    })?;
    links.sort_by(|(a, one), (b, other)| one.at.cmp(&other.at).then_with(|| order(a, b)));
    Ok(links.iter().filter_map(|(link, value)| Some((home_of(link)?.to_string(), one_document(&value.from).filter(|document| own(document))?))).collect())
}

/// Finds the draft in which `account` stages its new words for the project `tree`:
/// the one at the lowest address where two starts made one each
/// (CODE-ORGANIZATION-1130).
///
/// **Cost.** One query.
///
/// # Errors
///
/// What fails of a read.
pub fn staging_draft(reader: &Reader<'_>, account: &str, tree: &str) -> Result<Option<String>, Refusal> {
    let drafts = own_links(reader, account, tree, None, T_STAGES_FOR)?;
    Ok(drafts.into_iter().filter(|(home, draft)| home == draft).map(|(_, draft)| draft).min_by(|a, b| order(a, b)))
}

// ── a change, read ────────────────────────────────────────────────────────

/// A change whose document was read, and is known whole.
///
/// Only [`read`] makes one, so that whoever writes into a change has read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    address: String,
    as_of: u64,
    document: Document,
}

/// Why a change was not read.
#[derive(Debug, Clone, PartialEq)]
pub enum Unread {
    /// The read failed, or the board refused it.
    Refused(Refusal),
    /// Its document holds something that this build does not know.
    Unknown(Fault),
}

impl From<Refusal> for Unread {
    fn from(refusal: Refusal) -> Unread {
        Unread::Refused(refusal)
    }
}

/// Reads the change whose document is at `address`, whole.
///
/// How much the document holds and what it holds are two reads, and another run may write
/// between them: as it brings a first file in, say, which writes the head and an entry at
/// once. Half of the one and half of the other are then no document that anybody wrote. So
/// one in which something is not known is read again, and is told so where it is met twice.
///
/// **Cost.** One `doc_metadata`, and one `retrieve_v` for each 131,072 files, or for
/// fewer where the board refuses one for its size; both again where something is not known.
///
/// # Errors
///
/// [`Unread::Unknown`] where anything in the document is not known
/// (CODE-ORGANIZATION-1128); what fails of a read.
pub fn read(reader: &Reader<'_>, address: &str) -> Result<Kept, Unread> {
    let mut met: Option<(u64, Fault)> = None;
    let mut tries = 0;
    loop {
        let (count, as_of) = stands(reader, address)?;
        let values = values_of::<Refusal, Refusal>(address, count, |frame| reader.op(frame), too_large)?;
        tries += 1;
        match Document::of(&values) {
            Ok(document) => return Ok(Kept { address: address.to_string(), as_of, document }),
            Err(fault) if tries == TRIES || met.as_ref() == Some(&(count, fault.clone())) => return Err(Unread::Unknown(fault)),
            Err(fault) => met = Some((count, fault)),
        }
    }
}

/// Returns how many positions the document at `address` has, and the position of the
/// board at which that was read.
fn stands(reader: &Reader<'_>, address: &str) -> Result<(u64, u64), Refusal> {
    let answer = reader.op(&frames::doc_metadata(&[address]))?;
    if let Some(rejection) = Rejection::of_one(&answer) {
        return Err(if rejection.code() == "doc_not_registered" { Refusal::NoDocument { address: address.to_string() } } else { Refusal::of(&rejection, address, &answer) });
    }
    let count = answers::sole_entry(&answer).and_then(answers::metadata).and_then(|meta| meta.own_count);
    count.zip(answer["as_of"].as_u64()).ok_or_else(|| Refusal::shape("doc_metadata"))
}

/// A file of a change whose draft has changed since the position that the change's
/// document gives for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doubt {
    /// The file, as the document names it.
    pub file: File,
    /// The position at which its draft last changed; `None` where the board does not
    /// say.
    pub changed_at: Option<u64>,
}

/// Returns the files whose drafts keep the change `kept` from being whole, in the order of
/// its document: none where it is whole (CODE-ORGANIZATION-1125). What a move left out
/// keeps it from that too, and is asked by [`Kept::has_left_out`].
///
/// A file that the change brings in is one of them, by its draft ([`Document::drafts`]).
///
/// **Cost.** One `doc_metadata` for each 4,096 files.
///
/// # Errors
///
/// What fails of a read.
pub fn doubts(reader: &Reader<'_>, kept: &Kept) -> Result<Vec<Doubt>, Refusal> {
    let files: Vec<File> = kept.document.drafts().collect();
    let draft = |file: &File| names::File { path: String::new(), link: String::new(), document: file.draft.clone(), version: None, executable: None };
    let drafts: Vec<names::File> = files.iter().map(draft).collect();
    let changed = reader.changed_at(&drafts.iter().collect::<Vec<_>>())?;
    let doubt = |(file, changed_at): (&File, Option<u64>)| changed_at.is_none_or(|at| at > file.position).then(|| Doubt { file: file.clone(), changed_at });
    Ok(files.iter().zip(changed).filter_map(doubt).collect())
}

/// Returns whether the change `kept`, of `account`, is listed among those of its
/// project: whether its start was ended (CODE-ORGANIZATION-1142).
///
/// **Cost.** One query.
///
/// # Errors
///
/// What fails of a read.
pub fn is_listed(reader: &Reader<'_>, account: &str, kept: &Kept) -> Result<bool, Refusal> {
    let Some(tree) = kept.tree() else { return Ok(false) };
    let home = kept.document.title.document();
    Ok(own_links(reader, account, tree, Some(&kept.address), T_WORKS_ON)?.iter().any(|(own, document)| Some(own) == home.as_ref() && *document == kept.address))
}

impl Kept {
    /// Returns the project that the change is of, by the state that it is over.
    pub fn tree(&self) -> Option<&str> {
        home_of(&self.document.state)
    }

    /// Returns the address of the change's document, by which the change is named
    /// until it is sealed (SOURCE-CLIENT-1721).
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Returns what the document says.
    pub fn document(&self) -> &Document {
        &self.document
    }

    /// Returns whether a move left something out of the change that is not settled yet: it
    /// is then not whole, however its drafts stand (CODE-ORGANIZATION-1139).
    pub fn has_left_out(&self) -> bool {
        !self.document.places.is_empty()
    }

    /// Writes `files` into the change's document: each in the place of the file's entry
    /// where it has one, and else behind the last. One that the change brings in is given by
    /// its draft ([`Document::drafts`]), and its entry takes the new position alone. No other
    /// entry is written, and all go in by one write or none. Returns the change as it then
    /// stands.
    ///
    /// The write is made against the position at which the document was read, so one
    /// that has changed since is left as it is (CODE-ORGANIZATION-1126).
    ///
    /// # Errors
    ///
    /// [`NotEntered::Fault`] where the document would be none that this build reads,
    /// with nothing sent; [`NotEntered::Moved`]; and what became of the write else.
    pub fn enter(&self, board: &Board, token: &Token, files: &[File]) -> Result<Kept, NotEntered> {
        let mut next = self.document.clone();
        let (mut replaced, mut brought, mut added) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
        for file in files {
            if let Some(k) = next.added.iter().position(|own| own.draft == file.file) {
                next.added[k].position = file.position;
                brought.insert(k);
                continue;
            }
            match next.files.iter().position(|own| own.file == file.file) {
                Some(k) => {
                    next.files[k] = file.clone();
                    if k < self.document.files.len() {
                        replaced.insert(k);
                    }
                }
                None => next.files.push(file.clone()),
            }
        }
        let values: Vec<Option<Vec<u8>>> = next.values().into_iter().map(|value| Some(value.into_bytes())).collect();
        Document::of(&values).map_err(NotEntered::Fault)?;
        let stood = self.document.files.len();
        added.extend(next.files[stood..].iter().map(File::value));
        // The entries of the files stand last, and a frame's changes ascend.
        let mut changes: Vec<Value> = brought.into_iter().map(|k| frames::minted_atoms(next.position_of_added(k), 1, &[next.added[k].value()])).collect();
        changes.extend(replaced.into_iter().map(|k| frames::minted_atoms(next.position_of(k), 1, &[next.files[k].value()])));
        if !added.is_empty() {
            changes.push(frames::minted_atoms(next.position_of(stood), 0, &added));
        }
        if changes.is_empty() {
            return Ok(self.clone());
        }
        let answer = write(board, token, &frames::edit(&self.address, &changes, self.as_of, Some(&id()))).map_err(|unwritten| match unwritten {
            Unwritten::Refused(rejection, _) if rejection.code() == "arrangement_moved" => NotEntered::Moved,
            unwritten => NotEntered::Unwritten(unwritten),
        })?;
        let as_of = acked_at(&answer).ok_or_else(|| NotEntered::Unwritten(Unwritten::Unknown("its answer names no position".to_string())))?;
        Ok(Kept { address: self.address.clone(), as_of, document: next })
    }
}

impl Kept {
    /// Writes `next` in the place of what the document says, by one write or none, as where
    /// files come in or go (SOURCE-CLIENT-1524). An entry that stays is not written. Returns
    /// the change as it then stands.
    ///
    /// **Precondition.** What `next` keeps of this document stands there in the same order.
    ///
    /// # Errors
    ///
    /// As [`Kept::enter`]'s.
    pub(crate) fn replaced_by(&self, board: &Board, token: &Token, next: Document) -> Result<Kept, NotEntered> {
        let (stood, values) = (self.document.values(), next.values());
        Document::of(&values.iter().map(|value| Some(value.clone().into_bytes())).collect::<Vec<_>>()).map_err(NotEntered::Fault)?;
        let mut stretches = stretches(&stood, &values);
        if stretches.is_empty() {
            return Ok(self.clone());
        }
        if stretches.len() > MAX_WIRE_LIST {
            stretches = vec![(1, stood.len() as u64, values)];
        }
        let changes: Vec<Value> = stretches.iter().map(|(at, width, values)| frames::minted_atoms(*at, *width, values)).collect();
        let answer = write(board, token, &frames::edit(&self.address, &changes, self.as_of, Some(&id()))).map_err(|unwritten| match unwritten {
            Unwritten::Refused(rejection, _) if rejection.code() == "arrangement_moved" => NotEntered::Moved,
            unwritten => NotEntered::Unwritten(unwritten),
        })?;
        let as_of = acked_at(&answer).ok_or_else(|| NotEntered::Unwritten(Unwritten::Unknown("its answer names no position".to_string())))?;
        Ok(Kept { address: self.address.clone(), as_of, document: next })
    }

    /// Writes into the change's document that `edition` is its edition, against the
    /// position at which the document was read (CODE-ORGANIZATION-1124). No entry of a file
    /// is written.
    ///
    /// # Errors
    ///
    /// As [`Kept::enter`]'s.
    #[cfg(feature = "merge")]
    pub(crate) fn names_edition(&self, board: &Board, token: &Token, edition: &str) -> Result<(), NotEntered> {
        let next = Document { edition: Some(edition.to_string()), ..self.document.clone() };
        let values: Vec<Option<Vec<u8>>> = next.values().into_iter().map(|value| Some(value.into_bytes())).collect();
        Document::of(&values).map_err(NotEntered::Fault)?;
        let change = frames::minted_atoms(1, 1, &[next.head()]);
        write(board, token, &frames::edit(&self.address, &[change], self.as_of, Some(&id()))).map(drop).map_err(|unwritten| match unwritten {
            Unwritten::Refused(rejection, _) if rejection.code() == "arrangement_moved" => NotEntered::Moved,
            unwritten => NotEntered::Unwritten(unwritten),
        })
    }

    /// Writes `next` in the place of what the document says: the state, each file's draft
    /// and each place that was left out go in by one write or none, as where the change is
    /// moved (CODE-ORGANIZATION-1138) or a place is settled. Returns the change as it then
    /// stands.
    ///
    /// **Precondition.** `next` has the files of this document in their order, and brings in
    /// and takes out what this one does.
    ///
    /// # Errors
    ///
    /// As [`Kept::enter`]'s; a board that has halted has refused nothing, and is told as one
    /// that may have taken the write.
    fn becomes(&self, board: &Board, token: &Token, next: Document) -> Result<Kept, NotEntered> {
        let values = next.values();
        Document::of(&values.iter().map(|value| Some(value.clone().into_bytes())).collect::<Vec<_>>()).map_err(NotEntered::Fault)?;
        debug_assert!(next.added == self.document.added && next.removed == self.document.removed, "what it brings in and takes out stays");
        // The head and the places are one stretch, and so is each run of entries that change.
        let mut stretches: Vec<(u64, u64, Vec<String>)> = vec![(1, self.document.places.len() as u64 + 1, values[..=next.places.len()].to_vec())];
        for (k, (own, file)) in self.document.files.iter().zip(&next.files).enumerate().filter(|(_, (own, file))| own != file) {
            debug_assert_eq!(own.file, file.file, "the files keep their order");
            let at = self.document.position_of(k);
            match stretches.last_mut().filter(|(from, width, _)| from + width == at) {
                Some((_, width, values)) => {
                    *width += 1;
                    values.push(file.value());
                }
                None => stretches.push((at, 1, vec![file.value()])),
            }
        }
        if stretches.len() > MAX_WIRE_LIST {
            stretches = vec![(1, self.document.position_of(self.document.files.len()) - 1, values)];
        }
        let changes: Vec<Value> = stretches.iter().map(|(at, width, values)| frames::minted_atoms(*at, *width, values)).collect();
        let answer = write(board, token, &frames::edit(&self.address, &changes, self.as_of, Some(&id()))).map_err(|unwritten| match unwritten {
            Unwritten::Refused(rejection, _) if rejection.code() == "arrangement_moved" => NotEntered::Moved,
            unwritten => NotEntered::Unwritten(unwritten),
        })?;
        let as_of = acked_at(&answer).ok_or_else(|| NotEntered::Unwritten(Unwritten::Unknown("its answer names no position".to_string())))?;
        Ok(Kept { address: self.address.clone(), as_of, document: next })
    }
}

/// Returns what makes `next` of `stood`, two lists of values of which none stands twice and
/// that keep what they share in one order: each stretch by its first position, from 1, how
/// many values go there, and those that come.
fn stretches(stood: &[String], next: &[String]) -> Vec<(u64, u64, Vec<String>)> {
    let places: BTreeMap<&str, usize> = next.iter().enumerate().map(|(k, value)| (value.as_str(), k)).collect();
    let (mut out, mut open, mut come) = (Vec::new(), (1, 0), 0);
    for (k, value) in stood.iter().enumerate() {
        match places.get(value.as_str()).filter(|at| **at >= come) {
            None => open.1 += 1,
            Some(at) => {
                if open.1 > 0 || *at > come {
                    out.push((open.0, open.1, next[come..*at].to_vec()));
                }
                (open, come) = ((k as u64 + 2, 0), at + 1);
            }
        }
    }
    if open.1 > 0 || come < next.len() {
        out.push((open.0, open.1, next[come..].to_vec()));
    }
    out
}

/// Why nothing was entered in a change, or it is not known whether anything was.
#[derive(Debug, Clone, PartialEq)]
pub enum NotEntered {
    /// The document would be none that this build reads. Nothing was sent.
    Fault(Fault),
    /// The document has changed since it was read. Nothing was written.
    Moved,
    /// What became of the write.
    Unwritten(Unwritten),
}

/// A change that its maker has open on a project.
#[derive(Debug, Clone, PartialEq)]
pub struct Open {
    /// The address of its document, which names it.
    pub address: String,
    /// Its title; or what in its document this build does not know.
    pub title: Result<Vec<u8>, NoTitle>,
}

/// Why the title of an open change is not told.
#[derive(Debug, Clone, PartialEq)]
pub enum NoTitle {
    /// Its document holds something that this build does not know.
    Unknown(Fault),
    /// The board holds no words where its document says that the title stands, or the
    /// title stands in another draft than the one that the change is listed from.
    NotThere {
        /// Where the document says that it stands.
        address: String,
    },
}

/// Finds the changes that `account` has open on the project `tree`, in the order that
/// they were begun (CODE-ORGANIZATION-1142).
///
/// In this build a change that was begun stays open, one that was handed in too: nothing
/// lands one or gives one up.
///
/// **Cost.** One query; for each change two reads, more only at more files than one
/// answer holds, and one for its title.
///
/// # Errors
///
/// What fails of a read. A change whose document this build does not know is no
/// error: it is listed, and what was met is named.
pub fn open(reader: &Reader<'_>, account: &str, tree: &str) -> Result<Vec<Open>, Refusal> {
    Ok(opened(reader, account, tree)?.0)
}

/// Finds them with, beside them, the addresses of those that a move left something out of
/// which is not settled.
fn opened(reader: &Reader<'_>, account: &str, tree: &str) -> Result<(Vec<Open>, Vec<String>), Refusal> {
    let (mut met, mut open, mut left_out) = (BTreeSet::new(), Vec::new(), Vec::new());
    for (home, address) in own_links(reader, account, tree, None, T_WORKS_ON)? {
        // A link that was sent twice names one change.
        if !met.insert(address.clone()) {
            continue;
        }
        let title = match read(reader, &address) {
            Ok(kept) => {
                left_out.extend(kept.has_left_out().then(|| address.clone()));
                title_of(reader, &home, &kept.document.title)?
            }
            Err(Unread::Unknown(fault)) => Err(NoTitle::Unknown(fault)),
            Err(Unread::Refused(refusal)) => return Err(refusal),
        };
        open.push(Open { address, title });
    }
    Ok((open, left_out))
}

/// Reads the title at `title`, of a change that is listed from the draft `home`.
fn title_of(reader: &Reader<'_>, home: &str, title: &StoredIspan) -> Result<Result<Vec<u8>, NoTitle>, Refusal> {
    let not_there = || NoTitle::NotThere { address: format!("{}.{}", title.chain, title.first) };
    if title.document().as_deref() != Some(home) {
        return Ok(Err(not_there()));
    }
    match reader.words("a change's title", 0, &[std::slice::from_ref(title)]) {
        Ok(words) => Ok(words.into_iter().next().ok_or_else(not_there)),
        Err(Refusal::NoWords { .. }) => Ok(Err(not_there())),
        Err(refusal) => Err(refusal),
    }
}

// ── before one is begun ───────────────────────────────────────────────────

/// What is wrong with a title.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitleFault {
    /// It holds no word.
    Empty,
    /// It holds a line's end or another control.
    Control,
    /// It is longer than [`MAX_TITLE_BYTES`].
    TooLong,
}

/// Returns the title that `text` gives: one line, with no space at either end.
///
/// # Errors
///
/// In this order: [`TitleFault::Empty`], [`TitleFault::Control`],
/// [`TitleFault::TooLong`].
pub fn title(text: &str) -> Result<&str, TitleFault> {
    let title = text.trim();
    if title.is_empty() {
        Err(TitleFault::Empty)
    } else if title.contains(|c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
        Err(TitleFault::Control)
    } else if title.len() > MAX_TITLE_BYTES {
        Err(TitleFault::TooLong)
    } else {
        Ok(title)
    }
}

/// A change that is about to be begun, with all that its maker is told before.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// The project.
    pub tree: String,
    /// What it is called, where it has a label.
    pub label: Option<Vec<u8>>,
    /// Its current state, which the change is to be over (CODE-ORGANIZATION-1119).
    pub state: String,
    /// The title.
    pub title: String,
    /// The account that the change will stand under.
    pub account: String,
    /// Each account above that one, the nearest first.
    pub above: Vec<String>,
    /// Whose agent the account is, where it is one's.
    pub hired_by: Option<String>,
    /// Whose space for agents it is, where it is one.
    pub space_of: Option<String>,
    /// Who holds a live grant of the whole account.
    pub readers: Vec<Grantee>,
    /// Whether the board trusts the machine that it runs on.
    pub trusts_its_machine: bool,
    /// The changes that the account has open on the project.
    pub open: Vec<Open>,
    /// Those of them that a move left something out of which is not settled, by address.
    pub left_out: Vec<String>,
    /// The account's staging draft for the project, where it has one.
    staging: Option<String>,
    /// The board, by the origin that it is dialed at and by its chain.
    board: (String, Option<String>),
}

/// Why no change is begun.
#[derive(Debug, Clone, PartialEq)]
pub enum NoPlan {
    /// The project is a private look, in which no act writes.
    Look,
    /// The project follows this branch of a git repository.
    Follows {
        /// The branch, by its full name.
        branch: Vec<u8>,
    },
    /// A read failed, or the board refused it.
    Refused(Refusal),
}

impl From<Refusal> for NoPlan {
    fn from(refusal: Refusal) -> NoPlan {
        NoPlan::Refused(refusal)
    }
}

impl From<Halt> for NoPlan {
    fn from(halt: Halt) -> NoPlan {
        NoPlan::Refused(Refusal::Halt(halt))
    }
}

/// Reads what a change called `title` would be, over the state `found`, the project's
/// current one, for `account`, whose session `token` is. Nothing is written.
///
/// **Cost.** The reads of the state's record and of the project's label; one query for
/// the staging draft; [`open`]'s; and the reads of who holds a grant of the account and
/// whose agent it is.
///
/// # Errors
///
/// In this order: [`NoPlan::Look`]; what fails of the read of the state's record, one
/// that does not read among it; [`NoPlan::Follows`]; what fails of another read.
///
/// **Precondition.** `reader` reads under `token`.
pub fn plan(board: &Board, token: &Token, reader: &mut Reader<'_>, account: &str, found: &Found, title: &str) -> Result<Plan, NoPlan> {
    let (tree, state) = (&found.acted.tree, &found.acted.snapshot);
    if !tree.published {
        return Err(NoPlan::Look);
    }
    if let Some(branch) = reader.made(state)?.statement.and_then(|statement| statement.reference) {
        return Err(NoPlan::Follows { branch });
    }
    let label = reader.label(&tree.address)?.map(|label| label.text);
    let (open, left_out) = opened(reader, account, &tree.address)?;
    let readers = issued(board, Some(token), account)?.into_iter().filter(|(grant, state)| *state == GrantState::Live && grant.is_over(account)).map(|(grant, _)| grant.grantee).collect();
    Ok(Plan {
        tree: tree.address.clone(),
        label,
        state: state.clone(),
        title: title.to_string(),
        account: account.to_string(),
        above: std::iter::successors(parent_account(account), |above| parent_account(above)).collect(),
        hired_by: hirer_of(board, account)?,
        space_of: agent_space_of(board, account)?,
        readers,
        trusts_its_machine: board.health()?.local_trust(),
        open,
        left_out,
        staging: staging_draft(reader, account, &tree.address)?,
        board: (board.dialed().to_string(), board.board_term()?.map(|term| hex::encode(&term.chain))),
    })
}

impl Plan {
    /// Returns who reads the change from its start and is no account above the
    /// maker's or beneath it: where there is one the start waits for a yes
    /// (CHANGE-SETS-1361), as a private import does.
    pub fn read_at_once_by(&self) -> Vec<&Grantee> {
        let beneath = |one: &str, other: &str| one == other || one.starts_with(&format!("{other}."));
        let is_kin = |reader: &str| beneath(reader, &self.account) || beneath(&self.account, reader);
        self.readers.iter().filter(|reader| reader.account().is_none_or(|reader| !is_kin(&reader.to_string()))).collect()
    }

    /// Returns the digest by which a yes to this very plan is given: over the board,
    /// the account, the project with its state, the title, who holds a grant, and the
    /// changes that are open.
    pub fn digest(&self) -> String {
        let mut digest = Digest::of(BEGINS_A_CHANGE);
        let (origin, chain) = &self.board;
        digest.maybe(chain.as_ref());
        for field in [origin, &self.account, &self.tree, &self.state, &self.title] {
            digest.field(field);
        }
        digest.maybe(self.label.as_ref());
        digest.list(self.readers.iter(), |digest, reader| digest.field(reader.text()));
        digest.list(self.open.iter(), |digest, open| {
            digest.field(&open.address);
            digest.maybe(open.title.as_ref().ok());
        });
        digest.end()
    }
}

// ── the start ─────────────────────────────────────────────────────────────

/// What became of a write that no acknowledgment came to.
#[derive(Debug, Clone, PartialEq)]
pub enum Unwritten {
    /// The board refused it, and wrote nothing: its rejection, and that as a halt.
    Refused(Rejection, Halt),
    /// The board may have taken it: why no answer says so.
    Unknown(String),
    /// It reached no board, or was refused as a whole.
    Failed(Halt),
    /// The board had ended the session.
    SessionEnded,
}

/// A change that was begun.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Begun {
    /// The address of its document, which names it (SOURCE-CLIENT-1721).
    pub address: String,
    /// The staging draft that its title stands in.
    pub staging: String,
}

/// How a start ended that began no change, or of which that is not known.
#[derive(Debug, Clone, PartialEq)]
pub struct Stopped {
    /// Why.
    pub why: Unwritten,
    /// The change's document, where the link that lists it was sent: whether the
    /// change stands is then not known. `None` where no change was begun.
    pub may_stand: Option<String>,
    /// Whether anything was written before: private words, which nothing lists.
    pub left: bool,
}

/// Begins the change that `plan` says, in private (CHANGE-SETS-1009).
///
/// The writes, in their order: the staging draft and its link to the project, where
/// the account has none; the title, behind what stands in that draft; the change's
/// document, and what it says; and last the link that lists it. An answer that is lost
/// is asked for once more under the same id, by which the board does nothing twice; and
/// where the last one's is lost for good, the link is looked for.
///
/// # Errors
///
/// [`Stopped`].
pub fn begin(board: &Board, token: &Token, reader: &Reader<'_>, plan: &Plan) -> Result<Begun, Stopped> {
    let mut left = false;
    let staged = staged_title(board, token, reader, plan, &mut left).and_then(|title| {
        let document = Document { state: plan.state.clone(), title, edition: None, places: Vec::new(), removed: Vec::new(), added: Vec::new(), files: Vec::new() };
        let (address, at) = mint(board, token, &plan.account, &mut left)?;
        let values = document.values();
        let head: Vec<Content<'_>> = values.iter().map(|value| Content::Atom(value)).collect();
        write(board, token, &frames::insert_values(&address, 1, &head, at, Some(&id())))?;
        Ok((address, document.title))
    });
    let stopped = |why: Unwritten, left: bool| Stopped { why, may_stand: None, left };
    let (address, title) = staged.map_err(|why| stopped(why, left))?;
    let staging = title.document().unwrap_or_default();
    let link = works_on(&staging, &address, &plan.tree, Some(&id())).map_err(|fault| stopped(no_form(&fault), left))?;
    match write(board, token, &link.frame) {
        Ok(_) => Ok(Begun { address, staging }),
        Err(Unwritten::Unknown(why)) => match own_links(reader, &plan.account, &plan.tree, Some(&address), T_WORKS_ON) {
            Ok(links) if !links.is_empty() => Ok(Begun { address, staging }),
            _ => Err(Stopped { why: Unwritten::Unknown(why), may_stand: Some(address), left }),
        },
        Err(why) => Err(stopped(why, left)),
    }
}

/// Puts the title into the staging draft, which is made where there is none, and
/// returns where it stands.
fn staged_title(board: &Board, token: &Token, reader: &Reader<'_>, plan: &Plan, left: &mut bool) -> Result<StoredIspan, Unwritten> {
    let draft = match &plan.staging {
        Some(draft) => draft.clone(),
        None => staging_made(board, token, &plan.account, &plan.tree, left)?,
    };
    types(board, token, reader, &draft, plan.title.as_bytes(), left)
}

/// Makes the draft in which `account` stages its new words for the project `tree`, with the
/// link that leads from it to the project (CODE-ORGANIZATION-1130), and returns its address.
fn staging_made(board: &Board, token: &Token, account: &str, tree: &str, left: &mut bool) -> Result<String, Unwritten> {
    let (draft, _) = mint(board, token, account, left)?;
    let link = stages_for(&draft, tree, Some(&id())).map_err(|fault| no_form(&fault))?;
    write(board, token, &link.frame)?;
    Ok(draft)
}

/// Puts `words` behind what stands in the staging draft `draft`, and returns where they
/// stand (CODE-ORGANIZATION-1129).
fn types(board: &Board, token: &Token, reader: &Reader<'_>, draft: &str, words: &[u8], left: &mut bool) -> Result<StoredIspan, Unwritten> {
    let words_are = std::str::from_utf8(words).map_or(Content::Bytes(words), Content::Text);
    types_all(board, token, reader, draft, &[words_are], words.len() as u64, left)
}

/// Puts `contents`, which have `width` positions, behind what stands in the staging draft
/// `draft`, by one write, and returns where they stand.
///
/// The write is made again where another run of the account wrote there first.
fn types_all(board: &Board, token: &Token, reader: &Reader<'_>, draft: &str, contents: &[Content<'_>], width: u64, left: &mut bool) -> Result<StoredIspan, Unwritten> {
    let mut tries = 0;
    loop {
        let (count, as_of) = stands(reader, draft).map_err(|refusal| match refusal {
            Refusal::SessionEnded => Unwritten::SessionEnded,
            Refusal::Halt(halt) => Unwritten::Failed(halt),
            refusal => Unwritten::Failed(Halt::face("the draft for new words was not read", refusal.to_string(), "type the same line again")),
        })?;
        tries += 1;
        match write(board, token, &frames::insert_values(draft, count + 1, contents, as_of, Some(&id()))) {
            Ok(answer) => {
                *left = true;
                let first = acked_addr(&answer).and_then(|address| address.rsplit_once('.')).and_then(|(chain, first)| Some((chain.to_string(), first.parse().ok()?)));
                let (chain, first) = first.ok_or_else(|| Unwritten::Unknown("its answer names no address".to_string()))?;
                return Ok(StoredIspan { chain, first, width });
            }
            // Another run of this account wrote there between the read and the write.
            Err(Unwritten::Refused(rejection, _)) if rejection.code() == "arrangement_moved" && tries < TRIES => {}
            Err(why) => return Err(why),
        }
    }
}

/// Makes a private draft of `account`'s, and returns its address and the position that
/// it was made at.
fn mint(board: &Board, token: &Token, account: &str, left: &mut bool) -> Result<(String, u64), Unwritten> {
    let answer = write(board, token, &frames::create_document(account, false, Some(&id())))?;
    *left = true;
    acked_addr(&answer).map(str::to_string).zip(acked_at(&answer)).ok_or_else(|| Unwritten::Unknown("its answer names no address".to_string()))
}

/// Sends a write, once more where its answer was lost, and returns its acknowledgment.
fn write(board: &Board, token: &Token, frame: &Value) -> Result<Value, Unwritten> {
    let asked = send_write(board, token, frame);
    let (may_stand, taken) = (asked.may_stand(), asked.taken);
    match asked.answer {
        Ok(Answer::Document(answer)) => match Rejection::of(&answer) {
            None => Ok(answer),
            // It may be typed against the state before its own first asking.
            Some(rejection) if taken && rejection.code() == "arrangement_moved" => Err(Unwritten::Unknown("no answer came, and asked again the board says that the draft has changed".to_string())),
            // It has refused nothing: what it was sent may stand once it is started again.
            Some(rejection) if rejection.code() == HALTED => Err(Unwritten::Unknown("the board has halted (`poisoned`): it takes no write until whoever runs it starts it again, and what it was sent before may stand then".to_string())),
            Some(rejection) => {
                let halt = rejection.refused(&answer);
                Err(Unwritten::Refused(rejection, halt))
            }
        },
        Ok(Answer::Closed) if taken => Err(Unwritten::Unknown("no answer came, and by then the board had ended the session".to_string())),
        Ok(Answer::Closed) => Err(Unwritten::SessionEnded),
        Err(halt) if may_stand => Err(Unwritten::Unknown(halt.in_a_line())),
        Err(halt) => Err(Unwritten::Failed(halt)),
    }
}

/// Returns what a link comes to that is not composed: an address that the board gave is
/// none of a document.
fn no_form(fault: &FormFault) -> Unwritten {
    Unwritten::Failed(Halt::face("a link of the change was not composed", format!("{fault:?}"), "this is a fault of the board's answer or of skep's own"))
}

/// Returns an id for a write that no other bears.
fn id() -> String {
    hex::encode(&fresh_bytes(12))
}
