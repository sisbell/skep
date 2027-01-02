//! The seal of a change: what was foreseen, published by one act (CODE-ORGANIZATION-1146).
//!
//! [`hand_in`] takes what [`foresee`](super::foreseen::foresee) composed and its maker said
//! yes to, and sends that and nothing else. A line that is written into the change
//! meanwhile is in no part of it: the seal names words by their addresses, which no later
//! write alters (CHANGE-SETS-1028).
//!
//! **The proof comes first** ([`proven`], CODE-ORGANIZATION-1399). What the seal says is
//! laid over the state beneath, by the same code that a reader of it runs, and each file
//! is held to the change as it was read, by its bytes, by the SHA-256 of them and by whether it
//! may be run: a new one too, and of a gone one that it goes. Where
//! one differs, or the one of the two has a file that the other lacks, nothing is sent.
//!
//! **The writes, in their order.**
//!
//! 1. What was composed anew, the summary and the seal's own statement, is typed into the
//!    account's staging draft (CODE-ORGANIZATION-1129), by one write. It is private.
//! 2. At a change's first seal, where the account keeps no *document of links* for the
//!    project yet, one is made: a public page with no words, and the read-with link that
//!    leads to it from the project (CHANGE-SETS-1281, CODE-ORGANIZATION-1187). It is the
//!    first thing that is public, so it comes after the yes (CHANGE-SETS-1283).
//! 3. The publication: the edition's first version, with the link from the change to its
//!    project (CHANGE-SETS-1273); or its next one, in the place of the newest or refused
//!    (CODE-ORGANIZATION-1152). It holds no edition claim (CODE-ORGANIZATION-1135), puts
//!    nothing back into a draft and moves no draft's base (CODE-ORGANIZATION-1136), so the
//!    change stands as it stood and can be edited on.
//! 4. The change's document names the edition (CODE-ORGANIZATION-1124). It is private, and
//!    a run that is stopped ahead of it leaves nothing amiss: the next one finds the
//!    edition by the title.
//!
//! **A no that counts is looked for once more** ahead of the publication of a further seal,
//! behind everything else that could take time (CHANGE-SETS-1225), and so is a landing of the
//! last seal, which voids the yes (CHANGE-SETS-1364). Its maker may have read
//! the statement for minutes, and nothing takes a seal back. Where one holds, or the look
//! fails, nothing of the change goes out ([`Why::Declined`], [`Why::NotLooked`]). A change
//! that was never handed in has no seal for anybody to have said no to.
//!
//! **What the owner lets pass** of what looks like a secret is read again ahead of the
//! first write, ahead of the first public one and ahead of the last (PUB-3014).
//!
//! **A stop leaves the whole seal or none.** One publication is one transaction of the
//! board's. The title goes out with the first seal and the statement with each, and the
//! board lets no word of a draft out twice: so a request that comes late, or a second
//! program, makes no second edition and no second seal.
//!
//! **Where no answer says what became of a write** it is looked for ([`made_by`]), and
//! where the look finds nothing the act ends as not known ([`Stopped::may_stand`]). A
//! board that has halted answers `poisoned`, and what it was sent can stand all the same
//! once it is started again; so that is no refusal here.

use skep_identity::{entry_body_empty, ContentFreeOp};

use super::edit::Asks;
use super::foreseen::composed::{spelled, Composed};
use super::foreseen::lines::others;
use super::foreseen::{edition_of, made_by, AsRead, Foreseen, Is, Ready};
use super::sealed::says::{Edited, File, Gone, New};
use super::sealed::{self, sha256, Sealed};
use super::standing::{ahead::documents_of_links, declined, landed::is_in, Declined, InProject, NotRead};
use super::{acked_addr, acked_at, id, read, types_all, write, Kept, NotEntered, Unread, Unwritten, TRIES};
use crate::address::document_of;
use crate::allow::Lines as OwnersLines;
use crate::board::frames::{self, Content, T_FOR_TREE, T_READ_WITH};
use crate::board::{Board, Token};
use crate::leak_gate::{Stopped as Secret, Thing};
use crate::meta::{self, End};
use crate::sign::Signer;
use crate::text::draft;
use crate::tree::read::{FileRead, Reader, Refusal};
use crate::tree::signed::{attested, LeadsFrom, NotSigned, Onto, Publication, Rides};

#[cfg(test)]
mod tests;

/// Under whom a change is handed in.
#[derive(Clone, Copy)]
pub struct By<'b> {
    /// The board.
    pub board: &'b Board,
    /// The session of the change's maker.
    pub token: &'b Token,
    /// The maker's account.
    pub account: &'b str,
    /// The key that opened the session, by which each public write is signed.
    pub signer: &'b dyn Signer,
}

/// A change that was handed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedIn {
    /// The version that is the seal.
    pub seal: String,
    /// The change's edition.
    pub edition: String,
    /// The position of the board at which it was published, where the answer said it.
    pub at: Option<u64>,
    /// The document of links that this run made; `None` where one stood, or none was
    /// needed.
    pub links: Option<String>,
    /// The document of links that the link to it stands in, where this seal is the first:
    /// another run can have made one at the same moment as this.
    pub linked_in: Option<String>,
    /// Whether no answer to the publication came, and the seal was found by a look.
    pub was_found: bool,
    /// Why the change's document does not name the edition, where that is so.
    pub not_named: Option<String>,
}

/// Where a run was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Ahead of every write.
    Before,
    /// As the words were typed into the private draft.
    Typing,
    /// As the document of links was made.
    Links,
    /// As the link to it from the project was written.
    LeadingToLinks,
    /// As the seal was published.
    Seal,
    /// As the private draft for the words was made, which an account that only judges has
    /// none of yet.
    Staging,
    /// As a word on a seal was published.
    Word,
}

/// Why a change was not handed in, or why that is not known.
#[derive(Debug, Clone, PartialEq)]
pub enum Why {
    /// Laid over the state beneath, the seal does not give this file as the change has it.
    Differs(String),
    /// Something that looks like a secret stands in it, and the owner lets it pass no more.
    Secret(Box<Secret>),
    /// A newer seal of the change stands by now, this one, or its title is public by
    /// another page: `None`.
    Newer(Option<String>),
    /// A no that counts holds by now.
    Declined(Box<Declined>),
    /// Whether one does is not known.
    NotLooked(NotRead),
    /// The last seal has landed since the yes was given, or is not known to be out of the
    /// project any more (CHANGE-SETS-1364).
    Landed(InProject),
    /// The session came with no key to sign by, or the board gave nothing to sign over:
    /// why.
    NotSigned(String),
    /// What became of the write.
    Unwritten(Unwritten),
    /// A read failed.
    Failed(Refusal),
}

/// How an act ended that is not known to have handed the change in.
#[derive(Debug, Clone, PartialEq)]
pub struct Stopped {
    /// Why.
    pub why: Why,
    /// Where.
    pub step: Step,
    /// The document of links that this run made, which is public.
    pub links: Option<String>,
}

impl Stopped {
    /// Returns whether what this step makes may stand though no answer says so.
    pub fn may_stand(&self) -> bool {
        matches!(self.why, Why::Unwritten(Unwritten::Unknown(_)))
    }
}

/// Lays the seal over what stands beneath it, and holds each file to the change as it was
/// read.
///
/// # Errors
///
/// The path of the first file that differs, or that only one of the two has.
fn proven(composed: &Composed, ready: &Ready) -> Result<(), String> {
    let page = composed.page();
    let files = &composed.says.files;
    if let Some(own) = ready.files.iter().enumerate().find_map(|(k, own)| files.get(k).is_none_or(|file| !is_so(file, own, &page)).then_some(own)) {
        return Err(own.path.clone());
    }
    files.get(ready.files.len()).map_or(Ok(()), |file| Err(file.path().to_string()))
}

/// Returns whether `file`, over the version beneath and the page `page`, is what was read of
/// the change.
fn is_so(file: &File, own: &AsRead, page: &[u8]) -> bool {
    let gives = |parts| sealed::put_together(parts, &own.beneath, page, &own.public).as_deref() == Some(&own.words);
    let is_it = file.path() == own.path && file.beneath() == own.stands.as_ref().map(|(document, version)| (document.as_str(), version.as_str()));
    is_it && match (file, own.is) {
        (File::Edited(Edited { executable, sha256: Some(sums), parts, .. }), Is::Edited) => *executable == own.executable && sums.before == sha256(&own.beneath) && sums.after == sha256(&own.words) && gives(parts),
        (File::New(New { executable, sha256: sum, parts, .. }), Is::New) => *executable == own.executable && *sum == sha256(&own.words) && gives(parts),
        (File::Gone(Gone { sha256: sum, .. }), Is::Gone) => *sum == sha256(&own.beneath),
        _ => false,
    }
}

/// Alters what was composed, for a test of the proof.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alter {
    /// The first byte of the page's first new word of a file is another.
    AByte,
    /// Whether the first file may be run is the other way round.
    Executable,
    /// The SHA-256 of the first edited file as it was is another.
    Sum,
    /// The first file that goes is left out.
    WithoutTheGone,
}

/// [`hand_in`], what was composed altered first.
#[cfg(any(test, feature = "test-hooks"))]
pub fn hand_in_altered(by: &By<'_>, reader: &mut Reader<'_>, kept: &Kept, foreseen: &Foreseen, alter: Alter) -> Result<HandedIn, Stopped> {
    let mut foreseen = foreseen.clone();
    if let Some(ready) = &mut foreseen.ready {
        match alter {
            Alter::AByte => {
                let new = ready.composed.pieces.iter_mut().find(|piece| matches!(piece.is, super::foreseen::composed::Is::File(..)));
                new.into_iter().for_each(|piece| piece.words[0] ^= 1);
            }
            Alter::Executable => ready.composed.says.files.iter_mut().take(1).for_each(|file| if let File::Edited(Edited { executable, .. }) | File::New(New { executable, .. }) = file { *executable = !*executable }),
            Alter::Sum => {
                let first = ready.composed.says.files.iter_mut().find_map(|file| if let File::Edited(Edited { sha256, .. }) = file { sha256.as_mut() } else { None });
                first.into_iter().for_each(|sums| sums.before = sha256(b"another"));
            }
            Alter::WithoutTheGone => {
                let gone = ready.composed.says.files.iter().position(|file| matches!(file, File::Gone(_)));
                gone.into_iter().for_each(|k| drop(ready.composed.says.files.remove(k)));
            }
        }
    }
    hand_in(by, reader, kept, &foreseen)
}

/// Hands the change `kept` in: publishes what `foreseen` showed, and nothing else.
///
/// **Cost.** Where nothing stands in the way: one read of the staging draft and one write
/// into it; at a first seal the query for the document of links, and where there is none
/// two writes; at a further one [`declined`]'s reads; the publication; the owner's lines, up to three times, where they let anything pass;
/// one read of the change's document and one write into it at a first seal.
///
/// # Errors
///
/// [`Stopped`]. Nothing of the change is public then, but where [`Stopped::may_stand`]
/// says at [`Step::Seal`] that this is not known.
///
/// **Precondition.** The yes to `foreseen` was given; `reader` reads under the session of
/// `by`, which is the maker's.
pub fn hand_in(by: &By<'_>, reader: &mut Reader<'_>, kept: &Kept, foreseen: &Foreseen) -> Result<HandedIn, Stopped> {
    let mut run = Run { by, reader, kept, foreseen, step: Step::Before, links: None };
    run.hands_in().map_err(|why| Stopped { why, step: run.step, links: run.links })
}

struct Run<'r, 'b> {
    by: &'r By<'b>,
    reader: &'r Reader<'b>,
    kept: &'r Kept,
    foreseen: &'r Foreseen,
    step: Step,
    links: Option<String>,
}

impl From<Refusal> for Why {
    fn from(refusal: Refusal) -> Why {
        Why::Failed(refusal)
    }
}

impl From<NotSigned> for Why {
    fn from(not: NotSigned) -> Why {
        match not {
            NotSigned::Halt(halt) => Why::Failed(Refusal::Halt(halt)),
            NotSigned::NoRecord => Why::NotSigned("the board serves no first record of its own, over which each public write is signed".to_string()),
            NotSigned::NoKey => Why::NotSigned("the session came with no key to sign by".to_string()),
            NotSigned::NoAddress(text) => Why::NotSigned(format!("{text} is no address")),
        }
    }
}

impl Run<'_, '_> {
    fn hands_in(&mut self) -> Result<HandedIn, Why> {
        let (by, foreseen) = (self.by, self.foreseen);
        let ready = foreseen.ready.as_deref().ok_or_else(|| Why::NotSigned("the check for secrets stops it".to_string()))?;
        proven(&ready.composed, ready).map_err(Why::Differs)?;
        self.still(ready)?;

        self.step = Step::Typing;
        let statement = ready.composed.says.value();
        let mut contents = vec![Content::Text(&ready.composed.typed), Content::Atom(&statement)];
        contents.retain(|content| *content != Content::Text(""));
        let width = ready.composed.typed.len() as u64 + 1;
        let typed = types_all(by.board, by.token, self.reader, &foreseen.staging, &contents, width, &mut false).map_err(Why::Unwritten)?;

        self.step = Step::Links;
        // A later seal's edition is linked to since the first (CHANGE-SETS-1273).
        let links = if foreseen.prior.is_none() {
            let made = links_made(by, self.reader, &foreseen.tree, &|| self.still(ready));
            let made = made.map_err(|stopped| {
                (self.step, self.links) = (stopped.step, stopped.links);
                stopped.why
            })?;
            self.links = made.made;
            Some(made.document)
        } else {
            None
        };

        self.step = Step::Seal;
        self.still(ready)?;
        let ispans = spelled(&ready.composed.ispans(&typed));
        let things = ready.composed.things(&statement);
        let words: Vec<Thing<'_>> = things.iter().map(|(_, thing, _)| *thing).collect();
        let judged = ready.of_the_page.over_all(things, ispans).map_err(|unanswered| Why::NotSigned(unanswered.to_string()))?;
        let others = ready.composed.other_drafts(&foreseen.staging);
        let also: Vec<&str> = others.iter().map(String::as_str).collect();
        let onto = match (&foreseen.prior, &links) {
            (Some(prior), _) => Onto::InPlaceOf { document: &prior.edition, member: &prior.version, extent: prior.extent },
            (None, links) => Onto::New(Rides { home: links.as_deref().unwrap_or_default(), from: LeadsFrom::Document, to: &[&foreseen.tree], ty: T_FOR_TREE }),
        };
        let publication = Publication { account: by.account, onto, judged: &judged, words: &words, draft: &foreseen.staging, also: &also, places: &[], keep_base: true, id: &id() };
        let frame = publication.signed(by.board, Some(by.signer))?;
        self.is_not_declined()?;
        self.has_not_landed()?;
        let (seal, at, was_found) = match write(by.board, by.token, &frame) {
            Ok(answer) => match acked_addr(&answer) {
                Some(seal) => (seal.to_string(), acked_at(&answer), false),
                None => (self.found(ready, Why::Unwritten(Unwritten::Unknown("its answer names no address".to_string())))?, None, true),
            },
            // The board has the words, or a newer version: by this run's own request, whose
            // answer was lost, or by another's.
            Err(Unwritten::Refused(rejection, _)) if ["already_published", "head_moved", "base_superseded"].contains(&rejection.code()) => (self.found(ready, Why::Newer(None))?, None, true),
            Err(unwritten) => match Why::Unwritten(unwritten) {
                unknown @ Why::Unwritten(Unwritten::Unknown(_)) => (self.found(ready, unknown)?, None, true),
                why => return Err(why),
            },
        };
        let edition = document_of(&seal).unwrap_or_default();
        let not_named = names_the_edition(by, self.reader, self.kept.address(), &edition).err();
        Ok(HandedIn { seal, edition, at, links: self.links.clone(), linked_in: links, was_found, not_named })
    }

    /// Asks that what the owner let pass stands so still (PUB-3014).
    fn still(&self, ready: &Ready) -> Result<(), Why> {
        let By { board, token, account, .. } = *self.by;
        if ready.of_the_files.let_pass().is_empty() && ready.of_the_page.let_pass().is_empty() {
            return Ok(());
        }
        let lines = OwnersLines::read_for(board, token, account);
        for answer in [&ready.of_the_files, &ready.of_the_page] {
            answer.clone().still(&lines).map_err(|stopped| Why::Secret(Box::new(stopped)))?;
        }
        Ok(())
    }

    /// Asks that no no which counts holds by now (CHANGE-SETS-1225).
    fn is_not_declined(&self) -> Result<(), Why> {
        let Some(prior) = &self.foreseen.prior else { return Ok(()) };
        // What the run's own reader has read may be minutes old.
        match declined(self.by.board, &mut Reader::new(self.by.board, Some(self.by.token)), &prior.version) {
            Ok(None) => Ok(()),
            Ok(Some(declined)) => Err(Why::Declined(Box::new(declined))),
            Err(not) => Err(Why::NotLooked(not)),
        }
    }

    /// Asks that the last seal, which this one ends, has not landed since the yes was given.
    fn has_not_landed(&self) -> Result<(), Why> {
        let Some(prior) = self.foreseen.prior.as_ref().filter(|prior| prior.is_in == InProject::No) else { return Ok(()) };
        let mut reader = Reader::new(self.by.board, Some(self.by.token));
        let Ok(sealed) = sealed::read(&reader, &prior.version)? else { return Ok(()) };
        match is_in(&mut reader, &sealed)? {
            InProject::No => Ok(()),
            landed => Err(Why::Landed(landed)),
        }
    }

    /// Looks for the seal that this yes was given to; `else_` is what is so where it is
    /// not found.
    fn found(&self, ready: &Ready, else_: Why) -> Result<String, Why> {
        let By { board, account, .. } = *self.by;
        if let Ok(Some((sealed, _))) = made_by(board, account, self.reader, self.kept, &ready.digest) {
            return Ok(sealed.version);
        }
        // Another run's: it is told by its address.
        Err(match else_ {
            Why::Newer(_) => {
                let newest = edition_of(self.reader, self.kept).ok().flatten().and_then(|edition| sealed::newest(self.reader, &edition).ok().flatten());
                Why::Newer(newest.filter(|newest| self.foreseen.prior.as_ref().is_none_or(|prior| prior.version != *newest)))
            }
            else_ => else_,
        })
    }
}

/// The document of links that a run goes by.
pub(super) struct Links {
    /// The document that its link is to be homed in.
    pub(super) document: String,
    /// The one that this run made, where it made one.
    pub(super) made: Option<String>,
}

/// Finds the document of links of `by` for the project `tree`, made where there is none
/// (CHANGE-SETS-1281). `still` asks, ahead of each public write, whether what the owner lets
/// pass stands so.
///
/// Where another run made one at the same moment, the one at the lowest address is used:
/// each later link of either goes there.
///
/// # Errors
///
/// [`Stopped`], at [`Step::Links`] or [`Step::LeadingToLinks`].
pub(super) fn links_made(by: &By<'_>, reader: &Reader<'_>, tree: &str, still: &dyn Fn() -> Result<(), Why>) -> Result<Links, Stopped> {
    let By { board, token, account, signer } = *by;
    let at_first = |why| Stopped { why, step: Step::Links, links: None };
    if let Some(document) = document_of_links(reader, account, tree).map_err(|refusal| at_first(refusal.into()))? {
        return Ok(Links { document, made: None });
    }
    still().map_err(at_first)?;
    let frame = frames::create_document(account, true, Some(&id()));
    let frame = attested(board, Some(signer), account, frame, account, &entry_body_empty(ContentFreeOp::CreateNewDocument)).map_err(|not| at_first(not.into()))?;
    let answer = write(board, token, &frame).map_err(|unwritten| at_first(Why::Unwritten(unwritten)))?;
    let own = acked_addr(&answer).map(str::to_string).ok_or_else(|| at_first(Why::Unwritten(Unwritten::Unknown("its answer names no address".to_string()))))?;
    let behind = |why| Stopped { why, step: Step::LeadingToLinks, links: Some(own.clone()) };
    let link = reads_with(tree, &own);
    let frame = attested(board, Some(signer), account, link.frame, &own, &link.body).map_err(|not| behind(not.into()))?;
    let wrote = write(board, token, &frame).map_err(Why::Unwritten);
    // It is looked for: where it stands though no answer said so the run goes on.
    let found = match &wrote {
        Ok(_) | Err(Why::Unwritten(Unwritten::Unknown(_))) => document_of_links(reader, account, tree).ok().flatten(),
        Err(_) => None,
    };
    match (wrote, found) {
        (_, Some(document)) => Ok(Links { document, made: Some(own) }),
        (Ok(_), None) => Ok(Links { document: own.clone(), made: Some(own) }),
        (Err(why), None) => Err(behind(why)),
    }
}

/// Composes the link that leads from the project `tree` to `links`, an account's document
/// of links for it, homed in that document (CODE-ORGANIZATION-1187).
fn reads_with(tree: &str, links: &str) -> meta::Form {
    let end = |document: &str| End::document(document).unwrap_or_else(|_| End::empty());
    meta::form(links, end(tree), end(links), T_READ_WITH, Some(&id()))
}

/// Finds the document in which `account` keeps its links for the project `tree`: the
/// public one at the lowest address, where two runs have each made one
/// (CHANGE-SETS-1281). A public page that no link leads to from the project is none.
///
/// **Cost.** One query, and one `doc_metadata` for each document that it finds.
///
/// # Errors
///
/// What fails of a read.
pub fn document_of_links(reader: &Reader<'_>, account: &str, tree: &str) -> Result<Option<String>, Refusal> {
    Ok(documents_of_links(reader, account, tree)?.into_iter().next())
}

/// Writes into the change's document that `edition` is its edition, where it does not say
/// so yet: read again where another run wrote there first.
///
/// # Errors
///
/// Why it is not known to say so, as a clause. The seal stands all the same.
pub fn names_the_edition(by: &By<'_>, reader: &Reader<'_>, change: &str, edition: &str) -> Result<(), String> {
    let mut why = "other runs wrote there first, as often as it was tried".to_string();
    for _ in 0..TRIES {
        let kept = match read(reader, change) {
            Ok(kept) => kept,
            Err(Unread::Refused(refusal)) => return Err(refusal.to_string()),
            Err(Unread::Unknown(fault)) => return Err(fault.to_string()),
        };
        if kept.document().edition.as_deref() == Some(edition) {
            return Ok(());
        }
        match kept.names_edition(by.board, by.token, edition) {
            Ok(()) => return Ok(()),
            Err(NotEntered::Moved) => {}
            Err(NotEntered::Fault(fault)) => return Err(fault.to_string()),
            Err(NotEntered::Unwritten(Unwritten::Unknown(lost))) => why = lost,
            Err(NotEntered::Unwritten(Unwritten::Refused(_, halt) | Unwritten::Failed(halt))) => return Err(halt.in_a_line()),
            Err(NotEntered::Unwritten(Unwritten::SessionEnded)) => return Err("the board had ended the session".to_string()),
        }
    }
    Err(why)
}

/// A file of which a change has something else by now than it had as it was handed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Since {
    /// Its path, or its document where the state has no such file.
    pub path: String,
    /// The lines of it, as it stands now, that the seal does not have there.
    pub lines: Vec<u64>,
    /// How many lines that the seal has there are gone.
    pub gone: u64,
    /// Whether the change counts the edit: it does not where a line was stopped, or is
    /// still at work.
    pub is_whole: bool,
    /// What became of the file.
    pub what: Altered,
}

/// What became of a file in a change since its seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Altered {
    /// It was edited.
    Edited,
    /// It was brought in: all its lines are new.
    BroughtIn,
    /// It was taken out. Its lines are not counted.
    TakenOut,
    /// The seal brings it in, and the change lets go of it since.
    LetGo,
    /// The seal alters it or takes it out, and the change does nothing to it since.
    PutBack,
}

/// Reads what was done in the change at `change` since `sealed` was handed in: each
/// file that reads otherwise by now than the seal has it, one with an edit that was
/// stopped among them (CHANGE-SETS-1016, CHANGE-SETS-1028); each that was brought in or taken
/// out since; and each of which the seal says something that the change does no more. A file
/// that stands as the seal has it is not among them, a new one and a gone one neither.
///
/// **Cost.** The change's document and one `doc_metadata` for its drafts; and, where any was
/// written in since or the files are not the same, the reads of what the seal has and the text
/// of each such draft.
///
/// # Errors
///
/// What fails of a read, and a change or a seal that does not read by now, as a clause. So
/// is a change that was moved to another state since: its files have the project's new
/// lines too, which the seal lacks and nobody edited.
pub fn edited_since(by: &By<'_>, reader: &mut Reader<'_>, change: &str, sealed: &Sealed) -> Result<Vec<Since>, String> {
    let said = |refusal: Refusal| refusal.to_string();
    let kept = read(reader, change).map_err(|unread| match unread {
        Unread::Refused(refusal) => refusal.to_string(),
        Unread::Unknown(fault) => fault.to_string(),
    })?;
    if kept.document().state != sealed.says.state {
        return Err(format!("the change was moved to the state {} of the project since, so its files hold lines of the project's too that this seal does not have", kept.document().state));
    }
    let document = kept.document();
    let drafts: Vec<crate::change::document::File> = document.drafts().collect();
    let named: Vec<crate::tree::names::File> = drafts.iter().map(|file| crate::tree::names::File { path: String::new(), link: String::new(), document: file.draft.clone(), version: None, executable: None }).collect();
    let changed = reader.changed_at(&named.iter().collect::<Vec<_>>()).map_err(said)?;
    let is_later = |at: &Option<u64>| at.is_none_or(|at| at > sealed.says.read_at);
    // What the seal does that the change does no more: what it has is another thing by now.
    let edits = |document_of_it: &str| document.files.iter().any(|own| own.file == document_of_it);
    let takes_out = |document_of_it: &str| document.removed.iter().any(|own| own.file == document_of_it);
    let brings = |path: &str| document.added.iter().any(|own| own.path == path);
    let nothing = |path: &str, what| Since { path: path.to_string(), lines: Vec::new(), gone: 0, is_whole: true, what };
    let mut since: Vec<Since> = sealed.says.files.iter().filter_map(|file| match file {
        File::New(new) => (!brings(&new.path)).then(|| nothing(&new.path, Altered::LetGo)),
        File::Edited(Edited { path, file, .. }) => (!edits(file) && !takes_out(file)).then(|| nothing(path, Altered::PutBack)),
        // One that is edited since is told with its lines.
        File::Gone(Gone { path, file, .. }) => (!takes_out(file) && !drafts.iter().zip(&changed).any(|(own, at)| own.file == *file && is_later(at))).then(|| nothing(path, Altered::PutBack)),
    }).collect();
    let goes = |document_of_it: &str| sealed.says.files.iter().any(|file| matches!(file, File::Gone(gone) if gone.file == document_of_it));
    since.extend(document.removed.iter().filter(|removed| !goes(&removed.file)).map(|removed| nothing(&removed.path, Altered::TakenOut)));
    let written: Vec<_> = drafts.iter().zip(changed).filter(|(_, at)| is_later(at)).collect();
    if !written.is_empty() {
        let laid = sealed::files(reader, sealed).map_err(said)?.map_err(|no| format!("the seal {} does not read: {no}", sealed.version))?;
        let found = reader.at_address(&document.state).map_err(said)?;
        let asks = Asks { board: by.board, token: by.token, at: None };
        for (file, at) in written {
            let new = document.added.iter().find(|added| added.draft == file.file);
            let named = found.state.names().of(&file.file);
            let path = new.map(|new| new.path.clone()).or_else(|| named.map(|named| named.path.clone())).unwrap_or_else(|| file.file.clone());
            let sealed_so = laid.iter().find(|laid| match new {
                Some(new) => laid.file.is_none() && laid.path == new.path,
                None => laid.file.as_deref() == Some(file.file.as_str()),
            });
            let was = match (sealed_so, named.and_then(|named| named.version.as_deref())) {
                (Some(laid), _) => laid.bytes.clone(),
                (None, Some(version)) => match reader.text_at(version, crate::media::MAX_FILE_BYTES).map_err(said)?.came.read {
                    FileRead::Whole(bytes) => bytes,
                    _ => Vec::new(),
                },
                (None, None) => Vec::new(),
            };
            let now = match draft::read(&asks, &file.draft) {
                Ok(Ok(read)) => read.text.bytes,
                Ok(Err(_)) => return Err(format!("the draft of {path} does not read")),
                Err(halt) => return Err(halt.in_a_line()),
            };
            let (is_whole, comes) = (at.is_some_and(|at| at <= file.position), new.is_some() && sealed_so.is_none());
            if now != was || !is_whole || comes {
                let (lines, gone) = others(&was, &now);
                since.push(Since { path, lines, gone, is_whole, what: if comes { Altered::BroughtIn } else { Altered::Edited } });
            }
        }
    }
    since.sort_by(|one, other| one.path.cmp(&other.path));
    Ok(since)
}
