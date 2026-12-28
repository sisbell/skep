//! What an earlier run of a published import left, read off the board.
//!
//! **It is read before anything else can end the run**, as soon as the project is
//! found: how far its record is public, how many pages of its files stand, and what
//! its private draft holds. Each is noted as it comes ([`Public`]), so a run that ends
//! between two of them says the first and that the second was not read. Whichever
//! check ends the line after that, another option or a file that this clone lacks,
//! the answer knows what is public.
//!
//! **A run that ended before it knew looks once more**
//! ([`Run::looks_once_more`]): one read that got no answer is no reason to leave a
//! person without the one thing they cannot take back. What still does not read is
//! said to be not read.
//!
//! [`Public`]: super::public::Public

use std::collections::BTreeSet;

use super::checks::{key_of_source, listed_with, open, read_source, said_of_itself, Stated};
use super::goes_on::laid_out;
use super::public::{Of, Stands};
use super::signed::Head;
use super::uploads::uploaded;
use super::{Answer, Lies, Run, Seat, Sent, SourceAt, Stop, Wanted};
use crate::board::frames::T_PATH;
use crate::board::Board;
use crate::halt::Halt;
use crate::leak_gate::OwnSecrets;
use crate::media::upload::deposits;
use crate::tree::home::{Came, Listed};
use crate::tree::plan::editions::Words;
use crate::tree::plan::said::Struck;
use crate::tree::plan::uploads::Stored;
use crate::tree::read::{Reached, Statement};
use crate::tree::record::Filesystem;
use crate::tree::source::{shown, Entry};

/// Returns `answer` with what is public, where the session that the act was to go under
/// did not open for want of an answer, for the cause `stop`: another is opened for that
/// one look. A board that nothing reaches is not asked again.
pub(super) fn told_without_a_session(board: &Board, wanted: &Wanted, own: &OwnSecrets, seat: &mut dyn Seat, filesystem: &dyn Filesystem, mut answer: Answer, stop: &Stop) -> Answer {
    let out_of_reach = matches!(stop, Stop::Lost(Halt::Dial(fault)) if !fault.reached());
    if answer.public.import == Of::ALook || out_of_reach || !stop.is_unanswered() || board.gave_no_answer_in_time() {
        return answer;
    }
    let Ok((health, session)) = open(board, seat, &answer.typed) else { return answer };
    answer.public.trusts_its_machine = said_of_itself(&health).1.ok();
    let mut run = Run::new(board, &session, wanted, own, seat, filesystem, answer);
    run.looks_once_more();
    run.answer
}

/// What of a stopped published import was read off the board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Far {
    /// The newest part of its record.
    pub head: Head,
    /// Its staging draft, where one is found.
    pub draft: Option<String>,
}

impl Run<'_> {
    /// Notes in the answer that no project of an earlier run stands, of all those
    /// that `stated` lists; and which empty pages among them one may have left.
    ///
    /// One that this run found before is off the list since: its words are public still.
    pub(super) fn none_stands(&mut self, stated: &Stated) {
        if self.answer.public.stands == Stands::Stopped {
            self.answer.designated = false;
            return;
        }
        let empty = |listed: &&Listed| listed.tree.published && matches!(listed.came, Came::Short(Reached::Tree));
        self.answer.public.begins(stated.iter().map(|(listed, _)| listed).filter(empty).map(|listed| listed.tree.address.clone()).collect());
    }

    /// Notes that the published project `listed` of this source stands whole.
    pub(super) fn one_is_whole(&mut self, listed: &Listed) {
        self.answer.public.is_whole();
        self.answer.tree = Some(listed.tree.address.clone());
        self.answer.record.clone_from(&listed.record);
        self.answer.designated = true;
    }

    /// Reads how far the stopped published import of the tree `tree` has come, whose
    /// record is `record`, by the board alone, and notes each thing in the answer as it
    /// is read.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub(super) fn reads_how_far(&mut self, tree: &str, record: &str) -> Result<Far, Stop> {
        let head = self.head_of(record)?;
        self.answer.public.has_come(head.extent);
        let pages = self.reader().every_in(&[tree.to_string()], &[T_PATH])?;
        self.answer.public.pages = Some(pages.len() as u64);
        if self.stranger {
            // A guest is shown no draft, which is no word on whether one stands.
            return Ok(Far { head, draft: None });
        }
        let draft = self.draft_of(record)?;
        let own = draft.as_ref().map_or(Ok(0), |draft| self.of_its_own(draft))?;
        self.answer.public.holds(draft.clone(), own);
        Ok(Far { head, draft })
    }

    /// Reads how many positions of its own the draft `draft` arranges: what was
    /// published of it stands there by the record's addresses.
    fn of_its_own(&self, draft: &str) -> Result<u64, Stop> {
        let stands = self.draft(draft)?.stands;
        Ok(self.arranged(draft, stands)?.spans.iter().filter(|span| span.document().as_deref() == Some(draft)).map(|span| span.width).sum())
    }

    /// Notes which files' words are among the first `extent` positions of a record
    /// that holds `entries` as `words` lays them out.
    pub(super) fn reaches_into(&mut self, entries: &[Entry], words: &Words, extent: u64) {
        let struck = Struck::scan(self.own.beside(Some(self.token)), entries.iter().map(|entry| entry.path.as_bytes()));
        self.answer.public.reaches(entries, words, extent, &|k| struck.over(&shown(entries[k].path.as_bytes())));
    }

    /// Notes in the answer each stored file of `entries` that lies on the board with
    /// nothing to name it yet, of the stopped import that has come so `far`: its cell
    /// stands in a later part than those that are public, and not in the draft.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub(super) fn sent_and_unnamed(&mut self, entries: &[Entry], words: &Words, far: &Far) -> Result<(), Stop> {
        let to_come = entries.iter().zip(&words.entries).filter(|(_, words)| words.content.end > far.head.extent).filter_map(|(entry, _)| Some((entry, uploaded(entry)?)));
        let mut to_come: Vec<_> = to_come.collect();
        if to_come.is_empty() {
            return Ok(());
        }
        let placed: BTreeSet<Stored> = far.draft.as_ref().map_or_else(|| Ok(BTreeSet::new()), |draft| self.cells_of_its_own(draft))?;
        to_come.retain(|(_, cell)| !placed.contains(&(cell.hash, cell.size)));
        let leased = deposits(self.board, Some(self.token)).map_err(|fault| Stop::NotRead(format!("what the account has sent was not read: {}", super::ended::said_of_an_upload(&fault))))?;
        let mut seen = BTreeSet::new();
        let sent = to_come.into_iter().filter_map(|(entry, cell)| {
            let content = (cell.hash, cell.size);
            let deposit = leased.find(cell).filter(|_| seen.insert(content))?;
            Some(Sent { path: entry.path.clone(), size: cell.size, expires: Some(deposit.expires), lies: Lies::Unplaced, content })
        });
        self.answer.sent = sent.collect();
        Ok(())
    }

    /// Reads what is public once more, where the run ended before it was read. What
    /// fails again leaves the answer as it is, which says that it was not read.
    pub(super) fn looks_once_more(&mut self) {
        let public = &self.answer.public;
        // A board that took the last request and answered nothing till the time ran out
        // is not asked again, twice more and each time as long: what was not read is
        // said to be not read.
        if public.import == Of::ALook || public.is_read() || self.board.gave_no_answer_in_time() {
            return;
        }
        // A guest reads all that is public, and a session that has ended nothing.
        for stranger in [false, true] {
            self.stranger = stranger;
            let looked = self.look_once_more();
            self.stranger = false;
            if looked.is_ok() || self.board.gave_no_answer_in_time() {
                return;
            }
        }
    }

    fn look_once_more(&mut self) -> Result<(), Stop> {
        if self.answer.public.stands == Stands::NotRead {
            self.finds_what_stands()?;
        }
        if self.answer.public.stands != Stands::Stopped {
            return Ok(());
        }
        let (Some(address), Some(record)) = (self.answer.tree.clone(), self.answer.record.clone()) else { return Ok(()) };
        let far = self.reads_how_far(&address, &record)?;
        let Some(begun) = self.answer.begun.clone() else { return Ok(()) };
        // Which files' words are out is said where this clone has them or, of a folder,
        // where its private draft has the list.
        let entries = if matches!(self.wanted.source, SourceAt::Commit { .. }) && self.answer.by_tree.is_none() {
            read_source(self.wanted, &begun.rule, self.own.beside(Some(self.token))).ok().map(|source| source.entries)
        } else {
            self.entries_taken(far.draft.as_deref())?
        };
        if let Some(entries) = entries {
            self.reaches_into(&entries, &laid_out(&begun.name, &entries), far.head.extent);
        }
        Ok(())
    }

    /// Finds the import that the line is of, and notes in the answer whether one
    /// stands.
    fn finds_what_stands(&mut self) -> Result<(), Stop> {
        let stated = self.trees()?;
        let found = match &self.answer.by_tree {
            Some(address) => stated.iter().find(|(listed, _)| listed.tree.address == *address).map(|(listed, stated)| (listed.clone(), stated.clone().and_then(Result::ok))),
            None => {
                let key = key_of_source(&self.wanted.source)?;
                let of_it: Vec<(Listed, Statement)> = listed_with(&stated, &key).collect();
                let unread = stated.iter().find(|(listed, stated)| listed.came.is_stopped() && matches!(stated, Some(Err(unread)) if unread.key.as_ref() == Some(&key)));
                let stopped = self.latest_stopped(&of_it)?;
                let finished = of_it.into_iter().find(|(listed, _)| listed.tree.published && listed.came.snapshot().is_some());
                unread.map(|(listed, _)| (listed.clone(), None)).or(stopped.or(finished).map(|(listed, statement)| (listed, Some(statement))))
            }
        };
        let Some((tree, statement)) = found else {
            self.none_stands(&stated);
            if self.answer.public.left_a_page() && self.answer.by_tree.is_none() {
                self.answer.public.import = Of::AProject;
            }
            return Ok(());
        };
        if !tree.tree.published {
            // What stands of a look is said where it is gone on with or given up.
            self.answer.public.import = Of::ALook;
            return Ok(());
        }
        if tree.came.snapshot().is_some() {
            self.answer.public.import = Of::AProject;
            self.one_is_whole(&tree);
            return Ok(());
        }
        self.stands_there(&tree);
        if let Some(statement) = statement {
            self.begun_by(&statement, tree.label.as_deref());
        }
        Ok(())
    }
}
