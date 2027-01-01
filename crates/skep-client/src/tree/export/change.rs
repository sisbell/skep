//! A change laid over the state that it is made over, for a folder that shows it.
//!
//! What such a folder holds is the state that the change's document names, whatever
//! state the project has come to since (CODE-ORGANIZATION-1119), with each file that
//! the change edits read from its draft (CODE-ORGANIZATION-1120). Everything else of
//! the act is as at any other state: what differs is planned and written by the same
//! rules, and an edit made by hand is as safe.
//!
//! **What the change brings in and takes out** is laid over the state too
//! (CODE-ORGANIZATION-1123): the one is written from its draft, and the other is none of the
//! folder's files, and goes as any that a state has no more. A change whose paths do not go
//! with its state is not written.
//!
//! **A folder is in one change.** `--change` brings a project's folder into one, its
//! record names it from then on, and an export there writes it again. Another change,
//! another state and the project by itself each go into another folder.
//!
//! **Never a part of a change** (TREE-RECORD-1885). The change is asked to be whole
//! before anything is read of it, and once more when every file is in hand and the
//! folder is still as it was: each draft at the position that the change's document
//! gives for it, and the document as it was read. Where either has moved the run ends
//! with nothing written. One that this build does not know whole is not written
//! either (CODE-ORGANIZATION-1128), nor one that a move left something out of.
//!
//! **Behind its project** (CODE-ORGANIZATION-1141). Where the project has another state by
//! now, that is said, with the files of the change that are another there and the line that
//! moves the change.
//!
//! **Its maker's alone.** Until it is sealed a change is its maker's to work on, so it is
//! written out for the account whose it is and for no other, though the accounts above
//! and beneath it may read its drafts.

use std::collections::BTreeMap;

use crate::address::{account_of, document_of};
use crate::change::back::LeftOut;
use crate::change::document::{Fault, File, Met};
use crate::change::doubt::{looks, Look, Why};
use crate::change::foreseen::edition_of;
use crate::change::whole::{whole, NotWhole};
use crate::change::{paths, Kept, Unread};
use crate::tree::read::{Found, Notice, Reader, Refusal};
use crate::tree::record::Config;
use crate::tree::source::shown;

use super::{may_lack, At, RefusedPath, Run, Stop, Wanted};

/// The change that an export is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The address of its document, which names it.
    pub address: String,
    /// Its title, once it was read; `None` too where the board holds none.
    pub title: Option<Vec<u8>>,
    /// The public page on which it was handed in, once it was read, by its title where its
    /// document does not name it; `None` too where it was never handed in.
    pub edition: Option<String>,
}

impl Change {
    /// Returns its title and its address, as a sentence names it.
    pub(super) fn named(&self) -> String {
        match &self.title {
            Some(title) => format!("the change \"{}\" ({})", shown(title), self.address),
            None => format!("the change {}", self.address),
        }
    }
}

/// A change that was found whole, with the state it is over, itself laid over that.
pub(super) struct Laid {
    pub kept: Kept,
    pub found: Found,
}

/// Why a change is not written, and whether a board that was put back to an older copy
/// could be the cause.
type NotLaid = (Stop, bool);

impl Run<'_> {
    /// Returns the change that the folder is to show: the one that the line names, or the
    /// one that its record does.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where the folder is in another change; where the line names a
    /// state for a folder that is in one; and where the folder has no record yet.
    pub(super) fn change_of(&self, wanted: &Wanted, tree: Option<&str>, own: Option<&Config>) -> Result<Option<String>, Stop> {
        let typed = &self.answer.typed;
        let anew = tree.map_or_else(|| typed.exports_one_anew("the project's address"), |tree| typed.exports_anew(tree, ""));
        let held = own.and_then(Config::in_change);
        let Some(change) = wanted.change.as_deref().or(held) else { return Ok(None) };
        let named = shown(change.as_bytes());
        if own.is_none() {
            return Err(Stop::refused(format!("A change is written into a folder that shows its project already. So write the project out first, `{anew}`, and then type `{}` in that folder.", typed.exports_change(change))));
        }
        if let Some(held) = held.filter(|held| *held != change) {
            return Err(Stop::refused(format!("This folder is in the change {held}, and a folder is in one change. To see {named}, write the project into a new folder, `{anew}`, and then type `{}` in that one.", typed.exports_change(change))));
        }
        if wanted.at != At::Current {
            return Err(Stop::refused(format!("This folder is in the change {named}, and shows it over the one state that the change is made over. Another state, or the project without the change, goes into a new folder: `{anew}`, with the state that this line names.")));
        }
        Ok(Some(change.to_string()))
    }

    /// Finds `change` whole, and lays it over the state of `tree` that it is over.
    ///
    /// # Errors
    ///
    /// Why the change is not written.
    pub(super) fn laid(&mut self, change: &str, tree: &str, reader: &mut Reader<'_>) -> Result<Laid, NotLaid> {
        self.answer.change = Some(Change { address: change.to_string(), title: None, edition: None });
        let refused = |said: String| (Stop::refused(said), false);
        let read = not_read;
        let maker = account_of(change).unwrap_or_default();
        match self.account {
            None => return Err(refused(format!("{change} is a private change of {maker}'s, and is given to nobody who does not sign in. Name the key of {maker} by `--key` or `--dir`."))),
            Some(account) if account != maker => return Err(refused(format!("{change} is a change of {maker}'s, and this line is signed in as {account}. A change is its maker's alone until it is sealed, so it is written out for {maker}, by that account's key."))),
            Some(_) => {}
        }
        let kept = match whole(reader, change) {
            Ok(kept) => kept,
            Err(NotWhole::Unread(Unread::Refused(refusal))) => return Err(read(refusal)),
            Err(NotWhole::Unread(Unread::Unknown(fault))) => return Err(refused(not_known(change, &fault))),
            Err(NotWhole::LeftOut(kept)) => {
                self.answer.change = Some(self.titled(&kept, reader).map_err(read)?);
                let found = self.over(&kept, tree, reader)?;
                let later = self.later(&found, reader).map_err(read)?;
                let typed = &self.answer.typed;
                let left = |file: &str| kept.document().left_whole(file).map(|left| &left.path);
                let path_of = |file: &str| found.state.names().of(file).map(|named| &named.path).or_else(|| left(file)).map_or_else(|| file.to_string(), |path| shown(path.as_bytes()));
                let said = LeftOut::of(reader, &kept, later.as_ref()).map(|left| left.said(change, path_of, &typed.moves(change, tree), Some(&typed.mends(change, tree)), typed.settings())).unwrap_or_default();
                return Err((Stop::Refused { said: [vec!["Nothing is written of a change that is not whole, and the folder is as it was.".to_string()], said].concat(), paths: Vec::new() }, false));
            }
            Err(NotWhole::Moving) => return Err((self.edited_meanwhile(Vec::new()), false)),
            Err(NotWhole::Moved(kept, files)) => {
                self.answer.change = Some(self.titled(&kept, reader).map_err(read)?);
                // Their paths are the state's to tell.
                let found = self.over(&kept, tree, reader)?;
                let (looks, _) = looks(reader, &kept, found.state.at()).map_err(read)?;
                let said = self.not_whole(&looks, files.len(), &self.answer.typed.mends(change, tree));
                let paths = files.iter().map(|file| moved(file, &found)).collect();
                // A board that was put back lacks the edits too.
                return Err((Stop::Refused { said: vec![said], paths }, true));
            }
        };
        self.answer.change = Some(self.titled(&kept, reader).map_err(read)?);
        let found = self.over(&kept, tree, reader)?;
        let document = kept.document();
        self.answer.paths = (document.added.iter().map(|added| added.path.clone()).collect(), document.removed.iter().map(|removed| removed.path.clone()).collect());
        self.answer.behind = self.later(&found, reader).map(|later| later.map(|later| others(&kept, &found, &later))).map_err(|refusal| refusal.to_string()).transpose();
        let Found { acted, state, others } = found;
        let drafts: BTreeMap<String, String> = kept.document().files.iter().map(|file| (file.file.clone(), file.draft.clone())).collect();
        let strange: Vec<RefusedPath> = drafts.keys().filter(|file| state.names().of(file).is_none()).map(|file| RefusedPath::of(file, "that state has no such file")).collect();
        if !strange.is_empty() {
            return Err((Stop::Refused { said: vec![format!("The change {change} edits what the state it is over, {}, does not have, so this build does not know what it is. Nothing of it is written.", acted.snapshot)], paths: strange }, false));
        }
        Ok(Laid { kept, found: Found { state: state.laid_over(&drafts), acted, others } })
    }

    /// Says that the change is not whole, and what gets on: the line of an edit that was
    /// stopped, typed again, and then `mends`; or that one alone, where no such line
    /// finishes anything. `looks` are its `files` files in doubt, as they were looked at.
    fn not_whole(&self, looks: &[Look], files: usize, mends: &str) -> String {
        let named = capital(&self.answer.change.as_ref().map(Change::named).unwrap_or_default());
        let count = |n: usize, one: &str, many: &str| if n == 1 { format!("{one} of one file") } else { format!("{many} of {n} files") };
        let of = |why: Why| looks.iter().filter(|look| look.why == why).count();
        let (put_back, lost) = (of(Why::PutBack), of(Why::NotKept) + of(Why::Gone));
        // One that was finished meanwhile is told of as an edit at work.
        let written = files.saturating_sub(put_back + lost);
        let mut why = Vec::new();
        if written > 0 {
            why.push(format!("{} {} stopped before the change had it, or is still at work", count(written, "an edit", "edits"), if written == 1 { "was" } else { "were" }));
        }
        if put_back > 0 {
            why.push(format!("{} put back, and the change does not count that yet", count(put_back, "the draft", "the drafts") + if put_back == 1 { " was" } else { " were" }));
        }
        if lost > 0 {
            why.push(format!("{} written in since, and the board no longer keeps how it stood", count(lost, "the draft", "the drafts") + if lost == 1 { " was" } else { " were" }));
        }
        let gets_on = if written > 0 { format!("The line of that edit, typed again, finishes it; and then this one writes the change. Without that line, or where it does not: `{mends}` shows what is in doubt, and how it is settled.") } else { format!("No line typed again finishes that. `{mends}` shows what is in doubt, and how it is settled; and then this line writes the change.") };
        format!("{named} is not whole: {}. Nothing is written of a change that is not whole. {gets_on}", why.join("; "))
    }

    /// Finds the state that `kept` is made over, a state of `tree`, with what the change
    /// brings in and takes out laid over it.
    fn over(&self, kept: &Kept, tree: &str, reader: &mut Reader<'_>) -> Result<Found, NotLaid> {
        let state = &kept.document().state;
        if let Some(other) = document_of(state).filter(|other| other != tree) {
            return Err((Stop::refused(format!("{} is a change of the project {other}, and this folder is one of {tree}. It is written into a folder of its own project.", kept.address())), false));
        }
        let found = reader.at_address(state).map_err(not_read)?;
        if !kept.document().has_paths() {
            return Ok(found);
        }
        paths::laid(kept.document(), &found).map_err(|clashes| {
            let said = format!("The change {} does not go with the state it is over, {state}, so this build does not know what it does to the project. Nothing of it is written.", kept.address());
            (Stop::Refused { said: vec![said], paths: clashes.into_iter().map(|clash| RefusedPath::of(clash.path, clash.why)).collect() }, false)
        })
    }

    /// Finds the project's current state, where that is another than `found`.
    fn later(&self, found: &Found, reader: &mut Reader<'_>) -> Result<Option<Found>, Refusal> {
        let is_another = found.acted.notices.iter().any(|notice| matches!(notice, Notice::NotCurrent { current: Some(_) }));
        is_another.then(|| reader.current(&found.acted.tree.address)).transpose()
    }

    fn titled(&self, kept: &Kept, reader: &Reader<'_>) -> Result<Change, Refusal> {
        Ok(Change { address: kept.address().to_string(), title: kept.title(reader)?.ok(), edition: edition_of(reader, kept)? })
    }

    /// Asks, with every file in hand and none written, that the change is still as it
    /// was read (TREE-RECORD-1885).
    ///
    /// # Errors
    ///
    /// [`Stop::NotRead`] where a draft or the change's document has moved since; what
    /// fails of the read.
    pub(super) fn is_as_read(&self, laid: &Laid) -> Result<(), Stop> {
        let since = laid.kept.since(&self.reader())?;
        if since.is_nothing() {
            return Ok(());
        }
        Err(self.edited_meanwhile(since.files.iter().map(|file| moved(file, &laid.found)).collect()))
    }

    fn edited_meanwhile(&self, paths: Vec<RefusedPath>) -> Stop {
        let named = self.answer.change.as_ref().map(Change::named).unwrap_or_default();
        Stop::NotRead {
            said: format!(
                "{} was edited while this run read it, so nothing of it was written. The same line writes it once that edit is done; where the edit was stopped, its own line, typed again, finishes it first. Without that line, `{}` shows what is in doubt, and how it is settled.",
                capital(&named),
                self.answer.typed.mends(self.answer.change.as_ref().map_or("", |change| &change.address), self.answer.tree.as_deref().unwrap_or("<tree>"))
            ),
            paths,
            lost: false,
            halt: None,
        }
    }
}

/// Returns the files of the change `kept` that are another in the state `later` than in
/// `found`: each path, and the one that it has there, where it has one.
fn others(kept: &Kept, found: &Found, later: &Found) -> Vec<(String, Option<String>)> {
    let of = |found: &Found, file: &File| found.state.names().of(&file.file).map(|named| (named.path.clone(), named.version.clone()));
    let mut others: Vec<(String, Option<String>)> = kept.document().files.iter().filter(|file| of(found, file) != of(later, file)).map(|file| (of(found, file).map_or_else(|| file.file.clone(), |(path, _)| path), of(later, file).map(|(path, _)| path))).collect();
    others.sort();
    others
}

fn not_read(refusal: Refusal) -> NotLaid {
    let may_lack = may_lack(&refusal);
    (refusal.into(), may_lack)
}

/// Says of a file that its draft is not as the change's document has it. `found` is the
/// state, by which it has a path.
fn moved(file: &File, found: &Found) -> RefusedPath {
    let path = found.state.names().of(&file.file).map_or(&file.file, |named| &named.path);
    RefusedPath::of(path, format!("its draft, {}, does not stand as it did at position {}, where the change has it", file.draft, file.position))
}

/// Says what in the document at `change` this build does not know.
fn not_known(change: &str, fault: &Fault) -> String {
    let is_none = fault.position == 1 && matches!(fault.met, Met::Nothing | Met::NoValue | Met::NoObject | Met::Type(_));
    if is_none {
        return format!("What stands at {change} is no change that this build of skep knows: {fault}. `skep change new` gives the address of a change as it begins one.");
    }
    format!("The change {change} holds something that this build of skep does not know: {fault}. So nothing of it is written, since what is not known could be a part of it. A build that knows it can write it.")
}

fn capital(words: &str) -> String {
    let mut letters = words.chars();
    letters.next().map_or_else(String::new, |first| first.to_uppercase().chain(letters).collect())
}
