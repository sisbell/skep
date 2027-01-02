//! A change moved to the project's current state, by an act that does this alone
//! (CHANGE-SETS-1057).
//!
//! **What moves** (CODE-ORGANIZATION-1138). A file whose version the current state has as
//! the older one did keeps its draft and all that is in it. Each other one gets a new draft:
//! the current version, with each edit whose own lines and surroundings still stand there
//! put in the place of those lines (`lines`). Every word of it is placed by its address: the
//! maker's own by the one that it was typed at, each other by the project's. Whether a file
//! may be run is the state's to say, and no change of this build says it otherwise. A file
//! that the change brings in goes along with its draft as it is where its path is free there,
//! and one that it takes out where the project has it still, as it was.
//!
//! **What has landed is let go** (CODE-ORGANIZATION-1397). Where a seal of this change has
//! landed since (`landed`), the change is laid over the state that the landing made, so what
//! was edited since the seal is all that it still holds. A file with nothing of that is let
//! go whole; a file that the change had brought in and edited since is one that it edits
//! from then on. So is let go what another did alike to a whole file
//! (CODE-ORGANIZATION-1415): took the same one out, or brought the same words in at the same
//! path. Each is named ([`Moved::paths`]). Several landings of this change since are each let go
//! of, the one behind the other.
//!
//! **What does not** is left out run by run, and the change's document names each place
//! ([`Place`], CODE-ORGANIZATION-1139, CHANGE-SETS-1067). It is shown with what stood there
//! before, with both sides, and with each act of the project that altered it ([`Shown`],
//! CHANGE-SETS-1062, CHANGE-SETS-1063), a landing among them by the change that it brought in
//! and the maker of that, and not by whoever landed it ([`Brought`]); and so it is again, from that document, for as long
//! as its maker has not settled it (the module [`again`]). Where what met shows in no line, as
//! with a file that is gone, the file is left out whole, and is shown by the module [`apart`].
//!
//! **Files that others brought in or took out**, and that the change does nothing to, are
//! counted ([`Moved::others`]) and stop nothing.
//!
//! **What stops it** ([`Cause`]), with nothing written: a file of the change that the current
//! state has under another name; a landing of which it is not known what it did with the
//! change; and whatever of the two states or of a draft cannot be read as lines of text. All
//! of it is gathered before it is told.
//!
//! **The writes, in their order.** Each new draft is made from the older draft, so that the
//! board says of it whose it is from its first moment on, whether the change ever names it
//! or not ([`unsealed`](crate::unsealed)), but for that of a new file which has landed, made
//! from the project's version of it; and is then set to what it is to hold, with the
//! current version for its base. Then the older drafts and the document are looked at once
//! more, and where any has moved the move begins again. Last, one write of the document
//! names the state, the drafts and the places. A stop ahead of it leaves the change where
//! it was, and private drafts that nothing names.
//!
//! **An edit that is made meanwhile.** One that is in an older draft by the last look has
//! the move begin again. One that comes into it behind that look is out of the change: the
//! program that made it finds another draft named for the file, and says so (the module
//! `edit`); and the move looks once more behind its write, and names it too
//! ([`Moved::strays`]). An edit in a file that kept its draft stands where it stood.
//!
//! **A lost answer.** The write of the document is asked for once more under its `id`.
//! Where the word on it is lost for good the document is read: it says whether the move
//! stands, and else that is not known ([`Why::NotKnown`]).

use std::collections::{BTreeMap, BTreeSet};
use std::thread;
use std::time::Duration;

use serde_json::Value;

use super::document::{Added, Document, File, Kind, Left, Place, Removed, What};
use super::edit::Asks;
use super::foreseen::composed::spelled;
use super::foreseen::{cause_of, edition_of};
use super::paths as of_the_change;
use super::sealed_for::Seals;
use super::whole::{whole, NotWhole};
use super::{acked_addr, acked_at, id, read, sealed, write, Kept, NoTitle, NotEntered, Unread, Unwritten, TRIES};
use crate::address::account_of;
use crate::board::frames;
use crate::board::{Board, Token};
use crate::halt::Halt;
use crate::media::MAX_FILE_BYTES;
use crate::publication::enumerate::MAX_WIRE_ISPANS;
use crate::publication::StoredIspan;
use crate::text::compare::image;
use crate::text::draft;
use crate::tree::names::{Entry, File as Named};
use crate::tree::read::{Act, FileRead, Found, Passed, Reader, Refusal};
use crate::tree::source::class::is_text;

pub use super::sealed_for::Brought;

pub mod again;
pub mod apart;
mod landed;
mod lines;

use apart::{is_the_same, stands, Apart, Stands};
use landed::{Landing, Landings, Words};
use lines::{altered, cut, has_all_of, laid, spans_of, From as Comes, Known, Line, Numbers, Out, TooAlike};

/// How long is waited before a change that another run is editing is read again, and how
/// often.
const WAIT: Duration = Duration::from_millis(200);
const WAITS: usize = 5;

/// How many lines are shown around a place, on either side.
const AROUND: usize = 2;

/// What became of a change that was to be moved.
#[derive(Debug, Clone, PartialEq)]
pub enum Came {
    /// It was moved.
    Moved(Box<Moved>),
    /// It is over the project's current state already, and nothing was written.
    There(Box<Kept>),
}

/// A change that was moved.
#[derive(Debug, Clone, PartialEq)]
pub struct Moved {
    /// The change as it stands.
    pub kept: Kept,
    /// The state that it was over.
    pub from: String,
    /// The position of the write by which it was moved; `None` where that is not told, as
    /// where another run has written in the change since.
    pub at: Option<u64>,
    /// A position at which its document stood as it was before.
    pub before: u64,
    /// Each file that it edits and that the project has still, by path; one that is let go
    /// among them.
    pub files: Vec<FileMoved>,
    /// Each place that was left out, by path and by line.
    pub places: Vec<Shown>,
    /// Each file that was left out whole, by path.
    pub apart: Vec<Apart>,
    /// What became of each file that it brings in, takes out or edits in the project no more,
    /// by path.
    pub paths: Vec<PathMoved>,
    /// Each landing of a seal of this change, of which the change lets go, the oldest first.
    pub landed: Vec<LandedOf>,
    /// The files that others brought in and took out, and that the change does nothing to.
    pub others: Others,
    /// The older drafts that were written in behind the last look: what was put there is not
    /// in the change. Each file's path with its draft.
    pub strays: Vec<(String, String)>,
    /// Why whether there are any was not read, where it was not.
    pub not_looked: Option<String>,
}

/// A file of a change that was moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMoved {
    /// Its path.
    pub path: String,
    /// Its document.
    pub document: String,
    /// The draft that held it.
    pub was: String,
    /// The draft that holds it.
    pub is: String,
    /// Whether the project has another version of it by now.
    pub is_altered: bool,
    /// How many of the change's edits went along, where it is.
    pub along: usize,
    /// How many were left out.
    pub left_out: usize,
    /// Whether a seal of the change has landed with it, so that only what was edited since is
    /// counted.
    pub has_landed: bool,
    /// Whether the change holds nothing of it any more, since it was not edited after that.
    pub is_let_go: bool,
}

/// What became of a file as such, where the change does something to one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMoved {
    /// Its path.
    pub path: String,
    /// What the change did.
    pub what: What,
    /// The file's document, or the draft of one that the change brings in.
    pub document: String,
    /// What became of that.
    pub became: Became,
}

/// What became of what a change did to a file as such.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Became {
    /// It went along.
    Along,
    /// It is the project's by a landing of this change, and is let go.
    Landed,
    /// Another did just the same, and it is left to the project.
    Alike,
    /// The change had no edit in the file, which is gone: there was nothing to carry.
    Nothing,
    /// It was left out, and is its maker's to settle.
    LeftOut,
}

/// A landing of a seal of a change that was moved past it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandedOf {
    /// The state that it made.
    pub state: String,
    /// The seal.
    pub seal: String,
    /// The paths of the files that it did something to and that the change had undone since:
    /// each stays as the project has it.
    pub undone: Vec<String>,
}

/// The files of a project that others brought in and took out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Others {
    /// The path of each that came.
    pub came: Vec<String>,
    /// The path of each that went.
    pub went: Vec<String>,
}

/// A line as it is shown: its number in its text, and its bytes with the line end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Its number, from 1; `None` where the text that it stood in is not to be had.
    pub number: Option<u64>,
    /// Its bytes.
    pub words: Vec<u8>,
}

/// A place that a move left out, with all that is shown of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    /// What the change's document says of it.
    pub place: Place,
    /// The file's path.
    pub path: String,
    /// How many edits of the change were left out there.
    pub edits: usize,
    /// The lines as they stood in the older state.
    pub before: Vec<Row>,
    /// The lines as the change had them, numbered as in the older draft.
    pub change: Vec<Row>,
    /// The lines as the project has them, numbered as in its current version.
    pub project: Vec<Row>,
    /// The project's lines right above, and right below.
    pub around: (Vec<Row>, Vec<Row>),
    /// The number that the project's first line there has in the file as the change has it
    /// now, or that a line put in there would have.
    pub now_at: u64,
    /// Where the edit's old lines stand together at several places of the project's
    /// version, the first and the last line of each.
    pub stands: Vec<(u64, u64)>,
    /// Whether both sides have the very same words there.
    pub is_equal: bool,
    /// Where the project took lines of the place elsewhere in the file: the first one's
    /// number there, and how many.
    pub elsewhere: Option<(u64, u64)>,
    /// How many other edits of the change that are seen among its lines here went along.
    pub went_along: usize,
    /// Each act of the project since the older state that left other lines there, in order.
    pub acts: Vec<ActOn>,
}

/// An act of the project that altered a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActOn {
    /// The state that it made.
    pub state: String,
    /// The position of that.
    pub at: Option<u64>,
    /// When, in milliseconds since 1970, where the board says it.
    pub time: Option<u64>,
    /// The account that made the state.
    pub account: String,
    /// What the act was, by its record; `None` where that does not say.
    pub act: Option<Act>,
    /// The change that it brought in, where it was a landing; or why that is not known, as a
    /// clause. `None` of any other act.
    pub brought: Option<Result<Brought, String>>,
    /// What is wrong with the record, where it does not read.
    pub unread: Option<String>,
    /// Whether it took lines out there and put none in.
    pub only_took_out: bool,
}

/// What stops a move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// The current state has the file, which the change edits or takes out, at another path.
    Renamed {
        /// The file's document.
        file: String,
        /// The path that it had.
        path: String,
        /// The path that it has.
        now: String,
    },
    /// The file cannot be laid over the current version: why, as a clause.
    NotLaid {
        /// The file's document.
        file: String,
        /// Its path.
        path: String,
        /// Why.
        why: String,
    },
    /// Whether the act that made this state landed a seal of the change, or took one back, or
    /// what it did with what the change has is not known: why.
    NotTold {
        /// The state.
        state: String,
        /// Why.
        why: String,
    },
    /// The project follows this branch of a git repository by now.
    Follows {
        /// The branch, by its full name.
        branch: Vec<u8>,
    },
}

/// Why a change was not moved, or why that is not known.
#[derive(Debug, Clone, PartialEq)]
pub struct NotMoved {
    /// Why.
    pub why: Why,
    /// Whether private drafts were made before, which nothing names.
    pub wrote: bool,
}

/// What kept a change from being moved.
#[derive(Debug, Clone, PartialEq)]
pub enum Why {
    /// It is not whole.
    NotWhole(Box<Kept>),
    /// It was not read, or holds something that this build does not know.
    Unread(Unread),
    /// What stands in the way, all of it: the state that it is over, and the current one.
    Stops {
        /// The state that it is over.
        over: String,
        /// The project's current one.
        to: String,
        /// What stops it.
        causes: Vec<Cause>,
    },
    /// Other runs wrote in it, or in the project, as often as it was tried.
    Moving,
    /// A write ahead of the last was not made, or is not known to have been.
    Unwritten(Unwritten),
    /// No answer said whether the last write was made: why, and the state that the change
    /// was to be moved to.
    NotKnown {
        /// The state.
        to: String,
        /// Why.
        why: String,
    },
}

impl From<Refusal> for Why {
    fn from(refusal: Refusal) -> Why {
        Why::Unread(Unread::Refused(refusal))
    }
}

impl From<Halt> for Why {
    fn from(halt: Halt) -> Why {
        Refusal::Halt(halt).into()
    }
}

/// Moves the change whose document is at `change` to the current state of its project.
///
/// **Cost.** Each time that it is tried: the change's document and one `doc_metadata` for
/// each 4,096 drafts, twice; the older and the current state; of a change that was handed
/// in, the line of the project's states, and a query for each landing since. Of each file
/// that the project has altered: three texts and three images, and two writes. Where
/// anything is left out, each state between the two, and each version of those files. And
/// one write last.
///
/// # Errors
///
/// [`NotMoved`]. The change is then where it was, but at [`Why::NotKnown`].
///
/// **Precondition.** `token` is of the session of the change's maker, by whom the change
/// was found to be listed.
pub fn update(board: &Board, token: &Token, change: &str) -> Result<Came, NotMoved> {
    let mut run = Run { board, token, change, made: BTreeMap::new(), wrote: false };
    let mut waited = 0;
    for tried in 0..TRIES + WAITS {
        match run.tries() {
            Ok(Some(came)) => return Ok(came),
            Ok(None) => {}
            // Another run is between its two writes, or was stopped there.
            Err(Why::NotWhole(kept)) if tried > 0 && waited < WAITS && !kept.has_left_out() => {
                waited += 1;
                thread::sleep(WAIT);
            }
            Err(why) => return Err(NotMoved { why, wrote: run.wrote }),
        }
    }
    Err(NotMoved { why: Why::Moving, wrote: run.wrote })
}

/// One move under way.
struct Run<'r> {
    board: &'r Board,
    token: &'r Token,
    change: &'r str,
    /// The drafts that were made already, by the older draft with its position and the
    /// version that each is over.
    made: BTreeMap<(String, u64, String), (String, u64)>,
    wrote: bool,
}

/// A text by its lines.
struct Side {
    bytes: Vec<u8>,
    lines: Vec<Line>,
}

impl Side {
    fn rows(&self, range: std::ops::Range<usize>) -> Vec<Row> {
        range.map(|k| Row { number: Some(k as u64 + 1), words: self.bytes[self.lines[k].at.clone()].to_vec() }).collect()
    }
}

/// A file that the project has altered, laid over its current version.
struct Over<'f> {
    /// The file with the draft that the change has it in.
    own: File,
    new: &'f Named,
    /// The state that the edits were made over, with its position.
    over: (&'f str, u64),
    /// The version that it has there, and the current one.
    versions: [&'f str; 2],
    /// As it stood, as the change has it, and as the project has it.
    sides: [Side; 3],
    lines: Vec<Comes>,
    along: usize,
    out: Vec<Out>,
    /// Whether the change's side is a text that it had, and no more than lines of one.
    is_numbered: bool,
    /// Whether the board records what the older draft was made from: nothing, where the
    /// change had brought the file in.
    has_base: bool,
}

impl Over<'_> {
    /// Returns the addresses of the file's words as the change is to have it.
    fn spans(&self) -> Vec<StoredIspan> {
        let [_, change, project] = &self.sides;
        let lines: Vec<Line> = self.lines.iter().map(|line| match line {
            Comes::Project(k) => project.lines[*k].clone(),
            Comes::Change(k) => change.lines[*k].clone(),
        }).collect();
        spans_of(&lines)
    }

    /// Returns what the change's document is to say of the place `out`.
    fn place(&self, out: &Out) -> Place {
        let [before, change, project] = &self.sides;
        Place {
            file: self.own.file.clone(),
            kind: out.kind,
            state: self.over.0.to_string(),
            draft: self.own.draft.clone(),
            before: spans_of(&before.lines[out.before.clone()]),
            change: spans_of(&change.lines[out.change.clone()]),
            project: spans_of(&project.lines[out.project.clone()]),
            above: out.before.start.checked_sub(1).map(|k| before.lines[k].spans.clone()),
            below: before.lines.get(out.before.end).map(|line| line.spans.clone()),
            copy: out.copy,
        }
    }

    fn shown(&self, out: &Out, acts: Vec<ActOn>) -> Shown {
        let [before, change, project] = &self.sides;
        let number = |k: usize| k as u64 + 1;
        // Where the project's line `k` stands in the file as it is now.
        let now = |k: usize| self.lines.iter().position(|line| *line == Comes::Project(k)).map(number);
        let now_at = if out.project.is_empty() { out.project.start.checked_sub(1).and_then(now).map_or(1, |above| above + 1) } else { now(out.project.start).unwrap_or(number(out.project.start)) };
        let (mut change_rows, project_rows) = (change.rows(out.change.clone()), project.rows(out.project.clone()));
        if !self.is_numbered {
            change_rows.iter_mut().for_each(|row| row.number = None);
        }
        let words = |rows: &[Row]| rows.iter().flat_map(|row| row.words.clone()).collect::<Vec<u8>>();
        Shown {
            place: self.place(out),
            path: self.new.path.clone(),
            edits: out.runs,
            before: before.rows(out.before.clone()),
            is_equal: words(&change_rows) == words(&project_rows),
            change: change_rows,
            project: project_rows,
            around: (project.rows(out.project.start.saturating_sub(AROUND)..out.project.start), project.rows(out.project.end..(out.project.end + AROUND).min(project.lines.len()))),
            now_at,
            stands: out.stands.iter().map(|range| (number(range.start), number(range.end.max(range.start + 1) - 1))).collect(),
            elsewhere: out.elsewhere.map(|(first, count)| (number(first), count as u64)),
            went_along: out.went_along,
            acts,
        }
    }
}

impl Run<'_> {
    /// Moves the change as it stands, `None` where something moved meanwhile, so that it is
    /// to be tried again.
    fn tries(&mut self) -> Result<Option<Came>, Why> {
        let mut reader = Reader::new(self.board, Some(self.token));
        let kept = whole(&reader, self.change).map_err(|not| match not {
            NotWhole::Unread(unread) => Why::Unread(unread),
            NotWhole::Moved(kept, _) | NotWhole::LeftOut(kept) => Why::NotWhole(kept),
            NotWhole::Moving => Why::Moving,
        })?;
        let state = kept.document().state.clone();
        let tree = kept.tree().unwrap_or_default().to_string();
        let current = reader.current(&tree)?;
        if current.acted.snapshot == state {
            return Ok(Some(Came::There(Box::new(kept))));
        }
        let old = reader.at_address(&state)?;
        let mut seals = Seals::new(&reader, &tree);
        let (landings, causes) = self.of_the_project(&mut reader, &mut seals, &kept, &old, &current)?;
        let mut sorted = Sorted { old: &old, current: &current, landings: landings.as_ref(), causes, files: Vec::new(), over: Vec::new(), paths: Vec::new(), left: Vec::new(), removed: Vec::new(), added: Vec::new(), replaced: Vec::new() };
        for own in &kept.document().files {
            if self.edited(&reader, &mut sorted, own)?.is_none() {
                return Ok(None);
            }
        }
        kept.document().removed.iter().for_each(|removed| sorted.taken_out(removed));
        for added in &kept.document().added {
            if self.brought_in(&reader, &mut sorted, added)?.is_none() {
                return Ok(None);
            }
        }
        let Sorted { causes, files, mut over, mut paths, mut left, removed, added, replaced, .. } = sorted;
        if !causes.is_empty() {
            return Err(Why::Stops { over: state, to: current.acted.snapshot, causes });
        }
        over.sort_by(|one, other| one.new.path.cmp(&other.new.path));
        left.sort_by(|one, other| one.path.cmp(&other.path).then(one.what.cmp(&other.what)));
        paths.sort_by(|one, other| one.path.cmp(&other.path).then(one.what.cmp(&other.what)));
        let mut acts = acts_on(self, &mut reader, &mut seals, &old, &current, &over)?.into_iter();
        let places: Vec<Shown> = over.iter().flat_map(|file| file.out.iter().map(move |out| (file, out))).map(|(file, out)| file.shown(out, acts.next().unwrap_or_default())).collect();
        let mut apart = Vec::with_capacity(left.len());
        for left in &left {
            apart.push(apart::shown(&mut reader, &mut seals, left, &current)?);
        }
        let landed = landings.as_ref().map(|landings| landed_of(landings, kept.document(), &files)).unwrap_or_default();
        let others = others(&old, &current, landings.as_ref(), kept.document(), &left);

        let mut next = Document { state: current.acted.snapshot.clone(), places: places.iter().map(|shown| shown.place.clone()).collect(), left, removed, added, files: files.iter().filter(|file| file.stays).map(|file| file.own.clone()).collect(), ..kept.document().clone() };
        if let Err(clashes) = of_the_change::laid(&next, &current) {
            let causes = clashes.into_iter().map(|clash| Cause::NotLaid { file: clash.path.clone(), path: clash.path, why: clash.why }).collect();
            return Err(Why::Stops { over: state, to: current.acted.snapshot, causes });
        }

        // From here on it writes.
        for file in &over {
            let made = match self.draft_of(file) {
                Ok(made) => made,
                // The older draft can be another by now than the one that was read.
                Err(Unwritten::Refused(..)) if !kept.since(&reader)?.is_nothing() => return Ok(None),
                Err(why) => return Err(Why::Unwritten(why)),
            };
            if let Some(entry) = next.files.iter_mut().find(|entry| entry.file == file.own.file) {
                (entry.draft, entry.position) = made;
            }
        }
        if !kept.since(&reader)?.is_nothing() {
            return Ok(None);
        }
        let (now, at) = match kept.replaced_by(self.board, self.token, next.clone()) {
            Ok(now) => (now.clone(), Some(now.as_of)),
            Err(NotEntered::Moved) => return Ok(None),
            Err(NotEntered::Fault(fault)) => return Err(Why::Unread(Unread::Unknown(fault))),
            Err(NotEntered::Unwritten(Unwritten::Unknown(why))) => match read(&reader, self.change) {
                // It stands, or stood and was edited since.
                Ok(now) if now.document.state == next.state && now.document.places == next.places && now.document.left == next.left && now.document.removed == next.removed && over.iter().all(|file| now.document.files.iter().any(|own| next.files.iter().any(|entry| entry.file == file.own.file && own.draft == entry.draft))) => {
                    let at = if now.document == next { super::back::written_at(&reader, &now).ok().flatten() } else { None };
                    (now, at)
                }
                _ => return Err(Why::NotKnown { to: next.state, why }),
            },
            Err(NotEntered::Unwritten(why)) => return Err(Why::Unwritten(why)),
        };
        let (strays, not_looked) = match strays(&reader, &replaced) {
            Ok(strays) => (strays, None),
            Err(refusal) => (Vec::new(), Some(refusal.to_string())),
        };
        let mut told: Vec<FileMoved> = files
            .iter()
            .map(|Goes { own, path, has_landed, stays, .. }| {
                let file = over.iter().find(|file| file.own.file == own.file);
                let is = next.files.iter().find(|entry| entry.file == own.file).map_or(&own.draft, |entry| &entry.draft);
                FileMoved {
                    path: path.clone(),
                    document: own.file.clone(),
                    was: own.draft.clone(),
                    is: is.clone(),
                    is_altered: file.is_some(),
                    along: file.map_or(0, |file| file.along),
                    left_out: file.map_or(0, |file| file.out.iter().map(|out| out.runs).sum()),
                    has_landed: *has_landed,
                    is_let_go: !stays,
                }
            })
            .collect();
        told.sort_by(|one, other| one.path.cmp(&other.path));
        Ok(Some(Came::Moved(Box::new(Moved { before: kept.as_of, kept: now, from: state, at, files: told, places, apart, paths, landed, others, strays, not_looked }))))
    }

    /// Returns the landings of seals of this change since `old`, where there is one that
    /// stands, and what of the project itself stops the move: that it follows a git branch by
    /// now, and each state of which it is not known what it did with the change.
    fn of_the_project(&self, reader: &mut Reader<'_>, seals: &mut Seals<'_>, kept: &Kept, old: &Found, current: &Found) -> Result<(Option<Landings>, Vec<Cause>), Refusal> {
        let mut causes = Vec::new();
        match reader.made(&current.acted.snapshot) {
            Ok(made) => causes.extend(made.statement.and_then(|statement| statement.reference).map(|branch| Cause::Follows { branch })),
            Err(Refusal::Statement { snapshot, fault }) => causes.push(Cause::NotTold { state: snapshot, why: format!("the statement of its record {fault}, so whether the project follows a git branch is not known either") }),
            Err(refusal) => return Err(refusal),
        }
        if edition_of(reader, kept)?.is_none() {
            return Ok((None, causes));
        }
        let passed = since(reader, old, current)?;
        Ok(match landed::of(reader, seals, kept, old, &passed)? {
            Ok(landings) => (landings, causes),
            Err(more) => (None, causes.into_iter().chain(more).collect()),
        })
    }

    /// Sorts a file that the change edits; `None` where its draft moved meanwhile.
    fn edited<'f>(&self, reader: &Reader<'_>, sorted: &mut Sorted<'f>, own: &File) -> Result<Option<()>, Why> {
        let Some(was) = sorted.old.state.names().of(&own.file) else {
            sorted.causes.push(Cause::NotLaid { file: own.file.clone(), path: own.file.clone(), why: "the state that the change is over has no such file".to_string() });
            return Ok(Some(()));
        };
        let begun = match sorted.landings {
            Some(_) => reader.metadata(&own.draft)?.and_then(|entry| entry["at"].as_u64()),
            None => None,
        };
        let mut landed = sorted.landings.and_then(|landings| landings.altered(&own.file, begun));
        let base = landed.map(|(_, version)| version).or(was.version.as_deref());
        for (landing, version) in sorted.landings.into_iter().flat_map(|landings| landings.later(&own.file, begun)) {
            let Some(base) = base else { break };
            match self.held_to(reader, own, [base, version], landing)? {
                None => return Ok(None),
                Some(HeldTo::Neither) => {}
                Some(HeldTo::HasAllOfIt) => {
                    landed = Some((landing, version));
                    break;
                }
                Some(HeldTo::IsAllInIt) => {
                    sorted.replaced.push((was.path.clone(), own.draft.clone(), own.position));
                    match sorted.current.state.names().of(&own.file) {
                        Some(_) => sorted.files.push(Goes { own: own.clone(), path: was.path.clone(), has_landed: true, stays: false, is_undone: false }),
                        None => sorted.paths.push(PathMoved { path: was.path.clone(), what: What::Edited, document: own.file.clone(), became: Became::Landed }),
                    }
                    return Ok(Some(()));
                }
            }
        }
        self.held(reader, sorted, own, &was.path, was.version.as_deref(), landed)
    }

    /// Holds what the change did in the file `own` over the first of `versions` to what
    /// `landing` did, which gave it the second; `None` where its draft moved meanwhile. Where
    /// that cannot be told it is neither.
    fn held_to(&self, reader: &Reader<'_>, own: &File, versions: [&str; 2], landing: &Landing) -> Result<Option<HeldTo>, Refusal> {
        if reader.metadata(&own.draft)?.is_none_or(|entry| entry["merge"].is_object()) {
            return Ok(Some(HeldTo::Neither));
        }
        let (Ok(Some(before)), Ok(Some(landed))) = (self.side(reader, versions[0], None)?, self.side(reader, versions[1], None)?) else { return Ok(Some(HeldTo::Neither)) };
        let has = spans_of(&landed.lines);
        let change = match self.side(reader, &own.draft, Some((landing.words.as_ref(), has.as_slice())))? {
            Ok(Some(change)) => change,
            Ok(None) => return Ok(None),
            Err(_) => return Ok(Some(HeldTo::Neither)),
        };
        let mut numbers = Numbers::default();
        let [before, change, landed] = [&before, &change, &landed].map(|side| numbers.of(&side.lines));
        Ok(Some(match (has_all_of(&before, &change, &landed), has_all_of(&before, &landed, &change)) {
            (Ok(true), _) => HeldTo::IsAllInIt,
            (_, Ok(true)) => HeldTo::HasAllOfIt,
            _ => HeldTo::Neither,
        }))
    }

    /// Sorts a file that the change brings in; `None` where its draft moved meanwhile.
    fn brought_in(&self, reader: &Reader<'_>, sorted: &mut Sorted<'_>, added: &Added) -> Result<Option<()>, Why> {
        if let Some((landing, file)) = sorted.landings.and_then(|landings| landings.brought_in(&added.path)) {
            let own = File { file: file.document.clone(), draft: added.draft.clone(), position: added.position, imported: added.imported.clone() };
            sorted.paths.push(PathMoved { path: added.path.clone(), what: What::Added, document: added.draft.clone(), became: Became::Landed });
            return self.held(reader, sorted, &own, &added.path, None, file.version.as_deref().map(|version| (landing, version)));
        }
        let out: Vec<&str> = sorted.removed.iter().map(|removed| removed.path.as_str()).collect();
        let there = stands(&sorted.current.state.names().with_paths(&out, &[]), &added.path);
        let became = match &there {
            Stands::Nothing => Became::Along,
            Stands::File(file) if file.executable.is_none() && self.reads_the_same(reader, &added.draft, file)? => Became::Alike,
            _ => Became::LeftOut,
        };
        sorted.paths.push(PathMoved { path: added.path.clone(), what: What::Added, document: added.draft.clone(), became });
        match became {
            Became::Along => sorted.added.push(added.clone()),
            Became::LeftOut => {
                let side = match self.side(reader, &added.draft, None)? {
                    Ok(Some(side)) => side,
                    Ok(None) => return Ok(None),
                    Err(why) => {
                        sorted.causes.push(Cause::NotLaid { file: added.draft.clone(), path: added.path.clone(), why: format!("as the change has it, {why}") });
                        return Ok(Some(()));
                    }
                };
                sorted.left.push(Left { what: What::Added, path: added.path.clone(), file: None, state: sorted.old.acted.snapshot.clone(), draft: Some(added.draft.clone()), change: spans_of(&side.lines) });
            }
            Became::Alike | Became::Landed | Became::Nothing => {}
        }
        if became != Became::Along {
            sorted.replaced.push((added.path.clone(), added.draft.clone(), added.position));
        }
        Ok(Some(()))
    }

    /// Returns whether the draft `draft` reads, byte for byte, as the project's `file`.
    fn reads_the_same(&self, reader: &Reader<'_>, draft: &str, file: &Named) -> Result<bool, Refusal> {
        let Some(version) = &file.version else { return Ok(false) };
        let whole = |address: &str| {
            Ok(match reader.text_at(address, MAX_FILE_BYTES)?.came.read {
                FileRead::Whole(bytes) => Some(bytes),
                FileRead::Refused(refusal) => return Err(refusal),
                _ => None,
            })
        };
        Ok(match (whole(draft)?, whole(version)?) {
            (Some(own), Some(theirs)) => own == theirs,
            _ => false,
        })
    }

    /// Sorts a file that the change holds in the draft of `own`, at `path`: with edits of the
    /// version `older` or, where a landing of this change put another there, of that one.
    fn held<'f>(&self, reader: &Reader<'_>, sorted: &mut Sorted<'f>, own: &File, path: &str, older: Option<&'f str>, landed: Option<(&'f Landing, &'f str)>) -> Result<Option<()>, Why> {
        let (old, current) = (sorted.old, sorted.current);
        let over: &'f Found = landed.map_or(old, |(landing, _)| &landing.made);
        let base = landed.map(|(_, version)| version).or(older);
        let names = current.state.names();
        let goes = |stays: bool, is_undone: bool| Goes { own: own.clone(), path: path.to_string(), has_landed: landed.is_some(), stays, is_undone };
        let not_laid = |why: String| Cause::NotLaid { file: own.file.clone(), path: path.to_string(), why };
        let Some(base) = base else {
            sorted.causes.push(not_laid("a state of the project names no version of it".to_string()));
            return Ok(Some(()));
        };
        let is = match names.of(&own.file) {
            Some(is) if is.path != path => {
                sorted.causes.push(Cause::Renamed { file: own.file.clone(), path: path.to_string(), now: is.path.clone() });
                return Ok(Some(()));
            }
            Some(is) => is,
            None => {
                // What it did in a file that is gone: nothing, or what nobody can put in there.
                let [before, change] = match self.before_and_change(reader, own, base, landed)? {
                    Ok(Some(sides)) => sides,
                    Ok(None) => return Ok(None),
                    Err(why) => {
                        sorted.causes.push(not_laid(why));
                        return Ok(Some(()));
                    }
                };
                let became = match (is_the_same(&before, &change), landed) {
                    (true, Some(_)) => Became::Landed,
                    (true, None) => Became::Nothing,
                    (false, _) => Became::LeftOut,
                };
                if became == Became::LeftOut {
                    sorted.left.push(Left { what: What::Edited, path: path.to_string(), file: Some(own.file.clone()), state: over.acted.snapshot.clone(), draft: Some(own.draft.clone()), change: spans_of(&change.lines) });
                }
                sorted.paths.push(PathMoved { path: path.to_string(), what: What::Edited, document: own.file.clone(), became });
                sorted.replaced.push((path.to_string(), own.draft.clone(), own.position));
                return Ok(Some(()));
            }
        };
        let Some(newer) = is.version.as_deref() else {
            sorted.causes.push(not_laid("a state of the project names no version of it".to_string()));
            return Ok(Some(()));
        };
        if base == newer && landed.is_none() {
            sorted.files.push(goes(true, false));
            return Ok(Some(()));
        }
        match self.lays(reader, own, is, (&over.acted.snapshot, over.state.at().unwrap_or_default()), [base, newer], landed)? {
            Laying::Moved => return Ok(None),
            Laying::Not(why) => sorted.causes.push(not_laid(why)),
            Laying::Over(laid) => {
                // Where a seal of it has landed, what the change has more than that is all of it;
                // and where the file is as it was before any of it, it was undone since.
                let is_undone = match older.filter(|_| landed.is_some()) {
                    Some(older) => match self.side(reader, older, None)? {
                        Ok(Some(older)) => match self.side(reader, &own.draft, None)? {
                            Ok(Some(draft)) => is_the_same(&older, &draft),
                            _ => return Ok(None),
                        },
                        _ => false,
                    },
                    None => false,
                };
                let stays = landed.is_none() || (!is_undone && laid.along + laid.out.len() > 0);
                sorted.replaced.push((path.to_string(), own.draft.clone(), own.position));
                sorted.files.push(goes(stays, is_undone));
                if stays {
                    sorted.over.push(*laid);
                }
            }
        }
        Ok(Some(()))
    }

    /// Reads the version `base` of a file and what the change has of it, each word that has
    /// landed by its published address; `None` where the draft moved meanwhile, and the inner
    /// error why one is no text of lines, as a clause.
    fn before_and_change(&self, reader: &Reader<'_>, own: &File, base: &str, landed: Option<(&Landing, &str)>) -> Result<Result<Option<[Side; 2]>, String>, Refusal> {
        let before = match self.side(reader, base, None)? {
            Ok(Some(side)) => side,
            Ok(None) => return Ok(Ok(None)),
            Err(why) => return Ok(Err(format!("as the older state has it, {why}"))),
        };
        if let Some(why) = landed.and_then(|(landing, _)| landing.is_another(&own.file, &before.bytes)) {
            return Ok(Err(why));
        }
        let has = spans_of(&before.lines);
        Ok(match self.side(reader, &own.draft, landed.map(|(landing, _)| (landing.words.as_ref(), has.as_slice())))? {
            Ok(Some(change)) => Ok(Some([before, change])),
            Ok(None) => Ok(None),
            Err(why) => Err(format!("as the change has it, {why}")),
        })
    }

    /// Lays the edits of the file `own` over its current version.
    fn lays<'f>(&self, reader: &Reader<'_>, own: &File, new: &'f Named, over: (&'f str, u64), versions: [&'f str; 2], landed: Option<(&Landing, &str)>) -> Result<Laying<'f>, Why> {
        let entry = reader.metadata(&own.draft)?;
        let has_base = entry.as_ref().is_some_and(|entry| entry["base"].is_string());
        if entry.is_none_or(|entry| entry["merge"].is_object()) {
            return Ok(Laying::Not(format!("a merge was put into its draft {}, and a merge can leave places that nobody settled, for which this build does not look here", own.draft)));
        }
        let [before, change] = match self.before_and_change(reader, own, versions[0], landed)? {
            Ok(Some(sides)) => sides,
            Ok(None) => return Ok(Laying::Moved),
            Err(why) => return Ok(Laying::Not(why)),
        };
        let project = match self.side(reader, versions[1], None)? {
            Ok(Some(side)) => side,
            Ok(None) => return Ok(Laying::Moved),
            Err(why) => return Ok(Laying::Not(format!("as the project's current state has it, {why}"))),
        };
        let sides = [before, change, project];
        let laid = {
            let mut numbers = Numbers::default();
            let [before, change, project] = sides.each_ref().map(|side| numbers.of(&side.lines));
            laid(&before, &change, &project)
        };
        let laid = match laid {
            Ok(laid) => laid,
            Err(TooAlike) => return Ok(Laying::Not("the same lines stand in it too many times over for its edits to be placed".to_string())),
        };
        let over = Over { own: own.clone(), new, over, versions, sides, lines: laid.lines, along: laid.along, out: laid.out, is_numbered: true, has_base };
        let pieces = over.spans().len();
        if pieces > MAX_WIRE_ISPANS {
            return Ok(Laying::Not(format!("it would be put together from {pieces} pieces, and one draft takes {MAX_WIRE_ISPANS} at most")));
        }
        Ok(Laying::Over(Box::new(over)))
    }

    /// Reads a text with where each word of it comes from; `None` where a draft moved
    /// meanwhile, and the inner error why it is no text of lines, as a clause. With `landed`,
    /// each word that the change's seals published and that the landed text beside them holds
    /// is given by its published address.
    fn side(&self, reader: &Reader<'_>, address: &str, landed: Option<(&Words, &[StoredIspan])>) -> Result<Result<Option<Side>, String>, Refusal> {
        let asks = Asks { board: self.board, token: self.token, at: None };
        let text = match draft::read(&asks, address).map_err(Refusal::Halt)? {
            Ok(read) => read.text,
            Err(answer) if answer.value["cause"] == "arrangement_moved" => return Ok(Ok(None)),
            Err(answer) => return Ok(Err(cause_of(&answer))),
        };
        if let Some(gap) = text.gaps.first() {
            return Ok(Err(if gap.kind == "withheld" { "it holds words that the board does not let you read".to_string() } else { "it is no text".to_string() }));
        }
        if !is_text(&text.bytes) {
            return Ok(Err("it is no text".to_string()));
        }
        let image: Vec<StoredIspan> = match image(&asks, address, address).map_err(Refusal::Halt)? {
            Ok((image, _)) => image.ispans().iter().map(|ispan| StoredIspan { chain: ispan.prefix.clone(), first: ispan.first, width: ispan.width }).collect(),
            Err(answer) => return Ok(Err(cause_of(&answer))),
        };
        let image = match landed {
            Some((words, has)) => words.became(reader, &image, has)?,
            None => image,
        };
        Ok(Ok(cut(&text.bytes, &image).map(|lines| Side { bytes: text.bytes, lines })))
    }

    /// Makes the new draft of a file, and returns it with its position.
    fn draft_of(&mut self, file: &Over<'_>) -> Result<(String, u64), Unwritten> {
        let key = (file.own.draft.clone(), file.own.position, file.versions[1].to_string());
        if let Some(made) = self.made.get(&key) {
            return Ok(made.clone());
        }
        let [_, change, project] = &file.sides;
        let newer = file.versions[1];
        // The board moves the base of a draft that has one, and gives none to another: so the
        // draft of a file that the change had brought in is made from the project's version.
        let (from, holds, base) = if file.has_base { (file.own.draft.as_str(), change.bytes.len(), Some((newer, project.bytes.len() as u64))) } else { (newer, project.bytes.len(), None) };
        let unread = |what: &str| Unwritten::Unknown(format!("its answer names no {what}"));
        let answer = write(self.board, self.token, &frames::stage(from, Some(&id())))?;
        self.wrote = true;
        let (draft, at) = acked_addr(&answer).map(str::to_string).zip(acked_at(&answer)).ok_or_else(|| unread("address"))?;
        let spans = file.spans();
        let changes: Vec<Value> = if holds == 0 && spans.is_empty() { Vec::new() } else { vec![frames::placed(1, holds as u64, &spelled(&spans))] };
        let frame = frames::set_arrangement(&draft, &changes, at, None, base, None, Some(&id()));
        let answer = write(self.board, self.token, &frame)?;
        let made = (draft, acked_at(&answer).ok_or_else(|| unread("position"))?);
        self.made.insert(key, made.clone());
        Ok(made)
    }
}

/// What a change did in a file, against what a landing of it did there by a seal that was made
/// from another draft.
enum HeldTo {
    /// The landing did all of it.
    IsAllInIt,
    /// It is all that the landing did, and more.
    HasAllOfIt,
    Neither,
}

/// What laying the edits of a file came to.
enum Laying<'f> {
    Over(Box<Over<'f>>),
    /// Why it cannot be done, as a clause.
    Not(String),
    /// The draft moved meanwhile.
    Moved,
}

/// Returns the files whose older draft was written in behind the last look at it, of
/// `replaced`: each by its path, its draft and the position of that. None of them is a draft
/// of the change any more.
fn strays(reader: &Reader<'_>, replaced: &[(String, String, u64)]) -> Result<Vec<(String, String)>, Refusal> {
    let drafts: Vec<Named> = replaced.iter().map(|(_, draft, _)| Named { path: String::new(), link: String::new(), document: draft.clone(), version: None, executable: None }).collect();
    let changed = reader.changed_at(&drafts.iter().collect::<Vec<_>>())?;
    Ok(replaced.iter().zip(changed).filter(|((.., position), at)| at.is_none_or(|at| at > *position)).map(|((path, draft, _), _)| (path.clone(), draft.clone())).collect())
}

// ── what becomes of each file ─────────────────────────────────────────────

/// A file that the change edits and that the project has still.
struct Goes {
    /// Its entry as the move found it; of one that a landing of the change brought in, with
    /// the document that the project has it by.
    own: File,
    path: String,
    has_landed: bool,
    /// Whether the change edits it from now on.
    stays: bool,
    /// Whether it is as it was before a seal of the change that has landed.
    is_undone: bool,
}

/// What a move makes of a change, file by file.
struct Sorted<'f> {
    old: &'f Found,
    current: &'f Found,
    landings: Option<&'f Landings>,
    causes: Vec<Cause>,
    files: Vec<Goes>,
    over: Vec<Over<'f>>,
    paths: Vec<PathMoved>,
    left: Vec<Left>,
    removed: Vec<Removed>,
    added: Vec<Added>,
    /// Each draft that the change is to name no more, with its path and its position.
    replaced: Vec<(String, String, u64)>,
}

impl Sorted<'_> {
    /// Sorts a file that the change takes out.
    fn taken_out(&mut self, removed: &Removed) {
        let Removed { file, path, draft } = removed;
        if let Some(why) = self.landings.and_then(|landings| landings.goes_otherwise(file)) {
            return self.causes.push(Cause::NotLaid { file: file.clone(), path: path.clone(), why });
        }
        let older = self.old.state.names().of(file).and_then(|file| file.version.as_deref());
        let landed = self.landings.and_then(|landings| landings.altered(file, None));
        let base = landed.map(|(_, version)| version).or(older);
        let became = match self.current.state.names().of(file) {
            None if self.landings.is_some_and(|landings| landings.took_out(file)) => Became::Landed,
            None => Became::Alike,
            Some(is) if is.path != *path => return self.causes.push(Cause::Renamed { file: file.clone(), path: path.clone(), now: is.path.clone() }),
            Some(is) if is.version.as_deref() == base => Became::Along,
            Some(_) => Became::LeftOut,
        };
        match became {
            Became::Along => self.removed.push(removed.clone()),
            Became::LeftOut => {
                let over = landed.map_or(self.old, |(landing, _)| &landing.made);
                self.left.push(Left { what: What::Removed, path: path.clone(), file: Some(file.clone()), state: over.acted.snapshot.clone(), draft: draft.clone(), change: Vec::new() });
            }
            Became::Landed | Became::Alike | Became::Nothing => {}
        }
        self.paths.push(PathMoved { path: path.clone(), what: What::Removed, document: file.clone(), became });
    }
}

/// Tells each landing of a seal of the change `document`, with the files that it did something
/// to and of which the change says nothing more: `files` are those that it edits. Of a seal that
/// was made once the change had been moved on nothing is said to be undone: the change stands
/// here as it stood before.
fn landed_of(landings: &Landings, document: &Document, files: &[Goes]) -> Vec<LandedOf> {
    let last = landings.each().last().map(|landing| &landing.seal);
    let one = |landing: &Landing| {
        // One that it edits and that is let go as it was before the seal was undone too.
        let says = |(file, path): &(String, String)| {
            let brings = || landing.brought_in(path).is_some() && document.added.iter().any(|added| added.path == *path);
            document.files.iter().any(|own| own.file == *file) || document.removed.iter().any(|removed| removed.file == *file) || brings()
        };
        let mut undone: Vec<String> = Vec::new();
        if landing.is_of_this_state() {
            undone.extend(landing.touched().into_iter().filter(|one| !says(one)).map(|(_, path)| path));
        }
        if last == Some(&landing.seal) {
            undone.extend(files.iter().filter(|file| file.is_undone).map(|file| file.path.clone()));
        }
        undone.sort();
        LandedOf { state: landing.made.acted.snapshot.clone(), seal: landing.seal.clone(), undone }
    };
    landings.each().map(one).collect()
}

/// Counts the files that others brought into the project and took out of it between `old` and
/// `current`, and that the change `document` does nothing to, nor met anywhere in `left`.
fn others(old: &Found, current: &Found, landings: Option<&Landings>, document: &Document, left: &[Left]) -> Others {
    let difference = old.state.difference(&current.state);
    let touched: BTreeSet<String> = landings.map(Landings::touched).unwrap_or_default();
    let of_the_change = |entry: &Entry| match entry {
        Entry::File(file) => document.files.iter().any(|own| own.file == file.document) || document.removed.iter().any(|removed| removed.file == file.document) || touched.contains(&file.document),
        Entry::Symlink(_) => false,
    };
    let lies_in = |path: &str, folder: &str| path.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/'));
    let met = |path: &str| document.added.iter().any(|added| added.path == path) || left.iter().any(|left| left.what == What::Added && (lies_in(path, &left.path) || lies_in(&left.path, path)));
    let paths = |entries: &[Entry]| entries.iter().filter(|entry| !of_the_change(entry) && !met(entry.path())).map(|entry| entry.path().to_string()).collect();
    Others { came: paths(&difference.added), went: paths(&difference.removed) }
}

// ── the project's side ────────────────────────────────────────────────────

/// Returns the project's states behind `old` up to `current`, in order; none where the
/// current one is none that followed.
fn since(reader: &mut Reader<'_>, old: &Found, current: &Found) -> Result<Vec<Passed>, Refusal> {
    let line = reader.line_to(&current.acted.snapshot)?.map(|(line, _)| line).unwrap_or_default();
    let from = old.state.at().unwrap_or_default();
    Ok(line.into_iter().filter(|passed| passed.at > from).collect())
}

/// Returns for each place of `over`, in their order, the acts that altered it since the
/// state `old` (CHANGE-SETS-1063).
fn acts_on(run: &Run<'_>, reader: &mut Reader<'_>, seals: &mut Seals<'_>, old: &Found, current: &Found, over: &[Over<'_>]) -> Result<Vec<Vec<ActOn>>, Refusal> {
    if over.iter().all(|file| file.out.is_empty()) {
        return Ok(Vec::new());
    }
    let passed = since(reader, old, current)?;
    // Of each state the version of each file that something was left out of.
    let mut had: Vec<Vec<Option<String>>> = Vec::with_capacity(passed.len());
    for state in &passed {
        let found = if state.snapshot == current.acted.snapshot { None } else { Some(reader.at_address(&state.snapshot)?) };
        let names = found.as_ref().unwrap_or(current).state.names();
        had.push(over.iter().map(|file| names.of(&file.own.file).and_then(|named| named.version.clone())).collect());
    }
    let mut made: BTreeMap<usize, ActOn> = BTreeMap::new();
    let mut acts = Vec::new();
    for (k, file) in over.iter().enumerate() {
        if file.out.is_empty() {
            continue;
        }
        // The versions one behind the other, each with the state that brought it.
        let mut versions: Vec<(Option<usize>, Option<&str>)> = vec![(None, Some(file.versions[0]))];
        for (n, had) in had.iter().enumerate() {
            if passed[n].at <= file.over.1 {
                continue;
            }
            let version = had[k].as_deref();
            if versions.last().is_some_and(|(_, last)| *last != version) {
                versions.push((Some(n), version));
            }
        }
        // One that is no text by itself is told as one that altered the place.
        let mut texts: BTreeMap<&str, Option<Side>> = BTreeMap::new();
        for version in versions.iter().filter_map(|(_, version)| *version) {
            if !texts.contains_key(version) {
                texts.insert(version, run.side(reader, version, None)?.ok().flatten());
            }
        }
        let mut numbers = Numbers::default();
        let before = numbers.of(&file.sides[0].lines);
        let lines: BTreeMap<&str, Vec<u32>> = texts.iter().filter_map(|(version, side)| Some((*version, numbers.of(&side.as_ref()?.lines)))).collect();
        let known: BTreeMap<&str, Known<'_>> = lines.iter().map(|(version, lines)| (*version, Known::of(lines))).collect();
        // A state that has no such file has no line of it.
        let none = Known::of(&[]);
        for out in &file.out {
            let mut on = Vec::new();
            for pair in versions.windows(2) {
                let [(_, was), (Some(state), now)] = pair else { continue };
                let of = |version: &Option<&str>| version.map_or(Some(&none), |version| known.get(version));
                let only_took_out = match of(was).zip(of(now)) {
                    None => false,
                    Some((was, now)) => match altered(&before, &out.before, was, now) {
                        None => continue,
                        Some(only_took_out) => only_took_out,
                    },
                };
                if !made.contains_key(state) {
                    made.insert(*state, act_of(reader, seals, &passed[*state])?);
                }
                on.push(ActOn { only_took_out, ..made[state].clone() });
            }
            acts.push(on);
        }
    }
    Ok(acts)
}

/// Reads by what act a state was made, and by which account; and of a landing which change it
/// brought in (CHANGE-SETS-1063).
fn act_of(reader: &mut Reader<'_>, seals: &mut Seals<'_>, passed: &Passed) -> Result<ActOn, Refusal> {
    let owner = || crate::tree::read::home_of(&passed.snapshot).and_then(account_of).unwrap_or_default();
    let act = ActOn { state: passed.snapshot.clone(), at: Some(passed.at), time: None, account: String::new(), act: None, brought: None, unread: None, only_took_out: false };
    Ok(match reader.made(&passed.snapshot) {
        Ok(made) => {
            let said = made.statement.and_then(|statement| statement.act);
            let brought = if said == Some(Act::Landing) { Some(seals.change_of(&passed.snapshot)?) } else { None };
            ActOn { time: made.time.map(|testimony| testimony.time), account: made.account, act: said, brought, ..act }
        }
        Err(Refusal::Statement { fault, .. }) => ActOn { account: owner(), unread: Some(fault.to_string()), ..act },
        Err(refusal) => return Err(refusal),
    })
}

// ── an older seal ─────────────────────────────────────────────────────────

/// The newest seal of a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    /// The version that is the seal.
    pub version: String,
    /// The state that it is over; `None` where this build does not read what it says.
    pub state: Option<String>,
}

/// Finds the newest seal of the change `kept`; `None` where it was never handed in.
///
/// **Cost.** A query where the change's document does not name its edition; two
/// `doc_metadata` and the seal's own read.
///
/// # Errors
///
/// What fails of a read.
pub fn seal_of(reader: &Reader<'_>, kept: &Kept) -> Result<Option<Seal>, Refusal> {
    let Some(edition) = edition_of(reader, kept)? else { return Ok(None) };
    let Some(version) = sealed::newest(reader, &edition)? else { return Ok(None) };
    let state = sealed::read(reader, &version)?.ok().map(|sealed| sealed.says.state);
    Ok(Some(Seal { version, state }))
}

/// Reads the title of the change `kept`, by which its side of a place is named; `None`
/// where the board holds none.
///
/// # Errors
///
/// What fails of a read.
pub fn title_of(reader: &Reader<'_>, kept: &Kept) -> Result<Option<Vec<u8>>, Refusal> {
    kept.title(reader).map(|title: Result<Vec<u8>, NoTitle>| title.ok())
}

impl Shown {
    /// Returns whether the edit was left out since its lines stand at several places, now or
    /// before, and not since both sides met.
    pub fn is_of_copies(&self) -> bool {
        self.place.kind != Kind::Met
    }
}
