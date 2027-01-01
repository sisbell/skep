//! A change moved to the project's current state, by an act that does this alone
//! (CHANGE-SETS-1057).
//!
//! **What moves** (CODE-ORGANIZATION-1138). A file whose version the current state has as
//! the older one did keeps its draft and all that is in it. Each other one gets a new draft:
//! the current version, with each edit whose own lines and surroundings still stand there
//! put in the place of those lines (`lines`). Every word of it is placed by its address: the
//! maker's own by the one that it was typed at, each other by the project's. Whether a file
//! may be run is the state's to say, and no change of this build says it otherwise.
//!
//! **What does not** is left out run by run, and the change's document names each place
//! ([`Place`], CODE-ORGANIZATION-1139, CHANGE-SETS-1067). It is shown with what stood there
//! before, with both sides, and with each act of the project that altered it ([`Shown`],
//! CHANGE-SETS-1062, CHANGE-SETS-1063); and so it is again, from that document, for as long
//! as its maker has not settled it (the module [`again`]).
//!
//! **What stops it** ([`Cause`]), with nothing written: a file that the current state no
//! longer has, or has under another name; a file that the change brings in or takes out,
//! which this build cannot hold to another state (SOURCE-CLIENT-1845); a change of which
//! something has landed; and
//! whatever of the two states or of a draft cannot be read as lines of text. All of it is
//! gathered before it is told.
//!
//! **The writes, in their order.** Each new draft is made from the older draft, so that the
//! board says of it whose it is from its first moment on, whether the change ever names it
//! or not ([`unsealed`](crate::unsealed)); and is then set to what it is to hold, with the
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

use std::collections::BTreeMap;
use std::thread;
use std::time::Duration;

use serde_json::Value;

use super::document::{Document, File, Kind, Place};
use super::edit::Asks;
use super::foreseen::composed::spelled;
use super::foreseen::{cause_of, edition_of};
use super::whole::{whole, NotWhole};
use super::{acked_addr, acked_at, id, read, sealed, write, Kept, NoTitle, NotEntered, Unread, Unwritten, TRIES};
use crate::address::{account_of, document_of};
use crate::board::frames::{self, T_SEALED_FOR};
use crate::board::{Board, Token};
use crate::halt::Halt;
use crate::publication::enumerate::MAX_WIRE_ISPANS;
use crate::publication::StoredIspan;
use crate::text::compare::image;
use crate::text::draft;
use crate::tree::names::{Entry, File as Named};
use crate::tree::read::{Act, Asked, Found, Reader, Refusal};
use crate::tree::source::class::is_text;

pub mod again;
mod lines;

use lines::{altered, cut, laid, spans_of, From as Comes, Known, Line, Numbers, Out, TooAlike};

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
    /// Each file that it edits, by path.
    pub files: Vec<FileMoved>,
    /// Each place that was left out, by path and by line.
    pub places: Vec<Shown>,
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
    /// What is wrong with the record, where it does not read.
    pub unread: Option<String>,
    /// Whether it took lines out there and put none in.
    pub only_took_out: bool,
}

/// What stops a move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// The current state has no such file.
    Gone {
        /// The file's document.
        file: String,
        /// The path that it had.
        path: String,
        /// The document of another file that stands at the path.
        another: Option<String>,
    },
    /// It has it at another path.
    Renamed {
        /// The file's document.
        file: String,
        /// The path that it had.
        path: String,
        /// The path that it has.
        now: String,
    },
    /// The change brings a file in at this path.
    Added {
        /// The path.
        path: String,
    },
    /// The change takes the file out.
    Removed {
        /// The file's document.
        file: String,
        /// The path that it has.
        path: String,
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
    /// A seal of the change has landed.
    Landed {
        /// The state that it made.
        state: String,
        /// The seal.
        seal: String,
    },
    /// Whether the act that made this state landed a seal of the change is not known: why.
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
    own: &'f File,
    new: &'f Named,
    /// The version of each.
    versions: [&'f str; 2],
    /// As it stood, as the change has it, and as the project has it.
    sides: [Side; 3],
    lines: Vec<Comes>,
    along: usize,
    out: Vec<Out>,
    /// Whether the change's side is a text that it had, and no more than lines of one.
    is_numbered: bool,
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
    fn place(&self, out: &Out, state: &str) -> Place {
        let [before, change, project] = &self.sides;
        Place {
            file: self.own.file.clone(),
            kind: out.kind,
            state: state.to_string(),
            draft: self.own.draft.clone(),
            before: spans_of(&before.lines[out.before.clone()]),
            change: spans_of(&change.lines[out.change.clone()]),
            project: spans_of(&project.lines[out.project.clone()]),
            above: out.before.start.checked_sub(1).map(|k| before.lines[k].spans.clone()),
            below: before.lines.get(out.before.end).map(|line| line.spans.clone()),
            copy: out.copy,
        }
    }

    fn shown(&self, out: &Out, state: &str, acts: Vec<ActOn>) -> Shown {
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
            place: self.place(out, state),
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
        let mut causes = self.of_the_project(&mut reader, &kept, &old, &current)?;
        causes.extend(kept.document().added.iter().map(|added| Cause::Added { path: added.path.clone() }));
        causes.extend(kept.document().removed.iter().map(|removed| Cause::Removed { file: removed.file.clone(), path: removed.path.clone() }));

        let (mut files, mut over) = (Vec::new(), Vec::new());
        for own in &kept.document().files {
            let Some(was) = old.state.names().of(&own.file) else {
                causes.push(Cause::NotLaid { file: own.file.clone(), path: own.file.clone(), why: "the state that the change is over has no such file".to_string() });
                continue;
            };
            let Some(is) = current.state.names().of(&own.file) else {
                let another = current.state.names().at(&was.path).map(|entry| match entry {
                    Entry::File(file) => file.document.clone(),
                    Entry::Symlink(symlink) => symlink.link.clone(),
                });
                causes.push(Cause::Gone { file: own.file.clone(), path: was.path.clone(), another });
                continue;
            };
            if is.path != was.path {
                causes.push(Cause::Renamed { file: own.file.clone(), path: was.path.clone(), now: is.path.clone() });
                continue;
            }
            files.push((own, is));
            let (Some(older), Some(newer)) = (was.version.as_deref(), is.version.as_deref()) else {
                causes.push(Cause::NotLaid { file: own.file.clone(), path: was.path.clone(), why: "a state of the project names no version of it".to_string() });
                continue;
            };
            if older == newer {
                continue;
            }
            match self.lays(&reader, own, is, [older, newer])? {
                Laying::Over(laid) => over.push(*laid),
                Laying::Not(why) => causes.push(Cause::NotLaid { file: own.file.clone(), path: was.path.clone(), why }),
                Laying::Moved => return Ok(None),
            }
        }
        if !causes.is_empty() {
            return Err(Why::Stops { over: state, to: current.acted.snapshot, causes });
        }
        over.sort_by(|one, other| one.new.path.cmp(&other.new.path));
        let mut acts = acts_on(self, &mut reader, &old, &current, &over)?.into_iter();
        let places: Vec<Shown> = over.iter().flat_map(|file| file.out.iter().map(move |out| (file, out))).map(|(file, out)| file.shown(out, &state, acts.next().unwrap_or_default())).collect();

        // From here on it writes.
        let mut next = Document { state: current.acted.snapshot.clone(), places: places.iter().map(|shown| shown.place.clone()).collect(), ..kept.document().clone() };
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
        let (now, at) = match kept.becomes(self.board, self.token, next.clone()) {
            Ok(now) => (now.clone(), Some(now.as_of)),
            Err(NotEntered::Moved) => return Ok(None),
            Err(NotEntered::Fault(fault)) => return Err(Why::Unread(Unread::Unknown(fault))),
            Err(NotEntered::Unwritten(Unwritten::Unknown(why))) => match read(&reader, self.change) {
                // It stands, or stood and was edited since.
                Ok(now) if now.document.state == next.state && now.document.places == next.places && over.iter().all(|file| now.document.files.iter().any(|own| next.files.iter().any(|entry| entry.file == file.own.file && own.draft == entry.draft))) => {
                    let at = if now.document == next { super::back::written_at(&reader, &now).ok().flatten() } else { None };
                    (now, at)
                }
                _ => return Err(Why::NotKnown { to: next.state, why }),
            },
            Err(NotEntered::Unwritten(why)) => return Err(Why::Unwritten(why)),
        };
        let (strays, not_looked) = match strays(&reader, &over) {
            Ok(strays) => (strays, None),
            Err(refusal) => (Vec::new(), Some(refusal.to_string())),
        };
        let mut told: Vec<FileMoved> = files
            .iter()
            .map(|(own, named)| {
                let file = over.iter().find(|file| file.own.file == own.file);
                let is = next.files.iter().find(|entry| entry.file == own.file).map_or(&own.draft, |entry| &entry.draft);
                FileMoved {
                    path: named.path.clone(),
                    document: own.file.clone(),
                    was: own.draft.clone(),
                    is: is.clone(),
                    is_altered: file.is_some(),
                    along: file.map_or(0, |file| file.along),
                    left_out: file.map_or(0, |file| file.out.iter().map(|out| out.runs).sum()),
                }
            })
            .collect();
        told.sort_by(|one, other| one.path.cmp(&other.path));
        Ok(Some(Came::Moved(Box::new(Moved { before: kept.as_of, kept: now, from: state, at, files: told, places, strays, not_looked }))))
    }

    /// Returns what of the project itself stops the move: that it follows a git branch by
    /// now, and each state since `old` that a landing of this change made.
    fn of_the_project(&self, reader: &mut Reader<'_>, kept: &Kept, old: &Found, current: &Found) -> Result<Vec<Cause>, Refusal> {
        let mut causes = Vec::new();
        match reader.made(&current.acted.snapshot) {
            Ok(made) => causes.extend(made.statement.and_then(|statement| statement.reference).map(|branch| Cause::Follows { branch })),
            Err(Refusal::Statement { snapshot, fault }) => causes.push(Cause::NotTold { state: snapshot, why: format!("the statement of its record {fault}, so whether the project follows a git branch is not known either") }),
            Err(refusal) => return Err(refusal),
        }
        let Some(edition) = edition_of(reader, kept)? else { return Ok(causes) };
        let tree = &current.acted.tree.address;
        let owner = account_of(tree).unwrap_or_default();
        for passed in since(reader, old, current)? {
            match &passed.said {
                Some(Ok(statement)) if matches!(statement.act, Some(Act::FirstImport | Act::Commit | Act::Reimport | Act::Undo | Act::ForwardWrite | Act::Import)) => continue,
                Some(Err(fault)) if passed.snapshot != current.acted.snapshot => {
                    causes.push(Cause::NotTold { state: passed.snapshot, why: format!("the statement of its record {fault}") });
                    continue;
                }
                Some(Err(_)) | None => continue,
                Some(Ok(_)) => {}
            }
            let Some(record) = reader.made(&passed.snapshot)?.record else { continue };
            let first = format!("{record}.0.1.1");
            let links = reader.every_of(&owner, Asked { from: Some(&first), ty: &[T_SEALED_FOR], ..Asked::default() }, |_, value| {
                // One that was written later was no part of the landing.
                value.typed_exactly(T_SEALED_FOR) && value.at.is_some_and(|at| at <= passed.at)
            })?;
            let seal = links.iter().flat_map(|(_, value)| &value.to).find(|span| document_of(&span.start).as_deref() == Some(edition.as_str()));
            causes.extend(seal.map(|seal| Cause::Landed { state: passed.snapshot.clone(), seal: seal.start.clone() }));
        }
        Ok(causes)
    }

    /// Lays the edits of the file `own` over its current version.
    fn lays<'f>(&self, reader: &Reader<'_>, own: &'f File, new: &'f Named, versions: [&'f str; 2]) -> Result<Laying<'f>, Why> {
        let entry = reader.metadata(&own.draft)?;
        if entry.is_none_or(|entry| entry["merge"].is_object()) {
            return Ok(Laying::Not(format!("a merge was put into its draft {}, and a merge can leave places that nobody settled, for which this build does not look here", own.draft)));
        }
        let mut sides = Vec::with_capacity(3);
        for (address, whose) in [(versions[0], "the older state"), (&own.draft, "the change"), (versions[1], "the project's current state")] {
            match self.side(address)? {
                Ok(Some(side)) => sides.push(side),
                Ok(None) => return Ok(Laying::Moved),
                Err(why) => return Ok(Laying::Not(format!("as {whose} has it, {why}"))),
            }
        }
        let Ok(sides) = <[Side; 3]>::try_from(sides) else { return Ok(Laying::Moved) };
        let laid = {
            let mut numbers = Numbers::default();
            let [before, change, project] = sides.each_ref().map(|side| numbers.of(&side.lines));
            laid(&before, &change, &project)
        };
        let laid = match laid {
            Ok(laid) => laid,
            Err(TooAlike) => return Ok(Laying::Not("the same lines stand in it too many times over for its edits to be placed".to_string())),
        };
        let over = Over { own, new, versions, sides, lines: laid.lines, along: laid.along, out: laid.out, is_numbered: true };
        let pieces = over.spans().len();
        if pieces > MAX_WIRE_ISPANS {
            return Ok(Laying::Not(format!("it would be put together from {pieces} pieces, and one draft takes {MAX_WIRE_ISPANS} at most")));
        }
        Ok(Laying::Over(Box::new(over)))
    }

    /// Reads a text with where each word of it comes from; `None` where a draft moved
    /// meanwhile, and the inner error why it is no text of lines, as a clause.
    fn side(&self, address: &str) -> Result<Result<Option<Side>, String>, Refusal> {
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
        Ok(Ok(cut(&text.bytes, &image).map(|lines| Side { bytes: text.bytes, lines })))
    }

    /// Makes the new draft of a file, and returns it with its position.
    fn draft_of(&mut self, file: &Over<'_>) -> Result<(String, u64), Unwritten> {
        let key = (file.own.draft.clone(), file.own.position, file.versions[1].to_string());
        if let Some(made) = self.made.get(&key) {
            return Ok(made.clone());
        }
        let [_, change, project] = &file.sides;
        let unread = |what: &str| Unwritten::Unknown(format!("its answer names no {what}"));
        let answer = write(self.board, self.token, &frames::stage(&file.own.draft, Some(&id())))?;
        self.wrote = true;
        let (draft, at) = acked_addr(&answer).map(str::to_string).zip(acked_at(&answer)).ok_or_else(|| unread("address"))?;
        let spans = file.spans();
        let changes: Vec<Value> = if change.bytes.is_empty() && spans.is_empty() { Vec::new() } else { vec![frames::placed(1, change.bytes.len() as u64, &spelled(&spans))] };
        let frame = frames::set_arrangement(&draft, &changes, at, None, Some((file.versions[1], project.bytes.len() as u64)), None, Some(&id()));
        let answer = write(self.board, self.token, &frame)?;
        let made = (draft, acked_at(&answer).ok_or_else(|| unread("position"))?);
        self.made.insert(key, made.clone());
        Ok(made)
    }
}

/// What laying the edits of a file came to.
enum Laying<'f> {
    Over(Box<Over<'f>>),
    /// Why it cannot be done, as a clause.
    Not(String),
    /// The draft moved meanwhile.
    Moved,
}

/// Returns the files whose older draft was written in behind the last look at it.
fn strays(reader: &Reader<'_>, over: &[Over<'_>]) -> Result<Vec<(String, String)>, Refusal> {
    let drafts: Vec<Named> = over.iter().map(|file| Named { path: String::new(), link: String::new(), document: file.own.draft.clone(), version: None, executable: None }).collect();
    let changed = reader.changed_at(&drafts.iter().collect::<Vec<_>>())?;
    Ok(over.iter().zip(changed).filter(|(file, at)| at.is_none_or(|at| at > file.own.position)).map(|(file, _)| (file.new.path.clone(), file.own.draft.clone())).collect())
}

// ── the project's side ────────────────────────────────────────────────────

/// Returns the project's states behind `old` up to `current`, in order; none where the
/// current one is none that followed.
fn since(reader: &mut Reader<'_>, old: &Found, current: &Found) -> Result<Vec<crate::tree::read::Passed>, Refusal> {
    let line = reader.line_to(&current.acted.snapshot)?.map(|(line, _)| line).unwrap_or_default();
    let from = old.state.at().unwrap_or_default();
    Ok(line.into_iter().filter(|passed| passed.at > from).collect())
}

/// Returns for each place of `over`, in their order, the acts that altered it since the
/// state `old` (CHANGE-SETS-1063).
fn acts_on(run: &Run<'_>, reader: &mut Reader<'_>, old: &Found, current: &Found, over: &[Over<'_>]) -> Result<Vec<Vec<ActOn>>, Refusal> {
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
            let version = had[k].as_deref();
            if versions.last().is_some_and(|(_, last)| *last != version) {
                versions.push((Some(n), version));
            }
        }
        // One that is no text by itself is told as one that altered the place.
        let mut texts: BTreeMap<&str, Option<Side>> = BTreeMap::new();
        for version in versions.iter().filter_map(|(_, version)| *version) {
            if !texts.contains_key(version) {
                texts.insert(version, run.side(version)?.ok().flatten());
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
                    made.insert(*state, act_of(reader, &passed[*state])?);
                }
                on.push(ActOn { only_took_out, ..made[state].clone() });
            }
            acts.push(on);
        }
    }
    Ok(acts)
}

/// Reads by what act a state was made, and by which account.
fn act_of(reader: &mut Reader<'_>, passed: &crate::tree::read::Passed) -> Result<ActOn, Refusal> {
    let owner = || crate::tree::read::home_of(&passed.snapshot).and_then(account_of).unwrap_or_default();
    let act = ActOn { state: passed.snapshot.clone(), at: Some(passed.at), time: None, account: String::new(), act: None, unread: None, only_took_out: false };
    Ok(match reader.made(&passed.snapshot) {
        Ok(made) => ActOn { time: made.time.map(|testimony| testimony.time), account: made.account, act: made.statement.and_then(|statement| statement.act), ..act },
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
