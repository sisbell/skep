//! Exact edits of a project's file, made in a change of it.
//!
//! The words are planned by [`text::edit`](crate::text::edit), by which a draft is
//! edited by its address too: the old ones stand once, or nothing is written. This
//! module finds the draft that holds the file as the change has it, and keeps the
//! change's document true of it.
//!
//! **The file** is the one that the change's own state holds
//! (CODE-ORGANIZATION-1119), whatever a folder shows. Its first edit makes a private
//! draft of that version, which keeps every word of it by reference
//! (CODE-ORGANIZATION-1117, CODE-ORGANIZATION-1118); a later edit goes on in that
//! draft. One that the change brings in has its draft from the start, and every edit of it
//! goes on in that; where another run has let the file go, or has taken out the one that was
//! to be edited, nothing is written ([`Why::LetGo`]).
//!
//! **The writes, in their order** ([`put`]; CODE-ORGANIZATION-1125):
//!
//! 1. at the file's first edit, the draft is made, and the change's document names it at
//!    the position at which it was made;
//! 2. the new words are typed into the account's staging draft
//!    (CODE-ORGANIZATION-1129), the one that the change's title stands in;
//! 3. the file's draft takes the old words out and quotes the new ones from there, in
//!    one write, typed against the read that the edit was planned over;
//! 4. the document gives the draft the position of that write.
//!
//! Every refusal that a read decides comes ahead of the first (SP-8). A stop before the
//! third leaves the change as it was, and private words that no file has. A stop
//! behind the third leaves the draft further on than the document says: the change is
//! not whole ([`doubts`](super::doubts)).
//!
//! **The same edit asked again finishes one that was stopped.** Where the draft has
//! changed since the position that the document gives, the first change since is looked
//! at: where it made of the text before it what this very edit makes of it, it is that
//! edit, known by the text that it left and by nothing else. Then nothing is typed
//! again, and the document takes its position. So of two edits that were stopped one
//! behind the other each is finished by its own line, the first one first.
//!
//! **Another run's edit is never counted as one's own.** The document takes the
//! position of the run's own edit, and only where it gives by then the position at
//! which the draft stood before that ([`Counted`]). Where an edit of another run stands
//! between, that run may be about to count it, so the document is read again for a
//! second; then the entry stays as it is, and the change is not whole. Each write of
//! the document is made against what was read of it (CODE-ORGANIZATION-1126).
//!
//! **Where the draft or the document moved meanwhile** the edit is planned again over
//! what stands then: in the draft that another run named for the file first, too.
//!
//! **A lost answer.** Each write is asked for once more under its `id`. Where the word on
//! the third is lost for good, the draft's first change since the read is looked at in
//! the same way: the write was typed against that read, so it is that one or none.

use std::thread;
use std::time::Duration;

use serde_json::Value;

use super::document::{Fault, File};
use super::doubt::WRITES;
use super::{acked_addr, acked_at, id, read, types, write, Kept, NotEntered, Unread, Unwritten, TRIES};
use crate::board::frames;
use crate::board::{Answer as Answered, AtAnswer, Board, ChangesAnswer, ChangesQuery, Rejection, Token, Walked};
use crate::halt::Halt;
use crate::publication::StoredIspan;
use crate::text::draft::{self, Answer, Calls, Found, Read};
use crate::text::edit::{prepare, Pair, Prepared, To};
use crate::tree::read::{Reader, Refusal};
use crate::tree::source::class::is_text;

/// How often the document is read again where it does not give yet what another run
/// wrote in the draft, and how long is waited before each.
const WAITS: usize = 5;
const WAIT: Duration = Duration::from_millis(200);

/// The file that is edited, and the change that it is edited in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target<'t> {
    /// The address of the change's document.
    pub change: &'t str,
    /// The state that the file was looked for in, which the change is over.
    pub state: &'t str,
    /// The file's own document; of one that the change brings in, its draft.
    pub file: &'t str,
    /// The version of it that the state holds; of one that the change brings in, its draft
    /// again.
    pub version: &'t str,
}

/// An edit that is in the file's draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Put {
    /// The draft that holds the file as the change has it.
    pub draft: String,
    /// The position of the edit.
    pub at: u64,
    /// The lines that it changed, as a comparison shows them, and whether one is
    /// masked.
    pub rows: Vec<String>,
    /// Whether a line of them stands behind words that may not be read.
    pub masked: bool,
    /// Whether a stopped run had made it, and this one wrote no word.
    pub was_stopped: bool,
    /// Whether the same edit the other way round would take it out again: whether each
    /// new text stands once in the file now, and is not empty.
    pub turns_back: bool,
    /// Whether the change's document counts it.
    pub counted: Counted,
}

/// What the change's document says of an edit that is in the file's draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Counted {
    /// It gives the draft at the edit's position, or at a later one.
    In,
    /// It gives a position before one that another run wrote at, ahead of this edit.
    Behind,
    /// It names another draft for the file, or none: the edit is no part of the change.
    Elsewhere(Option<String>),
    /// It holds something by now that this build does not know, so nothing was written
    /// there.
    Unknown(Fault),
    /// It was not written: why.
    NotWritten(String),
}

/// Why no edit is known to be in.
#[derive(Debug, Clone, PartialEq)]
pub struct NotPut {
    /// Why.
    pub why: Why,
    /// Whether private words, or a draft that holds the file as the state does, were
    /// written before. Nothing of the edit is in the file either way, but for
    /// [`Why::NotKnown`].
    pub wrote: bool,
    /// Whether the change is not whole in this file and the board no longer keeps the
    /// draft as it stood when it was: whether this very edit is the one that was
    /// stopped could then not be told.
    pub past_is_gone: bool,
}

/// What kept an edit out.
#[derive(Debug, Clone, PartialEq)]
pub enum Why {
    /// The change was not read, or holds something that this build does not know.
    Unread(Unread),
    /// The change is over another state by now than the one that the file was looked
    /// for in.
    AnotherState,
    /// The change has taken the file out by now, or brings it in no more.
    LetGo,
    /// The file is no text.
    NoText,
    /// The edit's own answer: a refusal of the plan, or that there is nothing to change.
    Planned(Answer),
    /// A read failed.
    Failed(Halt),
    /// A write was not made, or is not known to have been, ahead of the one that puts
    /// the edit in.
    Unwritten(Unwritten),
    /// Whether the edit is in the draft is not known: the draft, and why no answer
    /// came.
    NotKnown {
        /// The file's draft.
        draft: String,
        /// Why.
        why: String,
    },
    /// Other runs wrote there first, as often as it was tried.
    Moving,
}

/// Puts the edits `pairs` into the file `target` of a change.
///
/// **Cost.** For each time that it is planned: the change's document, the file's text,
/// and one `doc_metadata`; and where the change is not whole in this file, the text at
/// two earlier positions and a page of the change feed. Three writes, and at a file's
/// first edit five.
///
/// # Errors
///
/// [`NotPut`], with nothing of the edit in the file but at [`Why::NotKnown`].
///
/// **Precondition.** `reader` reads under `token`, and the change is of the account
/// whose session that is.
pub fn put(board: &Board, token: &Token, reader: &Reader<'_>, target: Target<'_>, pairs: &[Pair<'_>]) -> Result<Put, NotPut> {
    let mut run = Run { board, token, reader, target, pairs, wrote: false, past_is_gone: false, spare: None, typed: None };
    for _ in 0..TRIES {
        match run.tries() {
            Ok(Some(put)) => return Ok(put),
            Ok(None) => {}
            Err(why) => return Err(NotPut { why, wrote: run.wrote, past_is_gone: run.past_is_gone }),
        }
    }
    Err(NotPut { why: Why::Moving, wrote: run.wrote, past_is_gone: run.past_is_gone })
}

/// One edit under way.
struct Run<'r> {
    board: &'r Board,
    token: &'r Token,
    reader: &'r Reader<'r>,
    target: Target<'r>,
    pairs: &'r [Pair<'r>],
    /// Whether anything was written.
    wrote: bool,
    /// Whether the board no longer keeps the draft as it stood where a stopped edit was
    /// looked for.
    past_is_gone: bool,
    /// A draft that was made of the file, with its position, and is not named yet.
    spare: Option<(String, u64)>,
    /// The new words that were typed, and where they stand.
    typed: Option<(Vec<u8>, StoredIspan)>,
}

impl From<Halt> for Why {
    fn from(halt: Halt) -> Why {
        Why::Failed(halt)
    }
}

impl From<Refusal> for Why {
    fn from(refusal: Refusal) -> Why {
        Why::Unread(Unread::Refused(refusal))
    }
}

impl Run<'_> {
    /// Plans the edit over what stands, and makes it; `None` where something moved
    /// meanwhile, so that it is to be planned again.
    fn tries(&mut self) -> Result<Option<Put>, Why> {
        let kept = read(self.reader, self.target.change).map_err(Why::Unread)?;
        if kept.document().state != self.target.state {
            return Err(Why::AnotherState);
        }
        let Some(own) = kept.document().held(self.target.file) else {
            if self.target.file == self.target.version || kept.document().removed.iter().any(|removed| removed.file == self.target.file) {
                return Err(Why::LetGo);
            }
            self.names(&kept)?;
            return Ok(None);
        };
        let text = self.text(&own.draft, None)?;
        // When the text that was read was made; the write below is refused where it is
        // no longer the draft's.
        let stood = self.changed_at(&own.draft)?;
        if stood > text.as_of {
            return Ok(None);
        }
        if stood > own.position {
            if let Some(put) = self.finishes(&own)? {
                return Ok(Some(put));
            }
        }
        let edit = prepare(&own.draft, text, self.pairs, To::Person).map_err(Why::Planned)?;
        let changes = match self.stages(&kept, edit.minted())? {
            Some(words) => edit.quoted(&words.document().unwrap_or_default(), words.first),
            None => edit.quoted(&own.draft, 1),
        };
        let frame = frames::set_arrangement(&own.draft, &changes, edit.as_of, None, None, None, Some(&id()));
        let not_known = |why: String| Why::NotKnown { draft: own.draft.clone(), why };
        let at = match write(self.board, self.token, &frame) {
            Ok(ack) => acked_at(&ack).ok_or_else(|| not_known("its answer names no position".to_string()))?,
            Err(Unwritten::Refused(rejection, _)) if rejection.code() == "arrangement_moved" => return Ok(None),
            Err(Unwritten::Unknown(why)) => match self.first_change(&own.draft, edit.as_of) {
                // Typed against the read, it is the first change since or none.
                Ok(Some(at)) => match self.text(&own.draft, Some(at)) {
                    Ok(now) if now.text.reads_as(edit.after()) => at,
                    Ok(_) => return Ok(None),
                    Err(_) => return Err(not_known(why)),
                },
                _ => return Err(not_known(why)),
            },
            Err(why) => return Err(Why::Unwritten(why)),
        };
        Ok(Some(self.told(&own.draft, at, stood, &edit, false)))
    }

    /// Makes a draft of the file, and names it in the change's document, before the
    /// first edit goes into it. The edit is checked first over the version that the
    /// draft is made of.
    fn names(&mut self, kept: &Kept) -> Result<(), Why> {
        let (draft, position) = match self.spare.take() {
            Some(spare) => spare,
            None => {
                let version = self.text(self.target.version, None)?;
                if version.text.gaps.iter().any(|gap| gap.kind != "withheld") || !is_text(&version.text.bytes) {
                    return Err(Why::NoText);
                }
                prepare(self.target.version, version, self.pairs, To::Person).map_err(Why::Planned)?;
                let answer = write(self.board, self.token, &frames::stage(self.target.version, Some(&id()))).map_err(Why::Unwritten)?;
                self.wrote = true;
                acked_addr(&answer).map(str::to_string).zip(acked_at(&answer)).ok_or_else(|| Why::Unwritten(Unwritten::Unknown("its answer names no address".to_string())))?
            }
        };
        match kept.enter(self.board, self.token, &[File { file: self.target.file.to_string(), draft: draft.clone(), position, imported: Vec::new() }]) {
            Ok(_) => {}
            // It is read again, and then names this draft, or another, or none.
            Err(NotEntered::Moved | NotEntered::Unwritten(Unwritten::Unknown(_))) => self.spare = Some((draft, position)),
            Err(NotEntered::Fault(fault)) => return Err(Why::Unread(Unread::Unknown(fault))),
            Err(NotEntered::Unwritten(why)) => return Err(Why::Unwritten(why)),
        }
        Ok(())
    }

    /// Types `words` into the staging draft that the change keeps to, once, however
    /// often the edit is planned; `None` where there are none.
    fn stages(&mut self, kept: &Kept, words: Vec<u8>) -> Result<Option<StoredIspan>, Why> {
        if words.is_empty() {
            return Ok(None);
        }
        if let Some((_, stands)) = self.typed.as_ref().filter(|(typed, _)| *typed == words) {
            return Ok(Some(stands.clone()));
        }
        let staging = kept.document().title.document().unwrap_or_default();
        let stands = types(self.board, self.token, self.reader, &staging, &words, &mut self.wrote).map_err(Why::Unwritten)?;
        self.typed = Some((words, stands.clone()));
        Ok(Some(stands))
    }

    /// Finishes this very edit where a run that was stopped has made it: where the
    /// first change of the draft since the position that `own` gives is it.
    ///
    /// Where the board keeps no state so old, it cannot be told, and it is not taken
    /// for it ([`NotPut::past_is_gone`]).
    fn finishes(&mut self, own: &File) -> Result<Option<Put>, Why> {
        self.past_is_gone = true;
        let Some(at) = self.first_change(&own.draft, own.position)? else { return Ok(None) };
        let (Some(before), Some(after)) = (self.text_at(&own.draft, own.position)?, self.text_at(&own.draft, at)?) else { return Ok(None) };
        self.past_is_gone = false;
        match prepare(&own.draft, before, self.pairs, To::Person) {
            Ok(edit) if edit.after().reads_as(&after.text) => Ok(Some(self.told(&own.draft, at, own.position, &edit, true))),
            _ => Ok(None),
        }
    }

    /// Has the change's document count an edit that is in, made at `at` in a draft that
    /// had last changed at `stood`, and returns all that is told of it.
    fn told(&self, draft: &str, at: u64, stood: u64, edit: &Prepared<'_>, was_stopped: bool) -> Put {
        let (rows, masked) = edit.rows().unwrap_or_default();
        let turns_back = self.pairs.iter().all(|pair| matches!(edit.after().find(pair.new.as_bytes()), Found::Once(_)));
        Put { draft: draft.to_string(), at, rows, masked, was_stopped, turns_back, counted: self.counts(draft, at, stood) }
    }

    fn counts(&self, draft: &str, at: u64, stood: u64) -> Counted {
        let mut why = "other runs wrote in it first, as often as it was tried".to_string();
        let (mut waited, mut tried) = (0, 0);
        while tried < TRIES {
            let kept = match read(self.reader, self.target.change) {
                Ok(kept) => kept,
                Err(Unread::Unknown(fault)) => return Counted::Unknown(fault),
                Err(Unread::Refused(refusal)) => return Counted::NotWritten(refusal.to_string()),
            };
            let own = match kept.document().held(self.target.file) {
                Some(own) if own.draft == draft => own,
                other => return Counted::Elsewhere(other.map(|own| own.draft)),
            };
            if own.position >= at {
                return Counted::In;
            }
            if own.position < stood {
                if waited == WAITS {
                    return Counted::Behind;
                }
                waited += 1;
                thread::sleep(WAIT);
                continue;
            }
            tried += 1;
            match kept.enter(self.board, self.token, &[File { position: at, ..own }]) {
                Ok(_) => return Counted::In,
                Err(NotEntered::Moved) => {}
                Err(NotEntered::Fault(fault)) => return Counted::Unknown(fault),
                Err(NotEntered::Unwritten(Unwritten::Unknown(lost))) => why = lost,
                Err(NotEntered::Unwritten(Unwritten::Refused(_, halt) | Unwritten::Failed(halt))) => return Counted::NotWritten(halt.in_a_line()),
                Err(NotEntered::Unwritten(Unwritten::SessionEnded)) => return Counted::NotWritten("the board had ended the session".to_string()),
            }
        }
        Counted::NotWritten(why)
    }

    // ── the reads ─────────────────────────────────────────────────────────

    /// Reads the text of `document`, as it stands or as it stood at a position.
    fn text(&self, document: &str, at: Option<u64>) -> Result<Read, Why> {
        draft::read(&Asks { board: self.board, token: self.token, at }, document)?.map_err(Why::Planned)
    }

    /// Reads the text of `document` as it stood at `at`; `None` where the board keeps no
    /// state so old.
    fn text_at(&self, document: &str, at: u64) -> Result<Option<Read>, Why> {
        match self.board.op_at(Some(self.token), at, &frames::span_set(document))? {
            AtAnswer::HistoryReclaimed { .. } => Ok(None),
            _ => self.text(document, Some(at)).map(Some),
        }
    }

    /// Returns the position at which the draft `document` last changed.
    fn changed_at(&self, document: &str) -> Result<u64, Why> {
        let answer = self.reader.op(&frames::doc_metadata(&[document]))?;
        let entry = crate::board::sole_entry(&answer).unwrap_or(&answer);
        entry["arranged_at"].as_u64().ok_or_else(|| Why::from(Halt::face("when the file's draft last changed was not read", format!("the board does not say it of {document}"), "type the same line again")))
    }

    /// Returns the position of the first write past `since` that changed what `document`
    /// holds; `None` where there is none, or the board's list goes back no further.
    fn first_change(&self, document: &str, since: u64) -> Result<Option<u64>, Halt> {
        let query = ChangesQuery { since, under: Some(document), drafts: true, limit: None };
        let changed = |row: &Value| row["op"].as_str().filter(|op| WRITES.contains(op)).and_then(|_| row["at"].as_u64());
        match self.board.feed_after(Some(self.token), &query, changed)? {
            Walked::Stopped(at) => Ok(Some(at)),
            Walked::Closed => Err(ended()),
            _ => Ok(None),
        }
    }
}

fn ended() -> Halt {
    Halt::face("the board ended the session", "it was open when this began", "type the same line again")
}

/// The reads of a text, as it stands or as it stood at one position.
pub(super) struct Asks<'a> {
    pub(super) board: &'a Board,
    pub(super) token: &'a Token,
    pub(super) at: Option<u64>,
}

impl Calls for Asks<'_> {
    type Refusal = Halt;

    fn op(&self, frame: Value) -> Result<Value, Halt> {
        let answer = match self.at {
            None => match self.board.op(Some(self.token), &frame)? {
                Answered::Document(answer) => answer,
                Answered::Closed => return Err(ended()),
            },
            Some(at) => match self.board.op_at(Some(self.token), at, &frame)? {
                AtAnswer::Document(answer) => answer,
                AtAnswer::Closed => return Err(ended()),
                other => return Err(Halt::face(format!("the board gives nothing as of position {at}"), format!("{other:?}"), "type the same line again")),
            },
        };
        match Rejection::of(&answer) {
            Some(rejection) => Err(rejection.refused(&answer)),
            None => Ok(answer),
        }
    }

    fn changes(&self, doc: &str, since: u64) -> Result<Value, Halt> {
        match self.board.changes(Some(self.token), &ChangesQuery { since, under: Some(doc), drafts: true, limit: Some(1) })? {
            ChangesAnswer::Page(page) => Ok(serde_json::json!({"entries": page.changes})),
            other => Err(Halt::face("the board's list of changes was not read", format!("{other:?}"), "type the same line again")),
        }
    }

    /// None: an edit in a change is known again by the text that it left.
    fn key(&self) -> Option<String> {
        None
    }
}
