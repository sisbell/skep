//! What `edit-text` and `diff` share: the draft that a line names, and the calls
//! that an edit and a comparison make under a session of the command's own.
//!
//! **What is planned here: nothing.** An edit is `skep_client::text::edit`'s and
//! a comparison `skep_client::text::compare`'s, which the agents' tools go by
//! too: this module sends their frames.
//!
//! **The session** ([`Under`]) is opened by the key that the line, the folder or
//! the store names, by `reading`'s rules. A draft is private, so nobody asks for
//! one as a guest. Where the board ends the session meanwhile, as at a restart,
//! it is opened once more and the request made again under it: the board refuses
//! an ended session before it reads the request.
//!
//! **A request that is sent a second time is never sent unseen.** Where no answer
//! comes to the one write, the library sends the same frame again under the same
//! `id`, typed against the same position, by which the board takes it once at
//! most; and that is said before it goes.

use std::cell::{Cell, RefCell};

use serde_json::{json, Value};
use skep_client::address::parse_address;
use skep_client::board::{Answer, AtAnswer, Board, ChangesAnswer, ChangesQuery, Rejection, Token};
use skep_client::ceremony::handshake::Session;
use skep_client::halt::Halt;
use skep_client::text::draft::{Calls, Fault};
use skep_client::unsealed::{file_of_a_change, FileDraft};

use super::reading::{as_typed, inert, is_an_address, named, Reading, Unread};
use super::{clipped, talk};
use crate::args::{CommandLine, Usage};

/// Returns the draft that the line names, `form` how the line is typed.
///
/// # Errors
///
/// Where it names none, and where what it names is no address of a document.
pub(super) fn draft_of<'c>(c: &'c CommandLine, form: &str) -> Result<&'c str, Usage> {
    let Some(draft) = c.operand() else { return Err(Usage(format!("<path>, or <draft> is required, a draft by its address: `{form}`"))) };
    let is_a_text = is_an_address(draft) && draft.split('.').filter(|part| *part == "0").count() == 2;
    if is_a_text {
        return Ok(draft);
    }
    Err(Usage(format!("{} is the address of something in a document, and not of one: `{form}` takes a draft by its address, as 1.0.1.0.64", named(clipped(draft).as_bytes()))))
}

/// Returns the path that the line names in a draft's place, `form` how the line is typed:
/// what does not read as an address. `None` where it names an address, or nothing.
///
/// # Errors
///
/// An address beside a flag that belongs to a path.
pub(super) fn path_of<'c>(c: &'c CommandLine, form: &str) -> Result<Option<&'c str>, Usage> {
    let Some(what) = c.operand() else { return Ok(None) };
    if !is_an_address(what) {
        return Ok(Some(what));
    }
    match ["--change", "--tree"].iter().find(|flag| c.value(flag).is_some()) {
        Some(flag) => Err(Usage(format!("`{what}` reads as an address, which names one text by itself, and `{flag}` belongs to a path: type `./{what}` for the file that is called so, or leave out `{flag}`, as in `{form}`"))),
        None => Ok(None),
    }
}

/// What is said of a write into a draft by its own address where a change of a project
/// has it for one of its files: the change does not count that write.
pub(super) struct OfAChange {
    /// The sentence.
    pub(super) said: String,
    /// What a document says of it; null where it is not known.
    pub(super) facts: Value,
}

/// Returns what is to be said of the write that was just made in `draft`, a draft of
/// `account`'s; `None` where no change has it. `words` are the settings that stand behind
/// a line, with a space ahead of each.
///
/// Whether one has it is asked behind the write, which stands whatever the answer is: a
/// look that failed is said, and is no reason to end otherwise (SP-14).
pub(super) fn of_a_change(board: &Board, token: &Token, account: &str, draft: &str, words: &str) -> Option<OfAChange> {
    let address = parse_address(draft)?;
    match file_of_a_change(board, token, account, &address) {
        Ok(None) => None,
        Ok(Some((FileDraft { change, file, path, now_in: Some(own), taken_out: false, .. }, project))) => {
            let name = path.as_ref().map_or_else(|| file.clone(), |path| named(path.as_bytes()));
            let edits = format!("skep edit-text {} --change {change} --tree {project} --old <words> --new <words>{words}", path.as_ref().map_or_else(|| "<path>".to_string(), |path| named(as_typed(path.clone()).as_bytes())));
            let said = format!("{draft} is a private draft that the change {change} had before it was moved, or before a move was taken back. It is NO part of the change now, so nothing of what was written here is in it: the change has {name} in {own}. `{edits}` edits the file in the change.");
            Some(OfAChange { said, facts: json!({"change": change, "path": path, "document": file, "is_part_of_it": false, "now_in": own}) })
        }
        Ok(Some((FileDraft { change, file, path, taken_out: true, .. }, project))) => {
            let name = path.as_ref().map_or_else(|| file.clone(), |path| named(path.as_bytes()));
            let said = format!("{draft} is a private draft in which the change {change} had edited {name} before it took that file out of the project. It is NO part of the change now, so nothing of what was written here is in it: `skep diff --change {change} --tree {project}{words}` shows what is.");
            Some(OfAChange { said, facts: json!({"change": change, "path": path, "document": file, "is_part_of_it": false, "taken_out": true}) })
        }
        Ok(Some((FileDraft { change, file, path, has_left_out, .. }, project))) => {
            let mends = format!("skep change mend --change {change} --tree {project}{words}");
            let name = path.as_ref().map_or_else(|| file.clone(), |path| named(path.as_bytes()));
            let said = format!("{draft} is the draft of {name} in the change {change}, which is NOT whole now: it does not count what was written here by the draft's own address, and no line typed again makes it. `{mends}` shows what is in doubt, and gives the line that counts it.{}", if has_left_out { " A move left something out of the change too, which that line shows, and what was written here closes the way back from it." } else { "" });
            Some(OfAChange { said, facts: json!({"change": change, "path": path, "document": file, "whole": false, "mend": mends}) })
        }
        Err(why) => Some(OfAChange { said: format!("Whether {draft} is the draft of a file in a change of a project, which would then not be whole now, is not known: {why}."), facts: Value::Null }),
    }
}

/// The calls of one line, under the session it opened.
pub(super) struct Under<'r> {
    reading: &'r Reading,
    session: RefCell<Session<'r>>,
    /// Whether the session was opened a second time.
    again: Cell<bool>,
    /// What was said of a write that got no answer, for the document to have
    /// too.
    pub(super) said: RefCell<Vec<String>>,
}

impl<'r> Under<'r> {
    /// Opens the session of `reading`'s line.
    ///
    /// # Errors
    ///
    /// Where no key is named, or the one that is opens none.
    pub(super) fn open(reading: &'r Reading) -> Result<Under<'r>, Unread> {
        Ok(Under { reading, session: RefCell::new(reading.signed_in()?), again: Cell::new(false), said: RefCell::new(Vec::new()) })
    }

    pub(super) fn board(&self) -> &'r Board {
        self.reading.board()
    }

    /// Has `act` read under the session as it stands.
    pub(super) fn with<T>(&self, act: impl FnOnce(&Session<'r>) -> T) -> T {
        act(&self.session.borrow())
    }

    /// Closes the session. One that the board did not close lapses by itself.
    pub(super) fn close(self) {
        let _ = self.session.into_inner().close();
    }

    /// Makes a request under the session, and once more under another where the
    /// board has ended it: `ask` answers `None` there.
    fn asked<T>(&self, ask: impl Fn(&Session<'r>) -> Result<Option<T>, Halt>) -> Result<T, Halt> {
        if let Some(answer) = self.with(&ask)? {
            return Ok(answer);
        }
        if !self.again.replace(true) {
            let next = self.reading.session_again()?;
            self.session.replace(next).ended_by_commit();
            if let Some(answer) = self.with(&ask)? {
                return Ok(answer);
            }
        }
        Err(Halt::face("the board ended the session", "it did so again after another was opened", "type the same line again"))
    }
}

impl Calls for Under<'_> {
    type Refusal = Halt;

    fn op(&self, frame: Value) -> Result<Value, Halt> {
        let answer = self.asked(|session| match frame["at"].as_u64() {
            Some(at) if frame["frame"].is_object() => match self.board().op_at(Some(session.token()), at, &frame["frame"])? {
                AtAnswer::Document(answer) => Ok(Some(answer)),
                AtAnswer::Closed => Ok(None),
                other => Err(Halt::face(format!("the board gives nothing as of position {at}"), format!("{other:?}"), "type the same line again")),
            },
            _ => match session.op(&frame)? {
                Answer::Document(answer) => Ok(Some(answer)),
                Answer::Closed => Ok(None),
            },
        });
        let answer = answer.and_then(|answer| match Rejection::of(&answer) {
            Some(rejection) => Err(rejection.refused(&answer)),
            None => Ok(answer),
        });
        if let Err(halt) = &answer {
            if frame["op"] == "edit" && halt.may_have_landed() && self.said.borrow().is_empty() {
                let line = format!("No answer came to the edit ({}), so it may be in. The same request goes out once more, under the same name: the board takes it once at most.", halt.in_a_line());
                talk(&line);
                self.said.borrow_mut().push(line);
            }
        }
        answer
    }

    fn changes(&self, doc: &str, since: u64) -> Result<Value, Halt> {
        self.asked(|session| match self.board().changes(Some(session.token()), &ChangesQuery { since, under: Some(doc), drafts: true, limit: Some(1) })? {
            ChangesAnswer::Page(page) => Ok(Some(json!({"entries": page.changes}))),
            ChangesAnswer::Closed => Ok(None),
            _ => Err(Halt::face("the board's list of changes was not read", "it keeps no such old changes, or answered in a form that is not known here", "nothing was changed by it")),
        })
    }

    fn key(&self) -> Option<String> {
        Some(self.with(|session| session.fingerprint().to_hex()))
    }
}

/// Returns the rows of a comparison as they are printed, a line each, and how
/// many of them are not printed as they stand.
///
/// They are the library's, a sign, a number, a tab and the line's words: no words
/// open a row, so none passes for one. A sign in the words that a terminal acts on
/// is written by its number, and the row then has `*` behind its own sign, as a row
/// of `read-lines` has it before its number.
pub(super) fn rows_of(rows: &Value) -> (String, u64) {
    let (mut text, mut otherwise) = (String::new(), 0);
    for row in rows.as_array().into_iter().flatten().filter_map(Value::as_str) {
        match row.split_once('\t') {
            Some((head, words)) => {
                let (words, other) = inert(words.as_bytes());
                let (sign, number) = head.split_at(head.chars().next().map_or(0, char::len_utf8));
                otherwise += u64::from(other);
                text += &format!("{sign}{}{number}\t{words}\n", if other { "*" } else { "" });
            }
            None => text += &format!("{row}\n"),
        }
    }
    (text, otherwise)
}

/// Returns what is said where `count` rows are not printed as they stand.
pub(super) fn said_otherwise(count: u64) -> Option<String> {
    let on = match count {
        0 => return None,
        1 => "One line holds".to_string(),
        n => format!("{n} lines hold"),
    };
    Some(format!("{on} a sign that is not printed as it stands, and has `*` before its number: <U+000D> is written there for the sign of that number. `--json` gives the words themselves."))
}

/// What is said where the lines behind a part that is withheld are counted
/// without it.
pub(super) const MASKED: &str = "A part of the text is words that the board does not let you read: it is shown as {…}, and the line ends in it are not counted, so the numbers behind it are lower than they are.";

/// Returns `1 line` or `3 lines`, of a count as an answer spells it.
pub(super) fn lines(count: &Value) -> String {
    match count.as_str().unwrap_or("0") {
        "1" => "1 line".to_string(),
        n => format!("{n} lines"),
    }
}

/// Returns why a text was not read, or is not taken, as a sentence without its
/// stop: the causes that an edit and a comparison share.
pub(super) fn cause_of(answer: &Value) -> String {
    let of = |member: &str| answer[member].as_str().unwrap_or("?").to_string();
    match answer["cause"].as_str().unwrap_or_default() {
        "too_large" => match answer["what"].as_str().unwrap_or_default() {
            "changes" => format!("the edit makes {} changes, and one act takes {} at most: give the pairs in two lists", of("changes"), of("cap")),
            "new" => format!("the new words are {} bytes, and one edit takes {} at most: give them in parts", of("bytes"), of("cap")),
            "pairs" => format!("the two texts hold the same passages so many times over that they are not compared: {} pairs of them, where {} are the most", of("pairs"), of("cap")),
            _ => format!("the text is {} bytes, and one of more than {} is not taken", of("positions"), of("cap")),
        },
        "arrangement_moved" => "the draft changed while it was read".to_string(),
        "unknown_item" => format!("the draft holds something that this build of skep does not know, {}", named(of("kind").as_bytes())),
        "unread" => format!("the board's answer to `{}` is none that this build of skep reads", of("op")),
        other => format!("it was refused by the name {}", named(other.as_bytes())),
    }
}
