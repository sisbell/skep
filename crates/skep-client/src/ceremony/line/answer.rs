//! An answer: made on the new machine, and on the old one read, held to its line
//! and let in by the signs.
//!
//! An answer's text holds no secret. Whoever changes it makes a check that does
//! not fit; whoever has read the line too can make one that fits, and then the
//! signs are others.

use std::fmt;

use hmac::Mac;
use skep_identity::{parse_enroll, Enrollment};

use super::signs::{check, work_out, Memory, Signs};
use super::{fresh, spelling, Draw, Kind, Line, NoChance, CHECK_BYTES, MAX_ANSWER_SIGNS, MAX_INPUT_BYTES, NUMBER_BYTES, VERSION};

/// The signs to a row of an answer (CLIENT-3085).
const ROW: usize = 64;

/// The row that closes an answer.
const LAST_ROW: &str = "skep-answer-1 end";

impl Line {
    /// Answers the line with `record`, the new machine's key record.
    ///
    /// The answer's own number is drawn here, fresh for each answer
    /// (CLIENT-3075), and the signs are worked out, which takes some tenths of a
    /// second.
    ///
    /// # Errors
    ///
    /// In this order: `record` is no key record, or brings other keys than the
    /// act takes, so that the old machine would refuse it; the system's source of
    /// chance fails. There is no answer then.
    pub fn answer(&self, record: &[u8], memory: Memory) -> Result<Answer, NotAnswered> {
        self.answer_by(record, memory, fresh)
    }

    /// Answers the line with a number that comes from `draw`.
    pub(super) fn answer_by(&self, record: &[u8], memory: Memory, draw: Draw) -> Result<Answer, NotAnswered> {
        brought(self.kind(), record).map_err(|fault| match fault {
            Fault::NoRecord => NotAnswered::NoRecord,
            Fault::WrongKeys(keys) => NotAnswered::WrongKeys { kind: self.kind(), keys },
        })?;
        let own = draw().map_err(|NoChance| NotAnswered::NoChance)?;
        let text = spelled(&own, &check(self, &own, record).finalize().into_bytes(), record);
        let (signs, four) = work_out(self, &own, record, memory);
        Ok(Answer { text, signs, four })
    }

    /// Holds `answer` to this line, on the machine that made it.
    ///
    /// `memory` is what the signs will be worked out in: it is there before the
    /// line is spent. Where the answer fits, the line is spent, whether its
    /// record is then one for the act or not (CLIENT-3003).
    ///
    /// # Errors
    ///
    /// The first of these that holds. [`AnswerRefused::line_waits`] says of each
    /// whether the line goes on waiting: it does up to the seventh.
    ///
    /// 1. What came is longer than [`MAX_INPUT_BYTES`].
    /// 2. It opens with another version.
    /// 3. It opens with a longer count than [`MAX_ANSWER_SIGNS`], or not as an
    ///    answer does. Where the last row stands at its end and its first is
    ///    gone, it is not whole.
    /// 4. Something stands behind its last row (CLIENT-3122).
    /// 5. Its last row is missing, or its signs are not as many as its first row
    ///    says (CLIENT-3086).
    /// 6. Its rows or its signs are spelled another way.
    /// 7. Its check does not fit. Nothing else is said of such an answer, not
    ///    even of its record (CLIENT-3008).
    /// 8. Its record is no key record, as one with a line end behind it is none
    ///    (CLIENT-3121), or brings other keys than the act takes (CLIENT-3010).
    pub fn fit(&self, answer: &[u8], memory: &Memory) -> Result<Fitting<'_>, AnswerRefused> {
        // Held, and not yet used.
        let _ = memory;
        let bytes = body(answer)?;
        let (own, rest) = bytes.split_first_chunk::<NUMBER_BYTES>().ok_or(AnswerRefused::Misspelled("it is too short"))?;
        let (theirs, record) = rest.split_first_chunk::<CHECK_BYTES>().ok_or(AnswerRefused::Misspelled("it is too short"))?;
        // `hmac`'s own comparison, made for secrets, over all 32 bytes
        // (CLIENT-3090).
        check(self, own, record).verify_slice(theirs).map_err(|_| AnswerRefused::NotThisLine)?;
        let entries = brought(self.kind(), record).map_err(|fault| match fault {
            Fault::NoRecord => AnswerRefused::NoRecord,
            Fault::WrongKeys(keys) => AnswerRefused::WrongKeys { kind: self.kind(), keys },
        })?;
        Ok(Fitting { line: self, own: *own, record: record.to_vec(), entries })
    }
}

/// An answer that the new machine made, with the signs it shows and those it
/// waits for.
///
/// The signs are shown apart from the text, which is what is copied
/// (CLIENT-3018).
#[derive(Debug)]
pub struct Answer {
    text: String,
    signs: Signs,
    four: Signs,
}

impl Answer {
    /// Returns the answer's rows, each with its line end.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Returns the signs that are typed on the old machine.
    pub fn signs(&self) -> &Signs {
        &self.signs
    }

    /// Returns whether `typed` is the four signs that the old machine shows
    /// beside «In» (CLIENT-3089).
    pub fn four_typed(&self, typed: &str) -> bool {
        self.four.are(typed)
    }
}

/// An answer that fits the line, which is spent by it.
///
/// Its signs are not worked out yet, so that the line can be ended first.
#[must_use = "the line is spent: end it, and have the signs worked out"]
pub struct Fitting<'l> {
    line: &'l Line,
    own: [u8; NUMBER_BYTES],
    record: Vec<u8>,
    entries: Vec<Enrollment>,
}

impl Fitting<'_> {
    /// Returns how many keys came and of which kind.
    pub fn keys(&self) -> Keys {
        Keys::of(&self.entries)
    }

    /// Works out the signs, which takes some tenths of a second.
    pub fn arrived(self, memory: Memory) -> Arrived {
        let (signs, four) = work_out(self.line, &self.own, &self.record, memory);
        let record = String::from_utf8(self.record).expect("a record that was parsed is UTF-8");
        Arrived { record, entries: self.entries, signs, four }
    }
}

/// How many keys came, and nothing that the answer wrote.
impl fmt::Debug for Fitting<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fitting").field("keys", &self.keys()).finish_non_exhaustive()
    }
}

/// An answer that waits for its signs to be typed.
///
/// It hands out how many keys came and no signs, no name and no key: those come
/// by [`Arrived::signs_typed`] alone (CLIENT-3011, CLIENT-3091).
pub struct Arrived {
    record: String,
    entries: Vec<Enrollment>,
    signs: Signs,
    four: Signs,
}

impl Arrived {
    /// Returns how many keys came and of which kind.
    pub fn keys(&self) -> Keys {
        Keys::of(&self.entries)
    }

    /// Returns what the answer brought where `typed` is all of the signs that the
    /// new machine shows, and else `None`: a wrong try, of which nothing more is
    /// known.
    pub fn signs_typed(&self, typed: &str) -> Option<LetIn<'_>> {
        self.signs.are(typed).then_some(LetIn { record: &self.record, keys: &self.entries, four: &self.four })
    }
}

/// How many keys came, and nothing that the answer wrote.
impl fmt::Debug for Arrived {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Arrived").field("keys", &self.keys()).finish_non_exhaustive()
    }
}

/// What an answer brought, once its signs were typed rightly.
#[derive(Debug)]
pub struct LetIn<'a> {
    /// The record, byte for byte as the new machine made it.
    pub record: &'a str,
    /// Its keys, in its order.
    pub keys: &'a [Enrollment],
    /// The four signs to show beside «In», once the key stands (CLIENT-3012).
    pub four: &'a Signs,
}

/// How many keys a record brings, of each kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    /// The device keys.
    pub devices: usize,
    /// The paper keys.
    pub papers: usize,
}

impl Keys {
    fn of(entries: &[Enrollment]) -> Keys {
        let papers = entries.iter().filter(|entry| entry.anchor).count();
        Keys { devices: entries.len() - papers, papers }
    }

    /// Returns whether an act of `kind` takes these (CLIENT-3010).
    fn are_for(self, kind: Kind) -> bool {
        match kind {
            Kind::Join | Kind::Replace | Kind::Hire => self == Keys { devices: 1, papers: 0 },
            Kind::Handoff => self.devices == 1 && matches!(self.papers, 0 | 2),
            Kind::Officer => self == Keys { devices: 0, papers: 1 },
        }
    }
}

impl fmt::Display for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = |n| if n == 1 { "" } else { "s" };
        let all = self.devices + self.papers;
        write!(f, "{all} key{}: {} device key{} and {} paper key{}", s(all), self.devices, s(self.devices), self.papers, s(self.papers))
    }
}

/// Why no answer was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAnswered {
    /// What was to be answered with is no key record.
    NoRecord,
    /// The record brings other keys than the act takes.
    WrongKeys {
        /// The line's kind.
        kind: Kind,
        /// What the record brings.
        keys: Keys,
    },
    /// The system's source of chance failed (CLIENT-3075).
    NoChance,
}

impl fmt::Display for NotAnswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no answer was made: ")?;
        match self {
            NotAnswered::NoRecord => f.write_str("what it would bring is no key record")?,
            NotAnswered::WrongKeys { kind, keys } => write!(f, "its record holds {keys}, and {}", takes(*kind))?,
            NotAnswered::NoChance => f.write_str("the system gave no random number, and nothing weaker takes its place")?,
        }
        f.write_str(". The line goes on waiting")
    }
}

impl std::error::Error for NotAnswered {}

/// Why an answer was refused, whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerRefused {
    /// More was sent than any answer has.
    TooLong,
    /// It is an answer of another version, this one.
    OtherVersion(u64),
    /// A part of it is missing, or there twice: it is to be copied again.
    NotWhole,
    /// Something stands behind its last row.
    CameAlong,
    /// It is not spelled as an answer is, and where.
    Misspelled(&'static str),
    /// Its check does not fit this line.
    NotThisLine,
    /// It fits, and what it brings is no key record.
    NoRecord,
    /// It fits, and brings other keys than the act takes.
    WrongKeys {
        /// The line's kind.
        kind: Kind,
        /// What the record brings.
        keys: Keys,
    },
}

impl AnswerRefused {
    /// Returns whether the line goes on waiting: where the answer did not fit it.
    /// Else it is spent, and another try begins with a fresh one (CLIENT-3003).
    pub fn line_waits(&self) -> bool {
        !matches!(self, AnswerRefused::NoRecord | AnswerRefused::WrongKeys { .. })
    }
}

impl fmt::Display for AnswerRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnswerRefused::TooLong => f.write_str("what came is longer than any answer is, and nothing of it was taken: copy the answer alone")?,
            AnswerRefused::OtherVersion(version) => write!(f, "this is an answer of version {version}, and the line is of version {VERSION}: update the older skep of the two")?,
            AnswerRefused::NotWhole => f.write_str("the answer did not arrive whole: copy it again, from its first row to its last")?,
            AnswerRefused::CameAlong => f.write_str("something came along behind the answer, and nothing of it was taken: copy the answer alone, from its first row to its last")?,
            AnswerRefused::Misspelled(wherein) => write!(f, "this is not spelled as an answer is ({wherein}): copy it again, from its first row to its last, and change nothing in it")?,
            AnswerRefused::NotThisLine => f.write_str("this is no answer to this line: it is an older one, or was made for another line")?,
            AnswerRefused::NoRecord => f.write_str("the answer fits the line, and what it brings is no key record: it was refused whole")?,
            AnswerRefused::WrongKeys { kind, keys } => write!(f, "the answer fits the line, and brings {keys}, where {}: it was refused whole", takes(*kind))?,
        }
        f.write_str(if self.line_waits() { ". The line goes on waiting" } else { ". Nothing was let in, and the line is spent: begin again with a fresh one" })
    }
}

impl std::error::Error for AnswerRefused {}

/// Says which keys an act of `kind` takes, in a person's words.
fn takes(kind: Kind) -> &'static str {
    match kind {
        Kind::Join => "a second device brings exactly one device key",
        Kind::Replace => "a key in another's place is exactly one device key",
        Kind::Handoff => "a handoff takes one device key, or one device key and two paper keys",
        Kind::Hire => "a hire takes exactly one device key",
        Kind::Officer => "an officer's paper is exactly one paper key",
    }
}

/// What is wrong with a record that is spelled as it has to be.
enum Fault {
    NoRecord,
    WrongKeys(Keys),
}

/// Returns the keys of `record` where it is a key record for an act of `kind`.
///
/// Its tests are the paste door's: the canonical record and nothing else
/// (CLIENT-1459), no paper key at a device door (CLIENT-1460), and a key of the
/// preview kind left to the board (CLIENT-2878).
fn brought(kind: Kind, record: &[u8]) -> Result<Vec<Enrollment>, Fault> {
    let entries = parse_enroll(record).map_err(|_| Fault::NoRecord)?;
    let keys = Keys::of(&entries);
    if keys.are_for(kind) {
        Ok(entries)
    } else {
        Err(Fault::WrongKeys(keys))
    }
}

/// Writes an answer (CLIENT-3085).
pub(super) fn spelled(own: &[u8; NUMBER_BYTES], check: &[u8], record: &[u8]) -> String {
    let signs = spelling::base64(&[&own[..], check, record].concat());
    let mut text = format!("skep-answer-1 {}\n", signs.len());
    let mut rest = signs.as_str();
    while !rest.is_empty() {
        let (row, behind) = rest.split_at(rest.len().min(ROW));
        text.push_str(row);
        text.push('\n');
        rest = behind;
    }
    text.push_str(LAST_ROW);
    text.push('\n');
    text
}

/// Reads an answer's bytes: its number, its check and its record, joined.
///
/// # Errors
///
/// The first six of [`Line::fit`]'s.
fn body(text: &[u8]) -> Result<Vec<u8>, AnswerRefused> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(AnswerRefused::TooLong);
    }
    let rows = spelling::rows(text);
    let (first, rest) = rows.split_first().ok_or(AnswerRefused::Misspelled("nothing stands there"))?;
    let signs = match opening(first) {
        // What is left of an answer whose first rows were lost.
        Err(AnswerRefused::Misspelled(_)) if rows.last() == Some(&LAST_ROW.as_bytes()) && !rows.iter().any(|row| opening(row).is_ok()) => return Err(AnswerRefused::NotWhole),
        said => said?,
    };
    let last = rest.iter().position(|row| *row == LAST_ROW.as_bytes());
    let between = match last {
        Some(last) if last + 1 < rest.len() => return Err(AnswerRefused::CameAlong),
        Some(last) => &rest[..last],
        None => return Err(AnswerRefused::NotWhole),
    };
    // A foreign sign that took another's place, or came into a row beside all of
    // its own, is told as what it is and not as a sign lost or one too many.
    let joined = between.concat();
    let its_own = joined.iter().filter(|sign| spelling::is_base64(**sign)).count();
    if joined.len() != signs && its_own != signs {
        return Err(AnswerRefused::NotWhole);
    }
    if its_own != joined.len() {
        return Err(AnswerRefused::Misspelled("a sign that no answer has"));
    }
    let (short, full) = between.split_last().ok_or(AnswerRefused::NotWhole)?;
    if short.len() > ROW || full.iter().any(|row| row.len() != ROW) {
        return Err(AnswerRefused::Misspelled("its rows are not as long as they have to be"));
    }
    spelling::from_base64(&joined).ok_or(AnswerRefused::Misspelled("its signs"))
}

/// Reads an answer's first row: how many signs stand between it and the last.
fn opening(row: &[u8]) -> Result<usize, AnswerRefused> {
    let misspelled = AnswerRefused::Misspelled("it does not open as an answer does");
    let row = std::str::from_utf8(row).map_err(|_| misspelled)?;
    let (opens, count) = row.split_once(' ').unwrap_or((row, ""));
    match spelling::version(opens, "skep-answer-") {
        Some(VERSION) => {}
        Some(other) => return Err(AnswerRefused::OtherVersion(other)),
        None => return Err(misspelled),
    }
    if !count.starts_with(|c: char| ('1'..='9').contains(&c)) || !count.bytes().all(|c| c.is_ascii_digit()) {
        return Err(misspelled);
    }
    // A count that no `usize` holds is too long as well.
    count.parse::<usize>().ok().filter(|signs| *signs <= MAX_ANSWER_SIGNS).ok_or(AnswerRefused::TooLong)
}
