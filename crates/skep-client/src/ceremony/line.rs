//! The line that lets another machine's key in, its answer, and the signs.
//!
//! The machine that is in an account already, here the old one, makes a
//! [`Line`]. The other, here the new one, reads it and answers with its key's
//! record ([`Line::answer`]). Then the person types twelve signs off the new
//! machine's screen on the old one, and four off the old one's on the new one.
//! Both machines work the signs out alone, over all that the line and the answer
//! say, so they agree only where nothing was changed on either way
//! (CLIENT-3014).
//!
//! It is the library's half and nothing else. No command uses it yet. It reads
//! no board, no clock and no file, and writes nothing to disk: what is said, how
//! long a line waits and where, and the questions are a walk's.
//!
//! **The old machine's order.** [`Memory::take`]; [`Line::make`]; then, for each
//! answer that is brought, [`Line::fit`]. Where that refuses, its refusal says
//! whether the line goes on waiting ([`AnswerRefused::line_waits`]). Where it
//! fits, the line is spent: the walk ends it there (CLIENT-3069), and only then
//! has the signs worked out ([`Fitting::arrived`]). Nothing that the answer wrote
//! is handed out but how many keys came and of which kind, until the signs are
//! typed rightly ([`Arrived::signs_typed`]; CLIENT-3011, CLIENT-3078). A run that
//! makes a line and leaves its answer to another run works out no signs and
//! needs no memory; the other takes it before [`Line::fit`] can be asked.
//!
//! **The new machine's order.** [`Memory::take`]; [`Line::read`]; the key; then
//! [`Line::answer`], which takes the memory.
//!
//! **What is fixed.** The spelling of both, the fields and their order, the two
//! tags, the cost and the alphabet are fixed under the version that both open
//! with, [`VERSION`] (CLIENT-3013). A change of any is another version. A kind of
//! act that is added is not (CLIENT-3080).
//!
//! **What the signs do not cover.** The moment at which the line runs out, since
//! the old machine counts by what it kept itself (CLIENT-3014); and blanks and
//! empty rows around a line and around the rows of an answer, which are left out
//! (CLIENT-3087).
//!
//! **The line's number is a secret.** Whoever reads it can answer. It is wiped on
//! drop, as is the text that spells it ([`LineText`]), and no refusal and no
//! debug form here shows it or repeats the row it stood in. The copies that
//! HMAC and scrypt make of it inside a call are released unwiped.
//!
//! Its parts: `spelling`, the bits written as signs and read back, and the rows;
//! `signs`, the frame, the check, the memory and the slow function; `answer`, an
//! answer made, read, and held to the line.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::address::account_of;
use crate::clock;
use crate::origin::Origin;
use crate::sheet::{escape_json_string, render_inert, Label};

mod answer;
mod signs;
mod spelling;

pub use answer::{Answer, AnswerRefused, Arrived, Fitting, Keys, LetIn, NotAnswered};
pub use signs::{Memory, NoMemory, Signs};
pub use spelling::read_whole;

use spelling::rows;

/// The version that a line and its answer open with (CLIENT-3013).
pub const VERSION: u64 = 1;

/// The most bytes that are read of a line or of an answer, what stands around
/// it included: one mebibyte.
///
/// Blanks and empty rows are no part of an answer and do not count towards its
/// own cap, [`MAX_ANSWER_SIGNS`]; but something that goes on sending them would
/// else be read without end (CLIENT-3098). The longest answer is under a fifth
/// of it.
pub const MAX_INPUT_BYTES: usize = 1 << 20;

/// The most signs an answer has between its first row and its last: as many as
/// a record at its size cap makes (CLIENT-3098).
pub const MAX_ANSWER_SIGNS: usize = (NUMBER_BYTES + CHECK_BYTES + skep_identity::MAX_RECORD_BYTES).div_ceil(3) * 4;

/// The bytes of the line's number, and of the answer's: 128 bits.
const NUMBER_BYTES: usize = 16;

/// The bytes of the check.
const CHECK_BYTES: usize = 32;

/// The kind of an act that lets a key in (CLIENT-3009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A second device of the same person's.
    Join,
    /// A key that takes another's place.
    Replace,
    /// An account handed to another person.
    Handoff,
    /// An agent's key, for the account that was made for it.
    Hire,
    /// An officer's paper.
    Officer,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 5] = [Kind::Join, Kind::Replace, Kind::Handoff, Kind::Hire, Kind::Officer];

    /// Returns the word that a line spells the kind by.
    pub fn word(self) -> &'static str {
        match self {
            Kind::Join => "join",
            Kind::Replace => "replace",
            Kind::Handoff => "handoff",
            Kind::Hire => "hire",
            Kind::Officer => "officer",
        }
    }

    /// Returns how many signs are typed on the old machine: twelve, and at an
    /// officer's paper all thirty-two (CLIENT-3016, AUTH-1998).
    pub fn signs_to_type(self) -> usize {
        match self {
            Kind::Officer => 32,
            _ => 12,
        }
    }
}

/// What a line is made for: the act, and at a hire the agent's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// A second device of the same person's.
    Join,
    /// A key that takes another's place.
    Replace,
    /// An account handed to another person.
    Handoff,
    /// A hire, with the name that the owner gives the agent.
    ///
    /// The name is a key's label, byte for byte as it came, since the agent's
    /// key is made under it (AUTH-2001).
    Hire(Label),
    /// An officer's paper.
    Officer,
}

impl Act {
    /// Returns the act's kind.
    pub fn kind(&self) -> Kind {
        match self {
            Act::Join => Kind::Join,
            Act::Replace => Kind::Replace,
            Act::Handoff => Kind::Handoff,
            Act::Hire(_) => Kind::Hire,
            Act::Officer => Kind::Officer,
        }
    }

    /// Returns the agent's name, or the empty text at every act but a hire.
    fn name(&self) -> &str {
        match self {
            Act::Hire(name) => name.as_str(),
            _ => "",
        }
    }
}

/// A line: the act, where the key belongs, the number, and when it runs out.
///
/// It is made by [`Line::make`] on the old machine and read by [`Line::read`] on
/// the new one, and on the old one again where another run takes the answer.
pub struct Line {
    act: Act,
    origin: Origin,
    account: String,
    principal: u64,
    number: Number,
    until: String,
}

/// A number of 128 bits that only the two machines may know, wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct Number([u8; NUMBER_BYTES]);

/// A line's text, which spells its number: a secret, wiped on drop.
///
/// It has no `Display`, and its debug form shows nothing of it: whoever shows
/// the line does so by [`LineText::as_str`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LineText(String);

impl LineText {
    /// Returns the text: one row, with no line end.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LineText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LineText(…)")
    }
}

/// The line without its number.
impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Line")
            .field("act", &self.act)
            .field("origin", &self.origin.as_str())
            .field("account", &self.account)
            .field("principal", &self.principal)
            .field("number", &format_args!("…"))
            .field("until", &self.until)
            .finish()
    }
}

impl Line {
    /// Makes a line for `act`, its number drawn fresh (CLIENT-3002).
    ///
    /// `origin` is the one that the board signs for, `account` the account that
    /// the key is for, in the board's own form, and `principal` its principal.
    /// `until` is when the line runs out; its seconds are left off and never
    /// rounded up (CLIENT-3083).
    ///
    /// A run that will work out the signs itself takes the [`Memory`] first
    /// (CLIENT-3088).
    ///
    /// # Errors
    ///
    /// In this order: `account` is no account's address, or is spelled another
    /// way; `until` is before 1970 or past the year 9999; the system's source of
    /// chance fails. No line is made then.
    pub fn make(act: Act, origin: &Origin, account: &str, principal: u64, until: SystemTime) -> Result<Line, NotMade> {
        Line::make_by(act, origin, account, principal, until, fresh)
    }

    /// Makes a line whose number comes from `draw`.
    fn make_by(act: Act, origin: &Origin, account: &str, principal: u64, until: SystemTime, draw: Draw) -> Result<Line, NotMade> {
        if !is_account(account) {
            return Err(NotMade::NoAccount);
        }
        let until = moment(until).ok_or(NotMade::NoMoment)?;
        let number = Number(draw().map_err(|NoChance| NotMade::NoChance)?);
        Ok(Line { act, origin: origin.clone(), account: account.to_string(), principal, number, until })
    }

    /// Reads a line from `text`, which somebody typed, pasted or wrote into a
    /// file.
    ///
    /// It takes one spelling of each line and no other. Around the line, blanks
    /// (U+0020) and empty rows are left out (CLIENT-3087).
    ///
    /// # Errors
    ///
    /// The first of these that holds. Nothing is taken then, and no refusal
    /// repeats the row.
    ///
    /// 1. `text` is longer than [`MAX_INPUT_BYTES`].
    /// 2. Its first row opens with another version.
    /// 3. Its kind is none that is known here.
    /// 4. It is spelled another way, or breaks off.
    /// 5. It is a whole line, and something stands behind it (CLIENT-3122).
    pub fn read(text: &[u8]) -> Result<Line, LineRefused> {
        if text.len() > MAX_INPUT_BYTES {
            return Err(LineRefused::TooLong);
        }
        let rows = rows(text);
        let (row, behind) = rows.split_first().ok_or(LineRefused::Misspelled("nothing stands there"))?;
        let line = Line::of_row(row)?;
        if behind.is_empty() {
            Ok(line)
        } else {
            Err(LineRefused::CameAlong)
        }
    }

    /// Reads a line's one row.
    fn of_row(row: &[u8]) -> Result<Line, LineRefused> {
        let misspelled = LineRefused::Misspelled;
        let row = std::str::from_utf8(row).map_err(|_| misspelled("it is no text"))?;
        let (opening, rest) = row.split_once(' ').unwrap_or((row, ""));
        match spelling::version(opening, "skep-line-") {
            Some(VERSION) => {}
            Some(other) => return Err(LineRefused::OtherVersion(other)),
            None => return Err(misspelled("it does not open as a line does")),
        }
        let (word, rest) = rest.split_once(' ').unwrap_or((rest, ""));
        let kind = Kind::ALL.into_iter().find(|kind| kind.word() == word).ok_or_else(|| unknown_kind(word))?;
        // The name alone may hold a blank, and it is the last.
        let mut fields = rest.splitn(6, ' ');
        let mut next = || fields.next().filter(|field| !field.is_empty()).ok_or(misspelled("it breaks off, or has a blank too many"));
        let origin = Origin::parse(next()?).ok_or(misspelled("its board's address"))?;
        let account = next()?;
        if !is_account(account) {
            return Err(misspelled("its account"));
        }
        let principal = next()?;
        let principal = principal.parse().ok().filter(|number: &u64| number.to_string() == principal).ok_or(misspelled("its principal"))?;
        let number = Number(spelling::number(next()?).ok_or(misspelled("its number"))?);
        let until = next()?;
        if !is_moment(until) {
            return Err(misspelled("the moment it runs out"));
        }
        let act = match (kind, fields.next()) {
            (Kind::Hire, Some(name)) => Act::Hire(quoted_name(name).ok_or(misspelled("the agent's name"))?),
            (Kind::Hire, None) => return Err(misspelled("the agent's name is missing")),
            (_, Some(_)) => return Err(misspelled("more stands in it than its kind has")),
            (Kind::Join, None) => Act::Join,
            (Kind::Replace, None) => Act::Replace,
            (Kind::Handoff, None) => Act::Handoff,
            (Kind::Officer, None) => Act::Officer,
        };
        Ok(Line { act, origin, account: account.to_string(), principal, number, until: until.to_string() })
    }

    /// Returns the line as it is spelled (CLIENT-3081 to CLIENT-3084).
    pub fn text(&self) -> LineText {
        let name = match &self.act {
            Act::Hire(name) => quoted(name.as_str()),
            _ => String::new(),
        };
        let number = spelling::number_text(&self.number.0);
        let principal = self.principal.to_string();
        let parts = ["skep-line-1", self.act.kind().word(), self.origin.as_str(), &self.account, &principal, number.as_str(), &self.until, &name];
        // At its final size, so that no growth leaves a copy behind the wipe.
        let mut text = LineText(String::with_capacity(parts.iter().map(|part| part.len() + 1).sum()));
        for (i, part) in parts.into_iter().filter(|part| !part.is_empty()).enumerate() {
            if i > 0 {
                text.0.push(' ');
            }
            text.0.push_str(part);
        }
        text
    }

    /// Returns whether a screen shows the line as it is spelled (CLIENT-3120).
    ///
    /// Every control character and every one that turns the writing round stands
    /// on a screen of skep's as its code point, so a copy of it is another name.
    /// A line with one is not shown and goes by a file. Those below U+0020 are
    /// spelled by letters in the line itself and do no harm.
    pub fn shows_as_spelled(&self) -> bool {
        let name = quoted(self.act.name());
        !name.contains(char::is_control) && render_inert(&name) == name
    }

    /// Returns what the line is for.
    pub fn act(&self) -> &Act {
        &self.act
    }

    /// Returns the line's kind.
    pub fn kind(&self) -> Kind {
        self.act.kind()
    }

    /// Returns the origin of the board that the key is for.
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// Returns the address of the account that the key is for.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Returns the account's principal.
    pub fn principal(&self) -> u64 {
        self.principal
    }

    /// Returns when the line runs out, as it spells it: `2026-12-31T14:32Z`.
    ///
    /// The signs do not cover it, so on the new machine it is a word of the
    /// line's alone.
    pub fn until(&self) -> &str {
        &self.until
    }
}

/// Why no line was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotMade {
    /// The account's address is no account's, or is not in its one spelling.
    NoAccount,
    /// The moment it would run out is none that a line can name.
    NoMoment,
    /// The system's source of chance failed (CLIENT-3002).
    NoChance,
}

impl fmt::Display for NotMade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NotMade::NoAccount => "no line was made: what it would be for is no account's address",
            NotMade::NoMoment => "no line was made: this machine's clock shows a time that no line can name",
            NotMade::NoChance => "no line was made: the system gave no random number, and nothing weaker takes its place",
        })
    }
}

impl std::error::Error for NotMade {}

/// Why a line was not taken.
///
/// Nothing was made of it, and it goes on waiting on the machine that made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineRefused {
    /// More was sent than any line has.
    TooLong,
    /// It is a line of another version, this one.
    OtherVersion(u64),
    /// Its kind is none that is known here: the word, rendered inert.
    UnknownKind(String),
    /// It is not spelled as a line is, and where.
    Misspelled(&'static str),
    /// It is a whole line, and something stands behind it.
    CameAlong,
}

impl fmt::Display for LineRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LineRefused::TooLong => f.write_str("what came is longer than any line is: copy the line alone")?,
            LineRefused::OtherVersion(version) => write!(f, "this is a line of version {version}, and this skep knows version {VERSION}: update the older of the two")?,
            LineRefused::UnknownKind(word) => write!(f, "this line is for an act that this skep does not know, `{word}`: update skep here")?,
            LineRefused::Misspelled(wherein) => write!(f, "this is not spelled as a line is ({wherein}): copy it again, whole and in one row")?,
            LineRefused::CameAlong => f.write_str("something came along behind the line, and nothing of it was taken: copy the line alone")?,
        }
        f.write_str(". Nothing was answered, and the line goes on waiting on the machine that made it")
    }
}

impl std::error::Error for LineRefused {}

/// The system's source of chance failed.
struct NoChance;

/// Where a number of 128 bits is drawn from. Only a test hands in another than
/// [`fresh`].
type Draw = fn() -> Result<[u8; NUMBER_BYTES], NoChance>;

/// Draws 128 bits from the OS random source.
fn fresh() -> Result<[u8; NUMBER_BYTES], NoChance> {
    let mut number = [0; NUMBER_BYTES];
    getrandom::fill(&mut number).map_err(|_| NoChance)?;
    Ok(number)
}

/// Returns whether `text` is an account's address in its one spelling.
fn is_account(text: &str) -> bool {
    account_of(text).as_deref() == Some(text)
}

/// Returns the refusal of a kind's word that is not known.
///
/// The word is named, cut at 32 characters and in printable ASCII. One with a
/// capital or a digit is no kind's word, and could be the line's number in the
/// place of one: nothing of it is shown.
fn unknown_kind(word: &str) -> LineRefused {
    if word.is_empty() || word.contains(|c: char| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return LineRefused::Misspelled("its kind");
    }
    let shown = |c: char| if c.is_ascii_graphic() { c.to_string() } else { format!("<U+{:04X}>", u32::from(c)) };
    LineRefused::UnknownKind(word.chars().take(32).map(shown).collect())
}

/// Returns `name` in JSON's quotes, as the canonical record has it (AUTH-1086).
fn quoted(name: &str) -> String {
    let mut out = String::new();
    escape_json_string(name, &mut out);
    out
}

/// Reads a name in JSON's quotes; `None` where it is escaped in any other way
/// than [`quoted`] does, or is no label of a key.
fn quoted_name(text: &str) -> Option<Label> {
    let name: String = serde_json::from_str(text).ok()?;
    (quoted(&name) == text).then(|| Label::new(&name).ok())?
}

/// Returns `time` as a line spells it; `None` before 1970 and past the year
/// 9999.
fn moment(time: SystemTime) -> Option<String> {
    let minutes = time.duration_since(UNIX_EPOCH).ok()?.as_secs() / 60;
    let day = clock::day(minutes.checked_mul(60_000)?);
    let text = format!("{day}T{:02}:{:02}Z", minutes / 60 % 24, minutes % 60);
    is_moment(&text).then_some(text)
}

/// Returns whether `text` is a moment as a line spells it, of the years 1 to
/// 9999.
fn is_moment(text: &str) -> bool {
    let form = b"0000-00-00T00:00Z";
    let fits = |(c, due): (u8, &u8)| if *due == b'0' { c.is_ascii_digit() } else { c == *due };
    if text.len() != form.len() || !text.bytes().zip(form).all(fits) {
        return false;
    }
    let number = |from: usize, to: usize| text[from..to].parse::<u32>().unwrap_or(0);
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    year > 0 && (1..=days).contains(&day) && number(11, 13) < 24 && number(14, 16) < 60
}

#[cfg(test)]
mod tests;
