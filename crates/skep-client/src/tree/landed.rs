//! The statement of a landing's record: its members, and the one way in which it is
//! spelled.
//!
//! A landing's record begins with one value, a JSON object that says what was done
//! (CHANGE-SETS-1492, CHANGE-SETS-1499): over which state, by which seal, and of each file
//! its path, whether it may be run and the SHA-256 of its bytes. Whoever reads a file of the
//! project later holds it to that. So the statement has one spelling, by one function,
//! [`Landed::bytes`], and [`Landed::of`] goes by no other: it reads the value, spells it
//! again, and takes it only where the two are the same bytes. Two programs could else read
//! one statement as two.
//!
//! **Another act's record** ([`Other`]) gives the same of each file that it changes, where
//! it was written after a landing (CHANGE-SETS-1496). Which members it has besides is its
//! own to say, so of such a statement the three that count are read, and the whole is held
//! to the same way of spelling: no space, no member twice, no number and no text spelled
//! otherwise than they have to be.
//!
//! It reads no board.

use std::fmt;

use super::statement as word;
use crate::address::is_address_text;
use crate::hex;

/// The number of the form that this build writes and reads.
pub const FORM: u64 = 1;

/// The statement of a landing's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landed {
    /// The address of the state that it went over.
    pub base: String,
    /// The SHA-256 of that state's statement, over the bytes that the board stores; `None`
    /// where that state leads from no record.
    pub base_statement: Option<[u8; 32]>,
    /// Whether that state was held to anything that the lander's machine knew.
    pub base_held: BaseHeld,
    /// The digest of what the lander read of the seal (CHANGE-SETS-1479).
    pub read: [u8; 32],
    /// The board's position as of which the lander looked, by the board's word.
    pub read_at: u64,
    /// Each path that it changes, rising by the bytes of the paths.
    pub files: Vec<FileLanded>,
    /// The patterns that go on from the record before.
    pub exclude: Vec<Vec<u8>>,
    /// The paths of the binaries taken a byte a value, which go on from there too.
    pub per_byte: Vec<Vec<u8>>,
    /// The most bytes of one file, which goes on too. `None` only over a state that leads
    /// from no record, so that there is none to go on with.
    pub per_file_cap: Option<u64>,
    /// The build that wrote it.
    pub by: String,
}

/// Whether the state beneath a landing was held to what the lander's machine knew.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseHeld {
    /// It was the one that the machine had kept.
    Kept,
    /// It followed that one.
    Follows,
    /// The machine held nothing of the project, or only what had been served to it.
    NothingKept,
}

/// What a record says of one path that its act changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLanded {
    /// The path.
    pub path: String,
    /// The file that stands there afterwards; `None` where the path is taken out.
    pub now: Option<FileNow>,
    /// How the text beneath was held; `None` only where the record of another act does not
    /// say.
    pub beneath: Option<Beneath>,
}

/// A file as a record gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileNow {
    /// Whether it may be run.
    pub executable: bool,
    /// The SHA-256 of its bytes.
    pub sha256: [u8; 32],
}

/// How the text beneath a changed file was held when its act was made. Where more than one
/// holds, the first is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beneath {
    /// To its signatures.
    Signed,
    /// To the SHA-256 in the record of an earlier act of the project.
    Recorded,
    /// To one that the lander's machine had.
    Kept,
    /// To none of these.
    NotLookedAt,
    /// No file was there.
    None,
}

impl BaseHeld {
    const ALL: [(BaseHeld, &'static str); 3] = [(BaseHeld::Kept, "kept"), (BaseHeld::Follows, "follows"), (BaseHeld::NothingKept, "nothing_kept")];
}

impl Beneath {
    const ALL: [(Beneath, &'static str); 5] = [(Beneath::Signed, "signed"), (Beneath::Recorded, "recorded"), (Beneath::Kept, "kept"), (Beneath::NotLookedAt, "not_looked_at"), (Beneath::None, "none")];
}

fn word_of<T: Copy + PartialEq>(all: &[(T, &'static str)], one: T) -> &'static str {
    all.iter().find(|(of, _)| *of == one).map_or("", |(_, word)| word)
}

fn of_word<T: Copy>(all: &[(T, &'static str)], word: &str) -> Option<T> {
    all.iter().find(|(_, of)| *of == word).map(|(one, _)| *one)
}

/// What the record of an act that is no landing says of what it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    /// The act, as the record names it.
    pub act: Option<String>,
    /// The state that it went over, where the record gives one.
    pub base: Option<String>,
    /// The SHA-256 of that one's statement: `None` where the record has no such member, and
    /// `Some(None)` where it says that the state leads from no record.
    pub base_statement: Option<Option<[u8; 32]>>,
    /// Each path that it changes, where it gives them.
    pub files: Vec<FileLanded>,
}

/// Why a statement holds nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Misread {
    /// It does not stand in the one spelling: where it departs from it.
    Misspelt(String),
    /// It is a landing's, of a form that this build does not know: this number.
    LaterForm(u64),
}

impl fmt::Display for Misread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Misread::Misspelt(why) => f.write_str(why),
            Misread::LaterForm(form) => write!(f, "it is of the form {form}, and this build knows the form {FORM} alone"),
        }
    }
}

impl std::error::Error for Misread {}

fn misspelt(why: impl Into<String>) -> Misread {
    Misread::Misspelt(why.into())
}

impl Landed {
    /// Spells the statement: the bytes of the first value of the landing's record.
    ///
    /// The members stand in the order of CHANGE-SETS-1499, and the files by the bytes of
    /// their paths, in whatever order [`Landed::files`] has them.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Object::default();
        out.text(word::TYPE, word::TYPE_SNAPSHOT);
        out.text(word::ACT, word::ACT_LANDING);
        out.put(word::SCHEMA, &FORM.to_string());
        out.text(word::BASE, &self.base);
        match &self.base_statement {
            Some(hash) => out.text(word::BASE_STATEMENT_SHA256, &hex::encode(hash)),
            None => out.put(word::BASE_STATEMENT_SHA256, "null"),
        }
        out.text(word::BASE_HELD, word_of(&BaseHeld::ALL, self.base_held));
        out.text(word::READ, &hex::encode(&self.read));
        out.put(word::READ_AT, &self.read_at.to_string());
        let mut files: Vec<&FileLanded> = self.files.iter().collect();
        files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        out.put(word::FILES, &format!("[{}]", files.iter().map(|file| file.spelled()).collect::<Vec<_>>().join(",")));
        out.put(word::EXCLUDE, &list(word::EXCLUDE, &self.exclude));
        out.put(word::PER_BYTE, &list(word::PER_BYTE, &self.per_byte));
        out.put(word::PER_FILE_CAP, &self.per_file_cap.map_or_else(|| "null".to_string(), |cap| cap.to_string()));
        out.text(word::RAN, word::RAN_NOTHING);
        out.text(word::BY, &self.by);
        out.end().into_bytes()
    }

    /// Reads the statement that `bytes` are.
    ///
    /// # Errors
    ///
    /// [`Misread::LaterForm`] where it is a landing's with a higher `schema`, whatever else
    /// it has; [`Misread::Misspelt`] for whatever is not, byte for byte, as
    /// [`Landed::bytes`] would spell it.
    pub fn of(bytes: &[u8]) -> Result<Landed, Misread> {
        if let Some(form) = form_of(bytes).filter(|form| *form > FORM) {
            return Err(Misread::LaterForm(form));
        }
        let Json::Object(members) = strict(bytes)? else { return Err(misspelt("it is no object")) };
        let mut members = Members(members.into_iter());
        members.is(word::TYPE, &text(word::TYPE_SNAPSHOT))?;
        members.is(word::ACT, &text(word::ACT_LANDING))?;
        members.is(word::SCHEMA, &Json::Number(FORM))?;
        let landed = Landed {
            base: members.next(word::BASE, |value| value.text().filter(|base| is_address_text(base)))?,
            base_statement: members.next(word::BASE_STATEMENT_SHA256, Json::hash_or_null)?,
            base_held: members.next(word::BASE_HELD, |value| of_word(&BaseHeld::ALL, &value.text()?))?,
            read: members.next(word::READ, Json::hash)?,
            read_at: members.next(word::READ_AT, Json::number)?,
            files: members.next(word::FILES, |value| files_of(value, true))?,
            exclude: members.next(word::EXCLUDE, |value| value.texts(word::EXCLUDE))?,
            per_byte: members.next(word::PER_BYTE, |value| value.texts(word::PER_BYTE))?,
            per_file_cap: members.next(word::PER_FILE_CAP, |value| if value == Json::Null { Some(None) } else { value.number().map(Some) })?,
            by: {
                members.is(word::RAN, &text(word::RAN_NOTHING))?;
                members.next(word::BY, |value| value.text().filter(|by| !by.is_empty()))?
            },
        };
        if let Some((name, _)) = members.0.next() {
            return Err(misspelt(format!("it has a member `{name}` more than its form")));
        }
        if landed.per_file_cap.is_none() && landed.base_statement.is_some() {
            return Err(misspelt(format!("its `{}` is null over a state that has a record", word::PER_FILE_CAP)));
        }
        // Whatever the checks above let through, it goes by the one spelling alone.
        if landed.bytes() != bytes {
            return Err(misspelt("it is spelled otherwise than this build spells the same"));
        }
        Ok(landed)
    }
}

impl Other {
    /// Reads what the statement `bytes`, of an act that is no landing, says of what the act
    /// changed.
    ///
    /// Where it has no `base_statement_sha256` the walk over the records ends there, and it
    /// is held to no spelling: an import's has none of its own.
    ///
    /// # Errors
    ///
    /// [`Misread::Misspelt`] where it is no object that names itself a snapshot's, and, of
    /// one that gives that SHA-256, where it is not spelled in the one way.
    pub fn of(bytes: &[u8]) -> Result<Other, Misread> {
        let loose: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| misspelt("it is no JSON"))?;
        if loose[word::TYPE] != word::TYPE_SNAPSHOT {
            return Err(misspelt("it does not say that it is a snapshot's"));
        }
        let (act, base) = (loose[word::ACT].as_str().map(str::to_string), loose[word::BASE].as_str().map(str::to_string));
        if loose.get(word::BASE_STATEMENT_SHA256).is_none() {
            return Ok(Other { act, base, base_statement: None, files: Vec::new() });
        }
        let Json::Object(members) = strict(bytes)? else { return Err(misspelt("it is no object")) };
        let mut other = Other { act, base, base_statement: None, files: Vec::new() };
        for (name, value) in members {
            let bad = || misspelt(format!("its `{name}` does not read"));
            match name.as_str() {
                word::BASE_STATEMENT_SHA256 => other.base_statement = Some(value.hash_or_null().ok_or_else(bad)?),
                word::FILES => other.files = files_of(value, false).ok_or_else(bad)?,
                _ => {}
            }
        }
        Ok(other)
    }
}

/// Returns the number of the form of a landing's statement, however it is spelled.
fn form_of(bytes: &[u8]) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    (value[word::TYPE] == word::TYPE_SNAPSHOT && value[word::ACT] == word::ACT_LANDING).then(|| value[word::SCHEMA].as_u64())?
}

/// Returns whether the statement `bytes` names its act a landing, however it is spelled.
pub(crate) fn says_landing(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes).is_ok_and(|value| value[word::ACT] == word::ACT_LANDING)
}

impl FileLanded {
    fn spelled(&self) -> String {
        let mut out = Object::default();
        out.text(word::PATH, &self.path);
        match &self.now {
            Some(FileNow { executable, sha256 }) => {
                out.put(word::EXECUTABLE, &executable.to_string());
                out.text(word::SHA256, &hex::encode(sha256));
            }
            None => out.put(word::TAKEN_OUT, "true"),
        }
        if let Some(beneath) = self.beneath {
            out.text(word::BENEATH, word_of(&Beneath::ALL, beneath));
        }
        out.end()
    }
}

/// Returns the files that a statement's member lists: each with its members in their order
/// and no other, and the paths rising.
fn files_of(value: Json, says_beneath: bool) -> Option<Vec<FileLanded>> {
    let Json::List(list) = value else { return None };
    let mut files: Vec<FileLanded> = Vec::with_capacity(list.len());
    for one in list {
        let Json::Object(members) = one else { return None };
        let mut members = Members(members.into_iter());
        let path = members.next(word::PATH, |value| value.text().filter(|path| !path.is_empty())).ok()?;
        let now = match members.0.as_slice().first()?.0.as_str() {
            word::TAKEN_OUT => {
                members.is(word::TAKEN_OUT, &Json::Bool(true)).ok()?;
                None
            }
            _ => {
                let executable = members.next(word::EXECUTABLE, |value| if let Json::Bool(may) = value { Some(may) } else { None }).ok()?;
                Some(FileNow { executable, sha256: members.next(word::SHA256, Json::hash).ok()? })
            }
        };
        let beneath = match members.0.as_slice() {
            [] if !says_beneath => None,
            _ => Some(members.next(word::BENEATH, |value| of_word(&Beneath::ALL, &value.text()?)).ok()?),
        };
        if members.0.next().is_some() || files.last().is_some_and(|last| last.path.as_bytes() >= path.as_bytes()) {
            return None;
        }
        files.push(FileLanded { path, now, beneath });
    }
    Some(files)
}

// ── the spelling ──────────────────────────────────────────────────────────

/// Returns a text as JSON spells it with no escape but those that it has to have: the short
/// form where there is one, and else `\u00` and two lowercase digits.
fn quoted(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

/// An object, written a member at a time with no space in it.
#[derive(Default)]
struct Object(String);

impl Object {
    fn put(&mut self, name: &str, value: &str) {
        self.0.push(if self.0.is_empty() { '{' } else { ',' });
        self.0 += &quoted(name);
        self.0.push(':');
        self.0 += value;
    }

    fn text(&mut self, name: &str, value: &str) {
        self.put(name, &quoted(value));
    }

    fn end(self) -> String {
        if self.0.is_empty() { "{}".to_string() } else { self.0 + "}" }
    }
}

/// Spells a list of bytes: each a text, or an object of its one twin where it is no UTF-8,
/// as an import's statement has it (TREE-RECORD-1733).
fn list(name: &str, values: &[Vec<u8>]) -> String {
    let spelled = |value: &Vec<u8>| match std::str::from_utf8(value) {
        Ok(text) => quoted(text),
        Err(_) => {
            let mut twin = Object::default();
            twin.text(&format!("{name}{}", word::HEX), &hex::encode(value));
            twin.end()
        }
    };
    format!("[{}]", values.iter().map(spelled).collect::<Vec<_>>().join(","))
}

// ── the strict reading ────────────────────────────────────────────────────

/// A JSON value as the one spelling has it: its members in their order, and every number a
/// whole one.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Number(u64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

fn text(text: &str) -> Json {
    Json::Text(text.to_string())
}

impl Json {
    fn text(self) -> Option<String> {
        if let Json::Text(text) = self { Some(text) } else { None }
    }

    fn number(self) -> Option<u64> {
        if let Json::Number(number) = self { Some(number) } else { None }
    }

    fn hash(self) -> Option<[u8; 32]> {
        let text = self.text()?;
        let hash: [u8; 32] = hex::decode(&text)?.try_into().ok()?;
        (hex::encode(&hash) == text).then_some(hash)
    }

    fn hash_or_null(self) -> Option<Option<[u8; 32]>> {
        if self == Json::Null { Some(None) } else { self.hash().map(Some) }
    }

    fn texts(self, name: &str) -> Option<Vec<Vec<u8>>> {
        let Json::List(list) = self else { return None };
        let one = |value: Json| match value {
            Json::Text(text) => Some(text.into_bytes()),
            Json::Object(members) => match <[(String, Json); 1]>::try_from(members) {
                Ok([(twin, value)]) if twin == format!("{name}{}", word::HEX) => hex::decode(&value.text()?),
                _ => None,
            },
            _ => None,
        };
        list.into_iter().map(one).collect()
    }
}

/// The members of an object that are still to read, in their order.
struct Members(std::vec::IntoIter<(String, Json)>);

impl Members {
    /// Returns what `read` makes of the next member, which has to be `name`.
    fn next<T>(&mut self, name: &str, read: impl FnOnce(Json) -> Option<T>) -> Result<T, Misread> {
        match self.0.next() {
            Some((met, value)) if met == name => read(value).ok_or_else(|| misspelt(format!("its `{name}` does not read"))),
            Some((met, _)) => Err(misspelt(format!("it has `{met}` where its form has `{name}`"))),
            None => Err(misspelt(format!("it has no `{name}`"))),
        }
    }

    fn is(&mut self, name: &str, value: &Json) -> Result<(), Misread> {
        self.next(name, |met| (met == *value).then_some(()))
    }
}

/// How deep the lists and objects of a statement may stand in each other.
const DEEPEST: usize = 8;

/// Reads `bytes` as one JSON value in the one spelling.
fn strict(bytes: &[u8]) -> Result<Json, Misread> {
    let whole = std::str::from_utf8(bytes).map_err(|_| misspelt("it is no UTF-8"))?;
    let mut scan = Scan { whole, at: 0 };
    let value = scan.value(0)?;
    if scan.at != whole.len() {
        return Err(scan.stray());
    }
    Ok(value)
}

struct Scan<'s> {
    whole: &'s str,
    at: usize,
}

impl Scan<'_> {
    fn stray(&self) -> Misread {
        misspelt(format!("at its byte {} it is spelled otherwise than a statement is", self.at + 1))
    }

    fn left(&self) -> &[u8] {
        &self.whole.as_bytes()[self.at..]
    }

    /// Takes `token` where it stands next.
    fn takes(&mut self, token: &str) -> bool {
        let stands = self.left().starts_with(token.as_bytes());
        if stands {
            self.at += token.len();
        }
        stands
    }

    fn value(&mut self, deep: usize) -> Result<Json, Misread> {
        match self.left().first().copied() {
            Some(b'{') if deep < DEEPEST => self.object(deep),
            Some(b'[') if deep < DEEPEST => self.list(deep),
            Some(b'"') => self.string().map(Json::Text),
            Some(b'0'..=b'9') => {
                let digits = self.left().iter().take_while(|byte| byte.is_ascii_digit()).count();
                let spelled = &self.whole[self.at..self.at + digits];
                let number = spelled.parse::<u64>().ok().filter(|number| number.to_string() == spelled).ok_or_else(|| self.stray())?;
                self.at += digits;
                Ok(Json::Number(number))
            }
            _ if self.takes("null") => Ok(Json::Null),
            _ if self.takes("true") => Ok(Json::Bool(true)),
            _ if self.takes("false") => Ok(Json::Bool(false)),
            _ => Err(self.stray()),
        }
    }

    fn list(&mut self, deep: usize) -> Result<Json, Misread> {
        let mut list = Vec::new();
        self.takes("[");
        if self.takes("]") {
            return Ok(Json::List(list));
        }
        loop {
            list.push(self.value(deep + 1)?);
            if self.takes("]") {
                return Ok(Json::List(list));
            }
            if !self.takes(",") {
                return Err(self.stray());
            }
        }
    }

    fn object(&mut self, deep: usize) -> Result<Json, Misread> {
        let mut members: Vec<(String, Json)> = Vec::new();
        self.takes("{");
        if self.takes("}") {
            return Ok(Json::Object(members));
        }
        loop {
            let name = self.string()?;
            if members.iter().any(|(held, _)| *held == name) {
                return Err(misspelt(format!("it has the member `{name}` twice")));
            }
            if !self.takes(":") {
                return Err(self.stray());
            }
            members.push((name, self.value(deep + 1)?));
            if self.takes("}") {
                return Ok(Json::Object(members));
            }
            if !self.takes(",") {
                return Err(self.stray());
            }
        }
    }

    /// Reads a text, and holds it to the one way in which it is escaped.
    fn string(&mut self) -> Result<String, Misread> {
        let left = self.left();
        if left.first() != Some(&b'"') {
            return Err(self.stray());
        }
        let mut end = 1;
        while let Some(byte) = left.get(end) {
            match byte {
                b'"' => break,
                b'\\' => end += 2,
                _ => end += 1,
            }
        }
        let spelled = self.whole.get(self.at..self.at + end + 1).ok_or_else(|| self.stray())?;
        let read: String = serde_json::from_str(spelled).map_err(|_| self.stray())?;
        if quoted(&read) != spelled {
            return Err(self.stray());
        }
        self.at += spelled.len();
        Ok(read)
    }
}

#[cfg(test)]
mod tests;
