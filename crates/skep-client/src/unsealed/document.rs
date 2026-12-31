//! The document of a change: its form, and the one place that spells it.
//!
//! A change of a project has one private document, which says what belongs to it
//! (CODE-ORGANIZATION-1122). It holds composite values alone, each one JSON object
//! that opens with its `type`: the head at the first position, behind it one entry for
//! each place that a move left out, and last one for each file that the change edits. An
//! entry has a position of its own, so a write of one leaves every other as it stands
//! (CODE-ORGANIZATION-1126), and a change of many files is not stored whole again
//! at each edit.
//!
//! **The head** says what the document is and what the change is made over:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `works-on`, the kind of the link that leads from the document to the project ([`TYPE`]) |
//! | `schema` | number | the form of this document: `1` ([`SCHEMA`]), `2` once the change was handed in ([`HANDED_IN`]), and `3` while it names a place that a move left out ([`LEFT_OUT`]) |
//! | `state` | string | the state of the project that the change is over, by its snapshot's address (CODE-ORGANIZATION-1119) |
//! | `title` | object | where the change's title stands in its maker's staging draft (CODE-ORGANIZATION-1129): `address`, a string, its first position, and `width`, a number, how many positions it has |
//! | `edition` | string | at schema `2`, and at `3` where the change was handed in: the change's edition, the public document whose versions are its seals (CODE-ORGANIZATION-1124) |
//!
//! A change that was never handed in has no edition, and its document stands at schema `1`,
//! which every build reads. The head is written anew once its first seal stands, and is
//! `2` from then on: a build that knows `1` alone then names what it met, and writes
//! nothing in the change. So does one that knows `1` and `2` alone with a change that a move
//! left something out of. Once the document names no place it is `1` or `2` again, and so
//! where a move left nothing out.
//!
//! **An entry of a file** says which file is edited, and where:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `file` ([`ENTRY`]) |
//! | `file` | string | the file's own document in the project, by its address |
//! | `draft` | string | the private draft that holds the file as the change has it |
//! | `position` | number | the position of the board at which that draft stood: the last write in it that the change counts |
//!
//! No file has two entries, and no draft stands in two.
//!
//! **An entry of a place** says what a move left out there (CODE-ORGANIZATION-1139), by
//! addresses alone and with no word of it (CHANGE-SETS-1067). From it all three texts of
//! the place can be read again, whatever became of the drafts, since what stands at an
//! address never changes:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `place` ([`PLACE`]) |
//! | `file` | string | the file, by its own document; it has an entry of its own |
//! | `kind` | string | why it was left out ([`Kind`]): `met`, `twice` or `one_left` |
//! | `state` | string | the state that the edit was made over, by its snapshot's address |
//! | `draft` | string | the older draft of the file, which holds the edit still |
//! | `before` | list | the lines that stood there in that state |
//! | `change` | list | the lines that the change has there |
//! | `project` | list | the lines that the project has there, in the state that the change was moved to |
//! | `above` | list or null | the line above, which both sides kept; `null` where the place begins with the file |
//! | `below` | list or null | the line below, likewise; `null` where the place ends with the file |
//! | `copy` | list | two numbers: which it is of the copies of `above`, `before` and `below` that stood in the file of that state, counted from the file's start, and how many those are (CHANGE-SETS-1066) |
//!
//! Lines are given by the stretches of their words, `["<the first address>", <how many>]`
//! each, in their order; an empty list is no line.
//!
//! **What is not known stops the reader** (CODE-ORGANIZATION-1128). A member or an
//! entry that a later build adds would be dropped or passed over by this one, in a
//! change that then reads as whole. So a document is read whole or not at all, and
//! a [`Fault`] names what was met: another kind, another schema, a member that is
//! not known or not there, a value that is none of its member's. Each value is
//! taken only as this module spells it, its members in the order of the tables: so
//! a member that is given twice is met too. An addition is another schema.

use std::collections::BTreeSet;
use std::fmt;

use serde_json::{json, Value};

use crate::address::{document_of, own_document, parse_address};
use crate::publication::{home_of_link, stored, StoredIspan};
use crate::sheet::shown;

/// The `type` of the head: the kind of the link that leads from the document.
pub const TYPE: &str = "works-on";

/// The number of the schema of a change that was not handed in.
pub const SCHEMA: u64 = 1;

/// The number of the schema of one that was: its head names the edition.
pub const HANDED_IN: u64 = 2;

/// The number of the schema of a change that a move left something out of, whether it was
/// handed in or not.
pub const LEFT_OUT: u64 = 3;

/// The `type` of an entry of a file.
pub const ENTRY: &str = "file";

/// The `type` of an entry of a place that a move left out.
pub const PLACE: &str = "place";

/// What a change's document says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The state that the change is over, by its snapshot's address.
    pub state: String,
    /// Where its title stands in the maker's staging draft.
    pub title: StoredIspan,
    /// The change's edition, once it was handed in and that is written here.
    pub edition: Option<String>,
    /// The places that a move left out, still to be settled.
    pub places: Vec<Place>,
    /// The files that it edits, each once.
    pub files: Vec<File>,
}

/// Why a move left a place out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Its old lines and the line on either side stand side by side no more
    /// (CHANGE-SETS-1424).
    Met,
    /// They stand so at more than one place (CHANGE-SETS-1425).
    Twice,
    /// They stood so at more than one place before and stand at one now, and which of them
    /// that is the addresses do not tell.
    OneLeft,
}

impl Kind {
    /// Returns the word by which the document spells it.
    pub fn word(self) -> &'static str {
        match self {
            Kind::Met => "met",
            Kind::Twice => "twice",
            Kind::OneLeft => "one_left",
        }
    }

    fn of(word: &str) -> Option<Kind> {
        [Kind::Met, Kind::Twice, Kind::OneLeft].into_iter().find(|kind| kind.word() == word)
    }
}

/// A place at which a move left an edit out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The file's own document in the project.
    pub file: String,
    /// Why it was left out.
    pub kind: Kind,
    /// The state that the edit was made over.
    pub state: String,
    /// The older draft, which holds the edit still.
    pub draft: String,
    /// The words that stood there in that state.
    pub before: Vec<StoredIspan>,
    /// Those that the change has there.
    pub change: Vec<StoredIspan>,
    /// Those that the project has there.
    pub project: Vec<StoredIspan>,
    /// The line above; `None` where the place begins with the file.
    pub above: Option<Vec<StoredIspan>>,
    /// The line below; `None` where it ends with the file.
    pub below: Option<Vec<StoredIspan>>,
    /// Which copy it is of those that stood in the file, from 1, and how many there were.
    pub copy: (u64, u64),
}

/// A file that a change edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// The file's own document in the project.
    pub file: String,
    /// The draft that holds it as the change has it.
    pub draft: String,
    /// The position of the board at which that draft stood.
    pub position: u64,
}

/// Why a document is none that this build goes by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    /// The position in the document at which it was met, from 1.
    pub position: u64,
    /// What was met there.
    pub met: Met,
}

/// What was met in a document that this build does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Met {
    /// Nothing: the document is empty.
    Nothing,
    /// Something that is no composite value: words, or what may not be read.
    NoValue,
    /// A value that is no JSON object.
    NoObject,
    /// Another `type`; `None` where it has none.
    Type(Option<String>),
    /// Another number of its schema, as it is written; `None` where it has none.
    Schema(Option<String>),
    /// A member that is not known.
    Member(String),
    /// A member that is not there.
    Lacks(&'static str),
    /// A member whose value is none that it takes.
    Value(&'static str),
    /// A value that is spelled otherwise than this build spells it, as with a
    /// member that is given twice.
    Spelling,
    /// The file or the draft at this address, which an earlier entry has too.
    Twice(String),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let said = |text: &str| shown(text.chars().take(64).collect::<String>().as_bytes());
        match &self.met {
            Met::Nothing => return f.write_str("it is empty"),
            Met::NoValue => f.write_str("it holds something that is no record")?,
            Met::NoObject => f.write_str("it holds a value that is no JSON object")?,
            Met::Type(Some(ty)) => write!(f, "it holds a record of the type `{}`", said(ty))?,
            Met::Type(None) => f.write_str("it holds a record that names no `type`")?,
            Met::Schema(Some(schema)) => write!(f, "its schema is `{}`, and this build knows {SCHEMA}, {HANDED_IN} and {LEFT_OUT} alone", said(schema))?,
            Met::Schema(None) => f.write_str("it names no `schema`")?,
            Met::Member(name) => write!(f, "it has a member `{}`", said(name))?,
            Met::Lacks(name) => write!(f, "it lacks the member `{name}`")?,
            Met::Value(name) => write!(f, "its member `{name}` has a value of another kind")?,
            Met::Spelling => f.write_str("it holds a record that is spelled in another way, as one that names a member twice")?,
            Met::Twice(address) => write!(f, "it names {address} twice")?,
        }
        write!(f, ", at position {}", self.position)
    }
}

impl Document {
    /// Returns the values that the document holds, in their order.
    pub fn values(&self) -> Vec<String> {
        std::iter::once(self.head()).chain(self.places.iter().map(Place::value)).chain(self.files.iter().map(File::value)).collect()
    }

    pub(crate) fn head(&self) -> String {
        let schema = match (&self.edition, self.places.is_empty()) {
            (_, false) => LEFT_OUT,
            (Some(_), true) => HANDED_IN,
            (None, true) => SCHEMA,
        };
        self.head_at(schema)
    }

    fn head_at(&self, schema: u64) -> String {
        let title = format!(r#"{{"address":{},"width":{}}}"#, json!(format!("{}.{}", self.title.chain, self.title.first)), self.title.width);
        let edition = self.edition.as_ref().map_or_else(String::new, |edition| format!(r#","edition":{}"#, json!(edition)));
        format!(r#"{{"type":{},"schema":{schema},"state":{},"title":{title}{edition}}}"#, json!(TYPE), json!(self.state))
    }

    /// Returns the position in the document at which the entry of its file `k`, from 0,
    /// stands.
    pub(crate) fn position_of(&self, k: usize) -> u64 {
        (self.places.len() + k) as u64 + 2
    }

    /// Reads the document that holds `values`, `None` in the place of a position
    /// with no composite value.
    ///
    /// # Errors
    ///
    /// The first [`Fault`], position by position; at the head its type and its
    /// schema are asked ahead of its members, since another schema says what
    /// they are. Last, a place of a file that has no entry.
    pub fn of(values: &[Option<Vec<u8>>]) -> Result<Document, Fault> {
        let Some((head, entries)) = values.split_first() else { return Err(Fault { position: 1, met: Met::Nothing }) };
        let (document, schema) = head_of(head.as_deref()).map_err(|met| Fault { position: 1, met })?;
        let is_a_place = |entry: &&Option<Vec<u8>>| entry.as_deref().is_some_and(|bytes| object_of(bytes, PLACE).is_ok());
        // The places stand ahead of the files, and at this schema alone.
        let count = if schema == LEFT_OUT { entries.iter().take_while(is_a_place).count() } else { 0 };
        if schema == LEFT_OUT && count == 0 {
            return Err(Fault { position: 1, met: Met::Value("schema") });
        }
        let fault = |k: usize, met| Fault { position: k as u64 + 2, met };
        let places = entries[..count].iter().enumerate().map(|(k, entry)| Place::of(entry.as_deref()).map_err(|met| fault(k, met))).collect::<Result<Vec<_>, _>>()?;
        let (mut files, mut met) = (Vec::with_capacity(entries.len()), BTreeSet::new());
        for (k, entry) in entries.iter().enumerate().skip(count) {
            let file = File::of(entry.as_deref()).map_err(|met| fault(k, met))?;
            for address in [&file.file, &file.draft] {
                if !met.insert(address.clone()) {
                    return Err(fault(k, Met::Twice(address.clone())));
                }
            }
            files.push(file);
        }
        if let Some(k) = places.iter().position(|place| !files.iter().any(|file| file.file == place.file)) {
            return Err(fault(k, Met::Value("file")));
        }
        Ok(Document { places, files, ..document })
    }
}

/// Reads the head that `value` holds, as a document of no entry, with its schema.
fn head_of(value: Option<&[u8]>) -> Result<(Document, u64), Met> {
    let bytes = value.ok_or(Met::NoValue)?;
    let head = object_of(bytes, TYPE)?;
    let schema = match &head["schema"] {
        Value::Null => return Err(Met::Schema(None)),
        schema => schema.as_u64().filter(|schema| [SCHEMA, HANDED_IN, LEFT_OUT].contains(schema)).ok_or_else(|| Met::Schema(Some(schema.to_string())))?,
    };
    let (state, title, edition) = if schema == HANDED_IN || (schema == LEFT_OUT && head.get("edition").is_some()) {
        let [state, title, edition] = members(&head, ["state", "title", "edition"], &["type", "schema"])?;
        (state, title, Some(edition))
    } else {
        let [state, title] = members(&head, ["state", "title"], &["type", "schema"])?;
        (state, title, None)
    };
    let state = state.as_str().filter(|state| is_a_link(state)).ok_or(Met::Value("state"))?.to_string();
    let title = title_of(title).ok_or(Met::Value("title"))?;
    let edition = edition.map(|edition| a_document(edition).ok_or(Met::Value("edition"))).transpose()?;
    let document = Document { state, title, edition, places: Vec::new(), files: Vec::new() };
    if document.head_at(schema).as_bytes() == bytes { Ok((document, schema)) } else { Err(Met::Spelling) }
}

/// Reads a document's own address.
fn a_document(value: &Value) -> Option<String> {
    value.as_str().filter(|text| own_document(text).as_deref() == Some(*text)).map(str::to_string)
}

impl Place {
    /// Returns the entry as the document holds it.
    pub(crate) fn value(&self) -> String {
        let Place { file, kind, state, draft, before, change, project, above, below, copy: (which, of) } = self;
        let spelled = |spans: &[StoredIspan]| json!(spans.iter().map(|span| json!([format!("{}.{}", span.chain, span.first), span.width])).collect::<Vec<Value>>());
        let line = |spans: &Option<Vec<StoredIspan>>| spans.as_ref().map_or(Value::Null, |spans| spelled(spans));
        format!(
            r#"{{"type":{},"file":{},"kind":{},"state":{},"draft":{},"before":{},"change":{},"project":{},"above":{},"below":{},"copy":[{which},{of}]}}"#,
            json!(PLACE), json!(file), json!(kind.word()), json!(state), json!(draft), spelled(before), spelled(change), spelled(project), line(above), line(below)
        )
    }

    fn of(value: Option<&[u8]>) -> Result<Place, Met> {
        let bytes = value.ok_or(Met::NoValue)?;
        let entry = object_of(bytes, PLACE)?;
        let [file, kind, state, draft, before, change, project, above, below, copy] = members(&entry, ["file", "kind", "state", "draft", "before", "change", "project", "above", "below", "copy"], &["type"])?;
        let lines = |name: &'static str, value: &Value| value.as_array().and_then(|spans| spans.iter().map(span_of).collect::<Option<Vec<_>>>()).ok_or(Met::Value(name));
        let line = |name: &'static str, value: &Value| match value {
            Value::Null => Ok(None),
            value => lines(name, value).and_then(|spans| if spans.is_empty() { Err(Met::Value(name)) } else { Ok(Some(spans)) }),
        };
        let numbers: Option<Vec<u64>> = copy.as_array().and_then(|numbers| numbers.iter().map(Value::as_u64).collect());
        let place = Place {
            file: a_document(file).ok_or(Met::Value("file"))?,
            kind: kind.as_str().and_then(Kind::of).ok_or(Met::Value("kind"))?,
            state: state.as_str().filter(|state| is_a_link(state)).ok_or(Met::Value("state"))?.to_string(),
            draft: a_document(draft).ok_or(Met::Value("draft"))?,
            before: lines("before", before)?,
            change: lines("change", change)?,
            project: lines("project", project)?,
            above: line("above", above)?,
            below: line("below", below)?,
            copy: match numbers.as_deref() {
                Some([which, of]) if (1..=*of).contains(which) => (*which, *of),
                _ => return Err(Met::Value("copy")),
            },
        };
        if place.value().as_bytes() == bytes { Ok(place) } else { Err(Met::Spelling) }
    }
}

impl File {
    /// Returns the entry as the document holds it.
    pub(crate) fn value(&self) -> String {
        format!(r#"{{"type":{},"file":{},"draft":{},"position":{}}}"#, json!(ENTRY), json!(self.file), json!(self.draft), self.position)
    }

    fn of(value: Option<&[u8]>) -> Result<File, Met> {
        let bytes = value.ok_or(Met::NoValue)?;
        let entry = object_of(bytes, ENTRY)?;
        let [file, draft, position] = members(&entry, ["file", "draft", "position"], &["type"])?;
        let document = |name: &'static str, value: &Value| a_document(value).ok_or(Met::Value(name));
        let entry = File { file: document("file", file)?, draft: document("draft", draft)?, position: position.as_u64().ok_or(Met::Value("position"))? };
        if entry.value().as_bytes() == bytes { Ok(entry) } else { Err(Met::Spelling) }
    }
}

/// Reads `bytes` as a JSON object of the type `ty`.
fn object_of(bytes: &[u8], ty: &str) -> Result<Value, Met> {
    let value: Value = serde_json::from_slice(bytes).ok().filter(Value::is_object).ok_or(Met::NoObject)?;
    match &value["type"] {
        Value::String(own) if own == ty => Ok(value),
        Value::Null => Err(Met::Type(None)),
        Value::String(own) => Err(Met::Type(Some(own.clone()))),
        _ => Err(Met::Value("type")),
    }
}

/// Returns the members `names` of `object`, which has those and `others` alone.
fn members<'v, const N: usize>(object: &'v Value, names: [&'static str; N], others: &[&str]) -> Result<[&'v Value; N], Met> {
    let known = |name: &str| names.contains(&name) || others.contains(&name);
    if let Some(name) = object.as_object().into_iter().flat_map(|members| members.keys()).find(|name| !known(name)) {
        return Err(Met::Member(name.clone()));
    }
    if let Some(name) = names.into_iter().find(|name| object.get(name).is_none()) {
        return Err(Met::Lacks(name));
    }
    Ok(names.map(|name| &object[name]))
}

/// Reads where a title stands: at content positions of one document.
fn title_of(value: &Value) -> Option<StoredIspan> {
    let [address, width] = members(value, ["address", "width"], &[]).ok().filter(|_| value.is_object())?;
    stretch(address, width).filter(|title| title.document().and_then(|document| own_document(&document)).is_some())
}

/// Reads a stretch of words as an entry of a place gives it.
fn span_of(value: &Value) -> Option<StoredIspan> {
    let [address, width] = value.as_array()?.as_slice() else { return None };
    stretch(address, width)
}

/// Reads a stretch of content positions, by its first address and how many there are.
fn stretch(address: &Value, width: &Value) -> Option<StoredIspan> {
    let (chain, first) = address.as_str()?.rsplit_once('.')?;
    let span = StoredIspan { chain: chain.to_string(), first: first.parse().ok()?, width: width.as_u64()? };
    (span.first.checked_add(span.width).is_some() && stored(&span).is_some()).then_some(span)
}

/// Returns whether `text` is the address of a link of a document's own.
fn is_a_link(text: &str) -> bool {
    parse_address(text).is_some_and(|address| address.to_string() == text) && home_of_link(text).is_some_and(|home| own_document(home).as_deref() == Some(home) && document_of(text).as_deref() == Some(home))
}
