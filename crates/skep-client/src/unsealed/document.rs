//! The document of a change: its form, and the one place that spells it.
//!
//! A change of a project has one private document, which says what belongs to it
//! (CODE-ORGANIZATION-1122). It holds composite values alone, each one JSON object
//! that opens with its `type`: the head at the first position, and behind it one
//! entry for each file that the change edits. An entry has a position of its own,
//! so a write of one leaves every other as it stands
//! (CODE-ORGANIZATION-1126), and a change of many files is not stored whole again
//! at each edit.
//!
//! **The head** says what the document is and what the change is made over:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `works-on`, the kind of the link that leads from the document to the project ([`TYPE`]) |
//! | `schema` | number | the form of this document, `1` ([`SCHEMA`]), or `2` once the change was handed in ([`HANDED_IN`]) |
//! | `state` | string | the state of the project that the change is over, by its snapshot's address (CODE-ORGANIZATION-1119) |
//! | `title` | object | where the change's title stands in its maker's staging draft (CODE-ORGANIZATION-1129): `address`, a string, its first position, and `width`, a number, how many positions it has |
//! | `edition` | string | at schema `2` alone: the change's edition, the public document whose versions are its seals (CODE-ORGANIZATION-1124) |
//!
//! A change that was never handed in has no edition, and its document stands at schema `1`,
//! which every build reads. The head is written anew once its first seal stands, and is
//! `2` from then on: a build that knows `1` alone then names what it met, and writes
//! nothing in the change.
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

/// The `type` of an entry of a file.
pub const ENTRY: &str = "file";

/// What a change's document says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The state that the change is over, by its snapshot's address.
    pub state: String,
    /// Where its title stands in the maker's staging draft.
    pub title: StoredIspan,
    /// The change's edition, once it was handed in and that is written here.
    pub edition: Option<String>,
    /// The files that it edits, each once.
    pub files: Vec<File>,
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
            Met::Schema(Some(schema)) => write!(f, "its schema is `{}`, and this build knows {SCHEMA} and {HANDED_IN} alone", said(schema))?,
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
        std::iter::once(self.head()).chain(self.files.iter().map(File::value)).collect()
    }

    pub(crate) fn head(&self) -> String {
        let title = format!(r#"{{"address":{},"width":{}}}"#, json!(format!("{}.{}", self.title.chain, self.title.first)), self.title.width);
        let (schema, edition) = self.edition.as_ref().map_or_else(|| (SCHEMA, String::new()), |edition| (HANDED_IN, format!(r#","edition":{}"#, json!(edition))));
        format!(r#"{{"type":{},"schema":{schema},"state":{},"title":{title}{edition}}}"#, json!(TYPE), json!(self.state))
    }

    /// Reads the document that holds `values`, `None` in the place of a position
    /// with no composite value.
    ///
    /// # Errors
    ///
    /// The first [`Fault`], position by position; at the head its type and its
    /// schema are asked ahead of its members, since another schema says what
    /// they are.
    pub fn of(values: &[Option<Vec<u8>>]) -> Result<Document, Fault> {
        let Some((head, entries)) = values.split_first() else { return Err(Fault { position: 1, met: Met::Nothing }) };
        let Document { state, title, edition, .. } = head_of(head.as_deref()).map_err(|met| Fault { position: 1, met })?;
        let (mut files, mut met) = (Vec::with_capacity(entries.len()), BTreeSet::new());
        for (k, entry) in entries.iter().enumerate() {
            let fault = |met| Fault { position: k as u64 + 2, met };
            let file = File::of(entry.as_deref()).map_err(fault)?;
            for address in [&file.file, &file.draft] {
                if !met.insert(address.clone()) {
                    return Err(fault(Met::Twice(address.clone())));
                }
            }
            files.push(file);
        }
        Ok(Document { state, title, edition, files })
    }
}

/// Reads the head that `value` holds, as a document of no file.
fn head_of(value: Option<&[u8]>) -> Result<Document, Met> {
    let bytes = value.ok_or(Met::NoValue)?;
    let head = object_of(bytes, TYPE)?;
    let schema = match &head["schema"] {
        Value::Null => return Err(Met::Schema(None)),
        schema => schema.as_u64().filter(|schema| [SCHEMA, HANDED_IN].contains(schema)).ok_or_else(|| Met::Schema(Some(schema.to_string())))?,
    };
    let (state, title, edition) = if schema == HANDED_IN {
        let [state, title, edition] = members(&head, ["state", "title", "edition"], &["type", "schema"])?;
        (state, title, Some(edition))
    } else {
        let [state, title] = members(&head, ["state", "title"], &["type", "schema"])?;
        (state, title, None)
    };
    let state = state.as_str().filter(|state| is_a_link(state)).ok_or(Met::Value("state"))?.to_string();
    let title = title_of(title).ok_or(Met::Value("title"))?;
    let edition = edition.map(|edition| edition.as_str().filter(|text| own_document(text).as_deref() == Some(*text)).map(str::to_string).ok_or(Met::Value("edition"))).transpose()?;
    let document = Document { state, title, edition, files: Vec::new() };
    if document.head().as_bytes() == bytes { Ok(document) } else { Err(Met::Spelling) }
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
        let document = |name: &'static str, value: &Value| value.as_str().filter(|text| own_document(text).as_deref() == Some(*text)).map(str::to_string).ok_or(Met::Value(name));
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
    let (chain, first) = address.as_str()?.rsplit_once('.')?;
    let title = StoredIspan { chain: chain.to_string(), first: first.parse().ok()?, width: width.as_u64()? };
    let is_a_documents = title.document().and_then(|document| own_document(&document)).is_some();
    (is_a_documents && title.first.checked_add(title.width).is_some() && stored(&title).is_some()).then_some(title)
}

/// Returns whether `text` is the address of a link of a document's own.
fn is_a_link(text: &str) -> bool {
    parse_address(text).is_some_and(|address| address.to_string() == text) && home_of_link(text).is_some_and(|home| own_document(home).as_deref() == Some(home) && document_of(text).as_deref() == Some(home))
}
