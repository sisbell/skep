//! The document of a change: its form, and the one place that spells it.
//!
//! A change of a project has one private document, which says what belongs to it
//! (CODE-ORGANIZATION-1122). It holds composite values alone, each one JSON object
//! that opens with its `type`: the head at the first position, behind it one entry for
//! each place that a move left out, one for each file that a move left out whole, one for
//! each file that the change takes out of the project, one for each that it brings in, and
//! last one for each that it edits. An entry has a position of its own, so a write of one leaves every other as it stands
//! (CODE-ORGANIZATION-1126), and a change of many files is not stored whole again
//! at each edit.
//!
//! **The head** says what the document is and what the change is made over:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `works-on`, the kind of the link that leads from the document to the project ([`TYPE`]) |
//! | `schema` | number | the form of this document: `1` ([`SCHEMA`]), `2` once the change was handed in ([`HANDED_IN`]), `3` while it names a place that a move left out ([`LEFT_OUT`]), `4` while it brings a file in or takes one out ([`PATHS`]), `5` while it names a file that a move left out whole ([`LEFT_WHOLE`]), and `6` while it edits a file that an import into it brought words into ([`IMPORTED`]) |
//! | `state` | string | the state of the project that the change is over, by its snapshot's address (CODE-ORGANIZATION-1119) |
//! | `title` | object | where the change's title stands in its maker's staging draft (CODE-ORGANIZATION-1129): `address`, a string, its first position, and `width`, a number, how many positions it has |
//! | `edition` | string | at schema `2`, and at `3`, `4`, `5` and `6` where the change was handed in: the change's edition, the public document whose versions are its seals (CODE-ORGANIZATION-1124) |
//!
//! A change that was never handed in has no edition, and its document stands at schema `1`,
//! which every build reads. The head is written anew once its first seal stands, and is
//! `2` from then on: a build that knows `1` alone then names what it met, and writes
//! nothing in the change. So does one that knows `1` and `2` alone with a change that a move
//! left something out of, one that knows those three with a change that brings a file in
//! or takes one out, one that knows those four with a change that a move left a whole
//! file out of, and one that knows those five with a change that edits a file which it had
//! itself imported. Once the document has no such entry it stands at a lower number again.
//!
//! **An entry of a file** says which file is edited, and where:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `file` ([`ENTRY`]) |
//! | `file` | string | the file's own document in the project, by its address |
//! | `draft` | string | the private draft that holds the file as the change has it |
//! | `position` | number | the position of the board at which that draft stood: the last write in it that the change counts |
//! | `imported` | list | at schema `6`, and of a file that an import into this change brought words into: the stretches of the maker's staging draft that it typed, as of a file brought in (below). The change had brought the file in, and a landing of it made that one of the project's since (CODE-ORGANIZATION-1409) |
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
//! **An entry of a file that a move left out whole** says what of the change met another
//! act in no single line (CODE-ORGANIZATION-1139, CHANGE-SETS-1062): edits in a file that
//! the project has no more, a file brought in at a path where the project has another, or a
//! removal of a file that was edited since ([`What`]). It too holds no word, and the
//! addresses of the change's text, since a run that began before the move can still write in
//! the draft (CHANGE-SETS-1067):
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `left` ([`LEFT`]) |
//! | `what` | string | what was left out: `edited`, `added` or `removed` |
//! | `path` | string | the path that the change had the file at |
//! | `file` | string or null | the file's own document; `null` at `added`, where the project has none for it |
//! | `state` | string | the state that it was done over, by its snapshot's address |
//! | `draft` | string or null | the draft that holds what the change has of the file, left as it was; `null` at a removal of a file in which the change had edited nothing |
//! | `change` | list | the whole text of the file as the change has it, by the stretches of its words; empty at a removal |
//!
//! Until its maker settles it, the change does nothing of it. It goes by its document or, at
//! `added`, by its draft ([`Left::key`]), and none goes by one that another has.
//!
//! **An entry of a file brought in** says at which path, and where its text is
//! (CODE-ORGANIZATION-1123). The project has no document for such a file, so it goes by its
//! draft:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `added` ([`ADDED`]) |
//! | `path` | string | the path, from the project's root |
//! | `draft` | string | the private draft that holds the file |
//! | `position` | number | the position of the board at which that draft stood: the last write in it that the change counts |
//! | `imported` | list | the stretches of the maker's staging draft that an import typed for the file, in the form below, none twice: until the seal nothing else tells an imported word from one that was typed (CODE-ORGANIZATION-1409) |
//!
//! It stays whole as the file is edited: a stretch of it that the draft quotes no more was
//! imported all the same.
//!
//! **An entry of a file taken out** says which, and where (CODE-ORGANIZATION-1123):
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `removed` ([`REMOVED`]) |
//! | `file` | string | the file's own document in the project |
//! | `path` | string | the path that the state beneath has it at |
//! | `draft` | string or null | the draft that held what the change had edited in it, and that it counts no more; `null` where it had edited nothing (SOURCE-CLIENT-1855) |
//!
//! No path is brought in twice or taken out twice, and none lies inside another that is
//! brought in; a path can be taken out and brought in again, as another file. A file that is
//! taken out is not edited, and no place is named of it. What a path is to the state beneath
//! this form cannot say: whoever lays the change over that state asks it
//! (`change::paths`).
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

/// The number of the schema of a change that brings a file in or takes one out, whether a
/// move left something out of it or not, and whether it was handed in or not.
pub const PATHS: u64 = 4;

/// The number of the schema of a change that a move left a whole file out of, whatever else
/// it holds.
pub const LEFT_WHOLE: u64 = 5;

/// The number of the schema of a change that edits a file which an import into it brought
/// words into, whatever else it holds.
pub const IMPORTED: u64 = 6;

/// The `type` of an entry of a file.
pub const ENTRY: &str = "file";

/// The `type` of an entry of a place that a move left out.
pub const PLACE: &str = "place";

/// The `type` of an entry of a file that a move left out whole.
pub const LEFT: &str = "left";

/// The `type` of an entry of a file that the change brings in.
pub const ADDED: &str = "added";

/// The `type` of an entry of a file that the change takes out.
pub const REMOVED: &str = "removed";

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
    /// The files that a move left out whole, still to be settled.
    pub left: Vec<Left>,
    /// The files that it takes out of the project, each once.
    pub removed: Vec<Removed>,
    /// The files that it brings in, each once.
    pub added: Vec<Added>,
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

/// What a move left out of a file whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    /// The change's edits in it: the project has the file no more.
    Edited,
    /// The file, which the change brings in: the project has another at its path, or one
    /// that stands in the place of a folder of it, or of which it would be the folder.
    Added,
    /// Its removal: the project has another version of it than the one that was taken out.
    Removed,
}

impl What {
    /// Returns the word by which the document spells it.
    pub fn word(self) -> &'static str {
        match self {
            What::Edited => "edited",
            What::Added => "added",
            What::Removed => "removed",
        }
    }

    fn of(word: &str) -> Option<What> {
        [What::Edited, What::Added, What::Removed].into_iter().find(|what| what.word() == word)
    }
}

/// A file that a move left out of a change whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    /// What was left out.
    pub what: What,
    /// The path that the change had the file at.
    pub path: String,
    /// The file's own document; `None` where the change brings it in.
    pub file: Option<String>,
    /// The state that it was done over.
    pub state: String,
    /// The draft that holds what the change has of the file.
    pub draft: Option<String>,
    /// The words of the file as the change has it.
    pub change: Vec<StoredIspan>,
}

/// A file that a change brings into the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    /// Its path, from the project's root.
    pub path: String,
    /// The draft that holds it.
    pub draft: String,
    /// The position of the board at which that draft stood.
    pub position: u64,
    /// The stretches of the staging draft that an import typed for it.
    pub imported: Vec<StoredIspan>,
}

/// A file that a change takes out of the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    /// The file's own document in the project.
    pub file: String,
    /// The path that the state beneath the change has it at.
    pub path: String,
    /// The draft that held what the change had edited in it.
    pub draft: Option<String>,
}

/// A file that a change holds in a draft: one that it edits or, as [`Document::drafts`]
/// gives it, one that it brings in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// The file's own document in the project; of one that the change brings in, which has
    /// none, the draft itself.
    pub file: String,
    /// The draft that holds it as the change has it.
    pub draft: String,
    /// The position of the board at which that draft stood.
    pub position: u64,
    /// The stretches of the staging draft that an import into the change typed for it.
    pub imported: Vec<StoredIspan>,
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
    /// The file or the draft at this address, or the path, which an earlier entry has too.
    Twice(String),
    /// A path that is brought in beneath another that is, or the other way round.
    Inside {
        /// The path.
        path: String,
        /// The one that would have to be a folder.
        within: String,
    },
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
            Met::Schema(Some(schema)) => write!(f, "its schema is `{}`, and this build knows {SCHEMA}, {HANDED_IN}, {LEFT_OUT}, {PATHS}, {LEFT_WHOLE} and {IMPORTED} alone", said(schema))?,
            Met::Schema(None) => f.write_str("it names no `schema`")?,
            Met::Member(name) => write!(f, "it has a member `{}`", said(name))?,
            Met::Lacks(name) => write!(f, "it lacks the member `{name}`")?,
            Met::Value(name) => write!(f, "its member `{name}` has a value of another kind")?,
            Met::Spelling => f.write_str("it holds a record that is spelled in another way, as one that names a member twice")?,
            Met::Twice(what) => write!(f, "it names {} twice", said(what))?,
            Met::Inside { path, within } => write!(f, "it brings in `{}` and `{}`, and no file lies inside another", said(within), said(path))?,
        }
        write!(f, ", at position {}", self.position)
    }
}

impl Document {
    /// Returns the values that the document holds, in their order.
    pub fn values(&self) -> Vec<String> {
        let places = self.places.iter().map(Place::value).chain(self.left.iter().map(Left::value));
        let paths = self.removed.iter().map(Removed::value).chain(self.added.iter().map(Added::value));
        std::iter::once(self.head()).chain(places).chain(paths).chain(self.files.iter().map(File::value)).collect()
    }

    /// Returns whether the change brings a file in or takes one out.
    pub fn has_paths(&self) -> bool {
        !(self.added.is_empty() && self.removed.is_empty())
    }

    /// Returns whether a move left anything out that is not settled.
    pub fn has_left_out(&self) -> bool {
        !(self.places.is_empty() && self.left.is_empty())
    }

    /// Returns what a move left out whole and that goes by `key`.
    pub fn left_whole(&self, key: &str) -> Option<&Left> {
        self.left.iter().find(|left| left.key() == key)
    }

    /// Returns each file that the change holds in a draft: those that it edits, in their
    /// order, and then those that it brings in, each by its draft for its document.
    pub fn drafts(&self) -> impl Iterator<Item = File> + '_ {
        let brought = self.added.iter().map(|added| File { file: added.draft.clone(), draft: added.draft.clone(), position: added.position, imported: added.imported.clone() });
        self.files.iter().cloned().chain(brought)
    }

    /// Returns the one of them whose document is `file`, as [`Document::drafts`] gives it.
    pub fn held(&self, file: &str) -> Option<File> {
        self.drafts().find(|own| own.file == file)
    }

    pub(crate) fn head(&self) -> String {
        let schema = match (&self.edition, self.places.is_empty()) {
            _ if self.files.iter().any(|file| !file.imported.is_empty()) => IMPORTED,
            _ if !self.left.is_empty() => LEFT_WHOLE,
            _ if self.has_paths() => PATHS,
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
        (self.places.len() + self.left.len() + self.removed.len() + self.added.len() + k) as u64 + 2
    }

    /// Returns the position in the document at which the entry of the file that it brings in
    /// as its `k`th, from 0, stands.
    pub(crate) fn position_of_added(&self, k: usize) -> u64 {
        (self.places.len() + self.left.len() + self.removed.len() + k) as u64 + 2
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
        // The entries stand kind behind kind, and those of a kind at its schema alone.
        let count = |from: usize, ty: &str, has: bool| {
            let is_one = |entry: &&Option<Vec<u8>>| entry.as_deref().is_some_and(|bytes| object_of(bytes, ty).is_ok());
            if has { from + entries[from..].iter().take_while(is_one).count() } else { from }
        };
        let has_imported = schema == IMPORTED;
        let has_left = has_imported || schema == LEFT_WHOLE;
        let has_paths = has_left || schema == PATHS;
        let places_end = count(0, PLACE, has_paths || schema == LEFT_OUT);
        let left_end = count(places_end, LEFT, has_left);
        let removed_end = count(left_end, REMOVED, has_paths);
        let added_end = count(removed_end, ADDED, has_paths);
        if (schema == LEFT_OUT && places_end == 0) || (schema == PATHS && added_end == left_end) || (schema == LEFT_WHOLE && left_end == places_end) {
            return Err(Fault { position: 1, met: Met::Value("schema") });
        }
        let fault = |k: usize, met| Fault { position: k as u64 + 2, met };
        fn each<T>(entries: &[Option<Vec<u8>>], from: usize, read: impl Fn(Option<&[u8]>) -> Result<T, Met>) -> Result<Vec<T>, Fault> {
            entries[from..].iter().zip(from as u64 + 2..).map(|(entry, position)| read(entry.as_deref()).map_err(|met| Fault { position, met })).collect()
        }
        let places = each(&entries[..places_end], 0, Place::of)?;
        let left = each(&entries[..left_end], places_end, Left::of)?;
        let removed = each(&entries[..removed_end], left_end, Removed::of)?;
        let added = each(&entries[..added_end], removed_end, Added::of)?;
        let files = each(entries, added_end, |entry| File::of(entry, has_imported))?;
        if has_imported && files.iter().all(|file| file.imported.is_empty()) {
            return Err(Fault { position: 1, met: Met::Value("schema") });
        }

        let mut keys = BTreeSet::new();
        if let Some((k, left)) = (places_end..).zip(&left).find(|(_, left)| !keys.insert(left.key())) {
            return Err(fault(k, Met::Twice(left.key().to_string())));
        }
        let mut met = BTreeSet::new();
        let mut once = |k: usize, address: &String| if met.insert(address.clone()) { Ok(()) } else { Err(fault(k, Met::Twice(address.clone()))) };
        for (k, removed) in (left_end..).zip(&removed) {
            once(k, &removed.file)?;
            removed.draft.iter().try_for_each(|draft| once(k, draft))?;
        }
        for (k, added) in (removed_end..).zip(&added) {
            once(k, &added.draft)?;
        }
        for (k, file) in (added_end..).zip(&files) {
            once(k, &file.file)?;
            once(k, &file.draft)?;
        }
        let mut paths = BTreeSet::new();
        for (k, path) in (left_end..).zip(removed.iter().map(|removed| &removed.path)) {
            if !paths.insert(path) {
                return Err(fault(k, Met::Twice(path.clone())));
            }
        }
        let mut paths = BTreeSet::new();
        for (k, path) in (removed_end..).zip(added.iter().map(|added| &added.path)) {
            if !paths.insert(path) {
                return Err(fault(k, Met::Twice(path.clone())));
            }
        }
        for (k, path) in (removed_end..).zip(added.iter().map(|added| &added.path)) {
            if let Some((at, _)) = path.match_indices('/').find(|(at, _)| paths.contains(&path[..*at].to_string())) {
                return Err(fault(k, Met::Inside { path: path.clone(), within: path[..at].to_string() }));
            }
        }
        if let Some(k) = places.iter().position(|place| !files.iter().any(|file| file.file == place.file)) {
            return Err(fault(k, Met::Value("file")));
        }
        Ok(Document { places, left, removed, added, files, ..document })
    }
}

/// Reads the head that `value` holds, as a document of no entry, with its schema.
fn head_of(value: Option<&[u8]>) -> Result<(Document, u64), Met> {
    let bytes = value.ok_or(Met::NoValue)?;
    let head = object_of(bytes, TYPE)?;
    let schema = match &head["schema"] {
        Value::Null => return Err(Met::Schema(None)),
        schema => schema.as_u64().filter(|schema| [SCHEMA, HANDED_IN, LEFT_OUT, PATHS, LEFT_WHOLE, IMPORTED].contains(schema)).ok_or_else(|| Met::Schema(Some(schema.to_string())))?,
    };
    let (state, title, edition) = if schema == HANDED_IN || ([LEFT_OUT, PATHS, LEFT_WHOLE, IMPORTED].contains(&schema) && head.get("edition").is_some()) {
        let [state, title, edition] = members(&head, ["state", "title", "edition"], &["type", "schema"])?;
        (state, title, Some(edition))
    } else {
        let [state, title] = members(&head, ["state", "title"], &["type", "schema"])?;
        (state, title, None)
    };
    let state = state.as_str().filter(|state| is_a_link(state)).ok_or(Met::Value("state"))?.to_string();
    let title = title_of(title).ok_or(Met::Value("title"))?;
    let edition = edition.map(|edition| a_document(edition).ok_or(Met::Value("edition"))).transpose()?;
    let document = Document { state, title, edition, places: Vec::new(), left: Vec::new(), removed: Vec::new(), added: Vec::new(), files: Vec::new() };
    if document.head_at(schema).as_bytes() == bytes { Ok((document, schema)) } else { Err(Met::Spelling) }
}

/// Reads a document's own address.
fn a_document(value: &Value) -> Option<String> {
    value.as_str().filter(|text| own_document(text).as_deref() == Some(*text)).map(str::to_string)
}

/// Returns stretches of words as an entry gives them.
fn spelled(spans: &[StoredIspan]) -> Value {
    json!(spans.iter().map(|span| json!([format!("{}.{}", span.chain, span.first), span.width])).collect::<Vec<Value>>())
}

/// Reads them: `None` where one is no stretch of a document's words.
fn spans_of(value: &Value) -> Option<Vec<StoredIspan>> {
    value.as_array()?.iter().map(span_of).collect()
}

/// Reads a path: names one behind another, none of them empty or a step to a folder. Whether
/// a state can have it is asked by whoever lays the change over one.
pub(crate) fn a_path(value: &Value) -> Option<String> {
    value.as_str().filter(|path| !path.contains('\0') && path.split('/').all(|part| !["", ".", ".."].contains(&part))).map(str::to_string)
}

/// Reads the stretches that an import typed.
fn imported_of(value: &Value) -> Result<Vec<StoredIspan>, Met> {
    let imported = spans_of(value).ok_or(Met::Value("imported"))?;
    let mut in_order: Vec<&StoredIspan> = imported.iter().collect();
    in_order.sort_by(|one, other| one.chain.cmp(&other.chain).then(one.first.cmp(&other.first)));
    // One word is told of once, whichever run typed it.
    if in_order.windows(2).any(|pair| pair[0].chain == pair[1].chain && pair[0].reach() > pair[1].first) {
        return Err(Met::Value("imported"));
    }
    Ok(imported)
}

impl Added {
    /// Returns the entry as the document holds it.
    pub(crate) fn value(&self) -> String {
        let Added { path, draft, position, imported } = self;
        format!(r#"{{"type":{},"path":{},"draft":{},"position":{position},"imported":{}}}"#, json!(ADDED), json!(path), json!(draft), spelled(imported))
    }

    fn of(value: Option<&[u8]>) -> Result<Added, Met> {
        let bytes = value.ok_or(Met::NoValue)?;
        let entry = object_of(bytes, ADDED)?;
        let [path, draft, position, imported] = members(&entry, ["path", "draft", "position", "imported"], &["type"])?;
        let imported = imported_of(imported)?;
        let added = Added { path: a_path(path).ok_or(Met::Value("path"))?, draft: a_document(draft).ok_or(Met::Value("draft"))?, position: position.as_u64().ok_or(Met::Value("position"))?, imported };
        if added.value().as_bytes() == bytes { Ok(added) } else { Err(Met::Spelling) }
    }
}

impl Removed {
    /// Returns the entry as the document holds it.
    pub(crate) fn value(&self) -> String {
        format!(r#"{{"type":{},"file":{},"path":{},"draft":{}}}"#, json!(REMOVED), json!(self.file), json!(self.path), json!(self.draft))
    }

    fn of(value: Option<&[u8]>) -> Result<Removed, Met> {
        let bytes = value.ok_or(Met::NoValue)?;
        let entry = object_of(bytes, REMOVED)?;
        let [file, path, draft] = members(&entry, ["file", "path", "draft"], &["type"])?;
        let draft = if draft.is_null() { None } else { Some(a_document(draft).ok_or(Met::Value("draft"))?) };
        let removed = Removed { file: a_document(file).ok_or(Met::Value("file"))?, path: a_path(path).ok_or(Met::Value("path"))?, draft };
        if removed.value().as_bytes() == bytes { Ok(removed) } else { Err(Met::Spelling) }
    }
}

impl Left {
    /// Returns the address that it goes by: the file's document or, of one that the change
    /// brings in, its draft.
    pub fn key(&self) -> &str {
        self.file.as_deref().or(self.draft.as_deref()).unwrap_or_default()
    }

    /// Returns the entry as the document holds it.
    pub(crate) fn value(&self) -> String {
        let Left { what, path, file, state, draft, change } = self;
        format!(r#"{{"type":{},"what":{},"path":{},"file":{},"state":{},"draft":{},"change":{}}}"#, json!(LEFT), json!(what.word()), json!(path), json!(file), json!(state), json!(draft), spelled(change))
    }

    fn of(value: Option<&[u8]>) -> Result<Left, Met> {
        let bytes = value.ok_or(Met::NoValue)?;
        let entry = object_of(bytes, LEFT)?;
        let [what, path, file, state, draft, change] = members(&entry, ["what", "path", "file", "state", "draft", "change"], &["type"])?;
        let document = |name: &'static str, value: &Value| if value.is_null() { Ok(None) } else { a_document(value).map(Some).ok_or(Met::Value(name)) };
        let left = Left {
            what: what.as_str().and_then(What::of).ok_or(Met::Value("what"))?,
            path: a_path(path).ok_or(Met::Value("path"))?,
            file: document("file", file)?,
            state: state.as_str().filter(|state| is_a_link(state)).ok_or(Met::Value("state"))?.to_string(),
            draft: document("draft", draft)?,
            change: spans_of(change).ok_or(Met::Value("change"))?,
        };
        if left.file.is_none() != (left.what == What::Added) {
            return Err(Met::Value("file"));
        }
        if left.draft.is_none() && left.what != What::Removed {
            return Err(Met::Value("draft"));
        }
        if !left.change.is_empty() && left.what == What::Removed {
            return Err(Met::Value("change"));
        }
        if left.value().as_bytes() == bytes { Ok(left) } else { Err(Met::Spelling) }
    }
}

impl Place {
    /// Returns the entry as the document holds it.
    pub(crate) fn value(&self) -> String {
        let Place { file, kind, state, draft, before, change, project, above, below, copy: (which, of) } = self;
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
        let lines = |name: &'static str, value: &Value| spans_of(value).ok_or(Met::Value(name));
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
        let imported = if self.imported.is_empty() { String::new() } else { format!(r#","imported":{}"#, spelled(&self.imported)) };
        format!(r#"{{"type":{},"file":{},"draft":{},"position":{}{imported}}}"#, json!(ENTRY), json!(self.file), json!(self.draft), self.position)
    }

    /// Reads one, which can say what was imported where `has_imported`.
    fn of(value: Option<&[u8]>, has_imported: bool) -> Result<File, Met> {
        let bytes = value.ok_or(Met::NoValue)?;
        let entry = object_of(bytes, ENTRY)?;
        let [file, draft, position] = members(&entry, ["file", "draft", "position"], if has_imported { &["type", "imported"] } else { &["type"] })?;
        let imported = entry.get("imported").map(imported_of).transpose()?.unwrap_or_default();
        let document = |name: &'static str, value: &Value| a_document(value).ok_or(Met::Value(name));
        let entry = File { file: document("file", file)?, draft: document("draft", draft)?, position: position.as_u64().ok_or(Met::Value("position"))?, imported };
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

/// Reads a stretch of words as an entry gives it.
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
