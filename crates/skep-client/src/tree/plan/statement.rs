//! The writer of a record's statement.
//!
//! A statement is one JSON object at a record's first position, which says
//! what the act did (TREE-RECORD-1720). Once published it keeps its words for
//! good, so its members are written by hand, one by one and in one order: no
//! library's choice of an order or of a spelling can change what a record
//! says. The words are [`statement`](crate::tree::statement)'s, which a reader
//! goes by too.
//!
//! **What it says** (TREE-RECORD-1089, TREE-RECORD-1726, TREE-RECORD-1727,
//! TREE-RECORD-1735): the act; the source and its outside key, a commit's id,
//! or for a folder its own name and the SHA-256 of its path; the options and
//! the rule by which files were left out and classed, whole, so that the same
//! rule can be applied again from the statement alone; how many paths each arm
//! left out; the board's bounds the record was cut by; and the crate that wrote
//! it.
//!
//! **What it never says**: a path of a machine, a remote's address, or a name
//! that was left out (TREE-RECORD-1075, TREE-RECORD-1728).
//!
//! **A value that is not UTF-8** stands in lowercase hexadecimal under its
//! member's name with `_hex` after it; in a list, as an object of that one
//! member (TREE-RECORD-1733, TREE-RECORD-1734).
//!
//! **A folder that is a clean checkout** of a whole repository names the
//! commit too, as a commit's own statement does (TREE-RECORD-1037).

use super::editions::EditionBound;
use crate::hex;
use crate::tree::source::class::{Counts, Format, Rule, BINARY_FIRST_BYTES};
use crate::tree::source::folder::{By, Folder, Head, WorkTree};
use crate::tree::source::{Origin, Source};
use crate::tree::statement as word;

/// What a first import's statement says beside what its source does.
#[derive(Debug, Clone, Copy)]
pub(super) struct Facts<'f> {
    /// What was read.
    pub source: &'f Source,
    /// Whether the tree is published.
    pub published: bool,
    /// The rule files were left out and classed by.
    pub rule: &'f Rule,
    /// How many paths each arm left out.
    pub counts: Counts,
    /// Whether the state lacks its binaries for want of an upload.
    pub no_uploads: bool,
    /// The bounds the record is cut by, where a board gave them.
    pub bound: Option<EditionBound>,
}

/// The commit a source's files are, whole, with its ref and the version of the
/// git that read it.
pub(super) struct Commit<'c> {
    pub id: &'c str,
    /// The full name of its branch, where it came through one.
    pub reference: Option<&'c [u8]>,
    pub git_version: Option<&'c str>,
}

/// The members no line of a plan tells, since none holds a word of the
/// person's: the act's own fixed words, the numbers it was read and cut by,
/// and the hand that wrote it.
///
/// A member that is neither here nor told would be published for good unsaid
/// (TREE-RECORD-1699 to TREE-RECORD-1702).
#[cfg(test)]
pub(super) const UNTOLD: [&str; 17] = [
    word::TYPE,
    word::ACT,
    word::START,
    word::BASE,
    // Each names a file that comes in, whose name is told, or one that does
    // not, of which the plan says that the record holds the name.
    word::PER_BYTE,
    word::DEFAULT_GRAIN,
    word::BINARY_FIRST_BYTES,
    word::UTF16_MARK_IS_TEXT,
    word::PER_FILE_CAP,
    word::NO_UPLOADS,
    word::NOT_UTF8_CHANGE,
    word::UTF16_CHANGE,
    word::OBJECT_FORMAT,
    word::POSITION_BUDGET,
    word::UNIT_BUDGET,
    word::AUTHORS_RECORDED,
    word::BY,
];

/// Returns the commit that the statement of a source from `origin` names.
pub(super) fn commit_of(origin: &Origin) -> Option<Commit<'_>> {
    match origin {
        Origin::Commit(read) => Some(Commit { id: &read.commit, reference: read.reference.as_deref(), git_version: read.git_version.as_deref() }),
        Origin::Folder(Folder { by: By::Git(WorkTree { head: Some(Head { commit, reference, whole: true, .. }), git_version, .. }), .. }) => {
            Some(Commit { id: commit, reference: reference.as_deref(), git_version: git_version.as_deref() })
        }
        Origin::Folder(_) => None,
    }
}

/// Writes the statement of a first import.
pub(super) fn first_import(facts: &Facts<'_>) -> String {
    let Facts { source, published, rule, counts, no_uploads, bound } = *facts;
    let mut statement = Object::default();
    statement.text(word::TYPE, word::TYPE_SNAPSHOT);
    statement.text(word::ACT, word::ACT_FIRST_IMPORT);
    match &source.origin {
        Origin::Commit(_) => statement.text(word::SOURCE, word::SOURCE_GIT),
        Origin::Folder(folder) => {
            statement.text(word::SOURCE, word::SOURCE_FOLDER);
            statement.bytes(word::FOLDER_NAME, &folder.key.name);
            statement.text(word::FOLDER_PATH_SHA256, &folder.key.path_sha256);
        }
    }
    let commit = commit_of(&source.origin);
    if let Some(Commit { id, reference, .. }) = &commit {
        statement.text(word::COMMIT, id);
        if let Some(reference) = reference {
            statement.bytes(word::REF, reference);
        }
        let mut start = Object::default();
        start.text(word::START_STATE, id);
        statement.put(word::START, start.end());
    }
    statement.put(word::BASE, "null");
    statement.put(word::PUBLISHED, published);
    statement.list(word::EXCLUDE, rule.exclude().iter().map(Vec::as_slice));
    statement.list(word::PER_BYTE, rule.per_byte().iter().map(Vec::as_slice));
    statement.text(word::DEFAULT_GRAIN, word::GRAIN_BYTE);
    statement.put(word::BINARY_FIRST_BYTES, BINARY_FIRST_BYTES);
    statement.put(word::UTF16_MARK_IS_TEXT, true);
    statement.put(word::PER_FILE_CAP, rule.per_file_cap());
    statement.put(word::NO_UPLOADS, no_uploads);
    statement.text(word::NOT_UTF8_CHANGE, word::ONE_CHANGE);
    statement.text(word::UTF16_CHANGE, word::WHOLE_UNITS);
    let mut left_out = Object::default();
    for (arm, count) in [(word::LEFT_OUT_PATH, counts.path), (word::LEFT_OUT_KIND, counts.kind), (word::LEFT_OUT_EXCLUDE, counts.exclude), (word::LEFT_OUT_IGNORE, counts.ignore), (word::LEFT_OUT_BINARY, counts.binary)] {
        left_out.put(arm, count);
    }
    statement.put(word::LEFT_OUT, left_out.end());
    if let Some(Commit { git_version, .. }) = &commit {
        statement.text(word::OBJECT_FORMAT, Format::name(source.format));
        if let Some(version) = git_version {
            statement.text(word::GIT_VERSION, version);
        }
    }
    if let Some(EditionBound { positions, units }) = bound {
        statement.put(word::POSITION_BUDGET, positions);
        statement.put(word::UNIT_BUDGET, units);
    }
    statement.put(word::AUTHORS_RECORDED, false);
    statement.text(word::BY, concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION")));
    statement.end()
}

/// A JSON object, written a member at a time with no space in it.
#[derive(Default)]
struct Object(String);

impl Object {
    /// Writes a member whose value is JSON as `value` prints it.
    fn put(&mut self, name: &str, value: impl std::fmt::Display) {
        let sign = if self.0.is_empty() { '{' } else { ',' };
        self.0 += &format!("{sign}{}:{value}", quoted(name));
    }

    fn text(&mut self, name: &str, value: &str) {
        self.put(name, quoted(value));
    }

    /// Writes a member that holds bytes of the source's.
    fn bytes(&mut self, name: &str, value: &[u8]) {
        match std::str::from_utf8(value) {
            Ok(text) => self.text(name, text),
            Err(_) => self.text(&format!("{name}{}", word::HEX), &hex::encode(value)),
        }
    }

    /// Writes a member that is a list of such values.
    fn list<'v>(&mut self, name: &str, values: impl Iterator<Item = &'v [u8]>) {
        let values: Vec<String> = values
            .map(|value| match std::str::from_utf8(value) {
                Ok(text) => quoted(text),
                Err(_) => {
                    let mut twin = Object::default();
                    twin.bytes(name, value);
                    twin.end()
                }
            })
            .collect();
        self.put(name, format_args!("[{}]", values.join(",")));
    }

    fn end(self) -> String {
        if self.0.is_empty() { "{}".to_string() } else { self.0 + "}" }
    }
}

/// Returns `text` as a JSON string.
fn quoted(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}
