//! What an import would bring in, and what it would make, as one value.
//!
//! A plan is a pure function of a [`Source`], of what the person said
//! ([`Terms`]) and of what the board answered ([`Told`] of the account's room,
//! [`Ground`] of what stands there): it reads no disk and no board, and writes
//! nothing. It is the whole of a first import, made ahead
//! of the first write, so that every fault that can be known by then is met
//! then (TREE-1150). A later act on a tree that stands is planned over that
//! tree, and is none of this.
//!
//! **What it holds**: the files that come in and those left out, each with its
//! reason; the record's statement, which `statement` writes; its words and
//! where they are cut into editions ([`editions`]); what goes by the media
//! upload ([`uploads`]); how many e-mail addresses stand in the texts
//! ([`addresses`]); and the pieces of the tree
//! ([`divide`]). [`said`] puts it in words.
//!
//! **What a board alone knows is said as not known** where no board answered:
//! no number of editions, and nothing of an account's room. An answer that is
//! missing is never read as one that a board gave.
//!
//! **On a board that takes no uploads** the plan goes ahead without the files
//! that would go by one, each told as left out (TREE-1382). The statement says
//! so by what the state lacks: a source that holds no such file lacks nothing
//! (TREE-1436).
//!
//! **What is refused** ([`Past`]): a state its own reader would not read back,
//! by its two bounds; a version or a request past the runs either may have; a
//! statement no request could carry; and files past what the account may hold.

pub mod addresses;
pub mod editions;
pub mod said;
pub mod uploads;

mod statement;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unicode_normalization::is_nfc;

use crate::board::LinkSpan;
use crate::media::upload::Deposits;
use crate::share::Grantee;
use crate::publication::enumerate::MAX_WIRE_ISPANS;
use crate::publication::price::REQUEST_BODY_BYTES;

use super::home::Listed;
use super::read;
use super::source::class::{Counts, LeftOut, Rule, Why};
use super::source::{Content, Source};
use super::state::divide::{divide, Division, Placed, PlacedKind};
use editions::{runs_in, Edition, EditionBound, Record, Words};
use uploads::{PastLimit, Uploads};

/// What a person says of an import, beside where its files are.
#[derive(Debug, Clone, Copy)]
pub struct Terms<'t> {
    /// Whether the tree is published, or private.
    pub published: bool,
    /// The rule the source was read by.
    pub rule: &'t Rule,
    /// What the tree is called: the record's first text.
    pub label: &'t [u8],
    /// Where it would be written, and what stands there.
    pub ground: &'t Ground,
}

/// The board an import would write to, and what stands there that bears on it.
///
/// Each answer that is not there gives the reason in its place, as
/// [`Told`]'s do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ground {
    /// The board; `None` where none was named.
    pub board: Option<Named>,
    /// Who holds a grant of the whole account, and so reads each document of
    /// it that is yet to be made (TREE-1486).
    pub readers: Result<Vec<Grantee>, String>,
    /// The account's own trees that the act turns on: one that holds this
    /// source already, and one whose import stopped before its title, which
    /// nothing on the board ties to what it was made of (TREE-1190).
    pub trees: Result<Vec<Listed>, String>,
    /// The finished look of the same source that a second one would stand
    /// beside (TREE-1493).
    pub older_look: Option<Listed>,
}

/// A board, by its two names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The origin it is reached at.
    pub origin: String,
    /// The first value of its chain, in hexadecimal; `None` where it has none
    /// yet.
    pub chain: Option<String>,
}

impl Ground {
    /// Returns what is known where the board was asked nothing, for the reason
    /// `why`.
    pub fn nothing(why: &str) -> Ground {
        Ground { board: None, readers: Err(why.to_string()), trees: Err(why.to_string()), older_look: None }
    }
}

/// What a board told of itself and of an account.
///
/// Each answer that is not there gives the reason in its place, as a person
/// would read it: no board was named, say, or what the board refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// Whether it takes uploads.
    pub uploads: Result<bool, String>,
    /// Its bound on an edition.
    pub bound: Result<EditionBound, String>,
    /// What the account has sent, and may use.
    pub deposits: Result<Deposits, String>,
    /// The account the import would be made by, where it is known.
    pub account: Option<String>,
}

impl Told {
    /// Returns what is known where the board was asked nothing, for the reason
    /// `why`.
    pub fn nothing(why: &str) -> Told {
        Told { uploads: Err(why.to_string()), bound: Err(why.to_string()), deposits: Err(why.to_string()), account: None }
    }
}

/// The bounds a plan is held to.
///
/// They are the reader's and the wire's own, and stand as inputs so that each
/// can be met by a small source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most addresses a state's pieces and its snapshot may name
    /// ([`read::BUDGET`]).
    pub addresses: u64,
    /// The most positions a state's names may take ([`read::MAX_WORDS`]).
    pub name_positions: u64,
    /// The most bytes they may take ([`read::MAX_WORD_BYTES`]).
    pub name_bytes: u64,
    /// The most runs of positions one version may name (TREE-1084).
    pub version_runs: u64,
    /// The most that one request may place ([`MAX_WIRE_ISPANS`], TREE-1085).
    pub request_runs: u64,
    /// The most bytes of one request's body ([`REQUEST_BODY_BYTES`]).
    pub body: u64,
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds {
            addresses: read::BUDGET,
            name_positions: read::MAX_WORDS,
            name_bytes: read::MAX_WORD_BYTES,
            version_runs: 1 << 18,
            request_runs: MAX_WIRE_ISPANS as u64,
            body: REQUEST_BODY_BYTES as u64,
        }
    }
}

/// The bytes of a request's body that are kept for what stands beside its
/// values: its addresses, its figures and its hashes.
const BESIDE: u64 = 1024;

/// The bound a plan passes, with what it comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Past {
    /// The addresses its pieces and snapshot would name.
    Addresses {
        /// How many.
        count: u64,
        /// The most a reader takes.
        bound: u64,
    },
    /// The positions its names would take.
    NamePositions {
        /// How many.
        count: u64,
        /// The most a reader takes.
        bound: u64,
    },
    /// The bytes its names would take.
    NameBytes {
        /// How many.
        count: u64,
        /// The most a reader keeps.
        bound: u64,
    },
    /// The runs of positions a file's version would name.
    VersionRuns {
        /// The file.
        path: String,
        /// How many.
        count: u64,
        /// The most a version may name.
        bound: u64,
    },
    /// The runs of positions that one request would place.
    RequestRuns {
        /// The file whose version it would publish.
        path: String,
        /// How many.
        count: u64,
        /// The most a request may place.
        bound: u64,
    },
    /// The bytes of the statement, as the request that writes it spells it.
    Statement {
        /// The commit it names, where it names one.
        commit: Option<String>,
        /// How many.
        count: u64,
        /// The most a request leaves it.
        bound: u64,
    },
    /// The bytes that go by the upload.
    Limit(PastLimit),
}

impl fmt::Display for Past {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Past::Addresses { count, bound } => write!(f, "the tree would name {count} addresses, and no reader takes a state of more than {bound}"),
            Past::NamePositions { count, bound } => write!(f, "the names of the files take {count} positions, and no reader takes a state whose names take more than {bound}"),
            Past::NameBytes { count, bound } => write!(f, "the names of the files take {count} bytes, and no reader keeps more than {bound}"),
            Past::VersionRuns { path, count, bound } => write!(f, "{path} would be a version of {count} runs, and a version has at most {bound}"),
            Past::RequestRuns { path, count, bound } => write!(f, "{path} would be placed as {count} runs, and one request places at most {bound}"),
            Past::Statement { commit, count, bound } => {
                f.write_str("the record's statement")?;
                if let Some(commit) = commit {
                    write!(f, " of commit {commit}")?;
                }
                write!(f, " takes {count} bytes, and one request leaves it at most {bound}: fewer `--exclude` patterns or `--per-byte` paths make it shorter")
            }
            Past::Limit(PastLimit { sum, pending, limit }) => write!(
                f,
                "the files that go by upload come to {sum} bytes, and with the {pending} bytes this account has sent and not yet placed that is past the {limit} it may use: `--exclude` leaves files out"
            ),
        }
    }
}

impl std::error::Error for Past {}

/// A first import, planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Whether the tree is published, or private.
    pub published: bool,
    /// What the tree is called.
    pub label: Vec<u8>,
    /// The files that come in and the paths left out, those among them that
    /// the board takes no uploads for.
    pub source: Source,
    /// How many paths each arm left out.
    pub counts: Counts,
    /// The `--exclude` patterns, as they were given.
    pub exclude: Vec<Vec<u8>>,
    /// Those of [`Plan::exclude`] that match nothing the source holds.
    pub exclude_unmet: Vec<Vec<u8>>,
    /// The paths given to be taken a byte a value that name no file that comes
    /// in.
    pub per_byte_unmet: Vec<Vec<u8>>,
    /// The names that come in and are not in Unicode's NFC form.
    pub not_nfc: Vec<String>,
    /// How many e-mail addresses stand in the texts (TREE-1156).
    pub addresses: u64,
    /// What the board told, and why not what it did not.
    pub told: Told,
    /// Where it would be written, and what stands there.
    pub ground: Ground,
    /// What goes by the upload.
    pub uploads: Uploads,
    /// The record's statement, as it would stand.
    pub statement: String,
    /// Where the record's words would stand.
    pub words: Words,
    /// The editions the record would be cut into; `None` where no board gave
    /// its bound.
    pub editions: Option<Vec<Edition>>,
    /// The tree's pieces, and its snapshot.
    pub division: Division,
}

/// Plans a first import of `source`.
///
/// `published` gives the paths whose words a record of the tree has published
/// before, each with the span they stand at: such a path is not written again.
/// A first import has none.
///
/// # Errors
///
/// The first bound that is passed, in the order [`Past`] names them.
pub fn plan(source: Source, terms: &Terms<'_>, told: Told, published: &BTreeMap<String, LinkSpan>, bounds: &Bounds) -> Result<Plan, Past> {
    // A board that did not say is no board that takes none.
    let (source, no_uploads) = if told.uploads == Ok(false) { less_the_binaries(source) } else { (source, false) };
    let counts = Counts::of(&source.left_out);
    let entries = &source.entries;

    let division = divide(&entries.iter().map(|entry| Placed { path: &entry.path, kind: kind_of(&entry.content) }).collect::<Vec<Placed<'_>>>());
    let (count, bound) = (division.addresses(), bounds.addresses);
    if count > bound {
        return Err(Past::Addresses { count, bound });
    }
    // An import writes each byte of a path, and of a target, at a position of
    // its own.
    let count = entries.iter().map(|entry| entry.path.len() as u64 + if let Content::Symlink { target } = &entry.content { target.len() as u64 } else { 0 }).sum();
    if count > bounds.name_positions {
        return Err(Past::NamePositions { count, bound: bounds.name_positions });
    }
    if count > bounds.name_bytes {
        return Err(Past::NameBytes { count, bound: bounds.name_bytes });
    }

    let edition = told.bound.as_ref().ok().copied();
    let statement = statement::first_import(&statement::Facts { source: &source, published: terms.published, rule: terms.rule, counts, no_uploads, bound: edition });
    let body = bounds.body.saturating_sub(BESIDE);
    // The request that writes it holds it as a string of JSON's.
    let count = serde_json::Value::from(statement.as_str()).to_string().len() as u64;
    if count > body {
        return Err(Past::Statement { commit: statement::commit_of(&source.origin).map(|commit| commit.id.to_string()), count, bound: body });
    }

    let record = Record { statement: statement.len() as u64, label: terms.label, entries, published };
    let words = record.words();
    let editions = edition.map(|bound| record.editions(bound, body));
    if let Some(editions) = &editions {
        for (entry, count) in entries.iter().zip(runs_in(editions, words.entries.iter().map(|words| &words.content))) {
            let path = || entry.path.clone();
            if count > bounds.version_runs {
                return Err(Past::VersionRuns { path: path(), count, bound: bounds.version_runs });
            }
            if count > bounds.request_runs {
                return Err(Past::RequestRuns { path: path(), count, bound: bounds.request_runs });
            }
        }
    }
    let uploads = Uploads::of(entries, told.deposits.as_ref().ok()).map_err(Past::Limit)?;

    let paths: BTreeSet<&[u8]> = entries.iter().filter(|entry| matches!(entry.content, Content::File { .. })).map(|entry| entry.path.as_bytes()).collect();
    Ok(Plan {
        published: terms.published,
        label: terms.label.to_vec(),
        counts,
        exclude: terms.rule.exclude().to_vec(),
        exclude_unmet: terms.rule.unmet(entries.iter().map(|entry| (entry.path.as_bytes(), false)).chain(source.left_out.iter().map(|left| (&left.path[..], left.folder)))),
        per_byte_unmet: terms.rule.per_byte().iter().filter(|path| !paths.contains(&path[..])).cloned().collect(),
        not_nfc: entries.iter().filter(|entry| !is_nfc(&entry.path)).map(|entry| entry.path.clone()).collect(),
        addresses: entries.iter().map(|entry| if let Content::File { upload: false, reading, .. } = &entry.content { reading.addresses } else { 0 }).sum(),
        told,
        ground: terms.ground.clone(),
        uploads,
        statement,
        words,
        editions,
        division,
        source,
    })
}

/// Returns `source` less the binaries that would go by an upload, each told as
/// left out, and whether there was one.
fn less_the_binaries(mut source: Source) -> (Source, bool) {
    let (untaken, entries): (Vec<_>, Vec<_>) = source.entries.into_iter().partition(|entry| matches!(entry.content, Content::File { upload: true, .. }));
    let lacks = !untaken.is_empty();
    source.entries = entries;
    source.left_out.extend(untaken.into_iter().map(|entry| LeftOut { why: Why::NoUploads { size: entry.size() }, path: entry.path.into_bytes(), folder: false }));
    source.left_out.sort_by(|a, b| a.path.cmp(&b.path));
    (source, lacks)
}

/// Returns which links name an entry.
fn kind_of(content: &Content) -> PlacedKind {
    match content {
        Content::Symlink { .. } => PlacedKind::Symlink,
        Content::File { executable: true, .. } => PlacedKind::Executable,
        Content::File { .. } => PlacedKind::File,
    }
}
