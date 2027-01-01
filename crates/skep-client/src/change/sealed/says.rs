//! What a seal says: its form, and the one place that spells it.
//!
//! Each seal of a change is a version of the change's edition, and stands there as a page
//! of its own. The page's first position holds one composite value, the seal's
//! statement (CHANGE-SETS-1191). Behind it stand, a byte a position, the title, the
//! summary, and each new word that the change brings in. The statement says where each of
//! them stands, and how every file is put together. It is one JSON object, with no space
//! in it and its members in the order of these tables; their names are for good
//! (CODE-ORGANIZATION-1149).
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `seal` ([`TYPE`]): that this version is one |
//! | `schema` | number | the form of this statement, `1` ([`SCHEMA`]) |
//! | `maker` | string | the account that handed the change in |
//! | `state` | string | the state of the project that the change is over, by its snapshot's address |
//! | `read_at` | number | the position of the board at which the change was read: a later edit is not in the seal |
//! | `title` | place | where the title stands in this version |
//! | `summary` | place | where the summary does |
//! | `files` | list | each file that the change changes, by path |
//! | `ran` | string | `nothing`: that skep ran no build and no test over the change |
//! | `by` | string | the build that wrote it |
//!
//! A *place* is a list of two numbers: the first position, from 1, and how many there are.
//! A file is an object:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `path` | string | what the project calls it at that state |
//! | `file` | string | its own document |
//! | `version` | string | the version that the state holds |
//! | `executable` | boolean | whether it may be run, with the change |
//! | `lines` | object | how many lines come in, go out and move: `in`, `out`, `moved`, numbers; `exact`, whether the first two are the least there can be; and `moves`, a list of `[from, to, count]`: `count` lines from the line `from` of the version on stand from the line `to` of the changed file on |
//! | `parts` | list | the file as the change has it, stretch by stretch |
//!
//! A part is a list that opens with its kind: `["kept", at, width]`, positions of the
//! version that the state holds; `["new", at, width]`, positions of this version of the
//! edition; `["public", address, width]`, words that some other document published, by
//! their first address.
//!
//! **What a seal does not speak of** is no "none" (CODE-ORGANIZATION-1400): it has no member
//! for a flag, for a stored link, or for whether the project names its tests, and a reader
//! says that it does not say.
//!
//! **What is not known stops the reader** (CODE-ORGANIZATION-1128). Another schema, a
//! member, a kind or a word that is not in the tables, or a spelling that is another than
//! this module's: a [`Fault`] names it, with the build that wrote it where that reads.

use std::collections::BTreeSet;
use std::fmt;

use serde_json::{json, Value};

use crate::address::{account_of, own_document, parse_address};
use crate::publication::home_of_link;
use crate::sheet::shown;

/// The word by which a version of an edition says that it is a seal.
pub const TYPE: &str = "seal";

/// The number of the one schema that this build writes and reads.
pub const SCHEMA: u64 = 1;

/// What a seal says was run, where nothing was.
const NOTHING_RAN: &str = "nothing";

/// Positions that stand side by side: the first, from 1, and how many there are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// The first of them.
    pub at: u64,
    /// How many there are.
    pub width: u64,
}

/// Lines that stand side by side in the version and in the changed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moved {
    /// The first of them in the version, from 1.
    pub from: u64,
    /// The first of them in the changed file.
    pub to: u64,
    /// How many there are.
    pub count: u64,
}

/// How many lines a change brings into a file, takes out of it and moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    /// The lines that come in, those that moved among them.
    pub come: u64,
    /// The lines that go out, those that moved among them.
    pub go: u64,
    /// The lines that go out at one place and come in at another.
    pub moved: u64,
    /// Whether no smaller number of lines makes the one text into the other.
    pub is_exact: bool,
    /// Which lines moved, and where to.
    pub moves: Vec<Moved>,
}

/// A stretch of a file as the change has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Words that the version beneath holds, by their place there.
    Kept(Place),
    /// Words that the seal's own version holds, by their place there.
    New(Place),
    /// Words that another document published.
    Public {
        /// The first of them, by its address.
        address: String,
        /// How many there are.
        width: u64,
    },
}

/// A file that a sealed change changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// What the project calls it.
    pub path: String,
    /// Its own document.
    pub file: String,
    /// The version that the state beneath holds.
    pub version: String,
    /// Whether it may be run.
    pub executable: bool,
    /// Its lines.
    pub lines: Counted,
    /// What it is made of, in order.
    pub parts: Vec<Part>,
}

/// What a seal says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Says {
    /// The account that handed the change in.
    pub maker: String,
    /// The state that the change is over.
    pub state: String,
    /// The position of the board at which the change was read.
    pub read_at: u64,
    /// Where the title stands.
    pub title: Place,
    /// Where the summary stands.
    pub summary: Place,
    /// Each file that it changes.
    pub files: Vec<File>,
    /// The build that wrote it.
    pub by: String,
}

/// Why a version of an edition is no seal that this build reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// It does not say that it is one.
    NoSeal,
    /// It says that it is one, and holds something that this build does not know.
    Unknown {
        /// What was met.
        met: String,
        /// The build that wrote it, where it names one.
        by: Option<String>,
    },
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::NoSeal => f.write_str("it does not say that it is a seal"),
            Fault::Unknown { met, by: Some(by) } => write!(f, "it holds something that this build of skep does not know: {met}. It was written by {}", clipped(by)),
            Fault::Unknown { met, by: None } => write!(f, "it holds something that this build of skep does not know: {met}"),
        }
    }
}

/// Returns words that another build chose, as a sentence holds them.
fn clipped(text: &str) -> String {
    shown(text.chars().take(80).collect::<String>().as_bytes())
}

impl Place {
    fn value(self) -> String {
        format!("[{},{}]", self.at, self.width)
    }

    fn of(value: &Value) -> Option<Place> {
        let [at, width] = value.as_array()?.as_slice() else { return None };
        Some(Place { at: at.as_u64()?, width: width.as_u64()? })
    }

    /// Returns whether all of it lies in the positions from `from` to `last`.
    pub(super) fn is_within(self, from: u64, last: u64) -> bool {
        self.width > 0 && self.at >= from && self.at.checked_add(self.width).is_some_and(|end| end <= last + 1)
    }
}

impl Part {
    /// Returns how many positions it has.
    pub fn width(&self) -> u64 {
        match self {
            Part::Kept(place) | Part::New(place) => place.width,
            Part::Public { width, .. } => *width,
        }
    }

    fn value(&self) -> String {
        match self {
            Part::Kept(Place { at, width }) => format!(r#"["kept",{at},{width}]"#),
            Part::New(Place { at, width }) => format!(r#"["new",{at},{width}]"#),
            Part::Public { address, width } => format!(r#"["public",{},{width}]"#, json!(address)),
        }
    }

    fn of(value: &Value) -> Result<Part, String> {
        let none = || "a part of a file that does not read".to_string();
        let [kind, first, width] = value.as_array().map(Vec::as_slice).unwrap_or_default() else { return Err(none()) };
        let width = width.as_u64().filter(|width| *width > 0).ok_or_else(none)?;
        let place = || first.as_u64().filter(|at| *at > 0).map(|at| Place { at, width }).ok_or_else(none);
        match kind.as_str().ok_or_else(none)? {
            "kept" => place().map(Part::Kept),
            "new" => place().map(Part::New),
            "public" => first.as_str().filter(|text| parse_address(text).is_some_and(|address| address.to_string() == *text)).map(|address| Part::Public { address: address.to_string(), width }).ok_or_else(none),
            other => Err(format!("a part of the kind `{}`", clipped(other))),
        }
    }
}

impl Counted {
    fn value(&self) -> String {
        let Counted { come, go, moved, is_exact, moves } = self;
        let moves: Vec<String> = moves.iter().map(|Moved { from, to, count }| format!("[{from},{to},{count}]")).collect();
        format!(r#"{{"in":{come},"out":{go},"moved":{moved},"exact":{is_exact},"moves":[{}]}}"#, moves.join(","))
    }

    fn of(value: &Value) -> Result<Counted, String> {
        let [come, go, moved, exact, moves] = members(value, "the lines of a file", ["in", "out", "moved", "exact", "moves"])?;
        let one = |value: &Value| {
            let [from, to, count] = value.as_array()?.as_slice() else { return None };
            Some(Moved { from: from.as_u64()?, to: to.as_u64()?, count: count.as_u64()? })
        };
        let read = || Some(Counted { come: come.as_u64()?, go: go.as_u64()?, moved: moved.as_u64()?, is_exact: exact.as_bool()?, moves: moves.as_array()?.iter().map(one).collect::<Option<_>>()? });
        read().ok_or_else(|| "lines of a file that do not read".to_string())
    }
}

impl File {
    fn value(&self) -> String {
        let File { path, file, version, executable, lines, parts } = self;
        let parts: Vec<String> = parts.iter().map(Part::value).collect();
        format!(r#"{{"path":{},"file":{},"version":{},"executable":{executable},"lines":{},"parts":[{}]}}"#, json!(path), json!(file), json!(version), lines.value(), parts.join(","))
    }

    fn of(value: &Value) -> Result<File, String> {
        let [path, file, version, executable, lines, parts] = members(value, "a file", ["path", "file", "version", "executable", "lines", "parts"])?;
        let text = |value: &Value| value.as_str().map(str::to_string);
        let (path, file, version, executable, parts) = (|| Some((text(path)?, text(file)?, text(version)?, executable.as_bool()?, parts.as_array()?)))().ok_or_else(|| "a file that does not read".to_string())?;
        if own_document(&file).as_deref() != Some(file.as_str()) || !version.strip_prefix(&file).is_some_and(|rest| rest.starts_with('.')) {
            return Err("a file that is named by no address".to_string());
        }
        Ok(File { path, file, version, executable, lines: Counted::of(lines)?, parts: parts.iter().map(Part::of).collect::<Result<_, _>>()? })
    }
}

/// Returns the members `names` of `value`, which is `what` and has those alone.
fn members<'v, const N: usize>(value: &'v Value, what: &str, names: [&str; N]) -> Result<[&'v Value; N], String> {
    let object = value.as_object().ok_or_else(|| format!("{what} that is no object"))?;
    if let Some(other) = object.keys().find(|key| !names.contains(&key.as_str())) {
        return Err(format!("{what} has a member `{}`", clipped(other)));
    }
    if let Some(name) = names.iter().find(|name| !object.contains_key(**name)) {
        return Err(format!("{what} lacks the member `{name}`"));
    }
    Ok(names.map(|name| &object[name]))
}

impl Says {
    /// Returns the statement as the edition holds it.
    pub fn value(&self) -> String {
        let Says { maker, state, read_at, title, summary, files, by } = self;
        let files: Vec<String> = files.iter().map(File::value).collect();
        format!(
            r#"{{"type":{},"schema":{SCHEMA},"maker":{},"state":{},"read_at":{read_at},"title":{},"summary":{},"files":[{}],"ran":{},"by":{}}}"#,
            json!(TYPE),
            json!(maker),
            json!(state),
            title.value(),
            summary.value(),
            files.join(","),
            json!(NOTHING_RAN),
            json!(by)
        )
    }

    /// Reads a statement.
    ///
    /// # Errors
    ///
    /// [`Fault`].
    pub fn of(bytes: &[u8]) -> Result<Says, Fault> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| Fault::NoSeal)?;
        if value["type"] != TYPE {
            return Err(Fault::NoSeal);
        }
        let by = value["by"].as_str().map(str::to_string);
        let unknown = |met: String| Fault::Unknown { met, by: by.clone() };
        if value["schema"].as_u64() != Some(SCHEMA) {
            return Err(unknown(format!("its schema is `{}`, and this build knows {SCHEMA} alone", clipped(&value["schema"].to_string()))));
        }
        let [_, _, maker, state, read_at, title, summary, files, ran, wrote] = members(&value, "it", ["type", "schema", "maker", "state", "read_at", "title", "summary", "files", "ran", "by"]).map_err(unknown)?;
        if ran != NOTHING_RAN {
            return Err(unknown("what it says was run over the change".to_string()));
        }
        let text = |value: &Value| value.as_str().map(str::to_string);
        let read = || Some((text(maker)?, text(state)?, read_at.as_u64()?, Place::of(title)?, Place::of(summary)?, files.as_array()?, text(wrote)?));
        let (maker, state, read_at, title, summary, files, by_whom) = read().ok_or_else(|| unknown("a member whose value is of another kind".to_string()))?;
        if account_of(&maker).as_deref() != Some(maker.as_str()) || home_of_link(&state).and_then(own_document).is_none() {
            return Err(unknown("a maker or a state that is named by no address".to_string()));
        }
        let files: Vec<File> = files.iter().map(File::of).collect::<Result<_, _>>().map_err(unknown)?;
        // Of two texts for one file a reader could show the one and write the other.
        let (mut paths, mut documents) = (BTreeSet::new(), BTreeSet::new());
        if !files.iter().all(|file| paths.insert(&file.path) && documents.insert(&file.file)) {
            return Err(unknown("a file that it names twice".to_string()));
        }
        let says = Says { maker, state, read_at, title, summary, files, by: by_whom };
        // A member that is given twice, or another order of them.
        if says.value().as_bytes() == bytes { Ok(says) } else { Err(unknown("it is spelled in another way".to_string())) }
    }
}
