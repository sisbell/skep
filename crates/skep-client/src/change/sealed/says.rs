//! What a seal says: its two forms, and the one place that spells them.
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
//! | `schema` | number | the form of this statement: `2` ([`SCHEMA`]), or `1` in a seal of an older build ([`FIRST`]) |
//! | `maker` | string | the account that handed the change in |
//! | `state` | string | the state of the project that the change is over, by its snapshot's address |
//! | `read_at` | number | the position of the board at which the change was read: a later edit is not in the seal |
//! | `title` | place | where the title stands in this version |
//! | `summary` | place | where the summary does |
//! | `files` | list | each file that the change changes, brings in or takes out, by path |
//! | `exclude` | list | each `--exclude` pattern that an import which brought anything into the change was given, in their order; an empty list where there was none (CODE-ORGANIZATION-1409) |
//! | `per_byte` | list | each `--per-byte` path of those, likewise |
//! | `ran` | string | `nothing`: that skep ran no build and no test over the change |
//! | `by` | string | the build that wrote it |
//!
//! A *place* is a list of two numbers: the first position, from 1, and how many there are.
//! A file is an object that says first what becomes of it, and has the members of that kind
//! and no other:
//!
//! | member | JSON type | `edited` | `new` | `gone` | what it says |
//! |---|---|---|---|---|---|
//! | `is` | string | yes | yes | yes | `edited`: the state holds it, and the change alters it. `new`: the change brings it in. `gone`: the change takes it out |
//! | `path` | string | yes | yes | yes | what the project calls it at that state or, of a new one, is to call it |
//! | `file` | string | yes | | yes | its own document |
//! | `version` | string | yes | | yes | the version that the state holds |
//! | `executable` | boolean | yes | yes | | whether it may be run, with the change |
//! | `sha256_before` | string | yes | | yes | the SHA-256 of its bytes as the maker's client read them in that state, 64 lowercase hexadecimal digits |
//! | `sha256_after` | string | yes | yes | | the SHA-256 of its bytes as they are to be |
//! | `lines` | object | yes | | | how many lines come in, go out and move: `in`, `out`, `moved`, numbers; `exact`, whether the first two are the least there can be; and `moves`, a list of `[from, to, count]`: `count` lines from the line `from` of the version on stand from the line `to` of the changed file on |
//! | `parts` | list | yes | yes | | the file as the change has it, stretch by stretch |
//!
//! A new file has no version beneath, and a gone one none that comes: so neither has any
//! line that moves, and how many come or go its bytes say. Files stand by their paths, and no
//! path and no document is named twice, but that a gone file and a new one can share a path:
//! the gone one then stands first.
//!
//! A part is a list that opens with its kind: `["kept", at, width]`, positions of the
//! version that the state holds; `["new", at, width]`, positions of this version of the
//! edition, whose words the maker typed in skep; `["imported", at, width]`, the same of words
//! that an import typed (CHANGE-SETS-1196); `["public", address, width]`, words that some
//! other document published, by their first address. A word that stands on the page once and
//! in two files is a part of both, of the same kind in each.
//!
//! **The first form** ([`FIRST`]) knows edited files alone. It lacks `exclude`, `per_byte`,
//! `is` and both SHA-256, and has no part of the kind `imported`. A seal of it stands for
//! good and reads as ever. What it has no room for it does not say, and that is no fault in
//! it ([`Form::says_all`]).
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
use crate::unsealed::document::a_path as is_a_path;

/// The word by which a version of an edition says that it is a seal.
pub const TYPE: &str = "seal";

/// The number of the schema that this build writes.
pub const SCHEMA: u64 = 2;

/// The number of the schema that knows edited files alone, which this build reads.
pub const FIRST: u64 = 1;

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
    /// Words that the maker typed in skep and that the seal's own version holds, by their
    /// place there.
    New(Place),
    /// Words that an import typed and that the seal's own version holds, likewise.
    Imported(Place),
    /// Words that another document published.
    Public {
        /// The first of them, by its address.
        address: String,
        /// How many there are.
        width: u64,
    },
}

/// Which of the two forms a seal has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The one that knows edited files alone ([`FIRST`]).
    First,
    /// The one that this build writes ([`SCHEMA`]).
    Second,
}

impl Form {
    /// Returns whether it has room for the SHA-256 of each file and for what an import left
    /// out: a seal of the other is silent on both, which is no fault in it.
    pub fn says_all(self) -> bool {
        self == Form::Second
    }

    /// Returns what a seal of it does not say that one of the other does, as sentences for
    /// whoever shows it; `None` where it has the room (CODE-ORGANIZATION-1400).
    pub fn silence(self) -> Option<&'static str> {
        (!self.says_all()).then_some("The seal is of an older form. It gives no SHA-256 of its files, so nobody can hold the text beneath to what its maker read; and it does not say what an import into the change left out. That is no fault in it: it is judged and lands as any other.")
    }
}

/// The SHA-256 of a file's two sides, as the maker's client read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sha256 {
    /// As it was in the state beneath.
    pub before: String,
    /// As it is to be.
    pub after: String,
}

/// A file that the state beneath holds and that a sealed change alters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edited {
    /// What the project calls it.
    pub path: String,
    /// Its own document.
    pub file: String,
    /// The version that the state beneath holds.
    pub version: String,
    /// Whether it may be run.
    pub executable: bool,
    /// The SHA-256 of both sides; `None` in a seal of the first form, and there alone.
    pub sha256: Option<Sha256>,
    /// Its lines.
    pub lines: Counted,
    /// What it is made of, in order.
    pub parts: Vec<Part>,
}

/// A file that a sealed change brings in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct New {
    /// What the project is to call it.
    pub path: String,
    /// Whether it may be run.
    pub executable: bool,
    /// The SHA-256 of its bytes.
    pub sha256: String,
    /// What it is made of, in order.
    pub parts: Vec<Part>,
}

/// A file that a sealed change takes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gone {
    /// What the project calls it.
    pub path: String,
    /// Its own document.
    pub file: String,
    /// The version that goes.
    pub version: String,
    /// The SHA-256 of the bytes of that, which need be no text.
    pub sha256: String,
}

/// A file that a sealed change does anything to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum File {
    /// It is altered.
    Edited(Edited),
    /// It is brought in.
    New(New),
    /// It is taken out.
    Gone(Gone),
}

impl File {
    /// Returns what the project calls it, or is to call it.
    pub fn path(&self) -> &str {
        match self {
            File::Edited(Edited { path, .. }) | File::New(New { path, .. }) | File::Gone(Gone { path, .. }) => path,
        }
    }

    /// Returns its own document with the version that the state beneath holds; `None` of a new
    /// one, which has neither.
    pub fn beneath(&self) -> Option<(&str, &str)> {
        match self {
            File::Edited(Edited { file, version, .. }) | File::Gone(Gone { file, version, .. }) => Some((file, version)),
            File::New(_) => None,
        }
    }

    /// Returns what it is made of: nothing of a gone one.
    pub fn parts(&self) -> &[Part] {
        match self {
            File::Edited(Edited { parts, .. }) | File::New(New { parts, .. }) => parts,
            File::Gone(_) => &[],
        }
    }

    /// Returns it where it is an edited one.
    pub fn edited(&self) -> Option<&Edited> {
        if let File::Edited(edited) = self { Some(edited) } else { None }
    }
}

/// What a seal says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Says {
    /// The form that it has.
    pub form: Form,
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
    /// Each file that it does anything to.
    pub files: Vec<File>,
    /// The `--exclude` patterns of the imports into the change; nothing in the first form,
    /// which does not say.
    pub exclude: Vec<String>,
    /// Their `--per-byte` paths, likewise.
    pub per_byte: Vec<String>,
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
pub(super) fn clipped(text: &str) -> String {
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
            Part::Kept(place) | Part::New(place) | Part::Imported(place) => place.width,
            Part::Public { width, .. } => *width,
        }
    }

    /// Returns the place of its words on the seal's own page; `None` where they stand on
    /// another.
    pub fn on_the_page(&self) -> Option<&Place> {
        if let Part::New(place) | Part::Imported(place) = self { Some(place) } else { None }
    }

    fn value(&self) -> String {
        match self {
            Part::Kept(Place { at, width }) => format!(r#"["kept",{at},{width}]"#),
            Part::New(Place { at, width }) => format!(r#"["new",{at},{width}]"#),
            Part::Imported(Place { at, width }) => format!(r#"["imported",{at},{width}]"#),
            Part::Public { address, width } => format!(r#"["public",{},{width}]"#, json!(address)),
        }
    }

    fn of(value: &Value, form: Form) -> Result<Part, String> {
        let none = || "a part of a file that does not read".to_string();
        let [kind, first, width] = value.as_array().map(Vec::as_slice).unwrap_or_default() else { return Err(none()) };
        let width = width.as_u64().filter(|width| *width > 0).ok_or_else(none)?;
        let place = || first.as_u64().filter(|at| *at > 0).map(|at| Place { at, width }).ok_or_else(none);
        match kind.as_str().ok_or_else(none)? {
            "kept" => place().map(Part::Kept),
            "new" => place().map(Part::New),
            "imported" if form == Form::Second => place().map(Part::Imported),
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

impl Edited {
    fn value(&self) -> String {
        let Edited { path, file, version, executable, sha256, lines, parts } = self;
        let (is, sums) = match sha256 {
            Some(Sha256 { before, after }) => (r#""is":"edited","#, format!(r#""sha256_before":{},"sha256_after":{},"#, json!(before), json!(after))),
            None => ("", String::new()),
        };
        format!(r#"{{{is}"path":{},"file":{},"version":{},"executable":{executable},{sums}"lines":{},"parts":[{}]}}"#, json!(path), json!(file), json!(version), lines.value(), values(parts))
    }

    fn of(value: &Value, form: Form) -> Result<Edited, String> {
        let ([path, file, version, executable, lines, parts], sha256) = match form {
            Form::First => (members(value, "a file", ["path", "file", "version", "executable", "lines", "parts"])?, None),
            Form::Second => {
                let [_, path, file, version, executable, before, after, lines, parts] = members(value, "an edited file", ["is", "path", "file", "version", "executable", "sha256_before", "sha256_after", "lines", "parts"])?;
                ([path, file, version, executable, lines, parts], Some(Sha256 { before: sum(before)?, after: sum(after)? }))
            }
        };
        let (path, (file, version)) = (text(path)?, named(file, version)?);
        Ok(Edited { path, file, version, executable: executable.as_bool().ok_or_else(unread)?, sha256, lines: Counted::of(lines)?, parts: parts_of(parts, form)? })
    }
}

impl New {
    fn value(&self) -> String {
        let New { path, executable, sha256, parts } = self;
        format!(r#"{{"is":"new","path":{},"executable":{executable},"sha256_after":{},"parts":[{}]}}"#, json!(path), json!(sha256), values(parts))
    }

    fn of(value: &Value) -> Result<New, String> {
        let [_, path, executable, sha256, parts] = members(value, "a new file", ["is", "path", "executable", "sha256_after", "parts"])?;
        let parts = parts_of(parts, Form::Second)?;
        // It has no version beneath to keep a word of.
        if parts.iter().any(|part| matches!(part, Part::Kept(_))) {
            return Err("a new file that keeps words of a version".to_string());
        }
        let path = is_a_path(path).ok_or_else(|| "a new file at a path that no project can have".to_string())?;
        Ok(New { path, executable: executable.as_bool().ok_or_else(unread)?, sha256: sum(sha256)?, parts })
    }
}

impl Gone {
    fn value(&self) -> String {
        let Gone { path, file, version, sha256 } = self;
        format!(r#"{{"is":"gone","path":{},"file":{},"version":{},"sha256_before":{}}}"#, json!(path), json!(file), json!(version), json!(sha256))
    }

    fn of(value: &Value) -> Result<Gone, String> {
        let [_, path, file, version, sha256] = members(value, "a gone file", ["is", "path", "file", "version", "sha256_before"])?;
        let (file, version) = named(file, version)?;
        Ok(Gone { path: text(path)?, file, version, sha256: sum(sha256)? })
    }
}

impl File {
    fn value(&self) -> String {
        match self {
            File::Edited(edited) => edited.value(),
            File::New(new) => new.value(),
            File::Gone(gone) => gone.value(),
        }
    }

    fn of(value: &Value, form: Form) -> Result<File, String> {
        match (form, value["is"].as_str()) {
            (Form::First, _) | (Form::Second, Some("edited")) => Edited::of(value, form).map(File::Edited),
            (Form::Second, Some("new")) => New::of(value).map(File::New),
            (Form::Second, Some("gone")) => Gone::of(value).map(File::Gone),
            (Form::Second, Some(other)) => Err(format!("a file that is `{}`", clipped(other))),
            (Form::Second, None) => Err("a file that does not say what becomes of it".to_string()),
        }
    }
}

fn unread() -> String {
    "a file that does not read".to_string()
}

fn text(value: &Value) -> Result<String, String> {
    value.as_str().map(str::to_string).ok_or_else(unread)
}

/// Reads a SHA-256: 64 lowercase hexadecimal digits.
fn sum(value: &Value) -> Result<String, String> {
    let is_one = |text: &&str| text.len() == 64 && text.bytes().all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'));
    value.as_str().filter(is_one).map(str::to_string).ok_or_else(|| "a SHA-256 that does not read".to_string())
}

/// Reads a file's own document and a version of that.
fn named(file: &Value, version: &Value) -> Result<(String, String), String> {
    let (file, version) = (text(file)?, text(version)?);
    if own_document(&file).as_deref() != Some(file.as_str()) || !version.strip_prefix(&file).is_some_and(|rest| rest.starts_with('.')) {
        return Err("a file that is named by no address".to_string());
    }
    Ok((file, version))
}

fn values(parts: &[Part]) -> String {
    parts.iter().map(Part::value).collect::<Vec<_>>().join(",")
}

fn parts_of(value: &Value, form: Form) -> Result<Vec<Part>, String> {
    value.as_array().ok_or_else(unread)?.iter().map(|part| Part::of(part, form)).collect()
}

/// Returns whether no path and no document is named twice, but for the path that a file which
/// goes leaves to one that comes.
fn are_each_once(files: &[File]) -> bool {
    let (mut stand, mut gone, mut documents) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    files.iter().all(|file| {
        let path = match file {
            // An edited file's path is no other's.
            File::Edited(edited) => stand.insert(&edited.path) && gone.insert(&edited.path),
            File::New(new) => stand.insert(&new.path),
            File::Gone(goes) => gone.insert(&goes.path),
        };
        path && file.beneath().is_none_or(|(document, _)| documents.insert(document))
    })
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
    /// Returns the files that the change brings in and those that it takes out, by their paths.
    pub fn paths(&self) -> Paths<'_> {
        let each = |is: fn(&File) -> bool| self.files.iter().filter(|file| is(file)).map(File::path).collect();
        Paths { new: each(|file| matches!(file, File::New(_))), gone: each(|file| matches!(file, File::Gone(_))) }
    }

    /// Returns the statement as the edition holds it.
    pub fn value(&self) -> String {
        let Says { form, maker, state, read_at, title, summary, files, exclude, per_byte, by } = self;
        let files: Vec<String> = files.iter().map(File::value).collect();
        let (schema, options) = match form {
            Form::First => (FIRST, String::new()),
            Form::Second => (SCHEMA, format!(r#""exclude":{},"per_byte":{},"#, json!(exclude), json!(per_byte))),
        };
        format!(
            r#"{{"type":{},"schema":{schema},"maker":{},"state":{},"read_at":{read_at},"title":{},"summary":{},"files":[{}],{options}"ran":{},"by":{}}}"#,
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
        let form = match value["schema"].as_u64() {
            Some(FIRST) => Form::First,
            Some(SCHEMA) => Form::Second,
            _ => return Err(unknown(format!("its schema is `{}`, and this build knows {FIRST} and {SCHEMA} alone", clipped(&value["schema"].to_string())))),
        };
        let ([maker, state, read_at, title, summary, files, ran, wrote], options) = match form {
            Form::First => {
                let [_, _, own @ ..] = members(&value, "it", ["type", "schema", "maker", "state", "read_at", "title", "summary", "files", "ran", "by"]).map_err(unknown)?;
                (own, None)
            }
            Form::Second => {
                let [_, _, maker, state, read_at, title, summary, files, exclude, per_byte, ran, wrote] = members(&value, "it", ["type", "schema", "maker", "state", "read_at", "title", "summary", "files", "exclude", "per_byte", "ran", "by"]).map_err(unknown)?;
                ([maker, state, read_at, title, summary, files, ran, wrote], Some((exclude, per_byte)))
            }
        };
        if ran != NOTHING_RAN {
            return Err(unknown("what it says was run over the change".to_string()));
        }
        let text = |value: &Value| value.as_str().map(str::to_string);
        let texts = |value: &Value| value.as_array()?.iter().map(text).collect::<Option<Vec<String>>>();
        let read = || {
            let (exclude, per_byte) = match options {
                Some((exclude, per_byte)) => (texts(exclude)?, texts(per_byte)?),
                None => (Vec::new(), Vec::new()),
            };
            let files = files.as_array()?;
            let says = Says { form, maker: text(maker)?, state: text(state)?, read_at: read_at.as_u64()?, title: Place::of(title)?, summary: Place::of(summary)?, files: Vec::with_capacity(files.len()), exclude, per_byte, by: text(wrote)? };
            Some((says, files))
        };
        let (says, files) = read().ok_or_else(|| unknown("a member whose value is of another kind".to_string()))?;
        if account_of(&says.maker).as_deref() != Some(says.maker.as_str()) || home_of_link(&says.state).and_then(own_document).is_none() {
            return Err(unknown("a maker or a state that is named by no address".to_string()));
        }
        let files: Vec<File> = files.iter().map(|file| File::of(file, form)).collect::<Result<_, _>>().map_err(unknown)?;
        // Of two texts for one file a reader could show the one and write the other.
        if !are_each_once(&files) {
            return Err(unknown("a file that it names twice".to_string()));
        }
        let says = Says { files, ..says };
        // A member that is given twice, or another order of them.
        if says.value().as_bytes() == bytes { Ok(says) } else { Err(unknown("it is spelled in another way".to_string())) }
    }
}

/// The files that a sealed change brings in and those that it takes out, by their paths.
///
/// No build yet shows, writes out, judges or lands a change that has one. Whoever goes by a
/// seal's files for one of these asks for them first, and stops by their names
/// (SOURCE-CLIENT-1845).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Paths<'s> {
    /// Those that it brings in.
    pub new: Vec<&'s str>,
    /// Those that it takes out.
    pub gone: Vec<&'s str>,
}

impl Paths<'_> {
    /// Returns whether there is none.
    pub fn is_empty(&self) -> bool {
        self.new.is_empty() && self.gone.is_empty()
    }

    /// Returns each of them, as a clause whose subject is the change.
    pub fn said(&self) -> String {
        let those = |what: &str, paths: &[&str]| (!paths.is_empty()).then(|| format!("{what} {}", paths.iter().map(|path| shown(path.as_bytes())).collect::<Vec<_>>().join(", ")));
        those("it brings in", &self.new).into_iter().chain(those("it takes out", &self.gone)).collect::<Vec<_>>().join(", and ")
    }
}
