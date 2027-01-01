//! `skep read-lines`, the thirty-first command, over
//! `skep_client::tree::read`: the lines of one file, with their numbers
//! (SOURCE-CLIENT-1155).
//!
//! **Which file.** A path of a project, by `reading`'s rules for the project,
//! the state, the board and the person; or, in the path's place, the address of a
//! version or of a draft, which needs no project. What reads as an address is
//! taken for one, and a file so called is typed `./1.0.1.0.9`; so is one that
//! opens with a dash. In a project's folder a path is taken from where one
//! stands, `.` and `..` by the names alone, and one that leads out of the folder
//! is refused; elsewhere it is from the project's root. It is found as its exact
//! text: where only its case or its last name fits, that is said, and nothing is
//! read (TREE-RECORD-1341).
//!
//! **In a change.** Where `--change` names one, or the folder's record does and no
//! state is named by `--at`, the file is given as the change has it (`in_change`).
//!
//! **What a line is.** What stands up to a line feed, and the rest behind the
//! last one, counted from 1: as `--lines` counts them at `allow`
//! (SOURCE-CLIENT-1691). A file in UTF-16 is cut at the same byte, and that is
//! said. A file that is no text, by the test an import classes one by, has no
//! lines: it is told as what it is, with the line that writes it out.
//!
//! **What it prints.** On stdout a line that names the file, the project, the
//! state, the version and the position that it was read at, with how many lines
//! there are; and beneath it a row a line, its number, a tab and its words, a tab
//! among them as it stands. Where a row has `*` before its number, a sign in the
//! line is written by its number (`reading`). That, and a last line with no end,
//! is said on stderr too.
//!
//! With `--json` one document: what `list-tree` says of the state, `path`,
//! `address`, `document`, `version`, `changed_at` of a draft, `count`, `asked`,
//! `lines`, `last_line_ends`, `utf16`, `folder`, `said`, `outcome` and `ending`.
//! Each of `lines` has its `number` and its `text`, with the end that it has, or
//! `text_hex` where it is no UTF-8: put together they are the file, byte for byte.
//!
//! **All of an answer is of one time.** A version never changes. A draft, of a
//! look or by its own address, is read again where it moved meanwhile, five times
//! at most (TREE-RECORD-1570). A look keeps no earlier words, so for a position
//! before the draft's last change nothing is given.
//!
//! **A refusal says of what it is**, as the lines do: the file, the project, the
//! state and the version that were read, whether that is an earlier state, and
//! what the folder holds instead. So a line that the folder's file has, and that
//! skep's has not, is not taken for a fault. A project's own address is told as a
//! project's, and not as an empty text.
//!
//! **The lines are what skep holds.** Where the file in the folder is another, or
//! is not there, that is said beside them, and nothing of it is printed.
//!
//! Lines that the file does not have end it 3; of a range that it has in part,
//! that part is printed first, and the document's `ending` is `in_part`. It
//! writes nothing, and a secret in a file is not struck out: what is left would
//! be another line than the file's.

use std::fs;
use std::io;
use std::path::Path;

use serde_json::{json, Value};
use skep_client::address::document_of;
use skep_client::media::MAX_FILE_BYTES;
use skep_client::sheet::shell_word;
use skep_client::tree::names::{Entry, Names};
use skep_client::tree::read::{Came, FileRead, Found, Lacks, Notice, Refusal, TextAt};
use skep_client::tree::source::class::is_text;

use super::in_change;
use super::reading::{a_tree, as_of, document_text, ended, facts, inert, is_an_address, joined, named, of_the_state, position, prints, text_or_hex, At, Inside, On, Reading, Unread};
use super::{clipped, lines_of, talk, Stop};
use crate::args::{CommandLine, Usage};

/// How the line is typed that names a project.
const FORM: &str = "skep read-lines <path> --tree <tree>";

/// What a read that failed did not do.
const UNDONE: &str = "the file was not read";

/// Prints the lines of a file.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what
/// [`Reading::of`] gives; no project named, exit 2; the refusal of a read; what
/// stands at the path where that is no text; the lines that the file does not
/// have; and a stdout that does not take the whole answer.
pub fn read_lines(c: &CommandLine) -> Result<(), Stop> {
    ended(c, reads(c))
}

fn reads(c: &CommandLine) -> Result<(), Unread> {
    let Some(what) = c.operand() else {
        return Err(Usage(format!("<path> is required: `{FORM}`, or `skep read-lines <address>`. A path that opens with a dash is typed with `./` before it, as `./-n`")).into());
    };
    let asked = c.value("--lines").map(range).transpose()?;
    if is_an_address(what) { at_an_address(c, what, asked) } else { at_a_path(c, what, asked) }
}

/// Returns the lines that `text` names.
fn range(text: &str) -> Result<(u64, u64), Usage> {
    let is_plain = text.bytes().all(|b| b.is_ascii_digit() || b == b'-');
    lines_of(text).filter(|_| is_plain).ok_or_else(|| Usage(format!("--lines: '{}' names no lines: one as `12`, or a range as `12-14`, counted from 1", clipped(text))))
}

// ── by an address ─────────────────────────────────────────────────────────

fn at_an_address(c: &CommandLine, address: &str, asked: Option<(u64, u64)>) -> Result<(), Unread> {
    for flag in ["--tree", "--at", "--change"] {
        if c.value(flag).is_some() {
            return Err(Usage(format!("`{address}` reads as an address, which names one text by itself, and `{flag}` belongs to a path: type `./{address}` for the file that is called so, or leave out `{flag}` for what stands at the address")).into());
        }
    }
    if address.split('.').filter(|part| *part == "0").count() > 2 {
        let document = document_of(address).unwrap_or_default();
        let state = if address.contains(".0.2.") { format!(" Where it is a state of a project, `skep list-tree {document} --at {address}`, with the board and the key as on this line, lists its paths.") } else { String::new() };
        return Err(Unread::refused(format!("{address} is the address of something in the document {document}, and of no text that has lines.{state}")));
    }
    let reading = Reading::of(c, On::Address, UNDONE)?;
    text_at(c, &reading, address, asked).map_err(|unread| unread.after(&reading.said))
}

fn text_at(c: &CommandLine, reading: &Reading, address: &str, asked: Option<(u64, u64)>) -> Result<(), Unread> {
    let hint = reading.in_a_folder.then(|| format!("`{address}` was read as an address. A file of the project that is called so is typed `./{address}`."));
    let about = json!({"address": address});
    let read = reading.asks(|reader| {
        let read = reader.text_at(address, MAX_FILE_BYTES).map_err(|refusal| reading.refused(reader, refusal))?;
        // A project's own document holds links and no words, and is no empty
        // file.
        if matches!(&read.came.read, FileRead::Whole(bytes) if bytes.is_empty()) && reader.is_a_tree(&read.document).map_err(|refusal| reading.refused(reader, refusal))? {
            let (project, words) = (&read.document, reading.settings.words());
            let is = if project == address { "is a project".to_string() } else { format!("is of the project {project}") };
            let said = format!("{address} {is}, and no text that has lines. Where it has a state, `skep list-tree {project}{words}` lists its paths, and `skep read-lines <path> --tree {project}{words}` reads one of its files.");
            return Err(Unread::refused(said).also([&format!("Read: {address}, {}.", as_of(reader.oldest()))]).knowing(json!({"is": "project", "tree": project, "as_of": reader.oldest()})));
        }
        Ok((read, reader.oldest()))
    });
    let (TextAt { document, version, published, came }, come) = read.map_err(|unread| unread.knowing(about.clone()).also(hint.as_ref()))?;
    let at = come.map(|come| come.max(came.at.unwrap_or_default()));
    let (mut said, stands) = match &version {
        Some(version) if version == address => (Vec::new(), format!("version {version}")),
        Some(version) => (vec![format!("{address} stands for the newest version of a published document, which is {version} now.")], format!("version {version}")),
        None if published => (Vec::new(), format!("document {address}")),
        None => (vec![format!("{address} is a draft: these are its words as they stand now, and no earlier ones are kept to be read here.")], format!("draft {address}, as it stands now")),
    };
    said.extend(hint.clone());
    let of = Of {
        opens: format!("{stands}, {}", as_of(at)),
        name: address.to_string(),
        facts: json!({"address": version.as_deref().unwrap_or(address), "document": document, "version": version, "published": published, "changed_at": came.at, "as_of": at, "path": null}),
        said,
        written_out: "`skep export` of the project that it is in writes it out".to_string(),
    };
    gives(c, reading, of, came, asked).map_err(|unread| unread.knowing(about))
}

// ── by a path ─────────────────────────────────────────────────────────────

fn at_a_path(c: &CommandLine, what: &str, asked: Option<(u64, u64)>) -> Result<(), Unread> {
    let named_tree = c.value("--tree").map(a_tree).transpose()?;
    let at = At::of(c)?;
    let parts = parts(what)?;
    let change = in_change::asked(c)?;
    let reading = Reading::of(c, On::Project(named_tree), UNDONE)?;
    // A state that the line names is read as it is, in a change's folder too.
    let of_the_folder = || reading.inside.as_ref().and_then(|inside| inside.config.in_change()).filter(|_| c.value("--at").is_none()).map(str::to_string);
    if let Some(change) = change.or_else(of_the_folder) {
        return in_change::reads(c, &reading, &change, &parts, asked).map_err(|unread| unread.after(&reading.said));
    }
    file_at(c, &reading, &at, &parts, asked).map_err(|unread| unread.after(&reading.said))
}

/// Gives the lines of the file that `parts` lead to in the state `at`.
fn file_at(c: &CommandLine, reading: &Reading, at: &At, parts: &[&str], asked: Option<(u64, u64)>) -> Result<(), Unread> {
    let tree = reading.tree(FORM)?;
    let slash = c.operand().is_some_and(|what| what.ends_with('/'));
    let path = resolved(parts, reading.inside.as_ref())?;
    let (found, came, come) = reading.asks(|reader| {
        let found = reading.found(reader, &tree, at)?;
        let come = position(reader, &found, None);
        let known = joined(joined(facts(&found, come), reading.of_the_folder()), json!({"path": path}));
        let entry = stands_at(reading, &found, &path, slash).map_err(|unread| unread.of(&format!("{}, {}", of_the_state(&found), as_of(come)), &reading.beside(&found)).knowing(known.clone()))?;
        let Entry::File(file) = entry else { return Err(Unread::refused(UNDONE)) };
        let mut read = None;
        reader
            .each_file(&[file], MAX_FILE_BYTES, |_, came| {
                read = Some(came);
                Ok::<(), Refusal>(())
            })
            .map_err(|refusal| reading.refused(reader, refusal).knowing(known.clone()))?;
        let Some(came) = read else { return Err(Unread::refused(format!("{UNDONE}: the board said nothing of it.")).knowing(known)) };
        // A look keeps no words but those that stand.
        if let (At::Position(asked), Some(changed)) = (at, came.at.filter(|_| file.version.is_none())) {
            if changed > *asked {
                return Err(Unread::refused(format!("{} was changed at position {changed}, and a private look keeps no earlier words, so what stood there at position {asked} cannot be given. Without `--at` its words are read as they stand now.", named(path.as_bytes()))).of(&format!("{}, {}", of_the_state(&found), as_of(position(reader, &found, came.at))), &reading.beside(&found)).knowing(known));
            }
        }
        let come = position(reader, &found, came.at);
        Ok((found, came, come))
    })?;
    let Some(Entry::File(file)) = found.state.names().at(&path) else { return Err(Unread::refused(UNDONE)) };
    let is_a_look = found.acted.notices.contains(&Notice::PinsNothing);
    let mut said = reading.beside(&found);
    if is_a_look {
        let since = came.at.filter(|at| found.state.at().is_some_and(|made| *at > made)).map_or_else(String::new, |at| format!(" They were last changed at position {at}, after the look was made."));
        said.insert(0, format!("{} is a private look: these are the words as they stand now, and it keeps no earlier ones.{since}", found.acted.tree.address));
    }
    let address = file.version.as_deref().unwrap_or(&file.document);
    let here = reading.inside.as_ref().zip(whole_of(&came)).map(|(inside, bytes)| on_the_disk(&inside.root, &path, bytes));
    said.extend(here.as_ref().and_then(|here| here.said(&named(reading.typed(&path).as_bytes()))));
    let mut folder = reading.of_the_folder();
    if let Some(here) = &here {
        folder["folder"]["file"] = json!(here.word());
    }
    let words = if is_a_look { format!("draft {address}, as it stands now") } else { format!("version {address}") };
    let of = Of {
        opens: format!("{} in {}, {words}, {}", named(path.as_bytes()), of_the_state(&found), as_of(come)),
        name: named(path.as_bytes()),
        facts: joined(joined(facts(&found, come), folder), json!({"path": path, "address": address, "document": file.document, "version": file.version, "changed_at": came.at})),
        said,
        written_out: format!("`skep export {} <a new folder> --at {}{}` writes the whole project out, with it", shell_word(&tree), found.acted.snapshot, reading.settings.words()),
    };
    gives(c, reading, of, came, asked)
}

/// Returns the names of a path as it is typed; a slash at its end is left to
/// whoever looks what stands there.
pub(super) fn parts(what: &str) -> Result<Vec<&str>, Usage> {
    if what.starts_with('/') {
        return Err(Usage(format!("{} opens with `/`: a path is given from the project's root, or, in the project's folder, from where you stand", named(what.as_bytes()))));
    }
    let parts: Vec<&str> = what.strip_suffix('/').unwrap_or(what).split('/').collect();
    if parts.contains(&"") {
        return Err(Usage(format!("{} holds a name that is empty: no file has such a path", named(what.as_bytes()))));
    }
    Ok(parts)
}

/// Returns the path from the project's root that `parts` lead to: from where
/// the line is typed, where that is in the project's folder.
pub(super) fn resolved(parts: &[&str], inside: Option<&Inside>) -> Result<String, Unread> {
    let mut path: Vec<&str> = inside.map(|inside| inside.within.iter().map(String::as_str).collect()).unwrap_or_default();
    for part in parts {
        match *part {
            "." => {}
            ".." if path.pop().is_none() => {
                let of = inside.map_or_else(|| "the project".to_string(), |inside| format!("the project's folder, {}", named(inside.root.as_os_str().as_encoded_bytes())));
                return Err(Unread::refused(format!("{} leads out of {of}. Nothing was read.", named(parts.join("/").as_bytes()))));
            }
            ".." => {}
            name => path.push(name),
        }
    }
    Ok(path.join("/"))
}

/// Returns the file at `path`, `slash` saying that the line gave it with a
/// slash at its end.
///
/// # Errors
///
/// What else stands there, a folder or a symlink; and where nothing does, the
/// paths that come near.
pub(super) fn stands_at<'f>(reading: &Reading, found: &'f Found, path: &str, slash: bool) -> Result<&'f Entry, Unread> {
    let (names, state) = (found.state.names(), &found.acted.snapshot);
    let shown = named(path.as_bytes());
    match names.at(path) {
        Some(Entry::Symlink(symlink)) => {
            let (name, target) = text_or_hex("target", &symlink.target);
            return Err(Unread::refused(format!("{shown} is a symlink to {} in the state {state}, and has no lines of its own.", named(&symlink.target))).knowing(json!({"is": "symlink", name: target})));
        }
        Some(_) if slash => return Err(Unread::refused(format!("{shown} is a file in the state {state}, and is typed with no `/` at its end."))),
        Some(entry) => return Ok(entry),
        None => {}
    }
    let beneath = names.iter().filter(|entry| path.is_empty() || entry.path().strip_prefix(path).is_some_and(|rest| rest.starts_with('/'))).count();
    if beneath > 0 {
        let what = if path.is_empty() { "the root of the project".to_string() } else { shown };
        return Err(Unread::refused(format!("{what} is a folder in the state {state}, with {beneath} of its paths beneath it, and has no lines. `skep list-tree {} --at {state}{}` lists them.", found.acted.tree.address, reading.settings.words())).knowing(json!({"is": "folder"})));
    }
    let typed_here = reading.inside.as_ref().filter(|inside| fs::symlink_metadata(inside.root.join(path)).is_ok());
    let typed_here = typed_here.map_or("", |_| " Something stands there in this folder all the same, which skep does not hold in that state.");
    let near = near(names, path);
    let near = if near.is_empty() { String::new() } else { format!(" Not read, since it is another path: {}.", near.iter().map(|path| named(reading.typed(path).as_bytes())).collect::<Vec<String>>().join(", ")) };
    Err(Unread::refused(format!("the state {state} of {} has nothing at {shown}.{typed_here}{near}", found.acted.tree.address)).knowing(json!({"is": "nothing"})))
}

/// Returns some paths that `path` may have been meant for: those that differ in
/// case alone, and those that end with it.
pub(super) fn near<'n>(names: &'n Names, path: &str) -> Vec<&'n str> {
    let lower = path.to_lowercase();
    let ends = format!("/{path}");
    names.iter().map(Entry::path).filter(|other| other.to_lowercase() == lower || other.ends_with(&ends)).take(5).collect()
}

// ── the file in the folder ────────────────────────────────────────────────

/// What stands in the project's folder at the path that was read.
pub(super) enum Here {
    Same,
    Differs,
    Missing,
    /// It is no file, or lies behind a symlink.
    Other,
    Unread(String),
}

impl Here {
    pub(super) fn word(&self) -> &'static str {
        match self {
            Here::Same => "same",
            Here::Differs => "differs",
            Here::Missing => "missing",
            Here::Other => "no_file",
            Here::Unread(_) => "unread",
        }
    }

    /// Returns what is said of it, `path` the path as it is typed here.
    pub(super) fn said(&self, path: &str) -> Option<String> {
        const HELD: &str = "This answer is of what skep holds.";
        Some(match self {
            Here::Same => return None,
            Here::Differs => format!("The file {path} in this folder holds other words than skep does there. {HELD}"),
            Here::Missing => format!("No file stands at {path} in this folder. {HELD}"),
            Here::Other => format!("What stands at {path} in this folder is no plain file. {HELD}"),
            Here::Unread(why) => format!("The file {path} in this folder could not be read, so whether it is the same is not known ({why}). {HELD}"),
        })
    }
}

/// Returns the bytes of a file that came whole.
pub(super) fn whole_of(came: &Came) -> Option<&[u8]> {
    if let FileRead::Whole(bytes) = &came.read { Some(bytes) } else { None }
}

/// Looks whether the folder at `root` holds `bytes` at `path`. No symlink is
/// followed, and nothing but a plain file of their size is opened.
pub(super) fn on_the_disk(root: &Path, path: &str, bytes: &[u8]) -> Here {
    let failed = |e: io::Error| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Here::Missing,
        _ => Here::Unread(e.to_string()),
    };
    let mut at = root.to_path_buf();
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        at.push(part);
        let seen = match fs::symlink_metadata(&at) {
            Ok(seen) => seen,
            Err(e) => return failed(e),
        };
        let is_last = parts.peek().is_none();
        if seen.is_symlink() || (is_last && !seen.is_file()) {
            return Here::Other;
        }
        if is_last && seen.len() != bytes.len() as u64 {
            return Here::Differs;
        }
    }
    match fs::read(&at) {
        Ok(own) if own == bytes => Here::Same,
        Ok(_) => Here::Differs,
        Err(e) => failed(e),
    }
}

// ── the answer ────────────────────────────────────────────────────────────

/// What was read, as the answer names it.
pub(super) struct Of {
    /// How the first line of stdout opens.
    pub(super) opens: String,
    /// What a sentence calls it.
    pub(super) name: String,
    /// Its members of the document.
    pub(super) facts: Value,
    /// What is said beside it.
    pub(super) said: Vec<String>,
    /// How a file that is no text is had.
    pub(super) written_out: String,
}

/// Prints the lines that were asked for.
pub(super) fn gives(c: &CommandLine, reading: &Reading, of: Of, came: Came, asked: Option<(u64, u64)>) -> Result<(), Unread> {
    let Of { opens, name, facts, mut said, written_out } = of;
    // Whatever is refused of a file is refused of this one, as it was read.
    let bytes = whole(came.read, &name, &written_out).map_err(|unread| unread.of(&opens, &said).knowing(facts.clone()))?;
    let lines: Vec<&[u8]> = bytes.split_inclusive(|byte| *byte == b'\n').collect();
    let count = lines.len() as u64;
    let has = match count {
        0 => "it is empty, with no line".to_string(),
        1 => "1 line".to_string(),
        n => format!("{n} lines"),
    };
    let (from, upto) = asked.unwrap_or((1, count));
    if from > count && asked.is_some() {
        let has = if count == 0 { "is empty, and has no line".to_string() } else { format!("has {has}") };
        return Err(Unread::refused(format!("{name} {has}, so there {} no {}.", if from == upto { "is" } else { "are" }, span(from, upto))).of(&opens, &said).knowing(joined(facts, json!({"count": count, "asked": [from, upto]}))));
    }
    let given = &lines[(from.saturating_sub(1) as usize).min(lines.len())..upto.min(count) as usize];
    let lacks = (upto > count).then(|| format!("{name} has {has}, and no {}, so not all that was asked for is given", span(count + 1, upto)));
    let last_line_ends = bytes.last().is_none_or(|byte| *byte == b'\n');
    let is_cut = upto >= count && !last_line_ends;
    let is_utf16 = bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]);

    let width = upto.min(count).to_string().len().max(5) + 1;
    let (mut rows, mut otherwise) = (String::new(), 0u64);
    if !c.switch("--json") {
        for (number, line) in (from..).zip(given) {
            let (words, other) = inert(line.strip_suffix(b"\n").unwrap_or(line));
            otherwise += u64::from(other);
            rows += &format!("{:>width$}\t{words}\n", format!("{}{number}", if other { "*" } else { "" }));
        }
    }
    if is_utf16 {
        said.push("This file is in UTF-16. Its lines are cut behind each byte 0A, as everywhere in skep, so a line may open with the other half of a line end.".to_string());
    }
    if otherwise > 0 {
        let on = if otherwise == 1 { "One line holds".to_string() } else { format!("{otherwise} lines hold") };
        said.push(format!("{on} a sign that is not printed as it stands, and has `*` before its number: <U+000D> is written there for the sign of that number, and <0xE9> for a byte that is no UTF-8. `--json` gives the words themselves."));
    }
    if is_cut {
        said.push(format!("The last line, {count}, has no line end in the file."));
    }
    if c.switch("--json") {
        let rows: Vec<Value> = (from..).zip(given).map(|(number, line)| {
            let (member, text) = text_or_hex("text", line);
            json!({"number": number, member: text})
        }).collect();
        let ending = if lacks.is_some() { "in_part" } else { "done" };
        let all: Vec<&String> = reading.said.iter().chain(&said).chain(&lacks).collect();
        let own = json!({"count": count, "asked": asked.map(|(from, upto)| [from, upto]), "lines": rows, "last_line_ends": last_line_ends, "utf16": is_utf16, "said": all, "outcome": ending, "ending": ending});
        prints(&document_text(&joined(facts, own)))?;
    } else {
        let which = match asked {
            Some(_) if (from, upto.min(count)) != (1, count) => format!("{} of {count}", span(from, upto.min(count))),
            _ => has,
        };
        let cut = if is_cut { ", the last with no line end" } else { "" };
        let marked = if otherwise > 0 { format!(", {otherwise} with `*` not printed as they stand") } else { String::new() };
        let lacking = if upto > count { format!("; there {} no {}", if count + 1 == upto { "is" } else { "are" }, span(count + 1, upto)) } else { String::new() };
        prints(&format!("{opens}: {which}{cut}{marked}{lacking}\n{rows}"))?;
    }
    said.iter().for_each(talk);
    lacks.map_or(Ok(()), |lacks| Err(Unread::in_part(format!("{lacks}."))))
}

/// Returns `line 12`, or `lines 12 to 14`.
fn span(from: u64, upto: u64) -> String {
    if from == upto { format!("line {from}") } else { format!("lines {from} to {upto}") }
}

/// Returns the bytes of a text that came whole.
///
/// # Errors
///
/// What came in its place, by its own name: nothing of it is given.
fn whole(read: FileRead, name: &str, written_out: &str) -> Result<Vec<u8>, Unread> {
    match read {
        FileRead::Whole(bytes) if is_text(&bytes) => Ok(bytes),
        FileRead::Whole(bytes) => Err(Unread::refused(format!("{name} is no text, so it has no lines: it is a file of {} bytes. {}.", bytes.len(), written_out)).knowing(json!({"is": "no_text", "size": bytes.len()}))),
        FileRead::Stored { cell, .. } => Err(Unread::refused(format!("{name} is no text, so it has no lines: it is a file of {} bytes, which skep keeps whole. {}.", cell.size, written_out)).knowing(json!({"is": "no_text", "size": cell.size}))),
        FileRead::Short(short) => {
            let origin = short.iter().find_map(|short| if let Lacks::Withheld { origin } = &short.lacks { Some(origin) } else { None });
            Err(match origin {
                Some(origin) => Unread::by_the_board(format!("a part of {name} is words of the document {origin}, which the board does not let you read. So nothing of the file is given: a part would pass for the whole.")),
                None => Unread::refused(format!("the board does not give all of {name}. So nothing of it is given: a part would pass for the whole.")),
            })
        }
        FileRead::Unknown(kinds) => Err(Unread::refused(format!("{name} holds what this build of skep does not know, {}. So nothing of it is given.", kinds.iter().map(|kind| named(kind.as_bytes())).collect::<Vec<String>>().join(" and ")))),
        FileRead::Refused(refusal) => Err(Unread::refused(format!("{UNDONE}: {refusal}."))),
    }
}
