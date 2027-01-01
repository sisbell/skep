//! What an export says: its sentences, its rows and its document.
//!
//! What was set aside and what was left stand first, since a person can lose
//! sight of nothing else (TREE-RECORD-1592, TREE-RECORD-1593); then the state
//! the folder holds; then what a build may miss in it. What the state leaves
//! out, and that no `.gitattributes` was applied, are said whole at a first
//! export and in a few words after it (TREE-RECORD-1615, TREE-RECORD-1616); the
//! document has them whole each time.
//!
//! **The act for a copy.** Each copy set aside is named with what brings it in:
//! the labelled re-import from where it stands, by its own base; or an import
//! under another path, where the state has no place for it
//! (TREE-RECORD-1594 to TREE-RECORD-1598, TREE-RECORD-1804). An act that this
//! build lacks is named all the same, and said to be lacking
//! (TREE-RECORD-1811). In a look no act that writes is named
//! (TREE-RECORD-1805).
//!
//! **In a folder of a change** the change is named with the state it is laid over, by
//! its title and its address, and a later state of the project is told of and not
//! brought. What an answer says of no change, and its document, are as if there were
//! none in skep.
//!
//! **Of a sealed change** what the folder holds is said ahead of its first file
//! (`sealed`), and at the end what became of it, with the digest and where the code may
//! be run once more: a row for each path stands between the two.
//!
//! **A base of another board is none here.** What a copy was made from is told
//! by an address, which can name another thing on each board
//! (SOURCE-CLIENT-1655). So the base is held to the first value of the board's
//! chain, whatever address the board is reached at: where it is another's, the
//! copy is told of as one with no base, and it is said whose the base is
//! (TREE-RECORD-1153, TREE-RECORD-1594 to TREE-RECORD-1596).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::Path;

use serde_json::{json, Map, Value};

use super::aside::{Kept, Made};
use super::disk::{self as looks, above, cut, place, Seen, Way};
use super::plan::{Plan, Recorded};
use super::{Answer, Ending, Left, Next, NotRendered, RefusedPath, Stays};
use crate::address::is_address_text;
use crate::hex;
use crate::sheet::shell_word;
use crate::store::STORE_NAME;
use crate::text::MAX_DRAFT_POSITIONS;
use crate::tree::names::{Entry, Names};
use crate::tree::plan::arm_word;
use crate::tree::plan::said::{bytes, sentence};
use crate::tree::read::{Found, LeftOutBy, Notice};
use crate::tree::record::{Base, Fault, Hash, Held, Kind, CONFIG, FOLDER, NO_TREES};
use crate::tree::source::class::{is_text, Rule, BINARY_FIRST_BYTES};
use crate::tree::source::shown;
use crate::tree::typed::Options;

/// A line that a person can run in the folder's root, and whether this build
/// has the act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    /// The line.
    pub command: String,
    /// Whether this build of skep has it.
    pub stands: bool,
}

impl Act {
    /// Returns a line of an act that this build does not have yet.
    fn lacking(command: String) -> Act {
        Act { command, stands: false }
    }

    fn value(&self) -> Value {
        json!({"command": self.command, "in_this_build": self.stands})
    }
}

/// A copy set aside, with the acts that bring it in, the first one first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The copy.
    pub copy: Kept,
    /// The acts.
    pub acts: Vec<Act>,
    /// What is to be known before one of them: that a target is relative, or
    /// which two targets there are.
    pub note: Option<String>,
    /// Whether an earlier run set it aside, and it stands since.
    pub earlier: bool,
    /// Whether what it was made from is of this board, by the chain; `None`
    /// where it has no base, or where nothing says which board this is.
    pub of_this_board: Option<bool>,
}

/// A new file that holds the bytes of a file that was gone here
/// (SOURCE-CLIENT-1562).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    /// The path that was gone.
    pub gone: String,
    /// The new file's.
    pub new: String,
}

// ── the acts for a copy ───────────────────────────────────────────────────

/// Returns whether the state has a file or a symlink above `path`.
fn stands_beneath_a_name(names: &Names, path: &str) -> bool {
    above(path).any(|name| names.at(name).is_some())
}

/// Returns whether the state has a folder at `path`.
fn is_a_folder(names: &Names, path: &str) -> bool {
    names.iter().any(|entry| entry.path().strip_prefix(path).is_some_and(|rest| rest.starts_with('/')))
}

/// Returns a name near `path` that neither the state nor the folder has: in the
/// same folder, or in the nearest above it that is one, which `beside` forbids.
fn another_path(names: &Names, folder: &Path, path: &str, beside: bool) -> Option<String> {
    let (own, name) = path.rsplit_once('/').unwrap_or(("", path));
    let mut within = own;
    while !within.is_empty() && (names.at(within).is_some() || stands_beneath_a_name(names, within)) {
        if beside {
            return None;
        }
        within = within.rsplit_once('/').map_or("", |(above, _)| above);
    }
    // The part after a dot that opens the name is no ending.
    let (stem, ending) = match name.rfind('.').filter(|at| *at > 0) {
        Some(at) => name.split_at(at),
        None => (name, ""),
    };
    (2u32..).map(|n| if within.is_empty() { format!("{stem}-{n}{ending}") } else { format!("{within}/{stem}-{n}{ending}") }).find(|path| {
        names.at(path).is_none() && !is_a_folder(names, path) && fs::symlink_metadata(place(folder, path)).is_err()
    })
}

impl Row {
    /// Returns the row of a copy, over the state that the folder now holds.
    /// `chain` is the first value of the board's.
    pub(super) fn of(copy: &Kept, names: &Names, folder: &Path, look: bool, chain: Option<&str>) -> Row {
        let mut row = Row { earlier: false, ..Row::with_no_state(copy.clone(), chain) };
        if !look {
            row.fill(names, folder);
        }
        row
    }

    /// Returns the row of a copy where no state was read: which act brings it in
    /// goes by what the state has at its path.
    pub(in crate::tree) fn with_no_state(copy: Kept, chain: Option<&str>) -> Row {
        let of_this_board = copy.base.as_ref().zip(chain).map(|(made, chain)| made.board.1 == chain);
        Row { copy, acts: Vec::new(), note: None, earlier: true, of_this_board }
    }

    fn fill(&mut self, names: &Names, folder: &Path) {
        let mut copy = self.copy.clone();
        copy.base = copy.base.filter(|_| self.of_this_board != Some(false));
        let copy = &copy;
        let replace = |at: &str| Act::lacking(format!("skep import --replace {}", shell_word(at)));
        let (Some(path), target) = (copy.path.as_deref(), copy.base.as_ref().and_then(|made| match &made.entry.kind {
            Kind::Symlink { target } => Some(target),
            Kind::File { .. } => None,
        })) else {
            // A file that nothing says the path of: the person names one.
            self.acts = vec![Act::lacking(format!("skep import {}", shell_word(&copy.at)))];
            return;
        };
        let held = names.at(path);
        let no_place = held.is_none() && (is_a_folder(names, path) || stands_beneath_a_name(names, path));
        let elsewhere = match (&copy.base, target) {
            (Some(_), Some(base)) => match (held, &copy.kind) {
                (Some(Entry::File(_)), _) => true,
                (None, _) => no_place,
                (Some(Entry::Symlink(now)), _) if now.target == *base => false,
                // The tree has pointed it elsewhere since.
                (Some(Entry::Symlink(now)), Kind::Symlink { target }) => {
                    self.note = Some(format!("The tree has pointed {} at {} since it was {}, so the copy itself is not taken back in. To mean the copy's target all the same, point the new symlink there and bring that in", shown(path.as_bytes()), shown(&now.target), shown(base)));
                    let (to, at) = (String::from_utf8_lossy(target), shell_word(path));
                    self.acts = vec![Act::lacking(format!("ln -sfn {} {at} && skep import --replace {at}", shell_word(&to)))];
                    return;
                }
                (Some(Entry::Symlink(_)), Kind::File { .. }) => true,
            },
            (Some(made), None) => made.entry.document.as_ref().is_none_or(|document| names.of(document).is_none()),
            (None, _) => no_place,
        };
        if elsewhere || (copy.base.is_none() && held.is_some()) {
            self.under_another_path(names, folder, path);
        }
        if !elsewhere {
            self.acts.push(replace(&self.copy.at));
        }
    }

    /// Names the import of the copy under another path, as the person's own new
    /// file (TREE-RECORD-1597, TREE-RECORD-1598, TREE-RECORD-1801).
    fn under_another_path(&mut self, names: &Names, folder: &Path, path: &str) {
        let at = shell_word(&self.copy.at);
        let relative = matches!(&self.copy.kind, Kind::Symlink { target } if !target.starts_with(b"/"));
        let Some(other) = another_path(names, folder, path, relative) else {
            self.note = Some("Its target is relative, and leads elsewhere from another folder, so no other name is offered for it".to_string());
            return;
        };
        let to = shell_word(&other);
        let runs = matches!(self.copy.kind, Kind::File { executable: true });
        let text = matches!(self.copy.kind, Kind::File { .. }) && opens_as_text(&place(folder, &self.copy.at));
        self.acts.push(Act::lacking(if text && !runs { format!("skep import --path {to} - < {at}") } else { format!("mv {at} {to} && skep import {to}") }));
    }

    /// Says where the copy stands, what it was made from, that it is the only
    /// one, and what brings it in (SOURCE-CLIENT-1097).
    pub(in crate::tree) fn line(&self) -> String {
        let copy = &self.copy;
        let at = shown(copy.at.as_bytes());
        let mut line = match (&copy.path, self.earlier) {
            (Some(path), false) => format!("Set aside: {}, which somebody wrote, now stands at {at}", shown(path.as_bytes())),
            (Some(path), true) => format!("Set aside before: {}, which somebody wrote, still stands at {at}", shown(path.as_bytes())),
            (None, false) => format!("Set aside: a file that stood among skep's own, and that nothing there named, now stands at {at}"),
            (None, true) => format!("Set aside before: a file of which nothing says where it stood still stands at {at}"),
        };
        line += &match &copy.base {
            // The address says nothing here: it is that board's.
            Some(made) if self.of_this_board == Some(false) => format!(". What it was made from is of another board than this one, {}", board_of(made)),
            Some(made) => {
                let word = |text: &String| shown(text.as_bytes());
                let mut from = match (&made.entry.kind, made.entry.version.as_ref(), made.entry.document.as_ref()) {
                    (Kind::Symlink { target }, ..) => format!(". It stood in the place of a symlink to {}", shown(target)),
                    (_, Some(version), _) => format!(". It was made from {}", word(version)),
                    (_, None, Some(document)) => format!(". It was made from {}{}{}", word(document), made.entry.at.map_or_else(String::new, |at| format!(" as it was at position {at}")), made.entry.change.as_ref().map_or_else(String::new, |change| format!(", the text of the change {}", word(change)))),
                    (_, None, None) => String::new(),
                };
                if let Some(seal) = &made.entry.sealed {
                    from += &format!(", as the sealed change {} makes it", word(seal));
                }
                if self.of_this_board.is_none() && !from.is_empty() {
                    from += &format!(", on the board {}", board_of(made));
                }
                from
            }
            None if copy.unknown && copy.path.is_some() => ". Whether it was an edit of the tree's file is not known, since the folder's list had been lost".to_string(),
            None if copy.unknown => ". What it was made from is not known".to_string(),
            None => ". It is a new file, made from nothing of the tree's".to_string(),
        };
        line += ". It is the only copy there is: deleting this folder takes it away, and so do `git clean -fdx` and `git clean -fdX`, and `git stash -a` until `git stash pop`.";
        if let Some(note) = &self.note {
            line += &format!(" {note}{}", if self.acts.is_empty() { "." } else { ":" });
        }
        line + &named(&self.acts, if self.note.is_some() { "" } else { "To bring it in: " }, "Until it does, the copy stays there, and is yours to take out.")
    }

    pub(in crate::tree) fn value(&self) -> Value {
        let copy = &self.copy;
        let base = copy.base.as_ref().map(|made| {
            let target = match &made.entry.kind {
                Kind::Symlink { target } => text_or_hex(target),
                Kind::File { .. } => Value::Null,
            };
            let mut base = json!({"document": made.entry.document, "version": made.entry.version, "position": made.entry.at, "target": target, "origin": made.board.0, "chain": made.board.1, "of_this_board": self.of_this_board});
            if let Some(change) = &made.entry.change {
                base["change"] = json!(change);
            }
            if let Some(seal) = &made.entry.sealed {
                base["sealed"] = json!(seal);
            }
            base
        });
        json!({"path": copy.path, "copy": copy.at, "base": base, "unknown": copy.unknown, "earlier": self.earlier, "acts": self.acts.iter().map(Act::value).collect::<Vec<Value>>(), "note": self.note})
    }
}

/// Returns the board that a copy's base is of, by its address and the opening
/// of its chain.
fn board_of(made: &Made) -> String {
    format!("{} (chain {}…)", shown(made.board.0.as_bytes()), shown(super::opening(&made.board.1).as_bytes()))
}

/// Returns ` To bring it in: a, or b.`, with the word that this build has none
/// of them yet and what a person can do `meanwhile`; nothing where there is none.
fn named(acts: &[Act], opens: &str, meanwhile: &str) -> String {
    if acts.is_empty() {
        return String::new();
    }
    let commands: Vec<String> = acts.iter().map(|act| format!("`{}`", act.command)).collect();
    let lacks = match acts {
        _ if acts.iter().all(|act| act.stands) => String::new(),
        [_] => format!(", which this build of skep does not have yet. {}", meanwhile.trim_end_matches('.')),
        _ => format!(", neither of which this build of skep has yet. {}", meanwhile.trim_end_matches('.')),
    };
    format!(" {opens}{}{lacks}.", commands.join(", or "))
}

/// Returns whether the file at `at` opens as a text (TREE-RECORD-1077).
fn opens_as_text(at: &Path) -> bool {
    let mut opening = Vec::new();
    fs::File::open(at).and_then(|file| file.take(BINARY_FIRST_BYTES as u64).read_to_end(&mut opening)).is_ok() && is_text(&opening)
}

/// Returns bytes as a document gives them: their text, or an object of their
/// hexadecimal where they are none.
fn text_or_hex(bytes: &[u8]) -> Value {
    std::str::from_utf8(bytes).map_or_else(|_| json!({"hex": hex::encode(bytes)}), |text| json!(text))
}

// ── a rename made by hand ─────────────────────────────────────────────────

/// Pairs each file that is written again, since the folder lacks it, with every
/// new file here that holds its bytes, where they are not empty
/// (SOURCE-CLIENT-1562, SOURCE-CLIENT-1359).
///
/// The folder is walked only where a file is gone, and a file read only where
/// it has the size of one. What cannot be looked at is paired with nothing: it
/// is the person's, and no reason to stop.
pub(super) fn renamed(held: &Held, recorded: &Recorded, plan: &Plan<'_>, names: &Names) -> Result<Vec<Pair>, Fault> {
    let gone: Vec<(&str, u64, &Hash)> = plan
        .wants
        .iter()
        .filter(|want| want.again)
        .filter_map(|want| {
            let entry = want.takes.as_ref().filter(|entry| matches!(entry.kind, Kind::File { .. }))?;
            Some((entry.path.as_str(), entry.stat?.0.size, &entry.hash))
        })
        .filter(|(_, size, _)| *size > 0)
        .collect();
    if gone.is_empty() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    let mut folders = vec![String::new()];
    while let Some(within) = folders.pop() {
        let Ok(Way::To(dir)) = looks::folder(held, &within) else { continue };
        for name in dir.names().unwrap_or_default() {
            let Some(name) = name.to_str().filter(|name| *name != ".git" && !NO_TREES.contains(name)) else { continue };
            let path = if within.is_empty() { name.to_string() } else { format!("{within}/{name}") };
            let own = OsStr::new(cut(&path).1);
            match looks::look_in(&dir, own).unwrap_or(Seen::Nothing) {
                // One with a record of its own is another's.
                Seen::Folder if dir.enter(own).and_then(|inner| inner.enter(OsStr::new(FOLDER))).is_ok_and(|skeps| skeps.look(OsStr::new(CONFIG)).is_ok()) => {}
                Seen::Folder => folders.push(path),
                Seen::One(one) if !recorded.entries.contains_key(&path) && names.at(&path).is_none() && gone.iter().any(|(_, size, _)| *size == one.stat.size) => {
                    let Some(reading) = looks::read_in(&dir, own)? else { continue };
                    pairs.extend(gone.iter().filter(|(_, _, hash)| **hash == reading.hash).map(|(gone, ..)| Pair { gone: gone.to_string(), new: path.clone() }));
                }
                _ => {}
            }
        }
    }
    pairs.sort_by(|a, b| (&a.gone, &a.new).cmp(&(&b.gone, &b.new)));
    Ok(pairs)
}

// ── the words ─────────────────────────────────────────────────────────────

fn several(n: usize, one: &str, more: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { more })
}

/// Returns the parts of the rule that left anything out, by the words that a
/// record has for them (TREE-RECORD-1072).
fn parts_of(left: &LeftOutBy) -> Vec<&'static str> {
    left.arms.iter().map(arm_word).collect()
}

/// Returns the rule by which a record says its paths were left out
/// (TREE-RECORD-1071, TREE-RECORD-1632), and no number of them: a folder left
/// out whole counts as one, so none tells how much a state lacks.
fn rule_of(left: &LeftOutBy) -> String {
    let (arms, options) = (left.arms, &left.options);
    let mut rule = Vec::new();
    if arms.path {
        rule.push(format!("those whose names git would not check out, and what stood under a folder called `{STORE_NAME}`"));
    }
    if arms.kind {
        rule.push("those of a kind that an import does not take: a submodule, a pipe, an empty folder or, of a folder, a Mac's own `.DS_Store`".to_string());
    }
    if arms.exclude {
        let patterns = options.exclude.iter().flatten().map(|pattern| shown(pattern)).collect::<Vec<String>>().join(", ");
        rule.push(format!("those that the patterns given take, {patterns}"));
    }
    if arms.ignore {
        rule.push("those that the ignore files take".to_string());
    }
    if arms.binary {
        let why = options.per_file_cap.map_or_else(|| "by their size".to_string(), |cap| format!("past the {} that one file might have", bytes(cap)));
        rule.push(format!("those that are no text, {why}"));
    }
    rule.join("; ")
}

impl Answer {
    /// Returns a line for each path that a refusal concerns.
    pub(super) fn refused_lines(&self) -> Vec<String> {
        self.refused_paths.iter().map(RefusedPath::line).collect()
    }

    /// Returns a line for each file set aside.
    pub(super) fn kept_lines(&self) -> Vec<String> {
        self.kept_files.iter().map(Row::line).collect()
    }

    /// Says what is edited in the folder of a published project, `follows` whether that
    /// follows a git branch, whose files are git's to change.
    fn left_lines(&self, follows: bool) -> Vec<String> {
        let line = |left: &Left| {
            if left.apart {
                return format!("{} is left as it stands. This state has no file there, and whether it is an edit of the tree's older one or another file is not known.", shown(left.path.as_bytes()));
            }
            let what = if left.unknown { "is not as the state has it, and whether it was edited here is not known, since the folder's list had been lost" } else { "was edited here, and is left as it stands: skep does not hold the edit" };
            let acts = self.acts_of(left);
            let opens = if acts.len() == 1 { "To take it back: " } else { "To take it back, or to bring it in: " };
            let mut meanwhile = "Until it does, move the file out of this folder, and the next `skep export` writes the tree's there again".to_string();
            let at = self.folder.as_ref().map(|folder| place(folder, &left.path));
            let is_text = at.is_some_and(|at| fs::symlink_metadata(&at).is_ok_and(|seen| seen.is_file()) && opens_as_text(&at));
            if self.published == Some(true) && !follows && !is_text {
                meanwhile += "; what yours holds is no text, and this build puts no such file into a change of the project";
            } else if self.published == Some(true) {
                let path = if left.path.starts_with('-') || is_address_text(&left.path) { format!("./{}", left.path) } else { left.path.clone() };
                let edits = |change| self.typed.edits(&shell_word(&path), change);
                meanwhile += &match &self.change {
                    Some(change) => format!(". What yours holds is put into the change a passage at a time, at the root of this folder: `{}`", edits(Some(&change.address))),
                    None if follows => "; what yours holds goes out as another project alone, made of a copy of the folder".to_string(),
                    None => format!(". What yours holds is put into a change of the project: `{}` begins one, and `{}` puts a passage into it, at the root of this folder", self.typed.begins_a_change(), edits(Some("<change>"))),
                };
            }
            format!("{} {what}.{}", shown(left.path.as_bytes()), named(&acts, opens, &meanwhile))
        };
        self.left.iter().map(line).collect()
    }

    /// Returns the acts there are for an edited file: the take-back first, and
    /// then, but in a look, the labelled re-import (SOURCE-CLIENT-1352). There is
    /// none where the state has no file to take back or to bring it in for.
    fn acts_of(&self, left: &Left) -> Vec<Act> {
        if left.apart {
            return Vec::new();
        }
        let path = shell_word(&left.path);
        let mut acts = vec![Act::lacking(format!("skep export --discard {path}"))];
        if self.published == Some(true) {
            acts.push(Act::lacking(format!("skep import --replace {path}")));
        }
        acts
    }

    /// Fills in what a run that ended well says.
    pub(super) fn say(&mut self, found: &Found, first: bool, follows: bool) {
        let mut said = self.kept_lines();
        said.extend(self.left_lines(follows));
        said.extend(self.stays.iter().map(Stays::line));
        let look = !found.acted.tree.published;
        for Pair { gone, new } in &self.renamed {
            let (gone, new) = (shown(gone.as_bytes()), shown(new.as_bytes()));
            let act = if look { String::new() } else { format!(" Where it is that file renamed, `skep mv {} {}` gives the file its new name, which this build of skep does not have yet: until it does, the tree has the file under the old name alone.", shell_word(&gone), shell_word(&new)) };
            said.push(format!("{new} holds what {gone} held, and {gone} was gone here and stands again.{act}"));
        }
        // A first export opens with what the folder is (SOURCE-CLIENT-1334).
        let what_it_is = self.what_it_is(look, first, follows);
        if first {
            said.extend(what_it_is.iter().cloned());
        }
        said.push(self.state_line(first));
        said.extend(self.paths_line());
        for (was, is) in &self.respelled {
            said.push(format!("{} is spelled {} now, as the state has it.", shown(was.as_bytes()), shown(is.as_bytes())));
        }
        for path in &self.emptied {
            said.push(format!("The folder {} held nothing, and stood where the state has a file: it was taken away.", shown(path.as_bytes())));
        }
        for file in &self.not_rendered {
            said.push(format!("Left out: {} holds {}, which this build of skep does not know, so it is not written here. A newer build can write it.", shown(file.path.as_bytes()), kinds_of(file)));
        }
        said.extend(found.acted.notices.iter().filter_map(|notice| self.later_line(notice, &found.acted.notices).or_else(|| notice_line(notice, &found.acted.tree.address))));
        if !found.others.is_empty() {
            said.push(format!("Other states of the same commit: {}.", found.others.join(", ")));
        }
        if !first {
            said.extend(what_it_is);
        }
        said.extend(self.left_out_lines(first));
        if !self.not_applied.is_empty() {
            let n = several(self.not_applied.len(), "`.gitattributes` file", "`.gitattributes` files");
            said.push(if first { self.not_applied_line() } else { format!("{n} not applied.") });
        }
        if first && !look {
            let files = found.state.names().iter().filter(|entry| matches!(entry, Entry::File(_)));
            said.extend(self.too_large(files.map(Entry::path)));
        }
        self.said = said;
    }

    /// Fills in what a run that wrote a sealed change whole says; what the folder holds was
    /// said ahead of the first file.
    pub(super) fn say_sealed(&mut self, first: bool) {
        let mut said = self.kept_lines();
        let folder = self.folder.as_ref().map_or_else(String::new, |folder| shown(folder.as_os_str().as_encoded_bytes()));
        let (seal, state) = (self.seal.as_ref().map(|seal| seal.named()).unwrap_or_default(), self.snapshot.as_ref().map_or("", |state| state.snapshot.as_str()));
        let but = if self.left.is_empty() && self.not_rendered.is_empty() { "" } else { ", but for what is named here" };
        let goes_on = if first { "" } else { " An export that was stopped here is finished by this." };
        said.push(format!("{folder} holds {seal}, laid over the state {state} of the project {}{but}. Written: {}.{goes_on}", self.tree.as_deref().unwrap_or_default(), several(self.written.len(), "path", "paths")));
        said.extend(self.left.iter().map(|left| format!("{} was altered while this run was at work, and is left as it stands.", shown(left.path.as_bytes()))));
        said.extend(self.not_rendered.iter().map(|file| format!("Left out: {} holds {}, which this build of skep does not know, so it is not written here. A newer build can write it.", shown(file.path.as_bytes()), kinds_of(file))));
        said.push("The folder is there to look at, to build and to test. It is no folder of the project to work in: an edit made in it is kept nowhere, and no later export brings it on.".to_string());
        said.extend(self.left_out_lines(true));
        if !self.not_applied.is_empty() {
            said.push(self.not_applied_line());
        }
        // A row for each path stands between these lines and what was said ahead.
        if let Some(read) = self.seal.as_ref().and_then(|seal| seal.read.as_ref()) {
            let runs = if read.is_own == Some(true) { "" } else { " Build it and run it only where it can read no key of yours, as was said ahead of the first file." };
            said.push(format!("The digest of what was read of the seal: {}.{runs}", read.digest));
        }
        self.said = said;
    }

    /// Names the `.gitattributes` files, by which nothing here was converted.
    fn not_applied_line(&self) -> String {
        format!(
            "Not applied: {}. Every file stands here as it is stored, where a `git checkout` converts line ends and runs filters by {}.",
            self.not_applied.iter().map(|path| shown(path.as_bytes())).collect::<Vec<String>>().join(", "),
            if self.not_applied.len() == 1 { "it" } else { "them" }
        )
    }

    /// Says which state the folder holds, what was done for it, and what of the
    /// folder is not that state.
    fn state_line(&self, first: bool) -> String {
        let folder = self.folder.as_ref().map_or_else(String::new, |folder| shown(folder.as_os_str().as_encoded_bytes()));
        let state = self.snapshot.as_ref().map_or("", |state| state.snapshot.as_str());
        let tree = self.tree.as_deref().unwrap_or_default();
        let kind = if self.published == Some(true) { "the published tree" } else { "the private tree" };
        let but = match self.left.iter().filter(|left| !left.apart).count() {
            0 => String::new(),
            1 => ", but for the one file named above".to_string(),
            n => format!(", but for the {n} files named above"),
        };
        let what = self.change.as_ref().map_or_else(String::new, |change| format!("{}, laid over ", change.named()));
        let mut line = format!("{folder} holds {what}the state {state} of {kind} {tree}{but}.");
        if self.ending == Ending::Unchanged {
            return line + " Nothing was to be written.";
        }
        let again = self.again.len();
        line += &format!(" Written: {}", several(self.written.len(), "path", "paths"));
        if again > 0 {
            line += &format!(", {again} of them again, since {} gone here", if again == 1 { "it was" } else { "they were" });
        }
        line += &format!(". Removed: {}.", several(self.removed.len(), "path", "paths"));
        if self.change.is_some() {
            match &self.before {
                Some(before) if before.snapshot != state => line += &format!(" It was at {} before.", before.snapshot),
                Some(_) => {}
                None => line += " It was at no state before: its first export had not ended.",
            }
            if self.before.as_ref().is_none_or(|before| before.change.is_none()) {
                line += &format!(" From here on the folder is in the change: `skep export` in it, with nothing more, writes what the change has by then. The project without the change goes into a new folder: `{}`.", self.typed.exports_anew(tree, ""));
            }
            return line;
        }
        match &self.before {
            Some(before) if before.snapshot != state => line += &format!(" It was at {} before; to go back: `{}` in this folder.", before.snapshot, self.typed.exports_here(&before.snapshot)),
            None if !first => line += " It was at no state before: its first export had not ended.",
            _ => {}
        }
        line
    }

    /// Names what the change brings in and takes out, as a clause; `None` where there is none
    /// of either.
    fn paths_named(&self) -> Option<String> {
        let those = |what: &str, paths: &[String]| (!paths.is_empty()).then(|| format!("{what} {}", paths.iter().map(|path| shown(path.as_bytes())).collect::<Vec<_>>().join(", ")));
        let each: Vec<String> = those("brings in", &self.paths.0).into_iter().chain(those("takes out", &self.paths.1)).collect();
        (!each.is_empty()).then(|| each.join(" and "))
    }

    /// Says what the change brings in and takes out.
    fn paths_line(&self) -> Option<String> {
        self.paths_named().map(|all| format!("The change {all}: so it is in this folder, and not in the project."))
    }

    /// Says in a folder of a change that the project has come to a later state, where
    /// `notice` says so and nothing else is said of the one that the change is over.
    fn later_line(&self, notice: &Notice, all: &[Notice]) -> Option<String> {
        let (Some(change), Notice::NotCurrent { current: Some(current) }) = (&self.change, notice) else { return None };
        let state = self.snapshot.as_ref().map_or("", |state| state.snapshot.as_str());
        let is_older = !all.iter().any(|notice| matches!(notice, Notice::NeverCurrent | Notice::TakenBack { .. }));
        let one = |(path, now): &(String, Option<String>)| match now {
            None => format!("{} (not there)", shown(path.as_bytes())),
            Some(now) if now != path => format!("{} ({} there)", shown(path.as_bytes()), shown(now.as_bytes())),
            Some(_) => shown(path.as_bytes()),
        };
        let others = match &self.behind {
            Some(Ok(others)) if others.is_empty() => " Each file that the change edits is the same there.".to_string(),
            Some(Ok(others)) => format!(" Of the files that the change edits these are another there: {}.", others.iter().map(one).collect::<Vec<_>>().join(", ")),
            Some(Err(why)) => format!(" Which files of the change are another there was not read ({why})."),
            None => String::new(),
        };
        let line = self.typed.moves(&change.address, self.tree.as_deref().unwrap_or("<tree>"));
        let is_named_so = |(path, now): &(String, Option<String>)| now.as_ref() == Some(path);
        let moves = if let Some(all) = self.paths_named() { format!("This build cannot move the change there yet, since it {all}: `{line}` says so, and writes nothing.") } else if matches!(&self.behind, Some(Ok(others)) if !others.iter().all(is_named_so)) { format!("This build cannot move the change there, since a file of it is not there or has another name: `{line}` says so, and writes nothing.") } else { format!("`{line}` moves the change there.") };
        let (which, that) = if is_older { ("a later", "the later one") } else { ("another", "that one") };
        Some(format!("The project has {which} state, {current}. The change is made over {state}, so nothing of {that} is in this folder.{others} {moves}"))
    }

    /// Says what the folder is, and what changes the tree
    /// (SOURCE-CLIENT-1262, SOURCE-CLIENT-1334, TREE-RECORD-1802).
    fn what_it_is(&self, look: bool, first: bool, follows: bool) -> Vec<String> {
        const OUTPUT: &str = "The folder is output, for a build or a test to run on: an edit made in it is not kept in skep.";
        if !first {
            return vec![OUTPUT.to_string()];
        }
        let mut lines = vec![OUTPUT.to_string()];
        if look {
            let options = Options { published: true, rule: &Rule::default(), name: None, reference: None, proof: None, allow_dirty: false };
            lines.push(format!("The tree is a look, for reading: no act writes in it. For a tree that is worked in, make a published one of the same files, for everyone to read: `{}`, or of a git commit that holds them, with `--git <revision>`.", self.typed.over_words("<folder>").makes(options, false)));
            lines.push("The tree is private, and this folder is not kept so by skep: whoever may read the folder can read the tree's files here.".to_string());
        } else if follows {
            lines.push("The tree is published, and follows a branch of a git repository: what is committed there comes in by `skep sync`, which this build does not have yet. Until it does, nothing changes the tree.".to_string());
        } else {
            lines.push(format!(
                "The tree is published. It is changed by a change of the project, which is worked on in private: `{}` begins one, `{}` edits a file in it, and `{}` hands it in, public for good once you have said yes. This build puts no change into the tree, and brings no new file into one, so until a later build does the tree stays as it is.",
                self.typed.begins_a_change(),
                self.typed.edits("<path>", Some("<change>")),
                self.typed.hands_in("<change>")
            ));
        }
        lines
    }

    /// Says what the state leaves out, a line for each record that says it
    /// (TREE-RECORD-1615).
    fn left_out_lines(&self, first: bool) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for left in self.left_out.records.iter().filter(|left| !left.arms.is_empty()) {
            // An older record that speaks beside the state's own is named.
            let own = self.snapshot.as_ref().is_none_or(|state| state.snapshot == left.snapshot);
            let whose = if own { "its record".to_string() } else { format!("the record of {}, an earlier state of it,", left.snapshot) };
            lines.push(if first { format!("This state leaves files out, by the rule {whose} states: {}.", rule_of(left)) } else { format!("This state leaves files out, by the rule {whose} states: {}.", parts_of(left).join(", ")) });
        }
        if let Some((snapshot, why)) = &self.left_out.unsaid {
            lines.push(format!("What the state {snapshot} leaves out is not known: {why}."));
        }
        lines
    }

    /// Names each of the files at `paths` that is too long to be edited, with the
    /// act that is left for it (SOURCE-CLIENT-1335).
    pub(super) fn too_large<'p>(&self, paths: impl Iterator<Item = &'p str>) -> Vec<String> {
        let Some(folder) = &self.folder else { return Vec::new() };
        let mut lines = Vec::new();
        for path in paths {
            let at = place(folder, path);
            let size = fs::symlink_metadata(&at).map_or(0, |seen| seen.len());
            if size > MAX_DRAFT_POSITIONS && opens_as_text(&at) {
                lines.push(format!(
                    "{} is {}, past the {} that a verb that edits takes. What is left for it is to edit it here and bring it in by `skep import --replace {}`, which this build of skep does not have yet: until it does, nothing brings it in.",
                    shown(path.as_bytes()),
                    bytes(size),
                    bytes(MAX_DRAFT_POSITIONS),
                    shell_word(path)
                ));
            }
        }
        lines
    }

    /// Returns what changed as rows of text, a path to each, the files set
    /// aside and left first. `from_here` spells a path of the folder's as the
    /// reader would type it (SOURCE-CLIENT-1590).
    pub fn rows(&self, from_here: impl Fn(&str) -> String) -> Vec<String> {
        let path = |path: &str| shown(from_here(path).as_bytes());
        let row = |what: &str, of: &str| format!("{what:<9}  {}", path(of));
        let again: BTreeSet<&String> = self.again.iter().collect();
        let mut rows: Vec<String> = self.kept_files.iter().map(|kept| format!("{:<9}  {}  {}", "set aside", kept.copy.path.as_deref().map_or_else(|| "-".to_string(), path), path(&kept.copy.at))).collect();
        rows.extend(self.left.iter().map(|left| row("left", &left.path)));
        rows.extend(self.stays.iter().map(|stays| row("left", &stays.path)));
        rows.extend(self.not_rendered.iter().map(|file| row("left out", &file.path)));
        rows.extend(self.removed.iter().map(|removed| row("removed", removed)));
        rows.extend(self.written.iter().map(|written| row(if again.contains(written) { "again" } else { "written" }, written)));
        rows
    }

    /// Returns the whole answer as one document, `next` the line that comes
    /// next (SOURCE-CLIENT-1680 to SOURCE-CLIENT-1685).
    ///
    /// Each path is from the folder's root.
    pub fn document(&self, next: Option<&str>) -> Value {
        let left_out: Vec<Value> = self
            .left_out
            .records
            .iter()
            .map(|left| {
                json!({
                    "state": left.snapshot,
                    "rule": rule_of(left),
                    "parts": parts_of(left),
                    "exclude": left.options.exclude.as_ref().map(|patterns| patterns.iter().map(|pattern| text_or_hex(pattern)).collect::<Vec<Value>>()),
                    "per_file_cap": left.options.per_file_cap,
                })
            })
            .collect();
        let not_known = self.left_out.unsaid.as_ref().map(|(snapshot, why)| json!({"state": snapshot, "why": why}));
        let mut document = json!({
            "outcome": self.ending.word(),
            "ending": self.ending.word(),
            "next": next.map(|command| json!({"command": command, "same": self.next == Some(Next::Same)})),
            "tree": self.tree,
            "published": self.published,
            "folder": self.folder.as_ref().map(|folder| text_or_hex(folder.as_os_str().as_encoded_bytes())),
            "snapshot": self.snapshot.as_ref().map(Base::value),
            "before": self.before.as_ref().map(Base::value),
            "written": self.written,
            "removed": self.removed,
            "again": self.again,
            "left": self.left.iter().map(|left| json!({"path": left.path, "unknown": left.unknown, "acts": self.acts_of(left).iter().map(Act::value).collect::<Vec<Value>>()})).collect::<Vec<Value>>(),
            "respelled": self.respelled.iter().map(|(was, is)| json!({"was": was, "is": is})).collect::<Vec<Value>>(),
            "emptied": self.emptied,
            "kept_files": self.kept_files.iter().map(Row::value).collect::<Vec<Value>>(),
            "renamed": self.renamed.iter().map(|pair| json!({"gone": pair.gone, "new": pair.new})).collect::<Vec<Value>>(),
            "left_out": left_out,
            "left_out_not_known": not_known,
            "not_applied": self.not_applied,
            "not_rendered": self.not_rendered.iter().map(|file| json!({"path": file.path, "kinds": file.kinds})).collect::<Vec<Value>>(),
            "refused_paths": self.refused_paths.iter().map(RefusedPath::value).collect::<Vec<Value>>(),
            "said": self.said,
        });
        if !self.stays.is_empty() {
            document["stays"] = self.stays.iter().map(Stays::value).collect();
        }
        if let Some(change) = &self.change {
            document["change"] = json!({"address": change.address, "title": change.title.as_deref().map(text_or_hex)});
            if self.paths_named().is_some() {
                document["change"]["brings_in"] = json!(self.paths.0);
                document["change"]["takes_out"] = json!(self.paths.1);
            }
            if let Some(behind) = &self.behind {
                document["change"]["others_in_the_current_state"] = behind.as_ref().map_or(Value::Null, |others| others.iter().map(|(path, now)| json!({"path": path, "there": now})).collect());
            }
        }
        if let Some(seal) = &self.seal {
            document["seal"] = json!({"address": seal.address});
            if let Some(read) = &seal.read {
                document["seal"] = json!({"address": seal.address, "change": read.edition, "maker": read.maker, "own": read.is_own, "title": text_or_hex(&read.title), "digest": read.digest, "changes": read.changes, "current": read.current});
            }
            document["foretold"] = json!(self.foretold);
        }
        document
    }
}

impl Stays {
    /// Says whose the file is, and why it stays.
    fn line(&self) -> String {
        let Stays { path, change, draft, still } = self;
        let path = shown(path.as_bytes());
        let change = shown(change.as_bytes());
        let held = draft.as_ref().map(|draft| format!(" What the change had of it stands in the private draft {}.", shown(draft.as_bytes()))).unwrap_or_default();
        match still {
            Ok(true) => format!("{path} stays as it stands: it is a file of your own, which the change {change} brings in from this folder. This folder is not in that change, and the project has no such file."),
            Ok(false) => format!("{path} stays as it stands: it was a file of your own before skep entered it for the change {change}, which has it no more. It is your own again, and no export writes it or takes it out.{held}"),
            Err(why) => format!("{path} stays as it stands: it was a file of your own before skep entered it for the change {change}. Whether that change has it still was not read ({why}). The project has no such file."),
        }
    }

    fn value(&self) -> Value {
        json!({"path": self.path, "change": self.change, "draft": self.draft, "is_in_the_change": self.still.as_ref().ok()})
    }
}

impl RefusedPath {
    fn line(&self) -> String {
        let mut line = shown(self.path.as_bytes());
        if let Some(positions) = &self.positions {
            line += &match positions.end - positions.start {
                1 => format!(", at position {}", positions.start),
                _ => format!(", at positions {} to {}", positions.start, positions.end - 1),
            };
        }
        line += &format!(": {}", self.why);
        if let Some(cell) = &self.file {
            line += &format!(". It is {}, blake3 {}: a copy with that hash is the file", bytes(cell.size), hex::encode(&cell.hash));
            if let Some(commit) = &self.commit {
                line += &format!(", and the git commit {commit} holds one");
            }
        }
        line + "."
    }

    fn value(&self) -> Value {
        let mut members = Map::new();
        let mut put = |name: &str, value: Value| drop(members.insert(name.to_string(), value));
        put("path", json!(self.path));
        put("why", json!(self.why));
        if let Some(positions) = &self.positions {
            put("from", json!(positions.start));
            put("to", json!(positions.end - 1));
        }
        if let Some((document, owner)) = &self.withheld {
            put("document", json!(document));
            put("owner", json!(owner));
        }
        if let Some(cell) = &self.file {
            put("blake3", json!(hex::encode(&cell.hash)));
            put("size", json!(cell.size));
            put("commit", json!(self.commit));
        }
        Value::Object(members)
    }
}

fn kinds_of(file: &NotRendered) -> String {
    file.kinds.join(" and ")
}

/// Returns the words of a fact about the state (SOURCE-CLIENT-1303 to
/// SOURCE-CLIENT-1306).
pub(super) fn notice_line(notice: &Notice, tree: &str) -> Option<String> {
    Some(match notice {
        Notice::NotCurrent { current: Some(current) } => format!("This is an older state of {tree}. The current one is {current}."),
        Notice::NotCurrent { current: None } => format!("The tree {tree} has no current state."),
        Notice::NeverCurrent => "This state was never the current one.".to_string(),
        Notice::TakenBack { at } => format!("The tree's owner took this state back{}.", at.map_or_else(String::new, |at| format!(", at position {at}"))),
        Notice::OffTheListing => "This tree's owner has taken it off their list.".to_string(),
        Notice::PinsNothing => return None,
        Notice::StatementsRefused { snapshots } => {
            let named: Vec<String> = snapshots.iter().map(|(snapshot, fault)| format!("{snapshot}, whose statement {fault}")).collect();
            sentence(&format!("what these states are of was not read, and the commit may be one of theirs too: {}", named.join("; ")))
        }
    })
}
