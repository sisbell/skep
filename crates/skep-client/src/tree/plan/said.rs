//! What a plan says to a person: its rows, the lines said before the act, and
//! the one document that holds all of it.
//!
//! They are drawn here once, by functions of the plan alone, so that every
//! face shows the same (SOURCE-CLIENT-1244): a command prints [`Plan::rows`],
//! or [`Plan::document`] for a script, and beside either one sentence,
//! [`Plan::sentence`]. The document carries every member of both
//! (SOURCE-CLIENT-1241, SOURCE-CLIENT-1242).
//!
//! **What stands in which order.** First what a person must know to read the
//! rest: that a commit's ignore file was not gone by, and which commit it is.
//! Then a row a file and a row a path left out, each with its reason. Then
//! what the choice turns on: who can read it, what a public record would tell,
//! what is for good, how the folder stands to its commit, and what is not
//! known.
//!
//! **A name is shown as its text**, or, where it is no text a terminal may
//! carry, with each byte escaped ([`shown`]).

use std::fmt::Write;

use serde_json::{json, Map, Value};

use super::uploads::Room;
use super::Plan;
use crate::hex;
use crate::tree::source::class::{Arm, LeftOut};
use crate::tree::source::folder::{By, Folder, Head, WorkTree};
use crate::tree::source::{shown, Content, Entry, Origin};
use crate::tree::statement as word;

/// Returns `one` where `n` is 1, and else `more`.
fn told<'t>(n: u64, one: &'t str, more: &'t str) -> &'t str {
    if n == 1 { one } else { more }
}

/// Returns `n` of a thing, as `3 files`.
fn several(n: u64, one: &str, more: &str) -> String {
    format!("{n} {}", told(n, one, more))
}

fn files(n: u64) -> String {
    several(n, "file", "files")
}

fn bytes(n: u64) -> String {
    several(n, "byte", "bytes")
}

/// Returns paths, joined for a person.
fn paths<'p>(paths: impl IntoIterator<Item = &'p Vec<u8>>) -> String {
    paths.into_iter().map(|path| shown(path)).collect::<Vec<String>>().join(", ")
}

/// Returns the word a statement counts an arm under.
fn arm_word(arm: Arm) -> &'static str {
    match arm {
        Arm::Path => word::LEFT_OUT_PATH,
        Arm::Kind => word::LEFT_OUT_KIND,
        Arm::Exclude => word::LEFT_OUT_EXCLUDE,
        Arm::Ignore => word::LEFT_OUT_IGNORE,
        Arm::Binary => word::LEFT_OUT_BINARY,
    }
}

impl Plan {
    /// Returns the bytes of the files and targets that come in.
    fn size(&self) -> u64 {
        self.source.entries.iter().map(Entry::size).sum()
    }

    /// Says what the act would do, in one sentence.
    pub fn sentence(&self) -> String {
        let out = self.counts.sum();
        format!(
            "Nothing was written: this import would bring in {}, {}, as a {} tree called {}, and leave out {}.",
            files(self.source.entries.len() as u64),
            bytes(self.size()),
            if self.published { "published" } else { "private" },
            shown(&self.label),
            several(out, "path", "paths")
        )
    }

    /// Returns the lines that stand ahead of everything else.
    fn opening(&self) -> Vec<String> {
        let Origin::Commit(read) = &self.source.origin else { return Vec::new() };
        let mut lines = Vec::new();
        if read.skepignore {
            lines.push("This commit holds a `.skepignore`, and it was not read. `--exclude` takes its patterns.".to_string());
        }
        let under = read.reference.as_ref().map_or_else(String::new, |reference| format!(", under {},", shown(reference)));
        lines.push(format!("Commit {}{under} comes in as git stores it, with nothing of a working tree.", read.commit));
        lines.push(format!("It comes in whole, from the root of the repository at {}.", shown(read.root.as_os_str().as_encoded_bytes())));
        lines
    }

    /// Returns the lines said after the files: what the choice turns on.
    fn closing(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.published {
            lines.push("Published: anyone can read it, and it can never be taken back.".to_string());
            lines.extend(self.public_record());
            lines.push(self.emails());
        } else {
            lines.push(PRIVATE.to_string());
        }
        lines.extend(self.uploaded());
        lines.push(format!("The tree will name {} addresses, and this board keeps each in memory for good.", self.division.addresses()));
        match (&self.editions, &self.told.bound) {
            (Some(editions), _) => lines.push(format!("Its record has {}, in {}.", several(self.words.positions, "position", "positions"), several(editions.len() as u64, "edition", "editions"))),
            (None, Err(why)) => lines.push(format!("How many editions its record takes is not known: {why}.")),
            (None, Ok(_)) => {}
        }
        match &self.source.origin {
            Origin::Commit(_) => {}
            Origin::Folder(folder) => lines.extend(self.folder(folder)),
        }
        lines.extend(self.names());
        lines.push("A first import is all that is planned: whether a tree of yours holds these files already was not looked for.".to_string());
        lines.push("No check for secrets was made: look through the files above for a key or a password.".to_string());
        lines
    }

    /// Says what a published record tells every reader.
    fn public_record(&self) -> Option<String> {
        let out = self.counts.sum();
        let mut tells = Vec::new();
        if !self.exclude.is_empty() {
            tells.push(format!("the patterns you left files out by, {}, and a pattern can itself give a file's name", paths(&self.exclude)));
        }
        if let Origin::Folder(folder) = &self.source.origin {
            tells.push(format!("this folder's name, {}, and a fingerprint of its path", shown(&folder.key.name)));
        }
        if out > 0 {
            tells.push(format!("that {} {} left out, without {}", several(out, "path", "paths"), told(out, "was", "were"), told(out, "its name", "their names")));
        }
        let last = tells.pop()?;
        let mut line = "The record will say, to every reader and for good: ".to_string();
        for tell in &tells {
            let _ = write!(line, "{tell}; ");
        }
        let and = if tells.is_empty() { "" } else { "and " };
        Some(format!("{line}{and}{last}."))
    }

    /// Says how many e-mail addresses would be published.
    fn emails(&self) -> String {
        let n = self.addresses;
        let mut line = format!("{} {} in these files, and will be published as {}.", several(n, "e-mail address", "e-mail addresses"), told(n, "stands", "stand"), told(n, "it stands", "they stand"));
        if self.uploads.files > 0 {
            line += " The files sent by upload were not searched.";
        }
        line
    }

    /// Says what goes by the upload, and what that leaves the account.
    fn uploaded(&self) -> Vec<String> {
        let uploads = &self.uploads;
        let mut lines = Vec::new();
        if let Err(why) = &self.told.uploads {
            lines.push(format!("Whether this board takes uploads is not known: {why}. On one that takes none, the files that go by upload are left out."));
        }
        if uploads.files == 0 {
            return lines;
        }
        let one = uploads.files == 1;
        let account = self.told.account.as_deref().unwrap_or("the account that imports them");
        let left = match uploads.room {
            Room::Left(left) => format!(", which has {} left after {}", bytes(left), if one { "it" } else { "them" }),
            Room::NoLimit => ", which has no limit".to_string(),
            Room::Doubtful(_) | Room::NotAsked => String::new(),
        };
        lines.push(format!(
            "{}, {}, {} by upload. {} kept for as long as this board stands, and counted as long against {account}{left}.",
            files(uploads.files),
            bytes(uploads.sum + uploads.held),
            if one { "goes" } else { "go" },
            if one { "It is" } else { "They are" },
        ));
        if uploads.held > 0 {
            lines.push(format!("Of that, {} {} on this board already, sent and not yet placed, and would not be sent again.", bytes(uploads.held), told(uploads.held, "is", "are")));
        }
        match (&uploads.room, &self.told.deposits) {
            (Room::Doubtful(room), _) => lines.push(format!(
                "They may not fit: {} would be sent, and {account} has {} left. That is the most it can come to, since a file the account's own records name already adds nothing, and which of these are such files is not known.",
                bytes(uploads.sum),
                bytes(*room)
            )),
            (Room::Left(_), _) => lines.push("That is the most it can come to: a file the account's own records name already adds nothing.".to_string()),
            (Room::NotAsked, Err(why)) => lines.push(format!("Whether they fit what the account may use is not known: {why}. {} is the most they can come to.", bytes(uploads.sum))),
            _ => {}
        }
        lines
    }

    /// Says by what a folder was read, and how it stands to its commit.
    fn folder(&self, folder: &Folder) -> Vec<String> {
        let mut lines = Vec::new();
        match &folder.by {
            By::ItsFiles => lines.push(format!("{} is in no git repository, and was read by the `.gitignore` and `.skepignore` files in it.", shown(folder.real.as_os_str().as_encoded_bytes()))),
            By::ItsFilesIgnored(line) => lines.push(format!(
                "Git ignores {}, by {}:{}: {}, so it was read as a folder in no repository, by the `.gitignore` and `.skepignore` files in it.",
                shown(folder.real.as_os_str().as_encoded_bytes()),
                shown(&line.file),
                line.line,
                shown(&line.pattern)
            )),
            By::Git(tree) => lines.extend(self.work_tree(folder, tree)),
        }
        for nested in &folder.nested {
            lines.push(format!("{} is a git repository of its own: its files come in by the ignore files in it, and what its `info/exclude` leaves out was not read.", shown(nested)));
        }
        if !folder.taken_back.is_empty() {
            lines.push(format!("Taken back in by a `!` line of a `.skepignore`: {}.", paths(&folder.taken_back)));
        }
        for unreached in &folder.unreached {
            lines.push(format!(
                "{}:{}: {} takes back nothing beneath {}, which is left out whole.",
                shown(&unreached.line.file),
                unreached.line.line,
                shown(&unreached.line.pattern),
                shown(&unreached.beneath)
            ));
        }
        lines
    }

    /// Says how a folder of a working tree stands to the commit HEAD names.
    fn work_tree(&self, folder: &Folder, tree: &WorkTree) -> Vec<String> {
        let mut lines = Vec::new();
        if !tree.prefix.is_empty() {
            lines.push(format!("{} is a part of the git repository at {}: only what stands in it comes in.", shown(folder.real.as_os_str().as_encoded_bytes()), shown(tree.root.as_os_str().as_encoded_bytes())));
        }
        match &tree.head {
            None => lines.push("There is no commit yet in this repository.".to_string()),
            Some(head) => lines.extend(against(head, self.published)),
        }
        if !tree.absent.is_empty() {
            lines.push(format!("Tracked by git and not in this folder: {}.", paths(&tree.absent)));
        }
        if !tree.sparse.is_empty() {
            lines.push(format!("Tracked by git and not checked out here, by a sparse checkout: {}.", paths(&tree.sparse)));
        }
        lines
    }

    /// Says what of the names and the options a person may not expect.
    fn names(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Origin::Folder(folder) = &self.source.origin {
            if std::str::from_utf8(&folder.key.name).is_err() {
                lines.push(format!("This folder's name is not UTF-8, and the record holds it in hexadecimal: {}.", hex::encode(&folder.key.name)));
            }
        }
        if !self.not_nfc.is_empty() {
            let names: Vec<String> = self.not_nfc.iter().map(|name| format!("{} ({})", shown(name.as_bytes()), name.escape_default())).collect();
            lines.push(format!("Not in Unicode's NFC form, so that a name typed the same may not find it: {}.", names.join(", ")));
        }
        for path in &self.per_byte_unmet {
            lines.push(format!("`--per-byte` names {}, and no such file comes in. The record will hold that name all the same.", shown(path)));
        }
        lines
    }

    /// Returns the lines said before the act, in their order.
    pub fn said(&self) -> Vec<String> {
        let mut lines = self.opening();
        lines.extend(self.closing());
        lines
    }

    /// Returns the plan as rows, each one line of text.
    ///
    /// A file's row gives how it goes, its mode, its bytes and its path; a row
    /// of what is left out gives the arm, the path, a folder's with a slash
    /// after it, and the reason.
    pub fn rows(&self) -> Vec<String> {
        let mut rows = self.opening();
        rows.extend(self.source.entries.iter().map(|entry| {
            let (how, target) = match &entry.content {
                Content::File { upload: false, .. } => ("text", String::new()),
                Content::File { upload: true, .. } => ("upload", String::new()),
                Content::Symlink { target } => ("symlink", format!(" -> {}", shown(target))),
            };
            format!("{how:<8}  {:06o}  {:>12}  {}{target}", entry.mode(), entry.size(), shown(entry.path.as_bytes()))
        }));
        rows.extend(self.source.left_out.iter().map(|left| {
            let arm = left.why.arm().map_or("-", arm_word);
            format!("left out  {arm:<7}  {}{}  {}", shown(&left.path), if left.folder { "/" } else { "" }, left.why)
        }));
        rows.extend(self.closing());
        rows
    }

    /// Returns the whole plan as one JSON document.
    pub fn document(&self) -> Value {
        let uploads = &self.uploads;
        let (room, left) = match uploads.room {
            Room::NotAsked => ("not_asked", None),
            Room::NoLimit => ("no_limit", None),
            Room::Left(left) => ("fits", Some(left)),
            Room::Doubtful(room) => ("may_not_fit", Some(room)),
        };
        let mut not_asked = Map::new();
        for (what, why) in [("uploads", self.told.uploads.as_ref().err()), ("editions", self.told.bound.as_ref().err()), ("room", self.told.deposits.as_ref().err())] {
            if let Some(why) = why {
                not_asked.insert(what.to_string(), json!(why));
            }
        }
        let mut document = json!({
            "sentence": self.sentence(),
            "said": self.said(),
            // The writer's own text, which is an object of JSON's.
            "statement": serde_json::from_str(&self.statement).unwrap_or(Value::Null),
            "files": self.source.entries.iter().map(entry).collect::<Vec<Value>>(),
            "left_out_paths": self.source.left_out.iter().map(left_out).collect::<Vec<Value>>(),
            "bytes": self.size(),
            "addresses": self.division.addresses(),
            "positions": self.words.positions,
            "editions": self.editions.as_ref().map(Vec::len),
            "e_mail_addresses": self.addresses,
            "uploads": {"files": uploads.files, "bytes": uploads.sum, "held": uploads.held, "room": room, "left": left},
            "account": self.told.account,
            "not_asked": not_asked,
        });
        if let Value::Object(members) = &mut document {
            put(members, "label", &self.label);
            if let Some(git) = self.git() {
                members.insert("git".to_string(), git);
            }
        }
        document
    }

    /// Returns what the plan says of git, where git answered.
    fn git(&self) -> Option<Value> {
        let names = |paths: &[Vec<u8>]| paths.iter().map(|path| named(path)).collect::<Vec<Value>>();
        let mut git = Map::new();
        match &self.source.origin {
            Origin::Commit(read) => {
                put(&mut git, "root", read.root.as_os_str().as_encoded_bytes());
                git.insert(word::COMMIT.to_string(), json!(read.commit));
                if let Some(reference) = &read.reference {
                    put(&mut git, word::REF, reference);
                }
            }
            Origin::Folder(Folder { by: By::Git(tree), .. }) => {
                put(&mut git, "root", tree.root.as_os_str().as_encoded_bytes());
                put(&mut git, "folder", &tree.prefix);
                git.insert("absent".to_string(), json!(names(&tree.absent)));
                git.insert("not_checked_out".to_string(), json!(names(&tree.sparse)));
                if let Some(head) = &tree.head {
                    git.insert(word::COMMIT.to_string(), json!(head.commit));
                    if let Some(reference) = &head.reference {
                        put(&mut git, word::REF, reference);
                    }
                    git.insert("changed".to_string(), json!(names(&head.changed)));
                    git.insert("converted".to_string(), json!(names(&head.converted)));
                    git.insert("hidden".to_string(), json!(names(&head.hidden)));
                    git.insert("new_files".to_string(), json!(head.new_files));
                    git.insert("new".to_string(), json!(names(&head.new)));
                }
            }
            Origin::Folder(_) => return None,
        }
        Some(Value::Object(git))
    }
}

/// The line of a private import.
const PRIVATE: &str = "A private look, for reading and not for work: you, your agents, the accounts above and beneath yours, anyone you ever \
     grant it and whoever runs this board can read it. What it brings in stays on this board for good. It keeps no history: an older state \
     shows what its files hold now. A dry run shows first what would come in.";

/// Says how the files stand to the commit HEAD names.
fn against(head: &Head, published: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let changed = head.changed.len() as u64;
    let mut line = format!("{} {} from commit {}.", files(changed), told(changed, "differs", "differ"), head.commit);
    if head.new_files > 0 {
        let _ = write!(line, " Not in it at all, {}: {}.", files(head.new_files), paths(&head.new));
    }
    lines.push(line);
    let converted = head.converted.len() as u64;
    if converted > 0 {
        lines.push(format!(
            "{converted} of them {} only because git converted {} at checkout. The converted bytes would {}; `--git` brings in the commit as git stores it.",
            told(converted, "differs", "differ"),
            told(converted, "it", "them"),
            if published { "be published" } else { "come in" }
        ));
    }
    if !head.hidden.is_empty() {
        lines.push(format!("Edited here, and git was told not to show it: {}.", paths(&head.hidden)));
    }
    for (path, said) in &head.unfiltered {
        lines.push(format!("Git's own filter failed on {}, so whether it differs by a conversion alone is not known: {}", shown(path), said.trim()));
    }
    lines
}

/// Puts bytes of the source's under `name`, or, where they are no UTF-8, in
/// hexadecimal under that name's twin (TREE-1148).
fn put(members: &mut Map<String, Value>, name: &str, value: &[u8]) {
    match std::str::from_utf8(value) {
        Ok(text) => members.insert(name.to_string(), json!(text)),
        Err(_) => members.insert(format!("{name}{}", word::HEX), json!(hex::encode(value))),
    };
}

/// Returns a path in a list: its text, or an object of its twin.
fn named(path: &[u8]) -> Value {
    match std::str::from_utf8(path) {
        Ok(text) => json!(text),
        Err(_) => {
            let mut twin = Map::new();
            put(&mut twin, "path", path);
            Value::Object(twin)
        }
    }
}

/// Returns a file's row of the document.
fn entry(entry: &Entry) -> Value {
    let mut members = Map::new();
    members.insert("path".to_string(), json!(entry.path));
    members.insert("mode".to_string(), json!(format!("{:06o}", entry.mode())));
    members.insert("bytes".to_string(), json!(entry.size()));
    members.insert("id".to_string(), json!(entry.id));
    match &entry.content {
        Content::File { upload, .. } => {
            members.insert("upload".to_string(), json!(upload));
        }
        Content::Symlink { target } => put(&mut members, "target", target),
    }
    Value::Object(members)
}

/// Returns the row of a path left out.
fn left_out(left: &LeftOut) -> Value {
    let mut members = Map::new();
    put(&mut members, "path", &left.path);
    members.insert("folder".to_string(), json!(left.folder));
    members.insert("arm".to_string(), json!(left.why.arm().map(arm_word)));
    members.insert("why".to_string(), json!(left.why.to_string()));
    Value::Object(members)
}
