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
//! rest: which commit it is, and by which lists it was read. Then a row a file
//! and a row a path left out, each with its reason. Then what the choice turns
//! on: which board it writes to and as whom, who can read it, what a public
//! record would tell, what stands there already, what a stop would leave, what
//! is for good, how the folder stands to its commit, and what is not known.
//!
//! **What the check for secrets found** stands last, at every plan: each match
//! a line of its own, by its place and its kind (SOURCE-CLIENT-1250), with what
//! it could not judge and what it did not look into; and where nothing was
//! found, the kinds that were looked for.
//!
//! **What a person would not guess is named, once, and a folder of nothing else
//! as one**: each edit, each file that no commit holds, each pointer that
//! stands in a file's place. A file that a `!` line brings back is named by
//! itself all the same, since its owner asked for it by name
//! (TREE-RECORD-1046).
//!
//! **Where a key file of this machine's lies is said on the screen alone**
//! ([`Plan::rows`], [`Plan::before_the_act`]): no document gives it
//! (CLIENT-1022).
//!
//! **A name is shown as its text**, or, where it is no text a terminal may
//! carry, with each byte escaped ([`shown`]); and a secret that stands in a
//! name is struck out of all that is said here, its rows and its document
//! among them (`Struck`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::statement::{arm_word, commit_of};
use super::uploads::Room;
use super::{MetAt, Plan, THE_PATH, THE_TARGET};
use crate::hex;
use crate::leak_gate::{judged_by, lines_read, look_at_name, none_found, LetPass, Match, Out, Own, Place, Stopped, ToAllow, Unjudged, Unlooked, LIST, UNSPELLED, VERSION};
use crate::media::upload::Upload;
use crate::share::Grantee;
use crate::sheet::shell_word;
use crate::tree::home::{Came, Listed, Moment};
use crate::tree::read::Reached;
use crate::tree::source::class::{IgnoredBy, LeftOut, Why};
use crate::tree::source::folder::{named_whole, By, Folder, Head, WorkTree};
use crate::tree::source::{shown, Content, Entry, Origin};
use crate::tree::statement as word;

/// Returns `one` where `n` is 1, and else `more`.
pub(super) fn told<'t>(n: u64, one: &'t str, more: &'t str) -> &'t str {
    if n == 1 { one } else { more }
}

/// Returns `n` of a thing, as `3 files`.
pub(super) fn several(n: u64, one: &str, more: &str) -> String {
    format!("{n} {}", told(n, one, more))
}

pub(in crate::tree) fn files(n: u64) -> String {
    several(n, "file", "files")
}

/// Returns a number of bytes, as `3 bytes`.
pub(in crate::tree) fn bytes(n: u64) -> String {
    several(n, "byte", "bytes")
}

/// Returns how long something lasted, as `3 minutes and 1 second`.
pub(in crate::tree) fn lasted(time: Duration) -> String {
    let seconds = |n| several(n, "second", "seconds");
    match (time.as_secs() / 60, time.as_secs() % 60) {
        (0, rest) => seconds(rest),
        (minutes, 0) => several(minutes, "minute", "minutes"),
        (minutes, rest) => format!("{} and {}", several(minutes, "minute", "minutes"), seconds(rest)),
    }
}

/// Returns paths, joined for a person.
fn paths<'p>(paths: impl IntoIterator<Item = &'p Vec<u8>>) -> String {
    paths.into_iter().map(|path| shown(path)).collect::<Vec<String>>().join(", ")
}

impl Plan {
    /// Returns the bytes of the files and targets that come in.
    fn size(&self) -> u64 {
        self.source.entries.iter().map(Entry::size).sum()
    }

    /// Returns how many paths are left out, skep's own folders in no count.
    fn out(&self) -> u64 {
        self.source.left_out.iter().filter(|left| left.why.arm().is_some()).count() as u64
    }

    /// Says what the act would do, in one sentence.
    pub fn sentence(&self) -> String {
        self.struck().over(&format!("Nothing was written: this import would {}.", self.brings(["bring in", "leave out"])))
    }

    /// Returns what strikes out each secret that a name of this plan holds,
    /// that of a path which is left out among them.
    pub(in crate::tree) fn struck(&self) -> Struck {
        self.hidden.clone()
    }

    /// Returns whether the check for secrets stops the act that this plan is
    /// of: a published import at a match, and at anything it could not judge.
    /// A private one it never stops (PUB-2841).
    ///
    /// At a continue a match in words that are public already stops nothing: to stop
    /// there would save nothing (PUB-2851).
    pub fn stops(&self) -> bool {
        let still_to_go = |place: Option<&Place>| place.is_none_or(|place| !self.is_public(place));
        self.published && (self.rest_stops || self.matches.iter().any(|one| still_to_go(Some(&one.place))) || self.not_judged.iter().any(|one| still_to_go(one.place())))
    }

    /// Says what the check for secrets found and what it could not judge, a
    /// line each, with what can be done; nothing where there is neither.
    ///
    /// What a line of the owner's lets pass is said here too, apart from the
    /// rest (PUB-2951).
    pub fn found(&self) -> Vec<String> {
        let mut lines = self.passes();
        lines.extend(self.met());
        lines
    }

    /// Says what a line of the owner's lets pass.
    fn passes(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.let_pass.is_empty() {
            lines.push(if self.published { WOULD_GO_OUT } else { STAYS_PRIVATE }.to_string());
            lines.extend(self.let_pass.iter().map(|one| format!("  {one}")));
        }
        lines
    }

    /// Says what was found that no line lets pass, and what could not be judged.
    pub(in crate::tree) fn met(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.matches.is_empty() && self.not_judged.is_empty() {
            return lines;
        }
        lines.push(match self.matches.len() as u64 {
            0 => "The check for secrets could not judge all of what would come in:".to_string(),
            n => format!("The check for secrets found {} in what would come in:", several(n, "secret", "secrets")),
        });
        let out = |place: Option<&Place>| if place.is_some_and(|place| self.is_public(place)) { ", which is public already" } else { "" };
        lines.extend(self.matches.iter().map(|one| format!("  {one}{}", out(Some(&one.place)))));
        lines.extend(self.not_judged.iter().map(|one| format!("  not judged: {one}{}", out(one.place()))));
        lines.push(sentence(&judged_by()));
        lines.extend(self.lines.told().map(|told| sentence(&told)));
        if self.published {
            let (what, gone) = match (self.stops(), self.met_at) {
                (true, MetAt::ThePlan) if self.out == 0 => ("A published import is stopped by this, and nothing of it is published.", "that it has not gone out"),
                (true, MetAt::ThePlan) => ("The import is stopped by this, and this run publishes nothing more of it.", "which of it is public already"),
                (true, MetAt::TheDraft) => ("The import is stopped by this before any word of it was public. What was gathered stays in the private draft for good, this with it.", "that it has not gone out, and stays in a private draft"),
                (true, MetAt::ThePublicWords) => ("The import is stopped by this where it stands, and this run publishes nothing more of it.", "which of it is public already"),
                (false, _) => ("All of it stands in words that are public already, so it stops nothing: to stop there would save nothing.", "that it is public already"),
            };
            lines.push(what.to_string());
            lines.push(format!("An agent first reports this to the person who answers for it: each kind and place above and nothing else of the secret, and {gone}. What is done next is that person's to say."));
        } else {
            lines.push("A private import is told this and goes on: what it brings in stays on this board for good, for whoever can read the tree.".to_string());
            lines.push("An agent first reports this to the person who answers for it: each kind and place above and nothing else of the secret, and that the import is a private one. What is done next is that person's to say.".to_string());
        }
        let stopped = Stopped { matches: self.matches.clone(), unjudged: self.not_judged.clone(), unlooked: Vec::new(), let_pass: Vec::new(), lines: self.lines.clone(), out: Out::Nothing, only_merged: false };
        lines.extend(stopped.acts_on_files(self.takes_out(), &|place| self.to_allow(place)).iter().enumerate().map(|(n, act)| format!("  {}. {act}", n + 1)));
        lines
    }

    /// Says how a secret is taken out of what comes in. Of a commit that the public
    /// record will name, leaving the file out is not enough: the commit holds it
    /// still, and its id says so to everyone (TREE-RECORD-1680).
    fn takes_out(&self) -> &'static str {
        if self.publishes_a_commit() && !self.stops() {
            "where nothing makes it useless, publish the project's next state without it: what is public now stays readable for good"
        } else if self.publishes_a_commit() {
            "take the secret out by a new commit, and import that commit: the record names the commit it is made of, so to leave the file out with `--exclude` still tells every reader which commit holds it. Do this after it is useless, since the older commits hold it still"
        } else {
            "take the secret out of the files, or leave the file out with `--exclude`; a commit that held it holds it still, so do this after it is useless"
        }
    }

    /// Returns how `skep allow` finds what stands at `place`, by a line to be typed
    /// anywhere on this machine: the file by its whole path, or by its path
    /// in the commit from the repository's root; and all that was read where the
    /// path is not spelled as it stands, or where the match stands in a path or in
    /// what a symlink points to. By none for any other name, or for what lies over two
    /// files, since it looks through no thing that holds either; and by a line to
    /// complete where a name in this one is a secret.
    fn to_allow(&self, place: &Place) -> ToAllow {
        match place {
            Place::Thing(what) if what.starts_with(THE_PATH) || what.starts_with(THE_TARGET) => {}
            Place::Thing(_) | Place::Between { .. } => return ToAllow::Nowhere,
            _ => {}
        }
        self.line_to_allow(place).map_or(ToAllow::Unnamed, ToAllow::Line)
    }

    fn line_to_allow(&self, place: &Place) -> Option<String> {
        let (path, spelled) = match place {
            // The file that stands here by now holds it no more.
            Place::File { path, .. } if self.since.as_ref().is_some_and(|since| since.changed.iter().any(|(changed, _)| changed == path)) => return None,
            Place::File { path, .. } => (path.as_str(), !path.ends_with(UNSPELLED) && !path.contains('\\')),
            Place::Thing(_) => ("", false),
            _ => return None,
        };
        // The owner's key is in this store only where this account's owner it is.
        let own = self.lines.owner.as_ref().map(ToString::to_string).as_ref() == self.told.account.as_ref().ok();
        let line = match &self.source.origin {
            Origin::Folder(folder) => {
                let at = if spelled { folder.real.join(path) } else { folder.real.clone() };
                self.typed.allows(at.to_str()?, None, own)
            }
            Origin::Commit(read) => {
                let path = if spelled { format!("{}{path}", if path.starts_with('-') { "./" } else { "" }) } else { ".".to_string() };
                format!("cd {} && {}", shell_word(read.root.to_str()?), self.typed.allows(&path, Some(&read.commit), own))
            }
        };
        (self.struck().over(&line) == line).then_some(line)
    }

    /// Says all that the check for secrets has to say of the plan.
    pub(super) fn secrets(&self) -> Vec<String> {
        let mut lines = self.found();
        if lines.is_empty() {
            lines.push(sentence(&none_found()));
            if self.published {
                lines.push("That is no promise for the act: the files, and what is looked for, can change before it.".to_string());
            }
        }
        let packed: Vec<&str> = self.not_looked_into.iter().filter_map(|one| if let Unlooked::Packed(path) = one { Some(path.as_str()) } else { None }).collect();
        if !packed.is_empty() {
            lines.push(format!("Not looked into, since {} not text: {}. {} bytes were looked through as they stand, and nothing that is packed in {} was.", told(packed.len() as u64, "it is", "they are"), packed.join(", "), told(packed.len() as u64, "Its", "Their"), told(packed.len() as u64, "it", "them")));
        }
        lines
    }

    /// Says what comes in, as what, and how much does not.
    fn brings(&self, [brings, leaves]: [&str; 2]) -> String {
        format!(
            "{brings} {}, {}, as a {} tree called {}, and {leaves} {}",
            files(self.source.entries.len() as u64),
            bytes(self.size()),
            if self.published { "published" } else { "private" },
            shown(&self.label),
            several(self.out(), "path", "paths")
        )
    }

    /// Returns what is said at an act, before its first write, on a person's
    /// own screen.
    pub fn before_the_act(&self) -> Vec<String> {
        self.ahead_of_the_act().into_iter().chain(self.struck().over_all(self.where_keys_lie())).collect()
    }

    /// Returns the same as a document has it, which gives no key file's path:
    /// the files are counted (SOURCE-CLIENT-1529), and each path left out is
    /// named.
    pub(in crate::tree) fn ahead_of_the_act(&self) -> Vec<String> {
        let mut lines = vec![match &self.since {
            None => format!("This import {}.", self.brings(["brings in", "leaves out"])),
            Some(_) if self.published => format!("This import goes on: its project, called {}, will have {}, {}, as they were when it began.", shown(&self.label), files(self.source.entries.len() as u64), bytes(self.size())),
            Some(_) => format!("This import goes on: its look, called {}, has {}, {}, as they were when it began.", shown(&self.label), files(self.source.entries.len() as u64), bytes(self.size())),
        }];
        if self.publishes_a_commit() {
            // Each file by itself, and the lines of the choice behind them, next to
            // the yes: a terminal shows the end of what was printed.
            lines.extend(self.files());
        } else {
            lines.extend(self.opening());
        }
        lines.extend(self.left_out());
        lines.extend(self.closing());
        self.struck().over_all(lines)
    }

    /// Returns a row for each file and each symlink that comes in; at the continue of
    /// a published import, for each whose words are still to go.
    fn files(&self) -> impl Iterator<Item = String> + '_ {
        self.still_to_go().map(|entry| {
            let (how, target) = match &entry.content {
                Content::File { upload: false, .. } => ("text", String::new()),
                Content::File { upload: true, .. } => ("upload", String::new()),
                Content::Symlink { target } => ("symlink", format!(" -> {}", shown(target))),
            };
            format!("{how:<8}  {:06o}  {:>12}  {}{target}{}", entry.mode(), entry.size(), shown(entry.path.as_bytes()), self.beside_the_row(entry))
        })
    }

    /// Says where each key file lies that could not be read, for the person's
    /// own screen.
    pub(in crate::tree) fn where_keys_lie(&self) -> Vec<String> {
        let paths = self.not_judged.iter().filter_map(|one| if let Unjudged::Key(key) = one { Some(&key.path) } else { None });
        paths.filter(|path| !path.as_os_str().is_empty()).map(|path| format!("What could not be read of this machine's keys is at {}.", shown(path.as_os_str().as_encoded_bytes()))).collect()
    }

    /// Returns a row for each path left out.
    fn left_out(&self) -> impl Iterator<Item = String> + '_ {
        // What a published import left out was told before its first yes.
        self.source.left_out.iter().filter(|_| self.goes_on_with.is_none()).map(|left| {
            let arm = left.why.arm().map_or("-", arm_word);
            format!("left out  {arm:<7}  {}{}  {}", shown(&left.path), if left.folder { "/" } else { "" }, left.why)
        })
    }

    /// Returns the lines that stand ahead of everything else.
    pub(super) fn opening(&self) -> Vec<String> {
        let Origin::Commit(read) = &self.source.origin else { return Vec::new() };
        let under = read.reference.as_ref().map_or_else(String::new, |reference| format!(", under {},", shown(reference)));
        let mut lines = vec![
            format!("Commit {}{under} comes in as git stores it, with nothing of a working tree.", read.commit),
            format!("It comes in whole, from the root of the repository at {}.", shown(read.root.as_os_str().as_encoded_bytes())),
        ];
        let by = if read.skepignore { "It was read by the `.skepignore` files that it holds" } else { "It holds no `.skepignore`" };
        let gitignore = if read.gitignore { "its `.gitignore` files and " } else { "" };
        lines.push(format!("{by}; {gitignore}git's other lists leave nothing out of a commit, which holds what git was told to keep."));
        lines
    }

    /// Returns the lines said after the files: what the choice turns on.
    fn closing(&self) -> Vec<String> {
        if let Some(choice) = self.choice() {
            return choice;
        }
        let mut lines = Vec::new();
        lines.extend(self.writes_to());
        if self.published {
            lines.push("Published: anyone can read it, and it can never be taken back.".to_string());
            lines.extend(self.public_record());
            lines.extend(self.followed());
            lines.push(self.emails());
        } else {
            lines.push(self.private());
            lines.push(TO_SHOW_IT.to_string());
            lines.extend(self.readers());
            lines.push(self.where_it_stops());
        }
        if self.since.is_none() {
            lines.extend(self.trees());
        }
        lines.extend(self.uploaded());
        lines.extend(self.unfinished());
        match (&self.editions, &self.told.bound) {
            // No edition is made of a look's record (TREE-RECORD-1752).
            _ if !self.published => lines.push(format!("Its record is one private draft, of {}.", several(self.words.positions, "position", "positions"))),
            (Some(editions), _) => lines.push(format!("Its record has {}, in {}.", several(self.words.positions, "position", "positions"), several(editions.len() as u64, "edition", "editions"))),
            (None, Err(why)) => lines.push(format!("How many editions its record takes is not known: {why}.")),
            (None, Ok(_)) => {}
        }
        match (&self.since, &self.source.origin) {
            // What the folder is by now is no word on what the look holds.
            (Some(since), _) => lines.extend(since.beside_it()),
            (None, origin) => {
                if let Origin::Folder(folder) = origin {
                    lines.extend(self.folder(folder));
                }
                lines.extend(self.stands_for());
                lines.extend(self.names());
            }
        }
        lines.extend(self.secrets());
        lines
    }

    /// Returns the line of a private import: who reads it, and what it is.
    fn private(&self) -> String {
        format!(
            "A private look, for reading and not for work: {} can read it. Everyone else can see how many documents it makes and that they are yours, and nothing of their words. \
             What it brings in stays on this board for good. It keeps no history. A dry run shows first what would come in.",
            who_reads(self.told.trusts_its_machine.as_ref().ok().copied())
        )
    }

    /// Says what a private import that stops leaves, while it can still be left
    /// undone, and what the going on with it asks.
    fn where_it_stops(&self) -> String {
        let folder = matches!(self.source.origin, Origin::Folder(_));
        format!(
            "If it stops after its first write, a private tree with no state stays on this board, with what came in until then: `{}` goes on with it, {}, and `{}` gives it up.",
            self.typed.goes_on(),
            goes_on_with(folder, self.of_commit.as_deref()),
            self.typed.gives_up()
        )
    }

    /// Says which board the act writes to, and as whom (TREE-RECORD-1686).
    pub(super) fn writes_to(&self) -> Option<String> {
        let origin = shown(self.ground.board.as_ref()?.origin.as_bytes());
        Some(match &self.told.account {
            Ok(account) => format!("This writes to {origin}, as {account}."),
            Err(why) => format!("This writes to {origin}. As which account is not known: {why}."),
        })
    }

    /// Says who reads each document of the account, those yet to be made
    /// among them (TREE-RECORD-1758).
    fn readers(&self) -> Option<String> {
        match &self.ground.readers {
            Err(why) => Some(format!("Who holds a grant of the whole account, and so can read the look from its first word, is not known: {why}.")),
            Ok(readers) if readers.is_empty() => None,
            Ok(readers) => {
                let mut named = readers.iter().map(reader).collect::<Vec<String>>().join(", ");
                // A sentence opens with a capital, an address with a digit.
                if let Some(first) = named.get_mut(..1) {
                    first.make_ascii_uppercase();
                }
                Some(format!("{named} {} a grant of this whole account and can read the look from its first word.", told(readers.len() as u64, "holds", "hold")))
            }
        }
    }

    /// Says what trees stand that the act turns on.
    fn trees(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(look) = &self.ground.older_look {
            let account = self.told.account.as_deref().unwrap_or("the account it is of");
            lines.push(format!("Your look{}, {}, stays on this board for good and counts against {account}.", of_day(look.started), look.tree.address));
        }
        match &self.ground.trees {
            Err(why) => lines.push(format!("Whether a tree of yours holds these files already is not known: {why}.")),
            Ok(trees) => lines.extend(trees.iter().filter_map(|tree| self.stands(tree))),
        }
        for (tree, wrong) in &self.ground.unread {
            let label = tree.label.as_deref().map_or_else(|| "with no name".to_string(), |label| format!("called {}", shown(label)));
            lines.push(format!("A tree of yours {label}, {}{}, has a record that does not read, so it may be of these files too: {wrong}.", tree.tree.address, at_time_of(tree.started, "made")));
        }
        lines
    }

    /// Says what `tree` is to the act.
    fn stands(&self, tree: &Listed) -> Option<String> {
        let address = &tree.tree.address;
        match &tree.came {
            Came::Short(Reached::Tree) => Some(format!(
                "A tree of yours with no name, {address}, was made{}, and its import stopped before it was named after its files, so it may be one of these. What came in until then is not known from here, and no import goes on with it. To give it up: `{}`.",
                at_time(tree.started),
                self.typed.gives_up_tree(address)
            )),
            Came::Finished { .. } if tree.tree.published => {
                let commit = commit_of(&self.source.origin)?;
                let label = tree.label.as_deref().map_or_else(|| address.clone(), shown);
                Some(format!("{label} already holds commit {} of this repository. To bring it up to date: `skep sync {address}`, which this build does not have yet.", commit.id))
            }
            _ => None,
        }
    }

    /// Says of each unfinished upload of the account, with the day it lapses
    /// (TREE-RECORD-1668).
    pub(super) fn unfinished(&self) -> Vec<String> {
        let open = match &self.told.deposits {
            Ok(deposits) => &deposits.uploads,
            Err(why) => return vec![format!("Whether unfinished uploads stand in this account is not known: {why}.")],
        };
        if open.is_empty() {
            return Vec::new();
        }
        let n = open.len() as u64;
        let mut lines = vec![format!("{} {} in this account:", several(n, "unfinished upload", "unfinished uploads"), told(n, "stands", "stand"))];
        lines.extend(open.iter().map(unfinished));
        lines
    }

    /// Says what a published record tells every reader.
    fn public_record(&self) -> Option<String> {
        let mut tells = Vec::new();
        if !self.exclude.is_empty() {
            tells.push(format!("the patterns you left files out by, {}, and a pattern can itself give a file's name", paths(&self.exclude)));
        }
        if let Origin::Folder(folder) = &self.source.origin {
            tells.push(format!("this folder's name, {}, and a fingerprint of its path", shown(&folder.key.name)));
        }
        if let Some(commit) = commit_of(&self.source.origin) {
            let mut named = vec![format!("the commit, {}", commit.id)];
            named.extend(commit.reference.map(|reference| format!("its branch, {}", shown(reference))));
            named.extend(commit.git_version.map(|version| format!("git's version, {version}")));
            let last = if named.len() > 1 { named.pop() } else { None };
            tells.push(named.join(", ") + &last.map_or_else(String::new, |last| format!(", and {last}")));
        }
        if !self.arms.is_empty() {
            let arms: Vec<&str> = self.arms.iter().map(arm_word).collect();
            tells.push(format!("that something was left out, and by which part of the rule: {}, with no number and no name", arms.join(", ")));
        }
        let last = tells.pop()?;
        let mut line = "The record will say, to every reader and for good: ".to_string();
        for tell in &tells {
            let _ = write!(line, "{tell}; ");
        }
        let and = if tells.is_empty() { "" } else { "and " };
        Some(format!("{line}{and}{last}."))
    }

    /// Says who chooses, by a branch, what a tree that follows it publishes.
    fn followed(&self) -> Option<String> {
        let reference = commit_of(&self.source.origin)?.reference?;
        Some(format!(
            "This tree will follow {}. Whoever can write to that branch, an agent of yours among them, then chooses what each sync publishes in your name, for good, with only the check for secrets between. No limit you set on what an agent publishes holds back what it puts there.",
            shown(reference)
        ))
    }

    /// Says how many e-mail addresses would be published.
    fn emails(&self) -> String {
        let n = self.addresses;
        let mut line = format!("{} {} in these files, and will be published as {}.", several(n, "e-mail address", "e-mail addresses"), told(n, "stands", "stand"), told(n, "it stands", "they stand"));
        if self.uploads.files > 0 {
            line += " The files sent by upload were not searched for addresses.";
        }
        line
    }

    /// Says what goes by the upload, and what that leaves the account.
    pub(super) fn uploaded(&self) -> Vec<String> {
        let uploads = &self.uploads;
        let mut lines = Vec::new();
        if let Err(why) = &self.told.uploads {
            lines.push(format!("Whether this board takes uploads is not known: {why}. On one that takes none, an import that has such a file to send is refused."));
        }
        if uploads.files == 0 {
            return lines;
        }
        let one = uploads.files == 1;
        let account = self.told.account.as_deref().unwrap_or("the account that imports them");
        let left = match uploads.room {
            Room::Left(left) => format!(", which has at least {} left after {}", bytes(left), if one { "it" } else { "them" }),
            Room::NoLimit => ", which has no limit".to_string(),
            Room::Doubtful(_) | Room::NotAsked => String::new(),
        };
        lines.push(format!(
            "{}, {}, {} by upload. {} kept for as long as this board stands, and counted as long against {account}{left}.",
            files(uploads.files),
            bytes(uploads.sum + uploads.held + uploads.placed),
            if one { "goes" } else { "go" },
            if one { "It is" } else { "They are" },
        ));
        if uploads.placed > 0 {
            lines.push(format!("Of that, {} {} on this board already, in a record of the same source, and would not be sent again.", bytes(uploads.placed), told(uploads.placed, "is", "are")));
        }
        if uploads.held > 0 {
            lines.push(format!("Of that, {} {} on this board already, and would not be sent again.", bytes(uploads.held), told(uploads.held, "is", "are")));
        }
        match (&uploads.room, &self.told.deposits) {
            (Room::Doubtful(room), _) => lines.push(format!(
                "They may not fit: {} would be sent, and {account} has {} left. That is the most it can come to, since a file the account's own records name already adds nothing, and which of these are such files is not known.",
                bytes(uploads.sum),
                bytes(*room)
            )),
            (Room::Left(_), _) if uploads.sum > 0 => lines.push("That is the most it can come to: a file the account's own records name already adds nothing.".to_string()),
            (Room::NotAsked, Err(why)) if uploads.sum > 0 => lines.push(format!("Whether they fit what the account may use is not known: {why}. {} is the most they can come to.", bytes(uploads.sum))),
            _ => {}
        }
        lines
    }

    /// Says by what a folder was read, and how it stands to its commit.
    fn folder(&self, folder: &Folder) -> Vec<String> {
        let mut lines = Vec::new();
        let at = shown(folder.real.as_os_str().as_encoded_bytes());
        match &folder.by {
            By::ItsFiles => lines.push(format!("{at} is in no git repository, and was read by the `.gitignore` and `.skepignore` files in it. {NO_OTHER_LIST}")),
            By::ItsFilesIgnored { root, line } => lines.push(format!(
                "Git ignores {at}, by {}, and tracks nothing in it, so it was read as a folder in no repository, by the `.gitignore` and `.skepignore` files in it and each `.skepignore` above it in the repository at {}. No `.gitignore` above it was gone by. {NO_OTHER_LIST}",
                line_of(line),
                shown(root.as_os_str().as_encoded_bytes())
            )),
            By::Git(tree) => {
                lines.push(format!("{at} was read by git's own set: its `.gitignore` files, its `info/exclude` and your own git settings, and by the `.skepignore` files."));
                lines.extend(self.work_tree(folder, tree));
            }
        }
        for nested in &folder.nested {
            lines.push(format!(
                "{} is a git repository of its own, and git was not asked about it: its files come in by the ignore files in it. A file that only its `info/exclude` or your own git settings leave out comes in too.",
                shown(nested)
            ));
        }
        // Each by itself: whoever wrote the line asked for the file by name.
        if !folder.taken_back.is_empty() {
            lines.push(format!("Brought back in by a `!` line of a `.skepignore`, past an ignore file: {}.", paths(&folder.taken_back)));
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
            None => {
                lines.push("There is no commit yet in this repository.".to_string());
                if !tree.absent.is_empty() {
                    lines.push(format!("Tracked by git, and not in this folder: {}.", paths(&tree.absent.named)));
                }
            }
            Some(head) => lines.extend(against(head, tree, self.published)),
        }
        if !tree.sparse.is_empty() {
            lines.push(format!("In git, and not checked out here: {}.", paths(&tree.sparse.named)));
        }
        lines
    }

    /// Says what comes in that a person may take for something else, or not
    /// expect.
    pub(super) fn stands_for(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let entries = &self.source.entries;
        let pointers = |is: bool| entries.iter().filter(move |entry| matches!(&entry.content, Content::File { reading, .. } if reading.lfs) == is).map(|entry| entry.path.as_str());
        let pointed = named_whole(pointers(true), pointers(false));
        if !pointed.is_empty() {
            lines.push(format!("Pointers of Git LFS stand here in the place of files, and come in, and not the files: {}.", paths(&pointed)));
        }
        for (environment, files) in self.environments() {
            let at = if environment.is_empty() { "This folder".to_string() } else { format!("{}/", shown(environment.as_bytes())) };
            lines.push(format!("{at} is a Python environment, which a tool made, and {} of it {} in. An `--exclude`, or a line of an ignore file, leaves it out.", self::files(files), told(files, "comes", "come")));
        }
        lines
    }

    /// Returns each folder that holds Python's mark of a virtual environment,
    /// with how many files come in from it; none of which nothing does
    /// (TREE-RECORD-1692).
    fn environments(&self) -> BTreeMap<String, u64> {
        const MARK: &str = "pyvenv.cfg";
        let left = self.source.left_out.iter().filter(|left| !left.folder).filter_map(|left| std::str::from_utf8(&left.path).ok());
        let marks = self.source.entries.iter().map(|entry| entry.path.as_str()).chain(left);
        let folders: BTreeSet<&str> = marks.filter_map(|path| path.strip_suffix(MARK)).filter(|folder| folder.is_empty() || folder.ends_with('/')).collect();
        let beneath = |folder: &str| self.source.entries.iter().filter(|entry| entry.path.starts_with(folder)).count() as u64;
        folders.into_iter().map(|folder| (folder.trim_end_matches('/').to_string(), beneath(folder))).filter(|(_, files)| *files > 0).collect()
    }

    /// Says what of the names and the options a person may not expect.
    pub(super) fn names(&self) -> Vec<String> {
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
        for pattern in &self.exclude_unmet {
            lines.push(format!("`--exclude {}` matches nothing here, so it leaves nothing out. The record will hold it all the same.", shown(pattern)));
        }
        for line in &self.source.idle.unmet {
            lines.push(format!("{} matches nothing here, so it leaves nothing out.", line_of(line)));
        }
        for unreached in &self.source.idle.unreached {
            lines.push(match &unreached.beneath {
                Some(beneath) => format!("{} takes back nothing beneath {}, which is left out whole.", line_of(&unreached.line), shown(beneath)),
                None => format!("{} takes back nothing here.", line_of(&unreached.line)),
            });
        }
        // Its lines hold all the same (TREE-RECORD-1849).
        for left in &self.source.left_out {
            let (Why::Excluded { pattern }, false, true) = (&left.why, left.folder, is_ignore_file(&left.path)) else { continue };
            lines.push(format!(
                "`--exclude {}` takes {}, whose lines were gone by all the same. The tree will lack it, so in a folder that an export writes its lines keep nothing out.",
                shown(pattern),
                shown(&left.path)
            ));
        }
        for path in &self.per_byte_unmet {
            lines.push(format!("`--per-byte` names {}, and no such file is here. The record will hold that name all the same.", shown(path)));
        }
        for path in &self.per_byte_left_out {
            lines.push(format!("`--per-byte` names {}, which is left out. The record will not hold that name.", shown(path)));
        }
        lines
    }

    /// Returns the lines said before the act, in their order.
    pub fn said(&self) -> Vec<String> {
        let mut lines = if self.publishes_a_commit() { Vec::new() } else { self.opening() };
        lines.extend(self.closing());
        self.struck().over_all(lines)
    }

    /// Returns the plan as rows, each one line of text.
    ///
    /// A file's row gives how it goes, its mode, its bytes and its path; a row
    /// of what is left out gives the arm, the path, a folder's with a slash
    /// after it, and the reason.
    pub fn rows(&self) -> Vec<String> {
        let mut rows = if self.publishes_a_commit() { Vec::new() } else { self.opening() };
        rows.extend(self.files());
        rows.extend(self.left_out());
        rows.extend(self.closing());
        rows.extend(self.where_keys_lie());
        self.struck().over_all(rows)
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
        let unknown = [
            ("uploads", self.told.uploads.as_ref().err()),
            ("editions", self.told.bound.as_ref().err()),
            ("room", self.told.deposits.as_ref().err()),
            ("readers", self.ground.readers.as_ref().err()),
            ("trees", self.ground.trees.as_ref().err()),
            ("account", self.told.account.as_ref().err()),
        ];
        for (what, why) in unknown {
            if let Some(why) = why {
                not_asked.insert(what.to_string(), json!(why));
            }
        }
        let mut document = json!({
            "sentence": self.sentence(),
            "said": self.said(),
            // The writer's own text, which is an object of JSON's.
            "statement": serde_json::from_str(&self.statement).unwrap_or(Value::Null),
            "files": self.source.entries.iter().enumerate().map(|(n, one)| entry(one, !self.unprinted.contains(&n))).collect::<Vec<Value>>(),
            "left_out_paths": (!self.goes_by_a_list()).then(|| self.source.left_out.iter().map(left_out).collect::<Vec<Value>>()),
            "bytes": self.size(),
            "addresses": self.division.addresses(),
            "positions": self.words.positions,
            "editions": self.editions.as_ref().filter(|_| self.published).map(Vec::len),
            "e_mail_addresses": self.addresses,
            "matches": self.matches.iter().map(found).collect::<Vec<Value>>(),
            "let_pass": self.let_pass.iter().map(let_pass).collect::<Vec<Value>>(),
            "lines": lines_read(&self.lines),
            "not_judged": self.not_judged.iter().map(not_judged).collect::<Vec<Value>>(),
            "not_looked_into": self.not_looked_into.iter().map(|one| match one {
                Unlooked::Packed(path) => path.clone(),
                Unlooked::Withheld(document) => document.to_string(),
            }).collect::<Vec<String>>(),
            "uploads": {
                "files": uploads.files,
                "bytes": uploads.sum,
                "held": uploads.held,
                "placed": uploads.placed,
                "to_send": uploads.to_send,
                "room": room,
                "left": left,
                "open": self.told.deposits.as_ref().ok().map(|deposits| deposits.uploads.iter().map(|open| json!({"length": open.length, "offset": open.offset, "expires": open.expires})).collect::<Vec<Value>>()),
            },
            "board": self.ground.board.as_ref().map(|board| json!({"origin": board.origin, "chain": board.chain})),
            "account": self.told.account.as_ref().ok(),
            "readers": self.ground.readers.as_ref().ok().map(|readers| readers.iter().map(Grantee::text).collect::<Vec<String>>()),
            "older_look": self.ground.older_look.as_ref().map(row),
            "trees": self.ground.trees.as_ref().ok().map(|trees| trees.iter().map(row).collect::<Vec<Value>>()),
            "unread_trees": self.ground.unread.iter().map(|(tree, wrong)| { let mut row = row(tree); row["wrong"] = json!(wrong); row }).collect::<Vec<Value>>(),
            "not_asked": not_asked,
        });
        if let Value::Object(members) = &mut document {
            put(members, "label", &self.label);
            if let Some(git) = self.git() {
                members.insert("git".to_string(), git);
            }
            self.put_what_is_public(members);
        }
        self.struck().over_value(&mut document);
        document
    }

    /// Returns whether the plan is of a continue whose files are those of the
    /// list that the first start made of a folder: what that start left out is
    /// not in it, and how the folder stands to git by now is no word on the
    /// look.
    fn goes_by_a_list(&self) -> bool {
        self.since.is_some() && matches!(self.source.origin, Origin::Folder(_))
    }

    /// Returns what the plan says of git, where git answered.
    fn git(&self) -> Option<Value> {
        if self.goes_by_a_list() {
            return self.of_commit.as_ref().map(|commit| json!({"commit": commit}));
        }
        // Every path, where a line names a folder of nothing else as one.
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
                git.insert("absent".to_string(), json!(names(&tree.absent.every)));
                git.insert("not_checked_out".to_string(), json!(names(&tree.sparse.every)));
                if let Some(head) = &tree.head {
                    git.insert(word::COMMIT.to_string(), json!(head.commit));
                    if let Some(reference) = &head.reference {
                        put(&mut git, word::REF, reference);
                    }
                    git.insert("changed".to_string(), json!(names(&head.changed)));
                    let lists = [
                        ("edited", &head.edited),
                        ("converted", &head.converted),
                        ("hidden", &head.hidden),
                        ("filtered", &head.filtered),
                        ("hidden_filtered", &head.hidden_filtered),
                        ("new_paths", &head.new),
                        ("in_place_of_a_submodule", &head.for_a_submodule),
                        ("lacks", &head.lacks),
                    ];
                    for (list, paths) in lists {
                        git.insert(list.to_string(), json!(names(&paths.every)));
                    }
                    git.insert("new_files".to_string(), json!(head.new.len()));
                    git.insert("not_known".to_string(), json!(head.unasked.iter().map(|(path, _)| named(path)).collect::<Vec<Value>>()));
                }
            }
            Origin::Folder(_) => return None,
        }
        Some(Value::Object(git))
    }
}

/// What was not gone by at a folder that git was not asked about
/// (TREE-RECORD-1808).
const NO_OTHER_LIST: &str = "None of git's other lists was gone by, your own git settings among them: a file that they alone leave out comes in.";

/// What it takes to let one other person read a look (TREE-RECORD-1834).
const TO_SHOW_IT: &str = "To show it to one other person takes a grant of your whole account, with every draft written there later, or a grant for each document of the look, one by one. Each grant is a public record, for good.";

/// Says who reads a look, wherever that is said: a person's own draft's
/// readers (PUB-2852).
///
/// Anything running on the board's machine is among them while the board trusts
/// that machine (PUB-1953); where whether it does is not known, `None`, that is
/// said so.
pub fn who_reads(trusts_its_machine: Option<bool>) -> String {
    let machine = match trusts_its_machine {
        Some(true) => ", anything running on the machine this board runs on",
        Some(false) => "",
        None => ", anything running on the machine this board runs on, where the board trusts that machine,",
    };
    format!("you, your agents, the accounts above and beneath yours, anyone you ever grant it{machine} and whoever runs this board")
}

/// Says what the going on with a stopped look asks of its source: a folder at
/// its path with the files as they were, or the commit (TREE-RECORD-1427).
pub(in crate::tree) fn goes_on_with(folder: bool, commit: Option<&str>) -> String {
    match (folder, commit) {
        (true, None) => "at this path alone and with the files that it still needs as they were".to_string(),
        (true, Some(commit)) => format!("at this path alone and with the files that it still needs as they were, which was at commit {commit}"),
        (false, _) => "by this commit's id".to_string(),
    }
}

/// Returns `lines` with each secret struck out that one of them holds, as in a
/// tree's name, whoever wrote it; `own` are the secrets of the person's client.
pub fn without_secrets(own: Own<'_>, lines: Vec<String>) -> Vec<String> {
    Struck::scan(own, lines.iter().map(String::as_bytes)).over_all(lines)
}

/// Strikes the same out of every text of `document`.
pub fn document_without_secrets(own: Own<'_>, document: &mut Value) {
    fn texts<'v>(value: &'v Value, into: &mut Vec<&'v [u8]>) {
        match value {
            Value::String(text) => into.push(text.as_bytes()),
            Value::Array(values) => values.iter().for_each(|value| texts(value, into)),
            Value::Object(members) => members.values().for_each(|value| texts(value, into)),
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    let mut held = Vec::new();
    texts(document, &mut held);
    let struck = Struck::scan(own, held);
    struck.over_value(document);
}

/// Returns a line of an ignore file, as a person finds it.
pub(in crate::tree) fn line_of(line: &IgnoredBy) -> String {
    format!("{}:{}: {}", shown(&line.file), line.line, shown(&line.pattern))
}

/// Returns whether `path` is that of an ignore file.
fn is_ignore_file(path: &[u8]) -> bool {
    let name = path.rsplit(|byte| *byte == b'/').next().unwrap_or(path);
    [&b".gitignore"[..], b".skepignore"].contains(&name)
}

/// Returns `text` as a sentence: a capital first, and a stop at its end.
pub(in crate::tree) fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let mut said: String = chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default();
    if !said.ends_with('.') {
        said.push('.');
    }
    said
}

/// What is said of matches that a line lets pass, ahead of them, where the import
/// would publish them.
const WOULD_GO_OUT: &str = "What follows looks like a secret, and a published import would give it out for good all the same, since the owner let it pass; the line named takes that back, with `skep allow --undo` and its address:";

/// The same where the import is a private one, which publishes nothing.
const STAYS_PRIVATE: &str = "What follows looks like a secret, and the owner let it pass: this import gives it to nobody but whoever can read the tree, and an act that publishes it is not stopped for it. The line named takes that back, with `skep allow --undo` and its address:";

/// The check for secrets, as the document of a run that it stopped names it.
pub(in crate::tree) fn the_check() -> Value {
    json!({"check": "leak_gate", "list": LIST, "version": VERSION})
}

/// Strikes out of what is said each secret that a name holds.
///
/// A path, a label or a pattern is told by its own text all through a plan;
/// one that holds a secret is told with that part of it gone, in each spelling
/// a name is given in: as its text, with its bytes escaped, and in hexadecimal.
#[derive(Clone, PartialEq, Eq, Default)]
pub(in crate::tree) struct Struck {
    spellings: Vec<String>,
}

/// What stands in the place of a secret that was struck out.
const STRUCK: &str = "(a secret)";

impl Struck {
    /// Returns what strikes out each of `secrets`.
    pub(in crate::tree) fn of<'s>(secrets: impl Iterator<Item = &'s [u8]>) -> Struck {
        let mut spellings: Vec<String> = secrets
            .flat_map(|secret| {
                let text = String::from_utf8_lossy(secret).into_owned();
                // As its text, as a word of a shell's line holds it, with its
                // bytes escaped, and in hexadecimal.
                [text.replace('\'', r"'\''"), text, secret.escape_ascii().to_string(), hex::encode(secret)]
            })
            .filter(|spelling| !spelling.is_empty())
            .collect();
        // The longest first: one spelling may stand in another.
        spellings.sort_by_key(|spelling| std::cmp::Reverse(spelling.len()));
        spellings.dedup();
        Struck { spellings }
    }

    /// Returns `text` with every spelling struck out.
    pub(in crate::tree) fn over(&self, text: &str) -> String {
        self.spellings.iter().fold(text.to_string(), |text, spelling| text.replace(spelling, STRUCK))
    }

    /// Returns what strikes out each secret that the check finds in one of
    /// `texts`, and the whole of one that it could not judge.
    pub(in crate::tree) fn scan<'t>(own: Own<'_>, texts: impl IntoIterator<Item = &'t [u8]>) -> Struck {
        let mut met: Vec<Vec<u8>> = Vec::new();
        for text in texts {
            match look_at_name(own, text) {
                Ok(found) => met.extend(found.iter().map(|found| found.secret.bytes().to_vec())),
                Err(_) => met.push(text.to_vec()),
            }
        }
        Struck::of(met.iter().map(Vec::as_slice))
    }

    /// Returns the same with what `more` strikes out too.
    pub(in crate::tree) fn and(mut self, more: &Struck) -> Struck {
        self.spellings.extend(more.spellings.iter().cloned());
        self.spellings.sort_by_key(|spelling| std::cmp::Reverse(spelling.len()));
        self.spellings.dedup();
        self
    }

    /// Returns whether a line to type among `texts` has lost a secret, and so
    /// is not whole.
    pub(in crate::tree) fn cut_a_line<'t>(texts: impl IntoIterator<Item = &'t str>) -> bool {
        texts.into_iter().any(|text| text.split('`').skip(1).step_by(2).any(|quoted| quoted.starts_with("skep ") && quoted.contains(STRUCK)))
    }

    /// Returns each of `lines` so.
    pub(in crate::tree) fn over_all(&self, lines: Vec<String>) -> Vec<String> {
        if self.spellings.is_empty() {
            return lines;
        }
        lines.iter().map(|line| self.over(line)).collect()
    }

    /// Strikes them out of every text in `value`.
    pub(in crate::tree) fn over_value(&self, value: &mut Value) {
        if self.spellings.is_empty() {
            return;
        }
        match value {
            Value::String(text) => *text = self.over(text),
            Value::Array(values) => values.iter_mut().for_each(|value| self.over_value(value)),
            Value::Object(members) => members.values_mut().for_each(|value| self.over_value(value)),
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// It prints how many it holds, and none of them.
impl std::fmt::Debug for Struck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Struck({})", self.spellings.len())
    }
}

/// Returns who a grant is to, as a person reads it.
fn reader(grantee: &Grantee) -> String {
    grantee.account().map_or_else(|| "every account on this board".to_string(), ToString::to_string)
}

/// Says of one unfinished upload how far it came and when it lapses.
pub(in crate::tree) fn unfinished(open: &Upload) -> String {
    format!("{} of {}, lapses on {}", bytes(open.offset), bytes(open.length), day(open.expires))
}

/// Returns ` of <day>`, or nothing where the board gives no time.
fn of_day(moment: Option<Moment>) -> String {
    moment.and_then(|moment| moment.time).map_or_else(String::new, |time| format!(" of {}", day(time)))
}

/// Returns `, <done> on <day> at <time>`, or nothing where the board gives no
/// time.
fn at_time_of(moment: Option<Moment>, done: &str) -> String {
    match at_time(moment) {
        time if time.is_empty() => time,
        time => format!(", {done}{time}"),
    }
}

/// Returns ` on <day> at <time>`, or nothing where the board gives no time.
pub(in crate::tree) fn at_time(moment: Option<Moment>) -> String {
    moment.and_then(|moment| moment.time).map_or_else(String::new, |time| format!(" on {}", clock(time)))
}

/// Returns the day of `time`, milliseconds since the Unix epoch, as
/// `2026-12-24`, in UTC.
pub(in crate::tree) fn day(time: u64) -> String {
    // Howard Hinnant's `civil_from_days`, over the days since 0000-03-01.
    let days = time / 86_400_000 + 719_468;
    let (era, of_era) = (days / 146_097, days % 146_097);
    let year = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let shifted = (5 * of_year + 2) / 153;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    format!("{:04}-{month:02}-{:02}", year + era * 400 + u64::from(month <= 2), of_year - (153 * shifted + 2) / 5 + 1)
}

/// Returns `time` as `2026-12-24 at 17:31 UTC`.
pub(in crate::tree) fn clock(time: u64) -> String {
    let minutes = time / 60_000 % 1_440;
    format!("{} at {:02}:{:02} UTC", day(time), minutes / 60, minutes % 60)
}

/// Returns a tree's row, as a list of an account's trees gives it.
pub fn row(listed: &Listed) -> Value {
    let moment = |moment: Option<Moment>| moment.map(|moment| json!({"position": moment.at, "time": moment.time}));
    let mut members = Map::new();
    members.insert("tree".to_string(), json!(listed.tree.address));
    match &listed.label {
        Some(label) => put(&mut members, "label", label),
        None => {
            members.insert("label".to_string(), Value::Null);
        }
    }
    members.insert("published".to_string(), json!(listed.tree.published));
    members.insert("reached".to_string(), json!(listed.came.word()));
    members.insert("record".to_string(), json!(listed.record));
    members.insert("snapshot".to_string(), json!(listed.came.snapshot().map(|(address, at)| json!({"address": address, "position": at}))));
    members.insert("started".to_string(), json!(moment(listed.started)));
    members.insert("newest_write".to_string(), json!(moment(listed.newest)));
    Value::Object(members)
}

/// Returns the same as one line of text: the address, whether the tree is
/// published, how far it came, the day it was made, and its label; and, where
/// an import of it stopped, where.
pub fn line(listed: &Listed) -> String {
    let kind = if listed.tree.published { "published" } else { "private" };
    let made = listed.started.and_then(|moment| moment.time).map_or_else(|| "-".to_string(), day);
    let label = listed.label.as_deref().map_or_else(|| "(no name)".to_string(), shown);
    let mut line = format!("{:<14}  {kind:<9}  {:<10}  {made:<10}  {label}", listed.tree.address, listed.came.word());
    if let Came::Short(reached) = &listed.came {
        let _ = match reached.stopped() {
            Some(at) => write!(line, "  (its import stopped {at})"),
            None if matches!(reached, Reached::TakenBack { .. }) => write!(line, "  (its state was taken back)"),
            None => write!(line, "  (none of its snapshots is honored)"),
        };
    }
    line
}

/// Says how the files stand to the commit HEAD names (SOURCE-CLIENT-1316 to
/// SOURCE-CLIENT-1318, SOURCE-CLIENT-1703, SOURCE-CLIENT-1704).
fn against(head: &Head, tree: &WorkTree, published: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let come = if published { "be published" } else { "come in" };
    let changed = head.changed.len() as u64;
    let mut line = format!("{} {} from commit {}.", files(changed), told(changed, "differs", "differ"), head.commit);
    if !head.edited.is_empty() {
        let _ = write!(line, " Edited here, {} of them: {}.", head.edited.len(), paths(&head.edited.named));
    }
    if !head.new.is_empty() {
        let _ = write!(line, " Not in it at all, {}: {}.", files(head.new.len() as u64), paths(&head.new.named));
    }
    if !head.lacks.is_empty() {
        let _ = write!(line, " In it, and not in this folder: {}.", paths(&head.lacks.named));
    }
    if !tree.absent.is_empty() {
        let _ = write!(line, " Tracked by git, and in neither: {}.", paths(&tree.absent.named));
    }
    lines.push(line);
    let converted = head.converted.len() as u64;
    if converted > 0 {
        lines.push(format!(
            "{converted} of them {} only because git converted {} at checkout. The converted bytes would {come}; `--git HEAD` brings in the commit as git stores it.",
            told(converted, "differs", "differ"),
            told(converted, "it", "them"),
        ));
    }
    if !head.hidden.is_empty() {
        lines.push(format!("Edited here, and git was told not to show it: {}.", paths(&head.hidden.named)));
    }
    if !head.filtered.is_empty() {
        lines.push(format!(
            "Nobody knows whether a filter alone made these differ or an edit did, since skep runs no filter that the repository names: {}. Their bytes as they stand here would {come}, any secret that the filter keeps out of git among them; `--git HEAD` brings in what git stores of them.",
            paths(&head.filtered.named)
        ));
    }
    if !head.hidden_filtered.is_empty() {
        lines.push(format!("Differs here, and git was told not to show it; whether it is an edit is not known: {}.", paths(&head.hidden_filtered.named)));
    }
    for (path, said) in &head.unasked {
        lines.push(format!("{} differs, and git did not say what it would store of it, so whether it was edited is not known: {}", shown(path), sentence(said.trim())));
    }
    if !head.for_a_submodule.is_empty() {
        lines.push(format!("The commit has a submodule where these stand, and they come in: {}.", paths(&head.for_a_submodule.named)));
    }
    lines
}

/// Puts bytes of the source's under `name`, or, where they are no UTF-8, in
/// hexadecimal under that name's twin (TREE-RECORD-1733).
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

/// Returns a file's row of the document; git's id of it only where `prints`,
/// since whoever has the rest of a file could try guesses at a short secret
/// against it.
fn entry(entry: &Entry, prints: bool) -> Value {
    let mut members = Map::new();
    members.insert("path".to_string(), json!(entry.path));
    members.insert("mode".to_string(), json!(format!("{:06o}", entry.mode())));
    members.insert("bytes".to_string(), json!(entry.size()));
    members.insert("id".to_string(), json!(entry.id.as_ref().filter(|_| prints)));
    match &entry.content {
        Content::File { upload, .. } => {
            members.insert("upload".to_string(), json!(upload));
        }
        Content::Symlink { target } => put(&mut members, "target", target),
    }
    Value::Object(members)
}

/// Returns a place as the members of a document, `null` for each that is not
/// known; a name that holds a secret, by what it is, in the place of its path.
fn at(place: Option<&Place>) -> [(&'static str, Value); 3] {
    let (path, line, commit) = match place {
        Some(Place::File { path, line, commit }) => (Some(path.clone()), *line, commit.clone()),
        Some(place) => (Some(place.to_string()), None, None),
        None => (None, None, None),
    };
    [("path", json!(path)), ("line", json!(line)), ("commit", json!(commit))]
}

/// Returns a match as the document gives it: its kind and its place.
fn found(one: &Match) -> Value {
    let mut members: Map<String, Value> = at(Some(&one.place)).into_iter().map(|(name, value)| (name.to_string(), value)).collect();
    members.insert("kind".to_string(), json!(one.kind.told()));
    Value::Object(members)
}

/// Returns what a line lets pass so: its kind, its place and the line.
fn let_pass(one: &LetPass) -> Value {
    let mut members: Map<String, Value> = at(Some(&one.place)).into_iter().map(|(name, value)| (name.to_string(), value)).collect();
    members.insert("kind".to_string(), json!(one.told()));
    members.insert("by".to_string(), json!(one.by.to_string()));
    Value::Object(members)
}

/// Returns a thing that was not judged so: what it is, and its place.
fn not_judged(one: &Unjudged) -> Value {
    let mut members: Map<String, Value> = at(one.place()).into_iter().map(|(name, value)| (name.to_string(), value)).collect();
    members.insert("what".to_string(), json!(one.to_string()));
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
