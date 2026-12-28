//! What is said before a commit is published, and what its yes is given to.
//!
//! A publication cannot be taken back, so whoever gives the yes has read all that
//! goes out for good, and what it brings with it (TREE-RECORD-1685). After the
//! list of the files stand together, next to the yes, the lines that the choice
//! turns on (`Plan::choice`): first the projects of the account that may be this
//! one, then who can read it and what they may do with it, what the record will
//! tell, the e-mail addresses that go out, which branch the project will follow or
//! what keeps it from one, what stays in git, what a stop leaves, what can still
//! be done afterwards, and last what can be done instead.
//!
//! **A clause with nothing in it is not there.** An act that this build does not
//! have yet is named as that.
//!
//! **What only a published plan asks** stands in [`Publishing`]. Each answer that
//! is not there gives the reason in its place, and a plan that lacks one has no
//! digest ([`Plan::digest`], TREE-RECORD-1958).

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use super::addresses::find;
use super::afterwards::{nothing_changes_it, taken_out_later};
use super::digest::{Digest, GOES_ON, PUBLISHES};
use super::said::{at_time, day, row, several, told, who_reads};
use super::Plan;
use crate::board::Venue;
use crate::leak_gate::LetPass;
use crate::tree::home::Listed;
use crate::tree::source::class::{Arm, Form, Why};
use crate::tree::source::commit::{Branches, Committed, NamedBy};
use crate::tree::source::ignore::{folders_above, Patterns};
use crate::tree::source::{shown, Content, Entry, Origin};
use crate::tree::typed::{pattern_of, Options};

/// What the plan of a published import is told beside what every plan is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publishing {
    /// Where the board stands for those who read it.
    pub venue: Result<Venue, String>,
    /// Whether the account has an anchor, by which a lost or stolen key can be
    /// made good.
    pub anchored: Result<bool, String>,
    /// The account's published projects that may be this one.
    pub others: Result<Vec<Other>, String>,
    /// The newest finished look at this commit, or at another that the repository
    /// holds.
    pub look: Result<Option<BesideLook>, String>,
    /// The branches that hold the commit.
    pub branches: Result<Branches, String>,
}

impl Publishing {
    /// Returns what is known where the board was asked nothing, for the reason
    /// `why`; `branches` is git's to say.
    pub fn nothing(why: &str, branches: Result<Branches, String>) -> Publishing {
        let not_known = || why.to_string();
        Publishing { venue: Err(not_known()), anchored: Err(not_known()), others: Err(not_known()), look: Err(not_known()), branches }
    }
}

/// How a published project of the account stands that a plan names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stands {
    /// It has a state.
    Whole,
    /// Its import stopped with words of it public, and can be finished.
    Stopped,
    /// Its import stopped before its first word: it is an empty page that is
    /// listed as a project.
    Empty,
    /// It was given up before it had a state.
    GivenUp,
    /// It has a state, and its owner took it off their list.
    OffTheList,
    /// Its record does not read, for this reason.
    Unread(String),
}

impl Stands {
    /// Returns its word.
    pub fn word(&self) -> &'static str {
        match self {
            Stands::Whole => "whole",
            Stands::Stopped => "stopped",
            Stands::Empty => "empty",
            Stands::GivenUp => "given_up",
            Stands::OffTheList => "off_the_list",
            Stands::Unread(_) => "unread",
        }
    }
}

/// A published project of the account that may be the one a plan would make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    /// The project.
    pub listed: Listed,
    /// How it stands.
    pub stands: Stands,
    /// The commit that its record names.
    pub commit: Option<String>,
    /// Whether the repository of this import holds that commit.
    pub held_here: bool,
}

/// A finished look, beside what a published import would bring in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BesideLook {
    /// The look.
    pub listed: Listed,
    /// What it is of.
    pub of: LookOf,
}

/// What a look is of, beside a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookOf {
    /// The same commit: each path that has come, changed or gone since.
    Same {
        /// What the look lacks.
        come: Vec<String>,
        /// What it has otherwise.
        changed: Vec<String>,
        /// What it has, and would not come in.
        gone: Vec<String>,
    },
    /// Another commit of the repository, by its id.
    Another(String),
    /// The same commit, or another by its id, with what cannot be gone by or read of
    /// its record, so that nothing says what the look took.
    NotCompared {
        /// The commit, where it is another.
        another: Option<String>,
        /// Why.
        why: String,
    },
}

/// What a plan of a commit that is to be published leaves untried.
pub(in crate::tree) const NO_PROOF: &str = "Whether the disk can hold these files as they are was not tried: the import tries it before it sends anything, in the folder that it proves them in. No sending was tried, and no write.";

/// How many of the largest files are named, and of those that hold the most
/// e-mail addresses.
const MOST: usize = 5;

/// What a path that a pattern names stands for, in the folders' counts.
const AT_THE_ROOT: &str = "at its root";

fn quoted(line: &str) -> String {
    format!("`{line}`")
}

fn list<'p>(paths: impl IntoIterator<Item = &'p String>) -> String {
    paths.into_iter().map(|path| shown(path.as_bytes())).collect::<Vec<String>>().join(", ")
}

/// Returns how many e-mail addresses stand in a file, or `None` where it was not
/// searched: one that goes by the upload, and one in UTF-16 (TREE-RECORD-1698).
fn addresses_in(entry: &Entry) -> Option<u64> {
    match &entry.content {
        Content::File { upload: false, reading, .. } if reading.form != Form::Utf16 => Some(reading.addresses),
        Content::File { .. } => None,
        Content::Symlink { .. } => Some(0),
    }
}

impl Plan {
    /// Returns the commit that a published plan is of; `None` for any other plan.
    fn of_a_commit(&self) -> Option<(&Committed, &Publishing)> {
        match &self.source.origin {
            Origin::Commit(read) if self.published => Some((read, self.ground.publishing.as_ref()?)),
            _ => None,
        }
    }

    /// Returns whether the plan is one that a yes can be given to: of a commit, to
    /// be published.
    pub(in crate::tree) fn publishes_a_commit(&self) -> bool {
        self.of_a_commit().is_some()
    }

    /// Returns what stands behind the row of `entry`, of a plan that publishes: how
    /// many e-mail addresses stand in the file, or that it was not searched.
    pub(super) fn beside_the_row(&self, entry: &Entry) -> String {
        if !self.publishes_a_commit() {
            return String::new();
        }
        match addresses_in(entry) {
            Some(0) => String::new(),
            Some(n) => format!("  ({})", several(n, "e-mail address", "e-mail addresses")),
            None => "  (not searched for e-mail addresses)".to_string(),
        }
    }

    // ── the digest ────────────────────────────────────────────────────

    /// Returns the digest that a yes to this plan is given by; or why there is
    /// none, each reason in a few words (TREE-RECORD-1958).
    ///
    /// # Errors
    ///
    /// What could not be asked, and what refuses the import: the check for secrets,
    /// that no file comes in, and a board that takes no uploads where one is needed.
    pub fn digest(&self) -> Result<String, Vec<String>> {
        let mut lacks: Vec<String> = Vec::new();
        let Some((_, publishing)) = self.of_a_commit() else { return Err(vec!["a commit alone is published".to_string()]) };
        if self.stops() {
            lacks.push("the check for secrets stops this import".to_string());
        }
        if self.source.entries.is_empty() {
            lacks.push("no file comes in".to_string());
        }
        if self.told.uploads == Ok(false) && !self.uploads.to_send.is_empty() {
            lacks.push("this board takes no uploads, and a file here needs one".to_string());
        }
        let chain = self.ground.board.as_ref().and_then(|board| board.chain.as_ref());
        if chain.is_none() {
            lacks.push("which board this is was not read".to_string());
        }
        lacks.extend(self.told.account.as_ref().err().map(|why| format!("the account is not known: {why}")));
        lacks.extend(self.told.bound.as_ref().err().map(|why| format!("the board's bound on one part of the record is not known: {why}")));
        lacks.extend(publishing.others.as_ref().err().map(|why| format!("which projects of yours stand is not known: {why}")));
        lacks.extend(publishing.look.as_ref().err().map(|why| format!("which looks of yours stand is not known: {why}")));
        lacks.extend(self.lines.unread.as_ref().map(|_| "the lines by which the owner lets a value pass were not read".to_string()));
        lacks.dedup();
        let (true, Some(chain), Ok(account), Ok(others)) = (lacks.is_empty(), chain, &self.told.account, &publishing.others) else { return Err(lacks) };
        let mut digest = Digest::of(if self.since.is_some() { GOES_ON } else { PUBLISHES });
        digest.field(chain);
        digest.field(self.ground.board.as_ref().map_or("", |board| &board.origin));
        digest.field(account);
        digest.field("published");
        digest.field(&self.label);
        digest.field(&self.statement);
        digest.list(self.source.entries.iter(), |digest, entry| {
            digest.field(&entry.path);
            digest.number(u64::from(entry.mode()));
            match &entry.content {
                Content::File { upload, reading, .. } => {
                    digest.field(if *upload { "upload" } else { "text" });
                    digest.number(reading.cell.size);
                    digest.field(reading.cell.hash);
                }
                Content::Symlink { target } => {
                    digest.field("symlink");
                    digest.field(target);
                }
            }
        });
        digest.list(self.let_pass.iter(), |digest, one: &LetPass| {
            digest.field(one.to_string());
        });
        // A continue is of one tree, and names no other.
        digest.maybe(self.goes_on_with.as_ref());
        digest.list(others.iter(), |digest, other| {
            digest.tree(&other.listed);
            digest.field(other.stands.word());
            digest.maybe(other.commit.as_ref());
            digest.maybe(if let Stands::Unread(why) = &other.stands { Some(why) } else { None });
        });
        if let Ok(look) = &publishing.look {
            digest.maybe(look.as_ref().map(|look| &look.listed.tree.address));
            if let Some(BesideLook { of, .. }) = look {
                match of {
                    LookOf::Another(commit) => digest.field(commit),
                    LookOf::NotCompared { another, why } => {
                        digest.maybe(another.as_ref());
                        digest.field(why);
                    }
                    LookOf::Same { come, changed, gone } => [come, changed, gone].into_iter().for_each(|paths| digest.list(paths.iter(), |digest, path| digest.field(path))),
                }
            }
        }
        Ok(digest.end())
    }

    // ── the lines of the choice ───────────────────────────────────────

    /// Returns the lines that the choice turns on, next to the yes; nothing for a
    /// plan of another kind.
    pub(super) fn choice(&self) -> Option<Vec<String>> {
        let (read, publishing) = self.of_a_commit()?;
        if let Some(tree) = &self.goes_on_with {
            return Some(self.choice_to_go_on(tree, publishing));
        }
        let mut lines = self.beside_others(publishing);
        lines.push(self.who_can_read(publishing));
        lines.push("Every account on this board may link to these words and quote them in documents of its own, and an account on another board may link to them from there, for good. Each such link and quotation is its maker's, and you cannot take it off.".to_string());
        lines.extend(self.writes_to().map(|line| format!("{line} The project is called {}.", shown(&self.label))));
        lines.extend(self.opening());
        lines.push(self.counted());
        lines.extend(self.record_tells());
        lines.extend(self.lines_that_go_out());
        lines.extend(self.guesses_at_the_id(read));
        lines.extend(self.addresses_told());
        lines.extend(self.addresses_in_names(read));
        lines.extend(self.uploaded());
        lines.extend(self.unfinished());
        lines.extend(self.which_branch(read, publishing));
        lines.push("One state comes in, and no history: the commits up to it, their messages and who wrote each line stay in git. The record says that it names no authors, and no later act gives them to this project.".to_string());
        lines.extend(self.where_a_public_one_stops());
        lines.push(nothing_changes_it(&self.another_beside_it(read)));
        lines.push(taken_out_later(read.reference.is_some(), &read.root, &read.commit, None));
        lines.extend(self.with_no_anchor(publishing));
        match (&self.editions, &self.told.bound) {
            (Some(editions), _) => lines.push(format!("Its record has {}, and goes out in {}.", several(self.words.positions, "position", "positions"), several(editions.len() as u64, "part", "parts"))),
            (None, Err(why)) => lines.push(format!("In how many parts its record goes out is not known: {why}.")),
            (None, Ok(_)) => {}
        }
        lines.extend(self.stands_for());
        lines.extend(self.names());
        lines.extend(self.beside_the_look(publishing));
        if self.stops() {
            // The refusal behind the rows says what this stop leaves to be done, and not
            // what nobody tried.
            lines.extend(self.given.plans.then(|| NO_PROOF.to_string()));
        }
        lines.extend(self.secrets());
        lines.push("What can be done instead: `--private` in the place of `--published` makes a private look of the same files, for you to read, and publishes nothing.".to_string());
        Some(lines)
    }

    /// Returns the lines that the choice to go on with the import of `tree` turns on:
    /// what of it is public already, what is still to go, and that nothing else goes
    /// (SOURCE-CLIENT-1612).
    fn choice_to_go_on(&self, tree: &str, publishing: &Publishing) -> Vec<String> {
        let mut lines: Vec<String> = self.writes_to().map(|line| format!("{line} The project is called {}, and is {tree}.", shown(&self.label))).into_iter().collect();
        lines.extend(self.opening());
        lines.extend(self.so_far.iter().cloned());
        let left = self.still_to_go().count() as u64;
        lines.push(format!(
            "Still to go: {}the pages of the files that have none, and the project's state. Nothing else goes. It goes by the options and the branch that its record names.",
            if left == 0 { String::new() } else { format!("the words of {}, listed above, {} positions; ", super::said::files(left), self.words.positions.saturating_sub(self.out)) }
        ));
        lines.push(self.who_can_read(publishing));
        lines.extend(self.uploaded());
        lines.extend(self.unfinished());
        lines.push(format!("If it stops again, what is public by then stays public, and {} goes on from there.", quoted(&self.typed.goes_on())));
        lines.extend(self.secrets());
        lines.push(format!("What can be done instead: {} gives the import up. What is public of it stays public.", quoted(&self.typed.gives_up_tree(tree))));
        lines
    }

    /// Returns the entries whose words are not all public: every one, but at a
    /// continue.
    pub(super) fn still_to_go(&self) -> impl Iterator<Item = &Entry> {
        self.source.entries.iter().zip(&self.words.entries).filter(|(_, words)| self.goes_on_with.is_none() || words.content.end > self.out).map(|(entry, _)| entry)
    }

    /// Says who can read it, by where the board stands (SOURCE-CLIENT-1308,
    /// PUB-1734, PUB-1965).
    fn who_can_read(&self, publishing: &Publishing) -> String {
        match &publishing.venue {
            Ok(venue @ Venue::Served) => format!("Published: {}, and it can never be taken back.", venue.who_reads()),
            Ok(venue @ Venue::Notebook { .. }) => format!("Published on this notebook: {}, and it can never be taken back. The notebook is never part of the public world.", venue.who_reads()),
            Err(why) => format!("Published: anyone who can reach this board can read it, with an account there or with none, and it can never be taken back. Whether it is a notebook, which this device alone may reach, is not known: {why}."),
        }
    }

    /// Says what each project of the account that may be this one is, and what
    /// goes on with it (TREE-RECORD-1688, 1851, 1852, 1949, 1950, 1838).
    fn beside_others(&self, publishing: &Publishing) -> Vec<String> {
        let others = match &publishing.others {
            Ok(others) => others,
            Err(why) => return vec![format!("Whether a project of yours is of this repository already is not known: {why}.")],
        };
        others.iter().map(|other| self.beside_one(other)).collect()
    }

    fn beside_one(&self, other: &Other) -> String {
        let Other { listed, stands, commit, held_here } = other;
        let address = &listed.tree.address;
        let name = listed.label.as_deref().map_or_else(|| address.clone(), |label| format!("{} ({address})", shown(label)));
        let of = match (commit, held_here) {
            (Some(commit), true) => format!("commit {commit} of this repository"),
            (Some(commit), false) => format!("commit {commit}, which this repository does not hold"),
            (None, _) => "a source that its record does not name".to_string(),
        };
        let gives_up = quoted(&self.typed.gives_up_tree(address));
        match stands {
            Stands::Whole => format!("Your published project {name} already holds {of}. To bring it up to date: `skep sync {address}`, which this build does not have yet. Until it does, a later state goes out as this import has it: as another project beside it, with every word published again."),
            Stands::Stopped => {
                let goes_on = match (commit, held_here) {
                    (Some(commit), true) => format!("To go on with it: {}.", quoted(&self.typed.over_commit(commit).goes_on())),
                    (Some(commit), false) => format!("To go on with it, in a clone that holds that commit: `skep import . --git {commit} --continue`."),
                    (None, _) => "Nothing says how to go on with it.".to_string(),
                };
                format!("The import of your project {name}, of {of}, stopped with words of it public, or still goes on. {goes_on} To give it up: {gives_up}. This import makes another project beside it, and publishes every word again.")
            }
            Stands::Empty => format!(
                "An empty page of yours, {address}, made{}, is listed as a project and has no name: an import was begun there and published no word, so it may be one of these files. No import goes on with it. To give it up: {gives_up}.",
                at_time(listed.started)
            ),
            Stands::GivenUp if listed.label.is_none() => format!("An empty page of yours, {address}, made{}, was given up before it had a name, so it may have been begun for these files. It stays public, and no import goes on with it.", at_time(listed.started)),
            Stands::GivenUp => format!("You gave up the import of {name}, of {of}. What it had published stays public, and no import goes on with it: this one publishes every word again."),
            Stands::OffTheList => format!("Your published project {name}, of {of}, is whole, and you took it off your list. It stays public. This import makes a new project beside it, and publishes every word again."),
            Stands::Unread(why) => format!("A project of yours, {name}, made{}, has a record that does not read, so it may be of these files too: {why}.", at_time(listed.started)),
        }
    }

    /// Says how many files there are, how many in each folder, and which are the
    /// largest (SOURCE-CLIENT-1528).
    fn counted(&self) -> String {
        let folders = self.in_folders();
        let mut largest: Vec<&Entry> = self.source.entries.iter().collect();
        largest.sort_by(|a, b| b.size().cmp(&a.size()).then_with(|| a.path.cmp(&b.path)));
        let largest: Vec<String> = largest.iter().take(MOST).map(|entry| format!("{} ({})", shown(entry.path.as_bytes()), super::said::bytes(entry.size()))).collect();
        let named: Vec<String> = folders.iter().map(|(folder, files)| if folder.is_empty() { format!("{files} {AT_THE_ROOT}") } else { format!("{files} in {}/", shown(folder.as_bytes())) }).collect();
        format!("It publishes {}: {}. The largest: {}.", super::said::files(self.source.entries.len() as u64), named.join(", "), largest.join(", "))
    }

    /// Returns how many files stand at the root, and in each folder there with all
    /// beneath it.
    fn in_folders(&self) -> BTreeMap<String, u64> {
        let mut folders = BTreeMap::new();
        for entry in &self.source.entries {
            let folder = entry.path.split_once('/').map_or("", |(folder, _)| folder);
            *folders.entry(folder.to_string()).or_default() += 1;
        }
        folders
    }

    /// Says what the public record tells every reader (SOURCE-CLIENT-1310).
    fn record_tells(&self) -> Option<String> {
        let read = self.of_a_commit()?.0;
        let mut tells = Vec::new();
        if !self.exclude.is_empty() {
            tells.push(format!("the patterns you left files out by, {}, and a pattern can itself give a file's name", self.exclude.iter().map(|pattern| shown(pattern)).collect::<Vec<String>>().join(", ")));
        }
        let mut commit = vec![format!("the commit, {}", read.commit)];
        commit.extend(read.reference.as_ref().map(|reference| format!("its branch, {}", shown(reference))));
        commit.extend(read.git_version.as_ref().map(|version| format!("git's version, {version}")));
        let last = if commit.len() > 1 { commit.pop() } else { None };
        tells.push(commit.join(", ") + &last.map_or_else(String::new, |last| format!(", and {last}")));
        if !self.arms.is_empty() {
            let parts: Vec<&str> = self.arms.iter().map(part_of_the_rule).collect();
            tells.push(format!("that files were left out by {}, without their names or their number", parts.join(", by ")));
        }
        tells.push("which build of skep wrote it".to_string());
        let last = tells.pop()?;
        Some(format!("The record will say, to every reader and for good: {}; and {last}.", tells.join("; ")))
    }

    /// Says of each ignore file that comes in and leaves something out that its
    /// lines go public with it (TREE-RECORD-1702).
    fn lines_that_go_out(&self) -> Option<String> {
        let comes_in = |path: &[u8]| self.source.entries.iter().any(|entry| entry.path.as_bytes() == path);
        let mut files: Vec<&Vec<u8>> = self.source.left_out.iter().filter_map(|left| if let Why::Ignored(line) = &left.why { Some(&line.file) } else { None }).filter(|file| comes_in(file)).collect();
        files.sort();
        files.dedup();
        let n = files.len() as u64;
        let named: Vec<String> = files.into_iter().map(|file| shown(file)).collect();
        (n > 0).then(|| {
            format!(
                "Every line of {} goes public with {}, and a line can give the name of a file that it leaves out. Two ways spell no name there: a wider pattern, or an `--exclude` of the ignore file itself, whose lines hold all the same.",
                named.join(", "),
                told(n, "it", "them")
            )
        })
    }

    /// Says what the commit's id lets a reader check of what was left out
    /// (TREE-RECORD-1879).
    fn guesses_at_the_id(&self, read: &Committed) -> Option<String> {
        let leaves_out = !self.source.left_out.is_empty() || !self.exclude.is_empty() || read.skepignore;
        leaves_out.then(|| {
            format!(
                "The id of commit {} is made over the files left out of it too, so whoever has the rest of the commit can, for good, try guesses at their words against it. Where a secret stands in one, make the secret useless first, take the file out by a commit, and import that commit.",
                read.commit
            )
        })
    }

    /// Says how many e-mail addresses go out with the files' words, which files
    /// hold the most, and which were not searched (TREE-RECORD-1697,
    /// TREE-RECORD-1698).
    fn addresses_told(&self) -> Vec<String> {
        let entries = &self.source.entries;
        let mut holding: Vec<(u64, &str)> = entries.iter().filter_map(|entry| Some((addresses_in(entry).filter(|n| *n > 0)?, entry.path.as_str()))).collect();
        holding.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        let n: u64 = holding.iter().map(|(n, _)| n).sum();
        let mut lines = Vec::new();
        if n > 0 {
            let most: Vec<String> = holding.iter().take(MOST).map(|(n, path)| format!("{} ({n})", shown(path.as_bytes()))).collect();
            lines.push(format!(
                "{} {} in these files, and will be published as {}. {}: {}.",
                several(n, "e-mail address", "e-mail addresses"),
                told(n, "stands", "stand"),
                told(n, "it stands", "they stand"),
                if holding.len() > MOST { "Most of them in" } else { "In" },
                most.join(", ")
            ));
        }
        let of = |utf16: bool| entries.iter().filter(move |entry| matches!(&entry.content, Content::File { upload, reading, .. } if if utf16 { !upload && reading.form == Form::Utf16 } else { *upload })).map(|entry| &entry.path).collect::<Vec<&String>>();
        let (sent, utf16) = (of(false), of(true));
        let mut not_searched = Vec::new();
        if !sent.is_empty() {
            not_searched.push("the files sent by upload".to_string());
        }
        if !utf16.is_empty() {
            not_searched.push(format!("the files in UTF-16, {}", list(utf16)));
        }
        if !not_searched.is_empty() {
            lines.push(format!("Not searched for e-mail addresses: {}.", not_searched.join("; and ")));
        }
        lines
    }

    /// Names each e-mail address that stands in a path, a symlink's target, the
    /// branch's name or the project's, with the act that keeps it out
    /// (TREE-RECORD-1965, TREE-RECORD-1966).
    fn addresses_in_names(&self, read: &Committed) -> Vec<String> {
        // Which files a pattern takes: those beside each other share one often.
        let mut takes: BTreeMap<Vec<u8>, Vec<&String>> = BTreeMap::new();
        let mut lines = Vec::new();
        let mut tell = |bytes: &[u8], what: String, act: String| {
            for found in find(bytes) {
                lines.push(format!("The e-mail address {} stands in {what}. It comes in as it stands, and is public for good. {act}", shown(&bytes[found])));
            }
        };
        for entry in &self.source.entries {
            let path = entry.path.as_bytes();
            let target = if let Content::Symlink { target } = &entry.content { &target[..] } else { b"" };
            if find(path).is_empty() && find(target).is_empty() {
                continue;
            }
            let pattern = pattern_without_addresses(path);
            let option = quoted(&format!("--exclude {}", crate::sheet::shell_word(&shown(&pattern))));
            let others: Vec<&String> = takes.entry(pattern).or_insert_with_key(|pattern| self.taken_by(pattern)).iter().copied().filter(|taken| **taken != entry.path).collect();
            let takes = match others.len() {
                0 => "It takes no other file that comes in.".to_string(),
                n => format!("It leaves out {} more with it: {}{}.", several(n as u64, "file", "files"), list(others.into_iter().take(MOST)), if n > MOST { format!(", and {} others", n - MOST) } else { String::new() }),
            };
            let excludes = format!("An `--exclude` that does not spell it keeps it out: {option}. {takes}");
            tell(path, format!("the path {}", shown(path)), excludes.clone());
            tell(target, format!("what the symlink {} points to, {}", shown(path), shown(target)), excludes);
        }
        if let Some(reference) = &read.reference {
            tell(reference, format!("the branch's name, {}", shown(reference)), format!("`--git {}`, with no `--ref`, keeps it out: the project then follows no branch.", read.commit));
        }
        tell(&self.label, format!("the project's name, {}", shown(&self.label)), "`--name` gives it another.".to_string());
        lines
    }

    /// Returns the path of each file and symlink that comes in and that `pattern` would
    /// leave out, by its own name or a folder's.
    pub(super) fn taken_by(&self, pattern: &[u8]) -> Vec<&String> {
        let Ok(patterns) = Patterns::given(&[pattern.to_vec()]) else { return Vec::new() };
        let takes = |path: &[u8]| patterns.deciding(path, false).is_some() || folders_above(path).any(|folder| !folder.is_empty() && patterns.deciding(folder, true).is_some());
        self.source.entries.iter().map(|entry| &entry.path).filter(|path| takes(path.as_bytes())).collect()
    }

    /// Returns the line that makes the same project, following `reference` or none.
    fn other_line(&self, reference: Option<&[u8]>) -> String {
        let rule = &self.rule;
        self.typed.makes(Options { published: true, rule, name: self.named.then_some(&self.label[..]), reference, proof: None }, false)
    }

    /// Says whether the project will follow a branch, either way, and gives the
    /// line that makes the other (TREE-RECORD-1826, TREE-RECORD-1703).
    fn which_branch(&self, read: &Committed, publishing: &Publishing) -> Vec<String> {
        match &read.reference {
            Some(reference) => self.follows(read, reference, publishing),
            None => self.follows_none(read, publishing),
        }
    }

    fn follows(&self, read: &Committed, reference: &[u8], publishing: &Publishing) -> Vec<String> {
        let branch = shown(reference);
        let mut lines = vec![format!(
            "This project will follow {branch}. Whoever can write to that branch, an agent of yours among them, then chooses what each sync publishes in your name, for good, with only the check for secrets between. No limit you set on what an agent publishes holds back what it puts there."
        )];
        lines.push("It moves only when somebody runs `skep sync`, which this build does not have yet: a commit or a push alone moves nothing. Until it stands there is nothing to do but to wait, or to publish another project as said below.".to_string());
        lines.push(format!(
            "While it follows the branch no change can be begun in it in skep. To end the following: `skep import {} --git {} --replace --tree <the project's address>`, which this build does not have yet. Meanwhile nothing moves the project, so nothing is lost by waiting.",
            crate::sheet::shell_path(&read.root),
            read.commit
        ));
        lines.push("With each later commit go public, for good, its message, the names of its authors and its committer, and when it was made and recorded, with the time zones. E-mail addresses are taken out of the messages and the names; one inside a file comes in as it stands. A commit's id is made over the addresses too, so whoever guesses one can check the guess, for good.".to_string());
        match &publishing.branches {
            Ok(Branches { has_a_remote: true, remote, .. }) if reference.starts_with(b"refs/heads/") => lines.push(format!(
                "Each sync publishes what stands on this branch here, pushed or not. {}",
                match remote {
                    Some(remote) => format!("To follow only what is pushed: {}.", quoted(&self.other_line(Some(remote.as_bytes())))),
                    None => "To follow only what is pushed, push this commit first, and name the remote's branch by `--ref`.".to_string(),
                }
            )),
            Err(why) => lines.push(format!("Whether this repository has a remote, so that a sync would publish what is not pushed yet, is not known: {why}.")),
            Ok(_) => {}
        }
        lines.push(format!("The other project, which follows no branch and is changed in skep: {}.", quoted(&self.other_line(None))));
        lines
    }

    fn follows_none(&self, read: &Committed, publishing: &Publishing) -> Vec<String> {
        let why = match read.named_by {
            NamedBy::Id => "the commit was named by its id",
            NamedBy::Tag => "the commit was named by a tag",
            NamedBy::Head => "HEAD is on no branch",
            NamedBy::Expression => "the commit was named by an expression, and by no branch",
            // A branch gives its name, unless no name of it is a text.
            NamedBy::Branch => "the commit came by no branch's name",
        };
        let mut lines = vec![format!("This project will follow no branch, since {why}: no commit brings anything into it. It is to be changed in skep, once a build of skep can land a change, which this one cannot.")];
        lines.push("No edit made in skep to one of these files is published by itself: each goes out as a change that lands, an urgent fix too. Until this build has that act there is nothing to do but to wait, or to publish another project as said below.".to_string());
        lines.push("This project names no judge yet. Until a record in it names one, and you have said yes to that, no other change made in skep can land in it. This build has no act that names one yet, and nothing waits on it before a change can land.".to_string());
        lines.push(match &publishing.branches {
            Ok(Branches { own: Some(branch), .. } | Branches { own: None, remote: Some(branch), .. }) => format!("The other project, which follows a branch: {}.", quoted(&self.other_line(Some(branch.as_bytes())))),
            Ok(_) => "The other project, which follows a branch, takes a branch that holds this commit on its line of first parents, and none here does.".to_string(),
            Err(why) => format!("The other project, which follows a branch, is made with `--ref` and a branch that holds this commit. Which do is not known: {why}."),
        });
        lines
    }

    /// Says what a stop leaves, and how one goes on (SOURCE-CLIENT-1633).
    fn where_a_public_one_stops(&self) -> Vec<String> {
        let read = who_reads(self.told.trusts_its_machine.as_ref().ok().copied());
        vec![
            format!(
                "A stop leaves public what was published by then. First goes out what the record says of the project, with the names of all its files, and then the files' words, in the order of their paths; then a page for each file. Once a word is public, {} goes on from there, by this commit's id, from any clone that holds it, and publishes no word twice.",
                quoted(&self.typed.goes_on())
            ),
            format!(
                "Where it stops before any word is public, an empty page may stay listed as a project: `skep import --abandon --tree <address>` gives it up, with the address that the stop's answer gives. What it had gathered by then stays on this board for good, in a private draft: {read} can read it."
            ),
        ]
    }

    /// Returns the line that makes another project of a later commit, by the same
    /// options and following the same branch or none.
    pub(in crate::tree) fn another_beside_it(&self, read: &Committed) -> String {
        let revision = read.reference.as_ref().map_or_else(|| "<a later commit's id>".to_string(), |reference| crate::sheet::shell_word(&shown(reference)));
        let options = Options { published: true, rule: &self.rule, name: self.named.then_some(&self.label[..]), reference: None, proof: None };
        quoted(&self.typed.over_revision(&revision).makes(options, false))
    }

    /// Says what a lost or stolen key means where the account has no anchor
    /// (TREE-RECORD-1853).
    fn with_no_anchor(&self, publishing: &Publishing) -> Option<String> {
        let account = self.told.account.as_deref().unwrap_or("the account");
        match &publishing.anchored {
            Ok(true) => None,
            Ok(false) => Some(format!("{account} has no anchor. This project stays with that account: once its last key is lost nobody can write the project any more, and whoever steals the key writes it for good.")),
            Err(why) => Some(format!("Whether {account} has an anchor, without which a lost key leaves the project with no writer and a stolen one leaves it with the thief, is not known: {why}.")),
        }
    }

    /// Says what is not as in the look that the account has, and what stays with
    /// it (TREE-RECORD-1823, SOURCE-CLIENT-1525).
    fn beside_the_look(&self, publishing: &Publishing) -> Vec<String> {
        let look = match &publishing.look {
            Ok(Some(look)) => look,
            Ok(None) => return Vec::new(),
            Err(why) => return vec![format!("Whether you have a look at these files is not known: {why}.")],
        };
        let of_day = look.listed.started.and_then(|moment| moment.time).map_or_else(String::new, |time| format!(" of {}", day(time)));
        let name = format!("Your newest look{of_day}, {}", look.listed.tree.address);
        let beside = match &look.of {
            LookOf::Another(commit) => format!("{name}, is of another commit, {commit}."),
            LookOf::NotCompared { another, why } => format!("{name}, is of {}. What has come, changed or gone since is not known: {why}.", another.as_ref().map_or_else(|| "this commit".to_string(), |commit| format!("another commit, {commit}"))),
            LookOf::Same { come, changed, gone } if come.is_empty() && changed.is_empty() && gone.is_empty() => format!("{name}, is of this commit, and nothing has come, changed or gone since."),
            LookOf::Same { come, changed, gone } => {
                let told: Vec<String> = [("come", come), ("changed", changed), ("gone", gone)].into_iter().filter(|(_, paths)| !paths.is_empty()).map(|(what, paths)| format!("{what}: {}", list(paths))).collect();
                format!("{name}, is of this commit. Since then have {}.", told.join("; "))
            }
        };
        vec![beside, "The look stays a look as it is, and the links made on it stay on it: the published project is made of new words beside it.".to_string()]
    }

    // ── the document ──────────────────────────────────────────────────

    /// Puts what only a published plan says into its document.
    pub(super) fn put_what_is_public(&self, members: &mut Map<String, Value>) {
        let Some((read, publishing)) = self.of_a_commit() else { return };
        let mut put = |name: &str, value: Value| members.insert(name.to_string(), value);
        put("venue", match &publishing.venue {
            Ok(Venue::Served) => json!("served"),
            Ok(Venue::Notebook { on_a_network: false }) => json!("notebook"),
            Ok(Venue::Notebook { on_a_network: true }) => json!("notebook_on_a_network"),
            Err(_) => Value::Null,
        });
        put("anchored", json!(publishing.anchored.as_ref().ok()));
        put("follows", json!(read.reference.as_ref().map(|reference| shown(reference))));
        put("folders", json!(self.in_folders()));
        let others = publishing.others.as_ref().ok().map(|others| {
            let of = |other: &Other| {
                let mut of = row(&other.listed);
                of["stands"] = json!(other.stands.word());
                of["commit"] = json!(other.commit);
                of["held_here"] = json!(other.held_here);
                if let Stands::Unread(why) = &other.stands {
                    of["wrong"] = json!(why);
                }
                of
            };
            others.iter().map(of).collect::<Vec<Value>>()
        });
        put("trees", json!(others));
        put("look", match &publishing.look {
            Ok(Some(BesideLook { listed, of })) => {
                let mut of_it = row(listed);
                match of {
                    LookOf::Another(commit) => of_it["commit"] = json!(commit),
                    LookOf::NotCompared { another, why } => {
                        of_it["commit"] = json!(another.as_ref().unwrap_or(&read.commit));
                        of_it["not_compared"] = json!(why);
                    }
                    LookOf::Same { come, changed, gone } => {
                        of_it["commit"] = json!(read.commit);
                        of_it["since"] = json!({"come": come, "changed": changed, "gone": gone});
                    }
                }
                of_it
            }
            _ => Value::Null,
        });
        let digest = self.digest();
        put("digest", json!(digest.as_ref().ok()));
        put("no_digest", json!(digest.err()));
        if let Some(Value::Array(files)) = members.get_mut("files") {
            for (file, entry) in files.iter_mut().zip(&self.source.entries) {
                file["e_mail_addresses"] = json!(addresses_in(entry));
            }
        }
    }

    /// Returns the names that a published plan tells beside those that come in.
    pub(super) fn others_names(publishing: Option<&Publishing>) -> Vec<&[u8]> {
        let Some(publishing) = publishing else { return Vec::new() };
        let others = publishing.others.iter().flatten().map(|other| &other.listed);
        let look = publishing.look.iter().flatten();
        let gone = look.clone().filter_map(|look| if let LookOf::Same { gone, .. } = &look.of { Some(gone) } else { None }).flatten().map(|path| path.as_bytes());
        others.chain(look.map(|look| &look.listed)).filter_map(|listed| listed.label.as_deref()).chain(gone).collect()
    }
}

/// Returns the words for a part of the rule by which files are left out.
fn part_of_the_rule(arm: Arm) -> &'static str {
    match arm {
        Arm::Path => "a name that no tree can hold",
        Arm::Kind => "a kind of thing that an import does not take",
        Arm::Exclude => "your patterns",
        Arm::Ignore => "an ignore file",
        Arm::Binary => "the board's cap for one file",
    }
}

/// Returns an `--exclude` pattern that takes `path` and spells no e-mail address
/// of it. Every folder stands in it as it is called, and in the one name that holds
/// the `@` of an address `*@*` stands for the address: so it takes no more than the
/// names beside it that have an `@` too.
fn pattern_without_addresses(path: &[u8]) -> Vec<u8> {
    let narrow = with_for_addresses(path, b"*@*");
    // An address between a `<` and a `>` is one by those two alone.
    if find(&narrow).is_empty() { narrow } else { with_for_addresses(path, b"*") }
}

/// Returns the pattern that takes `path` as it stands, but for `stands_for` in the
/// place of what an address is of the name that holds its `@`.
fn with_for_addresses(path: &[u8], stands_for: &[u8]) -> Vec<u8> {
    let found = find(path);
    // A space is spelled apart at a pattern's end alone, so each piece but the last is
    // spelled with a byte behind it.
    let as_it_is = |from: usize, to: usize| {
        let spelled = if to == path.len() { pattern_of(&path[from..to], false) } else { pattern_of(&[&path[from..to], b"/"].concat(), false) };
        let upto = spelled.len() - usize::from(to < path.len());
        spelled[1..upto].to_vec()
    };
    let (mut pattern, mut start) = (Vec::new(), 0);
    for name in path.split(|byte| *byte == b'/') {
        let end = start + name.len();
        pattern.push(b'/');
        for one in &found {
            // The name of an address goes over a slash.
            let (from, to) = (one.start.clamp(start, end), one.end.clamp(start, end));
            if path[from..to].contains(&b'@') {
                pattern.extend(as_it_is(start, from));
                pattern.extend(stands_for);
                start = to;
            }
        }
        pattern.extend(as_it_is(start, end));
        start = end + 1;
    }
    pattern
}

#[cfg(test)]
mod tests;
