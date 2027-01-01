//! What is said before a commit or a folder is published, and what its yes is given
//! to.
//!
//! A publication cannot be taken back, so whoever gives the yes has read all that
//! goes out for good, and what it brings with it (TREE-RECORD-1685). After the
//! list of the files stand together, next to the yes, the lines that the choice
//! turns on (`Plan::choice`): first the projects of the account that may be this
//! one, then who can read it and what they may do with it, what the record will
//! tell, the e-mail addresses that go out, which branch the project will follow or
//! what keeps it from one, what stays in git, what a stop leaves, what can still
//! be done afterwards, and last what can be done instead. A folder has more said of
//! it (`folder`): by what it was read, how it stands to its commit, and what it is once
//! it is published.
//!
//! **A clause with nothing in it is not there.** An act that this build does not
//! have yet is named as that.
//!
//! **What only a published plan asks** stands in [`Publishing`]. Each answer that
//! is not there gives the reason in its place, and a plan that lacks one has no
//! digest ([`Plan::digest`], TREE-RECORD-1958).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::addresses::find;
use super::afterwards::{taken_out_later, what_changes_it};
use super::digest::{Digest, GOES_ON, LOOKS, LOOKS_ON, PUBLISHES};
use super::folder::becomes;
use super::said::{at_time, day, row, several, told, who_reads};
use super::statement::{commit_of, Commit};
use super::{OfGit, Plan};
use crate::board::Venue;
use crate::leak_gate::LetPass;
use crate::share::Grantee;
use crate::tree::home::Listed;
use crate::tree::source::class::{Arm, Form, Why};
use crate::tree::source::commit::{Branches, NamedBy};
use crate::tree::source::folder::{By, WorkTree};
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
    /// The folder that it was made of, where that is the one that the line names or its
    /// repository's root: told by the folder's name and path, which another machine can
    /// have too, or by its record.
    pub made_of: Option<PathBuf>,
    /// Whether the folder's own record alone tells it, which a copy of a folder holds too.
    pub by_its_record: bool,
}

/// A finished look, beside what a published import would bring in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BesideLook {
    /// The look.
    pub listed: Listed,
    /// What it is of.
    pub of: LookOf,
}

/// What a look is of, beside what comes in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookOf {
    /// The same commit, or the same folder: each path that has come, changed or gone since.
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

/// What a plan of a published import leaves untried.
pub(in crate::tree) const NO_PROOF: &str = "Whether the disk can hold these files as they are was not tried: the import tries it before it sends anything, in the folder that it proves them in. No sending was tried, and no write.";

/// What is so of a project that follows no branch, which is changed in skep alone.
pub(super) const IN_SKEP_ALONE: [&str; 2] = [
    "No edit made in skep to one of these files is published by itself: each goes out as a change that lands, an urgent fix too. `skep change` begins one, `skep edit-text` edits in it and `skep seal` hands it in; a judge says yes to it by `skep judge`, and you then land it by `skep land`.",
    "This project names no judge yet, an account whose yes each change made in skep needs before it lands. Its file `.skep-judges.json` names them, and counts once a change of that file has landed on your own yes: until then no other change made in skep can land in it. This build lands no new file, so a project gets a judge only where that file comes in with it.",
];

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
    /// Returns what a published plan is told besides; `None` for any other plan.
    fn publishing(&self) -> Option<&Publishing> {
        self.ground.publishing.as_ref().filter(|_| self.published)
    }

    /// Returns whether the plan is one that a yes can be given to: of what is to be
    /// published.
    pub(in crate::tree) fn publishes(&self) -> bool {
        self.publishing().is_some()
    }

    /// Returns the commit that the record names, whole, by which a clean checkout is told
    /// as a commit is; and the root of its repository.
    pub(in crate::tree) fn names_a_commit(&self) -> Option<(Commit<'_>, &Path)> {
        let root = match &self.source.origin {
            Origin::Commit(read) => &read.root,
            Origin::Folder(folder) => if let By::Git(WorkTree { root, .. }) = &folder.by { root } else { &folder.real },
        };
        let commit = match &self.recorded {
            Some(OfGit { commit, reference, git_version }) => commit.as_deref().map(|id| Commit { id, reference: reference.as_deref(), git_version: git_version.as_deref() }),
            None => commit_of(&self.source.origin),
        };
        commit.map(|commit| (commit, root.as_path()))
    }

    /// Returns what stands behind the row of `entry`, of a plan that publishes: how
    /// many e-mail addresses stand in the file, or that it was not searched.
    pub(super) fn beside_the_row(&self, entry: &Entry) -> String {
        if !self.publishes() {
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
        if !self.published {
            return self.digest_of_a_look();
        }
        let Some(publishing) = self.publishing() else { return Err(vec!["what the board says of it is not known".to_string()]) };
        if self.holds_what_head_lacks().is_some() {
            lacks.push("this folder holds what no commit that HEAD names does, and the line does not say `--allow-dirty`".to_string());
        }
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
        self.put_what_comes_in(&mut digest, chain, account, "published");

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

    /// Returns the digest of a private import that another account would read at once
    /// (TREE-RECORD-1967): over what a published one's is, and over who holds a grant of
    /// the whole account. Any other private import waits for no yes, and has none.
    fn digest_of_a_look(&self) -> Result<String, Vec<String>> {
        if self.read_at_once_by().is_empty() {
            return Err(vec!["this import waits for no yes".to_string()]);
        }
        let mut lacks = Vec::new();
        if self.source.entries.is_empty() {
            lacks.push("no file comes in".to_string());
        }
        let chain = self.ground.board.as_ref().and_then(|board| board.chain.as_ref());
        if chain.is_none() {
            lacks.push("which board this is was not read".to_string());
        }
        lacks.extend(self.ground.trees.as_ref().err().map(|why| format!("which trees of yours stand is not known: {why}")));
        let (true, Some(chain), Ok(account), Ok(trees), Ok(readers)) = (lacks.is_empty(), chain, &self.told.account, &self.ground.trees, &self.ground.readers) else { return Err(lacks) };
        let mut digest = Digest::of(if self.since.is_some() { LOOKS_ON } else { LOOKS });
        digest.maybe(self.of_look.as_ref());
        self.put_what_comes_in(&mut digest, chain, account, "private");
        digest.list(readers.iter(), |digest, reader| digest.field(reader.text()));
        let named: Vec<&Listed> = trees.iter().chain(&self.ground.older_look).chain(self.ground.unread.iter().map(|(tree, _)| tree)).collect();
        digest.list(named.into_iter(), |digest, tree| digest.tree(tree));
        Ok(digest.end())
    }

    /// Returns who reads each word of a private import as it comes in, being neither the
    /// account itself nor one above it or beneath: by a grant of the whole account, which
    /// takes in what is yet to be made.
    pub(in crate::tree) fn read_at_once_by(&self) -> Vec<&Grantee> {
        let (Ok(readers), Ok(account), false) = (&self.ground.readers, &self.told.account, self.published) else { return Vec::new() };
        let beneath = |one: &str, other: &str| one == other || one.starts_with(&format!("{other}."));
        let is_kin = |reader: &str| beneath(reader, account) || beneath(account, reader);
        readers.iter().filter(|reader| reader.account().is_none_or(|reader| !is_kin(&reader.to_string()))).collect()
    }

    /// Puts all that would come in into `digest`, by which board and account, as what
    /// `kind` of tree.
    fn put_what_comes_in(&self, digest: &mut Digest, chain: &str, account: &str, kind: &str) {
        digest.field(chain);
        digest.field(self.ground.board.as_ref().map_or("", |board| &board.origin));
        digest.field(account);
        digest.field(kind);
        digest.field(&self.label);
        digest.field(&self.statement);
        // Which folder it is of the private draft says, and the folder's own record.
        digest.maybe(self.a_folder().map(|folder| &folder.key.path_sha256));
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
    }

    // ── the lines of the choice ───────────────────────────────────────

    /// Returns the lines that the choice turns on, next to the yes; nothing for a
    /// plan of another kind.
    pub(super) fn choice(&self) -> Option<Vec<String>> {
        let publishing = self.publishing()?;
        let named = self.names_a_commit();
        if let Some(tree) = &self.goes_on_with {
            return Some(self.choice_to_go_on(tree, publishing));
        }
        let mut lines = self.beside_others(publishing);
        lines.push(self.who_can_read(publishing));
        lines.push("Every account on this board may link to these words and quote them in documents of its own, and an account on another board may link to them from there, for good. Each such link and quotation is its maker's, and you cannot take it off.".to_string());
        lines.extend(self.writes_to().map(|line| format!("{line} The project is called {}.", shown(&self.label))));
        lines.extend(self.opening());
        lines.extend(self.a_folder().map(|folder| self.folder(folder)).unwrap_or_default());
        lines.push(self.counted());
        lines.extend(self.record_tells());
        lines.extend(self.a_draft_keeps());
        lines.extend(self.lines_that_go_out());
        lines.extend(self.guesses_at_the_id());
        lines.extend(self.addresses_told());
        lines.extend(self.addresses_in_names());
        lines.extend(self.uploaded());
        lines.extend(self.unfinished());
        lines.extend(self.which_branch(publishing));
        if self.is_in_git() {
            lines.push("One state comes in, and no history: the commits up to it, their messages and who wrote each line stay in git. The record says that it names no authors, and no later act gives them to this project.".to_string());
        }
        lines.extend(self.where_a_public_one_stops());
        lines.push(what_changes_it(named.as_ref().is_some_and(|(commit, _)| commit.reference.is_some()), &self.another_beside_it()));
        lines.push(taken_out_later(named.as_ref().map(|(commit, root)| (commit.id, commit.reference.is_some(), *root)), None));
        if let Some(folder) = self.a_folder() {
            lines.extend(becomes(&self.typed, &folder.real, named.as_ref().and_then(|(commit, _)| commit.reference), None, None));
        }
        lines.extend(self.with_no_anchor(publishing));
        match (&self.editions, &self.told.bound) {
            (Some(editions), _) => lines.push(format!("Its record has {}, and goes out in {}. A position is one byte of text, or one whole file that was sent by the upload.", several(self.words.positions, "position", "positions"), several(editions.len() as u64, "part", "parts"))),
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
        lines.push(format!(
            "What can be done instead: `--private` in the place of `--published` makes a private look of the same files, for you to read, and publishes nothing.{}",
            if self.matches.is_empty() { "" } else { " What was found above comes in with it, and stays on this board for good, private." }
        ));
        Some(lines)
    }

    /// Returns the lines that the choice to go on with the import of `tree` turns on:
    /// what of it is public already, what is still to go, and that nothing else goes
    /// (SOURCE-CLIENT-1612).
    fn choice_to_go_on(&self, tree: &str, publishing: &Publishing) -> Vec<String> {
        let mut lines: Vec<String> = self.writes_to().map(|line| format!("{line} The project is called {}, and is {tree}.", shown(&self.label))).into_iter().collect();
        lines.extend(self.opening());
        lines.extend(self.so_far.iter().cloned());
        lines.extend(self.since.as_ref().filter(|_| self.a_folder().is_some()).map(|since| since.beside_a_project(self.names_a_commit().is_some_and(|(commit, _)| commit.reference.is_some()))).unwrap_or_default());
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
        let Other { listed, stands, commit, held_here, made_of, by_its_record } = other;
        let address = &listed.tree.address;
        let name = listed.label.as_deref().map_or_else(|| address.clone(), |label| format!("{} ({address})", shown(label)));
        let of = match (commit, held_here, made_of) {
            (Some(commit), true, None) => format!("commit {commit} of this repository"),
            (Some(commit), false, None) => format!("commit {commit}, which this repository does not hold"),
            (commit, _, Some(at)) => format!(
                "the folder {}{}, or of {}",
                shown(at.as_os_str().as_encoded_bytes()),
                commit.as_ref().map_or_else(String::new, |commit| format!(" at commit {commit}")),
                if *by_its_record { "one that this is a copy of, as the `.skep-folder` in it says" } else { "one at the same path on another machine" }
            ),
            (None, _, None) => "a folder, which its public record does not name".to_string(),
        };
        let gives_up = quoted(&self.typed.gives_up_tree(address));
        match stands {
            Stands::Whole => format!("Your published project {name} {} {of}. No commit and no folder brings it up to date yet: `skep sync {address}`, which would, is an act that this build does not have. Where it follows no branch, a change made in skep brings changed words of its text files in. Anything else goes out as this import has it: as another project beside it, with every word published again.", if made_of.is_some() || commit.is_none() { "is of" } else { "already holds" }),
            Stands::Stopped => {
                let goes_on = match (commit, held_here, made_of) {
                    (_, _, Some(at)) => format!("To go on with it: {}.", quoted(&self.typed.over_folder(at).goes_on())),
                    (Some(commit), true, None) => format!("To go on with it: {}.", quoted(&self.typed.over_commit(commit).goes_on())),
                    (Some(commit), false, None) => format!("To go on with it, in a clone that holds that commit: {}.", quoted(&self.typed.over_words(".").over_commit(commit).goes_on())),
                    (None, _, None) => format!("It is gone on with in the folder that it was begun of, by {}.", quoted(&self.typed.over_words(".").goes_on())),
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
        let mut tells = Vec::new();
        if let Some(folder) = self.a_folder() {
            tells.push(format!("that the files came from a folder, without where it stands{}", if self.named || folder.key.name != self.label { " or what it is called" } else { "; what the project is called, which is this folder's own name where `--name` gives no other" }));
        }
        if !self.exclude.is_empty() {
            tells.push(format!("the patterns you left files out by, {}, and a pattern can itself give a file's name", self.exclude.iter().map(|pattern| shown(pattern)).collect::<Vec<String>>().join(", ")));
        }
        if let Some((commit, _)) = self.names_a_commit() {
            let mut named = vec![format!("the commit, {}", commit.id)];
            named.extend(commit.reference.map(|reference| format!("its branch, {}", shown(reference))));
            named.extend(commit.git_version.map(|version| format!("git's version, {version}")));
            let last = if named.len() > 1 { named.pop() } else { None };
            tells.push(named.join(", ") + &last.map_or_else(String::new, |last| format!(", and {last}")));
        }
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

    /// Says what of a folder stays behind in private, for good (TREE-RECORD-1771): the
    /// record tells of none of it.
    fn a_draft_keeps(&self) -> Option<String> {
        self.a_folder()?;
        let read = who_reads(self.told.trusts_its_machine.as_ref().ok().copied());
        // A secret in that name goes out nowhere, so it is told here and stops nothing.
        let holds: Vec<String> = self.in_private.iter().map(|kind| kind.told().to_string()).collect();
        let holds = if holds.is_empty() { String::new() } else { format!(" The folder's own name holds {}, and stands in that draft and in no public word.", holds.join(" and ")) };
        Some(format!("One private draft stays on this board for good: it lists what was taken of this folder, each file by its path, its size and a fingerprint, with the folder's name and a fingerprint of its path, so that a later line here finds the project. {}{holds}", super::said::sentence(&format!("{read} can read it"))))
    }

    /// Says what the commit's id lets a reader check of what was left out
    /// (TREE-RECORD-1879).
    fn guesses_at_the_id(&self) -> Option<String> {
        let (commit, _) = self.names_a_commit()?;
        let leaves_out = match &self.source.origin {
            Origin::Commit(read) => !self.source.left_out.is_empty() || !self.exclude.is_empty() || read.skepignore,
            Origin::Folder(folder) => matches!(&folder.by, By::Git(WorkTree { head: Some(head), .. }) if head.leaves_out),
        };
        leaves_out.then(|| {
            format!(
                "The id of commit {} is made over the files left out of it too, so whoever has the rest of the commit can, for good, try guesses at their words against it. Where a secret stands in one, make the secret useless first, take the file out by a commit, and import that commit.",
                commit.id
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
    fn addresses_in_names(&self) -> Vec<String> {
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
        if let Some((Commit { id, reference: Some(reference), .. }, _)) = self.names_a_commit() {
            tell(reference, format!("the branch's name, {}", shown(reference)), format!("`--git {id}`, with no `--ref`, keeps it out: the project then follows no branch."));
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

    /// Returns the line that makes the same project of the commit `commit`, following
    /// `reference` or none.
    fn other_line(&self, commit: &str, reference: Option<&[u8]>) -> String {
        let rule = &self.rule;
        self.typed.over_commit(commit).makes(Options { published: true, rule, name: self.named.then_some(&self.label[..]), reference, proof: None, allow_dirty: false }, false)
    }

    /// Returns whether the files come of a repository that has a commit.
    fn is_in_git(&self) -> bool {
        match &self.source.origin {
            Origin::Commit(_) => true,
            Origin::Folder(folder) => matches!(&folder.by, By::Git(WorkTree { head: Some(_), .. })),
        }
    }

    /// Says whether the project will follow a branch, either way, and gives the
    /// line that makes the other (TREE-RECORD-1826, TREE-RECORD-1703).
    fn which_branch(&self, publishing: &Publishing) -> Vec<String> {
        match (self.names_a_commit(), self.a_folder()) {
            (Some((Commit { id, reference: Some(reference), .. }, root)), _) => self.follows(id, root, reference, publishing),
            (Some((Commit { id, .. }, _)), _) => self.follows_none(id, publishing),
            (None, Some(folder)) => self.follows_no_commit(folder),
            (None, None) => Vec::new(),
        }
    }

    fn follows(&self, commit: &str, root: &Path, reference: &[u8], publishing: &Publishing) -> Vec<String> {
        let branch = shown(reference);
        let mut lines = vec![format!(
            "This project will follow {branch}. Whoever can write to that branch, an agent of yours among them, then chooses what each sync publishes in your name, for good, with only the check for secrets between. No limit you set on what an agent publishes holds back what it puts there."
        )];
        lines.push("It moves only when somebody runs `skep sync`, which this build does not have yet: a commit or a push alone moves nothing. Until it stands there is nothing to do but to wait, or to publish another project as said below.".to_string());
        lines.push(format!(
            "While it follows the branch no change can be begun in it in skep. To end the following is an act that this build does not have yet: `skep import {} --git {commit} --replace --tree <the project's address>`. Meanwhile nothing moves the project, so nothing is lost by waiting.",
            crate::sheet::shell_path(root),
        ));
        lines.push("Whoever syncs it later publishes, for good, each commit that has come since: its message, the names of its authors and its committer, and when it was made and recorded, with the time zones. E-mail addresses are taken out of the messages and the names; one inside a file comes in as it stands. A commit's id is made over the addresses too, so whoever guesses one can check the guess, for good.".to_string());
        match &publishing.branches {
            Ok(Branches { has_a_remote: true, remote, .. }) if reference.starts_with(b"refs/heads/") => lines.push(format!(
                "Each sync publishes what stands on this branch here, pushed or not. {}",
                match remote {
                    Some(remote) => format!("To follow only what is pushed: {}.", quoted(&self.other_line(commit, Some(remote.as_bytes())))),
                    None => "To follow only what is pushed, push this commit first, and name the remote's branch by `--ref`.".to_string(),
                }
            )),
            Err(why) => lines.push(format!("Whether this repository has a remote, so that a sync would publish what is not pushed yet, is not known: {why}.")),
            Ok(_) => {}
        }
        lines.push(format!("To have the project follow no branch instead: {}. Such a one is changed in skep, by changes that land.", quoted(&self.other_line(commit, None))));
        lines
    }

    fn follows_none(&self, commit: &str, publishing: &Publishing) -> Vec<String> {
        let named_by = if let Origin::Commit(read) = &self.source.origin { read.named_by } else { NamedBy::Head };
        let why = match named_by {
            NamedBy::Id => "the commit was named by its id",
            NamedBy::Tag => "the commit was named by a tag",
            NamedBy::Head => "HEAD is on no branch",
            NamedBy::Expression => "the commit was named by an expression, and by no branch",
            // A branch gives its name, unless no name of it is a text.
            NamedBy::Branch => "the commit came by no branch's name",
        };
        let mut lines = vec![format!("This project will follow no branch, since {why}: no commit brings anything into it. It is changed in skep, by changes that land.")];
        lines.extend(IN_SKEP_ALONE.map(str::to_string));
        lines.push(match &publishing.branches {
            Ok(Branches { own: Some(branch), .. } | Branches { own: None, remote: Some(branch), .. }) => format!("To have the project follow a branch instead: {}.", quoted(&self.other_line(commit, Some(branch.as_bytes())))),
            Ok(_) => "To have the project follow a branch instead takes a branch that holds this commit on its line of first parents, and none here does.".to_string(),
            Err(why) => format!("To have the project follow a branch instead, name by `--ref` one that holds this commit. Which do is not known: {why}."),
        });
        lines
    }

    /// Says what a stop leaves, and how one goes on (SOURCE-CLIENT-1633).
    fn where_a_public_one_stops(&self) -> Vec<String> {
        let read = who_reads(self.told.trusts_its_machine.as_ref().ok().copied());
        if self.a_folder().is_some() {
            return self.where_a_folder_stops(&read);
        }
        vec![
            format!(
                "A stop leaves public what was published by then. First goes out what the record says of the project, with the names of all its files, and then the files' words, in the order of their paths; then a page for each file. Once a word is public, {} goes on from there, by this commit's id, from any clone that holds it, and publishes no word twice.",
                quoted(&self.typed.goes_on())
            ),
            format!(
                "Where it stops before any word is public, an empty page may stay listed as a project: {} gives it up, with the address that the stop's answer gives. What it had gathered by then stays on this board for good, in a private draft: {read} can read it.",
                quoted(&self.typed.gives_up_a_tree())
            ),
        ]
    }

    /// Returns the line that makes another project of a later state, by the same options
    /// and following the same branch or none.
    pub(in crate::tree) fn another_beside_it(&self) -> String {
        let Origin::Commit(read) = &self.source.origin else { return self.another_of_the_folder() };
        let revision = read.reference.as_ref().map_or_else(|| "<a later commit's id>".to_string(), |reference| crate::sheet::shell_word(&shown(reference)));
        let options = Options { published: true, rule: &self.rule, name: self.named.then_some(&self.label[..]), reference: None, proof: None, allow_dirty: false };
        quoted(&self.typed.over_revision(&revision).makes(options, false))
    }

    /// Says what a lost or stolen key means where the account has no anchor
    /// (TREE-RECORD-1853).
    fn with_no_anchor(&self, publishing: &Publishing) -> Option<String> {
        let account = self.told.account.as_deref().unwrap_or("the account");
        match &publishing.anchored {
            Ok(true) => None,
            Ok(false) => Some(format!("{account} has no anchor, the file or the sheet by which a lost or a stolen key is replaced. This project stays with that account: once its last key is lost nobody can write the project any more, and whoever steals the key writes it for good.")),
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
        let this = if self.a_folder().is_some() { "these files" } else { "this commit" };
        let beside = match &look.of {
            LookOf::Another(commit) => format!("{name}, is of another commit, {commit}."),
            LookOf::NotCompared { another, why } => format!("{name}, is of {}. What has come, changed or gone since is not known: {why}.", another.as_ref().map_or_else(|| this.to_string(), |commit| format!("another commit, {commit}"))),
            LookOf::Same { come, changed, gone } if come.is_empty() && changed.is_empty() && gone.is_empty() => format!("{name}, is of {this}, and nothing has come, changed or gone since."),
            LookOf::Same { come, changed, gone } => {
                let told: Vec<String> = [("come", come), ("changed", changed), ("gone", gone)].into_iter().filter(|(_, paths)| !paths.is_empty()).map(|(what, paths)| format!("{what}: {}", list(paths))).collect();
                format!("{name}, is of {this}. Since then have {}.", told.join("; "))
            }
        };
        vec![beside, "The look stays a look as it is, and the links made on it stay on it: the published project is made of new words beside it.".to_string()]
    }

    // ── the document ──────────────────────────────────────────────────

    /// Puts what only a published plan says into its document.
    pub(super) fn put_what_is_public(&self, members: &mut Map<String, Value>) {
        let Some(publishing) = self.publishing() else { return };
        let commit = self.names_a_commit().map(|(commit, _)| commit);
        let id = commit.as_ref().map(|commit| commit.id);
        let mut put = |name: &str, value: Value| members.insert(name.to_string(), value);
        put("venue", match &publishing.venue {
            Ok(Venue::Served) => json!("served"),
            Ok(Venue::Notebook { on_a_network: false }) => json!("notebook"),
            Ok(Venue::Notebook { on_a_network: true }) => json!("notebook_on_a_network"),
            Err(_) => Value::Null,
        });
        put("anchored", json!(publishing.anchored.as_ref().ok()));
        put("follows", json!(commit.as_ref().and_then(|commit| commit.reference).map(shown)));
        put("folders", json!(self.in_folders()));
        let others = publishing.others.as_ref().ok().map(|others| {
            let of = |other: &Other| {
                let mut of = row(&other.listed);
                of["stands"] = json!(other.stands.word());
                of["commit"] = json!(other.commit);
                of["held_here"] = json!(other.held_here);
                of["made_of"] = json!(other.made_of.as_ref().map(|at| shown(at.as_os_str().as_encoded_bytes())));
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
                        of_it["commit"] = json!(another.as_deref().or(id));
                        of_it["not_compared"] = json!(why);
                    }
                    LookOf::Same { come, changed, gone } => {
                        of_it["commit"] = json!(id);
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
