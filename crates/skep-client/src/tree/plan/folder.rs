//! What is said of a folder before it is published as it stands, and what it is from
//! then on.
//!
//! A commit is fixed, and a folder is not: so its plan says more than a commit's.
//!
//! **What HEAD does not hold is refused** ([`Plan::holds_what_head_lacks`],
//! TREE-RECORD-1869 to 1871, SOURCE-CLIENT-1710), before any yes: an edit or a new
//! file that nobody meant to publish cannot be taken back once it is out. The refusal
//! names each, and then the two ways on. The first is the line by `--git HEAD`, with
//! what that brings in and by which list it does not go; the second the line that takes
//! the folder as it stands, by `--allow-dirty`. Where there is no commit, or git
//! tracks nothing in the folder, the second stands alone. In a folder of no repository
//! nothing is refused, since there is no commit to hold it to.
//!
//! **A pattern that is given beneath a repository's root is spelled from the root** in
//! the line by `--git HEAD` (`from_the_root`), which reads the whole repository: as it
//! was typed it would leave out another file than the one that was meant.
//!
//! **What the folder is from then on** ([`becomes`], SOURCE-CLIENT-1795,
//! SOURCE-CLIENT-1527) is said with the plan and again in the answer: whose its files
//! are to write, what becomes of an edit made there, and how the folder is the person's
//! alone again.

use std::path::Path;

use super::public::IN_SKEP_ALONE;
use super::said::against;
use super::Plan;
use crate::sheet::{shell_path, shell_word};
use crate::tree::record::FOLDER;
use crate::tree::source::class::Rule;
use crate::tree::source::folder::{By, Folder, Head, WorkTree};
use crate::tree::source::{shown, Origin, Source};
use crate::tree::typed::{Options, Typed};

impl Plan {
    /// Returns the folder that is read as it stands; `None` where a commit is.
    pub(in crate::tree) fn a_folder(&self) -> Option<&Folder> {
        if let Origin::Folder(folder) = &self.source.origin { Some(folder) } else { None }
    }

    /// Returns whether the folder brings in what the commit that HEAD names does not
    /// hold, or that none holds in a repository: what `--allow-dirty` takes all the
    /// same.
    pub(in crate::tree) fn is_dirty(&self) -> bool {
        is_dirty(&self.source)
    }

    /// Returns the refusal of a folder that is to be published and brings in what HEAD
    /// does not hold: what it is, and the ways on; `None` where it does not, or where
    /// the line has `--allow-dirty`.
    pub(in crate::tree) fn holds_what_head_lacks(&self) -> Option<Vec<String>> {
        // A continue takes what the first start took, whatever stands beside HEAD by now.
        let folder = self.a_folder().filter(|_| self.published && self.since.is_none() && !self.given.allow_dirty && self.is_dirty())?;
        let options = Options { published: true, rule: &self.rule, name: self.named.then_some(&self.label[..]), reference: None, proof: self.given.proof.as_deref(), allow_dirty: true };
        let as_it_stands = self.typed.makes(options, self.given.plans);
        const NO_YES: &str = "`--allow-dirty` is no yes, and lets no secret by: the plan is shown first all the same, and the check for secrets looks through every file.";
        let alone = |opens: String| vec![opens, format!("To publish this folder as it stands: `{as_it_stands}`."), NO_YES.to_string()];
        match &folder.by {
            By::ItsFiles => None,
            By::ItsFilesIgnored { root, .. } => Some(alone(format!("Nothing was published: the repository at {} ignores this folder, and git tracks nothing in it.", path(root)))),
            By::Git(WorkTree { head: None, .. }) => Some(alone("Nothing was published: this repository has no commit yet.".to_string())),
            By::Git(tree @ WorkTree { head: Some(head), .. }) => {
                let mut said = vec![format!("Nothing was published: this folder holds what commit {} does not.", head.commit)];
                said.extend(against(head, tree, true));
                said.extend(self.by_the_commit(head, tree));
                said.push(format!("To publish this folder as it stands, with {} named above: `{as_it_stands}`. {NO_YES}", what_it_brings(head)));
                Some(said)
            }
        }
    }

    /// Says how the commit that HEAD names is published in the folder's place, and what
    /// is otherwise then (TREE-RECORD-1871).
    fn by_the_commit(&self, head: &Head, tree: &WorkTree) -> Vec<String> {
        let rule = self.rule.from_the_root(&tree.prefix);
        let options = Options { published: true, rule: rule.as_ref().unwrap_or(&self.rule), name: self.named.then_some(&self.label[..]), reference: None, proof: self.given.proof.as_deref(), allow_dirty: false };
        let line = self.typed.over_revision("HEAD").makes(options, self.given.plans);
        let whole = if tree.prefix.is_empty() { String::new() } else { format!(", the whole repository at {}", path(&tree.root)) };
        let mut said = vec![format!("To publish that commit{whole}, and none of what differs here: `{line}`.")];
        if !tree.prefix.is_empty() && !(self.rule.exclude().is_empty() && self.rule.per_byte().is_empty()) {
            said.push("In that line each pattern and path is spelled from the repository's root, so that it takes what it takes here.".to_string());
        }
        said.extend(head.other_lists.iter().map(|list| format!("{} is not in that commit as it stands here, and would not be gone by: what it leaves out here goes out there, where the commit holds it.", shown(list))));
        said
    }

    /// Says which branch the project of this folder will follow, or why it follows
    /// none, and gives the line that makes the other project; for a folder that names
    /// no commit.
    pub(super) fn follows_no_commit(&self, folder: &Folder) -> Vec<String> {
        let head = if let By::Git(tree) = &folder.by { tree.head.as_ref() } else { None };
        let why = match (&folder.by, head) {
            (By::ItsFiles, _) => "these files are of no git repository".to_string(),
            (By::ItsFilesIgnored { .. }, _) => "git tracks none of these files".to_string(),
            (By::Git(_), None) => "no commit holds these files yet".to_string(),
            (By::Git(tree), Some(_)) if !tree.prefix.is_empty() => "this folder is a part of its repository, and no commit is just that part".to_string(),
            (By::Git(_), Some(head)) => format!("what comes in is not commit {}, whole and unchanged", head.commit),
        };
        let mut lines = vec![format!("This project will follow no branch, since {why}: no commit brings anything into it, and its record names none. It is to be changed in skep, once a build of skep can land a change, which this one cannot.")];
        lines.extend(IN_SKEP_ALONE.map(str::to_string));
        lines.push(match head {
            Some(_) => format!("To make a project that follows a branch instead, publish {}.", self.a_commit_of(folder)),
            None => "A project that follows a branch is made of a git commit, with `--git`.".to_string(),
        });
        lines
    }

    /// Says what a stop of a folder's published import leaves, and what it asks of the
    /// folder (SOURCE-CLIENT-1633, TREE-RECORD-1867).
    pub(super) fn where_a_folder_stops(&self, who_reads: &str) -> Vec<String> {
        vec![
            "No word is public before all of them are gathered. A file that changes or goes before its own words are gathered stops the import, and is named: nothing is public then, and the same line begins anew. One that changes after that alters nothing of what goes out.".to_string(),
            format!("What was gathered when it stops so stays on this board for good, in a private draft: {who_reads} can read it. The next try gathers every word again."),
            format!(
                "Once words go out, a stop leaves public what was published by then: first what the record says of the project, with the names of all its files, and then the files' words, in the order of their paths; then a page for each file. {} goes on from there, in this folder at this path alone, with each file whose words are not public yet as it was, and publishes no word twice.",
                quoted(&self.typed.goes_on())
            ),
            format!("Where it stops between the two, an empty page may stay listed as a project: {} gives it up, with the address that the stop's answer gives.", quoted(&self.typed.gives_up_a_tree())),
        ]
    }

    /// Says how a later state of the folder goes out while no act changes the project
    /// (TREE-RECORD-1826): from this folder no second project is made.
    pub(in crate::tree) fn another_of_the_folder(&self) -> String {
        let options = Options { published: true, rule: &self.rule, name: None, reference: None, proof: None, allow_dirty: self.is_dirty() };
        let copy = format!("a copy of this folder at another path, without its `{FOLDER}` ({})", quoted(&self.typed.with_no_record().over_words("<the copy>").makes(options, false)));
        let in_git = self.a_folder().filter(|folder| matches!(&folder.by, By::Git(WorkTree { head: Some(_), .. })));
        in_git.map_or_else(|| copy.clone(), |folder| format!("{}, or by {copy}", self.a_commit_of(folder)))
    }

    /// Names a commit of `folder`'s, with the line that publishes the one of HEAD: of a
    /// folder that is a part of its repository that is the whole of it.
    fn a_commit_of(&self, folder: &Folder) -> String {
        let prefix = if let By::Git(tree) = &folder.by { &tree.prefix[..] } else { b"" };
        let rule = self.rule.from_the_root(prefix);
        let options = Options { published: true, rule: rule.as_ref().unwrap_or(&self.rule), name: None, reference: None, proof: None, allow_dirty: false };
        format!("{} ({})", a_commit(prefix), quoted(&self.typed.over_revision("HEAD").makes(options, false)))
    }
}

/// Returns what a commit of the folder at `prefix` in its repository is: it holds the
/// whole of that one.
pub(in crate::tree) fn a_commit(prefix: &[u8]) -> &'static str {
    if prefix.is_empty() { "a commit of it" } else { "a commit of the whole repository that it is a part of" }
}

/// Returns whether `source` is a folder that brings in what no commit that HEAD names
/// holds, or none at all in a repository.
pub(in crate::tree) fn is_dirty(source: &Source) -> bool {
    match &source.origin {
        Origin::Commit(_) => false,
        Origin::Folder(folder) => match &folder.by {
            By::ItsFiles => false,
            By::ItsFilesIgnored { .. } => true,
            By::Git(WorkTree { head: None, .. }) => !source.entries.is_empty(),
            By::Git(WorkTree { head: Some(head), .. }) => head.brings_more(),
        },
    }
}

/// Says what a folder is once a project was made of it, following `follows` or no
/// branch: whose its files are to write, what becomes of an edit there, and how the
/// folder is the person's alone again (SOURCE-CLIENT-1795, SOURCE-CLIENT-1527).
/// `tree` is the project, once it stands, and `typed` the lines over the folder.
///
/// `moved` is whether the folder is called otherwise, or stands elsewhere, than the one
/// that it was made of: then its record alone leads to the project, and what is said is by
/// which line these files make another, that line leaving out what the project's rule
/// does. Either line is for a folder whose record is out, and so names all that it goes by
/// (SOURCE-CLIENT-1787, SOURCE-CLIENT-1798, SOURCE-CLIENT-1799).
///
/// **The line that finds the project gives no kind**, so that it publishes nothing
/// wherever it is typed: this answer may be read again once the folder was renamed or
/// moved, and there the same line with `--published` makes a second project. So the path
/// is named at which it finds the first, and what it does anywhere else is said beside it.
pub(in crate::tree) fn becomes(typed: &Typed, at: &Path, follows: Option<&[u8]>, tree: Option<&str>, moved: Option<(&Rule, bool)>) -> Vec<String> {
    let leaves = format!("skep leaves a folder of its own, `{FOLDER}`, in {}, of which git carries nothing, and changes no other file there.", path(at));
    let whose = match follows {
        Some(branch) => format!(
            "The files there stay git's to write, and yours, since the project follows {}: no `skep export` writes among them. An edit made there changes nothing of the project; what is committed on that branch comes in by `skep sync`, once a build of skep has that act.",
            shown(branch)
        ),
        None => format!(
            "From then on the files there are skep's to write: `skep export {} {}{}` brings them to the project's state. An edit made there is not taken into the project, and is not lost: an export leaves it where it has nothing new for that path, and else moves it whole to `{FOLDER}/aside` first, and names it. A new file, and one that was left out, it does not touch.",
            tree.map_or_else(|| "<the project's address>".to_string(), shell_word),
            shell_path(at),
            typed.settings.words()
        ),
    };
    let here = typed.with_no_record().over_words(".");
    let then = match moved {
        Some((rule, allow_dirty)) => {
            let options = Options { published: true, rule, name: None, reference: None, proof: None, allow_dirty };
            format!("No line typed in this folder after that finds the project, which goes by the name and the path that the folder had then: {} makes another project of these files.", quoted(&here.makes(options, false)))
        }
        None => format!(
            "{}, typed in this folder after that as it stands, finds the project again and puts `{FOLDER}` back, as long as the folder stands at this path, {}, with most of its files as they were. With `--published` it does the same there. In a folder that was renamed or moved since, or in a copy at another path, that line finds no project: as it stands it makes nothing there, and with `--published` it makes another project of the files there, under the options of that line alone, and publishes every word again.",
            quoted(&here.into_the_tree()),
            path(at)
        ),
    };
    vec![leaves, whose, format!("The folder is yours alone again once `{FOLDER}` is taken out of it; the project stays as it is. {then}")]
}

/// Returns the words for the kinds of thing that a folder brings in and its commit does
/// not hold, of those that are there.
fn what_it_brings(head: &Head) -> String {
    let edits = !(head.edited.is_empty() && head.hidden.is_empty() && head.unasked.is_empty());
    let new = !(head.new.is_empty() && head.for_a_submodule.is_empty());
    let filtered = !(head.filtered.is_empty() && head.hidden_filtered.is_empty());
    let named: Vec<&str> = [(edits, "the edits"), (new, "the new files"), (filtered, "the files with a filter")].into_iter().filter_map(|(is, named)| is.then_some(named)).collect();
    match &named[..] {
        [] => "what is".to_string(),
        [one] => (*one).to_string(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

fn path(path: &Path) -> String {
    shown(path.as_os_str().as_encoded_bytes())
}

fn quoted(line: &str) -> String {
    format!("`{line}`")
}
