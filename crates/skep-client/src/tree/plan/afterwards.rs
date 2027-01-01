//! What can be done with a published project once it stands: said in its plan, before
//! the yes, and again in its answer.
//!
//! **An act that this build lacks is never named alone.** Beside it stands what a
//! person can do meanwhile and what that costs them, or that there is nothing yet but
//! to wait: whoever is told of `skep sync` alone, and then finds that no such command
//! stands, does not know whether their project can be changed at all.
//!
//! **What changes a project by this build is a change made in skep that lands**, and of
//! that no more than [`LANDS`] says. A project that follows a branch takes none, and the
//! sync of that branch does not stand yet: so this build changes nothing of it
//! ([`what_changes_it`]).

use std::path::Path;

use crate::sheet::shell_path;

/// What stands beside each act that would change what a project was made with.
pub(in crate::tree) const NOT_YET: &str = "This build does not have that act yet, and there is nothing to do for it but to wait.";

/// How much of a change this build lands.
pub(in crate::tree) const LANDS: &str = "This build lands changed words of text files that stand in the project, and nothing else: no new file, no file taken out, and no other right to run one.";

/// Says what changes a project by this build, where it `follows` a branch and where it
/// follows none, and how any other later state goes out meanwhile: by `again`, a line that
/// makes another project (TREE-RECORD-1826).
pub(in crate::tree) fn what_changes_it(follows: bool, again: &str) -> String {
    let (what, later) = if follows {
        ("This build of skep can change nothing of this project once it stands, since it follows a branch: no commit, no push and no edit of a file changes it, whoever makes it, and no change made in skep lands in it. The act that will, `skep sync`, does not stand yet.".to_string(), "a later state")
    } else {
        (format!("No commit, no push and no edit of a file changes this project once it stands, whoever makes it. What does is a change made in skep that lands. {LANDS}"), "a later state with anything more")
    };
    format!("{what} Meanwhile {later} goes out as another project beside this one, by {again}: that publishes every word again, for good, at an address of its own, and leaves this one as it is.")
}

/// Says how a wrong file is taken out of a project that stands or is to stand; `tree`
/// is its address, once it has one (TREE-RECORD-1825, PUB-2886). `commit` is the one
/// that its record names, whether it follows a branch, and its repository's root;
/// `None` where it names none.
///
/// That this build cannot do it stands ahead of the act, and the word on a secret ahead
/// of both, since what takes the file out of the next state takes it out of nobody's
/// hands.
pub(in crate::tree) fn taken_out_later(commit: Option<(&str, bool, &Path)>, tree: Option<&str>) -> String {
    let way = match commit {
        Some((_, true, _)) => "a commit without it on the branch, and then `skep sync`".to_string(),
        Some((commit, false, root)) => format!("the same commit brought in again without it, `skep import {} --git {commit} --exclude <the file> --replace --tree {}`", shell_path(root), tree.unwrap_or("<the project's address>")),
        None => "a change in skep that takes it out by `skep rm`, once a build of skep lands such a one".to_string(),
    };
    format!("{STAYS_READABLE} Nothing in this build takes a file out of the project, not even out of its next state, and there is nothing to do for that but to wait. The act that will is {way}: it takes a key of the account.")
}

/// What is so of a file that should not have gone out, whatever is done.
pub(in crate::tree) const STAYS_READABLE: &str = "A file that should not have gone out stays readable for good, whatever is done later. Where it holds a secret, make that useless where it was issued, at once: revoke it there, or change it.";
