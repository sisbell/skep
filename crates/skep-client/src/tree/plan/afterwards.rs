//! What can be done with a published project once it stands: said in its plan, before
//! the yes, and again in its answer.
//!
//! **An act that this build lacks is never named alone.** Beside it stands what a
//! person can do meanwhile and what that costs them, or that there is nothing yet but
//! to wait: whoever is told of `skep sync` alone, and then finds that no such command
//! stands, does not know whether their project can be changed at all.
//!
//! **What this build can change of a project is nothing**, by any commit and by any
//! edit, and that is said in as many words ([`nothing_changes_it`]). The two acts that
//! will are the sync of a followed branch and the landing of a change.

use std::path::Path;

use crate::sheet::shell_path;

/// What stands beside each act that would change what a project was made with.
pub(in crate::tree) const NOT_YET: &str = "This build does not have that act yet, and there is nothing to do for it but to wait.";

/// Says that nothing changes a project by this build, and how a later state goes out
/// meanwhile: by `again`, a line that makes another project (TREE-RECORD-1826).
pub(in crate::tree) fn nothing_changes_it(again: &str) -> String {
    format!(
        "This build of skep can change nothing of this project once it stands: no commit, no push and no edit of a file changes it, whoever makes it. The two acts that will, `skep sync` and the landing of a change, do not stand yet. Meanwhile a later state goes out as another project beside this one, by {again}: that publishes every word again, for good, at an address of its own, and leaves this one as it is."
    )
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
        None => "a change in skep that takes it out, and that lands".to_string(),
    };
    format!("{STAYS_READABLE} Nothing in this build takes a file out of the project, not even out of its next state, and there is nothing to do for that but to wait. The act that will is {way}: it takes a key of the account.")
}

/// What is so of a file that should not have gone out, whatever is done.
pub(in crate::tree) const STAYS_READABLE: &str = "A file that should not have gone out stays readable for good, whatever is done later. Where it holds a secret, make that useless where it was issued, at once: revoke it there, or change it.";
