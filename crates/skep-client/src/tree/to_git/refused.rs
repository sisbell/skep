//! Why a branch takes no landing, and what gets past it.
//!
//! Each refusal names a line to type where there is one, and none that this build lacks
//! (TREE-RECORD-2080): a commit that somebody made by hand can be brought into a project by
//! no act yet, so the way given is the one that needs none.

use std::collections::BTreeSet;

use super::message::Names;
use super::repo::Repo;
use super::states::States;
use super::{Git, No, Says, Stop};
use crate::change::sealed::NoSeal;
use crate::sheet::shell_word;
use crate::tree::source::shown;

/// How many commits an answer names, one by one.
const MOST: usize = 20;

/// Returns why an address gives no seal.
pub(super) fn no_seal(no: &NoSeal) -> String {
    match no {
        NoSeal::NoVersion => "what the landing names is no version of a public document".to_string(),
        NoSeal::NoSeal => "what the landing names does not say that it is a seal".to_string(),
        NoSeal::Unknown(fault) => format!("{fault}. A build of skep that knows it can go on"),
        NoSeal::Another(another) => another.to_string(),
    }
}

/// Returns `names` in one line, the first [`MOST`] of them.
fn listed(names: &[String]) -> String {
    let more = names.len().saturating_sub(MOST);
    let first = names.iter().take(MOST).cloned().collect::<Vec<_>>().join(" ");
    if more == 0 { first } else { format!("{first}, and {more} more") }
}

/// What a run is on.
pub(super) struct On<'o> {
    pub(super) repo: &'o Repo,
    pub(super) tree: &'o str,
    /// The branch, by its short name and by its whole one.
    pub(super) branch: &'o str,
    pub(super) reference: &'o str,
    pub(super) upto: usize,
    /// What stands behind each line of skep's.
    pub(super) settings: &'o str,
}

impl On<'_> {
    /// Returns the branch as a word of a shell's line.
    pub(super) fn word(&self) -> String {
        shell_word(self.branch)
    }

    /// Returns the line that puts `what`, the project or a landing of it, onto `branch`.
    pub(super) fn line(&self, what: &str, branch: &str) -> String {
        format!("skep to-git {what} --branch {branch}{}", self.settings)
    }

    /// Returns a name for a further branch that none has yet, as a word of a shell's line.
    pub(super) fn free_name(&self) -> Result<String, Stop> {
        let taken: BTreeSet<String> = self.repo.branches()?.into_iter().map(|(name, _)| name).collect();
        let free = (1..).map(|k| if k == 1 { format!("{}-from-skep", self.branch) } else { format!("{}-from-skep-{k}", self.branch) }).find(|name| !taken.contains(&format!("refs/heads/{name}")));
        Ok(shell_word(&free.unwrap_or_default()))
    }

    /// Asks that the branch is checked out nowhere and held by nothing (TREE-RECORD-2073,
    /// TREE-RECORD-2076).
    pub(super) fn is_held_nowhere(&self, tip: &str) -> Result<(), Stop> {
        let Some(holder) = self.repo.holder(self.reference)? else { return Ok(()) };
        let branch = self.branch;
        if let Some(unfinished) = holder.unfinished {
            return Err(No::new("held", format!("the branch {branch} is held by {unfinished} that is not finished, in {}", holder.folder)).way("The same line can be typed once that is finished there, or given up.").knowing("folder", &holder.folder).into());
        }
        let other = self.free_name()?;
        Err(No::new("checked_out", format!("the branch {branch} is checked out in {}, and this build of skep puts landings onto a branch that is checked out nowhere: it writes in nobody's folder", holder.folder))
            .way(format!("`git branch {other} {tip}` begins another at the same commit, and `{}` puts them there. `git merge --ff-only {other}`, typed in that folder, then brings {branch} on.", self.line(self.tree, &other)))
            .knowing("folder", &holder.folder)
            .into())
    }

    /// Asks that nobody holds the lock of the branch.
    pub(super) fn is_not_locked(&self) -> Result<(), Stop> {
        let Some(lock) = self.repo.lock(self.reference) else { return Ok(()) };
        Err(No::new("locked", format!("the branch {} is locked, by {}. A git at work holds such a lock, and one that was killed leaves it, and nothing in it tells the two apart", self.branch, lock.display()))
            .way("The same line can be typed once that git is done. Remove the lock only once no git is at work in this repository.")
            .knowing("lock", &lock.display().to_string())
            .into())
    }

    /// Returns the refusal where no branch has the name.
    pub(super) fn no_branch(&self, git: &mut Git, states: &mut States<'_, '_>) -> Result<Stop, Stop> {
        let no = No::new("no_branch", format!("no branch is called {}", self.branch));
        Ok(self.with_a_branch(no, git, states, true)?.into())
    }

    /// Adds the line that begins a branch at the commit of the newest state.
    fn with_a_branch(&self, no: No, git: &mut Git, states: &mut States<'_, '_>, by_this_name: bool) -> Result<No, Stop> {
        let found = match newest(git, states, None)? {
            Some(found) => Some(found),
            // One that a state was brought in from stands where no branch reaches it.
            None => states.kept_commit(self.upto)?,
        };
        let Some((k, commit)) = found else {
            return Ok(no.way("No branch that this repository knows holds a commit of any state of the project. `git fetch` may bring one."));
        };
        let state = &states.all[k].snapshot;
        let stands = self.repo.branches()?.into_iter().find(|(name, at)| *at == commit && name.starts_with("refs/heads/") && name != self.reference);
        let (begins, name) = match stands {
            Some((name, _)) if !by_this_name => {
                let name = shell_word(name.strip_prefix("refs/heads/").unwrap_or(&name));
                (format!("The branch {name} stands at {commit}, which holds the project's state {state}, and can take the landings:"), name)
            }
            _ => {
                let name = if by_this_name { self.word() } else { self.free_name()? };
                (format!("`git branch {name} {commit}` begins one at the commit that holds the project's state {state}, and it can take the landings:"), name)
            }
        };
        Ok(no.way(format!("{begins} `{}`.", self.line(self.tree, &name))).knowing("newest_state", state).knowing("its_commit", &commit))
    }

    /// Returns the refusal where the branch stands at a commit that stands for no state
    /// (TREE-RECORD-2069, TREE-RECORD-2070).
    pub(super) fn has_moved(&self, git: &mut Git, states: &mut States<'_, '_>, tip: &str) -> Result<Stop, Stop> {
        let own = git.reached(&[tip]);
        let last = newest(git, states, Some(&own))?;
        let before = last.as_ref().map(|(_, commit)| git.reached(&[commit])).unwrap_or_default();
        let since: Vec<String> = own.difference(&before).cloned().collect();
        let mut elsewhere = None;
        for id in &since {
            match git.says(states, id) {
                Says::Unread(value) => {
                    return Ok(No::new("not_known", format!("the last line of the commit {id} names a state in a form that this build of skep does not know, `{}`", shown(value.as_bytes())))
                        .way("A build of skep that knows it can go on. Only where somebody altered that line by hand is the way another: a branch begun at the last commit that holds a state.")
                        .into());
                }
                Says::Elsewhere(names) => elsewhere = Some((id.clone(), names)),
                Says::State(_) | Says::Nothing => {}
            }
        }
        let mut no = No::new("moved", format!("the branch {} stands at {tip}, which holds no state of the project {}: somebody committed to it by hand, or changed its last commit, so a landing laid over it would take their work out", self.branch, self.tree)).knowing("tip", tip);
        if let Some((id, names)) = elsewhere {
            let which = if names.board == git.board { format!("a state that this board does not hold so, {}", names.state) } else { format!("a state of another board, {}", names.state) };
            no = no.way(format!("The commit {id} names {which}. This board may have been put back to an older copy, or made again, and this branch may then hold the only copy of what landed since. Bring that into the project before you begin another branch."));
        }

        // The files are a state's: nothing of anybody's is in the way.
        let tree = git.commits.get(tip).map(|commit| commit.tree.clone()).unwrap_or_default();
        let from = last.as_ref().map_or(0, |(k, _)| *k);
        for k in (from..=self.upto).rev() {
            if states.brought(k).is_err() {
                continue;
            }
            if states.expected(k)?.is_ok_and(|expected| expected.tree == tree) {
                let names = Names { board: git.board, state: states.all[k].snapshot.clone(), statement: states.all[k].hash() };
                let line = format!("git update-ref {} $(git commit-tree {tree} -p {tip} -m 'Take up the landings of skep again' -m '{}') {tip}", shell_word(self.reference), names.line());
                return Ok(no.way(format!("It holds the very files of the project's state {}. A commit that changes no file and names that state has the branch take landings again: `{line}`.", names.state)).knowing("same_files_as", &names.state).into());
            }
        }

        // A landing that stands on this branch with other files would get a second commit.
        let messages = self.repo.messages(&since)?;
        for (id, message) in since.iter().zip(&messages) {
            let again = (from + 1..=self.upto).find(|k| message.contains(&format!(" {} ", states.all[*k].snapshot)) || message.contains(&format!(" {}\n", states.all[*k].snapshot)));
            if let Some(k) = again.filter(|_| last.is_some()) {
                no = no.way(format!("The commit {id} names the landing {} and holds other files, as after a rebase. On another branch that landing gets a second commit, so bring the later commits over by `git cherry-pick` and do not merge the two.", states.all[k].snapshot));
                break;
            }
        }
        no = self.with_a_branch(no, git, states, false)?;
        if last.is_some() {
            no = no
                .way(format!("What was committed by hand is not in the project, and joining the two branches does not bring it there: {}. This build of skep has no command that brings such a commit into a project.", listed(&since)))
                .way(format!("So that {} takes landings again: `git revert` each of those commits, make the same edit in skep as a change, and type this line again. It then names one more git line.", self.branch));
        }
        Ok(no.into())
    }

    /// Returns the refusal where the state at `k`, after the branch's, was brought in from
    /// a commit of git's.
    pub(super) fn brought_in_since(&self, git: &mut Git, states: &mut States<'_, '_>, tip: &str, k: usize) -> Result<Stop, Stop> {
        let (state, commit) = (states.all[k].snapshot.clone(), states.all[k].commit().unwrap_or_default().to_string());
        let no = No::new("moved", format!("the branch {} stands at {tip}, and the project's state {state} was brought in since from the commit {commit}, which that branch does not stand behind", self.branch)).knowing("tip", tip);
        Ok(self.with_a_branch(no, git, states, false)?.into())
    }

    /// Asks that no commit on the branch stands for a later state than the one that it
    /// stands at, as where a landing was picked again after its revert (TREE-RECORD-2049).
    pub(super) fn has_later(&self, git: &mut Git, states: &mut States<'_, '_>, own: &BTreeSet<String>, naming: &[(usize, String)], stands: usize) -> Result<(), Stop> {
        if self.upto <= stands {
            return Ok(());
        }
        let mut later = Vec::new();
        for (k, id) in naming.iter().filter(|(k, id)| *k > stands && own.contains(id)) {
            if git.stands(states, id)? == Some(*k) {
                later.push(id.clone());
            }
        }
        if later.is_empty() {
            return Ok(());
        }
        Err(No::new("older_again", format!("the branch {} holds a commit of a later landing already, {}, and the files of an older state, {}, as after a revert", self.branch, later.last().cloned().unwrap_or_default(), states.all[stands].snapshot))
            .way(format!("`git cherry-pick {}`, typed where the branch is checked out, puts them in again.", later.join(" ")))
            .into())
    }

    /// Asks that no landing that waits has its commit on another branch (TREE-RECORD-2049).
    pub(super) fn is_elsewhere(&self, git: &mut Git, states: &mut States<'_, '_>, own: &BTreeSet<String>, naming: &[(usize, String)], tip: &str, stands: usize) -> Result<(), Stop> {
        for (k, id) in naming.iter().rev().filter(|(k, id)| (stands + 1..=self.upto).contains(k) && !own.contains(id)) {
            if git.stands(states, id)? != Some(*k) {
                continue;
            }
            let holds = self.repo.branches()?.into_iter().find(|(_, at)| git.reached(&[at]).contains(id));
            let Some((other, _)) = holds else { continue };
            let no = No::new("on_another_branch", format!("the landing {} has its commit already, {id}, on the branch {}, and not on {}. A second one would have the two part", states.all[*k].snapshot, shown(other.as_bytes()), self.branch)).knowing("other_branch", &other).knowing("its_commit", id);
            return Err(match git.reached(&[id]).contains(tip) {
                true => no.way(format!("`git fetch . {}:{}` brings {} up to that one.", shell_word(&other), shell_word(self.reference), self.branch)),
                false => no.way(format!("The two have parted: `git merge {}`, typed where {} is checked out, joins them.", shell_word(&other), self.branch)),
            }
            .into());
        }
        Ok(())
    }

    /// Returns what is to be said of other branches: that one has another commit of a
    /// landing that has one here, and that one has a last line which this build cannot read.
    pub(super) fn parted(&self, git: &Git, states: &States<'_, '_>, own: &BTreeSet<String>, naming: &[(usize, String)]) -> Result<Vec<String>, Stop> {
        let mut notes = Vec::new();
        let tree = |id: &String| git.commits.get(id).map(|commit| &commit.tree);
        let (here, there): (Vec<_>, Vec<_>) = naming.iter().filter(|(k, _)| states.all[*k].is_a_landings()).partition(|(_, id)| own.contains(id));
        let twice: Vec<(usize, &String, &String)> = there.iter().filter_map(|(k, other)| here.iter().find(|(own, id)| own == k && tree(id) == tree(other)).map(|(_, id)| (*k, id, other))).collect();
        if let Some((k, id, other)) = twice.last() {
            let landings: BTreeSet<usize> = twice.iter().map(|(k, ..)| *k).collect();
            let more = if landings.len() > 1 { format!(" So have {} more.", landings.len() - 1) } else { String::new() };
            notes.push(format!("The landing {} has two commits: {id} on {}, and {other} on another branch.{more} The two branches have parted, and a merge would keep both.", states.all[*k].snapshot, self.branch));
        }
        let mut unread: Vec<&String> = git.commits.keys().filter(|id| !own.contains(*id) && matches!(git.says(states, id), Says::Unread(_))).collect();
        unread.sort();
        if let Some(id) = unread.first() {
            notes.push(format!("The commit {id}, on another branch, names a state in a form that this build of skep does not know."));
        }
        Ok(notes)
    }
}

/// Returns the newest state that a commit stands for, and that commit: of those `among`,
/// or of every one that the repository knows.
fn newest(git: &mut Git, states: &mut States<'_, '_>, among: Option<&BTreeSet<String>>) -> Result<Option<(usize, String)>, Stop> {
    let naming = git.naming(states);
    for (k, id) in naming.into_iter().rev().filter(|(_, id)| among.is_none_or(|among| among.contains(id))) {
        // One whose own commit this repository lacks is none that a branch could begin at.
        if states.brought(k).is_ok() && git.stands(states, &id)? == Some(k) {
            return Ok(Some((k, id)));
        }
    }
    Ok(None)
}
