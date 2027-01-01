//! `skep to-git`: the landings of a project put into a git repository, each as one commit,
//! over `skep_client::tree::to_git` (TREE-RECORD-2044, TREE-RECORD-2045).
//!
//! The library reads the states, makes every check and moves the branch; this file is the
//! line, whose settings hold, and the answer.
//!
//! **Which repository** is the one that the line is typed in. **Which project** is the one
//! that the line names, or that the landing is of; the board and the person come as at every
//! read of a project (`reading`). It writes nothing on the board and asks for no yes: it
//! makes nothing public, and git can take back what it did.
//!
//! **The answer** is one text on stdout. Its first word is how it ended, `done` or
//! `unchanged` (TREE-RECORD-2046); then comes what may want an act of the person's
//! (TREE-RECORD-2051); then each commit; and what is so of every run comes last. With
//! `--json` it is one document that says the same. A refusal and a stop stand on stderr, and
//! say that nothing was written and what gets past it.

use serde_json::{json, Value};
use skep_client::address::document_of;
use skep_client::sheet::{render_inert, shell_word};
use skep_client::tree::to_git::{self, Answer, Asked, No, Stop as Stopped};

use super::reading::{document_text, ended, is_a_document, is_an_address, joined, prints, On, Reading, Unread};
use super::{clipped, Stop};
use crate::args::{CommandLine, Usage};

/// How the line is typed.
const FORM: &str = "skep to-git <tree or landing> --branch <name>";

/// What a line that failed did not do.
const UNDONE: &str = "refused: nothing was put into git";

/// What stays in skep, said as the first landing goes onto a branch.
const STAYS: [&str; 2] = [
    "Links, judgments and talk stay in skep: git has no place for them, and the last line of each commit leads to the landing that they stand by.",
    "Both dates of a commit are those of its landing, and not of its going into git.",
];

/// What is so of every run.
const ALWAYS: &str = "Nothing was pushed, no hook was run, and no commit is signed.";

/// Puts landings into git.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; what [`Reading::of`]
/// gives; whatever the library refuses or is stopped by; and a stdout that does not take
/// the whole answer.
pub fn to_git(c: &CommandLine) -> Result<(), Stop> {
    ended(c, goes(c))
}

/// Returns the project that the line names, and the landing where it names one.
fn asked(c: &CommandLine) -> Result<(Option<String>, Option<&str>), Usage> {
    match c.operand() {
        None => Ok((None, None)),
        Some(tree) if is_a_document(tree) => Ok((Some(tree.to_string()), None)),
        Some(landing) if is_an_address(landing) && landing.contains(".0.2.") => Ok((document_of(landing), Some(landing))),
        Some(other) => Err(Usage(format!("'{}' is neither a project's address, of the form 1.0.1.0.64, nor that of a state which a landing made, of the form 1.0.1.0.64.0.2.7", clipped(other)))),
    }
}

fn goes(c: &CommandLine) -> Result<(), Unread> {
    let (tree, upto) = asked(c)?;
    let Some(branch) = c.value("--branch") else {
        return Err(Usage(format!("no branch is named: `{FORM}` takes the one that the commits go on, each time")).into());
    };
    let reading = Reading::of(c, On::Project(tree), UNDONE)?;
    let tree = reading.tree(FORM)?;
    let folder = std::env::current_dir().map_err(|e| Unread::refused(format!("{UNDONE}: where this runs is not known: {e}.")))?;
    let behind = reading.settings.words();
    let asks = Asked { tree: &tree, upto, branch, folder: &folder, is_dry: c.is_a_dry_run(), settings: &behind };
    let answer = reading.asks(|reader| match to_git::run(reading.board(), reader, &asks) {
        Ok(answer) => Ok(answer),
        Err(Stopped::Read(refusal)) => Err(reading.refused(reader, refusal)),
        Err(stop) => Err(stopped(stop)),
    });
    let answer = answer.map_err(|unread| unread.knowing(json!({"tree": tree, "branch": branch})).after(&reading.said))?;
    if c.switch("--json") {
        prints(&document_text(&document(&answer, &reading)))?;
    } else {
        prints(&text(&answer))?;
    }
    Ok(())
}

/// Returns how a run ends that the library stopped, but for a read of the board's.
fn stopped(stop: Stopped) -> Unread {
    match stop {
        Stopped::No(no) => refused(&no),
        Stopped::Late(stop) => {
            let ways = if let Stopped::No(no) = &*stop { no.ways.clone() } else { Vec::new() };
            Unread::refused(inert(&format!("stopped: {stop}. The branch stands where it did, and the same line does the rest."))).also(&ways).knowing(json!({"outcome": "stopped", "is": "stopped"}))
        }
        other => Unread::refused(inert(&format!("{UNDONE}: {other}."))).knowing(json!({"is": "not_read"})),
    }
}

fn refused(no: &No) -> Unread {
    let facts: serde_json::Map<String, Value> = no.facts.iter().map(|(name, value)| (name.to_string(), json!(value))).collect();
    let ways: Vec<String> = no.ways.iter().map(|way| inert(way)).collect();
    Unread::refused(inert(&format!("{UNDONE}: {}.", no.said))).also(&ways).knowing(joined(json!({"is": no.is, "ways": ways}), Value::Object(facts)))
}

/// Returns `text`, in which words of others stand, as one line that a terminal acts on
/// nothing of.
fn inert(text: &str) -> String {
    render_inert(text).replace('\n', " ")
}

/// Returns the line by which the person brings their own branch on.
fn next(answer: &Answer) -> String {
    format!("git merge --ff-only {}", shell_word(&answer.branch))
}

/// Returns the sentences of the answer: the first of all, those on what may want an act, and
/// those that come last.
fn sentences(answer: &Answer) -> (String, Vec<String>, Vec<String>) {
    let (branch, n) = (&answer.branch, answer.made.len());
    let notes = answer.notes.iter().map(|note| inert(note)).collect();
    if let Some((state, commit)) = &answer.stands {
        let holds = match commit {
            Some(commit) => format!("{commit} on the branch {branch} holds {state}"),
            None => format!("the branch {branch} stands at a later state than {state}, and no commit of its own was found for that one"),
        };
        return (format!("unchanged: {holds}, and nothing was written."), notes, Vec::new());
    }
    let commits = if n == 1 { "1 commit".to_string() } else { format!("{n} commits") };
    let first = if answer.is_dry { format!("done: {commits} would go onto the branch {branch}, and nothing was written.") } else { format!("done: {commits} went onto the branch {branch}.") };
    let mut last = Vec::new();
    if let Some(owner) = &answer.owner {
        let from = if owner.name_from == owner.email_from { owner.name_from.clone() } else { format!("{} and {}", owner.name_from, owner.email_from) };
        last.push(format!("You stand in them as {} <{}>, by {from}.", owner.who.name, owner.who.email));
    }
    let back = format!("git update-ref {} {} {}", shell_word(&format!("refs/heads/{branch}")), answer.before, answer.after);
    last.push(if answer.is_dry { format!("The branch stands at {}.", answer.before) } else { format!("The branch stood at {} before: `{back}` puts it back there.", answer.before) });
    if answer.is_first {
        last.extend(STAYS.map(str::to_string));
    }
    if !answer.is_dry {
        last.push(ALWAYS.to_string());
        last.push(format!("To bring your own branch and its folder on, type there: `{}`.", next(answer)));
    }
    (first, notes, last.iter().map(|line| inert(line)).collect())
}

fn text(answer: &Answer) -> String {
    let (first, notes, last) = sentences(answer);
    let mut lines = vec![inert(&first)];
    lines.extend(notes);
    for made in &answer.made {
        lines.push(format!("  {} {}  {}  {}", &made.commit[..made.commit.len().min(12)], made.state, made.signature, inert(&made.title)));
    }
    lines.extend(last);
    lines.join("\n") + "\n"
}

fn document(answer: &Answer, reading: &Reading) -> Value {
    let (first, notes, last) = sentences(answer);
    let said: Vec<&String> = reading.said.iter().chain([&first]).chain(&notes).chain(&last).collect();
    let commits: Vec<Value> = answer.made.iter().map(|made| json!({"commit": made.commit, "landing": made.state, "title": made.title, "signature": made.signature, "author": {"name": made.author.name, "email": made.author.email}})).collect();
    let is_done = answer.stands.is_none();
    let next = (is_done && !answer.is_dry).then(|| json!({"command": next(answer), "same": false}));
    let owner = answer.owner.as_ref().map(|owner| json!({"name": owner.who.name, "email": owner.who.email, "name_from": owner.name_from, "email_from": owner.email_from}));
    let stands = answer.stands.as_ref().map(|(state, commit)| json!({"landing": state, "commit": commit}));
    let outcome = if is_done { "done" } else { "unchanged" };
    json!({
        "tree": answer.tree,
        "repository": answer.repository.display().to_string(),
        "branch": answer.branch,
        "before": answer.before,
        "after": answer.after,
        "dry_run": answer.is_dry,
        "commits": commits,
        "stands": stands,
        "notes": notes,
        "you": owner,
        "pushed": false,
        "hooks_run": false,
        "commits_signed": false,
        "said": said,
        "next": next,
        "outcome": outcome,
        "ending": outcome,
    })
}
