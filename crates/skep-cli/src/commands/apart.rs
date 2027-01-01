//! A file that a move left out of a change whole, as a terminal and a document have it:
//! `change update` tells it once it has moved a change (`update`), and `change mend` for as
//! long as it is not settled (`mend`), in the same words, beside each place of a file
//! (`places`).
//!
//! **What stands of each** (CHANGE-SETS-1062): what the change did and what was done there
//! since, by which act and by whom; the lines of it, as they were and as the side that edited
//! them has them, or both files where both sides brought one in; and how it is settled. The
//! line that drops it names the file by an address: no path of the project leads to a file
//! that is gone, and its old one may lead to another.

use serde_json::{json, Value};
use skep_client::change::document::{Left, What};
use skep_client::change::update::apart::{Apart, Hunk, Stands};
use skep_client::change::update::ActOn;
use skep_client::publication::StoredIspan;

use super::places::{act_said, act_word, drawn, rows, Whose};
use super::reading::{named, Reading};

/// How many paths of a folder are named.
const NAMED: usize = 10;

/// The lines that settle a file that was left out whole.
pub(super) struct Settles {
    /// The one that drops what was left out.
    pub(super) drops: String,
    /// The one that takes the file out all the same, where its removal was left out.
    takes_out: Option<String>,
}

impl Settles {
    /// Composes them for `left`, as it is shown at the position `at`. `line` gives the line of
    /// a verb in the change, with what stands ahead of the change and what behind it.
    pub(super) fn of(reading: &Reading, left: &Left, at: u64, line: impl Fn(&str, &str, &str) -> String) -> Settles {
        let drops = line("change mend", "", &format!(" --keep {} --as-of {at}", left.key()));
        let takes_out = (left.what == What::Removed).then(|| line("rm", &typed(reading, left), ""));
        Settles { drops, takes_out }
    }
}

fn typed(reading: &Reading, left: &Left) -> String {
    named(reading.typed(&left.path).as_bytes())
}

/// Returns why a file was left out whole, as a sentence.
fn why_of(reading: &Reading, apart: &Apart) -> String {
    let path = |path: &str| named(reading.typed(path).as_bytes());
    match (apart.left.what, &apart.stands) {
        (What::Edited, Stands::File(other)) => format!("The change edits this file, and the project has it no more, so there is nothing for its edits to stand in. Another file is at that path now, {}: an edit of the one is none of the other.", other.document),
        (What::Edited, _) => "The change edits this file, and the project has it no more, so there is nothing for its edits to stand in.".to_string(),
        (What::Added, Stands::File(other)) => match &apart.change {
            Some(_) if apart.change == apart.project => format!("The change brings a file in here, and the project has one here by now, {}, with the same words. That one {}, and the change's does not say so.", other.document, if other.executable.is_some() { "may be run" } else { "differs all the same" }),
            _ => format!("Both sides brought a file in here, and the two are not the same. The project's is {}.", other.document),
        },
        (What::Added, Stands::Symlink(target)) => format!("The change brings a file in here, and the project has a symlink here by now, to {}.", named(target)),
        (What::Added, Stands::Inside(above)) => format!("The change brings a file in here, and the project has a file at {} by now, where a folder would have to be.", path(above)),
        (What::Added, Stands::Folder(beneath)) => format!("The change brings a file in here, and the project has a folder here by now, with {}{}.", beneath.iter().take(NAMED).map(|own| path(own)).collect::<Vec<_>>().join(", "), if beneath.len() > NAMED { format!(" and {} more", beneath.len() - NAMED) } else { String::new() }),
        (What::Added, Stands::Nothing) => "The change brings a file in here, and as it was moved the project had no room for it.".to_string(),
        (What::Removed, _) => "The change takes this file out, and it was edited since. So it was not taken out with that edit unseen: the change has the file now as the project has it.".to_string(),
    }
}

fn hunks_said(edits: &[Hunk], whose: &str, sign: char) -> String {
    edits.iter().enumerate().map(|(k, Hunk { before, now })| {
        let was = if before.is_empty() { "    nothing stood here\n".to_string() } else { drawn('-', before) };
        let is = if now.is_empty() { "    nothing stands in its place\n".to_string() } else { drawn(sign, now) };
        format!("  {whose}, {} of {}:\n{was}{is}", k + 1, edits.len())
    }).collect()
}

/// Returns the file that is number `n` of `of` as it is printed.
pub(super) fn told(reading: &Reading, (n, of): (usize, usize), apart: &Apart, whose: &Whose, settles: &Settles) -> String {
    let Apart { left, edits, change, project, not_shown, acts, .. } = apart;
    let (name, words, drops) = (typed(reading, left), reading.settings.words(), &settles.drops);
    let mut text = format!("\nfile {n} of {of}, left out whole: {name}\n  {}\n", why_of(reading, apart));
    let one = |act: &ActOn| act_said(&ActOn { only_took_out: false, ..act.clone() }) + if act.only_took_out { "; it took the file out" } else { "" };
    let by = if acts.is_empty() { "by an act that this build does not find among the project's states".to_string() } else { format!("by {}", acts.iter().map(one).collect::<Vec<_>>().join("; then by ")) };
    text += &format!("  the project's side: {by}\n  the change's side: this change, {}\n", whose.said());
    text += &hunks_said(edits, if left.what == What::Removed { "what was edited in the project since" } else { "what the change edited" }, if left.what == What::Removed { '=' } else { '+' });
    let whole = |rows: &[_], sign| if rows.is_empty() { "    it is empty\n".to_string() } else { drawn(sign, rows) };
    if let Some(change) = change {
        text += &format!("  the whole file, as the change brings it in:\n{}", whole(change, '+'));
    }
    if let Some(project) = project.as_ref().filter(|project| Some(*project) != change.as_ref()) {
        text += &format!("  the whole file, as the project has it:\n{}", whole(project, '='));
    }
    text += &not_shown.as_ref().map(|why| format!("  not all of it is shown here: {why}\n")).unwrap_or_default();
    let draft = left.draft.as_deref().unwrap_or_default();
    text + &match left.what {
        What::Edited => format!("  To drop these edits: `{drops}`. They can be made again only in a file that is there, and this build cannot put this one back. The draft {draft} has the file with them still, private as before: `skep read-lines {draft}{words}` shows it, and `skep import <path>` brings a file with such words in, as a new one.\n"),
        What::Added => {
            let into = if matches!(apart.stands, Stands::File(_)) && project.is_some() { format!(" To have words of it in the project's file, edit {name} first, by `skep edit-text`.") } else { String::new() };
            format!("  To leave the project's as it is, and drop yours: `{drops}`.{into} To have yours under another path, bring it in there first, by `skep import <path>`: the draft {draft} has it still, private as before, and `skep read-lines {draft}{words}` shows it.\n")
        }
        What::Removed => {
            let edited = left.draft.as_ref().map(|draft| format!(" What the change had edited in it before it took it out stands in the private draft {draft}, and is no part of the change.")).unwrap_or_default();
            format!("  To take it out all the same, with that edit: `{}`. To leave it in the project: `{drops}`.{edited}\n", settles.takes_out.as_deref().unwrap_or_default())
        }
    }
}

/// Returns what the word of its maker did to what was left out, as it is printed.
pub(super) fn settled(reading: &Reading, left: &Left) -> String {
    let (name, words) = (typed(reading, left), reading.settings.words());
    let holds = |what: &str| left.draft.as_ref().map(|draft| format!(" The private draft {draft} has {what} still, and is no part of the change: `skep read-lines {draft}{words}` shows it.")).unwrap_or_default();
    match left.what {
        What::Edited => format!("DROPPED: the edits that the change had in {name}, which the project has no more.{}", holds("the file with them")),
        What::Added => format!("DROPPED: the file that the change brought in at {name}. The change has there what the project has.{}", holds("it")),
        What::Removed => format!("DROPPED: the removal of {name}. The file stays in the project, as it is there now.{}", holds("what the change had edited in it")),
    }
}

/// Returns the addresses of what was left out as a document gives them.
pub(super) fn left_fact(left: &Left) -> Value {
    let spans = |spans: &[StoredIspan]| spans.iter().map(|span| json!([format!("{}.{}", span.chain, span.first), span.width])).collect::<Vec<Value>>();
    json!({"path": left.path, "left_out": left.what.word(), "document": left.file, "draft": left.draft, "over": left.state, "addresses": spans(&left.change)})
}

/// Returns a file that was left out whole as a document has it.
pub(super) fn fact(reading: &Reading, apart: &Apart, settles: &Settles) -> Value {
    let stands = match &apart.stands {
        Stands::Nothing => json!({"is": "nothing"}),
        Stands::File(file) => json!({"is": "file", "document": file.document, "version": file.version, "executable": file.executable.is_some()}),
        Stands::Symlink(target) => json!({"is": "symlink", "target": String::from_utf8_lossy(target)}),
        Stands::Inside(above) => json!({"is": "inside_a_file", "path": above}),
        Stands::Folder(beneath) => json!({"is": "folder", "paths": beneath}),
    };
    let mut fact = left_fact(&apart.left);
    for (member, value) in [
        ("why", json!(why_of(reading, apart))),
        ("project_has", stands),
        ("edits", json!(apart.edits.iter().map(|hunk| json!({"before": rows(&hunk.before), "now": rows(&hunk.now)})).collect::<Vec<_>>())),
        ("change", json!(apart.change.as_deref().map(rows))),
        ("project", json!(apart.project.as_deref().map(rows))),
        ("not_shown", json!(apart.not_shown)),
        ("acts", json!(apart.acts.iter().map(act_word).collect::<Vec<_>>())),
        ("lines_to_settle", json!({"drop": settles.drops, "take_out": settles.takes_out})),
    ] {
        fact[member] = value;
    }
    fact
}
