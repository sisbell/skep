//! What is said before a change is handed in: the statement that a yes names, in words and
//! as a document.
//!
//! It stands in this order: what would go out as it would stand (CHANGE-SETS-1019); that it
//! is for everybody and for good, in how many publications (CHANGE-SETS-1027), which of its
//! words become the message of git's commit, and what comes after (CHANGE-SETS-1047,
//! CHANGE-SETS-1365); what the check for secrets says, with the digest; and last, next to the
//! yes, all that speaks against it now (CHANGE-SETS-1369).

use serde_json::{json, Value};
use skep_client::address::account_of;
use skep_client::change::foreseen::beside::{beside, Beside, How};
use skep_client::change::foreseen::lines::Lines;
use skep_client::change::foreseen::{Foreseen, Touched};
use skep_client::change::sealed::says::Moved;
use skep_client::change::standing::{Before, InProject};
use skep_client::leak_gate::{checked_json, lines_read, Said};
use skep_client::tree::read::Found;
use skep_client::tree::record::{self, Standing};

use super::super::in_change::In;
use super::super::reading::{document_text, inert, joined, named, prints, text_or_hex, Reading, Unread};
use super::super::review::utc_time;
use super::super::show::told::{in_git, landed_of, IN_GIT};
use super::{judges, Run, NOTHING};
use crate::args::CommandLine;

// ── the folder ────────────────────────────────────────────────────────────

/// What the folder that the line is typed in holds beside the change.
pub(super) enum Folder {
    /// The line is typed in no folder of the project.
    None,
    /// What was found there.
    Looked(Beside),
    /// It was not looked at, and why.
    NotLooked(String),
}

pub(super) fn folder_of(reading: &Reading, foreseen: &Foreseen) -> Folder {
    let Some(inside) = &reading.inside else { return Folder::None };
    match record::look(&inside.root) {
        Ok(Standing::Record(record::Record { files: Some(files), .. })) => Folder::Looked(beside(&inside.root, &files, &foreseen.made())),
        Ok(_) => Folder::NotLooked("skep's list of what it wrote there is lost".to_string()),
        Err(fault) => Folder::NotLooked(fault.to_string()),
    }
}

/// Returns the words that say how the folder is brought to what the change is, and the
/// line that does it where one is typed right there.
pub(super) fn level(reading: &Reading, within: &In) -> (String, Option<String>) {
    let line = format!("skep export --change {}{}", within.change(), reading.settings.words());
    let Some(config) = reading.inside.as_ref().map(|inside| &inside.config) else { return (String::new(), None) };
    let is_here = config.in_change() == Some(within.change());
    let takes_it = config.in_change().is_none() && config.sealed.is_none() && (config.base.is_some() || config.going.is_some());
    if is_here || takes_it {
        return (format!("`{line}` brings this folder level; a file that was edited here by hand and stands in its way is set aside whole."), Some(line));
    }
    let why = config.in_change().map_or_else(|| "No export writes into this folder".to_string(), |held| format!("This folder is in the change {held}, and a folder is in one change"));
    (format!("{why}: write the project into a new one, `skep export {} <a new folder>{}`, and then type `{line}` in that one.", within.tree(), reading.settings.words()), None)
}

// ── the statement ─────────────────────────────────────────────────────────

/// Returns `count` of a thing that is called `one` or `many`.
pub(in crate::commands) fn counted(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Returns what is said of a file's lines.
pub(in crate::commands) fn of_lines(lines: &Lines) -> String {
    let Lines { come, go, moved, is_exact } = *lines;
    let mut said = format!("{} in, {go} out", counted(come, "line comes", "lines come"));
    match moved {
        0 => said += ", none moves",
        1 => said += ", 1 of them moves",
        n => said += &format!(", {n} of them move"),
    }
    if !is_exact {
        said += " (too much of it changed to be set side by side: all between the first and the last line that changed is counted)";
    }
    said
}

/// Returns the lines that moved, by their numbers before and with the change.
pub(in crate::commands) fn of_moves(moves: &[Moved]) -> String {
    const SHOWN: usize = 8;
    let lines = |at: u64, count: u64| if count == 1 { format!("line {at}") } else { format!("lines {at} to {}", at + count - 1) };
    let mut each: Vec<String> = moves.iter().take(SHOWN).map(|Moved { from, to, count }| format!("{} to {}", lines(*from, *count), lines(*to, *count))).collect();
    if moves.len() > SHOWN {
        each.push(format!("and {} stretches more, which `--json` gives", moves.len() - SHOWN));
    }
    format!("      moved: {}", each.join("; "))
}

/// The parts of a statement, in their order.
pub(super) struct Shown {
    /// What would go out, as it would stand.
    goes_out: Vec<String>,
    /// That it is for everybody and for good, and what comes after.
    for_good: Vec<String>,
    /// What the check for secrets says.
    check: Vec<String>,
    /// What speaks against a seal now.
    against: Vec<String>,
    /// All of it as members of a document.
    facts: Value,
}

/// What is owed for what was shown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Owed {
    /// Nothing: it was asked to be shown.
    Nothing,
    /// A yes to it.
    Yes,
    /// A yes to it, in the place of one to another.
    Restated,
    /// Nothing helps: the check for secrets stops it.
    Refused,
}

/// Who a change waits for once it is handed in, and that nobody is told
/// (CHANGE-SETS-1047).
pub(super) fn waits(tree: &str, account: &str, before: Option<&Before>) -> String {
    let lander = account_of(tree).unwrap_or_default();
    let whose = before.map_or_else(|| "Whose yes would count was not read.".to_string(), judges::whose_yes);
    format!("Once it is handed in, the change waits: a judge that the project names has to say yes to it or, where it changes nothing but the file that names those, the person whose project it is; and then the account {lander}{} has to land it. {whose} It is in the project from then on alone. No word is sent to you of a yes, a no or a landing. `skep change show`, with the address of the seal, tells everybody, with an account or with none, what the change does, whether a yes of whoever gave one counts, and why the change cannot land yet.", if lander == account { ", your own," } else { "" })
}

/// That a sealed change can be sealed again, and what does not help (CHANGE-SETS-1365).
pub(super) const STILL: &str = "Until it has landed, a further seal puts another in its place. To say of it in public that it was published in error would not keep it from landing.";

/// Returns the statement of a seal.
pub(super) fn says_it(run: &Run<'_>, within: &In, before: &Before, foreseen: &Foreseen, folder: &Folder) -> Shown {
    let (reading, principal) = (run.reading, run.principal);
    let Foreseen { account, change, tree, label, state, files, as_beneath, checked, digest, prior, .. } = foreseen;
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    const UNSPELLED: &str = "(not spelled here, since what looks like a secret stands in it)";

    let mut goes_out = vec![
        format!("What `skep seal` would make public of the change {change}. {NOTHING}"),
        format!("  board:    {}", reading.board().dialed()),
        format!("  account:  {account}, principal {principal}, whose name it would bear"),
        format!("  title:    {}", foreseen.title_shown().map_or_else(|| UNSPELLED.to_string(), |title| inert(title).0)),
    ];
    let words = foreseen.summary_shown().map_or_else(|| UNSPELLED.to_string(), str::to_string);
    goes_out.extend(words.lines().enumerate().map(|(n, line)| format!("  {}{}", if n == 0 { "summary:  " } else { "          " }, inert(line.as_bytes()).0)));
    goes_out.push(format!("  project:  {}{tree}", label.as_ref().map_or_else(String::new, |label| format!("{}, ", named(label)))));
    goes_out.push(format!("  over:     the state {state}"));
    goes_out.push(format!("  {}:", counted(files.len() as u64, "file", "files")));
    for (k, Touched { path, lines, .. }) in files.iter().enumerate() {
        goes_out.push(format!("    {}: {}", typed(path), of_lines(lines)));
        goes_out.extend(foreseen.moves(k).filter(|moves| !moves.is_empty()).map(of_moves));
    }
    goes_out.push("A line that comes in is one that git shows by a +, and one that goes out by a -; a line that moves is counted as one of each.".to_string());
    goes_out.push(format!("What each of them changes, line by line: `{}`.", within.line(reading, "diff", "", "")));
    if files.iter().any(|file| file.lines.moved > 0) {
        goes_out.push("A line that moves is told by its words. Where they were typed again at the new place they are new ones, and a link on the old does not lead there: that same line says which were.".to_string());
    }
    if !as_beneath.is_empty() {
        goes_out.push(format!("Edited in the change, and reading as the state beneath has it, so nothing of it goes out: {}.", as_beneath.iter().map(|path| typed(path)).collect::<Vec<_>>().join(", ")));
    }
    if let Some(prior) = prior {
        if prior.says_the_same {
            goes_out.push(format!("Nothing was edited since the last seal of this change, {}, and the summary is the same. It goes out again all the same, since that is asked for:", prior.version));
        } else if prior.same_files && prior.same_state {
            goes_out.push(format!("No file was edited since the last seal of this change, {}. New is what is said of it: the summary.", prior.version));
        }
        goes_out.extend(judges::asked(before));
        // One that counts and asks is given just above, in its own words.
        goes_out.extend(within.heard(reading));
        if !prior.no_longer.is_empty() {
            goes_out.push(format!("In the last seal and in this one no more, since the change has it as the state beneath has it by now: {}.", prior.no_longer.iter().map(|path| typed(path)).collect::<Vec<_>>().join(", ")));
        }
    }
    goes_out.push(format!("The seal says beside this, for programs: the account, the state, when the change was read, of which old and which new words each file is put together and whether it may be run, that skep itself ran nothing over it, and which build of skep wrote it{}.", foreseen.written_by().map(|by| format!(", {by}")).unwrap_or_default()));
    let links = match (prior, &foreseen.links) {
        (Some(prior), _) => format!("It is the next version of the page {}, on which the change was handed in before, and takes the place of all that stands there now. The link from the change to its project stands since then.", prior.edition),
        (None, Some(links)) => format!("With it goes one link, by which everybody finds the change from its project. It stands in {links}, your public document of links for this project."),
        (None, None) => "With it goes one link, by which everybody finds the change from its project. It stands in a public document of yours that keeps your links for this project. You have none yet, so one is made first: a page with no words, and a link that leads to it from the project.".to_string(),
    };
    goes_out.push(links);

    let mut for_good = vec!["All of this would be readable by everybody who can reach this board, with an account or with none, for good, in one publication.".to_string()];
    if prior.is_none() {
        for_good.push("Until its seal the change is private. From the seal on everyone can read it, long before it lands and also where it never does. Where it mends a hole, everyone can read of the hole while the project still has it.".to_string());
        let lander = account_of(tree).unwrap_or_default();
        for_good.push(match foreseen.last_landed {
            Some(time) => format!("The account that lands it, {lander}, last put anything into the project on {}. What else that account did since was not looked at.", utc_time(time)),
            None => format!("When the account that lands it, {lander}, last put anything into the project the board does not say."),
        });
    }
    for_good.push(judges::last_acted(before));
    for_good.push(IN_GIT.to_string());
    for_good.push("Nothing takes a seal back. Everybody may link to the words and quote them, and nobody can take that off again.".to_string());
    for_good.push(waits(tree, account, Some(before)));
    for_good.push(STILL.to_string());
    for_good.push("It is for no issue, so its landing would close none, whatever the summary says.".to_string());

    let mut check = Vec::new();
    match checked {
        Ok(said) => {
            check.push("Looked through for secrets were each new word, with the lines that it stands on, the title, the summary and the names that the seal gives:".to_string());
            check.extend(said.told().into_iter().map(|line| format!("  {line}")));
        }
        Err(stopped) => {
            check.push(match stopped.matches.len() {
                0 => "`skep seal` would refuse this: there is something in it that the check for secrets could not judge.".to_string(),
                1 => "`skep seal` would refuse this: the check for secrets found one in it. Nothing of it was published.".to_string(),
                n => format!("`skep seal` would refuse this: the check for secrets found {n} in it. Nothing of it was published."),
            });
            check.extend(foreseen.stops(&reading.settings));
        }
    }
    check.push(match digest {
        Some(digest) => format!("The digest of this statement: {digest}. Where anything that would go public changes{}, so does the digest, and a yes to this one is refused. What a folder holds, or what comes into the project, does not change it.{}", if prior.is_some() { ", or a newer seal stands" } else { "" }, if prior.is_some() { " Nor does what anybody says of the last seal meanwhile. But a no that counts stops the seal, up to the moment that it is published; anything else that was said is told in the answer." } else { "" }),
        None => "It has no digest, since there is no yes to it.".to_string(),
    });

    if reading.inside.is_some() {
        goes_out.push(format!("Files that are new in this folder were not looked for, and none is in the change. `skep import <file>{}` brings one into it, and this build then hands that change in no more: a later one can.", reading.settings.words()));
    }
    let mut against = Vec::new();
    if let Some(prior) = prior {
        against.push(match &prior.is_in {
            InProject::No => format!("This seal ends the last one, {}: once this one stands, that one can no longer land, whatever becomes of this one. It stays public for good.", prior.version),
            InProject::Since(since) => format!("THE LAST SEAL HAS LANDED, {}: what the change was then is in the project, by the state {}, and stays there whatever becomes of this seal. So this one is to bring in what was edited since. It lands only over the state that it is made over, so the change has to be moved to one that has the landing in it.", prior.version, since.state),
            InProject::NotKnown { why, .. } => format!("Whether the last seal, {}, has landed is not known: {why}. Where it has not, this one ends it, and it can no longer land then. It stays public for good.", prior.version),
        });
    }
    against.extend(all_against(reading, within, folder));
    Shown { goes_out, for_good, check, against, facts: joined(document(reading, within, foreseen, folder, principal), joined(judges::facts(before), in_git())) }
}

/// Returns what is said of a project that has another state than the change is over by
/// now, `sealed` saying that the change is handed in.
pub(super) fn behind(reading: &Reading, within: &In, current: Option<&Found>, sealed: bool) -> Option<String> {
    let current = current?;
    let (state, moves) = (&current.acted.snapshot, within.moves(reading, current));
    let is_later = current.state.at().zip(within.found.state.at()).is_none_or(|(now, own)| now > own);
    let so = if sealed { "so this one, sealed as it is, cannot land" } else { "so this one, sealed as it is, could not land" };
    Some(format!("The project has {} state by now, {state}. A change lands only over the state that it was made over, {}, {so}. {} What was moved can then land by a new seal alone.", if is_later { "a later" } else { "another" }, within.state(), moves))
}

/// Returns what speaks against a seal now, each by itself (CHANGE-SETS-1369).
fn all_against(reading: &Reading, within: &In, folder: &Folder) -> Vec<String> {
    let mut said = Vec::new();
    said.extend(behind(reading, within, within.later.as_ref(), false));
    said.push("Any other change of the project that lands first, on whatever lines, leaves this one to be moved to the new state and sealed again.".to_string());
    said.push("skep itself ran nothing over it, no build and no test of the project, and does not know what you ran. A seal would say to everybody that skep ran nothing. The summary needs no list of the tests that you ran: it can become the message of a commit in git.".to_string());
    said.extend(of_the_folder(reading, within, folder));
    said
}

/// Returns what the folder holds otherwise than the change, each by itself
/// (CHANGE-SETS-1021): none of it is in the seal, and none stops it.
pub(super) fn of_the_folder(reading: &Reading, within: &In, folder: &Folder) -> Vec<String> {
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    let mut said = Vec::new();
    match folder {
        Folder::None => said.push("No folder was looked at, since this line was not typed in one of the project. So whether what was tested is what goes out is not known here.".to_string()),
        Folder::NotLooked(why) => said.push(format!("What this folder holds could not be held to the change ({why}), so whether what was tested here is what goes out is not known. {}", level(reading, within).0)),
        Folder::Looked(Beside { by_hand, behind, unread }) => {
            let config = reading.inside.as_ref().map(|inside| &inside.config);
            if let Some(going) = config.and_then(|config| config.going.as_ref()) {
                said.push(format!("An export into this folder was stopped, or still goes on: it was bringing the folder to {}, so the files here may be of two states. {}", going.snapshot, level(reading, within).0));
            } else if let Some(base) = config.and_then(|config| config.base.as_ref()).filter(|base| base.snapshot != within.state()) {
                said.push(format!("This folder shows another state of the project, {}, and the change is over {}. So what was tested here is not what goes out. {}", base.snapshot, within.state(), level(reading, within).0));
            } else if let Some(held) = config.and_then(|config| config.in_change()).filter(|held| *held != within.change()) {
                said.push(format!("This folder shows another change, {held}. So what was tested here is not what goes out."));
            }
            let (gone, edited): (Vec<_>, Vec<_>) = by_hand.iter().partition(|(_, how)| *how == How::TakenAway);
            if !gone.is_empty() {
                let each: Vec<String> = gone.iter().map(|(path, _)| typed(path)).collect();
                said.push(format!("Deleted by hand in this folder, and not taken out in the change, so the project would keep it: {}. `{}` takes a file out in the change; this build then hands the change in only once that is taken back.", each.join(", "), within.line(reading, "rm", "<path>", "")));
            }
            if !edited.is_empty() {
                let each: Vec<String> = edited.iter().map(|(path, how)| format!("{}{}", typed(path), if *how == How::Mode { " (whether it may be run)" } else { "" })).collect();
                said.push(format!("Edited by hand in this folder, and not so in the change, so it would not go out: {}. Words are put into the change by `skep edit-text`.", each.join(", ")));
            }
            if !behind.is_empty() {
                said.push(format!("Edited in the change since skep last wrote it into this folder, so what was tested here is not what goes out: {}. {}", behind.iter().map(|path| typed(path)).collect::<Vec<_>>().join(", "), level(reading, within).0));
            }
            if !unread.is_empty() {
                said.push(format!("Not read in this folder, so not held to the change: {}.", unread.iter().map(|(path, why)| format!("{} ({why})", typed(path))).collect::<Vec<_>>().join(", ")));
            }
        }
    }
    said
}

impl Shown {
    /// Returns the statement, a line each, what speaks against a seal at its end.
    pub(super) fn lines(&self) -> Vec<String> {
        let Shown { goes_out, for_good, check, against, .. } = self;
        let mut lines: Vec<String> = Vec::new();
        for part in [goes_out, for_good, check] {
            lines.extend(part.iter().cloned());
            lines.push(String::new());
        }
        lines.push("What speaks against a seal now:".to_string());
        lines.extend(against.iter().map(|one| format!("  - {one}")));
        lines
    }

    /// Returns the same lines as the run says them that goes on to the act. That nothing was
    /// written is no word of theirs: a stop behind them ends that run with something written.
    pub(super) fn on_the_act(&self) -> Vec<String> {
        let mut lines = self.lines();
        lines[0] = lines[0].replace(&format!(" {NOTHING}"), "");
        lines
    }
}

/// Prints the statement, all of it on stdout.
///
/// # Errors
///
/// A stdout that takes no more.
pub(super) fn prints_it(c: &CommandLine, reading: &Reading, shown: &Shown, owed: Owed) -> Result<(), Unread> {
    if !c.switch("--json") {
        return Ok(prints(&format!("{}\n", shown.lines().join("\n")))?);
    }
    let Shown { goes_out, for_good, check, against, facts } = shown;
    let said: Vec<&String> = reading.said.iter().chain(goes_out).chain(for_good).chain(check).chain(against).collect();
    let (outcome, ending) = match owed {
        Owed::Nothing => ("foreseen", "done"),
        Owed::Yes => ("waits_for_a_yes", "refused"),
        Owed::Restated => ("restated", "refused"),
        Owed::Refused => ("secret", "refused"),
    };
    Ok(prints(&document_text(&joined(facts.clone(), json!({"against": against, "said": said, "outcome": outcome, "ending": ending}))))?)
}

/// Returns the statement as members of a document.
fn document(reading: &Reading, within: &In, foreseen: &Foreseen, folder: &Folder, principal: u64) -> Value {
    let mut files: Vec<Value> = foreseen
        .files
        .iter()
        .map(|file| {
            let Lines { come, go, moved, is_exact } = file.lines;
            json!({"path": file.path, "document": file.document, "version": file.version, "draft": file.draft, "lines": {"in": come, "out": go, "moved": moved, "is_exact": is_exact}, "executable": file.executable})
        })
        .collect();
    for (k, file) in files.iter_mut().enumerate() {
        file["lines"]["moves"] = json!(foreseen.moves(k).unwrap_or_default().iter().map(|Moved { from, to, count }| json!([from, to, count])).collect::<Vec<_>>());
    }
    let label: Value = foreseen.label.as_ref().map_or_else(|| json!({"label": null}), |label| Value::Object([text_or_hex("label", label)].into_iter().collect()));
    let title: Value = foreseen.title_shown().map_or_else(|| json!({"title": null}), |title| Value::Object([text_or_hex("title", title)].into_iter().collect()));
    let check = match &foreseen.checked {
        Ok(said) => joined(checked_json(said), json!({"matches": [], "not_judged": []})),
        Err(stopped) => {
            let said = Said { let_pass: stopped.let_pass.clone(), unlooked: stopped.unlooked.clone(), lines: stopped.lines.clone() };
            joined(checked_json(&said), json!({
                "none_found": null,
                "lines": lines_read(&stopped.lines),
                "matches": stopped.matches.iter().map(|one| json!({"kind": one.kind.told(), "place": one.place.to_string()})).collect::<Vec<_>>(),
                "not_judged": stopped.unjudged.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }))
        }
    };
    let held = match folder {
        Folder::None => json!({"edited_by_hand": null, "behind_the_change": null, "level": null}),
        Folder::NotLooked(why) => json!({"edited_by_hand": null, "behind_the_change": null, "not_looked": why, "level": level(reading, within).1}),
        Folder::Looked(Beside { by_hand, behind, unread }) => json!({
            "edited_by_hand": by_hand.iter().map(|(path, how)| json!({"path": path, "is": match how { How::Edited => "edited", How::TakenAway => "taken_away", How::Mode => "mode" }})).collect::<Vec<_>>(),
            "behind_the_change": behind,
            "not_read": unread.iter().map(|(path, why)| json!({"path": path, "why": why})).collect::<Vec<_>>(),
            "level": if behind.is_empty() { None } else { level(reading, within).1 },
        }),
    };
    let mut facts = joined(within.facts(reading, None), json!({
        "board": reading.board().dialed().to_string(),
        "account": foreseen.account,
        "principal": principal,
        "summary": foreseen.summary_shown(),
        "files": files,
        "as_beneath": foreseen.as_beneath,
        "publications": 1,
        "was_run": false,
        "checked": check,
        "digest": foreseen.digest,
        "ends_the_seal": foreseen.prior.as_ref().map(|prior| &prior.version),
        "last_seal_landed": foreseen.prior.as_ref().map(|prior| landed_of(&prior.is_in)),
        "nothing_was_edited": foreseen.prior.as_ref().is_some_and(|prior| prior.same_files && prior.same_state),
        "no_longer": foreseen.prior.as_ref().map(|prior| &prior.no_longer),
        "document_of_links": foreseen.links,
        "makes_a_document_of_links": foreseen.prior.is_none() && foreseen.links.is_none(),
        "last_landed": foreseen.last_landed,
    }));
    facts = joined(joined(facts, label), title);
    if facts["folder"].is_object() {
        facts["folder"] = joined(facts["folder"].take(), held);
    }
    facts
}
