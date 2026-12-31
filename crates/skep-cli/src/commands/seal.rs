//! `skep seal --dry-run`, the thirty-fifth command, over
//! `skep_client::change::foreseen`: what the seal of a change would make public, said
//! before anything is (SOURCE-CLIENT-1144, SOURCE-CLIENT-1235).
//!
//! **Only the look is built.** Without `--dry-run` the line is refused, with the line
//! that looks, and nothing is written.
//!
//! **Which change.** The one that `--change` names, and else the one of the folder that
//! the line is typed in, by the rules of `in_change`. It is the caller's own, since a
//! change is its maker's alone until it is sealed.
//!
//! **What it prints** is one statement, all of it on stdout and in this order: what
//! would go out as it would stand, the account, the title, the summary, the project and
//! the state beneath, and each file with its lines (CHANGE-SETS-1019); that everybody can
//! read it, for good, and in how many publications (CHANGE-SETS-1027); what comes after a
//! seal (CHANGE-SETS-1047, CHANGE-SETS-1365); what the check for secrets says; the digest
//! that a yes would name; and last, all that speaks against a seal now
//! (CHANGE-SETS-1369), so that a long list of files does not hide it. With `--json` it is
//! one document. Stderr has what is said of the line's settings, and why a line gave no
//! statement.
//!
//! **What a seal would refuse is refused**, exit 3, by its cause. A secret is told with
//! the statement, by its kind and its place and never by its words, and ends 3 too: a
//! title or a summary that holds one is not spelled, and no digest is given.
//!
//! **What the folder holds refuses nothing** (CHANGE-SETS-1022). In the project's folder
//! two things are said apart: the files that were edited there by hand, which the change
//! does not hold; and those whose words in the change are not in the folder, so that what
//! was tested there is not what goes out, with the line that brings it level
//! (CHANGE-SETS-1021). Neither moves the digest (CHANGE-SETS-1364).
//!
//! **What this build cannot do is named by no command**: it says that it cannot give a
//! change up, move one, land one or show one to anybody, and gives no line for it.

use serde_json::{json, Value};
use skep_client::address::account_of;
use skep_client::change::foreseen::beside::{beside, Beside, How};
use skep_client::change::foreseen::lines::Lines;
use skep_client::change::foreseen::{foresee, summary, Asked, Foreseen, NotForeseen, SummaryFault, Touched, MAX_SUMMARY_BYTES};
use skep_client::change::NoTitle;
use skep_client::leak_gate::{checked_json, lines_read, Said};
use skep_client::sheet::{shell_path, shell_word};
use skep_client::tree::read::Reader;
use skep_client::tree::record::{self, Standing};

use super::in_change::{asked, find, none, of_the_folder, In};
use super::reading::{a_tree, document_text, ended, inert, joined, named, prints, text_or_hex, On, Reading, Unread};
use super::{store_of, Stop};
use crate::args::{CommandLine, Usage};

/// How the line is typed.
const FORM: &str = "skep seal --dry-run -m <summary>";

/// What a line that failed did not do.
const UNDONE: &str = "what a seal would make public was not told";

/// What is said beneath each refusal.
const NOTHING: &str = "Nothing was written.";

/// Says what the seal of a change would make public.
///
/// # Errors
///
/// In this order: a line that does not say what it must, exit 2; one without `--dry-run`;
/// what [`Reading::of`] gives; no change named, exit 2, and no key; a change of another
/// account, and what [`find`] gives; one that is not whole; what
/// [`foresee`] refuses; and a statement that the check for secrets
/// stops, which is printed all the same.
pub fn seal(c: &CommandLine) -> Result<(), Stop> {
    ended(c, foresees(c))
}

fn foresees(c: &CommandLine) -> Result<(), Unread> {
    let summary = summary_of(c)?;
    let tree = c.value("--tree").map(a_tree).transpose()?;
    let change = asked(c)?;
    if !c.switch("--dry-run") {
        return Err(Unread::refused(format!("a seal, which publishes a change for good, is not built yet. {NOTHING} What it would make public is shown by `{}`", dry(c))));
    }
    let reading = Reading::of(c, On::Project(tree), UNDONE)?;
    let change = change.or_else(|| of_the_folder(&reading)).ok_or_else(|| none(&reading, "what is sealed is one"))?;
    let _patiently = reading.board().patiently();
    let session = reading.signed_in()?;
    let own = store_of(c)?.own_secrets();
    let made = {
        let mut reader = Reader::new(reading.board(), Some(session.token()));
        looks(&reading, &mut reader, session.account(), &change, |within, reader| {
            let current = within.later.as_ref().unwrap_or(&within.found).acted.snapshot.clone();
            foresee(&Asked { board: reading.board(), token: session.token(), account: session.account(), kept: &within.kept, found: &within.found, current: &current, summary, own: &own }, reader)
        })
    };
    let principal = session.principal();
    // One that the board did not close lapses by itself, and nothing was written.
    let _ = session.close();
    let nothing = [NOTHING.to_string()];
    let (within, foreseen) = made.map_err(|unread| unread.also(&nothing).knowing(json!({"change": change})).after(&reading.said))?;
    tells(c, &reading, &within, &foreseen, principal)
}

/// Finds the change and has `foresees` read what its seal would make public.
fn looks(reading: &Reading, reader: &mut Reader<'_>, account: &str, change: &str, foresees: impl FnOnce(&In, &mut Reader<'_>) -> Result<Foreseen, NotForeseen>) -> Result<(In, Foreseen), Unread> {
    let whose = account_of(change).unwrap_or_default();
    if whose != account {
        return Err(Unread::refused(format!("{change} is no change of yours: it stands under the account {whose}, and this line is typed as {account}. A change is its maker's alone until it is sealed, and its maker alone seals it.")));
    }
    let within = find(reading, reader, account, change, true)?;
    let not_whole = within.not_whole(reading);
    if !not_whole.is_empty() {
        return Err(Unread::refused(format!("a seal takes no change that is not whole, since a part of it would then go out as all of it. {}", not_whole.join(" "))));
    }
    let foreseen = foresees(&within, reader).map_err(|no| not_foreseen(reading, reader, &within, no))?;
    Ok((within, foreseen))
}

/// Returns the summary of the line.
fn summary_of(c: &CommandLine) -> Result<&str, Usage> {
    let text = c.value("-m").ok_or_else(|| Usage(format!("a summary is required, by `-m`: `{FORM}`. It says to everybody what the change does")))?;
    summary(text).map_err(|fault| {
        Usage(match fault {
            SummaryFault::Empty => "-m: the summary is empty: it says to everybody what the change does".to_string(),
            SummaryFault::Control => "-m: the summary holds a control that is neither a line end nor a tab".to_string(),
            SummaryFault::TooLong => format!("-m: the summary is longer than {MAX_SUMMARY_BYTES} bytes, the most that one may be"),
        })
    })
}

/// Returns the line of `c` with `--dry-run`. The summary is left to be filled in: it may
/// hold a secret, for which nobody has looked it through yet.
fn dry(c: &CommandLine) -> String {
    let word = |flag: &str| c.value(flag).map(|value| format!(" {flag} {}", shell_word(value)));
    let path = |flag: &str| c.path(flag).map(|path| format!(" {flag} {}", shell_path(&path)));
    let json = c.switch("--json").then(|| " --json".to_string());
    let behind = [word("--change"), word("--tree"), word("--board"), path("--dir"), path("--key"), word("--principal"), json];
    format!("{FORM}{}", behind.into_iter().flatten().collect::<String>())
}

/// Returns why a seal would refuse the change.
fn not_foreseen(reading: &Reading, reader: &Reader<'_>, within: &In, no: NotForeseen) -> Unread {
    let change = within.change();
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    let refused = |said: String, is: Value| Unread::refused(said).knowing(is);
    match no {
        NotForeseen::Follows { branch } => refused(
            format!("a seal would refuse the change {change}: its project {} has come to follow the branch {} of a git repository, by the record of its current state, so the project's files are git's to write, and no change made in skep can go into it while that is so.", within.tree(), named(&branch)),
            json!({"is": "follows_a_branch", "branch": String::from_utf8_lossy(&branch)}),
        ),
        NotForeseen::Nothing { as_beneath } => {
            let why = match as_beneath.as_slice() {
                [] => "it edits no file".to_string(),
                files => format!("each file that was edited in it reads as the state beneath has it, {}", files.iter().map(|path| typed(path)).collect::<Vec<_>>().join(", ")),
            };
            let first = within.line(reading, "edit-text", "<path>", " --old <words> --new <words>");
            refused(format!("a seal would refuse the change {change}, since there is nothing in it: {why}. A file is edited in it by `{first}`"), json!({"is": "nothing_in_it", "as_beneath": as_beneath}))
        }
        NotForeseen::NotRead(files) => {
            let each: Vec<String> = files.iter().map(|(path, met)| format!("{}: {met}", typed(path))).collect();
            refused(format!("a seal would refuse the change {change}, since it holds what this build of skep does not read, so it cannot show all that would go out. {}.", each.join("; ")), json!({"is": "not_read", "files": files.iter().map(|(path, met)| json!({"path": path, "met": met})).collect::<Vec<_>>()}))
        }
        NotForeseen::Quotes(files) => {
            let each: Vec<String> = files.iter().map(|(path, document)| format!("{} holds words of {document}", typed(path))).collect();
            refused(
                format!("a seal would refuse the change {change}, since it would put out words of a document that is not public, and this build cannot ask what is to become of those: {}. Take them out of the file by `skep edit-text`, and type them anew where they are to stay.", each.join("; ")),
                json!({"is": "quotes_what_is_private", "files": files.iter().map(|(path, document)| json!({"path": path, "document": document})).collect::<Vec<_>>()}),
            )
        }
        NotForeseen::TooMuch { what, holds, takes } => refused(format!("a seal would refuse the change {change}, since it needs more than one publication, and a seal in several is not built yet: it has {holds} {what}, and one publication takes {takes}. What can be done is to make the change in parts, each a change of its own."), json!({"is": "needs_several_publications", "holds": holds, "takes": takes})),
        NotForeseen::Title(NoTitle::Unknown(fault)) => refused(format!("the title of the change {change} is not one that this build reads: {fault}."), json!({"is": "no_title"})),
        NotForeseen::Title(NoTitle::NotThere { address }) => refused(format!("a seal would refuse the change {change}, since its title is gone: its document says that it stands at {address}, and the board has no words there."), json!({"is": "no_title"})),
        NotForeseen::Moved => refused(format!("the change {change} was edited while it was read, so nothing is told of it. The same line can be typed again."), json!({"is": "moved"})),
        NotForeseen::Refused(refusal) => reading.refused(reader, refusal),
    }
}

// ── the folder ────────────────────────────────────────────────────────────

/// What the folder that the line is typed in holds beside the change.
enum Folder {
    /// The line is typed in no folder of the project.
    None,
    /// What was found there.
    Looked(Beside),
    /// It was not looked at, and why.
    NotLooked(String),
}

fn folder_of(reading: &Reading, foreseen: &Foreseen) -> Folder {
    let Some(inside) = &reading.inside else { return Folder::None };
    match record::look(&inside.root) {
        Ok(Standing::Record(record::Record { files: Some(files), .. })) => Folder::Looked(beside(&inside.root, &files, &foreseen.made())),
        Ok(_) => Folder::NotLooked("skep's list of what it wrote there is lost".to_string()),
        Err(fault) => Folder::NotLooked(fault.to_string()),
    }
}

/// Returns the words that say how the folder is brought to what the change is, and the
/// line that does it where one is typed right there.
fn level(reading: &Reading, within: &In) -> (String, Option<String>) {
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
fn counted(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Returns what is said of a file's lines.
fn of_lines(lines: &Lines) -> String {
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

/// The parts of a statement, in their order.
struct Parts {
    /// What would go out, as it would stand.
    goes_out: Vec<String>,
    /// That it is for everybody and for good, and what comes after.
    for_good: Vec<String>,
    /// What the check for secrets says.
    check: Vec<String>,
    /// What speaks against a seal now.
    against: Vec<String>,
}

fn parts(reading: &Reading, within: &In, foreseen: &Foreseen, folder: &Folder, principal: u64) -> Parts {
    let Foreseen { account, change, tree, label, state, files, as_beneath, checked, digest, .. } = foreseen;
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    const UNSPELLED: &str = "(not spelled here, since what looks like a secret stands in it)";

    let mut goes_out = vec![
        format!("What `skep seal` would make public of the change {change}. {NOTHING}"),
        format!("  account:  {account}, principal {principal}, whose name it would bear"),
        format!("  title:    {}", foreseen.title_shown().map_or_else(|| UNSPELLED.to_string(), |title| inert(title).0)),
    ];
    let words = foreseen.summary_shown().map_or_else(|| UNSPELLED.to_string(), str::to_string);
    goes_out.extend(words.lines().enumerate().map(|(n, line)| format!("  {}{}", if n == 0 { "summary:  " } else { "          " }, inert(line.as_bytes()).0)));
    goes_out.push(format!("  project:  {}{tree}", label.as_ref().map_or_else(String::new, |label| format!("{}, ", named(label)))));
    goes_out.push(format!("  over:     the state {state}"));
    goes_out.push(format!("  {}:", counted(files.len() as u64, "file", "files")));
    goes_out.extend(files.iter().map(|Touched { path, lines, .. }| format!("    {}: {}", typed(path), of_lines(lines))));
    goes_out.push("A line that comes in is one that git shows by a +, and one that goes out by a -; a line that moves is one of each.".to_string());
    if files.iter().any(|file| file.lines.moved > 0) {
        goes_out.push(format!("A line that moves is told by its words. Where they were typed again at the new place they are new ones, and a link on the old does not lead there: `{}` says which were.", within.line(reading, "diff", "", "")));
    }
    if !as_beneath.is_empty() {
        goes_out.push(format!("Edited in the change, and reading as the state beneath has it, so nothing of it goes out: {}.", as_beneath.iter().map(|path| typed(path)).collect::<Vec<_>>().join(", ")));
    }

    let lander = account_of(tree).unwrap_or_default();
    let is_own = lander == *account;
    let for_good = vec![
        "All of this would be readable by everybody who can reach this board, with an account or with none, for good, in one publication. Until its seal the change is private. From the seal on, long before it lands and also where it never does, everyone can read what it mends.".to_string(),
        "Nothing takes a seal back. Everybody may link to the words and quote them, and nobody can take that off again.".to_string(),
        format!("After it the change waits: it needs the yes of a judge that the project names, or of the person whose project it is, and then the account {lander}{} to land it. Whose yes would count is not told by this build. No word is sent to you of a yes, a no or a landing, and no command of this build shows a change that was sealed.", if is_own { ", your own," } else { "" }),
        "Until it has landed, a further seal puts another in its place. A claim that it was published in error would keep nothing from landing.".to_string(),
        "It is for no issue, so its landing would close none, whatever the summary says.".to_string(),
    ];

    let mut check = Vec::new();
    match checked {
        Ok(said) => {
            check.push("Looked through for secrets were each new word, with the lines that it stands on, the title and the summary:".to_string());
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
        Some(digest) => format!("The digest of this statement: {digest}. It is another once anything that would go public is another, and stays the same whatever a folder holds or the project comes to."),
        None => "It has no digest, since there is no yes to it.".to_string(),
    });

    let against = against(reading, within, folder);
    Parts { goes_out, for_good, check, against }
}

/// Returns what speaks against a seal now, each by itself (CHANGE-SETS-1369).
fn against(reading: &Reading, within: &In, folder: &Folder) -> Vec<String> {
    let typed = |path: &str| named(reading.typed(path).as_bytes());
    let mut said = Vec::new();
    if let Some(later) = &within.later {
        let is_later = later.state.at().zip(within.found.state.at()).is_none_or(|(now, own)| now > own);
        said.push(format!("The project has {} state by now, {}. A change lands only over the state that it was made over, so this one, sealed as it is, cannot land, and this build cannot move it to the newer one.", if is_later { "a later" } else { "another" }, later.acted.snapshot));
    }
    said.push("This build lands no change, so nobody can let this one in yet. And any other change of the project that lands first, on whatever lines, leaves this one to be moved to the new state and sealed again.".to_string());
    said.push("Nothing was run over it: no build and no test of the project. A seal would say so to everybody.".to_string());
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
            if !by_hand.is_empty() {
                let each: Vec<String> = by_hand.iter().map(|(path, how)| format!("{}{}", typed(path), match how { How::Edited => "", How::TakenAway => " (taken away)", How::Mode => " (whether it may be run)" })).collect();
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

/// Prints the statement.
///
/// # Errors
///
/// Where the check for secrets stops the seal, exit 3, the statement printed; and a stdout
/// that takes no more.
fn tells(c: &CommandLine, reading: &Reading, within: &In, foreseen: &Foreseen, principal: u64) -> Result<(), Unread> {
    let folder = folder_of(reading, foreseen);
    let Parts { mut goes_out, for_good, check, against } = parts(reading, within, foreseen, &folder, principal);
    if reading.inside.is_some() {
        goes_out.push("Files that are new in this folder were not looked for, and none is in the change: this build puts no new file into one.".to_string());
    }
    if c.switch("--json") {
        let said: Vec<&String> = reading.said.iter().chain(&goes_out).chain(&for_good).chain(&check).chain(&against).collect();
        prints(&document_text(&joined(document(reading, within, foreseen, &folder, principal), json!({"against": against, "said": said}))))?;
    } else {
        let mut lines: Vec<String> = Vec::new();
        for part in [goes_out, for_good, check] {
            lines.extend(part);
            lines.push(String::new());
        }
        lines.push("What speaks against a seal now:".to_string());
        lines.extend(against.iter().map(|one| format!("  - {one}")));
        prints(&format!("{}\n", lines.join("\n")))?;
    }
    match &foreseen.checked {
        Ok(_) => Ok(()),
        Err(_) => Err(Unread::in_part(format!("a seal would refuse the change {}: the check for secrets stops it, as the statement says. {NOTHING}", foreseen.change))),
    }
}

/// Returns the statement as members of a document.
fn document(reading: &Reading, within: &In, foreseen: &Foreseen, folder: &Folder, principal: u64) -> Value {
    let files: Vec<Value> = foreseen
        .files
        .iter()
        .map(|file| {
            let Lines { come, go, moved, is_exact } = file.lines;
            json!({"path": file.path, "document": file.document, "version": file.version, "draft": file.draft, "lines": {"in": come, "out": go, "moved": moved, "is_exact": is_exact}})
        })
        .collect();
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
        "account": foreseen.account,
        "principal": principal,
        "summary": foreseen.summary_shown(),
        "files": files,
        "as_beneath": foreseen.as_beneath,
        "publications": 1,
        "was_run": false,
        "checked": check,
        "digest": foreseen.digest,
        "outcome": if foreseen.checked.is_ok() { "foreseen" } else { "secret" },
        "ending": if foreseen.checked.is_ok() { "done" } else { "refused" },
    }));
    facts = joined(joined(facts, label), title);
    if facts["folder"].is_object() {
        facts["folder"] = joined(facts["folder"].take(), held);
    }
    facts
}
