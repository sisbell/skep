//! What the folder that a `seal` is typed in holds otherwise than the change (CHANGE-SETS-1021,
//! CHANGE-SETS-1505): none of it is in the seal, none stops it, and none makes the yes another.
//!
//! **Each file is named with what was met and a line that mends it.** One that is new in the
//! folder and in no change is named with the line that brings it in. Where `skep import` would
//! refuse it, it is named with that in the place of a line: so the line that is given does what
//! is said of it. The folder is listed by the walk of an import, and of the new files the first
//! [`NAMED`] are read and named; how many more there are is said.
//!
//! **A name that looks like a secret is not spelled**, in no row and in no document.

use std::path::Path;

use serde_json::{json, Value};
use skep_client::change::foreseen::beside::{beside, is_new_again, new_here, Beside, How};
use skep_client::change::foreseen::Foreseen;
use skep_client::sheet::shell_path;
use skep_client::tree::import::named::MOST_BYTES;
use skep_client::tree::read::Reader;
use skep_client::tree::record::{self, Standing};

use super::super::bringing::{would_come, WouldCome};
use super::super::in_change::In;
use super::super::reading::{named, Reading};
use super::Run;

/// How many of the files that are new in the folder are named, before the rest is counted.
pub(super) const NAMED: usize = 20;

/// What stands in the place of a name in which the check for secrets met something.
pub(super) const UNSPELLED: &str = "(not spelled here, since what looks like a secret stands in it)";

/// What the folder that the line is typed in holds beside the change.
pub(super) enum Folder {
    /// The line is typed in no folder of the project.
    None,
    /// What was found there, and the new files in it.
    Looked(Beside, Result<NewHere, String>),
    /// It was not looked at, and why.
    NotLooked(String),
}

/// The files that are new in the folder and that the change does not hold.
pub(super) struct NewHere {
    /// The first of them, each with what `skep import` would do.
    first: Vec<WouldCome>,
    /// How many more there are.
    more: usize,
}

pub(super) fn folder_of(run: &Run<'_>, within: &In, foreseen: &Foreseen) -> Folder {
    let Some(inside) = &run.reading.inside else { return Folder::None };
    let files = match record::look(&inside.root) {
        Ok(Standing::Record(record::Record { files: Some(files), .. })) => files,
        Ok(_) => return Folder::NotLooked("skep's list of what it wrote there is lost".to_string()),
        Err(fault) => return Folder::NotLooked(fault.to_string()),
    };
    let made = foreseen.made();
    let new = || {
        let mut reader = Reader::new(run.reading.board(), Some(run.token));
        let statement = reader.made(within.state()).map_err(|refusal| refusal.to_string())?.statement;
        let mut all = new_here(&inside.root, statement.as_ref(), &files, within.has().state.names(), &made)?;
        let more = all.len().saturating_sub(NAMED);
        all.truncate(NAMED);
        Ok(NewHere { first: would_come(run.c, run.reading, run.token, run.account, within, &inside.root, &files, &all)?, more })
    };
    let new = new();
    let names = within.has().state.names();
    let held: Vec<record::File> = files.into_iter().filter(|file| !is_new_again(file, names)).collect();
    Folder::Looked(beside(&inside.root, &held, &made), new)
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

/// Returns what the folder holds otherwise than the change, each by itself.
pub(super) fn of_the_folder(reading: &Reading, within: &In, foreseen: &Foreseen, folder: &Folder) -> Vec<String> {
    let typed = |path: &str| if foreseen.is_unspelled(path) { UNSPELLED.to_string() } else { named(reading.typed(path).as_bytes()) };
    let all = |paths: &mut dyn Iterator<Item = &String>| paths.map(|path| typed(path)).collect::<Vec<_>>().join(", ");
    let edited = |(path, how): &(String, How)| format!("{}{}", typed(path), if *how == How::Mode { " (whether it may be run)" } else { "" });
    let rm = within.line(reading, "rm", "<path>", "");
    let mut said = Vec::new();
    match folder {
        Folder::None => said.push("No folder was looked at, since this line was not typed in one of the project. So whether what was tested is what goes out is not known here, nor whether a new file in a folder is missing from the change.".to_string()),
        Folder::NotLooked(why) => said.push(format!("What this folder holds could not be held to the change ({why}), so whether what was tested here is what goes out is not known. {}", level(reading, within).0)),
        Folder::Looked(Beside { by_hand, new_by_hand, lacks, still_has, behind, unread }, new) => {
            let config = reading.inside.as_ref().map(|inside| &inside.config);
            if let Some(going) = config.and_then(|config| config.going.as_ref()) {
                said.push(format!("An export into this folder was stopped, or still goes on: it was bringing the folder to {}, so the files here may be of two states. {}", going.snapshot, level(reading, within).0));
            } else if let Some(base) = config.and_then(|config| config.base.as_ref()).filter(|base| base.snapshot != within.state()) {
                said.push(format!("This folder shows another state of the project, {}, and the change is over {}. So what was tested here is not what goes out. {}", base.snapshot, within.state(), level(reading, within).0));
            } else if let Some(held) = config.and_then(|config| config.in_change()).filter(|held| *held != within.change()) {
                said.push(format!("This folder shows another change, {held}. So what was tested here is not what goes out."));
            }
            let (gone, others): (Vec<_>, Vec<_>) = by_hand.iter().partition(|(_, how)| *how == How::TakenAway);
            if !gone.is_empty() {
                said.push(format!("Deleted by hand in this folder, and not taken out in the change, so the project would keep it: {}. `{rm}` takes a file out in the change.", all(&mut gone.iter().map(|(path, _)| path))));
            }
            if !others.is_empty() {
                said.push(format!("Edited by hand in this folder, and not so in the change, so it would not go out: {}. Words are put into the change by `skep edit-text`.", others.into_iter().map(edited).collect::<Vec<_>>().join(", ")));
            }
            if !new_by_hand.is_empty() {
                said.push(format!("Brought in by the change, and edited by hand in this folder since, which is not in the change, so it would not go out: {}. `{}` makes the edit in the change. Or `{rm}`, and then `{}`: that brings the file in as it is here, without what was edited in skep.", new_by_hand.iter().map(edited).collect::<Vec<_>>().join(", "), within.line(reading, "edit-text", "<path>", " --old <words> --new <words>"), within.line(reading, "import", "<path>", "")));
            }
            let (deleted, never): (Vec<_>, Vec<_>) = lacks.iter().partition(|(_, was_deleted)| *was_deleted);
            if !deleted.is_empty() {
                said.push(format!("Brought in by the change, and deleted by hand in this folder since, so it goes out though it is not here: {}. `{rm}` takes it out of the change. Where it is meant: {}", all(&mut deleted.iter().map(|(path, _)| path)), level(reading, within).0));
            }
            if !never.is_empty() {
                said.push(format!("Brought in by the change, and not in this folder, so what was tested here is not what goes out: {}. {}", all(&mut never.iter().map(|(path, _)| path)), level(reading, within).0));
            }
            if !still_has.is_empty() {
                said.push(format!("Taken out by the change, and in this folder still, so what was tested here had it: {}. {}", all(&mut still_has.iter()), level(reading, within).0));
            }
            if !behind.is_empty() {
                said.push(format!("Edited in the change since skep last wrote it into this folder, so what was tested here is not what goes out: {}. {}", all(&mut behind.iter()), level(reading, within).0));
            }
            if !unread.is_empty() {
                said.push(format!("Not read in this folder, so not held to the change: {}.", unread.iter().map(|(path, why)| format!("{} ({why})", typed(path))).collect::<Vec<_>>().join(", ")));
            }
            said.extend(of_the_new(reading, within, new));
        }
    }
    said
}

/// Returns what is said of the files that are new in the folder.
fn of_the_new(reading: &Reading, within: &In, new: &Result<NewHere, String>) -> Vec<String> {
    let NewHere { first, more } = match new {
        Ok(new) => new,
        Err(why) => return vec![format!("Whether this folder holds new files that the change lacks is not known: {why}.")],
    };
    let name = |one: &WouldCome| one.path.as_ref().map_or_else(|| UNSPELLED.to_string(), |path| named(reading.typed(path).as_bytes()));
    let (stopped, takes): (Vec<&WouldCome>, Vec<&WouldCome>) = first.iter().partition(|one| one.stopped_by.is_some());
    let mut said = Vec::new();
    if !takes.is_empty() {
        let typed: Vec<String> = takes.iter().filter_map(|one| one.path.as_ref()).map(|path| shell_path(Path::new(&reading.typed(path)))).collect();
        // What comes in by one line goes out by one publication.
        let lines = if takes.iter().map(|one| one.size).sum::<u64>() <= MOST_BYTES { vec![typed.join(" ")] } else { typed };
        let lines: Vec<String> = lines.iter().map(|names| format!("`{}`", within.line(reading, "import", names, ""))).collect();
        said.push(format!("New in this folder, and not in the change, so it would not go out: {}. What brings {} in: {}.", takes.iter().map(|one| name(one)).collect::<Vec<_>>().join(", "), if takes.len() == 1 { "it" } else { "them" }, lines.join("; ")));
    }
    if !stopped.is_empty() {
        said.push(format!("New in this folder, not in the change, and of a kind that `skep import` refuses in this build: {}.", stopped.iter().map(|one| format!("{} ({})", name(one), one.stopped_by.as_deref().unwrap_or_default())).collect::<Vec<_>>().join("; ")));
    }
    if *more > 0 {
        said.push(format!("And {more} more {} new in this folder and not in the change, which {} not named here. `{}` brings one in by its name.", if *more == 1 { "file is" } else { "files are" }, if *more == 1 { "is" } else { "are" }, within.line(reading, "import", "<file>", "")));
    }
    said
}

/// Returns the same as members of a document.
pub(super) fn facts(reading: &Reading, within: &In, foreseen: &Foreseen, folder: &Folder) -> Value {
    let path = |path: &str| if foreseen.is_unspelled(path) { Value::Null } else { json!(path) };
    let hand = |files: &[(String, How)]| files.iter().map(|(own, how)| json!({"path": path(own), "is": match how { How::Edited => "edited", How::TakenAway => "taken_away", How::Mode => "mode" }})).collect::<Vec<_>>();
    match folder {
        Folder::None => json!({"edited_by_hand": null, "behind_the_change": null, "level": null}),
        Folder::NotLooked(why) => json!({"edited_by_hand": null, "behind_the_change": null, "not_looked": why, "level": level(reading, within).1}),
        Folder::Looked(Beside { by_hand, new_by_hand, lacks, still_has, behind, unread }, new) => {
            let is_level = behind.is_empty() && lacks.is_empty() && still_has.is_empty();
            json!({
                "edited_by_hand": hand(by_hand),
                "new_edited_by_hand": hand(new_by_hand),
                "lacks_the_new": lacks.iter().map(|(own, was_deleted)| json!({"path": path(own), "deleted_by_hand": was_deleted})).collect::<Vec<_>>(),
                "still_has_the_gone": still_has.iter().map(|own| path(own)).collect::<Vec<_>>(),
                "new_here": new.as_ref().ok().map(|new| new.first.iter().map(|one| json!({"path": one.path, "stopped_by": one.stopped_by})).collect::<Vec<_>>()),
                "new_here_more": new.as_ref().ok().map(|new| new.more),
                "new_here_not_looked": new.as_ref().err(),
                "behind_the_change": behind.iter().map(|own| path(own)).collect::<Vec<_>>(),
                "not_read": unread.iter().map(|(own, why)| json!({"path": path(own), "why": why})).collect::<Vec<_>>(),
                "level": if is_level { None } else { level(reading, within).1 },
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NAMED;

    /// How many new files are named is the constant's in each text that gives it (SP-25).
    #[test]
    fn the_help_and_the_readme_give_the_number_that_is_named() {
        let whole = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        for text in [include_str!("../../args/help/seal.txt"), include_str!("../../../README.md")] {
            assert!(whole(text).contains(&format!("the first {NAMED} by name")));
        }
    }
}
