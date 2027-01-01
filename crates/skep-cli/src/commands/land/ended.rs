//! How a run of `skep land` ended, in words and as a document.
//!
//! **`landed`** and the new state's address stand on stdout, and what was still owed, what came
//! since the last look (CHANGE-SETS-1303) and what this machine keeps stand on stderr. The line
//! ends 0 whatever of those failed: whoever is told that a landing failed lands it again
//! (CHANGE-SETS-1157).
//!
//! **Where nothing landed** the line ends 3, or 4 where the board was lost before anything was
//! written, in a private draft either (SOURCE-CLIENT-1278). Its `outcome` is `refused` where the
//! same line would be refused again, and `stopped` where it can land with nobody acting first
//! (CHANGE-SETS-1164).
//!
//! **Where it is not known** whether the change is in, the line ends 3, `unknown`, and names the
//! read that tells (CHANGE-SETS-1358). At a board that has halted it names no other line: the
//! same one would land the change where the first landing was not kept (CHANGE-SETS-1396).
//!
//! **A refusal behind a signature** says that nothing stands at this look, and that the board
//! holds the signed request still. It never says that the change cannot go in any more
//! (CHANGE-SETS-1502).

use serde_json::{json, Value};
use skep_client::change::standing::{CountsOn, Earlier, Since};
use skep_client::landing::act::{Ended, Landed, Moved, Outcome, Refused, Step};
use skep_client::landing::since::{ahead_of, Meanwhile};
use skep_client::landing::Planned;
use skep_client::tree::read::Reader;

use super::super::reading::{document_text, joined, named, prints, Reading, Unread};
use super::super::show::meanwhile::{each, each_not_known};
use super::super::show::told::{in_since, path_of, retired};
use super::super::{sent, talk, Stop};
use super::{facts, keeps_out, keys_of, of_the_judges, of_the_landing, to_be_moved, told, which, Ends, NOTHING};
use crate::args::CommandLine;

/// Returns what a run that did not land wrote: nothing, or private words.
fn wrote(staged: Option<&String>) -> String {
    match staged {
        Some(draft) => format!("Nothing public was written. The words of its record were left in your private draft {draft}, which nobody else is told of."),
        None if sent().is_nothing() => NOTHING.to_string(),
        None => "Nothing public was written.".to_string(),
    }
}

/// Returns the line that shows where a seal stands.
fn shows(reading: &Reading, seal: &str) -> String {
    format!("skep change show {seal}{}", reading.settings.words())
}

/// Tells what came since the last look, a line each, and for a program.
fn came(reading: &Reading, own: &str, came: &Meanwhile) -> (Vec<String>, Value) {
    let Meanwhile { words, not_known, comments, newer, first, lapsed, retired: keys, not_signed, counts_on } = came;
    let reader = Reader::new(reading.board(), None);
    let too_late = |one: &Earlier| if one.counts() && one.judged.judgment.verdict != skep_client::change::judged::Verdict::Accepted {
        "That word counts, and came too late to keep the change out: it is in the project all the same.".to_string()
    } else {
        "It keeps nothing in or out now.".to_string()
    };
    let (mut said, words) = each(&reader, words, own, &too_late);
    said.extend(each_not_known(not_known));
    said.extend(newer.iter().map(|newer| format!("  - Its maker has handed in a newer seal, {newer}. What is in the project is the older one. The newer one is shown by `{}`", shows(reading, newer))));
    said.extend(first.as_ref().map(|first| format!("  - A change of the list of who judges, {first}, has the yes of the person whose project it is, and would have gone first. This landing has left it behind: its maker has to move it and hand it in again.")));
    said.extend(lapsed.iter().map(|(by, why)| format!("  - The yes of {by}, which counted at the last look, counts no more: {why}.")));
    said.extend(keys.iter().map(|one| format!("  - {}", retired(one))));
    said.extend(not_signed.iter().map(|one| format!("  - Something that the landing rests on reads signed no more: {one}.")));
    said.extend(counts_on.iter().map(|CountsOn { link, path, .. }| format!("  - A stored link counts on what the change alters in {}, and was not there: {link}. Whoever wrote it looks whether it still holds.", path_of(path))));
    said.extend((!comments.is_empty()).then(|| format!("  - Comments on the change, which this build does not show here: {}.", comments.join(", "))));
    let facts = json!({"words": words, "not_known": not_known.iter().map(|one| json!({"account": one.by, "seal": one.seal, "not_known": one.why})).collect::<Vec<_>>(), "comments": comments, "newer_seals": newer, "list_of_judges": first, "yes_counts_no_more": lapsed.iter().map(|(by, why)| json!({"account": by, "why": why})).collect::<Vec<_>>(), "keys_retired": keys_of(keys), "not_signed_any_more": not_signed, "links_count_on_it": counts_on.iter().map(|one| &one.link).collect::<Vec<_>>()});
    (said, facts)
}

/// Prints an answer that ends 0: `word` and the state on stdout, `said` on stderr; or one
/// document.
fn gives(c: &CommandLine, reading: &Reading, planned: &Planned, (word, state): (&str, &str), ahead: &[String], said: &[String], more: Value) -> Result<(), Unread> {
    let text = if c.switch("--json") {
        let all: Vec<String> = ahead.iter().chain(said).cloned().collect();
        document_text(&joined(facts(planned, c.is_a_dry_run()), joined(json!({"state_now": state, "said": told(reading, &all), "next": null}), more)))
    } else {
        format!("{word} {state}\n")
    };
    prints(&text).map_err(|_| Unread::in_part(format!("{}, is in the project {}, by the landing that made the state {state}, but whoever reads this output took no more of it.", which(planned), planned.sealed.project().unwrap_or_default())))?;
    said.iter().for_each(talk);
    Ok(())
}

/// Tells a change that is in its project already, by the landing of `since`: `meanwhile` says
/// that another run landed it while this one was at work.
///
/// # Errors
///
/// Where whoever reads the output takes no more of it.
pub(super) fn unchanged(c: &CommandLine, reading: &Reading, planned: &Planned, since: &Since, meanwhile: bool) -> Result<(), Unread> {
    let mut said = vec![format!("{}: {} This line landed nothing, and {}", which(planned), in_since(since), if sent().is_nothing() { "wrote nothing." } else { "wrote nothing public." })];
    if meanwhile {
        said.push("Another run landed it while this one was at work. It is in once.".to_string());
    }
    let (words, came) = match ahead_of(reading.board(), planned, since) {
        Ok(Some(all)) if all.is_nothing() => (vec!["No word, and no newer seal, came between the last look of that landing and the landing itself.".to_string()], json!({})),
        Ok(Some(all)) => {
            let (said, facts) = came(reading, &planned.standing.whose.owner, &all);
            (std::iter::once("CAME BEHIND THE LAST LOOK of that landing, and ahead of the landing, by the position that its record gives. The change is in the project all the same:".to_string()).chain(said).collect(), facts)
        }
        Ok(None) => (vec!["The record of that landing does not say when it looked, so what came between its last look and the landing is not known.".to_string()], Value::Null),
        Err(refusal) => (vec![format!("What came between the last look of that landing and the landing itself was not read: {refusal}.")], Value::Null),
    };
    said.extend(words);
    let more = json!({"state_at": since.at, "state_time": since.time, "was_landed_by_this_line": false, "came_meanwhile": came, "outcome": "unchanged", "ending": "unchanged"});
    gives(c, reading, planned, ("unchanged", &since.state), &[], &said, more)
}

fn landed(c: &CommandLine, reading: &Reading, planned: &Planned, ahead: &[String], landed: &Landed) -> Result<(), Unread> {
    let Landed { state, at, was_found, read_back, since, kept } = landed;
    let seal = &planned.sealed.version;
    let mut said = vec![format!("{}, has landed: it is in the project {} now, by the state {state}{}. Everybody reads it there, and it is public for good.", which(planned), planned.sealed.project().unwrap_or_default(), at.map(|at| format!(", at position {at} of the board")).unwrap_or_default())];
    if *was_found {
        said.push("No answer came to the commit. It was looked for, and stands, once.".to_string());
    }
    let (words, came) = match since {
        Ok(all) if all.is_nothing() => (vec!["Nothing came between the last look and the landing: no word on the change, no newer seal and no other act that the last look asks for.".to_string()], json!({})),
        Ok(all) => {
            let (said, facts) = came(reading, &planned.standing.whose.owner, all);
            (std::iter::once("CAME MEANWHILE, behind the last look, so the landing did not go by it. The change is in the project all the same:".to_string()).chain(said).collect(), facts)
        }
        Err(why) => (vec![format!("Nobody looked what came between the last look and the landing ({why}). A no or a newer seal can be among it: `{}` shows what was said.", shows(reading, seal))], Value::Null),
    };
    said.extend(words);
    said.push(match read_back {
        Ok(()) => "It was read back: the landing reads signed, as it was sent.".to_string(),
        Err(why) => format!("STILL OWED: the new state was not read back as it was sent ({why}). Nothing of the landing is left to be written. `{}` reads it.", shows(reading, seal)),
    });
    said.push(match kept {
        Ok(()) => "This machine keeps the new state, as it was sent: the next landing in this project is held to it.".to_string(),
        Err(why) => format!("NOT KEPT on this machine: the new state ({why}). What was kept before stands as it was, and the next landing in this project is held to that."),
    });
    if planned.known.as_ref().is_some_and(|known| matches!(known.verdict, skep_client::tree::known::Verdict::Nothing | skep_client::tree::known::Verdict::HeldToNothing { .. })) {
        said.push("This machine had kept nothing that the state beneath could be held to, and the record of the landing says so.".to_string());
    }
    said.extend(of_the_judges(planned));
    let of_it = planned.landing.as_ref().map_or_else(|| json!({}), |landing| of_the_landing(planned, landing));
    let more = joined(of_it, json!({
        "state_at": at,
        "was_landed_by_this_line": true,
        "was_found": was_found,
        "read_back": read_back.is_ok(),
        "read_back_not": read_back.as_ref().err(),
        "kept_here": kept.is_ok(),
        "kept_here_not": kept.as_ref().err(),
        "came_meanwhile": came,
        "outcome": "done",
        "ending": "landed",
    }));
    gives(c, reading, planned, ("landed", state), ahead, &said, more)
}

/// An ending that landed nothing, or of which that is not known.
struct Not {
    first: String,
    said: Vec<String>,
    code: i32,
    outcome: &'static str,
    ending: &'static str,
    next: Option<(String, bool, Option<String>)>,
    facts: Value,
}

fn not(c: &CommandLine, reading: &Reading, outcome: &Outcome, ahead: &[String], not: Not) -> Result<(), Unread> {
    let Not { first, said, code, outcome: word, ending, next, facts: more } = not;
    let unread: Unread = if word == "unknown" { Stop::NotKnown(first.clone()) } else { Stop::Ended { said: first.clone(), code } }.into();
    if !c.switch("--json") {
        return Err(unread.also(&said));
    }
    let all: Vec<String> = ahead.iter().cloned().chain([first]).chain(said).collect();
    let own = json!({"said": told(reading, &all), "next": next.map(|(command, same, whose)| json!({"command": command, "same": same, "whose": whose})), "staged_in": outcome.staged, "outcome": word, "ending": ending});
    prints(&document_text(&joined(joined(facts(&outcome.planned, false), more), own)))?;
    Err(unread.printed())
}

/// Returns all that has moved, a sentence each, with whose act mends it.
fn moved(planned: &Planned, Moved { state, files, sealed }: &Moved) -> Vec<String> {
    let (maker, owner) = (&planned.sealed.says.maker, &planned.standing.whose.owner);
    let mut said = Vec::new();
    said.extend(sealed.as_ref().map(|newer| format!("- A newer seal has taken its place, {newer}: its maker, {maker}, stands no more behind this one.")));
    said.extend(state.as_ref().map(|state| match state {
        Some(state) => format!("- The project has another state by now, {state}. A change lands only over the state that it was made over, {}, so its maker, {maker}, has to move it there, and hand it in again.", planned.sealed.says.state),
        None => format!("- The project has no state by now that counts. {owner}, the account that owns it, has to give it one first."),
    }));
    said.extend((!files.is_empty()).then(|| format!("- Files of it have a newer version than the one that was built on: {}. Where no state of the project names it, {owner}, the account that owns the project, has to settle that first.", files.iter().map(|(path, version)| format!("{} ({version})", path_of(path))).collect::<Vec<_>>().join(", "))));
    said
}

/// What is said of a request that the board has, with its signature.
const STILL_HELD: &str = "The request went out with your signature, and the board holds it still. For as long as the project stands at the state that the change was made over, whoever runs the board can commit it all the same: so this is no word that the change stays out for good.";

/// Tells how the run `outcome` ended, `ahead` being what was said ahead of the act.
///
/// # Errors
///
/// Every ending but that the change is in the project.
pub(super) fn ends(c: &CommandLine, reading: &Reading, ahead: &[String], outcome: &Outcome) -> Result<(), Unread> {
    let Outcome { planned, staged, ended } = outcome;
    let (change, seal) = (which(planned), &planned.sealed.version);
    let wrote = wrote(staged.as_ref());
    let show = shows(reading, seal);
    let again = format!("skep land {seal}{}", reading.settings.words());
    match ended {
        Ended::Landed(all) => landed(c, reading, planned, ahead, all),
        Ended::Unchanged(since) => unchanged(c, reading, planned, since, true),
        Ended::KeptOut => {
            let when = if staged.is_some() { "It was met as the board was asked what the landing would make." } else { "It was met at the last look, just before anything would have been written: the first look had found nothing." };
            keeps_out(c, reading, planned, &Ends { is_dry: false, wrote, ahead, when: Some(when), facts: json!({"staged_in": staged}) })
        }
        Ended::Differs(differs) => not(c, reading, outcome, ahead, Not {
            first: format!("not yet: {change}, did not land: what the board says that the landing would make is another thing than what was sealed. {wrote}"),
            said: vec![format!("What differs: {differs}."), "Nothing was signed, and no landing was sent. Whoever runs the board looks why it says that; where the board is right it is a fault of skep's own, to be reported. The seal stays good where it was.".to_string()],
            code: 3,
            outcome: "refused",
            ending: "not_yet",
            next: None,
            facts: json!({"is": "foretold_otherwise", "differs": differs.to_string()}),
        }),
        Ended::Refused { why, was_sent } => {
            let (mut said, facts, next) = match why {
                Refused::Moved(all) => {
                    let next = match all {
                        Moved { sealed: Some(newer), .. } => Some((shows(reading, newer), false, None)),
                        Moved { state: Some(Some(_)), .. } => Some(("skep change update".to_string(), false, Some(planned.sealed.says.maker.clone()))),
                        _ => None,
                    };
                    let mut said = vec!["What has moved:".to_string()];
                    said.extend(moved(planned, all));
                    said.extend(next.as_ref().and_then(|(_, _, whose)| whose.as_ref()).map(|maker| to_be_moved(maker)));
                    (said, json!({"is": "moved", "moved": {"state": all.state.as_ref().map(|state| json!(state)), "files": all.files.iter().map(|(path, version)| json!({"path": path, "newest": version})).collect::<Vec<_>>(), "sealed": all.sealed}}), next)
                }
                Refused::Board { token } => (vec![format!("The board's own word for why: {}.", named(token.as_bytes()))], json!({"is": "refused_by_the_board", "code": token}), None),
            };
            said.extend(was_sent.then(|| STILL_HELD.to_string()));
            not(c, reading, outcome, ahead, Not {
                first: format!("refused: {change}, did not land: the board refused it, and nothing of it stands at this look. {wrote}"),
                said,
                code: 3,
                outcome: "refused",
                ending: "refused",
                next,
                facts: joined(facts, json!({"signed_request_was_sent": was_sent})),
            })
        }
        Ended::NotKnown { why, is_halted } => {
            let said = if *is_halted {
                vec![
                    format!("Why: {why}. Until then no read tells, since the board goes on showing what stood before."),
                    format!("What to do: whoever runs the board has to start it again, and may not know it yet. After that read `{show}`, which says whether the change is in the project. Do not type this line again before that read: where the landing was not kept, it would land the change then, with no question asked."),
                ]
            } else {
                vec![
                    format!("Why: {why}. The request can still be on its way, and the board holds it, with your signature."),
                    format!("What to do: `{show}` says whether the change is in the project, as far as that can be told. This line typed again looks first too, and lands nothing twice."),
                ]
            };
            not(c, reading, outcome, ahead, Not {
                first: format!("not known: whether {change}, is in the project."),
                said,
                code: 3,
                outcome: "unknown",
                ending: "unknown",
                next: Some((show.clone(), false, None)),
                facts: json!({"is": if *is_halted { "halted" } else { "no_answer" }}),
            })
        }
        Ended::Stopped { why, step, is_halted, is_lost } => {
            let code = if *is_lost && sent().is_nothing() { 4 } else { 3 };
            let held = if *step == Step::Commit { format!(" {STILL_HELD}") } else { String::new() };
            let (next, go_on, word) = if *is_halted {
                (None, "Whoever runs the board has to start it again first. Then the same line can be typed again.".to_string(), "refused")
            } else {
                (Some((again, true, None)), "The same line can be typed again: it looks at all of it anew.".to_string(), "stopped")
            };
            not(c, reading, outcome, ahead, Not {
                first: format!("stopped: {change}, did not land: {why}. {wrote}"),
                said: vec![format!("{go_on}{held}")],
                code,
                outcome: word,
                ending: "stopped",
                next,
                facts: json!({"is": if *is_halted { "halted" } else if *is_lost { "no_answer" } else { "stopped" }, "stopped_at": step_of(*step)}),
            })
        }
    }
}

fn step_of(step: Step) -> &'static str {
    match step {
        Step::LastLook => "last_look",
        Step::Words => "words",
        Step::Staging => "staging",
        Step::Foretold => "foretold",
        Step::Signing => "signing",
        Step::Commit => "commit",
    }
}
