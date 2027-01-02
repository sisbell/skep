//! What is said once a change is handed in, or where its seal stood already: what is public
//! now, what is in no seal, and what comes next.

use serde_json::{json, Value};
use skep_client::address::document_of;
use skep_client::change::foreseen::{Foreseen, Is};
use skep_client::change::sealed::{self, Sealed};
use skep_client::change::sealing::{edited_since, Altered, HandedIn, Since};
use skep_client::change::standing::landed::is_in;
use skep_client::change::standing::{Before, InProject, Spoken};
use skep_client::tree::read::Reader;

use super::super::in_change::{find, In};
use super::super::reading::{document_text, joined, named, prints, Unread};
use super::super::show::told::{in_since, landed_of};
use super::super::talk;
use super::folder::{folder_of, of_the_folder};
use super::statement::{behind, counted, waits, STILL};
use super::{judges, meanwhile, Run};

/// How many lines of a file are named by their numbers.
const LINES: usize = 12;

/// What was edited since a seal, in words and for a document.
fn since(run: &Run<'_>, sealed: Result<&Sealed, String>) -> (Vec<String>, Value) {
    let typed = |path: &str| named(run.reading.typed(path).as_bytes());
    let mut reader = Reader::new(run.reading.board(), Some(run.token));
    let since = sealed.and_then(|sealed| edited_since(&run.by(), &mut reader, run.change, sealed));
    let since = match since {
        Ok(since) if since.is_empty() => return (Vec::new(), json!([])),
        Ok(since) => since,
        Err(why) => return (vec![format!("Whether anything was edited in the change since it was read for this seal is not known: {why}. What was is in no seal.")], Value::Null),
    };
    let one = |Since { path, lines, gone, is_whole, what }: &Since| {
        let mut of = Vec::new();
        match what {
            Altered::Edited => {}
            Altered::BroughtIn => of.push("brought in as a new file".to_string()),
            Altered::TakenOut => of.push("taken out of the project by the change".to_string()),
            Altered::LetGo => of.push("a new file in this seal, which the change brings in no more".to_string()),
            Altered::PutBack => of.push("put back: the change does nothing to it any more, and this seal does".to_string()),
        }
        if !lines.is_empty() {
            let numbers = lines.iter().take(LINES).map(u64::to_string).collect::<Vec<_>>().join(", ");
            of.push(format!("{} {numbers}{}", if lines.len() == 1 { "line" } else { "lines" }, if lines.len() > LINES { format!(" and {} more", lines.len() - LINES) } else { String::new() }));
        }
        if *gone > 0 {
            of.push(format!("{gone} taken out or written over"));
        }
        if !is_whole {
            of.push("the change does not count it yet: an edit that was stopped is finished by its own line, typed again".to_string());
        }
        format!("{} ({})", typed(path), of.join("; "))
    };
    let mut said = vec![format!("{} in the change after it was read for this seal, so in no seal, and private: {}. It goes out by a further seal alone.", if since.iter().all(|since| since.what == Altered::Edited) { "Edited" } else { "Altered" }, since.iter().map(one).collect::<Vec<_>>().join(", "))];
    if since.iter().any(|since| !since.is_whole) {
        said.push(format!("The change is not whole now, and no further seal takes it so. What is in doubt, and how it is settled, is shown by `skep change mend --change {}{}`", run.change, run.reading.settings.words()));
    }
    let of = |since: &Since| {
        let mut of = json!({"path": since.path, "lines": since.lines, "gone": since.gone, "whole": since.is_whole});
        match since.what {
            Altered::Edited => {}
            Altered::BroughtIn => of["what"] = json!("brought_in"),
            Altered::TakenOut => of["what"] = json!("taken_out"),
            Altered::LetGo => of["what"] = json!("let_go"),
            Altered::PutBack => of["what"] = json!("put_back"),
        }
        of
    };
    let facts = since.iter().map(of).collect();
    (said, Value::Array(facts))
}

/// Prints an answer: `first` and the seal on stdout, `said` on stderr; or one document.
fn gives(run: &Run<'_>, first: &str, seal: &str, said: &[String], facts: Value) -> Result<(), Unread> {
    let text = if run.c.switch("--json") {
        let all: Vec<&String> = run.reading.said.iter().chain(said).collect();
        document_text(&joined(facts, json!({"change": run.change, "seal": seal, "edition": document_of(seal), "said": all, "ending": "done"})))
    } else {
        format!("{first} {seal}\n")
    };
    prints(&text).map_err(|_| Unread::in_part(format!("the seal {seal} of the change {} stands, but whoever reads this output took no more of it.", run.change)))?;
    said.iter().for_each(talk);
    Ok(())
}

/// The line by which the change is handed in again.
fn further(run: &Run<'_>) -> String {
    format!("To hand in what is edited later: `skep seal -m <summary> --change {}{}`", run.change, run.reading.settings.words())
}

/// The line by which anybody is shown the seal, and what became of it; or that this build has
/// none for a seal that brings files in or takes some out.
fn shows(run: &Run<'_>, seal: &str, is_shown: bool) -> String {
    if !is_shown {
        return format!("No build of skep shows what this seal does yet, or takes a word on it, since it brings files in or takes some out: `skep change show`, `skep judge` and `skep land` name them and stop. Its words are on the board, at {seal}, for everybody. All that is in the change now: `skep diff --change {}{}`", run.change, run.reading.settings.words());
    }
    format!("What whoever judges it is shown, and where it stands: `skep change show {seal}{}`", run.reading.settings.words())
}

/// What is said of a change's document that does not name the edition.
fn not_named(why: &str) -> String {
    format!("The change's own private document could not be brought to name its public page ({why}). Nothing is lost by it: the page is found all the same, and the same line typed again writes it.")
}

/// Tells a change that was handed in by this line, `stated` being what was said of the last
/// seal as the statement was read, where that was at this run's terminal.
///
/// # Errors
///
/// Where whoever reads the output takes no more of it: the seal stands all the same, and
/// that is said.
pub(super) fn handed_in(run: &Run<'_>, within: &In, before: &Before, foreseen: &Foreseen, handed_in: &HandedIn, stated: Option<&Spoken>) -> Result<(), Unread> {
    let HandedIn { seal, edition, at, links, linked_in, was_found, not_named: unnamed } = handed_in;
    let mut reader = Reader::new(run.reading.board(), Some(run.token));
    let mut said = vec![format!("The change {} is handed in. Its seal is {seal}, a version of the public page {edition}{}.", run.change, at.map(|at| format!(", published at position {at}")).unwrap_or_default())];
    if *was_found {
        said.push("No answer came to the publication. It was looked for, and stands, once.".to_string());
    }
    let (new, gone) = (foreseen.count(Is::New), foreseen.count(Is::Gone));
    let is_shown = new + gone == 0;
    let files = |count: usize, many: &str| counted(count as u64, &format!("{many}file"), &format!("{many}files"));
    let mut does: Vec<String> = Some(foreseen.count(Is::Edited)).filter(|edited| *edited > 0).map(|edited| format!("what the change does to {}", files(edited, ""))).into_iter().collect();
    does.extend((new > 0).then(|| format!("{}, with {} path{} and all {} words", files(new, "new "), if new == 1 { "its" } else { "their" }, if new == 1 { "" } else { "s" }, if new == 1 { "its" } else { "their" })));
    does.extend((gone > 0).then(|| format!("that {} {} out of the project", files(gone, ""), if gone == 1 { "goes" } else { "go" })));
    said.push(format!(
        "All that the statement of this line named, ahead of the publication, is public now, for good: your account, the title, the summary, {}, and what the seal says beside these for programs. Everybody can read it, link to it and quote it, and nothing takes it back.",
        does.join(", ")
    ));
    if foreseen.prior.is_none() {
        said.push(match links {
            Some(links) if linked_in.as_ref().is_some_and(|used| used != links) => format!("Everybody finds it from the project {}, by one link. That stands in {}, the public document that keeps your links for this project. This run made another to keep them, {links}, at the same moment as another run of yours made that one: it has no words, stays public, and is used for nothing.", foreseen.tree, linked_in.as_deref().unwrap_or_default()),
            Some(links) => format!("Everybody finds it from the project {}, by one link. That stands in {links}, a public document with no words that was made to keep your links for this project; later seals and your words on changes use it.", foreseen.tree),
            None => format!("Everybody finds it from the project {}, by one link in your document of links{}.", foreseen.tree, foreseen.links.as_ref().map(|links| format!(", {links}")).unwrap_or_default()),
        });
    }
    if let Some(prior) = &foreseen.prior {
        said.push(match &prior.is_in {
            InProject::Since(since) => format!("The seal before it, {}, has landed: it is in the project, by the state {}.", prior.version, since.state),
            _ => format!("The seal before it, {}, can no longer land. It stays public.", prior.version),
        });
    }
    let said_meanwhile = foreseen.prior.as_ref().map(|prior| meanwhile::told(run, &prior.version, stated)).map(|(told, facts)| {
        said.extend(told);
        facts
    });
    said.push("The drafts that you edit the change in are private still, and stand as they stood: the change can be edited on, and what is edited stays private until a further seal.".to_string());

    let sealed = match sealed::read(&reader, seal) {
        Ok(Ok(sealed)) => Ok(sealed),
        Ok(Err(no)) => Err(format!("the seal did not read: {no}")),
        Err(refusal) => Err(refusal.to_string()),
    };
    let (edited, in_no_seal) = since(run, sealed.as_ref().map_err(Clone::clone));
    said.extend(edited);
    // What has come between the statement and now, or stood before it already.
    let current = reader.current(within.tree()).ok();
    said.extend(behind(run.reading, within, current.as_ref().filter(|current| current.acted.snapshot != within.state()), true));
    if current.is_none() {
        said.push("Whether the project has a later state by now was not read. Where it has, the change cannot land as it is sealed: `skep change update` moves it there.".to_string());
    }
    if run.reading.inside.is_some() {
        said.extend(of_the_folder(run.reading, within, foreseen, &folder_of(run, within, foreseen)));
    }
    said.push(waits(&foreseen.tree, run.account, Some(before), is_shown));
    said.push(judges::last_acted(before));
    said.push("Any other change of the project that lands first leaves this one to be moved to the new state and sealed again.".to_string());
    said.push(STILL.to_string());
    said.push("skep itself ran nothing over it, and that is all that the seal says of it: what you ran skep does not know. This build did not look whether anything of it is signed.".to_string());
    said.push(shows(run, seal, is_shown));
    said.push(further(run));
    said.extend(unnamed.as_deref().map(not_named));
    let facts = json!({
        "outcome": "sealed",
        "position": at,
        "tree": foreseen.tree,
        "state": within.state(),
        "document_of_links": linked_in.as_ref().or(foreseen.links.as_ref()),
        "document_of_links_made": links.is_some(),
        "was_found": was_found,
        "said_meanwhile": said_meanwhile,
        "ended_the_seal": foreseen.prior.as_ref().map(|prior| &prior.version),
        "in_no_seal": in_no_seal,
        "current_state": current.as_ref().map(|current| &current.acted.snapshot),
        "can_land_over_the_current_state": current.as_ref().map(|current| current.acted.snapshot == within.state()),
        "digest": foreseen.digest,
        "was_run": false,
        "signed": "not_looked_at",
    });
    let facts = joined(facts, judges::facts(before));
    gives(run, "sealed", seal, &said, facts)
}

/// Tells a seal that stood already: nothing was asked, and nothing was published. `by_a_yes`
/// says that it was found by the yes of this line.
///
/// # Errors
///
/// Where whoever reads the output takes no more of it.
pub(super) fn stands(run: &Run<'_>, sealed: &Sealed, is_newest: bool, by_a_yes: bool) -> Result<(), Unread> {
    let Sealed { version, edition, .. } = sealed;
    let is_shown = sealed.says.paths().is_empty();
    let mut said = vec![if by_a_yes {
        format!("The change {} was handed in by this very yes already. Its seal is {version}, a version of the public page {edition}, and it stands. Nothing was published now, and no second yes is asked for.", run.change)
    } else {
        format!("The seal {version} of the change {} stands, and says all that a new one would: no file was edited since, and the summary is the same. So nothing was published, and nothing is to be.", run.change)
    }];
    if !sealed.says.form.says_all() {
        said.push("It was written by an older build, in a form that has no room for two things, and does not say them: the SHA-256 of each file, and what an import left out. That is no fault in it, and no reason for a new seal.".to_string());
    }
    // What is in the project is waited for by nobody.
    let landed = is_in(&mut Reader::new(run.reading.board(), Some(run.token)), sealed);
    let is_landed = matches!(landed, Ok(InProject::Since(_)));
    match &landed {
        Ok(InProject::Since(since)) => said.push(format!("It has landed: {}", in_since(since))),
        Ok(InProject::NotKnown { why, .. }) => said.push(format!("Whether it has landed is not known: {why}.")),
        Ok(InProject::No) => {}
        Err(refusal) => said.push(format!("Whether it has landed was not read: {refusal}.")),
    }
    if !is_newest && !is_landed {
        said.push(format!("A newer seal has taken its place since, so it can no longer land. The newest version of {edition} is the one that counts."));
    }
    said.push("What it says is public for good.".to_string());
    // The run that handed it in may have been stopped before it could tell of them.
    let said_meanwhile = sealed.before().filter(|_| by_a_yes).map(|before| meanwhile::told(run, &before, None)).map(|(told, facts)| {
        said.extend(told);
        facts
    });
    let (edited, in_no_seal) = since(run, Ok(sealed));
    said.extend(edited);
    // What a move left out is said by every answer about the change; and where it is over
    // another state by now, or behind its project, that too.
    let mut reader = Reader::new(run.reading.board(), Some(run.token));
    let within = find(run.reading, &mut reader, run.account, run.change, true).ok();
    let has_left_out = within.as_ref().is_some_and(|within| within.left.is_some());
    if let Some(within) = &within {
        if within.state() != sealed.says.state && !is_landed {
            said.push(format!("The change was moved since: it is over the state {} now, and this seal over {}. So this seal can no longer land, and what was moved lands by a new seal alone, with a new yes to it.", within.state(), sealed.says.state));
        }
        said.extend(within.left_out(run.reading));
        said.extend(within.heard(run.reading));
        said.extend(behind(run.reading, within, within.later.as_ref().filter(|_| !has_left_out && !is_landed), false));
    }
    let unnamed = if run.c.is_a_dry_run() { None } else { run.names(edition) };
    let before = judges::of_the_seal(run, sealed);
    if !is_landed {
        said.push(waits(sealed.project().unwrap_or_default(), run.account, before.as_ref(), is_shown).replacen("Once it is handed in, the", "The", 1));
        said.extend(before.as_ref().map(judges::last_acted));
    }
    said.push(shows(run, version, is_shown));
    // No seal takes a change that a move left something out of.
    said.extend((!has_left_out).then(|| further(run)));
    said.extend(unnamed.as_deref().map(not_named));
    let facts = json!({"outcome": "stands", "is_newest": is_newest, "in_no_seal": in_no_seal, "said_meanwhile": said_meanwhile, "tree": sealed.project(), "state": sealed.says.state, "landed": landed.as_ref().ok().map(landed_of), "signed": "not_looked_at"});
    gives(run, "stands", version, &said, facts)
}
