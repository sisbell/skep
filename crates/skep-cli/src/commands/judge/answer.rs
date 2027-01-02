//! What is said once a word on a sealed change stands, or where it stood already: what is
//! public now, for good, what came to the change ahead of it, and what it does.
//!
//! **What others said meanwhile** is told here, since no word of theirs had a no or an asking
//! stated again, nor one that does not count a yes (CHANGE-SETS-1248, CHANGE-SETS-1530). It is
//! held to the statement that was read at this run's terminal. Where the yes came by its digest
//! that one is not at hand: then all that stands is given, each with when it was said.

use serde_json::{json, Value};
use skep_client::change::judged::{Judgment, Verdict};
use skep_client::change::judging::{met, Given, Met, Weighed};
use skep_client::change::standing::{Cause, Earlier, InProject, Standing};
use skep_client::tree::read::Reader;

use super::super::reading::{document_text, joined, prints, Unread};
use super::super::show::meanwhile::{each, each_not_known, holds_over_all};
use super::super::show::told::{cause_of, in_since, landed_of, verdict, Place};
use super::super::talk;
use super::statement::{facts, place, shows, what_it_does};
use super::Run;

/// Prints an answer: `first` on stdout and `said` on stderr; or one document.
fn gives(run: &Run<'_>, weighed: &Weighed, first: &str, link: &str, said: &[String], more: Value) -> Result<(), Unread> {
    let text = if run.c.switch("--json") {
        let all: Vec<&String> = run.reading.said.iter().chain(said).collect();
        document_text(&joined(joined(facts(run, weighed), json!({"said": all, "next": null})), more))
    } else {
        format!("{first} {link}\n")
    };
    prints(&text).map_err(|_| Unread::in_part(format!("your word on the seal {} stands, public for good, by the link {link}, but whoever reads this output took no more of it.", weighed.sealed.version)))?;
    said.iter().for_each(talk);
    Ok(())
}

/// Returns `sentence` as it opens a line.
fn capital(sentence: &str) -> String {
    let mut signs = sentence.chars();
    signs.next().map(|first| first.to_uppercase().chain(signs).collect()).unwrap_or_default()
}

/// Returns under whom the line acted, and on which board.
fn under(run: &Run<'_>) -> String {
    format!("the account {} (principal {}, {}), on the board {}", run.account, run.principal, run.reading.named_by.told(), run.reading.board().dialed())
}

/// Returns what came to the change ahead of the word and was not in its statement
/// (CHANGE-SETS-1248), and what can be done then: `weighed` is the one that was said at this
/// run.
fn between(run: &Run<'_>, weighed: &Weighed, link: Option<&str>) -> (Vec<String>, Value) {
    let mut reader = Reader::new(run.reading.board(), Some(run.token));
    let Met { standing, beside, corrected_by } = match met(&run.asked(), &mut reader, weighed, link) {
        Ok(met) => met,
        Err(not) => {
            let why = run.not_judged(&reader, not);
            return (vec![format!("What came to the change meanwhile was not read ({}). Whether a newer seal stands by now is shown by `{}`", why.in_a_line(), shows(run, &weighed.sealed.version))], Value::Null);
        }
    };
    let place = super::statement::place(run, weighed);
    let mut said = Vec::new();
    let is_no_of_the_person = run.line.verdict == Verdict::Declined && run.account == standing.whose.person;
    let is_new = |cause: &&Cause| !weighed.standing.causes.contains(cause);
    let new: Vec<&Cause> = standing.causes.iter().filter(is_new).filter(|cause| matches!(cause, Cause::Newer(_) | Cause::NewerUnread(..) | Cause::Recorded(_) | Cause::LandedNotKnown { .. } | Cause::Moved { .. })).collect();
    if let (InProject::Since(since), false) = (&standing.is_in, matches!(weighed.standing.is_in, InProject::Since(_))) {
        said.push(format!("This came meanwhile, and was not in what you said yes to: THE CHANGE HAS LANDED. {} Your word came too late to be looked at by that landing, or behind its last look, and takes the change out no more. It stays to be read beside it.", capital(&in_since(since))));
    }
    for cause in &new {
        let then = match cause {
            Cause::Newer(_) | Cause::NewerUnread(..) if is_no_of_the_person => " Your no holds over that one too, until you correct it.".to_string(),
            Cause::Newer(newer) => format!(" What you said is of the older one. Look at the newer one and judge that: `{}`", shows(run, newer)),
            Cause::LandedNotKnown { .. } => String::new(),
            Cause::NewerUnread(..) | Cause::Recorded(_) => " A build of skep that knows it can tell more.".to_string(),
            _ => " Your word stays with this seal, and a newer one starts without it.".to_string(),
        };
        said.push(format!("This came meanwhile, and was not in what you said yes to: {}{then}", place.cause(cause)));
    }
    if !beside.is_empty() {
        let each: Vec<String> = beside.iter().map(|Judgment { link, verdict: own, .. }| format!("{link}, which {}", verdict(*own))).collect();
        said.push(format!("Another word of your own account on this seal came meanwhile, and neither names the other: {}. Of the two the stricter one counts, a no ahead of an asking and that ahead of a yes, until a later word names both. The same line typed again, or one with another word, does that where the two differ: it states first what it corrects.", each.join("; ")));
    }
    if !corrected_by.is_empty() {
        said.push(format!("A later word of your own account has corrected this one already: {}. That one is your word now.", corrected_by.join(", ")));
    }
    let (words, words_as_facts) = of_others(run, weighed, &standing, &reader);
    said.extend(words);
    let facts = json!({"landed": landed_of(&standing.is_in), "words": words_as_facts, "causes": new.iter().map(|cause| cause_of(cause)).collect::<Vec<_>>(), "beside": beside.iter().map(|one| &one.link).collect::<Vec<_>>(), "corrected_by": corrected_by});
    (said, facts)
}

/// Returns what other accounts said of this seal and of those before it, and was not in the
/// statement `weighed`; all that stands, where that one is not the one that the yes was given
/// to, but a reading of this run's own.
fn of_others(run: &Run<'_>, weighed: &Weighed, now: &Standing, reader: &Reader<'_>) -> (Vec<String>, Value) {
    let seal = &weighed.sealed.version;
    let is_at_hand = run.line.yes.is_none();
    let (then, then_not_known) = (weighed.standing.words(seal), weighed.standing.words_not_known(seal));
    let is_told = |one: &Earlier| is_at_hand && then.iter().any(|known| known.judged.judgment.link == one.judged.judgment.link);
    let theirs: Vec<Earlier> = now.words(seal).into_iter().filter(|one| one.by != run.account).collect();
    let new: Vec<Earlier> = theirs.iter().filter(|one| !is_told(one)).cloned().collect();
    let not_known: Vec<_> = now.words_not_known(seal).into_iter().filter(|one| one.by != run.account && !(is_at_hand && then_not_known.contains(one))).collect();
    // One in whose place its writer has put another is told by that one.
    let is_gone = |one: &&Earlier| is_at_hand && one.by != run.account && !theirs.iter().any(|now| now.judged.judgment.link == one.judged.judgment.link) && !new.iter().any(|now| now.by == one.by);
    let gone: Vec<&Earlier> = then.iter().filter(is_gone).collect();
    let of = |one: &Earlier| {
        let what = if holds_over_all(one) && one.seal != *seal {
            "That word counts, and holds over this seal too.".to_string()
        } else if one.seal != *seal && one.word.no_counts {
            "That word counts. It was of that seal, and by itself it keeps this one out no more.".to_string()
        } else {
            Place { settings: &run.reading.settings, sealed: &weighed.sealed, standing: now, you: Some(run.account) }.counted(&one.word, &one.judged.judgment)
        };
        if one.seal == *seal { what } else { format!("That was of an earlier seal, {}. {what}", one.seal) }
    };
    let mut said = Vec::new();
    if !new.is_empty() || !not_known.is_empty() {
        said.push(if is_at_hand {
            "SAID MEANWHILE by others, since you were shown the statement, so you were not told of it there:".to_string()
        } else {
            "What others say of the change, each with when it was said. The yes came by its digest, so this line cannot tell which of it is new since that statement was read:".to_string()
        });
    }
    let (each, facts) = each(reader, &new, run.account, &of);
    said.extend(each);
    said.extend(each_not_known(&not_known));
    said.extend(gone.iter().map(|one| format!("What {} said of the seal {}, by the link {}, stands no more.", one.by, one.seal, one.judged.judgment.link)));
    let facts = json!({
        "since_the_statement": is_at_hand,
        "said": facts,
        "not_known": not_known.iter().map(|one| json!({"account": one.by, "seal": one.seal, "not_known": one.why})).collect::<Vec<_>>(),
        "no_more": gone.iter().map(|one| &one.judged.judgment.link).collect::<Vec<_>>(),
    });
    (said, facts)
}

/// Tells a word that this line gave: `stated` is the statement that this run said, and
/// `weighed` what was read behind the yes.
///
/// # Errors
///
/// Where whoever reads the output takes no more of it: the word stands all the same, and
/// that is said.
pub(super) fn given(run: &Run<'_>, stated: &Weighed, weighed: &Weighed, given: &Given) -> Result<(), Unread> {
    let Given { link, page, at, links, links_made, was_found } = given;
    let (seal, page) = (&weighed.sealed.version, page.as_deref().unwrap_or("a page that the board did not name"));
    let mut said = vec![format!("Your word on the seal {seal} is public now: it {}. It was given under {}{}.", verdict(run.line.verdict), under(run), at.map(|at| format!(", at position {at}")).unwrap_or_default())];
    // Ahead of what was made for it: whoever reads the first lines alone knows what it does.
    said.extend(what_it_does(run, weighed));
    if *was_found {
        said.push("No answer came to the publication. It was looked for, and stands, once.".to_string());
    }
    let (first, name) = match link {
        Some(link) => ("judged", link.as_str()),
        None => {
            said.push(format!("Its link was not shown by the board right after it was written, so the word is named here by the page of its words, {page}. The same line typed again finds it."));
            ("judged", page)
        }
    };
    let own = link.as_ref().map(|link| format!("the link {link}, which is the word itself, in {links}; and ")).unwrap_or_default();
    said.push(format!("Public now, for good: {own}{page}, which holds the reason and what stands ahead of it. Nothing takes them back. A later word of yours can correct this one: that one is then your word, and this one stays to be read."));
    if let Some(made) = links_made {
        said.push(if made == links { format!("Made for it, and public for good too: {made}, a page with no words that keeps your links for this project, with a link that leads to it from the project. Your later words and seals use it.") } else { format!("Made as well, and public for good: {made}, a page with no words that was to keep your links for this project. Another run of yours made {links} at the same moment, which is the one that is used.") });
    }
    for one in &weighed.corrects {
        said.push(format!("Your earlier word {} no longer counts. It stays to be read, marked as corrected.", one.judgment.link));
    }
    let (came, met) = between(run, stated, link.as_deref());
    said.extend(came);
    said.push("This build did not look whether your word reads signed, which whoever would land the change does, nor whether the change is too large to land.".to_string());
    gives(run, weighed, first, name, &said, json!({"outcome": "done", "ending": "judged", "link": link, "page": page, "at": at, "document_of_links": links, "document_of_links_made": links_made, "was_found": was_found, "came_meanwhile": met}))
}

/// Tells a word that stood already: nothing was asked, and nothing was published.
///
/// # Errors
///
/// Where whoever reads the output takes no more of it.
pub(super) fn stands(run: &Run<'_>, weighed: &Weighed, judgment: &Judgment) -> Result<(), Unread> {
    let mut said = vec![format!("Your word on the seal {} stands already, with this very reason, by the link {}{}: it {}. Nothing was written now, and no yes is asked for. This line went by {}.", weighed.sealed.version, judgment.link, judgment.at.map(|at| format!(", given at position {at}")).unwrap_or_default(), verdict(judgment.verdict), under(run))];
    said.push("It is public for good. A later word of yours can correct it.".to_string());
    let place = place(run, weighed);
    said.extend(weighed.standing.causes.iter().filter(|cause| matches!(cause, Cause::Newer(_) | Cause::NewerUnread(..) | Cause::Recorded(_) | Cause::LandedNotKnown { .. })).map(|cause| place.cause(cause)));
    said.extend(what_it_does(run, weighed));
    gives(run, weighed, "stands", &judgment.link, &said, json!({"outcome": "unchanged", "ending": "stands", "link": judgment.link, "at": judgment.at}))
}
