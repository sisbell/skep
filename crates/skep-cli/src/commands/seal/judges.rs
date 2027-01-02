//! What a seal heeds of what was said of the change before, and whose yes it would wait for
//! (CHANGE-SETS-1047, CHANGE-SETS-1195, CHANGE-SETS-1225, CHANGE-SETS-1381).

use serde_json::{json, Value};
use skep_client::change::foreseen::edition_of;
use skep_client::change::judges::PATH;
use skep_client::change::sealed::{self, Sealed};
use skep_client::change::standing::{self, Acted, Before, Declined, Earlier, NotRead};
use skep_client::change::whose::{Change, Nobody, Yes};
use skep_client::tree::read::Reader;

use super::super::in_change::In;
use super::super::reading::Unread;
use super::super::review::utc_time;
use super::super::show::meanwhile::words_of;
use super::super::show::told::why_not;
use super::Run;

/// Reads what was said of the change, and asks that no no which counts holds.
///
/// # Errors
///
/// A no that counts; a word that counts and that this build does not know; and what fails
/// of a read. Nothing goes out at any.
pub(super) fn before(run: &Run<'_>, reader: &mut Reader<'_>, within: &In) -> Result<Before, Unread> {
    let refused = |refusal, reader: &Reader<'_>| run.reading.refused(reader, refusal);
    let newest = match edition_of(reader, &within.kept).map_err(|refusal| refused(refusal, reader))? {
        Some(edition) => sealed::newest(reader, &edition).map_err(|refusal| refused(refusal, reader))?,
        None => None,
    };
    let newest = match newest {
        // One that does not read is told by whoever composes the next.
        Some(version) => sealed::read(reader, &version).map_err(|refusal| refused(refusal, reader))?.ok(),
        None => None,
    };
    // One that comes in or goes counts as one that is edited.
    let (names, document) = (within.found.state.names(), within.kept.document());
    let edited = document.files.iter().map(|own| names.of(&own.file).map_or("", |file| file.path.as_str()));
    let mut paths = edited.chain(document.added.iter().map(|added| added.path.as_str())).chain(document.removed.iter().map(|removed| removed.path.as_str())).peekable();
    let is_of_the_record_alone = paths.peek().is_some() && paths.all(|path| path == PATH);
    let change = Change { maker: run.account.to_string(), is_of_the_record_alone, ..Change::default() };
    let current = within.later.as_ref().unwrap_or(&within.found);
    let before = standing::before(run.reading.board(), reader, current, &change, newest.as_ref()).map_err(|not| match not {
        NotRead::Refused(refusal) => refused(refusal, reader),
        NotRead::Unknown { by, seal, why } => not_known(run, &by, &seal, &why),
    })?;
    if before.declined.is_empty() {
        return Ok(before);
    }
    Err(declined(run, &Declined { person: before.whose.person, each: before.declined }))
}

/// Returns the refusal of a change where a word that counts is not known to this build.
pub(super) fn not_known(run: &Run<'_>, by: &str, seal: &str, why: &str) -> Unread {
    Unread::refused(format!("the change {} is not handed in: the word of {by} counts, and what it says of the seal {seal} this build of skep does not know: {why}. It may be a no, so nothing goes out past it. A build that knows it can go on.", run.change)).knowing(json!({"is": "judgment_not_known", "account": by, "seal": seal}))
}

/// Returns the refusal of a change while a no that counts holds.
pub(super) fn declined(run: &Run<'_>, declined: &Declined) -> Unread {
    let Some(first) = declined.each.first() else { return Unread::refused(format!("the change {} is not handed in.", run.change)) };
    let words = run.reading.settings.words();
    let mut more = Vec::new();
    for Earlier { seal, by, judged, .. } in &declined.each {
        let who = if *by == declined.person { "the person whose project it is" } else { "a judge whom the project names" };
        more.push(format!("{by} ({who}) said no to the seal {seal}, by the link {}. The reason:", judged.judgment.link));
        more.extend(words_of(&judged.reason));
    }
    let who = if first.by == run.account { "you correct it yourself".to_string() } else { format!("{} corrects it", first.by) };
    more.push(format!("Two ways lead out: that {who}, by another word on the change; or that the same account asks for another seal in its place, with what is to be altered. `skep change show {}{words}` shows the change with its digest, and `skep judge {}` with `--accept`, or with `--ask`, gives such a word.", first.seal, first.seal));
    Unread::refused(format!("the change {} is not handed in: a no that counts holds, and says that the change is not wanted.", run.change)).also(&more).knowing(json!({
        "is": "declined",
        "declined": declined.each.iter().map(|one| json!({"account": one.by, "seal": one.seal, "link": one.judged.judgment.link})).collect::<Vec<_>>(),
    }))
}

/// Returns what is said of each asking for another seal that counts, in the words of whoever
/// asked: a further seal leaves it behind.
pub(super) fn asked(before: &Before) -> Vec<String> {
    let mut said = Vec::new();
    for Earlier { seal, by, judged, .. } in &before.asked {
        said.push(format!("{by}, whose word counts, asks for another seal in the place of {seal}, with something altered. What they ask for, in their words, behind `|`:"));
        said.extend(words_of(&judged.reason));
        said.push("This seal starts afresh, and that word stays behind with the last one.".to_string());
    }
    said
}

/// Returns whose yes would count on the change, as sentences.
pub(super) fn whose_yes(before: &Before) -> String {
    let person = &before.whose.person;
    match &before.judges {
        Err(nobody) => {
            let more = if *nobody == Nobody::NoRecord { " This build lands no change that brings a file in, so a project has to have that file from its import on." } else { "" };
            format!("Nobody's yes would count as a judge's now, for {nobody}. A judge counts only once a change of that file has landed, on the yes of the person whose project it is, {person}.{more}")
        }
        Ok(words) => {
            let who: Vec<&str> = words.iter().filter(|word| matches!(word.yes, Yes::Counts { .. })).map(|word| word.account.as_str()).collect();
            if who.is_empty() {
                format!("Of the judges whom the project names nobody's yes would count on this change. {}", words.iter().map(|word| format!("{}: {}.", word.account, why_not(word))).collect::<Vec<_>>().join(" "))
            } else {
                format!("Any one of these judges' yes would count: {}.", who.join(", "))
            }
        }
    }
}

/// Returns when a judge last gave a word, as a sentence.
pub(super) fn last_acted(before: &Before) -> String {
    match (&before.judges, &before.last_acted) {
        (Err(_), _) => "When a judge last acted cannot be told, since no judge counts in this project now.".to_string(),
        (Ok(_), None) => "None of the judges whom the project names has given a word on any change yet.".to_string(),
        (Ok(_), Some(Acted { by, at, time })) => format!("The last word that a judge of this project gave on any change is that of {by}, {}. What else the judges did since was not looked at.", time.map_or_else(|| format!("at position {at} of the board, which does not say when that was"), |time| format!("on {}", utc_time(time)))),
    }
}

/// Returns the same as members of a document.
pub(super) fn facts(before: &Before) -> Value {
    json!({
        "judges": before.judges.as_ref().ok().map(|words| words.iter().map(|word| json!({"account": word.account, "yes_counts": matches!(word.yes, Yes::Counts { .. })})).collect::<Vec<_>>()),
        "no_judge_counts": before.judges.as_ref().err().map(ToString::to_string),
        "judges_last_acted": before.last_acted.as_ref().map(|Acted { by, at, time }| json!({"account": by, "at": at, "time": time})),
        "asked_for_by": before.asked.iter().map(|one| json!({"account": one.by, "seal": one.seal, "link": one.judged.judgment.link})).collect::<Vec<_>>(),
    })
}

/// Reads the same for a seal that stands already; `None` where that fails, since the seal
/// stands all the same.
pub(super) fn of_the_seal(run: &Run<'_>, sealed: &Sealed) -> Option<Before> {
    let mut reader = Reader::new(run.reading.board(), Some(run.token));
    let found = reader.current(sealed.project()?).ok()?;
    let change = Change { maker: sealed.says.maker.clone(), is_of_the_record_alone: standing::is_of_the_record_alone(sealed), ..Change::default() };
    standing::before(run.reading.board(), &mut reader, &found, &change, None).ok()
}
