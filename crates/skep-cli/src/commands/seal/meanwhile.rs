//! What was said of the last seal while its maker read the statement before the next one, told
//! once that one stands (CHANGE-SETS-1529).
//!
//! No such word voids the yes (CHANGE-SETS-1364), and nobody sends the maker word of it. So the
//! run looks once more behind its seal, and gives what has come since the statement. Where the
//! yes came by its digest, or that earlier look failed, the run has nothing to hold it to: it
//! gives all that stands, each with when it was said, and says that it cannot tell which of it is new. A no of the
//! person's holds over the new seal too, and is said to.

use serde_json::{json, Value};
use skep_client::change::foreseen::edition_of;
use skep_client::change::standing::{comment, spoken, Comment, Earlier, Others, Spoken};
use skep_client::change::{self, sealed};
use skep_client::tree::read::Reader;

use super::super::show::meanwhile::{each, each_not_known, holds_over_all, when, words_of};
use super::super::show::told::{counts, stand};
use super::statement::counted;
use super::Run;

/// How many comments are given with their words: none of them decides anything.
const COMMENTS: usize = 5;

/// Reads what was said of the change's last seal, ahead of a statement that is to be read at a
/// terminal: `None` where the change has none, or where that fails. The answer then gives all
/// that stands.
pub(super) fn ahead(run: &Run<'_>) -> Option<Spoken> {
    let mut reader = Reader::new(run.reading.board(), Some(run.token));
    let kept = change::read(&reader, run.change).ok()?;
    let edition = edition_of(&reader, &kept).ok()??;
    let last = sealed::newest(&reader, &edition).ok()??;
    spoken(run.reading.board(), &mut reader, &last).ok()
}

/// Returns what is told of the words on `last`, the seal that a newer one has ended, and the
/// same for a document: what has come since `stated`, where the statement is at hand.
pub(super) fn told(run: &Run<'_>, last: &str, stated: Option<&Spoken>) -> (Vec<String>, Value) {
    let shows = format!("`skep change show {last}{}`", run.reading.settings.words());
    let stated = stated.filter(|stated| stated.seal == last);
    let mut reader = Reader::new(run.reading.board(), Some(run.token));
    let now = match spoken(run.reading.board(), &mut reader, last) {
        Ok(now) => now,
        Err(refusal) => return (vec![format!("Whether anybody has said anything of the seal before it, {last}, in the meantime was not read ({refusal}), so look yourself: {shows}")], json!({"seal": last, "not_read": refusal.to_string()})),
    };
    let new = match stated {
        Some(stated) => now.since(stated),
        None => now,
    };
    let Others { judgments, comments, is_all, .. } = new.others;
    let of_strangers = json!({"judgments": judgments, "comments": comments, "is_all": is_all});
    if new.is_nothing() {
        let said = if stated.is_some() { format!("Nobody has said anything more of the seal before it, {last}, since you were shown the statement.") } else { format!("Nobody's word stands on the seal before it, {last}.") };
        return (vec![said], json!({"seal": last, "since_the_statement": stated.is_some(), "words": [], "not_known": [], "comments": [], "comments_left_out": 0, "strangers": of_strangers}));
    }
    let mut said = vec![if stated.is_some() {
        format!("SAID MEANWHILE of the seal before it, {last}, since you were shown the statement, so you were not told of it there:")
    } else {
        format!("What stands on the seal before it, {last}, each with when it was said. What stood there as you read the statement is not at hand here, so this line cannot tell which of it is new:")
    }];
    let (words, facts) = each(&reader, &new.words, run.account, &of_the_last);
    said.extend(words);
    said.extend(each_not_known(&new.not_known));
    let (shown, left) = comments_of(&reader, &new);
    for Comment { link, by, at, time, words } in &shown {
        said.push(format!("  - {by}{} has written a comment, {}, by the link {link}. A comment decides nothing. It says:", if by == run.account { " (your own account)" } else { "" }, when(*time, *at)));
        said.extend(words_of(words));
    }
    said.extend((left > 0).then(|| format!("  - {} more of accounts that have to do with the project or the change {} not given here.", counted(left as u64, "comment", "comments"), if left == 1 { "is" } else { "are" })));
    if judgments + comments > 0 {
        said.push(format!("  - Of strangers {}{} and {} on the change{}. What they say is not given here, and decides nothing.", if is_all { "" } else { "at least " }, counted(judgments, "judgment", "judgments"), stand(comments, "comment", "comments"), if stated.is_some() { " more than then" } else { "" }));
    }
    said.push(format!("Each yes, no and asking on that seal is shown by {shows}"));
    let facts = json!({
        "seal": last,
        "since_the_statement": stated.is_some(),
        "words": facts,
        "not_known": new.not_known.iter().map(|one| json!({"account": one.by, "seal": one.seal, "not_known": one.why})).collect::<Vec<_>>(),
        "comments": shown.iter().map(|one| json!({"account": one.by, "link": one.link, "at": one.at, "time": one.time})).collect::<Vec<_>>(),
        "comments_left_out": left,
        "strangers": of_strangers,
    });
    (said, facts)
}

/// Returns what a word on the seal that was ended does to the new one.
fn of_the_last(one: &Earlier) -> String {
    if holds_over_all(one) {
        "THIS NO HOLDS OVER THE NEW SEAL TOO: it keeps the change out until the same account takes it back.".to_string()
    } else if one.word.no_counts && one.judged.judgment.verdict != skep_client::change::judged::Verdict::Accepted {
        "That word counts. It was of that seal, and by itself it does not keep the new one out.".to_string()
    } else {
        format!("{} It stays behind with that seal.", counts(&one.word, &one.judged.judgment))
    }
}

/// Reads the newest of the comments; and returns how many more there are.
fn comments_of(reader: &Reader<'_>, new: &Spoken) -> (Vec<Comment>, usize) {
    // One that did not read is counted among those that are not given.
    let shown: Vec<Comment> = new.comments.iter().rev().take(COMMENTS).filter_map(|link| comment(reader, link).ok().flatten()).collect();
    let left = new.comments.len() - shown.len();
    (shown, left)
}
