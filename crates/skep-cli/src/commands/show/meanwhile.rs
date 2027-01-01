//! What others said of a change while somebody read the statement before an act on it: told in
//! the answer, once the act stands (CHANGE-SETS-1248, CHANGE-SETS-1529). `seal` and `judge`
//! both say it.
//!
//! None of it made the yes void, so the answer is where it is heard of. The words that count
//! stand first, each with its whole reason: one that asks for something could else be buried
//! under what others say.

use serde_json::{json, Value};
use skep_client::change::judged::Verdict;
use skep_client::change::standing::{given_at, Earlier, Judged, NotKnown, Reason};
use skep_client::change::whose::{Is, Word};
use skep_client::tree::read::Reader;

use super::super::reading::joined;
use super::super::review::utc_time;
use super::theirs;
use super::told::{as_a_fact, verdict};

/// Returns when something was said, as a clause.
pub(in crate::commands) fn when(time: Option<u64>, at: Option<u64>) -> String {
    match (time, at) {
        (Some(time), Some(at)) => format!("on {}, at position {at}", utc_time(time)),
        (_, Some(at)) => format!("at position {at}"),
        _ => "at a position that the board does not say".to_string(),
    }
}

/// Returns an account with who it is to the project, `own` being that of whoever reads it.
pub(in crate::commands) fn who(word: &Word, own: &str) -> String {
    let is = match word.is {
        Is::ThePersons => Some("the person whose project it is"),
        Is::AJudges => Some("a judge whom the project names"),
        Is::Another => None,
    };
    let is: Vec<&str> = (word.account == own).then_some("your own account").into_iter().chain(is).collect();
    if is.is_empty() { word.account.clone() } else { format!("{} ({})", word.account, is.join(", and ")) }
}

/// Returns somebody's words, a line each.
pub(in crate::commands) fn words_of(reason: &Reason) -> Vec<String> {
    match reason {
        Reason::Words(words, past) => theirs(words).into_iter().chain((*past > 0).then(|| format!("    ({past} bytes more of it are not shown.)"))).collect(),
        Reason::Unread(why) => vec![format!("    (not read: {why})")],
    }
}

/// Returns each of `words`, a line for what it is, `more` behind that, and then its reason;
/// and the same as members of a document. `own` is the account of whoever reads it.
pub(in crate::commands) fn each(reader: &Reader<'_>, words: &[Earlier], own: &str, more: &dyn Fn(&Earlier) -> String) -> (Vec<String>, Vec<Value>) {
    let (mut said, mut facts) = (Vec::new(), Vec::new());
    for one in words {
        let Judged { judgment, reason, .. } = &one.judged;
        // When it was is said beside it, and the word stands without.
        let time = given_at(reader, judgment).ok().flatten();
        said.push(format!("  - {} {}, {}, by the link {}. {} Its reason:", who(&one.word, own), verdict(judgment.verdict), when(time, judgment.at), judgment.link, more(one)));
        said.extend(words_of(reason));
        facts.push(joined(as_a_fact(&one.judged), json!({"account": one.by, "seal": one.seal, "time": time, "counts": one.counts()})));
    }
    (said, facts)
}

/// Returns each word that this build does not know, a line each.
pub(in crate::commands) fn each_not_known(words: &[NotKnown]) -> Vec<String> {
    words.iter().map(|one| format!("  - {}: this build does not know what it says of the seal {}: {}. It can be a no, or that something is to be altered{}.", one.by, one.seal, one.why, if one.no_counts { ", and a no of it counts" } else { "" })).collect()
}

/// Returns whether `one` is a no of the person's whose project it is, which holds over each
/// later seal (CHANGE-SETS-1207).
pub(in crate::commands) fn holds_over_all(one: &Earlier) -> bool {
    one.word.is == Is::ThePersons && one.judged.judgment.verdict == Verdict::Declined
}
