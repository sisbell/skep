//! What is told of the earlier seals of a change, where it was handed in more than once: what
//! was said of them and not taken back (CHANGE-SETS-1238), whether its maker has edited it
//! since, and the line that shows what is altered (CHANGE-SETS-1111, CHANGE-SETS-1112). A yes is
//! told too, and that it counts for nothing on the newer seal (CHANGE-SETS-1032): without that
//! whoever comes next would take the change for one that nobody has looked at.
//! `change show` and `judge` both say it.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use skep_client::change::judged::Verdict;
use skep_client::change::sealed::{self, Look, Sealed};
use skep_client::change::since::since;
use skep_client::change::standing::{given_at, last_judged, Earlier, InProject, Standing};
use skep_client::change::whose::Is;
use skep_client::tree::read::{Reader, Refusal};

use super::super::reading::joined;
use super::super::review::utc_time;
use super::told::{as_a_fact, counts, Place};

/// What was read of the earlier seals of a change.
pub(in crate::commands) struct Before {
    /// The seal that this one took the place of; `None` at a change's first.
    seal: Option<String>,
    /// The last one that whoever asks has judged, this one left out.
    judged: Option<String>,
    /// Of each seal that a word is told of whether the maker has edited a file since; or why
    /// that is not known.
    edited: BTreeMap<String, Result<bool, String>>,
    /// When each yes to an earlier seal was given, by its link, where the board says it.
    given: BTreeMap<String, u64>,
    /// Those of the two seals above that this build compares with none, since they bring files
    /// in or take some out (SOURCE-CLIENT-1845).
    not_compared: Vec<String>,
}

impl Before {
    /// Reads what is told of the seals ahead of `sealed`, for `account`. Of a change that was
    /// handed in once nothing is read.
    ///
    /// # Errors
    ///
    /// What fails of the look for what the account has judged. An older seal that is not read
    /// is no error: it is then said that what was edited since is not known.
    pub(in crate::commands) fn of(reader: &mut Reader<'_>, sealed: &Sealed, look: &Look, standing: &Standing, account: Option<&str>) -> Result<Before, Refusal> {
        let judged = account.map(|account| last_judged(reader, account, sealed)).transpose()?.flatten();
        let mut edited = BTreeMap::new();
        for seal in standing.earlier.iter().chain(&standing.earlier_yes).map(|earlier| &earlier.seal) {
            if !edited.contains_key(seal) {
                edited.insert(seal.clone(), is_edited(reader, seal, (sealed, look)));
            }
        }
        let when = |Earlier { judged, .. }: &Earlier| {
            // The word stands without it, and its position is told all the same.
            let time = given_at(reader, &judged.judgment).ok().flatten()?;
            Some((judged.judgment.link.clone(), time))
        };
        let given = standing.earlier_yes.iter().filter_map(when).collect();
        let seal = sealed.before();
        let has_paths = |seal: &&String| matches!(sealed::read(reader, seal), Ok(Ok(older)) if !older.says.paths().is_empty());
        let not_compared = seal.iter().chain(&judged).filter(has_paths).cloned().collect();
        Ok(Before { seal, judged, edited, given, not_compared })
    }

    /// Returns whether the maker has edited a file since `seal`, where that is known.
    fn is_edited(&self, seal: &str) -> Option<bool> {
        self.edited.get(seal).and_then(|is| is.as_ref().ok()).copied()
    }

    /// Returns the members of a document that say it.
    pub(in crate::commands) fn facts(&self, place: &Place<'_>) -> Value {
        json!({
            "judged_before": place.standing.earlier.iter().map(|earlier| joined(as_a_fact(&earlier.judged), json!({"account": earlier.by, "seal": earlier.seal, "no_counts": earlier.word.no_counts, "edited_since": self.is_edited(&earlier.seal)}))).collect::<Vec<_>>(),
            "yes_before": place.standing.earlier_yes.iter().map(|earlier| joined(as_a_fact(&earlier.judged), json!({"account": earlier.by, "seal": earlier.seal, "time": self.given.get(&earlier.judged.judgment.link), "counts_for_this_seal": false, "edited_since": self.is_edited(&earlier.seal)}))).collect::<Vec<_>>(),
            "judged_before_not_known": place.standing.earlier_not_known.iter().map(|one| json!({"account": one.by, "seal": one.seal, "not_known": one.why})).collect::<Vec<_>>(),
            "seal_before": self.seal,
            "you_judged": self.judged,
            "altered_since": self.command(place),
        })
    }

    /// Returns the line that shows what the seal alters, against the last one that whoever
    /// asks has judged, and else against the one before it.
    fn command(&self, place: &Place<'_>) -> Option<String> {
        self.judged.as_ref().or(self.seal.as_ref()).filter(|older| !self.not_compared.contains(older)).map(|older| line(place, older))
    }

    /// Returns what is said of it beside the seal's own address, a line each.
    pub(in crate::commands) fn lines(&self, place: &Place<'_>) -> Vec<String> {
        let Some(seal) = &self.seal else { return Vec::new() };
        let since = |older: &String, what: &str| if self.not_compared.contains(older) { "It brings files in or takes some out, and this build of skep compares no such seal".to_string() } else { format!("{what}: `{}`", line(place, older)) };
        let mut said = vec![format!("before:   {seal}, the seal that this one took the place of. {}", since(seal, "What is altered since, file by file, with what the maker did told apart from what came from the project"))];
        said.extend(self.judged.as_ref().filter(|judged| *judged != seal).map(|judged| format!("yours:    {judged}, the last one that you gave a word on. {}", since(judged, "What is altered since that one"))));
        said
    }

    /// Returns whether the maker has edited the change since the older seal `seal`, as a
    /// sentence.
    fn edits(&self, place: &Place<'_>, seal: &str) -> String {
        match self.edited.get(seal) {
            Some(Ok(true)) => format!("The maker has edited the change since: `{}` shows what.", line(place, seal)),
            Some(Ok(false)) => "The maker has edited no file of the change since.".to_string(),
            Some(Err(why)) => format!("Whether the maker has edited the change since is not known here: {why}."),
            None => String::new(),
        }
    }

    /// Returns what was said of the earlier seals and not taken back, each with its reason: the
    /// askings and the noes, and then the yeses.
    pub(in crate::commands) fn said(&self, place: &Place<'_>) -> Vec<String> {
        let mut said = Vec::new();
        for earlier in &place.standing.earlier {
            let judgment = &earlier.judged.judgment;
            let counts = match (earlier.word.no_counts, earlier.word.is, judgment.verdict) {
                (true, ..) if matches!(place.standing.is_in, InProject::Since(_)) => "That word counts, and takes the change out no more: it is in the project.".to_string(),
                (true, Is::ThePersons, Verdict::Declined) => "That word counts, and holds over this seal too.".to_string(),
                (true, ..) => "That word counts. It was of that seal, and by itself it keeps this one out no more.".to_string(),
                (false, ..) => counts(&earlier.word, judgment),
            };
            said.extend(place.judged(&earlier.by, &earlier.judged, &format!(" That was of an earlier seal, {}. {counts} {}", earlier.seal, self.edits(place, &earlier.seal))));
        }
        for Earlier { seal, by, judged, .. } in &place.standing.earlier_yes {
            let when = self.given.get(&judged.judgment.link).map(|time| format!(", and was given on {}", utc_time(*time))).unwrap_or_default();
            said.extend(place.judged(by, judged, &format!(" That was of an earlier seal, {seal}{when}. It does NOT count for this one: a new seal starts afresh, and a yes is to the very seal that it was given to. {}", self.edits(place, seal))));
        }
        said.extend(place.standing.earlier_not_known.iter().map(|one| format!("  - {}: this build does not know what it says of an earlier seal, {}: {}. It can be a no, or that something was to be altered.", place.who(&one.by), one.seal, one.why)));
        said
    }
}

fn line(place: &Place<'_>, older: &str) -> String {
    format!("skep diff {} --since {older}{}", place.sealed.version, place.settings.words())
}

/// Tells whether the maker has edited a file since the older seal `seal`.
fn is_edited(reader: &mut Reader<'_>, seal: &str, newer: (&Sealed, &Look)) -> Result<bool, String> {
    let met = |no: sealed::NoSeal| no.to_string();
    let told = |refusal: Refusal| refusal.to_string();
    let older = sealed::read(reader, seal).map_err(told)?.map_err(met)?;
    let paths = older.says.paths();
    if !paths.is_empty() {
        return Err(format!("{}, and this build compares no such seal", paths.said()));
    }
    let (_, look) = sealed::look(reader, &older).map_err(told)?.map_err(met)?;
    since(reader, (&older, &look), newer).map(|since| since.is_edited()).map_err(told)
}
