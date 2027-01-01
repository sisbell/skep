//! What came between the last look at a change and its landing (CHANGE-SETS-1303).
//!
//! The one commit is held to the project's state, to each file's version and to the newest seal,
//! and to no judgment (CHANGE-SETS-1220). So a no can be written while a landing is on its way,
//! and whoever wrote it was told that it holds. Once the new state stands the lander asks again
//! what its last look asked, and says beside «landed» what has come: each word on the seal,
//! each newer seal, a list of judges that should have gone first, a yes that counts no more, a
//! key that was retired, a thing that reads signed no more, and a stored link that counts on what
//! the change alters. None of it takes the change out again.
//!
//! **A later run says the same** ([`ahead_of`]), since the one that landed may have been ended
//! before it could. It knows of the last look only the position that the landing's record gives,
//! which is the lowest that was read at. So what it names came behind that position and ahead of
//! the landing, and can have been met by the last look all the same. It tells the words and the
//! seals and the keys that were retired, which have a position, and a list that the person said
//! yes to.

use super::Planned;
use crate::board::Board;
use crate::change::rests::{Asks, Rests, RetiredSince, Voice};
use crate::change::sealed::{self, Sealed};
use crate::change::standing::links::counting;
use crate::change::standing::{given_between, CountsOn, Earlier, Given, NotKnown, Since};
use crate::change::whose::Whose;
use crate::tree::read::{Reader, Refusal};

/// What came behind the last look.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Meanwhile {
    /// Each judgment by an account that is no stranger, those that count first.
    pub words: Vec<Earlier>,
    /// Those of them that this build does not know.
    pub not_known: Vec<NotKnown>,
    /// The comments of accounts that are no strangers, by their links.
    pub comments: Vec<String>,
    /// The newer versions of the change's page: seals, mostly.
    pub newer: Vec<String>,
    /// The seal of a change of the list of judges that the person has said yes to, and that
    /// would have gone first.
    pub first: Option<String>,
    /// Each account whose yes counted at the last look and counts no more, with why, as a
    /// clause.
    pub lapsed: Vec<(String, String)>,
    /// Each key that signed the seal or such a yes and was retired: what it signed counts as it
    /// did (CHANGE-SETS-1514).
    pub retired: Vec<RetiredSince>,
    /// Each thing that the landing rested on and that reads signed no more, as where its account
    /// has disavowed it: what it is, and why.
    pub not_signed: Vec<String>,
    /// The stored links that count on what the change alters, and were not there.
    pub counts_on: Vec<CountsOn>,
}

impl Meanwhile {
    /// Returns whether nothing came.
    pub fn is_nothing(&self) -> bool {
        *self == Meanwhile::default()
    }
}

/// Positions of the board: behind the first, and ahead of the second where there is one.
#[derive(Clone, Copy)]
struct Span {
    behind: u64,
    ahead_of: Option<u64>,
}

impl Span {
    /// What has no position is told, since it is not known to have been there.
    fn holds(self, at: Option<u64>) -> bool {
        at.is_none_or(|at| at > self.behind && self.ahead_of.is_none_or(|until| at < until))
    }
}

/// Reads the words, the newer versions and the list that came within `span`.
fn came(board: &Board, sealed: &Sealed, whose: &Whose, base: &str, span: Span) -> Result<Meanwhile, Refusal> {
    let mut guest = Reader::new(board, None);
    guest.in_one_go(|guest| {
        let Given { words, not_known, comments } = given_between(board, guest, sealed, whose, &|at| span.holds(at))?;
        let mut newer = Vec::new();
        let own = sealed::number_of(&sealed.edition, &sealed.version).unwrap_or(1);
        let last = sealed::newest(guest, &sealed.edition)?.and_then(|newest| sealed::number_of(&sealed.edition, &newest)).unwrap_or(own);
        for number in own + 1..=last {
            let version = sealed::version(&sealed.edition, number);
            if span.holds(guest.metadata(&version)?.and_then(|entry| entry["at"].as_u64())) {
                newer.push(version);
            }
        }
        let first = if crate::change::standing::is_of_the_record_alone(sealed) {
            None
        } else {
            let tree = sealed.project().unwrap_or_default();
            crate::change::standing::ahead::goes_first(guest, tree, base, &whose.person, &sealed.edition)?.filter(|(_, at)| span.holds(*at)).map(|(seal, _)| seal)
        };
        Ok(Meanwhile { words, not_known, comments, newer, first, ..Meanwhile::default() })
    })
}

/// Returns why a yes of `voice`, which counted at the last look, counts no more.
fn lapse(voice: Option<&Voice>) -> String {
    let Some(voice) = voice else { return "its account is none whose word counts any more".to_string() };
    if let Some(why) = voice.why_not.first() {
        return why.to_string();
    }
    let lacks = voice.said.judged.iter().flatten().find_map(|judged| if let Some(Err(lacks)) = &judged.accepts { Some(lacks.to_string()) } else { None });
    lacks.unwrap_or_else(|| "it stands no more as that account's word".to_string())
}

/// Reads what came since the last look at `planned`, once it has landed.
///
/// **Cost.** The reads of the words on the change; what a landing of it rests on, asked anew;
/// the newer versions of its page; the look for a list that goes first; and two queries for
/// each changed file.
///
/// # Errors
///
/// What fails of a read: nothing is then known of what came.
pub fn behind(board: &Board, planned: &Planned) -> Result<Meanwhile, Refusal> {
    let rests: &Rests = &planned.standing.rests;
    let (sealed, whose) = (&planned.sealed, &planned.standing.whose);
    let behind = planned.landing.as_ref().map_or(0, |landing| landing.record.read_at);
    let mut all = came(board, sealed, whose, &rests.state, Span { behind, ahead_of: None })?;
    // What the last look was given already is no news.
    let known: Vec<&str> = planned.standing.said.iter().flat_map(|said| said.judged.iter().flatten()).map(|one| one.judgment.link.as_str()).chain(planned.standing.earlier.iter().map(|one| one.judged.judgment.link.as_str())).collect();
    all.words.retain(|one| !known.contains(&one.judged.judgment.link.as_str()));
    let not_known = planned.standing.words_not_known(&sealed.version);
    all.not_known.retain(|one| !not_known.contains(one));
    let now = Asks::new(board, None).about(&sealed.version, &rests.state)?;
    let counted = rests.voices.iter().filter(|voice| voice.yes().is_some());
    for voice in counted {
        let own = now.voices.iter().find(|own| own.account == voice.account);
        // One that its own account took back is among the words.
        let is_taken_back = own.is_some_and(|own| own.against().is_some());
        if !is_taken_back && own.is_none_or(|own| own.yes().is_none()) {
            all.lapsed.push((voice.account.clone(), lapse(own)));
        }
    }
    let told = rests.retired_since();
    all.retired = now.retired_since().into_iter().filter(|one| !told.contains(one)).collect();
    all.not_signed = now.amiss().map(ToString::to_string).collect();
    all.counts_on = counting(board, &rests.files, &whose.person)?;
    Ok(all)
}

/// Reads what came behind the last look of the landing `since` and ahead of it, by the position
/// that its record gives; `None` where that does not read.
///
/// **Cost.** As [`behind`]'s, but for what the landing rests on and the stored links.
///
/// # Errors
///
/// What fails of a read.
pub fn ahead_of(board: &Board, planned: &Planned, since: &Since) -> Result<Option<Meanwhile>, Refusal> {
    let Some(behind) = since.read_at() else { return Ok(None) };
    let whose = planned.standing.rests.whose.as_ref().unwrap_or(&planned.standing.whose);
    let span = Span { behind, ahead_of: Some(since.at) };
    let mut all = came(board, &planned.sealed, whose, &since.over, span)?;
    all.retired = planned.standing.rests.retired_since().into_iter().filter(|one| one.at.is_some() && span.holds(one.at)).collect();
    Ok(Some(all))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What stands between the last look and the landing is told, both ends left out, and what
    /// has no position is not taken for old.
    #[test]
    fn what_came_between_is_told_by_its_position() {
        let (run, later) = (Span { behind: 10, ahead_of: None }, Span { behind: 10, ahead_of: Some(14) });
        for (at, in_the_run, afterwards) in [(Some(10), false, false), (Some(11), true, true), (Some(13), true, true), (Some(14), true, false), (Some(20), true, false), (None, true, true)] {
            assert_eq!((run.holds(at), later.holds(at)), (in_the_run, afterwards), "{at:?}");
        }
    }
}
