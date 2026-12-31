//! The versions of a document, as a word is held to them: what stands at each place of
//! one, which addresses its document had given, and which words were added to it.

use std::collections::{HashMap, VecDeque};

use super::door::{Door, Read, Stop};
use super::places::{Places, Stretch};
use super::word::Met;
use crate::address::document_of;
use crate::board::answers::{Metadata, Stretches};

/// The most words of one version that are read to be held against others.
///
/// Past it a version is told by its addresses alone, and that is said.
pub(super) const MOST_WORDS: u64 = 1 << 21;

/// The most versions of one document that are read.
const MOST_VERSIONS: usize = 10_000;

/// What a version, or a document before its first one, held.
#[derive(Debug, Clone)]
pub(super) struct State {
    /// The position at which it was made, 0 for what stood before the first version.
    at: u64,
    /// Every run of its places, in their order.
    pub(super) runs: Vec<Stretch>,
    /// How many places its own publication accounts for. Whatever stands behind them,
    /// the document's owner added.
    pub(super) filled: u64,
    /// The word at each place, `None` where they were too many or could not be read.
    pub(super) words: Option<Vec<Read>>,
}

impl State {
    /// Returns the words of `document` itself that stand behind the places that its
    /// publication accounts for.
    ///
    /// They were added by themselves, to this version or to one before it that this one
    /// took them along from; or they are words of a base that was not taken whole.
    pub(super) fn behind(&self, document: &str) -> Vec<Stretch> {
        let past = self.runs.iter().filter(|run| run.place + run.width - 1 > self.filled && is_own(document, &run.prefix));
        past.map(|run| {
            let into = (self.filled + 1).saturating_sub(run.place);
            Stretch { prefix: run.prefix.clone(), first: run.first + into, width: run.width - into, place: run.place + into }
        })
        .collect()
    }
}

/// Returns the first word of `document` itself that was added by itself, by the versions
/// `states`: it stands behind the places of its version's publication, and no version
/// made before held it.
pub(super) fn addition(document: &str, states: &[State]) -> Option<String> {
    let mut in_time: Vec<&State> = states.iter().collect();
    in_time.sort_by_key(|state| state.at);
    let mut held = Places::default();
    for state in in_time {
        if let Some(added) = state.behind(document).iter().find_map(|run| held.lacks(run).into_iter().next()) {
            return Some(added.address());
        }
        state.runs.iter().for_each(|run| held.put(run));
    }
    None
}

/// Returns whether the content addresses behind `prefix` are of `document`, under
/// whichever of its versions they were numbered.
pub(super) fn is_own(document: &str, prefix: &str) -> bool {
    document_of(prefix).as_deref() == Some(document)
}

/// Returns how many places of a version its own publication accounts for.
///
/// A version with a list of what it replaced has the places of its base but for those,
/// and those that it put there. One without has the places that it filled, in front of
/// whatever it took along. One that the board copied from another has as many as it
/// copied.
fn filled(meta: &Metadata) -> Option<u64> {
    let Some(placed) = meta.placed else { return Some(meta.source_copied.unwrap_or(0)) };
    match &meta.stretches {
        Stretches::Unnamed => Some(placed),
        Stretches::Whole(list) => {
            let (gone, put) = list.iter().try_fold((0u64, 0u64), |(gone, put), (_, width, placed)| Some((gone.checked_add(*width)?, put.checked_add(*placed)?)))?;
            meta.base_extent?.checked_sub(gone)?.checked_add(put)
        }
        Stretches::Unread => None,
    }
}

/// Reads what `version` holds, by its metadata.
pub(super) fn version(door: &Door<'_>, version: &str, meta: &Metadata) -> Result<State, Stop> {
    let count = meta.own_count.ok_or_else(|| Met::NoTerms(version.to_string()))?;
    let filled = filled(meta).ok_or_else(|| Met::NoTerms(version.to_string()))?;
    let runs = door.image(version, count, false)?;
    let words = if count > MOST_WORDS { None } else { Some(door.words(version, &[(1, count)])?).filter(|words| words.len() as u64 == count) };
    Ok(State { at: meta.at.ok_or_else(|| Met::NoPosition(version.to_string()))?, runs, filled, words })
}

/// Reads what `document` held before its first version, `None` where that was nothing.
///
/// Each word of it was added by itself: no publication put one there.
pub(super) fn before_the_first(door: &Door<'_>, document: &str, meta: &Metadata) -> Result<Option<State>, Stop> {
    let count = meta.own_count.ok_or_else(|| Met::NoTerms(document.to_string()))?;
    if count == 0 {
        return Ok(None);
    }
    let runs = door.image(document, count, true)?;
    // No read by places gives this state's words, so they are read by their addresses.
    let words = if count > MOST_WORDS {
        None
    } else {
        match door.words_by_address(&runs) {
            Ok(words) => Some(words),
            Err(Stop::Met(_)) => None,
            Err(halt) => return Err(halt),
        }
    };
    Ok(Some(State { at: 0, runs, filled: 0, words }))
}

/// Finds every version of `document`, those beside its trunk among them, each with its
/// metadata.
///
/// The versions beneath one are numbered from 1 with no hole, so each row of them is
/// asked for until one is missing.
pub(super) fn versions(door: &Door<'_>, document: &str) -> Result<Vec<(String, Metadata)>, Stop> {
    let mut out: Vec<(String, Metadata)> = Vec::new();
    // What to ask next: beneath which address, from which number on, and how many.
    let mut rows = VecDeque::from([(document.to_string(), 1u64, 8u64)]);
    while !rows.is_empty() {
        let asked: Vec<(String, u64, u64)> = std::mem::take(&mut rows).into();
        let addresses: Vec<String> = asked.iter().flat_map(|(above, from, count)| (*from..from + count).map(move |n| format!("{above}.{n}"))).collect();
        let mut answers = addresses.iter().cloned().zip(door.metadata_of(&addresses)?);
        for (above, from, count) in asked {
            let mut missing: Option<String> = None;
            for (address, answer) in answers.by_ref().take(count as usize) {
                match answer {
                    Ok(meta) if missing.is_none() => {
                        rows.push_back((address.clone(), 1, 1));
                        out.push((address, meta));
                    }
                    // One behind a missing one: the board does not serve all of them.
                    Ok(_) => return Err(Met::NothingThere(missing.unwrap_or_default()).into()),
                    Err(Stop::Met(Met::NothingThere(_))) => missing = missing.or(Some(address)),
                    Err(stop) => return Err(stop),
                }
            }
            if missing.is_none() {
                rows.push_back((above, from + count, count * 4));
            }
        }
        if out.len() > MOST_VERSIONS {
            return Err(Met::TooMuch(document.to_string()).into());
        }
    }
    Ok(out)
}

/// The words that were read, by their addresses: one address, one word.
#[derive(Debug, Default)]
pub(super) struct Seen {
    by_prefix: HashMap<String, HashMap<u64, Read>>,
}

impl Seen {
    /// Takes in the words at `runs`, `words` by their places from `from` on, and returns
    /// the first address that has another word here than before.
    pub(super) fn take(&mut self, runs: &[Stretch], words: &[Read], from: u64) -> Option<String> {
        for run in runs {
            let held = self.by_prefix.entry(run.prefix.clone()).or_default();
            for into in 0..run.width {
                let Some(word) = (run.place + into).checked_sub(from).and_then(|at| words.get(at as usize)) else { continue };
                if *word == Read::Withheld {
                    continue;
                }
                if held.insert(run.first + into, word.clone()).is_some_and(|before| before != *word) {
                    return Some(format!("{}.{}", run.prefix, run.first + into));
                }
            }
        }
        None
    }
}
