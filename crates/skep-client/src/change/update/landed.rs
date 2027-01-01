//! What of a change has landed since the state that it is over, so that a move lets go of it
//! (CODE-ORGANIZATION-1397).
//!
//! **Which landing** ([`of`]). A state that a landing made names in its record the seal that
//! it landed. Where that is one of this change, and the landing stands, the move lays what
//! the change has over the state that it made, and no more over the older one: so what the
//! seal had is the project's, and what was edited since is the change's.
//!
//! **Whether it stands.** A later act can have put the project back to a state ahead of the
//! landing, and then again to one behind it. So each later state is held to all before it:
//! one that is just what an earlier one was stands for that one. An undo that is none of
//! them is not known, and stops the move: what was taken back would else be let go.
//!
//! **What it did** is read off the two states, the one ahead of it and the one that it made,
//! and not off the seal: which files it altered, brought in and took out. Each text that the
//! seal gives is held to what the landing put there, and where the two differ the file is
//! laid over nothing.
//!
//! **Each word that landed is the published one** ([`Words`], CODE-ORGANIZATION-1137). In the
//! change's drafts a new word stands by the address that it was typed at, and in the project
//! by the one that the seal gave it. The records that the seal's publication left say which
//! is which. Of a word that did not land nothing is said: it keeps its address.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use super::lines::puts;
use super::Cause;
use crate::address::{account_of, document_of};
use crate::board::frames::T_SEALED_FOR;
use crate::change::foreseen::{edition_of, records};
use crate::change::sealed::{self, Laid, NoSeal};
use crate::change::Kept;
use crate::publication::StoredIspan;
use crate::tree::names::{Entry, File as Named};
use crate::tree::read::{Act, Asked, Found, Passed, Reader, Refusal};

/// The landing of a seal of the change that stands in the project.
pub(super) struct Landing {
    /// The seal.
    pub(super) seal: String,
    /// The state ahead of it.
    before: Found,
    /// The state that it made.
    pub(super) made: Found,
    /// Each file as the seal gives it.
    sealed: Vec<Laid>,
    /// The words that the change's seals published.
    pub(super) words: Words,
}

impl Landing {
    /// Returns the version that it gave the file `document`, where it altered that.
    pub(super) fn altered(&self, document: &str) -> Option<&str> {
        let version = |found: &Found| found.state.names().of(document).and_then(|file| file.version.clone());
        let (was, is) = (version(&self.before)?, self.made.state.names().of(document)?.version.as_deref()?);
        (was != is).then_some(is)
    }

    /// Returns the file that it brought in at `path`.
    pub(super) fn brought_in(&self, path: &str) -> Option<&Named> {
        match self.made.state.names().at(path)? {
            Entry::File(file) if self.before.state.names().of(&file.document).is_none() => Some(file),
            _ => None,
        }
    }

    /// Returns whether it took the file `document` out.
    pub(super) fn took_out(&self, document: &str) -> bool {
        self.before.state.names().of(document).is_some() && self.made.state.names().of(document).is_none()
    }

    /// Returns each file that it did anything to, by its document, with its path.
    pub(super) fn touched(&self) -> Vec<(String, String)> {
        let files = |found: &Found| found.state.names().iter().filter_map(|entry| if let Entry::File(file) = entry { Some((file.document.clone(), file.path.clone())) } else { None }).collect::<Vec<_>>();
        let all: BTreeMap<String, String> = files(&self.before).into_iter().chain(files(&self.made)).collect();
        all.into_iter().filter(|(document, path)| self.altered(document).is_some() || self.took_out(document) || self.brought_in(path).is_some_and(|file| file.document == *document)).collect()
    }

    /// Returns why the change is not laid over `bytes`, which the landing put into the file
    /// `document` that stood before, as a clause; `None` where they are just what the seal
    /// gives.
    pub(super) fn is_another(&self, document: &str, bytes: &[u8]) -> Option<String> {
        self.before.state.names().of(document)?;
        match self.sealed.iter().find(|file| file.file == document) {
            Some(file) if file.bytes == bytes => None,
            Some(_) => Some(format!("the landing of the seal {} put other words into it than the seal gives, so what was edited since cannot be told", self.seal)),
            None => Some(format!("the landing of the seal {} altered it, and the seal does not say so", self.seal)),
        }
    }
}

/// Finds the landing of a seal of `kept` among `passed`, the states of the project behind
/// `old`, the one that the change is over; `None` where no seal of it has landed, or none
/// whose landing stands.
///
/// **Cost.** Nothing where the change was never handed in; else a query for each landing, and
/// where one is the change's the reads of each of those states and of the seal.
///
/// # Errors
///
/// What fails of a read. The causes for which a move stops are the inner list.
pub(super) fn of(reader: &mut Reader<'_>, kept: &Kept, old: &Found, passed: &[Passed]) -> Result<Result<Option<Landing>, Vec<Cause>>, Refusal> {
    let Some(edition) = edition_of(reader, kept)? else { return Ok(Ok(None)) };
    let (mut causes, mut own, mut records, passed_count) = (Vec::new(), Vec::new(), BTreeSet::new(), passed.len());
    for (k, passed) in passed.iter().enumerate() {
        match &passed.said {
            Some(Ok(statement)) if matches!(statement.act, Some(Act::FirstImport | Act::Commit | Act::Reimport | Act::Undo | Act::ForwardWrite | Act::Import)) => continue,
            // Of the newest state that is told already, with what else its record says.
            Some(Err(_)) if k + 1 == passed_count => continue,
            Some(Err(fault)) => {
                causes.push(Cause::NotTold { state: passed.snapshot.clone(), why: format!("the statement of its record {fault}") });
                continue;
            }
            None => continue,
            Some(Ok(_)) => {}
        }
        // A later state can name the record of an earlier one: that one alone it made.
        own.extend(seal_of(reader, &edition, passed)?.filter(|(record, _)| records.insert(record.clone())).map(|(_, seal)| (k + 1, seal)));
    }
    if !causes.is_empty() {
        return Ok(Err(causes));
    }
    if own.is_empty() {
        return Ok(Ok(None));
    }
    let mut states = vec![old.clone()];
    for passed in passed {
        states.push(reader.at_address(&passed.snapshot)?);
    }
    let stands = match standing(&states, passed, &own) {
        Ok(stands) => stands,
        Err(k) => return Ok(Err(vec![Cause::NotTold { state: passed[k - 1].snapshot.clone(), why: "it took back what stood before it, and is none of the project's earlier states".to_string() }])),
    };
    let Some((k, seal)) = stands.last().cloned() else { return Ok(Ok(None)) };
    let not_told = |why: String| Ok(Err(vec![Cause::NotTold { state: states[k].acted.snapshot.clone(), why }]));
    if let Some((_, earlier)) = stands.iter().rev().nth(1) {
        return not_told(format!("an earlier seal of the change, {earlier}, has landed as well, and this build tells one landing at a time from what was edited since"));
    }
    let unread = |no: &NoSeal| match no {
        NoSeal::Unknown(fault) => format!("the seal that it landed, {seal}, does not read: {fault}"),
        NoSeal::NoVersion | NoSeal::NoSeal => format!("what it landed, {seal}, does not read as a seal"),
    };
    let files = match sealed::read(reader, &seal)? {
        Ok(read) => sealed::files(reader, &read)?,
        Err(no) => Err(no),
    };
    let sealed = match files {
        Ok(files) => files,
        Err(no) => return not_told(unread(&no)),
    };
    Ok(Ok(Some(Landing { before: states[k - 1].clone(), made: states[k].clone(), sealed, words: Words::of(&edition), seal })))
}

/// Reads which seal of the page `edition` the state `passed` landed, where it did one: the
/// record that says so, and the seal.
fn seal_of(reader: &mut Reader<'_>, edition: &str, passed: &Passed) -> Result<Option<(String, String)>, Refusal> {
    let Some(record) = reader.made(&passed.snapshot)?.record else { return Ok(None) };
    let owner = crate::tree::read::home_of(&passed.snapshot).and_then(account_of).unwrap_or_default();
    let first = format!("{record}.0.1.1");
    let links = reader.every_of(&owner, Asked { from: Some(&first), ty: &[T_SEALED_FOR], ..Asked::default() }, |_, value| {
        // One that was written later was no part of the landing.
        value.typed_exactly(T_SEALED_FOR) && value.at.is_some_and(|at| at <= passed.at)
    })?;
    Ok(links.iter().flat_map(|(_, value)| &value.to).find(|span| document_of(&span.start).as_deref() == Some(edition)).map(|seal| (record, seal.start.clone())))
}

/// Returns those of the landings `own`, each by its place in `states`, that the last of these
/// has still. The first of `states` was made by none of `passed`, and each other by the one
/// before its place.
///
/// # Errors
///
/// The place of an undo that gave none of the earlier states.
fn standing(states: &[Found], passed: &[Passed], own: &[(usize, String)]) -> Result<Vec<(usize, String)>, usize> {
    // Of each state the one that it is by what it holds.
    let mut is: Vec<usize> = Vec::with_capacity(states.len());
    for (k, state) in states.iter().enumerate() {
        let same = (0..k).rev().find(|earlier| states[*earlier].state.difference(&state.state).is_empty());
        let puts_back = k > 0 && matches!(&passed[k - 1].said, Some(Ok(statement)) if matches!(statement.act, Some(Act::Undo | Act::ForwardWrite)));
        if same.is_none() && puts_back && own.iter().any(|(at, _)| *at < k) {
            return Err(k);
        }
        is.push(same.map_or(k, |earlier| is[earlier]));
    }
    // The states that one leads back to: each was made over the one before it.
    let mut line = BTreeSet::new();
    let mut at = is.last().copied();
    while let Some(k) = at.filter(|k| line.insert(*k)) {
        at = k.checked_sub(1).map(|before| is[before]);
    }
    Ok(own.iter().filter(|(k, _)| line.contains(k)).cloned().collect())
}

/// Finds the words of the seal that the state at `state` landed, where that is one of the
/// change `kept`: by them a place that was left out of what was edited since is found again.
///
/// # Errors
///
/// What fails of a read.
pub(super) fn words_at(reader: &mut Reader<'_>, kept: &Kept, state: &Found) -> Result<Option<Words>, Refusal> {
    let Some(edition) = edition_of(reader, kept)? else { return Ok(None) };
    let (snapshot, Some(at)) = (state.acted.snapshot.clone(), state.state.at()) else { return Ok(None) };
    Ok(seal_of(reader, &edition, &Passed { snapshot, at, said: None })?.map(|_| Words::of(&edition)))
}

/// The words that the seals of a change published, by where they were typed.
pub(super) struct Words {
    edition: String,
    /// Of each private draft that was asked about, where its words stood and where they
    /// stand.
    read: RefCell<BTreeMap<String, Vec<(StoredIspan, StoredIspan)>>>,
}

impl Words {
    fn of(edition: &str) -> Words {
        Words { edition: edition.to_string(), read: RefCell::new(BTreeMap::new()) }
    }

    /// Returns `spans`, each word that is published and that `has` holds by its published
    /// address.
    ///
    /// **Cost.** A query for each document that the words were typed in, once.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub(super) fn became(&self, reader: &Reader<'_>, spans: &[StoredIspan], has: &[StoredIspan]) -> Result<Vec<StoredIspan>, Refusal> {
        let account = account_of(&self.edition);
        let public: BTreeSet<String> = has.iter().filter_map(StoredIspan::document).collect();
        let typed: BTreeSet<String> = spans.iter().filter_map(StoredIspan::document).filter(|document| !public.contains(document) && account_of(document) == account).collect();
        let mut pairs = Vec::new();
        for document in typed {
            if !self.read.borrow().contains_key(&document) {
                let read = records(reader, &document, Asked { to: Some(&self.edition), ..Asked::default() })?;
                self.read.borrow_mut().insert(document.clone(), read);
            }
            pairs.extend(self.read.borrow()[&document].iter().cloned());
        }
        Ok(renamed(spans, &pairs, has))
    }
}

/// Returns `spans` with each word by its second address in `pairs`, where it has one there
/// that `has` holds.
fn renamed(spans: &[StoredIspan], pairs: &[(StoredIspan, StoredIspan)], has: &[StoredIspan]) -> Vec<StoredIspan> {
    let mut held: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    for span in has {
        held.entry(&span.chain).or_default().push((span.first, span.reach()));
    }
    for stretches in held.values_mut() {
        stretches.sort_unstable();
        // None of them over another.
        let mut joined: Vec<(u64, u64)> = Vec::with_capacity(stretches.len());
        for (from, to) in stretches.drain(..) {
            match joined.last_mut().filter(|last| last.1 >= from) {
                Some(last) => last.1 = last.1.max(to),
                None => joined.push((from, to)),
            }
        }
        *stretches = joined;
    }
    let mut known: BTreeMap<(&str, u64), (u64, &str, u64)> = BTreeMap::new();
    for (from, to) in pairs {
        for (first, reach) in held.get(to.chain.as_str()).into_iter().flatten() {
            if let Some((lo, hi)) = to.overlap(&to.chain, *first, *reach) {
                known.insert((&from.chain, from.first + (lo - to.first)), (hi - lo, &to.chain, lo));
            }
        }
    }
    let mut out = Vec::new();
    for span in spans {
        let (chain, mut at) = (span.chain.as_str(), span.first);
        while at < span.reach() {
            let holds = known.range(..=(chain, at)).next_back().filter(|((own, first), (width, ..))| *own == chain && at < first + width);
            let (until, chain_of_it, first) = match holds {
                Some(((_, from), (width, to, first))) => (from + width, *to, first + (at - from)),
                None => (known.range((Bound::Excluded((chain, at)), Bound::Unbounded)).next().filter(|((own, _), _)| *own == chain).map_or(u64::MAX, |((_, from), _)| *from), chain, at),
            };
            let until = until.min(span.reach());
            puts(&mut out, StoredIspan { chain: chain_of_it.to_string(), first, width: until - at });
            at = until;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(chain: &str, first: u64, width: u64) -> StoredIspan {
        StoredIspan { chain: chain.to_string(), first, width }
    }

    /// A word takes its published address only where it was published and the landed text
    /// holds it; the words around keep theirs, and what goes on side by side is one stretch.
    #[test]
    fn a_word_that_landed_goes_by_its_published_address_and_no_other_does() {
        let pairs = [(span("s", 10, 5), span("p", 100, 5)), (span("s", 15, 5), span("p", 105, 5)), (span("s", 30, 4), span("p", 200, 4))];
        let all = [span("p", 104, 3), span("p", 100, 5), span("p", 106, 10)];
        assert_eq!(renamed(&[span("s", 8, 14)], &pairs, &all), [span("s", 8, 2), span("p", 100, 10), span("s", 20, 2)]);
        // Published, and not in what landed.
        assert_eq!(renamed(&[span("s", 30, 4), span("f", 1, 3)], &pairs, &all), [span("s", 30, 4), span("f", 1, 3)]);
        assert_eq!(renamed(&[span("s", 11, 3)], &pairs, &[span("p", 102, 1)]), [span("s", 11, 1), span("p", 102, 1), span("s", 13, 1)]);
        assert_eq!(renamed(&[], &pairs, &all), []);
    }
}
