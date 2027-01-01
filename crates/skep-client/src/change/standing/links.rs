//! The stored links that speak of a project's code as it is, and count on what a change
//! alters (CODE-ORGANIZATION-1198, CODE-ORGANIZATION-1199).
//!
//! A test of some code, a text that explains it and guidance that governs it are each tied to
//! it by a link. Where a change alters that code somebody has to say whether the link still
//! holds, and no seal of this build's speaks of one. So each that is found is named, and keeps
//! the change out.
//!
//! **How far a passage reaches:** each run of lines that the change alters, and the line on
//! either side of it, as they stand in the version beneath (TREE-RECORD-1156,
//! CODE-ORGANIZATION-1200). A link that names the whole file, by its document or by that
//! version, counts on every change of it.
//!
//! **Whose links count** (CODE-ORGANIZATION-1180 to CODE-ORGANIZATION-1183): those in a public
//! document of the person whose project it is or of an account beneath them that was given to
//! nobody else. A stranger's decides nothing. An end counts only while more than half of its
//! words stand in the file (CODE-ORGANIZATION-1189); whether its other end stands is not
//! looked at.
//!
//! **A kind that is not known** is named too (CODE-ORGANIZATION-1203): this build cannot tell
//! whether it would count.

use std::ops::Range;

use serde_json::Value;

use crate::address::account_of;
use crate::board::frames::{i_span, MAX_WIRE_LIST, T_CODE_LINK, T_CONCERNS, T_EXPLAINS, T_FIXES, T_FOUND_WHILE, T_GUIDES, T_JUDGMENT, T_TESTS};
use crate::board::{Board, LinkSpan, LinkValue};
use crate::change::rests::{Changed, Stretch};
use crate::change::whose::stands_beneath;
use crate::publication::StoredIspan;
use crate::tree::read::{Ends, Reader, Refusal};
use crate::tree::state::order;

/// A stored link that counts on what a change alters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountsOn {
    /// The link.
    pub link: String,
    /// What it says of the code.
    pub says: Says,
    /// The file that it counts on, by its path.
    pub path: String,
}

/// What a link on code says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Says {
    /// That a test checks it.
    Tests,
    /// That a text explains it.
    Explains,
    /// That guidance governs it.
    Guides,
    /// Something that this build does not know.
    NotKnown,
}

/// Returns what a link of this type says of code; `None` of one that does not say how the code
/// is: what a change did, what an issue is about and where it was found, and a judgment.
fn says(value: &LinkValue) -> Option<Says> {
    let kinds = [(T_TESTS, Says::Tests), (T_EXPLAINS, Says::Explains), (T_GUIDES, Says::Guides)];
    if let Some((_, says)) = kinds.into_iter().find(|(kind, _)| value.typed_exactly(kind)) {
        return Some(says);
    }
    let others = [T_FIXES, T_CONCERNS, T_FOUND_WHILE];
    (!others.iter().any(|kind| value.typed_exactly(kind)) && !value.typed_at_or_under(T_JUDGMENT)).then_some(Says::NotKnown)
}

/// Returns the places of `text`, from 0, at which the line that `at` stands in begins and the
/// next one does.
fn line_at(text: &[u8], at: usize) -> Range<usize> {
    let from = text[..at].iter().rposition(|byte| *byte == b'\n').map_or(0, |end| end + 1);
    let to = text[at..].iter().position(|byte| *byte == b'\n').map_or(text.len(), |end| at + end + 1);
    from..to
}

/// Returns what of the version beneath `file` the change alters, with the line on either side:
/// places from 0, side by side ones joined.
pub(crate) fn passages(file: &Changed) -> Vec<Range<usize>> {
    let (before, after) = (&file.before.bytes[..], &file.after.bytes[..]);
    let (mut runs, mut next, mut into, mut is_open): (Vec<Range<usize>>, usize, usize, bool) = (Vec::new(), 0, 0, false);
    let ends_a_line = |text: &[u8], at: usize| at == 0 || at >= text.len() || text[at - 1] == b'\n';
    let mut adds = |from: usize, to: usize, clean: bool| {
        // The line ahead of the first that is altered, and the one behind the last.
        let first = line_at(before, from).start;
        let lo = if first == 0 { 0 } else { line_at(before, first - 1).start };
        let last = if to == from || !ends_a_line(before, to) { to } else { to - 1 };
        let own = if clean && to == from { to } else { line_at(before, last.min(before.len())).end };
        let hi = if own >= before.len() { before.len() } else { line_at(before, own).end };
        match runs.last_mut() {
            Some(known) if lo <= known.end => known.end = known.end.max(hi),
            _ => runs.push(lo..hi),
        }
    };
    for part in &file.parts {
        match part {
            Stretch::Stays(place) => {
                let at = place.at as usize - 1;
                if is_open || at > next {
                    adds(next, at, ends_a_line(before, next) && ends_a_line(after, into));
                }
                (next, into, is_open) = (at + place.width as usize, into + place.width as usize, false);
            }
            Stretch::Moved { from, .. } => (into, is_open) = (into + from.width as usize, true),
            Stretch::New { words } => (into, is_open) = (into + words.iter().map(|run| run.width as usize).sum::<usize>(), true),
            Stretch::Quoted { words } => (into, is_open) = (into + words.width as usize, true),
        }
    }
    if is_open || next < before.len() {
        adds(next, before.len(), ends_a_line(before, next) && ends_a_line(after, into));
    }
    runs
}

/// Returns the addresses at the places `places`, from 0, of `stood`, run by run.
fn at_places(stood: &[StoredIspan], places: &[Range<usize>]) -> Vec<StoredIspan> {
    let (mut out, mut from) = (Vec::new(), 0u64);
    for run in stood {
        let to = from + run.width;
        for place in places {
            let (lo, hi) = (from.max(place.start as u64), to.min(place.end as u64));
            if lo < hi {
                out.push(StoredIspan { chain: run.chain.clone(), first: run.first + (lo - from), width: hi - lo });
            }
        }
        from = to;
    }
    out
}

/// Returns how many addresses `one` and `other` share.
fn shared(one: &StoredIspan, other: &StoredIspan) -> u64 {
    if one.chain != other.chain {
        return 0;
    }
    one.reach().min(other.reach()).saturating_sub(one.first.max(other.first))
}

/// Returns whether an end of a link counts on `file`, which alters the words at `altered`.
fn counts_on(end: &[LinkSpan], file: &Changed, altered: &[StoredIspan]) -> bool {
    if end.iter().any(|span| span.is_unit() && (span.start == file.file || span.start == file.version)) {
        return true;
    }
    let words: Vec<StoredIspan> = end.iter().filter_map(StoredIspan::of).collect();
    let within = |of: &[StoredIspan]| words.iter().map(|word| of.iter().map(|run| shared(word, run)).sum::<u64>()).sum::<u64>();
    // By the words that the file holds: an end leads from the words that say why too.
    let chains: Vec<&str> = file.stood.iter().flatten().map(|run| run.chain.as_str()).collect();
    let made_on: u64 = words.iter().filter(|word| chains.contains(&word.chain.as_str())).map(|word| word.width).sum();
    within(altered) > 0 && 2 * within(file.stood.as_deref().unwrap_or_default()) > made_on
}

/// Finds each stored link that counts on what `files` alter, in a project of `person`'s.
///
/// **Cost.** Two queries for each file, as a guest, and one `read_link` for what each finds of
/// the person's and of the accounts beneath them; and one `key_set` for each account between
/// the person and one beneath them that wrote such a link.
///
/// # Errors
///
/// What fails of a read.
pub(crate) fn counting(board: &Board, files: &[Changed], person: &str) -> Result<Vec<CountsOn>, Refusal> {
    // As a guest: a link in a private document counts nowhere.
    let guest = Reader::new(board, None);
    let mut found: Vec<CountsOn> = Vec::new();
    for file in files.iter().filter(|file| file.before != file.after) {
        let altered = at_places(file.stood.as_deref().unwrap_or_default(), &passages(file));
        let mut spans: Vec<Value> = altered.iter().map(|run| i_span(&format!("{}.{}", run.chain, run.first), run.width)).collect();
        spans.extend([i_span(&file.file, 1), i_span(&file.version, 1)]);
        for spans in spans.chunks(MAX_WIRE_LIST) {
            for end in [Ends::From, Ends::To] {
                for (link, value) in guest.links_over(person, end, spans, T_CODE_LINK, &file.file)? {
                    if found.iter().any(|known| known.link == link) {
                        continue;
                    }
                    let says = match &value {
                        Some(value) if value.retracted_at.is_some() || !counts_on(if end == Ends::From { &value.from } else { &value.to }, file, &altered) => None,
                        Some(value) => says(value),
                        // It is named and not served: that is no word that it does not count.
                        None => Some(Says::NotKnown),
                    };
                    let Some(says) = says else { continue };
                    let by = account_of(&link).unwrap_or_default();
                    if by == person || stands_beneath(board, &by, person, None).map_err(Refusal::Halt)? {
                        found.push(CountsOn { link, says, path: file.path.clone() });
                    }
                }
            }
        }
    }
    found.sort_by(|a, b| order(&a.link, &b.link));
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::sealed::says::Place;
    use crate::change::sealed::Side;

    fn run(first: u64, width: u64) -> StoredIspan {
        StoredIspan { chain: "1.0.1.0.65.0.1".to_string(), first, width }
    }

    fn changed(before: &str, after: &str, parts: Vec<Stretch>) -> Changed {
        let side = |text: &str| Side { bytes: text.as_bytes().to_vec(), executable: false };
        Changed { path: "a".to_string(), file: "1.0.1.0.65".to_string(), version: "1.0.1.0.65.1".to_string(), before: side(before), after: side(after), parts, stood: Some(vec![run(1, before.len() as u64)]) }
    }

    fn stays(at: u64, width: u64) -> Stretch {
        Stretch::Stays(Place { at, width })
    }

    fn new(width: u64) -> Stretch {
        Stretch::New { words: vec![StoredIspan { chain: "1.0.2.0.70.0.1".to_string(), first: 9, width }] }
    }

    /// A passage is the lines that are altered and one on either side, whether words come, go
    /// or stand elsewhere, and however much of a line is altered.
    #[test]
    #[allow(clippy::single_range_in_vec_init)]
    fn a_passage_has_the_altered_lines_and_one_on_either_side() {
        let text = "aa\nbb\ncc\ndd\nee\n";
        let of = |after: &str, parts| passages(&changed(text, after, parts));
        assert_eq!(of("aa\nbb\ncX\ndd\nee\n", vec![stays(1, 7), new(1), stays(9, 7)]), [3..12], "a letter of the third");
        assert_eq!(of("aa\nbb\ndd\nee\n", vec![stays(1, 6), stays(10, 6)]), [3..12], "the third goes");
        assert_eq!(of("aa\nbb\nX\ncc\ndd\nee\n", vec![stays(1, 6), new(2), stays(7, 9)]), [3..9], "a line comes ahead of the third");
        assert_eq!(of("X\naa\nbb\ncc\ndd\nee\n", vec![new(2), stays(1, 15)]), [0..3], "one at the start");
        assert_eq!(of("aa\nbb\ncc\ndd\nee\nX\n", vec![stays(1, 15), new(2)]), [12..15], "one at the end");
        assert_eq!(of("XX\n", vec![new(3)]), [0..15], "all of it");
        assert_eq!(of("aX\nbb\ncc\ndd\neX\n", vec![stays(1, 1), new(1), stays(3, 11), new(1), stays(15, 1)]), [0..6, 9..15], "two apart");
        assert_eq!(of("", vec![]), [0..15], "nothing is left");
        assert!(of(text, vec![stays(1, 15)]).is_empty());
    }

    /// An end counts where it meets what is altered and most of it stands still, and where it
    /// names the file or its version; by another version's address it does not.
    #[test]
    fn an_end_counts_by_the_words_that_stand() {
        let file = changed("aa\nbb\ncc\ndd\nee\n", "aa\nbb\ncX\ndd\nee\n", vec![stays(1, 7), new(1), stays(9, 7)]);
        let altered = at_places(file.stood.as_deref().unwrap(), &passages(&file));
        assert_eq!(altered, [run(4, 9)]);
        let span = |start: &str, width: u64| LinkSpan { start: start.to_string(), width: format!("{}{width}", "0.".repeat(start.split('.').count() - 1)) };
        let on = |spans: &[LinkSpan]| counts_on(spans, &file, &altered);
        assert!(on(&[span("1.0.1.0.65.0.1.5", 1)]) && on(&[span("1.0.1.0.65", 1)]) && on(&[span("1.0.1.0.65.1", 1)]));
        assert!(on(&[span("1.0.3.0.9.0.1.1", 400), span("1.0.1.0.65.0.1.5", 2)]), "beside the words that say why");
        assert!(!on(&[span("1.0.1.0.65.0.1.1", 3)]), "the first line is not altered");
        assert!(!on(&[span("1.0.1.0.65.0.1.12", 40)]), "most of its words are gone");
        assert!(!on(&[span("1.0.1.0.65.2", 1)]) && !on(&[]));
    }
}
