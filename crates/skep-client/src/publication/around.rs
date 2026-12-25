//! The line around each new stretch of a version, read for the check for
//! secrets.
//!
//! A secret typed over part of a line can go unseen in the new words alone, so
//! the check is handed the whole line each of them will stand on (PUB-2843).
//! What stands there is what the version will hold, in its order, and not what
//! the draft holds: words that an answer leaves out bring two others together
//! on one line.
//!
//! **How it is read.** From each new stretch outward, both ways, until a line
//! break: first a little on each side of every one of them, all in one read,
//! and then more and more of the lines that did not end, so that a page's
//! lines cost one read and a line of any length is read whole. Of what was
//! read, the words past a line's end are let go.
//!
//! **A passage the board withholds** from the reader is let stand, whatever its
//! width, and the line goes on past it. Every other failure of a read is the
//! caller's fault, and never a line that ended.
//!
//! A publication and a merge read by it alike, each through a door of its own.

use std::collections::BTreeSet;
use std::ops::Range;

use skep_address::Address;

use super::Ispan;
use crate::leak_gate::Passage;

/// How many positions are read first on each side of a new stretch.
///
/// Wider than most lines of a page or of code, and a small part of what one
/// read may hold.
const FIRST: u64 = 512;

/// How much more is read each time, on a line that did not end.
const MORE: u64 = 4;

/// The most positions read of one line at a time.
const MOST: u64 = 1 << 17;

/// A part of one ispan of a version, for a reader to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Part {
    /// The ispan's index in the version.
    pub(crate) ispan: usize,
    /// The part's first position in the ispan, from 0.
    pub(crate) from: u64,
    /// How many positions it holds.
    pub(crate) width: u64,
}

/// One ispan of a version, as the lines are read around it.
pub(crate) struct Standing<'v> {
    /// The ispan.
    pub(crate) ispan: &'v Ispan,
    /// Where it stands in the draft, where the draft holds it.
    pub(crate) at: Option<u64>,
    /// Its values, where its words are new.
    pub(crate) new: Option<&'v [Vec<u8>]>,
}

/// What a part turned out to hold.
enum Held {
    Words(Vec<Vec<u8>>),
    Withheld,
}

/// A part read, or let stand.
struct Read {
    part: Part,
    held: Held,
}

impl Read {
    /// Returns where the first line break of it stands.
    fn first_break(&self) -> Option<u64> {
        let Held::Words(values) = &self.held else { return None };
        values.iter().position(|value| value == b"\n").map(|at| at as u64)
    }

    /// Returns where the last line break of it stands.
    fn last_break(&self) -> Option<u64> {
        let Held::Words(values) = &self.held else { return None };
        values.iter().rposition(|value| value == b"\n").map(|at| at as u64)
    }
}

/// The old words between two new stretches, or before the first or after the
/// last of them.
struct Gap {
    ispans: Range<usize>,
    /// What was read from its start on, where a new stretch stands before it.
    after: Vec<Read>,
    after_open: bool,
    /// What was read from its end back, the last part first, where a new
    /// stretch stands after it.
    before: Vec<Read>,
    before_open: bool,
}

/// Returns the version as passages for the check: its new words, the lines
/// they stand on, and the rest, which no one read.
///
/// `read` answers the value at each position of the parts asked, part after
/// part, and `None` at one the board withholds.
///
/// # Errors
///
/// `read`'s; `unread` where an answer is no value a position.
pub(crate) fn passages<E>(version: &[Standing<'_>], unread: impl Fn() -> E, mut read: impl FnMut(&[Part]) -> Result<Vec<Option<Vec<u8>>>, E>) -> Result<Vec<Passage>, E> {
    let mut gaps = gaps(version);
    // Documents the board withholds: a part of one is let stand unasked.
    let mut withheld: BTreeSet<Address> = BTreeSet::new();
    let mut ahead = FIRST;
    while gaps.iter().any(|gap| gap.after_open || gap.before_open) {
        let mut asked: Vec<Part> = Vec::new();
        let mut taken: Vec<(usize, bool, Vec<Part>, Vec<bool>)> = Vec::new();
        for (n, gap) in gaps.iter().enumerate() {
            for (open, forward) in [(gap.after_open, true), (gap.before_open, false)] {
                if open {
                    let own = taken.last().filter(|(of, ..)| *of == n).map(|(_, _, parts, _)| parts.as_slice()).unwrap_or_default();
                    let parts = gap.next(version, own, forward, ahead, &withheld);
                    let stand: Vec<bool> = parts.iter().map(|part| withheld.contains(&version[part.ispan].ispan.origin)).collect();
                    asked.extend(parts.iter().zip(&stand).filter(|(_, stands)| !**stands).map(|(part, _)| part));
                    taken.push((n, forward, parts, stand));
                }
            }
        }
        let mut values = if asked.is_empty() { Vec::new() } else { read(&asked)? }.into_iter();
        for (n, forward, parts, stand) in taken {
            for (part, stands) in parts.into_iter().zip(stand) {
                let origin = &version[part.ispan].ispan.origin;
                let held = if stands {
                    Held::Withheld
                } else {
                    let got: Vec<Option<Vec<u8>>> = values.by_ref().take(part.width as usize).collect();
                    let readable = got.iter().filter(|value| value.is_some()).count() as u64;
                    match readable {
                        0 if got.len() as u64 == part.width => {
                            withheld.insert(origin.clone());
                            Held::Withheld
                        }
                        all if all == part.width => Held::Words(got.into_iter().flatten().collect()),
                        _ => return Err(unread()),
                    }
                };
                gaps[n].take(Read { part, held }, forward);
            }
            gaps[n].settle(version, forward);
        }
        ahead = (ahead * MORE).min(MOST);
    }
    Ok(laid_out(version, &gaps))
}

/// Returns the stretches of old words of `version` that stand beside new ones.
fn gaps(version: &[Standing<'_>]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    let mut from = 0;
    for upto in 0..=version.len() {
        if version.get(upto).is_none_or(|standing| standing.new.is_some()) {
            if from < upto {
                gaps.push(Gap { ispans: from..upto, after: Vec::new(), after_open: from > 0, before: Vec::new(), before_open: upto < version.len() });
            }
            from = upto + 1;
        }
    }
    gaps
}

impl Gap {
    /// Returns the next parts to read of the gap, from its start on or from its
    /// end back: `ahead` positions of it, or all that is left. `own` are parts
    /// of it taken from the other side in the same read.
    fn next(&self, version: &[Standing<'_>], own: &[Part], forward: bool, ahead: u64, withheld: &BTreeSet<Address>) -> Vec<Part> {
        let (mut parts, mut left) = (Vec::new(), ahead);
        let ispans: Vec<usize> = if forward { self.ispans.clone().collect() } else { self.ispans.clone().rev().collect() };
        for ispan in ispans {
            let free = self.free(version, own, ispan);
            if free.is_empty() {
                continue;
            }
            // A withheld one is let stand whole, and costs no read.
            let width = if withheld.contains(&version[ispan].ispan.origin) { free.end - free.start } else { left.min(free.end - free.start) };
            let from = if forward { free.start } else { free.end - width };
            parts.push(Part { ispan, from, width });
            left = left.saturating_sub(width);
            if left == 0 {
                break;
            }
        }
        parts
    }

    /// Returns the positions of `ispan` that nothing read yet.
    fn free(&self, version: &[Standing<'_>], own: &[Part], ispan: usize) -> Range<u64> {
        let after = self.after.iter().map(|read| read.part).chain(own.iter().copied()).filter(|part| part.ispan == ispan);
        let start = after.map(|part| part.from + part.width).max().unwrap_or(0);
        let before = self.before.iter().map(|read| read.part).filter(|part| part.ispan == ispan);
        let end = before.map(|part| part.from).min().unwrap_or(version[ispan].ispan.width);
        start..end.max(start)
    }

    fn take(&mut self, read: Read, forward: bool) {
        if forward { &mut self.after } else { &mut self.before }.push(read);
    }

    /// Ends the reading from one side where its line ended, and from both where
    /// nothing is left between them.
    fn settle(&mut self, version: &[Standing<'_>], forward: bool) {
        if forward {
            self.after_open &= self.after.iter().all(|read| read.first_break().is_none());
        } else {
            self.before_open &= self.before.iter().all(|read| read.last_break().is_none());
        }
        if self.ispans.clone().all(|ispan| self.free(version, &[], ispan).is_empty()) {
            self.after_open = false;
            self.before_open = false;
        }
    }
}

/// Returns the version's passages, old words kept where they stand on a line of
/// new ones.
fn laid_out(version: &[Standing<'_>], gaps: &[Gap]) -> Vec<Passage> {
    let mut passages = Vec::new();
    let mut gaps = gaps.iter().peekable();
    let mut index = 0;
    while let Some(standing) = version.get(index) {
        if let Some(values) = standing.new {
            passages.push(Passage::new_words(standing.ispan.clone(), standing.at, values));
            index += 1;
            continue;
        }
        let gap = gaps.next().expect("old words lie in a gap");
        gap.lay_out(version, &mut passages);
        index = gap.ispans.end;
    }
    passages
}

impl Gap {
    fn lay_out(&self, version: &[Standing<'_>], passages: &mut Vec<Passage>) {
        let whole = self.ispans.clone().all(|ispan| self.free(version, &[], ispan).is_empty());
        let reads: Vec<&Read> = self.after.iter().chain(self.before.iter().rev()).collect();
        // How much of each read lies on the line of the new words before the
        // gap, from its start, and on that of the ones after it, to its end.
        // The one line goes on into what was read from the other side only
        // where nothing between them is left unread.
        let (new_before, new_after) = (self.ispans.start > 0, self.ispans.end < version.len());
        let (mut heads, mut tails) = (vec![0; reads.len()], vec![0; reads.len()]);
        let mut on = new_before;
        for (n, read) in reads.iter().enumerate() {
            on &= whole || n < self.after.len();
            if on {
                heads[n] = read.first_break().map_or(read.part.width, |at| at + 1);
                on = read.first_break().is_none();
            }
        }
        let mut on = new_after;
        for (n, read) in reads.iter().enumerate().rev() {
            on &= whole || n >= self.after.len();
            if on {
                tails[n] = read.last_break().map_or(read.part.width, |at| read.part.width - at);
                on = read.last_break().is_none();
            }
        }
        let mut n = 0;
        for index in self.ispans.clone() {
            let ispan = version[index].ispan;
            let part = |from: u64, upto: u64| Ispan::new(ispan.origin.clone(), ispan.i_start + from, upto - from);
            let mut upto = 0;
            let apart = |upto: &mut u64, to: u64, passages: &mut Vec<Passage>| {
                if *upto < to {
                    passages.push(Passage::apart(part(*upto, to)));
                }
                *upto = to;
            };
            while let Some(read) = reads.get(n).filter(|read| read.part.ispan == index) {
                let (from, width) = (read.part.from, read.part.width);
                // The head and the tail of it that are kept, and what is
                // between them.
                let head = heads[n];
                let tail = (width - tails[n]).max(head);
                for (kept, end) in [(0, head), (tail, width)] {
                    if kept < end {
                        apart(&mut upto, from + kept, passages);
                        let ispan = part(from + kept, from + end);
                        passages.push(match &read.held {
                            Held::Words(values) => Passage::beside(ispan, version[index].at.map(|at| at + from + kept), &values[kept as usize..end as usize]),
                            Held::Withheld => Passage::withheld(ispan),
                        });
                        upto = from + end;
                    }
                }
                n += 1;
            }
            apart(&mut upto, ispan.width, passages);
        }
    }
}
