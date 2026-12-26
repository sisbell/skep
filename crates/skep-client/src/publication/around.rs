//! The words around each new stretch of a version, read for the check for
//! secrets.
//!
//! A secret typed over part of a text can go unseen in the new words alone, so
//! the check is handed what each of them will stand among: the whole line
//! (PUB-2843), and past it as much as a secret of more than one line reaches,
//! since a version is judged as it will stand together (PUB-2831). What stands
//! there is taken in the version's order and not the draft's: words that an
//! answer leaves out bring two others together. A publication's caller reads
//! them in the draft, as it stands at that moment.
//!
//! **How it is read.** From each new stretch outward, both ways: first
//! [`KEPT`] positions on each side of every one of them, all in one read, which
//! is wider than most lines and than every form of the list but one. A private
//! key is longer, so where what was read may end inside one, on either side,
//! the reading goes on for its opening line or its closing line, until
//! [`LONGEST`] positions were read there; and a line that did not end is read
//! whole, whatever its length. Each time more is read it is read at every such
//! place at once, so the requests follow how much is read, and not how many
//! places changed.
//!
//! **A passage the board withholds** from the reader is let stand, whatever its
//! width, on the line or past it, and the reading goes on past it. Only words
//! that no one may be refused stop the act where they are withheld: those the
//! caller knows to be public ([`Standing::public`]). Every other failure of a
//! read is the caller's fault, and never a text that ended.
//!
//! A publication and a merge read by it alike, each through a door of its own.

use std::collections::BTreeSet;
use std::ops::Range;

use skep_address::Address;

use super::Ispan;
use crate::leak_gate::kinds::{KEPT, LONGEST};
use crate::leak_gate::over_lines::{may_be_a_keys, EDGE};
use crate::leak_gate::Passage;

/// How much more is read each time, where a line or a key may go on.
const MORE: u64 = 4;

/// The most positions read from one place at a time.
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

/// One ispan of a version, as the words are read around it.
pub(crate) struct Standing<'v> {
    /// The ispan.
    pub(crate) ispan: &'v Ispan,
    /// Where it stands in the draft, where the draft holds it.
    pub(crate) at: Option<u64>,
    /// Its values, where its words are new.
    pub(crate) new: Option<&'v [Vec<u8>]>,
    /// Whether its words are known to be public already, so that a board which
    /// withholds them is not to be believed.
    pub(crate) public: bool,
}

/// Why the words around new ones were not read.
pub(crate) enum Unread {
    /// The board withholds words of this document, which are public.
    Withheld(Address),
    /// The answer is no value a position.
    Count,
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

/// Returns the version as passages for the check: its new words, what was read
/// around them, and the rest, which no one read.
///
/// `read` answers the value at each position of the parts asked, part after
/// part, and `None` at one the board withholds.
///
/// # Errors
///
/// `read`'s; `unread`'s where an answer is no value a position, and where the
/// board withholds words that are public.
pub(crate) fn passages<E>(version: &[Standing<'_>], unread: impl Fn(Unread) -> E, mut read: impl FnMut(&[Part]) -> Result<Vec<Option<Vec<u8>>>, E>) -> Result<Vec<Passage>, E> {
    let mut gaps = gaps(version);
    // Documents the board withholds: a part of one is let stand unasked.
    let mut withheld: BTreeSet<Address> = BTreeSet::new();
    let mut ahead = KEPT as u64;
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
                let Standing { ispan: Ispan { origin, .. }, public, .. } = &version[part.ispan];
                let held = if stands {
                    Held::Withheld
                } else {
                    let got: Vec<Option<Vec<u8>>> = values.by_ref().take(part.width as usize).collect();
                    let readable = got.iter().filter(|value| value.is_some()).count() as u64;
                    match readable {
                        some if *public && got.len() as u64 == part.width && some < part.width => return Err(unread(Unread::Withheld(origin.clone()))),
                        0 if got.len() as u64 == part.width => {
                            withheld.insert(origin.clone());
                            Held::Withheld
                        }
                        all if all == part.width => Held::Words(got.into_iter().flatten().collect()),
                        _ => return Err(unread(Unread::Count)),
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

    /// Ends the reading from one side where its line ended and no key may go on
    /// past it, and from both where nothing is left between them.
    fn settle(&mut self, version: &[Standing<'_>], forward: bool) {
        if forward {
            self.after_open &= self.after.iter().all(|read| read.first_break().is_none()) || ends_in_a_key(&self.after, forward);
        } else {
            self.before_open &= self.before.iter().all(|read| read.last_break().is_none()) || ends_in_a_key(&self.before, forward);
        }
        if self.ispans.clone().all(|ispan| self.free(version, &[], ispan).is_empty()) {
            self.after_open = false;
            self.before_open = false;
        }
    }
}

/// Returns whether what was read from one side, away from the new words, may
/// end inside a private key that is no longer than one is followed.
fn ends_in_a_key(reads: &[Read], forward: bool) -> bool {
    // The text at the far end, from there back.
    let mut edge: Vec<u8> = Vec::new();
    for read in reads.iter().rev() {
        let Held::Words(values) = &read.held else { break };
        let byte = |value: &Vec<u8>| if let [byte] = value.as_slice() { Some(*byte) } else { None };
        let (held, left) = (edge.len(), EDGE - edge.len());
        if forward {
            edge.extend(values.iter().rev().map_while(byte).take(left));
        } else {
            edge.extend(values.iter().map_while(byte).take(left));
        }
        if edge.len() - held < values.len() {
            break;
        }
    }
    reads.iter().map(|read| read.part.width).sum::<u64>() < LONGEST as u64 && may_be_a_keys(&edge)
}

/// Returns the version's passages, each part of the old words that was read
/// among them.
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
        let mut reads = self.after.iter().chain(self.before.iter().rev()).peekable();
        for index in self.ispans.clone() {
            let ispan = version[index].ispan;
            let part = |from: u64, upto: u64| Ispan::new(ispan.origin.clone(), ispan.i_start + from, upto - from);
            let mut upto = 0;
            while let Some(read) = reads.next_if(|read| read.part.ispan == index) {
                let (from, end) = (read.part.from, read.part.from + read.part.width);
                if upto < from {
                    passages.push(Passage::apart(part(upto, from)));
                }
                passages.push(match &read.held {
                    Held::Words(values) => Passage::beside(part(from, end), version[index].at.map(|at| at + from), values),
                    Held::Withheld => Passage::withheld(part(from, end)),
                });
                upto = end;
            }
            if upto < ispan.width {
                passages.push(Passage::apart(part(upto, ispan.width)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board::frames::MAX_DELIVERY_ITEMS;
    use crate::leak_gate::{look, Matter, OwnSecrets};

    fn doc(text: &str) -> Address {
        crate::address::parse_address(text).expect("an address")
    }

    /// Reads around a new word at each of `places` in `page`, which lies in
    /// ispans of `piece` positions between them, and returns how many positions
    /// each read asked, and the passages.
    fn read_around(page: &[u8], places: &[usize], piece: usize) -> (Vec<u64>, Vec<Passage>) {
        let (old, draft) = (doc("1.1.0.1.0.2"), doc("1.1.0.1.0.3"));
        let mut ispans: Vec<(Ispan, bool)> = Vec::new();
        let mut from = 0;
        for (n, upto) in places.iter().copied().chain([page.len()]).enumerate() {
            for start in (from..upto).step_by(piece) {
                ispans.push((Ispan::new(old.clone(), start as u64 + 1, (upto - start).min(piece) as u64), false));
            }
            if n < places.len() {
                ispans.push((Ispan::new(draft.clone(), n as u64 + 1, 1), true));
            }
            from = upto;
        }
        let word = [b"w".to_vec()];
        let version: Vec<Standing<'_>> = ispans.iter().map(|(ispan, new)| Standing { ispan, at: None, new: new.then_some(&word[..]), public: true }).collect();
        let mut asked = Vec::new();
        let passages = passages(&version, |_| "unread", |parts| {
            asked.push(parts.iter().map(|part| part.width).sum());
            let values = parts.iter().flat_map(|part| {
                let from = (ispans[part.ispan].0.i_start - 1 + part.from) as usize;
                page[from..from + part.width as usize].iter().map(|byte| Some(vec![*byte]))
            });
            Ok(values.collect())
        });
        (asked, passages.expect("read"))
    }

    fn frames(asked: &[u64]) -> u64 {
        asked.iter().map(|positions| positions.div_ceil(MAX_DELIVERY_ITEMS)).sum()
    }

    /// Two million characters of prose, and ten or a thousand places in them,
    /// in long ispans or in short ones: each place costs its two sides and no
    /// more, all in one reading.
    #[test]
    fn what_is_read_is_bounded_and_its_requests_are_few() {
        let page = b"a line of twenty ch\n".repeat(100_000);
        for (places, piece, most) in [(10, 1 << 20, 1), (10, 7, 1), (100, 1 << 20, 7), (1_000, 1 << 20, 16)] {
            let at: Vec<usize> = (0..places).map(|n| (n * 2 + 1) * page.len() / (places * 2)).collect();
            let (asked, _) = read_around(&page, &at, piece);
            assert_eq!(asked.len(), 1, "{places} places in ispans of {piece}");
            assert!(asked[0] <= places as u64 * 2 * KEPT as u64, "{places} places: {asked:?}");
            assert!(frames(&asked) <= most, "{places} places: {asked:?}");
        }
    }

    /// Text that looks like a key's body without an end is followed for as long
    /// as a key is, both ways, and is then let go; a table of digests is not.
    #[test]
    fn a_body_with_no_edges_is_followed_so_far_and_no_further() {
        let page = |word: &[u8]| [word; 8].concat().iter().copied().chain(*b"\n").collect::<Vec<u8>>().repeat(10_000);
        for piece in [7, 1 << 20] {
            let body = page(b"Q7kd2xW9");
            let (asked, _) = read_around(&body, &[body.len() / 2], piece);
            assert_eq!(asked, [1, MORE, MORE * MORE].map(|more| 2 * KEPT as u64 * more), "in ispans of {piece}");
            let digests = page(b"7d29b46e");
            let (asked, _) = read_around(&digests, &[digests.len() / 2], piece);
            assert_eq!(asked, [2 * KEPT as u64], "in ispans of {piece}");
        }
    }

    /// The passages fill every ispan, whatever was read of it, so that the
    /// check can compare them with the version; and the ones near a new word
    /// hold their text.
    #[test]
    fn the_passages_fill_the_version_and_hold_what_was_read() {
        let page = b"a line of twenty ch\n".repeat(3_000);
        for piece in [1_000, 1 << 20] {
            let (_, passages) = read_around(&page, &[30_000], piece);
            let own = OwnSecrets::none();
            let (draft, token) = (doc("1.1.0.1.0.3"), crate::Token::parse(&"0".repeat(32)).expect("a token"));
            let answer = look(Matter::of_version(&draft, passages, &own, &token)).expect("no secret in it");
            let mut version: Vec<Ispan> = (0..30_000usize).step_by(piece).map(|start| Ispan::new(doc("1.1.0.1.0.2"), start as u64 + 1, piece.min(30_000 - start) as u64)).collect();
            version.push(Ispan::new(draft.clone(), 1, 1));
            version.extend((30_000..60_000usize).step_by(piece).map(|start| Ispan::new(doc("1.1.0.1.0.2"), start as u64 + 1, piece.min(60_000 - start) as u64)));
            let sent = crate::publication::Piece::Values(vec![b"w".to_vec()]);
            let new = version.iter().find(|ispan| ispan.origin == draft).expect("the new word").clone();
            assert!(answer.over_version(&version, None, [(&new, &sent)]).is_ok(), "in ispans of {piece}");
        }
    }
}
