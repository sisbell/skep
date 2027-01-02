//! A sealed change, held to its signatures: its page, the words that it takes in and moves,
//! and each file as it was and as it would be (CHANGE-SETS-1289).
//!
//! The seal is put together of what its signature covers and of no other read
//! ([`sealed::of_signed`]), and the words that it quotes of what the publications cover in
//! which they first went out. So the digest that an accept is held to, and the files that
//! would land, are made of what was verified. Where the seal does not read signed its page
//! is read as anybody reads it: the change is then told of, and no yes to it is given.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::reading::{landing, part_of, publication, Out, Reading, Sought};
use super::thing::{Amiss, Side, Thing, What};
use crate::address::document_of;
use crate::board::Image;
use crate::change::sealed::says::{File, Moved, Part, Place};
use crate::change::sealed::{self, published, NoSeal, OfAnEdit, Sealed, Side as Bytes};
use crate::publication::StoredIspan;
use crate::tree::read::{Found, Reader, Refusal};
use crate::verify::word::{FirstWentOut, Publication, Word};

/// Why no digest was made of a seal. Then no yes to it counts.
#[derive(Debug, Clone, PartialEq)]
pub enum NoDigest {
    /// What stands there is no seal, or one of which this build does not know all.
    NoSeal(NoSeal),
    /// Something that it is made over was not read: what, as a clause.
    NotRead(String),
}

/// What a stretch of a changed file is made of, with the address of each of its words that
/// a landing has to place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stretch {
    /// Words of the version beneath that stay in their order: nobody has to place them.
    Stays(Place),
    /// Words of the version beneath that stand elsewhere now, by their place there.
    Moved {
        /// Where they stood.
        from: Place,
        /// Their addresses.
        words: Vec<StoredIspan>,
    },
    /// Words of the change's own page.
    New {
        /// Their addresses.
        words: Vec<StoredIspan>,
    },
    /// Words that another document published.
    Quoted {
        /// Their addresses.
        words: StoredIspan,
    },
}

/// A file that the change touches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    /// Its path, from the project's root.
    pub path: String,
    /// Its own document.
    pub file: String,
    /// The version that the state holds.
    pub version: String,
    /// As it was: nobody looked whether these bytes read signed.
    pub before: Bytes,
    /// As the change would make it.
    pub after: Bytes,
    /// What that is made of.
    pub parts: Vec<Stretch>,
    /// The address of each word of that version, run by run in their order, as the board
    /// serves them; `None` where it does not.
    pub stood: Option<Vec<StoredIspan>>,
}

/// What was read of a seal.
pub(in crate::change) struct Page {
    /// The seal itself.
    pub(super) seal: Thing,
    /// What else of the change was judged.
    pub(super) things: Vec<Thing>,
    /// The seal, put together; or why it is none.
    pub(super) sealed: Result<Sealed, NoSeal>,
    places: Image,
    /// The same, each run with the place of its first.
    runs: Vec<(u64, StoredIspan)>,
    /// The words of each stretch that it takes in of another document.
    taken: BTreeMap<(String, u64, u64), Out>,
}

impl fmt::Display for NoDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoDigest::NoSeal(NoSeal::NoVersion) => f.write_str("no version of a public document stands there"),
            NoDigest::NoSeal(NoSeal::NoSeal) => f.write_str("it does not say that it is a seal"),
            NoDigest::NoSeal(no) => write!(f, "{no}"),
            NoDigest::NotRead(what) => f.write_str(what),
        }
    }
}

fn key(span: &StoredIspan) -> (String, u64, u64) {
    (span.chain.clone(), span.first, span.width)
}

/// Returns the bytes of words that are a byte each.
fn bytes(words: &[Vec<u8>]) -> Option<Vec<u8>> {
    words.iter().map(|word| if let [byte] = word[..] { Some(byte) } else { None }).collect()
}

/// What of a read is told, and what ends the answer.
fn told<T>(read: Result<T, Refusal>) -> Result<Result<T, NoDigest>, Refusal> {
    match read {
        Ok(read) => Ok(Ok(read)),
        Err(refusal) if refusal.is_of_the_read() => Err(refusal),
        Err(refusal) => Ok(Err(NoDigest::NotRead(refusal.to_string()))),
    }
}

impl Page {
    /// Returns where the words stand that its files take in and that it did not write: those
    /// that the statement names by their addresses, and those that its page quotes.
    pub(super) fn takes_in(&self) -> Vec<StoredIspan> {
        let Ok(sealed) = &self.sealed else { return Vec::new() };
        let of = |part: &Part| match part {
            Part::Kept(_) => Vec::new(),
            Part::New(place) | Part::Imported(place) => clipped(&self.runs, *place),
            Part::Public { .. } => published(part).into_iter().collect(),
        };
        sealed.says.files.iter().flat_map(File::parts).flat_map(of).filter(|span| span.document().as_ref() != Some(&sealed.edition)).collect()
    }
}

impl Reading<'_> {
    /// Reads the seal at `seal`, a change's of the account `maker`, with the words that it
    /// takes in.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub(super) fn page(&mut self, finds: &Reader<'_>, seal: &str, maker: &str) -> Result<Page, Refusal> {
        let (mut thing, word) = self.thing(Side::Change, What::Seal, seal, maker, true).map_err(Refusal::Halt)?;
        let (mut things, mut taken, mut met) = (Vec::new(), BTreeMap::new(), BTreeSet::new());
        let (sealed, places) = match publication(&word) {
            Some(covers) => {
                let quoted = self.quoted_in(covers, &mut things, &mut met)?;
                let hold = things.iter().all(Thing::holds);
                if let super::thing::Reads::Signed { beside, .. } = &mut thing.reads {
                    beside.quoted = beside.quoted.map(|_| if hold { FirstWentOut::Signed } else { FirstWentOut::NotAllSigned });
                }
                match sealed::of_signed(seal, covers, &mut |span| quoted.get(&key(span)).and_then(|out| out.words.clone())) {
                    Ok((sealed, places)) => (Ok(sealed), places),
                    Err(no) => (Err(no), Image::default()),
                }
            }
            None => {
                // A landing makes versions too, and a change is never handed in by one. What
                // stands there is read as anybody reads it, so it gets no yes.
                if landing(&word).is_some() {
                    thing.amiss.get_or_insert_with(|| Amiss::Another("a landing made it, and no change is handed in by one".to_string()));
                }
                self.unsigned(finds, seal)?
            }
        };
        if let Ok(sealed) = &sealed {
            for span in sealed.says.files.iter().flat_map(File::parts).filter_map(published) {
                if let Entry::Vacant(free) = taken.entry(key(&span)) {
                    free.insert(self.words_taken(&span, &mut things, &mut met)?);
                }
            }
        }
        let runs = placed(places.ispans().iter().map(|run| StoredIspan { chain: run.prefix.clone(), first: run.first, width: run.width }));
        Ok(Page { seal: thing, things, sealed, places, runs, taken })
    }

    /// Reads a page that is not signed as anybody reads one.
    fn unsigned(&mut self, finds: &Reader<'_>, seal: &str) -> Result<(Result<Sealed, NoSeal>, Image), Refusal> {
        let not_read = |refusal: Refusal| NoSeal::Unknown(sealed::says::Fault::Unknown { met: refusal.to_string(), by: None });
        let sealed = match sealed::read(finds, seal) {
            Ok(Ok(sealed)) => sealed,
            Ok(Err(no)) => return Ok((Err(no), Image::default())),
            Err(refusal) if refusal.is_of_the_read() => return Err(refusal),
            Err(refusal) => return Ok((Err(not_read(refusal)), Image::default())),
        };
        match sealed::places(finds, &sealed) {
            Ok(Ok(places)) => Ok((Ok(sealed), places)),
            Ok(Err(no)) => Ok((Err(no), Image::default())),
            Err(refusal) if refusal.is_of_the_read() => Err(refusal),
            Err(refusal) => Ok((Err(not_read(refusal)), Image::default())),
        }
    }

    /// Finds the words that a page quotes, as its title can.
    fn quoted_in(&mut self, covers: &Publication, things: &mut Vec<Thing>, met: &mut BTreeSet<(What, String)>) -> Result<BTreeMap<(String, u64, u64), Out>, Refusal> {
        let mut quoted = BTreeMap::new();
        for place in &covers.places {
            let crate::verify::word::Place::Quoted { from, width, .. } = place else { continue };
            let Some((chain, first)) = from.rsplit_once('.').and_then(|(chain, first)| Some((chain.to_string(), first.parse().ok()?))) else { continue };
            let span = StoredIspan { chain, first, width: *width };
            let out = self.words_taken(&span, things, met)?;
            quoted.insert(key(&span), out);
        }
        Ok(quoted)
    }

    fn words_taken(&mut self, span: &StoredIspan, things: &mut Vec<Thing>, met: &mut BTreeSet<(What, String)>) -> Result<Out, Refusal> {
        let sought = Sought { side: Side::Change, what: What::WordsBroughtIn, before: What::BeforeTheWords, of: None };
        let mut out = self.first_out(sought, span).map_err(Refusal::Halt)?;
        add(things, met, std::mem::take(&mut out.things));
        Ok(out)
    }

    /// Returns the versions that brought in the words which the change takes in and did not
    /// write, each once.
    pub(super) fn takes_from(&mut self, page: &Page) -> Result<BTreeSet<String>, Refusal> {
        let (mut by, mut things, mut met) = (BTreeSet::new(), Vec::new(), BTreeSet::new());
        for span in page.takes_in() {
            by.extend(self.words_taken(&span, &mut things, &mut met)?.by);
        }
        Ok(by)
    }

    /// Lays what was read of a seal over `found`, the state that it names: each file that it
    /// changes, and the digest of all that was read.
    ///
    /// # Errors
    ///
    /// The inner one is why there is no digest; the outer one a read that failed.
    pub(super) fn laid(&mut self, finds: &Reader<'_>, page: &Page, found: &Found) -> Result<Result<(Vec<Changed>, String), NoDigest>, Refusal> {
        let sealed = match &page.sealed {
            Ok(sealed) => sealed,
            Err(no) => return Ok(Err(NoDigest::NoSeal(no.clone()))),
        };
        // No landing of this build takes one in, so no yes to such a change counts here.
        let paths = sealed.says.paths();
        if !paths.is_empty() {
            return Ok(Err(NoDigest::NotRead(format!("{}, and this build of skep cannot take that in yet", paths.said()))));
        }
        let files = told(sealed::laid(finds, sealed, found, &mut |finds, spans| {
            let words = |span: &StoredIspan| page.taken.get(&key(span)).and_then(|out| out.words.as_deref()).map(<[_]>::concat);
            // Words whose publication is not signed are told as they are served: the thing
            // that does not hold stands beside them.
            spans.iter().map(|span| words(span).map_or_else(|| Ok(finds.words(&sealed.version, 0, &[std::slice::from_ref(span)])?.pop().unwrap_or_default()), Ok)).collect()
        }))?;
        let files = match files {
            Err(no) => return Ok(Err(no)),
            Ok(Err(no)) => return Ok(Err(NoDigest::NoSeal(no))),
            Ok(Ok(files)) => files,
        };
        let look = match sealed::digested(sealed, found, page.places.clone(), files) {
            Ok(look) => look,
            Err(no) => return Ok(Err(NoDigest::NoSeal(no))),
        };
        let changed = look.edits(sealed).map(|OfAnEdit { says: file, before, after }| {
            let moved = moved(&file.parts, &file.lines.moves, &before.bytes);
            let parts = file.parts.iter().zip(moved).map(|(part, is_moved)| match part {
                Part::Kept(from) if is_moved => Stretch::Moved { from: *from, words: Vec::new() },
                Part::Kept(from) => Stretch::Stays(*from),
                Part::New(place) | Part::Imported(place) => Stretch::New { words: clipped(&page.runs, *place) },
                Part::Public { .. } => Stretch::Quoted { words: published(part).unwrap_or(StoredIspan { chain: String::new(), first: 0, width: 0 }) },
            });
            Changed { path: file.path.clone(), file: file.file.clone(), version: file.version.clone(), before: before.clone(), after: after.clone(), parts: parts.collect(), stood: None }
        });
        Ok(Ok((changed.collect(), look.digest.clone())))
    }

    /// Finds the address of each word of the version beneath a changed file; and of each that
    /// the change moves, holds the publication in which it first went out to the word that the
    /// version has there.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub(super) fn moved_words(&mut self, file: &mut Changed, things: &mut Vec<Thing>) -> Result<(), Refusal> {
        let of = crate::address::account_of(&file.version).unwrap_or_default();
        let page = match file.before.bytes.len() as u64 {
            0 => Ok(Vec::new()),
            count => self.acts.addresses_of(&file.version, Some(count)).map_err(Refusal::Halt)?,
        };
        file.stood = page.as_ref().ok().cloned();
        if !file.parts.iter().any(|part| matches!(part, Stretch::Moved { .. })) {
            return Ok(());
        }
        let page = match page {
            Ok(page) => placed(page),
            Err(limit) => {
                things.push(Self::limited(Side::Change, What::WordsMoved, &file.version, &of, limit));
                return Ok(());
            }
        };
        let mut met = BTreeSet::new();
        for part in &mut file.parts {
            let Stretch::Moved { from, words } = part else { continue };
            *words = clipped(&page, *from);
            let mut at = from.at as usize - 1;
            for span in words.iter() {
                let sought = Sought { side: Side::Change, what: What::WordsMoved, before: What::BeforeTheWords, of: None };
                let mut out = self.first_out(sought, span).map_err(Refusal::Halt)?;
                let held = &file.before.bytes[at..at + span.width as usize];
                if let Some(read) = out.words.as_deref().map(|words| bytes(words).unwrap_or_default()) {
                    if read != held {
                        let first = read.iter().zip(held).take_while(|(one, other)| one == other).count() as u64;
                        let at = part_of(span, first.min(span.width - 1), 1);
                        // The last judged is the one that brought the last of them in.
                        let wrong = out.things.iter_mut().rev().find(|thing| thing.what == What::WordsMoved);
                        if let Some(thing) = wrong {
                            thing.amiss = Some(Amiss::OtherWords { at: format!("{}.{}", at.chain, at.first) });
                        }
                    }
                }
                add(things, &mut met, out.things);
                at += span.width as usize;
            }
        }
        Ok(())
    }

    /// Returns the change on whose page some words that were taken in first went out, by the
    /// publication that brought them in: its page's own address, where that is a seal.
    pub(super) fn change_of(&mut self, version: &str) -> Result<Option<String>, Refusal> {
        let word = self.covers(version).map_err(Refusal::Halt)?;
        Ok(word.as_deref().is_some_and(is_a_seal).then(|| document_of(version)).flatten())
    }
}

/// Returns whether the first word of a publication says that it is a seal.
fn is_a_seal(word: &Word) -> bool {
    let first = publication(word).and_then(|covers| match covers.places.first() {
        Some(crate::verify::word::Place::Words { at: 1, values, .. }) => values.first(),
        _ => None,
    });
    first.and_then(|value| serde_json::from_slice::<serde_json::Value>(value).ok()).is_some_and(|says| says["type"] == sealed::says::TYPE)
}

/// Returns what of `page`, runs of addresses each with the place of its first, lies at
/// `place`.
fn clipped(page: &[(u64, StoredIspan)], place: Place) -> Vec<StoredIspan> {
    let end = place.at + place.width;
    let first = page.partition_point(|(at, run)| at + run.width <= place.at);
    let within = page[first..].iter().take_while(|(at, _)| *at < end);
    within.map(|(at, run)| (at, run, place.at.max(*at), end.min(at + run.width))).map(|(at, run, lo, hi)| part_of(run, lo - at, hi - lo)).collect()
}

/// Returns `runs` of addresses, each with the place of its first, from 1 on.
fn placed(runs: impl IntoIterator<Item = StoredIspan>) -> Vec<(u64, StoredIspan)> {
    let mut at = 1;
    let place = |run: StoredIspan| {
        let own = at;
        at += run.width;
        (own, run)
    };
    runs.into_iter().map(place).collect()
}

/// Adds to `things` what of `more` is not there yet, by `met`, or does not hold.
fn add(things: &mut Vec<Thing>, met: &mut BTreeSet<(What, String)>, more: Vec<Thing>) {
    things.extend(more.into_iter().filter(|thing| met.insert((thing.what, thing.address.clone())) || !thing.holds()));
}

/// Tells of each part whether it is words of the version beneath that stand elsewhere now.
///
/// What stays is the heaviest row of parts that stand in the order in which they stood: a
/// landing that leaves those as they are places the fewest words. What the seal calls moved
/// is none of it: of two that changed places either could be the one.
fn moved(parts: &[Part], moves: &[Moved], before: &[u8]) -> Vec<bool> {
    let mut lines = vec![1u64];
    lines.extend(before.iter().enumerate().filter(|(_, byte)| **byte == b'\n').map(|(at, _)| at as u64 + 2));
    let start = |line: u64| lines.get(line.saturating_sub(1) as usize).copied().unwrap_or(before.len() as u64 + 1);
    let mut said: Vec<(u64, u64)> = moves.iter().map(|Moved { from, count, .. }| (start(*from), start(from.saturating_add(*count)))).collect();
    // Side by side and in order, so that a maker who names many costs no look at each.
    said.sort_unstable();
    said.dedup_by(|next, last| next.0 <= last.1 && { last.1 = last.1.max(next.1); true });
    let is_said = |place: &Place| said.get(said.partition_point(|(_, hi)| *hi <= place.at)).is_some_and(|(lo, _)| *lo < place.at + place.width);

    let mut is_moved: Vec<bool> = parts.iter().map(|part| matches!(part, Part::Kept(_))).collect();
    let kept: Vec<(usize, Place)> = parts.iter().enumerate().filter_map(|(index, part)| if let Part::Kept(place) = part { Some((index, *place)) } else { None }).filter(|(_, place)| !is_said(place)).collect();
    // By the place behind each row's last word, the heaviest row: its weight and its last.
    let mut rows: BTreeMap<u64, (u64, usize)> = BTreeMap::new();
    let mut behind: Vec<Option<usize>> = Vec::with_capacity(kept.len());
    for (number, (_, place)) in kept.iter().enumerate() {
        let best = rows.range(..=place.at).next_back().map(|(_, row)| *row);
        behind.push(best.map(|(_, last)| last));
        let (weight, end) = (best.map_or(0, |(weight, _)| weight) + place.width, place.at + place.width);
        if rows.range(..=end).next_back().is_none_or(|(_, (held, _))| *held < weight) {
            let lighter: Vec<u64> = rows.range(end..).take_while(|(_, (held, _))| *held <= weight).map(|(end, _)| *end).collect();
            for end in &lighter {
                rows.remove(end);
            }
            rows.insert(end, (weight, number));
        }
    }
    let mut last = rows.last_key_value().map(|(_, (_, last))| *last);
    while let Some(number) = last {
        is_moved[kept[number].0] = false;
        last = behind[number];
    }
    is_moved
}

/// Returns what of a seal's file names the file: its document, nothing where the change brings
/// it in, and its path.
pub(super) fn named(file: &File) -> (String, String) {
    (file.beneath().map(|(document, _)| document.to_string()).unwrap_or_default(), file.path().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(at: u64, width: u64) -> Part {
        Part::Kept(Place { at, width })
    }

    /// The fewest words move; of two that changed places the seal's word is taken too; and
    /// one that stands twice is placed once more.
    #[test]
    fn what_moves_is_what_does_not_stand_in_its_order() {
        let before = b"aa\nbb\ncccccc\ndd\n";
        let new = || Part::New(Place { at: 9, width: 2 });
        let told = |parts: &[Part], moves: &[Moved]| moved(parts, moves, before);
        assert_eq!(told(&[kept(1, 3), new(), kept(4, 13)], &[]), [false, false, false]);
        assert_eq!(told(&[kept(4, 10), kept(1, 3), kept(14, 3)], &[]), [false, true, false]);
        assert_eq!(told(&[kept(4, 3), kept(1, 3), kept(7, 10)], &[Moved { from: 1, to: 2, count: 1 }]), [false, true, false]);
        assert_eq!(told(&[kept(4, 3), kept(1, 3), kept(7, 10)], &[Moved { from: 2, to: 1, count: 1 }]), [true, false, false]);
        assert_eq!(told(&[kept(4, 3), kept(1, 3), kept(7, 10)], &[Moved { from: 1, to: 2, count: 1 }, Moved { from: 2, to: 1, count: 1 }]), [true, true, false]);
        assert_eq!(told(&[kept(1, 17), kept(1, 3)], &[]), [false, true]);
        assert_eq!(told(&[kept(14, 3), kept(7, 7), kept(4, 3), kept(1, 3)], &[]), [true, false, true, true]);
        assert_eq!(told(&[], &[]), Vec::<bool>::new());
        // Lines that overlap, or stand side by side, are one; and a part between is none.
        let said = [Moved { from: 1, to: 9, count: 1 }, Moved { from: 1, to: 5, count: 2 }, Moved { from: 4, to: 1, count: 1 }];
        assert_eq!(told(&[kept(1, 3), kept(4, 3), kept(7, 7), kept(14, 3)], &said), [true, true, false, true]);
    }

    /// A maker who names many parts and many moved lines is answered all the same.
    #[test]
    fn many_parts_and_many_moves_end_soon() {
        let count = 100_000u64;
        let parts: Vec<Part> = (0..count).map(|n| kept(1 + 2 * ((n * 7919) % count), 1)).collect();
        let moves: Vec<Moved> = (0..count).map(|n| Moved { from: 1 + 2 * n, to: 1, count: 1 }).collect();
        let started = std::time::Instant::now();
        assert_eq!(moved(&parts, &moves, &b"\n\n".repeat(count as usize)).len(), parts.len());
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    }

    #[test]
    fn a_stretch_is_cut_out_of_the_runs_that_it_crosses() {
        let run = |first, width| StoredIspan { chain: "1.0.1.0.64.0.1".to_string(), first, width };
        let page = placed([run(5, 3), run(20, 1), run(1, 4)]);
        assert_eq!(clipped(&page, Place { at: 2, width: 4 }), [run(6, 2), run(20, 1), run(1, 1)]);
        assert_eq!(clipped(&page, Place { at: 6, width: 3 }), [run(2, 3)]);
        assert_eq!(clipped(&page, Place { at: 9, width: 3 }), []);
    }
}
