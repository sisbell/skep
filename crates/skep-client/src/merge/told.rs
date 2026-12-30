//! AN OPEN GAP, TOLD so that whoever merges can decide by the answer alone
//! (CHANGE-SETS-1062, CHANGE-SETS-1063, CHANGE-SETS-1066, CHANGE-SETS-1068,
//! CLIENT-2470).
//!
//! [`tell`] says of each open gap what kind of place it is and where its lines
//! stand, what stood there before either side changed it, what each side has there
//! and whose side that is, how the place reads now, and beside each choice how it
//! would read by that one. Everything is told in whole lines: the pieces that a side
//! typed are never shown for what the side has. Where both sides read alike, that is
//! said.
//!
//! **Cut where it is long** ([`Shown`]). A text longer than its share of the answer
//! is told around the place, with how much is left out and where the whole of it is
//! read. The more gaps one answer tells, the less each text has ([`share`]).
//!
//! **What may not be told is said in its place.** Words that the reader may not read
//! are named by their document. A value that the check for secrets stops is told by its
//! kind: the lines are looked through whole, with what stands around them, and what
//! was found in one text is struck out of each, also where a text holds only a part of
//! it (SP-15).
//!
//! Nothing told here goes into a merge's record, which quotes no words
//! (CHANGE-SETS-1067).

use std::collections::BTreeMap;

use serde_json::{json, Value};
use skep_address::Address;

use super::compose::{Gap, GapKind, Ispan, Item, Placement};
use super::gate::{Came, Open};
use super::land::Replaced;
use super::reads::{content_prefix, readable_of, Merged, OnEnd, Reader, Refusal, Role};
use super::settle::{clipped, width, Answer, Reading, Site, State};
use crate::address::account_of;
use crate::board::{Board, Token};
use crate::leak_gate::own_keys::OwnSecrets;
use crate::leak_gate::{look, Matter};

/// How far beside a place the ends of its lines are looked for.
const BESIDE: u64 = 4096;

/// How much of a long place is read from its beginning, and half as much from its
/// end.
const ALONG: u64 = 8192;

/// The characters that all the texts of one answer have together, and the most and the
/// fewest that one text has.
const TOGETHER: usize = 24_000;
const MOST: usize = 1_000;
const FEWEST: usize = 160;

/// What stands for words that the check for secrets could not judge.
const UNJUDGED: &str = "[not told: the check for secrets could not judge the words at this place]";

/// The shortest part of a secret that is struck out where it stands by itself.
const PART: usize = 8;

/// Returns the characters that one text has, where `gaps` are told in one answer.
pub fn share(gaps: usize) -> usize {
    (TOGETHER / (gaps.max(1) * 8)).clamp(FEWEST, MOST)
}

/// A text as it is told.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shown {
    /// The words.
    pub text: String,
    /// How many characters of the lines are left out.
    pub left_out: u64,
    /// Whether the lines go on past what was read of them.
    pub goes_on: bool,
    /// Where the whole of it is read, where it was cut: the document, the first
    /// position and how many.
    pub whole: Option<(Address, u64, u64)>,
    /// Each document whose words the reader may not read, and that has some here.
    pub withheld: Vec<Address>,
    /// The kind of each secret struck out here.
    pub struck: Vec<&'static str>,
}

/// One side at a gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToldSide {
    /// Its number, which an answer names it by.
    pub side: u8,
    /// What it is to the merge.
    pub role: Role,
    /// The version, the draft or the fork.
    pub at: Address,
    /// Its account.
    pub account: String,
    /// Whether that is the merger's own.
    pub yours: bool,
    /// What it has there.
    pub reads: Shown,
    /// Whether it took words out there.
    pub took_out: bool,
}

/// An open gap, told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// What an answer calls it.
    pub name: String,
    /// The gap.
    pub gap: Gap,
    /// The document whose lines `from` counts, where the merge stands in one.
    pub doc: Option<Address>,
    /// The first position of the lines at the place, and how many there are.
    pub lines: (u64, u64),
    /// The addresses of the first and the last word of those lines.
    pub ends: Option<(Address, Address)>,
    /// The line before them.
    pub before: Shown,
    /// The line behind them.
    pub after: Shown,
    /// What stood there before either side changed it.
    pub stood: Shown,
    /// What each side has there.
    pub sides: Vec<ToldSide>,
    /// Whether all sides read the same there.
    pub alike: bool,
    /// How the place reads now.
    pub now: Shown,
    /// Each choice, with how the place would then read.
    pub choices: Vec<(Answer, Shown)>,
    /// Each other place where the draft has it open, by its first position and how many
    /// there are: an answer is laid at all of them.
    pub again_at: Vec<(u64, u64)>,
}

/// Returns what kind of place `gap` is, in words.
pub fn kind_in_words(gap: &Gap) -> &'static str {
    match gap.kind {
        GapKind::Order => "both sides put words in at the same place",
        GapKind::Anchor => "one side put words in beside text that the other took out",
        GapKind::Corner => "one side put words in where the other took out the text around them",
        GapKind::Cut => "one side put words in between two lines that the other moved apart",
        GapKind::Collision => "both sides changed the same words",
        GapKind::Moves if gap.spots.is_empty() => "both sides moved the same lines",
        GapKind::Moves => "both sides have the same words, each at another place",
        GapKind::Line => "the two sides changed lines that meet",
    }
}

/// Words read, by the address of each.
struct Words(BTreeMap<String, Vec<(u64, Vec<Option<Item>>)>>);

/// What was read of one word.
enum Found<'w> {
    Word(&'w Item),
    /// The reader may not read it.
    Withheld,
    /// Nobody asked for it.
    Unread,
}

impl Words {
    /// Reads `ispans`, words of `merged`'s texts or of the draft `draft`.
    fn read(reader: &Reader<'_>, merged: &Merged, draft: Option<&Address>, ispans: &[Ispan]) -> Result<Words, Refusal> {
        let mut maps = merged.maps.clone();
        if !merged.base_image.own {
            maps.push(merged.base_image.clone());
        }
        let known: Vec<Ispan> = merged.side_ispans()?.concat().into_iter().chain(if merged.base_image.own { Vec::new() } else { merged.base_ispans()? }).collect();
        let mut once: Vec<Ispan> = Vec::new();
        for ispan in ispans {
            once.extend(ispan.without(&once.clone()));
        }
        let (mut of_the_merge, mut others): (Vec<Ispan>, Vec<Ispan>) = (Vec::new(), Vec::new());
        for ispan in &once {
            let strange = ispan.without(&known);
            of_the_merge.extend(ispan.without(&strange));
            others.extend(strange);
        }
        let mut words = Words(BTreeMap::new());
        let read = readable_of(reader, &merged.inputs.doc, &maps, &of_the_merge)?;
        for (ispan, items) in of_the_merge.iter().zip(read) {
            words.keep(ispan, items);
        }
        for ispan in &others {
            let holder = draft.unwrap_or(&merged.inputs.doc);
            let prefix = content_prefix(&ispan.origin);
            let items = match reader.readable_by_identity(holder, &[(&prefix, ispan.i_start, ispan.width)]) {
                Ok(mut read) => read.pop().unwrap_or_default(),
                Err(Refusal::Unreadable(_)) => vec![None; ispan.width as usize],
                Err(other) => return Err(other),
            };
            words.keep(ispan, items);
        }
        Ok(words)
    }

    fn keep(&mut self, ispan: &Ispan, items: Vec<Option<Item>>) {
        self.0.entry(ispan.origin.to_string()).or_default().push((ispan.i_start, items));
    }

    /// Takes up the words of a later read.
    fn join(&mut self, more: Words) {
        for (origin, held) in more.0 {
            self.0.entry(origin).or_default().extend(held);
        }
    }

    fn found(&self, origin: &Address, i: u64) -> Found<'_> {
        let held = self.0.get(&origin.to_string()).and_then(|held| held.iter().find(|(start, items)| *start <= i && i - start < items.len() as u64));
        match held {
            Some((start, items)) => items[(i - start) as usize].as_ref().map_or(Found::Withheld, Found::Word),
            None => Found::Unread,
        }
    }

    /// Returns the word at the position `i` of `origin`, `None` where it was withheld
    /// or not read.
    fn at(&self, origin: &Address, i: u64) -> Option<&Item> {
        match self.found(origin, i) {
            Found::Word(item) => Some(item),
            Found::Withheld | Found::Unread => None,
        }
    }

    /// Looks through `texts` for secrets: each that was found, with its kind, and whether
    /// something could not be judged.
    fn secrets(&self, texts: &[Vec<Ispan>], own: &OwnSecrets, token: Option<&Token>) -> (Vec<(Vec<u8>, &'static str)>, bool) {
        let (mut secrets, mut unjudged) = (Vec::new(), false);
        let mut looked: Vec<Vec<u8>> = Vec::new();
        for text in texts {
            let bytes: Vec<u8> = self.over(text).filter_map(|(_, item)| item).flatten().copied().collect();
            if looked.contains(&bytes) {
                continue;
            }
            let mut matter = Matter::of_text("the words at a gap", &bytes, own);
            if let Some(token) = token {
                matter = matter.under(token);
            }
            if let Err(stopped) = look(matter) {
                unjudged |= !stopped.unjudged.is_empty();
                secrets.extend(stopped.matches.iter().map(|found| (found.value().to_vec(), found.kind.told())));
            }
            looked.push(bytes);
        }
        (secrets, unjudged)
    }

    /// Returns each position of `text` with its word, and the origin that it is of.
    fn over<'t>(&'t self, text: &'t [Ispan]) -> impl Iterator<Item = (&'t Address, Option<&'t Item>)> + 't {
        text.iter().flat_map(move |r| (r.i_start..r.reach()).map(move |i| (&r.origin, self.at(&r.origin, i))))
    }
}

/// A place in a text, before its words are read.
struct Cut<'t> {
    text: &'t [Ispan],
    /// The place.
    from: u64,
    to: u64,
}

impl Cut<'_> {
    /// Returns the ordinals that are read: the place, or the two ends of a long one,
    /// with what stands beside it.
    fn read(&self) -> Vec<(u64, u64)> {
        let end = width(self.text) + 1;
        let (from, to) = (self.from.saturating_sub(BESIDE).max(1), (self.to + BESIDE).min(end));
        if self.to - self.from > ALONG * 2 {
            vec![(from, self.from + ALONG), (self.to - ALONG / 2, to)]
        } else {
            vec![(from, to)]
        }
    }

    fn is_break(&self, words: &Words, at: u64) -> bool {
        clipped(self.text, at, at + 1).first().and_then(|r| words.at(&r.origin, r.i_start)).is_some_and(|item| item.as_slice() == b"\n")
    }

    /// Returns what is read beyond [`Cut::read`] to tell the line before the place's own
    /// lines and the one behind them, once `words` say where those end.
    fn beside(&self, words: &Words, between: bool) -> Vec<(u64, u64)> {
        let ((from, to), _) = self.lines(words, between);
        let end = width(self.text) + 1;
        [(from.saturating_sub(BESIDE).max(1), from), (to, (to + BESIDE).min(end))].into_iter().filter(|(from, to)| from < to).collect()
    }

    /// Returns whether the place begins where a line does.
    fn begins_a_line(&self, words: &Words) -> bool {
        self.from == 1 || self.is_break(words, self.from - 1)
    }

    /// Returns the reach of the whole lines at the place, and whether each end was
    /// found. `between` says that what stands at the gap is whole lines wherever
    /// something does: a place with nothing in it, between two lines, is then neither.
    fn lines(&self, words: &Words, between: bool) -> ((u64, u64), (bool, bool)) {
        if between && self.from == self.to && self.begins_a_line(words) {
            return ((self.from, self.to), (true, true));
        }
        let end = width(self.text) + 1;
        let is_break = |at: u64| self.is_break(words, at);
        let floor = self.from.saturating_sub(BESIDE).max(1);
        let mut from = self.from;
        while from > floor && !is_break(from - 1) {
            from -= 1;
        }
        let found_from = from == 1 || is_break(from - 1);
        let ceiling = (self.to + BESIDE).min(end);
        let mut to = self.to;
        // A place that ends with its line's own end takes no more of the next one.
        while to < ceiling && !(to > from && is_break(to - 1)) {
            to += 1;
        }
        let found_to = to == end || is_break(to - 1);
        ((from, to), (found_from, found_to))
    }
}

/// Tells each gap of `open`, at the first place where it is open; where it is so at others
/// too, those are named.
///
/// `came` is the merge, `reading` its gaps read in the text that `draft` has, or in
/// the merged text where none has it yet; `account` is the merger's own. `share` is what
/// one text may have ([`share`]), and `name` what an answer calls a gap. `all` says that
/// an answer can be laid where the gap is: else the choices alone are offered that the
/// words hold already.
///
/// # Errors
///
/// The reads' of the words, each as itself; words withheld from the reader are no
/// error, and are named where they stand.
#[allow(clippy::too_many_arguments)]
pub fn tell(board: &Board, token: Option<&Token>, own: &OwnSecrets, account: &str, came: &Came, reading: &Reading<'_>, open: &[Open<'_>], draft: Option<&Address>, all: bool, share: usize, name: &dyn Fn(&Gap) -> String) -> Result<Vec<Told>, Refusal> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let merged = &came.merged;
    let base = merged.base_ispans()?;
    let sides = merged.side_ispans()?;
    let part = came.reading_of_the_part()?;
    let mut places: Vec<Vec<Laid>> = Vec::new();
    for gap in open {
        let Some(site) = gap.sites.first() else { continue };
        places.push(Laid::all(reading, part.as_ref(), gap.ix, site, &base, &sides, all));
    }
    let read = |text: &[(&Laid, (u64, u64))]| -> Vec<Vec<Ispan>> { text.iter().map(|(laid, (from, to))| clipped(&laid.text, *from, *to)).collect() };
    let around: Vec<(&Laid, (u64, u64))> = places.iter().flatten().flat_map(|laid| laid.cut().read().into_iter().map(move |run| (laid, run))).collect();
    let mut texts = read(&around);
    let mut words = Words::read(&reader, merged, draft, &texts.concat())?;
    // The lines around a place are where its own lines end, which only those say.
    let beside: Vec<(&Laid, (u64, u64))> = places.iter().filter_map(|places| places.iter().find(|laid| laid.of == Of::Now).map(|now| (now, between_lines(&words, places)))).flat_map(|(now, between)| now.cut().beside(&words, between).into_iter().map(move |run| (now, run))).collect();
    let more = read(&beside);
    words.join(Words::read(&reader, merged, draft, &more.concat())?);
    texts.extend(more);
    let (secrets, unjudged) = words.secrets(&texts, own, token);
    let teller = Teller { words: &words, secrets: &secrets, unjudged, share };
    let mut out = Vec::new();
    for (gap, places) in open.iter().filter(|gap| !gap.sites.is_empty()).zip(&places) {
        let mut told = teller.told(merged, account, &reading.gaps()[gap.ix], places, draft, name)?;
        told.again_at = gap.sites[1..].iter().map(|site| site.place(gap.ix)).map(|(from, to)| (from, to - from)).collect();
        out.push(told);
    }
    Ok(out)
}

/// Returns whether each of `places` that has something has whole lines.
fn between_lines(words: &Words, places: &[Laid]) -> bool {
    places.iter().filter(|laid| laid.from < laid.to).all(|laid| laid.cut().begins_a_line(words) && laid.cut().is_break(words, laid.to - 1))
}

/// What one text has at a gap.
struct Laid {
    of: Of,
    text: Vec<Ispan>,
    from: u64,
    to: u64,
}

/// Whose words a text at a gap are.
#[derive(Clone, PartialEq, Eq)]
enum Of {
    Base,
    Side(usize),
    Now,
    Choice(Answer),
}

impl Laid {
    fn cut(&self) -> Cut<'_> {
        Cut { text: &self.text, from: self.from, to: self.to }
    }

    /// Returns every text that is told of the gap `ix`. Of a chosen part, `part`, that has
    /// the place otherwise than the draft, what it has there is a choice too: it is what
    /// would go out.
    fn all(reading: &Reading<'_>, part: Option<&Reading<'_>>, ix: usize, site: &Site<'_>, base: &[Ispan], sides: &[Vec<Ispan>], every: bool) -> Vec<Laid> {
        let at = |of: Of, text: &[Ispan]| {
            let (from, to) = reading.place_in(ix, text);
            Laid { of, text: text.to_vec(), from, to }
        };
        let mut out = vec![at(Of::Base, base)];
        out.extend(sides.iter().enumerate().map(|(k, side)| at(Of::Side(k), side)));
        let (from, to) = site.place(ix);
        let now = Laid { of: Of::Now, text: reading.text().to_vec(), from, to };
        let here = clipped(&now.text, from, to);
        // Where the words were put apart, or elsewhere, no choice reads as they do.
        let moved = site.reading.put_elsewhere(ix);
        let mut kept = false;
        for laid in reading.choices(ix) {
            // The lines as the draft has them, with this at the place.
            let held = !moved && laid.reads == here;
            kept |= held;
            if every || held {
                let (text, (from, to)) = reading.laid_at(ix, site, &laid.reads);
                out.push(Laid { of: Of::Choice(laid.answer.clone()), text, from, to });
            }
        }
        let cut = part.filter(|part| part.reads(ix) != here);
        if let Some(part) = cut {
            let (from, to) = part.place_here(ix);
            out.push(Laid { of: Of::Choice(Answer::AsItReads), text: part.text().to_vec(), from, to });
        } else if !kept {
            out.push(Laid { of: Of::Choice(Answer::AsItReads), text: now.text.clone(), from: now.from, to: now.to });
        }
        out.push(now);
        out
    }
}

/// Spells what was read.
struct Teller<'w> {
    words: &'w Words,
    secrets: &'w [(Vec<u8>, &'static str)],
    /// Whether the check could not judge some of the words.
    unjudged: bool,
    share: usize,
}

impl Teller<'_> {
    fn told(&self, merged: &Merged, account: &str, gap: &Gap, places: &[Laid], draft: Option<&Address>, name: &dyn Fn(&Gap) -> String) -> Result<Told, Refusal> {
        let between = between_lines(self.words, places);
        let of = |of: Of| places.iter().find(|laid| laid.of == of);
        let (stood, now) = match (of(Of::Base), of(Of::Now)) {
            (Some(stood), Some(now)) => (stood, now),
            _ => unreachable!("every gap is read in its base and as it stands"),
        };
        let documents: Vec<(&Address, Role)> = merged.record.sides.iter().map(|side| (side.address(), side.role())).collect();
        let base = merged.base_ispans()?;
        let mut sides = Vec::new();
        for (k, (at, role)) in documents.iter().enumerate() {
            let Some(laid) = of(Of::Side(k)) else { continue };
            let owner = account_of(&at.to_string()).unwrap_or_default();
            let before = clipped(&base, stood.from, stood.to);
            let took_out = before.iter().any(|r| !r.without(&laid.text).is_empty());
            sides.push(ToldSide { side: k as u8, role: *role, at: (*at).clone(), yours: owner == account, account: owner, reads: self.shown(laid, Some(at), between), took_out });
        }
        let plain = |shown: &Shown| shown.withheld.is_empty() && shown.left_out == 0 && !shown.goes_on;
        let alike = sides.len() > 1 && sides.iter().all(|side| plain(&side.reads) && side.reads.text == sides[0].reads.text);
        let ((from, to), ended) = now.cut().lines(self.words, between);
        let ends = clipped(&now.text, from, to);
        let ends = ends.first().and_then(|first| first.address_at(0)).zip(ends.last().and_then(|last| last.address_at(last.width - 1)));
        let end = width(&now.text) + 1;
        let nothing = ((1, 1), (true, true));
        let before = if from > 1 { Cut { text: &now.text, from: from - 1, to: from - 1 }.lines(self.words, false) } else { nothing };
        let after = if to < end { Cut { text: &now.text, from: to, to: to + 1 }.lines(self.words, false) } else { nothing };
        // Of a long line beside the place, the end that is next to it is told.
        let share = self.share as u64;
        let line = |(from, to): (u64, u64), found: (bool, bool), shown: (u64, u64)| if from < to { self.spelled(&now.text, &[shown], (from, to), found, draft) } else { Shown::default() };
        let before = ((before.0).0.min(from), (before.1).0);
        let after = ((after.0).1.max(to), (after.1).1);
        Ok(Told {
            name: name(gap),
            gap: gap.clone(),
            doc: draft.cloned(),
            lines: (from, to - from),
            ends,
            // Where the end of the place's own line was not reached, what stands beyond is more
            // of that line.
            before: match (from > 1, ended.0) {
                (true, true) => line((before.0, from), (before.1, true), (before.0.max(from.saturating_sub(share)), from)),
                (more, _) => Shown { goes_on: more, ..Shown::default() },
            },
            after: match (to < end, ended.1) {
                (true, true) => line((to, after.0), (true, after.1), (to, after.0.min(to + share))),
                (more, _) => Shown { goes_on: more, ..Shown::default() },
            },
            stood: self.shown(stood, Some(&merged.record.base), between),
            sides,
            alike,
            now: self.shown(now, draft, between),
            choices: places.iter().filter_map(|laid| if let Of::Choice(answer) = &laid.of { Some((answer.clone(), self.shown(laid, None, between))) } else { None }).collect(),
            again_at: Vec::new(),
        })
    }

    /// Returns the line from `from` up to `to` of `text`, cut at its end.
    fn line(&self, text: &[Ispan], from: u64, to: u64, doc: Option<&Address>) -> Shown {
        let shown = to.min(from + self.share as u64);
        self.spelled(text, &[(from, shown)], (from, to), (true, true), doc)
    }

    /// Returns the whole lines at a place, cut around it where they are long; none where
    /// it lies `between` two lines and has nothing.
    fn shown(&self, laid: &Laid, doc: Option<&Address>, between: bool) -> Shown {
        let ((from, to), found) = laid.cut().lines(self.words, between);
        let share = self.share as u64;
        let place = laid.to - laid.from;
        let runs = if to - from <= share {
            vec![(from, to)]
        } else if place > share {
            vec![(laid.from, laid.from + share * 2 / 3), (laid.to - share / 3, laid.to)]
        } else {
            let beside = (share - place) / 2;
            vec![(laid.from.saturating_sub(beside).max(from), (laid.to + beside).min(to))]
        };
        self.spelled(&laid.text, &runs, (from, to), found, doc)
    }

    /// Spells `runs`, the parts of the lines `whole` of `text` that are told.
    fn spelled(&self, text: &[Ispan], runs: &[(u64, u64)], whole: (u64, u64), found: (bool, bool), doc: Option<&Address>) -> Shown {
        let mut out = Shown { goes_on: !(found.0 && found.1), ..Shown::default() };
        let mut at = whole.0;
        let mut spelled: Vec<String> = Vec::new();
        for (from, to) in runs {
            if *from > at {
                spelled.push(format!("[{} characters left out]", from - at));
                out.left_out += from - at;
            }
            let mut bytes: Vec<u8> = Vec::new();
            let mut hidden: Option<Address> = None;
            let mut unread = 0;
            let words = clipped(text, *from, *to);
            let words = words.iter().flat_map(|r| (r.i_start..r.reach()).map(move |i| (&r.origin, i)));
            for (origin, i) in words {
                let found = self.words.found(origin, i);
                if unread > 0 && !matches!(found, Found::Unread) {
                    bytes.extend_from_slice(format!("[{unread} characters left out]").as_bytes());
                    unread = 0;
                }
                match found {
                    Found::Word(item) => {
                        bytes.extend_from_slice(item);
                        hidden = None;
                    }
                    Found::Withheld if hidden.as_ref() != Some(origin) => {
                        bytes.extend_from_slice(format!("[words of {origin} that you may not read]").as_bytes());
                        if !out.withheld.contains(origin) {
                            out.withheld.push(origin.clone());
                        }
                        hidden = Some(origin.clone());
                    }
                    Found::Withheld => {}
                    Found::Unread => {
                        unread += 1;
                        out.left_out += 1;
                    }
                }
            }
            if unread > 0 {
                bytes.extend_from_slice(format!("[{unread} characters left out]").as_bytes());
            }
            spelled.push(String::from_utf8_lossy(&bytes).into_owned());
            at = *to;
        }
        if whole.1 > at {
            spelled.push(format!("[{} characters left out]", whole.1 - at));
            out.left_out += whole.1 - at;
        }
        out.text = spelled.concat();
        if self.unjudged {
            out.text = UNJUDGED.to_string();
        }
        for (secret, kind) in self.secrets {
            if let Some(text) = struck(&out.text, secret, kind) {
                out.text = text;
                if !out.struck.contains(kind) {
                    out.struck.push(kind);
                }
            }
        }
        if out.left_out > 0 || out.goes_on {
            out.whole = doc.map(|doc| (doc.clone(), whole.0, whole.1 - whole.0));
        }
        out
    }
}

/// Returns `text`, words of a private side that a refusal quotes, with the kind of each
/// value that the check for secrets stops in the place of that value.
pub(super) fn without_secrets(text: &str, own: &OwnSecrets) -> String {
    let Err(stopped) = look(Matter::of_text("words that a refusal quotes", text.as_bytes(), own)) else { return text.to_string() };
    if !stopped.unjudged.is_empty() {
        return UNJUDGED.to_string();
    }
    stopped.matches.iter().fold(text.to_string(), |text, found| struck(&text, found.value(), found.kind.told()).unwrap_or(text))
}

/// Returns `text` without `secret` and without any part of it that is long enough to
/// tell something of it, its kind in each place; `None` where it has none.
fn struck(text: &str, secret: &[u8], kind: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let least = PART.min(secret.len()).max(1);
    let (mut out, mut at, mut found) = (Vec::new(), 0, false);
    while at < bytes.len() {
        // The longest run from here that the secret has too.
        let longest = secret.windows(least).enumerate().filter(|(_, part)| bytes[at..].starts_with(part)).map(|(k, _)| secret[k..].iter().zip(&bytes[at..]).take_while(|(a, b)| a == b).count()).max();
        match longest {
            Some(run) => {
                out.extend_from_slice(format!("[{kind}, not told]").as_bytes());
                at += run;
                found = true;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    found.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// Returns whether each gap of `came` is settled in the text that its `reading` reads, a
/// place that somebody wrote anew held to what each choice would read there.
///
/// Words that the merger typed are neither side's, whatever they say; where they make the
/// place read as one of the gap's choices does, word for word, it is that choice that was
/// made.
///
/// # Errors
///
/// [`Reading::state`]'s, and the reads' of the words, made where words of the merger's own
/// stand at a gap.
pub fn states(board: &Board, token: Option<&Token>, came: &Came, reading: &Reading<'_>, draft: Option<&Address>) -> Result<Vec<State>, Refusal> {
    let mut states = Vec::new();
    for ix in 0..reading.gaps().len() {
        states.push(reading.state(ix)?);
    }
    let written: Vec<usize> = states.iter().enumerate().filter(|(_, state)| matches!(state, State::Settled { placed: Placement::Own, by: None })).map(|(ix, _)| ix).collect();
    if written.is_empty() {
        return Ok(states);
    }
    let texts = |ix: usize| std::iter::once(reading.reads(ix)).chain(reading.choices(ix).iter().skip(1).map(|laid| laid.reads.clone()));
    let wanted: Vec<Ispan> = written.iter().flat_map(|ix| texts(*ix)).flatten().collect();
    if width(&wanted) > ALONG * 8 {
        return Ok(states);
    }
    let words = Words::read(&Reader::new(board, token, OnEnd::Rerun), &came.merged, draft, &wanted)?;
    let spelled = |text: &[Ispan]| -> Option<Vec<Item>> { words.over(text).map(|(_, item)| item.cloned()).collect() };
    for ix in written {
        let now = spelled(&reading.reads(ix));
        let same = reading.choices(ix).iter().skip(1).find(|laid| now.is_some() && spelled(&laid.reads) == now);
        if let Some(laid) = same {
            states[ix] = State::Settled { placed: laid.placed.clone(), by: None };
        }
    }
    Ok(states)
}

/// What one word is to the lines of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// It ends a line.
    Break,
    /// It is a space.
    Blank,
    /// It is a letter or a digit, of whatever writing.
    Word,
    /// It is any other: a stop, a dash, a picture.
    Mark,
    /// The reader may not read it.
    Withheld,
}

impl Sort {
    /// Returns what `item` is, `None` one that was withheld.
    pub(super) fn of(item: Option<&Item>) -> Sort {
        match item {
            None => Sort::Withheld,
            Some(item) if item.as_slice() == b"\n" => Sort::Break,
            Some(item) if item.iter().all(u8::is_ascii_whitespace) => Sort::Blank,
            Some(item) if std::str::from_utf8(item).is_ok_and(|item| item.chars().all(char::is_alphanumeric)) => Sort::Word,
            Some(_) => Sort::Mark,
        }
    }
}

/// Returns what each word of `text` is to its lines: words of the merge, or those that
/// somebody typed between two sides'.
///
/// # Errors
///
/// The read's.
pub fn sorts(board: &Board, token: Option<&Token>, came: &Came, draft: Option<&Address>, text: &[Ispan]) -> Result<Vec<Sort>, Refusal> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let words = Words::read(&reader, &came.merged, draft, text)?;
    Ok(words.over(text).map(|(_, item)| Sort::of(item)).collect())
}

/// Reads the words of each stretch of `draft` that a landing takes out of it, `share`
/// characters of each at the most.
///
/// # Errors
///
/// The reads' of the words.
pub fn stretches(board: &Board, token: Option<&Token>, own: &OwnSecrets, came: &Came, draft: &Address, replaced: &[Replaced], share: u64) -> Result<Vec<Shown>, Refusal> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let image = super::reads::ispans_of(&reader.imaged(draft, None)?.ispans)?;
    let end = width(&image) + 1;
    let around = |stretch: &Replaced| (stretch.ordinal.saturating_sub(BESIDE).max(1), (stretch.ordinal + stretch.width.min(share) + BESIDE).min(end));
    let wanted: Vec<Ispan> = replaced.iter().flat_map(|stretch| {
        let (from, to) = around(stretch);
        clipped(&image, from, to)
    }).collect();
    let words = Words::read(&reader, &came.merged, Some(draft), &wanted)?;
    let texts: Vec<Vec<Ispan>> = replaced.iter().map(|stretch| {
        let (from, to) = around(stretch);
        clipped(&image, from, to)
    }).collect();
    let (secrets, unjudged) = words.secrets(&texts, own, token);
    let teller = Teller { words: &words, secrets: &secrets, unjudged, share: share as usize };
    Ok(replaced.iter().map(|stretch| teller.line(&image, stretch.ordinal, stretch.ordinal + stretch.width, None)).collect())
}

impl Shown {
    /// Returns the text as an answer carries it.
    pub fn to_value(&self) -> Value {
        let mut v = json!({"text": self.text});
        if self.left_out > 0 || self.goes_on {
            v["cut"] = json!({
                "left_out": self.left_out,
                "goes_on": self.goes_on,
                "whole": self.whole.as_ref().map(|(doc, from, width)| json!({"doc": doc.to_string(), "from": from, "width": width})),
            });
            if let Some((doc, from, width)) = &self.whole {
                let span = json!({"start": format!("1.{from}"), "width": format!("0.{width}")});
                v["cut"]["read"] = json!({"call": "retrieve_v", "with": {"specs": [{"doc": doc.to_string(), "span": span}]}});
            }
        }
        if !self.withheld.is_empty() {
            v["withheld"] = self.withheld.iter().map(ToString::to_string).collect();
        }
        if !self.struck.is_empty() {
            v["secret"] = self.struck.iter().copied().collect();
        }
        v
    }
}

impl Told {
    /// Returns the gap as an answer carries it, each choice's answer as `spelled`
    /// spells it at the door that asks.
    pub fn to_value(&self, spelled: &dyn Fn(&Told, &Answer) -> Value) -> Value {
        json!({
            "gap": self.name,
            "kind": super::record::gap_kind(self.gap.kind),
            "what": kind_in_words(&self.gap),
            "place": {
                "doc": self.doc.as_ref().map(ToString::to_string),
                "from": self.lines.0,
                "width": self.lines.1,
                "first": self.ends.as_ref().map(|(first, _)| first.to_string()),
                "last": self.ends.as_ref().map(|(_, last)| last.to_string()),
                "before": self.before.to_value(),
                "after": self.after.to_value(),
            },
            "stood": self.stood.to_value(),
            "sides": self.sides.iter().map(|side| json!({
                "side": side.side,
                "role": side.role.as_str(),
                "at": side.at.to_string(),
                "account": side.account,
                "yours": side.yours,
                "reads": side.reads.to_value(),
                "took_out": side.took_out,
            })).collect::<Vec<_>>(),
            "alike": self.alike,
            "now": self.now.to_value(),
            "again_at": self.again_at.iter().map(|(from, width)| json!({"from": from, "width": width})).collect::<Vec<_>>(),
            "choices": self.choices.iter().map(|(answer, reads)| json!({"answer": spelled(self, answer), "reads": reads.to_value()})).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::parse_address;

    /// A word that nobody read is told as left out, and only one that the board withheld as
    /// one that the merger may not read.
    #[test]
    fn a_word_that_was_not_read_is_left_out_and_not_withheld() {
        let [mine, theirs] = ["1.0.1.0.7", "1.0.2.0.3"].map(|doc| parse_address(doc).unwrap());
        let mut words = Words(BTreeMap::new());
        words.keep(&Ispan::new(mine.clone(), 1, 2), vec![Some(b"a".to_vec().into()), Some(b"b".to_vec().into())]);
        words.keep(&Ispan::new(theirs.clone(), 1, 1), vec![None]);
        let teller = Teller { words: &words, secrets: &[], unjudged: false, share: 1000 };
        let text = [Ispan::new(mine, 1, 5), Ispan::new(theirs.clone(), 1, 1)];
        let shown = teller.spelled(&text, &[(1, 7)], (1, 7), (true, true), None);
        assert_eq!(shown.text, format!("ab[3 characters left out][words of {theirs} that you may not read]"));
        assert_eq!((shown.left_out, shown.withheld), (3, vec![theirs]));
    }
}
