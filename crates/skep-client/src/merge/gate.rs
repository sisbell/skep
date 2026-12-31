//! WHICH MERGES CAME INTO WHAT GOES OUT, and which of their gaps nobody has settled
//! (CHANGE-SETS-1070, CLIENT-2470, CLIENT-2471).
//!
//! No merge is published with an open gap, whatever act would publish it. The
//! landing of a merge knows its own gaps. Every other act publishes a draft, and
//! what a draft holds may have come out of a merge by many ways: landed in it, taken
//! into it with a copy, brought by a side that was itself a merged draft, brought
//! back from its past, or quoted. [`came_in`] finds the merges from what is to go out
//! ([`Going`]) and [`Came::open`] names the gaps of each that are open there.
//!
//! **By what a merge is known.** The board's row of a landing names the draft, the
//! head and the sides (wire.md §The change feed). The draft's marker is no measure: a
//! withdrawal, an undo and a publication clear it, and a draft that the board records
//! no base for never has one. The rows of the draft itself are asked first. A draft
//! that says nothing but its own words, and those of the version it stands on in that
//! version's order, and into which nothing was copied, holds nothing that a merge could
//! have brought by another way, and nothing more is read. Else the rows of every draft of
//! the account are read, since the row of a copy does not name what was copied. Its own
//! are the words typed in it alone: those of a draft that is named beside it were quoted.
//!
//! **What a side brings** is asked as if that side went out itself: a private side can
//! have a merge landed in it, be a copy of a draft that has, or quote one, and the merge
//! that takes it in sees none of its gaps ([`Walk::sides`]).
//!
//! **What is asked of a merge that came in.** A landing that stands in the draft, or
//! in the draft it was copied from, or in one that was a side of such a landing, has
//! each of its gaps read in the words as they stand (`settle`). One that was taken
//! back, or whose words are only quoted, is asked for the places alone that still
//! read as nobody but the merge wrote them ([`Came::open`]). A place that is public as
//! the merge wrote it is asked no more, whatever is typed beside it: what a version has
//! so already, only a new mixture of two sides' words is open. One side's words at a gap
//! are asked by the lines as they stand, since what the other side took out there shows
//! nothing of itself: whether the two still meet as no side and no version has them
//! (`meeting`). An order of moved lines
//! that is only quoted is asked though a version has it too, since until somebody
//! chooses the merge has the head's own; the page's own lines are not asked for it. A
//! place that stands in the text several times is asked at each. Of a chosen part, the
//! gaps are asked that it takes something of; where the publication would mark a version
//! superseded, all of that merge's.
//!
//! **Of several landings** in one draft the last is asked. An earlier one is asked too
//! where the draft was put back since, or where its words were quoted while it stood. If
//! it is one of the same head and sides, that is only where it can have read otherwise: a
//! side was changed in between, or a gap that the rules settled may have been left open by
//! other switches. Of several merges that have the same gap, one is asked for it.
//!
//! **What cannot be told is said** ([`Unsure`]). A row that the board lost names no
//! document and no merge, a past state that it reclaimed is gone, and a side may be
//! out of the reader's reach. None of these is ever taken for no merge, or for a gap
//! that is settled (SP-14). What a merge's record and the versions since tell is known
//! all the same, whatever past state is gone (`on_record`). Words that somebody typed
//! are their own: a draft that holds no others is clear whatever the board lost.
//!
//! **Cost.** One page of rows, 4,096 rows to a page, for each draft whose words go
//! out and into which nothing was ever merged. A draft that quotes costs the rows of
//! its account's drafts, one find and one read of the records of the merges that were
//! made of the document it quotes, a `read_link` for each of them, and the first and the
//! last version that has the passage. Where two words meet that somebody may have brought
//! together by hand, the draft's past is read, before and after each write that quoted into
//! it, sixteen of them at the most. A merge that came in costs its record's reads and
//! those of a composition; where it was published since and its record says that the rules
//! left no gap, those of the rows of its private sides instead. So does each earlier
//! landing that is asked beside it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use skep_address::Address;

use super::compose::{is_part_of, same_order, Choice, Gap, GapId, GapKind, Ispan, Options, Placement, Resolution, ResolvedBy};
use super::land::own_fault_face;
use super::landings;
use super::reads::{self, ispans_of, mapped, owners_records, version_components, Inputs, Merged, OnEnd, Reader, Refusal, Side};
use super::record::{self, Record, SideAt, SideState};
use super::told;
use super::settle::{by_the_rules, clipped, hull, pieces, position_of, shared, spliced, width, Answer, Reading, Recorded, Site, State};
use crate::address::{account_of, parse_address};
use crate::board::answers::{self, ImageIspan, MergeMarker};
use crate::board::{frames, Board, ChangesAnswer, ChangesQuery, Token};
use crate::halt::Halt;
use crate::publication::{self, Publisher};

mod meeting;
mod on_record;

use meeting::{breaks, History, Put};
pub use meeting::Sorts;

/// The rows a walk asks each page for: the wire's most.
const PAGE: u64 = 1 << 12;

/// How many merges and copies back the words of a draft are followed.
const BACK: usize = 32;

/// What is to go out.
#[derive(Debug, Clone, Copy)]
pub struct Going<'a> {
    /// The draft whose text goes out first, then each that is named beside it.
    pub drafts: &'a [Address],
    /// The whole text of the first.
    pub text: &'a [Ispan],
    /// What of it goes out, where a part was chosen.
    pub part: Option<&'a [Ispan]>,
    /// The version that it goes on from, with its words.
    pub base: Option<(&'a Address, &'a [Ispan])>,
    /// The merge marker of the first draft, where it was read and has one.
    pub marker: Option<&'a MergeMarker>,
    /// The document that the first draft was made from, where the caller read it.
    pub source: Option<&'a Address>,
    /// Whether the publication would mark a version superseded.
    pub supersedes: bool,
    /// A merge that the caller holds composed as it was landed, with the draft and the
    /// position of that landing: it is not composed again.
    pub known: Option<(&'a Address, u64, &'a Merged)>,
}

/// Why it cannot be told whether an open gap would go out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsure {
    /// A read that would tell it was refused, got no answer or did not read whole.
    Unread(Refusal),
    /// The board no longer holds what would tell it, in words.
    Lost(String),
}

impl From<Refusal> for Unsure {
    fn from(refusal: Refusal) -> Unsure {
        match refusal {
            Refusal::HistoryReclaimed { .. } => Unsure::Lost("the board no longer holds the past state of a draft that would tell it".to_string()),
            other => Unsure::Unread(other),
        }
    }
}

impl Unsure {
    /// Returns it as the refusal of an act that it stops: the session's end as that,
    /// and all else as [`Refusal::GapsUnknown`].
    pub(super) fn refused(self) -> Refusal {
        match self {
            Unsure::Unread(ended @ Refusal::SessionEnded(_)) => ended,
            other => Refusal::GapsUnknown(Box::new(other)),
        }
    }
}

impl fmt::Display for Unsure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unsure::Unread(refusal) => write!(f, "{refusal}"),
            Unsure::Lost(what) => f.write_str(what),
        }
    }
}

impl From<Halt> for Unsure {
    fn from(halt: Halt) -> Unsure {
        Unsure::from(Refusal::from(halt))
    }
}

/// One merge that came into what goes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Came {
    /// The merge, composed as it was landed, with no choice in it, its words under
    /// the addresses that they were merged by.
    pub merged: Merged,
    /// The draft it was landed in.
    pub into: Address,
    /// The position of that landing.
    pub at: u64,
    /// What stands on record of its gaps.
    pub recorded: Recorded,
    /// Whether the landing stands in a draft that the words are of. One that was
    /// taken back, or whose words are quoted, does not.
    pub stands: bool,
    /// The versions that a publication of the draft it was landed in has made since.
    since: Vec<Vec<Ispan>>,
    /// The version that what goes out goes on from, where there is one.
    base: Option<Vec<Ispan>>,
    /// The text that goes out, under the addresses that the merge knows its words by.
    text: Vec<Ispan>,
    part: Option<Vec<Ispan>>,
    supersedes: bool,
    /// The gaps that another merge has too, one that stands in what goes out, by their place
    /// among the composition's: they are asked of that one.
    shared: Vec<usize>,
    /// Of a merge that does not stand in the draft, how the words came into that, where
    /// something at a gap goes by it.
    history: History,
}

/// A gap that is open in what goes out.
#[derive(Clone)]
pub struct Open<'m> {
    /// Its place among the composition's.
    pub ix: usize,
    /// Each place in the text at which it is.
    pub sites: Vec<Site<'m>>,
}

impl<'m> Open<'m> {
    /// Returns the gap `ix` of `reading` at each place where nobody has settled it, or at
    /// every place where somebody has.
    ///
    /// # Errors
    ///
    /// [`Reading::state`]'s.
    pub fn at(reading: &Reading<'m>, ix: usize) -> Result<Open<'m>, Refusal> {
        Ok(Open { ix, sites: reading.asked(ix)? })
    }
}

impl Came {
    /// Returns the text that goes out, under the addresses that the merge knows its words
    /// by.
    pub fn text(&self) -> &[Ispan] {
        &self.text
    }

    /// Returns the merge as it reads in `text`, words of its own sides.
    pub fn with_text(&self, text: Vec<Ispan>) -> Came {
        Came { text, ..self.clone() }
    }

    /// Returns `merged`, a composition that no choice went into, as it was landed in
    /// `into` at `at`, its text whole there.
    pub fn landed(merged: Merged, into: Address, at: u64) -> Came {
        let text = merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect();
        Came { merged, into, at, recorded: Recorded::default(), stands: true, since: Vec::new(), base: None, text, part: None, supersedes: false, shared: Vec::new(), history: History::Unasked }
    }

    /// Returns the merge as it stands once it was landed again at `at` with `text` for
    /// its words and `placed` on record.
    pub fn landed_again(&self, at: u64, text: Vec<Ispan>, placed: &BTreeMap<usize, (Placement, ResolvedBy)>) -> Came {
        let gaps = &self.merged.composed.gaps;
        let gaps = placed.iter().filter_map(|(ix, chosen)| Some((gaps.get(*ix)?.id, chosen.clone()))).collect();
        Came { at, recorded: Recorded { gaps, left: Some(text.clone()), ..Recorded::default() }, text, ..self.clone() }
    }

    /// Returns the merge as its record says it once the text, a version's words, is
    /// public, and the number of each gap whose answer in `answers` the version does not
    /// hold.
    ///
    /// No gap is left open: nothing of it can be asked any more. A gap is settled as the
    /// words show it, by whom an answer on record names while the words hold it, by `by`
    /// where `answers` has the answer that they hold, by `by_the_words` where they show a
    /// choice that nobody named, and where they show none by nobody that can be known any
    /// more ([`ResolvedBy::Unknown`]).
    ///
    /// # Errors
    ///
    /// [`Reading::of`]'s.
    pub fn as_published(&self, board: &Board, token: Option<&Token>, answers: &BTreeMap<GapId, Option<Answer>>, by: &ResolvedBy, by_the_words: &ResolvedBy) -> Result<(Merged, Vec<GapId>), Refusal> {
        let reading = self.reading()?;
        let states = told::states(board, token, self, &reading, None)?;
        let mut merged = self.merged.clone();
        let mut not_held = Vec::new();
        for (ix, state) in states.into_iter().enumerate() {
            let id = reading.gaps()[ix].id;
            let mut held = None;
            if let Some(answer) = answers.get(&id) {
                held = match answer {
                    Some(answer) => reading.held(ix, answer)?,
                    None => None,
                };
                if held.is_none() {
                    not_held.push(id);
                }
            }
            let (placed, chosen_by) = match (state, held) {
                (State::Rule, _) => continue,
                (_, Some(placed)) => (placed, by.clone()),
                (State::Settled { placed, by }, None) => (placed, by.unwrap_or_else(|| by_the_words.clone())),
                (State::Open, None) => (reading.held(ix, &Answer::AsItReads)?.unwrap_or(Placement::Own), ResolvedBy::Unknown),
            };
            merged.settle(ix, &placed, &chosen_by);
        }
        Ok((merged, not_held))
    }

    /// Returns the merge's gaps as they stand in the text that goes out.
    ///
    /// # Errors
    ///
    /// [`Reading::of`]'s.
    pub fn reading(&self) -> Result<Reading<'_>, Refusal> {
        Reading::of(&self.merged, self.text.clone(), &self.recorded)
    }

    /// Returns the merge composed with the choices over order that its text holds, and with
    /// those over order or over a gap's place that its record has and the text holds still.
    ///
    /// Where the words of a gap over order stand decides what else they meet, so the order
    /// or the place that was taken can raise a gap that the merge at its defaults has not.
    /// A choice that the words alone show is [`ResolvedBy::Unknown`]'s in the inputs until
    /// somebody says whose it is.
    ///
    /// # Errors
    ///
    /// [`Reading::of`]'s.
    pub fn as_chosen(mut self) -> Result<Came, Refusal> {
        for ix in 0..self.merged.composed.gaps.len() {
            let gap = &self.merged.composed.gaps[ix];
            let Some(moved) = self.recorded.moved(gap) else { continue };
            let there = Came { merged: self.merged.answered(moved)?, ..self.clone() };
            let by_the_record = there.reading()?.state(ix)?;
            if matches!(by_the_record, State::Settled { by: Some(_), .. }) {
                self = there;
            }
        }
        // One choice after the other: each can change what the next one is read by.
        for _ in 0..self.merged.composed.gaps.len() {
            let reading = self.reading()?;
            let mut taken = None;
            for (ix, gap) in reading.gaps().iter().enumerate().filter(|(_, gap)| gap.kind == GapKind::Moves) {
                let State::Settled { placed: Placement::Order(sides), by } = reading.state(ix)? else { continue };
                if Placement::Order(sides.clone()) != gap.placed {
                    taken = Some(Resolution { gap: gap.id, choice: Choice::Order(sides), by: by.unwrap_or(ResolvedBy::Unknown) });
                    break;
                }
            }
            let Some(taken) = taken else { break };
            self.merged = self.merged.answered(vec![taken])?;
        }
        Ok(self)
    }

    /// Returns the merge's gaps as they stand in the part of the text that was chosen,
    /// `None` where the whole of it goes out: what an answer about a part is held to
    /// (CLIENT-2587).
    ///
    /// # Errors
    ///
    /// [`Reading::of`]'s.
    pub fn reading_of_the_part(&self) -> Result<Option<Reading<'_>>, Refusal> {
        let Some(part) = &self.part else { return Ok(None) };
        let mut goes: Vec<Ispan> = Vec::new();
        for r in &self.text {
            goes.extend(shared(std::slice::from_ref(r), part));
        }
        Reading::of(&self.merged, clipped(&goes, 1, width(&goes) + 1), &self.recorded).map(Some)
    }

    /// Returns each gap that is open in what goes out, with every place at which it is.
    /// `sorts` says of each word that it is given whether it ends a line.
    ///
    /// # Errors
    ///
    /// [`Reading::state`]'s, `sorts`', and [`Refusal::HistoryBusy`] where the board does not
    /// say now whether somebody took words out by hand.
    pub fn open<'c>(&self, reading: &Reading<'c>, sorts: &Sorts<'_>) -> Result<Vec<Open<'c>>, Refusal> {
        let mut open = Vec::new();
        for ix in (0..reading.gaps().len()).filter(|ix| !self.shared.contains(ix)) {
            let (all, mut sites) = (reading.sites(ix), Vec::new());
            // The version that is gone on from has its own lines once: of several places, the
            // one that stands among the most of its words is the page's.
            let of_the_page = |site: &Site<'_>| self.base.as_ref().map_or(0, |base| width(&shared(site.reading.text(), base)));
            let page = all.iter().map(of_the_page).enumerate().max_by_key(|(at, words)| (*words, std::cmp::Reverse(*at))).map(|(at, _)| at);
            for (at, site) in all.into_iter().enumerate() {
                if self.is_open(&site, ix, page == Some(at), sorts)? {
                    sites.push(site);
                }
            }
            if !sites.is_empty() {
                open.push(Open { ix, sites });
            }
        }
        Ok(open)
    }

    /// Returns whether the gap `ix` is open at `site`, a passage that has it once; `page` says
    /// that it is the page's own.
    fn is_open(&self, site: &Site<'_>, ix: usize, page: bool, sorts: &Sorts<'_>) -> Result<bool, Refusal> {
        let reading = &site.reading;
        if reading.state_here(ix)? != State::Open || !(self.supersedes || self.taken(reading, ix)) {
            return Ok(false);
        }
        // What one side wrote and what the other took out beside it can meet in words that
        // each stand in some version: whether anybody has the two together is asked.
        if !self.stands && self.meets_still(reading, ix, site, sorts)? {
            return Ok(true);
        }
        // Words that are public as the merge wrote them ask nobody any more, whatever
        // is typed beside them; and neither do words that were only quoted, or whose
        // merge was taken back, while no line mixes them.
        if (!self.stands || self.went_out(reading, ix)) && !self.mixed(reading, ix, page, sorts)? {
            return Ok(false);
        }
        Ok(!self.is_public(reading, ix))
    }

    /// Returns each gap that has an answer on record that the text holds.
    fn answered(&self) -> Result<Vec<usize>, Refusal> {
        let reading = self.reading()?;
        let mut held = Vec::new();
        for ix in 0..reading.gaps().len() {
            if matches!(reading.state(ix)?, State::Settled { by: Some(_), .. }) {
                held.push(ix);
            }
        }
        Ok(held)
    }

    /// Returns whether what goes out takes anything of the gap `ix`: a word at its
    /// place, the two sides of an empty one, or lines whose order is at stake.
    fn taken(&self, reading: &Reading<'_>, ix: usize) -> bool {
        let Some(part) = &self.part else { return true };
        if reading.gaps()[ix].kind == GapKind::Moves {
            return !reading.choices(ix).iter().all(|laid| same_order(part, &laid.text));
        }
        let (from, to) = reading.place_here(ix);
        let text = reading.text();
        if from < to {
            return !shared(part, &clipped(text, from, to)).is_empty();
        }
        let ends = [clipped(text, from.saturating_sub(1), from), clipped(text, to, to + 1)];
        ends.iter().all(|end| !end.is_empty() && !shared(part, end).is_empty())
    }

    /// Returns whether the place of the gap `ix` reads as the merge alone wrote it:
    /// words of two sides in one line or beside each other, or two words side by side
    /// that no side has so, and that no version made since has so either. Moved lines read
    /// so where they stand in the order that the merge gave them.
    fn mixed(&self, reading: &Reading<'_>, ix: usize, page: bool, sorts: &Sorts<'_>) -> Result<bool, Refusal> {
        let gap = &reading.gaps()[ix];
        if gap.kind == GapKind::Moves {
            let now = reading.reads(ix);
            let mut held = reading.choices(ix).iter().map(|laid| same_order(&now, &laid.text));
            let in_this_order = |version: &[Ispan]| width(&shared(&now, version)) == width(&now) && same_order(&now, version);
            let as_merged = held.next() == Some(true) && held.all(|held| !held);
            let public = self.since.iter().any(|version| in_this_order(version)) || self.base.as_ref().is_some_and(|base| page && in_this_order(base) && self.is_of(reading, ix, base));
            return Ok(as_merged && !public);
        }
        let text = reading.text();
        // The words that one side alone has at the gap, as they stand.
        let mut typed: Vec<(u64, u64, u8)> = Vec::new();
        for (side, ispan) in &gap.ispans {
            let others: Vec<&Ispan> = gap.ispans.iter().filter(|(s, _)| s != side).map(|(_, other)| other).collect();
            for alone in ispan.without(others) {
                let mut at = 1u64;
                for r in text {
                    let (lo, hi) = (r.i_start.max(alone.i_start), r.reach().min(alone.reach()));
                    if r.origin == alone.origin && lo < hi {
                        typed.push((at + (lo - r.i_start), at + (hi - r.i_start), side.0));
                    }
                    at += r.width;
                }
            }
        }
        typed.sort_unstable();
        let composed: Vec<Ispan> = self.merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect();
        for pair in typed.windows(2).filter(|pair| pair[0].2 != pair[1].2) {
            let between = clipped(text, pair[0].1, pair[1].0);
            let one_line = between.is_empty() || (shared(&between, &composed).is_empty() && !breaks(sorts, &between)?);
            if one_line && !self.beside_in_a_version(text, (pair[0].1, pair[1].0), &composed, sorts)? {
                return Ok(true);
            }
        }
        // A seam: two words that stand side by side in the merge, and in no side.
        let sides = self.merged.side_ispans()?;
        let apart: Vec<&[Ispan]> = sides.iter().map(Vec::as_slice).collect();
        let beside = |pair: &[Ispan], text: &[Ispan]| stands_in(&joined(pair), text);
        let seams = seams(reading, ix, &pieces(&composed, &apart));
        let known: Vec<Vec<Ispan>> = sides.into_iter().chain(self.versions().map(<[Ispan]>::to_vec)).collect();
        Ok(seams.iter().any(|pair| beside(pair, text) && !known.iter().any(|other| beside(pair, other)) && !self.by_hand(pair)) || self.runs_mixed(reading, ix, &composed, &known))
    }

    /// Returns whether the two words of `pair` came to stand side by side by what somebody
    /// took out between them: both are the page's own, in its order, and neither was put
    /// into the draft from elsewhere.
    fn by_hand(&self, pair: &[Ispan; 2]) -> bool {
        let History::Told { puts, only_quoted: true, .. } = &self.history else { return false };
        self.in_its_order(pair) && puts.iter().all(|put| hull(&put.words(), pair).is_none())
    }

    /// Returns whether the lines at the gap `ix` stand there as `version`'s own: in the run
    /// of the merge's text that they lie in, as far as it goes on in the merge's order,
    /// nothing is another's.
    fn is_of(&self, reading: &Reading<'_>, ix: usize, version: &[Ispan]) -> bool {
        let composed: Vec<Ispan> = self.merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect();
        let (from, to) = reading.place_here(ix);
        // Each piece of the text that the merge has, by where the text has it and where
        // the merge does.
        let mut pieces: Vec<(u64, u64, Ispan)> = Vec::new();
        let mut at = 1u64;
        for r in reading.text() {
            for piece in shared(std::slice::from_ref(r), &composed) {
                if let Some((in_the_merge, _)) = hull(&composed, std::slice::from_ref(&piece)) {
                    pieces.push((at + (piece.i_start - r.i_start), in_the_merge, piece));
                }
            }
            at += r.width;
        }
        let (Some(first), Some(last)) = (pieces.iter().position(|(at, _, piece)| at + piece.width > from), pieces.iter().rposition(|(at, _, _)| *at < to)) else { return true };
        let mut run = (first, last);
        while run.0 > 0 && pieces[run.0 - 1].1 < pieces[run.0].1 {
            run.0 -= 1;
        }
        while run.1 + 1 < pieces.len() && pieces[run.1 + 1].1 > pieces[run.1].1 {
            run.1 += 1;
        }
        pieces[run.0..=run.1.max(run.0)].iter().all(|(_, _, piece)| piece.without(version).is_empty())
    }

    /// Returns the versions that may have the merge's words as it wrote them.
    fn versions(&self) -> impl Iterator<Item = &[Ispan]> {
        self.since.iter().chain(&self.base).map(Vec::as_slice)
    }

    /// Returns whether a version has the word of `text` before the ordinal `pair.0` and the
    /// one at `pair.1` as they stand here: side by side where they do so here, or in one
    /// line with nothing of the merge between them.
    fn beside_in_a_version(&self, text: &[Ispan], pair: (u64, u64), composed: &[Ispan], sorts: &Sorts<'_>) -> Result<bool, Refusal> {
        let (first, second) = (clipped(text, pair.0 - 1, pair.0), clipped(text, pair.1, pair.1 + 1));
        for version in self.versions() {
            let seconds = ordinals_of(version, &second);
            for at in ordinals_of(version, &first) {
                let behind = at + 1;
                let Some(next) = seconds.iter().copied().filter(|next| *next >= behind).min() else { continue };
                if next == behind {
                    return Ok(true);
                }
                let between = clipped(version, behind, next);
                if pair.0 < pair.1 && shared(&between, composed).is_empty() && !breaks(sorts, &between)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Returns whether a version that the draft was published as since the landing holds
    /// every word of the gap `ix` that the text has.
    fn went_out(&self, reading: &Reading<'_>, ix: usize) -> bool {
        let words: Vec<Ispan> = reading.gaps()[ix].ispans.iter().map(|(_, ispan)| ispan.clone()).collect();
        let here = shared(reading.text(), &words);
        !here.is_empty() && self.since.iter().any(|version| width(&shared(&here, version)) == width(&here))
    }

    /// Returns whether the text has the words of a gap at a line's edge and the change
    /// of the other side that they meet, with all that the merge has between the two, and
    /// none of `known`, the sides and the versions since, has them so.
    fn runs_mixed(&self, reading: &Reading<'_>, ix: usize, composed: &[Ispan], known: &[Vec<Ispan>]) -> bool {
        if reading.gaps()[ix].kind != GapKind::Line {
            return false;
        }
        let (from, to) = reading.place_in(ix, composed);
        let stands = |from: u64, to: u64| {
            let run = clipped(composed, from, to);
            stands_in(&run, reading.text()) && !known.iter().any(|other| stands_in(&run, other))
        };
        let near = reading.gaps().iter().enumerate().filter(|(other, gap)| *other != ix && gap.kind != GapKind::Moves);
        let mut runs: Vec<(u64, u64)> = near.map(|(other, _)| reading.place_in(other, composed)).map(|(lo, hi)| (from.min(lo), to.max(hi))).collect();
        // A removal is a point in the merged text: the word before it and the one behind.
        runs.push((from.saturating_sub(1).max(1), (to + 1).min(width(composed) + 1)));
        runs.into_iter().any(|(from, to)| stands(from, to))
    }

    /// Returns whether a version has the place of the gap `ix` as it reads now: one that
    /// the draft was published as since the landing, or, for words that were brought from
    /// elsewhere, the one that is gone on from.
    fn is_public(&self, reading: &Reading<'_>, ix: usize) -> bool {
        let (from, to) = reading.place_here(ix);
        let run = clipped(reading.text(), from.saturating_sub(1).max(1), (to + 1).min(width(reading.text()) + 1));
        // Whether moved lines stand so as the page's own was asked with their order.
        let goes_on = !self.stands && reading.gaps()[ix].kind != GapKind::Moves;
        self.since.iter().chain(self.base.iter().filter(|_| goes_on)).any(|version| stands_in(&run, version))
    }
}

/// Returns whether `version` has `run`, word for word, in one piece.
fn stands_in(run: &[Ispan], version: &[Ispan]) -> bool {
    let first = clipped(run, 1, 2);
    ordinals_of(version, &first).into_iter().any(|at| clipped(version, at, at + width(run)) == run)
}

/// Returns each ordinal at which `text` has `word`, the first position of it.
fn ordinals_of(text: &[Ispan], word: &[Ispan]) -> Vec<u64> {
    let Some(word) = word.first() else { return Vec::new() };
    let mut at = 1u64;
    let mut out = Vec::new();
    for r in text {
        if r.origin == word.origin && r.i_start <= word.i_start && word.i_start < r.reach() {
            out.push(at + (word.i_start - r.i_start));
        }
        at += r.width;
    }
    out
}

/// The switches of a merge that was made with none.
fn switches_by_default() -> (bool, bool) {
    let options = Options::default();
    (options.dedup, options.retype)
}

/// Returns the switches that `merged` was composed with.
fn switches(merged: &Merged) -> (bool, bool) {
    (merged.inputs.options.dedup, merged.inputs.options.retype)
}

/// Returns whether the two are one merge: the same head and sides, composed with the same
/// switches. With others it can have both sides' words where it had them once.
fn is_one(merged: &Merged, other: &Merged) -> bool {
    merged.key == other.key && switches(merged) == switches(other)
}

/// Returns `pair` as the one ispan it is where the two follow each other.
fn joined(pair: &[Ispan]) -> Vec<Ispan> {
    clipped(pair, 1, width(pair) + 1)
}

/// Returns the words that stand side by side wherever two pieces of the merged text,
/// `pieces`, meet at the gap `ix`: at its two ends, or the two that meet where it is empty,
/// and within it, since its place can take in changes of both sides.
fn seams(reading: &Reading<'_>, ix: usize, pieces: &[Ispan]) -> Vec<[Ispan; 2]> {
    let (from, to) = reading.place_in(ix, pieces);
    let mut at = 1u64;
    let mut out = Vec::new();
    for two in pieces.windows(2) {
        at += two[0].width;
        if from <= at && at <= to {
            let word = |r: &Ispan, i: u64| Ispan::new(r.origin.clone(), i, 1);
            out.push([word(&two[0], two[0].reach() - 1), word(&two[1], two[1].i_start)]);
        }
    }
    out
}

// ── at a publication, and at a draft ──────────────────────────────────────

/// Returns each merge that came into what a publication would put out: its first
/// draft's words as `e` read them, whole or, where `chosen`, the part of them that
/// `inputs` selects. `marker` is that draft's merge marker and `source` the document that it
/// was made from, where the caller read them, and `known` a merge that it holds composed.
///
/// # Errors
///
/// [`came_in`]'s.
pub fn going_out(p: &Publisher<'_>, kind: &Address, inputs: &publication::Inputs, e: &publication::Enumeration, chosen: bool, marker: Option<&MergeMarker>, source: Option<&Address>, known: Option<(&Address, u64, &Merged)>) -> Result<Vec<Came>, Unsure> {
    let text = ispans_of(&e.image)?;
    let part: Option<Vec<Ispan>> = chosen.then(|| inputs.selection.iter().map(|r| Ispan::new(r.origin.clone(), r.i_start, r.width)).collect());
    let base = match &e.base {
        Some(base) => Some((&base.member, ispans_of(&base.image)?)),
        None => None,
    };
    let drafts: Vec<Address> = inputs.named_drafts().cloned().collect();
    let going = Going {
        drafts: &drafts,
        text: &text,
        part: part.as_deref(),
        base: base.as_ref().map(|(member, words)| (*member, words.as_slice())),
        marker,
        source,
        supersedes: !inputs.supersede.is_empty(),
        known,
    };
    came_in(p.board, Some(p.token), p.account, kind, going)
}

/// Returns each merge that a private side of `merged` brings into its text: a merged
/// draft, or another account's, whose own gaps the composition cannot see.
///
/// # Errors
///
/// [`came_in`]'s.
pub(super) fn brought_by_sides(reader: &Reader<'_>, account: &str, merged: &Merged) -> Result<Vec<Came>, Unsure> {
    let text: Vec<Ispan> = merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect();
    let going = Going { drafts: &[], text: &text, part: None, base: None, marker: None, source: None, supersedes: false, known: None };
    let mut walk = Walk::of(reader, &merged.inputs.kind, account, going);
    walk.sides(merged, None, merged.as_of, BACK)?;
    // A gap that the merge itself has is asked of it.
    walk.came.insert(0, Came::landed(merged.clone(), merged.inputs.doc.clone(), merged.as_of));
    walk.share()?;
    Ok(walk.came.split_off(1))
}

/// Returns `came`, a merge as it stands in a draft, and behind it each merge that a private
/// side of it brings into that text.
///
/// # Errors
///
/// [`came_in`]'s.
pub fn with_brought(board: &Board, token: Option<&Token>, account: &str, came: Came) -> Result<Vec<Came>, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let drafts = [came.into.clone()];
    let going = Going { drafts: &drafts, text: &came.text, part: None, base: None, marker: None, source: None, supersedes: false, known: None };
    let mut walk = Walk::of(&reader, &came.merged.inputs.kind, account, going);
    walk.sides(&came.merged, Some(&came.into), came.at, BACK)?;
    walk.came.insert(0, came.clone());
    walk.share()?;
    Ok(walk.came)
}

/// Returns the newest version that a publication of `draft` made past the position
/// `since`, with the position it was made at.
///
/// # Errors
///
/// [`Unsure`], a row that the board lost among them: it may be of that publication.
pub fn version_of(board: &Board, token: Option<&Token>, draft: &Address, since: u64) -> Result<Option<(Address, u64)>, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let rows = rows_of(&reader, &draft.to_string())?;
    let mut made = rows.publications.iter().rev().filter(|(at, member, drafts)| *at > since && first_of(member, drafts) == Some(draft));
    match made.next() {
        Some((at, member, _)) => Ok(Some((member.clone(), *at))),
        None if rows.lost => Err(rows_gone()),
        None => Ok(None),
    }
}

/// Returns each stretch of `draft`, as it stands, that the version `member` has not: its
/// first position, how many there are, and the document that the words were written in.
///
/// # Errors
///
/// The reads'.
pub fn lacking(board: &Board, token: Option<&Token>, draft: &Address, member: &Address) -> Result<Vec<(u64, u64, Address)>, Refusal> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let now = ispans_of(&reader.imaged(draft, None)?.ispans)?;
    let version = ispans_of(&reader.imaged(member, None)?.ispans)?;
    let records = owners_records(&reader, &now)?;
    let mut out: Vec<(u64, u64, Address)> = Vec::new();
    let mut at = 1u64;
    for r in &now {
        for piece in r.without(&version) {
            // A word that was published since is looked for under the address that it was
            // published at.
            let mut done = at + (piece.i_start - r.i_start);
            for published in mapped(std::slice::from_ref(&piece), &records) {
                for missing in published.without(&version) {
                    let from = done + (missing.i_start - published.i_start);
                    match out.last_mut() {
                        Some(last) if last.0 + last.1 == from && last.2 == piece.origin => last.1 += missing.width,
                        _ => out.push((from, missing.width, piece.origin.clone())),
                    }
                }
                done += published.width;
            }
        }
        at += r.width;
    }
    Ok(out)
}

/// Returns the draft whose text a publication put out first, of the documents that its
/// row names behind the version: behind the page as well where it made one.
fn first_of<'d>(member: &Address, named: &'d [Address]) -> Option<&'d Address> {
    let page = reads::trunk_of(member);
    match named.first() {
        Some(first) if Some(first) == page.as_ref() => named.get(1),
        first => first,
    }
}

/// Returns the version of `doc` that a merge of the draft `side` was published as, where
/// nothing was changed in the side since.
///
/// # Errors
///
/// [`Unsure`].
pub fn went_in(board: &Board, token: Option<&Token>, doc: &Address, side: &Address) -> Result<Option<Address>, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let rows = rows_of(&reader, &side.to_string())?;
    let Some((at, member, named)) = rows.publications.iter().rev().find(|(_, member, _)| version_components(doc, member).is_some()) else { return Ok(None) };
    let meta = reader.metadata(side, None)?;
    if meta.arranged_at.position().is_none_or(|changed| changed > *at) {
        return Ok(None);
    }
    let first = first_of(member, named);
    if first == Some(side) {
        // Its own publication moves its base to the version; a merge's that was
        // published from the head leaves the base where it was (CLIENT-2496).
        return Ok((meta.base.as_deref() != Some(member.to_string().as_str())).then(|| member.clone()));
    }
    let Some(first) = first else { return Ok(None) };
    let landed = rows_of(&reader, &first.to_string())?.landings;
    let text = side.to_string();
    Ok(landed.iter().any(|l| l.draft == *first && l.at < *at && l.sides.contains(&text)).then(|| member.clone()))
}

/// Returns the merge of `side` that the version `member` was published from, with the
/// version's words for its text and the position it was made at; `None` where the
/// board's rows name no landing of it.
///
/// # Errors
///
/// [`came_in`]'s.
pub fn taken_in(board: &Board, token: Option<&Token>, account: &str, kind: &Address, member: &Address, side: &Address) -> Result<Option<(Came, u64)>, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let rows = rows_of(&reader, &member.to_string())?;
    let Some((at, _, named)) = rows.publications.iter().find(|(_, made, _)| made == member) else {
        return if rows.lost { Err(rows_gone()) } else { Ok(None) };
    };
    let words = ispans_of(&reader.imaged(member, None)?.ispans)?;
    let drafts: Vec<Address> = named.clone();
    let going = Going { drafts: &drafts, text: &words, part: None, base: None, marker: None, source: None, supersedes: false, known: None };
    let text = side.to_string();
    for draft in named {
        let rows = rows_of(&reader, &draft.to_string())?;
        let of_the_side = |l: &&Landing| l.draft == *draft && l.at < *at && (l.sides.contains(&text) || (l.sides.is_empty() && draft == side));
        if let Some(landing) = rows.landings.iter().rev().find(of_the_side) {
            return Ok(Some((Walk::of(&reader, kind, account, going).taken(landing, 0)?, *at)));
        }
    }
    Ok(None)
}

/// Returns the merge of `side` into `doc` that the version `member` holds, with the
/// version's words for its text and the position it was made at: as it was landed, where
/// the board's rows name the draft that the version was published from ([`taken_in`]),
/// and else as the head before the version and the side compose. `None` where the
/// version has no head before it.
///
/// # Errors
///
/// [`came_in`]'s.
pub fn of_version(board: &Board, token: Option<&Token>, account: &str, kind: &Address, doc: &Address, side: &Side, member: &Address) -> Result<Option<(Came, u64)>, Unsure> {
    if let Some(landed) = taken_in(board, token, account, kind, member, side.address())? {
        return Ok(Some(landed));
    }
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let version = member.to_string();
    let Some(numbers) = version.strip_prefix(&format!("{doc}.")) else { return Ok(None) };
    // The version before it on the trunk, or the one that a daughter lies under.
    let trunk = numbers.split('.').next().and_then(|n| n.parse::<u64>().ok()).unwrap_or_default();
    let before = if numbers.contains('.') { trunk } else { trunk.saturating_sub(1) };
    let Some(head) = (before > 0).then(|| parse_address(&format!("{doc}.{before}"))).flatten() else { return Ok(None) };
    let made = reader.metadata(member, None)?.at.unwrap_or_default();
    let past = matches!(side, Side::Draft { .. }).then(|| made.saturating_sub(1));
    let side = match side {
        Side::Draft { at, .. } => Side::Draft { at: at.clone(), position: past },
        other => other.clone(),
    };
    let inputs = Inputs { doc: doc.clone(), head, base: None, sides: vec![side], options: Options::default(), kind: kind.clone() };
    let merged = match reads::compose_landed(&reader, &inputs, past) {
        Err(Refusal::NotAPosition { nearest: Some(nearest), .. }) => reads::compose_landed(&reader, &inputs, Some(nearest))?,
        other => other?,
    };
    let came = Came::landed(merged, member.clone(), made);
    Ok(Some((read_in(board, token, account, kind, &came, member)?, made)))
}

/// Returns the version that a claim of `account`'s own says has taken the place of
/// `daughter`, `None` where none does.
///
/// # Errors
///
/// The claims' read's.
pub fn superseded_by(board: &Board, token: Option<&Token>, account: &str, daughter: &Address) -> Result<Option<Address>, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let claims = reader.in_claims(daughter)?;
    Ok(claims.iter().filter(|claim| claim.active && account_of(&claim.home).as_deref() == Some(account)).find_map(|claim| parse_address(&claim.new)))
}

/// Returns `came` with the version `member`'s words for its text.
///
/// # Errors
///
/// [`came_in`]'s.
pub fn read_in(board: &Board, token: Option<&Token>, account: &str, kind: &Address, came: &Came, member: &Address) -> Result<Came, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let words = ispans_of(&reader.imaged(member, None)?.ispans)?;
    let drafts = [came.into.clone()];
    let going = Going { drafts: &drafts, text: &words, part: None, base: None, marker: None, source: None, supersedes: false, known: None };
    let walk = Walk::of(&reader, kind, account, going);
    let (text, _) = walk.under_merged_addresses(&came.merged, true)?;
    Ok(Came { text, part: None, since: Vec::new(), base: None, ..came.clone() }.as_chosen()?)
}

/// A merge as it stands in the draft that it was landed in.
#[derive(Debug, Clone)]
pub struct Stood {
    /// The merge.
    pub came: Came,
    /// The position that the draft was read at.
    pub as_of: u64,
    /// The draft, as the board served it.
    image: Vec<ImageIspan>,
}

/// Returns whether a version was made after `as_of` past `head`, `newest` being the newest
/// version of its document: a report read at `as_of` knew of no such head.
///
/// # Errors
///
/// The versions' reads'.
pub fn head_moved_since(board: &Board, token: Option<&Token>, head: &Address, newest: &Address, as_of: u64) -> Result<bool, Refusal> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let mut head = head.clone();
    while head != *newest {
        let Some(next) = reads::next_trunk_member(&head) else { break };
        if reader.metadata(&next, None)?.at.is_some_and(|made| made > as_of) {
            return Ok(true);
        }
        head = next;
    }
    Ok(false)
}

/// Returns the mark of the merge landing that stands in `draft`: its marker, or, where
/// the board records no base for it, the landing that its rows leave standing.
///
/// # Errors
///
/// [`came_in`]'s.
pub fn mark_of(board: &Board, token: Option<&Token>, draft: &Address) -> Result<Option<MergeMarker>, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let meta = reader.metadata(draft, None)?;
    match meta.base {
        Some(_) => Ok(Reader::marker(&meta, draft)?.cloned()),
        None if meta.published => Ok(None),
        None => Ok(landings::standing_mark(&reader, draft)?),
    }
}

/// Reads the merge whose landing `marker` marks in `draft`, with the draft as it
/// stands.
///
/// # Errors
///
/// [`came_in`]'s.
pub fn stood(board: &Board, token: Option<&Token>, account: &str, kind: &Address, draft: &Address, marker: &MergeMarker) -> Result<Stood, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    let image = reader.imaged(draft, None)?;
    let as_of = image.as_of.ok_or_else(|| own_fault_face("a draft's image has no position", format!("the image of {draft}")))?;
    let text = ispans_of(&image.ispans)?;
    let drafts = [draft.clone()];
    let going = Going { drafts: &drafts, text: &text, part: None, base: None, marker: Some(marker), source: None, supersedes: false, known: None };
    let landing = Landing { draft: draft.clone(), at: marker.at.unwrap_or(as_of), row: marker.at.unwrap_or(as_of), head: marker.head.clone(), sides: marker.sides.clone() };
    let came = Walk::of(&reader, kind, account, going).taken(&landing, 0)?;
    Ok(Stood { came, as_of, image: image.ispans })
}

/// What the merger chose at the gaps of a composition: the text by it, and how the record
/// places each of those gaps, by its place among the composition's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The text.
    pub text: Vec<Ispan>,
    /// Each gap's placement and who chose it.
    pub placed: BTreeMap<usize, (Placement, ResolvedBy)>,
}

impl Carried {
    /// Returns `merged`, a composition that no choice went into, as it was composed.
    pub fn nothing(merged: &Merged) -> Carried {
        Carried { text: merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect(), placed: BTreeMap::new() }
    }

    /// Returns `merged` as it is to be landed: this text, each gap settled as the record
    /// then says.
    pub fn laid(&self, merged: &Merged) -> Merged {
        let mut merged = merged.clone();
        if self.placed.is_empty() {
            return merged;
        }
        for (ix, (placement, by)) in &self.placed {
            merged.settle(*ix, placement, by);
        }
        merged.lay(self.text.clone());
        merged
    }

    /// Returns `merged` as it stands once it was landed so in `into` at `at`.
    ///
    /// # Errors
    ///
    /// [`Came::as_chosen`]'s.
    pub fn landed(self, merged: Merged, into: Address, at: u64) -> Result<Came, Refusal> {
        Came::landed(merged, into, at).landed_again(at, self.text, &self.placed).as_chosen()
    }
}

impl Stood {
    /// Returns whether `merged` is the merge that was landed: the same head, the same sides
    /// as they stood by then, and the same switches. A side that the merge was landed in
    /// changed by that landing alone.
    pub fn is_of(&self, merged: &Merged) -> bool {
        let landed = &self.came.merged;
        let other_sides = |m: &Merged| -> Vec<(Address, Option<SideState>)> {
            m.record.sides.iter().filter(|side| *side.address() != self.came.into).map(|side| (side.address().clone(), side.arranged())).collect()
        };
        landed.inputs.head == merged.inputs.head && other_sides(landed) == other_sides(merged) && switches(landed) == switches(merged)
    }

    /// Returns what the merger had settled in the draft, carried into `merged`, the merge
    /// composed anew because a side changed since the landing.
    ///
    /// A gap keeps what stood there where the new composition has it as the landing had it:
    /// the same words of each side, between the same words, reading the same as it is laid.
    /// It is `by` who settled one where the words alone show it. Every other gap is the new
    /// composition's own, and open.
    ///
    /// # Errors
    ///
    /// [`Reading::of`]'s and [`told::states`]'.
    pub fn carried_into(&self, board: &Board, token: Option<&Token>, merged: &Merged, by: &ResolvedBy) -> Result<Carried, Refusal> {
        let mut carried = Carried::nothing(merged);
        let before = self.came.reading()?;
        let states = told::states(board, token, &self.came, &before, Some(&self.came.into))?;
        let after = Reading::of(merged, carried.text.clone(), &Recorded::default())?;
        let mut orders = BTreeMap::new();
        let mut places = Vec::new();
        for (ix, gap) in after.gaps().iter().enumerate() {
            let same = |was: &Gap| (was.kind, &was.ispans, &was.after, &was.before, &was.spots) == (gap.kind, &gap.ispans, &gap.after, &gap.before, &gap.spots);
            let Some(was) = before.gaps().iter().position(same) else { continue };
            let State::Settled { placed, by: whom } = &states[was] else { continue };
            // Where the merger put words is told by nothing that is carried.
            if before.sites(was).iter().any(|site| site.reading.put_elsewhere(was)) {
                continue;
            }
            match placed {
                Placement::Order(sides) if gap.kind == GapKind::Moves => {
                    orders.insert(ix, Answer::Order(sides.clone()));
                }
                _ if gap.kind == GapKind::Moves => continue,
                _ if before.choices(was).first().map(|laid| &laid.reads) != after.choices(ix).first().map(|laid| &laid.reads) => continue,
                _ => places.push((ix, before.reads(was))),
            }
            carried.placed.insert(ix, (placed.clone(), whom.clone().unwrap_or_else(|| by.clone())));
        }
        match after.relaid(&BTreeMap::new(), &orders)? {
            Ok(relaid) => carried.text = relaid.text,
            // An order that the new composition does not take is asked anew.
            Err(_) => carried.placed.retain(|ix, _| !orders.contains_key(ix)),
        }
        for (ix, words) in places {
            let (from, to) = after.place_in(ix, &carried.text);
            carried.text = spliced(&carried.text, from, to, &words);
        }
        Ok(carried)
    }

    /// Returns the merge as it is to be landed over the draft: `text`, with each gap of
    /// `placed` settled as the record then says.
    pub fn over_the_draft(&self, text: Vec<Ispan>, placed: &BTreeMap<usize, (Placement, ResolvedBy)>) -> Merged {
        let mut merged = self.came.merged.clone();
        for (ix, (placement, by)) in placed {
            merged.settle(*ix, placement, by);
        }
        merged.lay(text);
        merged.as_of = self.as_of;
        // Where the draft is a side of the merge, the landing's change is told against
        // it as it stands.
        if let Some(k) = merged.inputs.sides.iter().position(|side| *side.address() == self.came.into) {
            if let Some(map) = merged.maps.get_mut(k + 1) {
                map.ispans.clone_from(&self.image);
            }
        }
        merged
    }
}

// ── the rows ──────────────────────────────────────────────────────────────

/// One landing of a merge, as the board's row names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Landing {
    draft: Address,
    /// The position it was made at, by which its record and its marker name it.
    at: u64,
    /// The position of the row that has it stand: its own, or a later one's that put it
    /// back once it was taken out.
    row: u64,
    head: String,
    sides: Vec<String>,
}

impl Landing {
    fn marker(&self) -> MergeMarker {
        MergeMarker { sides: self.sides.clone(), head: self.head.clone(), head_copied: None, at: Some(self.at) }
    }

    /// Returns whether `later` landed the same head and sides in the same draft again.
    fn is_again(&self, later: &Landing) -> bool {
        self != later && self.draft == later.draft && self.head == later.head && self.sides == later.sides
    }
}

/// What the rows under one address say.
#[derive(Default)]
struct Rows {
    landings: Vec<Landing>,
    /// Each re-arrangement that names no merge: its draft and its position.
    plain: Vec<(Address, u64)>,
    /// Each write that can bring words into a draft from elsewhere.
    brought: Vec<(Address, u64)>,
    /// Those among them that put words in by their address, wherever they stand: a copy,
    /// and a removal that is taken back.
    copied: Vec<(Address, u64)>,
    /// Each publication: its position, the version it made, the drafts it names.
    publications: Vec<(u64, Address, Vec<Address>)>,
    /// Each write that puts words into a draft by their address or sets them in another
    /// order, a merge's landing left out.
    put: Vec<(Address, u64)>,
    /// Each write that types words in a draft.
    typed: Vec<(Address, u64)>,
    /// Whether the board lost any of them.
    lost: bool,
}

/// Reads the rows under `under`.
///
/// # Errors
///
/// A page that got no answer, that the board refuses while it rebuilds its feed, or
/// one of whose rows names a document or a side by no address; [`Unsure::Lost`] where
/// the feed no longer reaches back.
fn rows_of(reader: &Reader<'_>, under: &str) -> Result<Rows, Unsure> {
    let mut rows = Rows::default();
    let (mut since, mut limit) = (0, PAGE);
    loop {
        let query = ChangesQuery { since, under: Some(under), drafts: true, limit: Some(limit) };
        let page = match reader.changes(&query).map_err(|halt| Unsure::Unread(halt.into()))? {
            ChangesAnswer::Page(page) => page,
            ChangesAnswer::TooLarge { fits } => {
                limit = fits;
                continue;
            }
            ChangesAnswer::Closed => return Err(Unsure::Unread(reads::session_ended("walking the change feed", OnEnd::Rerun))),
            ChangesAnswer::HistoryReclaimed { .. } => return Err(Unsure::Lost("the board's change feed no longer reaches back to when the draft was made".to_string())),
        };
        for row in &page.changes {
            let unread = |what: &str| Unsure::Unread(reads::unread_row(row, what).into());
            let docs = answers::row_docs(row).ok_or_else(|| unread("a row names a document by no address"))?;
            let marker = answers::marker_of(row).map_err(|_| unread("a row's merge names a side by no address"))?;
            let at = row["at"].as_u64().ok_or_else(|| unread("a row has no position"))?;
            let named: Vec<Address> = docs.iter().filter_map(|doc| parse_address(doc)).collect();
            match (row["op"].as_str(), named.first()) {
                (Some("set_arrangement"), Some(draft)) => {
                    rows.brought.push((draft.clone(), at));
                    match marker.filter(|_| row["merge"].is_object()) {
                        Some(MergeMarker { sides, head, at: put_back, .. }) => rows.landings.push(Landing { draft: draft.clone(), at: put_back.unwrap_or(at), row: at, head, sides }),
                        None => {
                            rows.plain.push((draft.clone(), at));
                            rows.put.push((draft.clone(), at));
                        }
                    }
                }
                (Some(op @ ("copy" | "reinstate" | "rearrange" | "stage" | "version" | "fork")), Some(draft)) => {
                    rows.brought.push((named.last().unwrap_or(draft).clone(), at));
                    rows.brought.push((draft.clone(), at));
                    if matches!(op, "copy" | "reinstate") {
                        rows.copied.push((draft.clone(), at));
                    }
                    if matches!(op, "copy" | "reinstate" | "rearrange") {
                        rows.put.push((draft.clone(), at));
                    }
                }
                (Some("insert"), Some(draft)) => rows.typed.push((draft.clone(), at)),
                // A landing's row (`land`) makes versions too, and is passed over
                // rightly: it quotes what a file gets from a sealed change and
                // publishes no draft's text but its own record's, so no version
                // that it made is one that a merge of a draft went out as.
                (Some("publish"), Some(member)) => rows.publications.push((at, member.clone(), named[1..].to_vec())),
                (None, _) | (Some("set_arrangement"), None) => rows.lost = true,
                _ => {}
            }
        }
        since = page.last;
        if !page.more {
            return Ok(rows);
        }
    }
}

// ── the merges ────────────────────────────────────────────────────────────

/// Whether the passages that a draft quotes each stand so in a version.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quotes {
    No,
    /// They do, and whole lines of the draft's own part them.
    OnLines,
    /// They do, and what parts two of them has a line's end and no line of its own.
    Loosely,
}

/// Words whose merges are looked for: those that go out, or those of a private side as it
/// was merged.
#[derive(Clone, Copy)]
struct Words<'w> {
    /// The draft that they are of, then each that is named beside it.
    drafts: &'w [Address],
    text: &'w [Ispan],
    /// The version that the draft goes on from.
    base: Option<&'w [Ispan]>,
    /// The merge marker of the draft, where it was read and has one.
    marker: Option<&'w MergeMarker>,
    /// The document that the draft was made from, where that was read.
    source: Option<&'w Address>,
    /// The position that they stood so at, where it is not only now.
    until: Option<u64>,
    /// Whether the draft holds them so still.
    as_it_stands: bool,
    /// Whether they are a side's.
    of_a_side: bool,
    /// Whether they are what goes out, asked in the place of a side's words that the board
    /// does not tell as they stood: every word of the side that is at stake is among them.
    stand_in: bool,
    /// Whether any of them can have been put into the draft by its address.
    quotes: bool,
}

impl Words<'_> {
    /// Returns the words that were not typed in the draft itself.
    fn from_elsewhere(&self) -> Vec<Ispan> {
        self.text.iter().filter(|r| Some(&r.origin) != self.drafts.first()).cloned().collect()
    }

    /// Returns the words that were not typed in the draft itself and that `known` does not
    /// explain: none where they are the version's that the draft goes on from, in its
    /// order, and else those that neither has.
    fn unexplained(&self, known: &[Vec<Ispan>]) -> Vec<Ispan> {
        let quoted = self.from_elsewhere();
        if quoted.is_empty() || self.base.is_some_and(|base| is_part_of(&quoted, base)) {
            return Vec::new();
        }
        if known.is_empty() {
            return quoted;
        }
        let known: Vec<Ispan> = known.iter().flatten().chain(self.base.into_iter().flatten()).cloned().collect();
        quoted.iter().flat_map(|r| r.without(&known)).collect()
    }

    /// Returns whether one hand typed them all, in the draft or in one that is named beside
    /// it: a merge has the words of two.
    fn typed(&self) -> bool {
        let first = self.text.first().map(|r| &r.origin);
        first.is_none_or(|first| self.drafts.contains(first)) && self.text.iter().all(|r| Some(&r.origin) == first)
    }

    fn stood_by(&self, at: u64) -> bool {
        self.until.is_none_or(|until| at <= until)
    }
}

/// What the walk of one publication's words knows by now.
struct Walk<'a, 'r> {
    reader: &'r Reader<'a>,
    kind: &'r Address,
    account: &'r str,
    going: Going<'r>,
    came: Vec<Came>,
    /// The landings that their records told, with no composition of theirs.
    passed: Vec<on_record::Passed>,
    seen: Vec<Landing>,
    /// The landings that the words looked at now were found to be of, by their draft and
    /// position.
    of: Vec<(Address, u64)>,
    /// The rows read, by what they lie under.
    rows: RefCell<BTreeMap<String, Rc<Rows>>>,
    /// The draft whose words are looked at now, where they were quoted.
    quoting: Option<Quoting>,
}

/// The writes that put words into a draft, each with whether it set the whole of it and the
/// draft that it was made in.
type Writes = Vec<(u64, bool, Address)>;

/// What was read of a draft's past.
#[derive(Clone)]
struct Read {
    /// It, then each private draft that it was copied from.
    drafts: Vec<Address>,
    /// The words of the version that the first of them was made from. A publication on a page
    /// of its own goes on from none, and its draft had the words of this one all the same.
    made_of: Option<Vec<Ispan>>,
    writes: Writes,
    /// The draft before and after each write; `None` where the board gave one of them up.
    puts: Result<Option<Vec<Put>>, Refusal>,
}

/// The draft that a merge is looked for in, as [`Walk::history`] asks of it.
#[derive(Clone)]
struct Quoting {
    draft: Address,
    /// The position that its words stood so at, where it is not only now.
    until: Option<u64>,
    /// Whether it goes on from a version.
    goes_on: bool,
    /// Its history as the board has it, once it was read. Each landing that is asked reads it
    /// under the addresses that it knows the words by.
    told: Rc<RefCell<Option<Read>>>,
}

/// Returns each merge that came into what goes out, for `account`, whose own records
/// under `kind` say what was chosen in it.
///
/// # Errors
///
/// [`Unsure`]: what stands in the way of telling it. The session's end is among
/// them, as [`Refusal::SessionEnded`].
pub fn came_in(board: &Board, token: Option<&Token>, account: &str, kind: &Address, going: Going<'_>) -> Result<Vec<Came>, Unsure> {
    let reader = Reader::new(board, token, OnEnd::Rerun);
    came_in_through(&reader, account, kind, going)
}

/// Finds them through `reader`.
pub(super) fn came_in_through(reader: &Reader<'_>, account: &str, kind: &Address, going: Going<'_>) -> Result<Vec<Came>, Unsure> {
    let mut walk = Walk::of(reader, kind, account, going);
    let words = Words { drafts: going.drafts, text: going.text, base: going.base.map(|(_, words)| words), marker: going.marker, source: going.source, until: None, as_it_stands: true, of_a_side: false, stand_in: false, quotes: true };
    walk.run(&words, BACK)?;
    walk.share()?;
    Ok(walk.came)
}

impl<'a, 'r> Walk<'a, 'r> {
    fn of(reader: &'r Reader<'a>, kind: &'r Address, account: &'r str, going: Going<'r>) -> Walk<'a, 'r> {
        Walk { reader, kind, account, going, came: Vec::new(), passed: Vec::new(), seen: Vec::new(), of: Vec::new(), rows: RefCell::default(), quoting: None }
    }

    /// Reads the rows under `under`, once.
    fn rows_under(&self, under: &str) -> Result<Rc<Rows>, Unsure> {
        if let Some(rows) = self.rows.borrow().get(under) {
            return Ok(Rc::clone(rows));
        }
        let rows = Rc::new(rows_of(self.reader, under)?);
        self.rows.borrow_mut().insert(under.to_string(), Rc::clone(&rows));
        Ok(rows)
    }

    /// Leaves each gap that several merges have, the same words of the same sides, to one of
    /// them, asked there wherever the words stand: to the first that stands in what goes out,
    /// the one of its first draft before those that are named or that a side brings. A gap
    /// that the rules settled in one merge is left to it by none: another, composed with
    /// other switches, can have both sides' words where that one has them once.
    ///
    /// Of merges that were only quoted, the one is asked whose answer the text holds, and
    /// else the first.
    fn share(&mut self) -> Result<(), Unsure> {
        let mut answered: Vec<Vec<usize>> = Vec::new();
        for came in &self.came {
            answered.push(if came.stands { Vec::new() } else { came.answered()? });
        }
        // Each gap that is asked, by the merge and its place among that merge's.
        let mut asked: Vec<(usize, usize)> = Vec::new();
        let mut order: Vec<(usize, usize)> = Vec::new();
        for rank in 0..3 {
            for (k, came) in self.came.iter().enumerate() {
                let gaps = came.merged.composed.gaps.iter().enumerate().filter(|(_, gap)| !by_the_rules(gap)).map(|(ix, _)| ix);
                order.extend(gaps.filter(|ix| rank == if came.stands { 0 } else if answered[k].contains(ix) { 1 } else { 2 }).map(|ix| (k, ix)));
            }
        }
        let gap = |(k, ix): (usize, usize)| &self.came[k].merged.composed.gaps[ix];
        let mut shared: Vec<Vec<usize>> = vec![Vec::new(); self.came.len()];
        for one in order {
            if asked.iter().any(|other| other.0 != one.0 && meeting::is_the_same(gap(*other), gap(one))) {
                shared[one.0].push(one.1);
            } else {
                asked.push(one);
            }
        }
        for (came, shared) in self.came.iter_mut().zip(shared) {
            came.shared = shared;
        }
        Ok(())
    }

    /// Finds the merges that came into `words`.
    fn run(&mut self, words: &Words<'_>, back: usize) -> Result<(), Unsure> {
        let outer = std::mem::take(&mut self.of);
        let quoting = words.drafts.first().map(|draft| Quoting { draft: draft.clone(), until: words.until, goes_on: words.base.is_some(), told: Rc::default() });
        let asked = std::mem::replace(&mut self.quoting, quoting);
        let found = self.found_in(words, back);
        self.quoting = asked;
        self.of.splice(0..0, outer);
        found
    }

    fn found_in(&mut self, words: &Words<'_>, back: usize) -> Result<(), Unsure> {
        let plain = words.unexplained(&[]).is_empty();
        let mut lost = false;
        // Whether words were put into the draft by their address since it was made, or
        // since a merge set the whole of it.
        let mut copied = false;
        // Whether they were so in the draft that it was made from.
        let mut inherited = false;
        if plain || words.marker.is_some() || words.of_a_side {
            for draft in words.drafts {
                let rows = self.rows_under(&draft.to_string())?;
                lost |= rows.lost;
                self.landed_in(draft, &rows, words, back)?;
                if words.drafts.first() == Some(draft) {
                    copied = copied_into(draft, &rows, words);
                    if let Some(source) = words.source {
                        let made = rows.brought.iter().filter(|(d, _)| d == draft).map(|(_, at)| *at).min();
                        inherited = self.came_with(source, &Words { until: made.or(words.until), ..*words }, back)?;
                    }
                }
            }
            // A marker that no row of the draft's own explains came with the copy, or
            // its row is lost.
            let marked = words.marker.filter(|marker| !self.seen.iter().any(|l| l.head == marker.head && words.drafts.contains(&l.draft)));
            if let (Some(marker), Some(draft)) = (marked, words.drafts.first()) {
                if lost {
                    let publications = self.rows_under(&draft.to_string())?.publications.clone();
                    let landing = Landing { draft: draft.clone(), at: marker.at.unwrap_or(u64::MAX), row: marker.at.unwrap_or(u64::MAX), head: marker.head.clone(), sides: marker.sides.clone() };
                    self.take(&landing, true, &publications, back)?;
                } else {
                    self.copied_from(draft, words, back)?;
                }
            }
        }
        let typed = words.typed();
        let left = if plain || !words.quotes { Vec::new() } else { self.left(words)? };
        if !left.is_empty() || ((copied || inherited) && !typed) {
            let looked_for = if left.is_empty() { words.from_elsewhere() } else { left };
            lost |= self.quoted(words, &looked_for, copied, inherited, back)?;
        } else if lost && plain && self.of.is_empty() && !typed {
            return Err(rows_gone());
        }
        // What the rows no longer say, the words that are left would have to.
        if lost && !typed {
            let left = if plain { Vec::new() } else { self.left(words)? };
            if !left.is_empty() || self.of.is_empty() {
                return Err(rows_gone());
            }
        }
        Ok(())
    }

    /// Returns the words that no merge found so far was made of.
    fn left(&self, words: &Words<'_>) -> Result<Vec<Ispan>, Unsure> {
        let mut known = Vec::new();
        for came in self.came.iter().filter(|came| self.of.contains(&(came.into.clone(), came.at))) {
            known.push(came.merged.base_ispans()?);
            known.extend(came.merged.side_ispans()?);
        }
        known.extend(self.passed_texts()?);
        let left = words.unexplained(&known);
        if left.is_empty() || known.is_empty() {
            return Ok(left);
        }
        // The same words under the addresses that they were published at since.
        let all = known.concat();
        known.push(mapped(&all, &owners_records(self.reader, &all)?));
        Ok(words.unexplained(&known))
    }

    /// Takes up each landing that `rows`, the rows of `draft`, name by the time that
    /// `words` stood so: the last of them as one that stands, unless it was taken back.
    fn landed_in(&mut self, draft: &Address, rows: &Rows, words: &Words<'_>, back: usize) -> Result<(), Unsure> {
        let before = |at: u64| words.stood_by(at);
        let mut landings: Vec<&Landing> = rows.landings.iter().filter(|l| l.draft == *draft && before(l.row)).collect();
        landings.sort_by_key(|l| l.row);
        let Some(last) = landings.last().copied() else { return Ok(()) };
        // A landing sets the whole text, so what an earlier one brought stands no more,
        // unless something was brought into the draft again since.
        let again = rows.brought.iter().any(|(d, at)| d == draft && *at > last.row && before(*at));
        // Of a draft that is named beside the one that goes out, words can have been quoted
        // while an earlier one stood.
        let first = words.drafts.first().filter(|first| *first != draft && words.drafts.contains(draft));
        let taken = first.map(|first| self.rows_under(&first.to_string())).transpose()?;
        let while_it_stood = |k: usize| {
            let (from, to) = (landings[k].row, landings.get(k + 1).map_or(u64::MAX, |next| next.row));
            taken.as_ref().is_some_and(|rows| rows.lost || rows.brought.iter().any(|(d, at)| Some(d) == first && (from..to).contains(at) && before(*at)))
        };
        let mut repeated: Vec<(&Landing, &Landing)> = Vec::new();
        for (k, landing) in landings.iter().enumerate().filter(|(k, landing)| **landing == last || again || while_it_stood(*k)) {
            // One merge landed again in the draft is asked as it was landed last.
            if let Some(later) = landings[k + 1..].iter().rev().find(|later| landing.is_again(later)) {
                repeated.push((landing, later));
                continue;
            }
            let stands = *landing == last && self.stands(draft, landing, rows, words)?;
            self.take(landing, stands, &rows.publications, back)?;
        }
        for (landing, later) in repeated.into_iter().rev() {
            if !self.reads_otherwise(landing, later)? {
                continue;
            }
            let at = self.came.len();
            self.take(landing, false, &rows.publications, back)?;
            let known = |came: &Came| self.came[..at].iter().any(|other| other.into == came.into && is_one(&other.merged, &came.merged));
            if self.came.get(at).is_some_and(known) {
                self.came.remove(at);
            }
        }
        Ok(())
    }

    /// Returns whether `landing` can have read otherwise than `later`, the last landing of
    /// the same head and sides in the same draft, which was taken up before it: a side was
    /// changed since, or the rules settled a gap there, which other switches leave open.
    fn reads_otherwise(&self, landing: &Landing, later: &Landing) -> Result<bool, Unsure> {
        if landing.sides.is_empty() {
            return Ok(true);
        }
        for side in landing.sides.iter().filter_map(|side| parse_address(side)) {
            let version = reads::trunk_of(&side).is_some_and(|trunk| trunk != side);
            if !version && self.reader.metadata(&side, None)?.arranged_at.position().is_some_and(|changed| changed > landing.row) {
                return Ok(true);
            }
        }
        if self.passed_otherwise(later) {
            return Ok(true);
        }
        let came = self.came.iter().find(|came| (&came.into, came.at) == (&later.draft, later.at));
        Ok(came.is_some_and(|came| switches(&came.merged) != switches_by_default() || came.merged.composed.gaps.iter().any(by_the_rules)))
    }

    /// Returns whether `landing`, the last in `draft`, stands in its words.
    ///
    /// It does until a write that names no merge puts the draft back to how it stood
    /// before: what is brought back after that is asked as words that were quoted are.
    /// Where the board no longer holds the states that would show it, it is taken to stand.
    fn stands(&self, draft: &Address, landing: &Landing, rows: &Rows, words: &Words<'_>) -> Result<bool, Unsure> {
        let since = |at: u64| at > landing.row && words.stood_by(at);
        let Some(first) = rows.plain.iter().filter(|(d, at)| d == draft && since(*at)).map(|(_, at)| *at).min() else { return Ok(true) };
        let read = || -> Result<bool, Refusal> {
            let before = match landings::before(self.reader, draft, landing.at, "the position before the landing")? {
                landings::Before::Stood { image, .. } => image,
                landings::Before::Unregistered => return Ok(true),
            };
            let after = landings::arranged_at(self.reader, draft, first, "the position of a write past the landing")?;
            let states = [ispans_of(before.ispans())?, ispans_of(after.ispans())?].concat();
            let records = owners_records(self.reader, &states)?;
            Ok(reads::mapped_image(&before, &records)? != reads::mapped_image(&after, &records)?)
        };
        match read() {
            Ok(stands) => Ok(stands),
            Err(Refusal::HistoryReclaimed { .. }) => Ok(true),
            Err(other) => Err(other.into()),
        }
    }

    /// Takes up the merges that came into `draft` with the copy it was made by.
    fn copied_from(&mut self, draft: &Address, words: &Words<'_>, back: usize) -> Result<(), Unsure> {
        let meta = self.reader.metadata(draft, None)?;
        let Some(source) = meta.source.as_deref().and_then(parse_address) else { return Ok(()) };
        self.came_with(&source, &Words { until: meta.at, ..*words }, back)?;
        Ok(())
    }

    /// Takes up the merges that had come into `source`, the document that a draft was made
    /// from, by the time that `words` say, and into what that one was made from. Answers
    /// whether words had been put into any of them by their address. A version brings
    /// nothing: what it says is public.
    fn came_with(&mut self, source: &Address, words: &Words<'_>, back: usize) -> Result<bool, Unsure> {
        if back == 0 || reads::trunk_of(source).is_some_and(|trunk| trunk != *source) {
            return Ok(false);
        }
        let meta = self.reader.metadata(source, None)?;
        if meta.published {
            return Ok(false);
        }
        let rows = self.rows_under(&source.to_string())?;
        let found = self.of.len();
        self.landed_in(source, &rows, words, back - 1)?;
        if rows.lost && self.of.len() == found {
            return Err(rows_gone());
        }
        let copied = copied_into(source, &rows, words);
        let further = match meta.source.as_deref().and_then(parse_address) {
            Some(before) => self.came_with(&before, &Words { until: meta.at, ..*words }, back - 1)?,
            None => false,
        };
        Ok(copied || further)
    }

    /// Takes up the landings of the account's drafts whose words are among `left`, the
    /// words that nothing found so far explains. Answers whether the board lost a row
    /// that could have named another.
    ///
    /// Words that a landing in the draft itself, or in one it was copied from, explains
    /// are asked of that one alone. Of one merge that was landed in several drafts, the
    /// one is asked whose answers the text holds. An account's merges are many, and each
    /// that is composed again costs a dozen reads, so their records are read first, all
    /// together: a landing is passed over where the words of its gaps are others
    /// ([`touches`]), and where every passage stands as it is quoted in a version, and
    /// is public so already ([`Walk::quotes_versions`]) — but for one that left an order to
    /// a choice. The merge has moved lines in the head's own order until somebody chooses, so
    /// a version that has them so does not tell whether they were quoted from there.
    fn quoted(&mut self, words: &Words<'_>, left: &[Ispan], copied: bool, inherited: bool, back: usize) -> Result<bool, Unsure> {
        let rows = self.rows_under(&format!("{}.0", self.account))?;
        let Some(draft) = words.drafts.first() else { return Ok(rows.lost) };
        // Only what was landed by the time the last words came in can be among them. What
        // was brought into another account's draft, its own rows alone say.
        let last = rows.brought.iter().filter(|(d, at)| d == draft && words.stood_by(*at)).map(|(_, at)| *at).max();
        let last = last.or(words.until).or(words.of_a_side.then_some(u64::MAX));
        let origins: Vec<&Address> = left.iter().map(|r| &r.origin).collect();
        let mut landings: Vec<&Landing> = rows.landings.iter().filter(|l| words.stood_by(l.at) && (rows.lost || last.is_some_and(|last| l.at < last) || l.draft == *draft)).collect();
        landings.sort_by_key(|l| std::cmp::Reverse(l.row));
        // The rows of the named drafts are among these, and those of the private
        // drafts that the first was copied from.
        for named in words.drafts {
            if !self.of.iter().any(|(into, _)| into == named) {
                self.landed_in(named, &rows, words, back)?;
            }
        }
        let mut inherited = inherited;
        for (source, at) in self.copies_of(draft, &rows)? {
            let then = Words { until: Some(at), ..*words };
            self.landed_in(&source, &rows, &then, back)?;
            inherited |= copied_into(&source, &rows, &then);
        }
        let copied = copied || inherited || copied_into(draft, &rows, words);
        if !copied && !self.of.is_empty() && self.left(words)?.is_empty() {
            return Ok(rows.lost);
        }
        let own = self.came.len();
        let mut asked: Vec<&Landing> = Vec::new();
        for landing in landings {
            if self.seen.contains(landing) || words.drafts.contains(&landing.draft) {
                continue;
            }
            let doc = parse_address(&landing.head).and_then(|head| reads::trunk_of(&head));
            let of_the_merge = |origin: &Address| doc.as_ref() == Some(origin) || landing.draft == *origin || landing.sides.iter().any(|side| *side == origin.to_string());
            // A side's words can stand in what goes out as they were published since.
            if !words.stand_in && !origins.iter().any(|origin| of_the_merge(origin)) {
                continue;
            }
            asked.push(landing);
        }
        if asked.is_empty() {
            return Ok(rows.lost);
        }
        let mut drafts: Vec<Address> = Vec::new();
        for landing in &asked {
            if !drafts.contains(&landing.draft) {
                drafts.push(landing.draft.clone());
            }
        }
        let records = record::linked_to_any(self.reader, self.kind, &drafts, self.account)?;
        let mut public = None;
        for (k, landing) in asked.iter().copied().enumerate() {
            // One merge landed again in a draft is asked as it was landed last.
            let later = self.seen.iter().find(|later| landing.is_again(later)).or(asked[..k].iter().copied().find(|later| landing.is_again(later)));
            if let Some(later) = later {
                if !self.reads_otherwise(landing, later)? {
                    continue;
                }
            }
            let on_record = record::standing_among(&records, &landing.draft, &landing.marker(), landing.at);
            if let Some(record) = on_record {
                if !touches(words.text, record) {
                    continue;
                }
                let orders = record.gaps.iter().any(|gap| gap.kind == GapKind::Moves && gap.resolved_by != Some(ResolvedBy::Rule));
                if !orders {
                    let public = match public {
                        Some(public) => public,
                        None => *public.insert(self.quotes_versions(words)?),
                    };
                    let hidden = |loose: bool| meeting::may_hide(words.text, record, loose);
                    if matches!(public, Quotes::OnLines if !hidden(false)) || matches!(public, Quotes::Loosely if !hidden(true)) {
                        continue;
                    }
                }
            }
            self.take_by(landing, on_record.cloned(), false, &rows.publications, back)?;
        }
        let mut quoted: Vec<(usize, Came)> = Vec::new();
        for came in self.came.split_off(own) {
            // The merge that stands in the draft is asked wherever its words do.
            if !came.stands && self.came.iter().any(|other| other.stands && is_one(&other.merged, &came.merged)) {
                continue;
            }
            let held = came.answered()?.len();
            match quoted.iter_mut().find(|(_, other)| is_one(&other.merged, &came.merged)) {
                Some((most, other)) if held > *most => (*most, *other) = (held, came),
                Some(_) => {}
                None => quoted.push((held, came)),
            }
        }
        self.came.extend(quoted.into_iter().map(|(_, came)| came));
        Ok(rows.lost)
    }

    /// Returns how the words of the draft that is looked at now came into it, `merged` among
    /// them: each write that put some in by their address or set the whole of it, since it was
    /// made and in each private draft that it was copied from.
    fn history(&self, merged: &Merged) -> Result<History, Unsure> {
        let Some(quoting) = &self.quoting else { return Ok(History::Unasked) };
        let told = quoting.told.borrow().clone();
        let read = match told {
            Some(read) => read,
            None => quoting.told.borrow_mut().insert(self.past_of(quoting)?).clone(),
        };
        // What stands around a removal was public before the two sides were: it has one address.
        let made_of = read.made_of;
        let puts = match read.puts {
            Ok(Some(puts)) => puts,
            Ok(None) => {
                let account = self.rows_under(&format!("{}.0", self.account))?;
                let since = self.first_like(merged, &account)?;
                let later: Vec<_> = read.writes.iter().filter(|(at, _, _)| since.is_none_or(|since| *at > since)).collect();
                let quotations = later.iter().all(|(_, whole, _)| !whole).then_some(later.len());
                return Ok(History::Gone { quotations, drafts: read.drafts, made_of });
            }
            Err(busy) => return Ok(History::Unread { busy, made_of }),
        };
        let only_quoted = quoting.goes_on && read.drafts.len() == 1 && puts.iter().all(|put| !put.whole);
        let known = |put: Put| -> Result<Put, Unsure> { Ok(Put { before: self.as_merged(merged, &put.before)?, then: self.as_merged(merged, &put.then)?, whole: put.whole }) };
        Ok(History::Told { puts: puts.into_iter().map(known).collect::<Result<_, _>>()?, only_quoted, made_of })
    }

    /// Reads the writes that put words into the draft of `quoting`, and the draft before and
    /// after each: of a few, each of them two reads of a past state.
    fn past_of(&self, quoting: &Quoting) -> Result<Read, Unsure> {
        const WRITES: usize = 16;
        let account = self.rows_under(&format!("{}.0", self.account))?;
        let mut drafts = vec![(quoting.draft.clone(), quoting.until)];
        drafts.extend(self.copies_of(&quoting.draft, &account)?.into_iter().map(|(source, at)| (source, Some(at))));
        let mut writes: Writes = Vec::new();
        for (draft, until) in &drafts {
            let rows = self.rows_under(&draft.to_string())?;
            let of_it = |(d, at): &&(Address, u64)| d == draft && until.is_none_or(|until| *at <= until);
            writes.extend(rows.copied.iter().filter(of_it).map(|(_, at)| (*at, false, draft.clone())));
            writes.extend(rows.plain.iter().filter(of_it).map(|(_, at)| (*at, true, draft.clone())));
            writes.extend(rows.landings.iter().filter(|l| l.draft == *draft && until.is_none_or(|until| l.row <= until)).map(|l| (l.row, true, draft.clone())));
        }
        writes.sort_by_key(|(at, _, _)| *at);
        let made_of = self.made_of(&drafts[drafts.len() - 1].0)?;
        let puts = match if writes.len() > WRITES { Ok(None) } else { self.puts(&writes) } {
            Ok(puts) => Ok(puts),
            Err(Unsure::Unread(busy @ Refusal::HistoryBusy)) => Err(busy),
            Err(other) => return Err(other),
        };
        Ok(Read { drafts: drafts.into_iter().map(|(draft, _)| draft).collect(), made_of, writes, puts })
    }

    /// Reads the words of the version that `draft` was made from, `None` where it was made
    /// from none that this reader can read.
    fn made_of(&self, draft: &Address) -> Result<Option<Vec<Ispan>>, Unsure> {
        let source = self.reader.metadata(draft, None)?.source.as_deref().and_then(parse_address);
        let Some(version) = source.filter(|source| reads::trunk_of(source).is_some_and(|trunk| trunk != *source)) else { return Ok(None) };
        match self.going.base {
            Some((base, words)) if *base == version => Ok(Some(words.to_vec())),
            _ => match self.reader.imaged(&version, None) {
                Ok(image) => Ok(Some(ispans_of(&image.ispans)?)),
                Err(Refusal::Unreadable(_)) => Ok(None),
                Err(other) => Err(other.into()),
            },
        }
    }

    /// Reads the draft before and after each of `writes`; `None` where the board gave one of
    /// those states up.
    fn puts(&self, writes: &Writes) -> Result<Option<Vec<Put>>, Unsure> {
        let stood = |draft: &Address, at: u64| -> Result<Option<Vec<Ispan>>, Unsure> {
            match self.reader.imaged(draft, Some(at)) {
                Ok(image) => Ok(Some(ispans_of(&image.ispans)?)),
                Err(Refusal::HistoryReclaimed { .. }) => Ok(None),
                Err(other) => Err(other.into()),
            }
        };
        let mut puts = Vec::new();
        for (at, whole, draft) in writes {
            let before = match self.position_before(draft, *at) {
                Ok(before) => stood(draft, before)?,
                Err(Unsure::Lost(_)) => None,
                Err(other) => return Err(other),
            };
            let (Some(before), Some(then)) = (before, stood(draft, *at)?) else { return Ok(None) };
            puts.push(Put { before, then, whole: *whole });
        }
        Ok(Some(puts))
    }

    /// Returns the position of the first landing that can have the words of `merged` meet as
    /// that has them: the first one in `rows`, the account's, since its head and its sides
    /// were made. `None` where nothing says when.
    fn first_like(&self, merged: &Merged, rows: &Rows) -> Result<Option<u64>, Unsure> {
        let mut made = 0;
        for version in std::iter::once(&merged.inputs.head).chain(merged.inputs.sides.iter().map(Side::address)) {
            let Some(at) = self.reader.metadata(version, None)?.at else { return Ok(None) };
            made = made.max(at);
        }
        Ok(rows.landings.iter().map(|l| l.at).filter(|at| *at > made).min())
    }

    /// Returns each private draft that `draft` was copied from, and from that one its
    /// own, each with the position it was copied at.
    fn copies_of(&self, draft: &Address, rows: &Rows) -> Result<Vec<(Address, u64)>, Unsure> {
        let mut out = Vec::new();
        let mut of = draft.clone();
        while out.len() < BACK && !rows.landings.is_empty() {
            let meta = self.reader.metadata(&of, None)?;
            let Some(source) = meta.source.as_deref().and_then(parse_address) else { break };
            if account_of(&source.to_string()).as_deref() != Some(self.account) || self.reader.metadata(&source, None)?.published {
                break;
            }
            out.push((source.clone(), meta.at.unwrap_or(u64::MAX)));
            of = source;
        }
        Ok(out)
    }

    /// Returns whether every passage that goes out from elsewhere stands so in a version,
    /// word for word, each on lines of its own among the draft's own words: whatever the
    /// passage says, it is public as it reads. A few passages are looked for, in the first
    /// and the last of the versions that have them.
    fn quotes_versions(&self, words: &Words<'_>) -> Result<Quotes, Unsure> {
        const PASSAGES: usize = 8;
        let (text, Some(draft)) = (words.text, words.drafts.first().filter(|_| words.as_it_stands)) else { return Ok(Quotes::No) };
        let mut passages: Vec<(u64, u64)> = Vec::new();
        let mut at = 1u64;
        for r in text {
            let to = at + r.width;
            if r.origin != *draft {
                match passages.last_mut() {
                    Some(last) if last.1 == at => last.1 = to,
                    _ => passages.push((at, to)),
                }
            }
            at = to;
        }
        if passages.is_empty() || passages.len() > PASSAGES {
            return Ok(Quotes::No);
        }
        let between: Vec<(u64, u64)> = passages.windows(2).map(|pair| (pair[0].1, pair[1].0 - pair[0].1)).collect();
        let words = if between.is_empty() { Vec::new() } else { self.reader.values_by_ordinal(draft, &between)? };
        if words.iter().any(|words| !words.iter().any(|word| word.as_slice() == b"\n")) {
            return Ok(Quotes::No);
        }
        let on_lines = words.iter().all(|words| meeting::has_a_line(&words.iter().map(|word| told::Sort::of(Some(word))).collect::<Vec<_>>(), false, false));
        let mut read: Vec<(Address, Vec<Ispan>)> = Vec::new();
        for (from, to) in passages {
            let passage = clipped(text, from, to);
            let holders = self.reader.read(&frames::find_docs_containing(&draft.to_string(), from, 1), None)?;
            let holders = answers::addrs(&holders).unwrap_or_default();
            let versions: Vec<Address> = holders.iter().filter_map(|doc| parse_address(doc)).filter(|doc| reads::trunk_of(doc).is_some_and(|trunk| trunk != *doc)).collect();
            let mut found = false;
            for version in versions.first().into_iter().chain(versions.last().filter(|_| versions.len() > 1)) {
                if !read.iter().any(|(known, _)| known == version) {
                    match self.reader.imaged(version, None) {
                        Ok(image) => read.push((version.clone(), ispans_of(&image.ispans)?)),
                        Err(Refusal::Unreadable(_)) => continue,
                        Err(other) => return Err(other.into()),
                    }
                }
                let words = &read.iter().find(|(known, _)| known == version).expect("read above").1;
                found |= stands_in(&passage, words);
            }
            if !found {
                return Ok(Quotes::No);
            }
        }
        Ok(if on_lines { Quotes::OnLines } else { Quotes::Loosely })
    }

    /// Returns what stands on record of `landing`.
    fn record_of(&self, landing: &Landing) -> Result<Option<Record>, Unsure> {
        let account = account_of(&landing.draft.to_string()).unwrap_or_else(|| self.account.to_string());
        Ok(record::landing_record_through(self.reader, self.kind, &landing.draft, &landing.marker(), &account)?)
    }

    /// Returns what was written on record of `landing` when it was made, whether it was
    /// taken back since or not.
    fn record_written(&self, landing: &Landing) -> Result<Option<Record>, Unsure> {
        let account = account_of(&landing.draft.to_string()).unwrap_or_else(|| self.account.to_string());
        Ok(record::written_of(self.reader, self.kind, &landing.draft, &landing.marker(), &account)?)
    }

    /// Takes up `landing` and the merges that its private sides hold: it is composed as it
    /// was made and kept, or passed where its record tells enough ([`on_record`]).
    fn take(&mut self, landing: &Landing, stands: bool, publications: &[(u64, Address, Vec<Address>)], back: usize) -> Result<(), Unsure> {
        let on_record = self.record_asked(landing)?;
        self.take_by(landing, on_record, stands, publications, back)
    }

    /// Composes `landing` as it was made and returns it, the merges that its private sides
    /// hold taken up beside it.
    ///
    /// # Errors
    ///
    /// [`came_in`]'s, where it cannot be composed: what its record tells is no composition.
    fn taken(mut self, landing: &Landing, back: usize) -> Result<Came, Unsure> {
        let on_record = self.record_asked(landing)?;
        self.compose(landing, on_record, true, &[], back)?;
        self.came.pop().ok_or_else(|| own_fault_face("a landing was not taken up", format!("the landing at {} in {}", landing.at, landing.draft)).into())
    }

    /// Reads what stands on record of `landing`, `None` too where nothing of it is asked for:
    /// it was taken up already, or the rules settled every gap of it.
    fn record_asked(&self, landing: &Landing) -> Result<Option<Record>, Unsure> {
        let by_the_rules = self.known(landing).is_some_and(|merged| merged.composed.gaps.iter().all(|gap| gap.settled));
        let seen = self.seen.iter().any(|seen| (&seen.draft, seen.at) == (&landing.draft, landing.at));
        if by_the_rules || seen { Ok(None) } else { self.record_of(landing) }
    }

    /// Returns `landing`'s merge where the caller holds it composed, with no choice in it.
    fn known(&self, landing: &Landing) -> Option<&Merged> {
        self.going.known.filter(|(draft, at, merged)| **draft == landing.draft && *at == landing.at && merged.inputs.options.resolutions.is_empty()).map(|(_, _, merged)| merged)
    }

    /// [`Walk::take`], `on_record` read already.
    fn take_by(&mut self, landing: &Landing, on_record: Option<Record>, stands: bool, publications: &[(u64, Address, Vec<Address>)], back: usize) -> Result<(), Unsure> {
        let this = (landing.draft.clone(), landing.at);
        if !self.of.contains(&this) {
            self.of.push(this);
        }
        if self.seen.iter().any(|seen| (&seen.draft, seen.at) == (&landing.draft, landing.at)) {
            return Ok(());
        }
        self.seen.push(landing.clone());
        let before = (self.came.len(), self.passed.len(), self.seen.len());
        let ended = |unsure: &Unsure| matches!(unsure, Unsure::Unread(Refusal::SessionEnded(_)));
        if let Some(record) = on_record.as_ref().filter(|record| self.has_no_gap(landing, record, publications)) {
            match self.brought(landing, record, back) {
                Ok(()) => {
                    self.pass(landing, on_record);
                    return Ok(());
                }
                Err(unsure) if ended(&unsure) => return Err(unsure),
                Err(_) => self.back_to(before),
            }
        }
        let Err(unsure) = self.compose(landing, on_record.clone(), stands, publications, back) else { return Ok(()) };
        if ended(&unsure) {
            return Err(unsure);
        }
        self.back_to(before);
        let told = on_record.map_or_else(|| self.record_written(landing), |record| Ok(Some(record))).and_then(|written| {
            let known = self.told_by_record(landing, written.as_ref(), stands, publications, back)?;
            Ok(known.then_some(written))
        });
        match told {
            Ok(Some(on_record)) => {
                self.pass(landing, on_record);
                Ok(())
            }
            Err(other) if ended(&other) => Err(other),
            // Why the merge cannot be composed is what stands in the way.
            Ok(None) | Err(_) => Err(unsure),
        }
    }

    /// Forgets what was taken up since `before`: a part of what could not be told whole.
    fn back_to(&mut self, before: (usize, usize, usize)) {
        self.came.truncate(before.0);
        self.passed.truncate(before.1);
        self.seen.truncate(before.2);
    }

    /// Composes `landing` as it was made and keeps it, and then the merges that its private
    /// sides hold.
    fn compose(&mut self, landing: &Landing, on_record: Option<Record>, stands: bool, publications: &[(u64, Address, Vec<Address>)], back: usize) -> Result<(), Unsure> {
        let merged = match self.known(landing) {
            Some(merged) => merged.clone(),
            None => {
                let (sides, past) = self.sides_of(landing, on_record.as_ref())?;
                self.composed(landing, on_record.as_ref(), &sides, past)?
            }
        };
        let mut recorded = on_record.as_ref().map(|r| Recorded::of(&r.gaps)).unwrap_or_default();
        if recorded.gaps.values().any(|(placed, _)| *placed == Placement::Own) {
            recorded.left = match self.reader.imaged(&landing.draft, Some(landing.at)) {
                Ok(image) => Some(ispans_of(&image.ispans)?),
                Err(Refusal::HistoryReclaimed { .. }) => None,
                Err(other) => return Err(other.into()),
            };
        }
        let open = merged.composed.gaps.iter().any(|gap| !gap.settled);
        let (text, part) = self.under_merged_addresses(&merged, open)?;
        let (since, base) = if open { (self.versions_since(&merged, landing, publications)?, self.gone_on_from(&merged)?) } else { (Vec::new(), None) };
        let supersedes = self.going.supersedes && stands;
        let came = Came { merged: merged.clone(), into: landing.draft.clone(), at: landing.at, recorded, stands, since, base, text, part, supersedes, shared: Vec::new(), history: History::Unasked };
        let mut came = came.as_chosen()?;
        // The past of the draft is read where a gap goes by it and nowhere else: the board
        // makes few such reads at once.
        if open && !stands && came.asks_its_history()? {
            came.history = self.history(&merged)?;
        }
        self.came.push(came);
        self.sides(&merged, Some(&landing.draft), landing.at, back)
    }

    /// Takes up the merges that each private side of `merged` brings, landed or composed at
    /// `at`: those that came into that side's words as they were merged, looked for as if
    /// it went out itself. `into` is the draft of the landing: a merge landed in its own
    /// side took that as it stood before.
    fn sides(&mut self, merged: &Merged, into: Option<&Address>, at: u64, back: usize) -> Result<(), Unsure> {
        if back == 0 {
            return Ok(());
        }
        let (texts, base) = (merged.side_ispans()?, merged.base_ispans()?);
        for (k, side) in merged.inputs.sides.iter().enumerate() {
            let (side, read_at) = match side {
                Side::Draft { at, position } => (at, *position),
                Side::Fork(fork) => (fork, None),
                Side::Member(_) => continue,
            };
            let meta = self.reader.metadata(side, None)?;
            if meta.published {
                continue;
            }
            let Some(text) = texts.get(k + 1) else { continue };
            let until = read_at.unwrap_or(at).min(if into == Some(side) { at.saturating_sub(1) } else { at });
            let as_it_stands = meta.arranged_at.position().is_some_and(|changed| changed <= until);
            let source = meta.source.as_deref().and_then(parse_address);
            let words = Words { drafts: std::slice::from_ref(side), text, base: Some(&base), marker: None, source: source.as_ref(), until: Some(until), as_it_stands, of_a_side: true, stand_in: false, quotes: true };
            self.run(&words, back - 1)?;
        }
        Ok(())
    }

    /// Returns the sides that `landing` composed, and the position that they are to be
    /// read at, where one of them changed since.
    fn sides_of(&self, landing: &Landing, on_record: Option<&Record>) -> Result<(Vec<Side>, Option<u64>), Unsure> {
        let changed = |side: &Address| -> Result<Option<u64>, Refusal> { Ok(self.reader.metadata(side, None)?.arranged_at.position()) };
        if let Some(record) = on_record {
            let mut past = None;
            for side in &record.sides {
                match side {
                    SideAt::Draft { at, position: Some(read_at), .. } if changed(at)?.is_some_and(|now| now > *read_at) => past = Some(*read_at),
                    SideAt::Fork { at, arranged } if past.is_none() && arranged.moved(record::SideState::of(changed(at)?), Some(landing.at)) => {
                        past = Some(if *at == landing.draft { self.position_before(at, landing.at)? } else { landing.at });
                    }
                    _ => {}
                }
            }
            let sides = record.sides.iter().filter_map(SideAt::side).map(|side| match side {
                Side::Draft { at, .. } => Side::Draft { at, position: past },
                other => other,
            });
            return Ok((sides.collect(), past));
        }
        let unread = |what: &str, address: &str| Unsure::Unread(own_fault_face("a landing's row does not read", format!("{what} {address:?}")));
        let head = parse_address(&landing.head).ok_or_else(|| unread("the head", &landing.head))?;
        let doc = reads::trunk_of(&head).ok_or_else(|| unread("the head", &landing.head))?;
        let owner = account_of(&doc.to_string());
        // A merge landed in its own side names none.
        let own = [landing.draft.to_string()];
        let named: &[String] = if landing.sides.is_empty() { &own } else { &landing.sides };
        let mut sides = Vec::new();
        let mut past = None;
        for side in named {
            let at = parse_address(side).ok_or_else(|| unread("the side", side))?;
            if version_components(&doc, &at).is_some() {
                sides.push(Side::Member(at));
                continue;
            }
            // As it stood when the merge was landed; before that where the merge was
            // landed in it.
            if at == landing.draft {
                past = Some(self.position_before(&at, landing.at)?);
            } else if past.is_none() && changed(&at)?.is_some_and(|now| now > landing.at) {
                past = Some(landing.at);
            }
            sides.push(if account_of(side) == owner { Side::Draft { at, position: None } } else { Side::Fork(at) });
        }
        for side in &mut sides {
            if let Side::Draft { position, .. } = side {
                *position = past;
            }
        }
        Ok((sides, past))
    }

    /// Returns the position at which `draft` stood before the commit at `at`.
    fn position_before(&self, draft: &Address, at: u64) -> Result<u64, Unsure> {
        let below = at.saturating_sub(1);
        match self.reader.metadata(draft, Some(below)) {
            Ok(_) => Ok(below),
            Err(Refusal::NotAPosition { nearest: Some(nearest), .. }) => Ok(nearest),
            Err(other) => Err(other.into()),
        }
    }

    /// Composes `landing` again, no choice in it.
    ///
    /// The switches it was made with are on its record. Where it has none, they are
    /// those by which the merge composes to what the landing left in the draft, and
    /// where none does, a line that both sides added alike is taken to be kept twice
    /// if the draft has it twice.
    fn composed(&self, landing: &Landing, on_record: Option<&Record>, sides: &[Side], past: Option<u64>) -> Result<Merged, Unsure> {
        let unread = || Unsure::Unread(own_fault_face("a landing's row names no version", format!("the head {:?}", landing.head)));
        let head = parse_address(&landing.head).ok_or_else(unread)?;
        let doc = reads::trunk_of(&head).ok_or_else(unread)?;
        let inputs = |dedup: bool, retype: bool| Inputs { doc: doc.clone(), head: head.clone(), base: None, sides: sides.to_vec(), options: Options { dedup, retype, ..Options::default() }, kind: self.kind.clone() };
        let compose = |inputs: &Inputs| reads::compose_landed(self.reader, inputs, past);
        if let Some(record) = on_record {
            return Ok(compose(&inputs(record.values.dedup, record.values.retype))?);
        }
        let first = compose(&inputs(true, false))?;
        if first.composed.values.applied.is_empty() {
            return Ok(first);
        }
        let text = self.going.text;
        let twice = first.record.deduped().iter().any(|kept| kept.dropped.iter().any(|(_, ispan)| hull(text, std::slice::from_ref(ispan)).is_some()));
        if twice {
            return Ok(compose(&inputs(false, false))?);
        }
        Ok(first)
    }

    /// Returns what goes out under the addresses that `merged` knows its words by: a
    /// draft's words that were published since have the ones they were published at.
    fn under_merged_addresses(&self, merged: &Merged, open: bool) -> Result<(Vec<Ispan>, Option<Vec<Ispan>>), Unsure> {
        let (text, part) = (self.going.text.to_vec(), self.going.part.map(<[Ispan]>::to_vec));
        let mut known: Vec<Ispan> = merged.side_ispans()?.concat();
        known.extend(merged.base_ispans()?);
        let strange: Vec<Ispan> = text.iter().filter(|r| !self.going.drafts.contains(&r.origin)).flat_map(|r| r.without(&known)).collect();
        if !open || strange.is_empty() {
            return Ok((text, part));
        }
        // Each known word with the address it has now, word for word.
        let records = owners_records(self.reader, &known)?;
        let mut was: BTreeMap<String, Vec<(u64, u64, Ispan)>> = BTreeMap::new();
        for word in &known {
            let mut done = 0;
            for now in mapped(std::slice::from_ref(word), &records) {
                let old = Ispan::new(word.origin.clone(), word.i_start + done, now.width);
                done += now.width;
                if now.origin != old.origin || now.i_start != old.i_start {
                    was.entry(now.origin.to_string()).or_default().push((now.i_start, now.reach(), old));
                }
            }
        }
        let back = |ispans: Vec<Ispan>| -> Vec<Ispan> {
            let mut out: Vec<Ispan> = Vec::new();
            for r in ispans {
                let mut at = r.i_start;
                while at < r.reach() {
                    let here = Ispan::new(r.origin.clone(), at, 1);
                    let known_so = here.without(&known).is_empty();
                    let spans = was.get(&r.origin.to_string()).map_or(&[][..], Vec::as_slice);
                    let found = spans.iter().find(|(lo, hi, _)| !known_so && *lo <= at && at < *hi);
                    let (piece, next) = match found {
                        Some((lo, hi, old)) => (Ispan::new(old.origin.clone(), old.i_start + (at - lo), (*hi).min(r.reach()) - at), (*hi).min(r.reach())),
                        None => {
                            let next = spans.iter().flat_map(|(lo, hi, _)| [*lo, *hi]).chain(known.iter().filter(|k| k.origin == r.origin).flat_map(|k| [k.i_start, k.reach()])).filter(|edge| *edge > at).min();
                            let next = next.unwrap_or(r.reach()).min(r.reach());
                            (Ispan::new(r.origin.clone(), at, next - at), next)
                        }
                    };
                    out.push(piece);
                    at = next;
                }
            }
            clipped(&out, 1, width(&out) + 1)
        };
        Ok((back(text), part.map(back)))
    }

    /// Reads the versions that a publication of the draft of `landing` has made since.
    fn versions_since(&self, merged: &Merged, landing: &Landing, publications: &[(u64, Address, Vec<Address>)]) -> Result<Vec<Vec<Ispan>>, Unsure> {
        let mut out = Vec::new();
        let mut read: Vec<&Address> = Vec::new();
        for (_, member, _) in publications.iter().rev().filter(|(at, _, drafts)| *at > landing.at && drafts.contains(&landing.draft)) {
            if read.contains(&member) {
                continue;
            }
            read.push(member);
            let words = match self.going.base {
                Some((base, words)) if base == member => words.to_vec(),
                _ => match self.reader.imaged(member, None) {
                    Ok(image) => ispans_of(&image.ispans)?,
                    // A version that this reader cannot read tells them nothing is public.
                    Err(Refusal::Unreadable(_)) => continue,
                    Err(other) => return Err(other.into()),
                },
            };
            out.push(self.as_merged(merged, &words)?);
        }
        Ok(out)
    }

    /// Returns the words of the version that is gone on from, where there is one.
    fn gone_on_from(&self, merged: &Merged) -> Result<Option<Vec<Ispan>>, Unsure> {
        self.going.base.map(|(_, words)| self.as_merged(merged, words)).transpose()
    }

    /// Returns `words`, a version's, under the addresses that `merged` knows them by.
    fn as_merged(&self, merged: &Merged, words: &[Ispan]) -> Result<Vec<Ispan>, Unsure> {
        let going = Going { text: words, part: None, ..self.going };
        let then = Walk::of(self.reader, self.kind, self.account, going);
        Ok(then.under_merged_addresses(merged, true)?.0)
    }
}

/// Returns whether words were put into `draft` by their address since it was made or, where
/// a merge was landed in it by the time that `words` stood so, since the last one.
fn copied_into(draft: &Address, rows: &Rows, words: &Words<'_>) -> bool {
    let landed = rows.landings.iter().filter(|l| l.draft == *draft && words.stood_by(l.row)).map(|l| l.row).max().unwrap_or_default();
    rows.copied.iter().any(|(d, at)| d == draft && *at > landed && words.stood_by(*at))
}

/// Returns whether a place that `record`, a landing's, left to a choice is among the
/// words of `text`: a word of it, or the two words that one lies between. One that has no
/// words can always be.
///
/// Of a merge with a private side it says so always: that side's words have another
/// address once they are published.
fn touches(text: &[Ispan], record: &Record) -> bool {
    let word = |anchor: &Option<Address>| anchor.as_ref().and_then(position_of);
    let private = record.sides.iter().any(|side| !matches!(side, SideAt::Member { .. }));
    private
        || record.gaps.iter().filter(|gap| gap.resolved_by != Some(ResolvedBy::Rule)).any(|gap| {
            let words: Vec<Ispan> = gap.ispans.iter().map(|(_, ispan)| ispan.clone()).collect();
            let (after, before) = (word(&gap.after), word(&gap.before));
            // Where nobody has a word, the two can have been written on since: the merge says
            // more of them than its record does.
            words.is_empty() || meets(text, &words, &after, &before)
        })
}

/// Returns whether `text` has any of `words`, a gap's, or the two that it lies between,
/// `after` and `before`, side by side.
fn meets(text: &[Ispan], words: &[Ispan], after: &Option<Ispan>, before: &Option<Ispan>) -> bool {
    let meet = match (after, before) {
        (Some(after), Some(before)) => stands_in(&joined(&[after.clone(), before.clone()]), text),
        (Some(edge), None) | (None, Some(edge)) => !ordinals_of(text, std::slice::from_ref(edge)).is_empty(),
        (None, None) => false,
    };
    meet || hull(text, words).is_some()
}

/// Says that the rows which would tell are gone.
fn rows_gone() -> Unsure {
    Unsure::Lost("the board lost the rows of its change feed that would say whether a merge came into the draft".to_string())
}
