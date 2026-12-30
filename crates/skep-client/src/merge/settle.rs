//! Whether a gap is settled in the words of a text, and what an answer makes of
//! them (CHANGE-SETS-1070, CHANGE-SETS-1137).
//!
//! **A gap is open** until the rules settled it, an answer stands for it, or the
//! draft that the merge was landed in was edited so that another of its choices
//! stands there. [`Reading::state`] says which it is, of a text as it stands: it
//! finds the gap's place there, between the nearest words of the merged text that
//! the text still holds, and holds what stands in it against what each choice
//! would make of it ([`Reading::choices`]), so what is read is the place as whoever
//! chose was shown it.
//!
//! **A place can stand in a text more than once**: a merged line that is quoted beside
//! the page's own, or copied within the merged draft. The text is then read passage by
//! passage, none of which has a word of the merge twice ([`Reading::sites`]), and a gap
//! is open where it is open in one of them. Where the words of a gap were moved away
//! from the words that it lay between, it is read where they stand now. They are never
//! taken for left out while the text holds them.
//!
//! **An edit is taken for a choice** where the place reads as a choice other than
//! the default, where one side's words were taken out whole, and where every word
//! of the sides is gone. Words of the merger's own that stand there are then what
//! was chosen, and neither side's ([`Placement::Own`]). An edit that leaves words of
//! both sides beside each other, a letter taken out or a word put between, shows no
//! choice, and the gap stays open; and neither does one that moves the words of both
//! sides elsewhere together, or puts them apart. At a gap over the order of moved lines it is the
//! order that is read: the lines in the other side's order are that choice, and any
//! third order is none.
//!
//! **An answer that keeps what the words hold** is taken as they stand
//! ([`Reading::held`]). `as_it_reads` takes whatever stands there, at a gap of any
//! kind, so no text that the merger writes leaves them where no choice is taken.
//! One that changes the words is laid by [`Reading::relaid`]: only the place that is
//! answered changes, what the words had settled elsewhere and every other edit of
//! the text stay, and at moved lines the merge is composed again by the answer
//! (CLIENT-2974) and laid over the lines that moved.
//!
//! Everything here is worked out from what the composition read. No board is asked.

use std::collections::BTreeMap;
use std::rc::Rc;

use skep_address::Address;

use super::compose::{same_order, Choice, Gap, GapId, GapKind, Ispan, Placement, Resolution, ResolvedBy, SideIx};
use super::held::edit_choice;
use super::reads::{Merged, Refusal};
use crate::publication::Ispan as Arranged;

/// How often the reach of a gap over moved lines is widened before it is taken as
/// it is: each round takes in the lines that a text has between the ones known.
const ROUNDS: usize = 16;

/// What a merger answers at a gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The place as this side reads it, and at a gap over order this side's order.
    Keep(SideIx),
    /// Both sides' words, in this order.
    Order(Vec<SideIx>),
    /// Everything as the composition laid it.
    Both,
    /// Neither side's words.
    Omit,
    /// What stands there now, whatever it is.
    AsItReads,
}

impl Answer {
    /// Returns the choice of the composition's that the answer names at `gap`,
    /// `None` for what is no choice of the composition's.
    pub fn choice(&self, gap: &Gap) -> Option<Choice> {
        let moves = gap.kind == GapKind::Moves;
        Some(match self {
            Answer::Keep(side) if moves => Choice::Order(vec![*side]),
            Answer::Keep(side) => Choice::Whole(*side),
            Answer::Order(sides) => match sides.as_slice() {
                // One side alone is that side's reading, never its pieces between
                // text that the other side changed.
                [side] if !moves => Choice::Whole(*side),
                _ => Choice::Order(sides.clone()),
            },
            Answer::Both => match sides_at(gap).as_slice() {
                [] => Choice::Omit,
                [side] => Choice::Order(vec![*side]),
                _ if moves => return None,
                _ => Choice::KeepBoth,
            },
            Answer::Omit => Choice::Omit,
            Answer::AsItReads => return None,
        })
    }
}

/// Returns the sides that have words at `gap`, in the order it lists them.
pub fn sides_at(gap: &Gap) -> Vec<SideIx> {
    let mut sides = Vec::new();
    for (side, _) in &gap.ispans {
        if !sides.contains(side) {
            sides.push(*side);
        }
    }
    sides
}

/// One of a gap's choices, with the text that the merge has by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    /// The answer that takes it.
    pub answer: Answer,
    /// How the record places it.
    pub placed: Placement,
    /// The merged text by it, every other gap at its default.
    pub text: Vec<Ispan>,
    /// What stands at the gap's place in that text.
    pub reads: Vec<Ispan>,
}

/// Whether a gap is settled, and by what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The rules settled it.
    Rule,
    /// It is settled by the merger.
    Settled {
        /// What was chosen, as the record places it.
        placed: Placement,
        /// Who chose, where a record or an answer names them; `None` where the words
        /// show the choice, and it is the merger's who reads them.
        by: Option<ResolvedBy>,
    },
    /// Nobody has settled it.
    Open,
}

/// What stands on record of a landing's gaps (CLIENT-2588).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recorded {
    /// Each gap that a merger settled, by its number.
    pub gaps: BTreeMap<GapId, (Placement, ResolvedBy)>,
    /// The words that each of them lies between on record, before and behind it: where
    /// they are others than the composition's, the merger moved it there.
    pub anchors: BTreeMap<GapId, (Option<Address>, Option<Address>)>,
    /// The draft as that landing left it, read where the record names words of the
    /// merger's own.
    pub left: Option<Vec<Ispan>>,
}

impl Recorded {
    /// Returns the choices that `gaps`, a record's, carry of a merger's.
    pub fn of(gaps: &[Gap]) -> Recorded {
        let mut recorded = Recorded::default();
        for gap in gaps {
            if let Some(by) = gap.resolved_by.as_ref().filter(|by| !matches!(by, ResolvedBy::Rule | ResolvedBy::Unknown)) {
                recorded.gaps.insert(gap.id, (gap.placed.clone(), by.clone()));
                recorded.anchors.insert(gap.id, (gap.after.clone(), gap.before.clone()));
            }
        }
        recorded
    }

    /// Returns the choices that put `gap` where the record has it, `None` where that is
    /// where the composition lays it (CLIENT-2588).
    pub(super) fn moved(&self, gap: &Gap) -> Option<Vec<Resolution>> {
        let (after, before) = self.anchors.get(&gap.id)?;
        if gap.kind == GapKind::Moves || (after, before) == (&gap.after, &gap.before) {
            return None;
        }
        let (placed, by) = self.gaps.get(&gap.id)?;
        let mut choices: Vec<Choice> = after.iter().cloned().map(Choice::After).chain(before.iter().cloned().map(Choice::Before)).collect();
        match placed {
            Placement::Order(sides) => choices.push(Choice::Order(sides.clone())),
            Placement::After => choices.reverse(),
            Placement::Before => {}
            // Nothing of the composition's stands there, wherever it is.
            Placement::Whole(_) | Placement::Omitted | Placement::Own => return None,
        }
        Some(choices.into_iter().map(|choice| Resolution { gap: gap.id, choice, by: by.clone() }).collect())
    }
}

/// The words that say where a gap lies in a text.
struct Frame {
    /// The words of the merged text that lie at it.
    words: Vec<Ispan>,
    /// The place in the merged text at its defaults.
    laid: (u64, u64),
    /// The words of the sides at it that the merged text has nowhere else: where they
    /// stand, the gap stands.
    only: Vec<Ispan>,
}

/// How a gap lies in a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lies {
    /// Between the words that it lies between in the merged text.
    There,
    /// Elsewhere, its words together.
    Elsewhere,
    /// Its words apart from each other, with text of the merge between them.
    Apart,
}

/// Where a gap lies in a text.
#[derive(Debug, Clone, Copy)]
struct Spot {
    /// The first ordinal, and the one behind the last.
    from: u64,
    to: u64,
    lies: Lies,
    /// The place between the words that it lies between in the merged text, where its
    /// own words stand elsewhere.
    home: Option<(u64, u64)>,
}

/// What a merge says of its gaps, whatever text they are read in.
struct Basis<'m> {
    merged: &'m Merged,
    /// The merged text at its defaults.
    composed: Vec<Ispan>,
    base: Vec<Ispan>,
    sides: Vec<Vec<Ispan>>,
    frames: Vec<Frame>,
    choices: Vec<Vec<Laid>>,
    recorded: Recorded,
}

/// A merge's gaps, read in a text that holds its words.
#[derive(Clone)]
pub struct Reading<'m> {
    basis: Rc<Basis<'m>>,
    text: Vec<Ispan>,
    /// The passages of the text, each from its first ordinal up to the one behind its
    /// last: none has a word more often than the merge has it.
    passages: Vec<(u64, u64)>,
}

/// One place of a gap in a text.
#[derive(Clone)]
pub struct Site<'m> {
    /// The passage that the gap stands in there, read by itself.
    pub reading: Reading<'m>,
    /// How many positions of the text stand before that passage.
    pub before: u64,
}

impl Site<'_> {
    /// Returns where the gap `ix` lies in the whole text, as the ordinals from its
    /// first position up to the one behind its last.
    pub fn place(&self, ix: usize) -> (u64, u64) {
        let spot = self.reading.spot(ix);
        (self.before + spot.from, self.before + spot.to)
    }
}

impl<'m> Reading<'m> {
    /// Reads `merged` in `text`: a composition that no choice went into, or none but
    /// those that the text holds at its gaps over order ([`Came::as_chosen`]).
    /// `recorded` is what stands on record of its landing.
    ///
    /// [`Came::as_chosen`]: super::gate::Came::as_chosen
    ///
    /// # Errors
    ///
    /// An ispan of an image that is no content I-address: the board's fault, faced.
    pub fn of(merged: &'m Merged, text: Vec<Ispan>, recorded: &Recorded) -> Result<Reading<'m>, Refusal> {
        let composed: Vec<Ispan> = merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect();
        let mut basis = Basis { merged, composed, base: merged.base_ispans()?, sides: merged.side_ispans()?, frames: Vec::new(), choices: Vec::new(), recorded: recorded.clone() };
        for gap in &merged.composed.gaps {
            // The merge by either side's order can bring other lines between the moved
            // ones than any side has.
            let mut by_order: Vec<Vec<Ispan>> = Vec::new();
            if gap.kind == GapKind::Moves {
                for side in sides_at(gap) {
                    let taken = Resolution { gap: gap.id, choice: Choice::Order(vec![side]), by: ResolvedBy::Agent };
                    by_order.push(merged.chosen(vec![taken])?.ispans.into_iter().map(|p| p.ispan).collect());
                }
            }
            let texts: Vec<&[Ispan]> = std::iter::once(&basis.base).chain(&basis.sides).chain(&by_order).map(Vec::as_slice).collect();
            let frame = Frame::of(gap, &basis.composed, &texts);
            let choices = if by_the_rules(gap) { Vec::new() } else { basis.laid(gap, &frame)? };
            basis.frames.push(frame);
            basis.choices.push(choices);
        }
        Ok(Reading::over(Rc::new(basis), text))
    }

    /// Reads the merge that `basis` tells of in `text`.
    fn over(basis: Rc<Basis<'m>>, text: Vec<Ispan>) -> Reading<'m> {
        let known: Vec<&[Ispan]> = [&basis.composed, &basis.base].into_iter().chain(&basis.sides).map(Vec::as_slice).collect();
        let passages = passages(&text, &known);
        Reading { basis, text, passages }
    }

    /// Returns the text that is read.
    pub fn text(&self) -> &[Ispan] {
        &self.text
    }

    /// Returns the composition's gaps.
    pub fn gaps(&self) -> &[Gap] {
        &self.basis.merged.composed.gaps
    }

    /// Returns the choices that the gap `ix` has, the default first, each reading
    /// another way than those before it. A gap that the rules settled has none.
    pub fn choices(&self, ix: usize) -> &[Laid] {
        &self.basis.choices[ix]
    }

    /// Returns each place of the gap `ix` in the text: the passages that have a word of
    /// it or, where none does, those that have what it lies between.
    pub fn sites(&self, ix: usize) -> Vec<Site<'m>> {
        if self.passages.len() < 2 {
            return vec![Site { reading: self.clone(), before: 0 }];
        }
        let of = |&(from, to): &(u64, u64)| Site { reading: Reading { basis: Rc::clone(&self.basis), text: clipped(&self.text, from, to), passages: vec![(1, to - from + 1)] }, before: from - 1 };
        let mut all: Vec<Site<'m>> = self.passages.iter().map(of).collect();
        let frame = &self.basis.frames[ix];
        let words = |site: &Site<'m>| hull(&site.reading.text, &frame.only).is_some();
        let there = |site: &Site<'m>| self.gaps()[ix].kind != GapKind::Moves && self.basis.anchored(frame, &site.reading.text).is_some();
        if all.iter().any(words) {
            all.retain(words);
        } else if all.iter().any(there) {
            all.retain(there);
        } else {
            all.truncate(1);
        }
        all
    }

    /// Returns each place of the gap `ix` that is open, or every one where none is.
    ///
    /// # Errors
    ///
    /// As [`Reading::of`]'s.
    pub(super) fn asked(&self, ix: usize) -> Result<Vec<Site<'m>>, Refusal> {
        let sites = self.sites(ix);
        let mut open = Vec::new();
        for site in &sites {
            if site.reading.state_here(ix)? == State::Open {
                open.push(site.clone());
            }
        }
        Ok(if open.is_empty() { sites } else { open })
    }

    fn spot(&self, ix: usize) -> Spot {
        self.basis.spot(ix, &self.text)
    }

    /// Returns where the gap `ix` lies in `text`, as the ordinals from its first
    /// position up to the one behind its last.
    pub fn place_in(&self, ix: usize, text: &[Ispan]) -> (u64, u64) {
        let spot = self.basis.spot(ix, text);
        (spot.from, spot.to)
    }

    /// Returns where the gap `ix` lies in the text that is read: its first place, where
    /// it has several.
    pub fn place_here(&self, ix: usize) -> (u64, u64) {
        self.sites(ix).first().map_or((1, 1), |site| site.place(ix))
    }

    /// Returns what stands at the gap `ix` in the text that is read.
    pub fn reads(&self, ix: usize) -> Vec<Ispan> {
        let (from, to) = self.place_here(ix);
        clipped(&self.text, from, to)
    }

    /// Returns the words of `ispans` that neither the base nor a side has.
    fn own(&self, ispans: &[Ispan]) -> Vec<Ispan> {
        let known: Vec<&Ispan> = self.basis.base.iter().chain(self.basis.sides.iter().flatten()).collect();
        ispans.iter().flat_map(|ispan| ispan.without(known.iter().copied())).collect()
    }

    /// Returns whether every word that a side has at the gap `ix` is gone from the
    /// text.
    fn all_gone(&self, gap: &Gap) -> bool {
        gap.ispans.iter().all(|(_, ispan)| hull(&self.text, std::slice::from_ref(ispan)).is_none())
    }

    /// Returns the choice whose order the text holds at a gap over moved words.
    fn order_held(&self, ix: usize) -> Order {
        let now = self.reads(ix);
        let mut held = self.choices(ix).iter().filter(|laid| same_order(&now, &laid.text));
        match (held.next(), held.next()) {
            // The lines that are left stand in one order by either choice.
            (Some(_), Some(_)) => Order::NoneAtStake,
            (Some(laid), None) => Order::Of(laid.clone()),
            _ => Order::Another,
        }
    }

    /// Returns whether where the words of the gap stand is what is asked there: they
    /// were put apart from each other, or they are one side's and were put elsewhere. None
    /// of the gap's choices reads so.
    pub(super) fn put_elsewhere(&self, ix: usize) -> bool {
        match self.spot(ix).lies {
            Lies::There => false,
            Lies::Elsewhere => sides_at(&self.gaps()[ix]).len() < 2,
            Lies::Apart => true,
        }
    }

    /// Returns whether the gap `ix` is settled in the text that is read: at each of its
    /// places there. Where they were settled otherwise than each other, what stands
    /// there is told as the merger's own.
    ///
    /// # Errors
    ///
    /// As [`Reading::of`]'s.
    pub fn state(&self, ix: usize) -> Result<State, Refusal> {
        let mut out: Option<State> = None;
        for site in self.sites(ix) {
            let state = site.reading.state_here(ix)?;
            out = Some(match (out, state) {
                (_, State::Open) => return Ok(State::Open),
                (None, state) => state,
                // What the record says of the merge's own place holds beside the page's.
                (Some(told @ State::Settled { by: Some(_), .. }), _) | (Some(_), told @ State::Settled { by: Some(_), .. }) => told,
                (Some(told), state) if told == state => told,
                (Some(_), _) => State::Settled { placed: Placement::Own, by: None },
            });
        }
        Ok(out.unwrap_or(State::Open))
    }

    /// [`Reading::state`] of a text that has the gap once.
    pub(super) fn state_here(&self, ix: usize) -> Result<State, Refusal> {
        let gap = &self.gaps()[ix];
        if by_the_rules(gap) {
            return Ok(State::Rule);
        }
        let now = self.reads(ix);
        let elsewhere = self.put_elsewhere(ix);
        let recorded = &self.basis.recorded;
        // An answer that put the words elsewhere is none about this place.
        if let Some((placed, by)) = recorded.gaps.get(&gap.id).filter(|_| recorded.moved(gap).is_none()) {
            let holds = if elsewhere && *placed != Placement::Own { self.still_in_order(ix, placed)? } else { self.still_holds(ix, placed, &now)? };
            if holds {
                return Ok(State::Settled { placed: placed.clone(), by: Some(by.clone()) });
            }
            // One side's pieces alone, as an earlier version laid them for that side's
            // line: nobody was shown what that makes.
            if self.pieces_of_one(gap, placed) && self.by_choice(ix, Choice::Order(sides_in(placed)))? == now {
                return Ok(State::Open);
            }
        }
        let settled = |placed: Placement| State::Settled { placed, by: None };
        let choices = self.choices(ix);
        if gap.kind == GapKind::Moves {
            return Ok(match self.order_held(ix) {
                // The order that the text was found to hold went into the composition.
                Order::Of(laid) if gap.settled || choices.first() != Some(&laid) => settled(laid.placed),
                Order::NoneAtStake if self.all_gone(gap) => {
                    let (from, to) = self.basis.anchored(&self.basis.frames[ix], &self.text).unwrap_or((1, 1));
                    settled(if self.own(&clipped(&self.text, from, to)).is_empty() { Placement::Omitted } else { Placement::Own })
                }
                Order::NoneAtStake => settled(Placement::Own),
                Order::Of(_) | Order::Another => State::Open,
            });
        }
        if elsewhere || choices.first().is_some_and(|default| default.reads == now) {
            return Ok(State::Open);
        }
        if let Some(laid) = choices.iter().skip(1).find(|laid| laid.reads == now) {
            return Ok(settled(laid.placed.clone()));
        }
        if !gap.ispans.is_empty() && self.all_gone(gap) {
            return Ok(settled(if now.is_empty() { Placement::Omitted } else { Placement::Own }));
        }
        Ok(match edit_choice(gap, &arranged(&self.text)) {
            Some(placed) if self.own(&now).is_empty() && !self.pieces_of_one(gap, &placed) => settled(placed),
            Some(_) => settled(Placement::Own),
            None => State::Open,
        })
    }

    /// Returns whether `placed` is the pieces that one of two sides typed at `gap`, without
    /// what that side's line has between them.
    fn pieces_of_one(&self, gap: &Gap, placed: &Placement) -> bool {
        gap.kind != GapKind::Moves && matches!(placed, Placement::Order(sides) if sides.len() == 1) && sides_at(gap).len() > 1
    }

    /// Returns what stands at the gap `ix` where the merge is composed with `choice` at it.
    fn by_choice(&self, ix: usize, choice: Choice) -> Result<Vec<Ispan>, Refusal> {
        let composed = self.basis.merged.chosen(vec![Resolution { gap: self.gaps()[ix].id, choice, by: ResolvedBy::Agent }])?;
        let text: Vec<Ispan> = composed.ispans.into_iter().map(|p| p.ispan).collect();
        let (from, to) = self.place_in(ix, &text);
        Ok(clipped(&text, from, to))
    }

    /// Returns whether the text still holds what a record places at the gap `ix`, `now`
    /// what stands there.
    fn still_holds(&self, ix: usize, placed: &Placement, now: &[Ispan]) -> Result<bool, Refusal> {
        let gap = &self.gaps()[ix];
        if *placed == Placement::Own {
            // In one of the places that the gap had when the merger left it so.
            return Ok(self.basis.recorded.left.as_ref().is_some_and(|left| {
                Reading::over(Rc::clone(&self.basis), left.clone()).sites(ix).iter().any(|site| site.reading.reads(ix) == now)
            }));
        }
        if gap.kind == GapKind::Moves {
            return Ok(matches!(self.order_held(ix), Order::Of(laid) if laid.placed == *placed));
        }
        if let Some(laid) = self.choices(ix).iter().find(|laid| laid.placed == *placed) {
            return Ok(laid.reads == now);
        }
        // A placement that reads as one told before it, or that no answer here gives.
        let choice = match placed {
            Placement::Order(_) if self.pieces_of_one(gap, placed) => return Ok(false),
            Placement::Order(sides) => Choice::Order(sides.clone()),
            Placement::Whole(side) => Choice::Whole(*side),
            Placement::Omitted => Choice::Omit,
            Placement::After | Placement::Before => return Ok(self.choices(ix).first().is_some_and(|laid| laid.reads == now)),
            Placement::Own => return Ok(false),
        };
        Ok(self.by_choice(ix, choice)? == now)
    }

    /// Returns whether the text still has the sides' words that `placed` keeps at the gap
    /// `ix`, and no others of the gap's, in the order that it gives them, wherever they
    /// stand: a choice of which words stay, and in which order, is not undone where they are
    /// moved. One of where they stand is.
    fn still_in_order(&self, ix: usize, placed: &Placement) -> Result<bool, Refusal> {
        let gap = &self.gaps()[ix];
        let choice = match placed {
            Placement::Order(_) if self.pieces_of_one(gap, placed) => return Ok(false),
            Placement::Order(sides) => Choice::Order(sides.clone()),
            Placement::Whole(side) => Choice::Whole(*side),
            Placement::Omitted | Placement::After | Placement::Before | Placement::Own => return Ok(false),
        };
        let composed = self.basis.merged.chosen(vec![Resolution { gap: gap.id, choice, by: ResolvedBy::Agent }])?;
        let text: Vec<Ispan> = composed.ispans.into_iter().map(|p| p.ispan).collect();
        let only = &self.basis.frames[ix].only;
        Ok(shared(&self.text, only) == shared(&text, only))
    }

    /// Returns whether `answer` is a choice of the gap `ix`.
    ///
    /// # Errors
    ///
    /// As [`Reading::of`]'s.
    pub fn offers(&self, ix: usize, answer: &Answer) -> Result<bool, Refusal> {
        let gap = &self.gaps()[ix];
        Ok(!by_the_rules(gap) && (*answer == Answer::AsItReads || self.basis.laid_by(gap, &self.basis.frames[ix], answer.clone())?.is_some()))
    }

    /// Returns how the record places the gap `ix` where the text holds what `answer`
    /// names, at each place of the gap that is open, and `None` where it does not, or
    /// where the gap has no such choice.
    ///
    /// They hold a choice where the place reads as that choice was shown, word for word:
    /// one that an edit changed is no longer what whoever answers was shown, and
    /// `as_it_reads` keeps what stands.
    ///
    /// # Errors
    ///
    /// As [`Reading::of`]'s.
    pub fn held(&self, ix: usize, answer: &Answer) -> Result<Option<Placement>, Refusal> {
        if by_the_rules(&self.gaps()[ix]) {
            return Ok(None);
        }
        let mut placed: Option<Placement> = None;
        for site in self.asked(ix)? {
            let Some(here) = site.reading.held_here(ix, answer)? else { return Ok(None) };
            placed = Some(match placed {
                Some(other) if other != here => Placement::Own,
                _ => here,
            });
        }
        Ok(placed)
    }

    /// [`Reading::held`] of a text that has the gap once.
    fn held_here(&self, ix: usize, answer: &Answer) -> Result<Option<Placement>, Refusal> {
        let gap = &self.gaps()[ix];
        let now = self.reads(ix);
        if self.put_elsewhere(ix) {
            return Ok((*answer == Answer::AsItReads).then_some(Placement::Own));
        }
        if *answer == Answer::AsItReads {
            if gap.kind == GapKind::Moves {
                return Ok(Some(match self.order_held(ix) {
                    Order::Of(laid) => laid.placed,
                    Order::NoneAtStake | Order::Another => Placement::Own,
                }));
            }
            let laid = self.choices(ix).iter().find(|laid| laid.reads == now);
            return Ok(Some(laid.map_or(Placement::Own, |laid| laid.placed.clone())));
        }
        let Some(laid) = self.basis.laid_by(gap, &self.basis.frames[ix], answer.clone())? else { return Ok(None) };
        if gap.kind == GapKind::Moves {
            return Ok(match self.order_held(ix) {
                Order::Of(held) if held.placed == laid.placed => Some(laid.placed),
                Order::NoneAtStake => Some(Placement::Own),
                Order::Of(_) | Order::Another => None,
            });
        }
        Ok((laid.reads == now).then_some(laid.placed))
    }

    /// Returns the text with `words` in the place of what stands at the gap `ix` at
    /// `site`, and where they lie in it: everything else stays as it is.
    ///
    /// Words of the gap that were put apart, or elsewhere where only their place is asked,
    /// are taken from where they stand and `words` laid where the merge has the gap.
    pub fn laid_at(&self, ix: usize, site: &Site<'_>, words: &[Ispan]) -> (Vec<Ispan>, (u64, u64)) {
        let (laid, (from, to)) = site.reading.laid_here(ix, words);
        let behind = site.before + width(&site.reading.text) + 1;
        let mut text = clipped(&self.text, 1, site.before + 1);
        for piece in laid.into_iter().chain(clipped(&self.text, behind, width(&self.text) + 1)) {
            push(&mut text, piece);
        }
        (text, (site.before + from, site.before + to))
    }

    fn laid_here(&self, ix: usize, words: &[Ispan]) -> (Vec<Ispan>, (u64, u64)) {
        let spot = self.spot(ix);
        if !self.put_elsewhere(ix) {
            return (spliced(&self.text, spot.from, spot.to, words), (spot.from, spot.from + width(words)));
        }
        let only = &self.basis.frames[ix].only;
        let at = spot.home.map_or(spot.from, |(from, _)| from);
        let left = |text: &[Ispan]| -> Vec<Ispan> {
            let mut out = Vec::new();
            text.iter().flat_map(|r| r.without(only)).for_each(|piece| push(&mut out, piece));
            out
        };
        let at = width(&left(&clipped(&self.text, 1, at))) + 1;
        (spliced(&left(&self.text), at, at, words), (at, at + width(words)))
    }

    /// Returns the text with `answers` laid at their gaps, by the gap's place among
    /// the composition's, and how the record places each.
    ///
    /// `settled` is what the text had settled already. Only the places that are
    /// answered change, each of them where a gap has several that are open. At moved
    /// lines the merge is composed again by the answer and by what is settled, and what it
    /// makes of those lines is laid over them, with the merger's own words at any gap that
    /// lies among them.
    ///
    /// # Errors
    ///
    /// The number of the first gap that has no such choice; as [`Reading::of`]'s.
    pub fn relaid(&self, settled: &BTreeMap<usize, Placement>, answers: &BTreeMap<usize, Answer>) -> Result<Result<Relaid, GapId>, Refusal> {
        let mut out = Relaid { text: self.text.clone(), placed: BTreeMap::new() };
        let gaps = self.gaps();
        let mut choices: Vec<Resolution> = Vec::new();
        for (ix, placed) in settled.iter().filter(|(ix, _)| !answers.contains_key(ix)) {
            let choice = match placed {
                Placement::Order(sides) => Choice::Order(sides.clone()),
                Placement::Whole(side) => Choice::Whole(*side),
                Placement::Omitted => Choice::Omit,
                Placement::After | Placement::Before | Placement::Own => continue,
            };
            choices.push(Resolution { gap: gaps[*ix].id, choice, by: ResolvedBy::Agent });
        }
        for (ix, answer) in answers {
            match self.held(*ix, answer)? {
                Some(placed) => {
                    out.placed.insert(*ix, placed);
                }
                None => match answer.choice(&gaps[*ix]).filter(|_| !by_the_rules(&gaps[*ix])) {
                    Some(choice) => choices.push(Resolution { gap: gaps[*ix].id, choice, by: ResolvedBy::Agent }),
                    None => return Ok(Err(gaps[*ix].id)),
                },
            }
        }
        let composed = self.basis.merged.chosen(choices)?;
        if let Some(ignored) = composed.ignored.iter().find(|ignored| answers.keys().any(|ix| gaps[*ix].id == ignored.gap)) {
            return Ok(Err(ignored.gap));
        }
        let mut whole: Vec<Ispan> = composed.ispans.into_iter().map(|p| p.ispan).collect();
        let own = settled.iter().chain(&out.placed).filter(|(ix, placed)| **placed == Placement::Own && gaps[**ix].kind != GapKind::Moves);
        for (ix, _) in own {
            let (from, to) = self.place_in(*ix, &whole);
            whole = spliced(&whole, from, to, &self.reads(*ix));
        }
        // Moved lines first: a place that lies among them is then laid with them.
        let mut order: Vec<usize> = answers.keys().copied().filter(|ix| !out.placed.contains_key(ix)).collect();
        order.sort_by_key(|ix| gaps[*ix].kind != GapKind::Moves);
        for ix in order {
            let placed = composed.gaps.iter().find(|g| g.id == gaps[ix].id).map(|g| g.placed.clone());
            let Some(placed) = placed else { return Ok(Err(gaps[ix].id)) };
            let (from, to) = self.place_in(ix, &whole);
            let words = clipped(&whole, from, to);
            let sites = Reading::over(Rc::clone(&self.basis), out.text.clone()).asked(ix)?;
            // The last place first, so that the others stay where they are.
            for site in sites.iter().rev() {
                // Of moved lines that were quoted besides, no more come in than stand there.
                let stands = || clipped(&site.reading.text, 1, width(&site.reading.text) + 1);
                let words = if gaps[ix].kind == GapKind::Moves && sites.len() > 1 { shared(&words, &stands()) } else { words.clone() };
                out.text = Reading { basis: Rc::clone(&self.basis), text: out.text, passages: Vec::new() }.laid_at(ix, site, &words).0;
            }
            out.placed.insert(ix, placed);
        }
        Ok(Ok(out))
    }
}

/// Returns the sides of a placement in the order of sides.
fn sides_in(placed: &Placement) -> Vec<SideIx> {
    if let Placement::Order(sides) = placed { sides.clone() } else { Vec::new() }
}

impl Basis<'_> {
    /// Composes each choice of `gap`.
    fn laid(&self, gap: &Gap, frame: &Frame) -> Result<Vec<Laid>, Refusal> {
        let sides: Vec<SideIx> = (0..=u8::MAX).zip(&self.sides).map(|(ix, _)| SideIx(ix)).collect();
        let at = sides_at(gap);
        let mut answers: Vec<Answer> = Vec::new();
        if gap.kind == GapKind::Moves {
            let Placement::Order(default) = &gap.placed else { return Ok(Vec::new()) };
            answers.extend(default.first().map(|side| Answer::Keep(*side)));
            answers.extend(at.iter().filter(|side| !default.contains(side)).map(|side| Answer::Keep(*side)));
        } else {
            answers.push(Answer::Both);
            answers.extend(sides.iter().map(|side| Answer::Keep(*side)));
            if let [first, second] = at.as_slice() {
                answers.push(Answer::Order(vec![*first, *second]));
                answers.push(Answer::Order(vec![*second, *first]));
            }
            answers.push(Answer::Omit);
        }
        let mut out: Vec<Laid> = Vec::new();
        for answer in answers {
            let Some(laid) = self.laid_by(gap, frame, answer)? else { continue };
            if out.iter().all(|other| other.reads != laid.reads) {
                out.push(laid);
            }
        }
        Ok(out)
    }

    /// Composes the merge with `answer` at `gap`, `None` where it is no choice of it.
    fn laid_by(&self, gap: &Gap, frame: &Frame, answer: Answer) -> Result<Option<Laid>, Refusal> {
        let Some(choice) = answer.choice(gap) else { return Ok(None) };
        let taken = Resolution { gap: gap.id, choice, by: ResolvedBy::Agent };
        let composed = self.merged.chosen(vec![taken.clone()])?;
        let placed = composed.gaps.iter().find(|g| g.id == gap.id).map(|g| g.placed.clone());
        let Some(placed) = placed.filter(|_| !composed.ignored.contains(&taken)) else { return Ok(None) };
        let text: Vec<Ispan> = composed.ispans.into_iter().map(|p| p.ispan).collect();
        let spot = self.lies(gap, frame, &text);
        let reads = clipped(&text, spot.from, spot.to);
        Ok(Some(Laid { answer, placed, text, reads }))
    }

    /// Returns where the gap `ix` lies in `text`.
    fn spot(&self, ix: usize, text: &[Ispan]) -> Spot {
        self.lies(&self.merged.composed.gaps[ix], &self.frames[ix], text)
    }

    fn lies(&self, gap: &Gap, frame: &Frame, text: &[Ispan]) -> Spot {
        let there = |(from, to)| Spot { from, to, lies: Lies::There, home: None };
        if gap.kind == GapKind::Moves {
            let nowhere = width(text) + 1;
            return there(hull(text, &frame.words).unwrap_or((nowhere, nowhere)));
        }
        let own = hull(text, &frame.only);
        match self.anchored(frame, text) {
            Some((from, to)) => match own {
                Some((first, behind)) if first < from || behind > to => {
                    let lies = if self.is_foreign(frame, text, first, behind) { Lies::Apart } else { Lies::Elsewhere };
                    Spot { from: first, to: behind, lies, home: Some((from, to)) }
                }
                _ => there((from, to)),
            },
            None => match hull(text, &frame.words) {
                Some((from, to)) => Spot { lies: if own.is_some() && self.is_foreign(frame, text, from, to) { Lies::Apart } else { Lies::There }, ..there((from, to)) },
                None => there(self.beside(frame, text)),
            },
        }
    }

    /// Returns whether `text` has words of the merge that are none of the place's between
    /// the ordinals `from` and `to`.
    fn is_foreign(&self, frame: &Frame, text: &[Ispan], from: u64, to: u64) -> bool {
        shared(&clipped(text, from, to), &self.composed).iter().any(|piece| !piece.without(&frame.words).is_empty())
    }

    /// Returns the two ends that the place has in `text` by the nearest words of the
    /// merged text before it and behind it. At an end of the merged text the place reaches
    /// to the text's own end.
    fn ends(&self, frame: &Frame, text: &[Ispan]) -> (Option<u64>, Option<u64>) {
        let (first, behind) = frame.laid;
        let from = nearest_before(&self.composed, first, text).map(|at| at + 1).or((first == 1).then_some(1));
        let to = nearest_behind(&self.composed, behind, text).or((behind > width(&self.composed)).then_some(width(text) + 1));
        (from, to)
    }

    /// Returns the place between the words that the gap lies between in the merged text,
    /// `None` where `text` has not both, or has other text of the merge between them:
    /// they are no longer the place's own two ends.
    fn anchored(&self, frame: &Frame, text: &[Ispan]) -> Option<(u64, u64)> {
        let (from, to) = self.ends(frame, text);
        let (from, to) = (from?, to?);
        (from <= to && !self.is_foreign(frame, text, from, to)).then_some((from, to))
    }

    /// Returns where the place would be in a `text` that has none of its words and not both
    /// of its ends: from the one that it has as far as nothing else of the merge stands.
    fn beside(&self, frame: &Frame, text: &[Ispan]) -> (u64, u64) {
        let end = width(text) + 1;
        let reach = |from: u64, to: u64, only: (u64, u64)| if self.is_foreign(frame, text, from, to) { only } else { (from, to) };
        match self.ends(frame, text) {
            (Some(from), None) => reach(from, end, (from, from)),
            (None, Some(to)) => reach(1, to, (to, to)),
            (Some(from), Some(_)) => (from, from),
            (None, None) => (1, 1),
        }
    }
}

/// Returns whether `merged` with the head's words at every gap of `open`, by its place
/// among the composition's, is the page as the head has it: published it changes nothing.
pub fn is_the_head(merged: &Merged, open: &[usize]) -> bool {
    let head_at = |ix: &usize| {
        let gap = merged.composed.gaps.get(*ix)?;
        Some(Resolution { gap: gap.id, choice: Answer::Keep(SideIx(0)).choice(gap)?, by: ResolvedBy::Person })
    };
    let Some(choices) = open.iter().map(head_at).collect::<Option<Vec<_>>>() else { return false };
    let (Ok(chosen), Ok(sides)) = (merged.chosen(choices), merged.side_ispans()) else { return false };
    let text: Vec<Ispan> = chosen.ispans.into_iter().map(|p| p.ispan).collect();
    let whole = |text: &[Ispan]| clipped(text, 1, width(text) + 1);
    chosen.ignored.is_empty() && sides.first().is_some_and(|head| whole(head) == whole(&text))
}

/// Returns whether the rules settled `gap`, which then takes no answer.
pub(super) fn by_the_rules(gap: &Gap) -> bool {
    gap.resolved_by == Some(ResolvedBy::Rule)
}

/// What the lines at a gap over order show.
enum Order {
    /// The order of this choice.
    Of(Laid),
    /// What is left of them stands in one order whatever is chosen.
    NoneAtStake,
    /// An order that is no choice's.
    Another,
}

/// A text with answers laid in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relaid {
    /// The text.
    pub text: Vec<Ispan>,
    /// How the record places each gap that was answered, by its place among the
    /// composition's.
    pub placed: BTreeMap<usize, Placement>,
}

impl Frame {
    /// Returns where `gap` lies in `composed`, the merged text at its defaults, and
    /// by which words it is found in another text. `texts` are the base, the sides and
    /// what the merge is by each side's order, which widen the reach of a gap over moved lines to every line that one
    /// of them has between two of those.
    fn of(gap: &Gap, composed: &[Ispan], texts: &[&[Ispan]]) -> Frame {
        let mut words: Vec<Ispan> = gap.ispans.iter().map(|(_, ispan)| ispan.clone()).collect();
        if gap.kind == GapKind::Moves {
            for anchor in gap.spots.iter().flat_map(|spot| spot.after.iter().chain(&spot.before)) {
                words.extend(position_of(anchor));
            }
            for _ in 0..ROUNDS {
                let mut more = words.clone();
                for text in texts.iter().chain([&composed]) {
                    if let Some((from, to)) = hull(text, &more) {
                        more.extend(shared(&clipped(text, from, to), composed));
                    }
                }
                let more = union(&more);
                let done = width(&more) == width(&union(&words));
                words = more;
                if done {
                    break;
                }
            }
            let laid = hull(composed, &words).unwrap_or((1, 1));
            let only = union(&gap.ispans.iter().map(|(_, ispan)| ispan.clone()).collect::<Vec<_>>());
            return Frame { words, laid, only };
        }
        let end = width(composed) + 1;
        let ordinal = |anchor: &Address| position_of(anchor).and_then(|at| hull(composed, &[at])).map(|(at, _)| at);
        let from = gap.after.as_ref().and_then(ordinal).map_or(1, |at| at + 1);
        let to = gap.before.as_ref().and_then(ordinal).unwrap_or(end);
        let laid = (from, to.max(from));
        let elsewhere = [clipped(composed, 1, laid.0), clipped(composed, laid.1, end)].concat();
        let only = union(&words.iter().flat_map(|word| word.without(&elsewhere)).collect::<Vec<_>>());
        let only = shared(&only, &clipped(composed, laid.0, laid.1));
        words.extend(clipped(composed, laid.0, laid.1));
        Frame { words: union(&words), laid, only }
    }
}

/// Returns the one position that `anchor` names, as an ispan.
pub(super) fn position_of(anchor: &Address) -> Option<Ispan> {
    let origin = skep_address::document_of(anchor)?;
    let field = anchor.element_field()?;
    if field.len() != 2 || field[0] != skep_address::content_subspace() {
        return None;
    }
    Some(Ispan::new(origin, u64::try_from(&field[1]).ok()?, 1))
}

/// Returns `text` in the spelling that a draft's image is read by.
pub fn arranged(text: &[Ispan]) -> Vec<Arranged> {
    text.iter().map(|r| Arranged::new(r.origin.clone(), r.i_start, r.width)).collect()
}

/// Returns how many positions `text` has.
pub fn width(text: &[Ispan]) -> u64 {
    text.iter().map(|r| r.width).sum()
}

/// Adds `ispan` to `out`, joined to the last where it goes on from it.
fn push(out: &mut Vec<Ispan>, ispan: Ispan) {
    if ispan.width == 0 {
        return;
    }
    match out.last_mut() {
        Some(last) if last.origin == ispan.origin && last.reach() == ispan.i_start => last.width += ispan.width,
        _ => out.push(ispan),
    }
}

/// Returns what `text` has from the ordinal `from` up to the one before `to`.
pub fn clipped(text: &[Ispan], from: u64, to: u64) -> Vec<Ispan> {
    let mut out = Vec::new();
    let mut at = 1u64;
    for r in text {
        let (lo, hi) = (from.max(at), to.min(at + r.width));
        if lo < hi {
            push(&mut out, Ispan::new(r.origin.clone(), r.i_start + (lo - at), hi - lo));
        }
        at += r.width;
    }
    out
}

/// Returns `text` with `with` in place of what it has from `from` up to `to`.
pub(super) fn spliced(text: &[Ispan], from: u64, to: u64, with: &[Ispan]) -> Vec<Ispan> {
    let mut out = Vec::new();
    let behind = clipped(text, to.max(from), width(text) + 1);
    for piece in clipped(text, 1, from).into_iter().chain(with.iter().cloned()).chain(behind) {
        push(&mut out, piece);
    }
    out
}

/// Returns the reach of `words` in `text`, from the first position that holds one
/// up to the one behind the last; `None` where it holds none.
pub fn hull(text: &[Ispan], words: &[Ispan]) -> Option<(u64, u64)> {
    let mut reach: Option<(u64, u64)> = None;
    let mut at = 1u64;
    for r in text {
        for word in words.iter().filter(|word| word.origin == r.origin) {
            let (lo, hi) = (r.i_start.max(word.i_start), r.reach().min(word.reach()));
            if lo < hi {
                let (first, behind) = (at + (lo - r.i_start), at + (hi - r.i_start));
                reach = Some(reach.map_or((first, behind), |(a, b)| (a.min(first), b.max(behind))));
            }
        }
        at += r.width;
    }
    reach
}

/// Returns the words of `text` that `other` has too, in the order of `text`.
pub fn shared(text: &[Ispan], other: &[Ispan]) -> Vec<Ispan> {
    let mut out = Vec::new();
    for r in text {
        let missing = r.without(other);
        for piece in r.without(&missing) {
            push(&mut out, piece);
        }
    }
    out
}

/// Returns the passages of `text`: from each word that would stand in one a second time,
/// oftener than any of `known` has it, another begins.
///
/// It begins where the text last stopped going on as one of `known` does, so that a
/// passage that was quoted is not parted from its own first words.
fn passages(text: &[Ispan], known: &[&[Ispan]]) -> Vec<(u64, u64)> {
    let end = width(text) + 1;
    if !stands_twice(text) {
        return vec![(1, end)];
    }
    // Words that follow each other by their address can be of two passages: the last of a
    // page and the first that was published behind them. So each run is taken in the pieces
    // that the merge has it in.
    let text = &pieces(text, known);
    let mut ordinals = Vec::with_capacity(text.len());
    let mut at = 1;
    for r in text {
        ordinals.push(at);
        at += r.width;
    }
    let mut out = Vec::new();
    let (mut start, mut stopped, mut last) = (0, 0, None);
    for (k, piece) in text.iter().enumerate() {
        if known.iter().any(|text| overlaps(text, piece).next().is_some()) {
            if last.is_some_and(|last: usize| !known.iter().any(|other| goes_on(other, &text[last], piece))) {
                stopped = k;
            }
            last = Some(k);
        }
        while stands_again(piece, &text[start..k], known) {
            let next = if stopped > start { stopped } else { k };
            out.push((ordinals[start], ordinals[next]));
            start = next;
        }
    }
    out.push((ordinals[start], end));
    out
}

/// Returns `text` with each of its runs parted where one of `known` begins or ends one.
pub(super) fn pieces(text: &[Ispan], known: &[&[Ispan]]) -> Vec<Ispan> {
    let mut out = Vec::new();
    for r in text {
        let mut edges: Vec<u64> = known.iter().flat_map(|text| text.iter()).filter(|other| other.origin == r.origin).flat_map(|other| [other.i_start, other.reach()]).filter(|edge| r.i_start < *edge && *edge < r.reach()).collect();
        edges.sort_unstable();
        edges.dedup();
        let mut from = r.i_start;
        for edge in edges.into_iter().chain([r.reach()]) {
            out.push(Ispan::new(r.origin.clone(), from, edge - from));
            from = edge;
        }
    }
    out
}

/// Returns whether a word stands more than once in `text`.
fn stands_twice(text: &[Ispan]) -> bool {
    let mut spans: Vec<(String, u64, u64)> = text.iter().filter(|r| r.width > 0).map(|r| (r.origin.to_string(), r.i_start, r.reach())).collect();
    spans.sort_unstable();
    spans.windows(2).any(|two| two[0].0 == two[1].0 && two[1].1 < two[0].2)
}

/// Returns each stretch of `text` that has words of `piece`: its first ordinal, and the
/// words from the first up to the one behind the last.
fn overlaps<'t>(text: &'t [Ispan], piece: &'t Ispan) -> impl Iterator<Item = (u64, u64, u64)> + 't {
    let mut at = 1u64;
    text.iter().filter_map(move |r| {
        let here = at;
        at += r.width;
        let (lo, hi) = (r.i_start.max(piece.i_start), r.reach().min(piece.reach()));
        (r.origin == piece.origin && lo < hi).then(|| (here + (lo - r.i_start), lo, hi))
    })
}

/// Returns whether `text` has the first word that it knows of `then` somewhere behind the
/// last one that it knows of `first`.
fn goes_on(text: &[Ispan], first: &Ispan, then: &Ispan) -> bool {
    let Some(last) = overlaps(text, first).map(|(_, _, hi)| hi - 1).max() else { return false };
    let Some(next) = overlaps(text, then).map(|(_, lo, _)| lo).min() else { return false };
    let ordinals = |piece: &Ispan, word: u64| -> Vec<u64> { overlaps(text, piece).filter(|(_, lo, hi)| *lo <= word && word < *hi).map(|(at, lo, _)| at + (word - lo)).collect() };
    let behind = ordinals(then, next);
    ordinals(first, last).iter().any(|at| behind.iter().any(|next| next > at))
}

/// Returns whether a word of `piece` stands in `before` as often as any of `known` has it.
fn stands_again(piece: &Ispan, before: &[Ispan], known: &[&[Ispan]]) -> bool {
    let of = |text: &[Ispan]| -> Vec<(u64, u64)> { overlaps(text, piece).map(|(_, lo, hi)| (lo, hi)).collect() };
    let stands = of(before);
    if stands.is_empty() {
        return false;
    }
    let known: Vec<Vec<(u64, u64)>> = known.iter().map(|text| of(text)).collect();
    let count = |spans: &[(u64, u64)], word: u64| spans.iter().filter(|(lo, hi)| *lo <= word && word < *hi).count();
    // How often a word stands changes at the ends of the stretches alone.
    let edges = stands.iter().chain(known.iter().flatten()).flat_map(|(lo, hi)| [*lo, *hi]).filter(|word| *word < piece.reach());
    edges.into_iter().any(|word| {
        let had = known.iter().map(|spans| count(spans, word)).max().unwrap_or_default().max(1);
        count(&stands, word) >= had
    })
}

/// Returns the union of `words`, each origin's in order.
fn union(words: &[Ispan]) -> Vec<Ispan> {
    let mut by_origin: BTreeMap<String, (Address, Vec<(u64, u64)>)> = BTreeMap::new();
    for word in words.iter().filter(|word| word.width > 0) {
        by_origin.entry(word.origin.to_string()).or_insert_with(|| (word.origin.clone(), Vec::new())).1.push((word.i_start, word.reach()));
    }
    let mut out: Vec<Ispan> = Vec::new();
    for (origin, mut spans) in by_origin.into_values() {
        spans.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::new();
        for (lo, hi) in spans {
            match joined.last_mut() {
                Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
                _ => joined.push((lo, hi)),
            }
        }
        out.extend(joined.into_iter().map(|(lo, hi)| Ispan::new(origin.clone(), lo, hi - lo)));
    }
    out
}

/// Returns the ordinal in `text` of the word of `composed` nearest before its
/// ordinal `first` that `text` has too.
fn nearest_before(composed: &[Ispan], first: u64, text: &[Ispan]) -> Option<u64> {
    clipped(composed, 1, first).iter().rev().find_map(|piece| {
        let held = text.iter().filter(|r| r.origin == piece.origin).map(|r| (r.i_start.max(piece.i_start), r.reach().min(piece.reach())));
        let last = held.filter(|(lo, hi)| lo < hi).map(|(_, hi)| hi - 1).max()?;
        hull(text, &[Ispan::new(piece.origin.clone(), last, 1)]).map(|(at, _)| at)
    })
}

/// Returns the ordinal in `text` of the word of `composed` nearest from its ordinal
/// `behind` on that `text` has too.
fn nearest_behind(composed: &[Ispan], behind: u64, text: &[Ispan]) -> Option<u64> {
    clipped(composed, behind, width(composed) + 1).iter().find_map(|piece| {
        let held = text.iter().filter(|r| r.origin == piece.origin).map(|r| (r.i_start.max(piece.i_start), r.reach().min(piece.reach())));
        let first = held.filter(|(lo, hi)| lo < hi).map(|(lo, _)| lo).min()?;
        hull(text, &[Ispan::new(piece.origin.clone(), first, 1)]).map(|(at, _)| at)
    })
}

#[cfg(test)]
pub(super) mod tests;
