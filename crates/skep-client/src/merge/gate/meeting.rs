//! WHETHER TWO CHANGES STILL MEET WHERE A MERGE'S WORDS WERE QUOTED (CHANGE-SETS-1070,
//! CLIENT-2455, CLIENT-2459).
//!
//! At a gap with one side's words alone the other side's change can be words that it took
//! out: nothing of it stands in the text, and the line reads as the side that wrote it has
//! it. What nobody chose there is that the two stand together. So the lines at the gap are
//! read as they stand, with those that the other change is in: the words of the merge that
//! follow each other there, in the merge's order ([`Run`]). They are undecided where no
//! side and no version has them so ([`has_so`]): where each lacks one of them, or has words
//! between them that the merge does not have there.
//!
//! **One side's own line is asked nothing** where the other change does not stand beside
//! it: the run is then that line alone, and its side has it so.
//!
//! **An edit decides nothing** while the two still meet. Words that were taken out of a run
//! leave it the run that it was, and words typed into it are passed over. A whole line of
//! somebody's own between the two, one with a word in it, parts them. Who writes the line
//! anew has decided ([`is_rewritten`]): what the edit leaves of the words that stood there,
//! because the new ones end or begin alike, is no side's change any more.
//!
//! **What the owner of a draft took out by hand is theirs** ([`History`]). Where the draft
//! had the words that are missing, and the words around them came together by no quotation
//! and by no merge, that is the owner's own act. Whoever quotes a line that words were taken
//! out of quotes that too; a line that is quoted back beside a whole one that the owner took
//! out does not bring that removal. The past states of the draft say so. Where
//! the board gave them up, it is taken to be so only where each quotation made since such a
//! merge can be is accounted for by other words of the text; else it is asked (SP-14).

use super::*;
use crate::merge::compose::Removed;
use crate::merge::told::Sort;

/// How far beside a place the ends of its lines are looked for.
const BESIDE: u64 = 4096;

/// How many pieces a text may have for its quotations to be told from its version's words.
const PIECES: usize = 2048;

/// What says of each word whether it ends a line.
pub type Sorts<'a> = dyn Fn(&[Ispan]) -> Result<Vec<Sort>, Refusal> + 'a;

/// Returns whether words that were typed between two sides' have a line's end in them. One
/// that may not be read is taken for it.
pub(super) fn breaks(sorts: &Sorts<'_>, text: &[Ispan]) -> Result<bool, Refusal> {
    Ok(sorts(text)?.iter().any(|sort| matches!(sort, Sort::Break | Sort::Withheld)))
}

/// One write that put words into a draft by their address, or set the whole of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Put {
    /// The draft before it and after it.
    pub(super) before: Vec<Ispan>,
    pub(super) then: Vec<Ispan>,
    /// Whether it set the whole of the draft, as the landing of a merge does.
    pub(super) whole: bool,
}

impl Put {
    /// Returns the first ordinal and the last at which the words that were put in can begin,
    /// less one, and how many they are. There are several where what follows them begins as
    /// they do.
    fn reach(&self) -> (u64, u64, u64) {
        let (was, is) = (width(&self.before), width(&self.then));
        let first = was.saturating_sub(alike_to_the_end(&self.before, &self.then));
        let last = alike(&self.before, &self.then);
        (first.min(last), last, is.saturating_sub(was))
    }

    /// Returns the words that were put in: those behind all that the two states begin with
    /// alike.
    pub(super) fn words(&self) -> Vec<Ispan> {
        let (_, last, more) = self.reach();
        clipped(&self.then, last + 1, last + 1 + more)
    }

    /// Returns the stretch in which two words can stand that were put in together.
    fn window(&self) -> Vec<Ispan> {
        let (first, last, more) = self.reach();
        if more == 0 { Vec::new() } else { clipped(&self.then, first + 1, last + 1 + more) }
    }
}

/// How the words of a draft came into it, as far as somebody asks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) enum History {
    /// Nobody asked.
    #[default]
    Unasked,
    /// Each write that put words in, the first one first.
    Told {
        puts: Vec<Put>,
        /// Whether the draft was made from a version, goes on from it, and only had words
        /// quoted into it.
        only_quoted: bool,
        /// The words of the version that it was made from.
        made_of: Option<Vec<Ispan>>,
    },
    /// The states that would tell are gone.
    Gone {
        /// How many quotations can be of such a merge; `None` where the draft was set whole
        /// since one can be.
        quotations: Option<usize>,
        /// The drafts whose typed words the text can have.
        drafts: Vec<Address>,
        made_of: Option<Vec<Ispan>>,
    },
    /// The board did not tell them now.
    Unread {
        busy: Refusal,
        made_of: Option<Vec<Ispan>>,
    },
}

/// Where words are missing: between the merge's word at the first of the two ordinals and
/// the one at the second, 0 and one past the last for the two ends of the text.
type Seam = (u64, u64);

/// The lines of the merged text at a gap and at the changes that meet its words there.
struct Zone {
    from: u64,
    to: u64,
    /// Whether one of the changes is at the very beginning of the merged text, or at its end.
    start: bool,
    end: bool,
}

/// One stretch of a text.
struct Piece {
    words: Ispan,
    /// Its first ordinal in the text.
    at: u64,
    of: Of,
}

/// What a stretch of a text is to the merge.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Of {
    /// The merge's, by its first ordinal there.
    Merged(u64),
    /// A side's or the base's, and left out of the merge.
    LeftOut,
    /// Somebody else's.
    Other,
}

/// Words of the merge that follow each other in a text, in the merge's order.
struct Run {
    /// Each stretch, with its first ordinal in the text and in the merge.
    words: Vec<(Ispan, u64, u64)>,
    /// Whether the text begins with them where the merge does, or ends so.
    start: bool,
    end: bool,
}

impl Came {
    /// Returns whether the change at the gap `ix` still meets the other side's in what goes
    /// out, at `site`, as the merge alone has them. A gap with words of both sides is asked
    /// by those ([`Came::mixed`]).
    ///
    /// # Errors
    ///
    /// `sorts`', and [`Refusal::HistoryBusy`] where the board does not say now who took
    /// words out.
    pub(super) fn meets_still(&self, reading: &Reading<'_>, ix: usize, site: &Site<'_>, sorts: &Sorts<'_>) -> Result<bool, Refusal> {
        let gap = &reading.gaps()[ix];
        let Some(own) = one_sided(gap) else { return Ok(false) };
        if self.is_answered(gap) {
            return Ok(false);
        }
        let (text, reach) = self.goes_out(site);
        if !own.is_empty() && hull(&clipped(&text, reach.0, reach.1), &own).is_none() {
            return Ok(false);
        }
        let known = self.known_texts()?;
        let by_hand = |missing: &[Ispan], seam: Seam, zone: &Zone, at: (u64, u64)| self.by_the_owner(&text, missing, seam, zone, at, sorts);
        let composed = known.composed.as_slice();
        // Where a side has all of it so, however far it goes on, no line has to be looked for,
        // and nobody has to have taken anything out.
        let whole = Zone { from: 1, to: width(composed) + 1, start: false, end: false };
        let at_an_end = open_ended(gap);
        if !at_an_end && !self.asked_in(&known, &text, reach, ix, reading, &own, &whole, None, &|_, _, _, _| Ok(false))? {
            return Ok(false);
        }
        let Some((zone, lines)) = zone(reading, ix, composed, &own, sorts)? else { return Ok(false) };
        self.asked_in(&known, &text, reach, ix, reading, &own, &zone, Some((sorts, &lines)), &by_hand)
    }

    /// Returns whether who put the words of the draft together decides something at a gap.
    pub(super) fn asks_its_history(&self) -> Result<bool, Refusal> {
        let reading = self.reading()?;
        let known = self.known_texts()?;
        let asked = std::cell::Cell::new(false);
        for (ix, gap) in reading.gaps().iter().enumerate().filter(|(_, gap)| !by_the_rules(gap) && gap.kind != GapKind::Moves) {
            if self.base.is_some() {
                let sides: Vec<&[Ispan]> = known.sides.iter().map(Vec::as_slice).collect();
                let pairs = seams(&reading, ix, &pieces(&known.composed, &sides));
                let stands = |pair: &[Ispan; 2]| stands_in(&joined(pair), &self.text) && !known.each().any(|other| stands_in(&joined(pair), other));
                if pairs.iter().any(|pair| self.in_its_order(pair) && stands(pair)) {
                    return Ok(true);
                }
            }
            let Some(own) = one_sided(gap).filter(|own| own.is_empty() || hull(&self.text, own).is_some()) else { continue };
            let by_hand = |_: &[Ispan], _: Seam, _: (u64, u64)| {
                asked.set(true);
                Ok(true)
            };
            let ends = open_ended(gap);
            let whole = Zone { from: 1, to: width(&known.composed) + 1, start: ends, end: ends };
            let reach = (1, width(&self.text) + 1);
            if !ends && !self.asked_in(&known, &self.text, reach, ix, &reading, &own, &whole, None, &|_, _, _, _| Ok(false))? {
                continue;
            }
            // Which lines are looked at is not known yet, so each two words that follow each
            // other are held against what each side has between them.
            for run in runs(&known, &self.text, &whole, None)? {
                let one = |words: &(Ispan, u64, u64), start: bool, end: bool| Run { words: vec![words.clone()], start, end };
                let mut two: Vec<Run> = run.words.windows(2).map(|two| Run { words: two.to_vec(), start: false, end: false }).collect();
                two.extend(run.words.first().filter(|_| run.start).map(|words| one(words, true, false)));
                two.extend(run.words.last().filter(|_| run.end).map(|words| one(words, false, true)));
                for two in &two {
                    for side in &known.sides {
                        has_so(two, side, &known.composed, &self.text, &by_hand)?;
                    }
                }
            }
            if asked.get() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns whether both words of `pair` are the version's that is gone on from, in its
    /// order.
    pub(super) fn in_its_order(&self, pair: &[Ispan; 2]) -> bool {
        let Some(base) = &self.base else { return false };
        let place = |word: &Ispan| ordinals_of(base, std::slice::from_ref(word)).into_iter().next();
        place(&pair[0]).zip(place(&pair[1])).is_some_and(|(first, then)| first < then)
    }

    /// Returns whether an answer on record has the words of `gap` stand where they do. Whoever
    /// writes on in them undoes no choice.
    fn is_answered(&self, gap: &Gap) -> bool {
        let Some((placed, _)) = self.recorded.gaps.get(&gap.id) else { return false };
        let side = gap.ispans.first().map(|(side, _)| *side);
        match placed {
            Placement::After | Placement::Before => side.is_some(),
            Placement::Order(sides) => side.is_none_or(|side| sides.contains(&side)),
            Placement::Whole(whose) => side == Some(*whose),
            Placement::Omitted => side.is_none(),
            Placement::Own => false,
        }
    }

    /// Returns the words that go out, and where among them `site` is. Of a chosen part the
    /// places are not told apart.
    fn goes_out(&self, site: &Site<'_>) -> (Vec<Ispan>, (u64, u64)) {
        match &self.part {
            Some(part) => {
                let text: Vec<Ispan> = self.text.iter().flat_map(|r| shared(std::slice::from_ref(r), part)).collect();
                let end = width(&text) + 1;
                (text, (1, end))
            }
            None => (self.text.clone(), (site.before + 1, site.before + width(site.reading.text()) + 1)),
        }
    }

    fn known_texts(&self) -> Result<Known, Refusal> {
        Ok(Known {
            composed: self.merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect(),
            sides: self.merged.side_ispans()?,
            first: self.merged.base_ispans()?,
            versions: self.versions().map(<[Ispan]>::to_vec).collect(),
        })
    }

    /// Returns whether a run of `text` within `zone` that has words of the gap `ix` is one that
    /// neither a side nor a version has so. `by_hand` says of missing words whether the owner
    /// of the draft took them out; `lines` tells typed words apart, and where the merge's
    /// lines end.
    #[allow(clippy::too_many_arguments)]
    fn asked_in(&self, known: &Known, text: &[Ispan], reach: (u64, u64), ix: usize, reading: &Reading<'_>, own: &[Ispan], zone: &Zone, lines: Option<(&Sorts<'_>, &Lines)>, by_hand: &ByHand<'_>) -> Result<bool, Refusal> {
        let composed = known.composed.as_slice();
        let (gap_at, _) = reading.place_in(ix, composed);
        for run in runs(known, text, zone, lines)? {
            let (from, to) = run.reach();
            if to <= reach.0 || from >= reach.1 {
                continue;
            }
            let words: Vec<Ispan> = run.words.iter().map(|(words, _, _)| words.clone()).collect();
            let of_it = if own.is_empty() {
                let (first, last) = (run.words[0].2, run.words[run.words.len() - 1].2);
                (run.start || first < gap_at) && (run.end || last >= gap_at)
            } else {
                hull(&words, own).is_some()
            };
            if !of_it {
                continue;
            }
            let run = Run { start: run.start && self.in_place(known, text, &run)?, end: run.end && self.in_place(known, text, &run)?, ..run };
            let mut had = false;
            for other in known.each() {
                if has_so(&run, other, composed, text, &|missing, seam, at| by_hand(missing, seam, zone, at))? {
                    had = true;
                    break;
                }
            }
            let rewritten = |(sorts, lines): (&Sorts<'_>, &Lines)| is_rewritten(known, text, reach, own, sorts, lines);
            if !had && !lines.map(rewritten).transpose()?.unwrap_or(false) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns whether `run`, at an end of `text`, stands where the merge has it and is no
    /// line that was put there from elsewhere: it is in the place of the lines of the version
    /// that is gone on from, or the text has all of the merge from one end to the other.
    fn in_place(&self, known: &Known, text: &[Ispan], run: &Run) -> Result<bool, Refusal> {
        let end = width(&known.composed) + 1;
        let all = Zone { from: 1, to: end, start: false, end: false };
        let from_end_to_end = |other: &Run| {
            let (first, last) = (&other.words[0], &other.words[other.words.len() - 1]);
            let has = first.1 <= run.words[0].1 && last.1 >= run.words[run.words.len() - 1].1;
            has && if run.end { first.2 == 1 } else { last.2 + last.0.width == end }
        };
        let once = |words: &Ispan| {
            let word = [Ispan::new(words.origin.clone(), words.i_start, 1)];
            ordinals_of(text, &word).len() == 1 && self.base.as_ref().is_some_and(|base| ordinals_of(base, &word).len() == 1)
        };
        Ok(run.words.iter().any(|(words, _, _)| once(words)) || runs(known, text, &all, None)?.iter().any(from_end_to_end))
    }

    /// Returns whether the owner of the draft took `missing` out by hand, words that stood
    /// between the two of the merge that `seam` names. `at` says where in `text` they are
    /// missing.
    fn by_the_owner(&self, text: &[Ispan], missing: &[Ispan], seam: Seam, zone: &Zone, at: (u64, u64), sorts: &Sorts<'_>) -> Result<bool, Refusal> {
        let composed: Vec<Ispan> = self.merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect();
        let had = |text: &[Ispan]| stood_between(text, missing, seam, &composed);
        // Of the version that the draft was made from and the one that it goes on from, those
        // that have the words.
        let made_of = match &self.history {
            History::Unasked => &None,
            History::Told { made_of, .. } | History::Gone { made_of, .. } | History::Unread { made_of, .. } => made_of,
        };
        let versions: Vec<&Vec<Ispan>> = made_of.iter().chain(&self.base).filter(|version| had(version)).collect();
        match &self.history {
            History::Unasked => Ok(false),
            History::Told { puts, .. } => {
                if versions.is_empty() && !puts.iter().any(|put| had(&put.then)) {
                    return Ok(false);
                }
                let meet = |text: &[Ispan]| meet_in(text, missing, seam, zone, &composed);
                let mut met = false;
                for put in puts {
                    met |= meet(&put.before);
                    if !put.whole && meet(&put.window()) {
                        return Ok(false);
                    }
                    if !met && meet(&put.then) && (put.whole || quotes_the_removal(put, missing, seam, &composed, sorts)?) {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            History::Gone { .. } => Ok(versions.into_iter().any(|version| self.is_accounted_for(text, version, at))),
            History::Unread { .. } if versions.is_empty() => Ok(false),
            History::Unread { busy, .. } => Err(busy.clone()),
        }
    }

    /// Returns whether each quotation that can be of a merge like this one is accounted for
    /// by words of `text` that `base`, a version of the draft's own, does not have there, and
    /// the two words at `at` are none of those.
    fn is_accounted_for(&self, text: &[Ispan], base: &[Ispan], at: (u64, u64)) -> bool {
        let (quotations, drafts) = match &self.history {
            History::Gone { quotations: Some(quotations), drafts, .. } => (*quotations, drafts.as_slice()),
            _ => return false,
        };
        if quotations == 0 {
            return true;
        }
        let Some(kept) = in_order(text, base) else { return false };
        let stays = |at: u64| kept.iter().any(|(from, to)| *from <= at && at < *to);
        if !(at.0 == 0 || stays(at.0)) || !(at.1 > width(text) || stays(at.1)) {
            return false;
        }
        let (mut others, mut open, mut here) = (0, false, 1u64);
        for piece in pieces(text, &[base]) {
            let counts = !stays(here) && !drafts.contains(&piece.origin);
            others += usize::from(counts && !open);
            open = counts;
            here += piece.width;
        }
        others >= quotations
    }
}

/// What says whether the owner of the draft took words out: the words, where they are missing
/// in the merge, the lines that are looked at, and the ordinals in the text on both sides.
type ByHand<'a> = dyn Fn(&[Ispan], Seam, &Zone, (u64, u64)) -> Result<bool, Refusal> + 'a;

/// The texts that a run is held against.
struct Known {
    composed: Vec<Ispan>,
    sides: Vec<Vec<Ispan>>,
    /// What both sides descend from.
    first: Vec<Ispan>,
    versions: Vec<Vec<Ispan>>,
}

impl Known {
    /// Returns each text that can have a place as somebody wrote it.
    fn each(&self) -> impl Iterator<Item = &[Ispan]> {
        self.sides.iter().chain(&self.versions).map(Vec::as_slice)
    }
}

impl Run {
    /// Returns its first ordinal in the text and the one behind its last.
    fn reach(&self) -> (u64, u64) {
        let last = &self.words[self.words.len() - 1];
        (self.words[0].1, last.1 + last.0.width)
    }
}

/// Where the lines of a stretch of the merged text end.
struct Lines {
    from: u64,
    sorts: Vec<Sort>,
}

impl Lines {
    fn sort(&self, at: u64) -> Option<Sort> {
        at.checked_sub(self.from).and_then(|k| self.sorts.get(k as usize)).copied()
    }

    fn is_break(&self, at: u64) -> bool {
        self.sort(at) == Some(Sort::Break)
    }

    /// Returns the first ordinal of the line that has the word at `at`, and the one behind
    /// its last.
    fn line(&self, at: u64) -> (u64, u64) {
        let (mut from, mut to, end) = (at, at, self.from + self.sorts.len() as u64);
        while from > self.from && !self.is_break(from - 1) {
            from -= 1;
        }
        while to < end && !self.is_break(to) {
            to += 1;
        }
        (from, (to + 1).min(end))
    }

    /// Returns how many lines end between `from` and `to`.
    fn breaks(&self, from: u64, to: u64) -> usize {
        (from..to).filter(|at| self.is_break(*at)).count()
    }
}

/// Returns the words of `gap` where one side alone has some, none where no side has any;
/// `None` for a gap that is asked otherwise.
fn one_sided(gap: &Gap) -> Option<Vec<Ispan>> {
    let first = gap.ispans.first().map(|(side, _)| *side);
    let one = gap.kind != GapKind::Moves && gap.ispans.iter().all(|(side, _)| Some(*side) == first);
    one.then(|| gap.ispans.iter().map(|(_, ispan)| ispan.clone()).collect())
}

/// Returns whether two merges leave one choice to whoever merges: the same words of the same
/// sides, that meet the same thing. Words that meet a removal in one of them and something
/// else in the other are asked in each.
pub(super) fn is_the_same(one: &Gap, other: &Gap) -> bool {
    let removed = (one.removed.is_empty() && other.removed.is_empty()) || one.removed.iter().any(|a| other.removed.iter().any(|b| a.after == b.after || a.before == b.before));
    (one.kind, &one.ispans) == (other.kind, &other.ispans) && !one.ispans.is_empty() && removed
}

/// Returns whether `gap`, or a removal that meets it, is at the beginning of the merged text
/// or at its end.
pub(super) fn open_ended(gap: &Gap) -> bool {
    let removed = gap.removed.iter().any(|Removed { after, before, .. }| after.is_none() || before.is_none());
    removed || (gap.kind != GapKind::Line && (gap.after.is_none() || gap.before.is_none()))
}

/// Returns whether `record`, a landing's, has a gap with one side's words that `text` can
/// have so that passages which each stand in a version do not tell it: at an end of the
/// merged text or, where `loose`, parted by words that are no line of their own.
pub(super) fn may_hide(text: &[Ispan], record: &Record, loose: bool) -> bool {
    let private = record.sides.iter().any(|side| !matches!(side, SideAt::Member { .. }));
    record.gaps.iter().filter(|gap| !by_the_rules(gap)).any(|gap| {
        let Some(own) = one_sided(gap) else { return false };
        (loose || open_ended(gap)) && (private || own.is_empty() || hull(text, &own).is_some())
    })
}

/// Returns whether typed words, `sorts` of each, have a whole line with a word in it, where a
/// line ended right before them if `behind`, and ends right behind them if `ahead`.
pub(super) fn has_a_line(sorts: &[Sort], behind: bool, ahead: bool) -> bool {
    let (mut whole, mut written) = (behind, false);
    for sort in sorts {
        match sort {
            Sort::Break if whole && written => return true,
            Sort::Break => (whole, written) = (true, false),
            Sort::Blank => {}
            Sort::Word | Sort::Mark | Sort::Withheld => written = true,
        }
    }
    whole && written && ahead
}

/// Returns whether `put` quotes a line that `missing` was taken out of: the two words around
/// it came to meet at the edge of what was put in, and what is missing there is of the same
/// line as that.
fn quotes_the_removal(put: &Put, missing: &[Ispan], seam: Seam, composed: &[Ispan], sorts: &Sorts<'_>) -> Result<bool, Refusal> {
    let words = put.words();
    let has = |at: u64| hull(&words, &clipped(composed, at, at + 1)).is_some();
    let end = width(missing);
    // The word whose line's end parts the two lines, where they are two.
    let last = if has(seam.1) {
        clipped(missing, end, end + 1)
    } else if has(seam.0) {
        clipped(composed, seam.0, seam.0 + 1)
    } else {
        return Ok(true);
    };
    Ok(!sorts(&last)?.contains(&Sort::Break))
}

/// Returns whether somebody wrote anew the lines of `text`, within `reach`, that still have
/// some of `own`, one side's words at a gap: a word of theirs stands there, and no whole word
/// of `own` is left.
fn is_rewritten(known: &Known, text: &[Ispan], reach: (u64, u64), own: &[Ispan], sorts: &Sorts<'_>, lines: &Lines) -> Result<bool, Refusal> {
    let within = clipped(text, reach.0, reach.1);
    let Some((first, behind)) = hull(&within, own).map(|(from, to)| (from + reach.0 - 1, to + reach.0 - 1)) else { return Ok(false) };
    let left = shared(&within, own);
    let whole: Vec<Ispan> = shared(&known.composed, own);
    // Each word of the side's, by where the merge has it: whether all of it is left.
    let (mut word, mut any_left) = (Vec::new(), false);
    let mut stands = |word: &mut Vec<Ispan>| {
        any_left |= !word.is_empty() && word.iter().all(|r: &Ispan| r.without(&left).is_empty());
        word.clear();
    };
    for r in &whole {
        for i in r.i_start..r.reach() {
            let one = Ispan::new(r.origin.clone(), i, 1);
            let sort = hull(&known.composed, std::slice::from_ref(&one)).and_then(|(at, _)| lines.sort(at));
            if sort == Some(Sort::Word) { word.push(one) } else { stands(&mut word) }
        }
        stands(&mut word);
    }
    if any_left {
        return Ok(false);
    }
    let from = first.saturating_sub(BESIDE).max(1);
    let here = clipped(text, from, (behind + BESIDE).min(width(text) + 1));
    let here_are = Lines { from, sorts: sorts(&here)? };
    let (line, to) = (here_are.line(first).0, here_are.line(behind - 1).1);
    let others: Vec<Ispan> = known.each().chain([known.composed.as_slice(), &known.first]).flatten().cloned().collect();
    let is_typed = |at: u64| clipped(text, at, at + 1).first().is_some_and(|word| !word.without(&others).is_empty());
    let is_word = |at: u64| here_are.sort(at) == Some(Sort::Word);
    let mut at = line;
    while at < to {
        let end = (at..to).find(|at| !is_word(*at)).unwrap_or(to);
        if at < end && (at..end).all(is_typed) {
            return Ok(true);
        }
        at = end + 1;
    }
    Ok(false)
}

/// Reads the lines of `composed` at the gap `ix`, at each removal that meets its words, and at
/// the other side's words that stand in the same line or the next.
fn zone(reading: &Reading<'_>, ix: usize, composed: &[Ispan], own: &[Ispan], sorts: &Sorts<'_>) -> Result<Option<(Zone, Lines)>, Refusal> {
    let gap = &reading.gaps()[ix];
    let end = width(composed) + 1;
    let ordinal = |anchor: &Address| position_of(anchor).and_then(|word| hull(composed, &[word])).map(|(at, _)| at);
    let mut at: Vec<u64> = Vec::new();
    if let Some((from, to)) = hull(composed, own) {
        at.extend([from, to - 1]);
    }
    let (mut start, mut finish) = (false, false);
    let mut ends: Vec<(&Option<Address>, &Option<Address>)> = gap.removed.iter().map(|removed| (&removed.after, &removed.before)).collect();
    if gap.kind != GapKind::Line {
        ends.push((&gap.after, &gap.before));
    }
    for (after, before) in ends {
        start |= after.is_none();
        finish |= before.is_none();
        at.extend(after.iter().chain(before).filter_map(ordinal));
    }
    let (Some(first), Some(last)) = (at.iter().min().copied(), at.iter().max().copied()) else { return Ok(None) };
    let from = first.saturating_sub(BESIDE).max(1);
    let lines = Lines { from, sorts: sorts(&clipped(composed, from, (last + BESIDE).min(end)))? };
    if gap.kind == GapKind::Line {
        let (first, last) = (first, last + 1);
        for (_, other) in reading.gaps().iter().enumerate().filter(|(other, gap)| *other != ix && gap.kind != GapKind::Moves) {
            let words: Vec<Ispan> = other.ispans.iter().filter(|(side, _)| gap.ispans.iter().all(|(own, _)| own != side)).map(|(_, ispan)| ispan.clone()).collect();
            let Some((lo, hi)) = hull(composed, &words) else { continue };
            let read = lines.from <= lo && hi <= lines.from + lines.sorts.len() as u64;
            let between = if hi <= first { lines.breaks(hi, first) } else { lines.breaks(last, lo) };
            if read && between < 2 {
                at.extend([lo, hi - 1]);
            }
        }
    }
    let reach = at.iter().map(|at| lines.line(*at));
    let (from, to) = reach.fold((end, 1), |(from, to), (lo, hi)| (from.min(lo), to.max(hi)));
    Ok(Some((Zone { from, to, start, end: finish }, lines)))
}

/// Returns the runs of `text` in `zone`.
///
/// Where `lines` tells of them, words of somebody else that make a whole line end a run.
fn runs(known: &Known, text: &[Ispan], zone: &Zone, lines: Option<(&Sorts<'_>, &Lines)>) -> Result<Vec<Run>, Refusal> {
    let composed = known.composed.as_slice();
    let within = clipped(composed, zone.from, zone.to);
    let mut texts: Vec<&[Ispan]> = vec![composed, &within, &known.first];
    texts.extend(known.each());
    let mut at = 1u64;
    let mut last = 0u64;
    let mut all: Vec<Piece> = Vec::new();
    for words in pieces(text, &texts) {
        let first = [Ispan::new(words.origin.clone(), words.i_start, 1)];
        let stands = ordinals_of(composed, &first);
        let of = match stands.iter().find(|at| **at > last).or(stands.first()) {
            Some(at) => Of::Merged(*at),
            None if known.sides.iter().chain([&known.first]).any(|text| hull(text, &first).is_some()) => Of::LeftOut,
            None => Of::Other,
        };
        if let Of::Merged(at) = of {
            last = at + words.width - 1;
        }
        let width = words.width;
        all.push(Piece { words, at, of });
        at += width;
    }
    let mut out: Vec<Run> = Vec::new();
    let mut open: Option<Run> = None;
    let mut between: Vec<Ispan> = Vec::new();
    let mut before_any = true;
    // Whether what somebody else has between two of the merge's words is a line.
    let parted = |between: &[Ispan], behind: Option<u64>, ahead: Option<u64>| -> Result<bool, Refusal> {
        let Some((sorts, lines)) = lines.filter(|_| !between.is_empty()) else { return Ok(false) };
        Ok(has_a_line(&sorts(between)?, behind.is_none_or(|at| lines.is_break(at)), ahead.is_none_or(|at| lines.is_break(at))))
    };
    for piece in all {
        match piece.of {
            Of::Other => between.push(piece.words),
            Of::Merged(ordinal) if zone.from <= ordinal && ordinal < zone.to => {
                let goes_on = match &open {
                    Some(run) => {
                        let (words, _, at) = &run.words[run.words.len() - 1];
                        ordinal >= at + words.width && !parted(&between, Some(at + words.width - 1), Some(ordinal))?
                    }
                    None => false,
                };
                if !goes_on {
                    out.extend(open.take());
                    let start = zone.start && before_any && !parted(&between, None, Some(ordinal))?;
                    open = Some(Run { words: Vec::new(), start, end: false });
                }
                if let Some(run) = &mut open {
                    run.words.push((piece.words, piece.at, ordinal));
                }
                between.clear();
                before_any = false;
            }
            Of::Merged(_) | Of::LeftOut => {
                out.extend(open.take());
                between.clear();
                before_any = false;
            }
        }
    }
    if let Some(mut run) = open {
        let (words, _, at) = &run.words[run.words.len() - 1];
        run.end = zone.end && !parted(&between, Some(at + words.width - 1), None)?;
        out.push(run);
    }
    Ok(out)
}

/// Returns whether `other` has `run` so: each word of it, in that order, and between two of
/// them nothing but what `text` has there too, what the merge has there, and what `by_hand`
/// says was taken out.
fn has_so(run: &Run, other: &[Ispan], composed: &[Ispan], text: &[Ispan], by_hand: &dyn Fn(&[Ispan], Seam, (u64, u64)) -> Result<bool, Refusal>) -> Result<bool, Refusal> {
    let word = |words: &Ispan| [Ispan::new(words.origin.clone(), words.i_start, 1)];
    // What `other` has from `from` up to `to` that is missing between the two ordinals of the
    // merge and those of the text.
    let explained = |from: u64, to: u64, merged: (u64, u64), here: (u64, u64)| -> Result<bool, Refusal> {
        let there = [clipped(composed, merged.0 + 1, merged.1), clipped(text, here.0 + 1, here.1)].concat();
        let stretch = pieces(&clipped(other, from, to), &[&there]);
        let is_there = |piece: &Ispan| piece.without(&there).is_empty();
        let place = |piece: &Ispan, k: u64| hull(composed, &[Ispan::new(piece.origin.clone(), piece.i_start + k, 1)]).map(|(at, _)| at);
        let mut k = 0;
        while k < stretch.len() {
            if is_there(&stretch[k]) {
                k += 1;
                continue;
            }
            let next = stretch[k..].iter().position(is_there).map_or(stretch.len(), |n| k + n);
            let behind = k.checked_sub(1).and_then(|k| place(&stretch[k], stretch[k].width - 1)).unwrap_or(merged.0);
            let ahead = stretch.get(next).and_then(|piece| place(piece, 0)).unwrap_or(merged.1);
            let seam = if behind < ahead { (behind, ahead) } else { merged };
            if !by_hand(&stretch[k..next], seam, here)? {
                return Ok(false);
            }
            k = next;
        }
        Ok(true)
    };
    let end = (width(other) + 1, width(composed) + 1, width(text) + 1);
    'from: for first in ordinals_of(other, &word(&run.words[0].0)) {
        if run.start && !explained(1, first, (0, run.words[0].2), (0, run.words[0].1))? {
            continue;
        }
        let mut at = first;
        for two in run.words.windows(2) {
            let ((words, here, merged), (then, next_here, next_merged)) = (&two[0], &two[1]);
            let behind = at + words.width;
            let Some(next) = ordinals_of(other, &word(then)).into_iter().filter(|next| *next >= behind).min() else { continue 'from };
            if !explained(behind, next, (merged + words.width - 1, *next_merged), (here + words.width - 1, *next_here))? {
                continue 'from;
            }
            at = next;
        }
        let (words, here, merged) = &run.words[run.words.len() - 1];
        if run.end && !explained(at + words.width, end.0, (merged + words.width - 1, end.1), (here + words.width - 1, end.2))? {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// Returns whether `text` has a word of `missing` between the two of `composed` that `seam`
/// names.
fn stood_between(text: &[Ispan], missing: &[Ispan], seam: Seam, composed: &[Ispan]) -> bool {
    let at = |ordinal: u64| ordinals_of(text, &clipped(composed, ordinal, ordinal + 1));
    let behind = if seam.0 == 0 { vec![0] } else { at(seam.0) };
    let ahead = if seam.1 > width(composed) { vec![width(text) + 1] } else { at(seam.1) };
    missing.iter().any(|piece| {
        let here = ordinals_of(text, &[Ispan::new(piece.origin.clone(), piece.i_start, 1)]);
        here.iter().any(|here| behind.iter().any(|at| at < here) && ahead.iter().any(|at| at > here))
    })
}

/// Returns whether `text` has the merge's words on both sides of `seam`, lines of `zone`,
/// follow each other with nothing of `missing` between them. At an end of the merged text it
/// has to have the whole of that from the other end on.
fn meet_in(text: &[Ispan], missing: &[Ispan], seam: Seam, zone: &Zone, composed: &[Ispan]) -> bool {
    let end = width(composed);
    let mut stand: Vec<Option<(u64, u64)>> = Vec::new();
    for piece in pieces(text, &[composed, missing]) {
        match ordinals_of(composed, &[Ispan::new(piece.origin.clone(), piece.i_start, 1)]).first() {
            Some(at) if hull(missing, std::slice::from_ref(&piece)).is_none() => stand.push(Some((*at, at + piece.width - 1))),
            None if hull(missing, std::slice::from_ref(&piece)).is_none() => {}
            _ => stand.push(None),
        }
    }
    let has = |at: u64| !ordinals_of(text, &clipped(composed, at, at + 1)).is_empty();
    if seam.0 == 0 {
        return has(end) && stand.first().copied().flatten().is_some_and(|(first, _)| first >= seam.1 && first < zone.to);
    }
    if seam.1 > end {
        return has(1) && stand.last().copied().flatten().is_some_and(|(_, last)| last <= seam.0 && last >= zone.from);
    }
    // A run of the merge's own words can have both.
    let within = |(first, last): (u64, u64)| first <= seam.0 && last >= seam.1;
    stand.iter().flatten().any(|piece| within(*piece))
        || stand.windows(2).any(|two| match (two[0], two[1]) {
            (Some((_, last)), Some((first, _))) => zone.from <= last && last <= seam.0 && seam.1 <= first && first < zone.to,
            _ => false,
        })
}

/// Returns the stretches of `text` that `base` has too, taken in its order, as many words as
/// can be; `None` where the text has too many pieces.
fn in_order(text: &[Ispan], base: &[Ispan]) -> Option<Vec<(u64, u64)>> {
    let mut at = 1u64;
    let mut all: Vec<(u64, u64, u64)> = Vec::new();
    for piece in pieces(text, &[base]) {
        let there = ordinals_of(base, &[Ispan::new(piece.origin.clone(), piece.i_start, 1)]);
        all.extend(there.first().map(|there| (at, *there, piece.width)));
        at += piece.width;
    }
    if all.len() > PIECES {
        return None;
    }
    // The most words of a chain that ends with each piece, and the piece before it there.
    let mut best: Vec<(u64, Option<usize>)> = Vec::with_capacity(all.len());
    for (k, (_, there, width)) in all.iter().enumerate() {
        let before = (0..k).filter(|j| all[*j].1 + all[*j].2 <= *there).max_by_key(|j| (best[*j].0, std::cmp::Reverse(*j)));
        best.push((before.map_or(0, |j| best[j].0) + width, before));
    }
    let mut out = Vec::new();
    let mut next = (0..all.len()).max_by_key(|k| (best[*k].0, std::cmp::Reverse(*k)));
    while let Some(k) = next {
        out.push((all[k].0, all[k].0 + all[k].2));
        next = best[k].1;
    }
    Some(out)
}

/// Returns how many words two texts begin with alike.
fn alike(one: &[Ispan], other: &[Ispan]) -> u64 {
    let whole = |text: &[Ispan]| clipped(text, 1, width(text) + 1);
    let mut alike = 0;
    for (a, b) in whole(one).iter().zip(&whole(other)) {
        let same = if a.origin == b.origin && a.i_start == b.i_start { a.width.min(b.width) } else { 0 };
        alike += same;
        if same == 0 || a.width != b.width {
            break;
        }
    }
    alike
}

/// Returns how many words two texts end with alike.
fn alike_to_the_end(one: &[Ispan], other: &[Ispan]) -> u64 {
    let whole = |text: &[Ispan]| clipped(text, 1, width(text) + 1);
    let mut alike = 0;
    for (a, b) in whole(one).iter().rev().zip(whole(other).iter().rev()) {
        let same = if a.origin == b.origin && a.reach() == b.reach() { a.width.min(b.width) } else { 0 };
        alike += same;
        if same == 0 || a.width != b.width {
            break;
        }
    }
    alike
}

#[cfg(test)]
mod tests;
