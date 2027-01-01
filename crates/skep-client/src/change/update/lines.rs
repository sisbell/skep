//! Which of a change's edits go along to a later text of a file, and which do not: a
//! function of three texts, by the addresses of their words. It reads no board.
//!
//! The three are the file as it stood *before*, in the state that the change is over; as
//! the *change* has it; and as the *project* has it by now. A [`Line`] is its bytes through
//! its line end, and two lines are the same where the same addresses stand in both. That
//! two read alike says nothing: a line that was typed again is another.
//!
//! **A run** is one stretch of lines that the change has otherwise, with no line between
//! them that it left alone (CHANGE-SETS-1424). It goes along where its old lines, with the
//! line on either side or the file's start or end, stand side by side at one place in the
//! project's text, wherever that is; and there the change's lines take the place of the old
//! ones. Else all of it is left out, and no other for its sake:
//!
//! - they stand so nowhere ([`Kind::Met`]);
//! - they stand so at more than one place ([`Kind::Twice`], CHANGE-SETS-1425);
//! - they stood so at more than one place before and at one now ([`Kind::OneLeft`]): that
//!   one can be the copy that the maker never touched. It is the edit's own only where the
//!   lines around it say so: where more of both texts is common with it taken for that
//!   copy than for any other ([`is_the_same_copy`]).
//!
//! **A place** ([`Out`]) is what is shown of the runs that were left out. In each of the
//! three texts it reaches to the nearest line on either side that both sides kept in its
//! old order, or to the file's start or end; and runs that reach to the same two are one
//! place (CHANGE-SETS-1431). Which lines were kept in their order is the longest common
//! sequence of the two texts ([`common`]).
//!
//! **A place that is found again** ([`found_again`]) has its lines from the change's document,
//! where the text that the change was made of is not to be had. **What became of one since**
//! ([`became`]) is asked of the text as the move left it and as it stands now.
//!
//! **The bound** ([`MOST_PAIRS`]). A file whose lines have the same addresses over and over
//! makes as many pairs of them as the product of their counts, and past the bound it is
//! laid over nothing: [`TooAlike`].

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use crate::publication::StoredIspan;
use crate::unsealed::document::Kind;

/// The most pairs of equal lines that two texts are held together over.
const MOST_PAIRS: usize = 1 << 22;

/// A line of a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Line {
    /// Where its bytes stand in the text.
    pub(super) at: Range<usize>,
    /// The addresses of its words, each stretch as long as it can be.
    pub(super) spans: Vec<StoredIspan>,
}

/// Cuts a text into its lines, `image` saying where each byte of it comes from. `None`
/// where the image is of another length than the text.
pub(super) fn cut(bytes: &[u8], image: &[StoredIspan]) -> Option<Vec<Line>> {
    if width_of(image) != bytes.len() as u64 {
        return None;
    }
    let (mut lines, mut from) = (Vec::new(), 0);
    let mut ispans = image.iter().cloned();
    let mut now = ispans.next();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        let mut spans = Vec::new();
        let mut left = line.len() as u64;
        while left > 0 {
            let ispan = now.as_mut()?;
            let here = left.min(ispan.width);
            puts(&mut spans, StoredIspan { chain: ispan.chain.clone(), first: ispan.first, width: here });
            (ispan.first, ispan.width, left) = (ispan.first + here, ispan.width - here, left - here);
            if ispan.width == 0 {
                now = ispans.next();
            }
        }
        lines.push(Line { at: from..from + line.len(), spans });
        from += line.len();
    }
    Some(lines)
}

/// Returns how many words `spans` have.
pub(super) fn width_of(spans: &[StoredIspan]) -> u64 {
    spans.iter().fold(0, |sum, span| sum.saturating_add(span.width))
}

/// Puts `span` behind `spans`, as one with the last where it goes on from that.
pub(super) fn puts(spans: &mut Vec<StoredIspan>, span: StoredIspan) {
    match spans.last_mut().filter(|last| last.chain == span.chain && last.reach() == span.first) {
        Some(last) => last.width += span.width,
        None => spans.push(span),
    }
}

/// Returns the addresses of the words of `lines`, in their order.
pub(super) fn spans_of(lines: &[Line]) -> Vec<StoredIspan> {
    let mut spans = Vec::new();
    lines.iter().flat_map(|line| &line.spans).for_each(|span| puts(&mut spans, span.clone()));
    spans
}

/// Gives each line a number, equal lines the same one.
#[derive(Default)]
pub(super) struct Numbers<'l>(HashMap<Vec<(&'l str, u64, u64)>, u32>);

impl<'l> Numbers<'l> {
    pub(super) fn of(&mut self, lines: &'l [Line]) -> Vec<u32> {
        lines
            .iter()
            .map(|line| {
                let next = self.0.len() as u32;
                *self.0.entry(line.spans.iter().map(|span| (span.chain.as_str(), span.first, span.width)).collect()).or_insert(next)
            })
            .collect()
    }
}

/// A file that has the same lines too many times over to be laid over another text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TooAlike;

/// Returns a longest sequence of lines that stands in both `a` and `b` in one order: each by
/// its place in the one and in the other.
///
/// It is Hunt and Szymanski's search: of each length the common sequence that ends the
/// earliest in `b`, gone through by the lines of `a`.
pub(super) fn common(a: &[u32], b: &[u32]) -> Result<Vec<(usize, usize)>, TooAlike> {
    let lead = a.iter().zip(b).take_while(|(one, other)| one == other).count();
    let tail = a[lead..].iter().rev().zip(b[lead..].iter().rev()).take_while(|(one, other)| one == other).count();
    let (inner_a, inner_b) = (&a[lead..a.len() - tail], &b[lead..b.len() - tail]);
    let mut places: HashMap<u32, Vec<usize>> = HashMap::new();
    for (j, line) in inner_b.iter().enumerate() {
        places.entry(*line).or_default().push(j);
    }
    let pairs = inner_a.iter().map(|line| places.get(line).map_or(0, Vec::len)).try_fold(0usize, |sum, count| sum.checked_add(count).filter(|sum| *sum <= MOST_PAIRS));
    if pairs.is_none() {
        return Err(TooAlike);
    }
    // Each step: the pair, and the step before it. `ends[k]` is the step that ends the
    // sequence of `k + 1` lines which ends the earliest in `b`.
    let mut steps: Vec<(usize, usize, usize)> = Vec::new();
    let mut ends: Vec<usize> = Vec::new();
    for (i, line) in inner_a.iter().enumerate() {
        // From the last place on back, so that no line is taken twice.
        for &j in places.get(line).into_iter().flatten().rev() {
            let k = ends.partition_point(|&end| steps[end].1 < j);
            let before = if k == 0 { usize::MAX } else { ends[k - 1] };
            if ends.get(k).is_some_and(|&end| steps[end].1 == j) {
                continue;
            }
            steps.push((i, j, before));
            if k == ends.len() { ends.push(steps.len() - 1) } else { ends[k] = steps.len() - 1 }
        }
    }
    let mut inner = Vec::with_capacity(ends.len());
    let mut at = ends.last().copied().unwrap_or(usize::MAX);
    while at != usize::MAX {
        let (i, j, before) = steps[at];
        inner.push((lead + i, lead + j));
        at = before;
    }
    let ends = (0..tail).map(|k| (a.len() - tail + k, b.len() - tail + k));
    Ok((0..lead).map(|k| (k, k)).chain(inner.into_iter().rev()).chain(ends).collect())
}

/// A stretch of lines that a change has otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    /// Its old lines.
    before: Range<usize>,
    /// The change's lines in their place.
    change: Range<usize>,
}

/// Returns the runs between two texts of `n` and of `m` lines, that share the lines `kept`.
fn runs(kept: &[(usize, usize)], n: usize, m: usize) -> Vec<Run> {
    let (mut runs, mut i, mut j) = (Vec::new(), 0, 0);
    for &(a, b) in kept.iter().chain([&(n, m)]) {
        if i < a || j < b {
            runs.push(Run { before: i..a, change: j..b });
        }
        (i, j) = (a + 1, b + 1);
    }
    runs
}

/// A stretch of lines of one text, and the one that stands in its place in another.
pub(super) type Replaced = (Range<usize>, Range<usize>);

/// Returns each stretch of lines of `before` that `now` has otherwise, with what stands in its
/// place there.
pub(super) fn hunks(before: &[u32], now: &[u32]) -> Result<Vec<Replaced>, TooAlike> {
    Ok(runs(&common(before, now)?, before.len(), now.len()).into_iter().map(|run| (run.before, run.change)).collect())
}

/// Returns whether `other` has all that makes `before` into `now`: each stretch of new lines
/// side by side, and none of the lines that they took the place of.
pub(super) fn has_all_of(before: &[u32], now: &[u32], other: &[u32]) -> Result<bool, TooAlike> {
    let is_in = |(from, to): &Replaced| {
        let (old, new) = (&before[from.clone()], &now[to.clone()]);
        old.iter().all(|line| !other.contains(line)) && (new.is_empty() || other.windows(new.len()).any(|lines| lines == new))
    };
    Ok(hunks(before, now)?.iter().all(is_in))
}

/// A text by its lines, with the places of each.
pub(super) struct Known<'t> {
    lines: &'t [u32],
    places: HashMap<u32, Vec<usize>>,
}

impl<'t> Known<'t> {
    pub(super) fn of(lines: &'t [u32]) -> Known<'t> {
        let mut places: HashMap<u32, Vec<usize>> = HashMap::new();
        lines.iter().enumerate().for_each(|(at, line)| places.entry(*line).or_default().push(at));
        Known { lines, places }
    }

    /// Returns where the line stands, where it does at one place alone.
    fn once(&self, line: u32) -> Option<usize> {
        self.places.get(&line).filter(|places| places.len() == 1).and_then(|places| places.first().copied())
    }

    /// Returns each place at which the lines `of` of `before` stand side by side with the
    /// line on either side of them, or with the file's start or end where there is none:
    /// the first of those lines there, or the one that they would stand ahead of.
    fn stands(&self, before: &[u32], of: &Range<usize>) -> Vec<usize> {
        let (from, to) = (of.start.saturating_sub(1), (of.end + 1).min(before.len()));
        let (starts, ends, part) = (of.start == 0, of.end == before.len(), &before[from..to]);
        let Some(first) = part.first() else { return if self.lines.is_empty() { vec![0] } else { Vec::new() } };
        let is_there = |at: &&usize| (!starts || **at == 0) && (!ends || **at + part.len() == self.lines.len()) && self.lines[**at..].starts_with(part);
        self.places.get(first).into_iter().flatten().filter(is_there).map(|at| at + (of.start - from)).collect()
    }

    /// Returns each stretch at which the old lines `of` stand, for a run that was left out
    /// since they do at several; none for another `kind`.
    fn copies_of(&self, before: &[u32], of: &Range<usize>, kind: Kind) -> Vec<Range<usize>> {
        if kind == Kind::Twice { self.stands(before, of).into_iter().map(|at| at..at + of.len()).collect() } else { Vec::new() }
    }

    /// Returns where the first of `lines` stands that are here and not in the stretch
    /// `place`, and how many those are.
    fn took(&self, lines: &[u32], place: &Range<usize>) -> Option<(usize, usize)> {
        let here: HashSet<u32> = self.lines[place.clone()].iter().copied().collect();
        let taken: Vec<usize> = lines.iter().filter(|line| !here.contains(line)).filter_map(|line| self.places.get(line)?.first().copied()).collect();
        taken.iter().min().map(|first| (*first, taken.len()))
    }
}

/// Returns whether the copy of the lines `of` that stands at `at` in `project` is the one
/// that stood there in `before`, and not another of `copies`: whether the two texts have
/// more in common with the one laid on the other than with any else.
fn is_the_same_copy(before: &[u32], of: &Range<usize>, copies: &[usize], project: &[u32], at: usize) -> Result<bool, TooAlike> {
    let with = |start: usize| Ok(common(&before[..start], &project[..at])?.len() + common(&before[start + of.len()..], &project[at + of.len()..])?.len());
    let own = with(of.start)?;
    for copy in copies.iter().filter(|copy| **copy != of.start) {
        if with(*copy)? >= own {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Returns where in `project` the run of the old lines `of` goes, or why it goes nowhere;
/// `stood` and `known` are the two texts.
fn goes_to(before: &[u32], of: &Range<usize>, project: &[u32], stood: &Known<'_>, known: &Known<'_>) -> Result<Result<usize, Kind>, TooAlike> {
    Ok(match known.stands(before, of).as_slice() {
        [] => Err(Kind::Met),
        [at] => match stood.stands(before, of).as_slice() {
            copies if copies.len() > 1 && !is_the_same_copy(before, of, copies, project, *at)? => Err(Kind::OneLeft),
            _ => Ok(*at),
        },
        _ => Err(Kind::Twice),
    })
}

/// A place at which something of a change was left out. Each range is of lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Out {
    pub(super) kind: Kind,
    /// How many runs of the change were left out there.
    pub(super) runs: usize,
    /// What stood there before, between the two lines that both sides kept.
    pub(super) before: Range<usize>,
    /// What the change has there.
    pub(super) change: Range<usize>,
    /// What the project has there.
    pub(super) project: Range<usize>,
    /// Where a run's old lines and surroundings stand at several places in the project's
    /// text, each of those.
    pub(super) stands: Vec<Range<usize>>,
    /// Which it is of the copies of these lines, with the line on either side, that stood
    /// in the text before, from 1; and how many those were.
    pub(super) copy: (u64, u64),
    /// Where the first of the old lines that the project took to another place in the file
    /// stands there now, and how many it took.
    pub(super) elsewhere: Option<(usize, usize)>,
    /// How many runs of the change that are shown here with the others went along all the
    /// same: their lines and surroundings stand together elsewhere in the file.
    pub(super) went_along: usize,
}

/// A line of the file as it is once the change is laid over the project's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum From {
    /// This one of the project's text.
    Project(usize),
    /// This one of the change's.
    Change(usize),
}

/// A change laid over a later text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Laid {
    /// The file's lines.
    pub(super) lines: Vec<From>,
    /// How many runs went along.
    pub(super) along: usize,
    /// The places at which some did not, in the file's order.
    pub(super) out: Vec<Out>,
}

/// Lays the edits that make `before` into `change` over `project`.
pub(super) fn laid(before: &[u32], change: &[u32], project: &[u32]) -> Result<Laid, TooAlike> {
    let by_the_change = common(before, change)?;
    let runs = runs(&by_the_change, before.len(), change.len());
    let (known, stood) = (Known::of(project), Known::of(before));
    // Of each run where it goes, or why it goes nowhere.
    let mut goes = runs.iter().map(|run| goes_to(before, &run.before, project, &stood, &known)).collect::<Result<Vec<_>, _>>()?;
    // Between two runs there stands a line that neither has touched. Where the project has
    // moved lines so that there is none, neither is put in.
    loop {
        let mut placed: Vec<(usize, usize, usize)> = goes.iter().enumerate().filter_map(|(k, at)| at.as_ref().ok().map(|at| (*at, at + runs[k].before.len(), k))).collect();
        placed.sort_unstable();
        let Some(pair) = placed.windows(2).find(|pair| pair[1].0 <= pair[0].1) else { break };
        for (.., k) in pair {
            goes[*k] = Err(Kind::Met);
        }
    }

    let mut into: Vec<(usize, &Run)> = goes.iter().zip(&runs).filter_map(|(at, run)| at.as_ref().ok().map(|at| (*at, run))).collect();
    into.sort_unstable_by_key(|(at, _)| *at);
    let (mut lines, mut next) = (Vec::with_capacity(project.len()), 0);
    for (at, run) in &into {
        lines.extend((next..*at).map(From::Project));
        lines.extend(run.change.clone().map(From::Change));
        next = at + run.before.len();
    }
    lines.extend((next..project.len()).map(From::Project));

    let mut out: Vec<Out> = Vec::new();
    if goes.iter().any(Result::is_err) {
        let by_the_project = common(before, project)?;
        let both = both(&by_the_change, &by_the_project);
        for (run, kind) in runs.iter().zip(&goes).filter_map(|(run, at)| at.as_ref().err().map(|kind| (run, *kind))) {
            let behind = both.partition_point(|(line, ..)| *line < run.before.start);
            let above = behind.checked_sub(1).map(|k| both[k]);
            let below = both.get(behind).copied().unwrap_or((before.len(), change.len(), project.len()));
            let from = above.map_or((0, 0, 0), |(a, b, c)| (a + 1, b + 1, c + 1));
            let these = known.copies_of(before, &run.before, kind);
            match out.last_mut().filter(|last| last.before == (from.0..below.0) && last.change == (from.1..below.1)) {
                Some(last) => {
                    last.runs += 1;
                    last.kind = last.kind.max(kind);
                    last.stands.extend(these);
                }
                None => out.push(Out { kind, runs: 1, before: from.0..below.0, change: from.1..below.1, project: from.2..below.2, stands: these, copy: (1, 1), elsewhere: None, went_along: 0 }),
            }
        }
        for place in &mut out {
            let copies = stood.stands(before, &place.before);
            place.copy = (copies.iter().take_while(|at| **at <= place.before.start).count() as u64, copies.len() as u64);
            place.elsewhere = known.took(&before[place.before.clone()], &place.project);
            place.went_along = runs.iter().zip(&goes).filter(|(run, at)| at.is_ok() && place.before.start <= run.before.start && run.before.end <= place.before.end).count();
        }
    }
    Ok(Laid { lines, along: goes.iter().filter(|at| at.is_ok()).count(), out })
}

/// Finds the lines `of` in `before` again, that stood there between the lines `above` and
/// `below`, or the start or the end where one is `None`: of the copies of them the one that
/// is number `which`, from 1.
pub(super) fn stood(before: &[Line], of: &[StoredIspan], above: Option<&[StoredIspan]>, below: Option<&[StoredIspan]>, which: u64) -> Option<Range<usize>> {
    let width = width_of(of);
    let is = |line: Option<&Line>, spans: Option<&[StoredIspan]>| line.map(|line| line.spans.as_slice()) == spans;
    let mut copies = (0..=before.len()).filter_map(|from| {
        if !is(from.checked_sub(1).map(|k| &before[k]), above) {
            return None;
        }
        let (mut to, mut wide) = (from, 0);
        while wide < width {
            wide += width_of(&before.get(to)?.spans);
            to += 1;
        }
        (is(before.get(to), below) && spans_of(&before[from..to]) == of).then_some(from..to)
    });
    copies.nth(usize::try_from(which.checked_sub(1)?).ok()?)
}

/// Returns the place at which `these`, the change's lines, were left out of `project` where
/// the lines `of` of `before` stood, as [`laid`] gives it, but that of the change's other
/// lines nothing is known: a run that was left out since another one came beside it counts
/// as one that went along. `change` says where `these` stand in the text that is shown.
pub(super) fn found_again(before: &[u32], of: Range<usize>, these: &[u32], change: Range<usize>, project: &[u32], kind: Kind, copy: (u64, u64)) -> Result<Out, TooAlike> {
    let by_the_project = common(before, project)?;
    let at = |line: usize| by_the_project.iter().find(|(own, _)| *own == line).map(|(_, project)| *project);
    let from = of.start.checked_sub(1).map_or(Some(0), |above| at(above).map(|above| above + 1));
    let to = if of.end == before.len() { Some(project.len()) } else { at(of.end) };
    let between = from.zip(to).filter(|(from, to)| from <= to).map_or(0..0, |(from, to)| from..to);
    let (known, stands_in) = (Known::of(project), Known::of(before));
    let kept = common(&before[of.clone()], these)?;
    let mut out = Out { kind, runs: 0, before: of.clone(), change, stands: Vec::new(), copy, elsewhere: known.took(&before[of.clone()], &between), went_along: 0, project: between };
    for run in runs(&kept, of.len(), these.len()) {
        let run = of.start + run.before.start..of.start + run.before.end;
        match goes_to(before, &run, project, &stands_in, &known)? {
            Ok(_) => out.went_along += 1,
            Err(kind) => {
                out.runs += 1;
                out.stands.extend(known.copies_of(before, &run, kind));
            }
        }
    }
    if out.runs == 0 {
        (out.runs, out.went_along) = (out.went_along.max(1), 0);
    }
    Ok(out)
}

/// What became of a place since the move, by the text as it stands now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Became {
    /// It reads as the move left it.
    AsLeft,
    /// Its own lines read otherwise.
    Edited,
    /// They stand there still, or there were none, and a line right beside them reads
    /// otherwise.
    Beside,
}

/// A text by its lines, twice: by their addresses, and by how they read.
#[derive(Clone, Copy)]
pub(super) struct Twofold<'t> {
    pub(super) lines: &'t [u32],
    pub(super) reads: &'t [u32],
}

/// Tells what became of the lines `place` of the text `left`, as the move left it, in the
/// text `now`, and where what stands there now stands.
///
/// The stretch between the nearest lines on either side that stand in both, by their
/// addresses, is held together by how it reads: a line that was typed again as it was is no
/// edit that anybody made there.
pub(super) fn became(left: Twofold<'_>, place: &Range<usize>, now: Twofold<'_>) -> Result<(Became, Range<usize>), TooAlike> {
    let kept = common(left.lines, now.lines)?;
    let above = kept.iter().take_while(|(line, _)| *line < place.start).last().map_or((0, 0), |(a, b)| (a + 1, b + 1));
    let below = kept.iter().find(|(line, _)| *line >= place.end).copied().unwrap_or((left.lines.len(), now.lines.len()));
    let (lead, tail, own) = (&left.reads[above.0..place.start], &left.reads[place.end..below.0], &left.reads[place.clone()]);
    let here = &now.reads[above.1..below.1];
    if here.len() >= lead.len() + tail.len() && here.starts_with(lead) && here.ends_with(tail) {
        let at = above.1 + lead.len()..below.1 - tail.len();
        return Ok((if now.reads[at.clone()] == *own { Became::AsLeft } else { Became::Edited }, at));
    }
    let stands = own.is_empty() || here.windows(own.len()).any(|part| part == own);
    Ok((if stands { Became::Beside } else { Became::Edited }, above.1..below.1))
}

/// Returns the lines of the text before that both sides kept in their old order, each with
/// its place in the three texts.
fn both(by_the_change: &[(usize, usize)], by_the_project: &[(usize, usize)]) -> Vec<(usize, usize, usize)> {
    let mut project = by_the_project.iter().peekable();
    let mut both = Vec::new();
    for (line, change) in by_the_change {
        while project.next_if(|(own, _)| own < line).is_some() {}
        both.extend(project.next_if(|(own, _)| own == line).map(|(_, project)| (*line, *change, *project)));
    }
    both
}

/// Returns whether the lines at a place are others in `now` than they were in `was`, two
/// texts of the file that followed one another: `None` where they are not, and else whether
/// lines were only taken out there. The place is between two lines of
/// `before`, `between` them those that stood there; where either text lacks one of the two
/// the nearest further out that both have takes its place.
pub(super) fn altered(before: &[u32], between: &Range<usize>, was: &Known<'_>, now: &Known<'_>) -> Option<bool> {
    let in_both = |line: &u32| was.once(*line).zip(now.once(*line));
    let above = before[..between.start].iter().rev().find_map(in_both);
    let from = above.map_or((0, 0), |(a, b)| (a + 1, b + 1));
    let below = before[between.end..].iter().filter_map(in_both).find(|(a, b)| *a >= from.0 && *b >= from.1);
    let to = below.unwrap_or((was.lines.len(), now.lines.len()));
    let (was, now) = (&was.lines[from.0..to.0], &now.lines[from.1..to.1]);
    let mut left = was.iter();
    (was != now).then(|| now.iter().all(|line| left.any(|own| own == line)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines of a text, a letter each: the same letter the same line.
    fn of(text: &str) -> Vec<u32> {
        text.chars().map(u32::from).collect()
    }

    /// The change laid over the project's text: how it reads, and each place left out with
    /// what stood there, what the change has and what the project has.
    fn lays(before: &str, change: &str, project: &str) -> (String, Vec<(Kind, String, String, String)>) {
        let laid = laid(&of(before), &of(change), &of(project)).unwrap();
        let part = |text: &str, range: &Range<usize>| text.chars().skip(range.start).take(range.len()).collect::<String>();
        let line = |from: &From| match from {
            From::Project(k) => project.chars().nth(*k).unwrap(),
            From::Change(k) => change.chars().nth(*k).unwrap(),
        };
        let out = laid.out.iter().map(|out| (out.kind, part(before, &out.before), part(change, &out.change), part(project, &out.project))).collect();
        (laid.lines.iter().map(line).collect(), out)
    }

    fn met(before: &str, change: &str, project: &str) -> (Kind, String, String, String) {
        (Kind::Met, before.to_string(), change.to_string(), project.to_string())
    }

    /// Each run whose old lines and surroundings stand together goes along: with one line
    /// between two of them, at the start and at the end, lines that only go, a file that is
    /// emptied or was empty, and where the project took all of it to another place.
    #[test]
    fn a_run_whose_surroundings_stand_goes_along() {
        for (before, change, project, reads) in [
            ("abcdefg", "aBcdefg", "abcdeFg", "aBcdeFg"),
            ("abcdefg", "aBcDefg", "abcdefG", "aBcDefG"),
            ("abcdefg", "Xabcdefg", "abcdEfg", "XabcdEfg"),
            ("abcdefg", "abcdefgX", "aBcdefg", "aBcdefgX"),
            ("abcdefg", "abdefg", "abcdeFg", "abdeFg"),
            ("abcdefg", "bcdefg", "abcdeFg", "bcdeFg"),
            ("ab", "", "ab", ""),
            ("", "ab", "", "ab"),
            ("abcdefg", "abcdefg", "xyz", "xyz"),
            ("abcdefgh", "aBcdefgh", "defghabc", "defghaBc"),
            ("xabcdefgh", "xaBcdefgh", "xdefgabch", "xdefgaBch"),
        ] {
            let (now, out) = lays(before, change, project);
            assert_eq!((now.as_str(), out), (reads, Vec::new()), "{before} {change} {project}");
        }
    }

    /// Where the two sides met, that run is left out, all of it, and no other: the file has
    /// the project's lines there.
    #[test]
    fn what_met_is_left_out_alone() {
        for (before, change, project, reads, out) in [
            // One line, and lines side by side.
            ("abcdefg", "aXcdeFg", "aYcdefg", "aYcdeFg", met("b", "X", "Y")),
            ("abcdefg", "aXcdeFg", "abYdefg", "abYdeFg", met("bc", "Xc", "bY")),
            // A line put in between the run and the line beside it, and at one place by both.
            ("abcdefg", "aXcdeFg", "aYbcdefg", "aYbcdeFg", met("b", "X", "Yb")),
            ("abcdefg", "abXcdeFg", "abYcdefg", "abYcdeFg", met("", "X", "Y")),
            // Taken out by the one side, by the other, and typed again.
            ("abcdefg", "aXcdeFg", "acdefg", "acdeFg", met("b", "X", "")),
            ("abcdefg", "acdeFg", "aYcdefg", "aYcdeFg", met("b", "", "Y")),
            // At the start and at the end.
            ("abcdefg", "XbcdeFg", "Ybcdefg", "YbcdeFg", met("a", "X", "Y")),
            ("abcdefg", "aBcdefX", "abcdefY", "aBcdefY", met("g", "X", "Y")),
            // Both put the very same line there: neither is dropped unsaid.
            ("abcdefg", "aXcdeFg", "aXcdefg", "aXcdeFg", met("b", "X", "X")),
            // Two runs that one insertion joins, and two that reach to the same ends.
            ("abcde", "aXcYe", "abZde", "abZde", met("bcd", "XcY", "bZd")),
            // Nothing in common.
            ("abc", "aXc", "xyz", "xyz", met("abc", "aXc", "xyz")),
        ] {
            assert_eq!(lays(before, change, project), (reads.to_string(), vec![out]), "{before} {change} {project}");
        }
    }

    /// Lines that stand twice in the later text are met, and each place is told; an edit in
    /// a copy that is alone by now goes along where it is known for the same one.
    #[test]
    fn a_copy_takes_no_edit_that_may_be_anothers() {
        let edited = |project: &str| lays("pabcqabcr", "paBcqabcr", project);
        let (now, out) = edited("pabcqabcrs");
        assert_eq!((now.as_str(), out[0].0), ("pabcqabcrs", Kind::Twice));
        let laid = laid(&of("pabcqabcr"), &of("pabcqaBcr"), &of("pabcqabcrs")).unwrap();
        assert_eq!((&laid.out[0].stands[..], laid.out[0].copy), (&[2..3, 6..7][..], (2, 2)));
        // Copied by the project alone.
        assert_eq!(lays("pabcq", "paBcq", "pabcqabc").1[0].0, Kind::Twice);
        // The other copy went, and the lines around tell it.
        assert_eq!(edited("pabcqr"), ("paBcqr".to_string(), Vec::new()));
        // The edit's own went.
        let (now, out) = edited("pqabcr");
        assert_eq!((now.as_str(), out[0].0), ("pqabcr", Kind::OneLeft));
        // Neither can be told from the other.
        let (now, out) = lays("abcabc", "aBcabc", "abc");
        assert_eq!((now.as_str(), out[0].0), ("abc", Kind::OneLeft));
    }

    /// Between two edits there stood a line that neither touched. Where copies of it let the
    /// project bring the two together, so that each would write over the other, neither is
    /// put in.
    #[test]
    fn two_edits_never_write_over_one_another() {
        let laid = laid(&of("axyzxyzd"), &of("aXzxYd"), &of("axyzd")).unwrap();
        assert_eq!((laid.along, laid.lines.len(), laid.out.iter().map(|out| out.runs).sum::<usize>()), (0, 5, 2));
        assert!(laid.lines.iter().all(|line| matches!(line, From::Project(_))));
    }

    /// Another text has all of a change only with each of its stretches whole, and with none
    /// of the lines that it took out, or took elsewhere.
    #[test]
    fn a_text_has_all_of_a_change_or_it_does_not() {
        let has = |before: &str, now: &str, other: &str| has_all_of(&of(before), &of(now), &of(other)).unwrap();
        assert!(has("abcde", "aXYcde", "ZaXYcdZ") && has("abcde", "acde", "acdZ") && has("abc", "abc", "xyz") && has("", "X", "aX"));
        assert!(!has("abcde", "aXYcde", "aXcde") && !has("abcde", "aXYcde", "aXZYcde") && !has("abcde", "aXcde", "aXbcde") && !has("abcde", "acde", "abcde"));
        assert!(!has("abcde", "acdbe", "abcde"), "a line that was moved");
        assert!(!has("abcde", "aXcdYe", "aXcde"), "one stretch of two");
    }

    /// Of lines that the project took elsewhere it is told where the first stands now; and
    /// an act that altered the place is known from one that altered another.
    #[test]
    fn what_became_of_the_lines_at_a_place_is_told() {
        let moved = laid(&of("abcdefgh"), &of("aXcdefgh"), &of("acdefgbh")).unwrap();
        assert_eq!(moved.out[0].elsewhere, Some((6, 1)));
        let before = of("abcde");
        let took_out = |was: &str, now: &str| altered(&before, &(1..2), &Known::of(&of(was)), &Known::of(&of(now)));
        let is = |was: &str, now: &str| took_out(was, now).is_some();
        assert_eq!((took_out("abcde", "acde"), took_out("abcde", "aXcde")), (Some(true), Some(false)));
        assert!(is("abcde", "aXcde") && is("aXcde", "acde") && is("abcde", "aXbcde"));
        assert!(!is("abcde", "abcDe") && !is("abcde", "Zabcde"));
        // The line beside it was gone in between.
        assert!(is("bcde", "aXcde") && !is("bcde", "bcdeZ"));
    }

    /// A place is found again from what the document keeps of it, over texts of a few lines
    /// that stand in them again and again: the same stretches of each text, and as many
    /// edits.
    #[test]
    fn a_place_is_found_again_without_the_changes_text() {
        let mut seed = 11u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % n
        };
        let lines = |text: &[u32]| text.iter().enumerate().map(|(k, line)| Line { at: k..k + 1, spans: vec![StoredIspan { chain: "1".to_string(), first: u64::from(*line) * 2, width: 1 }] }).collect::<Vec<_>>();
        let (mut met, mut counted) = (0, 0);
        for _ in 0..3000 {
            let before: Vec<u32> = (0..next(9)).map(|k| if next(6) == 0 { 0 } else { k as u32 + 1 }).collect();
            let mut edited = |new: u32| before.iter().flat_map(|line| match next(7) { 0 => vec![], 1 => vec![new + line], 2 => vec![*line, new + line], _ => vec![*line] }).collect::<Vec<u32>>();
            let (change, project) = (edited(100), edited(200));
            for out in laid(&before, &change, &project).unwrap().out {
                let (text, line) = (lines(&before), |k: Option<usize>| k.and_then(|k| before.get(k)).map(|line| vec![StoredIspan { chain: "1".to_string(), first: u64::from(*line) * 2, width: 1 }]));
                let (above, below) = (line(out.before.start.checked_sub(1)), line(Some(out.before.end)));
                assert_eq!(stood(&text, &spans_of(&text[out.before.clone()]), above.as_deref(), below.as_deref(), out.copy.0), Some(out.before.clone()), "{before:?} {out:?}");
                let again = found_again(&before, out.before.clone(), &change[out.change.clone()], out.change.clone(), &project, out.kind, out.copy).unwrap();
                assert_eq!((&again.before, &again.project, again.elsewhere, again.kind), (&out.before, &out.project, out.elsewhere, out.kind), "{before:?} {change:?} {project:?}");
                met += 1;
                counted += usize::from((again.runs, again.went_along, &again.stands) == (out.runs, out.went_along, &out.stands));
            }
        }
        assert!(met > 1000 && counted * 100 > met * 95, "{counted} of {met}");
    }

    /// Whether a place was edited since the move: by how it reads, whatever was edited
    /// elsewhere, lines that are typed again among it.
    #[test]
    fn what_became_of_a_place_is_told_by_how_it_reads() {
        let reads = |text: &str| of(&text.to_lowercase());
        let is = |left: &str, place: Range<usize>, now: &str| {
            let (a, b) = ([of(left), reads(left)], [of(now), reads(now)]);
            let (became, at) = became(Twofold { lines: &a[0], reads: &a[1] }, &place, Twofold { lines: &b[0], reads: &b[1] }).unwrap();
            (became, now[at].to_string())
        };
        let of = |became, text: &str| (became, text.to_string());
        // A capital is the same line typed again: another address, the same words.
        for (now, came) in [
            ("abcde", of(Became::AsLeft, "c")),
            ("abCde", of(Became::AsLeft, "c".to_uppercase().as_str())),
            ("xbcdy", of(Became::AsLeft, "c")),
            ("aBcDe", of(Became::AsLeft, "c")),
            ("abxde", of(Became::Edited, "x")),
            ("abcxde", of(Became::Edited, "cx")),
            ("abxcde", of(Became::Edited, "xc")),
            ("abde", of(Became::Edited, "")),
            ("aBxDe", of(Became::Edited, "x")),
            ("axcde", of(Became::Beside, "xc")),
            ("axyde", of(Became::Edited, "xy")),
            ("", of(Became::Edited, "")),
        ] {
            assert_eq!(is("abcde", 2..3, now), came, "{now}");
        }
        // Where the project took lines out, nothing stands there.
        assert_eq!(is("abde", 2..2, "abde"), of(Became::AsLeft, ""));
        assert_eq!(is("abde", 2..2, "abxde"), of(Became::Edited, "x"));
        assert_eq!(is("abde", 2..2, "axde"), of(Became::Beside, "x"));
        assert_eq!(is("ab", 0..0, "xab"), of(Became::Edited, "x"));
    }

    /// A longest common sequence, held to the plain table of all lengths.
    #[test]
    fn as_many_lines_as_can_be_are_kept_in_their_order() {
        let mut seed = 7u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % n
        };
        for _ in 0..400 {
            let mut text = |most: u64| (0..next(12)).map(|_| next(most) as u32).collect::<Vec<u32>>();
            let (a, b) = (text(6), text(6));
            let mut table = vec![vec![0usize; b.len() + 1]; a.len() + 1];
            for i in 0..a.len() {
                for j in 0..b.len() {
                    table[i + 1][j + 1] = if a[i] == b[j] { table[i][j] + 1 } else { table[i][j + 1].max(table[i + 1][j]) };
                }
            }
            let kept = common(&a, &b).unwrap();
            assert_eq!(kept.len(), table[a.len()][b.len()], "{a:?} {b:?}");
            assert!(kept.iter().all(|(i, j)| a[*i] == b[*j]) && kept.windows(2).all(|pair| pair[0].0 < pair[1].0 && pair[0].1 < pair[1].1), "{a:?} {b:?} {kept:?}");
        }
        assert_eq!(common(&[1; 3000], &[&[2], &[1; 2999][..], &[2]].concat()), Err(TooAlike));
    }
}
