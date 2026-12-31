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
//! **The bound** ([`MOST_PAIRS`]). A file whose lines have the same addresses over and over
//! makes as many pairs of them as the product of their counts, and past the bound it is
//! laid over nothing: [`TooAlike`].

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use crate::board::Image;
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
pub(super) fn cut(bytes: &[u8], image: &Image) -> Option<Vec<Line>> {
    if image.extent() != bytes.len() as u64 {
        return None;
    }
    let (mut lines, mut from) = (Vec::new(), 0);
    let mut ispans = image.ispans().iter().map(|ispan| StoredIspan { chain: ispan.prefix.clone(), first: ispan.first, width: ispan.width });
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

/// Puts `span` behind `spans`, as one with the last where it goes on from that.
fn puts(spans: &mut Vec<StoredIspan>, span: StoredIspan) {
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
    let mut goes: Vec<Result<usize, Kind>> = Vec::with_capacity(runs.len());
    for run in &runs {
        goes.push(match known.stands(before, &run.before).as_slice() {
            [] => Err(Kind::Met),
            [at] => match stood.stands(before, &run.before).as_slice() {
                copies if copies.len() > 1 && !is_the_same_copy(before, &run.before, copies, project, *at)? => Err(Kind::OneLeft),
                _ => Ok(*at),
            },
            _ => Err(Kind::Twice),
        });
    }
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
            let these = if kind == Kind::Twice { known.stands(before, &run.before).into_iter().map(|at| at..at + run.before.len()).collect() } else { Vec::new() };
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
            let here: HashSet<u32> = project[place.project.clone()].iter().copied().collect();
            let taken: Vec<usize> = before[place.before.clone()].iter().filter(|line| !here.contains(line)).filter_map(|line| known.places.get(line)?.first().copied()).collect();
            place.elsewhere = taken.iter().min().map(|first| (*first, taken.len()));
            place.went_along = runs.iter().zip(&goes).filter(|(run, at)| at.is_ok() && place.before.start <= run.before.start && run.before.end <= place.before.end).count();
        }
    }
    Ok(Laid { lines, along: goes.iter().filter(|at| at.is_ok()).count(), out })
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
