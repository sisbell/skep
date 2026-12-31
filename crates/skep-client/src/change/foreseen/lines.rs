//! How many lines of a file a change brings in, takes out and moves, by its two texts.
//!
//! The figures are git's: a line comes in where the two texts have it only in the
//! second, set side by side with as few lines changed as can be, and goes out where
//! only the first has it; so a line that moved is one of each. A line is its bytes
//! through its line end, and a last one that has none is another than one that has.
//!
//! **A moved line** stands word for word among those that go and among those that come.
//! One that holds fewer than [`MIN_KEPT_BETWEEN`] characters that are no whitespace, as
//! a blank one or a lone brace, is not called so: a text is full of its like. It is told by
//! its words alone, so one that was typed again at its new place is one too; and of two
//! that changed places either could be called the moved one.
//!
//! **The bound** ([`MOST_CHANGED`]). What the texts share at either end is set aside
//! first, and where more lines than that changed in the rest, all of the rest counts as
//! gone and as new, and the figures say so ([`Lines::is_exact`]).

use std::collections::{HashMap, VecDeque};

use crate::change::sealed::says::Moved;
use crate::text::MIN_KEPT_BETWEEN;

/// The most lines that may have gone and come, together, for the least number of them
/// to be looked for.
pub const MOST_CHANGED: usize = 4096;

/// How many lines of a file a change brings in, takes out and moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lines {
    /// The lines that come in, those that moved among them.
    pub come: u64,
    /// The lines that go out, those that moved among them.
    pub go: u64,
    /// The lines that go out at one place and come in at another, the same words.
    pub moved: u64,
    /// Whether the figures are the least that make the one text into the other.
    pub is_exact: bool,
}

/// Counts the lines that make `before` into `now`, and says which of them moved: the
/// first of its like that goes is the first that comes.
pub(in crate::change) fn counted(before: &[u8], now: &[u8]) -> (Lines, Vec<Moved>) {
    let (old, new) = (lines_of(before), lines_of(now));
    let lead = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let tail = old[lead..].iter().rev().zip(new[lead..].iter().rev()).take_while(|(a, b)| a == b).count();
    let (a, b) = (&old[lead..old.len() - tail], &new[lead..new.len() - tail]);
    let kept = kept(a, b);
    let is_exact = kept.is_some();
    let (kept_a, kept_b) = kept.unwrap_or_else(|| (vec![false; a.len()], vec![false; b.len()]));

    let left = |kept: &[bool]| kept.iter().filter(|kept| !**kept).count() as u64;
    let mut gone: HashMap<&[u8], VecDeque<usize>> = HashMap::new();
    for (at, (line, _)) in a.iter().zip(&kept_a).enumerate().filter(|(_, (line, kept))| !**kept && says_something(line)) {
        gone.entry(line).or_default().push_back(at);
    }
    let (mut moved, mut moves) = (0, Vec::<Moved>::new());
    for (to, (line, _)) in b.iter().zip(&kept_b).enumerate().filter(|(_, (_, kept))| !**kept) {
        let Some(from) = gone.get_mut(line).and_then(VecDeque::pop_front) else { continue };
        moved += 1;
        let (from, to) = ((lead + from) as u64 + 1, (lead + to) as u64 + 1);
        match moves.last_mut() {
            Some(last) if (last.from + last.count, last.to + last.count) == (from, to) => last.count += 1,
            _ => moves.push(Moved { from, to, count: 1 }),
        }
    }
    (Lines { come: left(&kept_b), go: left(&kept_a), moved, is_exact }, moves)
}

/// Returns the lines of `now` that `before` does not have there, by their numbers from 1,
/// and how many of `before` are gone.
pub(in crate::change) fn others(before: &[u8], now: &[u8]) -> (Vec<u64>, u64) {
    let (old, new) = (lines_of(before), lines_of(now));
    let lead = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let tail = old[lead..].iter().rev().zip(new[lead..].iter().rev()).take_while(|(a, b)| a == b).count();
    let (a, b) = (&old[lead..old.len() - tail], &new[lead..new.len() - tail]);
    let (kept_a, kept_b) = kept(a, b).unwrap_or_else(|| (vec![false; a.len()], vec![false; b.len()]));
    let come = kept_b.iter().enumerate().filter(|(_, kept)| !**kept).map(|(at, _)| (lead + at) as u64 + 1).collect();
    (come, kept_a.iter().filter(|kept| !**kept).count() as u64)
}

fn lines_of(text: &[u8]) -> Vec<&[u8]> {
    text.split_inclusive(|byte| *byte == b'\n').collect()
}

fn says_something(line: &[u8]) -> bool {
    String::from_utf8_lossy(line).chars().filter(|c| !c.is_whitespace()).take(MIN_KEPT_BETWEEN).count() == MIN_KEPT_BETWEEN
}

/// Tells which lines of `a` and which of `b` stand in both, in one order, as many of
/// them as can be; `None` where more than [`MOST_CHANGED`] do not.
///
/// It is Myers' greedy search: by each number of lines that go or come, how far into the
/// texts one gets on each diagonal, and then the way back.
fn kept(a: &[&[u8]], b: &[&[u8]]) -> Option<(Vec<bool>, Vec<bool>)> {
    let (n, m) = (a.len() as i64, b.len() as i64);
    // How far each step came on the diagonals `-d`, `-d + 2` and so on up to `d`; -1
    // where none leads there.
    let mut steps: Vec<Vec<i32>> = Vec::new();
    let reached = |step: &[i32], d: i64, k: i64| if k.abs() > d { -1 } else { i64::from(step[((k + d) / 2) as usize]) };
    // Where a step to the diagonal `k` begins, and whether it takes a line of `b`.
    let begins = |step: &[i32], d: i64, k: i64| {
        let down = Some(reached(step, d, k + 1)).filter(|x| *x >= 0 && x - k <= m);
        let right = Some(reached(step, d, k - 1)).filter(|x| *x >= 0 && *x < n);
        match (down, right) {
            (Some(down), Some(right)) if down > right => Some((down, true)),
            (_, Some(right)) => Some((right, false)),
            (Some(down), None) => Some((down, true)),
            (None, None) => None,
        }
    };
    let mut found = false;
    for d in 0..=(MOST_CHANGED as i64).min(n + m) {
        let mut step = Vec::with_capacity(d as usize + 1);
        for k in (-d..=d).step_by(2) {
            let from = match steps.last() {
                None => Some(0),
                Some(last) => begins(last, d - 1, k).map(|(x, down)| if down { x } else { x + 1 }),
            };
            let x = from.map(|mut x| {
                while x < n && x - k < m && a[x as usize] == b[(x - k) as usize] {
                    x += 1;
                }
                x
            });
            found |= x == Some(n) && n - k == m;
            step.push(x.map_or(-1, |x| x as i32));
        }
        steps.push(step);
        if found {
            break;
        }
    }
    if !found {
        return None;
    }
    let (mut in_a, mut in_b) = (vec![false; a.len()], vec![false; b.len()]);
    let (mut x, mut y) = (n, m);
    for d in (0..steps.len() as i64).rev() {
        let k = x - y;
        let before = if d == 0 { None } else { begins(&steps[d as usize - 1], d - 1, k) };
        let from = before.map_or(0, |(x, down)| if down { x } else { x + 1 });
        while x > from {
            (x, y) = (x - 1, y - 1);
            (in_a[x as usize], in_b[y as usize]) = (true, true);
        }
        if let Some((_, down)) = before {
            if down { y -= 1 } else { x -= 1 }
        }
    }
    Some((in_a, in_b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(before: &str, now: &str) -> (u64, u64, u64, bool) {
        let (Lines { come, go, moved, is_exact }, moves) = counted(before.as_bytes(), now.as_bytes());
        assert_eq!(moves.iter().map(|moves| moves.count).sum::<u64>(), moved);
        (come, go, moved, is_exact)
    }

    #[test]
    fn lines_are_counted_as_git_counts_them_and_a_moved_one_is_told() {
        let text = "one red door\ntwo grey walls\nthree green trees\n}\n";
        assert_eq!(of(text, text), (0, 0, 0, true));
        assert_eq!(of("", text), (4, 0, 0, true));
        assert_eq!(of(text, ""), (0, 4, 0, true));
        assert_eq!(of(text, "one blue door\ntwo grey walls\nthree green trees\n}\n"), (1, 1, 0, true));
        assert_eq!(of(text, "two grey walls\nthree green trees\none red door\n}\n"), (1, 1, 1, true));
        assert_eq!(of("}\none red door\ntwo grey walls\n", "one red door\ntwo grey walls\n}\n"), (1, 1, 0, true), "a brace moves nowhere");
        assert_eq!(of("one red door\n", "one red door"), (1, 1, 0, true), "a line end is a part of its line");
        assert_eq!(of("a line of words\nx\n", "x\na line of words\na line of words\n"), (2, 1, 1, true), "a line that goes once moves once");
    }

    /// Which lines moved is told by their numbers in both texts, those side by side at
    /// once; and which lines are others than before, for whoever edited on.
    #[test]
    fn a_moved_line_is_named_in_both_texts() {
        let before = "same\nthe first of them\nthe second of them\nstays here\n}\n";
        let (lines, moves) = counted(b"same\nthe first of them\nthe second of them\none that stays\ntwo that stay\nthree that stay\n", b"same\none that stays\ntwo that stay\nthree that stay\nthe first of them\nthe second of them\n");
        assert_eq!((lines.moved, moves), (2, vec![Moved { from: 2, to: 5, count: 2 }]));
        assert_eq!(others(before.as_bytes(), b"same\nthe first of them\nanother\n}\nand more\n"), (vec![3, 5], 2));
        assert_eq!(others(b"a\n", b"a\n"), (vec![], 0));
    }

    /// As few lines as can be, whatever the texts: held to the table of every two ends.
    #[test]
    fn no_smaller_number_of_lines_makes_the_one_text_into_the_other() {
        let mut seed = 7u64;
        let mut next = |of: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % of
        };
        for _ in 0..600 {
            let mut text = || (0..next(14)).map(|_| format!("the line {}\n", next(4))).collect::<String>();
            let (before, now) = (text(), text());
            let (a, b): (Vec<&str>, Vec<&str>) = (before.lines().collect(), now.lines().collect());
            let mut longest = vec![vec![0u64; b.len() + 1]; a.len() + 1];
            for i in 0..a.len() {
                for j in 0..b.len() {
                    longest[i + 1][j + 1] = if a[i] == b[j] { longest[i][j] + 1 } else { longest[i][j + 1].max(longest[i + 1][j]) };
                }
            }
            let kept = longest[a.len()][b.len()];
            let (come, go, moved, is_exact) = of(&before, &now);
            assert_eq!((come, go, is_exact), (b.len() as u64 - kept, a.len() as u64 - kept, true), "{before:?} {now:?}");
            let common: u64 = (0..4).map(|n| { let of = |lines: &[&str]| lines.iter().filter(|line| **line == format!("the line {n}")).count() as u64; of(&a).min(of(&b)) }).sum();
            assert_eq!(moved, common - kept, "{before:?} {now:?}");
        }
    }

    #[test]
    fn past_the_bound_the_rest_counts_as_gone_and_as_new_and_that_is_said() {
        let lines = |of: &str| (0..MOST_CHANGED).map(|n| format!("{of} {n}\n")).collect::<String>();
        let (before, now) = (format!("same\n{}same too\n", lines("before")), format!("same\n{}same too\n", lines("after")));
        assert_eq!(of(&before, &now), (MOST_CHANGED as u64, MOST_CHANGED as u64, 0, false));
        // However long a stretch is that only goes.
        assert_eq!(of(&before, "same\nsame too\n"), (0, MOST_CHANGED as u64, 0, true));
    }
}
