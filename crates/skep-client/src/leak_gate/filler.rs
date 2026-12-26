//! The plain filler that a manual writes in a token's place, `ghp_xxxx…`.
//!
//! It is the one value of a service's form that is let by for how it looks, so
//! both of these must hold of the whole word it stands in, by one form of the
//! list:
//!
//! - it is the form's own letters, with one character over and over in each
//!   place that the service fills ([`Form::filled`]). So a filler that a token
//!   or a word stands right against is met: whoever pastes one there looks at
//!   the filler and not at that;
//! - what stands in those places lies at or under the floor that the list sets
//!   for the form ([`Form::floor`]). Where a form has places of any length, four
//!   numbers of one digit each hold one character a place too, and none over
//!   and over. The floor alone lets nothing by, since one real token in some
//!   thousands lies under it.

use std::ops::Range;

use super::kinds::{Form, SERVICES};

/// How many bytes beside a value are looked at for the word it stands in: as
/// many before it, and as many behind it once its last character changes.
pub(super) const BESIDE: usize = 64;

fn in_a_word(byte: &&u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

/// Returns where the word ends that a value which ends at `end` stands in, as
/// far as it is looked at. A full stop and the sign that fills up base64 are
/// signs of it, since some values go on behind them.
pub(super) fn word_end(text: &[u8], end: usize) -> usize {
    let row = end + text[end..].iter().take_while(|byte| **byte == text[end - 1]).count();
    row + text[row..].iter().take(BESIDE).take_while(|byte| in_a_word(byte) || matches!(byte, b'.' | b'=')).count()
}

/// Returns where the word begins that a value which begins at `start` stands
/// in: at a letter or a digit, or at the value. The letter of a line break
/// written as `\n` is no part of a word.
fn word_start(text: &[u8], start: usize) -> usize {
    let before = &text[start.saturating_sub(BESIDE)..start];
    let (ahead, word) = before.split_at(before.len() - before.iter().rev().take_while(in_a_word).count());
    let word = if ahead.ends_with(b"\\") { word.strip_prefix(b"n").or(word.strip_prefix(b"r")).or(word.strip_prefix(b"t")).unwrap_or(word) } else { word };
    start - word.iter().position(u8::is_ascii_alphanumeric).map_or(0, |signs| word.len() - signs)
}

/// Returns whether the word of `text` that `value` stands in is a plain filler
/// of a form of the list.
pub(super) fn is_one(text: &[u8], value: &Range<usize>) -> bool {
    let word = &text[word_start(text, value.start)..word_end(text, value.end)];
    // The signs that end it may be the text's own.
    let bare = &word[..word.iter().rposition(u8::is_ascii_alphanumeric).map_or(0, |last| last + 1)];
    let fills = |form: &Form, filled: &str, word: &[u8]| {
        let letters = filled.find(['*', '?']).unwrap_or(filled.len());
        is_filled(filled.as_bytes(), word) && (form.floor == 0.0 || spread(&word[letters..]) <= form.floor)
    };
    SERVICES.iter().any(|form| form.filled.iter().any(|filled| fills(form, filled, word) || fills(form, filled, bare)))
}

/// Returns whether `word` is `filled` with one character over and over in each
/// place of a `*`, and any one in that of a `?`; letters are read in either
/// case.
fn is_filled(filled: &[u8], word: &[u8]) -> bool {
    match (filled, word) {
        ([], word) => word.is_empty(),
        ([b'*', filled @ ..], [first, ..]) => {
            let row = word.iter().take_while(|byte| *byte == first).count();
            (1..=row).rev().any(|upto| is_filled(filled, &word[upto..]))
        }
        ([b'?', filled @ ..], [_, word @ ..]) => is_filled(filled, word),
        ([one, filled @ ..], [other, word @ ..]) => one.eq_ignore_ascii_case(other) && is_filled(filled, word),
        _ => false,
    }
}

/// Returns how evenly spread the characters of `text` are, in bits a character
/// (Shannon's entropy), as the list measures them against a floor.
fn spread(text: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    text.iter().for_each(|byte| counts[usize::from(*byte)] += 1);
    let share = |count: usize| count as f64 / text.len() as f64;
    counts.iter().filter(|count| **count > 0).map(|count| -share(*count) * share(*count).log2()).sum()
}
