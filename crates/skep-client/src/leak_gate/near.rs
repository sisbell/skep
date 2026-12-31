//! The words around a value, for its owner to tell by which secret it is
//! (PUB-3009), with every value that the check finds left out of them (PUB-3010).
//!
//! The owner of an account picks a value that may pass, and a wrong pick lets a live
//! secret out for good. A kind and a line number do not say which key is the test
//! box's; the words beside it do. They are shown to that owner at their own terminal,
//! and whoever shows them anywhere else gives them to others.
//!
//! **No part of a secret is worth a word.** So a text is read whole before a word of
//! it is shown, by the whole list and by the search over lines, and what is struck
//! out is more than what was found:
//!
//! - each value from its first byte to its last, one that a line lets pass or that no
//!   line can let pass among them;
//! - where its end was not seen, all that stands behind its beginning. So it is of a
//!   private key with no closing line, whose end is a guess;
//! - what is joined to an address with no space between: its end is told by a rule,
//!   and a password can hold what that rule takes for a server's name;
//! - what is joined to a token by the signs that tokens are written with;
//! - each run of eight signs or more, wherever it is shown, that a secret of the
//!   text holds too: somebody wrote the beginning of a key beside it.
//!
//! Of a text that the check fails on nothing is shown.
//!
//! **What stands in the place of a value** is told by signs that no text can show:
//! a block among the words is written as `#`, so nobody who wrote the text can make
//! it say which value is which.

use std::collections::HashSet;
use std::ops::Range;

use skep_cell::{classify, Class};
use zeroize::Zeroizing;

use super::kinds::{may_go_on, Found, Kind, Scan};
use super::{over_lines, whole_in, FileLook, Finds, Own, Utf16, BUFFER};
use crate::sheet::render_inert;

/// How many characters are shown of what stands on one side of a value.
const SHOWN: usize = 160;

/// How many signs in a row tell a part of a secret.
const PART: usize = 8;

/// What a stretch of a thing is, in the order they stand in.
pub(crate) enum Stretch {
    /// Letters, a byte a position, from this position on.
    Text(u64, Vec<u8>),
    /// One value of several bytes at a position, looked through by itself.
    Value(u64, Vec<u8>),
    /// What is no words, told by what it is: words that may not be read, or a file.
    Other(String),
}

impl Stretch {
    /// Returns what `values` are, one a position from `at` on.
    pub(crate) fn of(mut at: u64, values: Vec<Vec<u8>>) -> Vec<Stretch> {
        let mut stretches: Vec<Stretch> = Vec::new();
        for value in values {
            match (&value[..], stretches.last_mut()) {
                ([byte], Some(Stretch::Text(_, text))) => text.push(*byte),
                ([_], _) => stretches.push(Stretch::Text(at, value)),
                (cell, _) if !matches!(classify(cell), Class::None(_)) => stretches.push(Stretch::Other("a stored file".to_string())),
                _ => stretches.push(Stretch::Value(at, value)),
            }
            at += 1;
        }
        stretches
    }
}

/// What was found, as far as it is struck out.
struct Met {
    /// All that is struck out for it.
    at: Range<usize>,
    /// What of that is the secret, for its parts to be looked for.
    secret: Range<usize>,
    /// Whether another password may begin like it.
    goes_on: bool,
}

/// A thing that was read, with all that is left out of what is shown of it.
pub(crate) struct Near {
    /// All of it, with its secrets, so it is wiped as it is dropped.
    text: Zeroizing<Vec<u8>>,
    /// What is struck out, in order and apart.
    struck: Vec<Struck>,
    /// The runs that are a part of a secret.
    parts: HashSet<[u8; PART]>,
    /// Where each stretch begins: its position, and its place in `text`.
    begins: Vec<(u64, Range<usize>, bool)>,
}

/// A stretch that is left out.
struct Struck {
    at: Range<usize>,
    /// What it is told as; nothing for a value.
    told: Option<String>,
    /// The values in it that may be a part of a longer password.
    goes_on: bool,
}

/// What is shown around one place of a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WordsAround {
    /// The nearest line above with a word on it.
    pub above: Option<String>,
    /// The line that the value stands on, or begins and ends on, with a mark in the
    /// place of the value.
    pub line: String,
    /// The nearest line below with a word on it.
    pub below: Option<String>,
    /// Whether no word stands around it.
    pub bare: bool,
    /// Whether another password that begins like it is the same value to a line
    /// (PUB-3017).
    pub goes_on: bool,
}

/// What stands in the place of the value that the words are shown for.
const THIS: &str = "███ this value ███";

/// What stands in the place of the same value at another place.
const THE_SAME: &str = "███ the same value ███";

/// What stands in the place of any other.
const ANOTHER: &str = "███ another value ███";

impl Near {
    /// Reads the words of a document.
    pub(crate) fn of_document(own: Own<'_>, stretches: &[Stretch]) -> Near {
        let mut near = Near { text: Zeroizing::default(), struck: Vec::new(), parts: HashSet::new(), begins: Vec::new() };
        let mut met = Vec::new();
        // Text that stands side by side is one text, however it is stored.
        let mut run = 0..0;
        for (n, stretch) in stretches.iter().enumerate() {
            let from = near.text.len();
            match stretch {
                Stretch::Text(at, bytes) => {
                    near.text.extend_from_slice(bytes);
                    near.begins.push((*at, from..near.text.len(), false));
                    run.end = near.text.len();
                    if matches!(stretches.get(n + 1), Some(Stretch::Text(..))) {
                        continue;
                    }
                    let goes_on = matches!(stretches.get(n + 1), Some(Stretch::Other(_)));
                    near.look(own, run.clone(), goes_on, &mut met);
                }
                Stretch::Value(at, bytes) => {
                    near.text.extend_from_slice(bytes);
                    near.begins.push((*at, from..near.text.len(), true));
                    near.look(own, from..near.text.len(), false, &mut met);
                }
                Stretch::Other(what) => {
                    // One byte holds its place, and is never shown.
                    near.text.push(b' ');
                    near.struck.push(Struck { at: from..from + 1, told: Some(what.clone()), goes_on: false });
                }
            }
            run = near.text.len()..near.text.len();
        }
        near.strike(met);
        near
    }

    /// Reads the words of a file, as the check reads it.
    pub(crate) fn of_file(own: Own<'_>, bytes: &[u8]) -> Near {
        let text = Utf16::marked(bytes).map_or_else(|| bytes.to_vec(), |mut utf16| utf16.read(bytes));
        let mut near = Near { begins: vec![(0, 0..text.len(), true)], text: Zeroizing::new(text), struck: Vec::new(), parts: HashSet::new() };
        let mut look = FileLook::new(own);
        bytes.chunks(BUFFER).for_each(|part| look.part(part));
        let mut met = Vec::new();
        let Finds { found, failed, .. } = look.end();
        met.extend(found.into_iter().map(|found| near.reach(found, false)));
        near.look(own, 0..near.text.len(), false, &mut met);
        if failed {
            met.push(Met { at: 0..near.text.len(), secret: 0..0, goes_on: false });
        }
        near.strike(met);
        near
    }

    /// Looks through a stretch of the text by the list and by the search over lines.
    fn look(&self, own: Own<'_>, stretch: Range<usize>, goes_on: bool, met: &mut Vec<Met>) {
        let text = &self.text[stretch.clone()];
        let mut scan = Scan::of_text(own);
        let listed = scan.part(text).and_then(|()| scan.end());
        let over = over_lines::search(own, text, goes_on, |_| true);
        let (Ok(listed), Ok(over)) = (listed, over) else {
            return met.push(Met { at: stretch, secret: 0..0, goes_on: false });
        };
        for found in listed.into_iter().map(|found| whole_in(text, goes_on, found)).chain(over) {
            let from = stretch.start as u64;
            met.push(self.reach(Found { at: found.at + from, whole: found.whole.map(|(at, whole)| (at + from, whole)), ..found }, goes_on));
        }
    }

    /// Returns what is struck out for `found`.
    fn reach(&self, found: Found, goes_on: bool) -> Met {
        let (text, met) = (&self.text[..], found.stands());
        let Some(whole) = found.stands_whole().map(|whole| whole.start as usize..whole.end as usize) else {
            return Met { at: met.start..text.len(), secret: met, goes_on: false };
        };
        let (start, end) = (whole.start.min(met.start), whole.end.max(met.end).min(text.len()));
        let joined = |signs: fn(&u8) -> bool| end + text[end..].iter().take_while(|byte| signs(byte)).count();
        let at = match found.kind {
            Kind::PrivateKey if !ends_a_key(&text[start..end]) => start..text.len(),
            Kind::Address => {
                let upto = joined(|byte| !byte.is_ascii_whitespace());
                // The user's name and the server's are no secret, and stand in the
                // words around it often.
                let password = text[start..end].windows(3).position(|signs| signs == b"://").map_or(start, |scheme| start + scheme + 3);
                let password = text[password..end].iter().position(|byte| *byte == b':').map_or(password, |colon| password + colon + 1);
                let last = text[password..upto].iter().rposition(|byte| *byte == b'@').map_or(end, |at| password + at);
                let more = may_go_on(text, &(whole.start..met.end + 1), whole.end);
                return Met { at: start..if goes_on && upto == text.len() { text.len() } else { upto }, secret: password..last, goes_on: more };
            }
            Kind::Service(_) => {
                let before = text[..start].iter().rev().take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')).count();
                start - before..joined(|byte| byte.is_ascii_alphanumeric() || b"_-+/=.~%".contains(byte))
            }
            _ => start..end,
        };
        Met { at, secret: start..end, goes_on: false }
    }

    /// Strikes out all of `met`, what lies over one another as one, and notes the
    /// parts of each.
    fn strike(&mut self, mut met: Vec<Met>) {
        for one in &met {
            // The outer lines of a key are none of it.
            let bare = |part: &[u8]| !part.windows(5).any(|signs| signs == b"-----") && !part.iter().all(|byte| *byte == part[0]);
            let lines = self.text[one.secret.clone()].split(|byte| *byte == b'\n').filter(|line| !line.starts_with(b"-----"));
            self.parts.extend(lines.flat_map(|line| line.array_windows::<PART>()).filter(|part| bare(&part[..])));
        }
        met.retain(|one| !one.at.is_empty());
        let told = std::mem::take(&mut self.struck).into_iter().map(|one| (one.at, one.told, false));
        let mut all: Vec<_> = met.into_iter().map(|one| (one.at, None, one.goes_on)).chain(told).collect();
        all.sort_by_key(|(at, ..)| at.start);
        for (at, told, goes_on) in all {
            match self.struck.last_mut() {
                Some(last) if at.start < last.at.end => {
                    last.at.end = last.at.end.max(at.end);
                    last.goes_on |= goes_on;
                }
                _ => self.struck.push(Struck { at, told, goes_on }),
            }
        }
    }

    /// Returns the words around the value that stands at `position`, `within` bytes
    /// into the value there where that is one of several bytes, or into the file.
    ///
    /// `secret` is what was found there: nothing is returned where it does not stand
    /// there, as in a file that was written to since.
    pub(crate) fn around(&self, position: u64, within: u64, secret: Option<&[u8]>) -> Option<WordsAround> {
        let (begins, stretch, whole) = self.begins.iter().rfind(|(at, ..)| *at <= position)?;
        let at = stretch.start + usize::try_from(if *whole { within } else { position - begins }).ok()?;
        let this = self.struck.iter().position(|one| one.at.contains(&at))?;
        let value = self.struck[this].at.clone();
        let holds = |all: &[u8], part: &[u8]| part.is_empty() || memmem(all, part);
        if at >= stretch.end || secret.is_some_and(|secret| !holds(&self.text[value.clone()], secret)) {
            return None;
        }
        let is_break = |byte: &u8| *byte == b'\n';
        let begins = self.text[..value.start].iter().rposition(is_break).map_or(0, |at| at + 1);
        let ends = self.text[value.end..].iter().position(is_break).map_or(self.text.len(), |at| value.end + at);
        let same = |one: &Struck| secret.is_some_and(|secret| secret.len() >= PART && memmem(&self.text[one.at.clone()], secret));
        let tell = |n: usize| match &self.struck[n] {
            Struck { told: Some(told), .. } => format!("███ {} ███", bare(told)),
            _ if n == this => THIS.to_string(),
            one if same(one) => THE_SAME.to_string(),
            _ => ANOTHER.to_string(),
        };
        let (before, behind) = (self.told(begins..value.start, &tell, Cut::Begins), self.told(value.end..ends, &tell, Cut::Ends));
        let above = self.lines_up(begins).map(|line| self.told(line, &tell, Cut::Begins));
        let below = self.lines_down(ends).map(|line| self.told(line, &tell, Cut::Ends));
        let line = format!("{before}{THIS}{behind}");
        let bare = above.is_none() && below.is_none() && before.trim().is_empty() && behind.trim().is_empty();
        Some(WordsAround { above, line: line.trim().to_string(), below, bare, goes_on: self.struck[this].goes_on })
    }

    /// Returns the nearest line above `begins` with a word on it.
    fn lines_up(&self, mut begins: usize) -> Option<Range<usize>> {
        while begins > 0 {
            let end = begins - 1;
            begins = self.text[..end].iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1);
            if self.has_a_word(&(begins..end)) {
                return Some(begins..end);
            }
        }
        None
    }

    /// Returns the nearest line below `ends` with a word on it.
    fn lines_down(&self, mut ends: usize) -> Option<Range<usize>> {
        while ends < self.text.len() {
            let begins = ends + 1;
            ends = self.text[begins..].iter().position(|byte| *byte == b'\n').map_or(self.text.len(), |at| begins + at);
            if self.has_a_word(&(begins..ends)) {
                return Some(begins..ends);
            }
        }
        None
    }

    fn has_a_word(&self, line: &Range<usize>) -> bool {
        let struck = self.struck.partition_point(|one| one.at.end <= line.start);
        self.struck.get(struck).is_some_and(|one| one.at.start < line.end) || self.text[line.clone()].iter().any(|byte| !byte.is_ascii_whitespace())
    }

    /// Returns a stretch of the text as it is shown: each part that is struck out by
    /// what `tell` says of it, and what is too long cut at the side that `cut` says.
    fn told(&self, stretch: Range<usize>, tell: &dyn Fn(usize) -> String, cut: Cut) -> String {
        // Four bytes are the most that one character has.
        let reach = SHOWN * 4;
        let read = match cut {
            Cut::Begins => stretch.start.max(stretch.end.saturating_sub(reach))..stretch.end,
            Cut::Ends => stretch.start..stretch.end.min(stretch.start + reach),
        };
        let mut pieces: Vec<Result<char, String>> = Vec::new();
        let (mut at, mut n) = (read.start, self.struck.partition_point(|one| one.at.end <= read.start));
        while at < read.end {
            let next = self.struck.get(n).filter(|one| one.at.start < read.end);
            let upto = next.map_or(read.end, |one| one.at.start.max(at));
            self.words(at..upto, &mut pieces);
            at = upto;
            if let Some(one) = next {
                pieces.push(Err(tell(n)));
                (at, n) = (one.at.end, n + 1);
            }
        }
        let is_cut = pieces.len() > SHOWN || read != stretch;
        let over = pieces.len().saturating_sub(SHOWN);
        let kept = match cut {
            Cut::Begins => &pieces[over..],
            Cut::Ends => &pieces[..pieces.len() - over],
        };
        let said: String = kept.iter().map(|piece| piece.as_ref().map_or_else(Clone::clone, |c| shown(*c))).collect();
        match (is_cut, cut) {
            (false, _) => said,
            (true, Cut::Begins) => format!("███ cut ███ {said}"),
            (true, Cut::Ends) => format!("{said} ███ cut ███"),
        }
    }

    /// Reads `stretch`, which nothing that was found stands in, less each run in it
    /// that is a part of a secret.
    fn words(&self, stretch: Range<usize>, pieces: &mut Vec<Result<char, String>>) {
        let text = &self.text[stretch];
        let mut parts: Vec<Range<usize>> = Vec::new();
        for (at, _) in text.array_windows::<PART>().enumerate().filter(|(_, part)| self.parts.contains(*part)) {
            match parts.last_mut() {
                Some(last) if at <= last.end => last.end = at + PART,
                _ => parts.push(at..at + PART),
            }
        }
        let mut at = 0;
        for part in parts {
            pieces.extend(String::from_utf8_lossy(&text[at..part.start]).chars().map(Ok));
            pieces.push(Err("███ a part of a value ███".to_string()));
            at = part.end;
        }
        pieces.extend(String::from_utf8_lossy(&text[at..]).chars().map(Ok));
    }
}

/// Which side of a stretch is cut where it is long: the one away from the value.
#[derive(Clone, Copy)]
enum Cut {
    Begins,
    Ends,
}

/// Returns whether `key` was seen to its closing line.
fn ends_a_key(key: &[u8]) -> bool {
    let last = key.rsplit(|byte| *byte == b'\n').next().unwrap_or(key);
    key.ends_with(b"-----") && memmem(last, b"-----END")
}

/// Returns `c` as it is shown: no block, which a mark alone is made of, no sign that
/// steers a terminal, and none that shows as nothing.
fn shown(c: char) -> String {
    match c {
        '\u{2580}'..='\u{259f}' => "#".to_string(),
        '\t' | '\r' => " ".to_string(),
        '\u{ad}' | '\u{200b}'..='\u{200d}' | '\u{2028}' | '\u{2029}' | '\u{2060}'..='\u{2064}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}' | '\u{80}'..='\u{9f}' => format!("<U+{:04X}>", u32::from(c)),
        c => render_inert(c.encode_utf8(&mut [0; 4])),
    }
}

/// Returns `told` with nothing in it that could be taken for a mark.
fn bare(told: &str) -> String {
    told.chars().map(shown).collect()
}

/// Returns whether `part` stands in `all`.
fn memmem(all: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && all.len() >= part.len() && all.windows(part.len()).any(|words| words == part)
}

#[cfg(test)]
mod tests {
    use super::super::tests::key_lines;
    use super::super::NO_SECRETS;
    use super::*;

    /// `n` letters and digits, others for each `seed`.
    fn letters(seed: u64, n: usize) -> String {
        const SIGNS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut at = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut next = || {
            at = at.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            char::from(SIGNS[(at >> 40) as usize % SIGNS.len()])
        };
        (0..n).map(|_| next()).collect()
    }

    fn token_of(seed: u64) -> String {
        format!("gh{}{}", "p_", letters(seed, 36))
    }

    fn private_key(seed: u64) -> String {
        let (opening, closing) = key_lines();
        format!("{opening}\n{}\n{}\n{closing}", letters(seed + 10, 64), letters(seed + 20, 64))
    }

    /// The words around the value that `secret` is, where it stands the `nth` time in
    /// `text`, which is read as a document of one stretch and as a file.
    fn around(text: &str, secret: &str, nth: usize) -> WordsAround {
        let own = NO_SECRETS.beside(None);
        let at = text.match_indices(secret).nth(nth).expect("it stands there").0 as u64;
        let whole = Some(secret.as_bytes());
        let file = Near::of_file(own, text.as_bytes()).around(0, at, whole).expect("words of a file");
        let document = Near::of_document(own, &[Stretch::Text(1, text.as_bytes().to_vec())]).around(at + 1, 0, whole).expect("words of a document");
        assert_eq!(file, document);
        let said = format!("{file:?}");
        for part in secret.as_bytes().windows(PART).filter(|part| !part.windows(4).any(|signs| signs == b"----" || signs == b" KEY" || signs == b"IVAT")) {
            assert!(!memmem(said.as_bytes(), part), "a part of a secret is shown: {said}");
        }
        file
    }

    /// An address with `password` in it.
    fn address(password: &str) -> String {
        ["postgres", "://admin:", password, "@db.example.net/app"].concat()
    }

    /// Two keys in one text are told apart by the words above each, and each stands in
    /// the other's words as a mark.
    #[test]
    fn two_keys_are_told_apart_by_the_words_above_them() {
        let (one, other) = (private_key(1), private_key(2));
        let text = format!("Set up.\n\nThe key for the test box:\n{one}\n\nThe key for the shop, in use:\n{other}\nEnd.\n");
        let first = around(&text, &one, 0);
        assert_eq!((first.above.as_deref(), first.line.as_str(), first.below.as_deref()), (Some("The key for the test box:"), THIS, Some("The key for the shop, in use:")));
        assert_eq!(around(&text, &other, 0).above.as_deref(), Some("The key for the shop, in use:"));
        let close = format!("test:\n{one}\n{other}\n");
        assert_eq!(around(&close, &other, 0).above.as_deref(), Some(ANOTHER));
    }

    /// Several on one line: each other one is a mark, the same value again is told as
    /// that, and a value that stands alone has no word around it.
    #[test]
    fn every_other_value_is_left_out_of_the_words() {
        let (one, other) = (token_of(1), token_of(2));
        let line = format!("test={one} live={other} again={one}\n");
        assert_eq!(around(&line, &one, 0).line, format!("test={THIS} live={ANOTHER} again={THE_SAME}"));
        assert_eq!(around(&line, &other, 0).line, format!("test={ANOTHER} live={THIS} again={ANOTHER}"));
        let alone = around(&format!("\n{one}\n\n"), &one, 0);
        assert!(alone.bare && alone.above.is_none() && alone.below.is_none(), "{alone:?}");
        let mixed = format!("db {}\nkey {one}\n", address("hunter2024"));
        assert_eq!(around(&mixed, &one, 0).above.as_deref(), Some(&*format!("db {ANOTHER}")));
    }

    /// Behind a value whose end is not known nothing is shown: a key with no closing
    /// line, and one that the next key's opening line follows.
    #[test]
    fn nothing_is_shown_behind_an_end_that_is_not_known() {
        let key = private_key(1);
        let open = &key[..key.rfind("\n-----END").unwrap()];
        let words = around(&format!("the test box:\n{open}\nsecret words behind it\n"), open, 0);
        assert_eq!((words.above.as_deref(), words.line.as_str(), words.below), (Some("the test box:"), THIS, None));
        let token = token_of(1);
        let words = around(&format!("key: {token}\nthe box:\n{open}\n{}", private_key(2)), &token, 0);
        assert_eq!((words.line, words.below.as_deref()), (format!("key: {THIS}"), Some("the box:")));
    }

    /// What is joined to an address is left out, up to the next space, and where
    /// another `@` is in it the owner is told that the password may go on.
    #[test]
    fn what_is_joined_to_an_address_is_left_out() {
        let text = format!("test: {} # Friday\nnpm {}s\n", address("hunter@20.ab/cd24Xk"), address("hunter2024"));
        let near = Near::of_file(NO_SECRETS.beside(None), text.as_bytes());
        let words = near.around(0, 6, None).expect("words");
        assert_eq!((words.line.as_str(), words.goes_on), (&*format!("test: {THIS} # Friday"), true));
        let words = near.around(0, text.rfind("postgres").unwrap() as u64, None).expect("words");
        assert_eq!((words.line, words.goes_on), (format!("npm {THIS}"), false));
        for (open, close) in [("'", "'\\''24zzXk'"), ("\"", "\\\"24zzXk\""), ("'''", "'24zzXk'''")] {
            let text = format!("A={open}{} end\n", address(&format!("hunter@20{close}")));
            let near = Near::of_file(NO_SECRETS.beside(None), text.as_bytes());
            let words = near.around(0, text.find("postgres").unwrap() as u64, None).expect("words");
            assert_eq!(words.line, format!("A={open}{THIS} end"));
        }
    }

    /// A part of a secret that somebody wrote beside it is left out, and no text can
    /// write a mark, steer the terminal or hide a sign.
    #[test]
    fn no_part_and_no_sign_of_a_text_passes_for_more_than_it_is() {
        let token = token_of(1);
        let words = around(&format!("begins {}\n███ this value ███ \u{1b}[2J\u{202e}\u{200b} {token}\n", &token[..14]), &token, 0);
        assert_eq!(words.above.as_deref(), Some("begins ███ a part of a value ███"));
        assert_eq!(words.line, format!("### this value ### <U+001B>[2J<U+202E><U+200B> {THIS}"));
    }

    /// A long line is cut on the side away from the value, and says so; words that may
    /// not be read are named, and so is a file.
    #[test]
    fn what_is_long_is_cut_and_what_may_not_be_read_is_named() {
        let token = token_of(1);
        let text = format!("{}near {token} by {}", "far ".repeat(300_000), "off ".repeat(300_000));
        let words = around(&text, &token, 0);
        assert!(words.line.starts_with("███ cut ███ ") && words.line.ends_with(" ███ cut ███") && words.line.contains(&format!("near {THIS} by")), "{}", words.line);
        assert!(words.line.chars().count() < 2 * SHOWN + 60);
        let own = NO_SECRETS.beside(None);
        let stretches = [Stretch::Text(1, b"see ".to_vec()), Stretch::Other("words of document 1.0.2".into()), Stretch::Text(15, format!(" key {token}").into_bytes()), Stretch::Value(60, format!("by {token}").into_bytes())];
        let near = Near::of_document(own, &stretches);
        assert_eq!(near.around(20, 0, Some(token.as_bytes())).expect("words").line, format!("see ███ words of document 1.0.2 ███ key {THIS}by {THE_SAME}"));
        assert_eq!(near.around(60, 3, Some(token.as_bytes())).expect("words").line, format!("see ███ words of document 1.0.2 ███ key {THE_SAME}by {THIS}"));
        assert_eq!(near.around(2, 0, Some(token.as_bytes())), None, "nothing stands there");
    }
}
