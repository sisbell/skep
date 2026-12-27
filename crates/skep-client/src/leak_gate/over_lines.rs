//! The secrets that run over more than one line, looked for where new words
//! will stand among old ones.
//!
//! The lines that new words stand on are judged by the whole list as they
//! stand. A secret of more lines than those may be public in part: a page shows
//! the opening line of a private key, a placeholder and the closing line, and
//! somebody puts the body of a key there. So what stands around new words is
//! looked through here for the kinds that go on over a line's end: a private
//! key, a key file of skep's, and the secrets that this client holds.
//!
//! **It only adds to what stops an act.** What the list met on the new words'
//! own lines is told whatever is found here. So this may be exact, and it has
//! to be: read by the list's own form, an opening line makes a key of whatever
//! long run stands near it, and no page on keys could be edited any more. Where
//! all words are new it adds the key that stands too far from its opening line
//! for that form, or in shorter lines.
//!
//! **What is a key** behind an opening line, as far as the next one:
//!
//! - a run that begins as private keys do ([`begins_a_key`]), however far
//!   behind it in the text that was read, and whatever stands between them;
//! - and between the opening line and its closing line every long run, whatever
//!   it is: that is the key's own place, and a key may stand there in a writing
//!   that is not known here. But no more than [`WITHIN`] characters stand
//!   before it, so that a page which names both lines in its prose is none.
//!
//! Any other run is no key. Under the closing line of a template stands what a
//! page on keys goes on with: a public key, a certificate, a hash.
//!
//! **What of a key counts** is its opening line and its body: a new word in
//! either makes it one that stops. What stands between the two is a hint, which
//! may be written anew; and so may a template's own lines above a body that
//! stands under its closing line.
//!
//! **Where a key ends** ([`whole_key`]) is told by its first run, whoever met it,
//! so that the list and this search make one value of one key: it begins at the
//! opening line right above that run, or at the run where a closing line parts
//! the two, and goes on to its closing line, that line among it. A key cut short
//! goes on to the last run before the next opening line, or before the text
//! ends ([`key_with_no_end`]).

use std::ops::Range;
use std::sync::OnceLock;

use regex::bytes::Regex;

use super::kinds::{placed, ready, Failed, Found, Kind, Met, KEY_FILE};
use super::own_keys::Own;

/// The opening line of a private key, and its closing line, which the group
/// tells.
const KEY_LINE: &str = r"-----(?:BEGIN|(END))[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----";

/// How many characters a run has at the least that may be a line of a key.
const LINE: usize = 40;

/// How many characters a run has at the least that is taken for a key without
/// beginning as one, as the list's form has it.
const UNKNOWN: usize = 60;

/// How many characters may stand between an opening line and such a run, those
/// of other long runs not counted, as the list's form has it.
const WITHIN: usize = 300;

/// How many characters may stand between two lines of one body: a break and
/// what a log, a diff or a page's tags put before a line.
const BETWEEN: usize = 80;

/// How many characters a line of a body has at the most: a longer run is the
/// whole of one.
const WIDEST: usize = 100;

/// How far before a body the header stands that says what it is.
const HEADER: usize = 120;

/// How many characters a run has at the least that is taken for a part of a key
/// which is cut short: its last line may be shorter than any other.
const REST: usize = 16;

/// The patterns that are asked of a text here.
struct Patterns {
    key_line: Regex,
    key_file: Regex,
}

fn patterns() -> Option<&'static Patterns> {
    static PATTERNS: OnceLock<Option<Patterns>> = OnceLock::new();
    PATTERNS.get_or_init(|| Some(Patterns { key_line: ready(KEY_LINE).ok()?, key_file: ready(KEY_FILE).ok()? })).as_ref()
}

/// Returns the secrets of more than one line in `text` that a new word is a
/// part of, as `is_new` says of a stretch, in order. `goes_on` says that the
/// text goes on past what was read of it.
///
/// # Errors
///
/// [`Failed`] where the text cannot be searched.
pub(super) fn search(own: Own<'_>, text: &[u8], goes_on: bool, is_new: impl Fn(&Range<usize>) -> bool) -> Result<Vec<Found>, Failed> {
    let Patterns { key_line, key_file } = patterns().ok_or(Failed)?;
    let keys = private_keys(text, key_line).into_iter().filter_map(|key| {
        let at = key.with_new_words(&is_new)?;
        let first = key.bodies.first()?;
        let run = text[first.clone()].iter().take_while(|byte| in_a_run(byte)).count();
        let met = key.opening.as_ref().map_or(first.start, |opening| opening.start)..first.start + run;
        let whole = whole_key(text, &met).or_else(|| (!goes_on).then(|| key_with_no_end(text, &met)).flatten());
        Some(Met { at, kind: Kind::PrivateKey, whole })
    });
    let files = key_file.find_iter(text).map(|file| (file.range(), Kind::KeyFile));
    let whole = files.chain(own.among(text, 0)).filter(|(range, _)| is_new(range)).map(|(range, kind)| Met { whole: Some(range.clone()), at: range, kind });
    Ok(placed(text, keys.chain(whole).collect()))
}

/// The two lines around the first long run of a key that was met at `met`: from
/// where on the key stands, and the lines behind it.
struct Around {
    start: usize,
    /// The next line of the two kinds behind the run, and whether it closes.
    next: Option<(Range<usize>, bool)>,
}

fn around(text: &[u8], met: &Range<usize>) -> Option<Around> {
    let key_line = &patterns()?.key_line;
    // The run it was met by is the last thing in it, less the letter of a line
    // break written as `\n`.
    let run = met.end - text[met.clone()].iter().rev().take_while(|byte| in_a_run(byte)).count();
    let run = if text[..run].ends_with(b"\\") && matches!(text.get(run), Some(b'n' | b'r' | b't')) { run + 1 } else { run };
    let lines = |within: Range<usize>| key_line.captures_iter(&text[within.clone()]).filter_map(move |line| Some((line.get(0)?.start() + within.start..line.get(0)?.end() + within.start, line.get(1).is_some())));
    let above = lines(met.start..run).last();
    let start = above.filter(|(_, closes)| !closes).map_or(run, |(line, _)| line.start);
    let next = lines(met.end..text.len()).next();
    Some(Around { start, next })
}

/// Returns where the whole private key stands that was met at `met`, where its
/// closing line or the opening line of the next one follows, and nothing where
/// the text ends before either.
pub(super) fn whole_key(text: &[u8], met: &Range<usize>) -> Option<Range<usize>> {
    match around(text, met)? {
        Around { start, next: Some((line, true)) } => Some(start..line.end),
        Around { start, next: Some((line, false)) } => Some(start..last_run(text, met.end..line.start)),
        Around { next: None, .. } => None,
    }
}

/// Returns where the whole private key stands that was met at `met`, where
/// neither of the lines follows it and the text has ended.
pub(super) fn key_with_no_end(text: &[u8], met: &Range<usize>) -> Option<Range<usize>> {
    around(text, met).map(|around| around.start..last_run(text, met.end..text.len()))
}

/// Returns where the last run in `within` ends that may be a part of a key, or
/// where `within` begins.
fn last_run(text: &[u8], within: Range<usize>) -> usize {
    let (mut end, mut at) = (within.start, within.start);
    while at < within.end {
        let width = text[at..within.end].iter().take_while(|byte| in_a_run(byte)).count();
        // What goes on from the run it was met by is of it, however short.
        if width >= REST || at == within.start {
            end = at + width + text[at + width..within.end].iter().take_while(|byte| **byte == b'=').count();
        }
        at += width.max(1);
    }
    // The last line of a key may be of any length. Were it left out, two keys
    // that part in it alone would be one value.
    while let Some(line) = short_line(&text[end..within.end]) {
        end += line;
    }
    end
}

/// Returns how much of `rest` a line break and a line of nothing but the signs
/// of base64 take, and nothing where it begins otherwise.
fn short_line(rest: &[u8]) -> Option<usize> {
    let breaks = [&b"\r\n"[..], b"\n", b"\\r\\n", b"\\n"].into_iter().find(|breaks| rest.starts_with(breaks))?.len();
    let line = rest[breaks..].iter().take_while(|byte| in_a_run(byte) || **byte == b'=').count();
    let ends = matches!(rest.get(breaks + line), None | Some(b'\n' | b'\r' | b'\\' | b'"' | b'\''));
    (line > 0 && ends).then_some(breaks + line)
}

/// Where a private key stands in a text.
struct PrivateKey {
    /// Its opening line, where that is known to be its own.
    opening: Option<Range<usize>>,
    /// Its body, from its first line to its last; or each of several, where
    /// more than one stands behind one line.
    bodies: Vec<Range<usize>>,
}

impl PrivateKey {
    /// Returns where the key is told, from its opening line on, and `None`
    /// where no word of it is new.
    fn with_new_words(&self, is_new: impl Fn(&Range<usize>) -> bool) -> Option<Range<usize>> {
        let opens = self.opening.as_ref().is_some_and(&is_new);
        let mut told = self.bodies.iter().filter(|body| opens || is_new(body));
        let first = told.next()?;
        Some(self.opening.as_ref().unwrap_or(first).start..told.next_back().unwrap_or(first).end)
    }
}

/// Returns the private keys of `text`, whose two lines `key_line` knows.
fn private_keys(text: &[u8], key_line: &Regex) -> Vec<PrivateKey> {
    let edges: Vec<(Range<usize>, bool)> = key_line.captures_iter(text).filter_map(|line| Some((line.get(0)?.range(), line.get(1).is_some()))).collect();
    let mut keys = Vec::new();
    for (n, (opening, _)) in edges.iter().enumerate().filter(|(_, (_, closes))| !closes) {
        let next = edges[n + 1..].iter().find(|(_, closes)| !closes).map_or(text.len(), |(line, _)| line.start);
        let closing = edges.get(n + 1).filter(|(_, closes)| *closes).map(|(line, _)| line.start);
        // What stands before the closing line, and what under it: the opening
        // line of a template is none of a key that stands there.
        let mut own = PrivateKey { opening: Some(opening.clone()), bodies: Vec::new() };
        let mut under = PrivateKey { opening: None, bodies: Vec::new() };
        let (mut at, mut between) = (opening.end, 0);
        while let Some(run) = next_run(text, at..next) {
            let above = std::mem::replace(&mut at, run.end)..run.start;
            between += above.len();
            let begins = begins_a_key(&text[above], &text[run.clone()]);
            let closing_after = closing.filter(|closing| run.start < *closing);
            if !begins && !(closing_after.is_some() && run.len() >= UNKNOWN && between <= WITHIN) {
                continue;
            }
            at = match closing_after {
                // All that stands before the closing line is of the key.
                Some(closing) if begins => run.end + text[run.end..closing].iter().rposition(|byte| in_a_run(byte) || *byte == b'=').map_or(0, |last| last + 1),
                _ => last_line(text, &run, closing_after.unwrap_or(next)),
            };
            let key = if closing.is_none() || closing_after.is_some() { &mut own } else { &mut under };
            key.bodies.push(run.start..at);
        }
        keys.extend([own, under]);
    }
    keys
}

/// Returns where the body ends whose first line is `first`, before `limit` at
/// the latest: its lines stand close under one another, each as long as the
/// first and the last one shorter. A line of dashes ends it, as does the first
/// line of another body; and a first line longer than any is one by itself.
fn last_line(text: &[u8], first: &Range<usize>, limit: usize) -> usize {
    let mut end = first.end;
    let goes_on = |between: &[u8], line: &[u8]| between.len() <= BETWEEN && !between.windows(5).any(|signs| signs == b"-----") && !begins_a_key(between, line);
    let mut full = first.len() <= WIDEST;
    while let Some(line) = next_run(text, end..limit).filter(|line| full && goes_on(&text[end..line.start], &text[line.clone()])) {
        (end, full) = (line.end, line.len() >= first.len());
    }
    end
}

fn in_a_run(byte: &u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')
}

/// Returns the first run in `within` of `text` that is as long as the line of a
/// key. The letter of a line break written as `\n` is no part of one.
fn next_run(text: &[u8], within: Range<usize>) -> Option<Range<usize>> {
    let mut at = within.start;
    while at < within.end {
        let rest = &text[at..within.end];
        if matches!(rest, [b'\\', b'n' | b'r' | b't', ..]) {
            at += 2;
            continue;
        }
        let width = rest.iter().take_while(|byte| in_a_run(byte)).count();
        if width >= LINE {
            return Some(at..at + width);
        }
        at += width.max(1);
    }
    None
}

/// Returns whether `run` begins a private key: by the first bytes that it
/// spells in base64, or by the header close `above` it where those say nothing,
/// in the old way of OpenSSL's to encrypt a key and in PuTTY's files.
fn begins_a_key(above: &[u8], run: &[u8]) -> bool {
    let above = &above[above.len().saturating_sub(HEADER)..];
    let headed = [&b"DEK-Info:"[..], b"Private-Lines:"].iter().any(|header| above.windows(header.len()).any(|words| words == *header));
    let bytes = decoded(run);
    // A key of OpenPGP's says after its length its version, when it was made
    // and by which kind of sum.
    let openpgp = |key: &[u8]| matches!(key, [4..=6, _, _, _, _, 1..=3 | 16..=28, ..]);
    headed
        || bytes.starts_with(b"openssh-key-v1")
        // A whole file of a key, in base64 once more.
        || bytes.starts_with(b"-----BEGIN") && bytes.windows(11).any(|words| words == b"PRIVATE KEY")
        || matches!(&bytes[..], [0x94, _, key @ ..] | [0x95, _, _, key @ ..] | [0xc5, _, key @ ..] | [0xc5, _, _, key @ ..] if openpgp(key))
        || sequence(&bytes).is_some_and(|inside| match inside {
            // A version, and then a number, a string or the name of a kind.
            [2, 1, 0..=3, 2 | 4 | 0x30, ..] => true,
            // The name of a way to encrypt by a password: PKCS #5's, PKCS #12's.
            _ => sequence(inside).is_some_and(|name| matches!(name, [6, _, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5 | 12, ..])),
        })
}

/// Returns the first bytes that a run of base64 spells. The signs that a diff
/// or a comment puts right before a line are no part of it, though base64 has
/// them too: no private key begins by one.
fn decoded(run: &[u8]) -> Vec<u8> {
    let digit = |byte: &u8| match byte {
        b'A'..=b'Z' => u32::from(byte - b'A'),
        b'a'..=b'z' => u32::from(byte - b'a') + 26,
        b'0'..=b'9' => u32::from(byte - b'0') + 52,
        b'+' => 62,
        _ => 63,
    };
    let from = run.iter().position(u8::is_ascii_alphanumeric).unwrap_or(run.len());
    let digits: Vec<u32> = run[from..].iter().take(64).map(digit).collect();
    let three = |four: &[u32; 4]| four.iter().fold(0, |bits, digit| bits << 6 | digit).to_be_bytes().into_iter().skip(1);
    digits.as_chunks::<4>().0.iter().flat_map(three).collect()
}

/// Returns what stands in the DER sequence that `bytes` begins with, as much of
/// it as there is.
fn sequence(bytes: &[u8]) -> Option<&[u8]> {
    match bytes {
        [0x30, 0..=0x7f, inside @ ..] => Some(inside),
        [0x30, long @ 0x81..=0x83, inside @ ..] => inside.get(usize::from(long & 0xf)..),
        _ => None,
    }
}

/// How much is looked at of the end of a text to tell whether it is cut inside
/// a key: more than what stands between two of its lines, and its headers.
pub(crate) const EDGE: usize = 512;

/// Returns whether `text`, read in either direction, may be cut out of a
/// private key, whose lines go on past it.
///
/// It is so where the line of a body stands in it. A page of prose has none,
/// nor has a table of digests, which are written in letters of one case.
pub(crate) fn may_be_a_keys(text: &[u8]) -> bool {
    let mut at = 0;
    while let Some(run) = next_run(text, at..text.len()) {
        let line = &text[run.clone()];
        if line.iter().any(u8::is_ascii_uppercase) && line.iter().any(u8::is_ascii_lowercase) {
            return true;
        }
        at = run.end;
    }
    false
}

#[cfg(test)]
mod tests;
