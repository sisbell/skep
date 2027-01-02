//! How bits are written as signs and read back, and how a text falls into rows.
//!
//! The line's number, the signs and an answer's base64 are one thing in two
//! widths: bytes, the highest bit first, cut into signs of five bits or of six.
//! So one function writes them ([`cut`]) and one reads them ([`joined`]), and
//! the reader refuses a last sign that holds more than the writer leaves in it:
//! each string of bytes has one spelling (CLIENT-3082, CLIENT-3087).

use std::io::{self, Read};

use zeroize::{Zeroize, Zeroizing};

use super::{MAX_INPUT_BYTES, NUMBER_BYTES};

/// The alphabet of the signs, five bits each (CLIENT-3016): no I, L, O or U.
const SIGNS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The alphabet of base64, six bits each (RFC 4648, §4).
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// How the line's number falls into groups: five of five signs and one of one.
const NUMBER_GROUP: usize = 5;

/// Writes `bytes` as signs of `width` bits, zero bits filling the last.
fn cut(bytes: &[u8], width: usize, alphabet: &[u8]) -> String {
    // One more than there are, for the last that is filled up: no growth, and
    // so no copy of a secret left behind.
    let mut out = String::with_capacity(bytes.len() * 8 / width + 4);
    let (mut held, mut bits) = (0usize, 0);
    for byte in bytes {
        held = (held << 8) | usize::from(*byte);
        bits += 8;
        while bits >= width {
            bits -= width;
            out.push(char::from(alphabet[held >> bits]));
            held &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push(char::from(alphabet[held << (width - bits)]));
    }
    out
}

/// Reads what [`cut`] writes; `None` for a sign that is not in `alphabet`, and
/// where the bits behind the last byte are not zero.
fn joined(signs: &[u8], width: usize, alphabet: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(signs.len() * width / 8);
    let (mut held, mut bits) = (0usize, 0);
    for sign in signs {
        held = (held << width) | alphabet.iter().position(|one| one == sign)?;
        bits += width;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
            held &= (1 << bits) - 1;
        }
    }
    (held == 0).then_some(out)
}

/// Writes `bytes` in the alphabet of the signs, five bits to a sign.
pub(super) fn signs(bytes: &[u8]) -> String {
    cut(bytes, 5, SIGNS)
}

/// Writes a line's number (CLIENT-3082).
pub(super) fn number_text(number: &[u8; NUMBER_BYTES]) -> Zeroizing<String> {
    let signs = Zeroizing::new(signs(number));
    let mut text = Zeroizing::new(String::with_capacity(signs.len() * 2));
    for (i, sign) in signs.chars().enumerate() {
        if i > 0 && i % NUMBER_GROUP == 0 {
            text.push('-');
        }
        text.push(sign);
    }
    text
}

/// Reads a line's number; `None` for every other spelling.
pub(super) fn number(text: &str) -> Option<[u8; NUMBER_BYTES]> {
    let mut signs = Zeroizing::new(Vec::with_capacity(text.len()));
    signs.extend(text.bytes().filter(|sign| *sign != b'-'));
    let bytes = Zeroizing::new(joined(&signs, 5, SIGNS)?);
    let mut number: [u8; NUMBER_BYTES] = bytes.as_slice().try_into().ok()?;
    // Written again it is the same text, or its hyphens stand elsewhere or it
    // has signs too many.
    if number_text(&number).as_str() == text {
        return Some(number);
    }
    number.zeroize();
    None
}

/// Writes `bytes` in base64, with its padding.
pub(super) fn base64(bytes: &[u8]) -> String {
    let mut text = cut(bytes, 6, BASE64);
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

/// Reads base64; `None` without its padding, with any other sign, and where the
/// bits behind the last byte are not zero.
pub(super) fn from_base64(text: &[u8]) -> Option<Vec<u8>> {
    let signs = text.iter().rposition(|sign| *sign != b'=').map_or(0, |last| last + 1);
    let padding = text.len() - signs;
    if !text.len().is_multiple_of(4) || padding > 2 {
        return None;
    }
    joined(&text[..signs], 6, BASE64)
}

/// Returns whether `sign` may stand in base64, its padding among them.
pub(super) fn is_base64(sign: u8) -> bool {
    sign == b'=' || BASE64.contains(&sign)
}

/// Returns the rows of `text`, each without the blanks around it, and no empty
/// one.
///
/// A row ends at LF, CR LF or CR, and a blank is U+0020 alone (CLIENT-3087).
pub(super) fn rows(text: &[u8]) -> Vec<&[u8]> {
    fn bare(mut row: &[u8]) -> &[u8] {
        while let [b' ', rest @ ..] | [rest @ .., b' '] = row {
            row = rest;
        }
        row
    }
    // Between CR and LF stands an empty row, which is left out as any other.
    text.split(|byte| matches!(byte, b'\n' | b'\r')).map(bare).filter(|row| !row.is_empty()).collect()
}

/// Returns the version that `opening` names behind `of`; `None` where it does
/// not begin so, or what follows is no number in its one spelling.
pub(super) fn version(opening: &str, of: &str) -> Option<u64> {
    let digits = opening.strip_prefix(of)?;
    digits.parse().ok().filter(|version: &u64| *version > 0 && version.to_string() == digits)
}

/// Reads a line or an answer from a file or a stream, no further than one byte
/// past [`MAX_INPUT_BYTES`] (CLIENT-3098).
///
/// What is longer is refused as such by the reader of a line or of an answer, so
/// the caller hands on what it gets. That is wiped on drop, since a line holds a
/// secret; what a caller has read in another way is the caller's to wipe.
///
/// # Errors
///
/// The stream's own.
pub fn read_whole(from: impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    // At its final size and some room more, so that no growth leaves a copy.
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_INPUT_BYTES + 64));
    from.take(MAX_INPUT_BYTES as u64 + 1).read_to_end(&mut text)?;
    Ok(text)
}
