//! The owner's line past the check for secrets, as a parsed value.
//!
//! An account's owner lets one exact value past the check for secrets by a
//! record of a type of its own, `3.64` ([`t_allow_line`]), homed in their
//! account's first document (PUB-2915, PUB-2916, LINK-TYPES-1299). It is no
//! row of the registry's range and no kind of its table: it has the registry
//! bodies' form, one object under the canonical rule, and is parsed and
//! encoded through the same machinery, so the daemon admits it and every
//! reader reads it by one parser ([`parse_allow_line`], with
//! [`encode_allow_line`] its writer).
//!
//! **What it says, and no more** (PUB-2979): a keyed fingerprint of the value,
//! the address the fingerprint's key was written at, since which day the
//! secret is dead where the owner says so, the line it replaces where there is
//! one, and the owner's signature. It gives no kind of secret, no reason and
//! no day it was written: what it says is public for good, and would help
//! whoever tries guesses.
//!
//! The parse checks the form of each member. Whether the address holds a key,
//! which value the fingerprint is of, whether the line named is one and
//! whether the signature is its owner's are its readers' to judge.

use std::sync::LazyLock;

use skep_address::Address;

use crate::body::{
    address_member, holds_a_refused_number, names_only, object_under, string_member, Member,
    ParseRefusal, MAX_REGISTRY_RECORD_BYTES,
};
use crate::registration::{push_string, required_string, Hex64};
use crate::rows::commons_type;

/// The `type` member's string.
///
/// It is permanent: a line that stands is read by it for good.
pub const ALLOW_LINE_TYPE: &str = "allow-line";

/// Returns the type of the owner's line: `1.1.0.1.0.1.0.3.64`.
pub fn t_allow_line() -> &'static Address {
    static ADDR: LazyLock<Address> = LazyLock::new(|| commons_type(&[64]));
    &ADDR
}

/// A day of the calendar, as `YYYY-MM-DD`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(String);

impl Day {
    /// Returns the day `s` spells, and `None` where it is no day of the
    /// calendar in four digits, two and two.
    pub fn new(s: impl Into<String>) -> Option<Day> {
        let s = s.into();
        let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = s.as_bytes() else { return None };
        let number = |digits: &[&u8]| {
            digits.iter().try_fold(0u32, |n, digit| {
                digit.is_ascii_digit().then(|| n * 10 + u32::from(**digit - b'0'))
            })
        };
        let (year, month, day) = (number(&[y1, y2, y3, y4])?, number(&[m1, m2])?, number(&[d1, d2])?);
        let leap = year.is_multiple_of(4) && !year.is_multiple_of(100) || year.is_multiple_of(400);
        let longest = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (year > 0 && (1..=longest).contains(&day)).then_some(Day(s))
    }

    /// Returns the day as it is written.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Day {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What an owner's line says, its `sig` aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowLine {
    /// The keyed fingerprint of the one value let pass.
    pub fingerprint: Hex64,
    /// The address the fingerprint's key was written at: its first value's.
    pub key: Address,
    /// Since when the secret is dead, where its owner says that it is.
    pub dead_since: Option<Day>,
    /// The link of the line this one replaces, where there is one.
    pub replaces: Option<Address>,
}

/// A parsed owner's line: what it says, and its `sig` as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowLineRecord {
    /// What the line says.
    pub line: AllowLine,
    /// The `sig` member's string, where the record carries one.
    pub sig: Option<String>,
}

impl AllowLineRecord {
    /// Returns the canonical form with no `sig`: the bytes the record's
    /// signature is made over.
    pub fn canonical_sigless(&self) -> String {
        encode_allow_line(&self.line, None)
    }
}

/// Parses the owner's line that `bytes` spell, under the canonical rule: one
/// is answered only where `bytes == encode_allow_line(parse_allow_line(bytes))`.
///
/// # Errors
///
/// In the order of the registry bodies' stages: the cap
/// (`MAX_REGISTRY_RECORD_BYTES`), the text, the value, the object, a number
/// anywhere, `type`, a member of no such record; then `fingerprint`, `key`,
/// `dead_since`, `replaces` and `sig`, each by its form; and last a spelling
/// that is not the canonical one.
pub fn parse_allow_line(bytes: &[u8]) -> Result<AllowLineRecord, ParseRefusal> {
    let (text, mut object) = object_under(MAX_REGISTRY_RECORD_BYTES, bytes)?;
    if holds_a_refused_number(&object, &[]) {
        return Err(ParseRefusal::Number);
    }
    if object.get("type").and_then(serde_json::Value::as_str) != Some(ALLOW_LINE_TYPE) {
        return Err(ParseRefusal::WrongType);
    }
    let members =
        [Member::Fingerprint, Member::Key, Member::DeadSince, Member::Replaces, Member::Sig];
    if !names_only(&object, &members) {
        return Err(ParseRefusal::UnknownMember);
    }
    let fingerprint = Hex64::new(required_string(&mut object, Member::Fingerprint)?)
        .ok_or(ParseRefusal::NotHex(Member::Fingerprint))?;
    let key =
        address_member(&object, Member::Key)?.ok_or(ParseRefusal::MissingMember(Member::Key))?;
    let dead_since = string_member(&mut object, Member::DeadSince)?
        .map(|day| Day::new(day).ok_or(ParseRefusal::NotADay(Member::DeadSince)))
        .transpose()?;
    let replaces = address_member(&object, Member::Replaces)?;
    let sig = string_member(&mut object, Member::Sig)?;
    let line = AllowLine { fingerprint, key, dead_since, replaces };
    if encode_allow_line(&line, sig.as_deref()) != text {
        return Err(ParseRefusal::NotCanonical);
    }
    Ok(AllowLineRecord { line, sig })
}

/// Encodes an owner's line in its canonical form, with its `sig` where one is
/// given: `type`, `fingerprint`, `key`, `dead_since`, `replaces`, `sig`, the
/// members it lacks left out.
pub fn encode_allow_line(line: &AllowLine, sig: Option<&str>) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("{\"type\":\"");
    out.push_str(ALLOW_LINE_TYPE);
    out.push('"');
    push_string(Member::Fingerprint, line.fingerprint.as_str(), &mut out);
    push_string(Member::Key, &line.key.to_string(), &mut out);
    if let Some(day) = &line.dead_since {
        push_string(Member::DeadSince, day.as_str(), &mut out);
    }
    if let Some(replaces) = &line.replaces {
        push_string(Member::Replaces, &replaces.to_string(), &mut out);
    }
    if let Some(sig) = sig {
        push_string(Member::Sig, sig, &mut out);
    }
    out.push('}');
    out
}
