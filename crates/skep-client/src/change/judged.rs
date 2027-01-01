//! What one account says of a sealed change, now: of its judgments the one that
//! holds.
//!
//! A judgment is a link from the words that say why to the version that was sealed
//! (CHANGE-SETS-1083, CHANGE-SETS-1084), of one of three types. It stays for good, so
//! an account that thinks again writes another, which names the earlier one beside
//! the seal (CHANGE-SETS-1089). [`holding`] reads them all and answers the one that
//! nothing corrects. Whether that account's word counts is not asked here: that is
//! the module [`whose`](super::whose)'s.
//!
//! **Only in public** (CHANGE-SETS-1087). One that stands in a private document is
//! passed over, whoever reads: its writer can still take it back.
//!
//! **What was read stands ahead of the words** ([`says`], CHANGE-SETS-1478): the words that
//! a judge publishes open with a statement of which seal was judged, how, and the digest of
//! what was read there. [`statement`] finds it from the link. [`holding`] does not ask for
//! it: a no or an asking keeps a change out however it reads (CHANGE-SETS-1250), and one
//! that a bare link gives is a judgment too.
//!
//! **What corrects what.** A later judgment of the same account corrects each that it
//! names. It is of the same seal, but for a decline of the person's whose project it
//! is, which holds over later seals and which their judgment of a later seal of the
//! same change corrects too. One that was corrected stays so, whatever becomes of the
//! one that corrected it. Two of one kind whose ends are the same are one, given when
//! the first was, and what corrects one corrects both: so a copy of a corrected one
//! brings nothing back.
//!
//! **Two side by side** (CHANGE-SETS-1437). Where two sessions of one account judged at one moment,
//! neither names the other, and both hold. The stricter one counts until a later one
//! names both: a decline ahead of an asking, and that ahead of an accept. No account
//! can so let a change in against its own no.
//!
//! **What is not known stops the read** (CHANGE-SETS-1246): a kind of judgment that
//! this build does not know, or an end that names something else. It may correct
//! another, or say what this build cannot, so nothing is answered in its place.
//!
//! **Whether it reads signed is not looked at** by [`holding`] and [`history`]
//! ([`Signed::NotLookedAt`]), which serve whoever is shown what was said. Whoever lets a
//! change in by a yes asks the module [`rests`](super::rests), which looks
//! (CHANGE-SETS-1250): there what does not read signed corrects nothing.

use std::collections::BTreeMap;
use std::fmt;

use crate::address::{account_of, document_of, parse_address};
use crate::board::answers;
use crate::board::frames::{T_ACCEPTED, T_ASKED, T_DECLINED, T_JUDGMENT};
use crate::board::{LinkSpan, LinkValue};
use crate::meta::{content, own_document};
use crate::publication::StoredIspan;
use crate::sheet::shown;
use crate::tree::read::{home_of, Asked, Reader, Refusal};
use crate::tree::state::order;
use crate::verify::word::Retired;

pub mod says;

use says::Says;

/// What a judgment says, the strictest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// The change is not wanted.
    Declined,
    /// Another seal is asked for, with something altered.
    Asked,
    /// The change may go in.
    Accepted,
}

/// Whether a judgment reads *signed*, with what it says was read.
///
/// An accept lets nothing in before that is known (CHANGE-SETS-1250).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signed {
    /// It was not looked at.
    NotLookedAt,
    /// It does, and so does what it says was read.
    Signed {
        /// Whether the key that signed it was retired since.
        retired: Retired,
    },
}

/// A judgment that stands in public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgment {
    /// The link's address: the lowest, where the same was written more than once.
    pub link: String,
    /// What it says.
    pub verdict: Verdict,
    /// Where the words stand that say why.
    pub why: Vec<StoredIspan>,
    /// The earlier judgments that it names.
    pub corrects: Vec<String>,
    /// The position at which it was given; `None` where the board does not say.
    pub at: Option<u64>,
}

/// What an account says of a seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    /// The judgment that holds.
    pub judgment: Judgment,
    /// Those that hold beside it and are less strict or say the same: the account
    /// gave them at one moment, and none names the other.
    pub beside: Vec<Judgment>,
    /// Those that a later one corrects, in the order that they were given.
    pub corrected: Vec<Judgment>,
    /// Whether it reads signed.
    pub signed: Signed,
}

/// All that an account has said of a seal in public.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct History {
    /// What it says now; `None` where it has said nothing, or where a judgment of a later
    /// seal corrects the last that it said of this one.
    pub holds: Option<Holding>,
    /// Each that a later one corrects, in the order that they were given, with the links of
    /// those that correct it (CHANGE-SETS-1091).
    pub corrected: Vec<(Judgment, Vec<String>)>,
}

/// Of what the judgments are asked.
#[derive(Debug, Clone, Copy)]
pub struct Of<'o> {
    /// The version that was sealed, by its own address.
    pub seal: &'o str,
    /// The account.
    pub account: &'o str,
    /// Whether that is the person whose project it is
    /// ([`Whose::person`](super::whose::Whose::person)).
    pub is_the_person: bool,
    /// The position that the answer is as of: what was given at it or later is
    /// passed over. `None` for now.
    pub before: Option<u64>,
}

/// Why it is not told which judgment holds.
#[derive(Debug, Clone, PartialEq)]
pub enum NotTold {
    /// The read failed, or the board refused it.
    Refused(Refusal),
    /// This build does not know something in a judgment.
    Unknown {
        /// The judgment, by its link.
        link: String,
        /// What was met.
        met: Met,
    },
}

/// What was met in a judgment that this build does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Met {
    /// Another kind of judgment, by its type's address.
    Kind(String),
    /// No words that say why, or something else in their place.
    NoWhy,
    /// Something beside the seal that is no link of the account's own, by its
    /// address.
    Beside(String),
    /// The board gives no position for it, so whether it had been given is not known.
    NoPosition,
    /// It and the others correct one another in a ring, so none of them holds.
    Ring,
    /// The board names it among the account's and does not serve it.
    NotServed,
}

impl From<Refusal> for NotTold {
    fn from(refusal: Refusal) -> NotTold {
        NotTold::Refused(refusal)
    }
}

impl fmt::Display for NotTold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (link, met) = match self {
            NotTold::Refused(refusal) => return write!(f, "{refusal}"),
            NotTold::Unknown { link, met } => (link, met),
        };
        match met {
            Met::Kind(ty) => write!(f, "the judgment {link} is of a kind that this build does not know, {}", shown(ty.as_bytes())),
            Met::NoWhy => write!(f, "the judgment {link} names no words that say why"),
            Met::Beside(address) => write!(f, "the judgment {link} names {} beside the seal, which is no judgment of that account's", shown(address.as_bytes())),
            Met::NoPosition => write!(f, "the board does not say when the judgment {link} was given"),
            Met::NotServed => write!(f, "the board names the judgment {link} and does not serve it"),
            Met::Ring => write!(f, "the judgment {link} and others correct one another, so none of them holds"),
        }
    }
}

/// Reads what an account says of a seal: the judgment that nothing corrects, or
/// `None` where it has given none in public.
///
/// It is of that seal alone. Whether a decline of the person's of an earlier seal
/// still holds (CHANGE-SETS-1207) is told by asking the same of that one.
///
/// **Cost.** One query, which passes over whatever other accounts say of the seal;
/// one `doc_metadata` for each document that the judgments stand in, mostly one; and,
/// of the person, one query for each of their declines.
///
/// # Errors
///
/// [`NotTold`].
pub fn holding(reader: &Reader<'_>, of: &Of<'_>) -> Result<Option<Holding>, NotTold> {
    Ok(history(reader, of)?.holds)
}

/// Reads all that an account has said of a seal, with what corrects each: as [`holding`]
/// does, and at its cost.
///
/// # Errors
///
/// [`NotTold`].
pub fn history(reader: &Reader<'_>, of: &Of<'_>) -> Result<History, NotTold> {
    let mut published = BTreeMap::new();
    let mut met = Vec::new();
    for (link, value) in reader.every_of(of.account, Asked { to: Some(of.seal), ty: &[T_JUDGMENT], ..Asked::default() }, |_, value| names(value, of.seal))? {
        met.extend(judgment(reader, &mut published, of, &link, &value, of.seal)?);
    }
    let mut elsewhere = Vec::new();
    if of.is_the_person {
        for declined in met.iter().filter(|one| one.says.verdict == Verdict::Declined).map(|one| &one.says.link) {
            for (link, value) in reader.every_of(of.account, Asked { to: Some(declined), ty: &[T_JUDGMENT], ..Asked::default() }, |_, value| names(value, declined))? {
                let later = value.to.iter().find(|span| span.is_unit() && is_a_later_seal(&span.start, of.seal));
                if let Some(seal) = later.filter(|_| !names(&value, of.seal)) {
                    elsewhere.extend(judgment(reader, &mut published, of, &link, &value, &seal.start)?);
                }
            }
        }
    }
    fold(met, &elsewhere)
}

/// Reads the statement that the words of `judgment` open with, at the first position of the
/// version in which those words first went out (CHANGE-SETS-1478): `None` where none stands
/// there, as ahead of the words of a link that was made by hand.
///
/// **Cost.** One `retrieve_v`.
///
/// # Errors
///
/// The inner one is what of it this build does not know; the outer one what fails of a
/// read.
pub fn statement(reader: &Reader<'_>, judgment: &Judgment) -> Result<Option<Result<Says, String>>, Refusal> {
    let Some(document) = judgment.why.first().and_then(StoredIspan::document) else { return Ok(None) };
    match super::sealed::values(reader, &format!("{document}.1"), 1) {
        Ok(values) => Ok(values.first().and_then(|value| Says::of(value))),
        Err(refusal @ (Refusal::Halt(_) | Refusal::SessionEnded)) => Err(refusal),
        Err(_) => Ok(None),
    }
}

/// Returns whether the slot `to` of `value` names `address` by its own unit span.
pub(super) fn names(value: &LinkValue, address: &str) -> bool {
    value.to.iter().any(|span| span.start == address && span.is_unit())
}

/// Returns whether `other` is a version of the document that `seal` is one of, and a
/// later one.
pub(super) fn is_a_later_seal(other: &str, seal: &str) -> bool {
    let document = document_of(seal);
    document.is_some() && document_of(other) == document && own_document(other).is_none() && !is_a_link(other) && order(seal, other).is_lt()
}

/// Returns whether `address` is a link's, told by its parts: the text of a version's own
/// address may hold a link's mark in its account, as that of `1.0.2.0.70.1` does.
pub(super) fn is_a_link(address: &str) -> bool {
    parse_address(address).is_some_and(|address| address.subspace() == Some(&skep_address::link_subspace()))
}

/// A judgment with its ends, by which two are known for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Given {
    pub(super) says: Judgment,
    pub(super) ends: [Vec<LinkSpan>; 2],
}

/// Reads the link `link` as a judgment of `seal`: `None` where it is none, or decides
/// nothing.
pub(super) fn judgment(reader: &Reader<'_>, published: &mut BTreeMap<String, bool>, of: &Of<'_>, link: &str, value: &LinkValue, seal: &str) -> Result<Option<Given>, NotTold> {
    let home = home_of(link).unwrap_or_default();
    let is_published = match published.get(home) {
        Some(known) => *known,
        None => {
            let known = is_public(reader, home)?;
            published.insert(home.to_string(), known);
            known
        }
    };
    if !is_published {
        return Ok(None);
    }
    let unknown = |met| NotTold::Unknown { link: link.to_string(), met };
    // The board keeps one that names its type twice, so that counts as one that
    // names it once. Beside another type it makes no judgment, and is not kept.
    let Some(kind) = value.ty.first().filter(|kind| value.ty.iter().all(|other| other == *kind)) else { return Ok(None) };
    if kind.start.strip_prefix(T_JUDGMENT).is_none_or(|rest| !rest.is_empty() && !rest.starts_with('.')) {
        return Ok(None);
    }
    match (of.before, value.at) {
        (Some(before), Some(at)) if at >= before => return Ok(None),
        (Some(_), None) => return Err(unknown(Met::NoPosition)),
        _ => {}
    }
    let verdict = match kind.start.as_str() {
        T_ACCEPTED if kind.is_unit() => Verdict::Accepted,
        T_DECLINED if kind.is_unit() => Verdict::Declined,
        T_ASKED if kind.is_unit() => Verdict::Asked,
        other => return Err(unknown(Met::Kind(other.to_string()))),
    };
    let why = content(&value.from).filter(|why| !why.is_empty()).ok_or_else(|| unknown(Met::NoWhy))?;
    let mut corrects = Vec::new();
    for span in value.to.iter().filter(|span| !(span.is_unit() && span.start == seal)) {
        let is_own = span.is_unit() && is_a_link(&span.start) && account_of(&span.start).as_deref() == Some(of.account);
        if !is_own {
            return Err(unknown(Met::Beside(span.start.clone())));
        }
        corrects.push(span.start.clone());
    }
    let ends = [&value.from, &value.to].map(|end| {
        let mut end = end.clone();
        end.sort_by(|a, b| (&a.start, &a.width).cmp(&(&b.start, &b.width)));
        end.dedup();
        end
    });
    Ok(Some(Given { says: Judgment { link: link.to_string(), verdict, why, corrects, at: value.at }, ends }))
}

/// Returns whether the document `home` is published. One that is not the reader's to
/// read is a private one.
fn is_public(reader: &Reader<'_>, home: &str) -> Result<bool, Refusal> {
    match reader.metadata(home) {
        Ok(Some(entry)) => answers::metadata(&entry).map(|meta| meta.published).ok_or_else(|| Refusal::shape("doc_metadata")),
        Ok(None) | Err(Refusal::Withheld { .. }) => Ok(false),
        Err(refusal) => Err(refusal),
    }
}

/// Tells which of `met`, the judgments of one account on one seal, holds.
/// `elsewhere` are those of later seals that may correct one of them.
fn fold(met: Vec<Given>, elsewhere: &[Given]) -> Result<History, NotTold> {
    // Those that are the same are one, given when the first was.
    let mut each: Vec<(Given, Vec<String>)> = Vec::new();
    for given in met {
        match each.iter_mut().find(|(one, _)| one.says.verdict == given.says.verdict && one.ends == given.ends) {
            Some((one, links)) => {
                links.push(given.says.link);
                one.says.at = one.says.at.min(given.says.at);
            }
            None => {
                let link = given.says.link.clone();
                each.push((given, vec![link]));
            }
        }
    }
    each.sort_by(|(a, _), (b, _)| a.says.at.cmp(&b.says.at).then_with(|| order(&a.says.link, &b.says.link)));
    let by = |own: &Judgment, links: &[String]| {
        let corrects = |other: &&Judgment| other.link != own.link && other.at >= own.at && other.corrects.iter().any(|link| links.contains(link));
        each.iter().map(|(other, _)| other).chain(elsewhere).map(|other| &other.says).filter(corrects).map(|other| other.link.clone()).collect::<Vec<_>>()
    };
    let (mut corrected, mut holds) = (Vec::new(), Vec::new());
    for (own, links) in &each {
        match by(&own.says, links) {
            by if by.is_empty() => holds.push(own.says.clone()),
            by => corrected.push((own.says.clone(), by)),
        }
    }
    // What corrects one stands later than it, so one is left but where a commit wrote
    // several that name each other, or a later seal's judgment corrects the last.
    holds.sort_by_key(|given| given.verdict);
    let mut holds = holds.into_iter();
    match (holds.next(), corrected.first()) {
        (Some(judgment), _) => {
            let holds = Holding { judgment, beside: holds.collect(), corrected: corrected.iter().map(|(own, _)| own.clone()).collect(), signed: Signed::NotLookedAt };
            Ok(History { holds: Some(holds), corrected })
        }
        (None, Some((first, _))) if elsewhere.is_empty() => Err(NotTold::Unknown { link: first.link.clone(), met: Met::Ring }),
        (None, _) => Ok(History { holds: None, corrected }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAL: &str = "1.0.2.0.70.1";

    /// The `n`th judgment of the account, given at `at`, which corrects `corrects`; its
    /// words are the `why`th.
    fn given(n: u64, at: u64, verdict: Verdict, why: u64, corrects: &[u64]) -> Given {
        let span = |start: String| LinkSpan { width: format!("{}1", "0.".repeat(start.split('.').count() - 1)), start };
        let corrects: Vec<String> = corrects.iter().map(|n| link(*n)).collect();
        let from = span(format!("1.0.3.0.80.0.1.{why}"));
        let to = std::iter::once(SEAL.to_string()).chain(corrects.iter().cloned()).map(span).collect();
        Given { says: Judgment { link: link(n), verdict, why: content(std::slice::from_ref(&from)).unwrap(), corrects, at: Some(at) }, ends: [vec![from], to] }
    }

    fn link(n: u64) -> String {
        format!("1.0.3.0.64.0.2.{n}")
    }

    /// The links of the one that holds, of those beside it and of the corrected ones.
    fn told(met: Vec<Given>, elsewhere: &[Given]) -> Option<(String, Vec<String>, Vec<String>)> {
        let links = |all: Vec<Judgment>| all.into_iter().map(|one| one.link).collect();
        fold(met, elsewhere).unwrap().holds.map(|holding| (holding.judgment.link, links(holding.beside), links(holding.corrected)))
    }

    use Verdict::{Accepted, Asked, Declined};

    /// Of several in a row the last holds, in whatever order the board gives them, and
    /// what was corrected does not come back with the one that corrected it.
    #[test]
    fn of_a_row_of_judgments_the_one_that_nothing_corrects_holds() {
        let row = [given(1, 10, Declined, 1, &[]), given(2, 20, Accepted, 2, &[1]), given(3, 30, Asked, 3, &[2])];
        let expected = Some((link(3), vec![], vec![link(1), link(2)]));
        assert_eq!(told(row.to_vec(), &[]), expected);
        assert_eq!(told(row.iter().rev().cloned().collect(), &[]), expected);
        assert_eq!(told(Vec::new(), &[]), None);
    }

    /// Two that do not know of each other both hold, and the stricter one counts until
    /// a later one names both.
    #[test]
    fn of_two_at_one_moment_the_stricter_one_counts() {
        for (strict, other) in [(Declined, Accepted), (Declined, Asked), (Asked, Accepted)] {
            for (first, second) in [(strict, other), (other, strict)] {
                let two = [given(1, 10, first, 1, &[]), given(2, 10, second, 2, &[])];
                let holding = fold(two.to_vec(), &[]).unwrap().holds.unwrap();
                assert_eq!((holding.judgment.verdict, holding.beside.len()), (strict, 1), "{first:?} and {second:?}");
                let both = given(3, 11, Accepted, 3, &[1, 2]);
                assert_eq!(told(two.iter().cloned().chain([both]).collect(), &[]), Some((link(3), vec![], vec![link(1), link(2)])));
            }
        }
        let forked = vec![given(1, 10, Accepted, 1, &[]), given(2, 20, Accepted, 2, &[1]), given(3, 21, Declined, 3, &[1])];
        assert_eq!(told(forked, &[]), Some((link(3), vec![link(2)], vec![link(1)])), "two that correct the same one");
    }

    /// A copy is no second judgment, and what corrects one corrects both: also a copy
    /// that was put there after the correction.
    #[test]
    fn two_that_are_the_same_are_one() {
        let accept = given(1, 10, Accepted, 1, &[]);
        assert_eq!(told(vec![accept.clone(), given(2, 20, Accepted, 1, &[])], &[]), Some((link(1), vec![], vec![])));
        let decline = given(2, 20, Declined, 2, &[1]);
        assert_eq!(told(vec![accept, decline, given(3, 30, Accepted, 1, &[])], &[]), Some((link(2), vec![], vec![link(1)])));
        let other_words = vec![given(1, 10, Accepted, 1, &[]), given(2, 20, Declined, 2, &[1]), given(3, 30, Accepted, 3, &[])];
        assert_eq!(told(other_words, &[]), Some((link(2), vec![link(3)], vec![link(1)])), "one with other words is another");
    }

    /// One that names what was not yet written corrects nothing, and where one commit
    /// wrote two that name each other none holds, and that is said.
    #[test]
    fn a_correction_stands_after_what_it_corrects() {
        assert_eq!(told(vec![given(1, 10, Accepted, 1, &[2]), given(2, 20, Declined, 2, &[])], &[]), Some((link(2), vec![link(1)], vec![])));
        let ring = fold(vec![given(1, 10, Accepted, 1, &[2]), given(2, 10, Declined, 2, &[1])], &[]);
        assert_eq!(ring, Err(NotTold::Unknown { link: link(1), met: Met::Ring }));
    }

    /// A judgment of a later seal corrects one of this seal and is none of it.
    #[test]
    fn a_later_seals_judgment_leaves_nothing_holding_here() {
        let no = given(1, 10, Declined, 1, &[]);
        let lifted = fold(vec![no.clone()], &[given(2, 20, Accepted, 2, &[1])]).unwrap();
        assert_eq!(lifted, History { holds: None, corrected: vec![(no.says, vec![link(2)])] }, "it is shown all the same, with what corrects it");
        assert!(is_a_later_seal("1.0.2.0.70.10", "1.0.2.0.70.9") && !is_a_later_seal("1.0.2.0.70.1", "1.0.2.0.70.1"));
        assert!(is_a_link("1.0.2.0.70.0.2.3") && ["1.0.2.0.70.1", "1.0.2.0.70", "1.0.2.0.2", "1.0.2.0.70.0.1.3"].iter().all(|other| !is_a_link(other)));
        assert!(["1.0.2.0.70", "1.0.2.0.71.2", "1.0.2.0.70.0.2.3"].iter().all(|other| !is_a_later_seal(other, SEAL)));
    }
}
