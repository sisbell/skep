//! What an account whose word counts said of a seal, each judgment held to its signature
//! (CHANGE-SETS-1250).
//!
//! **A yes** counts where its link and the statement ahead of its words read signed, and
//! that names this seal, this verdict, and the very digest of this reading, whole. One that
//! lacks any of it lets nothing in, and [`Lacks`] says which.
//!
//! **A no, or an asking for another seal,** keeps the change out however it reads.
//!
//! **Only what reads signed corrects anything.** So these are set aside first: each that a
//! later one of the same account names, where that later one reads signed. Of those left a no
//! holds ahead of an asking, and that ahead of every accept; and of the accepts one that
//! counts is enough, whatever unsigned ones stand beside it.
//!
//! **Two with one kind and the same ends are one** (CHANGE-SETS-1089), and what corrects one
//! corrects both. It reads by the best word of any of them, and was given when the first of
//! those that read signed was: so a copy that nobody signed, ahead of it or behind it,
//! makes nothing count and keeps nothing from counting.

use std::collections::BTreeMap;
use std::fmt;

use super::page::NoDigest;
use super::reading::{covered, Reading, Sought};
use super::thing::{Side, Thing, What};
use crate::address::account_of;
use crate::board::frames::T_JUDGMENT;
use crate::change::judged::says::Says;
use crate::change::judged::{self, is_a_later_seal, Given, Judgment, Met, NotTold, Of, Verdict};
use crate::publication::StoredIspan;
use crate::tree::read::{Asked, Reader, Refusal};
use crate::tree::state::order;
use crate::verify::word::{Place, Retired};

/// The most requests by which the links that one account wrote of one thing are found. Past
/// them the read has failed: what is behind could be a no.
const PAGES: usize = 64;

/// What keeps an accept from counting, whosever it is.
#[derive(Debug, Clone, PartialEq)]
pub enum Lacks {
    /// Its link does not read signed.
    Unsigned,
    /// No digest can be made of the seal, so none is known that it could name: why.
    NoDigest(NoDigest),
    /// No statement of what was read stands ahead of its words.
    NoStatement,
    /// The statement stands in a document of another account's.
    StatementOfAnother {
        /// The account; `None` where the address names none.
        under: Option<String>,
    },
    /// The publication that holds the statement does not read signed.
    StatementUnsigned,
    /// This build does not know something in the statement: what was met.
    StatementNotKnown(String),
    /// The statement names another seal.
    AnotherSeal(String),
    /// The statement gives another verdict than the link.
    AnotherVerdict(Verdict),
    /// The statement names another digest than that of what was read here.
    AnotherDigest(String),
}

/// How a judgment stands among those of its account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Now {
    /// Nothing corrects it.
    Holds,
    /// Each of these, which read signed, corrects it.
    Corrected(Vec<String>),
}

/// A judgment, with the word by which it reads.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    /// What it says. Its address is that of one which reads signed, where any does.
    pub judgment: Judgment,
    /// The link, and after it each other that says the same with the same ends.
    pub links: Vec<Thing>,
    /// How it stands.
    pub now: Now,
    /// What was judged of the statement that an accept opens with.
    pub statement: Vec<Thing>,
    /// Of an accept that holds, what it lacks: `Ok` where it says yes to what was read here.
    /// `None` of a no, of an asking and of what was corrected.
    pub accepts: Option<Result<(), Lacks>>,
}

/// What was met in an account's judgments of a seal.
#[derive(Debug, Clone, PartialEq)]
pub struct Said {
    /// The seal.
    pub seal: String,
    /// The judgments, in the order that they were given; or what this build does not know
    /// of them, as a clause.
    pub judged: Result<Vec<Judged>, String>,
}

impl Judged {
    /// Returns whether its link reads signed.
    pub fn is_signed(&self) -> bool {
        self.links.iter().any(Thing::holds)
    }

    /// Returns whether the key that signed it was retired since.
    pub fn retired(&self) -> Retired {
        let of = |thing: &Thing| match &thing.reads {
            super::thing::Reads::Signed { retired, .. } if thing.holds() => Some(*retired),
            _ => None,
        };
        let all: Vec<Retired> = self.links.iter().filter_map(of).collect();
        all.iter().find(|retired| **retired == Retired::No).or(all.first()).copied().unwrap_or(Retired::NotKnown)
    }
}

impl Said {
    /// Returns the no, or else the asking, that holds: it keeps the change out.
    pub fn against(&self) -> Option<&Judged> {
        let holding = |verdict| self.judged.iter().flatten().find(move |one| one.now == Now::Holds && one.judgment.verdict == verdict);
        holding(Verdict::Declined).or_else(|| holding(Verdict::Asked))
    }

    /// Returns the yes that counts: that of this account where nothing of it is against the
    /// change, and all of it is known.
    pub fn yes(&self) -> Option<&Judged> {
        if self.against().is_some() {
            return None;
        }
        self.judged.iter().flatten().find(|one| one.accepts == Some(Ok(())))
    }
}

/// Some judgments that are one.
#[derive(Debug, Clone)]
struct One {
    given: Given,
    links: Vec<(String, Thing, Option<u64>)>,
}

impl One {
    fn is_signed(&self) -> bool {
        self.links.iter().any(|(_, thing, _)| thing.holds())
    }

    /// Returns when it was given: when the first was that reads signed, where one does.
    fn at(&self) -> Option<u64> {
        let signed = self.is_signed();
        self.links.iter().filter(|(_, thing, _)| thing.holds() == signed).map(|(_, _, at)| *at).min().flatten()
    }

    fn corrects(&self, other: &One) -> bool {
        self.is_signed() && self.at() >= other.at() && self.given.says.link != other.given.says.link && self.given.says.corrects.iter().any(|link| other.links.iter().any(|(own, ..)| own == link))
    }
}

/// Makes one of each that have one kind and the same ends.
fn as_one(met: Vec<(Given, Thing)>) -> Vec<One> {
    let mut all: Vec<One> = Vec::new();
    for (given, thing) in met {
        let link = (given.says.link.clone(), thing, given.says.at);
        match all.iter_mut().find(|one| one.given.says.verdict == given.says.verdict && one.given.ends == given.ends) {
            Some(one) => one.links.push(link),
            None => all.push(One { given, links: vec![link] }),
        }
    }
    for one in &mut all {
        one.links.sort_by(|(a, one, at), (b, other, when)| other.holds().cmp(&one.holds()).then_with(|| at.cmp(when)).then_with(|| order(a, b)));
        one.given.says.link.clone_from(&one.links[0].0);
        one.given.says.at = one.at();
    }
    all.sort_by(|a, b| a.at().cmp(&b.at()).then_with(|| order(&a.given.says.link, &b.given.says.link)));
    all
}

/// Tells of each of `met`, the judgments of one account on one seal, which of the others, or
/// of `elsewhere`, those of later seals, correct it.
fn corrected(met: Vec<(Given, Thing)>, elsewhere: Vec<(Given, Thing)>) -> Result<Vec<(One, Vec<String>)>, NotTold> {
    let (met, elsewhere) = (as_one(met), as_one(elsewhere));
    let by: Vec<Vec<String>> = met.iter().map(|own| met.iter().chain(&elsewhere).filter(|other| other.corrects(own)).map(|other| other.given.says.link.clone()).collect()).collect();
    // What corrects one stands later than it, so one is left but where a commit wrote several
    // that name each other.
    if !met.is_empty() && by.iter().all(|by| !by.is_empty()) && elsewhere.iter().all(|other| !other.is_signed()) {
        return Err(NotTold::Unknown { link: met[0].given.says.link.clone(), met: Met::Ring });
    }
    Ok(met.into_iter().zip(by).collect())
}

impl Reading<'_> {
    /// Finds the links of `account`'s own that `asked` matches, by their addresses alone, so
    /// that no link of anybody else's is read, and returns each with its value.
    ///
    /// # Errors
    ///
    /// A read that failed, and one that does not come to its end.
    pub(super) fn own_links(&mut self, finds: &Reader<'_>, account: &str, asked: Asked<'_>) -> Result<Vec<(String, Option<crate::board::LinkValue>)>, Refusal> {
        let (mut own, mut from, mut is_whole) = (Vec::new(), account.to_string(), false);
        for _ in 0..PAGES {
            let (found, is_all) = finds.addresses(asked, Some(&from), 1)?;
            let before = own.len();
            own.extend(found.iter().take_while(|link| account_of(link).as_deref() == Some(account)).cloned());
            if is_all || own.len() - before < found.len() {
                is_whole = true;
                break;
            }
            let Some(last) = found.last() else { break };
            from.clone_from(last);
        }
        if !is_whole {
            return Err(Refusal::shape("window_ftt"));
        }
        let links = match self.acts.links_at(&own).map_err(Refusal::Halt)? {
            Ok(links) => links,
            Err(_) => vec![None; own.len()],
        };
        Ok(own.into_iter().zip(links).collect())
    }

    /// Reads the judgments of `of` that name `named`, each with its word. `seal_of` says by
    /// what it names which seal each is of, and passes over one that is of none asked for.
    fn judgments(&mut self, finds: &Reader<'_>, of: &Of<'_>, named: &str, seal_of: &dyn Fn(&crate::board::LinkValue) -> Option<String>) -> Result<Result<Vec<(Given, Thing)>, NotTold>, Refusal> {
        let (mut published, mut met) = (BTreeMap::new(), Vec::new());
        for (link, value) in self.own_links(finds, of.account, Asked { to: Some(named), ty: &[T_JUDGMENT], ..Asked::default() })? {
            let Some(value) = value else { return Ok(Err(NotTold::Unknown { link, met: Met::NotServed })) };
            let Some(seal) = seal_of(&value) else { continue };
            match judged::judgment(finds, &mut published, of, &link, &value, &seal) {
                Ok(None) => {}
                Ok(Some(given)) => {
                    let (thing, _) = self.link_of(Side::Word, What::Judgment, &link, of.account).map_err(Refusal::Halt)?;
                    met.push((given, thing));
                }
                Err(NotTold::Refused(refusal)) => return Err(refusal),
                Err(unknown) => return Ok(Err(unknown)),
            }
        }
        Ok(Ok(met))
    }

    /// Reads what an account said of a seal, `digest` that of what was read of it.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub(super) fn said(&mut self, finds: &Reader<'_>, of: &Of<'_>, digest: &Result<String, NoDigest>) -> Result<Said, Refusal> {
        let told = |judged| Ok(Said { seal: of.seal.to_string(), judged });
        let own = |value: &crate::board::LinkValue| judged::names(value, of.seal).then(|| of.seal.to_string());
        let met = match self.judgments(finds, of, of.seal, &own)? {
            Ok(met) => met,
            Err(unknown) => return told(Err(unknown.to_string())),
        };
        let mut elsewhere: Vec<(Given, Thing)> = Vec::new();
        if of.is_the_person {
            // Their no holds over later seals, and is corrected by their word on one.
            let later = |value: &crate::board::LinkValue| value.to.iter().find(|span| span.is_unit() && is_a_later_seal(&span.start, of.seal)).filter(|_| !judged::names(value, of.seal)).map(|span| span.start.clone());
            for declined in met.iter().filter(|(given, _)| given.says.verdict == Verdict::Declined).map(|(given, _)| given.says.link.clone()).collect::<Vec<_>>() {
                match self.judgments(finds, of, &declined, &later)? {
                    Ok(more) => elsewhere.extend(more),
                    Err(unknown) => return told(Err(unknown.to_string())),
                }
            }
            elsewhere.dedup_by(|(one, _), (other, _)| one.says.link == other.says.link);
        }
        let all = match corrected(met, elsewhere) {
            Ok(all) => all,
            Err(unknown) => return told(Err(unknown.to_string())),
        };
        let mut judged = Vec::with_capacity(all.len());
        for (one, by) in all {
            let (mut statement, mut accepts) = (Vec::new(), None);
            if one.given.says.verdict == Verdict::Accepted && by.is_empty() {
                accepts = Some(match (one.is_signed(), digest) {
                    (false, _) => Err(Lacks::Unsigned),
                    (true, Err(no)) => Err(Lacks::NoDigest(no.clone())),
                    (true, Ok(digest)) => self.says_so(&one.given.says, of, digest, &mut statement)?,
                });
            }
            let links = one.links.into_iter().map(|(_, thing, _)| thing).collect();
            judged.push(Judged { judgment: one.given.says, links, now: if by.is_empty() { Now::Holds } else { Now::Corrected(by) }, statement, accepts });
        }
        told(Ok(judged))
    }

    /// Holds the accept `judgment` to the statement that its words open with: that stands at
    /// the first place of the version in which those words first went out
    /// (CHANGE-SETS-1478).
    fn says_so(&mut self, judgment: &Judgment, of: &Of<'_>, digest: &str, things: &mut Vec<Thing>) -> Result<Result<(), Lacks>, Refusal> {
        let Some(first) = judgment.why.first().map(|span| StoredIspan { width: 1, ..span.clone() }) else { return Ok(Err(Lacks::NoStatement)) };
        let under = first.document().and_then(|document| account_of(&document));
        if under.as_deref() != Some(of.account) {
            return Ok(Err(Lacks::StatementOfAnother { under }));
        }
        let sought = Sought { side: Side::Word, what: What::Statement, before: What::BeforeTheStatement, of: Some(of.account) };
        let out = self.first_out(sought, &first).map_err(Refusal::Halt)?;
        let holds = out.things.iter().all(Thing::holds);
        things.extend(out.things);
        let (true, Some(version)) = (holds, out.by.first()) else { return Ok(Err(Lacks::StatementUnsigned)) };
        let word = self.covers(version).map_err(Refusal::Halt)?;
        let value = word.as_deref().and_then(|word| covered(word, version)).and_then(|covers| match covers.places.first() {
            Some(Place::Words { at: 1, values, .. }) => values.first(),
            _ => None,
        });
        Ok(match value.and_then(|value| Says::of(value)) {
            None => Err(Lacks::NoStatement),
            Some(Err(met)) => Err(Lacks::StatementNotKnown(met)),
            Some(Ok(says)) if says.of != of.seal => Err(Lacks::AnotherSeal(says.of)),
            Some(Ok(says)) if says.verdict != judgment.verdict => Err(Lacks::AnotherVerdict(says.verdict)),
            Some(Ok(says)) if says.read != digest => Err(Lacks::AnotherDigest(says.read)),
            Some(Ok(_)) => Ok(()),
        })
    }
}

impl fmt::Display for Lacks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Lacks::Unsigned => f.write_str("its link does not read signed"),
            Lacks::NoDigest(why) => write!(f, "no digest can be made of the seal, so no yes to it counts: {why}"),
            Lacks::NoStatement => f.write_str("it does not say what was read"),
            Lacks::StatementOfAnother { under: Some(under) } => write!(f, "what it says was read stands in a document of {under}"),
            Lacks::StatementOfAnother { under: None } => f.write_str("what it says was read stands in nobody's document"),
            Lacks::StatementUnsigned => f.write_str("what it says was read does not read signed"),
            Lacks::StatementNotKnown(met) => write!(f, "what it says was read is not known to this build: {met}"),
            Lacks::AnotherSeal(seal) => write!(f, "what it says was read is another seal, {}", crate::sheet::shown(seal.as_bytes())),
            Lacks::AnotherVerdict(_) => f.write_str("what it says was read gives another verdict than it does"),
            Lacks::AnotherDigest(_) => f.write_str("it was given to something else than was read here: the two digests differ"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board::LinkSpan;
    use crate::change::rests::thing::Reads;
    use crate::verify::word::WhatWasThere;
    use Verdict::{Accepted, Asked, Declined};

    fn link(n: u64) -> String {
        format!("1.0.3.0.64.0.2.{n}")
    }

    /// The `n`th judgment of the account, given at `at`, whose words are the `why`th and which
    /// corrects `corrects`; signed or not.
    fn given(n: u64, at: u64, verdict: Verdict, why: u64, corrects: &[u64], signed: bool) -> (Given, Thing) {
        let corrects: Vec<String> = corrects.iter().map(|n| link(*n)).collect();
        let end = |start: &str| LinkSpan { start: start.to_string(), width: "0.1".to_string() };
        let to = corrects.iter().map(|link| end(link)).collect();
        let says = Judgment { link: link(n), verdict, why: Vec::new(), corrects, at: Some(at) };
        let reads = if signed {
            let beside = crate::verify::word::Beside { at_this_address: crate::verify::word::AtThisAddress::NotSigned, quoted: None, kept: None, before: crate::verify::word::Before::None, begins: crate::verify::word::Begins::NoNewWords, words_left_unread: false };
            let key = skep_identity::Fingerprint::of(&skep_signature::HybridSigner::from_seed(skep_signature::TAG_MLDSA65_ED25519, &[4; 32]).unwrap().public_key().clone());
            Reads::Signed { account: "1.0.3".to_string(), key, retired: Retired::No, beside: Box::new(beside) }
        } else {
            Reads::Unsigned(WhatWasThere::Nothing)
        };
        (Given { says, ends: [vec![end(&format!("1.0.3.0.80.0.1.{why}"))], to] }, Thing { side: Side::Word, what: What::Judgment, address: link(n), act: None, of: "1.0.3".to_string(), reads, amiss: None })
    }

    /// The links of those that nothing corrects, in every order in which a board can give
    /// them.
    fn holds(met: &[(Given, Thing)], elsewhere: &[(Given, Thing)]) -> Vec<String> {
        let told = |met: Vec<(Given, Thing)>| corrected(met, elsewhere.to_vec()).unwrap().into_iter().filter(|(_, by)| by.is_empty()).map(|(one, _)| one.given.says.link).collect::<Vec<_>>();
        let own = told(met.to_vec());
        assert_eq!(told(met.iter().rev().cloned().collect()), own, "in the other order");
        own
    }

    /// What nobody signed corrects nothing: no no, no asking and no yes.
    #[test]
    fn only_what_reads_signed_corrects_anything() {
        for verdict in [Declined, Asked, Accepted] {
            let first = given(1, 10, verdict, 1, &[], true);
            assert_eq!(holds(&[first.clone(), given(2, 20, Accepted, 2, &[1], false)], &[]), [link(1), link(2)], "{verdict:?}");
            assert_eq!(holds(&[first.clone(), given(2, 20, Accepted, 2, &[1], true)], &[]), [link(2)], "{verdict:?}");
            assert_eq!(holds(std::slice::from_ref(&first), &[given(3, 30, Accepted, 3, &[1], false)]), [link(1)]);
            assert_eq!(holds(&[first], &[given(3, 30, Accepted, 3, &[1], true)]), [""; 0]);
            // One that nobody signed is corrected as any other.
            assert_eq!(holds(&[given(1, 10, verdict, 1, &[], false), given(2, 20, Accepted, 2, &[1], true)], &[]), [link(2)]);
        }
    }

    /// A copy that nobody signed changes nothing, wherever it stands.
    #[test]
    fn an_unsigned_copy_changes_nothing() {
        let (no, yes) = (given(1, 10, Declined, 1, &[], true), given(3, 30, Accepted, 2, &[1], true));
        for copy_at in [5, 40] {
            // Of the yes: it goes on correcting the no, and is itself what is told.
            let copy = given(9, copy_at, Accepted, 2, &[1], false);
            assert_eq!(holds(&[no.clone(), yes.clone(), copy], &[]), [link(3)], "at {copy_at}");
            // Of the no that was corrected: it is corrected with it.
            let copy = given(9, copy_at, Declined, 1, &[], false);
            assert_eq!(holds(&[no.clone(), yes.clone(), copy.clone()], &[]), [link(3)], "at {copy_at}");
            // Of a no that holds: that holds.
            assert_eq!(holds(&[no.clone(), copy, given(3, 30, Accepted, 2, &[], true)], &[]), [link(1), link(3)], "at {copy_at}");
        }
        // What corrects the copy by its own address corrects what it copies, if it came later.
        let copy = given(9, 5, Accepted, 2, &[], false);
        let own = given(2, 20, Accepted, 2, &[], true);
        assert_eq!(holds(&[copy.clone(), own.clone(), given(3, 30, Declined, 3, &[9], true)], &[]), [link(3)]);
        assert_eq!(holds(&[copy, own, given(3, 10, Declined, 3, &[9], true)], &[]), [link(3), link(2)], "one that was given before it corrects it not");
    }

    /// Of several that correct one another in one commit none holds, and that is said.
    #[test]
    fn a_ring_is_told() {
        let ring = corrected(vec![given(1, 10, Accepted, 1, &[2], true), given(2, 10, Declined, 2, &[1], true)], Vec::new());
        assert_eq!(ring.map(|_| ()), Err(NotTold::Unknown { link: link(1), met: Met::Ring }));
        // Where nobody signed one of them, that one corrects nothing.
        assert_eq!(holds(&[given(1, 10, Accepted, 1, &[2], false), given(2, 10, Declined, 2, &[1], true)], &[]), [link(2)]);
    }
}
