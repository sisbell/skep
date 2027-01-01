//! How the record of a project's judges came into a state, held to its signatures
//! (CHANGE-SETS-1206, CHANGE-SETS-1435).
//!
//! The record names somebody only where the last landing that changed it put in what the
//! person whose project it is had said yes to. So the states are walked from the one that is
//! asked about back to that landing, each by what it says itself that it replaces and by
//! which act ([`line`](super::line)); and of that landing these are held:
//!
//! - the link from its record to what was sealed, and that seal. Of a landing in one commit
//!   the links are those that its signature covers, and no other; and the seal is the one that
//!   was read then, by the digest in the landing's record (`verify::line`, CHANGE-SETS-1501);
//! - the person's yes to that, with the digest of what is read of it here, as it stood when
//!   the change landed and as it stands since;
//! - that the seal holds the record at its path, byte for byte as the landing put it in;
//! - and the words of the record as they stand, which have to be the same.
//!
//! What of it does not read signed, or is otherwise, leaves the record naming nobody, and
//! [`Brought`] says which, told apart from what could not be determined.
//!
//! **A landing that changed the record with no yes that anybody can see** is passed over, as
//! an act that asks nobody is. But one of whose yes anything was served that does not hold
//! ends the walk: else a judge whom it took out would count again by a yes that was spoiled.

use super::ground::{At, Entry, Ground};
use super::line::{Kind, Made};
use super::page::NoDigest;
use super::reading::{covered, Reading, Sought};
use super::said::{Judged, Said};
use super::thing::{Amiss, Side, Thing, What};
use crate::address::account_of;
use crate::board::frames::T_SEALED_FOR;
use crate::change::judged::{is_a_link, Holding, Of, Signed, Verdict};
use crate::change::judges::PATH;
use crate::change::whose::{Brought, Otherwise, MAX_BYTES};
use crate::publication::StoredIspan;
use crate::tree::read::{Asked, Reader, Refusal};
use crate::verify::line::{NotCompared, Seal};
use crate::verify::word::{Met, NotDeterminable, Place};

/// Whose project it is, for a look at its record.
#[derive(Debug, Clone, Copy)]
pub(in crate::change) struct Theirs<'t> {
    pub(in crate::change) tree: &'t str,
    pub(in crate::change) owner: &'t str,
    pub(in crate::change) person: &'t str,
    /// When the state that is asked about was followed by another, where it was: what the
    /// person said of their yes since is no matter to it.
    pub(in crate::change) until: Option<u64>,
}

/// How the record came into a state, and its bytes, where each word of them reads signed.
pub(in crate::change) struct Came {
    pub(in crate::change) brought: Brought,
    pub(in crate::change) bytes: Option<Vec<u8>>,
}

/// What a landing that changed the record came to.
enum Landing {
    Landed { seal: String, yes: Box<Holding> },
    /// Nobody can see that it went by the person's yes, and nothing speaks of one.
    Without,
    /// It names nobody.
    Ends(Brought),
}

/// The seal that a landing names, and why it could not be held to the digest in the landing's
/// record, where that gives one and the seal none.
type SealedFor = (String, Option<String>);

fn two(count: usize) -> String {
    format!("its record names {count} versions as what was sealed for it")
}

/// Returns the first of `things` that does not hold, as a clause, and whether what is wrong
/// with it is only that it could not be determined.
fn first_amiss(things: &[Thing]) -> Option<(String, bool)> {
    let first = things.iter().find(|thing| !thing.holds() && !thing.is_open()).or_else(|| things.iter().find(|thing| !thing.holds()))?;
    Some((first.to_string(), first.is_open()))
}

/// Returns that nobody is named, for what of `things` does not hold at the state `snapshot`.
pub(super) fn ends(snapshot: &str, things: &[Thing]) -> Brought {
    match first_amiss(things) {
        Some((what, false)) => Brought::Otherwise { snapshot: snapshot.to_string(), what: Otherwise::NotSigned(what) },
        Some((why, true)) => Brought::Unknown { snapshot: snapshot.to_string(), why },
        None => Brought::Unknown { snapshot: snapshot.to_string(), why: "what gives the record its place was not read".to_string() },
    }
}

/// Returns the yes of `said` as a holding, where one counts.
fn holding(said: &Said) -> Option<Holding> {
    let yes = said.yes()?;
    let all = || said.judged.iter().flatten();
    Some(Holding {
        judgment: yes.judgment.clone(),
        beside: all().filter(|one| one.now == super::said::Now::Holds && one.judgment != yes.judgment).map(|one| one.judgment.clone()).collect(),
        corrected: all().filter(|one| one.now != super::said::Now::Holds).map(|one| one.judgment.clone()).collect(),
        signed: Signed::Signed { retired: yes.retired() },
    })
}

impl Reading<'_> {
    /// Tells how the record that stands at `entry` of `ground` came there.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub(in crate::change) fn came(&mut self, finds: &mut Reader<'_>, ground: &Ground, entry: &Entry, theirs: &Theirs<'_>, things: &mut Vec<Thing>) -> Result<Came, Refusal> {
        let from = things.len();
        let bytes = match &entry.version {
            Some(version) => self.text_of(version, theirs.owner, things)?,
            None => None,
        };
        let is_held = things[from..].iter().all(Thing::holds);
        let of_its_words = things[from..].to_vec();
        let brought = self.brought(finds, ground, entry, theirs, things)?;
        let none = |brought| Ok(Came { brought, bytes: None });
        let (Brought::Landed { snapshot, .. }, seal_holds) = (&brought, is_held) else { return Ok(Came { brought, bytes: bytes.filter(|_| is_held) }) };
        // What a landing put in stands as it did only where its own words read signed too.
        let (true, Some(bytes)) = (seal_holds, bytes) else { return none(ends(&ground.snapshot, &of_its_words)) };
        let landed = snapshot.clone();
        let from = things.len();
        let Some(put_in) = self.record_in(finds, &landed, theirs, things)? else { return none(ends(&landed, &things[from..])) };
        if put_in != bytes {
            return none(Brought::Replaced { landed });
        }
        Ok(Came { brought, bytes: Some(bytes) })
    }

    /// Walks back to the landing that brought the record.
    fn brought(&mut self, finds: &mut Reader<'_>, ground: &Ground, entry: &Entry, theirs: &Theirs<'_>, things: &mut Vec<Thing>) -> Result<Brought, Refusal> {
        let (mut without_yes, mut at, mut here) = (None, ground.snapshot.clone(), Some(Some(entry.clone())));
        loop {
            let (made, read) = self.made(&at, theirs.owner).map_err(Refusal::Halt)?;
            let amiss = made.is_none().then(|| ends(&at, &read));
            things.extend(read);
            let Some(made) = made else { return Ok(amiss.expect("it was not read")) };
            let before = made.replaces.clone();
            let kind = made.kind();
            if matches!(kind, Kind::AsksNobody { .. }) {
                here = None;
            } else {
                // Whether it changed the record is told by what the two states name.
                let from = things.len();
                let now = match here.take() {
                    Some(known) => known,
                    None => match self.record_at(finds, &at, theirs, things)? {
                        Some(now) => now,
                        None => return Ok(ends(&at, &things[from..])),
                    },
                };
                let then = match &before {
                    Some(before) => {
                        let from = things.len();
                        match self.record_at(finds, before, theirs, things)? {
                            Some(then) => then,
                            None => return Ok(ends(before, &things[from..])),
                        }
                    }
                    None => None,
                };
                let same = |one: &Option<Entry>, other: &Option<Entry>| match (one, other) {
                    (Some(one), Some(other)) => (&one.document, &one.version) == (&other.document, &other.version) && (one.document.is_some() || one.link == other.link),
                    (one, other) => one.is_none() && other.is_none(),
                };
                if !same(&now, &then) {
                    if let Kind::Unknown(why) = kind {
                        return Ok(Brought::Unknown { snapshot: at, why });
                    }
                    match self.landing(finds, &made, theirs, things)? {
                        Landing::Landed { seal, yes } => return Ok(Brought::Landed { snapshot: at, seal, yes }),
                        Landing::Ends(brought) => return Ok(brought),
                        Landing::Without => {
                            without_yes.get_or_insert(at.clone());
                        }
                    }
                }
                here = Some(then);
            }
            match before {
                // A snapshot stands below the one that replaces it, so this ends.
                Some(before) if crate::tree::state::order(&before, &at).is_lt() => at = before,
                Some(before) => return Ok(Brought::Unknown { snapshot: at, why: format!("it replaces {before}, which does not stand before it") }),
                None => return Ok(Brought::NotLanded { without_yes }),
            }
        }
    }

    /// Returns what stands at the record's path in the state at `snapshot`: `None` where that
    /// is not known.
    fn record_at(&mut self, finds: &mut Reader<'_>, snapshot: &str, theirs: &Theirs<'_>, things: &mut Vec<Thing>) -> Result<Option<Option<Entry>>, Refusal> {
        let ground = self.ground(finds, snapshot, theirs.owner)?;
        Ok(match self.entry(&ground, PATH, things)? {
            At::Stands(entry) => Some(Some(entry)),
            At::Nothing => Some(None),
            At::NotTold => None,
        })
    }

    /// Returns the bytes of the record in the state at `snapshot`, where each of their words
    /// reads signed.
    fn record_in(&mut self, finds: &mut Reader<'_>, snapshot: &str, theirs: &Theirs<'_>, things: &mut Vec<Thing>) -> Result<Option<Vec<u8>>, Refusal> {
        let Some(Some(Entry { version: Some(version), .. })) = self.record_at(finds, snapshot, theirs, things)? else { return Ok(None) };
        let from = things.len();
        let bytes = self.text_of(&version, theirs.owner, things)?;
        Ok(bytes.filter(|_| things[from..].iter().all(Thing::holds)))
    }

    /// Tells whether the landing that made `state`, which changed the record, went by the
    /// person's yes to a seal that holds the very record which it put in.
    fn landing(&mut self, finds: &mut Reader<'_>, state: &Made, theirs: &Theirs<'_>, things: &mut Vec<Thing>) -> Result<Landing, Refusal> {
        let unknown = |why: String| Ok(Landing::Ends(Brought::Unknown { snapshot: state.snapshot.clone(), why }));
        let otherwise = |what| Ok(Landing::Ends(Brought::Otherwise { snapshot: state.snapshot.clone(), what }));
        let (seal, not_compared) = match self.sealed_for(finds, state, theirs, things)? {
            Ok(sealed) => sealed,
            Err(landing) => return Ok(landing),
        };
        // What the person said costs less to read than the seal does, and decides first.
        let of = |before| Of { seal: &seal, account: theirs.person, is_the_person: true, before };
        let not_asked = Err(NoDigest::NotRead("it was not read yet".to_string()));
        let said = self.said(finds, &of(Some(state.at)), &not_asked)?;
        if said.judged.as_ref().is_ok_and(|judged| judged.iter().all(|one| one.judgment.verdict != Verdict::Accepted && (one.is_signed() || one.now != super::said::Now::Holds))) {
            return Ok(Landing::Without);
        }

        let maker = account_of(&seal).unwrap_or_default();
        let page = self.page(finds, &seal, &maker)?;
        let amiss = (!page.seal.holds()).then(|| ends(&state.snapshot, std::slice::from_ref(&page.seal)));
        things.push(page.seal.clone());
        if let Some(brought) = amiss {
            return Ok(Landing::Ends(brought));
        }
        let over = match &page.sealed {
            Ok(sealed) if sealed.project() == Some(theirs.tree) => sealed.says.state.clone(),
            Ok(_) => return otherwise(Otherwise::AnotherProjects { seal }),
            Err(no) => return otherwise(Otherwise::NoSeal { seal: seal.clone(), why: NoDigest::NoSeal(no.clone()).to_string() }),
        };
        let found = match finds.at_address(&over) {
            Ok(found) => found,
            Err(refusal) if refusal.is_of_the_read() => return Err(refusal),
            Err(refusal) => return unknown(format!("the state that the seal {seal} is over does not read: {refusal}")),
        };
        let (files, digest) = match self.laid(finds, &page, &found)? {
            Ok(laid) => laid,
            Err(no) => return otherwise(Otherwise::NoSeal { seal, why: no.to_string() }),
        };
        if let Some(why) = not_compared {
            return unknown(format!("whether the seal {seal} is the one that it landed from could not be determined: {why}"));
        }
        let mut yes = None;
        for before in [Some(state.at), theirs.until] {
            let said = self.said(finds, &of(before), &Ok(digest.clone()))?;
            let judged = match &said.judged {
                Ok(judged) => judged,
                Err(why) => return unknown(why.clone()),
            };
            things.extend(judged.iter().flat_map(|one| one.links.iter().chain(&one.statement)).cloned());
            yes = holding(&said);
            if yes.is_none() {
                return Ok(self.no_yes(state, &seal, judged));
            }
        }
        let Some(held) = files.iter().find(|file| file.path == PATH) else { return otherwise(Otherwise::NotInTheSeal { seal }) };
        let from = things.len();
        let Some(put_in) = self.record_in(finds, &state.snapshot, theirs, things)? else { return Ok(Landing::Ends(ends(&state.snapshot, &things[from..]))) };
        if put_in != held.after.bytes {
            return otherwise(Otherwise::OtherWords { seal });
        }
        Ok(yes.map_or(Landing::Without, |yes| Landing::Landed { seal, yes: Box::new(yes) }))
    }

    /// Returns the version that the landing which made `state` names as sealed for it; or what
    /// the look for it came to.
    fn sealed_for(&mut self, finds: &Reader<'_>, state: &Made, theirs: &Theirs<'_>, things: &mut Vec<Thing>) -> Result<Result<SealedFor, Landing>, Refusal> {
        let unknown = |why: String| Ok(Err(Landing::Ends(Brought::Unknown { snapshot: state.snapshot.clone(), why })));
        let Some(first) = state.record.as_ref().map(|first| format!("{}.{}", first.chain, first.first)) else { return Ok(Err(Landing::Without)) };
        if let Some(sealed) = &state.landed_from {
            return self.sealed_for_at_once(state, sealed, theirs);
        }
        let mut sealed = Vec::new();
        for (link, value) in self.own_links(finds, theirs.owner, Asked { from: Some(&first), ty: &[T_SEALED_FOR], ..Asked::default() })? {
            let Some(value) = value else { return unknown(format!("the board names the link {link} and does not serve it")) };
            if !value.typed_exactly(T_SEALED_FOR) || !value.from.iter().any(|span| span.start == first) {
                continue;
            }
            // Before its position is gone by: where the board moves it, its row fits it no more.
            let (thing, own) = self.link_of(Side::State, What::SealedFor, &link, theirs.owner).map_err(Refusal::Halt)?;
            let amiss = own.is_none().then(|| ends(&state.snapshot, std::slice::from_ref(&thing)));
            things.push(thing);
            if let Some(brought) = amiss {
                return Ok(Err(Landing::Ends(brought)));
            }
            // One that was written later was no part of the landing.
            if value.at.is_some_and(|at| at > state.at) {
                continue;
            }
            match value.to.as_slice() {
                [seal] if seal.is_unit() && !is_a_link(&seal.start) => sealed.push(seal.start.clone()),
                _ => return unknown(format!("the link {link} does not name one version that was sealed")),
            }
        }
        sealed.sort();
        sealed.dedup();
        match sealed.as_slice() {
            [] => Ok(Err(Landing::Without)),
            [seal] => Ok(Ok((seal.clone(), None))),
            several => unknown(two(several.len())),
        }
    }

    /// The same of a landing in one commit, whose signature covers the links to `sealed`. What
    /// it names is told by the one reader of landings, which holds the landing to the records
    /// behind it and the seal to the digest in its own.
    fn sealed_for_at_once(&mut self, state: &Made, sealed: &[String], theirs: &Theirs<'_>) -> Result<Result<SealedFor, Landing>, Refusal> {
        let ends = |brought| Ok(Err(Landing::Ends(brought)));
        let unknown = |why: String| ends(Brought::Unknown { snapshot: state.snapshot.clone(), why });
        let told = match self.acts.project(theirs.tree).and_then(|mut project| project.seal(Some(&state.snapshot))) {
            Ok(told) => told.answer,
            Err(refusal) if refusal.is_of_the_read() => return Err(refusal),
            Err(refusal) => return unknown(format!("which seal it landed from could not be determined: {refusal}")),
        };
        match told {
            Seal::TheSame { seal, .. } => Ok(Ok((seal, None))),
            Seal::Another { seal, .. } => ends(Brought::Otherwise { snapshot: state.snapshot.clone(), what: Otherwise::AnotherSeal { seal } }),
            // What is wrong with the seal is told by whoever reads it here.
            Seal::NotCompared { seal, why: NotCompared::NoDigest(why) } => Ok(Ok((seal, Some(why)))),
            Seal::NotCompared { why: NotCompared::Record(fault), .. } => unknown(format!("the statement of its record is not read ({fault:?}), so whether the seal is the one that it landed from could not be determined")),
            Seal::Two(several) => unknown(two(several.len())),
            // An act behind it, as an undo, says nothing of the record before its own. So no
            // record speaks of this landing, as none does of one of several acts, and its own
            // signature tells the seal.
            Seal::NotDeterminable(NotDeterminable { met: Met::BehindAnAct { .. }, .. }) => match sealed {
                [seal] => Ok(Ok((seal.clone(), None))),
                _ => unknown(two(sealed.len())),
            },
            Seal::NotDeterminable(limit) => unknown(format!("which seal it landed from could not be determined ({:?})", limit.met)),
            Seal::NoLanding => unknown("which seal it landed from could not be determined: the board serves no landing there now".to_string()),
        }
    }

    /// Tells why the person's judgments `judged` of a seal hold no yes.
    fn no_yes(&self, state: &Made, seal: &str, judged: &[Judged]) -> Landing {
        let holds = || judged.iter().filter(|one| one.now == super::said::Now::Holds);
        // A no of theirs that reads signed takes the yes back, or never was one.
        if holds().any(|one| one.judgment.verdict != Verdict::Accepted && one.is_signed()) || holds().next().is_none() {
            return Landing::Without;
        }
        let why = holds().find_map(|one| match &one.accepts {
            Some(Err(lacks)) => Some(format!("the yes {} does not count: {lacks}", one.judgment.link)),
            _ => None,
        });
        // One that nobody signed holds all the same, and so there is no yes.
        let against = holds().find(|one| one.judgment.verdict != Verdict::Accepted).map(|one| format!("the word {} is against it, and does not read signed", one.judgment.link));
        let things: Vec<Thing> = holds().flat_map(|one| one.links.iter().chain(&one.statement)).cloned().collect();
        let why = against.or(why).unwrap_or_default();
        Landing::Ends(match first_amiss(&things) {
            Some((open, true)) => Brought::Unknown { snapshot: state.snapshot.clone(), why: format!("{why}; {open}") },
            _ => Brought::Otherwise { snapshot: state.snapshot.clone(), what: Otherwise::NoYes { seal: seal.to_string(), why } },
        })
    }

    /// Reads the text of `version`, the owner's, by what its publication covers, with each
    /// word that it quotes by the publication in which that first went out. `None` where a
    /// part is not read, or is no text, or is longer than a record of the judges is.
    fn text_of(&mut self, version: &str, owner: &str, things: &mut Vec<Thing>) -> Result<Option<Vec<u8>>, Refusal> {
        let Some(places) = self.arranged(version, owner, things)? else { return Ok(None) };
        let (mut text, mut all) = (Vec::new(), true);
        let mut quoted: Option<StoredIspan> = None;
        let mut runs = Vec::new();
        for place in places {
            match (place, &mut quoted) {
                (Ok(word), held) => {
                    runs.extend(held.take().map(Err));
                    runs.push(Ok(word));
                }
                (Err((chain, number)), Some(run)) if run.chain == chain && run.reach() == number => run.width += 1,
                (Err((chain, number)), held) => runs.extend(held.replace(StoredIspan { chain, first: number, width: 1 }).map(Err)),
            }
        }
        runs.extend(quoted.map(Err));
        for run in runs {
            let words = match run {
                Ok(word) => Some(vec![word]),
                Err(span) => {
                    let sought = Sought { side: Side::State, what: What::JudgesWords, before: What::BeforeTheJudgesWords, of: None };
                    let out = self.first_out(sought, &span).map_err(Refusal::Halt)?;
                    things.extend(out.things);
                    out.words
                }
            };
            for word in words.into_iter().flatten() {
                match word[..] {
                    [byte] => text.push(byte),
                    _ => all = false,
                }
            }
        }
        Ok((all && things.last().is_some()).then_some(text))
    }

    /// Returns what stands at each place of `version`: a word, or the address of one that it
    /// quotes. A version that names what it replaced stands on the one that it was made from,
    /// which is read by its own signature.
    #[allow(clippy::type_complexity)]
    fn arranged(&mut self, version: &str, owner: &str, things: &mut Vec<Thing>) -> Result<Option<Vec<Result<Vec<u8>, (String, u64)>>>, Refusal> {
        // From the version that is a whole page on, each that was made over it.
        let (mut over, mut at) = (Vec::new(), version.to_string());
        loop {
            let (thing, word) = self.thing(Side::State, What::Judges, &at, owner, false).map_err(Refusal::Halt)?;
            // Whether it holds is asked of all that was judged, by whoever wants the text.
            things.push(thing);
            let Some(covers) = covered(&word, &at) else { return Ok(None) };
            let base = covers.base.filter(|_| covers.replaced.is_some()).map(|(base, _)| base.clone());
            over.push((at.clone(), word));
            match base {
                Some(base) if over.len() < 10_000 => at = base,
                Some(_) => return Ok(None),
                None => break,
            }
        }
        let mut all: Vec<Result<Vec<u8>, (String, u64)>> = Vec::new();
        for (version, word) in over.iter().rev() {
            let Some(covers) = covered(word, version) else { return Ok(None) };
            let mut filled = covers.places.iter().flat_map(|place| -> Vec<Result<Vec<u8>, (String, u64)>> {
                match place {
                    Place::Words { values, .. } => values.iter().cloned().map(Ok).collect(),
                    Place::Quoted { from, width, .. } => {
                        let (chain, first) = from.rsplit_once('.').unwrap_or((from, "0"));
                        let first: u64 = first.parse().unwrap_or(0);
                        (0..*width).map(|into| Err((chain.to_string(), first + into))).collect()
                    }
                }
            });
            match (covers.replaced, covers.base) {
                (Some(stretches), Some((_, extent))) => {
                    let base = all.split_off(0);
                    let (mut next, extent) = (0usize, *extent as usize);
                    for (start, width, placed) in stretches {
                        let start = *start as usize - 1;
                        let Some(stays) = base.get(next..start.min(extent)) else { return Ok(None) };
                        all.extend_from_slice(stays);
                        all.extend(filled.by_ref().take(*placed as usize));
                        next = start + *width as usize;
                    }
                    all.extend_from_slice(base.get(next..extent).unwrap_or(&[]));
                }
                _ => all = filled.collect(),
            }
            if all.len() as u64 > MAX_BYTES {
                if let Some(last) = things.last_mut() {
                    last.amiss = Some(Amiss::Another(format!("it is longer than {MAX_BYTES} bytes, the most that is read of a record of the judges")));
                }
                return Ok(None);
            }
        }
        Ok(Some(all))
    }
}
