//! One reading of a board, by which each thing that an answer rests on is judged.
//!
//! [`Reading`] holds the reader of signatures for one answer. Each act is asked for and
//! judged once, however many things rest on it, and what is gone by is what that one reading
//! verified (SIGNED-OPS-1820). An act is a publication, a link that was written alone, or a
//! landing in one commit, whose one signature covers many versions and links: [`covered`] and
//! [`link`] give what it covers of one of them.
//!
//! **Where words first went out** ([`Reading::first_out`], CHANGE-SETS-1289). An address says
//! in which document a word was written, and not in which version. So the versions of that
//! document are read in their time, each judged with every version before it
//! (SIGNED-OPS-1839), until each word that is asked about was new in one of them. Nothing
//! made later is read.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use super::thing::{Amiss, Reads, Side, Thing, What};
use crate::address::{account_of, document_of};
use crate::board::answered::Answered;
use crate::board::{Board, LinkValue, Token};
use crate::halt::Halt;
use crate::publication::StoredIspan;
use crate::verify::reader::{Heard, Reader, Told, Versions};
use crate::verify::word::{Before, Covers, FirstWentOut, Landing, LinkRead, NotDeterminable, Place, Publication, Word};

/// One reading, for one answer.
pub(in crate::change) struct Reading<'b> {
    /// The reader of signatures.
    pub(super) acts: Reader<'b>,
    documents: HashMap<String, Document>,
    /// What each snapshot that was read says of the act that made it.
    pub(super) made: HashMap<String, super::line::Read>,
    /// Each link that was judged among very many ([`Reading::judges_each`]), with what its
    /// signature covers of it.
    judged: HashMap<String, (Thing, Option<LinkRead>)>,
    /// Each state of which every name was judged, by its snapshot.
    pub(super) wholes: HashMap<String, Rc<super::ground::Whole>>,
}

/// The versions of a document, as far as they were judged.
struct Document {
    versions: Versions,
    heard: Vec<Heard>,
    /// The words that each version which reads signed first brought in, by the number of
    /// their first: the version, and its place among what its signature covers.
    new: BTreeMap<u64, (usize, usize)>,
}

/// Where some words first went out.
#[derive(Debug, Default)]
pub(in crate::change) struct Out {
    /// The words, one a place, where each was read by a signature.
    pub(super) words: Option<Vec<Vec<u8>>>,
    /// What was judged: each publication that brought some of them in, and each version
    /// before those.
    pub(super) things: Vec<Thing>,
    /// The versions that brought some of them in, whose signature says so.
    pub(super) by: Vec<String>,
}

/// As what words are looked for: on which side, what the publication of them is, and what a
/// version before it is; and the account whose both have to be, where it is not the one that
/// their address stands under.
#[derive(Debug, Clone, Copy)]
pub(super) struct Sought<'s> {
    pub(super) side: Side,
    pub(super) what: What,
    pub(super) before: What,
    pub(super) of: Option<&'s str>,
}

/// A version by what the signature of the act covers that made it: a publication's, or a
/// landing's, which makes many.
#[derive(Debug, Clone, Copy)]
pub(super) struct Covered<'w> {
    /// The version that it was made over, and how many places of it that had.
    pub(super) base: Option<&'w (String, u64)>,
    /// Which places of the base it replaced; `None` where it is a whole page.
    pub(super) replaced: Option<&'w [(u64, u64, u64)]>,
    /// What it put there.
    pub(super) places: &'w [Place],
}

/// Returns the publication that `word` covers, where it reads signed.
pub(super) fn publication(word: &Word) -> Option<&Publication> {
    match word {
        Word::Signed(signed) => match &signed.covers {
            Covers::Publication(publication) => Some(publication),
            _ => None,
        },
        _ => None,
    }
}

/// Returns the landing that `word` covers, where it reads signed.
pub(super) fn landing(word: &Word) -> Option<&Landing> {
    match word {
        Word::Signed(signed) => match &signed.covers {
            Covers::Landing { landing, .. } => Some(landing),
            _ => None,
        },
        _ => None,
    }
}

/// Returns what the signature of the act that made `version` covers of it, where `word`, that
/// act's, reads signed.
pub(super) fn covered<'w>(word: &'w Word, version: &str) -> Option<Covered<'w>> {
    if let Some(landing) = landing(word) {
        let own = landing.versions.iter().find(|one| one.version == version)?;
        return Some(Covered { base: own.base.as_ref(), replaced: own.replaced.as_deref(), places: &own.places });
    }
    let own = publication(word).filter(|own| own.version == version)?;
    Some(Covered { base: own.base.as_ref(), replaced: own.replaced.as_deref(), places: &own.places })
}

/// Returns the link at `address` as the signature of its act covers it.
pub(super) fn link<'w>(word: &'w Word, address: &str) -> Option<&'w LinkRead> {
    let Word::Signed(signed) = word else { return None };
    match &signed.covers {
        Covers::Publication(publication) => publication.links.iter().find(|link| link.address == address),
        Covers::Link(link) => (link.address == address).then_some(link),
        Covers::Landing { landing, .. } => landing.links.iter().find(|link| link.address == address),
    }
}

/// Returns a link that was verified in the form in which one is read.
pub(super) fn as_read(link: &LinkRead) -> LinkValue {
    LinkValue { from: link.from.clone(), to: link.to.clone(), ty: link.ty.clone(), at: None, time: None, retracted_at: None }
}

/// Returns a stretch of `count` addresses of `span` from `into` on.
pub(super) fn part_of(span: &StoredIspan, into: u64, count: u64) -> StoredIspan {
    StoredIspan { chain: span.chain.clone(), first: span.first + into, width: count }
}

impl<'b> Reading<'b> {
    /// Returns a reading over `board`, which asks for nothing that `answered` holds.
    pub(in crate::change) fn new(board: &'b Board, token: Option<&'b Token>, answered: Rc<Answered>) -> Reading<'b> {
        Reading { acts: Reader::new(board, token).in_one_reading(answered), documents: HashMap::new(), made: HashMap::new(), judged: HashMap::new(), wholes: HashMap::new() }
    }

    /// Judges the act at `address`, which has to be the account `of`'s.
    pub(super) fn thing(&mut self, side: Side, what: What, address: &str, of: &str, every: bool) -> Result<(Thing, Rc<Word>), Halt> {
        let heard = self.acts.hears(address, every)?;
        Ok((told(side, what, address, of, &heard), heard.word))
    }

    /// Returns a thing of which no act was judged, since this kept it from being read.
    pub(super) fn limited(side: Side, what: What, address: &str, of: &str, limit: NotDeterminable) -> Thing {
        Thing { side, what, address: address.to_string(), act: None, of: of.to_string(), reads: Reads::NotDeterminable(limit), amiss: None }
    }

    /// Returns the link at `address` by what its signature covers, where it holds.
    pub(super) fn link_of(&mut self, side: Side, what: What, address: &str, of: &str) -> Result<(Thing, Option<LinkRead>), Halt> {
        if let Some((thing, link)) = self.judged.get(address).filter(|(thing, _)| thing.of == of) {
            return Ok((Thing { side, what, ..thing.clone() }, link.clone()));
        }
        let heard = self.acts.hears(address, false)?;
        Ok(link_told(side, what, address, of, &heard))
    }

    /// Judges each of `links`, which are the account `of`'s, in lists, for [`Reading::link_of`]
    /// to give: of each act no more is kept than that.
    pub(super) fn judges_each(&mut self, links: &[String], of: &str) -> Result<(), Halt> {
        let left: Vec<String> = links.iter().filter(|link| !self.judged.contains_key(*link)).cloned().collect();
        let Reading { acts, judged, .. } = self;
        acts.hears_each(&left, |address, heard| drop(judged.insert(address.to_string(), link_told(Side::State, What::Name, address, of, &heard))))
    }

    /// Returns the versions of `document` in their time, without judging them.
    fn document(&mut self, document: &str) -> Result<Told<&mut Document>, Halt> {
        if !self.documents.contains_key(document) {
            let versions = match self.acts.versions_of(document)? {
                Ok(versions) => versions,
                Err(limit) => return Ok(Err(limit)),
            };
            self.documents.insert(document.to_string(), Document { versions, heard: Vec::new(), new: BTreeMap::new() });
        }
        Ok(Ok(self.documents.get_mut(document).expect("it was put there")))
    }

    /// Judges each version of the page of `seal` that was made before it.
    pub(super) fn versions_before(&mut self, seal: &str, of: &str) -> Result<Vec<Thing>, Halt> {
        let Some(edition) = document_of(seal) else { return Ok(Vec::new()) };
        let versions = match self.document(&edition)? {
            Ok(document) => document.versions.clone(),
            Err(limit) => return Ok(vec![Self::limited(Side::Change, What::EarlierSeal, &edition, of, limit)]),
        };
        let own = versions.iter().find(|(version, _)| version == seal).and_then(|(_, at)| *at);
        let mut things: Vec<Thing> = Vec::new();
        for (version, at) in versions.iter().filter(|(version, _)| version != seal) {
            // One whose place in time is not known may have stood before.
            if own.zip(*at).is_none_or(|(own, at)| at < own) {
                let mut thing = self.thing(Side::Change, What::EarlierSeal, version, of, true)?.0;
                looked_before(&mut thing, things.iter().all(Thing::holds));
                things.push(thing);
            }
        }
        Ok(things)
    }

    /// Finds where the words at `span` first went out, and judges each publication that
    /// brought some of them in, with every version of that document before it.
    pub(super) fn first_out(&mut self, sought: Sought<'_>, span: &StoredIspan) -> Result<Out, Halt> {
        let Sought { side, what, before, of } = sought;
        let start = format!("{}.{}", span.chain, span.first);
        let (document, under) = (span.document().unwrap_or_default(), account_of(&start).unwrap_or_default());
        let of = of.unwrap_or(&under).to_string();
        let versions = match self.document(&document)? {
            Ok(found) => found.versions.clone(),
            Err(limit) => return Ok(Out { things: vec![Self::limited(side, what, &start, &of, limit)], ..Out::default() }),
        };
        // A document numbers the words that its versions bring in under its own address. Under
        // any other none was ever brought in, whatever number it has.
        let is_one = span.chain == format!("{document}.0.1");
        let mut lacks = vec![(span.first, span.reach())];
        let (mut things, mut by, mut all_hold): (Vec<Thing>, Vec<String>, bool) = (Vec::new(), Vec::new(), true);
        for (index, (version, _)) in versions.iter().enumerate() {
            if lacks.is_empty() || !is_one {
                break;
            }
            self.judges(&document, index, version)?;
            let held = &self.documents[&document];
            let heard = &held.heard[index];
            let mut thing = told(side, before, version, &of, heard);
            looked_before(&mut thing, all_hold);
            let brought: Vec<(u64, u64)> = match covered(&heard.word, version) {
                Some(covers) => new_in(covers.places).map(|(first, values, _)| (first, first + values.len() as u64)).collect(),
                // Nobody's signature says what it brought in, so its page does.
                None => match self.acts.addresses_of(version, None)? {
                    Ok(page) => page.iter().filter(|run| run.chain == span.chain).map(|run| (run.first, run.reach())).collect(),
                    Err(_) => Vec::new(),
                },
            };
            let left = less(&lacks, &brought);
            if left != lacks {
                thing.what = what;
                if thing.reads.is_signed() {
                    by.push(version.clone());
                }
                lacks = left;
            }
            all_hold &= thing.holds();
            things.push(thing);
        }
        if let Some((first, _)) = lacks.first() {
            let at = format!("{}.{first}", span.chain);
            let mut thing = Self::limited(side, what, &at, &of, self.acts.nothing_at(&at));
            thing.amiss = (!under_its_owner(&at, &of)).then(|| Amiss::AnotherAccounts { under: account_of(&at) }).or(Some(Amiss::NowhereFirst { at }));
            things.push(thing);
            return Ok(Out { words: None, things, by });
        }
        Ok(Out { words: self.words_at(&document, span), things, by })
    }

    /// Judges the version number `index` of `document`, where that was not done yet: each
    /// before it was.
    fn judges(&mut self, document: &str, index: usize, version: &str) -> Result<(), Halt> {
        if self.documents[document].heard.len() > index {
            return Ok(());
        }
        let heard = self.acts.hears(version, true)?;
        let held = self.documents.get_mut(document).expect("it was read");
        if let Some(covers) = covered(&heard.word, version) {
            for (first, _, place) in new_in(covers.places) {
                held.new.entry(first).or_insert((index, place));
            }
        }
        held.heard.push(heard);
        Ok(())
    }

    /// Returns the words at `span`, each by the signature of the publication that first
    /// brought it in.
    fn words_at(&self, document: &str, span: &StoredIspan) -> Option<Vec<Vec<u8>>> {
        let held = self.documents.get(document)?;
        let (mut words, mut number) = (Vec::new(), span.first);
        while number < span.reach() {
            let (first, (index, place)) = held.new.range(..=number).next_back()?;
            let Place::Words { values, .. } = covered(&held.heard[*index].word, &held.versions[*index].0)?.places.get(*place)? else { return None };
            let into = (number - first) as usize;
            let count = values.len().checked_sub(into).filter(|left| *left > 0)?.min((span.reach() - number) as usize);
            words.extend_from_slice(&values[into..into + count]);
            number += count as u64;
        }
        Some(words)
    }

    /// Says beside the word of each of `things` that quotes words by which word the
    /// publications read in which those first went out, where this reading has judged them. Of
    /// a link that was judged among very many it is left open: its act was let go of.
    pub(super) fn tells_what_was_found(&mut self, things: &mut [Thing]) -> Result<(), Halt> {
        let mut told: HashMap<String, Option<bool>> = HashMap::new();
        for thing in things {
            if self.judged.contains_key(&thing.address) {
                continue;
            }
            let Reads::Signed { beside, .. } = &mut thing.reads else { continue };
            let Some(act) = thing.act.as_ref().filter(|_| beside.quoted == Some(FirstWentOut::NotLookedAt)) else { continue };
            // Of a version that a landing made that version's words, and of anything else the
            // whole act's.
            let word = self.acts.hears(&thing.address, false)?.word;
            let own = landing(&word).and_then(|_| covered(&word, &thing.address));
            let of = if own.is_some() { &thing.address } else { &act.address };
            if !told.contains_key(of) {
                let hold = match (own, landing(&word), publication(&word)) {
                    (Some(own), ..) => self.of_what_is_quoted(own.places),
                    (None, Some(landing), _) => self.of_what_is_quoted(landing.versions.iter().flat_map(|version| &version.places)),
                    (None, None, Some(covers)) => self.of_what_is_quoted(&covers.places),
                    (None, None, None) => None,
                };
                told.insert(of.clone(), hold);
            }
            if let Some(hold) = told[of] {
                beside.quoted = Some(if hold { FirstWentOut::Signed } else { FirstWentOut::NotAllSigned });
            }
        }
        Ok(())
    }

    /// Returns whether all that `places` quote first went out in acts that hold, as far as
    /// each was judged here; `None` where one was not.
    fn of_what_is_quoted<'p>(&self, places: impl IntoIterator<Item = &'p Place>) -> Option<bool> {
        let mut hold = true;
        for place in places {
            let Place::Quoted { from, width, .. } = place else { continue };
            let (chain, first) = from.rsplit_once('.')?;
            let span = StoredIspan { chain: chain.to_string(), first: first.parse().ok()?, width: *width };
            let (document, under) = (span.document()?, account_of(from)?);
            self.words_at(&document, &span)?;
            let held = &self.documents[&document];
            hold &= held.heard.iter().all(|heard| matches!(&*heard.word, Word::Signed(signed) if signed.account == under));
        }
        Some(hold)
    }

    /// Returns what the signature of `version` covers, where it was judged and reads signed.
    pub(super) fn covers(&mut self, version: &str) -> Result<Option<Rc<Word>>, Halt> {
        let heard = self.acts.hears(version, false)?;
        Ok(covered(&heard.word, version).is_some().then_some(heard.word))
    }
}

/// Returns the words that a version first brought in, each row by its first number and its
/// place among `places`, what the signature covers of it.
fn new_in(places: &[Place]) -> impl Iterator<Item = (u64, &Vec<Vec<u8>>, usize)> {
    places.iter().enumerate().filter_map(|(place, filled)| match filled {
        Place::Words { first, values, new: true, .. } => Some((*first, values, place)),
        _ => None,
    })
}

fn under_its_owner(address: &str, of: &str) -> bool {
    account_of(address).as_deref() == Some(of)
}

fn told(side: Side, what: What, address: &str, of: &str, heard: &Heard) -> Thing {
    let amiss = (heard.account.as_deref() != Some(of)).then(|| Amiss::AnotherAccounts { under: heard.account.clone() });
    Thing { side, what, address: address.to_string(), act: heard.act.clone(), of: of.to_string(), reads: Reads::of(&heard.word, address), amiss }
}

/// Tells of the link at `address`, whose act was heard so, with what its signature covers of it
/// where it holds.
fn link_told(side: Side, what: What, address: &str, of: &str, heard: &Heard) -> (Thing, Option<LinkRead>) {
    let (mut thing, link) = (told(side, what, address, of, heard), link(&heard.word, address).cloned());
    if thing.reads.is_signed() && link.is_none() {
        thing.amiss.get_or_insert_with(|| Amiss::Another("it is none of the links that were signed there".to_string()));
    }
    let link = link.filter(|_| thing.holds());
    (thing, link)
}

/// Says beside the word of `thing` what was found of the versions before it, each of which
/// was judged: `hold` says whether all of them hold.
pub(super) fn looked_before(thing: &mut Thing, hold: bool) {
    let Reads::Signed { beside, .. } = &mut thing.reads else { return };
    if beside.before != Before::None {
        beside.before = if hold { Before::EachSigned } else { Before::NotAllSigned };
    }
    if beside.kept.is_some() {
        beside.kept = Some(if hold { FirstWentOut::Signed } else { FirstWentOut::NotAllSigned });
    }
}

/// Returns what of the ranges `all` none of `cut` holds.
fn less(all: &[(u64, u64)], cut: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut left = all.to_vec();
    for (from, to) in cut {
        left = left.into_iter().flat_map(|(lo, hi)| [(lo, hi.min(*from)), (lo.max(*to), hi)]).filter(|(lo, hi)| lo < hi).collect();
    }
    left
}

#[cfg(test)]
mod tests {
    use super::less;

    #[test]
    fn what_is_left_of_some_ranges_is_told_in_pieces() {
        assert_eq!(less(&[(1, 10)], &[(3, 5), (7, 8)]), [(1, 3), (5, 7), (8, 10)]);
        assert_eq!(less(&[(1, 10)], &[(0, 4), (9, 12)]), [(4, 9)]);
        assert_eq!(less(&[(1, 4), (6, 9)], &[(1, 9)]), []);
        assert_eq!(less(&[(1, 4)], &[(4, 9), (0, 1)]), [(1, 4)]);
    }
}
