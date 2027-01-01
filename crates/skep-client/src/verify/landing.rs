//! A landing put together from what the board serves, as its owner signed it.
//!
//! A landing is the one write that makes a finished change the next state of its project:
//! new versions of files, the links of the new state, a record, and links from that. One
//! signature covers all of it, made for the project (CHANGE-SETS-1350). [`read`] takes the
//! landing's row and reads what stands at its position: each version that the row names, by
//! the same terms as a publication's, each document that was made there, and the links of
//! each document that the row names. [`Together::tried_as`] turns that back into what was
//! signed, by the one reader of the signed form (`skep_identity`'s `StoredLanding`).
//!
//! **The row vouches for nothing** (CHANGE-SETS-1413). It says where to look. What it
//! leaves out is not put together, so it is covered by nothing, and what it names too much
//! is told once the signature does not fit.
//!
//! **What a signature leaves to the board** is held here as at a publication: that the
//! record's words rise in order from the first, that no address has two words, in one
//! version or between two, and that each version's base is the one that its address stands
//! behind. A file's own words are always older ones that its change puts in again, so where
//! the version beneath lacks one, every older version is looked at.
//!
//! **Kept back, or unsigned?** (CHANGE-SETS-1412). Where no `replaces` link is served, or no
//! link to what was sealed, the landing cannot be told. Where its signature fits, no link of
//! it is missing, whatever hole stands beside it. Where it does not fit, [`Together::signs`]
//! looks for what shows that something is kept back: a hole in the numbers of a document's
//! links, something that the landing's own links name and that is not served or not in its
//! row, and something that the row names where nothing of the landing stands. Where nothing
//! shows, the landing reads unsigned, and it is said that a link may have been kept back.

use std::collections::{BTreeMap, BTreeSet};

use skep_address::{Address, Level, Span};
use skep_identity::{entry_body_land, EntryBody, EntrySlot, LandingFault, LinkSlots, ShotBase, StoredFault, StoredLanding, StoredLink, StoredPiece, StoredVersion};

use super::door::{Door, Stop};
use super::publication::{base_fits, link_read, spans, written_at, Lineage, Piece, Rides, Shot};
use super::state::{Seen, MOST_WORDS};
use super::word::{AtThisAddress, Before, Begins, Beside, FirstWentOut, LandedVersion, Landing, LinkRead, Met, WhyUnfit};
use crate::address::{account_of, document_of, own_document, parse_address};
use crate::board::answers::Metadata;
use crate::board::frames::{T_REPLACES, T_SEALED_FOR, T_SNAPSHOT};
use crate::publication::price::REQUEST_BODY_BYTES;

/// What stands at a landing's position, read whole.
pub(super) struct Together {
    project: String,
    at: u64,
    /// The documents that were made there, in the order of their addresses.
    documents: Vec<String>,
    versions: Vec<Version>,
    links: Vec<Rides>,
    /// The `replaces` link and the new state behind which it stands.
    replaces: String,
    /// What the numbers of a document's links, or what is not served, show to be missing.
    missing: Option<Met>,
    /// What the row names, where nothing of this landing stands.
    odd: Option<Met>,
}

/// A version that the landing made.
struct Version {
    shot: Shot,
    lineage: Lineage,
    beside: Beside,
}

/// What is signed of a landing, or why nothing that stands could have been.
pub(super) enum Spelled {
    Body(EntryBody),
    Unfit(WhyUnfit),
}

fn in_order(addresses: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut parsed: Vec<(Option<Address>, String)> = addresses.into_iter().map(|address| (parse_address(&address), address)).collect();
    parsed.sort();
    parsed.dedup();
    parsed.into_iter().map(|(_, address)| address).collect()
}

fn unit_of(slot: &[crate::board::LinkSpan]) -> Option<&str> {
    match slot {
        [one] if one.is_unit() => Some(&one.start),
        _ => None,
    }
}

/// Returns the document, the version or the link that a span names, or for words the
/// document that they stand in.
fn named_by(span: &crate::board::LinkSpan) -> Option<String> {
    let address = parse_address(&span.start)?;
    match (address.level(), address.element_field()) {
        (Level::Document, _) if span.is_unit() => Some(span.start.clone()),
        (Level::Element, Some([kind, _])) if kind.to_string() == "2" && span.is_unit() => Some(span.start.clone()),
        (Level::Element, Some([kind, _])) if kind.to_string() == "1" => document_of(&span.start),
        _ => None,
    }
}

/// Reads what stands at `at`, by the documents `named` that the landing's row gives.
///
/// `every` has each version that stood before one of a file's read too, as a publication's
/// reader does where it is asked for that. `state` is set to the new state as soon as the
/// board has served it.
///
/// **Cost.** A list of metadata; for each version the requests of a publication
/// ([`Shot::read`], [`Lineage::of_the_base`]); and for each document that links were written
/// in those of [`written_at`]. None of it grows with what others wrote.
pub(super) fn read(door: &Door<'_>, named: &[String], at: u64, every: bool, state: &mut Option<String>) -> Result<Together, Stop> {
    let project = named.first().filter(|first| own_document(first).as_deref() == Some(first)).ok_or(Met::RowOfAnother(at))?.clone();
    let account = account_of(&project).ok_or(Met::RowOfAnother(at))?;
    let is_version = |address: &String| document_of(address).is_some_and(|document| document != *address);
    let (versions, others): (Vec<String>, Vec<String>) = in_order(named.iter().cloned()).into_iter().partition(is_version);
    let documents: Vec<String> = in_order(others.iter().cloned().chain(versions.iter().filter_map(|version| document_of(version))));
    let all: Vec<String> = documents.iter().chain(&versions).cloned().collect();
    let (mut missing, mut odd): (Option<Met>, Option<Met>) = (None, None);
    let mut terms: BTreeMap<String, Metadata> = BTreeMap::new();
    for (address, meta) in all.iter().zip(door.metadata_of(&all)?) {
        match meta {
            Ok(meta) if meta.owner != account => return Err(Met::OwnerElsewhere(meta.owner).into()),
            Ok(meta) => drop(terms.insert(address.clone(), meta)),
            Err(Stop::Met(met)) if *address != project => missing = missing.or(Some(met)),
            Err(stop) => return Err(stop),
        }
    }
    let made: Vec<String> = documents.iter().filter(|document| terms.get(*document).is_some_and(|meta| meta.published && meta.at == Some(at))).cloned().collect();

    // The links, ahead of the versions: they name the new state.
    let of_the_row = |document: &String| others.contains(document) || made.contains(document);
    let mut links: Vec<Rides> = Vec::new();
    let mut private = 0;
    for home in documents.iter().filter(|document| of_the_row(document)) {
        let Some(meta) = terms.get(home) else { continue };
        // The staging draft: the one private document but the project. Nobody signed it.
        if !meta.published && *home != project {
            private += 1;
            if private > 1 {
                odd = odd.or(Some(Met::RowNamesToo(home.clone())));
            }
            continue;
        }
        let (found, lacks) = written_at(door, home, at)?;
        if found.is_empty() && *home != project && !made.contains(home) {
            odd = odd.or(Some(Met::RowNamesToo(home.clone())));
        }
        links.extend(found);
        missing = missing.or(lacks);
    }
    let replaces = the_replaces(&links, &project, at, state).ok_or_else(|| missing.clone().unwrap_or(Met::NoReplaces(at)))??;
    if !links.iter().any(|rides| rides.link.typed_exactly(T_SEALED_FOR)) {
        return Err(missing.unwrap_or(Met::NoLinkToTheSeal(at)).into());
    }

    let mut read = Vec::with_capacity(versions.len());
    let (mut seen, mut count) = (Seen::default(), 0u64);
    for version in versions {
        let Some(meta) = terms.get(&version) else { continue };
        let document = document_of(&version).ok_or(Met::NoAddress)?;
        let Some(of_document) = terms.get(&document) else { continue };
        if meta.at.ok_or_else(|| Met::NoPosition(version.clone()))? != at {
            odd = odd.or(Some(Met::RowNamesToo(version)));
            continue;
        }
        of_document.at.ok_or_else(|| Met::NoPosition(document.clone()))?;
        let is_made = made.contains(&document);
        let one = of_a_version(door, &document, &version, is_made, meta, of_document, at, every)?;
        count = count.saturating_add(one.shot.count());
        // Between two versions as within one; past so many words nobody holds them together.
        if count <= MOST_WORDS {
            if let Some(address) = one.shot.seen_in(&mut seen) {
                return Err(Met::OneAddressTwoWords(address).into());
            }
        }
        read.push(one);
    }
    if count > MOST_WORDS {
        read.iter_mut().for_each(|one| one.beside.words_left_unread = true);
    }
    Ok(Together { project, at, documents: made, versions: read, links, replaces, missing, odd })
}

/// Returns the `replaces` link, and sets `state` to what it stands behind: `None` where
/// none is served. That there is one and no more, and where it stands, is looked at once
/// the landing is spelled.
fn the_replaces(links: &[Rides], project: &str, at: u64, state: &mut Option<String>) -> Option<Result<String, Met>> {
    let all = || links.iter().enumerate().filter(|(_, rides)| rides.link.typed_exactly(T_REPLACES));
    let state_of = |index: usize, replaces: &Rides| {
        let before = &links[index.checked_sub(1)?];
        (before.home == replaces.home && unit_of(&replaces.link.from) == Some(&before.address) && before.link.typed_exactly(T_SNAPSHOT)).then(|| before.address.clone())
    };
    let first = all().next()?.1;
    let in_place = |home: Option<&str>| all().filter(|(_, rides)| home.is_none_or(|home| rides.home == home)).find_map(|(index, rides)| Some((rides, state_of(index, rides)?)));
    if let Some((replaces, found)) = in_place(Some(project)) {
        *state = Some(found);
        return Some(Ok(replaces.address.clone()));
    }
    // The new state stands in another project than the one that the row names first.
    Some(if in_place(None).is_some() { Err(Met::RowOfAnother(at)) } else { Ok(first.address.clone()) })
}

/// Reads one version, and holds the addresses that the board gave it to what they have to
/// be.
#[allow(clippy::too_many_arguments)]
fn of_a_version(door: &Door<'_>, document: &str, version: &str, made: bool, meta: &Metadata, of_document: &Metadata, at: u64, every: bool) -> Result<Version, Stop> {
    let shot = Shot::read(door, document, version, made, meta)?;
    let base = shot.base.as_ref().map(|(base, _)| base.as_str());
    if !base_fits(document, version, base) || made != base.is_none() {
        return Err(Met::VersionAgainstBase { version: version.to_string(), base: base.map(str::to_string) }.into());
    }
    let mut lineage = Lineage::of_the_base(door, &shot, of_document, at)?;
    // A landing brings no new word into a file: one that the base lacks stands in an older
    // version.
    if !made && !lineage.new.by_place().is_empty() {
        lineage.read_all(door, &shot, of_document)?;
    }
    let settled = lineage.settle(door, &shot, of_document, every && !made)?;
    if let (true, Begins::Higher { next, at }) = (made, &settled.begins) {
        return Err(Met::BeginsTooHigh { next: next.clone(), at: at.clone() }.into());
    }
    let (quotes, keeps) = shot.quotes_and_keeps(&lineage.new);
    let beside = Beside {
        at_this_address: AtThisAddress::NotSigned,
        quoted: quotes.then_some(FirstWentOut::NotLookedAt),
        kept: keeps.then_some(FirstWentOut::NotLookedAt),
        before: settled.before,
        begins: settled.begins,
        words_left_unread: settled.words_left_unread || !shot.is_whole(),
    };
    Ok(Version { shot, lineage, beside })
}

/// A version as [`StoredLanding`] borrows it.
struct Held<'t> {
    address: Address,
    base: Option<(Address, u64)>,
    pieces: Vec<Piece>,
    shot: &'t Shot,
}

impl Together {
    /// Returns what its owner signed, where what stands could have been signed.
    ///
    /// # Errors
    ///
    /// [`Stop::Met`] for what the board contradicts or lacks.
    pub(super) fn tried_as(&self) -> Result<Spelled, Stop> {
        let parsed = |address: &str| parse_address(address).ok_or(Met::NoAddress);
        let project = parsed(&self.project)?;
        let replaces_type = parsed(T_REPLACES)?;
        let documents = self.documents.iter().map(|document| parsed(document)).collect::<Result<Vec<_>, _>>()?;
        let versions = self
            .versions
            .iter()
            .map(|Version { shot, .. }| {
                let base = shot.base.as_ref().map(|(base, extent)| Ok::<_, Met>((parsed(base)?, *extent))).transpose()?;
                Ok(Held { address: parsed(&shot.version)?, base, pieces: shot.pieces()?, shot })
            })
            .collect::<Result<Vec<_>, Met>>()?;
        let links = self
            .links
            .iter()
            .map(|rides| {
                let slot = |slot| spans(slot).ok_or_else(|| Met::TermsDisagree(rides.address.clone()));
                Ok((parsed(&rides.address)?, slot(&rides.link.from)?, slot(&rides.link.to)?, slot(&rides.link.ty)?))
            })
            .collect::<Result<Vec<(Address, Vec<Span>, Vec<Span>, Vec<Span>)>, Met>>()?;
        let stored = StoredLanding {
            tree: &project,
            replaces_type: &replaces_type,
            documents: documents.iter().collect(),
            versions: versions.iter().map(Held::stored).collect::<Result<_, _>>()?,
            links: links.iter().map(|(address, from, to, ty)| StoredLink { address, slots: LinkSlots { from: EntrySlot(from), to: EntrySlot(to), ty: EntrySlot(ty) } }).collect(),
        };
        let landing = match stored.landing() {
            Ok(landing) => landing,
            Err(fault) => return self.unfit(fault),
        };
        entry_body_land(&landing, REQUEST_BODY_BYTES).map(Spelled::Body).map_err(|fault| match fault {
            LandingFault::PastBudget | LandingFault::Unspellable => Met::PastTheBound.into(),
            LandingFault::SecondVersion(file) => Met::TermsDisagree(file.to_string()).into(),
            _ => Met::RowOfAnother(self.at).into(),
        })
    }

    /// Returns what a fault of what stands comes to: what somebody other than the owner put
    /// there, or what the board contradicts or keeps back.
    fn unfit(&self, fault: StoredFault) -> Result<Spelled, Stop> {
        Ok(Spelled::Unfit(match fault {
            StoredFault::SecondReplaces(link) => WhyUnfit::SecondReplaces(link.to_string()),
            StoredFault::ReplacesOutOfPlace(link) => WhyUnfit::ReplacesOutOfPlace(link.to_string()),
            StoredFault::MadeNamedByAddress(named) => WhyUnfit::MadeNamedByAddress(named.to_string()),
            StoredFault::NoReplaces => return Err(Met::NoReplaces(self.at).into()),
            // What was missing by the numbers is the link before this one.
            StoredFault::LinkMissing(link) => return Err(self.missing.clone().unwrap_or_else(|| Met::LinkMissing(link.to_string())).into()),
            StoredFault::NotTheNextVersion(version) | StoredFault::WordsOfAnotherDocument(version) => return Err(Met::TermsDisagree(version.to_string()).into()),
            _ => return Err(Met::RowOfAnother(self.at).into()),
        }))
    }

    /// Looks for what shows that the board keeps something of the landing back, or that its
    /// row is not as the landing's links are. It is asked only where the signature does not
    /// fit.
    ///
    /// **Cost.** At most a list of links and one of metadata for each 4,096 things that the
    /// landing's links name.
    pub(super) fn signs(&self, door: &Door<'_>) -> Result<Option<Met>, Stop> {
        if let Some(met) = self.missing.clone().or_else(|| self.odd.clone()) {
            return Ok(Some(met));
        }
        let spelled = self.spelled();
        let named: BTreeSet<String> = self.links.iter().flat_map(|rides| rides.link.from.iter().chain(&rides.link.to)).filter_map(named_by).filter(|address| !spelled.contains(address)).collect();
        let (links, documents): (Vec<String>, Vec<String>) = named.into_iter().partition(|address| address.contains(".0.2."));
        for (address, link) in links.iter().zip(door.links(&links)?) {
            match link {
                None => return Ok(Some(Met::LinkMissing(address.clone()))),
                Some(link) if link.at == Some(self.at) => return Ok(Some(Met::RowLeavesOut(address.clone()))),
                Some(_) => {}
            }
        }
        if documents.is_empty() {
            return Ok(None);
        }
        for (address, meta) in documents.iter().zip(door.metadata_of(&documents)?) {
            match meta {
                Ok(meta) if meta.at == Some(self.at) => return Ok(Some(Met::RowLeavesOut(address.clone()))),
                Ok(_) => {}
                Err(Stop::Met(met)) => return Ok(Some(met)),
                Err(stop) => return Err(stop),
            }
        }
        Ok(None)
    }

    /// Returns everything that it was put together of, by address.
    pub(super) fn spelled(&self) -> BTreeSet<String> {
        let versions = self.versions.iter().map(|version| &version.shot.version);
        self.documents.iter().chain(versions).chain(self.links.iter().map(|rides| &rides.address)).cloned().collect()
    }

    /// Returns what its signature covers, once that fits, and what stands beside the word.
    pub(super) fn covered(self, state: &str) -> (Landing, Beside) {
        let Together { project, documents, versions, links, replaces, .. } = self;
        let replaced = links.iter().find(|rides| rides.address == replaces).and_then(|rides| unit_of(&rides.link.to)).unwrap_or_default().to_string();
        let links: Vec<LinkRead> = links.iter().filter(|rides| rides.address != replaces).map(|rides| link_read(&rides.address, &rides.home, &rides.link, (rides.address == state).then(|| replaced.clone()))).collect();
        let versions: Vec<LandedVersion> = versions
            .into_iter()
            .map(|Version { shot, lineage, beside }| {
                let places = shot.places(&lineage.new);
                let Shot { document, version, made, base, replaced, .. } = shot;
                LandedVersion { document, version, made_the_document: made, base, replaced, places, beside }
            })
            .collect();
        let beside = together(&versions);
        (Landing { project, state: state.to_string(), replaced, replaces, documents, versions, links }, beside)
    }
}

/// Returns what stands beside a landing's word of all its versions together: the least that
/// was looked at of any.
fn together(versions: &[LandedVersion]) -> Beside {
    let each = || versions.iter().map(|version| &version.beside);
    let least = |before: Before| each().any(|beside| beside.before == before).then_some(before);
    let told = |begins: &&Begins| matches!(begins, Begins::Higher { .. } | Begins::NotTold { .. });
    Beside {
        at_this_address: AtThisAddress::NotSigned,
        quoted: each().find_map(|beside| beside.quoted),
        kept: each().find_map(|beside| beside.kept),
        before: least(Before::BaseAlone).or_else(|| least(Before::ReadNotJudged)).unwrap_or(Before::None),
        begins: each().map(|beside| &beside.begins).find(told).or_else(|| each().map(|beside| &beside.begins).find(|begins| **begins == Begins::Next)).cloned().unwrap_or(Begins::NoNewWords),
        words_left_unread: each().any(|beside| beside.words_left_unread),
    }
}

impl<'t> Held<'t> {
    fn stored(&'t self) -> Result<StoredVersion<'t>, Met> {
        let piece = |piece: &'t Piece| {
            Ok(match piece {
                Piece::Words { start, at, width } => StoredPiece::Words { start, values: self.shot.values_at(*at, *width)? },
                Piece::Window { start, width } => StoredPiece::Window { start, width: *width },
                Piece::Stretch { start, width } => StoredPiece::Stretch { start: *start, width: *width },
            })
        };
        let base = self.base.as_ref().map(|(member, extent)| ShotBase { member, extent: *extent });
        Ok(StoredVersion { address: &self.address, base, pieces: self.pieces.iter().map(piece).collect::<Result<_, Met>>()? })
    }
}
