//! A landing read back from what stands on the board after its commit.
//!
//! The board keeps no request, so whoever checks a landing later has what
//! each document holds at the commit's position: the documents that were made
//! there, the versions, and the links, each with its address. This module
//! turns those into the [`Landing`] that the signer spelled
//! ([`StoredLanding::landing`]): each address that the landing made becomes
//! the place that it was signed by (CHANGE-SETS-1351), and everything else
//! stays as the store holds it. It reads no board and checks no signature.
//!
//! **What is looked at on the way,** since the body does not show it:
//!
//! * exactly one `replaces` link stands directly behind the snapshot, and
//!   leads from it to one address (CHANGE-SETS-1412). A landing of which none
//!   was handed in is not told, and never unsigned. The link is left out of the
//!   count and never out of the look: what it names becomes what the snapshot
//!   replaces, so a signature that named another state does not verify;
//! * a file's version is the next one after its base, and never a version
//!   beside it, since it is signed as the file's next;
//! * nothing that the landing made is named in a form that has no place
//!   (CHANGE-SETS-1411): no signer could have signed that. The board refuses
//!   a request that does it ahead of its commit (`skep_engine::landing`);
//! * the links of a home are one run of its numbers. A hole is a link that
//!   the caller did not hand in.
//!
//! **What the caller hands in is a claim of the board's** (CHANGE-SETS-1413).
//! A document that the commit's row leaves out is one that the body does not
//! spell. If the signer spelled it the signature does not verify, and if not,
//! [`StoredLanding::covers`] says no to every link in it.

use core::fmt;
use core::num::NonZeroU64;
use std::collections::{BTreeMap, BTreeSet};

use skep_address::{
    content_subspace, document_of, link_subspace, ordinal, parent, validate, Address, Level, Nat,
    Span, Tumbler,
};

use super::super::{unit_span, EntrySlot, LinkSlots, ShotBase, ShotSegmentPiece};
use super::{is_own_document, LandedEnd, LandedLink, Landing, LinkHome, MadeDocument, NextVersion};

/// What stands on the board at one landing's position.
///
/// Each list is in any order. The private draft in which the landing's record
/// was staged is no part of it: the commit writes there too, and nobody signs
/// that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLanding<'a> {
    /// The tree that the commit's row names first: the frame's `doc`.
    pub tree: &'a Address,
    /// The type of a `replaces` link, one address of the commons.
    pub replaces_type: &'a Address,
    /// The documents that were made at the position.
    pub documents: Vec<&'a Address>,
    /// The versions that were made at the position, new documents' first
    /// versions among them.
    pub versions: Vec<StoredVersion<'a>>,
    /// Every link that was made at the position in each document that the
    /// commit's row names, each `replaces` link among them.
    pub links: Vec<StoredLink<'a>>,
}

/// A version as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredVersion<'a> {
    /// The version's own address.
    pub address: &'a Address,
    /// The version that it was made over, `None` at a document's first.
    pub base: Option<ShotBase<'a>>,
    /// What its shot placed, in the order of its positions.
    pub pieces: Vec<StoredPiece<'a>>,
}

/// One piece of what a version's shot placed, as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredPiece<'a> {
    /// Words kept in the document itself, one value for each position.
    Words {
        /// The address of the first of them.
        start: &'a Address,
        /// The values, whose addresses follow one another.
        values: Vec<&'a [u8]>,
    },
    /// Words of another document, by where they are quoted from.
    Window {
        /// The address of the first of them.
        start: &'a Address,
        /// How many there are.
        width: NonZeroU64,
    },
    /// The end of one stretch, as [`ShotSegmentPiece::Stretch`] has it.
    Stretch {
        /// The first position of the base that the stretch replaces.
        start: u64,
        /// How many positions of the base it replaces.
        width: u64,
    },
}

/// A link as it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredLink<'a> {
    /// The link's own address.
    pub address: &'a Address,
    /// Its three slots.
    pub slots: LinkSlots<EntrySlot<'a>>,
}

/// Why what stands is no landing that anybody could have signed.
///
/// By three of these a landing reads *unsigned*: [`StoredFault::SecondReplaces`],
/// [`StoredFault::ReplacesOutOfPlace`] and [`StoredFault::MadeNamedByAddress`].
/// Somebody else than its owner put there what stands, as long as nothing shows
/// that a link of it is kept back.
///
/// By every other it is *not determinable*, since its owner is at no fault
/// (CHANGE-SETS-1412, SIGNED-OPS-1493). The caller lacks a link of it, the
/// `replaces` link among them: [`StoredFault::LinkMissing`],
/// [`StoredFault::NoReplaces`]. Or the board contradicts itself in what it
/// serves of an address: [`StoredFault::NotOfItsKind`],
/// [`StoredFault::TwoAccounts`], [`StoredFault::NotTheNextVersion`],
/// [`StoredFault::WordsOfAnotherDocument`].
///
/// That no link to what was sealed is handed in is no fault here, for this
/// module knows no type but that of a `replaces` link. Whoever reads a landing
/// looks for that one too: where none is served, the landing is not
/// determinable either.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoredFault {
    /// An address is not of the kind of its list, or stands there twice.
    ///
    /// A document made is its own address, a version stands directly under
    /// its document, a link in a document's own links.
    NotOfItsKind(Address),
    /// The documents were made in two accounts, so no one count is theirs.
    TwoAccounts(Address),
    /// The version is not the next one after its base, or is a new
    /// document's first and has one.
    NotTheNextVersion(Address),
    /// The words of this version are said to stand in another document.
    WordsOfAnotherDocument(Address),
    /// No `replaces` link was handed in. The board writes one at every
    /// landing, so one is kept back.
    NoReplaces,
    /// This `replaces` link is a second one.
    SecondReplaces(Address),
    /// This `replaces` link stands outside the tree, or not directly behind
    /// the snapshot that it leads from, or leads to no one address.
    ReplacesOutOfPlace(Address),
    /// Something names this, which the landing made, by an address that has
    /// no place.
    MadeNamedByAddress(Tumbler),
    /// The link before this one in its document was not handed in.
    LinkMissing(Address),
}

/// Prose, never a wire vocabulary.
impl fmt::Display for StoredFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoredFault::NotOfItsKind(a) => {
                write!(f, "{a} is not of the kind that it is given as, or is given twice")
            }
            StoredFault::TwoAccounts(a) => {
                write!(f, "{a} was made in another account than the documents before it")
            }
            StoredFault::NotTheNextVersion(a) => {
                write!(f, "{a} is not the next version after the one that it was made over")
            }
            StoredFault::WordsOfAnotherDocument(a) => {
                write!(f, "words of version {a} are given at an address of another document")
            }
            StoredFault::NoReplaces => {
                f.write_str("no link that says which state the snapshot replaces was handed in")
            }
            StoredFault::SecondReplaces(a) => write!(f, "{a} is a second link that says what is replaced"),
            StoredFault::ReplacesOutOfPlace(a) => {
                write!(f, "{a} says what is replaced, and does not stand directly behind its snapshot")
            }
            StoredFault::MadeNamedByAddress(t) => {
                write!(f, "{t} is of the landing's own making, and is named by its address")
            }
            StoredFault::LinkMissing(a) => write!(f, "the link before {a} was not handed in"),
        }
    }
}

impl std::error::Error for StoredFault {}

impl<'a> StoredLanding<'a> {
    /// Returns the landing as its signer spelled it, places for addresses.
    ///
    /// [`entry_body_land`](super::entry_body_land) of it is the signed body.
    ///
    /// # Errors
    ///
    /// In this order: the documents' [`StoredFault::NotOfItsKind`] and
    /// [`StoredFault::TwoAccounts`]; by version, in the order of their
    /// addresses, [`StoredFault::NotOfItsKind`],
    /// [`StoredFault::NotTheNextVersion`] and
    /// [`StoredFault::WordsOfAnotherDocument`]; by link, in the order of their
    /// addresses, [`StoredFault::NotOfItsKind`] and
    /// [`StoredFault::LinkMissing`]; what is wrong with the `replaces` link;
    /// then [`StoredFault::MadeNamedByAddress`].
    pub fn landing(&self) -> Result<Landing<'a>, StoredFault> {
        let read = Read::of(self)?;
        let landing = Landing {
            tree: self.tree,
            account: read.account(self.tree),
            documents: read.documents(),
            versions: read.versions(),
            links: read.links()?,
        };
        read.made.refuse_named(&landing)?;
        Ok(landing)
    }

    /// Returns whether the landing's signature covers `address`.
    ///
    /// It does where `address` is a document, a version or a link of this
    /// landing's lists, the `replaces` link among them. The answer holds only
    /// once the signature has been found good over the body of these same
    /// lists. A link that stands at the landing's position and is not among
    /// them is covered by nothing (CHANGE-SETS-1413).
    pub fn covers(&self, address: &Address) -> bool {
        self.documents.contains(&address)
            || self.versions.iter().any(|version| version.address == address)
            || self.links.iter().any(|link| link.address == address)
    }
}

/// The lists in the order of their addresses, with each thing's place.
struct Read<'s, 'a> {
    documents: Vec<&'a Address>,
    /// Per document made, its first version.
    first: Vec<Option<&'s StoredVersion<'a>>>,
    /// Each file with its next version and that one's base.
    next: Vec<(Address, ShotBase<'a>, &'s StoredVersion<'a>)>,
    /// Each link but the `replaces` one, with its home.
    links: Vec<(LinkHome, &'s StoredLink<'a>)>,
    /// The snapshot, and what the link behind it says that it replaces.
    snapshot: (&'a Address, Address),
    made: Made<'a>,
}

impl<'s, 'a> Read<'s, 'a> {
    fn of(stored: &'s StoredLanding<'a>) -> Result<Read<'s, 'a>, StoredFault> {
        let mut made = Made::default();
        let documents = in_order(&stored.documents, |document| *document)?;
        let documents: Vec<&'a Address> = documents.into_iter().copied().collect();
        for (at, document) in documents.iter().enumerate() {
            if !is_own_document(document) {
                return Err(StoredFault::NotOfItsKind((*document).clone()));
            }
            if parent(document) != parent(documents[0]) {
                return Err(StoredFault::TwoAccounts((*document).clone()));
            }
            made.put(document, Some(LandedEnd::Document(at as u64 + 1)));
        }

        let mut first = vec![None; documents.len()];
        let mut next = Vec::new();
        for version in in_order(&stored.versions, |version| version.address)? {
            let of = parent(version.address)
                .filter(|of| version.address.level() == Level::Document && is_own_document(of))
                .ok_or_else(|| StoredFault::NotOfItsKind(version.address.clone()))?;
            let number = documents.binary_search(&&of).ok();
            if !is_next(version, &of, number.is_some()) {
                return Err(StoredFault::NotTheNextVersion(version.address.clone()));
            }
            for piece in &version.pieces {
                if let StoredPiece::Words { start, .. } = piece {
                    if element_of(start, &content_subspace()).as_ref() != Some(&of) {
                        return Err(StoredFault::WordsOfAnotherDocument(version.address.clone()));
                    }
                }
            }
            match (number, version.base) {
                (Some(at), _) => {
                    made.put(version.address, Some(LandedEnd::FirstVersion(at as u64 + 1)));
                    made.words.insert(of.tumbler().clone(), (at as u64 + 1, Words::of(version)));
                    first[at] = Some(version);
                }
                (None, Some(base)) => {
                    made.put(version.address, Some(LandedEnd::NextVersion(of.clone())));
                    next.push((of, base, version));
                }
                (None, None) => unreachable!("is_next holds a standing file's version to a base"),
            }
        }

        // The links, home by home: one run of numbers each.
        let all = in_order(&stored.links, |link| link.address)?;
        let mut homes = Vec::with_capacity(all.len());
        for (at, link) in all.iter().enumerate() {
            let home = element_of(link.address, &link_subspace())
                .filter(is_own_document)
                .ok_or_else(|| StoredFault::NotOfItsKind(link.address.clone()))?;
            if at > 0 && homes[at - 1] == home && !follows(all[at - 1].address, link.address) {
                return Err(StoredFault::LinkMissing(link.address.clone()));
            }
            homes.push(home);
        }

        // The one `replaces` link, and the snapshot that it stands behind.
        let replaces_type = [unit_span(stored.replaces_type)];
        let mut replacing = (0..all.len()).filter(|at| all[*at].slots.ty.0 == replaces_type);
        let companion = replacing.next().ok_or(StoredFault::NoReplaces)?;
        if let Some(second) = replacing.next() {
            return Err(StoredFault::SecondReplaces(all[second].address.clone()));
        }
        let snapshot = (companion > 0 && homes[companion] == *stored.tree)
            .then(|| companion - 1)
            .filter(|at| homes[*at] == *stored.tree)
            .filter(|at| all[companion].slots.from.0 == [unit_span(all[*at].address)])
            .and_then(|at| Some((all[at].address, one_address(all[companion].slots.to.0)?)))
            .ok_or_else(|| StoredFault::ReplacesOutOfPlace(all[companion].address.clone()))?;

        let mut links: Vec<(LinkHome, &StoredLink<'a>)> = Vec::with_capacity(all.len());
        let mut number = 0u64;
        for (at, (link, home)) in all.iter().zip(&homes).enumerate() {
            if at == 0 || homes[at - 1] != *home {
                number = 0;
            }
            if at == companion {
                made.put(link.address, None);
                continue;
            }
            number += 1;
            let home = match documents.binary_search(&home) {
                Ok(document) => LinkHome::Made(document as u64 + 1),
                Err(_) => LinkHome::Standing(home.clone()),
            };
            made.put(link.address, Some(LandedEnd::Link { home: home.clone(), number }));
            links.push((home, *link));
        }
        Ok(Read { documents, first, next, links, snapshot, made })
    }

    /// Returns the account that the documents were made in: the tree's own
    /// where none was made.
    fn account(&self, tree: &Address) -> Address {
        let of = self.documents.first().copied().unwrap_or(tree);
        parent(of).unwrap_or_else(|| of.clone())
    }

    fn documents(&self) -> Vec<MadeDocument<'a>> {
        let shot = |version: &&StoredVersion<'a>| shot_pieces(version);
        self.first.iter().map(|v| MadeDocument { first_version: v.as_ref().map(shot) }).collect()
    }

    fn versions(&self) -> Vec<NextVersion<'a>> {
        let next = |(file, base, version): &(Address, ShotBase<'a>, &StoredVersion<'a>)| {
            NextVersion { file: file.clone(), base: *base, pieces: shot_pieces(version) }
        };
        self.next.iter().map(next).collect()
    }

    fn links(&self) -> Result<Vec<LandedLink<'a>>, StoredFault> {
        let (snapshot, replaces) = &self.snapshot;
        self.links
            .iter()
            .map(|(home, link)| {
                Ok(LandedLink {
                    home: home.clone(),
                    ty: self.made.slot(link.slots.ty)?,
                    from: self.made.slot(link.slots.from)?,
                    to: self.made.slot(link.slots.to)?,
                    replaces: (link.address == *snapshot).then(|| replaces.clone()),
                })
            })
            .collect()
    }
}

/// Everything that a landing made, by its address.
#[derive(Default)]
struct Made<'a> {
    /// Each thing's place, `None` for the `replaces` link, which has none.
    places: BTreeMap<Tumbler, Option<LandedEnd<'a>>>,
    /// Per document made, its number and the words of its first version.
    words: BTreeMap<Tumbler, (u64, Words)>,
    /// The most components that an address of `places` has.
    longest: usize,
}

impl<'a> Made<'a> {
    fn put(&mut self, address: &Address, place: Option<LandedEnd<'a>>) {
        self.longest = self.longest.max(address.tumbler().len());
        self.places.insert(address.tumbler().clone(), place);
    }

    /// Returns whether `t` is something that the landing made, or lies in it.
    fn holds(&self, t: &Tumbler) -> bool {
        (1..=t.len().min(self.longest)).any(|len| {
            Tumbler::new(t.iter().take(len).cloned())
                .is_ok_and(|prefix| self.places.contains_key(&prefix))
        })
    }

    /// Returns a stored slot's elements, each thing that was made by place.
    fn slot(&self, slot: EntrySlot<'a>) -> Result<Vec<LandedEnd<'a>>, StoredFault> {
        let mut out = Vec::with_capacity(slot.0.len());
        for span in slot.0 {
            // What a span names is where it starts. One that starts at
            // something older and reaches over what was made, as a whole
            // account does, names the older thing.
            if !self.holds(span.start()) {
                out.push(LandedEnd::Span(span));
                continue;
            }
            let unit = |start: &Tumbler| skep_address::subtree_of(start) == *span;
            match self.places.get(span.start()) {
                Some(Some(place)) if unit(span.start()) => out.push(place.clone()),
                _ => self.words(span, &mut out).ok_or_else(|| named(span.start()))?,
            }
        }
        Ok(out)
    }

    /// Adds the words that `span` covers to `out`, by their lowest positions.
    ///
    /// The answer is `None` where it is no run of words that the landing
    /// placed in a document it made.
    fn words(&self, span: &Span, out: &mut Vec<LandedEnd<'a>>) -> Option<()> {
        let start = validate(span.start().clone()).ok()?;
        let home = element_of(&start, &content_subspace())?;
        let (document, words) = self.words.get(home.tumbler())?;
        let width = span.width();
        let last = width.len() - 1;
        if width.len() != span.start().len() || width.iter().take(last).any(|c| *c != Nat::from(0u32)) {
            return None;
        }
        let first = u64::try_from(ordinal(span.start())).ok()?;
        let width = u64::try_from(ordinal(width)).ok()?;
        for (ordinal, width) in words.positions(first, width)? {
            out.push(LandedEnd::Words { document: *document, ordinal, width });
        }
        Some(())
    }

    /// Holds `landing` to naming nothing that was made by its address.
    fn refuse_named(&self, landing: &Landing<'_>) -> Result<(), StoredFault> {
        let refuse = |a: &Tumbler| if self.holds(a) { Err(named(a)) } else { Ok(()) };
        let pieces = |pieces: &[ShotSegmentPiece<'_>]| {
            pieces.iter().try_for_each(|piece| match piece {
                ShotSegmentPiece::Window { start, .. } => refuse(start.tumbler()),
                ShotSegmentPiece::Value(_) | ShotSegmentPiece::Stretch { .. } => Ok(()),
            })
        };
        let home = |home: &LinkHome| match home {
            LinkHome::Standing(address) => refuse(address.tumbler()),
            LinkHome::Made(_) => Ok(()),
        };
        for document in &landing.documents {
            pieces(document.first_version.as_deref().unwrap_or_default())?;
        }
        for version in &landing.versions {
            refuse(version.file.tumbler())?;
            refuse(version.base.member.tumbler())?;
            pieces(&version.pieces)?;
        }
        for link in &landing.links {
            home(&link.home)?;
            for end in link.ty.iter().chain(&link.from).chain(&link.to) {
                match end {
                    LandedEnd::Span(span) => refuse(span.start())?,
                    LandedEnd::NextVersion(file) => refuse(file.tumbler())?,
                    LandedEnd::Link { home: of, .. } => home(of)?,
                    LandedEnd::Document(_)
                    | LandedEnd::FirstVersion(_)
                    | LandedEnd::Words { .. } => {}
                }
            }
            link.replaces.as_ref().map_or(Ok(()), |replaced| refuse(replaced.tumbler()))?;
        }
        Ok(())
    }
}

fn named(t: &Tumbler) -> StoredFault {
    StoredFault::MadeNamedByAddress(t.clone())
}

/// Where each word of a first version stands: its lowest position.
///
/// By the number that ends the word's address, stretches that do not
/// overlap: how many, and the position of the first.
struct Words(BTreeMap<u64, (u64, u64)>);

impl Words {
    fn of(version: &StoredVersion<'_>) -> Words {
        let mut words = Words(BTreeMap::new());
        let mut position = 1u64;
        for piece in &version.pieces {
            let width = match piece {
                StoredPiece::Words { start, values } => {
                    let width = values.len() as u64;
                    // A number past a u64 is no store's: its words have no
                    // position here, and a link to them no place.
                    if let Ok(first) = u64::try_from(ordinal(start.tumbler())) {
                        words.add(first, width, position);
                    }
                    width
                }
                StoredPiece::Window { width, .. } => width.get(),
                StoredPiece::Stretch { .. } => 0,
            };
            // Past a u64 the body itself is refused `Unspellable`.
            position = position.saturating_add(width);
        }
        words
    }

    /// Returns the stretch that holds `at`: its first, its width, its position.
    fn holding(&self, at: u64) -> Option<(u64, u64, u64)> {
        let (first, (width, position)) = self.0.range(..=at).next_back()?;
        (at - first < *width).then_some((*first, *width, *position))
    }

    /// Adds the words `first ..` where no earlier position holds them.
    fn add(&mut self, first: u64, width: u64, position: u64) {
        let past = first.saturating_add(width);
        let mut at = first;
        while at < past {
            if let Some((held, width, _)) = self.holding(at) {
                at = held.saturating_add(width);
                continue;
            }
            let end = self.0.range(at..past).next().map_or(past, |(next, _)| *next);
            self.0.insert(at, (end - at, position.saturating_add(at - first)));
            at = end;
        }
    }

    /// Returns the positions of the `width` words from `first`, or `None`
    /// where one of them is not here.
    fn positions(&self, first: u64, width: u64) -> Option<Vec<(u64, u64)>> {
        let past = first.checked_add(width)?;
        let mut out = Vec::new();
        let mut at = first;
        while at < past {
            let (held, width, position) = self.holding(at)?;
            let taken = (width - (at - held)).min(past - at);
            out.push((position + (at - held), taken));
            at += taken;
        }
        Some(out)
    }
}

/// Returns `list` in the order of its addresses.
///
/// # Errors
///
/// [`StoredFault::NotOfItsKind`] for an address that stands in it twice.
fn in_order<'l, T>(
    list: &'l [T],
    address: impl Fn(&'l T) -> &'l Address,
) -> Result<Vec<&'l T>, StoredFault> {
    let mut seen = BTreeSet::new();
    if let Some(twice) = list.iter().find(|item| !seen.insert(address(item))) {
        return Err(StoredFault::NotOfItsKind(address(twice).clone()));
    }
    let mut list: Vec<&T> = list.iter().collect();
    list.sort_by(|a, b| address(a).cmp(address(b)));
    Ok(list)
}

/// Returns whether `version`, of the document `of`, is its base's next.
///
/// A document that the landing `made` has its first, over nothing.
fn is_next(version: &StoredVersion<'_>, of: &Address, made: bool) -> bool {
    let number = ordinal(version.address.tumbler());
    match (made, &version.base) {
        (true, None) => *number == Nat::from(1u32),
        (false, Some(base)) if base.member == of => *number == Nat::from(1u32),
        (false, Some(base)) => {
            parent(base.member).as_ref() == Some(of)
                && *number == ordinal(base.member.tumbler()) + Nat::from(1u32)
        }
        (true, Some(_)) | (false, None) => false,
    }
}

/// Returns the document whose element of `subspace` `a` is: one number there.
fn element_of(a: &Address, subspace: &Nat) -> Option<Address> {
    let one = a.element_field().is_some_and(|field| field.len() == 2);
    (one && a.subspace() == Some(subspace)).then(|| document_of(a))?
}

/// Returns whether `later` is the number after `earlier`, in one document.
fn follows(earlier: &Address, later: &Address) -> bool {
    *ordinal(later.tumbler()) == ordinal(earlier.tumbler()) + Nat::from(1u32)
}

/// Returns the one address that a slot names, or `None` where it names
/// anything else.
fn one_address(slot: &[Span]) -> Option<Address> {
    let [span] = slot else { return None };
    let address = validate(span.start().clone()).ok()?;
    (unit_span(&address) == *span).then_some(address)
}

/// Returns what a stored version's shot placed, as the body's pieces.
fn shot_pieces<'a>(version: &StoredVersion<'a>) -> Vec<ShotSegmentPiece<'a>> {
    let mut out = Vec::new();
    for piece in &version.pieces {
        match piece {
            StoredPiece::Words { values, .. } => {
                out.extend(values.iter().map(|value| ShotSegmentPiece::Value(value)));
            }
            StoredPiece::Window { start, width } => {
                out.push(ShotSegmentPiece::Window { start, width: *width });
            }
            StoredPiece::Stretch { start, width } => {
                out.push(ShotSegmentPiece::Stretch { start: *start, width: *width });
            }
        }
    }
    out
}
