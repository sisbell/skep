//! The `land` body: what one signature over a whole landing is made over.
//!
//! A landing makes a sealed change the next state of its tree, and all that
//! it writes goes in by one commit: its record, the next version of each
//! file, the links, and the snapshot with what it replaces. One signature
//! covers the whole of it, made for the tree as the frame's `doc`
//! (CHANGE-SETS-1350, CHANGE-SETS-1152), over the one body that
//! [`entry_body_land`] spells. The signer spells it from its request, the
//! board from its plan of the commit, and whoever checks the landing later
//! from what stands on the board, which the child module `stored` reads back
//! into the same [`Landing`]. So there is one function, and three callers.
//!
//! **A thing the landing makes is named by its place, never by an address**
//! (CHANGE-SETS-1351), since nobody holds the address before the commit. The
//! places are counted by what stands in each document afterwards, so a
//! checker who has no request counts them alike. Every number counts from 1:
//!
//! * a document that the landing makes, by its number among these, in the
//!   order of their addresses, which is the request's (CHANGE-SETS-1409);
//! * the first version of such a document, by that document's number;
//! * the next version of a file, by the file's address;
//! * a link, by its home and its number among the links that the landing
//!   writes there, the companion of a `replaces` not counted;
//! * words that the landing places in a document it makes, by that
//!   document's number and their positions there.
//!
//! **The body** is three lists, each its count and then its writes. Every
//! write opens with a byte that says its kind, and names the document that it
//! goes into, so each is spelled whole without the others:
//!
//! * `be64(n)`, then each document made, by number: `0x01`, the account that
//!   it is made in as the address row, length-delimited, then its first
//!   version as one length-delimited `publish` body with no base, or the
//!   empty element where it is made with no version;
//! * `be64(n)`, then each file's next version, in the order of the files'
//!   addresses: `0x02`, the file's address, length-delimited, then the
//!   version as one length-delimited `publish` body, its base with it;
//! * `be64(n)`, then each link: `0x03`, its home, its type slot, its `from`
//!   slot and its `to` slot, then the optional-address row of what it
//!   replaces. The links stand by home, the homes that stood before in the
//!   order of their addresses and then those made by number; within a home
//!   they keep the order that they are given in.
//!
//! A **home** is `0x01` and its address, length-delimited, or `0x02` and
//! `be64` of the number of a document made. A **slot** is `0x05`, `be64(n)`,
//! then its elements, each a byte and what follows it: `0x00` a stored span,
//! its start and its width each length-delimited; `0x01` a document made and
//! `0x02` its first version, each `be64(number)`; `0x03` a file's next
//! version, the file's address length-delimited; `0x04` a link, its home and
//! `be64(number)`; `0x05` words, `be64(document) ‖ be64(ordinal) ‖
//! be64(width)`. Words of one document that follow one another without a gap
//! are one element, however the slot was cut. The slot's form byte is no
//! other slot row's, so a landing's slot never reads as a stored one.
//!
//! Each `publish` body is the one a publication's shot spells, by the same
//! builder, so a file's words are signed by where they are quoted from. No
//! count or element is left to be inferred, so the body is decodable from its
//! front and two landings never spell one body.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use skep_address::{parent, Address, Level, Span};

use super::{
    address_bytes, push_delimited, push_optional_address, EntryBody, Grammar,
    PublishBody, PublishRefusal, ShotBase, ShotSegmentPiece,
};

mod stored;

pub use stored::{StoredFault, StoredLanding, StoredLink, StoredPiece, StoredVersion};

/// The kind bytes that open each write.
const WRITE_DOCUMENT: u8 = 0x01;
const WRITE_VERSION: u8 = 0x02;
const WRITE_LINK: u8 = 0x03;

/// The bytes that open a home.
const HOME_STANDING: u8 = 0x01;
const HOME_MADE: u8 = 0x02;

/// The form byte of a landing's slot row, no other slot row's.
const SLOT_FORM_LANDED: u8 = 0x05;

/// The bytes that open a slot's elements.
const END_SPAN: u8 = 0x00;
const END_DOCUMENT: u8 = 0x01;
const END_FIRST_VERSION: u8 = 0x02;
const END_NEXT_VERSION: u8 = 0x03;
const END_LINK: u8 = 0x04;
const END_WORDS: u8 = 0x05;

/// All that one landing writes, each thing that it makes named by its place.
///
/// It is what [`entry_body_land`] spells. A signer fills it from its request;
/// [`StoredLanding::landing`] gives it from what stands afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landing<'a> {
    /// The tree that the change lands in: the frame's `doc`.
    ///
    /// The body does not spell it, since the frame does. The snapshot has to
    /// stand in it.
    pub tree: &'a Address,
    /// The account that the documents are made in.
    pub account: Address,
    /// The documents that the landing makes, in the request's order.
    pub documents: Vec<MadeDocument<'a>>,
    /// The next version of each file that the change alters, in any order.
    pub versions: Vec<NextVersion<'a>>,
    /// The links, in the order in which each home takes its own.
    ///
    /// The snapshot is the one that names what it replaces. The `replaces`
    /// link that the board writes behind it is none of these.
    pub links: Vec<LandedLink<'a>>,
}

/// A document that the landing makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeDocument<'a> {
    /// The pieces of its first version, or `None` where it is made empty.
    ///
    /// No piece is the end of a stretch: a first version has no base.
    pub first_version: Option<Vec<ShotSegmentPiece<'a>>>,
}

/// The next version of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextVersion<'a> {
    /// The file: the document's own address, and no version's.
    pub file: Address,
    /// The version that it is made over.
    pub base: ShotBase<'a>,
    /// What replaces what, as a shot's pieces ([`ShotSegmentPiece`]).
    pub pieces: Vec<ShotSegmentPiece<'a>>,
}

/// The document that a link is written into.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkHome {
    /// One that stood before the landing, by its address.
    Standing(Address),
    /// One that the landing makes, by its number.
    Made(u64),
}

/// A link that the landing writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandedLink<'a> {
    /// The document that it is written into.
    pub home: LinkHome,
    /// The type slot.
    pub ty: Vec<LandedEnd<'a>>,
    /// The `from` slot.
    pub from: Vec<LandedEnd<'a>>,
    /// The `to` slot.
    pub to: Vec<LandedEnd<'a>>,
    /// What it replaces: the snapshot's alone, the state that was planned
    /// over.
    pub replaces: Option<Address>,
}

/// One element of a link's slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LandedEnd<'a> {
    /// Something that stood before the landing, as the store holds it.
    Span(&'a Span),
    /// A document that the landing makes, by its number.
    Document(u64),
    /// The first version of a document that the landing makes, by the
    /// document's number.
    FirstVersion(u64),
    /// The version that the landing gives this file.
    NextVersion(Address),
    /// A link that the landing writes.
    Link {
        /// The document that it is written into.
        home: LinkHome,
        /// Its number among the links that the landing writes there.
        number: u64,
    },
    /// Words that the landing places in a document it makes.
    ///
    /// Where the same words are placed twice they are named by their lowest
    /// positions. Values alone are such words: a window's are named by where
    /// they stand.
    Words {
        /// The document's number.
        document: u64,
        /// The first position, counted from 1.
        ordinal: u64,
        /// How many positions, at least one.
        width: u64,
    },
}

/// Why a [`Landing`] has no signed body.
///
/// An index is the place in the list of the [`Landing`] that is named,
/// counted from 0.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LandingFault {
    /// The tree, a file or a link's standing home is no document's own
    /// address.
    NotADocument(Address),
    /// One file is given two next versions.
    SecondVersion(Address),
    /// A file's next version is made over no version of that file.
    BaseOfAnotherFile(Address),
    /// The first version of the document at this index names a stretch of a
    /// base, and it has none.
    BaseOfAFirstVersion(usize),
    /// No link names what it replaces, so the landing has no snapshot.
    NoReplaces,
    /// The link at this index is the second that names what it replaces.
    SecondReplaces(usize),
    /// The link that names what it replaces is written outside the tree.
    SnapshotOutsideTheTree,
    /// The link at this index names, or stands in, a place that holds
    /// nothing of the kind that is asked for.
    NoSuchPlace(usize),
    /// The positions of one version pass 2^64 − 1.
    Unspellable,
    /// The body would pass its budget.
    PastBudget,
}

/// Prose, never a wire vocabulary.
impl fmt::Display for LandingFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LandingFault::NotADocument(a) => write!(f, "{a} is no document's own address"),
            LandingFault::SecondVersion(a) => write!(f, "{a} is given two next versions"),
            LandingFault::BaseOfAnotherFile(a) => {
                write!(f, "the next version of {a} is made over no version of it")
            }
            LandingFault::BaseOfAFirstVersion(at) => {
                write!(f, "the first version of new document {at} names a stretch of a base")
            }
            LandingFault::NoReplaces => f.write_str("no link names the state that it replaces"),
            LandingFault::SecondReplaces(at) => {
                write!(f, "link {at} is a second one that names what it replaces")
            }
            LandingFault::SnapshotOutsideTheTree => {
                f.write_str("the snapshot is written outside the tree")
            }
            LandingFault::NoSuchPlace(at) => {
                write!(f, "link {at} names a place at which the landing makes no such thing")
            }
            LandingFault::Unspellable => f.write_str("a version's positions would pass 2^64 - 1"),
            LandingFault::PastBudget => f.write_str("the body would pass its budget"),
        }
    }
}

impl std::error::Error for LandingFault {}

impl From<PublishRefusal> for LandingFault {
    fn from(refusal: PublishRefusal) -> LandingFault {
        match refusal {
            PublishRefusal::PastBudget => LandingFault::PastBudget,
            PublishRefusal::Unspellable => LandingFault::Unspellable,
        }
    }
}

/// Returns the `land` body, under the `land` token (CHANGE-SETS-1414).
///
/// It is three lists, each `be64(n)` and then its writes: the documents made,
/// the files' next versions in the order of their addresses, and the links by
/// home. The order in which files or homes are given does not count; that of
/// the documents and of one home's links does. The body is framed with the
/// tree as its one `doc` ([`DocTerm::One`](super::DocTerm::One)).
///
/// The body is never longer than `budget` bytes, nor than 2^32 − 1, the most
/// that a frame's member holds.
///
/// # Errors
///
/// In this order: [`LandingFault::NotADocument`] for the tree;
/// [`LandingFault::BaseOfAFirstVersion`] and [`LandingFault::Unspellable`] by
/// document; by file, [`LandingFault::NotADocument`],
/// [`LandingFault::BaseOfAnotherFile`], [`LandingFault::SecondVersion`];
/// [`LandingFault::NoReplaces`], [`LandingFault::SecondReplaces`],
/// [`LandingFault::SnapshotOutsideTheTree`]; by link,
/// [`LandingFault::NotADocument`] and [`LandingFault::NoSuchPlace`]; then
/// [`LandingFault::PastBudget`], or [`LandingFault::Unspellable`] at a file's
/// version, as the body is built.
pub fn entry_body_land(landing: &Landing<'_>, budget: usize) -> Result<EntryBody, LandingFault> {
    let budget = budget.min(u32::MAX as usize);
    let places = Places::of(landing)?;
    places.check_links(landing)?;

    let mut out = Vec::new();
    push_count(&mut out, landing.documents.len());
    for document in &landing.documents {
        out.push(WRITE_DOCUMENT);
        push_delimited(&mut out, &address_bytes(&landing.account));
        match &document.first_version {
            Some(pieces) => push_version(&mut out, pieces, None, budget)?,
            None => push_delimited(&mut out, &[]),
        }
    }
    let mut versions: Vec<&NextVersion<'_>> = landing.versions.iter().collect();
    versions.sort_by(|a, b| a.file.cmp(&b.file));
    push_count(&mut out, versions.len());
    for version in versions {
        out.push(WRITE_VERSION);
        push_delimited(&mut out, &address_bytes(&version.file));
        push_version(&mut out, &version.pieces, Some(version.base), budget)?;
    }
    // A stable sort: the links of one home keep the order they came in.
    let mut links: Vec<&LandedLink<'_>> = landing.links.iter().collect();
    links.sort_by(|a, b| a.home.cmp(&b.home));
    push_count(&mut out, links.len());
    for link in links {
        out.push(WRITE_LINK);
        push_home(&mut out, &link.home);
        for slot in [&link.ty, &link.from, &link.to] {
            push_landed_slot(&mut out, slot);
        }
        push_optional_address(&mut out, link.replaces.as_ref());
        if out.len() > budget {
            return Err(LandingFault::PastBudget);
        }
    }
    // The last link's measure was the whole body's: the snapshot is always one.
    Ok(EntryBody { grammar: Grammar::Land, bytes: out })
}

/// Returns whether `a` is a document's own address, and no version's.
fn is_own_document(a: &Address) -> bool {
    a.level() == Level::Document && a.document_field().is_some_and(|field| field.len() == 1)
}

/// The things that a landing makes, for the places that its links name.
struct Places<'l> {
    /// Per document made, the words placed in it: none where it has no
    /// version.
    documents: Vec<Option<Vec<(u64, u64)>>>,
    files: BTreeSet<&'l Address>,
    /// Per home, how many links the landing writes there.
    links: BTreeMap<&'l LinkHome, u64>,
}

impl<'l> Places<'l> {
    /// Counts what `landing` makes, and holds its versions to their files.
    fn of(landing: &'l Landing<'_>) -> Result<Places<'l>, LandingFault> {
        if !is_own_document(landing.tree) {
            return Err(LandingFault::NotADocument(landing.tree.clone()));
        }
        let mut documents = Vec::with_capacity(landing.documents.len());
        for (at, document) in landing.documents.iter().enumerate() {
            let words = document.first_version.as_ref().map(|pieces| own_words(at, pieces));
            documents.push(words.transpose()?);
        }
        let mut files = BTreeSet::new();
        for version in &landing.versions {
            let file = &version.file;
            if !is_own_document(file) {
                return Err(LandingFault::NotADocument(file.clone()));
            }
            let base = version.base.member;
            if base != file && parent(base).as_ref() != Some(file) {
                return Err(LandingFault::BaseOfAnotherFile(file.clone()));
            }
            if !files.insert(file) {
                return Err(LandingFault::SecondVersion(file.clone()));
            }
        }
        let mut links = BTreeMap::new();
        for link in &landing.links {
            *links.entry(&link.home).or_insert(0u64) += 1;
        }
        Ok(Places { documents, files, links })
    }

    /// Holds each link to a home and to ends that are there.
    fn check_links(&self, landing: &Landing<'_>) -> Result<(), LandingFault> {
        let mut replacing = landing.links.iter().enumerate().filter(|(_, l)| l.replaces.is_some());
        let (_, snapshot) = replacing.next().ok_or(LandingFault::NoReplaces)?;
        if let Some((second, _)) = replacing.next() {
            return Err(LandingFault::SecondReplaces(second));
        }
        if snapshot.home != LinkHome::Standing(landing.tree.clone()) {
            return Err(LandingFault::SnapshotOutsideTheTree);
        }
        for (at, link) in landing.links.iter().enumerate() {
            match &link.home {
                LinkHome::Standing(home) if !is_own_document(home) => {
                    return Err(LandingFault::NotADocument(home.clone()));
                }
                LinkHome::Made(number) if self.document(*number).is_none() => {
                    return Err(LandingFault::NoSuchPlace(at));
                }
                _ => {}
            }
            let ends = link.ty.iter().chain(&link.from).chain(&link.to);
            if !ends.into_iter().all(|end| self.holds(end)) {
                return Err(LandingFault::NoSuchPlace(at));
            }
        }
        Ok(())
    }

    /// Returns the document of this number, its words where it has a version.
    fn document(&self, number: u64) -> Option<&Option<Vec<(u64, u64)>>> {
        self.documents.get(usize::try_from(number.checked_sub(1)?).ok()?)
    }

    /// Returns whether the landing makes what `end` names by its place.
    fn holds(&self, end: &LandedEnd<'_>) -> bool {
        match end {
            LandedEnd::Span(_) => true,
            LandedEnd::Document(number) => self.document(*number).is_some(),
            LandedEnd::FirstVersion(number) => {
                self.document(*number).is_some_and(Option::is_some)
            }
            LandedEnd::NextVersion(file) => self.files.contains(file),
            LandedEnd::Link { home, number } => {
                self.links.get(home).is_some_and(|count| (1..=*count).contains(number))
            }
            LandedEnd::Words { document, ordinal, width } => {
                let Some(Some(words)) = self.document(*document) else { return false };
                let Some(past) = ordinal.checked_add(*width) else { return false };
                let at = words.partition_point(|(first, _)| first <= ordinal);
                *width > 0 && at > 0 && past <= words[at - 1].1
            }
        }
    }
}

/// Returns the positions of `pieces` that hold words of the document's own.
///
/// They are the values', as ranges `[first, past)` in order, no two of which
/// touch. `at` is the document's index, for the fault.
fn own_words(at: usize, pieces: &[ShotSegmentPiece<'_>]) -> Result<Vec<(u64, u64)>, LandingFault> {
    let mut words: Vec<(u64, u64)> = Vec::new();
    let mut next = 1u64;
    for piece in pieces {
        let width = match piece {
            ShotSegmentPiece::Value(_) => 1,
            ShotSegmentPiece::Window { width, .. } => width.get(),
            ShotSegmentPiece::Stretch { .. } => return Err(LandingFault::BaseOfAFirstVersion(at)),
        };
        let past = next.checked_add(width).ok_or(LandingFault::Unspellable)?;
        if matches!(piece, ShotSegmentPiece::Value(_)) {
            match words.last_mut() {
                Some(last) if last.1 == next => last.1 = past,
                _ => words.push((next, past)),
            }
        }
        next = past;
    }
    Ok(words)
}

/// Writes a list's count onto `out`.
fn push_count(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u64).to_be_bytes());
}

/// Writes a version onto `out`: its `publish` body, length-delimited.
///
/// The body is built under what `budget` leaves, so no more is ever held than
/// the budget and one piece.
fn push_version(
    out: &mut Vec<u8>,
    pieces: &[ShotSegmentPiece<'_>],
    base: Option<ShotBase<'_>>,
    budget: usize,
) -> Result<(), LandingFault> {
    let room = budget.checked_sub(out.len() + 4).ok_or(LandingFault::PastBudget)?;
    let mut body = PublishBody::within(room, base)?;
    for piece in pieces {
        body = match *piece {
            ShotSegmentPiece::Value(value) => body.push(value)?,
            ShotSegmentPiece::Window { start, width } => body.window(start, width)?,
            ShotSegmentPiece::Stretch { start, width } => body.stretch(start, width)?,
        };
    }
    push_delimited(out, body.finish().as_bytes());
    Ok(())
}

/// Writes a home onto `out`.
fn push_home(out: &mut Vec<u8>, home: &LinkHome) {
    match home {
        LinkHome::Standing(address) => {
            out.push(HOME_STANDING);
            push_delimited(out, &address_bytes(address));
        }
        LinkHome::Made(number) => {
            out.push(HOME_MADE);
            out.extend_from_slice(&number.to_be_bytes());
        }
    }
}

/// Writes a landing's slot row onto `out`.
fn push_landed_slot(out: &mut Vec<u8>, slot: &[LandedEnd<'_>]) {
    out.push(SLOT_FORM_LANDED);
    let at = out.len();
    push_count(out, 0);
    let mut n = 0u64;
    let mut ends = slot.iter().peekable();
    while let Some(end) = ends.next() {
        n += 1;
        match end {
            LandedEnd::Span(span) => {
                out.push(END_SPAN);
                push_delimited(out, span.start().to_string().as_bytes());
                push_delimited(out, span.width().to_string().as_bytes());
            }
            LandedEnd::Document(number) => {
                out.push(END_DOCUMENT);
                out.extend_from_slice(&number.to_be_bytes());
            }
            LandedEnd::FirstVersion(number) => {
                out.push(END_FIRST_VERSION);
                out.extend_from_slice(&number.to_be_bytes());
            }
            LandedEnd::NextVersion(file) => {
                out.push(END_NEXT_VERSION);
                push_delimited(out, &address_bytes(file));
            }
            LandedEnd::Link { home, number } => {
                out.push(END_LINK);
                push_home(out, home);
                out.extend_from_slice(&number.to_be_bytes());
            }
            LandedEnd::Words { document, ordinal, width } => {
                // Words that run on are one element (SIGNED-OPS-1212). No sum
                // passes a u64: each lies in its document's positions.
                let mut width = *width;
                while let Some(LandedEnd::Words { document: d, ordinal: o, width: w }) = ends.peek()
                {
                    if d != document || *o != ordinal + width {
                        break;
                    }
                    width += w;
                    ends.next();
                }
                out.push(END_WORDS);
                for term in [*document, *ordinal, width] {
                    out.extend_from_slice(&term.to_be_bytes());
                }
            }
        }
    }
    out[at..at + 8].copy_from_slice(&n.to_be_bytes());
}
