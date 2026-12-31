//! A landing: the one write that makes a finished change its tree's next
//! state, by the steps that the board takes for it.
//!
//! A landing makes a version of each file that the change alters, the links
//! of the tree's new state, the record of what was done and the links that
//! lead from that record, all in one commit or none of it
//! (CHANGE-SETS-1152). [`Landing`] is the request for one: the tree, and a
//! list of [`Part`]s in the order in which they are made (CHANGE-SETS-1409).
//! A part that leads to what an earlier one makes names it by its place in
//! that list, counted from 0, since nobody holds its address before the
//! commit (CHANGE-SETS-1331).
//!
//! **One way to make it.** [`Landing::hold`] holds a landing to what it was
//! made over, [`Held::check`] checks its parts, and [`Checked::stage`] stages
//! it in a transaction that its caller opened, by the staging functions that a
//! publication and a link write are made of. They are three steps, since a
//! caller who asks for a signature asks between the first two
//! (CHANGE-SETS-1348). Whoever wants to know what a landing would make runs
//! them where nothing is committed ([`skep_kernel::Kernel::foretell`]);
//! whoever writes one runs them inside a commit. So the two cannot differ
//! (CHANGE-SETS-1341). What was made is read off the records that were
//! staged ([`Foretold`]), so a link or a document that a step wrote
//! without being asked is told too.
//!
//! **What it is held to** is read off its own writes (CHANGE-SETS-1345): the
//! state from what the snapshot replaces, each file's version from what its
//! next is made over, and the seal from the record's link to it. Where one
//! has moved, all that moved is told ([`Moved`]), ahead of whatever else is
//! wrong with a part (CHANGE-SETS-1347, CHANGE-SETS-1348).
//!
//! **What everybody can check afterwards.** One signature covers a landing,
//! and whoever reads the tree has to be able to put together what was signed.
//! So everything that a landing writes stands where every reader of the tree
//! reads it: in the tree itself, or in a public document. A link or a version
//! that goes into another private document is refused
//! ([`Fault::PrivateDocument`]), in a private tree as in a public one.
//!
//! **What this build does not take.** A landing that makes a file is refused
//! by name ([`Fault::NewFile`]), and so is one that sends a file whole and not
//! as its change ([`Fault::VersionSentWhole`]). The document of its record and the lander's
//! document of links are the two that it may make. A removed file is only a
//! name that the new pieces lack, and asks nothing of the board.
//!
//! The module's cases are the daemon core's, whose steps wrap it, and the
//! served board's: they need a request as the wire spells one.
//!
//! What a stranger may learn, whose each document is, what a landing costs
//! and its form on the wire are the daemon's, and not told here.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, LazyLock};

use skep_address::{document_of, parent, Address, Level, Nat, Span};
use skep_arrangement::{ordinal_vspan, trunk_head, trunk_of, Caller, HasM5, Ispan, Shot, VPos, VSpec};
use skep_content::{HasContent, Piece, Val};
use skep_kernel::Staging;
use skep_links::{
    coverage_class, edition_type, enc, is_correspondence_class, is_replaces_class, read_with_in, read_with_type,
    registry, stage_makelink, stage_makelink_replacing, stage_publication, HasLinks, Link, LinkRec, MakeLinkError,
    PublicationError, PublishDeposits, PublishTarget, ShippedType, SlotArg,
};
use skep_namespace::{HasM3, M3Rec, MintError};
use skep_registry::{commons_type, t_snapshot};

use crate::world::{Record, World};

/// Returns the type of the link from a landing's record to what was sealed:
/// `1.1.0.1.0.1.0.3.67.1`.
///
/// It stands here, beside the rule that reads it, and not in the ledger of
/// [`types`](crate::types), which holds the class that it is a kind of.
pub fn t_sealed_for() -> &'static Address {
    static ADDR: LazyLock<Address> = LazyLock::new(|| commons_type(&[67, 1]));
    &ADDR
}

/// A request for one landing.
///
/// `tree` is the document of the tree that the change lands in, and `parts`
/// what is to be made, in that order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landing {
    /// The tree's own document.
    pub tree: Address,
    /// What is made, in order.
    pub parts: Vec<Part>,
}

/// One thing that a landing makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// The landing's record: a document made with its first version, whose
    /// words are taken from the lander's staging draft.
    ///
    /// The shot names the draft and no base.
    Record(Shot),
    /// The lander's document of links for this tree, made empty.
    LinksDocument,
    /// The next version of a file, as its change alone.
    Version {
        /// The file's own document.
        doc: Address,
        /// The change, over the version that it is made over.
        shot: Shot,
    },
    /// A link; the tree's new snapshot is one.
    Link(NewLink),
    /// A new file, which this build refuses.
    NewFile,
}

/// A link that a landing writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLink {
    /// The document that it is written into.
    pub home: Named,
    /// Its `from` end.
    pub from: End,
    /// Its `to` end.
    pub to: End,
    /// Its type slot, which names no part.
    pub ty: SlotArg,
    /// The state that it replaces: the snapshot's alone.
    pub replaces: Option<Address>,
}

/// Something by its address, or by the place of the part that makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    /// Something that stands before the landing.
    Address(Address),
    /// What the part at this place makes: a record's or a file's version, the
    /// document of links, or a link.
    Part(usize),
}

/// One end of a [`NewLink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Each thing named as a whole.
    Named(Vec<Named>),
    /// Words that stand before the landing, by where they were first written.
    Spans(Vec<Span>),
    /// Words of the landing's record, by their positions in it.
    Words {
        /// The place of the record.
        part: usize,
        /// Each stretch: its first position, counted from 1, and its width.
        spans: Vec<(u64, u64)>,
    },
}

/// Why a landing is refused whole, where no store's own refusal says it.
///
/// [`LandingError::Refused`] carries it with the place of the part at fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Fault {
    /// The tree is given by another address than its document's own.
    TreeNotADocument,
    /// No link is a snapshot.
    NoState,
    /// A second link is a snapshot.
    SecondState,
    /// The snapshot is written into another document than the tree.
    StateElsewhere,
    /// The snapshot names no state that it replaces.
    StateReplacesNothing,
    /// A link's type names the snapshot's beside something else, so no reader
    /// would count it.
    StateTypeNotAlone,
    /// A link that is no snapshot names what it replaces.
    ReplacesWithoutState,
    /// No link leads to what was sealed.
    NoSeal,
    /// A second link leads to what was sealed.
    SecondSeal,
    /// The link to what was sealed leads to anything but one version's own
    /// address.
    SealNotAVersion,
    /// The link to what was sealed leads from elsewhere than the record.
    SealNotFromRecord,
    /// No part is the record.
    NoRecord,
    /// A second part is a record.
    SecondRecord,
    /// A second part is the document of links.
    SecondLinksDocument,
    /// The lander has a document of links for this tree already.
    LinksDocumentStands,
    /// No link says how the new document of links is found.
    LinksDocumentNotFound,
    /// A file is given by another address than its document's own.
    FileNotADocument,
    /// A file's next version is made over no version of that file.
    BaseNotAVersion,
    /// A file is given a second version.
    SecondVersion,
    /// The new state does not name this version.
    VersionNotInState,
    /// A place holds nothing: the request has no such part.
    PlaceEmpty,
    /// A place stands no further ahead than the part that names it.
    PlaceNotAhead,
    /// A place holds a thing of another kind than is asked for.
    PlaceOfAnotherKind,
    /// Words are named that the record does not hold.
    WordsOutsideRecord,
    /// The link is of a type that only one write of its own may make.
    GatedType,
    /// The part writes into a private document other than the tree, so not
    /// every reader of the tree could check what was signed.
    PrivateDocument,
    /// Something that the landing itself makes is given by an address.
    AddressOfMade,
    /// What the landing would leave is nothing that a signature over it could
    /// be held to afterwards.
    ///
    /// Every way to it that is known is refused by a fault of its own. The
    /// daemon composes what is signed from what stands, and answers with this
    /// one where it cannot.
    Uncheckable,
    /// A file's next version is not sent as its change, which this build does
    /// not take.
    VersionSentWhole,
    /// The landing makes a new file, which this build does not take.
    NewFile,
}

impl Fault {
    /// Every fault, for a text that names each.
    pub const ALL: [Fault; 30] = [
        Fault::TreeNotADocument,
        Fault::NoState,
        Fault::SecondState,
        Fault::StateElsewhere,
        Fault::StateReplacesNothing,
        Fault::StateTypeNotAlone,
        Fault::ReplacesWithoutState,
        Fault::NoSeal,
        Fault::SecondSeal,
        Fault::SealNotAVersion,
        Fault::SealNotFromRecord,
        Fault::NoRecord,
        Fault::SecondRecord,
        Fault::SecondLinksDocument,
        Fault::LinksDocumentStands,
        Fault::LinksDocumentNotFound,
        Fault::FileNotADocument,
        Fault::BaseNotAVersion,
        Fault::SecondVersion,
        Fault::VersionNotInState,
        Fault::PlaceEmpty,
        Fault::PlaceNotAhead,
        Fault::PlaceOfAnotherKind,
        Fault::WordsOutsideRecord,
        Fault::GatedType,
        Fault::PrivateDocument,
        Fault::AddressOfMade,
        Fault::Uncheckable,
        Fault::VersionSentWhole,
        Fault::NewFile,
    ];

    /// Returns the fault's name on the wire.
    pub fn token(self) -> &'static str {
        match self {
            Fault::TreeNotADocument => "tree_not_a_document",
            Fault::NoState => "no_state",
            Fault::SecondState => "second_state",
            Fault::StateElsewhere => "state_elsewhere",
            Fault::StateReplacesNothing => "state_replaces_nothing",
            Fault::StateTypeNotAlone => "state_type_not_alone",
            Fault::ReplacesWithoutState => "replaces_without_state",
            Fault::NoSeal => "no_seal",
            Fault::SecondSeal => "second_seal",
            Fault::SealNotAVersion => "seal_not_a_version",
            Fault::SealNotFromRecord => "seal_not_from_record",
            Fault::NoRecord => "no_record",
            Fault::SecondRecord => "second_record",
            Fault::SecondLinksDocument => "second_links_document",
            Fault::LinksDocumentStands => "links_document_stands",
            Fault::LinksDocumentNotFound => "links_document_not_found",
            Fault::FileNotADocument => "file_not_a_document",
            Fault::BaseNotAVersion => "base_not_a_version",
            Fault::SecondVersion => "second_version",
            Fault::VersionNotInState => "version_not_in_state",
            Fault::PlaceEmpty => "place_empty",
            Fault::PlaceNotAhead => "place_not_ahead",
            Fault::PlaceOfAnotherKind => "place_of_another_kind",
            Fault::WordsOutsideRecord => "words_outside_record",
            Fault::GatedType => "gated_type",
            Fault::PrivateDocument => "private_document",
            Fault::AddressOfMade => "address_of_made",
            Fault::Uncheckable => "uncheckable",
            Fault::VersionSentWhole => "version_sent_whole",
            Fault::NewFile => "new_file",
        }
    }
}

/// All that has moved since the landing was planned (CHANGE-SETS-1347).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Moved {
    /// The tree's newest state, where it is not the one planned over; `None`
    /// inside where the tree has no state that counts.
    pub state: Option<Option<Address>>,
    /// Each file with a newer version than the one built on: its part, its
    /// document, and its newest version where it has one.
    pub files: Vec<(usize, Address, Option<Address>)>,
    /// The newest version of what was sealed, where that is another.
    pub sealed: Option<Option<Address>>,
}

/// Why a landing is not made.
#[derive(Debug)]
pub enum LandingError {
    /// The request is refused, with the place of the part at fault.
    Refused {
        /// The place, or `None` where something is missing.
        part: Option<usize>,
        /// Why.
        fault: Fault,
    },
    /// Something that it was made over has moved.
    Moved(Moved),
    /// A version, a file's or the record's, that its own store refuses.
    Version {
        /// The place of the part.
        part: usize,
        /// The store's refusal.
        error: PublicationError,
    },
    /// A link that its own store refuses.
    Link {
        /// The place of the part.
        part: usize,
        /// The store's refusal.
        error: MakeLinkError,
    },
    /// The document of links could not be made.
    Document {
        /// The place of the part.
        part: usize,
        /// The store's refusal.
        error: MintError,
    },
}

impl fmt::Display for LandingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LandingError::Refused { part: Some(part), fault } => write!(f, "part {part}: {}", fault.token()),
            LandingError::Refused { part: None, fault } => f.write_str(fault.token()),
            LandingError::Moved(_) => f.write_str("what the landing was made over has moved"),
            LandingError::Version { part, error } => write!(f, "part {part}: {error}"),
            LandingError::Link { part, error } => write!(f, "part {part}: {error}"),
            LandingError::Document { part, error } => write!(f, "part {part}: {error}"),
        }
    }
}

impl std::error::Error for LandingError {}

/// The three things that a landing is held to, as its own writes name them.
#[derive(Debug, PartialEq, Eq)]
struct HeldTo<'l> {
    /// The state that the snapshot replaces.
    state: &'l Address,
    /// Each file's part, its document and the version its next is made over.
    files: Vec<(usize, &'l Address, &'l Address)>,
    /// The version that was sealed.
    sealed: &'l Address,
}

/// What a landing makes, or would.
///
/// Every address in it holds for the board's state that it was worked out
/// over and for no other (CHANGE-SETS-1343).
#[derive(Debug, Clone, PartialEq)]
pub struct Foretold {
    /// Each document made, with its part: the record's, and the document of
    /// links where the landing makes it.
    pub documents: Vec<(usize, Address)>,
    /// Each file's next version.
    pub versions: Vec<ForetoldVersion>,
    /// The record.
    pub record: ForetoldRecord,
    /// Each link, as the board stores it, with its part; the snapshot's
    /// companion, which says what it replaces, has the snapshot's.
    pub links: Vec<ForetoldLink>,
    /// The staging draft that the record's words come from.
    pub draft: Address,
    /// How many links the landing writes into that draft, one for each piece
    /// of its words. They are private, and only counted.
    pub draft_links: usize,
}

impl Foretold {
    /// Returns the tree's new state, the landing's one snapshot.
    ///
    /// # Panics
    ///
    /// Panics on a value that no landing's steps gave: each holds one.
    pub fn snapshot(&self) -> &Address {
        let is_state = enc([t_snapshot()]);
        let state = self.links.iter().find(|made| *made.link.type_slot() == is_state);
        &state.expect("a landing makes one snapshot").address
    }
}

/// A file's next version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForetoldVersion {
    /// Its part.
    pub part: usize,
    /// The file's document.
    pub doc: Address,
    /// The version.
    pub version: Address,
    /// The version that it is made over.
    pub base: Address,
    /// How many positions it has.
    pub extent: Nat,
    /// For each changed stretch, in order, where its words are quoted from
    /// (CHANGE-SETS-1406).
    pub changes: Vec<Quoted>,
}

/// Where the words at some positions of a version are quoted from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quoted {
    /// The first of the positions: the one ahead of the stretch, where there
    /// is one.
    pub at: Nat,
    /// The addresses, in order, through the position behind the stretch.
    pub ispans: Vec<Ispan>,
}

/// The landing's record.
#[derive(Debug, Clone, PartialEq)]
pub struct ForetoldRecord {
    /// Its part.
    pub part: usize,
    /// Its document.
    pub doc: Address,
    /// Its version.
    pub version: Address,
    /// Its words, whole: each run of addresses with what stands there.
    pub words: Vec<(Ispan, Vec<Words>)>,
}

/// Some of a record's words.
#[derive(Debug, Clone, PartialEq)]
pub enum Words {
    /// Text, a position a byte.
    Bytes(Arc<[u8]>),
    /// One position's value.
    Value(Val),
}

/// A link that a landing writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForetoldLink {
    /// Its part.
    pub part: usize,
    /// Its address, which names its home.
    pub address: Address,
    /// Its three ends as stored.
    pub link: Link,
}

fn refused(part: impl Into<Option<usize>>, fault: Fault) -> LandingError {
    LandingError::Refused { part: part.into(), fault }
}

impl Landing {
    /// Holds the landing to `world`, the state that it is about to be made
    /// over: reads off its writes what it was planned over, and finds that
    /// none of it has moved.
    ///
    /// **Cost.** One walk of the tree's own links for the newest state
    /// ([`World::current_snapshot`]), and one look for each file.
    ///
    /// # Errors
    ///
    /// [`LandingError::Refused`] where the state, a file's base or the seal
    /// cannot be read; then [`LandingError::Moved`], with all that has moved.
    ///
    /// **Precondition.** That the caller owns every document written into, and
    /// may read what was sealed, has been asked already (CHANGE-SETS-1348): a
    /// refusal names what is newest there.
    pub fn hold(&self, world: &World) -> Result<Held<'_>, LandingError> {
        match self.held_to()?.moved(&self.tree, world) {
            Some(moved) => Err(LandingError::Moved(moved)),
            None => Ok(Held { landing: self }),
        }
    }

    /// Returns the snapshot links, with their places.
    fn states(&self) -> impl Iterator<Item = (usize, &NewLink)> {
        self.links().filter(|(_, link)| names_alone(&link.ty, t_snapshot()))
    }

    /// Returns the links to what was sealed, with their places.
    fn seals(&self) -> impl Iterator<Item = (usize, &NewLink)> {
        self.links().filter(|(_, link)| names_alone(&link.ty, t_sealed_for()))
    }

    fn links(&self) -> impl Iterator<Item = (usize, &NewLink)> {
        self.parts.iter().enumerate().filter_map(|(at, part)| match part {
            Part::Link(link) => Some((at, link)),
            _ => None,
        })
    }

    /// Returns the version that was sealed, as the record's link names it,
    /// with that link's place.
    ///
    /// # Errors
    ///
    /// [`Fault::NoSeal`], [`Fault::SecondSeal`], [`Fault::SealNotAVersion`]
    /// and [`Fault::SealNotFromRecord`], in this order.
    pub fn sealed(&self) -> Result<(usize, &Address), LandingError> {
        let mut seals = self.seals();
        let (at, link) = seals.next().ok_or(refused(None, Fault::NoSeal))?;
        if let Some((second, _)) = seals.next() {
            return Err(refused(second, Fault::SecondSeal));
        }
        let End::Named(named) = &link.to else { return Err(refused(at, Fault::SealNotAVersion)) };
        let [Named::Address(version)] = named.as_slice() else {
            return Err(refused(at, Fault::SealNotAVersion));
        };
        if !is_version_of(version, &trunk_of(version)) {
            return Err(refused(at, Fault::SealNotAVersion));
        }
        let is_record = |place: &usize| matches!(self.parts.get(*place), Some(Part::Record(_)));
        let from_record = match &link.from {
            End::Words { part, .. } => is_record(part),
            End::Named(named) => {
                !named.is_empty() && named.iter().all(|n| matches!(n, Named::Part(place) if is_record(place)))
            }
            End::Spans(_) => false,
        };
        if !from_record {
            return Err(refused(at, Fault::SealNotFromRecord));
        }
        Ok((at, version))
    }

    /// Reads off the writes what the landing is held to.
    fn held_to(&self) -> Result<HeldTo<'_>, LandingError> {
        if trunk_of(&self.tree) != self.tree || self.tree.level() != Level::Document {
            return Err(refused(None, Fault::TreeNotADocument));
        }
        let mut states = self.states();
        let (at, link) = states.next().ok_or(refused(None, Fault::NoState))?;
        if let Some((second, _)) = states.next() {
            return Err(refused(second, Fault::SecondState));
        }
        if link.home != Named::Address(self.tree.clone()) {
            return Err(refused(at, Fault::StateElsewhere));
        }
        let state = link.replaces.as_ref().ok_or(refused(at, Fault::StateReplacesNothing))?;
        let mut files = Vec::new();
        for (at, part) in self.parts.iter().enumerate() {
            let Part::Version { doc, shot } = part else { continue };
            if trunk_of(doc).level() != Level::Document {
                return Err(refused(at, Fault::FileNotADocument));
            }
            match &shot.base {
                Some(base) if is_version_of(&base.member, &trunk_of(doc)) => files.push((at, doc, &base.member)),
                _ => return Err(refused(at, Fault::BaseNotAVersion)),
            }
        }
        let (_, sealed) = self.sealed()?;
        Ok(HeldTo { state, files, sealed })
    }

    /// Checks each part by itself and against the others, reading no world.
    fn check_parts(&self, gated: impl Fn(&Address) -> bool) -> Result<(), LandingError> {
        let mut files = BTreeSet::new();
        let (mut record, mut links_document) = (None, None);
        for (at, part) in self.parts.iter().enumerate() {
            match part {
                Part::NewFile => return Err(refused(at, Fault::NewFile)),
                Part::Record(_) if record.is_some() => return Err(refused(at, Fault::SecondRecord)),
                Part::Record(_) => record = Some(at),
                Part::LinksDocument if links_document.is_some() => {
                    return Err(refused(at, Fault::SecondLinksDocument));
                }
                Part::LinksDocument => links_document = Some(at),
                Part::Version { doc, shot } => {
                    if !files.insert(trunk_of(doc)) {
                        return Err(refused(at, Fault::SecondVersion));
                    }
                    if trunk_of(doc) != *doc {
                        return Err(refused(at, Fault::FileNotADocument));
                    }
                    if shot.stretches.is_empty() {
                        return Err(refused(at, Fault::VersionSentWhole));
                    }
                }
                Part::Link(link) => self.check_link(at, link, &gated)?,
            }
        }
        if record.is_none() {
            return Err(refused(None, Fault::NoRecord));
        }
        if let Some(at) = links_document {
            if !self.links().any(|(_, link)| self.finds(link) == Some(at)) {
                return Err(refused(at, Fault::LinksDocumentNotFound));
            }
        }
        self.check_state_names_versions()
    }

    /// Checks one link: its places, the words it names, and its type.
    fn check_link(&self, at: usize, link: &NewLink, gated: impl Fn(&Address) -> bool) -> Result<(), LandingError> {
        let place = |place: usize, fits: fn(&Part) -> bool| match self.parts.get(place) {
            None => Err(refused(at, Fault::PlaceEmpty)),
            Some(_) if place >= at => Err(refused(at, Fault::PlaceNotAhead)),
            Some(part) if !fits(part) => Err(refused(at, Fault::PlaceOfAnotherKind)),
            Some(part) => Ok(part),
        };
        if let Named::Part(home) = &link.home {
            place(*home, |part| matches!(part, Part::LinksDocument))?;
        }
        for end in [&link.from, &link.to] {
            match end {
                End::Named(named) => {
                    for named in named {
                        if let Named::Part(named) = named {
                            place(*named, |_| true)?;
                        }
                    }
                }
                End::Spans(_) => {}
                End::Words { part, spans } => {
                    let Part::Record(shot) = place(*part, |part| matches!(part, Part::Record(_)))? else {
                        continue;
                    };
                    let extent = shot.ispans.iter().map(|entry| entry.ispan.width()).sum::<Nat>();
                    let inside = |&(first, width): &(u64, u64)| {
                        first > 0 && width > 0 && Nat::from(first) + Nat::from(width) - Nat::from(1u32) <= extent
                    };
                    if !spans.iter().all(inside) {
                        return Err(refused(at, Fault::WordsOutsideRecord));
                    }
                }
            }
        }
        let types = named_types(&link.ty);
        let is_state = names_alone(&link.ty, t_snapshot());
        if !is_state && types.contains(t_snapshot()) {
            return Err(refused(at, Fault::StateTypeNotAlone));
        }
        if !is_state && link.replaces.is_some() {
            return Err(refused(at, Fault::ReplacesWithoutState));
        }
        let finds = self.finds(link).is_some();
        if types.iter().any(|ty| gated(ty) || (has_one_writer(ty) && !(finds && ty == read_with_type()))) {
            return Err(refused(at, Fault::GatedType));
        }
        Ok(())
    }

    /// Returns the place of the new document of links that `link` leads to
    /// from the tree, homed in it: the one read-with that a landing writes.
    fn finds(&self, link: &NewLink) -> Option<usize> {
        let Named::Part(home) = &link.home else { return None };
        let is_it = names_alone(&link.ty, read_with_type())
            && link.from == End::Named(vec![Named::Address(self.tree.clone())])
            && link.to == End::Named(vec![Named::Part(*home)]);
        is_it.then_some(*home)
    }

    /// Checks that the new state names every version that the landing makes,
    /// its record's apart (CHANGE-SETS-1330).
    ///
    /// The state is walked down from the snapshot, through the `to` end of
    /// each link of the request that it leads to.
    fn check_state_names_versions(&self) -> Result<(), LandingError> {
        let mut named = vec![false; self.parts.len()];
        let mut open: Vec<usize> = self.states().map(|(at, _)| at).collect();
        while let Some(at) = open.pop() {
            let Some(Part::Link(link)) = self.parts.get(at) else { continue };
            let End::Named(ends) = &link.to else { continue };
            for end in ends {
                if let Named::Part(place) = end {
                    if !std::mem::replace(&mut named[*place], true) {
                        open.push(*place);
                    }
                }
            }
        }
        let unnamed = self.parts.iter().zip(named).position(|(part, named)| matches!(part, Part::Version { .. }) && !named);
        unnamed.map_or(Ok(()), |at| Err(refused(at, Fault::VersionNotInState)))
    }

    /// Checks that each document that stands and is written into is one that
    /// every reader of the tree may read: the tree, or a public one.
    ///
    /// The record's draft is none of them. What the board notes there is
    /// signed by nobody.
    fn check_public(&self, world: &World) -> Result<(), LandingError> {
        let hidden = |part: &Part| {
            let document = match part {
                Part::Version { doc, .. } => doc,
                Part::Link(NewLink { home: Named::Address(home), .. }) => home,
                _ => return false,
            };
            *document != self.tree && !world.published(document)
        };
        self.parts.iter().position(hidden).map_or(Ok(()), |at| Err(refused(at, Fault::PrivateDocument)))
    }

    /// Checks that the lander has no document of links for the tree yet,
    /// where the landing makes one (CHANGE-SETS-1410).
    fn check_links_document(&self, world: &World, caller: Caller) -> Result<(), LandingError> {
        let Some(at) = self.parts.iter().position(|part| matches!(part, Part::LinksDocument)) else { return Ok(()) };
        let (from, ty) = (enc([&self.tree]), enc([read_with_type()]));
        let links = world.links();
        let hits = links.match_links(&[(skep_links::FROM, &from), (skep_links::TYPE, &ty)], skep_links::View::Active);
        let stands = hits.iter().filter_map(document_of).any(|home| {
            caller.is_owner(world.m3(), &home) && read_with_in(links, &home, &self.tree, &home)
        });
        if stands { Err(refused(at, Fault::LinksDocumentStands)) } else { Ok(()) }
    }

    /// Stages the parts in order, and answers how many records stood once each
    /// was staged.
    fn stage_parts(&self, stg: &mut Staging<World>, caller: Caller) -> Result<Vec<usize>, LandingError> {
        let readable = World::visible_to(caller);
        let account = parent(&self.tree).expect("a document's own address stands under an account");
        let mut made: Vec<Address> = Vec::with_capacity(self.parts.len());
        let mut ends = Vec::with_capacity(self.parts.len());
        for (part, wanted) in self.parts.iter().enumerate() {
            let version = |stg: &mut Staging<World>, target: PublishTarget, shot: &Shot| {
                // Each version is the newest one's next or nothing
                // (CHANGE-SETS-1334): the store holds that too.
                let deposits = PublishDeposits { require_head: shot.base.is_some(), ..PublishDeposits::default() };
                stage_publication(stg, caller, &target, shot, &[], &[], &deposits, &readable)
                    .map(|(version, _)| version)
                    .map_err(|error| LandingError::Version { part, error })
            };
            made.push(match wanted {
                Part::Record(shot) => version(stg, PublishTarget::Mint { account: account.clone() }, shot)?,
                Part::Version { doc, shot } => version(stg, PublishTarget::Document(doc.clone()), shot)?,
                Part::LinksDocument => {
                    let (document, record) = stg
                        .working()
                        .m3()
                        .mint_document(&account, true)
                        .map_err(|error| LandingError::Document { part, error })?;
                    stg.push(record.into());
                    document
                }
                Part::Link(link) => {
                    let named = |named: &Named| match named {
                        Named::Address(address) => address.clone(),
                        Named::Part(place) => made[*place].clone(),
                    };
                    let slot = |end: &End| match end {
                        End::Named(all) => SlotArg::Addrs(all.iter().map(named).collect()),
                        End::Spans(spans) => SlotArg::Spans(spans.clone()),
                        End::Words { part, spans } => SlotArg::Resolve(spans.iter().map(|&(first, width)| VSpec {
                            source: made[*part].clone(),
                            span: positions(Nat::from(first), Nat::from(width)),
                        }).collect()),
                    };
                    let (home, from, to) = (named(&link.home), slot(&link.from), slot(&link.to));
                    match &link.replaces {
                        Some(replaces) => {
                            stage_makelink_replacing(stg, &readable, caller, &home, &from, &to, &link.ty, replaces)
                                .map(|(link, _)| link)
                        }
                        None => stage_makelink(stg, &readable, caller, &home, &from, &to, &link.ty),
                    }
                    .map_err(|error| LandingError::Link { part, error })?
                }
                Part::NewFile => return Err(refused(part, Fault::NewFile)),
            });
            ends.push(stg.records().len());
        }
        Ok(ends)
    }

    /// Checks that no address in the request is one that the landing made, or
    /// lies in something that it made (CHANGE-SETS-1411).
    ///
    /// What it made is read off the staged records, so the link that says what
    /// the snapshot replaces, and the ones that the board notes in the draft,
    /// are among it.
    fn check_given(&self, staged: &[Record]) -> Result<(), LandingError> {
        let made: BTreeSet<&Address> = staged
            .iter()
            .filter_map(|record| match record {
                Record::Namespace(M3Rec::Allocate(minted)) => Some(minted.addr()),
                _ => None,
            })
            .collect();
        let is_made = |given: &Address| {
            std::iter::successors(Some(given.clone()), parent).any(|above| made.contains(&above))
        };
        for (at, part) in self.parts.iter().enumerate() {
            if part.addresses().iter().any(is_made) {
                return Err(refused(at, Fault::AddressOfMade));
            }
        }
        Ok(())
    }

    /// Reads what was made off the staged records, `ends` saying up to which
    /// of them each part's own go.
    fn foretold(&self, stg: &Staging<World>, ends: &[usize]) -> Foretold {
        let world = stg.working();
        let draft = self
            .parts
            .iter()
            .find_map(|part| match part {
                Part::Record(shot) => shot.draft_document(),
                _ => None,
            })
            .expect("a landing's one record names its draft, or its store has refused it");
        let (mut documents, mut versions, mut links, mut record) = (Vec::new(), Vec::new(), Vec::new(), None);
        let mut draft_links = 0;
        let mut part = 0;
        for (at, staged) in stg.records().iter().enumerate() {
            while at >= ends[part] {
                part += 1;
            }
            match staged {
                Record::Namespace(M3Rec::Allocate(minted)) if minted.addr().level() == Level::Document => {
                    let address = minted.addr().clone();
                    if trunk_of(&address) == address {
                        documents.push((part, address));
                    } else if matches!(self.parts[part], Part::Record(_)) {
                        record = Some((part, address));
                    } else {
                        versions.push(version_made(world, part, address));
                    }
                }
                Record::Links(LinkRec::Deposit { addr, value, .. }) => {
                    let address = skep_address::validate(addr.clone()).expect("a link was minted at an address");
                    // What a publication notes in the draft that it takes
                    // words from. Told by its type, and by where it stands: a
                    // link that every reader of the tree reads, in a public
                    // document or in the tree, is always told whole.
                    let home = document_of(&address).expect("a link stands in a document");
                    let hidden = home != self.tree && !world.published(&home);
                    if home == draft && hidden && is_correspondence_class(value.type_slot()) {
                        draft_links += 1;
                    } else {
                        links.push(ForetoldLink { part, address, link: value.clone() });
                    }
                }
                _ => {}
            }
        }
        let (part, version) = record.expect("the record's part made its version");
        let whole = positions(Nat::from(1u32), world.m5().content_count(&version).max(Nat::from(1u32)));
        let words = world.m5().iter_resolve(&version, &whole).map(|ispan| {
            let words = world.content().pieces(ispan.i_start().tumbler(), ispan.width());
            let words = words.map(|piece| match piece {
                Piece::Bytes(bytes) => Words::Bytes(bytes.into()),
                Piece::Value(value) => Words::Value(value.clone()),
            });
            (ispan, words.collect())
        });
        let record = ForetoldRecord { part, doc: trunk_of(&version), words: words.collect(), version };
        Foretold { documents, versions, record, links, draft, draft_links }
    }
}

/// A landing over which nothing has moved: [`Landing::hold`] has passed it,
/// and nothing else makes one.
#[derive(Debug)]
pub struct Held<'l> {
    landing: &'l Landing,
}

impl<'l> Held<'l> {
    /// Checks the landing's parts, for `caller` to stage it over `world`.
    ///
    /// `gated` answers whether a type is one of those that the caller of this
    /// function judges by a sequence of its own, as the daemon does a key's
    /// record and a registry's (CHANGE-SETS-1383). The types that the stores
    /// keep to one writer are looked at here.
    ///
    /// # Errors
    ///
    /// [`LandingError::Refused`]: the first part's first fault, then what is
    /// missing among all of them, then the first part that writes into a
    /// private document, then a second document of links.
    ///
    /// **Precondition.** `world` is the one that [`Landing::hold`] was asked
    /// of.
    pub fn check(
        self,
        world: &World,
        caller: Caller,
        gated: impl Fn(&Address) -> bool,
    ) -> Result<Checked<'l>, LandingError> {
        self.landing.check_parts(gated)?;
        self.landing.check_public(world)?;
        self.landing.check_links_document(world, caller)?;
        Ok(Checked { landing: self.landing, caller })
    }
}

/// A landing that [`Held::check`] has passed, and nothing else makes one.
#[derive(Debug)]
pub struct Checked<'l> {
    landing: &'l Landing,
    caller: Caller,
}

impl Checked<'_> {
    /// Stages the landing in the caller's transaction, and says what it makes.
    ///
    /// # Errors
    ///
    /// The refusal of the first part that its own store refuses:
    /// [`LandingError::Version`], [`LandingError::Link`] or
    /// [`LandingError::Document`]. Then [`Fault::AddressOfMade`], where the
    /// request gives by its address something that the landing has now made.
    ///
    /// **Precondition.** The transaction's base is the world that
    /// [`Held::check`] was asked of, and nothing is staged yet.
    pub fn stage(self, stg: &mut Staging<World>) -> Result<Foretold, LandingError> {
        let ends = self.landing.stage_parts(stg, self.caller)?;
        self.landing.check_given(stg.records())?;
        Ok(self.landing.foretold(stg, &ends))
    }
}

impl HeldTo<'_> {
    /// Returns all that has moved in `world`, or `None` where nothing has.
    ///
    /// The newest state is told by the readers' rule (CHANGE-SETS-1346), and
    /// the newest version of a file and of an edition by the one that the
    /// board counts as its head.
    fn moved(&self, tree: &Address, world: &World) -> Option<Moved> {
        let newest = world.current_snapshot(tree);
        let head = |document: &Address| trunk_head(world.m3(), document);
        let files = self.files.iter().filter_map(|&(at, doc, base)| {
            let newest = head(doc);
            (newest.as_ref() != Some(base)).then(|| (at, trunk_of(doc), newest))
        });
        let sealed = head(self.sealed);
        let moved = Moved {
            state: (newest.as_ref() != Some(self.state)).then_some(newest),
            files: files.collect(),
            sealed: (sealed.as_ref() != Some(self.sealed)).then_some(sealed),
        };
        (moved != Moved::default()).then_some(moved)
    }
}

impl Part {
    /// Returns every address that the part gives, each as it stands in the
    /// request; of a span its first.
    fn addresses(&self) -> Vec<Address> {
        let mut given = Vec::new();
        match self {
            Part::Record(shot) => add_shot(&mut given, shot),
            Part::Version { doc, shot } => {
                given.push(doc.clone());
                add_shot(&mut given, shot);
            }
            Part::Link(link) => {
                given.extend(link.replaces.clone());
                if let Named::Address(home) = &link.home {
                    given.push(home.clone());
                }
                for end in [&link.from, &link.to] {
                    match end {
                        End::Named(named) => given.extend(named.iter().filter_map(|named| match named {
                            Named::Address(address) => Some(address.clone()),
                            Named::Part(_) => None,
                        })),
                        End::Spans(spans) => add_spans(&mut given, spans),
                        End::Words { .. } => {}
                    }
                }
                match &link.ty {
                    SlotArg::Addrs(types) => given.extend(types.iter().cloned()),
                    SlotArg::Spans(spans) => add_spans(&mut given, spans),
                    SlotArg::Resolve(_) => {}
                }
            }
            Part::LinksDocument | Part::NewFile => {}
        }
        given
    }
}

fn add_shot(given: &mut Vec<Address>, shot: &Shot) {
    given.extend(shot.base.iter().map(|base| base.member.clone()));
    given.extend(shot.draft.clone());
    for entry in &shot.ispans {
        given.extend([entry.origin.clone(), entry.ispan.i_start().clone()]);
    }
}

fn add_spans(given: &mut Vec<Address>, spans: &[Span]) {
    given.extend(spans.iter().filter_map(|span| skep_address::validate(span.start().clone()).ok()));
}

/// Reads a file's new version, and where the words at each changed stretch
/// and at one position on either side are quoted from.
///
/// The stretches are the ones that the version's own record keeps, so what is
/// told is what was stored of the request, and not the request.
fn version_made(world: &World, part: usize, version: Address) -> ForetoldVersion {
    let terms = world.m5().shot_terms(&version).expect("a publication's version keeps its terms");
    let extent = world.m5().content_count(&version);
    let one = Nat::from(1u32);
    // How far the stretches so far have pushed what follows: what they put in,
    // and what they took out.
    let (mut put, mut taken) = (Nat::default(), Nat::default());
    let changes = terms.stretches.iter().map(|stretch| {
        let first = &stretch.start + &put - &taken;
        let past = &first + &stretch.placed;
        put += &stretch.placed;
        taken += &stretch.width;
        let at = if first > one { &first - &one } else { one.clone() };
        // Through the position behind the stretch, where the version has one.
        let last = if past <= extent { past } else { extent.clone() };
        let ispans = if last < at {
            Vec::new()
        } else {
            world.m5().resolve(&version, &positions(at.clone(), &last - &at + &one))
        };
        Quoted { at, ispans }
    });
    let changes = changes.collect();
    let base = terms.base.clone().expect("a file's next version is made over one");
    ForetoldVersion { part, doc: trunk_of(&version), base, extent, changes, version }
}

/// Returns the span of `width` positions from `first` on.
fn positions(first: Nat, width: Nat) -> Span {
    ordinal_vspan(VPos::content(first), width).expect("a position and a width of at least one")
}

/// Returns whether `version` is a version of `document` on its own line.
pub fn is_version_of(version: &Address, document: &Address) -> bool {
    version.level() == Level::Document && parent(version).as_ref() == Some(document) && trunk_of(version) == *document
}

/// Returns the types that a type slot names by their addresses.
fn named_types(ty: &SlotArg) -> &[Address] {
    match ty {
        SlotArg::Addrs(types) => types,
        SlotArg::Spans(_) | SlotArg::Resolve(_) => &[],
    }
}

/// Returns whether a type slot names `ty` and nothing else.
fn names_alone(slot: &SlotArg, ty: &Address) -> bool {
    named_types(slot) == std::slice::from_ref(ty)
}

/// Returns whether links typed `ty` are made by one write alone: a
/// retraction, a supersession claim, a `replaces`, a correspondence record,
/// an edition claim, and a read-with.
fn has_one_writer(ty: &Address) -> bool {
    let slot = enc([ty]);
    let class = coverage_class(&slot);
    let shipped = |ty| class == *registry().shipped_class(ty);
    shipped(ShippedType::Retraction)
        || shipped(ShippedType::Supersedes)
        || is_replaces_class(&slot)
        || is_correspondence_class(&slot)
        || ty == edition_type()
        || ty == read_with_type()
}
