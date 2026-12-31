//! The signed body of a landing, as the daemon composes it.
//!
//! One signature covers all that a landing makes public, and whoever checks
//! it later has no request: only what stands on the board afterwards
//! (CHANGE-SETS-1351). So the daemon composes the body from what stands too.
//! [`body`] reads the documents, the versions and the links off the world
//! into which the landing has just been staged, in the lists that a later
//! checker fills from the board's answers ([`StoredLanding`]), and leaves the
//! turning of addresses into places, and the spelling, to skep-identity. A
//! landing that the daemon lets in is therefore one that can be checked: the
//! checker's bytes are these.
//!
//! **What is in the lists.** Every document and every version that the
//! landing makes, and every link that it writes where a reader of the tree
//! reads it, the board's own among them: the `replaces` link behind the new
//! state, which the body leaves out and holds to its place, and, where the
//! record's words were staged in a document that is no private draft, the
//! link that the board notes there. The links that it notes in a private
//! draft are in none.
//!
//! **What a version placed** is read stretch by stretch, as its own record
//! names them, each stretch's words by the arrangement's own runs. Words kept
//! in the version's own document are taken by their values, and all others by
//! where they stand.

use std::num::NonZeroU64;

use skep_address::{document_of, Address, Nat, Span};
use skep_arrangement::{ordinal_vspan, trunk_of, HasM5, Ispan, VPos};
use skep_content::{HasContent, Piece};
use skep_engine::landing::{Fault, Foretold};
use skep_engine::World;
use skep_identity::{
    entry_body_land, EntryBody, EntrySlot, LandingFault, LinkSlots, ShotBase, StoredFault, StoredLanding, StoredLink,
    StoredPiece, StoredVersion,
};
use skep_links::replaces_type;

use super::MAX_SHOT_BODY_BYTES;

/// Why a landing has no signed body, though each of its parts was staged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::auth) enum Uncheckable {
    /// The part at fault, with the fault that the request is refused for.
    Part(Option<usize>, Fault),
    /// The body passes its budget.
    PastBudget,
}

/// Composes what is signed of the landing that `word` tells, from `world`,
/// where it stands.
///
/// # Errors
///
/// [`Uncheckable`]: what stands is nothing that a later checker could hold a
/// signature to, so the landing is refused. The steps ahead of this one leave
/// nothing of the kind that is known, and this holds the board to it all the
/// same.
///
/// **Precondition.** `world` is the one in which `word`'s landing is staged.
pub(in crate::auth) fn body(world: &World, tree: &Address, word: &Foretold) -> Result<EntryBody, Uncheckable> {
    let record = Placed::of(world, &word.record.version)?;
    let files = word.versions.iter().map(|made| Placed::of(world, &made.version));
    let placed = std::iter::once(Ok(record)).chain(files).collect::<Result<Vec<_>, _>>()?;
    let ends: Vec<[Vec<Span>; 3]> = word
        .links
        .iter()
        .map(|made| [made.link.from_slot(), made.link.to_slot(), made.link.type_slot()].map(|slot| slot.spans().cloned().collect()))
        .collect();
    let links = word.links.iter().zip(&ends).map(|(made, [from, to, ty])| StoredLink {
        address: &made.address,
        slots: LinkSlots { from: EntrySlot(from), to: EntrySlot(to), ty: EntrySlot(ty) },
    });
    let stored = StoredLanding {
        tree,
        replaces_type: replaces_type(),
        documents: word.documents.iter().map(|(_, document)| document).collect(),
        versions: placed.iter().map(|placed| placed.stored(world)).collect::<Result<_, _>>()?,
        links: links.collect(),
    };
    let landing = stored.landing().map_err(|fault| told(word, fault))?;
    entry_body_land(&landing, MAX_SHOT_BODY_BYTES).map_err(|fault| match fault {
        LandingFault::PastBudget | LandingFault::Unspellable => Uncheckable::PastBudget,
        _ => Uncheckable::Part(None, Fault::Uncheckable),
    })
}

/// One stretch of a version: the base's positions that it replaces, where the
/// version has a base, and the runs of addresses that it put in.
struct Run {
    replaces: Option<(u64, u64)>,
    ispans: Vec<Ispan>,
}

/// A version that the landing made, with the addresses that it placed.
struct Placed<'a> {
    version: &'a Address,
    base: Option<(&'a Address, u64)>,
    runs: Vec<Run>,
}

impl<'a> Placed<'a> {
    fn of(world: &'a World, version: &'a Address) -> Result<Placed<'a>, Uncheckable> {
        let terms = world.m5().shot_terms(version).expect("a publication's version keeps its terms");
        let number = |n: &Nat| u64::try_from(n).map_err(|_| Uncheckable::PastBudget);
        let at = |first: Nat, width: &Nat| match ordinal_vspan(VPos::content(first), width.clone()) {
            Some(span) => world.m5().resolve(version, &span),
            // A stretch that puts in nothing.
            None => Vec::new(),
        };
        let mut runs = Vec::with_capacity(terms.stretches.len().max(1));
        if terms.stretches.is_empty() {
            runs.push(Run { replaces: None, ispans: at(Nat::from(1u32), &terms.placed) });
        }
        let (mut put, mut taken) = (Nat::default(), Nat::default());
        for stretch in &terms.stretches {
            let first = &stretch.start + &put - &taken;
            put += &stretch.placed;
            taken += &stretch.width;
            let replaces = Some((number(&stretch.start)?, number(&stretch.width)?));
            runs.push(Run { replaces, ispans: at(first, &stretch.placed) });
        }
        let base = match (&terms.base, &terms.base_extent) {
            (Some(member), Some(extent)) => Some((member, number(extent)?)),
            _ => None,
        };
        Ok(Placed { version, base, runs })
    }

    /// Returns the version as a later checker has it.
    fn stored<'s>(&'s self, world: &'s World) -> Result<StoredVersion<'s>, Uncheckable> {
        let document = trunk_of(self.version);
        let mut pieces = Vec::new();
        for run in &self.runs {
            for ispan in &run.ispans {
                let start = ispan.i_start();
                if document_of(start).is_some_and(|origin| trunk_of(&origin) == document) {
                    let mut values: Vec<&[u8]> = Vec::new();
                    for piece in world.content().pieces(start.tumbler(), ispan.width()) {
                        match piece {
                            Piece::Bytes(bytes) => values.extend(bytes.chunks(1)),
                            Piece::Value(value) => values.push(value.as_bytes()),
                        }
                    }
                    pieces.push(StoredPiece::Words { start, values });
                } else {
                    let width = u64::try_from(ispan.width()).ok().and_then(NonZeroU64::new);
                    pieces.push(StoredPiece::Window { start, width: width.ok_or(Uncheckable::PastBudget)? });
                }
            }
            if let Some((start, width)) = run.replaces {
                pieces.push(StoredPiece::Stretch { start, width });
            }
        }
        let base = self.base.map(|(member, extent)| ShotBase { member, extent });
        Ok(StoredVersion { address: self.version, base, pieces })
    }
}

/// Finds the part that a fault of what stands comes of.
fn told(word: &Foretold, fault: StoredFault) -> Uncheckable {
    let part = match &fault {
        StoredFault::MadeNamedByAddress(address) => {
            let names = |slot: &skep_links::Endset| slot.spans().any(|span| span.start() == address);
            let link = word.links.iter().find(|made| {
                names(made.link.from_slot()) || names(made.link.to_slot()) || names(made.link.type_slot())
            });
            return Uncheckable::Part(link.map(|made| made.part), Fault::AddressOfMade);
        }
        StoredFault::NotOfItsKind(address)
        | StoredFault::TwoAccounts(address)
        | StoredFault::NotTheNextVersion(address)
        | StoredFault::WordsOfAnotherDocument(address)
        | StoredFault::SecondReplaces(address)
        | StoredFault::ReplacesOutOfPlace(address)
        | StoredFault::LinkMissing(address) => part_of(word, address),
        _ => None,
    };
    Uncheckable::Part(part, Fault::Uncheckable)
}

/// Returns the part that made what stands at `address`.
fn part_of(word: &Foretold, address: &Address) -> Option<usize> {
    let documents = word.documents.iter().map(|(part, document)| (*part, document));
    let versions = word.versions.iter().map(|made| (made.part, &made.version));
    let links = word.links.iter().map(|made| (made.part, &made.address));
    let record = std::iter::once((word.record.part, &word.record.version));
    documents.chain(versions).chain(record).chain(links).find(|(_, made)| *made == address).map(|(part, _)| part)
}
