//! What the signature of a landing is made over (wire.md §Landings, CHANGE-SETS-1344,
//! CHANGE-SETS-1350).
//!
//! The lander spells all of it from what it composed, and takes nothing of what the board
//! answered: each thing that the landing makes stands in it by its place, since nobody holds an
//! address before the commit. The body itself is `skep_identity`'s `entry_body_land`, the one
//! function that the board and every reader spell it by.
//!
//! **A word is signed by its value, or by where it is quoted from.** By its value stands the
//! record's statement, and each word that was first written in the very file into which its
//! change puts it again, as one that moves within it. Every other word stands by its address.

use std::num::NonZeroU64;

use skep_address::{Address, Span};
use skep_identity::{entry_body_land, unit_span, EntryBody, LandedEnd, LandedLink, Landing as Signed, LandingFault, LinkHome, MadeDocument, NextVersion, ShotBase, ShotSegmentPiece};

use super::composed::{Landing, LinkIs, Names};
use crate::address::parse_address;

/// Why a landing has no signed form. Nothing was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NoBody {
    /// This text, which stands where an address has to, is none.
    NoAddress(String),
    /// What was composed has no form that is signed.
    Fault(LandingFault),
}

/// The numbers of the documents that a landing makes: the record's, and the document of links.
const RECORD: u64 = 1;
const LINKS: u64 = 2;

fn address(text: &str) -> Result<Address, NoBody> {
    parse_address(text).ok_or_else(|| NoBody::NoAddress(text.to_string()))
}

/// Returns the signed body of `landing`.
///
/// # Errors
///
/// [`NoBody`].
pub(super) fn body(landing: &Landing) -> Result<EntryBody, NoBody> {
    let tree = address(&landing.tree)?;
    let own = unit_span(&tree);
    let homes: Vec<LinkHome> = landing.links.iter().map(|link| link.home.as_ref().map_or(Ok(LinkHome::Made(LINKS)), |home| address(home).map(LinkHome::Standing))).collect::<Result<_, _>>()?;
    // A link is known by its home and its number among those that the landing writes there.
    let number = |at: usize| homes[..=at].iter().filter(|home| **home == homes[at]).count() as u64;
    let types: Vec<Span> = landing.links.iter().map(|link| address(link.is.ty()).map(|ty| unit_span(&ty))).collect::<Result<_, _>>()?;
    let files: Vec<Address> = landing.versions.iter().map(|version| address(&version.file)).collect::<Result<_, _>>()?;
    let standing = |name: &Names| if let Names::Address(to) = name { address(to).map(|to| Some(unit_span(&to))) } else { Ok(None) };
    let spans: Vec<Vec<Option<Span>>> = landing.links.iter().map(|link| link.to.iter().map(standing).collect()).collect::<Result<_, _>>()?;
    let end = |at: usize, index: usize| match &landing.links[at].to[index] {
        Names::Version(version) => LandedEnd::NextVersion(files[*version].clone()),
        Names::Link(other) => LandedEnd::Link { home: homes[*other].clone(), number: number(*other) },
        Names::Links => LandedEnd::Document(LINKS),
        Names::Address(_) => LandedEnd::Span(spans[at][index].as_ref().unwrap_or(&own)),
    };
    let base = address(&landing.base)?;
    let links = landing.links.iter().enumerate().map(|(at, link)| LandedLink {
        home: homes[at].clone(),
        ty: vec![LandedEnd::Span(&types[at])],
        from: match link.is {
            LinkIs::LeadsToLinks => vec![LandedEnd::Span(&own)],
            LinkIs::Piece(_) => Vec::new(),
            LinkIs::State | LinkIs::SealedFor => vec![LandedEnd::Words { document: RECORD, ordinal: 1, width: 1 }],
        },
        to: (0..link.to.len()).map(|index| end(at, index)).collect(),
        replaces: (link.is == LinkIs::State).then(|| base.clone()),
    });
    let links: Vec<LandedLink<'_>> = links.collect();

    let bases: Vec<Address> = landing.versions.iter().map(|version| address(&version.base)).collect::<Result<_, _>>()?;
    let starts: Vec<Vec<Address>> = landing.versions.iter().map(|version| version.pieces.iter().map(|run| address(&format!("{}.{}", run.chain, run.first))).collect()).collect::<Result<_, _>>()?;
    let mut versions = Vec::with_capacity(landing.versions.len());
    for (at, version) in landing.versions.iter().enumerate() {
        let (mut pieces, mut next) = (Vec::new(), 0usize);
        for cut in &version.stretches {
            let come = version.pieces.iter().zip(&starts[at]).zip(&version.texts).skip(next).take(cut.count);
            for ((run, start), text) in come {
                if run.document().as_ref() == Some(&version.file) {
                    pieces.extend(text.chunks(1).map(ShotSegmentPiece::Value));
                } else if let Some(width) = NonZeroU64::new(run.width) {
                    pieces.push(ShotSegmentPiece::Window { start, width });
                }
            }
            next += cut.count;
            pieces.push(ShotSegmentPiece::Stretch { start: cut.start, width: cut.width });
        }
        versions.push(NextVersion { file: files[at].clone(), base: ShotBase { member: &bases[at], extent: version.extent }, pieces });
    }
    let mut documents = vec![MadeDocument { first_version: Some(vec![ShotSegmentPiece::Value(&landing.statement)]) }];
    documents.extend(landing.document_of_links.is_none().then_some(MadeDocument { first_version: None }));
    entry_body_land(&Signed { tree: &tree, account: address(&landing.owner)?, documents, versions, links }, usize::MAX).map_err(NoBody::Fault)
}
