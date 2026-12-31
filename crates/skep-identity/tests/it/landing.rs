//! What is signed of a landing: its form worked out by hand, the same form
//! from what stands afterwards, and every alteration told.
//!
//! One landing serves them all. It changes three files of the tree
//! `1.0.1.0.10`, makes the document of its record and an empty document of
//! links, and writes two pieces and the snapshot in the tree, two links in a
//! document of links that stood before, and one in the new one.

use std::num::NonZeroU64;

use skep_address::{Address, Span};
use skep_identity::{
    entry_body_land, entry_frame, signed_form, unit_span, BoardTerm, DocTerm, EntrySlot, LandedEnd,
    LandedLink, Landing, LandingFault, LinkHome, LinkSlots, MadeDocument, NextVersion, ShotBase,
    ShotSegmentPiece, StoredFault, StoredLanding, StoredLink, StoredPiece, StoredVersion,
};

use crate::common::*;

/// An address as the tests spell one.
fn at(text: &str) -> Address {
    addr(&text.split('.').map(|c| c.parse().expect("a component")).collect::<Vec<u32>>())
}

/// The span of `width` words from `start`.
fn words_at(start: &str, width: u32) -> Span {
    let start = at(start).tumbler().clone();
    let len = start.len();
    Span::new(start, width_at_last(len, width)).expect("a span of words")
}

const TREE: &str = "1.0.1.0.10";
const LINKS: &str = "1.0.1.0.20";
const REPLACED: &str = "1.0.1.0.10.0.2.8";
const T_PIECE: &str = "1.1.0.1.0.1.0.3.31.2";
const T_SNAPSHOT: &str = "1.1.0.1.0.1.0.3.31.1";
const T_REPLACES: &str = "1.1.0.1.0.1.0.3.12";
const T_LANDED: &str = "1.1.0.1.0.1.0.3.67.1";
const RECORD_WORDS: [&[u8]; 4] = [b"landed", b"w", b"h", b"y"];

/// Every address and span that the landing's two tellings borrow.
struct Board {
    tree: Address,
    replaces: Address,
    /// The record's document, its first version and its first word; the new
    /// document of links.
    made: [Address; 4],
    /// Per file: its base, its next version, where its new words are quoted
    /// from.
    files: [[Address; 3]; 3],
    /// The links, by address, with their type, `from` and `to` as stored.
    links: Vec<(Address, [Vec<Span>; 3])>,
    sealed: Span,
    piece: Span,
    snapshot: Span,
    landed: Span,
    standing: Span,
    tree_span: Span,
}

impl Board {
    fn new() -> Board {
        let unit = |text: &str| unit_span(&at(text));
        let file = |n: u32| {
            [
                at(&format!("1.0.1.0.{n}.4")),
                at(&format!("1.0.1.0.{n}.5")),
                at(&format!("1.0.2.0.40.0.1.{}", n * 100)),
            ]
        };
        let link = |text: &str, ty: &str, from: Vec<Span>, to: Vec<Span>| {
            (at(text), [vec![unit(ty)], from, to])
        };
        let first_word = words_at("1.0.1.0.31.0.1.1", 1);
        Board {
            tree: at(TREE),
            replaces: at(T_REPLACES),
            made: [at("1.0.1.0.31"), at("1.0.1.0.31.1"), at("1.0.1.0.31.0.1.1"), at("1.0.1.0.32")],
            files: [file(11), file(12), file(13)],
            links: vec![
                link(
                    "1.0.1.0.10.0.2.9",
                    T_PIECE,
                    vec![],
                    vec![unit("1.0.1.0.11.5"), unit("1.0.1.0.12.5"), unit("1.0.1.0.14.2")],
                ),
                link(
                    "1.0.1.0.10.0.2.10",
                    T_PIECE,
                    vec![],
                    vec![unit("1.0.1.0.10.0.2.9"), unit("1.0.1.0.13.5")],
                ),
                link(
                    "1.0.1.0.10.0.2.11",
                    T_SNAPSHOT,
                    vec![first_word.clone()],
                    vec![unit("1.0.1.0.10.0.2.10")],
                ),
                link(
                    "1.0.1.0.10.0.2.12",
                    T_REPLACES,
                    vec![unit("1.0.1.0.10.0.2.11")],
                    vec![unit(REPLACED)],
                ),
                link(
                    "1.0.1.0.20.0.2.6",
                    T_LANDED,
                    vec![first_word, words_at("1.0.1.0.31.0.1.3", 2)],
                    vec![unit("1.0.2.0.40.1")],
                ),
                link(
                    "1.0.1.0.20.0.2.7",
                    T_LANDED,
                    vec![unit("1.0.1.0.31.1")],
                    vec![unit("1.0.1.0.20.0.2.6")],
                ),
                link("1.0.1.0.32.0.2.1", T_LANDED, vec![unit(TREE)], vec![unit("1.0.1.0.32")]),
            ],
            sealed: unit("1.0.2.0.40.1"),
            piece: unit(T_PIECE),
            snapshot: unit(T_SNAPSHOT),
            landed: unit(T_LANDED),
            standing: unit("1.0.1.0.14.2"),
            tree_span: unit(TREE),
        }
    }

    /// The landing as its signer asks for it: nothing made has an address.
    fn asked(&self) -> Landing<'_> {
        let tree = LinkHome::Standing(at(TREE));
        let links = LinkHome::Standing(at(LINKS));
        let next = |n: u32| LandedEnd::NextVersion(at(&format!("1.0.1.0.{n}")));
        let words = |ordinal, width| LandedEnd::Words { document: 1, ordinal, width };
        let link = |home: &LinkHome, ty, from, to| LandedLink {
            home: home.clone(),
            ty: vec![LandedEnd::Span(ty)],
            from,
            to,
            replaces: None,
        };
        Landing {
            tree: &self.tree,
            account: at("1.0.1"),
            documents: vec![
                MadeDocument {
                    first_version: Some(RECORD_WORDS.map(ShotSegmentPiece::Value).to_vec()),
                },
                MadeDocument { first_version: None },
            ],
            versions: [2, 0, 1]
                .map(|n: usize| {
                    let [base, _, from] = &self.files[n];
                    NextVersion {
                        file: at(&format!("1.0.1.0.{}", n + 11)),
                        base: ShotBase { member: base, extent: 900 },
                        pieces: vec![
                            ShotSegmentPiece::Window { start: from, width: width(7) },
                            ShotSegmentPiece::Stretch { start: 30, width: 5 },
                        ],
                    }
                })
                .to_vec(),
            links: vec![
                link(&links, &self.landed, vec![words(1, 1), words(3, 2)], vec![LandedEnd::Span(&self.sealed)]),
                link(&tree, &self.piece, vec![], vec![next(11), next(12), LandedEnd::Span(&self.standing)]),
                link(
                    &tree,
                    &self.piece,
                    vec![],
                    vec![LandedEnd::Link { home: tree.clone(), number: 1 }, next(13)],
                ),
                link(
                    &links,
                    &self.landed,
                    vec![LandedEnd::FirstVersion(1)],
                    vec![LandedEnd::Link { home: links.clone(), number: 1 }],
                ),
                LandedLink {
                    replaces: Some(at(REPLACED)),
                    ..link(
                        &tree,
                        &self.snapshot,
                        vec![words(1, 1)],
                        vec![LandedEnd::Link { home: tree.clone(), number: 2 }],
                    )
                },
                link(
                    &LinkHome::Made(2),
                    &self.landed,
                    vec![LandedEnd::Span(&self.tree_span)],
                    vec![LandedEnd::Document(2)],
                ),
            ],
        }
    }

    /// The landing as whoever comes later finds it, in no order.
    fn stands(&self) -> StoredLanding<'_> {
        let mut versions: Vec<StoredVersion<'_>> = self
            .files
            .iter()
            .map(|[base, next, from]| StoredVersion {
                address: next,
                base: Some(ShotBase { member: base, extent: 900 }),
                pieces: vec![
                    StoredPiece::Window { start: from, width: width(7) },
                    StoredPiece::Stretch { start: 30, width: 5 },
                ],
            })
            .collect();
        versions.push(StoredVersion {
            address: &self.made[1],
            base: None,
            pieces: vec![StoredPiece::Words { start: &self.made[2], values: RECORD_WORDS.to_vec() }],
        });
        StoredLanding {
            tree: &self.tree,
            replaces_type: &self.replaces,
            documents: vec![&self.made[3], &self.made[0]],
            versions,
            links: self.links.iter().rev().map(|(address, slots)| stored(address, slots)).collect(),
        }
    }

    /// The body that is put together from what stands.
    fn body(&self) -> Vec<u8> {
        body(&self.stands().landing().expect("a landing stands"))
    }
}

fn stored<'a>(address: &'a Address, [ty, from, to]: &'a [Vec<Span>; 3]) -> StoredLink<'a> {
    let slots = LinkSlots { ty: EntrySlot(ty), from: EntrySlot(from), to: EntrySlot(to) };
    StoredLink { address, slots }
}

fn width(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).expect("a width")
}

fn body(landing: &Landing<'_>) -> Vec<u8> {
    let body = entry_body_land(landing, usize::MAX).expect("a landing");
    assert_eq!(body.op(), "land");
    body.as_bytes().to_vec()
}

// ------------------------------------------------------- the form, by hand

fn n(n: u64) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}

fn text(text: &str) -> Vec<u8> {
    delimited(text.as_bytes())
}

fn delimited(bytes: &[u8]) -> Vec<u8> {
    [&u32::try_from(bytes.len()).expect("short").to_be_bytes()[..], bytes].concat()
}

fn slot(ends: &[Vec<u8>]) -> Vec<u8> {
    [vec![5], n(ends.len() as u64), ends.concat()].concat()
}

/// A thing that stood before, by its address.
fn old(address: &str) -> Vec<u8> {
    let width = format!("{}1", "0.".repeat(address.split('.').count() - 1));
    [vec![0], text(address), text(&width)].concat()
}

/// The landing's body, byte for byte, with none of the crate's builders.
fn by_hand() -> Vec<u8> {
    let standing = |home: &str| [vec![1], text(home)].concat();
    let next = |file: &str| [vec![3], text(file)].concat();
    let words = |first, width| [vec![5], n(1), n(first), n(width)].concat();
    let nothing = 0u32.to_be_bytes().to_vec();
    let record = [
        n(4),
        vec![2],
        n(4),
        [text("landed"), text("w"), text("h"), text("y")].concat(),
        nothing.clone(),
    ]
    .concat();
    let version = |file: u32| {
        let base = [vec![1], n(1), text(&format!("1.0.1.0.{file}.4")), n(900)].concat();
        let shot = [
            n(7),
            vec![1],
            text(&format!("1.0.2.0.40.0.1.{}", file * 100)),
            n(7),
            delimited(&base),
            text("stretches"),
            n(1),
            n(30),
            n(5),
            n(7),
        ]
        .concat();
        [vec![2], text(&format!("1.0.1.0.{file}")), delimited(&shot)].concat()
    };
    let link = |home: Vec<u8>, ty: &str, from: &[Vec<u8>], to: &[Vec<u8>], replaces: Vec<u8>| {
        [vec![3], home, slot(&[old(ty)]), slot(from), slot(to), replaces].concat()
    };
    let replaced = delimited(&[vec![1], n(1), text(REPLACED)].concat());
    [
        n(2),
        [vec![1], text("1.0.1"), delimited(&record)].concat(),
        [vec![1], text("1.0.1"), nothing.clone()].concat(),
        n(3),
        version(11),
        version(12),
        version(13),
        n(6),
        link(
            standing(TREE),
            T_PIECE,
            &[],
            &[next("1.0.1.0.11"), next("1.0.1.0.12"), old("1.0.1.0.14.2")],
            nothing.clone(),
        ),
        link(
            standing(TREE),
            T_PIECE,
            &[],
            &[[vec![4], standing(TREE), n(1)].concat(), next("1.0.1.0.13")],
            nothing.clone(),
        ),
        link(
            standing(TREE),
            T_SNAPSHOT,
            &[words(1, 1)],
            &[[vec![4], standing(TREE), n(2)].concat()],
            replaced,
        ),
        link(
            standing(LINKS),
            T_LANDED,
            &[words(1, 1), words(3, 2)],
            &[old("1.0.2.0.40.1")],
            nothing.clone(),
        ),
        link(
            standing(LINKS),
            T_LANDED,
            &[[vec![2], n(1)].concat()],
            &[[vec![4], standing(LINKS), n(1)].concat()],
            nothing.clone(),
        ),
        link([vec![2], n(2)].concat(), T_LANDED, &[old(TREE)], &[[vec![1], n(2)].concat()], nothing),
    ]
    .concat()
}

/// A landing of three files is the body worked out by hand, from the request
/// and from what stands alike (CHANGE-SETS-1351).
#[test]
fn a_landing_of_three_files_is_the_body_worked_out_by_hand() {
    let board = Board::new();
    assert_eq!(body(&board.asked()), by_hand(), "from the request");
    assert_eq!(board.body(), by_hand(), "from what stands");
}

/// The frame of that landing, for good: every byte that a key signs.
#[test]
fn the_golden_form_of_a_landing() {
    let board = Board::new();
    let body = entry_body_land(&board.asked(), usize::MAX).expect("a landing");
    let term = BoardTerm { log_position: 41_207, chain: [0x5A; 32] };
    let frame = entry_frame("mldsa65-ed25519", term, &at("1.0.1"), DocTerm::One(&board.tree), &body);
    let hex: String = frame.iter().map(|b| format!("{b:02x}")).collect();
    let pinned: String = GOLDEN.split_whitespace().collect();
    assert_eq!(hex, pinned, "the bytes that a landing's signature is made over");
}

/// Where the documents, versions and links came to stand is no part of the
/// form: at other addresses the same landing has the same body.
#[test]
fn the_addresses_that_the_commit_gave_are_not_signed() {
    let mut board = Board::new();
    let moved = |t: String| t.replace("1.0.1.0.31", "1.0.1.0.51").replace("1.0.1.0.32", "1.0.1.0.52");
    for address in &mut board.made {
        *address = at(&moved(address.to_string()));
    }
    for (address, slots) in &mut board.links {
        *address = at(&moved(address.to_string()));
        for span in slots.iter_mut().flatten() {
            let start = at(&moved(span.start().to_string())).tumbler().clone();
            *span = Span::new(start, span.width().clone()).expect("a span");
        }
    }
    assert_eq!(board.body(), by_hand());
}

/// Each alteration of what stands gives another body, or none at all.
#[test]
fn any_alteration_is_another_body() {
    type Alter = fn(&mut Board);
    let cases: &[(&str, Alter)] = &[
        ("two files' changes, swapped", |b| {
            let first = b.files[0][2].clone();
            b.files[0][2] = std::mem::replace(&mut b.files[1][2], first);
        }),
        ("where a file's words are quoted from", |b| b.files[2][2] = at("1.0.2.0.40.0.1.1301")),
        ("the address of the standing file", |b| b.links[0].1[2][2] = unit_span(&at("1.0.1.0.14.3"))),
        ("what was sealed", |b| b.links[4].1[2][0] = unit_span(&at("1.0.2.0.40.2"))),
        ("what the snapshot replaces", |b| b.links[3].1[2][0] = unit_span(&at("1.0.1.0.10.0.2.7"))),
        ("the words that a link leads from", |b| b.links[4].1[1][1] = words_at("1.0.1.0.31.0.1.2", 2)),
        ("the order of two links in the tree", |b| {
            let first = b.links[0].1.clone();
            b.links[0].1 = std::mem::replace(&mut b.links[1].1, first);
        }),
        ("the order of two links in the document of links", |b| {
            let first = b.links[4].1.clone();
            b.links[4].1 = std::mem::replace(&mut b.links[5].1, first);
        }),
        ("the order of two names in a piece", |b| b.links[0].1[2].swap(0, 1)),
        ("the document that two links stand in", |b| {
            b.links[4].0 = at("1.0.1.0.21.0.2.6");
            b.links[5].0 = at("1.0.1.0.21.0.2.7");
            b.links[5].1[2][0] = unit_span(&at("1.0.1.0.21.0.2.6"));
        }),
        ("the second link of another document", |b| {
            b.links[5].1[2][0] = unit_span(&at("1.0.1.0.10.0.2.9"));
        }),
        ("the file that a version is of", |b| {
            b.files[2][0] = at("1.0.1.0.15.4");
            b.files[2][1] = at("1.0.1.0.15.5");
            b.links[1].1[2][1] = unit_span(&at("1.0.1.0.15.5"));
        }),
        ("the version that a file's is made over", |b| {
            b.files[2][0] = at("1.0.1.0.13.5");
            b.files[2][1] = at("1.0.1.0.13.6");
            b.links[1].1[2][1] = unit_span(&at("1.0.1.0.13.6"));
        }),
        ("the last link taken away", |b| {
            b.links.remove(5);
        }),
        ("a link added", |b| {
            let slots = b.links[4].1.clone();
            b.links.push((at("1.0.1.0.20.0.2.8"), slots));
        }),
    ];
    for (what, alter) in cases {
        let mut board = Board::new();
        alter(&mut board);
        assert_ne!(board.body(), by_hand(), "{what}");
    }
    // The words of the landing's record, and the account of what is made.
    let board = Board::new();
    let mut asked = board.asked();
    asked.documents[0].first_version.as_mut().expect("words")[1] = ShotSegmentPiece::Value(b"x");
    assert_ne!(body(&asked), by_hand(), "a word of the record");
    let asked = Landing { account: at("1.0.2"), ..board.asked() };
    assert_ne!(body(&asked), by_hand(), "the account");
}

/// The request's own order counts at the links of one home and at the new
/// documents, and nowhere else (CHANGE-SETS-1409).
#[test]
fn the_order_that_counts_is_the_links_of_one_home_and_the_new_documents() {
    let board = Board::new();
    let mut other = board.asked();
    other.versions.reverse();
    // All of the document of links' ahead of all of the tree's.
    other.links.sort_by_key(|link| link.home == LinkHome::Standing(at(TREE)));
    assert_eq!(body(&other), by_hand());
    let mut other = board.asked();
    other.links.swap(1, 2);
    assert_ne!(body(&other), by_hand());
}

/// Exactly one `replaces` stands directly behind the snapshot, and leads from
/// it to one state (CHANGE-SETS-1412).
#[test]
fn a_replaces_link_anywhere_else_makes_no_landing() {
    let refused = |alter: fn(&mut Board)| {
        let mut board = Board::new();
        alter(&mut board);
        let fault = board.stands().landing().expect_err("no landing");
        fault
    };
    let out_of_place = |link: &str| StoredFault::ReplacesOutOfPlace(at(link));
    assert_eq!(refused(|b| drop(b.links.remove(3))), StoredFault::NoReplaces);
    assert_eq!(
        refused(|b| {
            let slots = b.links[3].1.clone();
            b.links.push((at("1.0.1.0.10.0.2.13"), slots));
        }),
        StoredFault::SecondReplaces(at("1.0.1.0.10.0.2.13")),
        "a second one behind the first"
    );
    assert_eq!(
        refused(|b| {
            let slots = b.links[3].1.clone();
            b.links.push((at("1.0.1.0.20.0.2.8"), slots));
        }),
        StoredFault::SecondReplaces(at("1.0.1.0.20.0.2.8")),
        "a second one in another document"
    );
    assert_eq!(
        refused(|b| b.links[3].0 = at("1.0.1.0.20.0.2.8")),
        out_of_place("1.0.1.0.20.0.2.8"),
        "outside the tree"
    );
    assert_eq!(
        refused(|b| {
            // A link slipped in between the two.
            let slots = b.links[0].1.clone();
            b.links[3].0 = at("1.0.1.0.10.0.2.13");
            b.links.push((at("1.0.1.0.10.0.2.12"), slots));
        }),
        out_of_place("1.0.1.0.10.0.2.13"),
        "a link between the two"
    );
    assert_eq!(
        refused(|b| {
            // The snapshot in the document ahead of the tree, and the
            // `replaces` link the tree's first.
            b.links[2].0 = at("1.0.1.0.9.0.2.3");
            b.links[3].1[1][0] = unit_span(&at("1.0.1.0.9.0.2.3"));
            b.links.drain(..2);
        }),
        out_of_place("1.0.1.0.10.0.2.12"),
        "a snapshot outside the tree"
    );
    assert_eq!(
        refused(|b| b.links[3].1[1][0] = unit_span(&at("1.0.1.0.10.0.2.10"))),
        out_of_place("1.0.1.0.10.0.2.12"),
        "leading from a piece"
    );
    assert_eq!(
        refused(|b| b.links[3].1[2].push(unit_span(&at("1.0.1.0.10.0.2.7")))),
        out_of_place("1.0.1.0.10.0.2.12"),
        "leading to two states"
    );
    assert_eq!(
        refused(|b| b.links[3].1[2][0] = unit_span(&at("1.0.1.0.10.0.2.9"))),
        StoredFault::MadeNamedByAddress(at("1.0.1.0.10.0.2.9").tumbler().clone()),
        "leading to a link of this landing"
    );
    // One that names a second type beside `replaces` is a link like any
    // other, and one that nobody signed.
    let mut board = Board::new();
    let mut slots = board.links[3].1.clone();
    slots[0].push(unit_span(&at(T_LANDED)));
    board.links.push((at("1.0.1.0.10.0.2.13"), slots));
    assert_ne!(board.body(), by_hand());
}

/// A document that the row leaves out lends its links nothing, and hides
/// what was signed (CHANGE-SETS-1413).
#[test]
fn a_document_that_the_body_does_not_spell_is_covered_by_nothing() {
    let mut board = Board::new();
    // At the landing's position a link stands in a document that no row
    // names: the landing is what it was, and that link is not of it.
    let stands = board.stands();
    assert_eq!(board.body(), by_hand());
    assert!(!stands.covers(&at("1.0.1.0.77.0.2.1")));
    assert!(!stands.covers(&at("1.0.1.0.20.0.2.8")), "nor one more in a document that is spelled");
    for (link, _) in &board.links {
        assert!(stands.covers(link), "{link}");
    }
    assert!(stands.covers(&at("1.0.1.0.31")) && stands.covers(&at("1.0.1.0.11.5")));
    assert!(!stands.covers(&at("1.0.1.0.11.4")), "a version from before");
    // Where the row does name it, nobody signed that.
    let slots = board.links[4].1.clone();
    board.links.push((at("1.0.1.0.77.0.2.1"), slots));
    assert_ne!(board.body(), by_hand());
    // And a row without the document of links hides the signature.
    let mut board = Board::new();
    board.links.retain(|(link, _)| !link.to_string().starts_with(LINKS));
    assert_ne!(board.body(), by_hand());
}

/// A link that the caller did not hand in is told as just that.
#[test]
fn a_hole_in_a_documents_links_is_a_link_not_handed_in() {
    let mut board = Board::new();
    board.links.remove(1);
    assert_eq!(
        board.stands().landing(),
        Err(StoredFault::LinkMissing(at("1.0.1.0.10.0.2.11")))
    );
}

/// An address of what the landing makes, given as one, is never a place
/// (CHANGE-SETS-1411).
#[test]
fn an_address_of_the_landings_own_making_is_refused() {
    let board = Board::new();
    let stands = board.stands();
    assert_eq!(stands.refuse_own_addresses(&board.asked()), Ok(()));
    let own = |t: &Span| Err(StoredFault::MadeNamedByAddress(t.start().clone()));

    // A signer that guessed the address right: what stands is the same, and
    // the body is another.
    for guessed in ["1.0.1.0.11.5", "1.0.1.0.31", "1.0.1.0.31.1", "1.0.1.0.10.0.2.9"] {
        let guessed = unit_span(&at(guessed));
        let mut asked = board.asked();
        asked.links[1].to[0] = LandedEnd::Span(&guessed);
        assert_ne!(body(&asked), by_hand());
        assert_eq!(stands.refuse_own_addresses(&asked), own(&guessed));
    }
    let word = words_at("1.0.1.0.31.0.1.2", 1);
    let start = at("1.0.1.0.31.0.1.2");
    let mut asked = board.asked();
    asked.versions[0].pieces[0] = ShotSegmentPiece::Window { start: &start, width: width(1) };
    assert_eq!(stands.refuse_own_addresses(&asked), own(&word), "a word quoted in a file");
    let mut asked = board.asked();
    asked.links[5].home = LinkHome::Standing(at("1.0.1.0.32"));
    assert_eq!(stands.refuse_own_addresses(&asked), own(&unit_span(&at("1.0.1.0.32"))), "a home");

    // What stands so has no place that anybody could have signed.
    let refused = |alter: fn(&mut Board)| {
        let mut board = Board::new();
        alter(&mut board);
        let fault = board.stands().landing().expect_err("no landing");
        fault
    };
    for (what, fault) in [
        ("words past the record's", refused(|b| b.links[4].1[1][1] = words_at("1.0.1.0.31.0.1.4", 2))),
        ("two documents at once", refused(|b| b.links[6].1[2][0] = words_at("1.0.1.0.31", 2))),
        ("the link behind the snapshot", refused(|b| b.links[4].1[2][0] = unit_span(&at("1.0.1.0.10.0.2.12")))),
        ("the record's words, in a file", refused(|b| b.files[0][2] = at("1.0.1.0.31.0.1.1"))),
    ] {
        assert!(matches!(fault, StoredFault::MadeNamedByAddress(_)), "{what}: {fault}");
    }
    // An older thing stays an address, however much it reaches over.
    let mut board = Board::new();
    board.links[4].1[2][0] = unit_span(&at("1.0.1"));
    assert_ne!(board.body(), by_hand());
}

/// Words that were placed twice are named by their lowest positions, and
/// words that run on are one element, however the store cut them.
#[test]
fn words_are_named_by_their_lowest_positions() {
    let mut board = Board::new();
    // The end is on "h" and "y", as two spans and in the store's order.
    board.links[4].1[1] = vec![
        words_at("1.0.1.0.31.0.1.1", 1),
        words_at("1.0.1.0.31.0.1.3", 1),
        words_at("1.0.1.0.31.0.1.4", 1),
    ];
    assert_eq!(board.body(), by_hand());
    // The record places its second word again behind the last, and the first
    // two ahead of it once more: no end moves.
    let again = at("1.0.1.0.31.0.1.2");
    let first = at("1.0.1.0.31.0.1.1");
    let quoted = at("1.0.2.0.40.0.1.5");
    let mut stands = board.stands();
    let record = stands.versions.last_mut().expect("the record");
    record.pieces.extend([
        StoredPiece::Window { start: &quoted, width: width(3) },
        StoredPiece::Words { start: &again, values: vec![RECORD_WORDS[1]] },
        StoredPiece::Words { start: &first, values: RECORD_WORDS[..2].to_vec() },
    ]);
    let landing = stands.landing().expect("a landing");
    assert_eq!(landing.links, board.stands().landing().expect("a landing").links);
    assert_ne!(body(&landing), by_hand(), "the record itself is longer");
}

/// A version that is not its base's next is not what was signed as one.
#[test]
fn a_version_beside_the_newest_is_no_next_version() {
    for (base, next) in [
        ("1.0.1.0.11.4", "1.0.1.0.11.6"),
        ("1.0.1.0.11.4", "1.0.1.0.11.4.1"),
        ("1.0.1.0.12.4", "1.0.1.0.11.5"),
        ("1.0.1.0.11", "1.0.1.0.11.2"),
    ] {
        let mut board = Board::new();
        board.files[0][0] = at(base);
        board.files[0][1] = at(next);
        let fault = board.stands().landing().expect_err("no landing");
        let own = [StoredFault::NotTheNextVersion(at(next)), StoredFault::NotOfItsKind(at(next))];
        assert!(own.contains(&fault), "{next} over {base}: {fault}");
    }
    // A new document's first version has no base, and a file's has one.
    let board = Board::new();
    let mut stands = board.stands();
    stands.versions[3].base = stands.versions[0].base;
    assert_eq!(stands.landing(), Err(StoredFault::NotTheNextVersion(at("1.0.1.0.31.1"))));
    let mut stands = board.stands();
    stands.versions[0].base = None;
    assert_eq!(stands.landing(), Err(StoredFault::NotTheNextVersion(at("1.0.1.0.11.5"))));
}

/// Lists that no commit leaves are told by what is wrong with them.
#[test]
fn lists_that_are_no_landings_are_refused() {
    let board = Board::new();
    let other = at("1.0.2.0.33");
    let mut stands = board.stands();
    stands.documents.push(&other);
    assert_eq!(stands.landing(), Err(StoredFault::TwoAccounts(other.clone())));
    let mut stands = board.stands();
    stands.links.push(stands.links[0]);
    assert_eq!(stands.landing(), Err(StoredFault::NotOfItsKind(stands.links[0].address.clone())));
    let mut stands = board.stands();
    stands.versions[3].pieces =
        vec![StoredPiece::Words { start: &board.files[0][2], values: vec![b"w"] }];
    assert_eq!(stands.landing(), Err(StoredFault::WordsOfAnotherDocument(at("1.0.1.0.31.1"))));
}

/// A request whose places lead nowhere, or with no one snapshot, has no body.
#[test]
fn a_request_that_is_no_landing_has_no_body() {
    type Alter = fn(&mut Landing<'_>);
    let tree = || LinkHome::Standing(at(TREE));
    let cases: &[(&str, Alter, LandingFault)] = &[
        ("no snapshot", |l| l.links[4].replaces = None, LandingFault::NoReplaces),
        ("two snapshots", |l| l.links[5].replaces = Some(at(REPLACED)), LandingFault::SecondReplaces(5)),
        (
            "a snapshot elsewhere",
            |l| l.links[4].home = LinkHome::Standing(at(LINKS)),
            LandingFault::SnapshotOutsideTheTree,
        ),
        (
            "one file twice",
            |l| l.versions.push(l.versions[1].clone()),
            LandingFault::SecondVersion(at("1.0.1.0.11")),
        ),
        (
            "another file's version as the base",
            |l| l.versions[0].base = l.versions[1].base,
            LandingFault::BaseOfAnotherFile(at("1.0.1.0.13")),
        ),
        (
            "a version as the file",
            |l| l.versions[0].file = at("1.0.1.0.13.4"),
            LandingFault::NotADocument(at("1.0.1.0.13.4")),
        ),
        (
            "a first version with a stretch",
            |l| {
                l.documents[1].first_version =
                    Some(vec![ShotSegmentPiece::Stretch { start: 1, width: 1 }]);
            },
            LandingFault::BaseOfAFirstVersion(1),
        ),
        ("a third document", |l| l.links[5].to[0] = LandedEnd::Document(3), LandingFault::NoSuchPlace(5)),
        ("document nought", |l| l.links[5].to[0] = LandedEnd::Document(0), LandingFault::NoSuchPlace(5)),
        ("a home not made", |l| l.links[5].home = LinkHome::Made(3), LandingFault::NoSuchPlace(5)),
        (
            "a version of an empty document",
            |l| l.links[5].to[0] = LandedEnd::FirstVersion(2),
            LandingFault::NoSuchPlace(5),
        ),
        (
            "a file that has no next version",
            |l| l.links[1].to[0] = LandedEnd::NextVersion(at("1.0.1.0.14")),
            LandingFault::NoSuchPlace(1),
        ),
        (
            "words past the last",
            |l| l.links[4].from[0] = LandedEnd::Words { document: 1, ordinal: 4, width: 2 },
            LandingFault::NoSuchPlace(4),
        ),
        (
            "no words",
            |l| l.links[4].from[0] = LandedEnd::Words { document: 1, ordinal: 1, width: 0 },
            LandingFault::NoSuchPlace(4),
        ),
        (
            "words past every number",
            |l| l.links[4].from[0] = LandedEnd::Words { document: 1, ordinal: 2, width: u64::MAX },
            LandingFault::NoSuchPlace(4),
        ),
    ];
    let board = Board::new();
    for (what, alter, fault) in cases {
        let mut asked = board.asked();
        alter(&mut asked);
        assert_eq!(entry_body_land(&asked, usize::MAX), Err(fault.clone()), "{what}");
    }
    for number in [0, 4] {
        let mut asked = board.asked();
        asked.links[1].to[0] = LandedEnd::Link { home: tree(), number };
        assert_eq!(entry_body_land(&asked, usize::MAX), Err(LandingFault::NoSuchPlace(1)), "link {number}");
    }
    // Words that a record only quotes are named by where they stand.
    let quoted = at("1.0.2.0.40.0.1.5");
    let mut asked = board.asked();
    asked.documents[0].first_version.as_mut().expect("words")[2] =
        ShotSegmentPiece::Window { start: &quoted, width: width(1) };
    assert_eq!(entry_body_land(&asked, usize::MAX), Err(LandingFault::NoSuchPlace(0)));
}

/// A body lands on a budget of its own length, and one byte less refuses it,
/// wherever the byte is missed.
#[test]
fn a_landings_body_never_passes_its_budget() {
    let board = Board::new();
    let whole = by_hand().len();
    assert!(entry_body_land(&board.asked(), whole).is_ok());
    for budget in 0..whole {
        assert_eq!(entry_body_land(&board.asked(), budget), Err(LandingFault::PastBudget), "{budget}");
    }
}

/// A build answers for the forms that it knows, and says of any other name
/// that it does not know it (CHANGE-SETS-1414).
#[test]
fn a_name_that_a_build_does_not_know_is_said_and_never_unsigned() {
    for op in [
        "create_new_document", "fork", "version", "create_well_known_document", "insert",
        "make_link", "emit", "nullify", "assert_sup", "edit_link", "publish", "land", "record",
    ] {
        assert_eq!(signed_form(op), Ok(op));
    }
    for op in ["undo", "Land", "land ", "landing", ""] {
        let said = signed_form(op).expect_err("no form of this build").to_string();
        assert!(said.contains(&format!("{op:?}")) && said.contains("cannot tell"), "{said}");
        assert!(!said.contains("unsigned"), "{said}");
    }
}

/// The bytes of [`the_golden_form_of_a_landing`].
const GOLDEN: &str = "\
    736b65702d656e7472792d76310000000f6d6c64736136352d65643235353139 \
    00000028000000000000a0f75a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a \
    5a5a5a5a5a5a5a5a5a5a5a5a00000005312e302e310000000a312e302e312e30 \
    2e3130000000046c616e640000058800000000000000020100000005312e302e \
    310000002e0000000000000004020000000000000004000000066c616e646564 \
    000000017700000001680000000179000000000100000005312e302e31000000 \
    000000000000000003020000000a312e302e312e302e31310000007a00000000 \
    000000070100000013312e302e322e302e34302e302e312e3131303000000000 \
    00000007000000210100000000000000010000000c312e302e312e302e31312e \
    3400000000000003840000000973747265746368657300000000000000010000 \
    00000000001e00000000000000050000000000000007020000000a312e302e31 \
    2e302e31320000007a00000000000000070100000013312e302e322e302e3430 \
    2e302e312e313230300000000000000007000000210100000000000000010000 \
    000c312e302e312e302e31322e34000000000000038400000009737472657463 \
    6865730000000000000001000000000000001e00000000000000050000000000 \
    000007020000000a312e302e312e302e31330000007a00000000000000070100 \
    000013312e302e322e302e34302e302e312e3133303000000000000000070000 \
    00210100000000000000010000000c312e302e312e302e31332e340000000000 \
    000384000000097374726574636865730000000000000001000000000000001e \
    00000000000000050000000000000007000000000000000603010000000a312e \
    302e312e302e31300500000000000000010000000014312e312e302e312e302e \
    312e302e332e33312e3200000013302e302e302e302e302e302e302e302e302e \
    31050000000000000000050000000000000003030000000a312e302e312e302e \
    3131030000000a312e302e312e302e3132000000000c312e302e312e302e3134 \
    2e320000000b302e302e302e302e302e310000000003010000000a312e302e31 \
    2e302e31300500000000000000010000000014312e312e302e312e302e312e30 \
    2e332e33312e3200000013302e302e302e302e302e302e302e302e302e310500 \
    0000000000000005000000000000000204010000000a312e302e312e302e3130 \
    0000000000000001030000000a312e302e312e302e3133000000000301000000 \
    0a312e302e312e302e31300500000000000000010000000014312e312e302e31 \
    2e302e312e302e332e33312e3100000013302e302e302e302e302e302e302e30 \
    2e302e3105000000000000000105000000000000000100000000000000010000 \
    00000000000105000000000000000104010000000a312e302e312e302e313000 \
    000000000000020000001d01000000000000000100000010312e302e312e302e \
    31302e302e322e3803010000000a312e302e312e302e32300500000000000000 \
    010000000014312e312e302e312e302e312e302e332e36372e3100000013302e \
    302e302e302e302e302e302e302e302e31050000000000000002050000000000 \
    0000010000000000000001000000000000000105000000000000000100000000 \
    000000030000000000000002050000000000000001000000000c312e302e322e \
    302e34302e310000000b302e302e302e302e302e310000000003010000000a31 \
    2e302e312e302e32300500000000000000010000000014312e312e302e312e30 \
    2e312e302e332e36372e3100000013302e302e302e302e302e302e302e302e30 \
    2e31050000000000000001020000000000000001050000000000000001040100 \
    00000a312e302e312e302e323000000000000000010000000003020000000000 \
    0000020500000000000000010000000014312e312e302e312e302e312e302e33 \
    2e36372e3100000013302e302e302e302e302e302e302e302e302e3105000000 \
    0000000001000000000a312e302e312e302e313000000009302e302e302e302e \
    3105000000000000000101000000000000000200000000";
