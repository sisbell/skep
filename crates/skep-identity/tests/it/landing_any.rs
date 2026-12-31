//! Any landing at all is one body, from the request and from what stands.
//!
//! A small board of the test's own takes each request and gives addresses to
//! what it makes, as the real one does: documents and the links of one home
//! in the request's order, the `replaces` link behind the snapshot. What then
//! stands is handed in shuffled, and has to give the body that was asked for.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use proptest::prelude::*;
use skep_address::{Address, Nat, Span, Tumbler};
use skep_identity::{
    entry_body_land, unit_span, EntrySlot, LandedEnd, LandedLink, Landing, LinkHome, LinkSlots,
    MadeDocument, NextVersion, ShotBase, ShotSegmentPiece, StoredLanding, StoredLink, StoredPiece,
    StoredVersion,
};

use crate::common::*;

/// The numbers that a case is drawn from, each `0..below` in its turn.
struct Draw(u64);

impl Draw {
    fn below(&mut self, below: usize) -> usize {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % below as u64).expect("small")
    }

    fn shuffle<T>(&mut self, list: &mut [T]) {
        for at in (1..list.len()).rev() {
            list.swap(at, self.below(at + 1));
        }
    }
}

fn document(number: usize) -> Address {
    addr(&[1, 0, 1, 0, number as u32])
}

fn under(a: &Address, more: &[usize]) -> Address {
    let comps = a.tumbler().iter().cloned().chain(more.iter().map(|c| Nat::from(*c)));
    skep_address::validate(Tumbler::new(comps).expect("components")).expect("an address")
}

fn run(start: &Address, width: usize) -> Span {
    let start = start.tumbler().clone();
    let len = start.len();
    Span::new(start, width_at_last(len, width as u32)).expect("a run")
}

const WORDS: [&[u8]; 6] = [b"a", b"b", b"", b"dd", b"e", b"a"];
const TREE: usize = 10;
const FIRST_MADE: usize = 100;

/// One piece of a new document, before any address is known.
#[derive(Clone, Copy)]
enum Placed {
    Word(usize),
    Window(usize, usize),
}

/// Draws one landing, commits it, and holds the two bodies together.
///
/// Answers whether an alteration of one stored end was told as well.
fn trial(seed: u64) -> bool {
    let mut draw = Draw(seed);
    let quoted: Vec<Address> = (0..8).map(|k| under(&addr(&[1, 0, 2, 0, 7]), &[0, 1, 1 + k * 50])).collect();
    let olds: Vec<Span> = [
        unit_span(&addr(&[1, 0, 1])),
        unit_span(&document(TREE)),
        unit_span(&document(11)),
        unit_span(&under(&document(12), &[1])),
        unit_span(&under(&document(TREE), &[0, 2, 1])),
        run(&quoted[1], 9),
    ]
    .into();
    let types = [unit_span(&addr(&[1, 1, 0, 1, 0, 1, 0, 3, 5]))];
    let replaces_type = addr(&[1, 1, 0, 1, 0, 1, 0, 3, 12]);
    let replaced = under(&document(TREE), &[0, 2, 3]);
    let tree = document(TREE);

    // The documents: words, some placed twice, and windows.
    let made: Vec<Option<Vec<Placed>>> = (0..draw.below(4))
        .map(|_| {
            (draw.below(4) > 0).then(|| {
                (0..draw.below(9))
                    .map(|_| match draw.below(4) {
                        0 => Placed::Window(draw.below(8), 1 + draw.below(4)),
                        _ => Placed::Word(draw.below(WORDS.len())),
                    })
                    .collect()
            })
        })
        .collect();
    // Where each word comes to stand in its document: some order of the
    // store's own.
    let stand: Vec<Vec<usize>> = made
        .iter()
        .map(|_| {
            let mut order: Vec<usize> = (1..=WORDS.len()).collect();
            if draw.below(2) == 0 {
                draw.shuffle(&mut order);
            }
            order
        })
        .collect();
    // Per document, each word's lowest position.
    let lowest: Vec<BTreeMap<u64, usize>> = made
        .iter()
        .map(|pieces| {
            let (mut at, mut seen, mut out) = (1u64, Vec::new(), BTreeMap::new());
            for piece in pieces.iter().flatten() {
                match piece {
                    Placed::Word(word) => {
                        if !seen.contains(word) {
                            seen.push(*word);
                            out.insert(at, *word);
                        }
                        at += 1;
                    }
                    Placed::Window(_, width) => at += *width as u64,
                }
            }
            out
        })
        .collect();

    // The files, each over its version 4, or one over the bare document.
    let mut files: Vec<usize> = (20..20 + draw.below(5)).collect();
    draw.shuffle(&mut files);
    let bare = draw.below(3) == 0;
    let base = |file: usize| {
        if bare && file == 20 { document(file) } else { under(&document(file), &[4]) }
    };
    let bases: Vec<Address> = files.iter().map(|file| base(*file)).collect();
    let nexts: Vec<Address> = files
        .iter()
        .map(|file| under(&document(*file), &[if bare && *file == 20 { 1 } else { 5 }]))
        .collect();

    // The links' homes, the snapshot somewhere among them.
    let mut homes: Vec<LinkHome> = (0..1 + draw.below(9))
        .map(|_| match draw.below(3 + made.len()) {
            0 | 1 => LinkHome::Standing(tree.clone()),
            2 => LinkHome::Standing(document(5)),
            n => LinkHome::Made(n as u64 - 2),
        })
        .chain([LinkHome::Standing(tree.clone())])
        .collect();
    draw.shuffle(&mut homes);
    let in_tree: Vec<usize> =
        (0..homes.len()).filter(|at| homes[*at] == LinkHome::Standing(tree.clone())).collect();
    let snapshot = in_tree[draw.below(in_tree.len())];
    let address_of = |home: &LinkHome| match home {
        LinkHome::Standing(address) => address.clone(),
        LinkHome::Made(number) => document(FIRST_MADE + *number as usize),
    };
    // What the board gives each link: its number here and its own address.
    let mut taken: BTreeMap<LinkHome, (u64, usize)> = BTreeMap::new();
    let mut given = Vec::new();
    let mut companion = None;
    for (at, home) in homes.iter().enumerate() {
        let (number, last) = taken.entry(home.clone()).or_insert((0, 7));
        (*number, *last) = (*number + 1, *last + 1);
        given.push((*number, under(&address_of(home), &[0, 2, *last])));
        if at == snapshot {
            *last += 1;
            companion = Some(under(&address_of(home), &[0, 2, *last]));
        }
    }
    let companion = companion.expect("the snapshot is a link");

    // Each link's `from` and `to`, as asked and as stored.
    let mut slots: Vec<[(Vec<LandedEnd<'_>>, Vec<Span>); 2]> = Vec::new();
    for _ in &homes {
        let mut slot = || {
            let (mut asked, mut stored) = (Vec::new(), Vec::new());
            for _ in 0..draw.below(5) {
                match draw.below(6) {
                    1 if !made.is_empty() => {
                        let number = draw.below(made.len());
                        asked.push(LandedEnd::Document(number as u64 + 1));
                        stored.push(unit_span(&document(FIRST_MADE + 1 + number)));
                    }
                    2 if made.iter().any(Option::is_some) => {
                        let number = made.iter().position(Option::is_some).expect("one");
                        asked.push(LandedEnd::FirstVersion(number as u64 + 1));
                        stored.push(unit_span(&under(&document(FIRST_MADE + 1 + number), &[1])));
                    }
                    3 if !files.is_empty() => {
                        let file = draw.below(files.len());
                        asked.push(LandedEnd::NextVersion(document(files[file])));
                        stored.push(unit_span(&nexts[file]));
                    }
                    4 => {
                        let link = draw.below(homes.len());
                        let (number, address) = &given[link];
                        asked.push(LandedEnd::Link { home: homes[link].clone(), number: *number });
                        stored.push(unit_span(address));
                    }
                    5 if lowest.iter().any(|words| !words.is_empty()) => {
                        let full: Vec<usize> =
                            (0..lowest.len()).filter(|at| !lowest[*at].is_empty()).collect();
                        let of = full[draw.below(full.len())];
                        let positions: Vec<(&u64, &usize)> = lowest[of].iter().collect();
                        let first = draw.below(positions.len());
                        let mut width = 1;
                        while first + width < positions.len()
                            && *positions[first + width].0 == positions[first].0 + width as u64
                            && draw.below(3) > 0
                        {
                            width += 1;
                        }
                        asked.push(LandedEnd::Words {
                            document: of as u64 + 1,
                            ordinal: *positions[first].0,
                            width: width as u64,
                        });
                        // The store joins what follows on, or does not.
                        let mut runs: Vec<(usize, usize)> = Vec::new();
                        for (_, word) in &positions[first..first + width] {
                            let at = stand[of][**word];
                            match runs.last_mut() {
                                Some((start, wide)) if *start + *wide == at && draw.below(4) > 0 => *wide += 1,
                                _ => runs.push((at, 1)),
                            }
                        }
                        stored.extend(runs.iter().map(|(at, wide)| {
                            run(&under(&document(FIRST_MADE + 1 + of), &[0, 1, *at]), *wide)
                        }));
                    }
                    _ => {
                        let old = &olds[draw.below(olds.len())];
                        asked.push(LandedEnd::Span(old));
                        stored.push(old.clone());
                    }
                }
            }
            (asked, stored)
        };
        slots.push([slot(), slot()]);
    }

    let asked = Landing {
        tree: &tree,
        account: addr(&[1, 0, 1]),
        documents: made
            .iter()
            .map(|pieces| MadeDocument {
                first_version: pieces.as_ref().map(|pieces| {
                    pieces
                        .iter()
                        .map(|piece| match piece {
                            Placed::Word(word) => ShotSegmentPiece::Value(WORDS[*word]),
                            Placed::Window(from, width) => ShotSegmentPiece::Window {
                                start: &quoted[*from],
                                width: NonZeroU64::new(*width as u64).expect("a width"),
                            },
                        })
                        .collect()
                }),
            })
            .collect(),
        versions: files
            .iter()
            .zip(&bases)
            .map(|(file, base)| NextVersion {
                file: document(*file),
                base: ShotBase { member: base, extent: *file as u64 },
                pieces: vec![
                    ShotSegmentPiece::Window { start: &quoted[file % 8], width: NonZeroU64::MIN },
                    ShotSegmentPiece::Stretch { start: 1, width: *file as u64 },
                ],
            })
            .collect(),
        links: homes
            .iter()
            .zip(&slots)
            .enumerate()
            .map(|(at, (home, [from, to]))| LandedLink {
                home: home.clone(),
                ty: vec![LandedEnd::Span(&types[0])],
                from: from.0.clone(),
                to: to.0.clone(),
                replaces: (at == snapshot).then(|| replaced.clone()),
            })
            .collect(),
    };

    // What stands.
    let new: Vec<Address> = (0..made.len()).map(|at| document(FIRST_MADE + 1 + at)).collect();
    let firsts: Vec<Address> = new.iter().map(|d| under(d, &[1])).collect();
    let word_at: Vec<Vec<Address>> = new
        .iter()
        .zip(&stand)
        .map(|(d, stand)| stand.iter().map(|at| under(d, &[0, 1, *at])).collect())
        .collect();
    let mut versions: Vec<StoredVersion<'_>> = files
        .iter()
        .zip(bases.iter().zip(&nexts))
        .map(|(file, (base, next))| StoredVersion {
            address: next,
            base: Some(ShotBase { member: base, extent: *file as u64 }),
            pieces: vec![
                StoredPiece::Window { start: &quoted[file % 8], width: NonZeroU64::MIN },
                StoredPiece::Stretch { start: 1, width: *file as u64 },
            ],
        })
        .collect();
    for (at, pieces) in made.iter().enumerate() {
        let Some(pieces) = pieces else { continue };
        let pieces = pieces
            .iter()
            .map(|piece| match piece {
                Placed::Word(word) => {
                    StoredPiece::Words { start: &word_at[at][*word], values: vec![WORDS[*word]] }
                }
                Placed::Window(from, width) => StoredPiece::Window {
                    start: &quoted[*from],
                    width: NonZeroU64::new(*width as u64).expect("a width"),
                },
            })
            .collect();
        versions.push(StoredVersion { address: &firsts[at], base: None, pieces });
    }
    draw.shuffle(&mut versions);
    let behind = [
        vec![unit_span(&replaces_type)],
        vec![unit_span(&given[snapshot].1)],
        vec![unit_span(&replaced)],
    ];
    let mut links: Vec<StoredLink<'_>> = given
        .iter()
        .zip(&slots)
        .map(|((_, address), [from, to])| StoredLink {
            address,
            slots: LinkSlots {
                ty: EntrySlot(&types),
                from: EntrySlot(&from.1),
                to: EntrySlot(&to.1),
            },
        })
        .collect();
    links.push(StoredLink {
        address: &companion,
        slots: LinkSlots {
            ty: EntrySlot(&behind[0]),
            from: EntrySlot(&behind[1]),
            to: EntrySlot(&behind[2]),
        },
    });
    draw.shuffle(&mut links);
    let stands = StoredLanding {
        tree: &tree,
        replaces_type: &replaces_type,
        documents: new.iter().rev().collect(),
        versions,
        links,
    };

    let signed = entry_body_land(&asked, usize::MAX).expect("a landing");
    let read = stands.landing().expect("what a landing leaves");
    assert_eq!(entry_body_land(&read, usize::MAX), Ok(signed.clone()), "seed {seed}");
    assert_eq!(stands.refuse_own_addresses(&asked), Ok(()), "seed {seed}");

    // One end of one link now leads to something older, and that is told.
    let other = [unit_span(&under(&document(12), &[2]))];
    let mut altered = stands.clone();
    let at = draw.below(altered.links.len());
    altered.links[at].slots.to = EntrySlot(&other);
    match altered.landing() {
        Ok(landing) => entry_body_land(&landing, usize::MAX) != Ok(signed),
        Err(_) => true,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    /// Whatever a landing holds, and wherever it came to stand, its signer
    /// and whoever checks it have one body (CHANGE-SETS-1351,
    /// CHANGE-SETS-1409).
    #[test]
    fn a_landing_as_asked_and_as_it_stands_is_one_body(seed in any::<u64>()) {
        prop_assert!(trial(seed));
    }
}
