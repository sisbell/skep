//! What the slice's maps hold an address as, and what a fold that enters one
//! asks of the heap.
//!
//! The four collections keyed by an address — the node registry, the
//! principal registry, the publication map and the position map — hold each
//! address behind a shared pointer, so the path a fold copies to enter one
//! copies pointers and no address. The cells here hold that by count, with
//! the binary's allocator (`heap`): the fold of a link's allocation copies
//! no address but the one it enters and asks within a stated bound; a clone
//! of the slice asks nothing; a document's address is one allocation its two
//! maps share; and the slice's bytes are those a map of addresses writes,
//! whatever the maps hold.
//!
//! One cell measures and judges nothing: on a slice of a board — an
//! account's documents, each with a content chain, and links homed in the
//! first — what the fold of a link's allocation, of a content range's and of
//! a document's asks, each with the blocks by size, so a copied address
//! shows as a block of its components' size; what a clone of the slice asks;
//! how many bytes the slice holds more of for a link, a document, a
//! principal and a node; and the slice's bytes as a checkpoint writes them.
//! It is `#[ignore]`d and run by name, one thread:
//!
//! ```text
//! SKEP_MEASURE_STORES=1000,10000,50000 SKEP_MEASURE_KEEP=/tmp/kept \
//!     cargo test -p skep-namespace --test it keys:: -- --ignored --nocapture --test-threads=1
//! ```
//!
//! A run that names no store measures one of a thousand links, which is what
//! the gate's run of the ignored partition does. Where `SKEP_MEASURE_KEEP`
//! names a directory, each slice's bytes are kept there, for a byte
//! comparison with another build's.

use serde::Serialize;
use skep_address::{Address, Nat, Tumbler};
use skep_namespace::{M3Rec, M3State, PrincipalId};

use crate::common::*;
use crate::heap::{asked, kept, sized};

/// The documents a board of `links` links holds.
fn documents_for(links: u32) -> u32 {
    match links {
        1_000 => 100,
        10_000 => 4_300,
        50_000 => 19_000,
        other => (other / 10).max(64),
    }
}

/// A board's slice: the account `1.0.1`, its documents, each with a content
/// chain of 256 addresses, and links homed in the first document.
struct Board {
    slice: M3State,
    account: Address,
    home: Address,
    /// The position the next record folds at.
    next: u64,
}

impl Board {
    /// The slice with `record` folded in at the board's next position.
    fn fold(&mut self, record: &M3Rec) {
        self.slice = self.slice.apply_m3(Seq(self.next), record);
        self.next += 1;
    }

    /// A board of `links` links.
    fn of(links: u32) -> Board {
        let account = a(&[1, 0, 1]);
        let mut board = Board {
            slice: M3State::genesis(),
            account: account.clone(),
            home: account.clone(),
            next: 1,
        };
        board.fold(&M3Rec::allocate(account.clone(), false));
        board.fold(&M3Rec::register_principal(account.clone(), PrincipalId(7)));
        let text = Nat::from(256u32);
        for k in 0..documents_for(links) {
            let (document, record) = board
                .slice
                .mint_document(&account, false)
                .expect("a document mints");
            board.fold(&record);
            let (_, range) = board
                .slice
                .mint_content_range(&document, &text)
                .expect("its text's addresses mint");
            board.fold(&range);
            if k == 0 {
                board.home = document;
            }
        }
        for _ in 0..links {
            board.deposit();
        }
        board
    }

    /// Mints the home's next link and folds its allocation.
    fn deposit(&mut self) {
        let (_, record) = self
            .slice
            .mint_link(&self.home)
            .expect("the home's next link mints");
        self.fold(&record);
    }
}

/// The stores `SKEP_MEASURE_STORES` names, by their links; one of a thousand
/// where it is unset.
fn stores() -> Vec<u32> {
    std::env::var("SKEP_MEASURE_STORES")
        .unwrap_or_else(|_| "1000".into())
        .split(',')
        .map(|store| {
            store
                .trim()
                .parse()
                .unwrap_or_else(|_| panic!("a store's links are a number, not {store:?}"))
        })
        .collect()
}

/// The bytes a tumbler's components ask of the heap, a component: an
/// address copied is one block of this a component, M1's `Nat` keeping a
/// one-digit value inline.
const COMPONENT: usize = std::mem::size_of::<Nat>();

/// The most the fold of a link's allocation may ask of the heap, by the
/// links its board holds: its bytes and its blocks.
///
/// Measured, it asks 17,704 B in 43 blocks on a board of a thousand links
/// and 28,992 B in 78 on one of ten thousand, and all but the entered
/// address and three or four map nodes of that is the frontier map's own
/// path, whose keys hold their anchors whole: a fold that touches the
/// frontier map alone asks 14,280 B in 39 blocks and 23,976 B in 73. Each
/// bound stands a quarter above its measure. With the position map keyed by
/// addresses held whole the same fold asked 32,752 B in 117 blocks and
/// 45,000 B in 161.
const ALLOCATION_MOST: [(u32, u64, u64); 2] = [(1_000, 22_000, 54), (10_000, 36_000, 98)];

/// The fold of a link's allocation copies no address but the one it enters,
/// and a clone of the slice asks nothing.
///
/// Counted on a board of a thousand links and on one of ten thousand. The
/// fold asks within its bound ([`ALLOCATION_MOST`]). By size, of the blocks
/// it asks one is a link address's — the address it enters, made once — and
/// none is a document's, though the position map's path holds documents and
/// links by the score: the path is copied by pointer. On this board a link's
/// address is eight components, a document's five and a frontier key's
/// anchor seven, so the three are told apart by size.
#[test]
fn a_links_allocation_copies_no_address_but_the_one_it_enters() {
    for (links, most_bytes, most_blocks) in ALLOCATION_MOST {
        let board = Board::of(links);
        let (link, record) = board
            .slice
            .mint_link(&board.home)
            .expect("the home's next link mints");
        let position = Seq(board.next);
        let (_, blocks, bytes) = asked(|| board.slice.apply_m3(position, &record));
        assert!(
            bytes <= most_bytes && blocks <= most_blocks,
            "a board of {links} links: the fold of a link's allocation asked {bytes} B in {blocks} blocks, past {most_bytes} B in {most_blocks}"
        );
        let (_, by_size) = sized(|| board.slice.apply_m3(position, &record));
        let blocks_of = |address: &Address| {
            let size = address.tumbler().len() * COMPONENT;
            by_size
                .iter()
                .find(|(asked, _)| *asked == size)
                .map_or(0, |(_, blocks)| *blocks)
        };
        assert_eq!(
            (link.tumbler().len(), board.home.tumbler().len()),
            (8, 5),
            "the premise: the sizes that tell the two apart"
        );
        assert_eq!(blocks_of(&link), 1, "a board of {links} links: one block of a link address's size, the address entered: {by_size:?}");
        assert_eq!(
            blocks_of(&board.home),
            0,
            "a board of {links} links: no document's address is copied: {by_size:?}"
        );
        let (_, blocks, bytes) = asked(|| board.slice.clone());
        assert_eq!(
            (blocks, bytes),
            (0, 0),
            "a board of {links} links: a clone of the slice asked {bytes} B in {blocks} blocks"
        );
    }
}

/// Where `slice`'s collection `named` holds `address`: the allocation, by
/// its place.
fn held_at(slice: &M3State, named: &str, address: &Address) -> *const Address {
    let mut found = None;
    slice.each_held_address(&mut |collection, held| {
        if collection == named && held == address {
            found = Some(std::ptr::from_ref(held));
        }
    });
    found.unwrap_or_else(|| panic!("{named} holds no {address}"))
}

/// A document's address is one allocation, which its entry in the
/// publication map and its entry in the position map share.
///
/// The fold makes it once and hands it to both maps. A slice read back from
/// its bytes is equal and holds two, each map's decode reading its own
/// keys: the share is the fold's, and no byte says it.
#[test]
fn a_documents_address_is_one_allocation_its_two_maps_share() {
    let mut board = Board::of(64);
    let (document, record) = board
        .slice
        .mint_document(&board.account, true)
        .expect("a document mints");
    board.fold(&record);
    assert_eq!(
        held_at(&board.slice, "publication", &document),
        held_at(&board.slice, "minted_at", &document),
        "the two maps hold one allocation"
    );
    assert_eq!(
        held_at(&board.slice, "publication", &board.home),
        held_at(&board.slice, "minted_at", &board.home)
    );
    // A clone holds the very allocations the slice it was taken of holds.
    let clone = board.slice.clone();
    assert_eq!(
        held_at(&clone, "minted_at", &document),
        held_at(&board.slice, "minted_at", &document)
    );
    let read: M3State =
        bincode::deserialize(&bincode::serialize(&board.slice).expect("the slice serializes"))
            .expect("the slice decodes");
    assert_eq!(read, board.slice, "read back, the slice is equal");
    assert_ne!(
        held_at(&read, "publication", &document),
        held_at(&read, "minted_at", &document),
        "read back, each map holds its own"
    );
}

/// The slice writes each address as the address it is: its bytes are those
/// a map of addresses writes, whatever its maps hold an address behind.
///
/// A slice grown past genesis by one record of each kind that enters an
/// address-keyed collection — a node, an account and its seat, a document,
/// a link — is held to its bytes spelled part by part: each collection its
/// entry count and then its entries in address order, each address the
/// tumbler it is, no pointer and no tag. And the bytes read back to the
/// slice.
#[test]
fn the_slice_writes_each_address_as_the_address_it_is() {
    #[derive(Serialize)]
    struct RawNsKey {
        parent: Tumbler,
        g: u8,
    }
    let (account, document, link) = (
        a(&[1, 0, 1]),
        a(&[1, 0, 1, 0, 1]),
        a(&[1, 0, 1, 0, 1, 0, 2, 1]),
    );
    let records = [
        M3Rec::register_node(a(&[1, 2])),
        M3Rec::allocate(account.clone(), false),
        M3Rec::register_principal(account.clone(), PrincipalId(7)),
        M3Rec::allocate(document.clone(), false),
        M3Rec::allocate(link.clone(), false),
    ];
    let slice = records
        .iter()
        .enumerate()
        .fold(M3State::genesis(), |slice, (place, record)| {
            slice.apply_m3(Seq(11 + place as u64), record)
        });
    let one = Nat::from(1u32);
    let chain = |parent: &[u32], g: u8| {
        (
            RawNsKey {
                parent: t(parent),
                g,
            },
            skep_address::written::Natural(&one),
        )
    };
    let frontiers = bincode::serialize(&vec![
        chain(&[1], 2),
        chain(&[1, 0, 1], 2),
        chain(&[1, 0, 1, 0, 1, 0, 2], 1),
        chain(&[1, 1], 2),
        chain(&[1, 1, 0, 1], 2),
    ])
    .expect("the frontier map");
    let nodes = bincode::serialize(&vec![t(&[1]), t(&[1, 1]), t(&[1, 2])]).expect("the node set");
    let principals = bincode::serialize(&vec![
        (t(&[1]), PrincipalId(0)),
        (t(&[1, 0, 1]), PrincipalId(7)),
        (t(&[1, 1, 0, 1]), PrincipalId(9_000_000_000_000_000)),
    ])
    .expect("the principal map");
    let publication = bincode::serialize(&vec![
        (t(&[1, 0, 1, 0, 1]), false),
        (t(&[1, 1, 0, 1, 0, 1]), true),
        (t(&[1, 1, 0, 1, 0, 2]), true),
        (t(&[1, 1, 0, 1, 0, 3]), false),
        (t(&[1, 1, 0, 1, 0, 4]), true),
    ])
    .expect("the publication map");
    let minted_at = bincode::serialize(&vec![
        (t(&[1, 0, 1, 0, 1]), 14u64),
        (t(&[1, 0, 1, 0, 1, 0, 2, 1]), 15u64),
        (t(&[1, 1, 0, 1, 0, 1]), 0u64),
        (t(&[1, 1, 0, 1, 0, 2]), 0u64),
        (t(&[1, 1, 0, 1, 0, 3]), 0u64),
        (t(&[1, 1, 0, 1, 0, 4]), 0u64),
    ])
    .expect("the position map");
    let written = bincode::serialize(&slice).expect("the slice serializes");
    assert_eq!(
        written,
        [frontiers, nodes, principals, publication, minted_at].concat(),
        "the slice's bytes, part by part"
    );
    assert_eq!(
        bincode::deserialize::<M3State>(&written).expect("the slice decodes"),
        slice,
        "read back, the slice is itself"
    );
}

/// Says what one fold asked: its blocks, their bytes, and the blocks by size.
fn say_fold(at: &str, what: &str, slice: &M3State, position: Seq, record: &M3Rec) {
    let (_, blocks, bytes) = asked(|| slice.apply_m3(position, record));
    let (_, by_size) = sized(|| slice.apply_m3(position, record));
    let by_size: Vec<String> = by_size
        .iter()
        .map(|(size, blocks)| format!("{blocks}x{size}"))
        .collect();
    eprintln!(
        "measure: {at}: the fold of {what}: {bytes} B asked in {blocks} blocks ({})",
        by_size.join(" ")
    );
}

/// What the slice's folds ask and what its entries hold: a measurement,
/// judged nowhere.
#[test]
#[ignore = "a measurement, run by name"]
fn a_folds_blocks_and_an_entrys_bytes_are_measured() {
    let keep = std::env::var_os("SKEP_MEASURE_KEEP").map(std::path::PathBuf::from);
    for links in stores() {
        let mut board = Board::of(links);
        let at = format!("namespace slice of a board of {links} links");
        let position = Seq(board.next);

        // One fold of each kind, over the slice as it stands.
        let (_, link) = board
            .slice
            .mint_link(&board.home)
            .expect("the home's next link mints");
        say_fold(&at, "a link's allocation", &board.slice, position, &link);
        let (_, range) = board
            .slice
            .mint_content_range(&board.home, &Nat::from(16u32))
            .expect("a range mints");
        say_fold(
            &at,
            "a content range's allocation",
            &board.slice,
            position,
            &range,
        );
        let (_, document) = board
            .slice
            .mint_document(&board.account, false)
            .expect("a document mints");
        say_fold(
            &at,
            "a document's allocation",
            &board.slice,
            position,
            &document,
        );
        let (_, blocks, bytes) = asked(|| board.slice.clone());
        eprintln!("measure: {at}: a clone of the slice: {bytes} B asked in {blocks} blocks");

        // The slice's bytes, before it grows.
        let section = bincode::serialize(&board.slice).expect("the slice serializes");
        eprintln!(
            "measure: {at}: the slice as a checkpoint writes it: {} B",
            section.len()
        );
        if let Some(keep) = &keep {
            std::fs::create_dir_all(keep).expect("the directory to keep in");
            std::fs::write(keep.join(format!("namespace-{links}.bin")), &section)
                .expect("the slice's bytes are kept");
        }
        let back: M3State = bincode::deserialize(&section).expect("the slice decodes");
        assert!(
            back == board.slice,
            "the premise: the slice decodes as itself"
        );
        let (_, blocks, bytes) =
            asked(|| bincode::deserialize::<M3State>(&section).expect("the slice decodes"));
        eprintln!("measure: {at}: its decode: {bytes} B asked in {blocks} blocks");
        drop(back);

        // What the slice holds more of for a hundred of each entry: the
        // slice it grew from is given back inside the count, so the figure
        // is the entries' own.
        let grown = |what: &str, board: &mut Board, grow: &dyn Fn(&mut Board)| {
            let ((), more) = kept(|| {
                for _ in 0..100 {
                    grow(board);
                }
            });
            eprintln!(
                "measure: {at}: a hundred more {what}: {more} B held, {} B each",
                more / 100
            );
        };
        grown("links (the position map)", &mut board, &|board| {
            board.deposit()
        });
        grown(
            "documents (the publication map and the position map)",
            &mut board,
            &|board| {
                let (_, record) = board
                    .slice
                    .mint_document(&board.account, false)
                    .expect("a document mints");
                board.fold(&record);
            },
        );
        let seats = std::cell::Cell::new(2u32);
        grown(
            "principals (an account's allocation and its seat)",
            &mut board,
            &|board| {
                let account = a(&[1, 0, seats.get()]);
                seats.set(seats.get() + 1);
                board.fold(&M3Rec::allocate(account.clone(), false));
                board.fold(&M3Rec::register_principal(
                    account,
                    PrincipalId(1_000 + u64::from(seats.get())),
                ));
            },
        );
        let nodes = std::cell::Cell::new(2u32);
        grown("nodes", &mut board, &|board| {
            board.fold(&M3Rec::register_node(a(&[1, nodes.get()])));
            nodes.set(nodes.get() + 1);
        });
    }
}
