//! A count the bytes do not carry, at a slice of a checkpoint's body: what
//! its decode meets, counted, and what an open does with a base that holds
//! one.
//!
//! Every collection of a body opens with a count, which the codec reads as
//! a bare `u64` that nothing bounds. A count claiming 2^60 entries over a
//! few bytes — a layout skew reading another field as a length, or a
//! crafted file — is refused where its bytes run out: never a panic, never
//! an abort, and in work the bytes it does carry bound. The cells here hold
//! that for the namespace slice and the identity slice, counted by the
//! binary's allocator (`editions`), and for a board: a checkpoint whose
//! namespace or links slice holds such a count is a base the open passes
//! over, naming the slice, and the board opens off its journal; one whose
//! identity slice does reads as a base without that slice, as that slice's
//! door reads every refusal. The links slice's own counts, a link's and an
//! endset's are held in M7's crate, and a tumbler's and a natural's in
//! M1's.

use std::fs;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use skep_address::{Nat, Tumbler};
use skep_engine::{Engine, World};
use skep_identity::{HasIdentity, IdentityState};
use skep_kernel::Seq;
use skep_links::{Endset, HasLinks, Link, LinkState, SlotArg};
use skep_namespace::{HasM3, M3State};
use tempfile::{tempdir, TempDir};

use crate::common::*;
use crate::editions::asked;

/// 2^60 as the codec writes a count: eight bytes, least byte first.
const CLAIMED: [u8; 8] = (1u64 << 60).to_le_bytes();

/// What one decode of `bytes` as a `T` met: whether it was refused, and
/// what it asked of the heap, its requests and their bytes.
fn decode_of<T: DeserializeOwned>(bytes: &[u8]) -> (bool, u64, u64) {
    let (outcome, requests, bytes) = asked(|| bincode::deserialize::<T>(bytes).map(drop));
    (outcome.is_err(), requests, bytes)
}

/// `slice` with [`CLAIMED`] written over the eight bytes at `at`.
fn claiming(slice: &[u8], at: usize) -> Vec<u8> {
    let mut lying = slice.to_vec();
    lying[at..at + 8].copy_from_slice(&CLAIMED);
    lying
}

/// What a sweep of [`CLAIMED`] over every eight bytes of a slice met.
struct Swept {
    /// The offsets whose decode was refused.
    refused: Vec<usize>,
    /// The most requests one decode made, and the most bytes one asked.
    most: (u64, u64),
}

/// Decodes `slice` as a `T` with [`CLAIMED`] over each eight bytes in turn.
///
/// A decode that panics fails the calling test where it stands, which is
/// the point: a count the bytes do not carry is refused, or lands where no
/// count is read and decodes, and never unwinds.
fn swept<T: DeserializeOwned>(slice: &[u8]) -> Swept {
    let mut met = Swept { refused: Vec::new(), most: (0, 0) };
    for at in 0..=slice.len() - 8 {
        let (refused, requests, bytes) = decode_of::<T>(&claiming(slice, at));
        if refused {
            met.refused.push(at);
        }
        met.most = (met.most.0.max(requests), met.most.1.max(bytes));
    }
    met
}

/// The genesis namespace slice, as the codec writes it.
fn namespace_slice() -> Vec<u8> {
    bincode::serialize(World::genesis().m3()).expect("the namespace slice encodes")
}

/// An identity slice of one keyed account that holds no key, spelled from
/// its parts: the count of accounts, the account, its two key maps' counts,
/// and no claimant. Beside the bytes, where each of its three counts
/// stands.
fn identity_slice() -> (Vec<u8>, [usize; 3]) {
    let account = bincode::serialize(&addr(&[1, 0, 2])).expect("an address encodes");
    let none = 0u64.to_le_bytes();
    let slice = [&1u64.to_le_bytes()[..], &account, &none, &none, &[0u8]].concat();
    let enrolled = 8 + account.len();
    (slice, [0, enrolled, enrolled + 8])
}

/// The most one decode of a lying namespace slice may ask of the heap: its
/// requests and their bytes.
///
/// The genesis slice's own decode asks 19 blocks of 17,640 bytes in all,
/// most of them its maps' first nodes; with 2^60 written over any eight of
/// its bytes a decode asks at most 24 blocks and 18,264 bytes. The bound is
/// under twice the slice's own. A collection read through a visitor that
/// reserves from the count asks for 2^60 entries at the first count it
/// meets, which no process is given.
const NAMESPACE_MOST: (u64, u64) = (48, 32_768);

/// The same bound for the identity slice of one keyed account, whose own
/// decode asks 4 blocks of 11,568 bytes and whose lying ones at most 6
/// blocks and 11,651 bytes.
const IDENTITY_MOST: (u64, u64) = (16, 16_384);

#[test]
fn a_slice_claiming_more_entries_than_it_carries_is_refused_in_work_its_bytes_bound() {
    // The namespace slice: every collection it holds opens with a count,
    // wherever in the slice that count stands, so 2^60 is written over
    // every eight bytes in turn. The first eight are its first map's count.
    let namespace = namespace_slice();
    let (refused, ..) = decode_of::<M3State>(&namespace);
    assert!(!refused, "the premise: the slice's own bytes decode");
    let met = swept::<M3State>(&namespace);
    assert_eq!(met.refused.first(), Some(&0), "the slice's first count, claiming 2^60 entries, is refused");
    assert!(
        met.most.0 <= NAMESPACE_MOST.0 && met.most.1 <= NAMESPACE_MOST.1,
        "a lying namespace slice asked the heap for {:?} at most, past {NAMESPACE_MOST:?}",
        met.most
    );

    // The identity slice: its map of accounts, and each account's two maps
    // of keys.
    let (identity, counts) = identity_slice();
    let read: IdentityState = bincode::deserialize(&identity).expect("the premise: the slice spelled from its parts decodes");
    assert_eq!(read.keyed_accounts().count(), 1, "one keyed account");
    let met = swept::<IdentityState>(&identity);
    for at in counts {
        assert!(met.refused.contains(&at), "the count at byte {at}, claiming 2^60 entries, is refused");
    }
    assert!(
        met.most.0 <= IDENTITY_MOST.0 && met.most.1 <= IDENTITY_MOST.1,
        "a lying identity slice asked the heap for {:?} at most, past {IDENTITY_MOST:?}",
        met.most
    );
    // And over a short body: the count, and the bytes end.
    for (what, refused) in [
        ("the namespace slice", decode_of::<M3State>(&CLAIMED).0),
        ("the identity slice", decode_of::<IdentityState>(&CLAIMED).0),
    ] {
        assert!(refused, "{what}: a count of 2^60 and nothing after it is refused where the bytes end");
    }
}

// ───────────────────────── a base that holds such a count ─────────────────────────

/// M2's checkpoint header, at the offsets [`rewrite_checkpoint_body`] keeps
/// and rebuilds it by: the magic and the position, the body's checksum and
/// length, the chain head, the body's hash; the body starts where it ends.
const CKPT_KEPT_PREFIX: usize = 12;
const CKPT_CHAIN_HEAD_AT: usize = 24;
const CKPT_BODY_HASH_AT: usize = 56;
const CKPT_HEADER_LEN: usize = 88;

/// The one checkpoint file in `dir`.
fn checkpoint_file(dir: &Path) -> PathBuf {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .expect("the board's directory lists")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("checkpoint.")))
        .collect();
    assert_eq!(found.len(), 1, "exactly one checkpoint expected: {found:?}");
    found.pop().expect("one checkpoint")
}

/// Replaces the checkpoint's body under a header M2 still reads: the magic,
/// the position and the chain head carried over, the checksum, the length
/// and the hash made for the body written. So the decode is what meets the
/// body, and a base passed over says so in its own words.
fn rewrite_checkpoint_body(dir: &Path, body: &[u8]) {
    let path = checkpoint_file(dir);
    let data = fs::read(&path).expect("the checkpoint reads");
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    let mut out = data[..CKPT_KEPT_PREFIX].to_vec();
    out.extend_from_slice(&crc32c::crc32c(body).to_le_bytes());
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&data[CKPT_CHAIN_HEAD_AT..CKPT_BODY_HASH_AT]);
    out.extend_from_slice(&body_hash);
    assert_eq!(out.len(), CKPT_HEADER_LEN, "the header rebuilt is the one the body starts after");
    out.extend_from_slice(body);
    fs::write(&path, out).expect("the checkpoint rewrites");
}

/// A journaled board checkpointed at its head and closed: an account, its
/// published home, and one link in it of a type no registry row names.
struct Board {
    dir: TempDir,
    /// The head the checkpoint was taken at.
    head: Seq,
    /// The world at that head, as the codec writes it.
    live: Vec<u8>,
    /// The checkpoint's body, and where its links slice and its identity
    /// slice begin; the namespace slice begins after the stamp's eight
    /// bytes.
    body: Vec<u8>,
    links_at: usize,
    identity_at: usize,
}

fn a_board() -> Board {
    let dir = tempdir().expect("a directory for the board");
    let (head, live) = {
        let engine = Engine::open(fsync_cfg(dir.path())).expect("a fresh journaled board");
        let (_, home) = setup_home(&engine);
        engine
            .linkstore(&World::visible_to(OWNER))
            .makelink(
                OWNER,
                &home,
                SlotArg::Addrs(vec![home.clone()]),
                SlotArg::Addrs(vec![]),
                SlotArg::Addrs(vec![element(&home, 3, 1)]),
            )
            .expect("a link into the owner's own published document");
        engine.kernel().checkpoint().expect("a checkpoint at the head");
        let snapshot = engine.kernel().snapshot();
        (snapshot.seq(), bincode::serialize(snapshot.world()).expect("a world encodes"))
    };
    let body = fs::read(checkpoint_file(dir.path())).expect("the checkpoint reads")[CKPT_HEADER_LEN..].to_vec();
    assert_eq!(body, live, "the premise: the checkpoint's body is the head's world");
    // The slices' places, from the world's own parts: the body ends with
    // the identity slice — one tag byte, then the slice — and the links
    // slice ends where that begins.
    let world: World = bincode::deserialize(&body).expect("the base's own body decodes");
    let links = bincode::serialize(world.links()).expect("the links slice encodes");
    let identity = bincode::serialize(world.identity()).expect("the identity slice encodes");
    let identity_at = body.len() - identity.len() - 1;
    let links_at = identity_at - links.len();
    assert_eq!(body[links_at..identity_at], links[..], "the premise: where the links slice stands");
    assert_eq!(body[identity_at], 1, "the premise: the identity slice is carried, its tag before it");
    assert_eq!(body[identity_at + 1..], identity[..], "the premise: where the identity slice stands");
    let namespace = bincode::serialize(world.m3()).expect("the namespace slice encodes");
    assert_eq!(body[8..8 + namespace.len()], namespace[..], "the premise: the namespace slice follows the stamp");
    Board { dir, head, live, body, links_at, identity_at }
}

/// Opens `board` over the checkpoint as it now stands, and holds the open
/// to the head and the world the board was closed at.
fn reopened(board: &Board, what: &str) -> Engine {
    let engine = Engine::open(fsync_cfg(board.dir.path()))
        .unwrap_or_else(|refused| panic!("{what}: the board did not open: {refused}"));
    let snapshot = engine.kernel().snapshot();
    assert_eq!(snapshot.seq(), board.head, "{what}: the open stands at the head");
    assert!(
        bincode::serialize(snapshot.world()).expect("a world encodes") == board.live,
        "{what}: the open holds the world the board was closed at"
    );
    engine.check_hints().unwrap_or_else(|unfaithful| panic!("{what}: {unfaithful}"));
    engine
}

#[test]
fn a_checkpoint_whose_slice_claims_more_entries_than_it_carries_is_passed_over_and_the_board_opens() {
    // The namespace slice's first count and the links slice's map count,
    // each claiming 2^60 entries in a body whose header M2 reads: the base
    // is passed over, its refusal naming the slice the decode stopped in,
    // genesis stands in, and the journal replays the board whole. The
    // process that met the count is the one asserting here.
    for (slice, at_of) in [("namespace", (|_: &Board| 8) as fn(&Board) -> usize), ("links", |board: &Board| board.links_at)] {
        let board = a_board();
        rewrite_checkpoint_body(board.dir.path(), &claiming(&board.body, at_of(&board)));
        let engine = reopened(&board, slice);
        let recovery = engine.recovery().expect("a journaled open says what it found");
        assert_eq!(recovery.start_point, Seq(0), "{slice}: genesis stood in for the base");
        assert_eq!(recovery.skipped.len(), 1, "{slice}: the one base was passed over: {:?}", recovery.skipped);
        let why = &recovery.skipped[0].why;
        assert!(
            why.contains(&format!("its {slice} slice does not decode")),
            "{slice}: the base is passed over for its decode, naming the slice: {why}"
        );
    }

    // The same body, untouched but put back through the rewrite, is a base
    // the open starts from: the header rebuilt is one M2 reads, so what
    // refused the two above was their decode.
    let board = a_board();
    rewrite_checkpoint_body(board.dir.path(), &board.body);
    let recovery = reopened(&board, "the body as it was").recovery().expect("journaled").clone();
    assert_eq!((recovery.start_point, recovery.skipped.len()), (board.head, 0), "the base stands in");

    // The identity slice's map count: that slice's door reads every refusal
    // of it as a body written without the slice, so the body decodes and
    // the base is judged as a slice-less one is. This board's links hold no
    // credential deposit, so the table such a base resolves to is the empty
    // one this board's is, and the base stands in, saying so.
    let board = a_board();
    let mut lying = board.body[..=board.identity_at].to_vec();
    lying.extend_from_slice(&CLAIMED);
    rewrite_checkpoint_body(board.dir.path(), &lying);
    let recovery = reopened(&board, "identity").recovery().expect("journaled").clone();
    assert_eq!((recovery.start_point, recovery.skipped.len()), (board.head, 0), "identity: the base stands in");
    assert!(recovery.identity_resolved_empty, "identity: its table resolved empty, off the links it carries");
}

// ───────────────────────── the figures, printed ─────────────────────────

/// A value's size under the codec, whatever its type.
mod sized {
    pub trait Size {
        fn size(&self) -> u64;
    }

    impl<T: serde::Serialize> Size for T {
        fn size(&self) -> u64 {
            bincode::serialized_size(self).expect("a size")
        }
    }
}

/// A bare natural as a record's field holds one, read for its decode
/// alone.
#[derive(serde::Deserialize)]
struct Held(
    #[serde(with = "skep_address::written::natural")]
    #[allow(dead_code)]
    Nat,
);

/// Says what decoding `bytes` as a `T` met: a refusal's words, a decoded
/// value, or a panic's message, beside the heap requests and bytes asked.
fn say_met<T: DeserializeOwned>(what: &str, bytes: &[u8]) {
    let outcome = std::panic::catch_unwind(|| asked(|| bincode::deserialize::<T>(bytes).map(drop)));
    let offered = bytes.len();
    match outcome {
        Ok((Ok(()), requests, asked)) => {
            eprintln!("measure: {what}: DECODED; {offered} bytes offered, {requests} heap requests, {asked} B asked")
        }
        Ok((Err(refused), requests, asked)) => {
            eprintln!("measure: {what}: REFUSED ({refused}); {offered} bytes offered, {requests} heap requests, {asked} B asked")
        }
        Err(panic) => {
            let said = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            eprintln!("measure: {what}: PANIC ({said}); {offered} bytes offered")
        }
    }
}

/// One value's written bytes and what a crafted count meets at each decode,
/// printed: a measurement, judged nowhere.
///
/// The link key `1.1.0.1.0.1.0.2`, three naturals past a machine word and a
/// tumbler holding two of them, each as the codec sizes it. Then a count of
/// 2^60 over a short body at a tumbler, at the links slice's map, a link's
/// slots, an endset's spans, the namespace slice's first map and the
/// identity slice's; a natural of a mebibyte of bytes that each say another
/// follows, then a last one; and the two sweeps the cell above holds, with
/// each slice's own decode beside them.
#[test]
#[ignore = "a measurement, run by name"]
fn one_values_bytes_and_a_crafted_count_are_measured() {
    use sized::Size;
    let n = |x: u32| Nat::from(x);
    let two_to = |bits: u32, more: u32| (Nat::from(1u32) << bits) + Nat::from(more);
    let t = |comps: &[Nat]| Tumbler::new(comps.iter().cloned()).expect("nonempty");
    let natural = |value: &Nat| skep_address::written::Natural(value).size();
    let link_key = t(&[n(1), n(1), n(0), n(1), n(0), n(1), n(0), n(2)]);
    eprintln!("measure: the link key 1.1.0.1.0.1.0.2: {} B", link_key.size());
    for (what, value) in [("2^64+7", two_to(64, 7)), ("2^128+9", two_to(128, 9)), ("2^12288+1", two_to(12_288, 1))] {
        eprintln!("measure: the bare natural {what}: {} B", natural(&value));
    }
    eprintln!("measure: the tumbler [1, 2^64+7, 2^128+9]: {} B", t(&[n(1), two_to(64, 7), two_to(128, 9)]).size());

    // A tumbler's count is a number in its own form: 2^60 is nine bytes,
    // and three more make the twelve.
    let parts = [&[0x80u8; 8][..], &[0x10, 1, 0, 0]].concat();
    say_met::<Tumbler>("a tumbler claiming 2^60 parts over twelve bytes", &parts);
    let megabyte = [&vec![0x80u8; 1 << 20][..], &[1]].concat();
    say_met::<Held>("a natural of a mebibyte of bytes that say another follows, then its last", &megabyte);
    let over = |more: &[u8]| [&CLAIMED[..], more].concat();
    say_met::<LinkState>("the links slice's map count 2^60 over sixteen bytes", &over(&[0; 8]));
    say_met::<Link>("a link's slot count 2^60 over sixteen bytes", &over(&[0; 8]));
    say_met::<Endset>("an endset's span count 2^60 over sixteen bytes", &over(&[0; 8]));
    say_met::<M3State>("the namespace slice's first map count 2^60 over sixteen bytes", &over(&[0; 8]));
    say_met::<IdentityState>("the identity slice's map count 2^60 over sixteen bytes", &over(&[0; 8]));

    let namespace = namespace_slice();
    let (_, requests, bytes) = decode_of::<M3State>(&namespace);
    let met = swept::<M3State>(&namespace);
    eprintln!(
        "measure: the genesis namespace slice, {} B: its own decode {requests} requests, {bytes} B asked; 2^60 over each eight \
         bytes: {} of {} refused, at most {} requests and {} B asked by one decode",
        namespace.len(),
        met.refused.len(),
        namespace.len() - 7,
        met.most.0,
        met.most.1
    );
    let (identity, _) = identity_slice();
    let (_, requests, bytes) = decode_of::<IdentityState>(&identity);
    let met = swept::<IdentityState>(&identity);
    eprintln!(
        "measure: an identity slice of one keyed account, {} B: its own decode {requests} requests, {bytes} B asked; 2^60 over \
         each eight bytes: {} of {} refused, at most {} requests and {} B asked by one decode",
        identity.len(),
        met.refused.len(),
        identity.len() - 7,
        met.most.0,
        met.most.1
    );
}
