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
//! namespace, links or identity slice holds such a count is a base the open
//! passes over, naming the slice, and the board opens off its journal — the
//! identity slice as the store slices are, whether the board's links hold a
//! credential deposit or none, and so is a body that ends before it, one cut
//! short in it, and one holding a single zero byte in its place; with no
//! other base to stand in, the open refuses with the kernel's one remedy.
//! The links slice's own counts, a link's and an endset's are held in M7's
//! crate, and a tumbler's and a natural's in M1's.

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
/// The genesis slice's own decode asks 31 blocks of 12,072 bytes in all,
/// most of the bytes its maps' first nodes and twelve of the blocks the
/// shared pointers its twelve keys are held behind; with 2^60 written over
/// any eight of its bytes a decode asks at most 36 blocks and 12,648 bytes.
/// The bound is under twice the slice's own. A collection read through a
/// visitor that reserves from the count asks for 2^60 entries at the first
/// count it meets, which no process is given.
const NAMESPACE_MOST: (u64, u64) = (48, 24_000);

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
    /// bytes, and the identity slice is the body's last.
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
    // the identity slice, and the links slice ends where that begins.
    let world: World = bincode::deserialize(&body).expect("the base's own body decodes");
    let links = bincode::serialize(world.links()).expect("the links slice encodes");
    let identity = bincode::serialize(world.identity()).expect("the identity slice encodes");
    let identity_at = body.len() - identity.len();
    let links_at = identity_at - links.len();
    assert_eq!(body[links_at..identity_at], links[..], "the premise: where the links slice stands");
    assert_eq!(body[identity_at..], identity[..], "the premise: where the identity slice stands");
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
    // The namespace slice's first count, the links slice's map count and
    // the identity slice's, each claiming 2^60 entries in a body whose
    // header M2 reads: the base is passed over, its refusal naming the slice
    // the decode stopped in, genesis stands in, and the journal replays the
    // board whole. The process that met the count is the one asserting here.
    for (slice, at_of) in [
        ("namespace", (|_: &Board| 8) as fn(&Board) -> usize),
        ("links", |board: &Board| board.links_at),
        ("identity", |board: &Board| board.identity_at),
    ] {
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

}

/// A checkpoint whose identity slice does not read is passed over, whatever
/// the board's links hold, and with no base left the open refuses.
///
/// The identity slice is read as the store slices are. On a board whose
/// links hold a credential deposit and on one whose links hold none, a body
/// that ends before the slice, one holding a single zero byte in its place,
/// one whose first count claims 2^60 entries, one cut short half way and
/// one with a stray byte ahead of the table's own are each a base the open
/// passes over, its refusal naming the identity slice in the slices' words;
/// genesis stands in, the journal replays, and the board stands at its head
/// on the table it was closed with. Where the journal below the checkpoint
/// is reclaimed, no base is left: the open refuses, naming the slice and
/// ending on the kernel's one remedy.
#[test]
fn a_checkpoint_whose_identity_slice_does_not_read_is_passed_over_and_refused_where_no_base_is_left(
) {
    for claimed in [false, true] {
        let whose =
            if claimed { "a board with a credential deposit" } else { "a board without one" };
        let board = an_open_board(claimed, false);
        let crafted = board.crafted();
        let (as_written, crafted) =
            crafted.split_first().expect("the body as written, then the crafted ones");
        assert_eq!(crafted.len(), 5, "the premise: every crafted body");
        // The premise: the body as written is a base the open starts from.
        rewrite_checkpoint_body(board.dir.path(), &as_written.1);
        let engine =
            Engine::open(fsync_cfg(board.dir.path())).expect("the board opens off its checkpoint");
        let recovery = engine.recovery().expect("journaled");
        assert_eq!(
            (recovery.start_point, recovery.skipped.len()),
            (board.head, 0),
            "{whose}: the base as written stands in"
        );
        drop(engine);
        for (what, body) in crafted {
            rewrite_checkpoint_body(board.dir.path(), body);
            let engine = Engine::open(fsync_cfg(board.dir.path())).unwrap_or_else(|refused| {
                panic!("{whose}, {what}: the board did not open: {refused}")
            });
            let recovery = engine.recovery().expect("a journaled open says what it found");
            assert_eq!(
                recovery.start_point,
                Seq(0),
                "{whose}, {what}: genesis stood in for the base"
            );
            assert_eq!(
                recovery.skipped.len(),
                1,
                "{whose}, {what}: the one base was passed over: {:?}",
                recovery.skipped
            );
            assert_eq!(
                recovery.skipped[0].seq, board.head,
                "{whose}, {what}: the base passed over is the checkpoint"
            );
            let why = &recovery.skipped[0].why;
            assert!(
                why.contains("its identity slice does not decode"),
                "{whose}, {what}: the base is passed over for its identity slice: {why}"
            );
            assert!(recovery.replayed > 0, "{whose}, {what}: the journal was replayed");
            let snapshot = engine.kernel().snapshot();
            assert_eq!(snapshot.seq(), board.head, "{whose}, {what}: the open stands at the head");
            assert!(
                bincode::serialize(snapshot.world().identity()).expect("the table encodes")
                    == board.table,
                "{whose}, {what}: the table is the one the board was closed with"
            );
            engine
                .check_hints()
                .unwrap_or_else(|unfaithful| panic!("{whose}, {what}: {unfaithful}"));
        }

        let board = an_open_board(claimed, true);
        for (what, body) in &board.crafted()[1..] {
            rewrite_checkpoint_body(board.dir.path(), body);
            let refused = match Engine::open(fsync_cfg(board.dir.path())) {
                Ok(_) => panic!("{whose}, its journal reclaimed, {what}: the board opened"),
                Err(refused) => refused.to_string(),
            };
            assert!(
                refused.contains("its identity slice does not decode"),
                "{whose}, {what}: the refusal names the slice: {refused}"
            );
            assert!(
                refused.ends_with("there is no migration path — every board is a development artifact: delete the data directory and start over"),
                "{whose}, {what}: the refusal ends on the kernel's one remedy: {refused}"
            );
        }
    }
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

// ───────────────────── a board at an open, its identity slice crafted ─────────────────────

/// A deterministic hybrid key: the tag-1 row's widths, both halves one byte.
fn key(seed: u8) -> skep_identity::PublicKey {
    skep_identity::PublicKey::from_halves(
        skep_identity::ALG_MLDSA65_ED25519,
        &[seed; skep_identity::MLDSA65_KEY_LEN],
        &[seed; 32],
    )
    .expect("the tag-1 row's widths")
}

/// Claims the board for `account` out of its published `home`: a genesis
/// enrolling one key, declared and linked, then the claim — two credential
/// deposits in the links slice.
fn claim(engine: &Engine, account: &skep_address::Address, home: &skep_address::Address) {
    use skep_arrangement::{AsOf, Deposit};
    let record =
        skep_identity::encode_enroll(&[
            skep_identity::Enrollment::new(key(1), true, None).expect("no label")
        ]);
    let (atom, _) = engine
        .vstream()
        .insert(
            OWNER,
            home,
            vp(1, 1),
            vec![skep_content::Val::new(record.into_bytes())],
            Deposit::Declared(skep_engine::types::t_enroll().clone()),
            AsOf::Typed(engine.kernel().current_seq()),
        )
        .expect("the record's atom lands at the home's first position");
    let visible = World::visible_to(OWNER);
    let writer = engine.linkstore(&visible);
    writer
        .makelink(
            OWNER,
            home,
            SlotArg::Addrs(vec![atom]),
            SlotArg::Addrs(vec![account.clone()]),
            SlotArg::Addrs(vec![skep_engine::types::t_enroll().clone()]),
        )
        .expect("the enrollment's link");
    writer
        .makelink(
            OWNER,
            home,
            SlotArg::Addrs(vec![account.clone()]),
            SlotArg::Addrs(vec![]),
            SlotArg::Addrs(vec![skep_engine::types::t_claim().clone()]),
        )
        .expect("the claim");
}

/// A journaled board checkpointed at its head and closed, as [`a_board`]
/// makes one, with the choices a cell of an open turns on: whether its links
/// hold a credential deposit, and whether the journal below its checkpoint
/// is reclaimed, so that no base but the checkpoint can stand in.
struct OpenBoard {
    dir: TempDir,
    head: Seq,
    /// The checkpoint's body up to where the identity slice's bytes begin.
    before: Vec<u8>,
    /// What this build writes between that and the table's own bytes.
    lead: Vec<u8>,
    /// The table's own bytes.
    table: Vec<u8>,
}

fn an_open_board(claimed: bool, reclaimed: bool) -> OpenBoard {
    use skep_arrangement::{AsOf, Deposit};
    let dir = tempdir().expect("a directory for the board");
    let (head, table) = {
        let engine = Engine::open(fsync_cfg(dir.path())).expect("a fresh journaled board");
        let (account, home) = setup_home(&engine);
        if claimed {
            claim(&engine, &account, &home);
        } else {
            let visible = World::visible_to(OWNER);
            engine
                .linkstore(&visible)
                .makelink(
                    OWNER,
                    &home,
                    SlotArg::Addrs(vec![home.clone()]),
                    SlotArg::Addrs(vec![]),
                    SlotArg::Addrs(vec![element(&home, 3, 1)]),
                )
                .expect("a link into the owner's own published document");
        }
        if reclaimed {
            // Four values of 300 KiB and one small write rotate the journal,
            // so the checkpoint below reclaims the segment under it.
            let (draft, _) = engine
                .namespace()
                .create_new_document(USER, &account, Some(false))
                .expect("a private document");
            for ordinal in 1..=5u32 {
                let value = if ordinal == 5 { vec![b'.'] } else { vec![b'z'; 300 * 1024] };
                engine
                    .vstream()
                    .insert(
                        OWNER,
                        &draft,
                        vp(1, ordinal),
                        vec![skep_content::Val::new(value)],
                        Deposit::Undeclared,
                        AsOf::Typed(engine.kernel().current_seq()),
                    )
                    .expect("a bulk insert");
            }
        }
        engine.kernel().checkpoint().expect("a checkpoint at the head");
        if reclaimed {
            assert!(
                engine.world_at(Seq(0)).is_err(),
                "the premise: the journal below the checkpoint is reclaimed"
            );
        }
        let snapshot = engine.kernel().snapshot();
        (
            snapshot.seq(),
            bincode::serialize(snapshot.world().identity()).expect("the table encodes"),
        )
    };
    let body = fs::read(checkpoint_file(dir.path())).expect("the checkpoint reads")
        [CKPT_HEADER_LEN..]
        .to_vec();
    let (before, lead) = split_at_the_identity_slice(&body, &table);
    OpenBoard { dir, head, before, lead, table }
}

/// Splits a checkpoint's `body`, which ends with `table`'s bytes, where its
/// identity slice's bytes begin: the body up to there, and what this build
/// writes between there and the table's own bytes.
///
/// The place is found from the front, slice by slice, so it holds whatever
/// stands between the links slice and the table.
fn split_at_the_identity_slice(body: &[u8], table: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let world: World = bincode::deserialize(body).expect("the base's own body decodes");
    let table_at = body.len() - table.len();
    assert_eq!(body[table_at..], table[..], "the premise: the body ends with the table's bytes");
    let namespace = bincode::serialize(world.m3()).expect("the namespace slice encodes");
    let content = bincode::serialize(skep_content::HasContent::content(&world))
        .expect("the content slice encodes");
    let arrangement = bincode::serialize(skep_arrangement::HasM5::m5(&world))
        .expect("the arrangement slice encodes");
    let links = bincode::serialize(world.links()).expect("the links slice encodes");
    let identity_at = 8 + namespace.len() + content.len() + arrangement.len() + links.len();
    assert_eq!(
        body[identity_at - links.len()..identity_at],
        links[..],
        "the premise: where the links slice stands"
    );
    (body[..identity_at].to_vec(), body[identity_at..table_at].to_vec())
}

impl OpenBoard {
    /// The bodies an open is asked of, each this board's own with its
    /// identity slice's bytes replaced.
    fn crafted(&self) -> Vec<(&'static str, Vec<u8>)> {
        let with = |parts: &[&[u8]]| [&self.before[..], &parts.concat()].concat();
        vec![
            ("the body as written", with(&[&self.lead, &self.table])),
            ("a body ending before the slice", with(&[])),
            ("a slice written as one zero byte", with(&[&[0]])),
            ("a slice whose first count claims 2^60 entries", with(&[&self.lead, &CLAIMED])),
            ("a slice cut short mid-way", with(&[&self.lead, &self.table[..self.table.len() / 2]])),
            ("a byte of 2 ahead of the table's bytes", with(&[&[2], &self.table])),
        ]
    }
}

/// What an open answers for each crafted identity slice, on a board with a
/// credential deposit and on one without, each with its journal whole and
/// with the journal below its checkpoint reclaimed: the start point, the
/// bases passed over and why, or the refusal; and what the body's decode
/// asked of the heap. Printed, judged nowhere.
#[test]
#[ignore = "a measurement, run by name"]
fn what_an_open_answers_for_a_crafted_identity_slice_is_measured() {
    for (claimed, reclaimed) in [(false, false), (true, false), (false, true), (true, true)] {
        let board = an_open_board(claimed, reclaimed);
        let whose = format!(
            "a board {} a credential deposit, its journal {}",
            if claimed { "with" } else { "without" },
            if reclaimed { "reclaimed below the checkpoint" } else { "whole" }
        );
        for (what, body) in board.crafted() {
            let (refused, requests, bytes) = decode_of::<World>(&body);
            rewrite_checkpoint_body(board.dir.path(), &body);
            let answered = match Engine::open(fsync_cfg(board.dir.path())) {
                Ok(engine) => {
                    let recovery =
                        engine.recovery().expect("a journaled open says what it found").clone();
                    let table = if bincode::serialize(engine.kernel().snapshot().world().identity())
                        .expect("the table encodes")
                        == board.table
                    {
                        "the board's own table"
                    } else {
                        "ANOTHER TABLE"
                    };
                    assert_eq!(
                        engine.kernel().snapshot().seq(),
                        board.head,
                        "{whose}, {what}: the open stands at the head"
                    );
                    format!("OPENED on {table}; {recovery:?}")
                }
                Err(refusal) => format!("REFUSED: {refusal}"),
            };
            eprintln!(
                "measure: {whose}: {what}: the body's decode {}, {requests} heap requests, {bytes} B asked; the open: {answered}",
                if refused { "refused" } else { "decoded" }
            );
        }
    }
}

/// How long an open takes on a board whose one checkpoint's identity slice
/// claims a count its bytes do not carry, and what it answers: a time, a
/// fact of the machine it was taken on, printed and never judged. The board
/// holds no credential deposit. Taken twice: on a board that reclaims its
/// journal below its checkpoint, where a board grown past a segment has no
/// base but that checkpoint, and on one that keeps its journal whole, where
/// genesis stands in and the open replays every commit.
#[test]
#[ignore = "a measurement: times printed, nothing judged"]
fn an_open_over_a_damaged_identity_slice_is_timed() {
    use skep_arrangement::{AsOf, Deposit};
    let links: u32 = std::env::var("SKEP_MEASURE_STORES")
        .ok()
        .and_then(|said| said.split(',').next().and_then(|first| first.trim().parse().ok()))
        .unwrap_or(100);
    let documents = match links {
        10_000 => 4_300,
        other => (other / 10).max(16),
    };
    for (journal, reclaim) in [
        ("its journal reclaimed below the checkpoint", skep_kernel::Reclaim::BelowOldestRetained),
        ("its journal kept whole", skep_kernel::Reclaim::Never),
    ] {
        let dir = tempdir().expect("a directory for the board");
        let cfg = || {
            let mut cfg = fsync_cfg(dir.path());
            if let skep_engine::Durability::Fsync { reclaim: policy, .. } = &mut cfg.durability {
                *policy = reclaim;
            }
            cfg
        };
        let (before, lead) = {
            let engine = Engine::open(cfg()).expect("a fresh journaled board");
            let (account, home) = setup_home(&engine);
            let text: Vec<skep_content::Val> =
                (0..=255u8).map(|i| skep_content::Val::new(vec![b'a'.wrapping_add(i)])).collect();
            let cited: Vec<skep_address::Address> = (0..documents)
                .map(|_| {
                    let (document, _) = engine
                        .namespace()
                        .create_new_document(USER, &account, Some(false))
                        .expect("a private document");
                    engine
                        .vstream()
                        .insert(
                            OWNER,
                            &document,
                            vp(1, 1),
                            text.clone(),
                            Deposit::Undeclared,
                            AsOf::Typed(engine.kernel().current_seq()),
                        )
                        .expect("its text");
                    document
                })
                .collect();
            let visible = World::visible_to(OWNER);
            let writer = engine.linkstore(&visible);
            for k in 0..links as usize {
                writer
                    .makelink(
                        OWNER,
                        &cited[0],
                        SlotArg::Resolve(vec![vspec(&cited[k % cited.len()], 1, 16)]),
                        SlotArg::Addrs(vec![cited[(k + 1) % cited.len()].clone()]),
                        SlotArg::Addrs(vec![element(&home, 3, 1 + (k % 8) as u32)]),
                    )
                    .expect("a link");
            }
            engine.kernel().checkpoint().expect("a checkpoint at the head");
            let snapshot = engine.kernel().snapshot();
            let table = bincode::serialize(snapshot.world().identity()).expect("the table encodes");
            let body = fs::read(checkpoint_file(dir.path())).expect("the checkpoint reads")
                [CKPT_HEADER_LEN..]
                .to_vec();
            split_at_the_identity_slice(&body, &table)
        };
        let whole = fs::read(checkpoint_file(dir.path())).expect("the checkpoint reads");
        for (what, damaged) in [
            ("its checkpoint as written", false),
            ("its checkpoint's identity slice claiming 2^60 entries", true),
        ] {
            fs::write(checkpoint_file(dir.path()), &whole).expect("the checkpoint is put back");
            if damaged {
                rewrite_checkpoint_body(dir.path(), &[&before[..], &lead, &CLAIMED].concat());
            }
            for round in 1..=3 {
                let began = std::time::Instant::now();
                let opened = Engine::open(cfg());
                let took = began.elapsed();
                let answered = match &opened {
                    Ok(engine) => {
                        let recovery = engine.recovery().expect("journaled");
                        format!(
                            "opened; start point {:?}, {} passed over, {} commits replayed",
                            recovery.start_point,
                            recovery.skipped.len(),
                            recovery.replayed
                        )
                    }
                    Err(refused) => {
                        let said = refused.to_string();
                        let remedy = said.rsplit("; ").next().unwrap_or_default().to_string();
                        format!(
                            "REFUSED, naming the identity slice: {}; its last words: {remedy}",
                            said.contains("its identity slice does not decode")
                        )
                    }
                };
                eprintln!("measure: a board of {links} links, {journal}, {what}: round {round}: the open took {took:?}; {answered}");
            }
        }
    }
}
