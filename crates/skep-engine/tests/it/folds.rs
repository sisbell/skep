//! What a write's fold asks of the heap, and what a transaction of more than
//! one record installs.
//!
//! Two kinds of cell. The first holds a claim: the world a kernel installs
//! after a transaction of more than one record is the world a replay of the
//! journal from genesis derives — slice for slice, and its checkpoint byte
//! for byte — whichever stores' records the transaction mixes and wherever
//! in it a record that keeps its commit position stands. The second measures
//! and judges nothing: what one link deposit asks of the heap through the
//! kernel on a board of documents and links, what each of its three records'
//! folds asks alone, and how long a deposit takes — each printed, one
//! `measure:` line a row, for a reader to set beside another build's. The
//! counts are the binary's allocator's (`editions`), each thread's own.
//!
//! The measuring cells are `#[ignore]`d and run by name, one thread, the
//! larger boards in the release profile:
//!
//! ```text
//! SKEP_MEASURE_STORES=1000,10000,50000 \
//!     cargo test --release -p skep-engine --test it folds:: -- --ignored --nocapture --test-threads=1
//! ```
//!
//! A run that names no store measures one of a thousand links, which is what
//! the gate's run of the ignored partition does.

use std::fs;
use std::path::Path;
use std::time::Instant;

use skep_address::written::Natural;
use skep_address::{Address, Nat};
use skep_arrangement::{
    stage_seat_link, AsOf, Base, Change, Deposit, Edit, HasM5, M5Rec, Merge, Placed, SetMerge,
};
use skep_content::{stage_write, HasContent, Val};
use skep_engine::{Engine, Record, Seq, World};
use skep_identity::HasIdentity;
use skep_kernel::WorldState;
use skep_links::{HasLinks, Link, LinkRec, SlotArg};
use skep_namespace::{HasM3, BOOTSTRAP_PRINCIPAL};
use tempfile::tempdir;

use crate::common::*;
use crate::editions::{asked, sized};

// ───────────────────────────── the boards ─────────────────────────────

/// The documents a board of `links` links holds.
fn documents_for(links: u32) -> u32 {
    match links {
        1_000 => 100,
        10_000 => 4_300,
        50_000 => 19_000,
        other => (other / 10).max(64),
    }
}

/// A board over an in-memory kernel: an account's private documents of 256
/// bytes each, and links homed in the first of them.
struct Board {
    engine: Engine,
    documents: Vec<Address>,
}

impl Board {
    /// A board of `links` links: each from sixteen positions of one
    /// document's text to the next document, typed one of eight ways.
    fn of(links: u32) -> Board {
        let engine = mem_engine();
        let account = delegated_account(&engine, &node1(), BOOTSTRAP_PRINCIPAL, USER);
        let text: Vec<Val> = (0..=255u8).map(|i| Val::new(vec![b'a'.wrapping_add(i)])).collect();
        let documents = (0..documents_for(links))
            .map(|_| {
                let (document, _) = engine
                    .namespace()
                    .create_new_document(USER, &account, Some(false))
                    .expect("the owner mints a private document");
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
                    .expect("a document's text is inserted");
                document
            })
            .collect();
        let board = Board { engine, documents };
        for k in 0..u64::from(links) {
            board.deposit(k);
        }
        board
    }

    /// Deposits the board's `k`-th link, answering its address.
    fn deposit(&self, k: u64) -> Address {
        let d = self.documents.len() as u64;
        let (home, cited, next) = (
            &self.documents[0],
            &self.documents[(k % d) as usize],
            &self.documents[((k + 1) % d) as usize],
        );
        let visible = World::visible_to(OWNER);
        self.engine
            .linkstore(&visible)
            .makelink(
                OWNER,
                home,
                SlotArg::Resolve(vec![vspec(cited, 1, 16)]),
                SlotArg::Addrs(vec![next.clone()]),
                SlotArg::Addrs(vec![element(home, 3, 1 + (k % 8) as u32)]),
            )
            .expect("a link deposits into the owner's own document")
            .0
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

/// A deposit record of `value` at `at`, read through the record's own
/// decode: no foreign crate builds one by literal.
fn deposit_record(at: &Address, value: &Link) -> LinkRec {
    let bytes =
        bincode::serialize(&(0u32, at.tumbler(), value)).expect("the record's parts serialize");
    bincode::deserialize(&bytes).expect("a deposit record decodes")
}

/// A base record naming `draft`'s base and carrying a merge, read through
/// the record's own decode, as [`deposit_record`] is.
fn base_record(draft: &Address, base: &Address, sides: &[Address]) -> M5Rec {
    let extent = Nat::from(0u32);
    let merge = Merge { sides: sides.to_vec(), head: base.clone(), head_copied: Nat::from(0u32) };
    let bytes = bincode::serialize(&(6u32, draft, base, Natural(&extent), base, Some(merge)))
        .expect("the record's parts serialize");
    bincode::deserialize(&bytes).expect("a base record decodes")
}

// ───────────────────────── what a composite installs ─────────────────────────

/// The journal's segments in `dir`, by name.
fn segments(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found: Vec<_> = fs::read_dir(dir)
        .expect("the board's directory lists")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("seg-"))
        })
        .collect();
    found.sort();
    found
}

/// The one checkpoint file in `dir`, read whole.
fn checkpoint_bytes(dir: &Path) -> Vec<u8> {
    let mut found: Vec<_> = fs::read_dir(dir)
        .expect("the board's directory lists")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("checkpoint."))
        })
        .collect();
    assert_eq!(found.len(), 1, "exactly one checkpoint expected: {found:?}");
    fs::read(found.pop().expect("one checkpoint")).expect("the checkpoint reads")
}

/// The world a kernel installs after a transaction of more than one record
/// is the world a replay from genesis derives.
///
/// Every operation here stages more than one record, and between them they
/// stage every record kind: a document's mint beside its mailbox's, text and
/// an atom (a range or an address, a stretch or a value, a placement), a
/// link (its address, its deposit, its seat), a version and a staged draft
/// (a snapshot, a base record), and an edit that lands a merge (the edit and
/// a base record carrying a marker). Then transactions staged by hand, where
/// a record that keeps its commit position — a mint, a base record with its
/// marker — stands first, in the middle and last, and where one draft's base
/// is recorded twice. One kernel writes the whole board, so every world it
/// installed is its live fold's; each is then held to the world a second
/// kernel folds from the journal alone, at that position — slice for slice
/// at the head, and the two kernels' checkpoints one byte string.
#[test]
fn a_transaction_of_many_records_installs_the_world_a_replay_from_genesis_derives() {
    let dir = tempdir().expect("a directory for the board");
    let engine = Engine::open(fsync_cfg(dir.path())).expect("a fresh journaled board");
    // Each step's name, the position it left the board at, and the world
    // installed there, as the codec writes it.
    let mut installed: Vec<(String, Seq, Vec<u8>)> = Vec::new();
    let mut wrote = |what: &str| {
        engine.check_hints().unwrap_or_else(|unfaithful| panic!("{what}: {unfaithful}"));
        let snapshot = engine.kernel().snapshot();
        installed.push((
            what.to_string(),
            snapshot.seq(),
            bincode::serialize(snapshot.world()).expect("a world encodes"),
        ));
    };
    let now = || AsOf::Typed(engine.kernel().current_seq());

    // The operations' own composites.
    let (account, draft) = setup_draft(&engine);
    wrote("an account, a draft and its mailbox");
    let text: Vec<Val> = b"some text".iter().map(|&b| Val::new(vec![b])).collect();
    engine
        .vstream()
        .insert(OWNER, &draft, vp(1, 1), text, Deposit::Undeclared, now())
        .expect("text");
    wrote("text");
    engine
        .vstream()
        .insert(
            OWNER,
            &draft,
            vp(1, 10),
            vec![Val::new(b"an atom".to_vec())],
            Deposit::Undeclared,
            now(),
        )
        .expect("an atom");
    wrote("an atom");
    let visible = World::visible_to(OWNER);
    engine
        .linkstore(&visible)
        .makelink(
            OWNER,
            &draft,
            SlotArg::Resolve(vec![vspec(&draft, 1, 4)]),
            SlotArg::Addrs(vec![draft.clone()]),
            SlotArg::Addrs(vec![element(&draft, 3, 1)]),
        )
        .expect("a link");
    wrote("a link");
    let (published, _) = engine
        .namespace()
        .create_new_document(USER, &account, Some(true))
        .expect("a published document");
    let (member, _) = engine.vstream().version(USER, &published, None).expect("its first member");
    wrote("a version");
    let (staged, _) = engine.vstream().stage(USER, &member).expect("a staging draft");
    wrote("a staged draft");
    let pair = Base { member: member.clone(), extent: nat(0) };
    let landing = Edit {
        changes: vec![Change {
            at: vp(1, 1),
            width: nat(0),
            placed: Placed::Values(vec![Val::new(vec![b'm']), Val::new(vec![b'n'])]),
        }],
        head: Some(pair.clone()),
        base: Some(pair),
        merge: Some(SetMerge { sides: vec![], at: None }),
    };
    engine.vstream().edit(OWNER, &staged, landing, now()).expect("a landing");
    wrote("a landing: text, the edit and a base record carrying a marker");
    // A stage of the marked draft inherits its marker: a mint, a snapshot
    // and a base record carrying a merge, in one transaction.
    engine.vstream().stage(USER, &staged).expect("an alternative of the marked draft");
    wrote("a stage of a marked draft");

    // Transactions staged by hand.
    for mints in [1usize, 2, 4] {
        engine
            .kernel()
            .transact::<_, ()>(&[], |stg| {
                for _ in 0..mints {
                    let (_, record) = stg
                        .working()
                        .m3()
                        .mint_document(&account, false)
                        .expect("a document mints");
                    stg.push(record.into());
                }
                Ok(())
            })
            .expect("the transaction commits");
        wrote(&format!("{mints} documents minted in one transaction"));
    }
    // Every store's record in one transaction, a record that keeps its
    // position at each place: a mint first, a base record with its marker in
    // the middle and the same draft's again after it, and a mint or a seat
    // last.
    for (what, mint_last) in [("a mint last", true), ("a link's seat last", false)] {
        engine
            .kernel()
            .transact::<_, ()>(&[], |stg| {
                let (_, mint) =
                    stg.working().m3().mint_document(&account, false).expect("a document mints");
                stg.push(mint.into());
                stg.push(base_record(&staged, &member, &[]).into());
                let (atom, allocation) =
                    stg.working().m3().mint_content(&staged).expect("a content address mints");
                stg.push(allocation.into());
                let write =
                    stage_write(stg.working().content(), atom, Val::new(b"by hand".to_vec()))
                        .expect("a fresh address");
                stg.push(write.into());
                stg.push(base_record(&staged, &member, std::slice::from_ref(&published)).into());
                let (link, allocation) =
                    stg.working().m3().mint_link(&staged).expect("a link address mints");
                stg.push(allocation.into());
                let value = Link::triple(
                    skep_links::enc([&staged]),
                    skep_links::enc([&published]),
                    skep_links::enc([&element(&staged, 3, 2)]),
                );
                stg.push(deposit_record(&link, &value).into());
                let seat =
                    stage_seat_link(stg.working().m5(), &staged, &link).expect("an unseated link");
                stg.push(seat.into());
                if mint_last {
                    let (_, mint) = stg
                        .working()
                        .m3()
                        .mint_document(&account, false)
                        .expect("a document mints");
                    stg.push(mint.into());
                }
                Ok(())
            })
            .expect("the transaction commits");
        wrote(&format!("every store's record in one transaction, {what}"));
    }

    // The live kernel's last world and its checkpoint, then the board closed.
    let (live, head) = {
        let snapshot = engine.kernel().snapshot();
        (snapshot.world().clone(), snapshot.seq())
    };
    engine.kernel().checkpoint().expect("a checkpoint at the head");
    let checkpoint = checkpoint_bytes(dir.path());
    drop(engine);

    // A second directory holding the journal alone: a kernel opened there
    // folds every record from genesis, each at its marker's position.
    let replay = tempdir().expect("a directory for the replay");
    for segment in segments(dir.path()) {
        fs::copy(&segment, replay.path().join(segment.file_name().expect("a name")))
            .expect("the segment copies");
    }
    let replayed =
        Engine::open(fsync_cfg(replay.path())).expect("the journal replays from genesis");
    let recovery = replayed.recovery().expect("a journaled open says what it found");
    assert_eq!(
        (recovery.start_point, recovery.skipped.len()),
        (Seq(0), 0),
        "the premise: the replay starts at genesis"
    );
    for (what, at, world) in &installed {
        let folded = replayed
            .world_at(*at)
            .unwrap_or_else(|refused| panic!("{what}: position {at:?} is not read: {refused}"));
        assert!(
            bincode::serialize(&folded).expect("a world encodes") == *world,
            "{what}: the world installed at {at:?} is not the genesis fold's"
        );
    }
    let snapshot = replayed.kernel().snapshot();
    assert_eq!(snapshot.seq(), head, "the replay stands at the head");
    let folded = snapshot.world();
    assert!(live.m3() == folded.m3(), "the namespace slice is the genesis fold's");
    assert!(live.m5() == folded.m5(), "the arrangement slice is the genesis fold's");
    assert!(live.identity() == folded.identity(), "the identity slice is the genesis fold's");
    for (slice, mine, theirs) in [
        ("content", bincode::serialize(live.content()), bincode::serialize(folded.content())),
        ("links", bincode::serialize(live.links()), bincode::serialize(folded.links())),
    ] {
        assert!(
            mine.expect("a slice encodes") == theirs.expect("a slice encodes"),
            "the {slice} slice is the genesis fold's"
        );
    }
    replayed.check_hints().unwrap_or_else(|unfaithful| panic!("the replay: {unfaithful}"));
    replayed.kernel().checkpoint().expect("a checkpoint of the replay");
    assert!(
        checkpoint == checkpoint_bytes(replay.path()),
        "the two kernels' checkpoints are one byte string"
    );
}

/// The three records a link's deposit stages into `board`'s first document,
/// in the order it stages them — the address's allocation, the deposit, the
/// seat — built over `world`, with the link's address: the next the home
/// mints, holding what `like` holds.
fn a_links_records(board: &Board, world: &World, like: &Address) -> (Address, [Record; 3]) {
    let home = &board.documents[0];
    let (link, allocation) =
        world.m3().mint_link(home).expect("the home's next link address mints");
    let value = world.links().readlink(like).expect("the link named is resident").to_link();
    let seat = stage_seat_link(world.m5(), home, &link).expect("an unseated link of the home");
    (link.clone(), [allocation.into(), deposit_record(&link, &value).into(), seat.into()])
}

/// The seal of a link's three records asks the heap for no block.
///
/// The world answers M2's seal by moving the position its allocation's fold
/// kept, in the map nodes the transaction's own folds made: it folds no
/// record again, and so asks for nothing, where folding the three again
/// from the base asks for every path they copy. And what it answers is that
/// fold's world, byte for byte.
#[test]
fn the_seal_of_a_links_records_asks_no_block() {
    let board = Board::of(64);
    let last = board.deposit(64);
    let snapshot = board.engine.kernel().snapshot();
    let world = snapshot.world();
    let first = snapshot.seq().0 + 1;
    let (link, records) = a_links_records(&board, world, &last);
    let staged = records.iter().enumerate().fold(world.clone(), |staged, (place, record)| {
        staged.apply(Seq(first + place as u64), record)
    });
    assert_eq!(
        staged.m3().minted_at(&link),
        Some(Seq(first)),
        "the premise: staged, the link stands at its record's own place"
    );
    let own = Seq(first + 2);
    let (refolded, blocks, bytes) =
        asked(|| records.iter().fold(world.clone(), |folded, record| folded.apply(own, record)));
    assert!(blocks > 50 && bytes > 10_000, "the premise: folding the three again asks for the paths they copy, not {bytes} B in {blocks} blocks");
    let (sealed, blocks, bytes) = asked(|| staged.sealed(world, &records, own));
    assert_eq!((blocks, bytes), (0, 0), "the seal asked the heap for {bytes} B in {blocks} blocks");
    assert_eq!(
        sealed.m3().minted_at(&link),
        Some(own),
        "sealed, the link stands at the transaction's own position"
    );
    assert!(
        bincode::serialize(&sealed).expect("a world encodes")
            == bincode::serialize(&refolded).expect("a world encodes"),
        "the world sealed is the world the records fold to at the transaction's own position"
    );
}

// ───────────────────────── the figures, printed ─────────────────────────

/// What one link deposit asks of the heap through the kernel, and what each
/// of its three records' folds asks alone: a measurement, judged nowhere.
#[test]
#[ignore = "a measurement, run by name"]
fn one_makelink_is_measured() {
    for links in stores() {
        let board = Board::of(links);
        let at = |what: &str| format!("engine board of {links} links: {what}");
        let last = board.deposit(u64::from(links)); // the first write of a process pays its lazies
        let (_, blocks, bytes) = asked(|| board.deposit(u64::from(links) + 1));
        eprintln!(
            "measure: {}: {bytes} B asked in {blocks} blocks",
            at("one makelink through the kernel")
        );

        let snapshot = board.engine.kernel().snapshot();
        let world = snapshot.world();
        let (_, blocks, bytes) = asked(|| world.clone());
        eprintln!("measure: {}: {bytes} B asked in {blocks} blocks", at("a clone of the world"));
        // The three records, each folded alone, in the order the deposit
        // stages them.
        let named = [
            "the fold of the address's allocation (the namespace slice)",
            "the fold of the deposit (the links slice, the grant fold, the identity fold)",
            "the fold of the seat (the arrangement slice)",
        ];
        let first = snapshot.seq().0 + 1;
        let (link, records) = a_links_records(&board, world, &last);
        // Each folded at its own place in the journal, as the kernel stages
        // them, and the staged world then sealed at the transaction's own.
        let by_size = |sizes: Vec<(usize, u64)>| {
            sizes
                .iter()
                .map(|(size, blocks)| format!("{blocks}x{size}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let mut staged = world.clone();
        for (place, (what, record)) in named.iter().zip(&records).enumerate() {
            let (_, sizes) = sized(|| staged.apply(Seq(first + place as u64), record));
            let (next, blocks, bytes) = asked(|| staged.apply(Seq(first + place as u64), record));
            eprintln!(
                "measure: {}: {bytes} B asked in {blocks} blocks ({})",
                at(what),
                by_size(sizes)
            );
            staged = next;
        }
        let (sealed, blocks, bytes) = asked(|| staged.sealed(world, &records, Seq(first + 2)));
        eprintln!("measure: {}: {bytes} B asked in {blocks} blocks", at("the seal of the three"));
        assert_eq!(
            sealed.m3().minted_at(&link),
            Some(Seq(first + 2)),
            "the premise: the seal moved the link's position"
        );

        // A text insert's three records beside them: sixteen bytes placed
        // at the head of the home, a range of addresses, a stretch and a
        // placement, each folded alone.
        let home = &board.documents[0];
        let (start, range) = world
            .m3()
            .mint_content_range(home, &Nat::from(16u32))
            .expect("a range of content addresses mints");
        let stretch = skep_content::stage_stretch(
            world.content(),
            start.clone(),
            std::sync::Arc::from(&b"sixteen bytes in"[..]),
        )
        .expect("a fresh stretch");
        let placement: M5Rec = {
            let ispan = bincode::serialize(&(&start, Natural(&Nat::from(16u32))))
                .expect("an ispan's parts serialize");
            let ispan: skep_arrangement::Ispan =
                bincode::deserialize(&ispan).expect("an ispan decodes");
            let bytes = bincode::serialize(&(0u32, home, Natural(&Nat::from(1u32)), vec![ispan]))
                .expect("the record's parts serialize");
            bincode::deserialize(&bytes).expect("a placement record decodes")
        };
        let inserted: [(&str, Record); 3] = [
            ("the fold of a text insert's range (the namespace slice)", range.into()),
            ("the fold of a text insert's stretch (the content slice)", stretch.into()),
            ("the fold of a text insert's placement (the arrangement slice)", placement.into()),
        ];
        let mut staged = world.clone();
        for (place, (what, record)) in inserted.iter().enumerate() {
            let (_, sizes) = sized(|| staged.apply(Seq(first + place as u64), record));
            let (next, blocks, bytes) = asked(|| staged.apply(Seq(first + place as u64), record));
            eprintln!(
                "measure: {}: {bytes} B asked in {blocks} blocks ({})",
                at(what),
                by_size(sizes)
            );
            staged = next;
        }
    }
}

/// How long one link deposit takes on a board, three rounds of two hundred:
/// a time, a fact of the machine it was taken on, printed and never judged.
#[test]
#[ignore = "a measurement: times printed, nothing judged"]
fn one_makelink_is_timed() {
    for links in stores() {
        let board = Board::of(links);
        board.deposit(u64::from(links));
        let mut next = u64::from(links) + 1;
        for round in 1..=3 {
            let began = Instant::now();
            for _ in 0..200 {
                board.deposit(next);
                next += 1;
            }
            eprintln!("measure: engine board of {links} links: round {round}: {:?} a makelink (200 deposits)", began.elapsed() / 200);
        }
    }
}
