//! The GOLDEN BYTE FIXTURE (the encoding report's §7; `SKJ4`/`SKC4`, the
//! chain's salt): one journal segment, one checkpoint and one world dump per
//! boundary, produced BY THE OPS of [`Fixture::build_golden`] — the hazard
//! suite's eleven extended by the eleven that reach every journal variant and
//! leaf form — under the SEEDED salt source ([`GOLDEN_SALT_SEED`]: a marker's
//! salt is a pure function of the seed and the transaction, so the bytes
//! reproduce), and committed under `tests/golden/` as `seg-1.wal`,
//! `checkpoint.<S>` and `dumps/<seq>.txt`.
//!
//! What the pin catches: a release of bincode or serde that moves a width or
//! a tag, a field reordered or inserted, a variant inserted, a shadow that no
//! longer matches its type, a chain formula or genesis value that moves, a
//! salt formula that moves, a checkpoint header field that moves, a slice whose
//! iteration order stops being a function of its contents — each fails here
//! by name. What it cannot catch is a change that keeps the bytes — and a
//! moved bound the reader holds every journal to is one: the fixture's
//! transactions are small, so the frame cap, the transaction budget, the
//! segment ceiling and the slot's width move no golden byte and still decide
//! whether another build's journal opens. `src/journal/tests.rs` pins those
//! four beside the stamps.
//!
//! Three tests, as the report names them: the WRITER pin (the ops reproduce
//! the files byte for byte), the READER pin (this build opens the files and
//! answers every recorded boundary — H6's frozen data dir), and the STAMP
//! gate (the files carry this build's own format stamps, so a bump without a
//! new golden fails by name). A fourth proves directly that the encoding is
//! canonical: two PROCESSES writing one history write one checkpoint byte
//! string.
//!
//! REGENERATION — at a format bump or a genesis change, and never otherwise:
//!
//! ```text
//! SKEP_GOLDEN_WRITE=1 cargo test -p skep-kernel --test it golden::the_writer_pin
//! ```
//!
//! rewrites the three artifacts from the ops; the stamp gate then holds the
//! new files to the new stamp, and the bump's commit carries them. The
//! changes below stand under `SKJ4` and `SKC4` with no bump (no served board
//! exists; dev boards regenerate), each a format event by the marker doc's
//! own rule, and each regenerates the golden:
//!
//! - the chain's preimage hashes the signature slot's digest, and M5's slice
//!   holds its shot terms: every marker's chain, the checkpoint's header and
//!   every dump move; the fixture's ops do not;
//! - a per-byte insert journals as one `AllocateRange` and one
//!   `ContentStretch`, not two records per byte, and M4's checkpoint entry is
//!   a tagged value or stretch: the fixture's ops gain one, the atom at 16,
//!   so the records the per-byte inserts do not reach stay under the pin, and
//!   every record position, the checkpoint's seq and every dump move;
//! - M5's slice holds its fork sources — each `version`-minted document's
//!   source, noted off the snapshot the fixture's cross-owner version already
//!   journals: the checkpoint's body and every dump move (the map renders in
//!   each); the segment and the fixture's ops do not;
//! - M3's slice holds its position map — every document, member and link the
//!   fixture mints, at the position the fold is handed for its record: the
//!   checkpoint's body and every dump move; the segment and the fixture's ops
//!   do not;
//! - M5's slice holds its arranged-at positions — every document whose
//!   content arrangement a record of the fixture changes, at the position the
//!   fold is handed for that record (the stale-edit check): the checkpoint's
//!   body and every dump move; the segment and the fixture's ops do not;
//! - M5's slice holds its draft bases — each staged draft's base, the extent
//!   its copy took and its source (the staging act), a map the fixture leaves
//!   empty, staging nothing: the checkpoint's body and every dump move; the
//!   segment and the fixture's ops do not;
//! - M3's document chains step over their reserved block — genesis's system
//!   account counts its doc 1 alone, its three other seeded documents
//!   standing at named slots, and an account's second document is its first
//!   ordinary one: genesis's count, the two documents the fixture mints past
//!   its account's doc 1 and every address beneath them move, so the segment,
//!   the checkpoint's body and every dump move; the fixture's ops do not;
//! - M5's slice holds its copied counts — each `version`- or `stage`-minted
//!   document's count of its source the copy took, noted off the snapshot
//!   the fixture's cross-owner version already journals — and each shot
//!   member's terms hold the base its shot was made against, a record the
//!   fixture's ops never journal: the checkpoint's body and every dump move;
//!   the segment and the fixture's ops do not;
//! - M3's create path creates an account's mailbox in the commit that mints
//!   the account's first document: the fixture's first create, op 3,
//!   commits a second record, so the segment, the checkpoint's coordinate
//!   and body and every boundary and dump from op 3 on move; the fixture's
//!   ops do not;
//! - M5's records gain `ContentEdit`, a list of changes to one draft spliced
//!   in one fold (the edit in one commit), appended as the enum's last
//!   variant, so no record the journal already holds moves a tag: the
//!   fixture's ops gain one, the edit at 20, which reaches it past the
//!   checkpoint, so the segment grows by that commit's frames and one dump
//!   is added at its boundary; the checkpoint and every dump before it do
//!   not move;
//! - M5's shot record carries the runs a shot placed and the stretches of
//!   its base they replace, where it carried the member's whole
//!   arrangement, and its member is built from its base at the fold; each
//!   shot member's terms hold that stretch list and the depth of its chain
//!   of bases; and M5's provenance is two maps — the spans appended, and
//!   the run-lists named for the documents a snapshot minted, a snapshot
//!   appending no span and a shot's member storing none: the fixture's ops
//!   gain two, the shots at 21 and 22 — a birth, and a shot off it naming
//!   one stretch — which reach the record in both its shapes past the
//!   checkpoint, so the segment grows by their frames and two dumps are
//!   added; the checkpoint's body and every dump move, the provenance
//!   rendering in each and the cross-owner version's spans becoming its
//!   named list;
//! - M5's slice writes its run-lists as one table of the nodes they are held
//!   as — each node once, a leaf its runs and an inner node its children's
//!   ids — and every list, a document's two and each one the provenance
//!   relation names, as the id of its root, where it wrote each list as its
//!   runs: the checkpoint's body moves, the cross-owner version's list, its
//!   source's and its named list written as one node; the segment, the
//!   fixture's ops and every dump — which renders a list as its runs — do
//!   not;
//! - M5's slice leads with the origins its ispans name — an ispan start's
//!   components but its ordinal, each origin once, in the order the fold
//!   first placed an ispan of each — and writes an ispan that fits two machine
//!   words as its origin's place among them, its first ordinal and its
//!   width, in a leaf of the node table and among the provenance relation's
//!   appended spans alike, where it wrote each run and each span as its
//!   whole addresses: the checkpoint's body moves; the segment — the
//!   records carry whole ispans — the fixture's ops and every dump — which
//!   renders each run and each span whole — do not;
//! - every tumbler and every natural the slices and the records hold is
//!   written in M1's one spelling of a number — a natural seven bits a byte
//!   for as long as it needs, a tumbler its count of components and then
//!   each — where each was an eight-byte count of 32-bit digits and its
//!   digits, behind an eight-byte count of components: the segment, the
//!   checkpoint's body and every dump move — a dump renders a tumbler as
//!   its stored bytes — and with them every marker's chain and the header's
//!   chain head and body hash; the fixture's ops do not;
//! - the World writes its identity slice as the table's own bytes, where it
//!   wrote an option's tag ahead of them — one byte, always the one that
//!   says a value follows — for a slice it then read as absent where the
//!   body ended before it: the checkpoint's body loses that byte and its
//!   header's length, checksum and body hash move with it; the segment, the
//!   fixture's ops and every dump — which renders no identity slice — do
//!   not.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::fixture::{cfg_manual, node1, Fixture, GOLDEN_OPS, GOLDEN_SALT_SEED, USER};
use crate::mutilate::{ckpt_file, copy_dir, flip_byte, seg_file};
use bincode::Options;
use sha2::{Digest, Sha256};
use skep_arrangement::HasM5;
use skep_content::HasContent;
use skep_engine::{Engine, Record, World};
use skep_kernel::Seq;
use skep_links::HasLinks;
use skep_namespace::{HasM3, BOOTSTRAP_PRINCIPAL};
use tempfile::tempdir;

/// The op after which the golden checkpoints: the pivot, so the checkpoint
/// body carries the wide node, the published bit, both documents, a stretch
/// and an atom in the content map and a fragmented arrangement, and the copy
/// and the swap replay ABOVE it — the reader pin then exercises the `SKC4`
/// header's `chain_head` as the value the chain continues from, and the
/// boundaries below it fold from genesis with the chain verified from its
/// genesis value.
const CHECKPOINT_AFTER_OP: usize = 17;

/// The seed the golden was regenerated under, restated beside the stamps it
/// belongs with: a golden written under another seed carries other salts,
/// other chains and another checkpoint header, and fails the writer pin by
/// name.
const _: () = assert!(GOLDEN_SALT_SEED == 0x534B_4A34);

/// The journal frame header: magic + len + crc, restated for the byte-level
/// probe below.
const FRAME_HEADER_LEN: u64 = 12;

/// The golden's home, beside the crate and under version control.
fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("golden")
}

/// The one `checkpoint.<S>` in `dir`.
fn checkpoint_in(dir: &Path) -> PathBuf {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("list {}: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix("checkpoint."))
                .is_some_and(|seq| seq.parse::<u64>().is_ok())
        })
        .collect();
    assert_eq!(found.len(), 1, "exactly one checkpoint expected in {}: {found:?}", dir.display());
    found.pop().expect("one checkpoint")
}

/// The recorded dumps, by boundary — `0` is genesis.
fn golden_dumps() -> BTreeMap<u64, String> {
    let dumps = golden_dir().join("dumps");
    fs::read_dir(&dumps)
        .unwrap_or_else(|e| panic!("list {}: {e}", dumps.display()))
        .map(|entry| {
            let path = entry.expect("a directory entry").path();
            let seq: u64 = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| stem.parse().ok())
                .unwrap_or_else(|| panic!("a dump is named <seq>.txt: {}", path.display()));
            (seq, fs::read_to_string(&path).expect("read a dump"))
        })
        .collect()
}

/// The four bytes a file opens with — its format stamp.
fn stamp_of(path: &Path) -> [u8; 4] {
    let data = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    data[..4].try_into().expect("four bytes")
}

fn stamp_text(stamp: &[u8; 4]) -> String {
    stamp.escape_ascii().to_string()
}

/// The golden's ops, into `dir`.
fn build_golden_fixture(dir: &Path) -> Fixture {
    Fixture::build_golden(dir, &[CHECKPOINT_AFTER_OP])
}

/// Whether this run REWRITES the golden from the ops (`SKEP_GOLDEN_WRITE=1`)
/// — the regeneration path at a format bump, never set in the gate.
fn rewriting() -> bool {
    std::env::var_os("SKEP_GOLDEN_WRITE").is_some_and(|v| v == "1")
}

/// Replace the golden with `fixture`'s files: the segment, the checkpoint,
/// and one dump per boundary, genesis included.
fn write_golden(fixture: &Fixture) {
    let golden = golden_dir();
    if golden.exists() {
        fs::remove_dir_all(&golden).expect("clear the old golden");
    }
    fs::create_dir_all(golden.join("dumps")).expect("create the golden dir");
    fs::copy(seg_file(&fixture.dir, 1), golden.join("seg-1.wal")).expect("copy the segment");
    let checkpoint = checkpoint_in(&fixture.dir);
    fs::copy(&checkpoint, golden.join(checkpoint.file_name().expect("a name")))
        .expect("copy the checkpoint");
    fs::write(golden.join("dumps").join("0.txt"), fixture.genesis_dump.as_str())
        .expect("write the genesis dump");
    for boundary in &fixture.boundaries {
        fs::write(
            golden.join("dumps").join(format!("{}.txt", boundary.seq)),
            boundary.dump.as_str(),
        )
        .expect("write a boundary dump");
    }
    eprintln!("golden rewritten at {}", golden.display());
}

/// Byte equality that names the first divergence, so a moved byte reports
/// as an offset rather than as two hex dumps. `theirs` is the golden in the
/// writer pin and the second process's file in the two-process proof, so the
/// remedy is the caller's to name, in `what`.
fn assert_bytes_equal(mine: &[u8], theirs: &[u8], what: &str) {
    if mine == theirs {
        return;
    }
    let first = mine
        .iter()
        .zip(theirs)
        .position(|(a, b)| a != b)
        .unwrap_or(mine.len().min(theirs.len()));
    panic!(
        "{what} — first divergence at byte {first} (this process wrote {} bytes, the other file \
         holds {}); this process's byte there is {:?}, the other's {:?}",
        mine.len(),
        theirs.len(),
        mine.get(first),
        theirs.get(first)
    );
}

/// What the writer pin says when the ops no longer reproduce a golden file.
const GOLDEN_MOVED: &str = "the ops no longer reproduce the golden; a moved byte is a format \
    event: if it is meant, bump the stamp and regenerate with SKEP_GOLDEN_WRITE=1";

/// (a) THE WRITER PIN — the ops, driven into a temporary directory, write
/// `seg-1.wal` and `checkpoint.<S>` byte-equal to the golden, and dump every
/// boundary equal to the recorded dumps. Every byte of the format is under
/// this pin: the frame envelope, the codec's widths and tags, every record
/// variant and leaf form, the marker's chain and slot, the checkpoint header
/// with its chain head and body hash, and the canonical order of every slice
/// in the body.
#[test]
fn the_writer_pin_the_ops_reproduce_the_golden_byte_for_byte() {
    let tmp = tempdir().expect("tempdir");
    let fixture = build_golden_fixture(&tmp.path().join("fixture"));
    assert_eq!(fixture.boundaries.len(), GOLDEN_OPS);
    if rewriting() {
        write_golden(&fixture);
    }
    let golden = golden_dir();

    let mine = fs::read(seg_file(&fixture.dir, 1)).expect("read the segment written");
    let theirs = fs::read(golden.join("seg-1.wal")).expect("read the golden segment");
    assert_bytes_equal(&mine, &theirs, &format!("seg-1.wal: {GOLDEN_MOVED}"));

    let my_checkpoint = checkpoint_in(&fixture.dir);
    let golden_checkpoint = checkpoint_in(&golden);
    assert_eq!(
        my_checkpoint.file_name(),
        golden_checkpoint.file_name(),
        "the checkpoint is taken at the boundary the golden's is"
    );
    assert_eq!(
        golden_checkpoint.file_name().and_then(|n| n.to_str()),
        Some(format!("checkpoint.{}", fixture.boundaries[CHECKPOINT_AFTER_OP - 1].seq).as_str())
    );
    let mine = fs::read(&my_checkpoint).expect("read the checkpoint written");
    let theirs = fs::read(&golden_checkpoint).expect("read the golden checkpoint");
    assert_bytes_equal(&mine, &theirs, &format!("checkpoint.<S>: {GOLDEN_MOVED}"));

    let dumps = golden_dumps();
    assert_eq!(
        dumps.len(),
        fixture.boundaries.len() + 1,
        "one dump per boundary, genesis included, and none the ops did not produce"
    );
    assert_eq!(dumps.get(&0).map(String::as_str), Some(fixture.genesis_dump.as_str()));
    for boundary in &fixture.boundaries {
        assert_eq!(
            dumps.get(&boundary.seq).map(String::as_str),
            Some(boundary.dump.as_str()),
            "the dump at boundary {} is not the golden's",
            boundary.seq
        );
    }
}

/// (b) THE READER PIN — this build opens a copy of the golden directory and
/// answers its head, its live dump and every recorded boundary's `world_at`
/// dump, writes nothing to the files, and takes the golden checkpoint as its
/// base: H6's frozen-data-dir compatibility check, over the files as they
/// were committed.
#[test]
fn the_reader_pin_this_build_opens_the_golden_and_answers_every_boundary() {
    let tmp = tempdir().expect("tempdir");
    let case = tmp.path().join("golden");
    copy_dir(&golden_dir(), &case); // the regular files: the segment, the checkpoint
    let segment = seg_file(&case, 1);
    let checkpoint = checkpoint_in(&case);
    let (segment_before, checkpoint_before) =
        (fs::read(&segment).expect("segment"), fs::read(&checkpoint).expect("checkpoint"));
    let dumps = golden_dumps();
    let last = *dumps.keys().max().expect("the golden records boundaries");

    let engine = Engine::open(cfg_manual(&case))
        .unwrap_or_else(|e| panic!("this build does not open the golden: {e}"));
    assert_eq!(engine.kernel().current_seq(), Seq(last), "the recovered head");
    assert_eq!(
        engine.world_dump().as_str(),
        dumps[&last],
        "the recovered world is not the one the golden recorded at its head"
    );
    for (seq, dump) in &dumps {
        let world = engine
            .world_at(Seq(*seq))
            .unwrap_or_else(|e| panic!("boundary {seq} of the golden is unanswerable: {e}"));
        assert_eq!(
            engine.dump_of(&world).as_str(),
            dump,
            "history at boundary {seq} diverges from what the golden recorded"
        );
    }
    engine.check_hints().expect("the recovered hints equal a from-authoritative rebuild");
    drop(engine);
    assert_eq!(fs::read(&segment).expect("segment"), segment_before, "the open cut the segment");
    assert_eq!(fs::read(&checkpoint).expect("checkpoint"), checkpoint_before);

    // The checkpoint IS the base, not a bystander: with a byte flipped inside
    // the first transaction — far below the checkpoint's coordinate — the
    // open still succeeds at the same head with the same world, because the
    // run is embodied in the base and never replayed. Off genesis the same
    // damage halts, which is what tells the two apart.
    let probe = tmp.path().join("probe");
    copy_dir(&golden_dir(), &probe);
    flip_byte(&seg_file(&probe, 1), FRAME_HEADER_LEN + 1);
    let engine = Engine::open(cfg_manual(&probe))
        .unwrap_or_else(|e| panic!("the golden checkpoint did not stand in as the base: {e}"));
    assert_eq!(engine.kernel().current_seq(), Seq(last));
    assert_eq!(engine.world_dump().as_str(), dumps[&last]);
    assert!(
        engine.world_at(Seq(1)).is_err(),
        "below the base the damaged first transaction must halt a genesis replay"
    );
}

/// (c) THE STAMP GATE — the golden's files open with this build's own
/// format stamps, observed through the public surface (a fresh journal's and
/// a fresh checkpoint's first four bytes), and those are `SKJ4` and `SKC4`.
/// A stamp bump without a regenerated golden fails here by name, as does a
/// regenerated golden under a stamp this test does not spell.
#[test]
fn the_stamp_gate_the_golden_carries_this_builds_format_stamps() {
    let tmp = tempdir().expect("tempdir");
    let probe = tmp.path().join("probe");
    let (journal_stamp, checkpoint_stamp) = {
        let engine = Engine::open(cfg_manual(&probe)).expect("probe open");
        let prefix = {
            let snap = engine.kernel().snapshot();
            snap.world().m3().next_account_prefix(&node1()).expect("a delegable prefix")
        };
        engine
            .namespace()
            .delegate(BOOTSTRAP_PRINCIPAL, prefix.tumbler().clone(), USER)
            .expect("one commit, so the segment holds a frame");
        let at = engine.kernel().checkpoint().expect("one checkpoint");
        (stamp_of(&seg_file(&probe, 1)), stamp_of(&ckpt_file(&probe, at.0)))
    };

    let golden = golden_dir();
    let golden_journal_stamp = stamp_of(&golden.join("seg-1.wal"));
    let golden_checkpoint_stamp = stamp_of(&checkpoint_in(&golden));
    assert_eq!(
        golden_journal_stamp,
        journal_stamp,
        "the golden journal was written under `{}`; this build writes `{}` — a format bump \
         without a new golden. Regenerate with SKEP_GOLDEN_WRITE=1 and commit the files under \
         the new stamp",
        stamp_text(&golden_journal_stamp),
        stamp_text(&journal_stamp)
    );
    assert_eq!(
        golden_checkpoint_stamp,
        checkpoint_stamp,
        "the golden checkpoint was written under `{}`; this build writes `{}` — a format bump \
         without a new golden. Regenerate with SKEP_GOLDEN_WRITE=1 and commit the files under \
         the new stamp",
        stamp_text(&golden_checkpoint_stamp),
        stamp_text(&checkpoint_stamp)
    );
    // The spellings this lane pinned: a regenerated golden under a later
    // stamp must move these too, in the same commit as its stamp bump.
    assert_eq!(&golden_journal_stamp, b"SKJ4");
    assert_eq!(&golden_checkpoint_stamp, b"SKC4");
}

/// THE TWO HASHES — the golden's header commits to the bytes this build
/// writes. Its `body_hash` is SHA-256 of the body under it, and its
/// `chain_head` is the chain a replay from genesis, with no checkpoint to
/// read, computes at the checkpoint's own position, link by link over the
/// journal's records as framed. Both are taken over a number's written
/// form, so neither is the value the header carried while a tumbler was
/// written as a count of components and each component as a count of
/// digits; those two are spelled here. A header kept from then over a body
/// written now is a base refused by its hash.
#[test]
fn the_golden_header_commits_to_the_body_and_the_chain_as_this_build_writes_them() {
    const BODY_HASH_AS_COUNTED_DIGITS: &str = "dca86b0799fc19c19951b9c37cb5e7f099ad934c410042c7744858fcc61c4d86";
    const CHAIN_HEAD_AS_COUNTED_DIGITS: &str = "a670e9d60d229ab861cdfa2170fd8be16c2c592ee6aaa4eb21423f8364880ea0";
    // The `SKC4` header: the chain head at 24, the body's hash at 56, the
    // body from 88.
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let path = checkpoint_in(&golden_dir());
    let at: u64 = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("checkpoint."))
        .and_then(|seq| seq.parse().ok())
        .expect("the checkpoint is named for its position");
    let file = fs::read(&path).expect("the golden checkpoint");
    let (header, body) = file.split_at(88);
    let (chain_head, body_hash) = (hex(&header[24..56]), hex(&header[56..88]));
    assert_eq!(body_hash, hex(&Sha256::digest(body)), "the header's body hash is SHA-256 of the body under it");
    assert_ne!(body_hash, BODY_HASH_AS_COUNTED_DIGITS, "the body's hash is over each number's written form, and moves with it");

    // The chain at the checkpoint's position, from the journal alone.
    let tmp = tempdir().expect("tempdir");
    let case = tmp.path().join("journal");
    copy_dir(&golden_dir(), &case);
    fs::remove_file(checkpoint_in(&case)).expect("the copy's checkpoint, removed");
    let engine =
        Engine::open(cfg_manual(&case)).unwrap_or_else(|e| panic!("the golden's journal does not replay from genesis: {e}"));
    let chain = engine.kernel().chain_at(Seq(at)).expect("the chain at the checkpoint's position, replayed from genesis");
    assert_eq!(chain_head, hex(&chain), "the header's chain head is the chain the journal's records make at its position");
    assert_ne!(chain_head, CHAIN_HEAD_AS_COUNTED_DIGITS, "the chain hashes each record as framed, and moves with the records");
}

/// Option (i)'s claim, proved directly: two PROCESSES — this one and a
/// re-exec of this test binary, each with its own `RandomState`, its own
/// hasher instances, its own allocation order — write one history to one
/// checkpoint byte string, and one journal. The writer pin proves the same
/// across time (the golden was written by another process on another day);
/// this proves it without the golden in the loop.
#[test]
fn two_processes_write_one_history_to_one_checkpoint_byte_string() {
    if let Some(dir) = std::env::var_os("SKEP_GOLDEN_CHILD_DIR") {
        // The child half: the same ops, into the directory the parent named.
        build_golden_fixture(Path::new(&dir));
        return;
    }
    let tmp = tempdir().expect("tempdir");
    let mine = build_golden_fixture(&tmp.path().join("mine"));
    let theirs = tmp.path().join("theirs");
    let status = Command::new(std::env::current_exe().expect("test binary path"))
        .args([
            "golden::two_processes_write_one_history_to_one_checkpoint_byte_string",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("SKEP_GOLDEN_CHILD_DIR", &theirs)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .expect("spawn the second process");
    assert!(status.success(), "the second process failed to build the fixture: {status}");

    let (my_checkpoint, their_checkpoint) = (checkpoint_in(&mine.dir), checkpoint_in(&theirs));
    assert_eq!(my_checkpoint.file_name(), their_checkpoint.file_name());
    assert_bytes_equal(
        &fs::read(&my_checkpoint).expect("my checkpoint"),
        &fs::read(&their_checkpoint).expect("their checkpoint"),
        "checkpoint.<S> across two processes",
    );
    assert_bytes_equal(
        &fs::read(seg_file(&mine.dir, 1)).expect("my segment"),
        &fs::read(seg_file(&theirs, 1)).expect("their segment"),
        "seg-1.wal across two processes",
    );
}

// ───────────────────────────── the golden, measured ─────────────────────────────

thread_local! {
    // `const`-initialized, and a `Cell<u64>` needs no destructor, so each
    // slot is a plain thread-local with no lazy initializer and no
    // destructor to register: the allocator can touch it without reentering
    // itself.
    static REQUESTS: Cell<u64> = const { Cell::new(0) };
    static ASKED: Cell<u64> = const { Cell::new(0) };
}

/// `System`, counting what each thread asks of it: how many blocks, and
/// their bytes. It is the test binary's global allocator, installed here
/// because the golden's measure is the one cell of the binary that counts,
/// and `main.rs` holds module declarations alone.
struct CountingSystem;

/// Counts one block asked for.
///
/// Wrapping, so the count can never panic inside the allocator, which must
/// not unwind.
fn requested(bytes: usize) {
    REQUESTS.with(|requests| requests.set(requests.get().wrapping_add(1)));
    ASKED.with(|asked| asked.set(asked.get().wrapping_add(bytes as u64)));
}

// SAFETY: every method forwards its own arguments to `System` unchanged; the
// one addition, two thread-local cells written, neither allocates nor
// unwinds.
unsafe impl GlobalAlloc for CountingSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        requested(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        requested(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        requested(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING_SYSTEM: CountingSystem = CountingSystem;

/// Runs `f` and returns its value beside what it asked of the heap on this
/// thread: how many blocks, and their bytes.
fn asked<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let (requests, bytes) = (REQUESTS.with(Cell::get), ASKED.with(Cell::get));
    let value = f();
    (value, REQUESTS.with(Cell::get).wrapping_sub(requests), ASKED.with(Cell::get).wrapping_sub(bytes))
}

/// The codec a checkpoint's body and a journal's records are written under,
/// spelled as the kernel spells it.
fn codec() -> impl Options + Copy {
    bincode::DefaultOptions::new().with_fixint_encoding().with_little_endian().with_no_limit().reject_trailing_bytes()
}

/// What a record's frame wraps round the record's own bytes: the payload's
/// kind, the record's position, its transaction and its length.
const RECORD_WRAP: usize = 28;

/// The bytes of a checkpoint's header, ahead of its body.
const CHECKPOINT_HEADER: usize = 88;

/// How many times each timed figure is taken: `SKEP_MEASURE_REPEATS`, and
/// once where it is unset.
fn repeats() -> usize {
    std::env::var("SKEP_MEASURE_REPEATS").ok().and_then(|said| said.parse().ok()).filter(|&n| n >= 1).unwrap_or(1)
}

/// Runs `f` once unmeasured and then [`repeats`] times, and says the time
/// each took: every repeat, the median, the least and the most.
fn timed<T>(what: &str, mut f: impl FnMut() -> T) {
    drop(f());
    let mut times: Vec<Duration> = (0..repeats())
        .map(|_| {
            let start = Instant::now();
            let value = f();
            let took = start.elapsed();
            drop(value);
            took
        })
        .collect();
    let each: Vec<String> = times.iter().map(|took| format!("{took:?}")).collect();
    times.sort();
    eprintln!(
        "measure: {what}: median {:?} (min {:?}, max {:?}; {} taken after one unmeasured: {})",
        times[times.len() / 2],
        times[0],
        times[times.len() - 1],
        repeats(),
        each.join(" ")
    );
}

/// The golden as it is written and as it is read, measured.
///
/// Of the golden directory — or the one `SKEP_MEASURE_GOLDEN` names, a
/// golden another build wrote: its journal's bytes by frame header, commit
/// marker and record kind; its checkpoint's bytes by section; what one
/// decode of the checkpoint's body and one decode of every record read and
/// ask of the heap; and the time this build's open over it takes, from the
/// checkpoint and, the checkpoint left out, by replaying the journal from
/// genesis. Every figure but the times is a count; a time is a fact of the
/// machine it was taken on, printed and never judged. Where the directory
/// is another build's and this build does not read it, each decode and each
/// open says its refusal in place of a figure.
#[test]
#[ignore = "a measurement: bytes, counts and times printed, nothing judged"]
fn the_golden_is_measured() {
    let golden = std::env::var_os("SKEP_MEASURE_GOLDEN").map_or_else(golden_dir, PathBuf::from);
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"));
    // The journal, frame by frame.
    let segment = fs::read(golden.join("seg-1.wal")).expect("the golden segment");
    let (mut frames, mut markers, mut marker_bytes) = (0u64, 0u64, 0u64);
    let mut kinds: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
    let mut records: Vec<&[u8]> = Vec::new();
    let mut at = 0;
    while at < segment.len() {
        let payload = word(&segment[at + 4..]) as usize;
        let (from, to) = (at + FRAME_HEADER_LEN as usize, at + FRAME_HEADER_LEN as usize + payload);
        frames += 1;
        if word(&segment[from..]) == 0 {
            let record = &segment[from + RECORD_WRAP..to];
            let kind = kinds.entry(word(record)).or_insert((0, 0));
            *kind = (kind.0 + 1, kind.1 + payload as u64);
            records.push(record);
        } else {
            (markers, marker_bytes) = (markers + 1, marker_bytes + payload as u64);
        }
        at = to;
    }
    let by_kind: Vec<String> = kinds
        .iter()
        .map(|(kind, (count, bytes))| {
            let name = ["Namespace", "Content", "Arrangement", "Links", "ContentStretch"].get(*kind as usize).copied().unwrap_or("another");
            format!("{name} {count} records {bytes} B")
        })
        .collect();
    eprintln!(
        "measure: the golden journal is {} B: frame headers {} B, commit markers {marker_bytes} B over {markers} commits, {}",
        segment.len(),
        frames * FRAME_HEADER_LEN,
        by_kind.join(", ")
    );
    // The checkpoint, by section: the format word, then the world's slices.
    let file = fs::read(checkpoint_in(&golden)).expect("the golden checkpoint");
    let body = &file[CHECKPOINT_HEADER..];
    eprintln!("measure: the golden checkpoint is {} B, its body {} B", file.len(), body.len());
    match asked(|| codec().deserialize::<World>(body)) {
        (Ok(world), requests, bytes) => {
            let size = |section: bincode::Result<u64>| section.expect("a section's size");
            let (format, namespace, content, arrangement, links) = (
                std::mem::size_of::<u64>() as u64,
                size(codec().serialized_size(world.m3())),
                size(codec().serialized_size(world.content())),
                size(codec().serialized_size(world.m5())),
                size(codec().serialized_size(world.links())),
            );
            let identity = body.len() as u64 - format - namespace - content - arrangement - links;
            eprintln!(
                "measure: the body by section: format {format} B, namespace {namespace} B, content {content} B, arrangement {arrangement} B, \
                 links {links} B, identity {identity} B"
            );
            eprintln!("measure: a decode of the checkpoint body reads {} B in {requests} heap requests asking {bytes} B", body.len());
        }
        (Err(refused), _, _) => eprintln!("measure: this build does not decode the checkpoint body: {refused}"),
    }
    let read: u64 = records.iter().map(|record| record.len() as u64).sum();
    let (decoded, requests, bytes) = asked(|| records.iter().map(|record| codec().deserialize::<Record>(record)).collect::<Result<Vec<_>, _>>());
    match decoded {
        Ok(decoded) => {
            eprintln!("measure: a decode of every record reads {read} B over {} records in {requests} heap requests asking {bytes} B", decoded.len())
        }
        Err(refused) => eprintln!("measure: this build does not decode the journal's records: {refused}"),
    }
    // The open, from the checkpoint; and the replay, the checkpoint left out.
    let tmp = tempdir().expect("tempdir");
    let (whole, journal) = (tmp.path().join("whole"), tmp.path().join("journal"));
    copy_dir(&golden, &whole);
    fs::create_dir_all(&journal).expect("a directory for the journal alone");
    fs::copy(golden.join("seg-1.wal"), journal.join("seg-1.wal")).expect("the segment copies");
    for (what, dir) in [("an open of the golden from its checkpoint", &whole), ("a replay of the golden from genesis, no checkpoint read", &journal)] {
        match Engine::open(cfg_manual(dir)) {
            Ok(engine) => {
                let head = engine.kernel().current_seq();
                drop(engine);
                timed(what, || {
                    let engine = Engine::open(cfg_manual(dir)).expect("the golden opens again");
                    assert_eq!(engine.kernel().current_seq(), head);
                    engine
                });
            }
            Err(refused) => eprintln!("measure: {what}: this build refuses it: {refused}"),
        }
    }
}
