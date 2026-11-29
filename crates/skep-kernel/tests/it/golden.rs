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
//! - M5's slice leads with the origins its runs name — a run start's
//!   components but its ordinal, each origin once, in the order the fold
//!   first placed a run of each — and writes a run that fits two machine
//!   words as its origin's place among them, its first ordinal and its
//!   width, in a leaf of the node table and among the provenance relation's
//!   appended spans alike, where it wrote each run and each span as its
//!   whole addresses: the checkpoint's body moves; the segment — the
//!   records carry whole runs — the fixture's ops and every dump — which
//!   renders each run and each span whole — do not.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::fixture::{cfg_manual, node1, Fixture, GOLDEN_OPS, GOLDEN_SALT_SEED, USER};
use crate::mutilate::{ckpt_file, copy_dir, flip_byte, seg_file};
use skep_engine::Engine;
use skep_kernel::Seq;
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
