//! THE OPERATOR's TOOLS over a board directory (`media.md` §Recovery, "THE
//! OPERATOR CAN LIST THE HOLES", "AND IS RESTORED BY THE OPERATOR's OWN
//! PULL", "NEITHER OPENS THE STORE AS skepd DOES"; the register M-I5 (d),
//! M-I5 (e), M-I6 (d), M-I6 (f); DOCTRINE D9; the ruling mt-1): the
//! INVENTORY over a stopped board — the holes by kind of fault, each
//! account's base and pending bytes, the bytes no account's scope holds and
//! the venue total, the standing and
//! expired uploads, the halt marks and a foreign designation directory —
//! writing nothing under `blobs/` and refused beside a serving daemon at
//! the kernel's lock; and the PULL — a file a committed cell names restored
//! by the PUT's order, no lease, no record, no journal entry; a file no
//! cell names refused; beside a serving daemon, held to the inventory's
//! hash, the daemon's fetch serving the restored file at its next read —
//! and the two subcommands of the one binary the operator already has.
//! And what the engine's open DOES to the copy, said: the torn tail it cut,
//! in bytes, as `journal.tail_cut`; and a copy the open cannot write
//! refused by name, never as a journal that would not open. And what is
//! refused before that open, with nothing written: a copy made by hard links,
//! and one whose `blobs/` is itself a link.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use serde_json::Value;
use skepd::tools::{self, HoleCheck, ToolError};

use crate::common;
use crate::media::{seed_pre_fence_draft, unknown_schema_value};
use crate::open::wait_for_the_lock;
use common::*;

/// Every file under `root` with its length and its modification time — what
/// the inventory must leave exactly as it found it under `blobs/`, and a
/// start refused at the blocked-prefix list under the whole data directory
/// (`open.rs`).
pub(crate) fn tree(root: &Path) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, (u64, SystemTime)>) {
        for entry in fs::read_dir(dir).expect("a directory") {
            let entry = entry.expect("an entry");
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                let meta = fs::metadata(&path).expect("metadata");
                out.insert(path, (meta.len(), meta.modified().expect("mtime")));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

/// The holes of an inventory as `(hash, fault)`, in hash order.
fn holes_of(v: &Value) -> Vec<(String, String)> {
    v["holes"]
        .as_array()
        .expect("holes")
        .iter()
        .map(|h| (h["hash"].as_str().expect("hash").to_string(), h["fault"].as_str().expect("fault").to_string()))
        .collect()
}

/// The accounts of an inventory as `principal → (account, base, pending)`.
fn accounts_of(v: &Value) -> BTreeMap<u64, (Option<String>, u64, u64)> {
    v["accounts"]
        .as_array()
        .expect("accounts")
        .iter()
        .map(|a| {
            (
                a["principal"].as_u64().expect("principal"),
                (a["account"].as_str().map(str::to_string), a["base"].as_u64().expect("base"), a["pending"].as_u64().expect("pending")),
            )
        })
        .collect()
}

/// M-I5 (d), M-I6 (d), (f), D9 — THE INVENTORY over a stopped board: a
/// file absent at its hex, one present at another length and one present
/// and re-hashing to other bytes are the three holes, each with the cells
/// naming it; each account's base is the index's number and its pending
/// bytes its live leases on hashes none of its cells names plus its
/// standing uploads' bytes; a live lease another build wrote, its key
/// spelling no principal of this build, is UNATTRIBUTED — in no account's
/// scope — and the venue total is their sum with the unattributed bytes, the
/// gate's own figure under the gate's own pending rule; the standing and the
/// expired uploads by count; a foreign designation directory named; the
/// re-hash skipped by `--no-rehash` leaves the hash hole unfound; every
/// file under `blobs/` and every journal segment is left byte for byte and
/// mtime for mtime as found — the inventory records no read and writes
/// nothing there; a stray `checkpoint.tmp` a crash left is removed by the
/// engine's open, as every open removes one, and reported by its size as
/// `journal.stray_checkpoint_removed`, an open that found none reporting
/// `null`; a halt mark the walk finds is listed; and beside a serving
/// daemon the inventory is refused at the kernel's lock.
#[test]
fn the_inventory_lists_the_holes_the_accounts_and_the_venue_total_and_writes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let a_bytes = seeded_bytes(3_000, 1);
    let b_bytes = seeded_bytes(4_000, 2);
    let c_bytes = seeded_bytes(5_000, 3);
    let d_bytes = seeded_bytes(6_000, 4);
    let stranger_principal;
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        let owner = open_session(port, CLAIMANT_PRINCIPAL);
        for bytes in [&a_bytes, &b_bytes, &c_bytes] {
            put_whole(port, &owner, bytes);
        }
        assert_eq!(insert_cell(port, &owner, &owner_draft(port, &owner), &a_bytes, 3_000), "ok");
        assert_eq!(insert_cell(port, &owner, &owner_draft(port, &owner), &b_bytes, 4_000), "ok");
        let stranger = seat_stranger(port, 971);
        stranger_principal = 971;
        put_whole(port, &stranger.session, &d_bytes);
        assert_eq!(insert_cell(port, &stranger.session, &create_doc(port, &stranger.session, &stranger.account), &d_bytes, 6_000), "ok");
        // A standing upload of the owner's with five bytes received, and
        // one expired by the wall clock.
        let (st, _, _) = blob_create(port, Some(&owner), 10, b"hello");
        assert_eq!(st, 200);
        sd.daemon().install_media_limits(None, None, Some(300), None, None).expect("installs");
        let (st, _, _) = blob_create(port, Some(&owner), 10, b"xyz");
        assert_eq!(st, 200);
        std::thread::sleep(std::time::Duration::from_millis(500));
        // Beside the serving daemon: refused at the kernel's lock.
        assert!(
            matches!(tools::inventory(dir.path(), HoleCheck::Rehash), Err(ToolError::JournalHeld(_))),
            "held by the daemon"
        );
        sd.shutdown();
    }
    let blobs = dir.path().join("blobs");
    let blake3_dir = blobs.join("blake3");
    // The damage: `b` absent, `a` short, `d` other bytes of the same length.
    fs::remove_file(blake3_dir.join(blob_hex(&b_bytes))).unwrap();
    fs::write(blake3_dir.join(blob_hex(&a_bytes)), &a_bytes[..2_999]).unwrap();
    fs::write(blake3_dir.join(blob_hex(&d_bytes)), seeded_bytes(6_000, 44)).unwrap();
    fs::create_dir(blobs.join("sha256-tree")).unwrap();
    // A lease another build wrote, its key spelling no principal of this
    // build: in no account's scope, and in the venue's total as the gate
    // counts it.
    let leases = blobs.join("leases.log");
    let mut log = fs::read_to_string(&leases).unwrap();
    log.push_str(&format!(
        "{{\"designation\":\"blake3\",\"expires\":{},\"hex\":\"{}\",\"key\":\"another-build\",\"size\":1000}}\n",
        u64::MAX,
        "ab".repeat(32)
    ));
    fs::write(&leases, log).unwrap();
    let before = tree(&blobs);
    // The journal's segments, byte for byte: the engine's open re-cuts the
    // active segment at its own end, which moves its mtime and no byte.
    let segments = |dir: &Path| -> BTreeMap<PathBuf, Vec<u8>> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "wal"))
            .map(|p| (p.clone(), fs::read(&p).unwrap()))
            .collect()
    };
    let segments_before = segments(dir.path());
    // A checkpoint a crash left half-written under the kernel's fixed temp
    // name: the engine's open removes it, as every open does, and says so.
    let stray = dir.path().join("checkpoint.tmp");
    fs::write(&stray, [0u8; 37]).unwrap();

    let v = tools::inventory(dir.path(), HoleCheck::Rehash).expect("the inventory");
    assert_eq!(tree(&blobs), before, "nothing under blobs/ written: every file's bytes and mtime as found");
    assert_eq!(segments(dir.path()), segments_before, "a cleanly closed journal's bytes are read and left as found");
    assert!(!stray.exists(), "the open removed the stray checkpoint");
    assert_eq!(v["journal"]["stray_checkpoint_removed"].as_u64(), Some(37), "{v}");
    assert_eq!(v["journal"]["tail_cut"].as_u64(), Some(0), "a clean close: nothing cut: {v}");

    let mut expected_holes = vec![(blob_hex(&a_bytes), "length".to_string()), (blob_hex(&b_bytes), "absent".to_string()), (blob_hex(&d_bytes), "hash".to_string())];
    expected_holes.sort();
    assert_eq!(holes_of(&v), expected_holes, "{v}");
    for hole in v["holes"].as_array().unwrap() {
        assert_eq!(hole["designation"].as_str(), Some("blake3"));
        assert_eq!(hole["cells"].as_array().map(Vec::len), Some(1), "one cell names each: {hole}");
    }
    let accounts = accounts_of(&v);
    assert_eq!(
        accounts.get(&CLAIMANT_PRINCIPAL),
        Some(&(Some(CLAIMANT_ACCOUNT.to_string()), 7_000, 5_005)),
        "the owner: the base a + b, the pending c's lease and the standing upload's five bytes: {v}"
    );
    assert_eq!(accounts.get(&stranger_principal).map(|(_, base, pending)| (*base, *pending)), Some((6_000, 0)), "{v}");
    assert_eq!(
        v["venue_total"].as_u64(),
        Some(7_000 + 5_005 + 6_000 + 1_000),
        "every own scope and the unattributed bytes: the gate's figure"
    );
    assert_eq!(v["unattributed"].as_u64(), Some(1_000), "{v}");
    assert_eq!(v["standing_uploads"].as_u64(), Some(1));
    assert_eq!(v["expired_uploads"].as_u64(), Some(1));
    assert_eq!(v["foreign_designations"], serde_json::json!(["sha256-tree"]));
    assert_eq!(v["halts"], serde_json::json!([]));
    assert_eq!(v["references"].as_u64(), Some(3));
    assert_eq!(v["cells"].as_u64(), Some(3));
    assert_eq!(v["rehashed"].as_bool(), Some(true));
    assert_eq!(v["orphan_partials"].as_u64(), Some(0));
    assert!(v["journal"]["log_position"].as_u64().is_some_and(|p| p > 0), "{v}");

    // Without the re-hash the hash hole is not found, and the cost is one
    // read per file fewer.
    let quick = tools::inventory(dir.path(), HoleCheck::LengthOnly).expect("the inventory");
    let without_rehash: Vec<(String, String)> = expected_holes.iter().filter(|(_, fault)| fault != "hash").cloned().collect();
    assert_eq!(holes_of(&quick), without_rehash, "{quick}");
    assert_eq!(quick["rehashed"].as_bool(), Some(false));
    assert!(quick["journal"]["stray_checkpoint_removed"].is_null(), "an open that found none: {quick}");
    assert_eq!(tree(&blobs), before);

    // A halt mark, planted as another build's writing: listed.
    seed_pre_fence_draft(dir.path(), CLAIMANT_PRINCIPAL, CLAIMANT_ACCOUNT, unknown_schema_value().as_bytes());
    let v = tools::inventory(dir.path(), HoleCheck::LengthOnly).expect("the inventory");
    let halts = v["halts"].as_array().expect("halts");
    assert_eq!(halts.len(), 1, "{v}");
    assert_eq!(halts[0]["fault"].as_str(), Some("unknown_cell_schema"));
    assert_eq!(halts[0]["kind"].as_str(), Some("1.1.0.1.0.1.0.3.89"));
    assert_eq!(v["references"].as_u64(), Some(3), "a halt mark is no reference");
}

/// M-I5 (d), M-I2 (e) — THE PULL: a file a committed cell names, lost from
/// `blobs/`, is restored by the pull — beside a SERVING daemon when held
/// to the inventory's hash, the journal left unopened, the daemon's fetch
/// serving the restored file at its next read, neither log of the store's
/// touched — and refused beside it where no hash is given, at the kernel's
/// lock; a file whose bytes are not the hash's is refused and leaves no
/// temp file; over the stopped board the journal is read, a file no cell
/// names is refused as a deposit the pull never makes, the named file is
/// restored, and a pull over a present file is a REPLACE of the same bytes.
#[test]
fn the_pull_restores_a_file_a_cell_names_and_deposits_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let scratch = tempfile::tempdir().expect("tempdir");
    let bytes = seeded_bytes(20_000, 7);
    let hex = blob_hex(&bytes);
    let source = scratch.path().join("the picture");
    fs::write(&source, &bytes).unwrap();
    let unnamed = scratch.path().join("another file");
    fs::write(&unnamed, b"bytes no cell names").unwrap();
    let blake3_dir = dir.path().join("blobs").join("blake3");
    let logs = |dir: &Path| -> Vec<(u64, SystemTime)> {
        ["uploads.log", "leases.log"]
            .iter()
            .map(|name| {
                let meta = fs::metadata(dir.join("blobs").join(name)).expect("the log");
                (meta.len(), meta.modified().expect("mtime"))
            })
            .collect()
    };
    let draft;
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        let owner = open_session(port, CLAIMANT_PRINCIPAL);
        put_whole(port, &owner, &bytes);
        draft = owner_draft(port, &owner);
        assert_eq!(insert_cell(port, &owner, &draft, &bytes, bytes.len() as u64), "ok");
        let i = format!("{draft}.0.1.1");
        let (st, _, body) = fetch(port, Some(&owner), &i);
        assert_eq!((st, body.len()), (200, bytes.len()), "served before the hole");
        // THE HOLE.
        fs::remove_file(blake3_dir.join(&hex)).unwrap();
        let (st, _, body) = fetch(port, Some(&owner), &i);
        assert_eq!((st, json(&body)["error"].as_str()), (404, Some("blob_missing")));
        // Beside the serving daemon: no hash, the journal held.
        assert!(matches!(tools::pull(dir.path(), &source, None), Err(ToolError::JournalHeld(_))));
        let before = logs(dir.path());
        // A wrong hash: refused, no temp file left.
        let other = blob_hex(b"other bytes");
        assert!(matches!(tools::pull(dir.path(), &source, Some(&other)), Err(ToolError::Install(e)) if e.kind() == std::io::ErrorKind::InvalidData));
        assert!(!fs::read_dir(&blake3_dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".upload-")), "no temp file left");
        assert!(!blake3_dir.join(&hex).exists());
        // Held to the inventory's hash: installed beside the daemon.
        let pulled = tools::pull(dir.path(), &source, Some(&hex)).expect("the pull");
        assert_eq!((pulled.hex.as_str(), pulled.size), (hex.as_str(), bytes.len() as u64));
        assert_eq!(pulled.path, blake3_dir.join(&hex));
        assert_eq!(fs::read(&pulled.path).unwrap(), bytes, "the file whole at the name");
        assert_eq!(logs(dir.path()), before, "no lease and no record written");
        let (st, _, body) = fetch(port, Some(&owner), &i);
        assert_eq!((st, body == bytes), (200, true), "the daemon's fetch serves the restored file at its next read");
        assert!(!fs::read_dir(&blake3_dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".upload-")));
        sd.shutdown();
    }
    // Over the stopped board: the journal read, the index consulted.
    assert!(matches!(tools::pull(dir.path(), &unnamed, None), Err(ToolError::Unnamed { .. })), "a file no cell names is refused");
    assert!(!blake3_dir.join(blob_hex(b"bytes no cell names")).exists(), "and nothing is installed");
    fs::remove_file(blake3_dir.join(&hex)).unwrap();
    let pulled = tools::pull(dir.path(), &source, None).expect("the pull over the stopped board");
    assert_eq!(pulled.hex, hex);
    assert_eq!(fs::read(blake3_dir.join(&hex)).unwrap(), bytes);
    let again = tools::pull(dir.path(), &source, None).expect("a pull over a present file replaces it");
    assert_eq!(again.size, bytes.len() as u64);
    assert_eq!(fs::read(blake3_dir.join(&hex)).unwrap(), bytes);
    // The restored file serves on the next open too.
    let sd = spawn(dir.path());
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let (st, _, body) = fetch(port, Some(&owner), &format!("{draft}.0.1.1"));
    assert_eq!((st, body == bytes), (200, true));
    sd.shutdown();
}

/// A copy made unwritable by a claim, made WRITABLE AGAIN when dropped —
/// on the claim's return and on its unwind alike, and before the temp
/// directory holding it is removed — so no red leaves a directory under
/// the temp root that its cleanup cannot take.
#[cfg(unix)]
struct WritableAgain(PathBuf);

#[cfg(unix)]
impl WritableAgain {
    /// Every directory under `root` (the root first) `mode_dir`, every file
    /// `mode_file`.
    fn set(root: &Path, mode_dir: u32, mode_file: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root, fs::Permissions::from_mode(mode_dir)).expect("chmod the copy");
        for entry in fs::read_dir(root).expect("read the copy") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                Self::set(&path, mode_dir, mode_file);
            } else {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode_file))
                    .expect("chmod a file");
            }
        }
    }
}

#[cfg(unix)]
impl Drop for WritableAgain {
    fn drop(&mut self) {
        Self::set(&self.0, 0o700, 0o600);
    }
}

/// `journal.tail_cut` — THE BYTES THE OPEN CUT (`operations.md` §3.5 step
/// 2; the kernel's `Recovery::tail_cut`): over a board closed cleanly the
/// inventory reports `0` — the last committed marker ended the journal, the
/// segment left at its length; over a copy whose active segment carries
/// bytes past that marker — a copy taken mid-write, here the segment with
/// garbage appended that spells no frame — the open cuts them and the
/// inventory reports their count, the segment back at its clean length,
/// the stray's report `null` beside it (two facts, two members); over a
/// copy whose last transaction is CLIPPED mid-marker — the crash's shape,
/// as the hazard suite clips one — the count is the bytes the open took
/// off the file, more than none; and the open after the cut reports `0`
/// again. A COUNT and never `null`: every journaled open runs the cut.
#[test]
fn the_inventory_counts_the_bytes_the_open_cut_off_a_torn_tail_and_zero_after_a_clean_close() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bytes = seeded_bytes(1_000, 5);
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        let owner = open_session(port, CLAIMANT_PRINCIPAL);
        put_whole(port, &owner, &bytes);
        assert_eq!(insert_cell(port, &owner, &owner_draft(port, &owner), &bytes, 1_000), "ok");
        sd.shutdown();
    }
    wait_for_the_lock(dir.path());
    let segment = active_segment(dir.path());
    let len_of = |segment: &Path| fs::metadata(segment).expect("the segment").len();
    let clean_len = len_of(&segment);

    // A CLEAN CLOSE: nothing above the last marker, nothing cut, the count 0.
    let v = tools::inventory(dir.path(), HoleCheck::LengthOnly).expect("the inventory");
    println!("the journal object after a clean close ({clean_len} bytes): {}", v["journal"]);
    assert_eq!(
        v["journal"]["tail_cut"].as_u64(),
        Some(0),
        "FINDING (§3.5 step 2): a clean close: {v}"
    );
    assert_eq!(len_of(&segment), clean_len, "nothing cut off a clean close");

    // GARBAGE PAST THE LAST MARKER — a copy taken mid-write: bytes that
    // spell no frame, no sync word among them, so the scan reads one run to
    // the end of the file above the committed head: the tail, cut whole.
    const GARBAGE: u64 = 777;
    let mut f = fs::OpenOptions::new().append(true).open(&segment).expect("open the segment");
    f.write_all(&vec![0xA5u8; GARBAGE as usize]).expect("append the garbage");
    drop(f);
    assert_eq!(len_of(&segment), clean_len + GARBAGE);
    let v = tools::inventory(dir.path(), HoleCheck::LengthOnly).expect("the inventory");
    println!(
        "the journal object under {GARBAGE} bytes of garbage past the last marker: {}",
        v["journal"]
    );
    assert_eq!(
        v["journal"]["tail_cut"].as_u64(),
        Some(GARBAGE),
        "FINDING (§3.5 step 2): the cut's count is the bytes past the last marker: {v}"
    );
    assert_eq!(len_of(&segment), clean_len, "the open cut the segment back to its last marker");
    assert!(v["journal"]["stray_checkpoint_removed"].is_null(), "no stray stood: {v}");

    // A CLIPPED LAST TRANSACTION — the crash's shape: the final commit
    // marker four bytes short, so the whole last transaction is un-acked
    // and the cut runs from the marker before it.
    let f = fs::OpenOptions::new().write(true).open(&segment).expect("open the segment");
    f.set_len(clean_len - 4).expect("clip the final marker");
    drop(f);
    let v = tools::inventory(dir.path(), HoleCheck::LengthOnly).expect("the inventory");
    let after = len_of(&segment);
    println!(
        "the journal object under a clipped last transaction ({} bytes torn to {after}): {}",
        clean_len - 4,
        v["journal"]
    );
    let cut =
        v["journal"]["tail_cut"].as_u64().unwrap_or_else(|| panic!("a count, never null: {v}"));
    assert_eq!(
        cut,
        clean_len - 4 - after,
        "the count is the bytes the open took off the file: {v}"
    );
    assert!(
        cut > 0,
        "a clipped transaction is cut whole: {cut} bytes, {after} left of {clean_len}"
    );

    // AND THE OPEN AFTER THE CUT: a clean close's answer.
    let v = tools::inventory(dir.path(), HoleCheck::LengthOnly).expect("the inventory");
    assert_eq!(v["journal"]["tail_cut"].as_u64(), Some(0), "{v}");
    assert_eq!(len_of(&segment), after);
}

/// THE READ-ONLY COPY (`operations.md` §3.5 step 2, RULED): the inventory's
/// open writes the kernel's lock and may cut a torn tail, so a copy the open
/// cannot write is refused BY NAME — `the copy at {dir} is read-only: the
/// inventory's open writes the kernel's lock and may cut a torn tail; run
/// it over a writable copy` — and never as "the journal could not be
/// opened": a copy made without its lock file in a directory without its
/// write bit (the lock's creation refused), and a copy with every write bit
/// removed, as `chmod -R a-w` leaves one (the lock's open refused); the
/// binary's subcommand exits 1 with that one line on stderr, as every tool
/// refusal exits. What this machine cannot produce — a read-only mount's
/// `EROFS` — takes the same arm by kind. Every mode is restored before the
/// claim returns, pass or fail, and before the temp directory is removed.
#[cfg(unix)]
#[test]
fn the_inventory_refuses_a_copy_it_cannot_write_by_name() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let board = dir.path().join("board");
    {
        let sd = spawn(&board);
        sd.shutdown();
    }
    let ruled = |copy: &Path| {
        format!(
            "the copy at {} is read-only: the inventory's open writes the kernel's lock and may \
             cut a torn tail; run it over a writable copy",
            copy.display()
        )
    };
    let refused = |copy: &Path| {
        let err = tools::inventory(copy, HoleCheck::LengthOnly).expect_err("refused");
        assert!(
            matches!(&err, ToolError::ReadOnlyCopy(d) if d == copy),
            "the read-only arm: {err}"
        );
        assert_eq!(err.to_string(), ruled(copy), "FINDING (§3.5 step 2): the ruled words");
    };

    // (1) THE LOCK's CREATION REFUSED: a copy taken without `kernel.lock`,
    // its directory without the write bit.
    let without_lock = dir.path().join("copy-without-lock");
    copy_board(&board, &without_lock);
    fs::remove_file(without_lock.join("kernel.lock")).expect("the copy's lock file");
    let _writable_again = WritableAgain(without_lock.clone());
    fs::set_permissions(&without_lock, fs::Permissions::from_mode(0o500))
        .expect("chmod a-w the directory");
    refused(&without_lock);
    assert!(!without_lock.join("kernel.lock").exists(), "nothing written to the copy");

    // (2) EVERY WRITE BIT REMOVED — `chmod -R a-w`: the lock stands and its
    // open for writing is refused.
    let read_only = dir.path().join("copy-read-only");
    copy_board(&board, &read_only);
    let _writable_again = WritableAgain(read_only.clone());
    WritableAgain::set(&read_only, 0o500, 0o400);
    refused(&read_only);

    // (3) THE BINARY over the same copy: exit 1, the one line on stderr, as
    // every tool refusal exits.
    let out = Command::new(env!("CARGO_BIN_EXE_skepd"))
        .args(["inventory", "--data-dir"])
        .arg(&read_only)
        .output()
        .expect("run the inventory");
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "no object: {}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("skepd inventory: {}\n", ruled(&read_only)),
        "the one line, the ruled words"
    );

    // A WRITABLE COPY of the same board answers, so the refusal was the
    // mode's and nothing else's.
    let writable = dir.path().join("copy-writable");
    copy_board(&board, &writable);
    let v = tools::inventory(&writable, HoleCheck::LengthOnly).expect("a writable copy answers");
    assert_eq!(v["journal"]["tail_cut"].as_u64(), Some(0), "{v}");
}

/// THE TWO SUBCOMMANDS of the one binary (mt-1): `skepd inventory
/// --data-dir <dir>` prints the inventory's one object on stdout and exits
/// 0; `skepd pull --data-dir <dir> --hash <hex> <file>` prints one line and
/// exits 0, and a pull of a file no cell names, the journal read, exits 1
/// with one line on stderr; neither binds a port.
#[test]
fn the_binary_runs_the_inventory_and_the_pull_as_subcommands() {
    let dir = tempfile::tempdir().expect("tempdir");
    let scratch = tempfile::tempdir().expect("tempdir");
    let bytes = seeded_bytes(2_000, 9);
    let hex = blob_hex(&bytes);
    let source = scratch.path().join("picture");
    fs::write(&source, &bytes).unwrap();
    {
        let sd = spawn(dir.path());
        let port = sd.port();
        let owner = open_session(port, CLAIMANT_PRINCIPAL);
        put_whole(port, &owner, &bytes);
        assert_eq!(insert_cell(port, &owner, &owner_draft(port, &owner), &bytes, 2_000), "ok");
        sd.shutdown();
    }
    wait_for_the_lock(dir.path());
    let blake3_dir = dir.path().join("blobs").join("blake3");
    fs::remove_file(blake3_dir.join(&hex)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_skepd"))
        .args(["inventory", "--data-dir"])
        .arg(dir.path())
        .output()
        .expect("run the inventory");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("one JSON object on stdout");
    assert_eq!(holes_of(&v), vec![(hex.clone(), "absent".to_string())]);
    assert_eq!(v["venue_total"].as_u64(), Some(2_000));
    let out = Command::new(env!("CARGO_BIN_EXE_skepd"))
        .args(["pull", "--data-dir"])
        .arg(dir.path())
        .args(["--hash", &hex])
        .arg(&source)
        .output()
        .expect("run the pull");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let line = String::from_utf8_lossy(&out.stdout);
    assert!(line.starts_with(&format!("pulled {hex} (2000 bytes) into ")), "{line}");
    assert_eq!(fs::read(blake3_dir.join(&hex)).unwrap(), bytes);
    let unnamed = scratch.path().join("unnamed");
    fs::write(&unnamed, b"no cell names these").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_skepd"))
        .args(["pull", "--data-dir"])
        .arg(dir.path())
        .arg(&unnamed)
        .output()
        .expect("run the pull");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.lines().count() == 1 && err.contains("no committed reference cell names"), "{err}");
    let out = Command::new(env!("CARGO_BIN_EXE_skepd"))
        .args(["inventory", "--data-dir"])
        .arg(scratch.path())
        .output()
        .expect("run the inventory");
    assert_eq!(out.status.code(), Some(1), "no board: refused");
    assert!(String::from_utf8_lossy(&out.stderr).contains("no board at"));
}

// ── the board's test, the inventory's members and a damaged copy ─────────

/// THE BOARD CHECK IS THE KERNEL's OWN, AND AN UNREADABLE DIRECTORY IS NO
/// "NO BOARD" (#503, #504): a directory whose only journal file is named
/// `seg-01.wal` — which the kernel would not read back — is refused as no
/// board, as an empty one is, and nothing is created beside it; a directory
/// the process cannot read is refused as the read's own failure, naming the
/// directory by its name and the act — the kernel's account, which carries
/// no path (PATTERNS SP-13) — never as a directory with no board in it. The
/// binary's inventory exits 1 with each line.
#[cfg(unix)]
#[test]
fn the_board_check_reads_only_the_kernels_spelling_and_an_unreadable_directory_is_io() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let aliased = dir.path().join("aliased");
    fs::create_dir(&aliased).unwrap();
    fs::write(aliased.join("seg-01.wal"), b"").unwrap();
    let err = tools::inventory(&aliased, HoleCheck::LengthOnly).expect_err("no board");
    assert!(matches!(&err, ToolError::NoBoard(d) if d == &aliased), "{err}");
    assert_eq!(
        fs::read_dir(&aliased).unwrap().count(),
        1,
        "nothing created beside the file the kernel would not read"
    );
    assert!(!tools::board_stands(&aliased).unwrap(), "the kernel's own spelling");
    let absent = tools::board_stands(&dir.path().join("absent"));
    assert!(matches!(&absent, Err(e) if e.kind() == std::io::ErrorKind::NotFound), "{absent:?}");

    let board = dir.path().join("board");
    {
        let sd = spawn(&board);
        sd.shutdown();
    }
    assert!(tools::board_stands(&board).unwrap());
    let _readable_again = WritableAgain(board.clone());
    fs::set_permissions(&board, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    match tools::inventory(&board, HoleCheck::LengthOnly) {
        Err(ToolError::Io(e)) => {
            assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
            assert!(
                e.to_string().starts_with("the journal directory: list: "),
                "the directory and the act: {e}"
            );
            assert!(!e.to_string().contains(&board.display().to_string()), "no path: {e}");
        }
        other => panic!("FINDING (#504): an unreadable directory answered {other:?}"),
    }
    let out = Command::new(env!("CARGO_BIN_EXE_skepd"))
        .args(["inventory", "--data-dir"])
        .arg(&board)
        .output()
        .expect("run the inventory");
    assert_eq!(out.status.code(), Some(1));
    let line = String::from_utf8_lossy(&out.stderr);
    assert!(
        line.starts_with("skepd inventory: the journal directory: list: ")
            && !line.contains("no board at"),
        "the read's own failure, never no board: {line}"
    );
}

/// THE JOURNAL OBJECT's MEMBERS AND THE BLOB LOGS (#490; `operations.md`
/// §3.5 step 2): over a copy closed cleanly, with kept files planted beside
/// the journal and under `blobs/`, the inventory renders the four members
/// the open knew and did not report — `tail_cut_intact`, `tail_cut_claimed`,
/// `tail_cut_from`, `runs_passed_over` — the files this open kept
/// (`tail_cut_kept`, none: the tools accept no cut) and every kept file
/// standing (`kept_files`), and the blob store's two logs as read; over a
/// copy with garbage past the last marker `tail_cut_from` names the segment
/// and the byte; and over a copy whose lease log is damaged the log's cut
/// reads as damage, the copy's log untouched — the inspection cuts and keeps
/// nothing.
#[test]
fn the_inventory_renders_the_tails_members_the_kept_files_and_the_blob_logs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = dir.path().join("board");
    let bytes = seeded_bytes(500, 3);
    {
        let sd = spawn(&board);
        let port = sd.port();
        let owner = open_session(port, CLAIMANT_PRINCIPAL);
        put_whole(port, &owner, &bytes);
        sd.shutdown();
    }
    let copy = dir.path().join("copy");
    copy_board(&board, &copy);
    fs::write(copy.join("seg-1.wal.cut-99"), b"a kept tail").unwrap();
    fs::write(copy.join("blobs").join("leases.log.cut-0"), b"a kept line\n").unwrap();
    fs::create_dir(copy.join("not-a-file.cut-1")).unwrap();
    let v = tools::inventory(&copy, HoleCheck::LengthOnly).expect("the inventory");
    let journal = &v["journal"];
    assert_eq!(journal["tail_cut"].as_u64(), Some(0), "{journal}");
    assert_eq!(journal["tail_cut_intact"].as_u64(), Some(0), "{journal}");
    assert!(journal["tail_cut_claimed"].is_null(), "{journal}");
    assert!(journal["tail_cut_from"].is_null(), "{journal}");
    assert_eq!(journal["runs_passed_over"].as_u64(), Some(0), "{journal}");
    assert_eq!(journal["tail_cut_kept"], serde_json::json!([]), "{journal}");
    assert_eq!(
        journal["kept_files"],
        serde_json::json!(["blobs/leases.log.cut-0", "seg-1.wal.cut-99"]),
        "every kept file standing, regular files alone, sorted: {journal}"
    );
    let logs = v["blob_logs"].as_array().expect("the two logs");
    assert_eq!(
        logs.iter().map(|l| l["name"].as_str().unwrap_or_default()).collect::<Vec<_>>(),
        ["blobs/uploads.log", "blobs/leases.log"]
    );
    for log in logs {
        assert!(log["cut"].is_null() && !log["absent"].as_bool().unwrap_or(true), "{log}");
    }
    assert_eq!(logs[1]["lines"].as_u64(), Some(1), "the one lease: {}", logs[1]);

    // GARBAGE PAST THE LAST MARKER: the cut names where it began.
    let segment = active_segment(&copy);
    let name = segment.file_name().and_then(|n| n.to_str()).expect("the name").to_string();
    let clean_len = fs::metadata(&segment).unwrap().len();
    let mut f = fs::OpenOptions::new().append(true).open(&segment).unwrap();
    f.write_all(&[0xA5u8; 300]).unwrap();
    drop(f);
    let v = tools::inventory(&copy, HoleCheck::LengthOnly).expect("the inventory");
    assert_eq!(v["journal"]["tail_cut"].as_u64(), Some(300));
    assert_eq!(
        v["journal"]["tail_cut_from"],
        serde_json::json!({"byte": clean_len, "segment": name}),
        "{}",
        v["journal"]
    );
    assert_eq!(v["journal"]["tail_cut_intact"].as_u64(), Some(0));

    // A DAMAGED LEASE LOG in the copy: read as damage, cut nowhere.
    let log = copy.join("blobs").join("leases.log");
    let mut damaged = fs::read(&log).unwrap();
    damaged[0] = b'x';
    fs::write(&log, &damaged).unwrap();
    let v = tools::inventory(&copy, HoleCheck::LengthOnly).expect("the inventory");
    let leases = &v["blob_logs"][1];
    assert_eq!(
        leases["cut"],
        serde_json::json!({"at": 0, "damage": true, "len": damaged.len(), "lines_after": 0}),
        "{leases}"
    );
    assert_eq!(fs::read(&log).unwrap(), damaged, "the inspection cuts nothing");
    assert!(!copy.join("blobs").join("leases.log.cut-0.1").exists(), "and keeps nothing");
}

/// A DAMAGED COPY IS REFUSED (`operations.md` §3.5 step 2; the runbook's
/// Back up, step 2): a copy whose last acknowledged transaction's record
/// rotted — its marker intact, committing nothing — is refused by the
/// kernel's own refusal, the damaged tail named with the position it claims
/// and the two acts, the copy as found and nothing kept: the tools accept
/// no cut. The binary's subcommand exits 1 with that line.
#[test]
fn a_copy_whose_tail_is_damage_is_refused_and_left_as_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = dir.path().join("board");
    {
        // The claim's commits are the journal: the last transaction's record
        // is what rots below.
        let sd = spawn(&board);
        sd.shutdown();
    }
    let copy = dir.path().join("copy");
    copy_board(&board, &copy);
    let segment = active_segment(&copy);
    // The last frame is the last marker; the one before it a record of the
    // last transaction: one payload byte flipped rots the record. The tail
    // begins at that transaction's first record, the frame after the marker
    // before it (a payload's tag `1` is a marker's).
    let data = fs::read(&segment).unwrap();
    let mut starts = Vec::new();
    let mut pos = 0usize;
    while pos + 12 <= data.len() {
        starts.push(pos);
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 12 + len;
    }
    let tag = |start: usize| u32::from_le_bytes(data[start + 12..start + 16].try_into().unwrap());
    let previous_marker = starts[..starts.len() - 1].iter().rposition(|&start| tag(start) == 1);
    let record = previous_marker.map_or(0, |i| starts[i + 1]);
    let last_record = starts[starts.len() - 2];
    let mut rotted = data.clone();
    rotted[last_record + 12 + 1] ^= 0xFF;
    fs::write(&segment, &rotted).unwrap();
    let before = tree(&copy);
    let err = tools::inventory(&copy, HoleCheck::LengthOnly).expect_err("refused");
    let ToolError::Journal(engine) = &err else { panic!("the kernel's own refusal: {err}") };
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(engine);
    let mut damaged = None;
    while let Some(e) = source {
        if let Some(d) = e.downcast_ref::<skepd::DamagedTail>() {
            damaged = Some(d.clone());
        }
        source = e.source();
    }
    let damaged = damaged.expect("the typed cause in the chain");
    assert_eq!((damaged.byte, damaged.intact), (record as u64, 1), "{damaged:?}");
    assert!(
        matches!(damaged.tell, skepd::DamagedTailTell::MarkerCommitsNothing { .. }),
        "{damaged:?}"
    );
    let line = err.to_string();
    assert!(
        line.starts_with("the journal could not be opened: engine open: durable committed data \
                          cannot be read; position ")
            && line.contains("damaged journal tail: ")
            && line.contains("Two acts: restore "),
        "{line}"
    );
    assert_eq!(fs::read(&segment).unwrap(), rotted, "the copy as found");
    assert_eq!(tree(&copy), before, "nothing written, nothing kept");
    let out = Command::new(env!("CARGO_BIN_EXE_skepd"))
        .args(["inventory", "--data-dir"])
        .arg(&copy)
        .output()
        .expect("run the inventory");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("damaged journal tail: "));
}

// ── a store the inventory refuses before it opens the journal ────────────

/// Every file under `root` by its length and its bytes' hash, a link by where
/// it leads: what a copy, or the board beside it, must be found with again.
#[cfg(unix)]
fn contents(root: &Path) -> BTreeMap<PathBuf, (usize, String)> {
    let mut out = BTreeMap::new();
    let mut under = vec![root.to_path_buf()];
    while let Some(dir) = under.pop() {
        for entry in fs::read_dir(&dir).expect("a directory") {
            let entry = entry.expect("an entry");
            let (path, kind) = (entry.path(), entry.file_type().expect("a file type"));
            if kind.is_dir() {
                under.push(path);
            } else if kind.is_symlink() {
                let leads_to = fs::read_link(&path).expect("the link").display().to_string();
                out.insert(path, (0, leads_to));
            } else {
                let bytes = fs::read(&path).expect("a file");
                out.insert(path, (bytes.len(), blob_hex(&bytes)));
            }
        }
    }
    out
}

/// A stopped board at `dir` holding one picture a cell names.
#[cfg(unix)]
fn stopped_board_with_a_picture(dir: &Path) {
    let bytes = seeded_bytes(2_000, 9);
    let sd = spawn(dir);
    let port = sd.port();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    put_whole(port, &owner, &bytes);
    assert_eq!(insert_cell(port, &owner, &owner_draft(port, &owner), &bytes, 2_000), "ok");
    sd.shutdown();
    wait_for_the_lock(dir);
}

/// The binary's inventory over `dir`: its exit code and its stderr.
#[cfg(unix)]
fn binary_inventory(dir: &Path) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_skepd")).args(["inventory", "--data-dir"]).arg(dir).output().expect("run the inventory");
    assert!(out.stdout.is_empty(), "no object: {}", String::from_utf8_lossy(&out.stdout));
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// THE INVENTORY WRITES NOTHING TO A COPY IT REFUSES (PATTERNS SP-8): a copy
/// of a stopped board made by hard links, every file a second name of the
/// board's own but the kernel's lock, which is left out. Past the journal's
/// last marker stand bytes that spell no frame, and beside it a half-written
/// `checkpoint.tmp`: both are what the engine's open cuts and removes, and the
/// journal's file is the board's own. The blob store's logs have a second
/// link, so the copy is refused by the store's refusal, and it is made before
/// the journal's open: the copy and the board hold what they held, byte for
/// byte, and no lock file is made. The binary exits 1 with the same line.
#[cfg(unix)]
#[test]
fn a_copy_made_by_hard_links_is_refused_with_nothing_written_to_it_or_to_the_board() {
    fn link_board(src: &Path, dst: &Path) {
        fs::create_dir(dst).expect("the copy's directory");
        for entry in fs::read_dir(src).expect("read the board") {
            let entry = entry.expect("an entry");
            let to = dst.join(entry.file_name());
            if entry.file_type().expect("a file type").is_dir() {
                link_board(&entry.path(), &to);
            } else if entry.file_name() != "kernel.lock" {
                fs::hard_link(entry.path(), &to).expect("a second name");
            }
        }
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let (board, copy) = (dir.path().join("board"), dir.path().join("copy"));
    stopped_board_with_a_picture(&board);
    let mut segment = fs::OpenOptions::new().append(true).open(active_segment(&board)).expect("open the segment");
    segment.write_all(&[0xA5u8; 777]).expect("append the garbage");
    drop(segment);
    fs::write(board.join("checkpoint.tmp"), b"half a checkpoint").expect("the stray");
    link_board(&board, &copy);
    let (board_before, copy_before) = (contents(&board), contents(&copy));
    for check in [HoleCheck::Rehash, HoleCheck::LengthOnly] {
        let refused = tools::inventory(&copy, check).map(|v| v["journal"].clone());
        assert_eq!(contents(&copy), copy_before, "the copy was written to: {refused:?}");
        assert_eq!(contents(&board), board_before, "the board was written to through the copy: {refused:?}");
        assert!(!copy.join("kernel.lock").exists(), "a lock file was made in the copy");
        let line = refused.expect_err("a store with second links").to_string();
        assert!(line.starts_with("blobs/ holds ") && line.contains(" links"), "{line}");
        let (code, said) = binary_inventory(&copy);
        assert_eq!((code, said.trim_end()), (Some(1), format!("skepd inventory: {line}").as_str()));
        assert_eq!((contents(&copy), contents(&board)), (copy_before.clone(), board_before.clone()), "the binary wrote");
    }
}

/// A COPY WHOSE STORE IS ITSELF A LINK IS REFUSED BY NAME: the copy's `blobs/`
/// leads to the board's own, whose files are whole, so read through the link
/// the copy would prove clean and hold no picture. It is refused under both
/// checks, `blobs/` named, before anything is written to it, and so is one
/// whose link leads nowhere, which reads as a copy with no store. The binary
/// exits 1 with the same line. The copy with the directory in the link's place
/// proves clean.
#[cfg(unix)]
#[test]
fn a_copy_whose_store_is_itself_a_link_is_refused_by_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let board = dir.path().join("board");
    stopped_board_with_a_picture(&board);
    for (name, leads_to) in [("linked", board.join("blobs")), ("nowhere", dir.path().join("gone"))] {
        let copy = dir.path().join(name);
        copy_board(&board, &copy);
        fs::remove_file(copy.join("kernel.lock")).expect("the copy's lock file");
        fs::remove_dir_all(copy.join("blobs")).expect("the copy's store");
        std::os::unix::fs::symlink(&leads_to, copy.join("blobs")).expect("the link");
        let (board_before, copy_before) = (contents(&board), contents(&copy));
        for check in [HoleCheck::Rehash, HoleCheck::LengthOnly] {
            let line = tools::inventory(&copy, check).map(|v| holes_of(&v)).expect_err("a store that is a link").to_string();
            assert!(line.starts_with("blobs/ at ") && line.contains(" is itself a link, which the inventory does not follow"), "{name}: {line}");
            assert_eq!(binary_inventory(&copy), (Some(1), format!("skepd inventory: {line}\n")), "{name}");
        }
        assert_eq!((contents(&copy), contents(&board)), (copy_before, board_before), "{name}: written to");
        fs::remove_file(copy.join("blobs")).expect("the link");
        copy_board(&board.join("blobs"), &copy.join("blobs"));
        let v = tools::inventory(&copy, HoleCheck::Rehash).expect("the copy with a store of its own");
        assert_eq!(holes_of(&v), Vec::new(), "{name}: clean");
    }
}
