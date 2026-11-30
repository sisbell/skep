//! The identity slice's seat, held where the spec pins it: the fold hook
//! steps the slice at a credential deposit's commit and nothing else moves
//! it (AUTH-2.80, AUTH-2.66); a body that ends before the slice, or whose
//! bytes there do not decode, is refused naming the slice, whatever its
//! links hold, and never read as a world without its table; and over a
//! journal, M2's fallback chain steps back from such a base and replays the
//! true table (AUTH-2.84), reports what it skipped (AUTH-2.86), refuses the
//! read below a base that cannot stand in (AUTH-2.87) and the open with no
//! start point at all (AUTH-2.88).

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use skep_address::{Address, Nat};
use skep_arrangement::AsOf;
use skep_arrangement::{Caller, Deposit, VPos};
use skep_content::Val;
use skep_identity::{
    encode_enroll, Enrollment, Fingerprint, HasIdentity, IdentityState, PublicKey,
    ALG_MLDSA65_ED25519, MLDSA65_KEY_LEN,
};
use skep_kernel::{
    BurnedSeqPolicy, CheckpointPolicy, Durability, HistoryError, KernelConfig, OpenError, Reclaim,
    SaltSource, Seq, WorldState,
};
use skep_links::SlotArg;

use crate::testkit::{delegated_account, mem_engine, USER};
use crate::types::{t_claim, t_enroll, t_grant};
use crate::world::{FormatStamp, World};
use crate::{Engine, EngineError, Recovery};

/// A deterministic hybrid key: the tag-1 row's widths, both halves one byte.
fn key(seed: u8) -> PublicKey {
    PublicKey::from_halves(ALG_MLDSA65_ED25519, &[seed; MLDSA65_KEY_LEN], &[seed; 32])
        .expect("the tag-1 row's widths")
}

/// Deposit a credential record into `home` as `caller`: the record's atom
/// DECLARED under the kind's type at `ordinal` (PUB-2.63), then the
/// `make_link` naming it — the pair the fold folds at the link's commit.
fn deposit_record(
    engine: &Engine,
    caller: Caller,
    home: &Address,
    ordinal: u32,
    ty: &Address,
    to: &Address,
    record: String,
) {
    let (atom, _) = engine
        .vstream()
        .insert(
            caller,
            home,
            VPos::content(Nat::from(ordinal)),
            vec![Val::new(record.into_bytes())],
            Deposit::Declared(ty.clone()),
            AsOf::Typed(engine.kernel().current_seq()),
        )
        .expect("the record atom lands at the home's next position");
    engine
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            home,
            SlotArg::Addrs(vec![atom]),
            SlotArg::Addrs(vec![to.clone()]),
            SlotArg::Addrs(vec![ty.clone()]),
        )
        .expect("the record's link deposits into the published home");
}

/// A link of type `ty` from `from` to nothing, in `home`, as [`USER`].
fn link_to_nothing(engine: &Engine, home: &Address, from: &Address, ty: &Address) {
    let caller = Caller::Principal(USER);
    engine
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            home,
            SlotArg::Addrs(vec![from.clone()]),
            SlotArg::Addrs(vec![]),
            SlotArg::Addrs(vec![ty.clone()]),
        )
        .expect("a link into the owner's own published document");
}

/// The claim ceremony's shape over the engine's own drivers: an account
/// delegated from the bootstrap principal, its doc 1 (the first flagless
/// mint, published), a genesis enrolling `keys` into it, and the claim.
/// Answers the account and its doc 1.
fn claim_ceremony(engine: &Engine, keys: &[(PublicKey, bool)]) -> (Address, Address) {
    let caller = Caller::Principal(USER);
    let acct = delegated_account(engine, USER);
    let (doc1, _) =
        engine.namespace().create_new_document(USER, &acct, None).expect("the home mint");
    let entries: Vec<Enrollment> = keys
        .iter()
        .map(|(k, anchor)| Enrollment::new(k.clone(), *anchor, None).expect("no label"))
        .collect();
    deposit_record(engine, caller, &doc1, 1, t_enroll(), &acct, encode_enroll(&entries));
    link_to_nothing(engine, &doc1, &acct, t_claim());
    (acct, doc1)
}

/// The slice at the engine's head.
fn identity_of(engine: &Engine) -> IdentityState {
    engine.kernel().snapshot().world().identity().clone()
}

/// The fold hook steps the slice at each credential deposit's commit
/// (AUTH-2.80, AUTH-2.66): the genesis keys the account, the claim flips the
/// board, an own-space enrollment joins the set — and a deposit of no
/// credential kind, the grant's, takes the fast exit and moves nothing.
#[test]
fn a_credential_deposit_steps_the_slice_at_its_commit() {
    let engine = mem_engine();
    let (k1, k2) = (key(1), key(2));
    assert_eq!(identity_of(&engine), IdentityState::genesis(), "Σ₀ carries the genesis table");
    let (acct, doc1) = claim_ceremony(&engine, &[(k1.clone(), true)]);
    let after_claim = identity_of(&engine);
    assert!(after_claim.key_set(&acct).contains(&Fingerprint::of(&k1)), "the genesis keyed it");
    assert_eq!(after_claim.claimant(), Some(&acct), "the claim flipped the board");

    // A holder enrollment (AUTH-2.69) at the next position of doc 1.
    let record = encode_enroll(&[Enrollment::new(k2.clone(), false, None).expect("no label")]);
    deposit_record(&engine, Caller::Principal(USER), &doc1, 2, t_enroll(), &acct, record);
    let after_enroll = identity_of(&engine);
    let set = after_enroll.key_set(&acct);
    assert!(set.contains(&Fingerprint::of(&k1)) && set.contains(&Fingerprint::of(&k2)));

    // A grant-typed deposit is NotCredential at the hook's fast exit.
    link_to_nothing(&engine, &doc1, &doc1, t_grant());
    assert_eq!(identity_of(&engine), after_enroll, "no credential kind, no step");
}

/// The hook folds the AUDIT view, verdicts and all (AUTH-2.78): a credential
/// deposit the fold answers inert — homed in a DRAFT, `unpublished` — enters
/// the link slice and leaves the identity slice as it was, totally.
#[test]
fn an_inert_credential_deposit_enters_the_links_and_moves_the_slice_nowhere() {
    let engine = mem_engine();
    let caller = Caller::Principal(USER);
    let acct = delegated_account(&engine, USER);
    let (_home, _) =
        engine.namespace().create_new_document(USER, &acct, None).expect("the home mint");
    let (draft, _) =
        engine.namespace().create_new_document(USER, &acct, None).expect("a later mint, private");
    let record = encode_enroll(&[Enrollment::new(key(3), true, None).expect("no label")]);
    let (atom, _) = engine
        .vstream()
        .insert(
            caller,
            &draft,
            VPos::content(Nat::from(1u32)),
            vec![Val::new(record.into_bytes())],
            Deposit::Undeclared,
            AsOf::Typed(engine.kernel().current_seq()),
        )
        .expect("an ordinary insert into the owner's draft");
    engine
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            &draft,
            SlotArg::Addrs(vec![atom]),
            SlotArg::Addrs(vec![acct.clone()]),
            SlotArg::Addrs(vec![t_enroll().clone()]),
        )
        .expect("a link in the owner's own draft");
    assert_eq!(identity_of(&engine), IdentityState::genesis(), "an unpublished home folds inert");
}

/// A body cut where the identity slice begins: the stamp and the four store
/// slices, and nothing after them.
fn body_without_the_slice(world: &World) -> Vec<u8> {
    bincode::serialize(&(
        &FormatStamp,
        &world.namespace,
        &world.content,
        &world.arrangement,
        &world.links,
    ))
    .expect("the slices serialize")
}

/// What decoding `bytes` as a world was refused in: the refusal's words,
/// which must name the identity slice as the slices' door names one.
#[track_caller]
fn refused_at_the_slice(bytes: &[u8], what: &str) -> String {
    let refusal = match bincode::deserialize::<World>(bytes) {
        Ok(_) => panic!("{what}: the body decoded"),
        Err(refusal) => refusal.to_string(),
    };
    assert!(
        refusal.contains("its identity slice does not decode"),
        "{what}: the refusal does not name the identity slice: {refusal}"
    );
    refusal
}

/// The slice is the tail of a body, nothing ahead of it, and a body without
/// it does not decode: one that ENDS where the slice would begin, one cut
/// short inside it, and one holding a single zero byte in its place — what
/// an absent option is written as — are each refused naming the identity
/// slice, where a body that carries the slice decodes with it. No body
/// decodes to a world without its table.
#[test]
fn a_body_that_ends_before_the_slice_is_refused_naming_it() {
    let engine = mem_engine();
    claim_ceremony(&engine, &[(key(1), true)]);
    let world = engine.kernel().snapshot().world().clone();
    let current = bincode::serialize(&world).expect("a world serializes");
    let short = body_without_the_slice(&world);
    let slice = bincode::serialize(&world.identity).expect("the slice serializes");
    assert_eq!(
        current,
        [short.clone(), slice.clone()].concat(),
        "the slice is the body's tail, nothing ahead of it"
    );

    let full = bincode::deserialize::<World>(&current).expect("this build's own bytes decode");
    assert_eq!(full.identity, world.identity, "a carried slice decodes as itself");
    let ended = refused_at_the_slice(&short, "a body ending before the slice");
    assert!(
        ended.contains("a body in another layout of world format"),
        "refused in the slices' words: {ended}"
    );
    refused_at_the_slice(&current[..current.len() - 1], "a body cut one byte short of its end");
    refused_at_the_slice(
        &[short.as_slice(), &slice[..slice.len() / 2]].concat(),
        "a body cut half way into the slice",
    );
    refused_at_the_slice(
        &[short.as_slice(), &[0u8]].concat(),
        "a body holding one zero byte where the slice begins",
    );
    // The same over a world that never held a credential: the table there
    // is the genesis one, and a body without it is refused all the same.
    let bare = World::genesis();
    refused_at_the_slice(&body_without_the_slice(&bare), "a genesis body ending before the slice");
}

/// The rebuild carries the table as the body held it and answers no
/// refusal: over genesis, over a claimed board, and over a board whose links
/// hold a credential deposit the fold answered inert. The table is
/// authoritative — no order to rebuild it by — so the rebuild neither seeds
/// it nor judges it.
#[test]
fn the_rebuild_carries_the_table_and_answers_no_refusal() {
    let bare = World::genesis().rebuild_derived().expect("genesis rebuilds");
    assert_eq!(bare.identity, IdentityState::genesis());

    let engine = mem_engine();
    let (acct, _) = claim_ceremony(&engine, &[(key(1), true)]);
    let live = engine.kernel().snapshot().world().clone();
    let decoded: World =
        bincode::deserialize(&bincode::serialize(&live).expect("a world serializes"))
            .expect("its own bytes decode");
    let rebuilt = decoded.rebuild_derived().expect("a decoded world rebuilds");
    assert_eq!(rebuilt.identity, live.identity, "carried, not derived");
    assert_eq!(rebuilt.identity.claimant(), Some(&acct));

    // A claim alone, folded inert (a keyless claimant): a credential deposit
    // in the links, and the genesis table carried over it.
    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    let (doc1, _) =
        engine.namespace().create_new_document(USER, &acct, None).expect("the home mint");
    link_to_nothing(&engine, &doc1, &acct, t_claim());
    let live = engine.kernel().snapshot().world().clone();
    assert_eq!(live.identity, IdentityState::genesis(), "keyless, the claim folded inert");
    let rebuilt =
        live.clone().rebuild_derived().expect("a world over an inert credential deposit rebuilds");
    assert_eq!(rebuilt.identity, IdentityState::genesis());
}

// ── over a journal ────────────────────────────────────────────────────────

const TEST_SEED: u64 = 0x1D;

fn fsync_cfg(dir: &Path, retain: usize) -> KernelConfig {
    KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.to_path_buf(),
            retain_checkpoints: retain,
            reclaim: Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(TEST_SEED),
    }
}

fn open_at(dir: &Path, retain: usize) -> Result<Engine, EngineError> {
    Engine::open(fsync_cfg(dir, retain))
}

/// M2's `SKC4` header: `[magic 4][seq u64 LE][crc32c(body) u32 LE]
/// [body_len u64 LE][chain_head 32][body_hash 32]`, then the body.
const HEADER_LEN: usize = 88;

/// `checkpoint.<seq>` in `dir`, which must exist.
fn checkpoint_in(dir: &Path, seq: u64) -> PathBuf {
    let path = dir.join(format!("checkpoint.{seq}"));
    assert!(path.exists(), "no checkpoint at {seq} in {}", dir.display());
    path
}

/// Rewrite `checkpoint.<seq>`'s body under a VALID header — the seq and the
/// chain head kept, the length, checksum and hash recomputed — so the DECODE
/// and the seed, not the header's checks, are what judge the body.
fn rewrite_checkpoint_body(dir: &Path, seq: u64, body: &[u8]) {
    let path = checkpoint_in(dir, seq);
    let old = fs::read(&path).expect("read the checkpoint");
    let mut header = old[..HEADER_LEN].to_vec();
    header[12..16].copy_from_slice(&crc32c::crc32c(body).to_le_bytes());
    header[16..24].copy_from_slice(&(body.len() as u64).to_le_bytes());
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    header[56..88].copy_from_slice(&body_hash);
    fs::write(&path, [header.as_slice(), body].concat()).expect("rewrite the checkpoint");
}

/// What stands where a checkpoint's identity slice stood.
#[derive(Clone, Copy, Debug)]
enum InItsPlace {
    /// Nothing: the body ends where the slice would begin.
    Nothing,
    /// One zero byte: what an absent option is written as.
    AZeroByte,
    /// A count of 2^60 entries and nothing after it.
    ACountItDoesNotCarry,
    /// The slice less its last byte.
    AllButItsLastByte,
}

/// Replace the identity slice of `checkpoint.<seq>`'s body, which must end
/// with `slice`'s bytes, by `left`.
fn strip_the_slice(dir: &Path, seq: u64, slice: &IdentityState, left: InItsPlace) {
    let path = checkpoint_in(dir, seq);
    let body = fs::read(&path).expect("read the checkpoint")[HEADER_LEN..].to_vec();
    let suffix = bincode::serialize(slice).expect("the slice serializes");
    assert!(body.ends_with(&suffix), "the body ends with the carried slice");
    let mut stripped = body[..body.len() - suffix.len()].to_vec();
    match left {
        InItsPlace::Nothing => {}
        InItsPlace::AZeroByte => stripped.push(0),
        InItsPlace::ACountItDoesNotCarry => stripped.extend_from_slice(&(1u64 << 60).to_le_bytes()),
        InItsPlace::AllButItsLastByte => stripped.extend_from_slice(&suffix[..suffix.len() - 1]),
    }
    rewrite_checkpoint_body(dir, seq, &stripped);
}

/// Every shape [`strip_the_slice`] leaves.
const EVERY_SHAPE: [InItsPlace; 4] = [
    InItsPlace::Nothing,
    InItsPlace::AZeroByte,
    InItsPlace::ACountItDoesNotCarry,
    InItsPlace::AllButItsLastByte,
];

/// Bulk content into a private draft of `acct`, enough to rotate the journal
/// at `dir`: four values of 300 KiB, then one small write, which is the first
/// transaction of the second segment.
fn rotate_the_journal(engine: &Engine, dir: &Path, acct: &Address) {
    let caller = Caller::Principal(USER);
    let (draft, _) =
        engine.namespace().create_new_document(USER, acct, None).expect("a later mint, private");
    for ordinal in 1..=5u32 {
        let value = if ordinal == 5 { vec![b'.'] } else { vec![b'z'; 300 * 1024] };
        engine
            .vstream()
            .insert(
                caller,
                &draft,
                VPos::content(Nat::from(ordinal)),
                vec![Val::new(value)],
                Deposit::Undeclared,
                AsOf::Typed(engine.kernel().current_seq()),
            )
            .expect("a bulk insert into the owner's draft");
    }
    let segments = fs::read_dir(dir)
        .expect("list the journal directory")
        .filter(|entry| {
            let name = entry.as_ref().expect("entry").file_name().to_string_lossy().into_owned();
            name.starts_with("seg-") && name.ends_with(".wal")
        })
        .count();
    assert!(segments >= 2, "the fixture must rotate the segment, found {segments}");
}

/// AUTH-2.84, AUTH-2.86: a checkpoint whose identity slice does not read —
/// the body ending before it, a zero byte in its place, a count its bytes do
/// not carry, the slice cut short — over a claimed board is NOT a start
/// point: the open steps back to genesis, replays, and the table is the live
/// fold's, at the head and at the checkpoint's own position alike
/// (`world_at` runs the same chain) — and the open REPORTS the checkpoint it
/// skipped, its refusal naming the identity slice, and the start point it
/// resolved from.
#[test]
fn the_load_steps_back_from_a_checkpoint_whose_identity_slice_does_not_read_and_replays_the_true_table(
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let (acct, live, at) = {
        let engine = open_at(dir.path(), 2).expect("genesis open");
        let (acct, doc1) = claim_ceremony(&engine, &[(key(1), true)]);
        let record = encode_enroll(&[Enrollment::new(key(2), false, None).expect("no label")]);
        deposit_record(&engine, Caller::Principal(USER), &doc1, 2, t_enroll(), &acct, record);
        let at = engine.kernel().checkpoint().expect("checkpoint").0;
        assert_eq!(
            engine.recovery(),
            Some(&Recovery {
                start_point: Seq(0),
                skipped: vec![],
                replayed: 0,
                tail_cut: 0,
                tail_cut_intact: 0,
                tail_cut_from: None,
                tail_cut_kept: vec![],
                tail_cut_claimed: None,
                began: true,
                runs_passed_over: 0,
                first_run_passed_over: None,
            })
        );
        (acct, identity_of(&engine), at)
    };
    let as_written = fs::read(checkpoint_in(dir.path(), at)).expect("the carried checkpoint");
    for left in EVERY_SHAPE {
        fs::write(checkpoint_in(dir.path(), at), &as_written).expect("restore the checkpoint");
        strip_the_slice(dir.path(), at, &live, left);
        let engine = open_at(dir.path(), 2).expect("the open steps back to genesis");
        let recovery = engine.recovery().expect("journaled");
        assert_eq!(recovery.start_point, Seq(0), "{left:?}: genesis stood in");
        assert_eq!(recovery.skipped.len(), 1, "{left:?}: {recovery:?}");
        assert_eq!(recovery.skipped[0].seq, Seq(at), "{left:?}: the checkpoint was skipped");
        assert!(
            recovery.skipped[0].why.contains("its identity slice does not decode"),
            "{left:?}: {}",
            recovery.skipped[0].why
        );
        assert_eq!(identity_of(&engine), live, "{left:?}: the replayed table is the live fold's");
        let at_the_checkpoint = engine.world_at(Seq(at)).expect("the history read runs the same chain");
        assert_eq!(at_the_checkpoint.identity(), &live);
        assert_eq!(
            at_the_checkpoint.identity().key_set(&acct).enrolled().count(),
            2,
            "{left:?}: both keys, the genesis's and the holder's, as the live fold held them"
        );
    }
}

/// The same base over a board that never deposited a credential is passed
/// over all the same: its links holding no credential is no licence to read
/// the body as a world with an empty table. The open steps back to genesis
/// and replays, the table the genesis one because the journal says so, and
/// the open reports the checkpoint it skipped by the identity slice's name.
#[test]
fn a_checkpoint_whose_identity_slice_does_not_read_is_passed_over_where_no_credential_was_deposited(
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let (at, head) = {
        let engine = open_at(dir.path(), 2).expect("genesis open");
        let acct = delegated_account(&engine, USER);
        let (home, _) =
            engine.namespace().create_new_document(USER, &acct, None).expect("the home mint");
        // Prose declared under a member type: an atom of no record, and no
        // link over it — the link slice holds no credential deposit.
        engine
            .vstream()
            .insert(
                Caller::Principal(USER),
                &home,
                VPos::content(Nat::from(1u32)),
                vec![Val::new(b"x".to_vec())],
                Deposit::Declared(t_enroll().clone()),
                AsOf::Typed(engine.kernel().current_seq()),
            )
            .expect("prose declared under a member type lands");
        let at = engine.kernel().checkpoint().expect("checkpoint").0;
        (at, bincode::serialize(engine.kernel().snapshot().world()).expect("a world serializes"))
    };
    let as_written = fs::read(checkpoint_in(dir.path(), at)).expect("the carried checkpoint");
    for left in EVERY_SHAPE {
        fs::write(checkpoint_in(dir.path(), at), &as_written).expect("restore the checkpoint");
        strip_the_slice(dir.path(), at, &IdentityState::genesis(), left);
        let engine = open_at(dir.path(), 2).expect("the open steps back to genesis");
        let recovery = engine.recovery().expect("journaled");
        assert_eq!(
            (recovery.start_point, recovery.skipped.len()),
            (Seq(0), 1),
            "{left:?}: the base is passed over: {recovery:?}"
        );
        assert_eq!(recovery.skipped[0].seq, Seq(at));
        assert!(
            recovery.skipped[0].why.contains("its identity slice does not decode"),
            "{left:?}: {}",
            recovery.skipped[0].why
        );
        assert!(recovery.replayed > 0, "{left:?}: the journal was replayed from genesis");
        assert_eq!(identity_of(&engine), IdentityState::genesis());
        assert!(
            bincode::serialize(engine.kernel().snapshot().world()).expect("a world serializes")
                == head,
            "{left:?}: the replayed world is the one the board was closed at"
        );
    }
    // The checkpoint as written is a start point: what refused the four
    // above was their identity slice.
    fs::write(checkpoint_in(dir.path(), at), &as_written).expect("restore the checkpoint");
    let engine = open_at(dir.path(), 2).expect("the board opens off its checkpoint");
    assert_eq!(
        engine.recovery(),
        Some(&Recovery {
            start_point: Seq(at),
            skipped: vec![],
            replayed: 0,
            tail_cut: 0,
            tail_cut_intact: 0,
            tail_cut_from: None,
            tail_cut_kept: vec![],
            tail_cut_claimed: None,
            began: false,
            runs_passed_over: 0,
            first_run_passed_over: None,
        })
    );
}

/// AUTH-2.88: a HEAD with no start point — its one retained checkpoint
/// holding no identity slice that reads, the journal below it reclaimed —
/// refuses to open, on a board with a credential deposit and on one without
/// alike: the refusal names the slice and ends on M2's one remedy, no
/// migration.
#[test]
fn a_head_with_no_start_point_refuses_to_open_naming_the_remedy() {
    for claimed in [true, false] {
        for left in EVERY_SHAPE {
            let dir = tempfile::tempdir().expect("tempdir");
            let (live, at) = {
                let engine = open_at(dir.path(), 1).expect("genesis open");
                let acct = if claimed {
                    claim_ceremony(&engine, &[(key(1), true)]).0
                } else {
                    let acct = delegated_account(&engine, USER);
                    engine
                        .namespace()
                        .create_new_document(USER, &acct, None)
                        .expect("the home mint");
                    acct
                };
                rotate_the_journal(&engine, dir.path(), &acct);
                let at = engine.kernel().checkpoint().expect("checkpoint, reclaiming below").0;
                assert!(
                    engine.world_at(Seq(0)).is_err(),
                    "the fixture must have reclaimed genesis"
                );
                (identity_of(&engine), at)
            };
            strip_the_slice(dir.path(), at, &live, left);
            let refused = open_at(dir.path(), 1).expect_err("no start point: the open refuses");
            let said = refused.to_string();
            let EngineError::Open(OpenError::BadCheckpoint { cause: Some(cause) }) = refused else {
                panic!("claimed {claimed}, {left:?}: expected BadCheckpoint with the decode's cause, got {refused:?}");
            };
            assert!(
                cause.to_string().contains("its identity slice does not decode"),
                "claimed {claimed}, {left:?}: {cause}"
            );
            assert!(
                said.contains("there is no migration path")
                    && said.contains("delete the data directory and start over"),
                "claimed {claimed}, {left:?}: the refusal ends on the one remedy: {said}"
            );
        }
    }
}

/// AUTH-2.87: where the only retained checkpoint at or below `N` ends
/// before its identity slice and the journal below it is reclaimed, the
/// history read at `N` is REFUSED whole — `Reclaimed`, the floor named, the
/// cause the decode's, naming the slice — while the head, which has a start
/// point above, serves; and a boundary below the floor refuses as it always
/// did.
#[test]
fn a_history_read_below_a_base_that_cannot_stand_in_is_reclaimed_with_its_cause() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (live, older, newer) = {
        let engine = open_at(dir.path(), 2).expect("genesis open");
        let (acct, doc1) = claim_ceremony(&engine, &[(key(1), true)]);
        // The rotation BEFORE the older checkpoint, so the segment below it is
        // wholly below and the checkpoint reclaims it.
        rotate_the_journal(&engine, dir.path(), &acct);
        let older = engine.kernel().checkpoint().expect("the older checkpoint").0;
        assert!(engine.world_at(Seq(0)).is_err(), "genesis reclaimed below the older base");
        let record = encode_enroll(&[Enrollment::new(key(2), false, None).expect("no label")]);
        deposit_record(&engine, Caller::Principal(USER), &doc1, 2, t_enroll(), &acct, record);
        let newer = engine.kernel().checkpoint().expect("the newer checkpoint").0;
        (identity_of(&engine), older, newer)
    };
    let before_the_holder = {
        let engine = open_at(dir.path(), 2).expect("reopen");
        engine.world_at(Seq(older)).expect("the older base, still carried").identity().clone()
    };
    assert_ne!(before_the_holder, live, "the holder's key joined after the older base");
    strip_the_slice(dir.path(), older, &before_the_holder, InItsPlace::Nothing);
    let engine = open_at(dir.path(), 2).expect("the head has a start point: the newer base");
    assert_eq!(engine.recovery().expect("journaled").skipped, vec![], "the newer base stood in");
    assert_eq!(identity_of(&engine), live);
    assert_eq!(engine.world_at(Seq(newer)).expect("at the newer base").identity(), &live);
    match engine.world_at(Seq(older)) {
        Err(HistoryError::Reclaimed { floor, cause: Some(cause) }) => {
            assert_eq!(floor, Some(Seq(older)), "the floor is the oldest retained checkpoint");
            assert!(cause.to_string().contains("its identity slice does not decode"), "{cause}");
        }
        other => panic!("expected Reclaimed with the slice's cause, got {other:?}"),
    }
    match engine.world_at(Seq(older - 1)) {
        Err(HistoryError::Reclaimed { floor, cause: None }) => assert_eq!(floor, Some(Seq(older))),
        other => panic!("expected Reclaimed with nothing tried, got {other:?}"),
    }
}
