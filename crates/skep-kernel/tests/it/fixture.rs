//! The engine fixture the hazard, golden and chain suites share: the mixed-op
//! fixture — the hazard suite's eleven ops, extended to the golden's twenty
//! — with its capture-and-compare oracle, the seeded salt every fixture
//! kernel runs under, the address and configuration constructors, and
//! wedge-bounded opens.
//!
//! The oracle discipline: while the journal is healthy, capture every
//! committed boundary's `Seq`, the journal byte length once that commit was
//! durable, and the `WorldDump` of the root acknowledged there, with bounded
//! replay at that boundary held to it, all through the PUBLIC engine surface.
//! A suite judges a damaged copy against those captures; an open that hangs
//! is a finding, and the timed opens here panic on one with the context they
//! were handed. Where the fixture landed checkpoints, every boundary at or
//! above the oldest base the kernel holds is read twice before the engine
//! drops — standing on the held root, and from the directory once the roots
//! are released through the kernel's `test-hooks` door — each read held to
//! the oracle and its hints to a rebuild's.
//!
//! Plumbing, not a suite: it declares no tests, and `hazard`, `golden` and
//! `chain` each use a subset of it — which is what the `dead_code` allow on
//! its `mod` line in `main.rs` covers.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::mutilate::seg_file;
use skep_address::{validate, Address, Nat, Span, Tumbler};
use skep_arrangement::AsOf;
use skep_arrangement::{
    Base, Caller, Change, Deposit, Edit, InsertError, Ispan, Placed, Shot, ShotIspan, ShotStretch,
    VPos, VSpec,
};
use skep_content::Val;
use skep_engine::dump::WorldDump;
use skep_engine::{Engine, EngineError, World};
use skep_kernel::{
    BurnedSeqPolicy, CheckpointPolicy, Durability, KernelConfig, Reclaim, SaltSource, Seq,
    TxnError,
};
use skep_links::SlotArg;
use skep_namespace::{HasM3, PrincipalId, BOOTSTRAP_PRINCIPAL};

pub const USER: PrincipalId = PrincipalId(7);

/// [`USER`] as the stores' ω-gated caller — the owner of everything the
/// fixture creates.
pub const OWNER: Caller = Caller::Principal(USER);

/// The second principal of the mixed fixture: the CROSS-OWNER forker of
/// [`USER`]'s draft. A draft is versionless to its own owner (PUB-2.9), and
/// another principal's version of it — a private copy in the forker's
/// account — is the fork the version-chain model admits (PUB-2.18), so the
/// fixture's version record comes from here.
pub const FORKER: PrincipalId = PrincipalId(8);

// ── address/value constructors (the engine test fixtures' shapes) ──

pub fn t(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("test tumblers are nonempty")
}

pub fn a(comps: &[u32]) -> Address {
    validate(t(comps)).unwrap_or_else(|_| panic!("test addresses are T4-valid"))
}

pub fn n(x: u32) -> Nat {
    Nat::from(x)
}

/// The genesis bootstrap node `[1]`.
pub fn node1() -> Address {
    a(&[1])
}

pub fn vp(subspace: u32, ordinal: u32) -> VPos {
    VPos { subspace: n(subspace), ordinal: n(ordinal) }
}

/// An ordinal-level depth-2 V-span `[subspace, ord] w [0, width]`.
pub fn vspan(subspace: u32, ord: u32, width: u32) -> Span {
    Span::new(t(&[subspace, ord]), t(&[0, width]))
        .unwrap_or_else(|_| panic!("well-formed test span"))
}

/// A content V-spec over `doc`'s content subspace.
pub fn vspec(doc: &Address, ord: u32, width: u32) -> VSpec {
    VSpec { source: doc.clone(), span: vspan(1, ord, width) }
}

// ── kernel configurations ──

/// THE SEEDED SALT SOURCE every kernel fixture in this suite is built under
/// (`SKJ4`): the golden's ops, the hazard fixtures, every reopen and every
/// bounded open. Under it a transaction's salt is `SHA-256(seed ‖ txn)` —
/// deterministic, so the golden's bytes are reproducible from the ops on any
/// machine on any day (the writer pin), and two processes write one segment
/// — where the OS source a daemon uses would salt every run differently. The
/// seed spells the stamp it was chosen for.
pub const GOLDEN_SALT_SEED: u64 = 0x534B_4A34; // "SKJ4"

pub fn cfg(dir: &Path, checkpoint: CheckpointPolicy, retain: usize) -> KernelConfig {
    KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.to_path_buf(),
            retain_checkpoints: retain,
            reclaim: Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint,
        salt: SaltSource::Seeded(GOLDEN_SALT_SEED),
    }
}

pub fn cfg_manual(dir: &Path) -> KernelConfig {
    cfg(dir, CheckpointPolicy::Manual, 2)
}

// ── wedge-bounded opens (a reopen that hangs is a finding) ──

pub const OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// `Engine::open` under a generous deadline; a hang panics as a wedge
/// finding rather than hanging the suite.
pub fn timed_open_result(dir: &Path, ctx: &str) -> Result<Engine, EngineError> {
    timed_open_under(cfg_manual(dir), ctx)
}

/// [`timed_open_result`] under a configuration of the caller's own.
pub fn timed_open_under(cfg: KernelConfig, ctx: &str) -> Result<Engine, EngineError> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(Engine::open(cfg));
    });
    match rx.recv_timeout(OPEN_TIMEOUT) {
        Ok(r) => r,
        Err(_) => panic!("FINDING (wedge): Engine::open hung past {OPEN_TIMEOUT:?} — {ctx}"),
    }
}

/// [`timed_open_result`] where recovery is REQUIRED to succeed: a refusal
/// here is a finding (the fault injected does not license refusing).
pub fn timed_open(dir: &Path, ctx: &str) -> Engine {
    timed_open_result(dir, ctx)
        .unwrap_or_else(|e| panic!("FINDING: open refused where recovery was required — {ctx}: {e}"))
}

// ── a history of a suite's own ──

/// A draft of [`USER`]'s in the first account the genesis node delegates, on
/// an engine that holds neither: a prefix that cannot be had and a draft that
/// is not made each panic in the caller's words.
#[track_caller]
pub fn draft_in_a_first_account(engine: &Engine, no_prefix: &str, no_draft: &str) -> Address {
    let prefix = {
        let snap = engine.kernel().snapshot();
        snap.world().m3().next_account_prefix(&node1()).expect(no_prefix)
    };
    let (acct, _) = engine
        .namespace()
        .delegate(BOOTSTRAP_PRINCIPAL, prefix.tumbler().clone(), USER)
        .expect("delegate");
    engine.namespace().create_new_document(USER, &acct, Some(false)).expect(no_draft).0
}

/// [`OWNER`] inserts one value, `bytes`, at `ordinal` of `doc`'s content, as
/// of the head as the call finds it.
pub fn insert_one(
    engine: &Engine,
    doc: &Address,
    ordinal: u32,
    bytes: Vec<u8>,
) -> Result<(Address, Seq), TxnError<InsertError>> {
    engine.vstream().insert(
        OWNER,
        doc,
        vp(1, ordinal),
        vec![Val::new(bytes)],
        Deposit::Undeclared,
        AsOf::Typed(engine.kernel().current_seq()),
    )
}

// ── the mixed-op fixture and its oracle ──

/// One committed boundary of the fixture: its `Seq`, the journal byte
/// length once it was durable (per-commit fsync makes the length final at
/// capture), and the dump of the root the kernel acknowledged at it.
pub struct BoundaryOracle {
    pub seq: u64,
    pub journal_len: u64,
    pub dump: WorldDump,
}

/// The mixed-op fixture the ruling names — two delegates, create, inserts
/// (multi-record composites), two links, a supersession claim, a nullify, a
/// version, a delete — built through the public engine drivers only. The
/// second delegate seats [`FORKER`], whose cross-owner version is the one
/// version a DRAFT admits (PUB-2.9, PUB-2.18) — and the document is a draft
/// because a published one takes no delete (PUB-2.11).
pub struct Fixture {
    pub dir: PathBuf,
    pub genesis_dump: WorldDump,
    pub boundaries: Vec<BoundaryOracle>,
    pub doc: Address,
    pub full_len: u64,
}

/// How far a fixture's op sequence runs: the hazard suite's eleven, or those
/// eleven EXTENDED by the golden fixture's nine (the encoding report's §7).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Extent {
    /// The eleven ops the H3 ruling names — the dirty-crash suite's fixture,
    /// unchanged.
    Hazard,
    /// The eleven, then the ops that reach every journal variant and leaf
    /// form the eleven do not: `RegisterNode` with a component above 2³² (a
    /// two-digit `Nat`), `Allocate { published: true }`, a second document,
    /// a per-byte insert — M3's `AllocateRange` and M4's `ContentStretch`,
    /// the pair every run of single-byte values journals as, and the
    /// `Stretch` entry of the checkpoint's content map — a multi-byte ATOM
    /// (`Allocate` + `ContentWrite`, the `Value` entry, which the per-byte
    /// inserts no longer reach), a multi-run `ContentPlace` (a copy from a
    /// range the pivot fragmented), `ContentReorder` in both its shapes
    /// (three and four ordinals), `ContentEdit` (an edit of two changes,
    /// one minting and one placing a run by identity), and `ShotPlace` in
    /// its two shapes (a birth shot, which names its whole arrangement and
    /// no stretch, and a shot off that member naming one stretch of it).
    Golden,
}

/// The op index of a golden fixture's commits — eleven hazard ops and the
/// eleven golden ones; the hazard fixture stops at the first figure.
pub const HAZARD_OPS: usize = 11;
pub const GOLDEN_OPS: usize = 22;

/// A node component above 2³²: five bytes in a number's written form, a
/// width the hazard ops never reach.
pub const WIDE_NODE_COMPONENT: u64 = (1u64 << 32) + 7;

impl Fixture {
    /// Build at `dir`. `ckpt_after` lists 1-based op indices after which
    /// `Kernel::checkpoint()` runs (empty ⇒ pure-journal fixture). Every
    /// oracle dump is the root the kernel acknowledged at its boundary, which
    /// no checkpoint touches, and bounded replay at that boundary is held to
    /// it at capture, while the journal is healthy. A recovered dump judged
    /// against it therefore holds recovery — from whichever base the fault
    /// leaves standing — to the world that was acknowledged.
    pub fn build(dir: &Path, ckpt_after: &[usize]) -> Fixture {
        Self::build_with(dir, ckpt_after, Extent::Hazard)
    }

    /// [`Fixture::build`] EXTENDED by the golden fixture's nine ops
    /// ([`Extent::Golden`]): the twenty commits the byte fixture under
    /// `tests/golden/` is produced from — by these ops and never by literals,
    /// since M5's record variants cannot be built outside their crate. The
    /// same capture discipline: one oracle dump per boundary, bounded replay
    /// held to it while the journal is healthy.
    pub fn build_golden(dir: &Path, ckpt_after: &[usize]) -> Fixture {
        Self::build_with(dir, ckpt_after, Extent::Golden)
    }

    fn build_with(dir: &Path, ckpt_after: &[usize], extent: Extent) -> Fixture {
        let engine =
            Engine::open(cfg_manual(dir)).expect("fixture open");
        let seg = seg_file(dir, 1);
        let mut boundaries: Vec<BoundaryOracle> = Vec::new();

        // The acknowledged root's coordinate and dump, off ONE snapshot, with
        // bounded replay at that coordinate held to the dump before any fault
        // exists to excuse a difference.
        let acknowledged_root = |engine: &Engine| {
            let snap = engine.kernel().snapshot();
            let dump = engine.dump_of(snap.world());
            let replayed = engine.world_at(snap.seq()).expect("live boundary answers");
            assert_eq!(
                engine.dump_of(&replayed),
                dump,
                "bounded replay at {} diverged from the acknowledged root before any fault",
                snap.seq()
            );
            (snap.seq(), dump)
        };
        let (genesis_seq, genesis_dump) = acknowledged_root(&engine);
        assert_eq!(genesis_seq, Seq(0), "a fresh fixture opens at genesis");

        let capture = |engine: &Engine, boundaries: &mut Vec<BoundaryOracle>| {
            let (seq, dump) = acknowledged_root(engine);
            let journal_len = fs::metadata(&seg).expect("active segment exists").len();
            if let Some(prev) = boundaries.last() {
                assert!(
                    seq.0 > prev.seq && journal_len > prev.journal_len,
                    "fixture commits must advance"
                );
            }
            boundaries.push(BoundaryOracle {
                seq: seq.0,
                journal_len,
                dump,
            });
            if ckpt_after.contains(&boundaries.len()) {
                engine.kernel().checkpoint().expect("fixture checkpoint");
            }
        };

        // 1: delegate an account to USER under the genesis node.
        let prefix = {
            let snap = engine.kernel().snapshot();
            snap.world()
                .m3()
                .next_account_prefix(&node1())
                .expect("the genesis node has a delegable next-form prefix")
        };
        let (acct, _) = engine
            .namespace()
            .delegate(BOOTSTRAP_PRINCIPAL, prefix.tumbler().clone(), USER)
            .expect("delegate");
        capture(&engine, &mut boundaries);

        // 2: delegate a second account to FORKER — the cross-owner forker of
        //    step 10.
        let prefix2 = {
            let snap = engine.kernel().snapshot();
            snap.world()
                .m3()
                .next_account_prefix(&node1())
                .expect("the genesis node still has a delegable next-form prefix")
        };
        engine
            .namespace()
            .delegate(BOOTSTRAP_PRINCIPAL, prefix2.tumbler().clone(), FORKER)
            .expect("delegate the forker");
        capture(&engine, &mut boundaries);

        // 3: create the document — a DRAFT (an explicit `false`: the
        //    account's flagless first mint would be its published home,
        //    which takes no in-place edit, PUB-2.11; the first-mint door is
        //    the daemon's, PUB-8.20, and the engine mints it).
        let (doc, _) = engine
            .namespace()
            .create_new_document(USER, &acct, Some(false))
            .expect("create document");
        capture(&engine, &mut boundaries);

        // 4–5: content (multi-value insert = a multi-record composite).
        engine
            .vstream()
            .insert(OWNER, &doc, vp(1, 1), vec![Val::new(vec![b'a']), Val::new(vec![b'b'])], Deposit::Undeclared, AsOf::Typed(engine.kernel().current_seq()))
            .expect("insert ab");
        capture(&engine, &mut boundaries);
        engine
            .vstream()
            .insert(OWNER, &doc, vp(1, 3), vec![Val::new(vec![b'c'])], Deposit::Undeclared, AsOf::Typed(engine.kernel().current_seq()))
            .expect("insert c");
        capture(&engine, &mut boundaries);

        // 6–7: two links (reversed endsets, so no idem dedup collapses them).
        // The owner's writes run at the owner's own visibility class.
        let class = World::visible_to(OWNER);
        let (link1, _) = engine
            .linkstore(&class)
            .makelink(
                OWNER,
                &doc,
                SlotArg::Resolve(vec![vspec(&doc, 1, 1)]),
                SlotArg::Resolve(vec![vspec(&doc, 2, 1)]),
                SlotArg::Resolve(vec![vspec(&doc, 1, 2)]),
            )
            .expect("makelink link1");
        capture(&engine, &mut boundaries);
        let (link2, _) = engine
            .linkstore(&class)
            .makelink(
                OWNER,
                &doc,
                SlotArg::Resolve(vec![vspec(&doc, 2, 1)]),
                SlotArg::Resolve(vec![vspec(&doc, 1, 1)]),
                SlotArg::Resolve(vec![vspec(&doc, 1, 2)]),
            )
            .expect("makelink link2");
        capture(&engine, &mut boundaries);

        // 8–9: a supersession claim, then a retraction.
        let _ = engine.linkstore(&class).assert_sup(OWNER, &doc, &link1, &link2).expect("assert_sup");
        capture(&engine, &mut boundaries);
        let _ = engine.linkstore(&class).nullify(OWNER, &doc, &link1).expect("nullify");
        capture(&engine, &mut boundaries);

        // 10: a version (the copy-on-write fork) — FORKER's cross-owner
        //     version of the draft, the one version a draft admits.
        let _ = engine.vstream().version(FORKER, &doc, None).expect("version");
        capture(&engine, &mut boundaries);

        // 11: a delete.
        engine.vstream().delete(OWNER, &doc, vp(1, 1), n(1), AsOf::Typed(engine.kernel().current_seq())).expect("delete");
        capture(&engine, &mut boundaries);

        if extent == Extent::Golden {
            // 12: a node whose second component is above 2³² — `RegisterNode`,
            //     and the two-digit `Nat` form, which no other op reaches.
            let wide = Tumbler::new(vec![n(1), Nat::from(WIDE_NODE_COMPONENT)])
                .expect("a two-component node tumbler");
            engine.namespace().register_node(wide).expect("register the wide node");
            capture(&engine, &mut boundaries);

            // 13: a PUBLISHED document — `Allocate { published: true }`, the
            //     bit the draft mint above journals as `false`. Left empty: a
            //     published document takes no in-place edit (PUB-2.11).
            let (edition, _) = engine
                .namespace()
                .create_new_document(USER, &acct, Some(true))
                .expect("create the published document");
            capture(&engine, &mut boundaries);

            // 14: a second DRAFT, the copy's destination's source.
            let (doc2, _) = engine
                .namespace()
                .create_new_document(USER, &acct, Some(false))
                .expect("create the second document");
            capture(&engine, &mut boundaries);

            // 15: its content — three per-byte values, one run: one range
            //     mint and one stretch.
            let (xyz, _) = engine
                .vstream()
                .insert(
                    OWNER,
                    &doc2,
                    vp(1, 1),
                    vec![Val::new(vec![b'x']), Val::new(vec![b'y']), Val::new(vec![b'z'])],
                    Deposit::Undeclared,
                    AsOf::Typed(engine.kernel().current_seq()),
                )
                .expect("insert xyz");
            capture(&engine, &mut boundaries);

            // 16: an ATOM appended to it — a multi-byte value, the one
            //     `Allocate` + `ContentWrite` pair and the one `Value` entry
            //     the golden holds, since every per-byte insert above is a
            //     stretch.
            let (atom, _) = engine
                .vstream()
                .insert(OWNER, &doc2, vp(1, 4), vec![Val::new(b"atom".to_vec())], Deposit::Undeclared, AsOf::Typed(engine.kernel().current_seq()))
                .expect("insert the atom");
            capture(&engine, &mut boundaries);

            // 17: a three-ordinal REARRANGE (the pivot): [1, 2) moves after
            //     [2, 4), so `x y z atom` reads `y z x atom` — and the
            //     arrangement is now three runs, the fragmented source the
            //     copy below wants.
            engine
                .vstream()
                .rearrange(OWNER, &doc2, &[vp(1, 1), vp(1, 2), vp(1, 4)], AsOf::Typed(engine.kernel().current_seq()))
                .expect("pivot doc2");
            capture(&engine, &mut boundaries);

            // 18: a COPY of the fragmented range `y z x` into the first
            //     document, at its append boundary — a `ContentPlace` carrying
            //     two runs.
            engine
                .vstream()
                .copy(OWNER, &doc, vp(1, 3), &[vspec(&doc2, 1, 3)], AsOf::Typed(engine.kernel().current_seq()))
                .expect("copy doc2's range into doc");
            capture(&engine, &mut boundaries);

            // 19: a four-ordinal REARRANGE (the swap) over the five positions
            //     the first document now holds.
            engine
                .vstream()
                .rearrange(OWNER, &doc, &[vp(1, 1), vp(1, 2), vp(1, 4), vp(1, 6)], AsOf::Typed(engine.kernel().current_seq()))
                .expect("swap in doc");
            capture(&engine, &mut boundaries);

            // 20: an EDIT of the first document — two changes in one commit,
            //     the one `ContentEdit` the golden holds: its first position
            //     gives way to a minted byte, the range mint and the stretch
            //     journaled beside the record, and the second document's
            //     first byte is placed by identity before its fourth, so the
            //     record's changes carry a run the commit minted and one it
            //     did not.
            let placed = ShotIspan { origin: doc2.clone(), ispan: Ispan::new(xyz.clone(), n(1)).expect("one position") };
            let changes = vec![
                Change { at: vp(1, 1), width: n(1), placed: Placed::Values(vec![Val::new(vec![b'q'])]) },
                Change { at: vp(1, 4), width: n(0), placed: Placed::Ispans(vec![placed]) },
            ];
            engine
                .vstream()
                .edit(OWNER, &doc, Edit { changes, head: None, base: None, merge: None }, AsOf::Typed(engine.kernel().current_seq()))
                .expect("edit doc");
            capture(&engine, &mut boundaries);

            // 21: a SHOT into the published document, in the birth shape —
            //     its first member, born from the request's whole
            //     arrangement: the `ShotPlace` of no stretch list the golden
            //     holds, its terms the birth's, and the member's mint beside
            //     it. The runs window the second document's three bytes.
            let anyone = |_: &skep_engine::World, _: &Address| true;
            let birth = Shot {
                base: None,
                draft: None,
                also: vec![],
                keep_base: false,
                ispans: vec![ShotIspan { origin: doc2.clone(), ispan: Ispan::new(xyz, n(3)).expect("three positions") }],
                stretches: vec![],
            };
            let (member, _) = engine.vstream().publish(OWNER, &edition, &birth, &anyone).expect("the birth shot");
            capture(&engine, &mut boundaries);

            // 22: a SHOT BY ITS STRETCHES off that member — the middle of its
            //     three positions replaced by the atom: the `ShotPlace` that
            //     carries a stretch and the runs of the change alone, its
            //     member built from its base at the fold, one deep in its
            //     chain of bases.
            let change = Shot {
                base: Some(Base { member, extent: n(3) }),
                draft: None,
                also: vec![],
                keep_base: false,
                ispans: vec![ShotIspan { origin: doc2.clone(), ispan: Ispan::new(atom, n(1)).expect("one position") }],
                stretches: vec![ShotStretch { start: n(2), width: n(1), count: 1 }],
            };
            engine.vstream().publish(OWNER, &edition, &change, &anyone).expect("the shot by its stretches");
            capture(&engine, &mut boundaries);
        }

        // The bases the kernel holds against the files they stand in for: at
        // every boundary at or above the oldest held base, the read standing
        // on a held root answers the acknowledged world, and so does the same
        // read from the directory once the roots are released — each world's
        // hints a rebuild's.
        if let Some(&oldest) = engine.kernel().held_bases().first() {
            let held_ones = || boundaries.iter().filter(|b| b.seq >= oldest.0);
            let read_back = |route: &str| {
                for boundary in held_ones() {
                    let world =
                        engine.world_at(Seq(boundary.seq)).expect("a held boundary answers");
                    assert_eq!(
                        engine.dump_of(&world),
                        boundary.dump,
                        "{route}: the world at {} is the acknowledged one",
                        boundary.seq
                    );
                    engine.check_hints_of(&world).unwrap_or_else(|divergence| {
                        panic!("{route}: the world at {}'s hints: {divergence:?}", boundary.seq)
                    });
                }
            };
            let stood_on = || engine.kernel().held_bases_stood_on();
            let before = stood_on();
            read_back("on the held roots");
            let reads = held_ones().count() as u64;
            assert_eq!(stood_on() - before, reads, "every read stood on a held root");
            engine.kernel().release_held_bases();
            read_back("from the directory");
            assert_eq!(stood_on() - before, reads, "released, no read stood on one");
        }

        drop(engine); // journal lock released; the fixture is now files.

        let commits = match extent {
            Extent::Hazard => HAZARD_OPS,
            Extent::Golden => GOLDEN_OPS,
        };
        assert_eq!(boundaries.len(), commits, "the fixture is {commits} commits");
        let full_len = fs::metadata(&seg).expect("segment").len();
        assert_eq!(
            full_len,
            boundaries.last().expect("boundaries").journal_len,
            "journal length settles at the final commit"
        );
        let segment_count = fs::read_dir(dir)
            .expect("fixture dir")
            .filter_map(|e| e.expect("entry").file_name().into_string().ok())
            .filter(|n| n.starts_with("seg-") && n.ends_with(".wal"))
            .count();
        assert_eq!(segment_count, 1, "the mixed fixture stays inside one journal segment");
        Fixture { dir: dir.to_path_buf(), genesis_dump, boundaries, doc, full_len }
    }

    /// The boundary rule: the greatest committed boundary whose bytes lie
    /// wholly inside an intact prefix of length `prefix_len` (0 = genesis).
    pub fn expected_boundary(&self, prefix_len: u64) -> u64 {
        self.boundaries
            .iter()
            .rev()
            .find(|b| b.journal_len <= prefix_len)
            .map(|b| b.seq)
            .unwrap_or(0)
    }

    pub fn dump_for(&self, seq: u64) -> &WorldDump {
        if seq == 0 {
            return &self.genesis_dump;
        }
        &self
            .boundaries
            .iter()
            .find(|b| b.seq == seq)
            .unwrap_or_else(|| panic!("no oracle at boundary {seq}"))
            .dump
    }

    pub fn last_seq(&self) -> u64 {
        self.boundaries.last().expect("boundaries").seq
    }
}
