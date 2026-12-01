use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use skep_address::{validate, Address, Nat, Span, Tumbler};
use skep_arrangement::{deposit_class_types, Deposit, HasM5, M5Rec, M5State, VPos, VSpec, Vstream};
use skep_content::{ContentStore, ContentStretch, ContentWrite, HasContent, Val};
use skep_kernel::{
    Attestation, CheckpointPolicy, Durability, Kernel, KernelConfig, SaltSource, Seq, WorldState,
};
use skep_links::{
    HasLinks, LinkRec, LinkState, LinkWriter, SlotArg, Visibility, FROM, MAX_SLOT_SPANS,
};
use skep_namespace::{HasM3, M3Rec, M3State, Namespace, PrincipalId};

use super::*;
use crate::publication::birth_version;
use crate::reject::{Disposition, Rejection};
use crate::request::{AskedIspan, Op, ReqId, SuccessorSpec};
use crate::response::{BirthVersion, CommittedAck, IItem, IValue};
use crate::successor::{successor_link, Judgment};

// ── a minimal assembled world (the composition contract in miniature) ──

#[derive(Clone, Serialize, Deserialize)]
struct World {
    m3: M3State,
    content: ContentStore,
    m5: M5State,
    links: LinkState,
}

#[derive(Clone, Serialize, Deserialize)]
enum Record {
    M3(M3Rec),
    Content(ContentWrite),
    M5(M5Rec),
    Links(LinkRec),
    Stretch(ContentStretch),
}

impl WorldState for World {
    type Record = Record;
    fn apply(&self, at: Seq, r: &Record) -> World {
        match r {
            Record::M3(x) => World { m3: self.m3.apply_m3(at, x), ..self.clone() },
            Record::Content(x) => World { content: self.content.apply_write(x), ..self.clone() },
            Record::Stretch(x) => World { content: self.content.apply_stretch(x), ..self.clone() },
            Record::M5(x) => World { m5: self.m5.apply_m5(at, x), ..self.clone() },
            Record::Links(x) => World { links: self.links.apply_link(x), ..self.clone() },
        }
    }
    fn rebuild_derived(self) -> Result<Self, skep_kernel::RebuildError> {
        let World { m3, content, m5, links } = self;
        Ok(World { m3, content, m5: m5.rebuild_derived(), links: links.rebuild_derived() })
    }
}

impl HasM3 for World {
    fn m3(&self) -> &M3State {
        &self.m3
    }
}
impl HasContent for World {
    fn content(&self) -> &ContentStore {
        &self.content
    }
}
impl HasM5 for World {
    fn m5(&self) -> &M5State {
        &self.m5
    }
}
impl HasLinks for World {
    fn links(&self) -> &LinkState {
        &self.links
    }
}
impl crate::ReadableWorld for World {
    // The test world admits every read: masking (published ∨ subtree ∨
    // grant) is the engine's predicate, exercised by skepd's suite and the
    // engine's own; M10's lifecycle tests are principal-partition and
    // dispatch tests, orthogonal to it.
    fn readable(&self, _principal: Option<PrincipalId>, _doc: &Address) -> bool {
        true
    }
}
impl crate::PublicationWorld for World {
    // The edition-claim class is the engine's composition (the pinned
    // type address lives there); this world carries none, so the lookup
    // answers the empty class and the arm's shape is what is exercised —
    // once the seam's one precondition holds, which M10 owes it: `target` is
    // a registered document.
    fn edition_claims(&self, target: &Address) -> Vec<crate::EditionClaim> {
        assert!(
            self.m3.is_registered_document(target),
            "M10 asked the edition-claim lookup about {target}, which is not a registered \
             document: the seam's precondition was not discharged"
        );
        Vec::new()
    }
    // The grant fold is the engine's too; this world carries none, so the
    // live universal index is empty and the arm's shape is what is
    // exercised (the narrowing has its own vectors in `tests/it`).
    fn universal_grant_index(&self) -> Vec<crate::UniversalIndexRow> {
        Vec::new()
    }
}
impl From<M3Rec> for Record {
    fn from(r: M3Rec) -> Record {
        Record::M3(r)
    }
}
impl From<ContentWrite> for Record {
    fn from(r: ContentWrite) -> Record {
        Record::Content(r)
    }
}
impl From<ContentStretch> for Record {
    fn from(r: ContentStretch) -> Record {
        Record::Stretch(r)
    }
}
impl From<M5Rec> for Record {
    fn from(r: M5Rec) -> Record {
        Record::M5(r)
    }
}
impl From<LinkRec> for Record {
    fn from(r: LinkRec) -> Record {
        Record::Links(r)
    }
}

fn tum(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty")
}
fn addr(comps: &[u32]) -> Address {
    validate(tum(comps)).unwrap_or_else(|_| panic!("T4-valid test address"))
}
fn genesis_world() -> World {
    World {
        m3: M3State::genesis(),
        content: ContentStore::default(),
        m5: M5State::genesis(),
        links: LinkState::genesis(),
    }
}

fn kernel() -> Arc<Kernel<World>> {
    let cfg = KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    };
    Arc::new(Kernel::open(cfg, genesis_world()).expect("in-memory open cannot fail"))
}

struct KernelStores {
    kernel: Arc<Kernel<World>>,
}

/// The whole of what an implementer owes: one kernel, answered the same
/// way every time. All three drivers follow from it.
impl crate::Stores<World> for KernelStores {
    fn kernel(&self) -> &Kernel<World> {
        &self.kernel
    }
}

/// The memo capacity every surface here is built at — this suite's own
/// figure, as the daemon's pin is the daemon's: room for the two ids a
/// lifecycle test keeps in flight. The bound itself is `memo`'s claim and
/// `tests/it/idempotency.rs`'s.
const MEMO_CAPACITY: NonZeroUsize = NonZeroUsize::new(8).expect("8 is nonzero");

fn surface() -> OperationSurface<World> {
    OperationSurface::new(Box::new(KernelStores { kernel: kernel() }), MEMO_CAPACITY)
}

/// A `Stores` recording every attestation a driver acquisition carries —
/// every value this surface hands a store to sign with — and otherwise the
/// three drivers over one kernel, as `KernelStores` builds them.
struct RecordingStores {
    kernel: Arc<Kernel<World>>,
    carried: Arc<Mutex<Vec<Attestation>>>,
}

impl crate::Stores<World> for RecordingStores {
    fn kernel(&self) -> &Kernel<World> {
        &self.kernel
    }
    fn namespace_attested<'a>(&'a self, attest: Option<&'a Attestation>) -> Namespace<'a, World> {
        self.carried.lock().extend(attest.cloned());
        Namespace::attested(self.kernel(), attest)
    }
    fn vstream_attested<'a>(&'a self, attest: Option<&'a Attestation>) -> Vstream<'a, World> {
        self.carried.lock().extend(attest.cloned());
        Vstream::attested(self.kernel(), attest)
    }
    fn linkstore_attested<'a>(
        &'a self,
        visibility: &'a Visibility<'a, World>,
        attest: Option<&'a Attestation>,
    ) -> LinkWriter<'a, World> {
        self.carried.lock().extend(attest.cloned());
        LinkWriter::attested(self.kernel(), visibility, attest)
    }
}

/// A `Stores` whose poison report a test sets. The factory answers step (c)
/// with M2's `Kernel::is_poisoned` by default, and M2 offers no way to
/// poison an in-memory kernel, so this is how a test stands a write in front
/// of a poisoned one. The drivers are the provided ones over a healthy
/// kernel, so a write the poison gate wrongly passed would reach it and
/// commit.
struct PoisonableStores {
    kernel: Arc<Kernel<World>>,
    poisoned: Arc<AtomicBool>,
}

impl crate::Stores<World> for PoisonableStores {
    fn kernel(&self) -> &Kernel<World> {
        &self.kernel
    }
    fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Relaxed)
    }
}

/// A surface over [`PoisonableStores`], and the switch that poisons its
/// kernel from outside the surface, as a writer the surface never sees would.
fn poisonable_surface() -> (OperationSurface<World>, Arc<AtomicBool>) {
    let poisoned = Arc::new(AtomicBool::new(false));
    let stores = PoisonableStores { kernel: kernel(), poisoned: Arc::clone(&poisoned) };
    (OperationSurface::new(Box::new(stores), MEMO_CAPACITY), poisoned)
}

fn insert_op() -> Op {
    Op::Insert {
        doc: addr(&[1, 0, 1, 0, 1]),
        at: VPos { subspace: Nat::from(1u32), ordinal: Nat::from(1u32) },
        values: vec![Val::new(vec![1u8])],
        deposit: Deposit::Undeclared,
        as_of: Seq(7),
    }
}

fn rejected(r: Response) -> Rejection {
    match r {
        Response::Rejected(rej) => rej,
        _ => panic!("expected Rejected"),
    }
}

/// §8: `execute` is reentrant & Sync — the handle is shareable across the
/// transport's pipelined callers.
#[test]
fn the_operation_surface_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<OperationSurface<World>>();
}

/// C-SEND-SYNC: the request a transport hands a worker and the answer it
/// hands back. Both are `Send + Sync` today by inheritance alone — from M6's
/// and M8's query results and M5's and M8's request values, none of which a
/// `WorldState` bound constrains — so the promise is pinned where it is
/// made, and a payload that revokes it fails this build, not a transport's.
#[test]
fn a_request_and_its_answer_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Request>();
    assert_send_sync::<Response>();
}

/// C-DEBUG over a world that has none: this module's `World` derives no
/// `Debug`, so the impl asks nothing of `W`. The surface renders through
/// M2's lock-free rendering of its kernel and says whether a supplied
/// predicate answers.
#[test]
fn the_operation_surface_is_debug_over_a_world_that_is_not() {
    let live = format!("{:?}", surface());
    assert!(live.starts_with("OperationSurface { kernel: Kernel {"), "{live}");
    assert!(live.ends_with("read_predicate: None, .. }"), "{live}");
    let historical = format!("{:?}", surface().with_read_predicate(|_, _| true));
    assert!(historical.contains(r#"read_predicate: Some("supplied")"#), "{historical}");
}

/// §6: ids are unique within an uptime; a closed session is unbound, so a
/// later write on it is rejected `Unauthenticated` (Permanent) before any
/// transaction — no store is touched.
#[test]
fn closed_session_write_is_unauthenticated() {
    let febe = surface();
    let s1 = febe.open_session(PrincipalId(1));
    let s2 = febe.open_session(PrincipalId(2));
    assert_ne!(s1, s2);
    febe.close_session(s1);
    let rej = rejected(febe.execute(s1, Request::from(insert_op())));
    assert_eq!(rej.op, OpKind::Insert);
    assert_eq!(rej.code, RejectCode::Unauthenticated);
    assert_eq!(rej.disposition, Disposition::Permanent);
}

/// §6: an id names a binding on the surface that minted it and on no other.
/// Every surface in the process mints from one counter, so an id another
/// surface minted is one this surface never opened: a write under it is
/// refused `Unauthenticated` before any transaction, and closing it here
/// retires nothing. Two fresh surfaces are the case that matters — each
/// one's FIRST id, both bootstrap sessions — since a counter per surface
/// would hand both the same number, and this surface would then commit the
/// write under its own bootstrap binding.
#[test]
fn an_id_another_surface_minted_is_unbound_here() {
    let minted_elsewhere = surface().bootstrap_session();
    let febe = surface();
    let own = febe.bootstrap_session();
    assert_ne!(own, minted_elsewhere, "two surfaces never mint one id");
    let node = |n: u32| Op::RegisterNode { addr: tum(&[1, n]) };
    let before = febe.log_position();
    let rej = rejected(febe.execute(minted_elsewhere, Request::from(node(5))));
    assert_eq!(rej.code, RejectCode::Unauthenticated, "the foreign id is bound to no one here");
    assert_eq!(febe.log_position(), before, "and reaches no transaction");
    febe.close_session(minted_elsewhere);
    assert!(
        matches!(febe.execute(own, Request::from(node(6))), Response::AckAddr { .. }),
        "closing the foreign id retired nothing here"
    );
}

/// §6/§Invariants: the step-(b) gate is ONE uniform rule — a write
/// requires a bound session, full stop — so it holds for every write,
/// `RegisterNode` (whose principal M3 ignores) included, and for every
/// unbound id alike: one retired by `close_session`, and
/// [`SessionId::GUEST`], which no `open` mints. The second is what makes
/// the constant safe to hand to every unauthenticated request. And it
/// holds BEFORE any transaction, which is what the unmoved log position
/// witnesses: no store is reached on the way to the refusal.
#[test]
fn every_write_on_an_unbound_session_is_unauthenticated_before_any_transaction() {
    let febe = surface();
    let retired = febe.open_session(PrincipalId(1));
    febe.close_session(retired);
    let before = febe.log_position();
    for session in [retired, SessionId::GUEST] {
        for (op, is_read) in crate::request::tests::all_ops() {
            if is_read {
                continue;
            }
            let kind = op.kind();
            match febe.execute(session, Request::from(op)) {
                Response::Rejected(rej) => {
                    assert_eq!(rej.op, kind, "the rejection names the op it refused");
                    assert_eq!(rej.code, RejectCode::Unauthenticated, "{kind:?} under {session:?}");
                    assert_eq!(rej.disposition, Disposition::Permanent, "{kind:?}");
                }
                _ => panic!("{kind:?} was answered on the unbound session {session:?}"),
            }
        }
    }
    assert_eq!(
        febe.log_position(),
        before,
        "no write on an unbound session may reach a transaction"
    );
}

/// §1/§2, the complement of the gate above: a read tolerates an unbound
/// session — it is ANSWERED, as the guest. Every read arm is driven
/// through `execute` on an id that was never opened; each may reject for
/// its own reasons against a genesis world, but never for authentication,
/// and a refusal names the op it refused. Driving every read also
/// exercises `execute`'s Total contract on the read half: an arm that
/// panics fails here.
#[test]
fn no_read_is_ever_rejected_for_an_unbound_session() {
    let febe = surface();
    let never_opened = SessionId::unminted(9999);
    for (op, is_read) in crate::request::tests::all_ops() {
        if !is_read {
            continue;
        }
        let kind = op.kind();
        if let Response::Rejected(rej) = febe.execute(never_opened, Request::from(op)) {
            assert_eq!(rej.op, kind, "a refusal names the op it refused");
            assert_ne!(
                rej.code,
                RejectCode::Unauthenticated,
                "{kind:?} is a read: the session gate is not its to fail"
            );
        }
    }
}

/// §9: a poisoned kernel — one that has halted its write paths — fails every
/// write fast with `Halt` at step (c), before any transaction, while reads
/// keep being served off the last root. The write would commit on a kernel
/// still accepting writes — the control — so the unmoved log position says
/// the poison gate held it, not that its store refused it. That M2's own
/// `Poisoned` refusal lowers to the same code and disposition is pinned
/// beside the `lower` table (`txn_errors_carry_their_remedy`).
#[test]
fn a_poisoned_kernel_halts_writes_but_reads_continue() {
    let (febe, poisoned) = poisonable_surface();
    let s = febe.bootstrap_session();
    let node = |n: u32| Op::RegisterNode { addr: tum(&[1, n]) };
    let control = febe.execute(s, Request::from(node(5)));
    assert!(matches!(control, Response::AckAddr { .. }), "the control commits");

    poisoned.store(true, Ordering::Relaxed);
    let before = febe.log_position();
    // Write: fails fast pre-dispatch.
    let rej = rejected(febe.execute(s, Request::from(node(6))));
    assert_eq!(rej.code, RejectCode::Poisoned);
    assert_eq!(rej.disposition, Disposition::Halt);
    assert_eq!(febe.log_position(), before, "a halted write reaches no transaction");
    // Read: still served (M2 snapshots survive a poisoned kernel).
    let read = Op::NextAccountPrefix { parent: addr(&[1]) };
    match febe.execute(s, Request::from(read)) {
        Response::MaybeAddr { addr, .. } => assert!(addr.is_some()),
        _ => panic!("read must still be served on a poisoned kernel"),
    }
}

/// §1: the precedence when both write gates would refuse. Gate (c) runs
/// before gate (b), so a write on an unbound session — one retired by
/// `close_session`, and [`SessionId::GUEST`], the id a transport hands every
/// unauthenticated request — against a poisoned kernel answers
/// `Poisoned`/`Halt`: the client is told the engine stopped, not that it must
/// re-authenticate. The kernel is poisoned from outside the surface, as a
/// writer the surface never sees poisons it — M9's rule fires, or a
/// transport's own writer — and the surface has met no refusal of its own,
/// so the poison gate answers from the kernel's report. Without the order
/// this request has two defensible answers and nothing choosing between
/// them.
#[test]
fn a_poisoned_kernel_outranks_an_unbound_session() {
    let (febe, poisoned) = poisonable_surface();
    let retired = febe.open_session(PrincipalId(1));
    febe.close_session(retired);
    poisoned.store(true, Ordering::Relaxed);
    for session in [retired, SessionId::GUEST] {
        let rej = rejected(febe.execute(session, Request::from(insert_op())));
        assert_eq!(
            rej.code,
            RejectCode::Poisoned,
            "the poison gate speaks first, so an unbound session is not what this refusal names"
        );
        assert_eq!(rej.disposition, Disposition::Halt);
    }
}

/// §7/§1(d): the memo admits a committed-write acknowledgment and
/// nothing else. `to_ack` is what refuses the other two shapes, so
/// neither a rejection surfaced through `execute` (a Reorder/Retry
/// reissue MUST re-execute) nor a read answer (whose snapshot goes
/// stale) can be memoized even when the request carried an id.
#[test]
fn only_committed_writes_are_memoized() {
    let febe = surface();
    let s = febe.open_session(PrincipalId(1));
    assert!(Response::Count { n: 3, as_of: Seq(1) }.to_ack().is_none());
    assert!(Response::Rejected(rejection(OpKind::Insert, RejectCode::Unauthenticated))
        .to_ack()
        .is_none());
    // A rejected write carrying an id leaves no entry behind.
    let write_id = ReqId(b"req-2".to_vec());
    let retired = febe.open_session(PrincipalId(3));
    febe.close_session(retired);
    let r =
        febe.execute(retired, Request { id: Some(write_id.clone()), ..Request::from(insert_op()) });
    assert!(matches!(r, Response::Rejected(_)));
    assert!(febe.memo.get(retired, &write_id, OpKind::Insert).is_none());
    // Nor does a read carrying one.
    let read_id = ReqId(b"req-3".to_vec());
    let resp = febe.execute(
        s,
        Request {
            id: Some(read_id.clone()),
            ..Request::from(Op::NextAccountPrefix { parent: addr(&[1]) })
        },
    );
    assert!(matches!(resp, Response::MaybeAddr { .. }));
    assert!(febe.memo.get(s, &read_id, OpKind::NextAccountPrefix).is_none());
}

/// §1: step (a) runs AHEAD of the step-(c) poison gate, and that order is
/// what a client retrying a write it already committed depends on — it
/// receives the acknowledgment it lost, not the news that the kernel has
/// since been poisoned. A write it has NOT committed is halted, which is
/// what makes the replay above a statement about the order rather than
/// about the kernel still accepting writes.
#[test]
fn a_memoized_ack_is_replayed_on_a_poisoned_kernel() {
    let (febe, poisoned) = poisonable_surface();
    let s = febe.bootstrap_session();
    let id = ReqId(b"node-5".to_vec());
    let node = || Op::RegisterNode { addr: tum(&[1, 5]) };
    let (committed, committed_at) =
        match febe.execute(s, Request { id: Some(id.clone()), ..Request::from(node()) }) {
            Response::AckAddr { addr, at, committed: true, .. } => (addr, at),
            _ => panic!("RegisterNode under the bootstrap session commits"),
        };

    // The kernel is poisoned AFTER that write committed.
    poisoned.store(true, Ordering::Relaxed);

    // A fresh keyed write is halted at step (c) — the poison gate is live.
    let rej = rejected(febe.execute(
        s,
        Request {
            id: Some(ReqId(b"node-6".to_vec())),
            ..Request::from(Op::RegisterNode { addr: tum(&[1, 6]) })
        },
    ));
    assert_eq!(rej.code, RejectCode::Poisoned);
    assert_eq!(rej.disposition, Disposition::Halt);

    // The retry of the committed one is answered from the memo instead.
    match febe.execute(s, Request { id: Some(id), ..Request::from(node()) }) {
        Response::AckAddr { addr: replayed, at: replayed_at, committed: true, .. } => {
            assert_eq!(replayed, committed, "the replayed ack is the committed one");
            assert_eq!(replayed_at, committed_at, "…at the coordinate it committed");
        }
        _ => panic!("a memoized ack is served ahead of the poison gate"),
    }
}

/// §1/§6/§7: step (a) precedes the SESSION gate, and the documented
/// outcome of the close/purge race. An `execute` already past its
/// step-(a) lookup may deposit its ack after `close_session` has swept,
/// and that entry then lives until eviction — so presenting the retired
/// id replays one acknowledgment of a write that session itself
/// committed, rather than answering `Unauthenticated`. It authorizes
/// nothing and commits nothing.
#[test]
fn a_memoized_ack_outliving_its_binding_is_replayed_not_refused() {
    let febe = surface();
    let s = febe.open_session(PrincipalId(1));
    let id = ReqId(b"in-flight".to_vec());
    // The deposit a request already past step (a) makes after the sweep.
    febe.close_session(s);
    febe.memo.put(
        s,
        id.clone(),
        OpKind::Insert,
        CommittedAck::Addr { addr: addr(&[1, 0, 1, 0, 1]), at: Seq(3), committed: true, head_moved: None },
    );
    let before = febe.log_position();

    match febe.execute(s, Request { id: Some(id), ..Request::from(insert_op()) }) {
        Response::AckAddr { addr: replayed, at, committed: true, .. } => {
            assert_eq!(replayed, addr(&[1, 0, 1, 0, 1]), "the memo answers ahead of the gate");
            assert_eq!(at, Seq(3), "…at the coordinate it committed");
        }
        _ => panic!("a memoized ack is served ahead of the session gate"),
    }
    assert_eq!(febe.log_position(), before, "a replayed ack commits nothing");

    // The binding really is gone: an unkeyed write on the same id is
    // refused, so the replay above says something about the ORDER of the
    // two steps and not about the session still being bound.
    let rej = rejected(febe.execute(s, Request::from(insert_op())));
    assert_eq!(rej.code, RejectCode::Unauthenticated);
}

/// §1: the partition is written in three places — `is_read`, and each
/// dispatch table's complement `|`-list — and they must agree. Adding a
/// variant is caught by the compiler at all three; MOVING one across the
/// partition is not, because every match stays exhaustive: `is_read`
/// alone picks the table, so an op moved in that one list would route to
/// the table whose complement arm holds it and answer `Malformed`
/// forever. Feeding every op to the WRONG table pins the agreement — each
/// complement arm must hold exactly the ops `is_read` sends elsewhere.
#[test]
fn each_dispatch_table_rejects_exactly_the_other_half() {
    let febe = surface();
    for (op, is_read) in crate::request::tests::all_ops() {
        let kind = op.kind();
        let wrong_table = if is_read {
            febe.dispatch_write(WriteCtx { principal: PrincipalId(1) }, op, None)
        } else {
            febe.dispatch_read(op, Some(PrincipalId(1)))
        };
        match wrong_table {
            Err(rej) => {
                assert_eq!(rej.op, kind);
                assert_eq!(rej.code, RejectCode::Malformed, "{kind:?}");
            }
            Ok(_) => panic!("{kind:?} was answered by the table for the other half"),
        }
    }
}

/// §1's Total contract on the WRITE half: every write, under a BOUND session
/// so each clears step (b) and reaches its arm, is answered and none
/// unwinds; and every refusal names the op it refused. A genesis world sends
/// most of them down their store's refusal path — where an arm that
/// unwrapped would panic, and one that lowered under another op's kind would
/// mislabel the frame.
#[test]
fn every_write_under_a_bound_session_is_answered_and_its_refusals_name_it() {
    let febe = surface();
    let s = febe.bootstrap_session();
    for (op, is_read) in crate::request::tests::all_ops() {
        if is_read {
            continue;
        }
        let kind = op.kind();
        if let Response::Rejected(rej) = febe.execute(s, Request::from(op)) {
            assert_eq!(rej.op, kind, "a refusal names the op it refused");
            assert_ne!(rej.code, RejectCode::Unauthenticated, "{kind:?}: the session is bound");
        }
    }
}

/// THE ATTESTATION'S PATH (`Request::attest`): the value a request carries
/// reaches every M3, M5 and M7 driver its write acquires, once — the
/// attested namespace driver of `create_new_document`, `fork` and
/// `create_well_known_document` among them, the last at every slot, which
/// of its creations the value signs being M3's to say (the mailbox's never)
/// — and neither `delegate` nor `register_node`, whose driver takes none,
/// nor `stage`, whose draft is never publish-class and whose driver is the
/// plain one.
/// M10 keeps no copy of which transactions it signs — each store states
/// that on its handle — and `tests/it/attestation.rs` pins which commits it
/// lands in. EDITLINK goes with an empty successor: the partition's own
/// fixture is refused by M10's successor guard before any driver is
/// acquired.
#[test]
fn an_attestation_reaches_every_store_driver_a_write_acquires() {
    let carried = Arc::new(Mutex::new(Vec::new()));
    let febe = OperationSurface::new(
        Box::new(RecordingStores { kernel: kernel(), carried: Arc::clone(&carried) }),
        MEMO_CAPACITY,
    );
    let s = febe.bootstrap_session();
    let attestation =
        Attestation::new(1, vec![0xA5]).expect("a non-zero tag over a non-empty blob");
    let doc = addr(&[1, 0, 1, 0, 1]);
    let buildable_edit = Op::EditLink {
        original: doc.clone(),
        successor: SuccessorSpec {
            from: vec![].into(),
            to: vec![].into(),
            ty: SlotArg::Addrs(vec![doc.clone()]),
        },
        d_s: doc.clone(),
        d_a: doc,
    };
    let writes = crate::request::tests::all_ops()
        .into_iter()
        .filter_map(|(op, is_read)| (!is_read).then_some(op))
        .filter(|op| !matches!(op, Op::EditLink { .. }))
        .chain([buildable_edit]);
    let mut seen = 0;
    for op in writes {
        let kind = op.kind();
        let _ = febe.execute(s, Request { attest: Some(attestation.clone()), ..Request::from(op) });
        let reached = std::mem::take(&mut *carried.lock());
        let plain_driver = matches!(
            kind,
            OpKind::Delegate | OpKind::RegisterNode | OpKind::Stage
        );
        let expected = if plain_driver { Vec::new() } else { vec![attestation.clone()] };
        assert_eq!(reached, expected, "{kind:?}");
        seen += 1;
    }
    assert_eq!(seen, 20, "every write, EDITLINK once");
}

// ── the store-backed tests of `successor` and `publication` ──
//
// They sit here rather than beside the code they test: each builds its
// fixture through `OperationSurface::execute`, which the module order lets
// only `operation`, the last module, name, and each reads the surface's
// private `stores` for the snapshot it hands the function under test.

/// The principal [`fragmented_draft`]'s account is delegated to.
const DRAFT_OWNER: PrincipalId = PrincipalId(7);

/// A draft in a delegated account, driven through `execute`: three elements
/// with the middle one deleted, so one spec over its first two positions
/// resolves to TWO spans — and then its whole extent copied onto its own tail
/// `doublings` times. Each copy doubles the ispans, the seam between one copy
/// and the next joining two I-addresses no ispan coalesces across, so the draft
/// ends at `2^(doublings + 1)` ispans of one position each.
fn fragmented_draft(febe: &OperationSurface<World>, doublings: u32) -> Address {
    let issue = |session: SessionId, op: Op| match febe.execute(session, Request::from(op)) {
        Response::Rejected(rej) => panic!("the fixture's requests are answered: {rej}"),
        answered => answered,
    };
    let boot = febe.bootstrap_session();
    let Response::MaybeAddr { addr: Some(prefix), .. } =
        issue(boot, Op::NextAccountPrefix { parent: addr(&[1]) })
    else {
        panic!("the genesis node has a delegable next-form prefix");
    };
    let Response::AckAddr { addr: account, .. } =
        issue(boot, Op::Delegate { new_prefix: prefix.tumbler().clone(), new_id: DRAFT_OWNER })
    else {
        panic!("the bootstrap session delegates the prefix");
    };
    let owner = febe.open_session(DRAFT_OWNER);
    // Each edit is typed against the owner's own last ack on the draft
    // (skep #442): the mint's, then each write's in turn.
    let Response::AckAddr { addr: doc, at: mut typed, .. } =
        issue(owner, Op::CreateNewDocument { account, published: Some(false) })
    else {
        panic!("the owner mints a draft");
    };
    let insert = Op::Insert {
        doc: doc.clone(),
        at: VPos::content(Nat::from(1u32)),
        values: [b'a', b'b', b'c'].map(|b| Val::new(vec![b])).to_vec(),
        deposit: Deposit::Undeclared,
        as_of: typed,
    };
    let Response::AckAddr { at, .. } = issue(owner, insert) else {
        panic!("the owner fills its draft");
    };
    typed = at;
    let p = VPos::content(Nat::from(2u32));
    let deleted = issue(owner, Op::Delete { doc: doc.clone(), p, width: Nat::from(1u32), as_of: typed });
    let Response::Ack { at, .. } = deleted else {
        panic!("the owner deletes the middle element");
    };
    typed = at;
    for k in 0..doublings {
        let extent = 2u32 << k;
        let whole = Span::new(tum(&[1, 1]), tum(&[0, extent]))
            .unwrap_or_else(|_| panic!("well-formed test span"));
        let copy = Op::Copy {
            doc: doc.clone(),
            at: VPos::content(Nat::from(extent + 1)),
            specs: vec![VSpec { source: doc.clone(), span: whole }],
            as_of: typed,
        };
        let Response::Ack { at, .. } = issue(owner, copy) else {
            panic!("the owner doubles its draft");
        };
        typed = at;
    }
    doc
}

/// THE READ BY IDENTITY AND THE CONTENT FRONTIER (AUTH-6.38–6.40; the media
/// record's "THE READ BY IDENTITY"; M-I2 (a), (h); ms3-1), driven through
/// `execute` over the draft [`fragmented_draft`] mints — three values, the
/// middle one DELETED from the arrangement. The owner's read by identity
/// over the draft's first four I-positions answers every value the draft
/// minted — the un-arranged middle one included, the reach ruled under no
/// floor — as one stretch, and nothing at the fourth, never minted; a link
/// position holds nothing too; the frontier is the mint count plus one, and one past a copy
/// (which mints nothing) still. THE SHAPE REFUSAL names the span's index
/// before any consult (a document's own address, a zero width); THE BUDGET
/// refuses a span past `MAX_DELIVERY_ITEMS` whole, before any address is
/// expanded; and THE DERIVED CONSULT answers WITHHELD naming the DERIVED
/// document — never a per-address item — where the supplied predicate
/// refuses it, the frontier read the same on its NAMED one, and a document
/// M3 never registered `DocNotRegistered` at the frontier, past the
/// consult. Every answer reports the snapshot's coordinate.
#[test]
fn the_read_by_identity_reaches_every_minted_value_and_withholds_on_the_derived_home() {
    let febe = surface();
    let doc = fragmented_draft(&febe, 1);
    let owner = febe.open_session(DRAFT_OWNER);
    let head = febe.log_position();
    let elem = |ordinal: u32| {
        skep_address::elem_addr(skep_address::ElemPos {
            doc: doc.clone(),
            subspace: skep_address::content_subspace(),
            ordinal: Nat::from(ordinal),
        })
        .expect("a content address")
    };
    let span = |start: Address, width: u32| AskedIspan { start, width: Nat::from(width) };
    let read = |spans: Vec<AskedIspan>| febe.execute(owner, Request::from(Op::RetrieveI { spans }));

    let Response::IDelivery { items, as_of } = read(vec![span(elem(1), 4)]) else {
        panic!("the owner's read by identity answers")
    };
    assert_eq!(as_of, head, "the snapshot's coordinate");
    assert_eq!(
        items,
        vec![
            IItem { at: elem(1), width: Nat::from(3u32), value: IValue::Bytes(b"abc".to_vec()) },
            IItem { at: elem(4), width: Nat::from(1u32), value: IValue::Absent },
        ],
        "every minted value in one stretch, the deleted `b` included; the fourth never minted"
    );
    // Two spans concatenate in span order; a link position is `None`.
    let link = skep_address::elem_addr(skep_address::ElemPos {
        doc: doc.clone(),
        subspace: skep_address::link_subspace(),
        ordinal: Nat::from(1u32),
    })
    .expect("a link address");
    let Response::IDelivery { items, .. } = read(vec![span(elem(3), 1), span(link.clone(), 1)])
    else {
        panic!("two spans answer")
    };
    assert_eq!(items.len(), 2);
    assert_eq!(items[0], IItem { at: elem(3), width: Nat::from(1u32), value: IValue::Bytes(b"c".to_vec()) });
    assert_eq!(
        items[1],
        IItem { at: link, width: Nat::from(1u32), value: IValue::Absent },
        "M4 holds content-subspace elements alone"
    );

    // The frontier: three minted, so the next ordinal is four — the copy
    // doubled the arrangement and minted nothing.
    let Response::Frontier { next, as_of } =
        febe.execute(owner, Request::from(Op::ContentFrontier { doc: doc.clone() }))
    else {
        panic!("the frontier read answers")
    };
    assert_eq!((next, as_of), (Nat::from(4u32), head));

    // The shape refusal, by index, before any consult.
    let shape = rejected(read(vec![span(elem(1), 1), span(doc.clone(), 1)]));
    assert_eq!(
        (shape.code, shape.site.as_ref().and_then(|s| s.index)),
        (RejectCode::NotContentSubspace, Some(1))
    );
    let zero = rejected(read(vec![span(elem(1), 0)]));
    assert_eq!(
        (zero.code, zero.site.as_ref().and_then(|s| s.index)),
        (RejectCode::EmptyWidth, Some(0))
    );
    // The budget: refused whole, no site.
    let wide = rejected(read(vec![span(elem(1), skep_retrieval::MAX_DELIVERY_ITEMS as u32 + 1)]));
    assert_eq!((wide.code, wide.site), (RejectCode::TooManyItems, None));
    assert!(
        matches!(
            read(vec![span(elem(1), skep_retrieval::MAX_DELIVERY_ITEMS as u32)]),
            Response::IDelivery { .. }
        ),
        "a span exactly at the budget is answered"
    );

    // The derived consult: a supplied predicate refusing the draft answers
    // WITHHELD naming the DERIVED document, and the frontier read the same
    // on its named one; a registered document is reached, so the frontier
    // of one M3 never registered is `DocNotRegistered`, past the consult.
    let refused = doc.clone();
    let gated = surface().with_read_predicate(move |_, d: &Address| *d != refused);
    let gated_doc = fragmented_draft(&gated, 0);
    assert_eq!(gated_doc, doc, "the two surfaces mint one address sequence");
    let gated_owner = gated.open_session(DRAFT_OWNER);
    let withheld = rejected(
        gated.execute(gated_owner, Request::from(Op::RetrieveI { spans: vec![span(elem(1), 2)] })),
    );
    assert_eq!(withheld.code, RejectCode::Withheld);
    assert_eq!(withheld.disposition, Disposition::Reorder);
    assert_eq!(
        withheld.site.as_ref().and_then(|s| s.addr.clone()),
        Some(doc.clone()),
        "naming the derived home"
    );
    assert!(withheld.detail.is_none());
    let withheld = rejected(
        gated.execute(gated_owner, Request::from(Op::ContentFrontier { doc: doc.clone() })),
    );
    assert_eq!(
        (withheld.code, withheld.site.as_ref().and_then(|s| s.addr.clone())),
        (RejectCode::Withheld, Some(doc.clone()))
    );
    let unregistered = addr(&[1, 0, 1, 0, 99]);
    let rej =
        rejected(febe.execute(owner, Request::from(Op::ContentFrontier { doc: unregistered })));
    assert_eq!(rej.code, RejectCode::DocNotRegistered);
    assert_eq!(febe.log_position(), head, "no read moves the log");
}

/// §4, the build a DEFERRED write gets: where the door did not judge the
/// write, EDITLINK's successor slot is never refused for its span budget —
/// that verdict is M7's, after its home gate — and stops ONE span past it, so
/// M7 is certain to refuse it and the build's own peak stays one slot's
/// worth however many specs follow. Where the door judged, the same slot is
/// refused as it crosses, naming the slot. A slot exactly at the budget is
/// an ordinary slot under both.
#[test]
fn an_unjudged_successor_slot_stops_one_span_past_the_budget() {
    let febe = surface();
    let doc = fragmented_draft(&febe, 0);
    let snap = febe.stores.kernel().snapshot();
    let (m3, m5) = (snap.world().m3(), snap.world().m5());
    let two_spans = || VSpec {
        source: doc.clone(),
        span: Span::new(tum(&[1, 1]), tum(&[0, 2]))
            .unwrap_or_else(|_| panic!("well-formed test span")),
    };
    assert_eq!(m5.resolve(&doc, &two_spans().span).len(), 2, "premise: two spans per spec");
    let successor = |specs: usize| SuccessorSpec {
        from: vec![two_spans(); specs].into(),
        to: vec![].into(),
        ty: SlotArg::Addrs(vec![doc.clone()]),
    };

    // Twice the budget's worth of specs: the slot crosses at the halfway
    // spec, and every spec after it resolves nothing more.
    let over = successor(MAX_SLOT_SPANS);
    let unjudged = successor_link(m3, m5, &over, Judgment::Unjudged)
        .expect("an unjudged build leaves the budget to the store");
    assert_eq!(unjudged.from_slot().len(), MAX_SLOT_SPANS + 1, "one span past, and no further");
    let refused = successor_link(m3, m5, &over, Judgment::Judged)
        .expect_err("a judged build refuses as the slot crosses");
    assert_eq!(refused.code, RejectCode::SlotTooLarge);
    assert_eq!(refused.site.and_then(|s| s.slot), Some(FROM), "the slot is named");

    // Exactly at the budget: an ordinary slot, whoever answers the budget.
    let at_cap = successor(MAX_SLOT_SPANS / 2);
    for judgment in [Judgment::Judged, Judgment::Unjudged] {
        let link = successor_link(m3, m5, &at_cap, judgment).expect("a slot at the budget");
        assert_eq!(link.from_slot().len(), MAX_SLOT_SPANS, "{judgment:?}");
    }
}

/// §4, a successor slot whose specs keep nothing. A spec opening past its
/// source's arranged end reaches that end by the ispan-list's own sums and
/// reads no ispan, so a slot of such specs costs a lookup a spec whatever the
/// source's fragmentation, and no budget prices a walk to the span: the slot
/// is built empty, whoever answers the budget and however many specs it
/// holds — over a source of 2,048 ispans, a count whose product with those
/// ispans passes a quarter of a million, and the most a request's list
/// carries. The span budget stays the slot's one budget.
#[test]
fn a_successor_slot_of_specs_that_keep_nothing_is_built_empty_whatever_its_source_holds() {
    let febe = surface();
    let doc = fragmented_draft(&febe, 10);
    let snap = febe.stores.kernel().snapshot();
    let (m3, m5) = (snap.world().m3(), snap.world().m5());
    let ispan_count = m5.content_ispan_count(&doc);
    assert_eq!(ispan_count, 2048, "premise: the source holds 2048 ispans");
    let past_the_end = || VSpec {
        source: doc.clone(),
        span: Span::new(tum(&[1, 2049]), tum(&[0, 1]))
            .unwrap_or_else(|_| panic!("well-formed test span")),
    };
    assert!(m5.resolve(&doc, &past_the_end().span).is_empty(), "premise: each spec keeps nothing");
    let successor = |specs: usize| SuccessorSpec {
        from: vec![past_the_end(); specs].into(),
        to: vec![].into(),
        ty: SlotArg::Addrs(vec![doc.clone()]),
    };
    for specs in [129, MAX_SLOT_SPANS + 1] {
        assert!(specs * ispan_count > 1 << 18, "premise: the specs' count times the source's ispans");
        for judgment in [Judgment::Judged, Judgment::Unjudged] {
            let link = successor_link(m3, m5, &successor(specs), judgment).expect("a slot of specs that keep nothing");
            assert!(link.from_slot().is_empty(), "{specs} specs, {judgment:?}");
        }
    }
}

/// PUB-8.12 / PUB-2.15, at `publication::birth_version`: the birth version is
/// the DOCUMENT's, whatever address of it is asked. A version member answers
/// its trunk's — the address the first `version` minted, with the content it
/// was born with — and never the opening address of its own namespace, which no
/// mint produced. A document whose chain has no member answers none, and so
/// does an address of another tier, which anchors no chain.
#[test]
fn a_version_member_answers_its_trunks_birth_version() {
    let febe = surface();
    let issue = |session: SessionId, op: Op| match febe.execute(session, Request::from(op)) {
        Response::Rejected(rej) => panic!("the fixture's requests are answered: {rej}"),
        answered => answered,
    };
    let boot = febe.bootstrap_session();
    let Response::MaybeAddr { addr: Some(prefix), .. } =
        issue(boot, Op::NextAccountPrefix { parent: addr(&[1]) })
    else {
        panic!("the genesis node has a delegable next-form prefix");
    };
    let Response::AckAddr { addr: account, .. } =
        issue(boot, Op::Delegate { new_prefix: prefix.tumbler().clone(), new_id: DRAFT_OWNER })
    else {
        panic!("the bootstrap session delegates the prefix");
    };
    let owner = febe.open_session(DRAFT_OWNER);
    let mint = |published: bool| {
        let op = Op::CreateNewDocument { account: account.clone(), published: Some(published) };
        match issue(owner, op) {
            Response::AckAddr { addr, at, .. } => (addr, at),
            other => panic!("the owner mints a document: {other:?}"),
        }
    };
    let (edition, minted_at) = mint(true);
    let (draft, _) = mint(false);
    // The deposit is typed against the owner's own last ack on the edition:
    // its mint's (skep #442).
    let deposit = Op::Insert {
        doc: edition.clone(),
        at: VPos::content(Nat::from(1u32)),
        values: [b'a', b'b', b'c'].map(|b| Val::new(vec![b])).to_vec(),
        deposit: Deposit::Declared(deposit_class_types()[0].clone()),
        as_of: minted_at,
    };
    assert!(matches!(issue(owner, deposit), Response::AckAddr { .. }), "the owner deposits");
    let Response::AckAddr { addr: member, .. } =
        issue(owner, Op::Version { d_src: edition.clone(), published: None })
    else {
        panic!("the owner versions its edition");
    };

    let snap = febe.stores.kernel().snapshot();
    let (m3, m5) = (snap.world().m3(), snap.world().m5());
    let born = Some(BirthVersion { addr: member.clone(), extent: Nat::from(3u32) });
    assert_eq!(birth_version(m3, m5, &edition), born, "the trunk answers its chain's opening");
    assert_eq!(
        birth_version(m3, m5, &member),
        born,
        "a member answers its trunk's birth version, never its own namespace's opening address"
    );
    assert_eq!(birth_version(m3, m5, &draft), None, "a chain with no member has no birth version");
    assert_eq!(birth_version(m3, m5, &account), None, "no tier but a document's anchors a chain");
}

/// The positions an answer's items hold, each as an item one position wide:
/// a byte of a stretch at the stretch's address and its offset, a composite
/// value at its one address, and each position of a stretch holding nothing.
fn by_position(items: &[IItem]) -> Vec<IItem> {
    let one = Nat::from(1u32);
    let mut out = Vec::new();
    for item in items {
        let width = u64::try_from(&item.width).expect("a small width");
        if let IValue::Bytes(bytes) = &item.value {
            assert_eq!(bytes.len() as u64, width, "a stretch of bytes is a byte a position: {item:?}");
        }
        if let IValue::Atom(_) = &item.value {
            assert_eq!(width, 1, "a composite value is one position: {item:?}");
        }
        assert!(width > 0, "an item of no position: {item:?}");
        for k in 0..width {
            let at = skep_address::validate(skep_address::shift(item.at.tumbler(), &Nat::from(k))).expect("an address of the stretch");
            let value = match &item.value {
                IValue::Bytes(bytes) => IValue::Bytes(vec![bytes[k as usize]]),
                other => other.clone(),
            };
            out.push(IItem { at, width: one.clone(), value });
        }
    }
    out
}

/// A READ BY IDENTITY ANSWERS STRETCHES, AND ITS POSITIONS ARE THE
/// PER-POSITION READS (AUTH-6.38–6.40). A draft minted two bytes, a
/// composite value, two bytes that are no UTF-8 and a byte, in one write,
/// then two bytes in a second, and nothing after them. Over every span of
/// its first twelve I-positions — the last four never minted — and over
/// two-span reads of them, the answer's items, each expanded by its width,
/// are the items reads of one position apiece answer, in order: an oracle
/// no stretch enters. And the items are maximal: the bytes that follow one
/// another are one item, whichever write stored them, the composite value
/// is an item of its own between them, the positions holding nothing are
/// one item, and no item runs from one span into the next. A link position
/// holds nothing, in its own item, and a read past the budget's positions
/// is refused whole.
#[test]
fn a_read_by_identity_answers_stretches_whose_positions_are_the_per_position_reads() {
    let febe = surface();
    let issue = |session: SessionId, op: Op| match febe.execute(session, Request::from(op)) {
        Response::Rejected(rej) => panic!("the fixture's requests are answered: {rej}"),
        answered => answered,
    };
    let boot = febe.bootstrap_session();
    let Response::MaybeAddr { addr: Some(prefix), .. } = issue(boot, Op::NextAccountPrefix { parent: addr(&[1]) }) else { panic!("a delegable prefix") };
    let Response::AckAddr { addr: account, .. } = issue(boot, Op::Delegate { new_prefix: prefix.tumbler().clone(), new_id: DRAFT_OWNER }) else { panic!("delegated") };
    let owner = febe.open_session(DRAFT_OWNER);
    let Response::AckAddr { addr: doc, at: typed, .. } = issue(owner, Op::CreateNewDocument { account, published: Some(false) }) else { panic!("a draft") };
    let byte = |b: u8| Val::new(vec![b]);
    let first = vec![byte(b'a'), byte(b'b'), Val::new(b"chunk".to_vec()), byte(0xe2), byte(0x28), byte(b'c')];
    let Response::AckAddr { at: typed, .. } = issue(owner, Op::Insert { doc: doc.clone(), at: VPos::content(Nat::from(1u32)), values: first, deposit: Deposit::Undeclared, as_of: typed }) else { panic!("the first write") };
    let second = Op::Insert { doc: doc.clone(), at: VPos::content(Nat::from(7u32)), values: vec![byte(b'd'), byte(b'e')], deposit: Deposit::Undeclared, as_of: typed };
    assert!(matches!(issue(owner, second), Response::AckAddr { .. }), "the second write");
    let elem = |subspace: Nat, ordinal: u32| skep_address::elem_addr(skep_address::ElemPos { doc: doc.clone(), subspace, ordinal: Nat::from(ordinal) }).expect("an element address");
    let content = |ordinal: u32| elem(skep_address::content_subspace(), ordinal);
    let span = |start: Address, width: u32| AskedIspan { start, width: Nat::from(width) };
    let read = |spans: Vec<AskedIspan>| match febe.execute(owner, Request::from(Op::RetrieveI { spans })) {
        Response::IDelivery { items, .. } => items,
        other => panic!("the owner's read by identity answers: {other:?}"),
    };
    // The whole of it, pinned: two bytes; the composite value; the three
    // bytes of the first write and the two of the second, one stretch; and
    // the four positions never minted.
    let w = |n: u32| Nat::from(n);
    assert_eq!(
        read(vec![span(content(1), 12)]),
        vec![
            IItem { at: content(1), width: w(2), value: IValue::Bytes(b"ab".to_vec()) },
            IItem { at: content(3), width: w(1), value: IValue::Atom(Val::new(b"chunk".to_vec())) },
            IItem { at: content(4), width: w(5), value: IValue::Bytes(vec![0xe2, 0x28, b'c', b'd', b'e']) },
            IItem { at: content(9), width: w(4), value: IValue::Absent },
        ],
        "one item a stretch: bytes, the composite value alone, the bytes of two writes joined, and the positions holding nothing"
    );
    // The oracle: a read of one position apiece.
    let one_by_one = |start: u32, width: u32| -> Vec<IItem> { (start..start + width).flat_map(|ordinal| read(vec![span(content(ordinal), 1)])).collect() };
    for at in 1..=12u32 {
        assert_eq!(one_by_one(at, 1).len(), 1, "one position, one item");
    }
    let maximal = |items: &[IItem]| {
        for pair in items.windows(2) {
            let follows = skep_address::shift(pair[0].at.tumbler(), &pair[0].width) == *pair[1].at.tumbler();
            let alike = matches!((&pair[0].value, &pair[1].value), (IValue::Bytes(_), IValue::Bytes(_)) | (IValue::Absent, IValue::Absent));
            assert!(!(follows && alike), "two items one stretch would hold: {pair:?}");
        }
    };
    let mut asked = 0u32;
    for start in 1..=12u32 {
        for width in 1..=13 - start {
            let items = read(vec![span(content(start), width)]);
            assert_eq!(by_position(&items), one_by_one(start, width), "the span of {width} from {start}");
            maximal(&items);
            asked += 1;
            // Beside a second span: each span's items its own, none joined
            // across the two, though the second runs on from the first.
            let second = (start + width, 12u32.saturating_sub(start + width - 1).min(3));
            if second.1 > 0 {
                let both = read(vec![span(content(start), width), span(content(second.0), second.1)]);
                let (of_first, of_second) = (read(vec![span(content(start), width)]), read(vec![span(content(second.0), second.1)]));
                assert_eq!(both, [of_first, of_second].concat(), "two spans: each one's items, in span order");
            }
        }
    }
    assert_eq!(asked, 78, "every span of the twelve positions");
    // A link position holds nothing, in an item of its own beside content.
    let link = elem(skep_address::link_subspace(), 1);
    assert_eq!(
        read(vec![span(content(8), 1), span(link.clone(), 2)]),
        vec![IItem { at: content(8), width: w(1), value: IValue::Bytes(b"e".to_vec()) }, IItem { at: link, width: w(2), value: IValue::Absent }]
    );
    // The budget is the positions read, whatever the items would number.
    let budget = skep_retrieval::MAX_DELIVERY_ITEMS as u32;
    assert_eq!(read(vec![span(content(1), budget)]).len(), 4, "the budget's positions: four items");
    let past = rejected(febe.execute(owner, Request::from(Op::RetrieveI { spans: vec![span(content(1), budget), span(content(1), 1)] })));
    assert_eq!((past.code, past.site), (RejectCode::TooManyItems, None), "one position past the budget, in two spans: refused whole");
}
