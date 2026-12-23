//! The demand side (M10): the assembled `World` satisfies
//! `OperationSurface<W>`'s bounds as written, and the engine's
//! `Stores<World>` factory drives the real request lifecycle. A short
//! bootstrap→delegate→create→insert→retrieve round-trip is enough — M10's own
//! suite owns the lifecycle semantics; this proves the assembly plugs in.

use crate::common;

use std::sync::Arc;

use common::*;
use skep_address::Address;
use skep_arrangement::Deposit;
use skep_engine::{Engine, EngineStores, Kernel, World};
use skep_febe::{Disposition, Op, OperationSurface, RejectCode, Request, Response, SessionId};
use skep_namespace::PrincipalId;
use skep_retrieval::Spec;
use tempfile::tempdir;

fn ack_addr(r: Response) -> Address {
    match r {
        Response::AckAddr { addr, .. } => addr,
        Response::Rejected(rej) => panic!("rejected: {rej:?}"),
        _ => panic!("expected AckAddr"),
    }
}

/// [`USER`]'s account under the genesis node, made through the surface: the
/// bootstrap session asks for the next prefix and delegates it.
#[track_caller]
fn account_through(febe: &OperationSurface<World>) -> Address {
    let boot_session = febe.bootstrap_session();
    let prefix = match febe.execute(
        boot_session,
        Request::from(Op::NextAccountPrefix { parent: node1() }),
    ) {
        Response::MaybeAddr { addr: Some(a), .. } => a,
        Response::Rejected(rej) => panic!("rejected: {rej:?}"),
        _ => panic!("expected MaybeAddr"),
    };
    ack_addr(febe.execute(
        boot_session,
        Request::from(Op::Delegate { new_prefix: prefix.tumbler().clone(), new_id: USER }),
    ))
}

/// One document in `account`, minted through the surface.
#[track_caller]
fn mint_through(
    febe: &OperationSurface<World>,
    session: SessionId,
    account: &Address,
    published: Option<bool>,
) -> Address {
    ack_addr(febe.execute(
        session,
        Request::from(Op::CreateNewDocument { account: account.clone(), published }),
    ))
}

/// The one value `w`, inserted through the surface at `doc`'s first position
/// as of `engine`'s head.
#[track_caller]
fn insert_w(febe: &OperationSurface<World>, engine: &Engine, session: SessionId, doc: &Address) {
    ack_addr(febe.execute(
        session,
        Request::from(Op::Insert {
            doc: doc.clone(),
            at: vp(1, 1),
            values: vals(b"w"),
            deposit: Deposit::Undeclared,
            as_of: engine.kernel().current_seq(),
        }),
    ));
}

/// The surface's answer to a read of `doc`'s first `width` positions.
fn read(
    febe: &OperationSurface<World>,
    session: SessionId,
    doc: &Address,
    width: u32,
) -> Response {
    let specs = vec![Spec { doc: doc.clone(), span: vspan(1, 1, width) }];
    febe.execute(session, Request::from(Op::RetrieveV { specs, longest_value: None }))
}

#[track_caller]
fn assert_delivers(answer: Response, expected: &[u8]) {
    match answer {
        Response::Delivery { items, .. } => {
            assert_eq!(delivered_bytes(&items), vec![expected.to_vec()]);
        }
        Response::Rejected(rej) => panic!("rejected: {rej:?}"),
        _ => panic!("expected Delivery"),
    }
}

#[test]
fn engine_world_satisfies_the_febe_demand() {
    let engine = mem_engine();
    let febe = surface_of(&engine);
    let acct = account_through(&febe);

    let session = febe.open_session(USER);
    // A DRAFT (explicit `false`): the account's flagless first mint would
    // be its published home, which takes no in-place edit (PUB-2.11).
    let doc = mint_through(&febe, session, &acct, Some(false));
    insert_w(&febe, &engine, session, &doc);
    assert_delivers(read(&febe, session, &doc, 1), b"w");
}

/// The read surface through the demand side (PUB round 2, lane 3.3): M10 builds
/// its per-request predicate off `ReadableWorld`, which the assembled `World`
/// implements with the engine's own `readable` (published ∨ subtree ∨ grant,
/// PUB-1.31). So over this engine a private draft is delivered to its owner and
/// answers WITHHELD — `reorder`, `site.addr` the document, no `detail`
/// (PUB-8.4, PUB-8.5) — to the guest session and to a principal outside
/// the owner's subtree, while the account's published home answers every
/// class. The predicate's clauses are `tests/grants.rs`'s; what this pins is
/// that `OperationSurface<World>` reaches them at all.
#[test]
fn m10_s_read_surface_answers_through_the_engine_s_predicate() {
    let engine = mem_engine();
    let febe = surface_of(&engine);
    let acct = account_through(&febe);
    let owner = febe.open_session(USER);
    // The flagless first mint is the account's HOME, born published
    // (PUB-8.21); the second is a private draft.
    let home = mint_through(&febe, owner, &acct, None);
    let draft = mint_through(&febe, owner, &acct, None);
    insert_w(&febe, &engine, owner, &draft);

    let assert_withheld = |resp: Response, doc: &Address| match resp {
        Response::Rejected(rej) => {
            assert_eq!(rej.code, RejectCode::Withheld, "{rej:?}");
            assert_eq!(rej.disposition, Disposition::Reorder, "{rej:?}");
            assert_eq!(rej.site.as_ref().and_then(|s| s.addr.as_ref()), Some(doc), "{rej:?}");
            assert!(rej.detail.is_none(), "withheld carries no detail: {rej:?}");
        }
        _ => panic!("expected the withheld rejection for {doc}"),
    };

    // SUBTREE — the owner reads its own draft.
    match read(&febe, owner, &draft, 1) {
        Response::Delivery { items, .. } => {
            assert_eq!(delivered_bytes(&items), vec![b"w".to_vec()]);
        }
        Response::Rejected(rej) => panic!("the owner was refused its own draft: {rej:?}"),
        _ => panic!("expected Delivery"),
    }
    // GUEST — M10's guest session carries no principal (the session the
    // daemon hands a request with none): the guest predicate is published
    // alone.
    let guest = SessionId::GUEST;
    assert_withheld(read(&febe, guest, &draft, 1), &draft);
    // NON-ENTITLED — a bound principal outside the owner's subtree, no grant.
    let stranger = febe.open_session(PrincipalId(77));
    assert_withheld(read(&febe, stranger, &draft, 1), &draft);
    // The published home answers both classes — a span set (empty, nothing
    // deposited), never a withheld answer: a published document never
    // answers withheld (PUB-6.3).
    for session in [guest, stranger] {
        match febe.execute(session, Request::from(Op::RetrieveDocVSpanSet { doc: home.clone() })) {
            Response::SpanSet { .. } => {}
            Response::Rejected(rej) => panic!("the published home was refused: {rej:?}"),
            _ => panic!("expected SpanSet"),
        }
    }
}

/// The other kernel `EngineStores` serves: a throwaway one rooted at a world
/// `Engine::world_at` reconstructed, which is how a daemon answers a
/// historical read. Assembled here out of the engine's own parts: the factory
/// supplies the kernel, M10's provided `Stores` bodies build the drivers over
/// it, and the reconstruction discharges the factory's precondition, since
/// `Engine::world_at` returns a world that satisfies `World`'s invariant.
#[test]
fn engine_stores_serves_a_kernel_rooted_at_a_reconstructed_world() {
    let dir = tempdir().expect("tempdir");
    let engine = Engine::open(fsync_cfg(dir.path())).expect("fsync open");
    let (_acct, doc) = setup_draft(&engine);
    insert(&engine, OWNER, &doc, 1, vals(b"x"), Deposit::Undeclared).expect("insert succeeds");

    let past = engine.kernel().current_seq();
    insert(&engine, OWNER, &doc, 2, vals(b"y"), Deposit::Undeclared).expect("insert succeeds");

    let world = engine.world_at(past).expect("a committed boundary answers");
    let kernel = Kernel::open(mem_cfg(), world).expect("an in-memory open runs no recovery");
    let febe: OperationSurface<World> = OperationSurface::new(
        Box::new(EngineStores::new(Arc::new(kernel))),
        std::num::NonZeroUsize::MIN,
    );
    let session = febe.open_session(USER);

    assert_delivers(read(&febe, session, &doc, 1), b"x");

    // …and it is the PAST: the value committed after `past` is not in it. A
    // reconstruction that came back holding it would read as the head.
    if let Response::Delivery { items, .. } = read(&febe, session, &doc, 2) {
        assert_ne!(
            delivered_bytes(&items).len(),
            2,
            "the reconstructed world must not hold the head's second value"
        );
    }
}
