//! A file tree's newest state, asked of the board's own world
//! (CHANGE-SETS-1346): `World::honored_snapshots` and
//! `World::current_snapshot` over links written by the real drivers. That a
//! reader over the wire answers the same is the daemon suite's
//! (`skepd`'s `newest_state`).

use crate::common;

use common::*;
use skep_address::Address;
use skep_engine::{Engine, World};
use skep_links::SlotArg;

fn t_snapshot() -> Address {
    addr(&[1, 1, 0, 1, 0, 1, 0, 3, 31, 1])
}

/// Lands a snapshot in `tree`, made over `replaces` where it names one.
fn land(engine: &Engine, tree: &Address, replaces: Option<&Address>) -> Address {
    let (from, to, ty) = (SlotArg::Addrs(vec![]), slot(&element(tree, 1, 1)), slot(&t_snapshot()));
    let visible = World::visible_to(OWNER);
    let links = engine.linkstore(&visible);
    let landed = match replaces {
        Some(replaced) => links.makelink_replacing(OWNER, tree, from, to, ty, replaced),
        None => links.makelink(OWNER, tree, from, to, ty),
    };
    landed.expect("the snapshot lands").0
}

#[test]
fn of_three_states_one_of_which_lost_a_race_the_board_tells_the_newest() {
    let engine = mem_engine();
    let (_, tree) = setup_draft(&engine);
    let honored = || engine.kernel().snapshot().world().honored_snapshots(&tree);
    let current = || engine.kernel().snapshot().world().current_snapshot(&tree);
    assert_eq!((honored(), current()), (vec![], None), "no state yet");
    let first = land(&engine, &tree, None);
    assert_eq!(current(), Some(first.clone()));
    let second = land(&engine, &tree, Some(&first));
    let late = land(&engine, &tree, Some(&first));
    assert_eq!(honored(), [first.clone(), second.clone()], "{late} was made over a state no longer the newest");
    assert_eq!(current(), Some(second.clone()));

    // The chain goes on from the winner; what follows the loser is nothing.
    land(&engine, &tree, Some(&late));
    assert_eq!(current(), Some(second.clone()));
    let third = land(&engine, &tree, Some(&second));
    assert_eq!(honored(), [first, second.clone(), third.clone()]);

    // A private tree's owner may take the newest back; the one before stands.
    engine.linkstore(&World::visible_to(OWNER)).nullify(OWNER, &tree, &third).expect("the owner's own");
    assert_eq!(current(), Some(second));
}

#[test]
fn an_address_that_is_no_document_has_no_state() {
    let engine = mem_engine();
    let (account, tree) = setup_draft(&engine);
    let snapshot = land(&engine, &tree, None);
    let kernel = engine.kernel().snapshot();
    for none in [&node1(), &account, &snapshot, &beneath(&account, [nat(0), nat(99)], "a document nobody made")] {
        assert_eq!(kernel.world().current_snapshot(none), None, "{none}");
    }
}
