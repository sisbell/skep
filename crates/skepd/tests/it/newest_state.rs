//! A file tree's newest state, told alike by a reader over the wire and by
//! the board itself (CHANGE-SETS-1346): one set of cases, each written
//! through a running daemon, read there by the client's own reader, and then
//! asked of the world the stopped daemon left in its directory.
//!
//! The cases are the odd ones, where two rules would part: a second first
//! state, two on one, a link typed as more than a snapshot or as less, one
//! made over another tree's state, and none at all. Each stands in a
//! published tree, whose chain a reader keeps and goes on with, and in a
//! private one, which it reads afresh.

use std::path::Path;

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::parse_address;
use skep_client::board::frames::{T_PIECE, T_SNAPSHOT, T_TREE_DESIGNATION};
use skep_client::tree::home;
use skep_client::tree::read::{Notice, Reader, Refusal};
use skep_client::{Board, Origin, PlainHttp, Token};
use skep_engine::{
    BurnedSeqPolicy, CheckpointPolicy, Durability, Engine, KernelConfig, SaltSource,
};

use crate::common::{
    acked_addr, claimant_sessions, expect_resp, nullify_frame, op, owner_draft, published_edition,
    typed_link, typed_link_frame, CLAIMANT_ACCOUNT, CLAIMANT_DOC1,
};

/// A state family's parent, which types no snapshot.
const T_TREE_STATE: &str = "1.1.0.1.0.1.0.3.31";
/// A type beneath a snapshot's.
const T_UNDER_A_SNAPSHOT: &str = "1.1.0.1.0.1.0.3.31.1.1";

/// One link of a case: what it is called there, its types, and which link it
/// is made over. [`ELSEWHERE`] is a state of another tree.
type Landed = (&'static str, &'static [&'static str], Option<&'static str>);

/// The newest state of a second tree, by the name a case gives it.
const ELSEWHERE: &str = "elsewhere";

const ONE: &[&str] = &[T_SNAPSHOT];

/// A case: its name, its links in the order they land, and those that count.
struct Case {
    name: &'static str,
    links: &'static [Landed],
    count: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case { name: "none", links: &[], count: &[] },
    Case { name: "a piece and no snapshot", links: &[("a", &[T_PIECE], None)], count: &[] },
    Case { name: "one that lost a race", links: &[("a", ONE, None), ("b", ONE, Some("a")), ("c", ONE, Some("a"))], count: &["a", "b"] },
    Case {
        name: "on from the winner, and on from the loser",
        links: &[("a", ONE, None), ("b", ONE, Some("a")), ("c", ONE, Some("a")), ("d", ONE, Some("c")), ("e", ONE, Some("b"))],
        count: &["a", "b", "e"],
    },
    Case {
        name: "a second that replaces nothing",
        links: &[("a", ONE, None), ("b", ONE, None), ("c", ONE, Some("b")), ("d", ONE, Some("a"))],
        count: &["a", "d"],
    },
    Case {
        name: "typed as a snapshot and a piece",
        links: &[("a", ONE, None), ("b", &[T_SNAPSHOT, T_PIECE], Some("a")), ("c", ONE, Some("b")), ("d", ONE, Some("a"))],
        count: &["a", "d"],
    },
    Case {
        name: "typed as a snapshot twice",
        links: &[("a", &[T_SNAPSHOT, T_SNAPSHOT], None), ("b", ONE, None), ("c", &[T_SNAPSHOT, T_SNAPSHOT], Some("b"))],
        count: &["b"],
    },
    Case {
        name: "typed at the parent, and beneath a snapshot",
        links: &[("a", &[T_TREE_STATE], None), ("b", &[T_UNDER_A_SNAPSHOT], None), ("c", ONE, None), ("d", &[T_TREE_STATE], Some("c")), ("e", &[T_UNDER_A_SNAPSHOT], Some("c"))],
        count: &["c"],
    },
    Case { name: "the first replaces another tree's", links: &[("a", ONE, Some(ELSEWHERE)), ("b", ONE, Some("a"))], count: &[] },
    Case {
        name: "a later one replaces another tree's",
        links: &[("a", ONE, None), ("b", ONE, Some(ELSEWHERE)), ("c", ONE, Some("a"))],
        count: &["a", "c"],
    },
];

/// What was said of one tree: the links that count, the last the newest.
struct Told {
    what: String,
    tree: String,
    counted: Vec<String>,
}

/// Lands a link in `tree` and returns its address.
fn land(port: u16, token: &str, tree: &str, types: &[&str], replaces: Option<&str>) -> String {
    let mut frame: Value = serde_json::from_str(&typed_link_frame(tree, &[], &[], types[0])).expect("a frame");
    frame["ty"] = json!({ "addrs": types });
    if let Some(replaces) = replaces {
        frame["replaces"] = json!(replaces);
    }
    acked_addr(&op(port, Some(token), &frame.to_string()))
}

/// The newest state of `tree` by `reader`: `None` where it says there is none.
fn newest(reader: &mut Reader<'_>, tree: &str) -> Option<String> {
    match reader.current(tree) {
        Ok(found) => Some(found.acted.snapshot),
        Err(Refusal::NoState { .. }) => None,
        Err(refusal) => panic!("the newest state of {tree}: {refusal}"),
    }
}

/// Whether `reader` counts the link at `address` among its tree's states.
fn counts(reader: &mut Reader<'_>, address: &str) -> bool {
    match reader.at_address(address) {
        Ok(found) => !found.acted.notices.contains(&Notice::NeverCurrent),
        Err(Refusal::NotASnapshot { .. }) => false,
        Err(refusal) => panic!("the state at {address}: {refusal}"),
    }
}

/// The engine the daemon ran over `dir`, opened with the daemon stopped.
fn engine_over(dir: &Path) -> Engine {
    Engine::open(KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.to_path_buf(),
            retain_checkpoints: 2,
            reclaim: skep_kernel::Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::EveryN(1024),
        salt: SaltSource::Seeded(0),
    })
    .expect("the board opens again")
}

/// Checks that on every case the board and a reader name one newest state.
///
/// Three readers are asked, one that looked after each link, one that comes
/// back after many and one that starts cold; then the list of an account's
/// trees, and the board. All are held to the links written by hand above. Then a private tree's owner takes its newest state back, and all
/// name the one before it.
#[test]
fn the_board_and_every_reader_name_the_same_newest_state() {
    let (dir, sd, port, signed, bare) = claimant_sessions();
    let origin = Origin::parse(&format!("http://127.0.0.1:{port}")).expect("canonical");
    let board = Board::new(origin, PlainHttp::new());
    let owner = Token::parse(&bare).expect("a token");
    let mut told: Vec<Told> = Vec::new();

    for (published, token) in [(true, &signed), (false, &bare)] {
        // A published tree is listed in its account's first document, and a
        // private one in itself.
        let tree = || {
            let tree = if published { published_edition(port, &signed) } else { owner_draft(port, &bare) };
            let listing = if published { CLAIMANT_DOC1 } else { &tree };
            acked_addr(&typed_link(port, token, listing, &[CLAIMANT_DOC1], &[&tree], T_TREE_DESIGNATION));
            tree
        };
        let other = tree();
        let elsewhere = land(port, token, &other, ONE, None);
        for case in CASES {
            let what = format!("{}, {}", case.name, if published { "published" } else { "private" });
            let tree = tree();
            // One reader looks after each link, and one after the first alone,
            // so that it meets the rest at once, a race among them.
            let mut keeping = Reader::new(&board, Some(&owner));
            let mut late = Reader::new(&board, Some(&owner));
            let mut links: Vec<(&str, String)> = vec![(ELSEWHERE, elsewhere.clone())];
            let at = |links: &[(&str, String)], name: &str| links.iter().find(|(known, _)| *known == name).expect("a link of the case").1.clone();
            for (name, types, replaces) in case.links {
                let replaces = replaces.map(|name| at(&links, name));
                links.push((*name, land(port, token, &tree, types, replaces.as_deref())));
                newest(&mut keeping, &tree);
                if links.len() == 2 {
                    newest(&mut late, &tree);
                }
            }
            let counted: Vec<String> = case.count.iter().map(|name| at(&links, name)).collect();
            let mut cold = Reader::new(&board, Some(&owner));
            for (which, reader) in [("one that followed", &mut keeping), ("one that came back late", &mut late), ("a cold one", &mut cold)] {
                assert_eq!(newest(reader, &tree).as_ref(), counted.last(), "{what}: {which}");
                let by_reader: Vec<&String> = links[1..].iter().map(|(_, link)| link).filter(|link| counts(reader, link)).collect();
                assert_eq!(by_reader, counted.iter().collect::<Vec<_>>(), "{what}: {which}");
            }
            told.push(Told { what, tree, counted });
        }
    }

    // A private tree's newest state, taken back by its owner.
    let tree = owner_draft(port, &bare);
    let first = land(port, &bare, &tree, ONE, None);
    let second = land(port, &bare, &tree, ONE, Some(&first));
    expect_resp(&op(port, Some(&bare), &nullify_frame(&tree, &second)), "ack_addr");
    land(port, &bare, &tree, ONE, Some(&second));
    assert_eq!(newest(&mut Reader::new(&board, Some(&owner)), &tree).as_ref(), Some(&first));
    told.push(Told { what: "taken back".into(), tree, counted: vec![first] });

    // The list of an account's trees tells each one's newest state by itself.
    let listed = home::trees(&Reader::new(&board, Some(&owner)), CLAIMANT_ACCOUNT).expect("the list");
    for Told { what, tree, counted } in told.iter().take(2 * CASES.len()) {
        let row = listed.iter().find(|row| row.tree.address == *tree).unwrap_or_else(|| panic!("{what}: not listed"));
        assert_eq!(row.came.snapshot().map(|(snapshot, _)| snapshot), counted.last().map(String::as_str), "{what}: the list");
    }

    sd.shutdown();
    let engine = engine_over(dir.path());
    let snapshot = engine.kernel().snapshot();
    let world = snapshot.world();
    assert_eq!(told.len(), 2 * CASES.len() + 1);
    for Told { what, tree, counted } in told {
        let tree = parse_address(&tree).expect("an address");
        let spelled = |addresses: Vec<Address>| addresses.iter().map(|address| address.tumbler().to_string()).collect::<Vec<_>>();
        assert_eq!(spelled(world.honored_snapshots(&tree)), counted, "{what}: the board");
        assert_eq!(spelled(world.current_snapshot(&tree).into_iter().collect()).first(), counted.last(), "{what}: the board");
    }
}
