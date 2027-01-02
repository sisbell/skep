//! What is shared with every account, page by page (`universal_grants`;
//! PUB-3073 to PUB-3079), over the whole read, M10's page over the engine's
//! walk: on boards drawn by lot the pages together are the whole list, as it
//! is worked out from every stored share; a share that stands while others
//! write comes once; and at a past position all pages are of that position.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::Arc;

use skep_address::{validate, Address, Nat, Tumbler};
use skep_arrangement::Caller;
use skep_engine::{CheckpointPolicy, Durability, Engine, EngineStores, Kernel, KernelConfig, SaltSource, World};
use skep_febe::{Op, OperationSurface, Request, Response, SessionId, UniversalGrant};
use skep_links::SlotArg;
use skep_namespace::{prefix_contains, HasM3, PrincipalId, BOOTSTRAP_PRINCIPAL};
use tempfile::tempdir;

use crate::common::*;

/// The grants class, as a client names it.
fn t_grant() -> Address {
    addr(&[1, 1, 0, 1, 0, 1, 0, 3, 90])
}

/// Everything that is shared with every account in `world`: each stored share, narrowed to
/// what its giver owns, put together by the address it is answered at.
fn whole(world: &World) -> Vec<UniversalGrant> {
    let mut rows: BTreeMap<Address, BTreeSet<Address>> = BTreeMap::new();
    for row in world.universal_grants() {
        let owner = world.m3().effective_owner_prefix(row.content_prefix);
        for issuer in row.issuers {
            let at = if owner == Some(issuer) {
                row.content_prefix
            } else if prefix_contains(row.content_prefix, issuer) && row.content_prefix != issuer {
                issuer
            } else {
                continue;
            };
            rows.entry(at.clone()).or_default().insert(issuer.clone());
        }
    }
    rows.into_iter().map(|(prefix, issuers)| UniversalGrant { prefix, issuers }).collect()
}

/// One page: its rows, its `next`, and whether it is the last.
type Page = (Vec<UniversalGrant>, Option<Address>, bool);

fn page(febe: &OperationSurface<World>, session: SessionId, cur: Option<&Address>, n: usize) -> Page {
    match febe.execute(session, Request::from(Op::UniversalGrants { cur: cur.cloned(), n: Some(n) })) {
        Response::UniversalGrants { rows, next, exhausted, .. } => (rows, next, exhausted),
        other => panic!("no page past {cur:?}: {other:?}"),
    }
}

/// The pages of `n` rows from the first to the last, `between` at work after each but the
/// last.
fn pages(febe: &OperationSurface<World>, session: SessionId, n: usize, mut between: impl FnMut()) -> Vec<UniversalGrant> {
    let (mut all, mut cur) = (Vec::new(), None);
    loop {
        let (rows, next, exhausted) = page(febe, session, cur.as_ref(), n);
        assert!(rows.len() <= n && (exhausted || next > cur), "each page gets on");
        all.extend(rows);
        if exhausted {
            return all;
        }
        cur = next;
        between();
    }
}

fn surface_over(world: World) -> OperationSurface<World> {
    let cfg = KernelConfig { durability: Durability::InMemory, checkpoint: CheckpointPolicy::Manual, salt: SaltSource::Seeded(7) };
    let kernel = Kernel::open(cfg, world).expect("an in-memory open");
    OperationSurface::new(Box::new(EngineStores::new(Arc::new(kernel))), NonZeroUsize::MIN)
}

fn below(rng: &mut u64, n: usize) -> usize {
    *rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *rng;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) % n as u64) as usize
}

/// A board of accounts beneath accounts, each of which shares by lot.
struct Board {
    engine: Engine,
    /// Who holds each account, with its first document.
    seats: Vec<(PrincipalId, Address, Address)>,
    /// The shares with every account that stand, each with its giver.
    standing: Vec<(usize, Address)>,
    rng: u64,
}

impl Board {
    fn new(engine: Engine, rng: u64) -> Board {
        let mut board = Board { engine, seats: Vec::new(), standing: Vec::new(), rng };
        board.seat(None);
        (0..4).for_each(|_| board.seats_one());
        board
    }

    /// Gives the next account beneath `parent`, or beneath the node, to somebody.
    fn seat(&mut self, parent: Option<usize>) {
        let (above, by) = parent.map_or((node1(), BOOTSTRAP_PRINCIPAL), |k| (self.seats[k].1.clone(), self.seats[k].0));
        let who = PrincipalId(100 + self.seats.len() as u64);
        let account = delegated_account(&self.engine, &above, by, who);
        let home = mint(&self.engine, who, &account, None, "a first document");
        self.seats.push((who, account, home));
    }

    fn seats_one(&mut self) {
        let parent = (below(&mut self.rng, 4) > 0).then(|| below(&mut self.rng, self.seats.len()));
        self.seat(parent);
    }

    /// An address that somebody may share over: an account, one above or beneath it, one
    /// that nobody was given yet, or a document of any of them.
    fn prefix(&mut self) -> Address {
        let some = self.seats[below(&mut self.rng, self.seats.len())].1.clone();
        let account = if below(&mut self.rng, 4) == 0 { beneath(&some, [nat(1 + below(&mut self.rng, 3) as u32)], "an account beneath") } else { some };
        if below(&mut self.rng, 2) == 0 {
            return account;
        }
        beneath(&account, [nat(0), nat(1 + below(&mut self.rng, 3) as u32)], "a document")
    }

    fn record(&self, giver: usize, from: &Address) -> Address {
        let (who, _, home) = &self.seats[giver];
        make_link(&self.engine, Caller::Principal(*who), home, slot(from), SlotArg::Addrs(vec![]), slot(&t_grant())).expect("a record").0
    }

    fn shares(&mut self) {
        let giver = below(&mut self.rng, self.seats.len());
        let prefix = self.prefix();
        let at = self.record(giver, &prefix);
        self.standing.push((giver, at));
    }

    /// Takes one share back, of those drawn: naming a grant that counted for nothing takes
    /// nothing back.
    fn takes_back(&mut self) {
        if !self.standing.is_empty() {
            let k = below(&mut self.rng, self.standing.len());
            let (giver, at) = self.standing.swap_remove(k);
            self.record(giver, &at);
        }
    }
}

/// THE PAGES TOGETHER ARE THE WHOLE LIST, byte for byte and in its order, at one row a page,
/// at two, at seven and at as many as a page holds, and from every address on, one at which
/// nothing stands and one whose share was taken back among them (PUB-3073, PUB-3076). Every
/// account is told the same, and a guest nothing in one page that is the last.
#[test]
fn the_pages_together_are_the_whole_list_on_boards_drawn_by_lot() {
    let (mut several, mut from_an_account, mut empty) = (0, 0, 0);
    for lot in 0..80u64 {
        let mut board = Board::new(mem_engine(), lot);
        for _ in 0..70 {
            board.shares();
        }
        for _ in 0..5 {
            board.takes_back();
        }
        let febe = surface_of(&board.engine);
        let sessions: Vec<SessionId> = board.seats.iter().map(|(who, ..)| febe.open_session(*who)).collect();
        let state = world(&board.engine);
        let all = whole(&state);
        for n in [1, 2, 7, usize::MAX] {
            assert_eq!(pages(&febe, sessions[0], n, || ()), all, "lot {lot}, {n} a page");
        }
        let mut places: BTreeSet<Address> = all.iter().map(|row| row.prefix.clone()).collect();
        places.extend(state.universal_grants().iter().map(|row| row.content_prefix.clone()));
        places.extend(board.seats.iter().flat_map(|(_, account, home)| [account.clone(), home.clone(), beneath(account, [nat(9)], "nobody's")]));
        for place in &places {
            let past: Vec<UniversalGrant> = all.iter().filter(|row| row.prefix > *place).cloned().collect();
            let (rows, _, last) = page(&febe, sessions[1], Some(place), usize::MAX);
            assert_eq!((rows, last), (past.clone(), true), "lot {lot}, past {place}");
            let one = page(&febe, sessions[0], Some(place), 1);
            assert_eq!(one.0.first(), past.first(), "lot {lot}, one past {place}");
            empty += usize::from(one.0.is_empty());
            for session in &sessions {
                assert_eq!(page(&febe, *session, Some(place), 1), one);
            }
            assert_eq!(page(&febe, SessionId::GUEST, Some(place), 3), (vec![], Some(place.clone()), true));
        }
        several += usize::from(all.len() > 5);
        from_an_account += all.iter().filter(|row| row.issuers.contains(&row.prefix)).count();
    }
    assert!(several > 40 && from_an_account > 50 && empty > 10, "the lot drew too little of something: {several}, {from_an_account}, {empty}");
}

/// WHILE OTHERS WRITE, between every two pages, a share made, one taken back and an account
/// given to somebody: what stands from the first page to the last comes once, nothing comes
/// twice, and every row given stood at some moment of the reading. A row whose address was
/// given to somebody else meanwhile may be missing, and is then gone from the list. Asked at
/// the first page's position, the pages are the list of then (PUB-3079).
#[test]
fn what_stands_all_the_while_comes_once_however_others_write() {
    let (mut wrote, mut moved) = (0, 0);
    for lot in 0..40u64 {
        let dir = tempdir().expect("a folder");
        let engine = Engine::open(fsync_cfg_retaining(dir.path(), 64)).expect("a board");
        let mut board = Board::new(engine, 0xC0DE + lot);
        for _ in 0..70 {
            board.shares();
        }
        let febe = surface_of(&board.engine);
        let session = febe.open_session(board.seats[0].0);
        let at = board.engine.kernel().current_seq();
        let first = whole(&world(&board.engine));
        let (mut stood, mut ever) = (first.clone(), first.clone());
        let read = pages(&febe, session, 1 + lot as usize % 2, || {
            match below(&mut board.rng, 3) {
                0 => board.shares(),
                1 => board.takes_back(),
                _ if board.seats.len() < 9 => board.seats_one(),
                _ => board.shares(),
            }
            let now = whole(&world(&board.engine));
            wrote += 1;
            moved += now.iter().filter(|row| !ever.contains(row)).count() + stood.iter().filter(|row| !now.contains(row)).count();
            stood.retain(|row| now.contains(row));
            ever.extend(now);
        });
        let addresses: BTreeSet<&Address> = read.iter().map(|row| &row.prefix).collect();
        assert_eq!(addresses.len(), read.len(), "lot {lot}: none twice");
        assert!(read.is_sorted_by_key(|row| &row.prefix));
        assert!(stood.iter().all(|row| read.contains(row)), "lot {lot}: {stood:#?} and {read:#?}");
        assert!(read.iter().all(|row| ever.contains(row)), "lot {lot}");
        let past = surface_over(board.engine.world_at(at).expect("a position of the board's"));
        assert_eq!(pages(&past, past.open_session(board.seats[0].0), 2, || ()), first, "lot {lot}: at the first page's position");
    }
    assert!(wrote > 150 && moved > 30, "too little was written: {wrote}, {moved}");
}

/// An agent's share over its hirer's address, and one over its own beside it or none, where
/// a page ends at the hirer's address, at the agent's, or between them: one row at the
/// agent's address, and on one page (PUB-3073, PUB-3076).
#[test]
fn an_agents_share_over_its_hirers_address_is_one_row_at_every_edge_of_a_page() {
    for with_its_own in [false, true] {
        for hirer_too in [false, true] {
            let engine = mem_engine();
            let (hirer, agent) = (PrincipalId(1), PrincipalId(2));
            let above = delegated_account(&engine, &node1(), BOOTSTRAP_PRINCIPAL, hirer);
            let beneath_it = delegated_account(&engine, &above, hirer, agent);
            let homes = [mint(&engine, hirer, &above, None, "home"), mint(&engine, agent, &beneath_it, None, "home")];
            let share = |who, home: &Address, prefix: &Address| make_link(&engine, Caller::Principal(who), home, slot(prefix), SlotArg::Addrs(vec![]), slot(&t_grant())).expect("a record");
            share(agent, &homes[1], &above);
            if with_its_own {
                share(agent, &homes[1], &beneath_it);
            }
            if hirer_too {
                share(hirer, &homes[0], &above);
            }
            // A document of the hirer's lies between the two.
            let between = beneath(&above, [nat(0), nat(7)], "a document");
            share(hirer, &homes[0], &between);
            let febe = surface_of(&engine);
            let session = febe.open_session(hirer);
            let expected: Vec<Address> = hirer_too.then(|| above.clone()).into_iter().chain([between.clone(), beneath_it.clone()]).collect();
            let given = |rows: Vec<UniversalGrant>| rows.into_iter().map(|row| row.prefix).collect::<Vec<_>>();
            assert_eq!(given(pages(&febe, session, 1, || ())), expected);
            for (past, left) in [(&above, vec![between.clone(), beneath_it.clone()]), (&between, vec![beneath_it.clone()]), (&beneath_it, vec![])] {
                let (rows, _, last) = page(&febe, session, Some(past), 9);
                assert_eq!((given(rows), last), (left, true), "past {past}");
            }
        }
    }
}

/// An address of 1 MB, which no program of skep's holds: nine shares over such addresses by
/// one account, and one whose one number has 4,000 digits, keep nobody from what others
/// share before them, among them and after them (PUB-3075).
#[test]
fn no_shares_over_heavy_addresses_shut_the_list() {
    let engine = mem_engine();
    let (stranger, other) = (PrincipalId(1), PrincipalId(2));
    let first = delegated_account(&engine, &node1(), BOOTSTRAP_PRINCIPAL, stranger);
    let second = delegated_account(&engine, &node1(), BOOTSTRAP_PRINCIPAL, other);
    let homes = [mint(&engine, stranger, &first, None, "home"), mint(&engine, other, &second, None, "home")];
    let digits = Nat::from(10u32).pow(4_095);
    let long = |k: u32| validate(Tumbler::new(first.tumbler().iter().cloned().chain([nat(k)]).chain(std::iter::repeat_n(digits.clone(), 250))).expect("nonempty")).expect("an account");
    let share = |who, home: &Address, prefix: &Address| make_link(&engine, Caller::Principal(who), home, slot(prefix), SlotArg::Addrs(vec![]), slot(&t_grant())).is_ok();
    assert!((1..=9).all(|k| share(stranger, &homes[0], &long(k))));
    let one_long_number = beneath(&first, [nat(0), Nat::from(10u32).pow(3_999)], "a document");
    assert!(share(stranger, &homes[0], &one_long_number));
    let good = beneath(&second, [nat(0), nat(64)], "a draft");
    assert!(share(other, &homes[1], &good));
    let febe = surface_of(&engine);
    for n in [1, 2, usize::MAX] {
        let all = pages(&febe, febe.open_session(other), n, || ());
        assert_eq!(all.len(), 9 + 2, "{n} a page");
        assert_eq!(all.last().map(|row| &row.prefix), Some(&good));
    }
}
