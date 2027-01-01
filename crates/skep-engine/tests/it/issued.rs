//! What the board says an account has shared (`issued_grants`; PUB-1289,
//! PUB-3047 to PUB-3055), held against what it does: histories of grants,
//! withdrawals, repeats, second shares and bad records are drawn by lot, and
//! after each step every row is held against what each reader can read and
//! against a replay of the records that knows nothing of the fold. Through the
//! whole read, M10's page over the engine's walk; the wire is the daemon's
//! suite's.

use std::num::NonZeroUsize;
use std::sync::Arc;

use skep_address::{validate, Address, Level, Nat, Tumbler};
use skep_arrangement::Caller;
use skep_engine::{CheckpointPolicy, Durability, Engine, EngineStores, Kernel, KernelConfig, SaltSource, World};
use skep_febe::{IssuedGrant, IssuedState, Op, OperationSurface, Request, Response, SessionId};
use skep_links::{HasLinks, SlotArg};
use skep_namespace::{prefix_contains, PrincipalId, BOOTSTRAP_PRINCIPAL};
use tempfile::tempdir;

use crate::common::*;

/// The grants class, as a client names it.
fn t_grant() -> Address {
    addr(&[1, 1, 0, 1, 0, 1, 0, 3, 90])
}

/// All that `account` has shared, by `febe`, `n` rows a page, as `session` is told it.
fn shared_by(febe: &OperationSurface<World>, session: SessionId, account: &Address, n: usize) -> Vec<IssuedGrant> {
    let (mut all, mut cur) = (Vec::new(), None);
    loop {
        match febe.execute(session, Request::from(Op::IssuedGrants { account: account.clone(), cur, n })) {
            Response::IssuedGrants { rows, next, exhausted, .. } => {
                all.extend(rows);
                if exhausted {
                    return all;
                }
                cur = next;
            }
            other => panic!("{account}: {other:?}"),
        }
    }
}

/// The surface over a world of the past, as the daemon answers one.
fn surface_over(world: World) -> OperationSurface<World> {
    let cfg = KernelConfig { durability: Durability::InMemory, checkpoint: CheckpointPolicy::Manual, salt: SaltSource::Seeded(7) };
    let kernel = Kernel::open(cfg, world).expect("an in-memory open");
    OperationSurface::new(Box::new(EngineStores::new(Arc::new(kernel))), NonZeroUsize::MIN)
}

/// One link that somebody homed in their first document, as they wrote it.
#[derive(Debug, Clone)]
struct Written {
    at: Address,
    from: Vec<Address>,
    to: Vec<Address>,
    ty: Vec<Address>,
    replaces: Option<Address>,
}

/// Somebody who shares: a principal, their account, their first document, and every link
/// that they wrote in it.
struct Giver {
    who: PrincipalId,
    account: Address,
    home: Address,
    written: Vec<Written>,
}

impl Giver {
    /// Returns what the board has to answer of this account, worked out here from the
    /// records alone: `seats` are the accounts that stand.
    fn expected(&self, seats: &[Address]) -> Vec<IssuedGrant> {
        let mut rows: Vec<IssuedGrant> = Vec::new();
        let mut of_the_class: Vec<&Address> = Vec::new();
        for Written { at, from, to, ty, replaces } in &self.written {
            if *ty != [t_grant()] {
                continue;
            }
            let earlier = of_the_class.iter().any(|earlier| from.as_slice() == [(*earlier).clone()]);
            of_the_class.push(at);
            let [prefix] = from.as_slice() else { continue };
            if earlier {
                if let Some(row) = rows.iter_mut().find(|row| row.at == *prefix && row.state == IssuedState::Stands) {
                    row.state = IssuedState::TakenBack { by: at.clone() };
                }
                continue;
            }
            let on_a_rung = prefix.level() == Level::Account || prefix.document_field().is_some_and(|field| field.len() == 1 && prefix.level() == Level::Document);
            if !on_a_rung || to.len() > 1 {
                continue;
            }
            let grantee = to.first().cloned();
            let newest = rows.iter().rev().find(|row| row.prefix == *prefix && row.grantee == grantee && row.state != IssuedState::CountsForNothing);
            let counts = match (newest.map(|row| &row.state), replaces) {
                (None, None) => true,
                (Some(IssuedState::TakenBack { by }), Some(named)) => by == named,
                _ => false,
            };
            let state = if counts { IssuedState::Stands } else { IssuedState::CountsForNothing };
            rows.push(IssuedGrant { at: at.clone(), prefix: prefix.clone(), opens: None, grantee, replaces: replaces.clone(), state });
        }
        for row in &mut rows {
            let owner = owner_of(&row.prefix, seats);
            if prefix_contains(&row.prefix, &self.account) && row.prefix != self.account {
                row.opens = Some(self.account.clone());
            } else if owner != Some(&self.account) && row.state == IssuedState::Stands {
                row.state = IssuedState::CountsForNothing;
            }
        }
        rows
    }
}

/// The nearest of `seats` that `address` lies in.
fn owner_of<'a>(address: &Address, seats: &'a [Address]) -> Option<&'a Address> {
    seats.iter().filter(|seat| prefix_contains(seat, address)).max_by_key(|seat| seat.tumbler().len())
}

fn below(rng: &mut u64, n: usize) -> usize {
    *rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *rng;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) % n as u64) as usize
}

fn pick<'a, T>(rng: &mut u64, of: &'a [T]) -> &'a T {
    &of[below(rng, of.len())]
}

/// A board at work, and the lot that decides what is written on it.
struct Drawn {
    givers: Vec<Giver>,
    /// Who reads, being nobody's kin: each with their account.
    readers: Vec<(PrincipalId, Address)>,
    seats: Vec<Address>,
    documents: Vec<Address>,
    /// The account beneath the first giver's that is seated part way.
    later: Address,
    rng: u64,
}

const HIRER: PrincipalId = PrincipalId(11);
const AGENT: PrincipalId = PrincipalId(12);
const LATER: PrincipalId = PrincipalId(13);
const STRANGER: PrincipalId = PrincipalId(14);
const READER: PrincipalId = PrincipalId(15);

impl Drawn {
    /// A person with an agent beneath them, and two strangers, one of whom shares too.
    fn new(engine: &Engine, rng: u64) -> Drawn {
        let hirer = delegated_account(engine, &node1(), BOOTSTRAP_PRINCIPAL, HIRER);
        let agent = delegated_account(engine, &hirer, HIRER, AGENT);
        let stranger = delegated_account(engine, &node1(), BOOTSTRAP_PRINCIPAL, STRANGER);
        let reader = delegated_account(engine, &node1(), BOOTSTRAP_PRINCIPAL, READER);
        let (mut givers, mut documents) = (Vec::new(), Vec::new());
        for (who, account) in [(HIRER, &hirer), (AGENT, &agent), (STRANGER, &stranger)] {
            let home = mint(engine, who, account, None, "a first document");
            documents.extend([mint(engine, who, account, None, "a draft"), mint(engine, who, account, None, "another")]);
            givers.push(Giver { who, account: account.clone(), home, written: Vec::new() });
        }
        let later = beneath(&hirer, [nat(2)], "an account nobody was given yet");
        let seats = vec![node1(), hirer, agent, stranger.clone(), reader.clone()];
        Drawn { givers, readers: vec![(STRANGER, stranger), (READER, reader)], seats, documents, later, rng }
    }

    /// An address that a grant may name: a document, an account, or what no grant is over.
    fn prefix(&mut self) -> Address {
        let long = Nat::from(10u32).pow(30);
        let some = [
            self.seats[1].clone(),
            self.seats[2].clone(),
            self.seats[3].clone(),
            self.later.clone(),
            beneath(&self.later, [nat(0), nat(64)], "a document of the later account's"),
            beneath(&self.seats[1], [nat(0), long.clone()], "a document past 64 bits"),
            beneath(&self.seats[1], [long], "an account past 64 bits"),
            beneath(&self.documents[0], [nat(1)], "a version's address"),
            node1(),
        ];
        if below(&mut self.rng, 3) < 2 {
            pick(&mut self.rng, &self.documents).clone()
        } else {
            pick(&mut self.rng, &some).clone()
        }
    }

    /// Writes one thing, by lot.
    fn step(&mut self, engine: &Engine) {
        let giver = below(&mut self.rng, self.givers.len());
        let (who, home) = (self.givers[giver].who, self.givers[giver].home.clone());
        let caller = Caller::Principal(who);
        let store_as = World::visible_to(caller);
        let mine: Vec<Address> = self.givers[giver].written.iter().map(|written| written.at.clone()).collect();
        match below(&mut self.rng, 20) {
            // The account beneath the hirer's is given to somebody, and writes.
            0 if !self.seats.contains(&self.later) => {
                let seated = delegated_account(engine, &self.seats[1].clone(), HIRER, LATER);
                assert_eq!(seated, self.later);
                mint(engine, LATER, &seated, None, "its first document");
                self.documents.push(mint(engine, LATER, &seated, None, "its draft"));
                self.seats.push(seated);
            }
            // A link of the giver's is retracted, past the daemon's refusal: a grant, a
            // withdrawal, or the `replaces` link beside a grant.
            1 | 2 if !mine.is_empty() => {
                let at = pick(&mut self.rng, &mine).clone();
                let pair = skep_address::checked_inc(&at, 0).expect("the next address");
                let stands = world(engine).links().readlink(&pair).is_some() && !mine.contains(&pair);
                let target = if stands && below(&mut self.rng, 2) == 0 { pair } else { at };
                let _ = engine.linkstore(&store_as).nullify(caller, &home, &target);
            }
            // A record elsewhere than in the first document: a draft, or a stranger's.
            3 => {
                let from = if mine.is_empty() { self.prefix() } else { pick(&mut self.rng, &mine).clone() };
                let (who, home) = [(HIRER, self.documents[0].clone()), (STRANGER, self.documents[4].clone())][below(&mut self.rng, 2)].clone();
                make_link(engine, Caller::Principal(who), &home, slot(&from), slot(&self.readers[1].1), slot(&t_grant())).expect("a link in a draft");
            }
            drawn => {
                let withdraws = drawn < 10 && !mine.is_empty();
                let from = if withdraws { pick(&mut self.rng, &mine).clone() } else { self.prefix() };
                let long = beneath(&node1(), [nat(0), Nat::from(10u32).pow(30)], "a reader past 64 bits");
                let reader = [Some(self.readers[0].1.clone()), Some(self.readers[1].1.clone()), Some(self.readers[1].1.clone()), None, Some(long)][below(&mut self.rng, 5)].clone();
                let mut slots = [vec![from], reader.into_iter().collect(), vec![t_grant()]];
                // One slot in some says its address twice, or a second one.
                if below(&mut self.rng, 5) == 0 {
                    let (slot, repeat) = (below(&mut self.rng, 3), below(&mut self.rng, 3) > 0);
                    if let Some(first) = slots[slot].first().cloned() {
                        slots[slot].push(if repeat { first } else { self.readers[0].1.clone() });
                    }
                }
                if below(&mut self.rng, 12) == 0 {
                    slots[2] = vec![beneath(&t_grant(), [nat(1)], "a type beneath the class")];
                }
                // What was taken back is shared again, one time in five.
                let ended = self.givers[giver].expected(&self.seats).into_iter().filter(|row| matches!(row.state, IssuedState::TakenBack { .. })).collect::<Vec<_>>();
                if drawn >= 16 && !ended.is_empty() {
                    let row = pick(&mut self.rng, &ended).clone();
                    slots = [vec![row.prefix], row.grantee.into_iter().collect(), vec![t_grant()]];
                }
                let [from, to, ty] = slots;
                // Over the newest withdrawal as often as not, else over any record.
                let replaces = if withdraws || ty != [t_grant()] || mine.is_empty() || below(&mut self.rng, 2) == 0 {
                    None
                } else {
                    let newest = self.givers[giver].expected(&self.seats).into_iter().rev().find_map(|row| match row.state {
                        IssuedState::TakenBack { by } if from == [row.prefix.clone()] && to == row.grantee.clone().into_iter().collect::<Vec<_>>() => Some(by),
                        _ => None,
                    });
                    Some(newest.filter(|_| below(&mut self.rng, 4) > 0).unwrap_or_else(|| pick(&mut self.rng, &mine).clone()))
                };
                let (f, t, y) = (SlotArg::Addrs(from.clone()), SlotArg::Addrs(to.clone()), SlotArg::Addrs(ty.clone()));
                let at = match &replaces {
                    Some(named) => engine.linkstore(&store_as).makelink_replacing(caller, &home, f, t, y, named).expect("a share again").0,
                    None => make_link(engine, caller, &home, f, t, y).expect("a record").0,
                };
                self.givers[giver].written.push(Written { at, from, to, ty, replaces });
            }
        }
    }

    /// Holds the answers of `febe` over `world` against the replay, and against what each
    /// reader can read. Returns the rows, one list a giver.
    fn holds(&self, febe: &OperationSurface<World>, world: &World, what: &str) -> Vec<Vec<IssuedGrant>> {
        let rows: Vec<Vec<IssuedGrant>> = self.givers.iter().map(|giver| shared_by(febe, SessionId::GUEST, &giver.account, 1_000)).collect();
        for (giver, rows) in self.givers.iter().zip(&rows) {
            assert_eq!(*rows, giver.expected(&self.seats), "{what}: {} wrote {:#?}", giver.account, giver.written);
        }
        for (who, reader) in &self.readers {
            for document in &self.documents {
                let owner = owner_of(document, &self.seats).expect("an owner");
                let kin = prefix_contains(owner, reader) || prefix_contains(reader, owner);
                let opened = self.givers.iter().zip(&rows).any(|(giver, rows)| {
                    giver.account == *owner && rows.iter().any(|row| row.state == IssuedState::Stands && prefix_contains(row.opens.as_ref().unwrap_or(&row.prefix), document) && row.grantee.as_ref().is_none_or(|grantee| grantee == reader))
                });
                assert_eq!(world.readable(Some(*who), document), kin || opened, "{what}: {reader} and {document}: {rows:#?}");
            }
        }
        rows
    }
}

/// THE ANSWER IS WHAT THE BOARD DOES. After each step of each history the rows are those
/// of a replay that knows nothing of the fold, each reader reads what a standing row opens
/// to them and nothing else of it, the seed agrees with the fold, a page of one row at a
/// time gives the same, and so does the giver's own asking.
#[test]
fn every_row_is_what_the_board_does_after_every_step_of_a_drawn_history() {
    let (mut stood, mut taken, mut nothing, mut again, mut less, mut long) = (0, 0, 0, 0, 0, 0);
    for history in 0..60u64 {
        let engine = mem_engine();
        let febe = surface_of(&engine);
        let mut drawn = Drawn::new(&engine, 0x5EED_0000 + history);
        for step in 0..40 {
            drawn.step(&engine);
            let at = format!("history {history}, step {step}");
            let rows = drawn.holds(&febe, &world(&engine), &at);
            if step % 8 == 7 {
                engine.check_hints().unwrap_or_else(|fault| panic!("{at}: {fault:?}"));
                for (giver, rows) in drawn.givers.iter().zip(&rows) {
                    assert_eq!(shared_by(&febe, febe.open_session(giver.who), &giver.account, 1), *rows, "{at}: a row a page");
                }
            }
            for row in rows.iter().flatten().filter(|_| step == 39) {
                match row.state {
                    IssuedState::Stands => stood += 1,
                    IssuedState::TakenBack { .. } => taken += 1,
                    IssuedState::CountsForNothing => nothing += 1,
                }
                again += usize::from(row.replaces.is_some() && row.state != IssuedState::CountsForNothing);
                less += usize::from(row.opens.is_some());
                long += usize::from(row.prefix.to_string().len() > 30 && row.state == IssuedState::Stands);
            }
        }
    }
    let seen = [stood, taken, nothing, again, less, long];
    assert!(seen.iter().all(|count| *count > 5), "the lot drew too little of something: {seen:?}");
}

/// The same after a restart, and asked at each earlier position, where it gives the grants
/// and the states of then.
#[test]
fn the_rows_are_the_same_after_a_restart_and_at_each_earlier_position() {
    let dir = tempdir().expect("a folder");
    let (mut told, drawn) = {
        let engine = Engine::open(fsync_cfg_retaining(dir.path(), 8)).expect("a board");
        let febe = surface_of(&engine);
        let mut drawn = Drawn::new(&engine, 0xB0A2D);
        let mut told = Vec::new();
        for step in 0..60 {
            drawn.step(&engine);
            let accounts: Vec<Address> = drawn.givers.iter().map(|giver| giver.account.clone()).collect();
            told.push((engine.kernel().current_seq(), accounts.iter().map(|account| shared_by(&febe, SessionId::GUEST, account, 9)).collect::<Vec<_>>()));
            if step == 30 {
                engine.kernel().checkpoint().expect("a base part way");
            }
        }
        (told, drawn)
    };
    let engine = Engine::open(fsync_cfg_retaining(dir.path(), 8)).expect("the board again");
    let rows = drawn.holds(&surface_of(&engine), &world(&engine), "after a restart");
    assert_eq!(rows, told.last().expect("a last step").1);
    // A step that wrote nothing leaves the position, and its answer, as they were.
    told.dedup_by_key(|(at, _)| *at);
    assert!(told.len() > 40, "{}", told.len());
    for (at, rows) in told {
        let past = surface_over(engine.world_at(at).expect("a position of the board's"));
        for (giver, rows) in drawn.givers.iter().zip(rows) {
            assert_eq!(shared_by(&past, SessionId::GUEST, &giver.account, 4), rows, "{} at {at:?}", giver.account);
        }
    }
}

/// A link that was retracted past the board's own refusal changes no row: the grant's, its
/// withdrawal's, or the `replaces` link's beside a share made again (PUB-1280).
#[test]
fn a_retracted_grant_withdrawal_or_named_state_changes_no_row() {
    let engine = mem_engine();
    let febe = surface_of(&engine);
    let drawn = Drawn::new(&engine, 1);
    let (giver, reader, draft) = (&drawn.givers[0], &drawn.readers[1].1, &drawn.documents[0]);
    let caller = Caller::Principal(giver.who);
    let store_as = World::visible_to(caller);
    let record = |from: &Address| make_link(&engine, caller, &giver.home, slot(from), slot(reader), slot(&t_grant())).expect("a record").0;
    let first = record(draft);
    let withdrawal = record(&first);
    let second = engine.linkstore(&store_as).makelink_replacing(caller, &giver.home, slot(draft), slot(reader), slot(&t_grant()), &withdrawal).expect("a share again").0;
    let pair = skep_address::checked_inc(&second, 0).expect("the next address");
    let before = shared_by(&febe, SessionId::GUEST, &giver.account, 10);
    assert_eq!(before.iter().map(|row| (&row.at, &row.replaces, &row.state)).collect::<Vec<_>>(), [(&first, &None, &IssuedState::TakenBack { by: withdrawal.clone() }), (&second, &Some(withdrawal.clone()), &IssuedState::Stands)]);
    for target in [&first, &withdrawal, &pair, &second] {
        engine.linkstore(&store_as).nullify(caller, &giver.home, target).expect("retracted");
        assert!(world(&engine).links().is_nullified(target));
        assert_eq!(shared_by(&febe, SessionId::GUEST, &giver.account, 10), before, "{target} retracted");
        assert!(world(&engine).readable(Some(READER), draft));
    }
    engine.check_hints().expect("the seed agrees");
}

/// An address of a number that no account or document has is one like any other to the
/// board: as the reader and as what is opened it is a row, and it is taken back.
#[test]
fn a_number_past_64_bits_is_a_row_and_is_taken_back() {
    let engine = mem_engine();
    let febe = surface_of(&engine);
    let drawn = Drawn::new(&engine, 1);
    let giver = &drawn.givers[0];
    let long = validate(Tumbler::new([nat(1), nat(0), Nat::from(7u32).pow(4_000)]).expect("nonempty")).expect("an account");
    let record = |from: &Address, to: SlotArg| make_link(&engine, Caller::Principal(giver.who), &giver.home, slot(from), to, slot(&t_grant())).expect("a record").0;
    let to_it = record(&drawn.documents[0], slot(&long));
    let of_it = record(&beneath(&giver.account, [nat(0), Nat::from(7u32).pow(4_000)], "a document"), slot(&drawn.readers[1].1));
    let over_it = record(&long, SlotArg::Addrs(vec![]));
    let states = || shared_by(&febe, SessionId::GUEST, &giver.account, 2).into_iter().map(|row| (row.at, row.state)).collect::<Vec<_>>();
    assert_eq!(states(), [(to_it.clone(), IssuedState::Stands), (of_it.clone(), IssuedState::Stands), (over_it.clone(), IssuedState::CountsForNothing)]);
    let by = record(&to_it, SlotArg::Addrs(vec![]));
    assert_eq!(states()[0], (to_it, IssuedState::TakenBack { by }));
}
