//! What an account has shared, as M10 pages it and narrows it (PUB-1289,
//! PUB-3050 to PUB-3055), over links a test seeds: how a page ends, who is
//! refused, and what a row says of a grant whose issuer owns less than it
//! names, or nothing. That the states are the fold's is the engine's suite's.

use skep_address::{validate, Address, Nat, Tumbler};
use skep_febe::{IssuedGrant, IssuedGrantRecord, IssuedLink, IssuedState, Op, RejectCode, Response, SessionId, MAX_ISSUED_LINKS};

use crate::common::*;

/// The `k`-th link of `account`'s first document.
fn link(account: &Address, k: u32) -> Address {
    below(account, &[0, 1, 0, 2, k])
}

/// The address `tail` beneath `prefix`.
fn below(prefix: &Address, tail: &[u32]) -> Address {
    let numbers = prefix.tumbler().iter().cloned().chain(tail.iter().map(|n| Nat::from(*n)));
    validate(Tumbler::new(numbers).expect("nonempty")).expect("an address")
}

/// A grant of `prefix` to every account, standing by the fold.
fn standing(at: Address, prefix: Address) -> IssuedLink {
    let grant = IssuedGrantRecord { content_prefix: prefix, grantee: None, replaces: None, state: IssuedState::Stands };
    IssuedLink { at, grant: Some(grant) }
}

/// The page of `account`'s grants past `cur`: its rows, its `next`, and whether
/// it is the last.
fn page(fx: &Fixture, session: SessionId, account: &Address, cur: Option<Address>, n: usize) -> (Vec<IssuedGrant>, Option<Address>, bool) {
    match ex(&fx.febe, session, Op::IssuedGrants { account: account.clone(), cur, n }) {
        Response::IssuedGrants { rows, next, exhausted, .. } => (rows, next, exhausted),
        other => panic!("no page: {other:?}"),
    }
}

/// A page ends at the number asked, and takes one link more to know that it is not the
/// last; one of no grants gives no row and goes on; and the pages together are every grant
/// once, whatever the number asked (PUB-3051, PUB-3052).
#[test]
fn the_pages_together_are_every_grant_once() {
    let fx = setup();
    let me = &fx.account;
    let links: Vec<IssuedLink> = (1..=20).map(|k| if k % 3 == 0 { IssuedLink { at: link(me, k), grant: None } } else { standing(link(me, k), below(me, &[0, 64 + k])) }).collect();
    let grants: Vec<Address> = links.iter().filter(|link| link.grant.is_some()).map(|link| link.at.clone()).collect();
    seed_issued_links(links);
    for n in [0, 1, 2, 7, 14, 15, 1_000] {
        let (mut cur, mut seen, mut pages) = (None, Vec::new(), 0);
        loop {
            let (rows, next, exhausted) = page(&fx, fx.user, me, cur, n);
            assert!(rows.len() <= n.max(1), "{n} asked");
            seen.extend(rows.into_iter().map(|row| row.at));
            pages += 1;
            if exhausted {
                break;
            }
            cur = next;
        }
        assert_eq!(seen, grants, "{n} a page");
        assert!(pages <= grants.len() + 1, "{n} a page: {pages}");
    }
    let (rows, next, exhausted) = page(&fx, fx.user, me, None, 2);
    assert_eq!((rows.len(), next, exhausted, issued_links_taken()), (2, Some(link(me, 2)), false, 3));
    // Past an address at which nothing stands, and past every one.
    assert_eq!(page(&fx, fx.user, me, Some(below(&link(me, 4), &[9])), 1).0[0].at, link(me, 5));
    let past = link(me, 99);
    assert_eq!(page(&fx, fx.user, me, Some(past.clone()), 1), (Vec::new(), Some(past), true));
}

/// A page looks at so many links and at no more, however many stand behind it, and one
/// that found no grant among them is empty and not the last (PUB-3051, PUB-3054).
#[test]
fn a_page_ends_once_it_has_looked_at_as_many_links_as_a_page_may() {
    let fx = setup();
    let me = &fx.account;
    let many = MAX_ISSUED_LINKS as u32;
    let mut links: Vec<IssuedLink> = (1..=many * 2).map(|k| IssuedLink { at: link(me, k), grant: None }).collect();
    links.push(standing(link(me, many * 2 + 1), me.clone()));
    seed_issued_links(links);
    for (cur, end) in [(None, many), (Some(link(me, many)), many * 2)] {
        assert_eq!(page(&fx, fx.user, me, cur, 10), (Vec::new(), Some(link(me, end)), false));
        assert_eq!(issued_links_taken(), MAX_ISSUED_LINKS + 1);
    }
    let (rows, _, exhausted) = page(&fx, fx.user, me, Some(link(me, many * 2)), 10);
    assert_eq!((rows.len(), exhausted), (1, true));
    // As many as a page looks at and none behind them: the last.
    seed_issued_links((1..=many).map(|k| standing(link(me, k), me.clone())).collect());
    let (rows, _, exhausted) = page(&fx, fx.user, me, None, usize::MAX);
    assert_eq!((rows.len(), exhausted), (MAX_ISSUED_LINKS, true));
}

/// A page ends before the row that would take it past what an answer may weigh, and its
/// first row is in whatever it weighs, so each page gets on (PUB-3053).
#[test]
fn a_page_ends_by_its_weight_and_always_holds_a_row() {
    let fx = setup();
    let me = &fx.account;
    let digits = Nat::from(10u32).pow(4_095);
    // An account address of about 1 MB.
    let long = |k: u32| validate(Tumbler::new(below(me, &[k]).tumbler().iter().cloned().chain(std::iter::repeat_n(digits.clone(), 250))).expect("nonempty")).expect("an account");
    seed_issued_links((1..=20).map(|k| standing(link(me, k), long(k))).collect());
    let (mut cur, mut sizes) = (None, Vec::new());
    loop {
        let answer = ex(&fx.febe, fx.user, Op::IssuedGrants { account: me.clone(), cur, n: 1_000 });
        assert!(answer.weight().expect("a weighed answer") <= Response::MAX_ANSWER_BYTES);
        let Response::IssuedGrants { rows, next, exhausted, .. } = answer else { panic!("no page") };
        sizes.push(rows.len());
        if exhausted {
            break;
        }
        cur = next;
    }
    assert_eq!(sizes, [8, 8, 4], "eight of 1 MB in one answer");
    // One that weighs more than an answer may, which no request can write, is in all the same.
    let wide = validate(Tumbler::new(me.tumbler().iter().cloned().chain(std::iter::repeat_n(digits, 2_100))).expect("nonempty")).expect("an account");
    seed_issued_links(vec![standing(link(me, 1), me.clone()), standing(link(me, 2), wide), standing(link(me, 3), me.clone())]);
    let (rows, next, exhausted) = page(&fx, fx.user, me, Some(link(me, 1)), 10);
    assert_eq!((rows.len(), next, exhausted), (1, Some(link(me, 2)), false));
}

/// What a row says of a grant by who owns what it names (PUB-3048, PUB-1236): all of it;
/// less than it, where the prefix is an account above the issuer's; nothing. One that was
/// taken back keeps its state whoever owns what it named.
#[test]
fn a_row_says_what_of_its_prefix_the_issuer_opens() {
    let fx = setup();
    let hirer = &fx.account;
    let me = seat_account_under(&fx, hirer);
    let neighbour = seat_account(&fx.febe, fx.boot, skep_namespace::PrincipalId(41), "a second account");
    let taken = |at: Address, prefix: Address| {
        let mut link = standing(at, prefix);
        link.grant.as_mut().expect("a grant").state = IssuedState::TakenBack { by: self::link(&me, 99) };
        link
    };
    let prefixes = [me.clone(), below(&me, &[0, 64]), below(&me, &[7]), hirer.clone(), below(hirer, &[0, 64]), neighbour.clone(), below(&neighbour, &[0, 64])];
    let mut links: Vec<IssuedLink> = prefixes.iter().zip(1..).map(|(prefix, k)| standing(link(&me, k), prefix.clone())).collect();
    links.push(taken(link(&me, 50), neighbour.clone()));
    seed_issued_links(links);
    let (rows, ..) = page(&fx, SessionId::GUEST, &me, None, 100);
    let said: Vec<(Option<Address>, IssuedState)> = rows.into_iter().map(|row| (row.opens, row.state)).collect();
    let (stands, nothing) = ((None, IssuedState::Stands), (None, IssuedState::CountsForNothing));
    assert_eq!(
        said,
        [stands.clone(), stands.clone(), stands, (Some(me.clone()), IssuedState::Stands), nothing.clone(), nothing.clone(), nothing, (None, IssuedState::TakenBack { by: link(&me, 99) })]
    );
    // The hirer's own grant over the account that it gave its agent opens nothing.
    seed_issued_links(vec![standing(link(hirer, 1), me.clone()), standing(link(hirer, 2), below(&me, &[0, 64])), standing(link(hirer, 3), hirer.clone())]);
    let states: Vec<IssuedState> = page(&fx, fx.user, hirer, None, 100).0.into_iter().map(|row| row.state).collect();
    assert_eq!(states, [IssuedState::CountsForNothing, IssuedState::CountsForNothing, IssuedState::Stands]);
}

/// An address that no account holds is refused, to everybody alike, and an account that
/// has shared nothing is one empty page, the last (PUB-3055).
#[test]
fn what_is_no_account_is_refused_and_one_that_shared_nothing_is_an_empty_last_page() {
    let fx = setup();
    let me = &fx.account;
    for session in [SessionId::GUEST, fx.user, fx.boot] {
        for none in [node1(), below(me, &[0, 1]), below(me, &[0, 1, 0, 2, 1]), below(me, &[1]), below(&node1(), &[0, 77])] {
            match ex(&fx.febe, session, Op::IssuedGrants { account: none.clone(), cur: None, n: 1 }) {
                Response::Rejected(rejection) => assert_eq!(rejection.code, RejectCode::NotAnAccount, "{none}"),
                other => panic!("{none}: {other:?}"),
            }
        }
        assert_eq!(page(&fx, session, me, None, 5), (Vec::new(), None, true));
    }
}

/// Seats an account beneath `parent`, which [`USER`] holds.
fn seat_account_under(fx: &Fixture, parent: &Address) -> Address {
    let new = below(parent, &[1]);
    ack_addr(ex(&fx.febe, fx.user, Op::Delegate { new_prefix: new.tumbler().clone(), new_id: skep_namespace::PrincipalId(31) }));
    new
}
