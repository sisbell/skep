//! NO ACCOUNT KEEPS THE OTHERS FROM WHAT IS SHARED WITH EVERYBODY, on a real board: nine
//! shares by a stranger over addresses of 1 MB, and one over an address whose one number has
//! 4,000 digits, with a draft of somebody else's shared before them in the order of addresses
//! and one after.
//!
//! Who looks stands outside the givers' tree: a program reads the drafts beneath its own line
//! of accounts anyway, and would find them though this list had failed.

use skep_address::{validate, Nat, Tumbler};
use skep_client::search::{Consumer, SearchDir, SearchOpts, SessionRef, Who};
use skep_search::Standing;

use super::*;

/// An address, whatever the size of its numbers.
fn any(text: &str) -> Address {
    validate(Tumbler::new(text.split('.').map(|number| number.parse::<Nat>().expect("a number")).collect::<Vec<_>>()).expect("a tumbler")).expect("an address")
}

/// A share with everybody by `who` over `from`, whatever that is.
fn with_everybody(rig: &Rig, session: &Session<'_>, who: &Sibling, from: &str) {
    let home = addr(&format!("{}.0.1", who.account));
    let (f, y) = ([unit_span(&any(from))], [unit_span(&any(T_GRANT))]);
    let body = entry_body_make_link(LinkSlots { from: EntrySlot(&f), to: EntrySlot(&[]), ty: EntrySlot(&y) });
    let mut frame = frames::make_link(&home.to_string(), &[from], &[], T_GRANT, None);
    frame["attest"] = rig.attest(who, &home, &body);
    acked_addr(&acked(session.op(&frame))).expect("the record's address");
}

#[test]
fn a_strangers_shares_keep_nobody_from_what_others_share_with_everybody() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let (a, b, c) = (rig.session(&rig.a), rig.session(&rig.b), rig.session(&rig.c));
    // By the order of their accounts: A's draft, then B the stranger's shares, then C's draft.
    let drafts = [(&a, &rig.a), (&c, &rig.c)].map(|(session, who)| {
        let draft = rig.draft(session);
        crate::common::insert_text(&rig.board, session.token(), &draft.to_string(), 1, "lanterns in the draft");
        privash(&rig.board, &issuer(session, who), &draft).expect("shared with everybody");
        draft
    });
    let root = crate::common::bare(&rig.board, 0);
    let outsider = "1.0.2";
    acked_addr(&acked(rig.board.op(Some(&root), &frames::delegate(outsider, 904, None)))).expect("an account outside");
    let token = crate::common::bare(&rig.board, 904);
    let me = SessionRef { token: &token, principal: 904, account: outsider };
    let found = |consumer: &Consumer<'_>| {
        let answer = consumer.search(Who::Session(me), "lanterns", &SearchOpts::default()).expect("a search");
        let mut hits: Vec<(Address, Standing)> = answer.hits.into_iter().map(|hit| (hit.doc, hit.standing)).collect();
        hits.sort_by(|one, other| one.0.cmp(&other.0));
        hits
    };
    let both: Vec<(Address, Standing)> = drafts.iter().map(|draft| (draft.clone(), Standing::YoursToRead)).collect();
    let was = Consumer::open(&rig.board, SearchDir::new(dir.path().join("was"))).expect("opens");
    was.poll().expect("polls");
    was.widen(me).expect("widens");
    assert_eq!(found(&was), both, "the premise");

    let tail = vec!["9".repeat(4_096); 255 - rig.b.account.split('.').count()].join(".");
    for k in 1..=9 {
        with_everybody(&rig, &b, &rig.b, &format!("{}.{k}.{tail}", rig.b.account));
    }
    with_everybody(&rig, &b, &rig.b, &format!("{}.0.{}", rig.b.account, "7".repeat(4_000)));
    was.poll().expect("polls");
    assert_eq!(found(&was), both, "a search that was open");
    let new = Consumer::open(&rig.board, SearchDir::new(dir.path().join("new"))).expect("opens");
    new.poll().expect("polls");
    new.widen(me).expect("widens");
    assert_eq!(found(&new), both, "a search opened only now");
    let listed = privashed(&rig.board, Some(&token)).expect("the list");
    assert_eq!(listed.breaks_off, None);
    assert_eq!(listed.listed.into_iter().map(|row| row.prefix).collect::<Vec<_>>(), drafts, "the list passes over what nobody can hold");
    for session in [a, b, c] {
        session.close().expect("close");
    }
}
