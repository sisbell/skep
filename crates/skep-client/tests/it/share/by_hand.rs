//! A RECORD THAT SOMEBODY WROTE BY HAND STOPS NOBODY (PUB-2965, PUB-3046, PUB-3047): on a
//! real board, in the first document of an account whose key they once held, or in their
//! own. Each trick is played beside a grant that stands; then the lists, a share and each
//! revoke go on as without it, and each is held against what the reader reads.

use skep_address::{validate, Nat, Tumbler};

use super::*;

const LONG: &str = "99999999999999999999999999999999";

/// An address, whatever the size of its numbers.
fn any(text: &str) -> Address {
    let numbers: Vec<Nat> = text.split('.').map(|number| number.parse().expect("a number")).collect();
    validate(Tumbler::new(numbers).expect("a tumbler")).expect("an address")
}

/// A board on which A's draft `one` is shared with B by `grant`, and `two` with nobody.
struct Played<'r> {
    rig: &'r Rig,
    a: Session<'r>,
    b: Session<'r>,
    c: Session<'r>,
    one: Address,
    two: Address,
    grant: Address,
}

impl Played<'_> {
    /// Sends a link of `who`'s, homed in its first document, as it is given: its address.
    fn by_hand(&self, who: &Sibling, from: &[&str], to: &[&str], ty: &[&str]) -> Address {
        let home = addr(&format!("{}.0.1", who.account));
        let spans = |slot: &[&str]| slot.iter().map(|at| unit_span(&any(at))).collect::<Vec<_>>();
        let (f, t, y) = (spans(from), spans(to), spans(ty));
        let body = entry_body_make_link(LinkSlots { from: EntrySlot(&f), to: EntrySlot(&t), ty: EntrySlot(&y) });
        let mut frame = json!({"op": "make_link", "home": home.to_string(), "from": {"addrs": from}, "to": {"addrs": to}, "ty": {"addrs": ty}});
        frame["attest"] = self.rig.attest(who, &home, &body);
        let session = if who.account == self.rig.a.account { &self.a } else { &self.c };
        addr(acked_addr(&acked(session.op(&frame))).expect("the record's address"))
    }

    /// The states of what A has shared, by the drafts and the readers.
    fn listed(&self) -> Vec<(Grant, GrantState)> {
        issued(&self.rig.board, None, &self.rig.a.account).expect("the list comes whole")
    }

    /// Holds B's list against what B reads of A's two drafts.
    fn holds(&self, what: &str) {
        let held = held(&self.rig.board, self.b.token(), &self.rig.b.account).unwrap_or_else(|halt| panic!("{what}: {halt}"));
        for draft in [&self.one, &self.two] {
            assert_eq!(held.iter().any(|grant| grant.is_over(&draft.to_string())), self.rig.reads(Some(self.b.token()), draft), "{what}: {draft}: {held:?}");
        }
    }
}

/// Plays `trick`, whose records leave the first grant standing where `stands`, and B reading
/// `two` where `opens`; `rows` is how many more grants A's list has for them. Then `two` is
/// shared with B, and each grant that stands is taken back by the address in the list.
fn plays(rig: &Rig, what: &str, (stands, opens, rows): (bool, bool, usize), trick: impl FnOnce(&Played<'_>)) {
    let (a, b, c) = (rig.session(&rig.a), rig.session(&rig.b), rig.session(&rig.c));
    let (one, two) = (rig.draft(&a), rig.draft(&a));
    let b_account = addr(&rig.b.account);
    let before = issued(&rig.board, None, &rig.a.account).expect("a list").len();
    let grant = share(&rig.board, &issuer(&a, &rig.a), &one, &b_account).expect("shared").at;
    let played = Played { rig, a, b, c, one, two, grant };
    trick(&played);
    let listed = played.listed();
    assert_eq!(listed.len(), before + 1 + rows, "{what}: {listed:?}");
    let first = listed.iter().find(|(grant, _)| grant.at == played.grant).expect("the first grant is listed");
    assert_eq!(first.1 == GrantState::Live, stands, "{what}: {first:?}");
    let reads = |draft: &Address| rig.reads(Some(played.b.token()), draft);
    assert_eq!((reads(&played.one), reads(&played.two)), (stands, opens), "{what}");
    played.holds(what);
    let me = issuer(&played.a, &rig.a);
    match share(&rig.board, &me, &played.two, &b_account) {
        Ok(_) => {}
        Err(refusal) => panic!("{what}: {refusal}"),
    }
    assert!(reads(&played.two), "{what}");
    played.holds(what);
    for (grant, _) in played.listed().iter().filter(|(_, state)| *state == GrantState::Live) {
        revoke(&rig.board, &me, &grant.at).unwrap_or_else(|refusal| panic!("{what}: {refusal}"));
    }
    assert!(!played.listed().iter().any(|(_, state)| *state == GrantState::Live), "{what}");
    assert!(!reads(&played.one) && !reads(&played.two), "{what}: nothing is open any more");
    played.holds(what);
    for session in [played.a, played.b, played.c] {
        session.close().expect("close");
    }
}

#[test]
fn no_record_written_by_hand_stops_a_list_a_share_or_a_revoke() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let rig = &rig;
    let (a, b, c) = (&rig.a, &rig.b.account, &rig.c);
    let near = format!("{T_GRANT}.1");
    let long = format!("1.0.{LONG}");
    let untouched = (true, false, 0);

    plays(rig, "a reader past 64 bits", (true, false, 1), |on| {
        let at = on.by_hand(a, &[&on.two.to_string()], &[&long], &[T_GRANT]);
        let listed = on.listed();
        let (grant, state) = listed.iter().find(|(grant, _)| grant.at == at).expect("it is listed");
        assert_eq!((grant.grantee.text(), state), (long.clone(), &GrantState::Live), "as the board spells it");
    });
    plays(rig, "a document past 64 bits", (true, false, 1), |on| drop(on.by_hand(a, &[&format!("{}.0.{LONG}", a.account)], &[b], &[T_GRANT])));
    plays(rig, "an account past 64 bits that is nobody's", (true, false, 1), |on| {
        let at = on.by_hand(a, &[&long], &[b], &[T_GRANT]);
        assert!(on.listed().iter().any(|(grant, state)| grant.at == at && *state == GrantState::Inert));
        assert_eq!(revoke(&rig.board, &issuer(&on.a, a), &at), Err(Refusal::NotStanding(at)));
    });
    plays(rig, "one reader 4,096 times", untouched, |on| {
        let reader = format!("1.0{}", ".999999".repeat(254));
        on.by_hand(a, &[&on.two.to_string()], &vec![reader.as_str(); 4_096], &[T_GRANT]);
    });
    plays(rig, "a link beneath the class over the grant", untouched, |on| drop(on.by_hand(a, &[&on.grant.to_string()], &[b], &[&near])));
    plays(rig, "a link beneath the class over two", untouched, |on| drop(on.by_hand(a, &[&on.two.to_string()], &[b], &[&near])));
    plays(rig, "the reader twice", untouched, |on| drop(on.by_hand(a, &[&on.two.to_string()], &[b, b], &[T_GRANT])));
    plays(rig, "the draft twice", untouched, |on| drop(on.by_hand(a, &[&on.two.to_string(), &on.two.to_string()], &[b], &[T_GRANT])));
    plays(rig, "the type twice", untouched, |on| drop(on.by_hand(a, &[&on.two.to_string()], &[b], &[T_GRANT, T_GRANT])));
    plays(rig, "a withdrawal that names its grant twice", untouched, |on| drop(on.by_hand(a, &[&on.grant.to_string(), &on.grant.to_string()], &[b], &[T_GRANT])));
    plays(rig, "a withdrawal of its type twice", untouched, |on| drop(on.by_hand(a, &[&on.grant.to_string()], &[b], &[T_GRANT, T_GRANT])));
    // What a withdrawal says of the reader is not looked at: each of these counts.
    for (what, to) in [("somebody else", vec![c.account.as_str()]), ("nobody", vec![]), ("the reader twice", vec![b.as_str(), b.as_str()]), ("one past 64 bits", vec![long.as_str()])] {
        plays(rig, &format!("a withdrawal that names {what}"), (false, false, 0), |on| drop(on.by_hand(a, &[&on.grant.to_string()], &to, &[T_GRANT])));
    }
    plays(rig, "a stranger's link that names the grant and its reader", untouched, |on| {
        on.by_hand(c, &[&on.grant.to_string()], &[b], &[T_GRANT]);
        on.by_hand(c, &[&long], &[b], &[T_GRANT]);
        on.by_hand(c, &[&on.two.to_string()], &[b], &[T_GRANT]);
    });
    // One to an account beneath B's is no share with B, though the search finds it by overlap
    // where it goes by B's own address.
    plays(rig, "a grant to an account beneath the reader's", (true, false, 1), |on| drop(on.by_hand(a, &[&on.two.to_string()], &[&format!("{b}.1")], &[T_GRANT])));
    plays(rig, "a version's address", untouched, |on| {
        for version in [format!("{}.0.1.1", a.account), format!("{}.1", on.two)] {
            on.by_hand(a, &[&version], &[b], &[T_GRANT]);
            for refused in [share(&rig.board, &issuer(&on.a, a), &addr(&version), &addr(b)), privash(&rig.board, &issuer(&on.a, a), &addr(&version))] {
                assert!(matches!(&refused, Err(Refusal::AVersion { version: named, .. }) if *named == addr(&version)), "{refused:?}");
            }
        }
    });
    plays(rig, "a document of somebody else's", (true, false, 1), |on| {
        let theirs = rig.draft(&on.c);
        let at = on.by_hand(a, &[&theirs.to_string()], &[b], &[T_GRANT]);
        assert!(!rig.reads(Some(on.b.token()), &theirs));
        assert_eq!(revoke(&rig.board, &issuer(&on.a, a), &at), Err(Refusal::NotStanding(at)));
    });
    // With each of them in the document at once, a thief's grant of the whole account behind
    // them is found and taken back.
    plays(rig, "the whole account behind them all", (true, true, 1), |on| {
        on.by_hand(a, &[&a.account], &[b], &[T_GRANT]);
    });
}
