use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::json;

use super::*;
use crate::board::fake::{self, Fake};
use crate::board::frames::T_STAGES_FOR;
use crate::board::HEAD_MEMBER_1;
use crate::dial::{DialError, Request as DialRequest, Response};

/// The issuer `1.0.1`, whose doc 1 is `1.0.1.0.1`; its link subspace mints
/// `1.0.1.0.1.0.2.k`.
const ISSUER: &str = "1.0.1";
const HOME: &str = "1.0.1.0.1";
const DOC: &str = "1.0.1.0.67";
const OTHER_DOC: &str = "1.0.1.0.68";
const GRANTEE: &str = "1.0.7";

fn a(text: &str) -> Address {
    parse_address(text).expect("an address")
}

/// The k-th record of the issuer's doc 1.
fn at(k: u64) -> Address {
    a(&format!("{HOME}.0.2.{k}"))
}

fn record(k: u64, from: &str, to: &[&str]) -> LinkRecord {
    LinkRecord { at: at(k), from: vec![a(from)], to: to.iter().map(|t| a(t)).collect() }
}

fn grantee() -> Grantee {
    Grantee::Account(a(GRANTEE))
}

fn fold(records: &[LinkRecord], replaces: &[(Address, Address)]) -> Ledger {
    Ledger::fold(&a(ISSUER), records, replaces)
}

/// The frames (wire.md §Links (writes)): a grant is an address-form
/// `make_link` homed in the issuer's doc 1, `from` the prefix, `to` the
/// grantee, `ty` the grants class, `replaces` present only where named and
/// inside the signed body where it is; the privash is the ONE frame with an
/// empty `to`; a revocation's `from` is the grant's own address and its `to`
/// the grant's grantee, with no `replaces`.
#[test]
fn the_grant_frame_names_its_slots_and_the_privash_alone_leaves_to_empty() {
    let (frame, body) = grant_frame(&a(HOME), &a(DOC), &grantee(), None);
    assert_eq!(frame["op"], json!("make_link"));
    assert_eq!(frame["home"], json!(HOME));
    assert_eq!(frame["from"], json!({"addrs": [DOC]}));
    assert_eq!(frame["to"], json!({"addrs": [GRANTEE]}));
    assert_eq!(frame["ty"], json!({"addrs": [T_GRANT]}));
    assert!(frame.get("replaces").is_none(), "the EMPTY state is the member's absence: {frame}");
    let revocation = at(2);
    let (again, body_replacing) = grant_frame(&a(HOME), &a(DOC), &grantee(), Some(&revocation));
    assert_eq!(again["replaces"], json!(revocation.to_string()));
    assert_ne!(body.as_bytes(), body_replacing.as_bytes(), "the signed body carries the `replaces` row");
    assert!(body_replacing.as_bytes().starts_with(body.as_bytes().strip_suffix(&[0, 0, 0, 0]).expect("the EMPTY replaces group, be32(0)")), "the three slots, then the `replaces` row");
    assert_eq!((body.op(), body_replacing.op()), ("make_link", "make_link"));
    let (privash, _) = grant_frame(&a(HOME), &a(DOC), &Grantee::Privashed, None);
    assert_eq!(privash["to"], json!({"addrs": []}), "the ANY-PRINCIPAL grant: an empty `to` (PUB-5.8)");
    assert_eq!(privash["from"], json!({"addrs": [DOC]}));
    let grant = Grant { at: at(1), issuer: a(ISSUER), prefix: a(DOC), grantee: grantee(), replaces: None };
    let (revoke, _) = revocation_frame(&a(HOME), &grant);
    assert_eq!(revoke["from"], json!({"addrs": [at(1).to_string()]}), "a revocation's `from` names the grant (PUB-5.13)");
    assert_eq!(revoke["to"], json!({"addrs": [GRANTEE]}));
    assert_eq!(revoke["ty"], json!({"addrs": [T_GRANT]}));
    assert!(revoke.get("replaces").is_none());
    let privashed = Grant { grantee: Grantee::Privashed, ..grant };
    assert_eq!(revocation_frame(&a(HOME), &privashed).0["to"], json!({"addrs": []}));
}

/// THE THREE `replaces` CASES (PUB-5.15 (iv)): an empty key — no record —
/// takes a grant with no `replaces`; a key whose latest record is a
/// revocation takes a re-share naming it; a key with a live grant takes
/// nothing, the state naming the grant that stands.
#[test]
fn the_key_state_is_empty_then_live_then_the_revocation_then_live_again() {
    let empty = fold(&[], &[]);
    assert_eq!(empty.key_state(&a(DOC), &grantee()), KeyState::Empty);
    let g1 = record(1, DOC, &[GRANTEE]);
    let one = fold(std::slice::from_ref(&g1), &[]);
    let KeyState::Live(live) = one.key_state(&a(DOC), &grantee()) else { panic!("{one:?}") };
    assert_eq!((live.at.clone(), live.prefix.clone(), live.grantee.clone(), live.replaces.clone()), (at(1), a(DOC), grantee(), None));
    assert_eq!(live.issuer, a(ISSUER));
    assert_eq!(one.key_state(&a(OTHER_DOC), &grantee()), KeyState::Empty, "another prefix is another key");
    assert_eq!(one.key_state(&a(DOC), &Grantee::Privashed), KeyState::Empty, "the privash is another key");
    let r1 = record(2, &at(1).to_string(), &[GRANTEE]);
    let revoked = fold(&[g1.clone(), r1.clone()], &[]);
    assert_eq!(revoked.key_state(&a(DOC), &grantee()), KeyState::Revoked(Revocation { at: at(2), revokes: at(1), issuer: a(ISSUER) }));
    assert_eq!(revoked.grants[0].1, GrantState::Revoked { by: at(2) });
    let g2 = record(3, DOC, &[GRANTEE]);
    let again = fold(&[g1, r1, g2], &[(at(3), at(2))]);
    let KeyState::Live(live) = again.key_state(&a(DOC), &grantee()) else { panic!("{again:?}") };
    assert_eq!((live.at, live.replaces), (at(3), Some(at(2))), "the re-share names the revocation it follows");
    assert_eq!(again.grants.iter().map(|(g, s)| (g.at.clone(), s.clone())).collect::<Vec<_>>(), vec![(at(1), GrantState::Revoked { by: at(2) }), (at(3), GrantState::Live)]);
    assert_eq!(again.grant(&at(3)).map(|(g, _)| g.prefix.clone()), Some(a(DOC)));
    assert_eq!(again.grant(&at(2)), None, "a revocation is no grant");
}

/// THE PAIRING, and what the wire says opens nothing (wire.md §The read
/// predicate): a revocation of a revocation lifts nothing and revokes
/// nothing; the second revocation of one grant is nothing, the first
/// standing; a duplicate of a live grant is inert; a re-share naming a
/// revocation a later one has passed is inert, and one naming the latest is
/// live; a share replayed after its revocation — no `replaces` — is inert; a
/// record whose `to` names two addresses, whose `from` is a node, or whose
/// `from` names a link in another doc 1 is of neither kind.
#[test]
fn the_pairing_ignores_what_the_wire_says_opens_nothing() {
    let stranger_link = "1.0.2.0.1.0.2.1";
    let records = vec![
        record(1, DOC, &[GRANTEE]),              // G1
        record(2, &at(1).to_string(), &[GRANTEE]), // R1 revokes G1
        record(3, &at(2).to_string(), &[GRANTEE]), // a revocation of a revocation: nothing
        record(4, &at(1).to_string(), &[GRANTEE]), // a second revocation of G1: nothing
        record(5, DOC, &[GRANTEE]),              // G2, replaces R1: live
        record(6, DOC, &[GRANTEE]),              // a duplicate while G2 lives: inert
        record(7, &at(5).to_string(), &[]),        // R2 revokes G2, its `to` empty
        record(8, DOC, &[GRANTEE]),              // G3, replaces R1, which R2 has passed: inert
        record(9, DOC, &[GRANTEE]),              // a replay after R2, no `replaces`: inert
        record(10, DOC, &[GRANTEE]),             // G4, replaces R2: live
        record(11, DOC, &[GRANTEE, "1.0.8"]),    // two grantees: neither kind
        record(12, "1", &[GRANTEE]),             // a node prefix: neither kind
        record(13, stranger_link, &[GRANTEE]),   // names a link in another doc 1: neither kind
        record(14, OTHER_DOC, &[]),              // a privash of another document: live
    ];
    let replaces = vec![(at(5), at(2)), (at(8), at(2)), (at(10), at(7))];
    let ledger = fold(&records, &replaces);
    let states: Vec<(u64, GrantState)> = ledger.grants.iter().map(|(g, s)| (g.at.to_string().rsplit('.').next().unwrap().parse().unwrap(), s.clone())).collect();
    assert_eq!(
        states,
        vec![
            (1, GrantState::Revoked { by: at(2) }),
            (5, GrantState::Revoked { by: at(7) }),
            (6, GrantState::Inert),
            (8, GrantState::Inert),
            (9, GrantState::Inert),
            (10, GrantState::Live),
            (14, GrantState::Live),
        ]
    );
    let KeyState::Live(live) = ledger.key_state(&a(DOC), &grantee()) else { panic!() };
    assert_eq!((live.at, live.replaces), (at(10), Some(at(7))));
    let KeyState::Live(privashed) = ledger.key_state(&a(OTHER_DOC), &Grantee::Privashed) else { panic!() };
    assert_eq!((privashed.at, privashed.grantee), (at(14), Grantee::Privashed));
    // The order is the address order, whatever order the records arrive in.
    let mut shuffled = records.clone();
    shuffled.reverse();
    assert_eq!(fold(&shuffled, &replaces), ledger, "the fold is order-blind");
}

/// AUTH-5.87's layout read back: an account at or under some account's
/// first sub-user `X.1` is in `X`'s agent space; a person's account, a
/// top-level account and a second sub-user are in none.
#[test]
fn agent_space_of_places_an_agent_under_its_owners_first_sub_user() {
    assert_eq!(agent_space_of(&a("1.0.1.1.1")), Some(a("1.0.1")));
    assert_eq!(agent_space_of(&a("1.0.1.1.2.1")), Some(a("1.0.1")), "a spawned agent beneath an agent");
    assert_eq!(agent_space_of(&a("1.0.1.1")), Some(a("1.0.1")), "the space itself");
    assert_eq!(agent_space_of(&a("1.0.1.2.1.3")), Some(a("1.0.1.2")), "a sub-account's own agent space");
    assert_eq!(agent_space_of(&a("1.0.1.2")), None);
    assert_eq!(agent_space_of(&a("1.0.1")), None);
    assert_eq!(agent_space_of(&a("1.0.7")), None);
}

/// Each refusal names the act that would help, and the grantee spells as a
/// face does.
#[test]
fn a_refusal_names_the_act_and_a_grantee_spells_itself() {
    assert_eq!(grantee().text(), GRANTEE);
    assert_eq!(Grantee::Privashed.text(), "privashed");
    assert_eq!(Grantee::Privashed.account(), None);
    let standing = Grant { at: at(1), issuer: a(ISSUER), prefix: a(DOC), grantee: grantee(), replaces: None };
    let text = Refusal::AlreadyShared(Box::new(standing)).to_string();
    assert!(text.contains("already shared with 1.0.7") && text.contains("revoke that grant") && text.contains("nothing was written"), "{text}");
    // Open to every account: no reader is named, since there is no one reader.
    let to_all = Grant { at: at(2), issuer: a(ISSUER), prefix: a(DOC), grantee: Grantee::Privashed, replaces: None };
    let text = Refusal::AlreadyShared(Box::new(to_all)).to_string();
    for said in [&format!("{DOC} is open already to every account on this board"), &at(2).to_string(), "nothing was written", "to withdraw it, revoke that grant"] {
        assert!(text.contains(said), "`{said}`: {text}");
    }
    assert!(!text.contains("shared with") && !text.contains("privashed"), "{text}");
    let text = Refusal::NotADocument(a(ISSUER)).to_string();
    assert!(text.contains("privashing a whole account is not available") && text.contains("privashing opens ONE draft to every account on this board"), "{text}");
    let text = Refusal::NotOwner { prefix: a(DOC), owner: Some(a("1.0.2")) }.to_string();
    assert!(text.contains("not yours to share — it is 1.0.2's") && text.contains("only an owner shares what it owns"), "{text}");
    let text = Refusal::NotYours { grant: at(1), issuer: Some(a(ISSUER)) }.to_string();
    assert!(text.contains("only the issuer revokes a share"), "{text}");
    assert!(Refusal::NotStanding(at(6)).to_string().contains("revoke the grant that stands for its key"));
}

const TOKEN: &str = "9f3a6c21d4b8e07a5c1b2d4e6f708192";

/// Returns a board over the issuer's ledger.
///
/// The issuer's doc 1 holds one live grant at `at(1)`, `DOC` shared with
/// `GRANTEE`; `DOC` is the issuer's draft; `H.1` serves its record where
/// `head` holds; `/health` names `claimant`; every `make_link` is answered
/// `link`.
fn ledger_board(head: bool, claimant: Option<&'static str>, link: Value) -> Arc<Fake> {
    Fake::new(move |req| ledger_answer(req, head, claimant, &link))
}

/// Returns a board over the issuer's ledger that a claim reaches mid-write.
///
/// It is [`ledger_board`]'s with no head record and no claimant until a
/// `make_link` carrying no `attest` is judged: the claim lands ahead of
/// it, its head written, so that link is refused `attestation_required`
/// (a reorder), applied not, and from then on `/health` names `ISSUER` and
/// `H.1` serves its record. A signed `make_link` is answered `signed`.
fn racing_board(signed: Value) -> Arc<Fake> {
    let claimed = AtomicBool::new(false);
    Fake::new(move |req| {
        let frame = fake::frame(req);
        if frame["op"] == "make_link" {
            if frame.get("attest").is_some() {
                return fake::json(200, signed.clone());
            }
            claimed.store(true, Ordering::SeqCst);
            return fake::json(200, json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_required", "disposition": "reorder", "op": "make_link"}));
        }
        let claimed = claimed.load(Ordering::SeqCst);
        ledger_answer(req, claimed, claimed.then_some(ISSUER), &signed)
    })
}

/// Returns the ledger board's answer to `req` (see [`ledger_board`]).
fn ledger_answer(req: &DialRequest, head: bool, claimant: Option<&str>, link: &Value) -> Response {
    if req.path == "/health" {
        return fake::json(200, json!({"auth": {"claimant": claimant, "local_trust": false, "origins": [], "signed_origins": []}, "log_position": 9}));
    }
    let frame = fake::frame(req);
    let record = json!({"type": "skep-head", "position": 1, "chain": "00".repeat(32)}).to_string();
    let items = if head { json!([{"atom": record}]) } else { json!([]) };
    let answer = match frame["op"].as_str().unwrap_or("?") {
        "retrieve_v" if frame["specs"][0]["doc"] == HEAD_MEMBER_1 => json!({"resp": "delivery", "as_of": 9, "items": items}),
        "doc_metadata" => json!({"resp": "doc_metadata", "as_of": 9, "docs": [{"doc": DOC, "published": false, "owner": ISSUER}]}),
        "find_links_ftt" if frame["q"]["ty"][0]["start"] == T_GRANT => json!({"resp": "addrs", "as_of": 9, "addrs": [at(1).to_string()]}),
        "find_links_ftt" => json!({"resp": "addrs", "as_of": 9, "addrs": []}),
        "read_link" => json!({"resp": "link_value", "as_of": 9, "links": [{"at": null, "link": {"slots": [[{"start": DOC, "width": "0.1"}], [{"start": GRANTEE, "width": "0.1"}], [{"start": T_GRANT, "width": "0.1"}]]}, "time": null, "time_from": null}]}),
        "make_link" => link.clone(),
        op => panic!("the share sent an op this board does not answer: {op}"),
    };
    fake::json(200, answer)
}

/// Returns the grant-class links a board was sent, in order.
fn links(fake: &Fake) -> Vec<Value> {
    fake.sent.lock().unwrap().iter().map(|(_, req)| fake::frame(req)).filter(|f| f["op"] == "make_link").collect()
}

/// A CLAIMED BOARD WHOSE HEAD IS OWED IS SENT NO GRANT-CLASS LINK (SP-14):
/// where `H.1` serves no record and `/health` names a claimant, `privash`
/// and `revoke` each halt naming `H.1` after their reads and before the
/// write — no `make_link` sent, and never as this library's fault; the
/// same board with no claimant takes each link without an `attest`; and
/// the board's own `attestation_invalid:board_unavailable` is faced as the
/// head it owes, never as this library's frame.
#[test]
fn a_claimed_board_serving_no_head_record_sends_no_grant_and_an_unclaimed_one_sends_it_unsigned() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    let acked = json!({"resp": "ack_addr", "addr": at(2).to_string(), "at": 10});
    let owed = ledger_board(false, Some(ISSUER), acked.clone());
    let board = fake::board(&owed);
    for (what, answer) in [("the grant", privash(&board, &issuer, &a(DOC)).map(|_| ())), ("the revocation", revoke(&board, &issuer, &at(1)).map(|_| ()))] {
        let Err(Refusal::Halt(Halt::Halt(face))) = &answer else { panic!("{what}: {answer:?}") };
        assert!(face.state.contains("H.1") && face.state.contains(what), "{face}");
        assert!(face.cause.contains(&format!("names {ISSUER} its claimant")) && face.act.contains("nothing was written"), "{face}");
        assert!(!face.act.contains("fault in this library"), "{face}");
    }
    assert!(links(&owed).is_empty(), "no grant-class link: {:?}", owed.log());
    // No one the board's claimant: each link sent, unsigned.
    let unclaimed = ledger_board(false, None, acked);
    let board = fake::board(&unclaimed);
    assert_eq!(privash(&board, &issuer, &a(DOC)).map(|g| g.at), Ok(at(2)));
    assert_eq!(revoke(&board, &issuer, &at(1)).map(|r| r.at), Ok(at(2)));
    let sent = links(&unclaimed);
    assert_eq!(sent.len(), 2, "{:?}", unclaimed.log());
    assert!(sent.iter().all(|f| f.get("attest").is_none()), "unsigned where no one claimed the board: {sent:?}");
    // The head owed past the read: the board's own refusal, faced as such.
    let unavailable = json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_invalid:board_unavailable", "disposition": "reorder", "op": "make_link"});
    let raced = ledger_board(true, Some(ISSUER), unavailable);
    let board = fake::board(&raced);
    let answer = privash(&board, &issuer, &a(DOC));
    let Err(Refusal::Halt(Halt::Halt(face))) = &answer else { panic!("{answer:?}") };
    assert!(face.state.contains("H.1") && face.cause.contains("attestation_invalid:board_unavailable"), "{face}");
    assert!(face.act.contains("retry once the board has written its head") && !face.act.contains("fault in this library"), "{face}");
    assert!(links(&raced)[0]["attest"]["sig"].is_string(), "the premise: the link went signed: {:?}", raced.log());
}

/// A CLAIM PAST THE HEAD'S READ IS MET BY ONE SIGNED SEND: the link goes
/// unsigned to a board read as no one's, a claim lands ahead of it with its
/// head written, and the board refuses it `attestation_required` before
/// its transaction; `privash` and `revoke` each read the head again and
/// send the same link once more, signed over the pair now read, and answer
/// the record it wrote. That send's answer is a signed write's —
/// `attestation_required` again this library's own fault and
/// `signed_session_required` its own arm, never a third link — and where
/// the head read again serves no record, the refusal halts naming `H.1`,
/// one link sent and never as this library's fault.
#[test]
fn a_claim_past_the_head_read_sends_the_link_once_more_signed() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    let acked = json!({"resp": "ack_addr", "addr": at(2).to_string(), "at": 10});
    let standing = Grant { at: at(1), issuer: a(ISSUER), prefix: a(DOC), grantee: grantee(), replaces: None };
    let cells = [("the grant", grant_frame(&a(HOME), &a(DOC), &Grantee::Privashed, None).1), ("the revocation", revocation_frame(&a(HOME), &standing).1)];
    for (what, body) in cells {
        let racing = racing_board(acked.clone());
        let board = fake::board(&racing);
        let answer = match what {
            "the grant" => privash(&board, &issuer, &a(DOC)).map(|g| g.at),
            _ => revoke(&board, &issuer, &at(1)).map(|r| r.at),
        };
        assert_eq!(answer, Ok(at(2)), "{what}");
        let sent = links(&racing);
        assert_eq!(sent.len(), 2, "{what}: one signed send after the unsigned one: {:?}", racing.log());
        assert!(sent[0].get("attest").is_none(), "{what}: the first went unsigned: {}", sent[0]);
        let mut resent = sent[1].clone();
        let attest = resent.as_object_mut().unwrap().remove("attest").expect("the second send signed");
        assert_eq!(resent, sent[0], "{what}: the same link, signed");
        let term = board.board_term().unwrap().expect("the pair read after the claim");
        let alg = Signer::public_key(&signer).alg();
        let expected = entry_frame(alg, term, &a(ISSUER), DocTerm::One(&a(HOME)), &body);
        let sig = crate::hex::decode(attest["sig"].as_str().unwrap()).unwrap();
        assert_eq!(skep_signature::verify(Signer::tag(&signer), Signer::public_key(&signer), &expected, &sig), Ok(()), "{what}: signed over the pair read after the claim");
    }
    // The signed send's answer is a signed write's, and never sent again.
    let required = json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_required", "disposition": "reorder", "op": "make_link"});
    let racing = racing_board(required.clone());
    let answer = privash(&fake::board(&racing), &issuer, &a(DOC));
    let Err(Refusal::Halt(Halt::Halt(face))) = &answer else { panic!("{answer:?}") };
    assert!(face.state.contains("the record's attest") && face.act.contains("fault in this library"), "{face}");
    assert_eq!(links(&racing).len(), 2, "never a third link: {:?}", racing.log());
    let racing = racing_board(json!({"resp": "rejected", "code": "signed_session_required", "disposition": "permanent", "op": "make_link"}));
    assert_eq!(privash(&fake::board(&racing), &issuer, &a(DOC)), Err(Refusal::NeedsSignedSession));
    assert_eq!(links(&racing).len(), 2, "{:?}", racing.log());
    // No head the second read finds: the refusal halts naming `H.1`.
    let unclaimed = ledger_board(false, None, required);
    let answer = privash(&fake::board(&unclaimed), &issuer, &a(DOC));
    let Err(Refusal::Halt(Halt::Halt(face))) = &answer else { panic!("{answer:?}") };
    assert!(face.state.contains("H.1") && face.cause.contains("attestation_required"), "{face}");
    assert!(face.act.contains("nothing was written") && !face.act.contains("fault in this library"), "{face}");
    assert_eq!(links(&unclaimed).len(), 1, "nothing sent after the second read: {:?}", unclaimed.log());
}

/// The board of [`records_board`]: its links of the grants class and of
/// `replaces`, each with what `read_link` answers of it, and how it answers.
#[derive(Clone, Default)]
struct Records {
    grants: Vec<(String, Value)>,
    replaces: Vec<(String, Value)>,
    /// The rows of `universal_grants`.
    universal: Vec<Value>,
    /// Whether a list of more than one link is refused, so each is read alone.
    alone: bool,
    /// The links the board refuses the read of, in a list and alone, and by
    /// what code.
    refused: Vec<(String, &'static str)>,
    /// What `follow_link` answers of a link's `from`, by the link.
    from_alone: Vec<(String, Value)>,
}

/// A link's value: its `from` and its `to` as served, each a list of spans.
fn slots(from: Value, to: Value) -> Value {
    json!({"slots": [from, to, [{"start": T_GRANT, "width": "0.1"}]]})
}

/// The spans of a slot naming `addresses`.
fn naming(addresses: &[&str]) -> Value {
    json!(addresses.iter().map(|address| json!({"start": address, "width": "0.1"})).collect::<Vec<_>>())
}

/// Returns a board no one has claimed whose records are `records`.
///
/// Every discovery of a class answers all of that class, in order; the
/// issuer owns its documents, each a draft, and a `make_link` is acknowledged.
fn records_board(records: Records) -> Arc<Fake> {
    Fake::new(move |req| {
        if req.path == "/health" {
            return fake::json(200, json!({"auth": {"claimant": null, "local_trust": false, "origins": [], "signed_origins": []}, "log_position": 9}));
        }
        let frame = fake::frame(req);
        let answer = match frame["op"].as_str().unwrap_or("?") {
            "retrieve_v" => json!({"resp": "delivery", "as_of": 9, "items": []}),
            "doc_metadata" => json!({"resp": "doc_metadata", "as_of": 9, "docs": [{"doc": frame["docs"][0], "published": false, "owner": ISSUER}]}),
            "effective_owner" => {
                let addr = frame["addr"].as_str().expect("an address");
                json!({"resp": "owner", "as_of": 9, "prefix": if addr.starts_with(ISSUER) { ISSUER } else { addr }, "principal": 4})
            }
            "find_links_ftt" => {
                let of = if frame["q"]["ty"][0]["start"] == T_GRANT { &records.grants } else { &records.replaces };
                json!({"resp": "addrs", "as_of": 9, "addrs": of.iter().map(|(at, _)| at).collect::<Vec<_>>()})
            }
            "read_link" => {
                let asked = frame["links"].as_array().expect("links");
                if records.alone && asked.len() > 1 {
                    return fake::json(200, json!({"resp": "rejected", "code": "withheld", "disposition": "reorder", "op": "read_link"}));
                }
                if let Some((_, code)) = records.refused.iter().find(|(at, _)| asked.iter().any(|link| link == at)) {
                    return fake::json(200, json!({"resp": "rejected", "code": code, "disposition": "permanent", "op": "read_link"}));
                }
                let entry = |link: &Value| records.grants.iter().chain(&records.replaces).find(|(at, _)| link == at).map(|(_, value)| json!({"at": 3, "link": value})).expect("a link of the board's");
                json!({"resp": "link_value", "as_of": 9, "links": asked.iter().map(entry).collect::<Vec<_>>()})
            }
            "follow_link" => {
                assert_eq!(frame["slot"], 1, "a revocation is told by its `from`");
                records.from_alone.iter().find(|(at, _)| frame["a"] == *at).map(|(_, answer)| answer.clone()).expect("a slot the test says")
            }
            "universal_grants" => json!({"resp": "universal_grants", "as_of": 9, "rows": records.universal}),
            "make_link" => json!({"resp": "ack_addr", "addr": at(40).to_string(), "at": 10}),
            op => panic!("the module sent an op this board does not answer: {op}"),
        };
        fake::json(200, answer)
    })
}

/// Every read and write of the module that goes by the records of the
/// issuer's doc 1, with [`held`] by the grantee's side: each one's name, and
/// the halt it ended in where it did.
fn every_reader(fake: &Arc<Fake>) -> Vec<(&'static str, Option<Halt>)> {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    let board = fake::board(fake);
    let refused = |refusal: Refusal| match refusal {
        Refusal::Halt(halt) => Some(halt),
        _ => None,
    };
    vec![
        ("held", held(&board, &token, GRANTEE).err()),
        ("issued", issued(&board, Some(&token), ISSUER).err()),
        ("key_state", key_state(&board, Some(&token), ISSUER, &a(OTHER_DOC), &grantee()).err()),
        ("grant_at", grant_at(&board, Some(&token), &at(1)).err()),
        ("share", share(&board, &issuer, &a(OTHER_DOC), &a(GRANTEE)).err().and_then(refused)),
        ("privash", privash(&board, &issuer, &a(OTHER_DOC)).err().and_then(refused)),
        ("revoke", revoke(&board, &issuer, &at(1)).err().and_then(refused)),
    ]
}

/// A RECORD THAT DOES NOT READ IS SAID UNREAD BY EVERY READ, AND NOTHING IS
/// WRITTEN OVER IT (SP-14). Beside a grant that reads stands a record whose
/// `to` is one span with no start — read as what is left of it, an empty `to`,
/// the grant to every account — or two with the second damaged, or names no
/// address, or is no list, or whose `from` does not read. Each reader of the
/// records halts naming that record, whether the links are read in one list
/// or each alone, and no link is written: it could be its key's latest. A
/// `replaces` link that does not read, and a discovery that does not, end
/// them the same.
#[test]
fn a_record_whose_reader_does_not_read_is_said_unread_and_nothing_is_written_over_it() {
    let good = (at(1).to_string(), slots(naming(&[DOC]), naming(&[GRANTEE])));
    let damaged = [
        ("one span with no start", slots(naming(&[OTHER_DOC]), json!([{"width": "0.1"}]))),
        ("two, the second with none", slots(naming(&[OTHER_DOC]), json!([{"start": GRANTEE, "width": "0.1"}, {"width": "0.1"}]))),
        ("a start that is no address", slots(naming(&[OTHER_DOC]), naming(&["1.0.x"]))),
        ("no list", slots(naming(&[OTHER_DOC]), json!(GRANTEE))),
        ("a `from` with no start", slots(json!([{}]), naming(&[GRANTEE]))),
        ("no slots", json!({})),
    ];
    for alone in [false, true] {
        for (what, value) in &damaged {
            let fake = records_board(Records { grants: vec![good.clone(), (at(2).to_string(), value.clone())], alone, ..Records::default() });
            for (read, halt) in every_reader(&fake) {
                let Some(Halt::Halt(face)) = &halt else { panic!("{what}, alone {alone}: {read} answered {halt:?}") };
                assert!(face.state.contains("`read_link` answered a document this client cannot read") && face.cause.contains(&at(2).to_string()), "{what}: {read}: {face}");
            }
            assert!(links(&fake).is_empty(), "{what}: nothing written: {:?}", fake.log());
        }
    }
    let replaced = Records { grants: vec![good.clone()], replaces: vec![(at(5).to_string(), slots(naming(&[&at(1).to_string()]), json!([{"width": "0.1"}])))], ..Records::default() };
    let fake = records_board(replaced);
    for (read, halt) in every_reader(&fake) {
        assert!(halt.as_ref().is_some_and(|halt| halt.to_string().contains(&at(5).to_string())), "a `replaces` link: {read}: {halt:?}");
    }
    let fake = records_board(Records { grants: vec![good, ("1.0.1.0.0.1".into(), Value::Null)], ..Records::default() });
    for (read, halt) in every_reader(&fake) {
        assert!(halt.as_ref().is_some_and(|halt| halt.to_string().contains("`find_links_ftt` answered a document this client cannot read")), "a discovery: {read}: {halt:?}");
    }
    assert!(links(&fake).is_empty(), "nothing written: {:?}", fake.log());
}

/// A RECORD WHOSE READ THE BOARD REFUSES IS NO ABSENT RECORD, AND NOTHING IS
/// WRITTEN OVER IT (SP-14). A link that is not there is answered `null`, so a
/// refusal says nothing of whether a record stands: beside a grant that reads,
/// each reader of the records halts with the board's refusal, naming the
/// record, whether the links are read in one list or each alone, and no link
/// is written. In the issuer's own doc 1 a record too heavy to read ends the
/// read the same.
#[test]
fn a_record_whose_read_is_refused_ends_every_read_and_nothing_is_written_over_it() {
    let good = (at(1).to_string(), slots(naming(&[DOC]), naming(&[GRANTEE])));
    let other = (at(2).to_string(), slots(naming(&[OTHER_DOC]), naming(&[GRANTEE])));
    for code in ["withheld", "internal", "too_many_items"] {
        for alone in [false, true] {
            let fake = records_board(Records { grants: vec![good.clone(), other.clone()], alone, refused: vec![(at(2).to_string(), code)], from_alone: vec![(at(2).to_string(), follows(json!([])))], ..Records::default() });
            for (read, halt) in every_reader(&fake) {
                if read == "held" && code == "too_many_items" {
                    assert_eq!(halt, None, "another's record, told by its weight: {read}");
                    continue;
                }
                let Some(Halt::Refused(refused)) = &halt else { panic!("{code}, alone {alone}: {read} answered {halt:?}") };
                assert!(refused.code == code && refused.detail.as_ref().is_some_and(|said| said.contains(&at(2).to_string())), "{code}: {read}: {refused:?}");
            }
            assert!(links(&fake).is_empty(), "{code}, alone {alone}: nothing written: {:?}", fake.log());
        }
    }
}

/// What `follow_link` answers of a slot holding `spans`.
fn follows(spans: Value) -> Value {
    json!({"resp": "follow", "as_of": 9, "result": {"ok": spans}})
}

/// A RECORD ANOTHER ACCOUNT MADE TOO HEAVY TO READ ENDS NO LIST OF WHAT IS
/// SHARED WITH A PERSON. Any account may write a link of the class that names
/// this one beside more addresses than an answer holds, and nobody can take it
/// away: [`held`] lists the grant beside it. In the doc 1 of the grant's own
/// issuer, such a link withdraws the grant where its `from`, read by itself, is
/// the grant and nothing else, and not where it names more, none, or has more
/// in it than an answer holds; a `from` that does not read, or whose read is
/// refused for another cause, ends the list, naming the link.
#[test]
fn a_record_another_made_too_heavy_to_read_ends_no_list_of_what_is_shared() {
    let token = Token::parse(TOKEN).expect("a token");
    let good = (at(1).to_string(), slots(naming(&[DOC]), naming(&[GRANTEE])));
    let listed = |heavy: &str, from: Option<Value>| {
        let board = fake::board(&records_board(Records {
            grants: vec![good.clone(), (heavy.to_string(), Value::Null)],
            refused: vec![(heavy.to_string(), "too_many_items")],
            from_alone: from.map(|from| (heavy.to_string(), from)).into_iter().collect(),
            ..Records::default()
        }));
        held(&board, &token, GRANTEE).map(|grants| grants.iter().map(|g| g.at.clone()).collect::<Vec<_>>())
    };
    assert_eq!(listed("1.0.2.0.1.0.2.1", None), Ok(vec![at(1)]), "homed in another's doc 1, and asked nothing more");
    let heavy = at(2).to_string();
    let span = |start: &str, width: &str| json!({"start": start, "width": width});
    let (grant, unit) = (at(1).to_string(), "0.0.0.0.0.0.0.1");
    let withdrawn: Vec<Address> = Vec::new();
    for (what, from, want) in [
        ("the grant alone", follows(json!([span(&grant, unit)])), withdrawn),
        ("the grant and the link after it", follows(json!([span(&grant, "0.0.0.0.0.0.0.2")])), vec![at(1)]),
        ("the grant beside another", follows(json!([span(&grant, unit), span("1.0.9.0.64", "0.0.0.0.1")])), vec![at(1)]),
        ("another", follows(json!([span("1.0.9.0.64", "0.0.0.0.1")])), vec![at(1)]),
        ("none", follows(json!([])), vec![at(1)]),
        ("no link there", json!({"resp": "follow", "as_of": 9, "result": {"err": "invalid"}}), vec![at(1)]),
        ("a slot too heavy itself", json!({"resp": "rejected", "code": "too_many_items", "disposition": "permanent", "op": "follow_link"}), vec![at(1)]),
    ] {
        assert_eq!(listed(&heavy, Some(from)), Ok(want), "its `from` is {what}");
    }
    for unread in [follows(json!([{"width": "0.1"}])), follows(json!("x")), json!({"resp": "follow", "as_of": 9}), json!({"resp": "rejected", "code": "internal", "disposition": "reorder", "op": "follow_link"})] {
        let halt = listed(&heavy, Some(unread.clone())).expect_err("a `from` that does not read");
        assert!(halt.to_string().contains(&heavy), "{unread}: {halt}");
    }
}

/// A record that reads is read as it was, and an absent link is no record.
///
/// An empty `to` is the grant to every account, listed as one and refused a
/// second; a `null` link beside it is passed over.
#[test]
fn an_empty_to_that_reads_is_the_grant_to_every_account_and_a_null_link_is_none() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    for alone in [false, true] {
        let grants = vec![(at(1).to_string(), slots(naming(&[DOC]), naming(&[GRANTEE]))), (at(2).to_string(), Value::Null), (at(3).to_string(), slots(naming(&[OTHER_DOC]), json!([])))];
        let fake = records_board(Records { grants, alone, ..Records::default() });
        let board = fake::board(&fake);
        let listed = issued(&board, Some(&token), ISSUER).expect("a list");
        assert_eq!(listed.iter().map(|(g, s)| (g.at.clone(), g.grantee.clone(), s.clone())).collect::<Vec<_>>(), [(at(1), grantee(), GrantState::Live), (at(3), Grantee::Privashed, GrantState::Live)]);
        assert_eq!(held(&board, &token, GRANTEE).expect("a list").iter().map(|g| g.at.clone()).collect::<Vec<_>>(), [at(1)]);
        assert!(matches!(privash(&board, &issuer, &a(OTHER_DOC)), Err(Refusal::AlreadyShared(g)) if g.at == at(3)));
        assert_eq!(share(&board, &issuer, &a(OTHER_DOC), &a(GRANTEE)).map(|g| g.at), Ok(at(40)), "another key, empty");
        assert_eq!(links(&fake).len(), 1);
    }
}

/// AN ADDRESS LONGER THAN THIS CLIENT HOLDS, WRITTEN BY ANOTHER, STOPS NO
/// LIST. Any account may write a record that names this one beside such an
/// address, or grant one over its own space to everyone, and nobody can take
/// it away: [`held`] passes over a record that names one, in either slot, or
/// stands at one, and [`privashed`] over a row whose prefix is one, the rest
/// answered. A record of the issuer's doc 1 that withdraws the grant
/// withdraws it whatever its `to` holds. In the ledger, where the issuer's
/// own hand alone writes, such a record is not told from one that does not
/// read: it halts, naming it.
#[test]
fn an_address_longer_than_this_client_holds_ends_no_read_of_what_another_wrote() {
    let long = format!("1.0.{}", "9".repeat(40));
    let token = Token::parse(TOKEN).expect("a token");
    let good = (at(1).to_string(), slots(naming(&[DOC]), naming(&[GRANTEE])));
    let theirs = |k: u64| format!("1.0.2.0.1.0.2.{k}");
    let passed = vec![
        good.clone(),
        (theirs(1), slots(naming(&["1.0.2.0.64"]), naming(&[GRANTEE, &long]))),
        (theirs(2), slots(naming(&[&format!("{long}.0.64")]), naming(&[GRANTEE]))),
        (format!("{long}.0.1.0.2.1"), slots(naming(&[&format!("{long}.0.64")]), naming(&[GRANTEE]))),
    ];
    let board = fake::board(&records_board(Records { grants: passed, ..Records::default() }));
    assert_eq!(held(&board, &token, GRANTEE).expect("a list").iter().map(|g| g.at.clone()).collect::<Vec<_>>(), [at(1)]);
    let withdrawn = |to: Value| vec![good.clone(), (at(2).to_string(), slots(naming(&[&at(1).to_string()]), to))];
    for to in [naming(&[&long]), naming(&[GRANTEE, &long]), naming(&["1.0.9"]), json!([])] {
        let board = fake::board(&records_board(Records { grants: withdrawn(to.clone()), ..Records::default() }));
        assert_eq!(held(&board, &token, GRANTEE).expect("a list"), Vec::new(), "withdrawn, whatever its `to`: {to}");
    }
    let board = fake::board(&records_board(Records { grants: withdrawn(naming(&[&long])), ..Records::default() }));
    let halt = issued(&board, Some(&token), ISSUER).expect_err("the issuer's own record");
    assert!(halt.to_string().contains(&at(2).to_string()) && halt.to_string().contains("longer than this client holds"), "{halt}");

    let row = |prefix: &str, issuers: &[&str]| json!({"prefix": prefix, "issuers": issuers});
    let universal = |rows: Vec<Value>| privashed(&fake::board(&records_board(Records { universal: rows, ..Records::default() })), Some(&token));
    let listed = universal(vec![row(&format!("{long}.0.64"), &[&long]), row(DOC, &[ISSUER]), row(OTHER_DOC, &[&long, ISSUER])]).expect("a list");
    assert_eq!(listed, [Privashed { prefix: a(DOC), issuers: vec![a(ISSUER)] }, Privashed { prefix: a(OTHER_DOC), issuers: vec![a(ISSUER)] }]);
    for damaged in [json!({"prefix": 7, "issuers": [ISSUER]}), json!({"prefix": DOC}), row("1.0.0.7", &[ISSUER]), row(DOC, &["x"])] {
        let halt = universal(vec![row(DOC, &[ISSUER]), damaged.clone()]).expect_err("a row that does not read");
        assert!(halt.to_string().contains("`universal_grants` answered a document this client cannot read"), "{damaged}: {halt}");
    }
}

/// Returns a board on which `DOC` is the issuer's draft, or is published where
/// `published`, and holds one link of the type stages-for that leads from `from` to a
/// project; every request of the op `lost` is cut off.
fn staging_board(from: &'static str, published: bool, lost: Option<&'static str>) -> Arc<Fake> {
    Fake::failing(move |req| {
        let frame = fake::frame(req);
        let op = frame["op"].as_str().unwrap_or("?");
        if lost == Some(op) && op != "find_links_ftt" || lost == Some("find_links_ftt") && frame["q"]["ty"][0]["start"] == T_STAGES_FOR {
            return Err(DialError::Io("the line was cut".to_string()));
        }
        let unit = |at: &str| json!([{"start": at, "width": format!("{}1", "0.".repeat(at.split('.').count() - 1))}]);
        let answer = match op {
            "doc_metadata" => json!({"resp": "doc_metadata", "as_of": 9, "docs": [{"doc": DOC, "published": published, "owner": ISSUER}]}),
            "effective_owner" => json!({"resp": "owner", "as_of": 9, "prefix": if frame["addr"] == GRANTEE { GRANTEE } else { ISSUER }, "principal": 4}),
            "find_links_ftt" if frame["q"]["ty"][0]["start"] == T_STAGES_FOR => {
                assert_eq!(frame["q"]["home"], unit(DOC), "asked for by its home alone, where nobody else's is");
                json!({"resp": "addrs", "as_of": 9, "addrs": [format!("{DOC}.0.2.1")]})
            }
            "find_links_ftt" => json!({"resp": "addrs", "as_of": 9, "addrs": []}),
            "read_link" => json!({"resp": "link_value", "as_of": 9, "links": [{"at": 3, "link": {"slots": [unit(from), unit("1.0.1.0.70"), unit(T_STAGES_FOR)]}}]}),
            "retrieve_v" => json!({"resp": "delivery", "as_of": 9, "items": []}),
            "make_link" => json!({"resp": "ack_addr", "addr": at(40).to_string(), "at": 10}),
            _ if req.path == "/health" => json!({"auth": {"claimant": null, "local_trust": false, "origins": [], "signed_origins": []}, "log_position": 9}),
            op => panic!("the share sent an op this board does not answer: {op}"),
        };
        Ok(fake::json(200, answer))
    })
}

/// THE DRAFT OF THE NEW WORDS IS SHARED WITH NOBODY BY ITSELF (CHANGE-SETS-1363): neither
/// with one account nor with every one, and nothing is written. It is one by its own
/// link: one that leads from another document marks nothing, and nothing is refused of a
/// published document. Where the board cannot say it, nothing is shared either, and it is
/// said not to be known.
#[test]
fn the_draft_of_the_new_words_is_shared_with_nobody_by_itself() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    let shares = |fake: &Arc<Fake>| {
        let board = fake::board(fake);
        [share(&board, &issuer, &a(DOC), &a(GRANTEE)), privash(&board, &issuer, &a(DOC))]
    };
    let fake = staging_board(DOC, false, None);
    for answer in shares(&fake) {
        let Err(Refusal::OfAChange(refused)) = answer else { panic!("{answer:?}") };
        assert_eq!((refused.document.clone(), refused.projects.clone(), refused.drafts.clone()), (a(DOC), vec!["1.0.1.0.70".to_string()], Some(Vec::new())));
        let said = refused.to_string();
        assert!(said.contains("Nothing was shared by this") && said.contains("None of these changes has edited a file yet"), "{said}");
    }
    assert!(links(&fake).is_empty(), "nothing written: {:?}", fake.log());
    for lost in ["find_links_ftt", "read_link"] {
        let fake = staging_board(DOC, false, Some(lost));
        for answer in shares(&fake) {
            let Err(Refusal::Halt(halt)) = answer else { panic!("{lost}: {answer:?}") };
            let said = halt.to_string();
            assert!(said.contains(&format!("whether {DOC} belongs to a change, or holds anything of one, is not known")), "{lost}: {said}");
        }
        assert!(links(&fake).is_empty(), "{lost}: nothing written: {:?}", fake.log());
    }
    for (what, fake) in [("another draft's link", staging_board(OTHER_DOC, false, None)), ("a published document", staging_board(DOC, true, None))] {
        let board = fake::board(&fake);
        share(&board, &issuer, &a(DOC), &a(GRANTEE)).unwrap_or_else(|refused| panic!("{what}: {refused}"));
        assert_eq!(links(&fake).len(), 1, "{what}");
    }
}
