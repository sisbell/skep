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

fn grantee() -> Grantee {
    Grantee::Account(a(GRANTEE))
}

/// A row of the board's answer: the k-th record of the issuer's doc 1, a grant of `prefix`
/// to `grantee`, or to every account where that is null, in the state `state`.
fn row(k: u64, prefix: &str, grantee: Value, state: &str) -> Value {
    row_at(&at(k).to_string(), prefix, grantee, state)
}

fn row_at(at: &str, prefix: &str, grantee: Value, state: &str) -> Value {
    let (state, by) = state.split_once(' ').map_or((state, Value::Null), |(state, by)| (state, json!(by)));
    json!({"at": at, "prefix": prefix, "opens": null, "grantee": grantee, "replaces": null, "state": state, "taken_back_by": by})
}

/// The state of a grant that the record at `by` took back.
fn taken_back(by: u64) -> String {
    format!("taken_back {}", at(by))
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
    let grant = Grant { at: at(1), issuer: a(ISSUER), prefix: a(DOC), grantee: grantee(), replaces: None, opens: None };
    let (revoke, _) = revocation_frame(&a(HOME), &grant);
    assert_eq!(revoke["from"], json!({"addrs": [at(1).to_string()]}), "a revocation's `from` names the grant (PUB-5.13)");
    assert_eq!(revoke["to"], json!({"addrs": [GRANTEE]}));
    assert_eq!(revoke["ty"], json!({"addrs": [T_GRANT]}));
    assert!(revoke.get("replaces").is_none());
    // A reader at which no account can stand is named by no withdrawal (PUB-1261), and the
    // longest that this client holds still is.
    let to = |reader: &str| {
        let reader = answers::issued_page(&page(&[row(1, DOC, json!(reader), "stands")], None), None).expect("a page").rows[0].grantee.clone();
        revocation_frame(&a(HOME), &Grant { grantee: Grantee::Account(reader.expect("a reader")), ..grant.clone() }).0["to"].clone()
    };
    assert_eq!(to(&format!("1.0.{}", u64::MAX)), json!({"addrs": [format!("1.0.{}", u64::MAX)]}));
    assert_eq!(to(&format!("1.0.{}0", u64::MAX)), json!({"addrs": []}));
    let privashed = Grant { grantee: Grantee::Privashed, ..grant };
    assert_eq!(revocation_frame(&a(HOME), &privashed).0["to"], json!({"addrs": []}));
}

/// A page of the board's answer, `next` the address the next one is asked past.
fn page(rows: &[Value], next: Option<&str>) -> Value {
    json!({"resp": "issued_grants", "as_of": 9, "rows": rows, "next": next, "exhausted": next.is_none()})
}

/// A KEY'S STATE IS THE BOARD'S (PUB-5.15 (iv), PUB-1288): the newest grant of it that
/// counted, standing or taken back, and by which record; one that counts for nothing is no
/// state of it, nor is a grant of another document, to another reader or to everybody.
/// It is so whatever page each stands on.
#[test]
fn a_keys_state_is_its_newest_grant_that_counted_by_the_boards_answer() {
    let token = Token::parse(TOKEN).expect("a token");
    let revoked = |by: u64, of: u64| KeyState::Revoked(Revocation { at: at(by), revokes: at(of), issuer: a(ISSUER) });
    let mut rows = vec![
        row(1, DOC, json!(GRANTEE), &taken_back(2)),
        row(3, DOC, json!(GRANTEE), "counts_for_nothing"),
        row(4, OTHER_DOC, json!(GRANTEE), "stands"),
        row(5, DOC, json!("1.0.8"), "stands"),
        row(6, DOC, Value::Null, &taken_back(7)),
        row(8, OTHER_DOC, json!("1.0.8"), "counts_for_nothing"),
    ];
    for page in [1, 2, 100] {
        let fake = shares_board(Shares { rows: rows.clone(), page, ..Shares::default() });
        let board = fake::board(&fake);
        let state = |prefix: &str, grantee: &Grantee| key_state(&board, Some(&token), ISSUER, &a(prefix), grantee).expect("a state");
        let another = Grantee::Account(a("1.0.8"));
        assert_eq!(state(DOC, &grantee()), revoked(2, 1), "a share that counted for nothing behind it");
        assert_eq!(state(DOC, &Grantee::Privashed), revoked(7, 6));
        assert!(matches!(state(DOC, &another), KeyState::Live(grant) if grant.at == at(5) && grant.issuer == a(ISSUER)));
        assert_eq!(state(OTHER_DOC, &another), KeyState::Empty, "one that counts for nothing alone");
        assert_eq!(state(OTHER_DOC, &Grantee::Privashed), KeyState::Empty);
        assert_eq!(issued(&board, Some(&token), ISSUER).expect("a list").len(), rows.len(), "{page} a page");
    }
    let mut again = row(9, DOC, json!(GRANTEE), "stands");
    again["replaces"] = json!(at(2).to_string());
    rows.push(again);
    let board = fake::board(&shares_board(Shares { rows, page: 3, ..Shares::default() }));
    assert!(matches!(key_state(&board, Some(&token), ISSUER, &a(DOC), &grantee()), Ok(KeyState::Live(grant)) if grant.at == at(9) && grant.replaces == Some(at(2))));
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
    let standing = Grant { at: at(1), issuer: a(ISSUER), prefix: a(DOC), grantee: grantee(), replaces: None, opens: None };
    let text = Refusal::AlreadyShared(Box::new(standing)).to_string();
    assert!(text.contains("already shared with 1.0.7") && text.contains("revoke that grant") && text.contains("nothing was written"), "{text}");
    // Open to every account: no reader is named, since there is no one reader.
    let to_all = Grant { at: at(2), issuer: a(ISSUER), prefix: a(DOC), grantee: Grantee::Privashed, replaces: None, opens: None };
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
    // Each of these is said of more than one kind of record, and is true of every one.
    let text = Refusal::NotStanding(at(6)).to_string();
    assert!(text.contains("counts for nothing on this board and opens nothing to anybody") && text.contains("nothing was written") && !text.contains("its key"), "{text}");
    let text = Refusal::NotAGrant(at(6)).to_string();
    assert!(text.contains(&format!("no grant of yours stands at {}", at(6))) && text.contains("nothing was written") && !text.contains("names a revocation"), "{text}");
    let text = Refusal::AVersion { version: a("1.0.1.0.67.2"), document: a(DOC) }.to_string();
    assert!(text.contains("would open nothing") && text.contains(&format!("name {DOC};")) && text.contains("nothing was written"), "{text}");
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
        "find_links_ftt" => json!({"resp": "addrs", "as_of": 9, "addrs": []}),
        "issued_grants" => page(&[row(1, DOC, json!(GRANTEE), "stands")], None),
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

/// A CLAIM PAST THE HEAD'S READ ENDS THE ACT WITH NOTHING WRITTEN (PUB-3057): the link goes
/// unsigned to a board read as no one's, a claim lands ahead of it, and the board refuses it
/// for want of a signature. `privash` and `revoke` each say that, and send nothing a second
/// time. It is the same where the first answer was lost and the second asking is refused so.
/// A signed link that is refused so is this library's own fault, as ever.
#[test]
fn a_claim_past_the_head_read_ends_it_with_nothing_sent_again() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    for what in ["the grant", "the revocation"] {
        let racing = racing_board(json!({"resp": "ack_addr", "addr": at(2).to_string(), "at": 10}));
        let board = fake::board(&racing);
        let refused = match what {
            "the grant" => privash(&board, &issuer, &a(DOC)).expect_err(what),
            _ => revoke(&board, &issuer, &at(1)).expect_err(what),
        };
        assert_eq!(refused, Refusal::ClaimedMeanwhile, "{what}");
        assert!(refused.to_string().contains("was claimed while this was at work") && refused.to_string().contains("nothing was written"), "{refused}");
        let sent = links(&racing);
        assert!(sent.len() == 1 && sent[0].get("attest").is_none(), "{what}: one link, unsigned: {:?}", racing.log());
        assert_eq!(racing.log().last().map(String::as_str), Some("POST /op make_link"), "{what}: nothing is asked behind it");
    }
    for required in ["attestation_required", "signed_session_required"] {
        let fake = answers_in_turn(Shares::default(), vec![Err(cut()), Ok(rejected("credential_refused", Some(required)))]);
        assert_eq!(privash(&fake::board(&fake), &issuer, &a(DOC)), Err(Refusal::ClaimedMeanwhile), "{required}");
        assert_eq!(links(&fake).len(), 2, "the lost one was asked for again");
    }
    let signed = ledger_board(true, Some(ISSUER), json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_required", "disposition": "reorder", "op": "make_link"}));
    let answer = privash(&fake::board(&signed), &issuer, &a(DOC));
    let Err(Refusal::Halt(Halt::Halt(face))) = &answer else { panic!("{answer:?}") };
    assert!(face.state.contains("the record's attest") && face.act.contains("fault in this library"), "{face}");
    assert_eq!(links(&signed).len(), 1, "{:?}", signed.log());
}

/// A connection that broke once the request was written.
fn cut() -> DialError {
    DialError::Io(CUT.to_string())
}

fn unconnected() -> DialError {
    DialError::Connect("refused".to_string())
}

fn rejected(code: &str, detail: Option<&str>) -> Response {
    fake::json(200, json!({"resp": "rejected", "code": code, "detail": detail, "disposition": "permanent", "op": "make_link"}))
}

fn acked_at_40() -> Response {
    fake::json(200, json!({"resp": "ack_addr", "addr": at(40).to_string(), "at": 10}))
}

/// Returns the board of `shares` that answers one `make_link` after the other by `writes`,
/// and panics at one more.
fn answers_in_turn(shares: Shares, writes: Vec<Result<Response, DialError>>) -> Arc<Fake> {
    let (beneath, writes) = (shares_board(shares), std::sync::Mutex::new(writes.into_iter()));
    Fake::failing(move |req| match fake::frame(req)["op"] == "make_link" {
        true => writes.lock().unwrap().next().expect("no write more than the test answers"),
        false => crate::dial::Dialer::exchange(&*beneath, &fake::origin(), req),
    })
}

/// WHAT IS ASKED FOR AGAIN, AND WHAT THEN IS KNOWN (PUB-1295), at a share and at a revoke: each
/// answer to the first asking, each to the second, how many were sent, and what came of it.
/// The two requests are one, to the byte, under one session. No read behind a write names a
/// session.
#[test]
fn a_lost_answer_is_asked_for_once_more_and_no_other_answer_is() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    let busy = || Ok(fake::json(503, json!({"error": "busy"})));
    let failed = || Ok(fake::json(500, json!({"error": "internal_panic"})));
    let gateway = |status| move || Ok(Response { status, headers: Default::default(), body: b"<html>".to_vec() });
    let (bad_gateway, no_time, full) = (gateway(502), gateway(504), gateway(503));
    let halted = || Ok(rejected(HALTED, None));
    let lost = || Err(cut());
    let none = || Err(unconnected());
    type Answers = Vec<Result<Response, DialError>>;
    let cells: Vec<(&str, Answers, &str)> = vec![
        ("taken", vec![Ok(acked_at_40())], "taken"),
        ("refused", vec![Ok(rejected("publish_rate", None))], "1"),
        ("busy", vec![busy()], "3"),
        ("the session ended", vec![Ok(fake::closed())], "3"),
        ("the board failed", vec![failed()], "not known"),
        ("halted", vec![halted()], "halted"),
        ("lost, taken", vec![lost(), Ok(acked_at_40())], "taken again"),
        ("lost, refused", vec![lost(), Ok(rejected("publish_rate", None))], "1"),
        ("a 502, taken", vec![bad_gateway(), Ok(acked_at_40())], "taken again"),
        ("a 504, taken", vec![no_time(), Ok(acked_at_40())], "taken again"),
        ("a gateway's 503, taken", vec![full(), Ok(acked_at_40())], "taken again"),
        ("no answer of the wire's, taken", vec![Ok(fake::json(200, json!({"hello": 1}))), Ok(acked_at_40())], "taken again"),
        ("lost, lost", vec![lost(), lost()], "not known"),
        ("lost, no connection", vec![lost(), none()], "not known"),
        ("lost, busy", vec![lost(), busy()], "not known"),
        ("lost, failed", vec![lost(), failed()], "not known"),
        ("lost, a 502", vec![lost(), bad_gateway()], "not known"),
        ("lost, halted", vec![lost(), halted()], "halted"),
        ("lost, the session ended", vec![lost(), Ok(fake::closed())], "not known"),
        ("no connection, taken", vec![none(), Ok(acked_at_40())], "taken"),
        ("no connection, lost", vec![none(), lost()], "not known"),
        ("no connection, busy", vec![none(), busy()], "3"),
        ("no connection, twice", vec![none(), none()], "4"),
    ];
    for (what, writes, ends) in cells {
        for act in ["share", "revoke"] {
            let rows = if act == "share" { Vec::new() } else { vec![row(1, DOC, json!(GRANTEE), "stands")] };
            let (asked, answers) = (writes.len(), writes.clone());
            let fake = answers_in_turn(Shares { rows, ..Shares::default() }, answers);
            let board = fake::board(&fake);
            let (came, unanswered) = match act {
                "share" => match share_over(&board, &issuer, &a(DOC), &grantee(), &Before { key: KeyState::Empty, wider: Vec::new(), undoes: Vec::new() }) {
                    Ok(Shared { record: Record::Taken { at: here, again }, .. }) if here == at(40) => (if again { "taken again" } else { "taken" }.to_string(), None),
                    Ok(Shared { record: Record::NotKnown(unanswered), found, .. }) => {
                        assert_eq!(found, Ok(Found { standing: None, own: None, ended: None }), "{what}");
                        (String::new(), Some(unanswered))
                    }
                    Err(Refusal::Halt(halt)) => (halt.exit_code().to_string(), None),
                    other => panic!("{what}: {other:?}"),
                },
                _ => match revoke(&board, &issuer, &at(1)) {
                    Ok(revocation) => {
                        assert_eq!(revocation.at, at(40));
                        (ends.to_string(), None)
                    }
                    Err(Refusal::NotKnown(what)) => {
                        assert_eq!(what.not_read, None);
                        (String::new(), Some(what.unanswered))
                    }
                    Err(Refusal::Halt(halt)) => (halt.exit_code().to_string(), None),
                    other => panic!("{what}: {other:?}"),
                },
            };
            let came = unanswered.as_ref().map_or(came, |unanswered| if unanswered.is_halted() { "halted" } else { "not known" }.to_string());
            assert_eq!(came, ends, "{what}, {act}");
            assert_eq!(unanswered.is_some_and(|unanswered| unanswered.second.is_none()), ["not known", "halted"].contains(&ends) && asked == 1, "{what}, {act}");
            let sent = fake.sent.lock().unwrap();
            let is_write = |req: &DialRequest| fake::frame(req)["op"] == "make_link";
            let writes: Vec<&DialRequest> = sent.iter().map(|(_, req)| req).filter(|req| is_write(req)).collect();
            assert_eq!(writes.len(), asked, "{what}, {act}");
            assert!(writes.iter().all(|one| one.body == writes[0].body && one.headers == writes[0].headers), "{what}, {act}: one request");
            assert!(fake::frame(writes[0])["id"].as_str().is_some_and(|id| id.len() > 16), "{what}, {act}");
            let behind = sent.iter().map(|(_, req)| req).skip_while(|req| !is_write(req)).filter(|req| !is_write(req));
            for read in behind {
                assert!(!read.headers.iter().any(|(name, _)| name == "Skepd-Session"), "{what}, {act}: a read behind the write names no session");
            }
        }
    }
}

/// WHAT IS FOUND BEHIND A SHARE OF WHICH NO ANSWER CAME, in the library's two short forms too:
/// the grant that stands, whosever it is; one that was taken back; nothing, which is no proof;
/// and a read that fails is told as that, and not as one that found nothing.
#[test]
fn what_is_found_behind_a_lost_share_is_what_is_answered() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    // The rows stand there only once the write was sent.
    let behind = |rows: Vec<Value>, lost: bool| {
        let (before, after) = (shares_board(Shares::default()), shares_board(Shares { rows, instead: lost.then(|| (None, json!(CUT))), ..Shares::default() }));
        let sent = AtomicBool::new(false);
        Fake::failing(move |req| {
            if fake::frame(req)["op"] == "make_link" {
                sent.store(true, Ordering::SeqCst);
                return Err(cut());
            }
            crate::dial::Dialer::exchange(if sent.load(Ordering::SeqCst) { &*after } else { &*before }, &fake::origin(), req)
        })
    };
    let naming = |k: u64, by: u64, state: &str| {
        let mut row = row(k, DOC, json!(GRANTEE), state);
        row["replaces"] = json!(at(by).to_string());
        row
    };
    let shares = |fake: &Arc<Fake>| share(&fake::board(fake), &issuer, &a(DOC), &a(GRANTEE));
    let first = || row(1, DOC, json!(GRANTEE), &taken_back(2));
    assert_eq!(shares(&behind(vec![row(1, DOC, json!(GRANTEE), "stands")], false)).map(|grant| grant.at), Ok(at(1)));
    assert_eq!(shares(&behind(vec![first(), naming(3, 2, "stands")], false)).map(|grant| grant.at), Ok(at(3)), "made after the first was taken back");
    assert_eq!(shares(&behind(vec![first()], false)), Err(Refusal::TakenBack { by: at(2) }));
    assert_eq!(shares(&behind(vec![first(), naming(3, 2, &taken_back(4))], false)), Err(Refusal::TakenBack { by: at(2) }), "the one that names what this names");
    for others in [vec![], vec![row(1, OTHER_DOC, json!(GRANTEE), "stands"), row(2, DOC, json!("1.0.8"), "stands"), row(3, DOC, Value::Null, &taken_back(4)), row(5, DOC, json!(GRANTEE), "counts_for_nothing")]] {
        let Err(Refusal::NotKnown(what)) = shares(&behind(others, false)) else { panic!("nothing of this share's stands") };
        assert!(what.not_read.is_none() && what.to_string().contains("no proof") && what.to_string().contains("may still come in"), "{what}");
    }
    let Err(Refusal::NotKnown(what)) = shares(&behind(Vec::new(), true)) else { panic!("the read was cut") };
    assert!(what.not_read.is_some() && what.to_string().contains("could not be read either") && !what.to_string().contains("not there"), "{what}");
}

/// What the board of [`shares_board`] holds, and how it answers.
#[derive(Clone)]
struct Shares {
    /// What the issuer has shared.
    rows: Vec<Value>,
    /// What others have, by their accounts.
    others: Vec<(&'static str, Vec<Value>)>,
    /// The links that the search for what names the reader finds.
    found: Vec<String>,
    /// The rows of `universal_grants`.
    universal: Vec<Value>,
    /// How many rows a page of the board's holds, and links a page of the search.
    page: usize,
    /// What is answered in place of the page asked past this address, `None` the first,
    /// where more than one row is asked for; and in place of an ask for one.
    instead: Option<(Option<u64>, Value)>,
    instead_of_one: Option<Value>,
}

impl Default for Shares {
    fn default() -> Shares {
        Shares { rows: Vec::new(), others: Vec::new(), found: Vec::new(), universal: Vec::new(), page: 100, instead: None, instead_of_one: None }
    }
}

/// The request is cut off where this is answered.
const CUT: &str = "the line was cut";

/// Returns a board no one has claimed that holds `shares`.
///
/// The issuer owns its documents, each a draft, and a `make_link` is acknowledged.
fn shares_board(shares: Shares) -> Arc<Fake> {
    let past = |frame: &Value, at: &str| frame["cur"].as_str().is_none_or(|cur| parse_address(at) > parse_address(cur));
    Fake::failing(move |req| {
        if req.path == "/health" {
            return Ok(fake::json(200, json!({"auth": {"claimant": null, "local_trust": false, "origins": [], "signed_origins": []}, "log_position": 9})));
        }
        let frame = fake::frame(req);
        let asked = frame["n"].as_u64().unwrap_or(0) as usize;
        let answer = match frame["op"].as_str().unwrap_or("?") {
            "retrieve_v" => json!({"resp": "delivery", "as_of": 9, "items": []}),
            "doc_metadata" => json!({"resp": "doc_metadata", "as_of": 9, "docs": [{"doc": frame["docs"][0], "published": false, "owner": ISSUER}]}),
            "effective_owner" => {
                let addr = frame["addr"].as_str().expect("an address");
                json!({"resp": "owner", "as_of": 9, "prefix": if addr.starts_with(ISSUER) { ISSUER } else { addr }, "principal": 4})
            }
            "find_links_ftt" => {
                assert_ne!(frame["q"]["ty"][0]["start"], T_GRANT, "no sharing record is searched for to be judged here");
                json!({"resp": "addrs", "as_of": 9, "addrs": []})
            }
            "window_ftt" => {
                assert_eq!(frame["q"]["to"][0]["start"], format!("{GRANTEE}.0.1"), "under the reader's account, and under none of those beneath it");
                let found: Vec<&String> = shares.found.iter().filter(|link| past(&frame, link)).collect();
                let batch = &found[..found.len().min(asked.min(shares.page))];
                json!({"resp": "page", "as_of": 9, "window": {"batch": batch, "exhausted": batch.len() == found.len(), "next": batch.last().map_or(frame["cur"].clone(), |last| json!(last))}})
            }
            "issued_grants" => {
                let instead = if asked == 1 { shares.instead_of_one.clone() } else { shares.instead.clone().filter(|(cur, _)| frame["cur"] == json!(cur.map(|k| at(k).to_string()))).map(|(_, answer)| answer) };
                if let Some(answer) = instead.filter(|_| frame["account"] == ISSUER) {
                    return if answer == CUT { Err(DialError::Io(CUT.to_string())) } else { Ok(fake::json(200, answer)) };
                }
                let rows = if frame["account"] == ISSUER { &shares.rows } else { &shares.others.iter().find(|(account, _)| frame["account"] == *account).expect("an account that the test names").1 };
                let rows: Vec<Value> = rows.iter().filter(|row| past(&frame, row["at"].as_str().expect("an address"))).cloned().collect();
                let ends = rows.len().min(asked.min(shares.page));
                let next = rows[..ends].last().filter(|_| ends < rows.len()).and_then(|last| last["at"].as_str());
                page(&rows[..ends], next)
            }
            "universal_grants" => json!({"resp": "universal_grants", "as_of": 9, "rows": shares.universal, "next": null, "exhausted": true}),
            "make_link" => json!({"resp": "ack_addr", "addr": at(40).to_string(), "at": 10}),
            op => panic!("the module sent an op this board does not answer: {op}"),
        };
        Ok(fake::json(200, answer))
    })
}

/// Every read and write that goes by what the issuer has shared, with [`held`] by the
/// reader's side, and [`revoke`] of the grant at `at(1)` last: each one's name, and the
/// halt it ended in where it did.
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
        ("share", share(&board, &issuer, &a(OTHER_DOC), &a(GRANTEE)).err().and_then(refused)),
        ("privash", privash(&board, &issuer, &a(OTHER_DOC)).err().and_then(refused)),
        ("revoke", revoke(&board, &issuer, &at(1)).err().and_then(refused)),
    ]
}

/// A PAGE THAT IS NOT ANSWERED ENDS EVERY READ, AND NOTHING IS WRITTEN PAST IT, BUT A
/// REVOKE (PUB-2964; SP-14). Of three pages one is refused, cut off, or damaged: in
/// turn each member of a row that a reader goes by, above all a missing `grantee`, which
/// read as none would be a grant to every account. Each list and each state halts, and
/// neither a share nor a privash writes. The revoke asks for its one grant, and is written.
/// Where it is that one that is not answered, it halts too.
#[test]
fn a_page_that_is_not_answered_ends_every_read_and_every_share_and_no_revoke() {
    let rows: Vec<Value> = (1..=5).map(|k| row(k, &format!("1.0.1.0.{}", 100 + k), json!(GRANTEE), "stands")).collect();
    let damaged = |member: &str, value: Option<Value>| {
        let mut bad = rows[2].clone();
        match value {
            Some(value) => bad[member] = value,
            None => drop(bad.as_object_mut().expect("a row").remove(member)),
        }
        page(&[bad, rows[3].clone()], Some(&at(4).to_string()))
    };
    let whole = page(&rows[2..4], Some(&at(4).to_string()));
    let with = |member: &str, value: Value| {
        let mut bad = whole.clone();
        bad[member] = value;
        bad
    };
    let mut answers = vec![
        ("cut off", json!(CUT)),
        ("refused", json!({"resp": "rejected", "code": "internal", "disposition": "reorder", "op": "issued_grants"})),
        ("no account", json!({"resp": "rejected", "code": "not_an_account", "disposition": "reorder", "op": "issued_grants"})),
        ("another answer", json!({"resp": "page", "as_of": 9, "window": {"batch": [], "exhausted": true, "next": null}})),
        ("no rows", with("rows", Value::Null)),
        ("no word whether it is the last", with("exhausted", Value::Null)),
        ("not the last, and no next", with("next", Value::Null)),
        ("a next that does not get on", with("next", json!(at(2).to_string()))),
        ("a next ahead of its own rows", with("next", json!(at(3).to_string()))),
        ("rows out of their order", with("rows", json!([rows[3], rows[2]]))),
        ("a row twice", with("rows", json!([rows[2], rows[2]]))),
        ("a row of the page before", with("rows", json!([rows[1], rows[2]]))),
        ("a state of no name", damaged("state", Some(json!("open")))),
        ("taken back by nothing", damaged("state", Some(json!("taken_back")))),
        ("standing and taken back", damaged("taken_back_by", Some(json!(at(9).to_string())))),
        ("a prefix that is no address", damaged("prefix", Some(json!("1.0.x")))),
    ];
    answers.extend(["at", "prefix", "opens", "grantee", "replaces", "state", "taken_back_by"].map(|member| (member, damaged(member, None))));
    let shares = Shares { rows: rows.clone(), found: vec![at(1).to_string()], page: 2, ..Shares::default() };
    for (what, answer) in &answers {
        let fake = shares_board(Shares { instead: Some((Some(2), answer.clone())), ..shares.clone() });
        for (read, halt) in every_reader(&fake) {
            assert_eq!(halt.is_none(), read == "revoke", "{what}: {read}: {halt:?}");
        }
        let sent = links(&fake);
        assert_eq!(sent.len(), 1, "{what}: {:?}", fake.log());
        assert_eq!(sent[0]["from"], json!({"addrs": [at(1).to_string()]}), "{what}: the withdrawal alone");
        let fake = shares_board(Shares { instead_of_one: Some(answer.clone()), ..shares.clone() });
        let token = Token::parse(TOKEN).expect("a token");
        let signer = crate::sign::signer_from_seed(&[42; 32]);
        let refused = revoke(&fake::board(&fake), &Issuer { token: &token, account: ISSUER, signer: &signer }, &at(1)).expect_err(what);
        assert!(matches!(refused, Refusal::Halt(_) | Refusal::NotAGrant(_)), "{what}: {refused}");
        assert!(links(&fake).is_empty(), "{what}: {:?}", fake.log());
    }
    let refused = shares_board(Shares { instead: Some((None, answers[1].1.clone())), ..shares });
    let halt = issued(&fake::board(&refused), None, ISSUER).expect_err("refused").to_string();
    assert!(halt.contains("internal") && halt.contains("what 1.0.1 has shared"), "it says what failed: {halt}");
}

/// A BOARD OLDER THAN THIS CLIENT does not know the read, and that is what each says: what
/// was shared is not known, never that it is nothing, and whose doing helps. Nothing is
/// written, by a revoke neither: it cannot know what it would take back.
#[test]
fn a_board_that_does_not_know_the_read_is_said_to_be_older() {
    let unknown = json!({"resp": "rejected", "code": "malformed", "detail": "unknown op 'issued_grants'", "disposition": "permanent", "op": "unparseable"});
    let fake = shares_board(Shares { found: vec![at(1).to_string()], instead: Some((None, unknown.clone())), instead_of_one: Some(unknown), ..Shares::default() });
    for (read, halt) in every_reader(&fake) {
        let said = halt.unwrap_or_else(|| panic!("{read} ended well")).to_string();
        assert!(said.contains("what 1.0.1 has shared is not known") && said.contains("older than this skep") && said.contains("nothing was written"), "{read}: {said}");
    }
    assert!(links(&fake).is_empty(), "{:?}", fake.log());
}

/// A revoke asks for its one grant and reads no other, wherever it stands among them
/// (PUB-3052), and what is no grant that stands is refused with nothing written.
#[test]
fn a_revoke_asks_for_its_one_grant_past_the_address_before_it() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    let rows = vec![row(1, DOC, json!(GRANTEE), "stands"), row(3, DOC, json!("1.0.8"), &taken_back(4)), row(5, DOC, json!("1.0.9"), "counts_for_nothing"), row(10, OTHER_DOC, Value::Null, "stands")];
    let fake = shares_board(Shares { rows, ..Shares::default() });
    let board = fake::board(&fake);
    let asked = |fake: &Fake| fake.sent.lock().unwrap().iter().map(|(_, req)| fake::frame(req)).filter(|frame| frame["op"] == "issued_grants").map(|frame| (frame["cur"].clone(), frame["n"].clone())).collect::<Vec<_>>();
    assert_eq!(revoke(&board, &issuer, &at(1)).map(|r| r.at), Ok(at(40)));
    assert_eq!(revoke(&board, &issuer, &at(10)).map(|r| r.at), Ok(at(40)));
    assert_eq!(asked(&fake), [(Value::Null, json!(1)), (json!(at(9).to_string()), json!(1))]);
    assert_eq!(links(&fake).len(), 2);
    assert_eq!(revoke(&board, &issuer, &at(3)), Err(Refusal::AlreadyRevoked { grant: at(3), by: at(4) }));
    assert_eq!(revoke(&board, &issuer, &at(5)), Err(Refusal::NotStanding(at(5))));
    for none in [at(2), at(4), at(11), a("1.0.1.0.1.0.1.5"), a("1.0.1.0.1")] {
        assert_eq!(revoke(&board, &issuer, &none), Err(Refusal::NotAGrant(none.clone())));
    }
    assert!(matches!(revoke(&board, &issuer, &a("1.0.1.0.64.0.2.1")), Err(Refusal::NotYours { .. })), "homed in a draft");
    assert_eq!(links(&fake).len(), 2, "nothing more is written");
}

/// WHAT IS SHARED WITH A PERSON GOES BY EACH GIVER'S OWN ANSWER (PUB-1298). The search says
/// where to look and nothing more, page by page: a link that a stranger wrote, whatever it
/// names, hides nothing and lists nothing; each account is asked about once, however many
/// links of its are found; one found in no first document is asked about by nobody. Of the
/// answer it is the grants that stand, to this account exactly. One over an address longer
/// than this client holds is passed over; what an agent shares of its hirer's is not, and
/// says what of it opens.
#[test]
fn what_is_shared_with_a_person_is_what_each_giver_stands_by() {
    let token = Token::parse(TOKEN).expect("a token");
    let long = format!("1.0.1.0.{}", "9".repeat(40));
    let wider = |mut row: Value| {
        row["opens"] = json!("1.0.9.1");
        row
    };
    let rows = vec![
        row(1, DOC, json!(GRANTEE), "stands"),
        row(2, DOC, json!("1.0.7.1"), "stands"),
        row(3, DOC, Value::Null, "stands"),
        row(4, OTHER_DOC, json!(GRANTEE), &taken_back(5)),
        row(6, OTHER_DOC, json!(GRANTEE), "counts_for_nothing"),
        row(7, &long, json!(GRANTEE), "stands"),
        row(12, ISSUER, json!(GRANTEE), "stands"),
    ];
    let agents = "1.0.9.1.0.1.0.2.1";
    let found = [at(1).to_string(), at(2).to_string(), at(12).to_string(), "1.0.3.0.1.0.2.1".into(), "1.0.4.0.64.0.2.1".into(), agents.into()];
    let others = vec![("1.0.3", Vec::new()), ("1.0.9.1", vec![wider(row_at(agents, "1.0.9", json!(GRANTEE), "stands"))])];
    for page in [1, 2, 100] {
        let fake = shares_board(Shares { rows: rows.clone(), others: others.clone(), found: found.to_vec(), page, ..Shares::default() });
        let listed = held(&fake::board(&fake), &token, GRANTEE).expect("a list");
        assert_eq!(listed.iter().map(|grant| (grant.at.to_string(), grant.opens.clone())).collect::<Vec<_>>(), [(at(1).to_string(), None), (at(12).to_string(), None), (agents.to_string(), Some(a("1.0.9.1")))], "{page} a page");
        let firsts = fake.sent.lock().unwrap().iter().map(|(_, req)| fake::frame(req)).filter(|frame| frame["op"] == "issued_grants" && frame["cur"].is_null()).count();
        assert_eq!(firsts, 3, "each account once: {:?}", fake.log());
    }
}

/// AN ADDRESS LONGER THAN THIS CLIENT HOLDS SHUTS NO LIST (PUB-2965): what the caller
/// issued gives it as the board spells it, with its state, every other grant beside it, and
/// it is taken back by its address; what is open to everybody passes over such a row, and
/// such an issuer.
#[test]
fn an_address_longer_than_this_client_holds_is_listed_as_it_is_spelled_and_taken_back() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    // The longest that the wire writes: 256 numbers of 4,096 digits.
    let longest = format!("1.0{}", format!(".{}", "9".repeat(4_096)).repeat(254));
    for long in [format!("1.0.{}", "9".repeat(40)), format!("1.0.{}", 1u128 << 64), longest] {
        let rows = vec![row(1, DOC, json!(GRANTEE), "stands"), row(2, DOC, json!(long), "stands"), row(3, &format!("{long}.0.64"), json!(long), "stands"), row(4, OTHER_DOC, json!(GRANTEE), "stands")];
        let rows = if long.len() > 1_000 { rows.into_iter().filter(|row| row["at"] != at(3).to_string()).collect() } else { rows };
        let fake = shares_board(Shares { rows: rows.clone(), ..Shares::default() });
        let board = fake::board(&fake);
        let listed = issued(&board, Some(&token), ISSUER).expect("a list");
        let spelled: Vec<Value> = listed.iter().map(|(grant, state)| { assert_eq!(*state, GrantState::Live); row_at(&grant.at.to_string(), &grant.prefix.to_string(), json!(grant.grantee.text()), "stands") }).collect();
        assert_eq!(spelled, rows);
        revoke(&board, &issuer, &at(2)).expect("taken back");
        assert_eq!(links(&fake)[0]["to"], json!({"addrs": []}));
        assert_eq!(share(&board, &issuer, &a("1.0.1.0.99"), &a(GRANTEE)).map(|grant| grant.at), Ok(at(40)), "another draft is shared beside it");
    }
    let long = format!("1.0.{}", "9".repeat(40));
    let wide = |prefix: &str, issuers: &[&str]| json!({"prefix": prefix, "issuers": issuers});
    let universal = |rows: Vec<Value>| privashed(&fake::board(&shares_board(Shares { universal: rows, ..Shares::default() })), Some(&token));
    let listed = universal(vec![wide(DOC, &[ISSUER]), wide(OTHER_DOC, &[&long, ISSUER]), wide(&format!("{long}.0.64"), &[&long])]).expect("a list");
    assert_eq!(listed.breaks_off, None);
    assert_eq!(listed.listed, [Privashed { prefix: a(DOC), issuers: vec![a(ISSUER)] }, Privashed { prefix: a(OTHER_DOC), issuers: vec![a(ISSUER)] }]);
    for damaged in [json!({"prefix": 7, "issuers": [ISSUER]}), json!({"prefix": DOC}), wide("1.0.0.7", &[ISSUER]), wide(DOC, &["x"])] {
        let halt = universal(vec![wide(DOC, &[ISSUER]), damaged.clone()]).expect_err("a row that does not read");
        assert!(halt.to_string().contains("`universal_grants` answered a document this client cannot read"), "{damaged}: {halt}");
    }
}

/// A board of no one's that answers `universal_grants` by `page`, which is handed what the
/// page is asked past, `null` at the first, and whether the frame names a page at all.
fn everybodys(page: impl Fn(&Value, bool) -> Result<Value, DialError> + Send + Sync + 'static) -> Arc<Fake> {
    Fake::failing(move |req| {
        let frame = fake::frame(req);
        assert_eq!(frame["op"], "universal_grants");
        page(&frame["cur"], frame.get("n").is_some()).map(|answer| fake::json(200, answer))
    })
}

/// WHAT IS OPEN TO EVERYBODY IS READ PAGE BY PAGE TO THE LAST (PUB-2070, PUB-3077): past a
/// short page and an empty one, and from an address that this client cannot hold, given back
/// as the board spelled it. Where a page behind the first fails, in whatever way, what came
/// before it is given with the address past which nothing is known and why; where the first
/// does, nothing is (PUB-1299).
#[test]
fn what_is_open_to_everybody_is_read_to_its_last_page_or_says_where_it_breaks_off() {
    let long = format!("1.0.{}", "9".repeat(4_000));
    let wide = |prefix: &str| json!({"prefix": prefix, "issuers": [ISSUER]});
    let of = |rows: &[&str], next: Option<&str>| json!({"resp": "universal_grants", "as_of": 9, "rows": rows.iter().map(|row| wide(row)).collect::<Vec<_>>(), "next": next, "exhausted": next.is_none()});
    // Three pages: a row, none, and one behind an address that is longer than any held.
    let pages = [(Value::Null, of(&[DOC], Some(DOC))), (json!(DOC), of(&[], Some(&long))), (json!(long), of(&["1.0.99999999999999999999.0.5"], None))];
    let listed = |pages: Vec<(Value, Result<Value, DialError>)>| {
        let fake = everybodys(move |cur, _| pages.iter().find(|(at, _)| at == cur).unwrap_or_else(|| panic!("no page past {cur}")).1.clone());
        (privashed(&fake::board(&fake), None), fake)
    };
    let good = || pages.iter().map(|(cur, page)| (cur.clone(), Ok(page.clone()))).collect::<Vec<_>>();
    let damaged = {
        let mut pages = good();
        pages[2].1 = Ok(of(&[&format!("{long}.0.5")], None));
        pages
    };
    let row = Privashed { prefix: a(DOC), issuers: vec![a(ISSUER)] };
    let (whole, fake) = listed(damaged);
    assert_eq!(whole, Ok(Privashes { listed: vec![row.clone()], breaks_off: None }));
    assert_eq!(fake.sent.lock().unwrap().len(), 3);

    let refused = json!({"resp": "rejected", "code": "history_busy", "disposition": "retry", "op": "universal_grants"});
    let leads = |rows: &[&str], next: &str| Ok(of(rows, Some(next)));
    for k in 0..3 {
        let past = pages[k].0.as_str().map(str::to_string);
        let before = past.as_deref().unwrap_or("1");
        let mut ways = vec![
            ("refused", Ok(refused.clone())),
            ("lost", Err(DialError::Io(CUT.to_string()))),
            ("too long", Err(DialError::TooLarge { cap: 1 })),
            ("no answer of the wire's", Err(DialError::Response("no JSON".to_string()))),
            ("does not say whether it is the last", Ok(json!({"resp": "universal_grants", "as_of": 9, "rows": []}))),
            ("another answer", Ok(json!({"resp": "addrs", "as_of": 9, "addrs": [], "rows": [], "next": null, "exhausted": true}))),
            ("does not say where to go on", Ok(json!({"resp": "universal_grants", "as_of": 9, "rows": [], "next": null, "exhausted": false}))),
            ("a row twice", Ok(of(&["1.0.999999999999999999999.0.7"; 2], None))),
            ("ends before its last row", leads(&[&format!("{long}.5")], &long)),
        ];
        if k > 0 {
            ways.extend([("leads to where it began", leads(&[], before)), ("leads back", leads(&[], "1.0.1")), ("gives a row again", Ok(of(&[DOC], None)))]);
        }
        for (way, answer) in ways {
            let mut pages = good();
            pages[k].1 = answer;
            let (read, fake) = listed(pages);
            assert_eq!(fake.sent.lock().unwrap().len(), k + 1, "{way} at page {k}: nothing is asked behind it");
            match (k, read) {
                (0, Err(_)) => {}
                (1 | 2, Ok(Privashes { listed, breaks_off: Some(BreaksOff { past: at, .. }) })) => assert_eq!((listed, Some(at.to_string())), (vec![row.clone()], past.clone()), "{way} at page {k}"),
                (_, other) => panic!("{way} at page {k}: {other:?}"),
            }
        }
    }
}

/// A SESSION THAT ENDS BETWEEN TWO PAGES ends the list there and not as its last page: the
/// board answers the dead one as a guest, no row and nothing behind, beside the death signal.
#[test]
fn a_session_that_ends_between_two_pages_breaks_the_list_off() {
    let token = Token::parse(TOKEN).expect("a token");
    let fake = Fake::failing(|req| {
        let first = fake::frame(req)["cur"].is_null();
        let rows = if first { json!([{"prefix": DOC, "issuers": [ISSUER]}]) } else { json!([]) };
        let mut answer = if first { fake::json(200, Value::Null) } else { fake::closed() };
        answer.status = 200;
        answer.body = json!({"resp": "universal_grants", "as_of": 9, "rows": rows, "next": DOC, "exhausted": !first}).to_string().into_bytes();
        Ok(answer)
    });
    let read = privashed(&fake::board(&fake), Some(&token)).expect("what came");
    assert_eq!(read.listed, [Privashed { prefix: a(DOC), issuers: vec![a(ISSUER)] }]);
    let breaks_off = read.breaks_off.expect("no whole list");
    assert!(breaks_off.past == a(DOC) && breaks_off.why.to_string().contains("the session ended"), "{breaks_off:?}");
}

/// A BOARD OLDER THAN THE PAGES is asked for the whole in one answer, which is all that it
/// knows, and that is the list; where it is none, the list was not read. One that says in such
/// an answer that there is more is believed.
#[test]
fn a_board_that_knows_no_pages_is_asked_for_the_whole_in_one_answer() {
    let older = json!({"resp": "rejected", "code": "malformed", "detail": "unknown field 'cur'", "disposition": "permanent", "op": "unparseable"});
    let rows = json!([{"prefix": DOC, "issuers": [ISSUER]}]);
    let read = |whole: Result<Value, DialError>| {
        let older = older.clone();
        let fake = everybodys(move |_, names_a_page| if names_a_page { Ok(older.clone()) } else { whole.clone() });
        let read = privashed(&fake::board(&fake), None);
        assert_eq!(fake.sent.lock().unwrap().len(), 2);
        read
    };
    let whole = read(Ok(json!({"resp": "universal_grants", "as_of": 9, "rows": rows})));
    assert_eq!(whole, Ok(Privashes { listed: vec![Privashed { prefix: a(DOC), issuers: vec![a(ISSUER)] }], breaks_off: None }));
    assert!(read(Err(DialError::TooLarge { cap: 1 })).is_err());
    assert!(read(Ok(json!({"resp": "universal_grants", "as_of": 9, "rows": rows, "next": DOC, "exhausted": false}))).is_err(), "a part is no whole");
}

/// THE ADDRESS OF A VERSION IS SHARED BY NOBODY (PUB-1239, PUB-1294): with one account or
/// with every one it is refused by the address alone, with the document that is meant, ahead
/// of any read of it and with nothing written.
#[test]
fn a_share_of_a_versions_address_is_refused_and_names_the_document() {
    let token = Token::parse(TOKEN).expect("a token");
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let issuer = Issuer { token: &token, account: ISSUER, signer: &signer };
    let fake = shares_board(Shares::default());
    let board = fake::board(&fake);
    for version in [format!("{DOC}.1"), format!("{DOC}.1.1.4")] {
        let refusal = Err(Refusal::AVersion { version: a(&version), document: a(DOC) });
        for reader in [grantee(), Grantee::Privashed] {
            assert_eq!(may_open(&board, &issuer, &a(&version), &reader).map(|_| ()), refusal, "{version}");
        }
    }
    assert!(!fake.log().iter().any(|line| line.ends_with("doc_metadata") || line.ends_with("make_link")), "{:?}", fake.log());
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
            "issued_grants" => page(&[], None),
            "read_link" => json!({"resp": "link_value", "as_of": 9, "links": [{"at": 3, "link": {"slots": [unit(from), unit("1.0.1.0.70"), unit(T_STAGES_FOR)]}}]}),
            "retrieve_v" => json!({"resp": "delivery", "as_of": 9, "items": []}),
            "make_link" => json!({"resp": "ack_addr", "addr": at(40).to_string(), "at": 10}),
            _ if req.path == "/health" => json!({"auth": {"claimant": null, "local_trust": false, "origins": [], "signed_origins": []}, "log_position": 9}),
            op => panic!("the share sent an op this board does not answer: {op}"),
        };
        Ok(fake::json(200, answer))
    })
}

/// THE DRAFT OF THE NEW WORDS IS SHARED WITH NOBODY BY ITSELF (CHANGE-SETS-1418): neither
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
    let fake = staging_board(OTHER_DOC, false, None);
    share(&fake::board(&fake), &issuer, &a(DOC), &a(GRANTEE)).expect("another draft's link");
    assert_eq!(links(&fake).len(), 1);
    // A published one is refused as that, with nothing written (PUB-1294).
    let fake = staging_board(DOC, true, None);
    assert_eq!(share(&fake::board(&fake), &issuer, &a(DOC), &a(GRANTEE)), Err(Refusal::NotADraft(a(DOC))));
    assert!(links(&fake).is_empty(), "{:?}", fake.log());
}

/// WHAT A SHARE IS WRITTEN OVER (PUB-3029, PUB-1293), and WHAT A REVOKE LEAVES OPEN (PUB-3024), by
/// what each grant reaches and whom it names. A grant over more than its giver owns is taken for
/// what it opens; one shared again since is not undone; and one that names an address at which
/// nothing stands lets nobody in.
#[test]
fn what_other_grants_have_to_do_with_a_share_goes_by_their_reach_and_their_reader() {
    let long = format!("1.0.{}", "9".repeat(40));
    let grant = |k: u64, prefix: &str, reader: Option<&str>, state: GrantState| {
        let long = |text: &str| skep_address::validate(skep_address::Tumbler::new(text.split('.').map(|number| number.parse::<skep_address::Nat>().unwrap())).unwrap()).unwrap();
        (Grant { at: at(k), issuer: a(ISSUER), prefix: a(prefix), grantee: reader.map_or(Grantee::Privashed, |reader| Grantee::Account(long(reader))), replaces: None, opens: None }, state)
    };
    let back = |by: u64| GrantState::Revoked { by: at(by) };
    let grants = vec![
        grant(1, ISSUER, Some(GRANTEE), GrantState::Live),
        grant(2, DOC, None, back(3)),
        grant(4, DOC, Some("1.0.8"), back(5)),
        grant(6, OTHER_DOC, Some(GRANTEE), back(7)),
        grant(8, OTHER_DOC, None, back(9)),
        grant(10, OTHER_DOC, None, GrantState::Live),
        grant(11, DOC, Some(&long), back(12)),
        grant(13, ISSUER, None, GrantState::Inert),
        grant(14, DOC, Some("1.0.7.1"), GrantState::Live),
    ];
    let ledger = Ledger { issuer: a(ISSUER), grants: grants.clone() };
    let told = |before: Before| (before.wider.iter().map(|grant| grant.at.clone()).collect::<Vec<_>>(), before.undoes.into_iter().map(|undone| undone.by).collect::<Vec<_>>());
    assert_eq!(told(ledger.before(&a(DOC), &grantee())), (vec![at(1)], vec![at(3)]), "one reader, one draft");
    assert_eq!(told(ledger.before(&a(DOC), &Grantee::Privashed)), (vec![], vec![at(5)]), "every reader: its own key's withdrawal is the key's state");
    assert_eq!(told(ledger.before(&a(ISSUER), &grantee())), (vec![], vec![at(3), at(7)]), "the whole account: what was opened again since is not undone");
    assert_eq!(told(ledger.before(&a(ISSUER), &Grantee::Account(a("1.0.9")))), (vec![], vec![at(3)]));

    let open = |k: usize| still_open(&grants[k].0, &grants).into_iter().map(|grant| grant.at).collect::<Vec<_>>();
    assert_eq!(open(0), [at(10), at(14)], "narrower ones, one with everybody and one with an account beneath the reader's");
    assert_eq!(open(1), [at(1), at(14)], "at every reader each with any one");
    assert_eq!(open(2), Vec::<Address>::new());
    assert_eq!(open(3), [at(1), at(10)]);

    // One over an account above its giver's opens what its giver owns of it.
    let mut wide = grants[0].clone();
    (wide.0.prefix, wide.0.opens) = (a("1.0.2"), Some(a("1.0.2.1")));
    let ledger = Ledger { issuer: a("1.0.2.1"), grants: vec![wide] };
    assert_eq!(ledger.before(&a("1.0.2.1.0.64"), &grantee()).wider.len(), 1);
    assert_eq!(ledger.before(&a("1.0.2.0.64"), &grantee()).wider.len(), 0);
}
