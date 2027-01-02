//! SHARING AND PRIVASHING against the real daemon (`skep_client::share`;
//! wire.md §The read predicate, "A grant is a `make_link` in the owner's
//! doc 1";
//! PUB-5.1, PUB-5.13, PUB-5.15, PUB-5.108): three keyed sibling accounts
//! under the claimant — siblings read nothing of each other's — each with
//! its home and a signed session. A private draft of A's is withheld from B
//! until A shares it, withheld again at the next read after A revokes, and
//! read again after the re-share, whose record names the revocation it
//! follows; a second share while the first stands is refused and writes
//! nothing; a whole-account share reaches a draft A mints later; `issued`
//! and `held` list what stands; a document A does not own is refused before
//! any write, and the board's own answer to such a record is pinned beside
//! it; a privash opens a draft to a third account that was never named and
//! never to a guest, the board's privashed set lists it, its revocation
//! closes it, and a privash over an account prefix is refused; and a share
//! whose acknowledgement is lost is asked for once more, one record in the
//! doc 1, and one that comes in late opens nothing that was taken back.

use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::parse_address;
use skep_client::board::{acked_addr, frames, Answer, Board, Scope, Token};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::share::{self, held, Before, issued, may_open, privash, privashed, revoke, share, share_over, Found, Grant, GrantState, Grantee, Issuer, KeyState, Record, Refusal, Revocation, T_GRANT, T_REPLACES};
use skep_client::sign::{sig_hex, signer_from_seed, Signer};
use skep_client::Origin;
use skep_identity::{entry_body_empty, entry_body_make_link, entry_frame, unit_span, ContentFreeOp, DocTerm, EntryBody, EntrySlot, LinkSlots};
use skep_signature::HybridSigner;
use skepd::Skepd;

use crate::common::{board, claimed_in, keyed_sub_account};
use crate::common::sole;

mod by_hand;
#[cfg(feature = "search")]
mod everybody;

fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

/// What a share is written over where no other share of its giver's has to do with it.
fn over(key: KeyState) -> Before {
    Before { key, wider: Vec::new(), undoes: Vec::new() }
}

/// One keyed sibling: its account, its principal, its signer.
struct Sibling {
    account: String,
    principal: u64,
    signer: HybridSigner,
}

/// A claimed permissive board with three keyed siblings under the claimant,
/// each with its home minted.
struct Rig {
    _sd: Skepd,
    board: Board,
    a: Sibling,
    b: Sibling,
    c: Sibling,
}

impl Rig {
    fn new(dir: &std::path::Path) -> Rig {
        let (sd, store, fp) = claimed_in(dir, true);
        let board = board(sd.port());
        let anchors = dir.join("anchors");
        let owner = store.load(&store.key_path(&fp)).expect("the device key").signer();
        let mut siblings = Vec::new();
        for (n, seed, label) in [(2u64, 52u8, "a"), (3, 53, "b"), (4, 54, "c")] {
            let signer = signer_from_seed(&[seed; 32]);
            let principal = 700 + n;
            let account = keyed_sub_account(&board, &anchors, &owner, n, principal, &signer, label);
            siblings.push(Sibling { account, principal, signer });
        }
        let mut it = siblings.into_iter();
        let rig = Rig { _sd: sd, board, a: it.next().unwrap(), b: it.next().unwrap(), c: it.next().unwrap() };
        for who in [&rig.a, &rig.b, &rig.c] {
            let session = rig.session(who);
            rig.home(&session, who);
            session.close().expect("close");
        }
        rig
    }

    /// A CONTENT-scoped signed session as `who`, the scope the command opens.
    fn session(&self, who: &Sibling) -> Session<'_> {
        handshake(&self.board, Scope::Content, &who.signer, who.principal, Site::Session).expect("a content session")
    }

    /// The `attest` member over `body` for a write whose `doc` row is `doc`,
    /// under `who`'s account, signed by `who`'s key.
    fn attest(&self, who: &Sibling, doc: &Address, body: &EntryBody) -> Value {
        let term = self.board.board_term().expect("the board term read").expect("H.1 stands on a claimed board");
        let alg = Signer::public_key(&who.signer).alg();
        let frame = entry_frame(alg, term, &addr(&who.account), DocTerm::One(doc), body);
        json!({"alg": alg, "sig": sig_hex(&Signer::sign(&who.signer, &frame))})
    }

    /// `who`'s HOME minted from its own signed session with its attest — the
    /// account's first mint is its doc 1, born published.
    fn home(&self, session: &Session<'_>, who: &Sibling) -> Address {
        let account = addr(&who.account);
        let mut frame = json!({"op": "create_new_document", "account": who.account});
        frame["attest"] = self.attest(who, &account, &entry_body_empty(ContentFreeOp::CreateNewDocument));
        addr(acked_addr(&acked(session.op(&frame))).expect("the home's address"))
    }

    /// A private draft of `who`'s, a later flagless mint from its session.
    fn draft(&self, session: &Session<'_>) -> Address {
        let frame = frames::create_document(session.account(), false, None);
        addr(acked_addr(&acked(session.op(&frame))).expect("the draft's address"))
    }

    /// Whether `token`'s reader — a guest where `None` — may read `doc`: its
    /// `retrieve_doc_v_span_set` answered, or `withheld`.
    fn reads(&self, token: Option<&Token>, doc: &Address) -> bool {
        let Answer::Document(v) = self.board.op(token, &frames::span_set(&doc.to_string())).expect("the read") else { panic!("closed") };
        match v["resp"].as_str() {
            Some("span_set") => true,
            Some("rejected") => {
                assert_eq!(v["code"].as_str(), Some("withheld"), "{v}");
                false
            }
            _ => panic!("{v}"),
        }
    }

    /// The grant-class records homed in `who`'s doc 1, as the board lists
    /// them.
    fn records(&self, token: &Token, who: &Sibling) -> Vec<String> {
        let home = format!("{}.0.1", who.account);
        let Answer::Document(v) = self.board.op(Some(token), &frames::find_links_ftt_home(T_GRANT, &home)).expect("the read") else { panic!("closed") };
        v["addrs"].as_array().expect("addrs").iter().filter_map(Value::as_str).map(str::to_string).collect()
    }
}

/// An acked exchange's document.
fn acked(answer: Result<Answer, skep_client::Halt>) -> Value {
    match answer.expect("the exchange") {
        Answer::Document(v) => {
            assert!(matches!(v["resp"].as_str(), Some("ack" | "ack_addr")), "the board refused: {v}");
            v
        }
        Answer::Closed => panic!("the session was closed"),
    }
}

/// The issuer's facts off a session and its signer.
fn issuer<'a>(session: &'a Session<'_>, who: &'a Sibling) -> Issuer<'a> {
    Issuer { token: session.token(), account: session.account(), signer: &who.signer }
}

/// (i)–(vi): the share, the revoke, the re-share with its `replaces`, the
/// refused duplicate, the whole-account share reaching a later draft, and
/// the two lists; then the refusals around them.
#[test]
fn a_share_opens_a_draft_a_revoke_closes_it_and_a_reshare_names_the_revocation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let (a, b, c) = (rig.session(&rig.a), rig.session(&rig.b), rig.session(&rig.c));
    let issuer_a = issuer(&a, &rig.a);
    let b_account = addr(&rig.b.account);
    let d = rig.draft(&a);
    // (i) private: B, C and a guest read nothing; A reads its own.
    assert!(rig.reads(Some(a.token()), &d));
    assert!(!rig.reads(Some(b.token()), &d) && !rig.reads(Some(c.token()), &d) && !rig.reads(None, &d));
    let g1 = share(&rig.board, &issuer_a, &d, &b_account).expect("shared");
    assert_eq!((g1.prefix.clone(), g1.grantee.clone(), g1.replaces.clone(), g1.issuer.to_string()), (d.clone(), Grantee::Account(b_account.clone()), None, rig.a.account.clone()));
    assert!(g1.at.to_string().starts_with(&format!("{}.0.1.", rig.a.account)), "homed in A's doc 1: {}", g1.at);
    assert!(rig.reads(Some(b.token()), &d), "B reads by the grant");
    assert!(!rig.reads(Some(c.token()), &d) && !rig.reads(None, &d), "C and the guest still read nothing");
    // (vi) the lists.
    let listed = issued(&rig.board, Some(a.token()), &rig.a.account).expect("issued");
    assert_eq!(listed, vec![(g1.clone(), GrantState::Live)]);
    assert_eq!(held(&rig.board, b.token(), &rig.b.account).expect("held"), vec![g1.clone()]);
    assert!(held(&rig.board, c.token(), &rig.c.account).expect("held").is_empty());
    // (iv) a second share while live: refused, no second write.
    match share(&rig.board, &issuer_a, &d, &b_account) {
        Err(Refusal::AlreadyShared(g)) => assert_eq!(*g, g1),
        other => panic!("{other:?}"),
    }
    assert_eq!(rig.records(a.token(), &rig.a), vec![g1.at.to_string()], "one grant record in the doc 1");
    // (ii) the revoke: B reads nothing at its next read.
    let r1 = revoke(&rig.board, &issuer_a, &g1.at).expect("revoked");
    assert_eq!((r1.revokes.clone(), r1.issuer.to_string()), (g1.at.clone(), rig.a.account.clone()));
    assert!(!rig.reads(Some(b.token()), &d), "withdrawn at the next read");
    assert_eq!(issued(&rig.board, Some(a.token()), &rig.a.account).expect("issued"), vec![(g1.clone(), GrantState::Revoked { by: r1.at.clone() })]);
    assert!(held(&rig.board, b.token(), &rig.b.account).expect("held").is_empty(), "a revoked grant is not held");
    match revoke(&rig.board, &issuer_a, &g1.at) {
        Err(Refusal::AlreadyRevoked { grant, by }) => assert_eq!((grant, by), (g1.at.clone(), r1.at.clone())),
        other => panic!("{other:?}"),
    }
    // (iii) the re-share: a fresh grant beside the old one, `replaces` the
    // revocation — in the library's answer, and in the record's own
    // `replaces` link.
    let g2 = share(&rig.board, &issuer_a, &d, &b_account).expect("shared again");
    assert_eq!(g2.replaces, Some(r1.at.clone()), "the re-share names the revocation it follows");
    assert_ne!(g2.at, g1.at);
    assert!(rig.reads(Some(b.token()), &d), "B reads again");
    let Answer::Document(v) = rig.board.op(Some(a.token()), &frames::find_links_ftt_home(T_REPLACES, &format!("{}.0.1", rig.a.account))).expect("read") else { panic!() };
    let replaces_links: Vec<&str> = v["addrs"].as_array().expect("addrs").iter().filter_map(Value::as_str).collect();
    assert_eq!(replaces_links.len(), 1, "one `replaces` link beside the re-share: {v}");
    let Answer::Document(link) = rig.board.op(Some(a.token()), &frames::read_link(&[replaces_links[0]])).expect("read") else { panic!() };
    let link = sole(&link);
    assert_eq!(link["link"]["slots"][0][0]["start"].as_str(), Some(g2.at.to_string().as_str()), "from the re-share: {link}");
    assert_eq!(link["link"]["slots"][1][0]["start"].as_str(), Some(r1.at.to_string().as_str()), "to the revocation: {link}");
    assert_eq!(
        issued(&rig.board, Some(a.token()), &rig.a.account).expect("issued"),
        vec![(g1.clone(), GrantState::Revoked { by: r1.at.clone() }), (g2.clone(), GrantState::Live)]
    );
    // (v) the whole account: a draft minted AFTER the grant is readable.
    let g3 = share(&rig.board, &issuer_a, &addr(&rig.a.account), &b_account).expect("the account shared");
    assert_eq!(g3.prefix.to_string(), rig.a.account);
    let later = rig.draft(&a);
    assert!(rig.reads(Some(b.token()), &later), "a later draft under the account");
    assert!(!rig.reads(Some(c.token()), &later));
    assert_eq!(held(&rig.board, b.token(), &rig.b.account).expect("held"), vec![g2.clone(), g3.clone()]);
    // The refusals around the act, each before any write.
    let count = rig.records(a.token(), &rig.a).len();
    assert!(matches!(share(&rig.board, &issuer_a, &d, &addr(&rig.a.account)), Err(Refusal::ToYourself(_))));
    assert!(matches!(share(&rig.board, &issuer_a, &d, &addr("1.0.9")), Err(Refusal::NoSuchAccount(_))), "an account no registry row names");
    assert!(matches!(share(&rig.board, &issuer_a, &addr(&rig.b.account), &addr(&rig.c.account)), Err(Refusal::NotOwner { .. })), "another's account prefix");
    assert!(matches!(share(&rig.board, &issuer_a, &addr("1.0.1.2.0.71"), &b_account), Err(Refusal::NoSuchDocument(_))), "a document never minted");
    let issuer_b = issuer(&b, &rig.b);
    match revoke(&rig.board, &issuer_b, &g2.at) {
        Err(Refusal::NotYours { grant, issuer }) => assert_eq!((grant, issuer.map(|i| i.to_string())), (g2.at.clone(), Some(rig.a.account.clone()))),
        other => panic!("{other:?}"),
    }
    assert!(matches!(revoke(&rig.board, &issuer_a, &r1.at), Err(Refusal::NotAGrant(_))), "a revocation is no grant");
    assert_eq!(rig.records(a.token(), &rig.a).len(), count, "the refusals wrote nothing");
    for s in [a, b, c] {
        s.close().expect("close");
    }
}

/// (vii) A document A does not own: the library refuses before any write
/// (PUB-5.3), and the board's own answer to such a record — sent raw, as a
/// client that did not check would send it — is pinned beside it: the
/// board DEPOSITS AND ACKNOWLEDGES it, and it opens nothing (wire.md §The
/// read predicate: "issued by anyone but the document's owner, opens
/// nothing").
#[test]
fn a_grant_over_a_document_the_issuer_does_not_own_is_refused_and_the_board_honours_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let (a, b, c) = (rig.session(&rig.a), rig.session(&rig.b), rig.session(&rig.c));
    let issuer_a = issuer(&a, &rig.a);
    let d_b = rig.draft(&b);
    let c_account = addr(&rig.c.account);
    match share(&rig.board, &issuer_a, &d_b, &c_account) {
        Err(Refusal::NotOwner { prefix, .. }) => assert_eq!(prefix, d_b),
        other => panic!("{other:?}"),
    }
    assert!(rig.records(a.token(), &rig.a).is_empty(), "nothing written");
    // The board's own answer to the raw record.
    let home = addr(&format!("{}.0.1", rig.a.account));
    let (from, to, ty) = ([unit_span(&d_b)], [unit_span(&c_account)], [unit_span(&addr(T_GRANT))]);
    let body = entry_body_make_link(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) });
    let mut frame = frames::make_link(&home.to_string(), &[&d_b.to_string()], &[&rig.c.account], T_GRANT, None);
    frame["attest"] = rig.attest(&rig.a, &home, &body);
    let Answer::Document(v) = a.op(&frame).expect("the exchange") else { panic!("closed") };
    assert!(acked_addr(&v).is_some(), "the board deposits and acknowledges a grant from a hand that is not the owner: {v}");
    assert!(!rig.reads(Some(c.token()), &d_b), "and it opens nothing: C's read stays withheld");
    assert!(held(&rig.board, c.token(), &rig.c.account).expect("held").is_empty(), "nor is it held: the registry owns the prefix to B, not A");
    let listed = issued(&rig.board, Some(a.token()), &rig.a.account).expect("issued");
    assert_eq!(listed.iter().map(|(_, state)| state).collect::<Vec<_>>(), [&GrantState::Inert], "listed as A's, and as one that counts for nothing: {listed:?}");
    for s in [a, b, c] {
        s.close().expect("close");
    }
}

/// (viii) PRIVASH (PUB-5.108): A's draft opened to every account — C, never
/// granted by name, reads it; a guest does not (PUB-5.109); the board's
/// privashed set lists it to a bound principal and is empty to a guest; the
/// revocation closes it at the next read; and a privash over an account
/// prefix, or over a published document, is refused with nothing written.
#[test]
fn a_privash_opens_a_draft_to_every_account_and_never_a_guest_until_revoked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let (a, c) = (rig.session(&rig.a), rig.session(&rig.c));
    let issuer_a = issuer(&a, &rig.a);
    let d = rig.draft(&a);
    assert!(!rig.reads(Some(c.token()), &d) && !rig.reads(None, &d));
    let g = privash(&rig.board, &issuer_a, &d).expect("privashed");
    assert_eq!((g.prefix.clone(), g.grantee.clone(), g.replaces.clone()), (d.clone(), Grantee::Privashed, None));
    assert!(rig.reads(Some(c.token()), &d), "every account reads a privashed draft");
    assert!(!rig.reads(None, &d), "never a guest");
    let set = privashed(&rig.board, Some(c.token())).expect("the privashed set").listed;
    assert_eq!(set.iter().map(|p| (p.prefix.to_string(), p.issuers.iter().map(ToString::to_string).collect::<Vec<_>>())).collect::<Vec<_>>(), vec![(d.to_string(), vec![rig.a.account.clone()])]);
    assert!(privashed(&rig.board, None).expect("the guest's read").listed.is_empty(), "the guest is answered no rows");
    assert_eq!(issued(&rig.board, Some(a.token()), &rig.a.account).expect("issued"), vec![(g.clone(), GrantState::Live)]);
    assert!(held(&rig.board, c.token(), &rig.c.account).expect("held").is_empty(), "a privash names nobody, so it is nobody's held grant");
    match privash(&rig.board, &issuer_a, &d) {
        Err(Refusal::AlreadyShared(standing)) => assert_eq!(*standing, g),
        other => panic!("{other:?}"),
    }
    let r = revoke(&rig.board, &issuer_a, &g.at).expect("revoked");
    assert!(!rig.reads(Some(c.token()), &d), "closed at the next read");
    assert!(privashed(&rig.board, Some(c.token())).expect("the set").listed.is_empty(), "gone from the set");
    assert_eq!(issued(&rig.board, Some(a.token()), &rig.a.account).expect("issued"), vec![(g.clone(), GrantState::Revoked { by: r.at.clone() })]);
    // The re-privash names the revocation, as a share does.
    let again = privash(&rig.board, &issuer_a, &d).expect("privashed again");
    assert_eq!(again.replaces, Some(r.at.clone()));
    assert!(rig.reads(Some(c.token()), &d));
    // An account prefix, and a published document: refused, nothing written.
    let count = rig.records(a.token(), &rig.a).len();
    assert!(matches!(privash(&rig.board, &issuer_a, &addr(&rig.a.account)), Err(Refusal::NotADocument(_))), "privashing a whole account is not available");
    assert!(matches!(privash(&rig.board, &issuer_a, &addr(&format!("{}.0.1", rig.a.account))), Err(Refusal::NotADraft(_))), "the home is published already");
    assert!(matches!(privash(&rig.board, &issuer_a, &addr("1")), Err(Refusal::NotAPrefix(_))));
    assert_eq!(rig.records(a.token(), &rig.a).len(), count, "nothing written");
    a.close().expect("close");
    c.close().expect("close");
}

/// THE DROPPING DIALER: every request through the plain arm, and the first
/// `n` grant-class `make_link`s answered — after the daemon took them — as a
/// broken connection, the answer lost: `Dialer::exchange` answers
/// `DialError::Io` where the write landed.
struct Dropping {
    inner: PlainHttp,
    to_drop: AtomicUsize,
    grant_writes: AtomicUsize,
}

impl Dialer for Dropping {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let resp = self.inner.exchange(origin, req)?;
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let grant_write = req.path == "/op" && body["op"].as_str() == Some("make_link") && body["ty"]["addrs"][0].as_str() == Some(T_GRANT);
        if grant_write {
            self.grant_writes.fetch_add(1, Ordering::SeqCst);
            if self.to_drop.load(Ordering::SeqCst) > 0 {
                self.to_drop.fetch_sub(1, Ordering::SeqCst);
                return Err(DialError::Io("the connection broke after the write".into()));
            }
        }
        Ok(resp)
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.inner.stream(origin, head, body, on_interim)
    }
}

/// A SHARE THAT WAITS FOR A YES is written over the state that its statement named
/// (PUB-3030): where the key was shared or taken back since, by another of the owner's
/// sessions, nothing is written, and over the state as it is now it is. What would be
/// refused is refused before there is a state to name (PUB-3025). The digest of the
/// statement is another for each thing that the yes is given to, the withdrawal among
/// them (PUB-1293).
#[test]
fn a_share_is_written_over_the_state_that_its_statement_named_or_not_at_all() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let (a, b) = (rig.session(&rig.a), rig.session(&rig.b));
    let issuer_a = issuer(&a, &rig.a);
    let (d, other) = (rig.draft(&a), rig.draft(&a));
    let to_b = Grantee::Account(addr(&rig.b.account));
    let first = may_open(&rig.board, &issuer_a, &d, &to_b).expect("nothing refuses it");
    assert_eq!(first, over(KeyState::Empty));
    // Shared and taken back by another session meanwhile.
    let g = share(&rig.board, &issuer_a, &d, &addr(&rig.b.account)).expect("shared");
    assert!(matches!(share_over(&rig.board, &issuer_a, &d, &to_b, &first), Err(Refusal::AlreadyShared(standing)) if standing.at == g.at));
    let r = revoke(&rig.board, &issuer_a, &g.at).expect("taken back");
    let before = rig.records(a.token(), &rig.a);
    assert_eq!(share_over(&rig.board, &issuer_a, &d, &to_b, &first), Err(Refusal::Moved));
    assert_eq!(rig.records(a.token(), &rig.a), before, "nothing was written");
    assert!(!rig.reads(Some(b.token()), &d));
    let now = may_open(&rig.board, &issuer_a, &d, &to_b).expect("nothing refuses it");
    assert_eq!(now, over(KeyState::Revoked(r.clone())));
    // Each of what the yes is given to, by itself.
    let said = ["one line".to_string()];
    let digest = |account: &str, prefix: &Address, grantee: &Grantee, over: &KeyState, said: &[String]| share::digest(&rig.board, account, prefix, grantee, over, said).unwrap();
    let of = digest(a.account(), &d, &to_b, &now.key, &said);
    assert_eq!(of, digest(a.account(), &d, &to_b, &now.key, &said));
    let another = KeyState::Revoked(Revocation { at: g.at.clone(), ..r.clone() });
    for (what, digest) in [
        ("the account", digest(b.account(), &d, &to_b, &now.key, &said)),
        ("what is opened", digest(a.account(), &other, &to_b, &now.key, &said)),
        ("the reader", digest(a.account(), &d, &Grantee::Account(addr(&rig.c.account)), &now.key, &said)),
        ("every reader", digest(a.account(), &d, &Grantee::Privashed, &now.key, &said)),
        ("no withdrawal", digest(a.account(), &d, &to_b, &first.key, &said)),
        ("another withdrawal", digest(a.account(), &d, &to_b, &another, &said)),
        ("the words", digest(a.account(), &d, &to_b, &now.key, &["another line".to_string()])),
    ] {
        assert_ne!(digest, of, "{what}");
    }
    let shared = share_over(&rig.board, &issuer_a, &d, &to_b, &now).expect("shared again");
    assert_eq!((shared.replaces.as_ref(), shared.found.as_ref().map(|found| &found.own)), (Some(&r.at), Ok(&Some(GrantState::Live))));
    assert!(rig.reads(Some(b.token()), &d));
    for (prefix, grantee) in [(&d, Grantee::Account(addr(&rig.a.account))), (&addr(&rig.b.account), to_b.clone()), (&addr(&format!("{}.0.1", rig.a.account)), Grantee::Privashed)] {
        assert!(may_open(&rig.board, &issuer_a, prefix, &grantee).is_err(), "{prefix}");
    }
}

/// (ix) THE LOST ANSWER (PUB-1295): the share lands and its acknowledgement is lost; the
/// library asks for it once more, the same request to the byte, and the board answers with
/// what it answered first, so the doc 1 holds one grant record; the same for a revocation.
/// Where no answer comes to either asking, and nothing is found, it is not known; where no
/// connection stood for either, it is the transport's halt.
#[test]
fn a_share_whose_acknowledgement_is_lost_is_asked_for_once_more_and_stands_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let (a, b) = (rig.session(&rig.a), rig.session(&rig.b));
    let b_account = addr(&rig.b.account);
    let d = rig.draft(&a);
    let dropping = Arc::new(Dropping { inner: PlainHttp::patient(), to_drop: AtomicUsize::new(1), grant_writes: AtomicUsize::new(0) });
    let lossy = Board::new(rig.board.dialed().clone(), dropping.clone());
    let issuer_a = Issuer { token: a.token(), account: a.account(), signer: &rig.a.signer };
    let g = share(&lossy, &issuer_a, &d, &b_account).expect("the grant acknowledged at the second asking");
    assert_eq!((g.prefix.clone(), g.grantee.clone(), g.replaces.clone()), (d.clone(), Grantee::Account(b_account.clone()), None));
    assert_eq!(dropping.grant_writes.load(Ordering::SeqCst), 2, "asked for once more");
    assert_eq!(rig.records(a.token(), &rig.a), vec![g.at.to_string()], "ONE grant record in the doc 1");
    assert!(rig.reads(Some(b.token()), &d), "and it stands");
    dropping.to_drop.store(1, Ordering::SeqCst);
    let r = revoke(&lossy, &issuer_a, &g.at).expect("the revocation acknowledged at the second asking");
    assert_eq!(r.revokes, g.at);
    assert_eq!(dropping.grant_writes.load(Ordering::SeqCst), 4);
    assert_eq!(rig.records(a.token(), &rig.a).len(), 2, "the grant and its revocation");
    assert!(!rig.reads(Some(b.token()), &d));
    // Lost twice, each is found by the read behind it.
    dropping.to_drop.store(2, Ordering::SeqCst);
    let g = share(&lossy, &issuer_a, &d, &b_account).expect("the grant read back as standing");
    assert_eq!(g.replaces, Some(r.at));
    assert!(rig.reads(Some(b.token()), &d));
    dropping.to_drop.store(2, Ordering::SeqCst);
    assert_eq!(revoke(&lossy, &issuer_a, &g.at).expect("the revocation read back").revokes, g.at);
    assert!(!rig.reads(Some(b.token()), &d));
    assert_eq!(rig.records(a.token(), &rig.a).len(), 4, "each of the four once");
    // The dialer fails at the write, before it left or behind it, and the
    // read-back finds no grant.
    struct Refusing(DialError);
    impl Dialer for Refusing {
        fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            if req.path == "/op" && body["op"].as_str() == Some("make_link") {
                return Err(self.0.clone());
            }
            PlainHttp::patient().exchange(origin, req)
        }
        fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            PlainHttp::patient().stream(origin, head, body, on_interim)
        }
    }
    let other = rig.draft(&a);
    for (fault, said) in [(DialError::Connect("refused".into()), "transport: connect: refused"), (DialError::NotQuantumSafe("refused".into()), "nothing of this request was sent")] {
        match share(&Board::new(rig.board.dialed().clone(), Refusing(fault)), &issuer_a, &other, &b_account) {
            Err(Refusal::Halt(h)) => assert!(h.to_string().contains(said) && h.exit_code() == 4, "{h}"),
            other => panic!("{other:?}"),
        }
    }
    let cut = share(&Board::new(rig.board.dialed().clone(), Refusing(DialError::Io("cut".into()))), &issuer_a, &other, &b_account).expect_err("nobody knows");
    assert!(matches!(&cut, Refusal::NotKnown(what) if what.not_read.is_none()), "{cut:?}");
    assert!(cut.to_string().contains("whether the record was written is not known") && !cut.to_string().contains("never landed"), "{cut}");
    assert_eq!(rig.records(a.token(), &rig.a).len(), 4, "nothing written");
    a.close().expect("close");
    b.close().expect("close");
}

/// A dialer that keeps each write of a record of the grants class back, or loses its answer:
/// what it does with each in turn, and everything that was sent so.
struct Keeping {
    board: Board,
    acts: std::sync::Mutex<std::collections::VecDeque<Kept>>,
    sent: std::sync::Mutex<Vec<Request>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Kept {
    /// The board has it, and its answer is lost.
    AnswerLost,
    /// It is on its way still.
    Held,
    /// As [`Kept::AnswerLost`], and the session ends behind it.
    SessionEnds,
}

impl Keeping {
    fn board(rig: &Rig) -> (Arc<Keeping>, Board) {
        let keeping = Arc::new(Keeping { board: board(rig._sd.port()), acts: Default::default(), sent: Default::default() });
        (keeping.clone(), Board::new(rig.board.dialed().clone(), keeping))
    }

    fn next(&self, acts: &[Kept]) {
        *self.acts.lock().unwrap() = acts.iter().copied().collect();
    }
}

impl Dialer for Keeping {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let frame: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        if frame["op"] != "make_link" {
            return PlainHttp::patient().exchange(origin, req);
        }
        self.sent.lock().unwrap().push(req.clone());
        let act = self.acts.lock().unwrap().pop_front();
        if act != Some(Kept::Held) {
            let answer = PlainHttp::patient().exchange(origin, req)?;
            if act.is_none() {
                return Ok(answer);
            }
            if act == Some(Kept::SessionEnds) {
                let token = &req.headers.iter().find(|(name, _)| name == "Skepd-Session").expect("a session").1;
                self.board.session_close(&Token::parse(token).expect("a token")).expect("closed");
            }
        }
        Err(DialError::Io("the connection broke".into()))
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        PlainHttp::patient().stream(origin, head, body, on_interim)
    }
}

/// NO TWO REQUESTS SHARE AN ID WITHIN A SESSION (PUB-1788): two drafts shared, one revoked and
/// shared again, each with its first answer lost. Each is answered its own record, and each
/// pair is one request to the byte.
#[test]
fn each_act_of_a_session_has_an_id_of_its_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let (a, b) = (rig.session(&rig.a), rig.session(&rig.b));
    let (issuer_a, to_b) = (issuer(&a, &rig.a), addr(&rig.b.account));
    let (one, other) = (rig.draft(&a), rig.draft(&a));
    let (keeping, lossy) = Keeping::board(&rig);
    let lost = || keeping.next(&[Kept::AnswerLost]);
    lost();
    let first = share(&lossy, &issuer_a, &one, &to_b).expect("shared");
    lost();
    let second = share(&lossy, &issuer_a, &other, &to_b).expect("shared");
    lost();
    let taken = revoke(&lossy, &issuer_a, &first.at).expect("taken back");
    assert!(!rig.reads(Some(b.token()), &one) && rig.reads(Some(b.token()), &other));
    lost();
    let again = share(&lossy, &issuer_a, &one, &to_b).expect("shared again");
    assert_eq!(again.replaces, Some(taken.at.clone()));
    assert!(rig.reads(Some(b.token()), &one));
    let mut records = rig.records(a.token(), &rig.a);
    records.sort();
    let mut answered = [&first.at, &second.at, &taken.at, &again.at].map(ToString::to_string).to_vec();
    answered.sort();
    assert_eq!(records, answered, "each once, and each answered with its own address");
    let sent = keeping.sent.lock().unwrap();
    assert_eq!(sent.len(), 8);
    let mut ids = std::collections::BTreeSet::new();
    for pair in sent.chunks(2) {
        assert!(pair[0].body == pair[1].body && pair[0].headers == pair[1].headers, "one request");
        ids.insert(serde_json::from_slice::<Value>(&pair[0].body).unwrap()["id"].as_str().expect("an id").to_string());
    }
    assert_eq!(ids.len(), 4, "{ids:?}");
}

/// A REQUEST THAT COMES IN LATE OPENS NOTHING THAT WAS TAKEN BACK (PUB-1270), on a session that
/// is open still. Both askings are on their way when nobody knows; the share is made once
/// more and taken back, which is the way to be sure of it; then the two come in. And where
/// the second asking was answered, the first one writes nothing more.
#[test]
fn a_share_that_comes_in_late_opens_nothing_once_it_was_taken_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let (a, b) = (rig.session(&rig.a), rig.session(&rig.b));
    let (issuer_a, to_b) = (issuer(&a, &rig.a), addr(&rig.b.account));
    let (keeping, slow) = Keeping::board(&rig);
    let comes_in = || {
        for req in keeping.sent.lock().unwrap().drain(..) {
            let answer = PlainHttp::patient().exchange(rig.board.dialed(), &req).expect("an answer");
            assert!(acked_addr(&serde_json::from_slice(&answer.body).unwrap()).is_some(), "the board takes it");
        }
    };
    for grantee in [Grantee::Account(to_b), Grantee::Privashed] {
        let doc = rig.draft(&a);
        keeping.next(&[Kept::Held, Kept::Held]);
        let shared = share_over(&slow, &issuer_a, &doc, &grantee, &over(KeyState::Empty)).expect("sent");
        assert!(matches!(shared.record, Record::NotKnown(_)) && shared.found == Ok(Found { standing: None, own: None, ended: None }), "{shared:?}");
        assert!(!rig.reads(Some(b.token()), &doc));
        let sure = share_over(&rig.board, &issuer_a, &doc, &grantee, &over(KeyState::Empty)).expect("made once more");
        let standing = sure.found.expect("read").standing.expect("it stands");
        assert!(rig.reads(Some(b.token()), &doc));
        let taken = revoke(&rig.board, &issuer_a, &standing.at).expect("taken back");
        let before = rig.records(a.token(), &rig.a).len();
        comes_in();
        assert!(rig.records(a.token(), &rig.a).len() > before, "the premise: it is carried out");
        assert!(!rig.reads(Some(b.token()), &doc), "and opens nothing");
        // The first asking on its way, and the second answered.
        keeping.next(&[Kept::Held]);
        let shared = share_over(&slow, &issuer_a, &doc, &grantee, &over(KeyState::Revoked(taken))).expect("shared again");
        assert!(matches!(&shared.record, Record::Taken { again: true, .. }) && shared.found.as_ref().is_ok_and(|found| found.own == Some(GrantState::Live)), "{shared:?}");
        revoke(&rig.board, &issuer_a, &shared.found.unwrap().standing.unwrap().at).expect("taken back");
        let before = rig.records(a.token(), &rig.a).len();
        comes_in();
        assert_eq!(rig.records(a.token(), &rig.a).len(), before, "the board still has its answer to it");
        assert!(!rig.reads(Some(b.token()), &doc));
    }
}

/// WHERE THE SESSION ENDED behind a lost answer, the second asking is a stranger's and says
/// nothing of the first. What stands is read all the same, and is what is told (PUB-3050).
#[test]
fn what_stands_is_read_though_the_session_has_ended() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(dir.path());
    let b = rig.session(&rig.b);
    let (keeping, lossy) = Keeping::board(&rig);
    let first = rig.session(&rig.a);
    let doc = rig.draft(&first);
    keeping.next(&[Kept::SessionEnds]);
    let shared = share_over(&lossy, &issuer(&first, &rig.a), &doc, &Grantee::Account(addr(&rig.b.account)), &over(KeyState::Empty)).expect("sent");
    assert!(matches!(&shared.record, Record::NotKnown(unanswered) if unanswered.second.as_ref().is_some_and(|halt| halt.to_string().contains("the session ended"))), "{shared:?}");
    let standing = shared.found.expect("it is read").standing.expect("it stands");
    assert!(rig.reads(Some(b.token()), &doc));
    let second = rig.session(&rig.a);
    keeping.next(&[Kept::SessionEnds]);
    let taken = revoke(&lossy, &issuer(&second, &rig.a), &standing.at).expect("it reads as revoked");
    assert_eq!(taken.revokes, standing.at);
    assert!(!rig.reads(Some(b.token()), &doc));
    assert_eq!(keeping.sent.lock().unwrap().len(), 4);
}
