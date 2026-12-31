//! The one session-open composition (`client.md` §1.1's `handshake`; P28).
//!
//! It runs AUTH-5.65's pre-check ahead of the `/challenge` — the origin arm
//! first (AUTH-5.24), then the key-set compare at the set AUTH-5.21's walk
//! reaches — the challenge with its `ttl_ms` read off the body and never
//! assumed (`Board::challenge` refuses a body without one), the framing
//! under `SESSION_TAG` or `SESSION_TAG_V2` as `scope` says (AUTH-6.4), the
//! signature, the body (AUTH-6.2), the one re-challenge on
//! `session_rejected` (AUTH-5.25), and the three answers with their faces:
//! AUTH-5.25's terminal busy arm in the rule's own words;
//! `403 prefix_blocked`'s halt and surface with the ground read as a guest
//! (AUTH-5.66; RES-73), never a retry and never "busy"; and
//! `400 malformed_session_request`, this client's own framing, surfaced
//! verbatim. The one re-challenge completes before the composition returns,
//! so a caller holding key material may drop it on return where nothing
//! after signs with it. The scope is the walk's, passed once. The
//! [`Session`] it answers owns its own end.

use skep_identity::{Fingerprint, PublicKey};

use crate::board::{answers, frames, Answer, Board, CloseAnswer, Opened, Scope, SessionBody, Token};
use crate::derive::records::{credential_records, Hand};
use crate::derive::{precheck, KeyDiagnosis, PreCheck, Walk};
use crate::halt::{Blocked, Halt};
use crate::sign::{session_payload, sig_hex, Signer};

/// One open signed session, the owner of its own end.
///
/// It holds the token, what it was opened as and the board it stands at.
/// Exactly one of three acts ends it, each consuming it: [`Session::close`],
/// `POST /session/close` (AUTH-4.47; AUTH-5.54 step 3's mirror takes "the
/// session and not the material alone"); [`Session::ended_by_commit`],
/// where the act's own commit ended it — the session's own key retired
/// (AUTH-4.63) — and no close is owed; and [`Session::into_token`], the
/// token handed out live. A session dropped by none of them — every halt a
/// walk takes after its handshake — sends the close on the drop, best
/// effort, so no exit leaves a session standing at the daemon until its
/// restart (§4a.3's residue). What it was opened as is read through its
/// getters and set only by the handshake: the token its drop closes is the
/// token it opened.
#[derive(Debug)]
pub struct Session<'b> {
    board: &'b Board,
    /// One of the three ends ran: the drop sends nothing.
    ended: bool,
    token: Token,
    principal: u64,
    scope: Scope,
    /// `principal_prefix(principal)` — the account the session acts as.
    account: String,
    /// The key that opened it.
    fingerprint: Fingerprint,
}

impl Session<'_> {
    /// Returns the session's token — what every frame under it presents.
    pub fn token(&self) -> &Token {
        &self.token
    }

    /// Returns the principal it was opened as.
    pub fn principal(&self) -> u64 {
        self.principal
    }

    /// Returns the scope it was opened under (AUTH RES-63).
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// Returns `principal_prefix(principal)` — the account the session acts as.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Returns the fingerprint of the key that opened it.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// Sends one frame under this session's token, at the board it stands at.
    ///
    /// # Errors
    ///
    /// [`Board::op`]'s errors.
    pub fn op(&self, frame: &serde_json::Value) -> Result<Answer, Halt> {
        self.board.op(Some(&self.token), frame)
    }

    /// Closes the session with `POST /session/close` (AUTH-4.47).
    ///
    /// It is the session's ordinary end.
    ///
    /// # Errors
    ///
    /// [`Board::session_close`]'s errors.
    pub fn close(mut self) -> Result<CloseAnswer, Halt> {
        self.ended = true;
        self.board.session_close(&self.token)
    }

    /// Ends the session where the act's own commit ended it.
    ///
    /// AUTH-4.63: a retirement of the key that opened it kills its sessions
    /// at the commit. Nothing is sent — the `closed` any later request would
    /// meet is the act's expected end (AUTH-5.28).
    ///
    /// **Precondition.** Called only after that commit answered; a
    /// retirement that did not commit leaves the session live, and its drop
    /// closes it.
    pub fn ended_by_commit(mut self) {
        self.ended = true;
    }

    /// Hands out the token live: the session outlives this process.
    ///
    /// The token is `skep session`'s one datum (§2.2), which the holder
    /// closes.
    pub fn into_token(mut self) -> Token {
        self.ended = true;
        self.token.clone()
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.board.session_close(&self.token);
        }
    }
}

/// The site a handshake runs at.
///
/// It is what the key arm's third-state face names as its act (`client.md`
/// §2.2 `verify`: the act is site-specific, so the face names the site
/// rather than a retry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// `skep session` — a board this store claimed, or is keyless for.
    Session,
    /// The claim's own signed session (S5).
    ///
    /// The genesis recorded a pubkey this key does not match (AUTH-5.25
    /// (iii)).
    Claim,
    /// The claim's tail on the `Ours` arm, and `bind`'s setup arm.
    Tail,
    /// `first_session`'s op (3), a session as `inc(account, 1)` by reference.
    Setup,
    /// The hosted customer's first signed session, the detection H6 names.
    Hosted,
    /// The recovery's anchor session (§4a.2 R2) and the loss arm's.
    ///
    /// The key is an imported anchor, so neither list is the wrong sheet
    /// (AUTH-5.25 (iii)) — another account's or another board's paper.
    Recover,
    /// The giver's session at the handoff door (§4c.2).
    ///
    /// It includes the one the giver opens by reference as the giving
    /// account.
    Giver,
    /// The owner's two sessions at the hire (AUTH-5.58 steps 2 and 5).
    ///
    /// They are the session as the agent space, opened by reference with a
    /// key of the owner's own set, and the session as the agent, opened by
    /// the custody anchor the walk's own genesis enrolled.
    Hire,
    /// The registrar's console (REG-4.108, REG-4.110).
    ///
    /// Its sessions are the registrar's own, as the door's binding-writing
    /// account, and the one that mints node accounts, opened by reference:
    /// each under a key of the registrar's own set, an officer's or the
    /// labeled console key.
    Console,
}

/// Faces the three-state key diagnosis of `fp` (`client.md` §2.2 `verify`).
///
/// It is one diagnosis shared by `verify`, `session`'s pre-check and
/// `enroll`. The diagnosis is made here, of `fp` against the set `walk`
/// reached, so the face judges no key but the one it names.
///
/// # Errors
///
/// `retired` ⇒ I4's permanent bar (AUTH-2.98), the hand named from the
/// records where they read it as a key or a bare session at a position
/// (AUTH-5.28's chrome where this store's own, AUTH-5.77's where
/// another's), and otherwise neither hand nor position asserted — below the
/// floor among the cases (§9 item 50); in neither list ⇒ AUTH-5.25 (iii)
/// with the act by site.
pub fn key_face(board: &Board, walk: &Walk, fp: &Fingerprint, own: &[(Fingerprint, PublicKey)], site: Site) -> Result<(), Halt> {
    match KeyDiagnosis::of(&walk.set, fp) {
        KeyDiagnosis::Enrolled { .. } => Ok(()),
        KeyDiagnosis::Retired { .. } => {
            // The hand and the position, from the admitted read; the read
            // made only on this failing path.
            let records = credential_records(board, &walk.set_account, own).ok();
            let label = records.as_ref().and_then(|r| r.label_of(fp));
            let named = match &label {
                Some(l) => format!("{fp} ({})", crate::sheet::render_inert(l)),
                None => fp.to_string(),
            };
            let retirement = records.as_ref().and_then(|r| r.retirement_of(fp).map(|rec| (rec.hand.clone(), rec.position, r.label_of_hand(&rec.hand))));
            let cause = match retirement {
                Some((Hand::Key(hand), Some(at), hand_label)) => {
                    let whose = if own.iter().any(|(f, _)| *f == hand) { "this store's own key — the person did this (AUTH-5.28)" } else { "ANOTHER hand (AUTH-5.77)" };
                    let hand_text = match hand_label {
                        Some(l) => format!("{hand} ({})", crate::sheet::render_inert(&l)),
                        None => hand.to_string(),
                    };
                    format!("retired at position {at} by {hand_text}: {whose}")
                }
                Some((Hand::Bare, Some(at), _)) => format!("retired at position {at} by a bare session"),
                Some((_, _, _)) | None => "this fingerprint stands RETIRED; who wrote the retirement, and when, was not readable at this board (below its retention floor, or the record unfetchable) — no hand is asserted".to_string(),
            };
            Err(Halt::face(
                format!("key {named} is retired at account {} — it is never accepted again", walk.set_account),
                format!("{cause}; I4 (AUTH-2.98): a retired fingerprint never re-enters the set, and no act on this key changes it"),
                "the one act is a fresh keypair under a new byline (`skep keygen`), enrolled by a key still in the set — never 'check your key path'",
            ))
        }
        KeyDiagnosis::Neither => {
            let act = match site {
                Site::Session | Site::Tail => format!(
                    "at a board this store claimed, the key on your paper is not the key in the set (the wrong sheet, \
                     AUTH-5.25 (i)/(iii)); at a board this store is keyless for, either enroll this key from a device of yours \
                     still signed in (`skep keygen --payload` here, `skep enroll` there, `skep bind` back here) or recover \
                     from a paper anchor (`skep keygen` here, then `skep recover`); the set the walk reached is {}'s",
                    walk.set_account
                ),
                Site::Recover => format!(
                    "THE WRONG SHEET (AUTH-5.25 (iii)): the key on this paper is not a key of the set at {} — another account's \
                     or another board's paper; check the three facts it carries against the board and the principal you named",
                    walk.set_account
                ),
                Site::Giver => format!(
                    "the giver's key stands in neither list of the set that opens the giving account ({}); a handoff is made \
                     by a key of the set that opens the account above the subdivision (AUTH-5.90)",
                    walk.set_account
                ),
                Site::Claim => "the genesis recorded a pubkey this key does not match; AUTH-5.25 (iii)'s act is a pinned order — \
                     import a paper anchor and sign the claim with it, the device key enrolled as the resume's next act — and NO \
                     COMMAND IN THIS VERSION PERFORMS IT"
                    .to_string(),
                Site::Setup => "the key that would open the agents' home stands in neither list of the set that opens it; the \
                     setup act is sent not at all (P13)"
                    .to_string(),
                Site::Hosted => "this is exactly the arrival the hosted reply's first act exists to produce: this account is not \
                     yours to keep (AUTH-5.53) — never a re-run"
                    .to_string(),
                Site::Hire => format!(
                    "a hire is made by a key of the owner's own set, which opens the space for its agents by reference, and the \
                     agent's doc 1 is minted by the custody anchor the hire's own genesis enrolled (AUTH-5.58 steps 2 and 5): the \
                     set at {} lists neither, so this is another account's key or the genesis did not land as composed — run `skep \
                     hire` again, which reads what stands before it writes",
                    walk.set_account
                ),
                Site::Console => format!(
                    "every binding and every answer a door writes is a keyed act in the registrar's own set (REG-4.108): this console's \
                     key is not enrolled at {}. Enroll it from an officer's device still signed in (`skep keygen --payload` here, `skep \
                     enroll` there, `skep bind` back here), or name the key that is (`--key`, `--dir`)",
                    walk.set_account
                ),
            };
            Err(Halt::face(
                format!("this account's records do not list this key: {fp} is in neither list of the set at {}", walk.set_account),
                format!(
                    "AUTH-5.25 cell (iii): `key_set` at {} (reached by AUTH-5.21's walk from {}) holds the key neither enrolled nor retired",
                    walk.set_account, walk.account
                ),
                act,
            ))
        }
    }
}

/// Runs the composition: the pre-check, then the handshake.
///
/// # Errors
///
/// [`precheck`]'s halts, then [`handshake_prechecked`]'s.
pub fn handshake<'b>(board: &'b Board, scope: Scope, signer: &dyn Signer, principal: u64, site: Site) -> Result<Session<'b>, Halt> {
    let fp = signer.fingerprint();
    let pre = precheck(board, principal, &fp)?;
    handshake_prechecked(board, scope, signer, &pre, site)
}

/// Runs the handshake over reads the caller already made.
///
/// The claim's S5 is one, whose `principal_prefix` and `key_set` reads are
/// live: the session opens as the principal those reads were made for, and
/// the face judges `signer`'s own key against the set they reached.
///
/// # Errors
///
/// In order: [`key_face`]'s faces, before any challenge; then
/// [`Board::challenge`]'s and [`Board::session_open`]'s errors; a second
/// `401 session_rejected` in a row is the terminal busy arm; and a
/// `403 prefix_blocked` is [`Halt::Blocked`], its ground read as a guest.
pub fn handshake_prechecked<'b>(board: &'b Board, scope: Scope, signer: &dyn Signer, pre: &PreCheck, site: Site) -> Result<Session<'b>, Halt> {
    let fp = signer.fingerprint();
    let own = [(fp, signer.public_key().clone())];
    key_face(board, &pre.walk, &fp, &own, site)?;
    let principal = pre.principal;
    let mut rejected_once = false;
    loop {
        let challenge = board.challenge(principal)?;
        let payload = session_payload(board.signed(), &challenge.nonce, principal, scope);
        let sig = sig_hex(&signer.sign(&payload));
        match board.session_open(SessionBody::Signed { principal, nonce: &challenge.nonce, sig_hex: &sig, scope })? {
            Opened::Token(token) => {
                return Ok(Session { board, ended: false, token, principal, scope, account: pre.account.clone(), fingerprint: fp });
            }
            Opened::Rejected => {
                if rejected_once {
                    // AUTH-5.25's terminal busy arm, in the rule's own words:
                    // the pre-check found this key enrolled and this origin
                    // answered for, so the cause is transient, never a
                    // mis-signing.
                    return Err(Halt::face(
                        "the board did not accept the sign-in",
                        "two `401 session_rejected` in a row after a pre-check that passed — this key is enrolled and this \
                         origin is answered for — so the cause is transient: the board may be busy, or a third party is \
                         evicting nonces (AUTH-5.26, indistinguishable from load)",
                        "try again",
                    ));
                }
                rejected_once = true;
                continue;
            }
            Opened::Blocked { record } => {
                let ground = read_ground(board, &record);
                return Err(Halt::Blocked(Blocked { record, named_by: board.dialed().as_str().to_string(), ground }));
            }
        }
    }
}

/// Reads the takedown record's text as a guest at the board that named it.
///
/// RES-73's reading: the record value at the version address's first
/// position, off `retrieve_v` — `None` where it does not answer one. Best
/// effort: whether its ω prefix covers this account and its home is that
/// board's doc 1 go unchecked, and the face states what was and was not
/// read.
fn read_ground(board: &Board, record: &str) -> Option<String> {
    let v = board.guest(&frames::retrieve_v(record, 1, 1)).ok()?;
    answers::first_atom(&v).and_then(|bytes| String::from_utf8(bytes).ok())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use serde_json::{json, Value};
    use skep_signature::HybridSigner;

    use super::*;
    use crate::board::fake::{self, Fake};
    use crate::board::{EnrolledKey, KeySet, RetiredKey};
    use crate::dial::Response;

    const TOKEN: &str = "9f3a6c21d4b8e07a5c1b2d4e6f708192";

    fn signer() -> HybridSigner {
        crate::sign::signer_from_seed(&[21; 32])
    }

    fn rejected() -> Response {
        fake::json(401, json!({"error": "session_rejected"}))
    }

    fn opened() -> Response {
        fake::json(200, json!({"session": TOKEN}))
    }

    /// Returns a board where the pre-check passes for `signer` as principal 1.
    ///
    /// The origin is answered for, `1.0.1` is the account and the key is
    /// enrolled there; the board answers `POST /session` from `sessions` in
    /// turn, an attempt past them a panic, and the takedown record's guest
    /// read with `ground`.
    fn signing_in(signer: &HybridSigner, sessions: Vec<Response>, ground: Value) -> Arc<Fake> {
        let key = signer.public_key().clone();
        let origin = fake::origin().as_str().to_string();
        let sessions = Mutex::new(VecDeque::from(sessions));
        Fake::new(move |req| match (req.path.as_str(), fake::frame(req)["op"].as_str()) {
            ("/health", _) => fake::json(200, json!({"auth": {"claimant": "1.0.1", "local_trust": false, "origins": [origin], "signed_origins": [origin]}, "log_position": 9})),
            ("/op", Some("principal_prefix")) => fake::json(200, json!({"addr": "1.0.1", "as_of": 9, "resp": "addr"})),
            ("/op", Some("key_set")) => fake::json(
                200,
                json!({"as_of": 9, "resp": "key_set", "retired": [], "enrolled": [{"alg": key.alg(), "key": key.to_hex(), "fingerprint": Fingerprint::of(&key).to_hex(), "anchor": false}]}),
            ),
            ("/op", Some("retrieve_v")) => fake::json(200, ground.clone()),
            (path, _) if path.starts_with("/challenge?") => fake::json(200, json!({"nonce": "ab".repeat(32), "principal": 1, "ttl_ms": 60000})),
            ("/session", _) => sessions.lock().unwrap().pop_front().expect("a third sign-in attempt"),
            ("/session/close", _) => Response { status: 204, headers: Default::default(), body: Vec::new() },
            (path, op) => panic!("the handshake sends no {path} {op:?}"),
        })
    }

    /// AUTH-5.25: one re-challenge answers a `401 session_rejected`.
    ///
    /// The `401` comes after a pre-check that passed; the re-challenge is a
    /// fresh nonce, signed again, and the session it opens is the one
    /// answered.
    #[test]
    fn a_rejected_sign_in_is_re_challenged_once_then_opens() {
        let signer = signer();
        let fake = signing_in(&signer, vec![rejected(), opened()], Value::Null);
        let board = fake::board(&fake);
        let session = handshake(&board, Scope::Content, &signer, 1, Site::Session).expect("the second attempt opens");
        assert_eq!((session.token().as_str(), session.principal(), session.account()), (TOKEN, 1, "1.0.1"));
        let log = fake.log();
        assert_eq!(log.iter().filter(|l| l.starts_with("GET /challenge")).count(), 2, "{log:?}");
        assert_eq!(log.iter().filter(|l| *l == "POST /session").count(), 2, "{log:?}");
    }

    /// A wrong signature opens no session: the board is sent nothing under it.
    ///
    /// The signer's blob is spoiled in either half as a faulty machine would
    /// have it. The handshake stops at the signing, after its one challenge:
    /// no `POST /session` goes out, and no second challenge is signed
    /// (SIGNED-OPS-1845).
    #[test]
    fn a_wrong_signature_signs_nobody_in_and_is_never_sent() {
        for at in [0, 3372] {
            let signer = signer().spoiled_at(at);
            let fake = signing_in(&signer, vec![], Value::Null);
            let said = fake::stopped_wrong(|| handshake(&fake::board(&fake), Scope::Content, &signer, 1, Site::Session).map(|_| ()));
            assert!(said.contains("nothing was sent under it"), "{said}");
            let log = fake.log();
            assert_eq!(log.iter().filter(|l| l.starts_with("GET /challenge")).count(), 1, "{log:?}");
            assert!(!log.iter().any(|l| l == "POST /session"), "{log:?}");
        }
    }

    /// AUTH-5.25's terminal busy arm: a second `401` in a row is transient.
    ///
    /// It follows a pre-check that passed — "try again", the rule's own act —
    /// and is never met by a third attempt.
    #[test]
    fn a_second_rejection_is_the_terminal_busy_arm() {
        let signer = signer();
        let fake = signing_in(&signer, vec![rejected(), rejected()], Value::Null);
        let halt = handshake(&fake::board(&fake), Scope::Content, &signer, 1, Site::Session).expect_err("busy");
        let text = halt.to_string();
        assert!(text.contains("the board did not accept the sign-in") && text.contains("act: try again"), "{text}");
        assert_eq!(halt.exit_code(), 3);
        assert_eq!(fake.log().iter().filter(|l| *l == "POST /session").count(), 2);
    }

    /// AUTH-5.25's blocked arm (AUTH-6.5; RES-65, RES-73).
    ///
    /// `403 prefix_blocked` halts and surfaces the takedown record it names,
    /// its ground read as a guest at the board that named it — or said
    /// unreadable — after one challenge and one sign-in: never a retry, never
    /// "busy".
    #[test]
    fn a_blocked_prefix_halts_with_its_record_and_is_never_retried() {
        let signer = signer();
        let readable = json!({"as_of": 9, "items": [{"atom": "takedown: the ground"}], "resp": "delivery"});
        let unreadable = json!({"code": "withheld", "op": "retrieve_v", "resp": "rejected"});
        for (ground, read) in [(readable, Some("takedown: the ground")), (unreadable, None)] {
            let blocked = fake::json(403, json!({"error": "prefix_blocked", "record": "1.0.1.0.69.1"}));
            let fake = signing_in(&signer, vec![blocked], ground);
            let halt = handshake(&fake::board(&fake), Scope::Content, &signer, 1, Site::Session).expect_err("blocked");
            let Halt::Blocked(b) = &halt else { panic!("not the block's face: {halt}") };
            assert_eq!((b.record.as_str(), b.named_by.as_str(), b.ground.as_deref()), ("1.0.1.0.69.1", fake::origin().as_str(), read));
            assert_eq!(halt.exit_code(), 3);
            let text = halt.to_string();
            assert!(!text.contains("try again") && !text.contains("busy"), "{text}");
            assert!(read.is_some() || text.contains("could not be read"), "{text}");
            let log = fake.log();
            assert_eq!(log.iter().filter(|l| l.starts_with("GET /challenge")).count(), 1, "{log:?}");
            assert_eq!(log.iter().filter(|l| *l == "POST /session").count(), 1, "{log:?}");
            assert!(log.iter().any(|l| l == "POST /op retrieve_v"), "the ground read as a guest: {log:?}");
        }
    }

    /// The key arm's third state at each site (`client.md` §2.2 `verify`).
    ///
    /// A key in neither list is faced with its site's own act and no other
    /// site's, never a retry — made of the walk alone, with no read.
    #[test]
    fn a_key_in_neither_list_is_faced_with_its_sites_own_act() {
        let board = fake::board(&Fake::unread());
        let other = signer().public_key().clone();
        let set = KeySet { enrolled: vec![EnrolledKey { fingerprint: Fingerprint::of(&other), key: other, anchor: false }], ..KeySet::default() };
        let walk = Walk { account: "1.0.1".into(), set_account: "1.0.1".into(), set, visited: vec!["1.0.1".into()] };
        let fp = Fingerprint::parse_hex(&"ab".repeat(32)).unwrap();
        let acts: [(&[Site], &str); 8] = [
            (&[Site::Session, Site::Tail], "then `skep recover`)"),
            (&[Site::Recover], "THE WRONG SHEET (AUTH-5.25 (iii))"),
            (&[Site::Giver], "a handoff is made by a key of the set that opens the account above the subdivision"),
            (&[Site::Claim], "NO COMMAND IN THIS VERSION PERFORMS IT"),
            (&[Site::Setup], "sent not at all (P13)"),
            (&[Site::Hosted], "not yours to keep (AUTH-5.53) — never a re-run"),
            (&[Site::Hire], "a hire is made by a key of the owner's own set"),
            (&[Site::Console], "a keyed act in the registrar's own set (REG-4.108)"),
        ];
        for (sites, act) in acts {
            for site in sites {
                let text = key_face(&board, &walk, &fp, &[], *site).expect_err("in neither list").to_string();
                assert!(text.contains(&format!("{fp} is in neither list of the set at 1.0.1")), "{site:?}: {text}");
                assert!(text.contains(act), "{site:?} names its own act: {text}");
                for (_, other_act) in acts.iter().filter(|(others, _)| !others.contains(site)) {
                    assert!(!text.contains(*other_act), "{site:?} names another site's act, `{other_act}`: {text}");
                }
                assert!(!text.contains("try again"), "{site:?}: {text}");
            }
        }
    }

    /// The retired state where the records cannot be read asserts no hand.
    ///
    /// The records are below the floor or the board unreachable; the face
    /// asserts no position either (§9 item 50), and is still the retired
    /// face, never the read's own fault.
    #[test]
    fn a_retired_key_whose_records_cannot_be_read_asserts_no_hand() {
        let board = fake::board(&Fake::new(|_| fake::json(500, json!({"error": "internal"}))));
        let fp = Fingerprint::parse_hex(&"ab".repeat(32)).unwrap();
        let set = KeySet { retired: vec![RetiredKey { fingerprint: fp, anchor: false }], ..KeySet::default() };
        let walk = Walk { account: "1.0.1".into(), set_account: "1.0.1".into(), set, visited: vec!["1.0.1".into()] };
        let text = key_face(&board, &walk, &fp, &[], Site::Session).expect_err("retired").to_string();
        assert!(text.contains("is retired at account 1.0.1") && text.contains("no hand is asserted"), "{text}");
        assert!(!text.contains("retired at position"), "{text}");
    }
}
