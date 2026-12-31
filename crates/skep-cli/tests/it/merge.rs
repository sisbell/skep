//! THE FOURTEENTH COMMAND through the binary (the merge record's §6, "The
//! CLI and the agent adapter"; `client.md` §2.1's thirteen stand beside
//! it): THE USAGE FORMS refused before any socket opens, exit 2 — no
//! `--doc`, two sides, `--base` outside `--draft`, `--publish` with
//! `--into`, `--new` with either, a malformed `--resolve`, no `--kind` and
//! no `SKEP_MERGE_KIND`, a value that is no address — while `--draft`
//! without `--base` is a whole form and the variable stands in for the
//! flag; THE WHOLE WALK on the real daemon —
//! a document seeded with a base version, a head and a daughter as the
//! library's own daemon walk seeds them, the merge composed and printed as
//! one JSON document with nothing else on stdout, then `--publish` landing
//! the next version whose image is the report's ispans and whose record is
//! found from the daughter, the same `--publish` again landing nothing
//! twice with the prior named, and with no `--head` told that there is nothing to do,
//! the feed's head already holding the list, a gap both sides added at reported
//! unsettled with its default and then `--resolve`d the other way round as
//! the AGENT's choice (the runner has no terminal), a resolution naming no
//! gap reported as not applied, the same words added by both kept once,
//! the place said and reported under `deduped`, `--into` landing the
//! merged list in a draft in one write with the newer version told, and
//! `--new` staging a
//! fresh draft from the head and landing there, the base and the merge
//! recorded, a re-run reporting the standing landing and staging nothing;
//! a `--resolve` list with the daughter's order chosen at the spine's
//! `moves` gap beside an omission, each choice landing at the gap the
//! report printed with no `--resolve` numbered (skep #1155);
//! A MOVED HEAD — the head moved before `--publish`, the shot claiming the
//! daughter superseded refused whole by the board, exit 1 with the head to
//! run again on and nothing published, and the re-run with `--retries 1`
//! landing on the new head with the count in its record and its claim
//! marking the daughter, a `--publish` that named a `--resolve` sent to the
//! new head's report instead; a draft side landed as the head's daughter,
//! the talk naming that daughter as the merge to make next and the run it
//! names landing on the new head with its claim; and `--fork` ADMITTED — a
//! second account's fork of a published version merged from the source the
//! board serves for it and published — and a fork of the bare document,
//! taken before its first version, composed once a version stands over the
//! document as it stood before it, its `base` the document itself, nothing
//! written — and a fork its owner staged and landed into merged from the
//! base the board records for it, where it now stands, never its source —
//! and `--fork` naming the owner's own draft refused
//! `fork_of_owner`, exit 1, nothing written, that draft composing as
//! `--draft`; and `--draft` WITHOUT `--base` — a draft `stage`
//! minted off the base version merged over the base the board records for
//! it, a `--base` that agrees taken, and one the board's record does not
//! derive refused by name, exit 1, nothing on stdout; and `--draft` WITH
//! `--publish` — the draft reading as the member's words by identity after
//! the publish, its base the one it was staged from, the same publish again
//! landing nothing; and A STRANGER's
//! documents — a second top-level account's private draft and fork — each
//! `withheld` refusal saying beside the document what the run did, and the
//! draft named as the journal refused before the shot, exit 3, nothing
//! published; and A WINDOW WITHHELD in the text the line rule reads — a
//! sub-account's private draft the base windows, which the claimant reads
//! and the forker beside it may not — refused under every switch naming
//! the window, the two changes' place and the ways on, exit 1, nothing
//! written (skep #1174); and A REMOVAL AT A LINE'S EDGE — the head's
//! removal inside a line beside the daughter's words right after its
//! break — asked as one `line` gap naming the removal in the report, the
//! record and the talk, the choices the gap does not take not applied, and
//! an omission landing with the removal standing (skep #1176); and A
//! PUBLISHED JOURNAL — the trunk and the
//! account's doc 1 — said by the composition's talk before any landing flag
//! is acted on, and
//! refused `published_target` in the command's words at `--publish`,
//! `--new` and `--undo`, exit 1, nothing written; and THE RECORD KEPT
//! PRIVATE — each record's link homed in the journal beside its atom, none
//! in doc 1, none a guest or a stranger finds; and THE NEWEST RECORD by
//! when its link was minted — an undo recorded in an older journal leaving
//! the key open, so `--new` stages a draft of its own; and a landing found
//! standing — a sub-account keyed with a file of its own, the claimant's
//! record its `prior`, its second `--new` reporting its own landing with
//! `fresh` false, nothing staged or written; and a landing over the
//! merger's earlier landing of a fork edited since — `--new` in the draft
//! the newest record names, `--into` over the landing standing in the draft
//! named whatever the merge landed in or took back elsewhere since, by a
//! staged draft's marker or the landing standing by a free-standing
//! draft's rows, a restore since leaving it standing (skep #914) — naming
//! what it replaced and the `--undo` that puts it back, the landings there
//! undone one at a time, and a landing of another merge or of the same key
//! naming nothing; and A LANDING STOPPED with its record unwritten — every
//! class-scan permit held, the journal's find refused busy — exit 3 and
//! naming this command's own way on, never a `resume`: `--into` the draft,
//! `--head` the head the shot composed on, `--new` naming the fresh draft
//! `landing_begun` and `--into` it landing it with its record, each run
//! that takes it on saying what it found and never that it landed or
//! published now, and a `--new` stopped in the merger's earlier draft
//! naming `--into` that draft in place of `--new`; and a `--withdraw` of a
//! draft with no recorded base, which carries no marker, naming the
//! `--undo` that takes its landing back, and an `--undo` there of a merge
//! landed twice naming the landing its rows leave standing again.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::parse_address;
use skep_client::board::{
    acked_addr, acked_at, frames, Answer, Board, ChangesAnswer, ChangesQuery, Opened, Scope,
    SessionBody, Token,
};
use skep_client::ceremony::claim::{self, ClaimOutcome, NotebookOptions};
use skep_client::ceremony::deposit::{deposit, Deposit, DepositKind};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::PlainHttp;
use skep_client::leak_gate::{look, Judged, Matter, OwnSecrets};
use skep_client::merge::Refusal;
use skep_client::person::scripted::{Script, Scripted};
use skep_client::sheet::Label;
use skep_client::sign::{sig_hex, Signer};
use skep_client::store::{FileStore, KeyStore};
use skep_client::Origin;
use skep_identity::{
    entry_body_empty, entry_body_make_link, entry_body_publish, entry_frame, unit_span, ContentFreeOp, DocTerm,
    Enrollment, EntryBody, EntrySlot, Fingerprint, LinkSlots, ShotBase, ShotSegmentPiece,
};
use skep_signature::HybridSigner;
use skepd::Skepd;

use crate::common::{origin, s, skep, skep_agreed, skep_in, spawn, with_its_yes, Run};

/// The one entry of a list answer of one — a `read_link`'s or a
/// `doc_metadata`'s — as the read of the one address answers it.
fn sole(v: &Value) -> Value {
    skep_client::board::sole_entry(v).cloned().unwrap_or_else(|| panic!("a list answer of one: {v}"))
}

/// Returns `ispans` as the check for secrets judged them: over `words`, the
/// new ones they place, in which it finds nothing.
fn judged(words: &[u8], ispans: Vec<Value>) -> Judged {
    let own = OwnSecrets::none();
    let answer = look(Matter::of_text("words typed by a test", words, &own)).expect("no secret in them");
    answer.over_text(words, ispans).expect("the words looked through")
}

/// The claimant's account and principal on a notebook.
const ACCOUNT: &str = "1.0.1";
const PRINCIPAL: u64 = 1;

/// THE FORKER: principal 2 at a sub-account delegated under the claimant's,
/// so the claimant — its ancestor — may read the forker's drafts (PUB-1.33).
/// `1.0.1.2`: the claim ceremony seats `1.0.1.1`.
const FORKER_ACCOUNT: &str = "1.0.1.2";
const FORKER: u64 = 2;

/// A port nothing listens at: a run that reaches it is exit 4, so a usage
/// refusal judged ahead of it is seen to open no socket.
const DEAD: &str = "http://127.0.0.1:1";

pub(crate) fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

/// A claimed board through the LIBRARY, as `ceremonies.rs` claims its (the
/// notebook arm is a person door the binary refuses without a terminal):
/// the store holds the device key, whose fingerprint is answered.
fn claim_board(board_origin: &str, store: &Path, anchors: &Path) -> Fingerprint {
    if crate::common::claimed_already(board_origin, store, anchors) {
        return FileStore::open(store).list().unwrap()[0].fingerprint;
    }
    let board = Board::new(Origin::parse(board_origin).unwrap(), PlainHttp::new());
    let store = FileStore::open(store);
    let fp = store.generate(Some(Label::new("notebook").unwrap())).unwrap().0;
    let mut person = Scripted::new(vec![Script::LabelDefault, Script::LabelDefault]);
    let opts = NotebookOptions { principal: None, display_name: Some("a name".into()), anchor_out: vec![anchors.join("a"), anchors.join("b")], paper: false, host_name: "testhost".into(), date: "2026-10-15".into() };
    let ClaimOutcome::Ours(_) = claim::notebook(&board, &store, &mut person, &opts).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n"))) else { panic!("a stranger's board") };
    fp
}

/// One run of the binary's stdout read whole as ONE JSON document: exit 0,
/// one line, nothing beside it.
pub(crate) fn report(r: &Run) -> Value {
    assert_eq!(r.code, 0, "{r:?}");
    assert_eq!(r.out.lines().count(), 1, "one JSON document on one line, nothing else on stdout: {}", r.out);
    serde_json::from_str(&r.out).unwrap_or_else(|e| panic!("stdout is one JSON document: {e}\n{}", r.out))
}

/// The report's `ispans` as `(i_start, width)`, the spelling `image` answers.
fn ispans_of(report: &Value) -> Vec<(String, String)> {
    report["ispans"].as_array().expect("ispans").iter().map(|r| (r["i_start"].as_str().unwrap().to_string(), r["width"].as_str().unwrap().to_string())).collect()
}

/// One ispan of a shot as the test stages it: the document's own positions by
/// reference, or a staging draft's fresh text.
pub(crate) enum Staged<'a> {
    /// `text.len()` positions of the document's own I-space from ordinal
    /// `from`, whose bytes are `text`.
    Own { from: u64, text: &'a str },
    /// A draft minted and filled with `text`, re-inserted by the shot.
    Fresh { text: &'a str },
    /// `width` positions of the document `origin` from ordinal `from`, kept
    /// by reference as a window, signed by address.
    Window { origin: &'a Address, from: u64, width: u64 },
    /// `text` of the draft `draft`, from its ordinal `from`, named by its
    /// address: the shot re-mints the draft's own words and names it.
    Draft { draft: &'a Address, from: u64, text: &'a str },
}

/// A claimed PERMISSIVE board (bare sessions mint the staging drafts), its
/// store, the device key's signer, a bare token, and the facts the shots
/// sign with — the restore suite's rig too (`restore.rs`).
pub(crate) struct Rig {
    _daemon: Option<Skepd>,
    pub(crate) origin: String,
    pub(crate) store: PathBuf,
    /// Where the claim wrote its two anchor files, one directory each.
    anchors: PathBuf,
    pub(crate) board: Board,
    pub(crate) device: HybridSigner,
    pub(crate) bare: Token,
}

impl Rig {
    pub(crate) fn new(dir: &Path) -> Rig {
        crate::common::lay_claimed(dir);
        let daemon = spawn(&dir.join("board"), true);
        let origin = origin(daemon.port());
        let store = dir.join("store");
        let anchors = dir.join("anchors");
        let fp = claim_board(&origin, &store, &anchors);
        let board = Board::new(Origin::parse(&origin).unwrap(), PlainHttp::new());
        let file_store = FileStore::open(&store);
        let device = file_store.load(&file_store.key_path(&fp)).expect("the device key").signer();
        let bare = match board.session_open(SessionBody::Bare { principal: PRINCIPAL }).expect("a bare session") {
            Opened::Token(t) => t,
            other => panic!("the bare bind answered {other:?}"),
        };
        Rig { _daemon: Some(daemon), origin, store, anchors, board, device, bare }
    }

    /// The claimant's hand on the board of `stand`, which stays that one's to stop. The board
    /// takes no bare session, so a signed one that is left open stands in its place.
    pub(crate) fn over(stand: &crate::import::Stand) -> Rig {
        Rig::past(&stand.at, &stand.store, stand.dir.path())
    }

    /// The same at `origin`, by which a stand's board can be reached past its door: `store`
    /// is the stand's, and `dir` its folder.
    pub(crate) fn past(origin: &str, store: &Path, dir: &Path) -> Rig {
        let board = Board::new(Origin::parse(origin).unwrap(), PlainHttp::new());
        let files = FileStore::open(store);
        let fingerprint = files.all_bindings().unwrap().into_iter().find_map(|binding| if let skep_client::store::Binding::Enrollment { principal: PRINCIPAL, fingerprint, .. } = binding { Some(fingerprint) } else { None }).expect("the claim bound its key");
        let device = files.load(&files.key_path(&fingerprint)).expect("the device key").signer();
        let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session).expect("a content session");
        let bare = session.token().clone();
        std::mem::forget(session);
        Rig { _daemon: None, origin: origin.to_string(), store: store.to_path_buf(), anchors: dir.join("anchors"), board, device, bare }
    }

    /// A content session under the device key, the seeding shots' hand.
    pub(crate) fn session(&self) -> Session<'_> {
        handshake(&self.board, Scope::Content, &self.device, PRINCIPAL, Site::Session).expect("a content session")
    }

    /// `skep merge --board … --dir …` with `extra`; `--principal` omitted,
    /// the store's one binding standing in for it. One that publishes is given the
    /// yes to its own statement: the digest that the same line gave first.
    pub(crate) fn merge(&self, extra: &[&str]) -> Run {
        skep_agreed(&[&["merge", "--board", &self.origin, "--dir", s(&self.store)], extra].concat())
    }


    /// The `attest` member over `body` for a write whose `doc` row is `doc`,
    /// signed by the device key — the one composer, `entry_frame`.
    fn attest(&self, doc: &Address, body: &EntryBody) -> Value {
        let term = self.board.board_term().expect("the board term read").expect("H.1 stands on a claimed board");
        let alg = Signer::public_key(&self.device).alg();
        let frame = entry_frame(alg, term, &addr(ACCOUNT), DocTerm::One(doc), body);
        json!({"alg": alg, "sig": sig_hex(&Signer::sign(&self.device, &frame))})
    }

    /// Writes `frame`, a grant of `document` to `reader` homed in the claimant's doc 1, by
    /// no command of skep's: its address.
    pub(crate) fn signed_link(&self, mut frame: Value, document: &str, reader: &str) -> String {
        let slots = [document, reader, frames::T_GRANT].map(|address| [unit_span(&addr(address))]);
        let body = entry_body_make_link(LinkSlots { from: EntrySlot(&slots[0]), to: EntrySlot(&slots[1]), ty: EntrySlot(&slots[2]) });
        frame["attest"] = self.attest(&addr("1.0.1.0.1"), &body);
        let session = self.session();
        let made = Rig::acked(session.op(&frame));
        session.close().unwrap();
        acked_addr(&made).expect("the grant").to_string()
    }

    /// A read's document under `token`, never a rejection.
    pub(crate) fn read(&self, token: &Token, frame: &Value) -> Value {
        let Answer::Document(v) = self.board.op(Some(token), frame).expect("the read") else { panic!("closed") };
        assert_ne!(v["resp"].as_str(), Some("rejected"), "{v}");
        v
    }

    /// An acked write's document.
    pub(crate) fn acked(answer: Result<Answer, skep_client::Halt>) -> Value {
        match answer.expect("the exchange") {
            Answer::Document(v) => {
                assert!(matches!(v["resp"].as_str(), Some("ack" | "ack_addr")), "the board refused: {v}");
                v
            }
            Answer::Closed => panic!("the session was closed"),
        }
    }

    /// `image` over content ordinals `1 ..= width` of `doc`, as `(i_start,
    /// width)`.
    pub(crate) fn image(&self, token: &Token, doc: &Address, width: u64) -> Vec<(String, String)> {
        let v = self.read(token, &frames::image(&doc.to_string(), 1, width));
        v["ispans"].as_array().expect("ispans").iter().map(|r| (r["i_start"].as_str().unwrap().to_string(), r["width"].as_str().unwrap().to_string())).collect()
    }

    /// A private draft minted into the account from the bare session.
    pub(crate) fn draft(&self) -> Address {
        let v = Rig::acked(self.board.op(Some(&self.bare), &json!({"op": "create_new_document", "account": ACCOUNT})));
        addr(acked_addr(&v).expect("a minted address"))
    }

    /// A private draft STAGED from `from` by the bare session — the board's
    /// `stage`, which copies `from` by identity and records the draft's base
    /// (wire.md §Namespace).
    pub(crate) fn stage(&self, from: &Address) -> Address {
        let v = Rig::acked(self.board.op(Some(&self.bare), &frames::stage(&from.to_string(), None)));
        addr(acked_addr(&v).expect("the staged draft's address"))
    }

    /// The forker's bare session: its account delegated from the claimant's
    /// full-scope session first.
    pub(crate) fn forker(&self) -> Token {
        let full = handshake(&self.board, Scope::Full, &self.device, PRINCIPAL, Site::Session)
            .expect("a full session");
        let v = Rig::acked(full.op(&frames::delegate(FORKER_ACCOUNT, FORKER, None)));
        assert_eq!(acked_addr(&v), Some(FORKER_ACCOUNT), "the forker's account: {v}");
        full.close().expect("closed");
        let token = match self.board.session_open(SessionBody::Bare { principal: FORKER }).expect("a bare session") {
            Opened::Token(t) => t,
            other => panic!("the bare bind answered {other:?}"),
        };
        // Its home first: a mint into an account without one is `mint_home_first`.
        let v = Rig::acked(self.board.op(Some(&token), &json!({"op": "create_new_document", "account": FORKER_ACCOUNT})));
        assert_eq!(acked_addr(&v), Some(format!("{FORKER_ACCOUNT}.0.1").as_str()), "the forker's home: {v}");
        token
    }

    /// Returns the path of the forker's key file, its account keyed.
    ///
    /// The account is [`Rig::forker`]'s; its first key is generated into a
    /// store of its own at `store` and enrolled by the claimant's anchor, a
    /// handoff's genesis homed in the claimant's doc 1 (AUTH-5.90), so the
    /// file signs for the forker under `--key`.
    fn keyed_forker(&self, store: &Path) -> PathBuf {
        self.forker();
        let store = FileStore::open(store);
        let key = store.key_path(&store.generate(Some(Label::new("forker").unwrap())).unwrap().0);
        let forker = store.load(&key).expect("the forker's key").signer();
        let anchor_file = std::fs::read_dir(self.anchors.join("a")).unwrap().next().expect("the anchor's file").unwrap().path();
        let anchor = store.load(&anchor_file).expect("the anchor").signer();
        let as_anchor = handshake(&self.board, Scope::Full, &anchor, PRINCIPAL, Site::Session).expect("the anchor's full session");
        let entry = Enrollment::new(Signer::public_key(&forker).clone(), false, Some("forker".into())).expect("a label");
        let home = format!("{ACCOUNT}.0.1");
        let genesis = Deposit { home: &home, subject: FORKER_ACCOUNT, kind: DepositKind::Enroll(vec![entry]), hand: Some(&anchor), id: "merge.the-forkers-genesis" };
        deposit(&self.board, as_anchor.token(), &genesis).expect("the forker's genesis");
        as_anchor.close().expect("closed");
        key
    }

    /// Runs `skep merge` as the forker, with `extra`.
    ///
    /// It names the forker's own store and key file, and its principal.
    fn merge_as_forker(&self, store: &Path, key: &Path, extra: &[&str]) -> Run {
        let principal = FORKER.to_string();
        let mut args = vec!["merge", "--board", &self.origin, "--dir", s(store), "--principal", &principal, "--key", s(key)];
        args.extend_from_slice(extra);
        skep_agreed(&args)
    }

    /// A STRANGER: a second top-level account delegated as the dev seed
    /// delegates one — the node's bare session delegating the next prefix
    /// under `1` to a free principal — answered with its prefix and its bare
    /// session, which has minted its home. The claimant may read none of its
    /// documents, nor it the claimant's: an account's subtree runs above and
    /// beneath it, never beside it (wire.md §The read predicate).
    fn stranger_account(&self) -> (String, Token) {
        let bare = |principal: u64| match self.board.session_open(SessionBody::Bare { principal }).expect("a bare session") {
            Opened::Token(t) => t,
            other => panic!("principal {principal}'s bare bind answered {other:?}"),
        };
        let prefix = self.board.next_account_prefix("1").expect("the read").expect("a top-level prefix");
        let mut principal = FORKER + 1;
        while self.board.principal_prefix(principal).expect("the read").is_some() {
            principal += 1;
        }
        let v = Rig::acked(self.board.op(Some(&bare(0)), &frames::delegate(&prefix, principal, None)));
        assert_eq!(acked_addr(&v), Some(prefix.as_str()), "the stranger's account: {v}");
        let token = bare(principal);
        let home = Rig::acked(self.board.op(Some(&token), &json!({"op": "create_new_document", "account": prefix})));
        assert_eq!(acked_addr(&home), Some(format!("{prefix}.0.1").as_str()), "the stranger's home first");
        (prefix, token)
    }

    /// A STRANGER's private draft and private fork of `source`, minted by
    /// its bare session ([`Rig::stranger_account`]).
    fn stranger(&self, source: &Address) -> (Address, Address) {
        let (prefix, token) = self.stranger_account();
        let draft = addr(acked_addr(&Rig::acked(self.board.op(Some(&token), &json!({"op": "create_new_document", "account": prefix})))).expect("a minted address"));
        (draft, self.fork(&token, source))
    }

    /// A SIBLING's private draft holding `text`, answered with its address.
    ///
    /// The sibling is a sub-account delegated beside the forker's from the
    /// claimant's full-scope session, as [`Rig::forker`] delegates that
    /// one, to the first free principal — so it is made once the forker's
    /// account stands, the next prefix the board serves; its bare session
    /// mints its home, then the draft, and fills it. The claimant, the
    /// account above it, reads the draft; the forker, beside it, does not
    /// (wire.md §The read predicate).
    pub(crate) fn siblings_draft(&self, text: &str) -> Address {
        let prefix = self.board.next_account_prefix(ACCOUNT).expect("the read").expect("a prefix under the claimant's");
        let mut principal = FORKER + 1;
        while self.board.principal_prefix(principal).expect("the read").is_some() {
            principal += 1;
        }
        let full = handshake(&self.board, Scope::Full, &self.device, PRINCIPAL, Site::Session).expect("a full session");
        let v = Rig::acked(full.op(&frames::delegate(&prefix, principal, None)));
        assert_eq!(acked_addr(&v), Some(prefix.as_str()), "the sibling's account: {v}");
        full.close().expect("closed");
        let token = match self.board.session_open(SessionBody::Bare { principal }).expect("a bare session") {
            Opened::Token(t) => t,
            other => panic!("the bare bind answered {other:?}"),
        };
        let mint = || addr(acked_addr(&Rig::acked(self.board.op(Some(&token), &json!({"op": "create_new_document", "account": prefix})))).expect("a minted address"));
        assert_eq!(mint().to_string(), format!("{prefix}.0.1"), "the sibling's home first");
        let draft = mint();
        let as_of = self.board.health().unwrap().log_position();
        let insert = json!({"op": "insert", "doc": draft.to_string(), "at": {"subspace": "1", "ordinal": "1"}, "values": [text], "as_of": as_of});
        Rig::acked(self.board.op(Some(&token), &insert));
        draft
    }

    /// A private cross-owner fork of `source` by `forker`: the fresh document
    /// of the forker's account, born sharing `source`.
    fn fork(&self, forker: &Token, source: &Address) -> Address {
        let frame = json!({"op": "version", "d_src": source.to_string(), "published": false});
        addr(acked_addr(&Rig::acked(self.board.op(Some(forker), &frame))).expect("the fork's address"))
    }

    /// A published document minted into the account from `session`, attested.
    pub(crate) fn document(&self, session: &Session<'_>) -> Address {
        let account = addr(ACCOUNT);
        let mut frame = json!({"op": "create_new_document", "account": ACCOUNT, "published": true});
        frame["attest"] = self.attest(&account, &entry_body_empty(ContentFreeOp::CreateNewDocument));
        addr(acked_addr(&Rig::acked(session.op(&frame))).expect("a minted address"))
    }

    /// THE SHOT by hand, as the library's daemon walk composes it: `staged`
    /// in V-order, each own ispan by reference and each fresh ispan through a
    /// staging draft, the body the values one per position with the base
    /// group, attested; the member minted.
    pub(crate) fn shot(&self, session: &Session<'_>, doc: &Address, base: Option<(&Address, u64)>, staged: &[Staged<'_>]) -> Address {
        let mut ispans = Vec::new();
        let mut values: Vec<u8> = Vec::new();
        let mut draft: Option<Address> = None;
        let mut windows: Vec<(usize, Address, u64)> = Vec::new();
        for stage in staged {
            match stage {
                Staged::Own { from, text } => {
                    ispans.push(frames::shot_ispan(&doc.to_string(), &format!("{doc}.0.1.{from}"), text.len() as u64));
                    values.extend_from_slice(text.as_bytes());
                }
                Staged::Window { origin, from, width } => {
                    let start = format!("{origin}.0.1.{from}");
                    ispans.push(frames::shot_ispan(&origin.to_string(), &start, *width));
                    windows.push((values.len(), addr(&start), *width));
                }
                Staged::Draft { draft: named, from, text } => {
                    ispans.push(frames::shot_ispan(&named.to_string(), &format!("{named}.0.1.{from}"), text.len() as u64));
                    values.extend_from_slice(text.as_bytes());
                    assert!(draft.is_none(), "one staging draft a shot");
                    draft = Some((*named).clone());
                }
                Staged::Fresh { text } => {
                    let d = self.draft();
                    let as_of = self.board.health().unwrap().log_position();
                    let insert = json!({"op": "insert", "doc": d.to_string(), "at": {"subspace": "1", "ordinal": "1"}, "values": [text], "as_of": as_of});
                    acked_at(&Rig::acked(self.board.op(Some(&self.bare), &insert))).expect("the insert's position");
                    let image = self.image(&self.bare, &d, text.len() as u64);
                    assert_eq!(image.len(), 1, "one burst at one caret is one ispan: {image:?}");
                    ispans.push(frames::shot_ispan(&d.to_string(), &image[0].0, image[0].1.parse().unwrap()));
                    values.extend_from_slice(text.as_bytes());
                    assert!(draft.is_none(), "one staging draft a shot");
                    draft = Some(d);
                }
            }
        }
        let bytes: Vec<[u8; 1]> = values.iter().map(|b| [*b]).collect();
        let mut pieces: Vec<ShotSegmentPiece<'_>> = Vec::new();
        let mut at = 0usize;
        for (cut, start, width) in &windows {
            pieces.extend(bytes[at..*cut].iter().map(|b| ShotSegmentPiece::Value(b)));
            pieces.push(ShotSegmentPiece::Window { start, width: std::num::NonZeroU64::new(*width).expect("a width") });
            at = *cut;
        }
        pieces.extend(bytes[at..].iter().map(|b| ShotSegmentPiece::Value(b)));
        let body = entry_body_publish(pieces, base.map(|(member, extent)| ShotBase { member, extent }));
        let base_text = base.map(|(m, e)| (m.to_string(), e));
        let draft_text = draft.as_ref().map(ToString::to_string);
        let doc_text = doc.to_string();
        let mut frame = frames::publication(&frames::PublishFrame { judged: &judged(&values, ispans.to_vec()), members: frames::PublishMembers { doc: Some(&doc_text), base: base_text.as_ref().map(|(m, e)| (m.as_str(), *e)), draft: draft_text.as_deref(), ..frames::PublishMembers::default() }, attest: None, id: None });
        frame["attest"] = self.attest(doc, &body);
        addr(acked_addr(&Rig::acked(session.op(&frame))).expect("the member's address"))
    }

    /// A draft of the claimant's own holding `text`, the merge's window
    /// origin.
    pub(crate) fn draft_with(&self, text: &str) -> Address {
        let o = self.draft();
        let as_of = self.board.health().unwrap().log_position();
        let insert = json!({"op": "insert", "doc": o.to_string(), "at": {"subspace": "1", "ordinal": "1"}, "values": [text], "as_of": as_of});
        Rig::acked(self.board.op(Some(&self.bare), &insert));
        o
    }

    /// Publishes the draft `o`, holding `text`, as `e`'s first member, so a
    /// correspondence record homed in `o` names its words as published
    /// there — the record `--window` answers.
    pub(crate) fn publish_draft(&self, session: &Session<'_>, e: &Address, o: &Address, text: &str) -> Address {
        let (e_s, o_s) = (e.to_string(), o.to_string());
        let ispans = [frames::shot_ispan(&o_s, &format!("{o}.0.1.1"), text.len() as u64)];
        let places = [frames::place(1)];
        let pieces: Vec<[u8; 1]> = text.bytes().map(|b| [b]).collect();
        let body = entry_body_publish(pieces.iter().map(|b| ShotSegmentPiece::Value(b)), None);
        let mut frame = frames::publication(&frames::PublishFrame { judged: &judged(text.as_bytes(), ispans.to_vec()), members: frames::PublishMembers { doc: Some(&e_s), draft: Some(&o_s), places: &places, ..frames::PublishMembers::default() }, attest: None, id: None });
        frame["attest"] = self.attest(e, &body);
        addr(acked_addr(&Rig::acked(session.op(&frame))).expect("the member's address"))
    }

    /// THE WINDOW SHAPE: the base `D.1` "the cat sat", the head `D.2` adding
    /// "big ", and a daughter of the base windowing "quote" of `o` — words
    /// `D.1.2`'s readers meet as a placeholder — answered as `(D, daughter)`.
    fn windowed(&self, session: &Session<'_>, o: &Address) -> (Address, Address) {
        let d = self.document(session);
        let base = self.shot(session, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
        let _head = self.shot(session, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
        let daughter = self.shot(session, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }, Staged::Window { origin: o, from: 1, width: 5 }]);
        assert_eq!(daughter.to_string(), format!("{d}.1.1"), "the base's daughter");
        (d, daughter)
    }

    /// THE RACE SHAPE over a fresh document (the merge record's §9): the base
    /// `D.1` "the cat sat", the head `D.2` adding "big " at `D·4|D·5` (fresh
    /// at `D·12`), and the daughter `D.1.1` removing " sat" — answered as
    /// `(D, base, head, daughter)`.
    pub(crate) fn race(&self, session: &Session<'_>) -> (Address, Address, Address, Address) {
        let d = self.document(session);
        let base = self.shot(session, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
        assert_eq!(base.to_string(), format!("{d}.1"), "the birth version");
        let head = self.shot(session, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
        assert_eq!(head.to_string(), format!("{d}.2"), "the trunk's next member");
        let daughter = self.shot(session, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
        assert_eq!(daughter.to_string(), format!("{d}.1.1"), "a base the trunk has moved past yields the base's own DAUGHTER");
        (d, base, head, daughter)
    }

    /// The `publish` rows under `doc` on the feed, from its floor.
    fn publishes_under(&self, token: &Token, doc: &Address) -> usize {
        let under = doc.to_string();
        let (mut since, mut count) = (0u64, 0usize);
        loop {
            let query = ChangesQuery { since, under: Some(&under), drafts: false, limit: None };
            match self.board.changes(Some(token), &query).expect("the feed") {
                ChangesAnswer::Page(page) => {
                    count += page.changes.iter().filter(|row| row["op"].as_str() == Some("publish")).count();
                    if !page.more {
                        return count;
                    }
                    since = page.last;
                }
                other => panic!("the feed answered {other:?}"),
            }
        }
    }
}

/// THE USAGE FORMS are judged whole before any socket opens (§2.3's exit 2;
/// the fence): each refusal names what is wrong with the help beneath it,
/// stdout empty, against a dead port — `--draft` without `--base` is a
/// whole form, the base the board's to serve, and reaches the dead board —
/// and `SKEP_MERGE_KIND` stands in for `--kind`, so that line is no usage
/// refusal and reaches the dead board.
#[test]
fn the_usage_forms_are_refused_before_any_socket() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let (doc, alt, draft, base, kind) = ("1.0.1.0.64", "1.0.1.0.64.1.1", "1.0.1.0.66", "1.0.1.0.64.1", "1.0.1.0.65");
    let refused = |extra: &[&str], words: &str| {
        let mut args = vec!["merge", "--board", DEAD, "--dir", s(&store)];
        args.extend_from_slice(extra);
        let r = skep(&args, &[], None);
        assert_eq!(r.code, 2, "{extra:?}: {r:?}");
        assert!(r.err.contains(words), "{extra:?}: {}", r.err);
        assert!(r.err.contains("\n\nMerge versions of a document.\n\n") && r.err.ends_with("`skep help merge` gives its options and all else.\n"), "the opening beneath the refusal: {}", r.err);
        assert!(r.out.is_empty(), "{extra:?}: {}", r.out);
    };
    refused(&["--alternative", alt, "--kind", kind], "--doc <D> is required");
    refused(&["--doc", doc, "--kind", kind], "one side is required: --alternative <D.k.m>, --draft <S> [--base <D.k>], or --fork <F>");
    refused(&["--doc", doc, "--alternative", alt, "--draft", draft, "--base", base, "--kind", kind], "`--alternative` and `--draft` belong to two forms of `merge`: give one");
    refused(&["--doc", doc, "--alternative", alt, "--fork", draft, "--kind", kind], "`--alternative` and `--fork` belong to two forms of `merge`: give one");
    refused(&["--doc", doc, "--alternative", alt, "--base", base, "--kind", kind], "`--base` belongs to `merge --draft` and is refused without `--draft`");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--publish", "--into", draft], "`--publish` and `--into` belong to two forms of `merge`: give one");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--publish", "--new"], "`--publish` and `--new` belong to two forms of `merge`: give one");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--into", draft, "--new"], "`--into` and `--new` belong to two forms of `merge`: give one");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--resolve", "1=frob"], "--resolve: '1=frob' is not <gap>=<choice>");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--resolve", "both"], "--resolve: 'both' is not <gap>=<choice>");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--resolve", "0=omit"], "--resolve: '0=omit' is not <gap>=<choice>");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--resolve", "1=order:"], "--resolve: '1=order:' is not <gap>=<choice>");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--resolve", "1=after:x"], "--resolve: '1=after:x' is not <gap>=<choice>");
    refused(&["--doc", doc, "--alternative", alt], "--kind <address> (or SKEP_MERGE_KIND) is required");
    refused(&["--doc", "not-an-address", "--alternative", alt, "--kind", kind], "--doc: 'not-an-address' is not an address");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--retries", "x"], "--retries: 'x' is not a count");
    // The window parts' answers are the shot's alone, each by name.
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--window", base], "`--window` belongs to `merge --publish` and is refused without `--publish`");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--leave-out", base], "`--leave-out` belongs to `merge --publish` and is refused without `--publish`");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--keep-private", draft], "`--keep-private` belongs to `merge --publish` and is refused without `--publish`");
    refused(&["--doc", doc, "--alternative", alt, "--kind", kind, "--publish", "--window", "no-such"], "--window: 'no-such' is not an address");
    // THE TWO TAKE-BACKS (skep #783): each apart from the other, from every
    // side, `--doc`, `--head`, and the three landings; `--base` outside
    // `--draft` is refused as before; each needs `--kind` and an address.
    refused(&["--undo", draft, "--withdraw", draft, "--kind", kind], "`--undo` and `--withdraw` belong to two forms of `merge`: give one");
    for (flag, other) in [("--undo", "--doc"), ("--undo", "--alternative"), ("--undo", "--draft"), ("--undo", "--fork"), ("--undo", "--head"), ("--undo", "--into"), ("--withdraw", "--doc"), ("--withdraw", "--alternative"), ("--withdraw", "--draft"), ("--withdraw", "--fork"), ("--withdraw", "--head"), ("--withdraw", "--into")] {
        refused(&[flag, draft, other, alt, "--kind", kind], &format!("`{flag}` and `{other}` belong to two forms of `merge`: give one"));
    }
    for (flag, landing) in [("--undo", "--publish"), ("--undo", "--new"), ("--withdraw", "--publish"), ("--withdraw", "--new")] {
        refused(&[flag, draft, landing, "--kind", kind], &format!("`{flag}` and `{landing}` belong to two forms of `merge`: give one"));
    }
    refused(&["--undo", draft, "--base", base, "--kind", kind], "`--base` belongs to `merge --draft` and is refused without `--draft`");
    refused(&["--withdraw", draft, "--base", base, "--kind", kind], "`--base` belongs to `merge --draft` and is refused without `--draft`");
    refused(&["--undo", draft], "--kind <address> (or SKEP_MERGE_KIND) is required");
    refused(&["--withdraw", draft], "--kind <address> (or SKEP_MERGE_KIND) is required");
    refused(&["--undo", "not-an-address", "--kind", kind], "--undo: 'not-an-address' is not an address");
    refused(&["--withdraw", "not-an-address", "--kind", kind], "--withdraw: 'not-an-address' is not an address");
    // A withdrawal's undo (skep #870): `--withdrawal` inside `--undo`, a
    // position.
    refused(&["--withdraw", draft, "--withdrawal", "7", "--kind", kind], "`--withdrawal` belongs to `merge --undo` and is refused without `--undo`");
    refused(&["--undo", draft, "--withdrawal", "seven", "--kind", kind], "--withdrawal takes a position, the `position` a withdrawal answered, not `seven`");
    // Every whole form reaches the dead board — `--draft` with and without
    // `--base`, the base being the board's to serve, each landing alone,
    // and each take-back with `--kind` alone or with `--journal`.
    for form in [&["--doc", doc, "--alternative", alt, "--kind", kind][..], &["--doc", doc, "--draft", draft, "--base", base, "--kind", kind], &["--doc", doc, "--draft", draft, "--kind", kind], &["--doc", doc, "--fork", draft, "--kind", kind], &["--doc", doc, "--alternative", alt, "--kind", kind, "--new"], &["--doc", doc, "--alternative", alt, "--kind", kind, "--into", draft], &["--undo", draft, "--kind", kind], &["--withdraw", draft, "--kind", kind], &["--undo", draft, "--kind", kind, "--journal", kind], &["--undo", draft, "--withdrawal", "7", "--kind", kind]] {
        let mut args = vec!["merge", "--board", DEAD, "--dir", s(&store), "--principal", "1"];
        args.extend_from_slice(form);
        let r = skep(&args, &[], None);
        assert_eq!(r.code, 4, "a whole form reaches the dead board: {form:?}: {r:?}");
    }
    let r = skep(&["merge", "--board", DEAD, "--dir", s(&store), "--principal", "1", "--doc", doc, "--alternative", alt], &[("SKEP_MERGE_KIND", kind)], None);
    assert_eq!(r.code, 4, "the variable stands in for the flag, and the run reaches the dead board: {r:?}");
    assert!(!store.exists(), "nothing written");
}

/// THE WHOLE WALK: composed and printed, published once with its record,
/// published again without landing twice — the head named, the member
/// read first; no head named, told that there is nothing to do — a gap both sides added at
/// resolved as the agent's choice, a resolution naming no gap not applied,
/// the same words added by both kept once, said and reported, and the
/// merged list landed in a draft; `--new` landing once and found standing
/// after, the same key composed with the other order staging a draft of its
/// own, the default still finding its own landing (the mutant that judges a
/// draft by its mark alone reports the default's landing for the resolved
/// order, the choice never written).
#[test]
fn the_whole_walk_composes_prints_publishes_once_and_resolves_a_gap_as_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft();
    let kind_s = kind.to_string();
    let (d, base, head, daughter) = rig.race(&session);
    let (d_s, daughter_s, head_s) = (d.to_string(), daughter.to_string(), head.to_string());
    let position = || rig.board.health().unwrap().log_position();

    // COMPOSE AND PRINT, no landing flag: the newest version for the head, the
    // report one JSON document, nothing written.
    let before = position();
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s]);
    let v = report(&r);
    assert_eq!(v["doc"].as_str(), Some(d_s.as_str()));
    assert_eq!(v["head"].as_str(), Some(head_s.as_str()), "the newest version");
    assert_eq!(v["base"].as_str(), Some(base.to_string().as_str()), "the base derived from the bases the board recorded");
    assert_eq!(ispans_of(&v), vec![(format!("{d}.0.1.1"), "4".into()), (format!("{d}.0.1.12"), "4".into()), (format!("{d}.0.1.5"), "3".into())], "the big cat");
    assert_eq!(v["ispans"][1]["side"], json!(0), "the head's fresh ispan carries its side");
    assert_eq!(v["ispans"][1]["family"], json!("own"));
    assert_eq!(v["gaps"], json!([]), "different material on each side: no gap");
    assert_eq!(v["deduped"], json!([]), "nothing added alike: nothing kept once");
    assert_eq!(v["counts"], json!({"a": 3, "b": 1, "m": 3}));
    assert_eq!((v["over_cap"].as_bool(), v["cap"].as_u64()), (Some(false), Some(65_536)), "the cap is the board's number for what one write places");
    assert!(v["prior"].is_null() && v["landed"].is_null(), "{v}");
    assert_eq!(v["record"]["type"].as_str(), Some("merge"));
    assert!(v["record"]["landed"].is_null(), "the record unlanded: {}", v["record"]);
    assert_eq!(v["sides"], json!([{"at": head_s, "role": "head"}, {"at": daughter_s, "role": "alternative"}]));
    assert_eq!(position(), before, "composing writes nothing");
    assert!(r.err.contains(&format!("merging the alternative {daughter} with {head}, the head of {d}, at {}", rig.origin)), "the entry line: {}", r.err);
    assert!(r.err.contains(&format!("composed over the base {base}: 3 ispans from the head's 3 and the side's 1, 0 gaps")), "{}", r.err);
    assert!(!r.err.contains("need a choice") && !r.err.contains("needs a choice"), "{}", r.err);
    assert!(r.err.contains("this run publishes nothing; what `--publish` publishes is public for good") && r.err.contains("skep has no act that takes it back"), "told before it publishes (PUB-2890): {}", r.err);

    // PUBLISH: the next version, whose image is the report's ispans; the
    // record found from the daughter by the link of the kind.
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--publish"]);
    let v = report(&r);
    let member = v["landed"]["member"].as_str().expect("the member").to_string();
    assert_eq!(member, format!("{d}.3"), "the trunk's next member");
    assert_eq!(v["landed"]["retries"], json!(0));
    let claims = v["landed"]["claims"].as_array().expect("the shot's claims").clone();
    assert_eq!(claims.len(), 1, "the shot's own claim marking the daughter superseded: {}", v["landed"]);
    assert!(claims[0].as_str().is_some_and(|c| c.starts_with(&format!("{d}.0.2."))), "homed in the trunk: {}", claims[0]);
    assert_eq!(rig.read(&token, &frames::in_claims(&daughter_s))["claims"][0]["new"].as_str(), Some(member.as_str()), "in_claims at the daughter answers the member");
    assert!(r.err.contains(&format!("the claim marking the side superseded by it: {}", claims[0].as_str().expect("the claim's address"))), "the claim named by its address: {}", r.err);
    let link = v["landed"]["record"].as_str().expect("the record's link").to_string();
    assert!(v["landed"]["position"].as_u64().is_some_and(|p| p > before), "{}", v["landed"]);
    assert_eq!(rig.image(&token, &addr(&member), 11), ispans_of(&v), "the member's image over its placed positions is M");
    let found = rig.read(&token, &frames::find_links_ftt(&kind_s, &daughter_s));
    assert_eq!(found["addrs"], json!([link]), "the record is found FROM the daughter by the kind");
    let published = r.err.find(&format!("published {member} at position")).unwrap_or_else(|| panic!("{}", r.err));
    assert!(r.err.find("what this run publishes is public for good").is_some_and(|said| said < published), "said ahead of it: {}", r.err);
    assert!(r.err.contains(&format!("the record's link is {link}")), "{}", r.err);

    // THE SAME PUBLISH AGAIN, the head named (the feed's head is now the
    // merge): the prior record named, the same landing read back, nothing
    // landed twice.
    let before = position();
    let publishes = rig.publishes_under(&token, &d);
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--head", &head_s, "--publish"]);
    let v = report(&r);
    assert_eq!(v["landed"]["member"].as_str(), Some(member.as_str()));
    assert_eq!(v["landed"]["record"].as_str(), Some(link.as_str()));
    assert_eq!(v["prior"]["link"].as_str(), Some(link.as_str()), "the standing record: {}", v["prior"]);
    assert_eq!(v["prior"]["landed"]["member"].as_str(), Some(member.as_str()));
    assert_eq!(v["prior"]["key"]["sides"], json!([daughter_s, head_s]), "the key's sides in address order");
    assert!(v["record"]["replaces"].is_null(), "the composition's record replaces nothing: the landing names what its record replaces: {}", v["record"]);
    assert_eq!(position(), before, "nothing landed twice");
    assert_eq!(rig.publishes_under(&token, &d), publishes, "no second publish");
    assert!(
        r.err.contains(&format!("version 3 of {d} already holds this merge — it was published at position {}, before this run; nothing was published now", v["landed"]["position"])),
        "the version found, said as found: {}",
        r.err
    );
    assert!(r.err.contains(&format!("found {member} holding this merge")) && !r.err.contains("published version"), "never said as published now: {}", r.err);

    // THE SAME PUBLISH AGAIN, no head named: the feed's head is the merge.
    // It is found by the version that the daughter went into, and named with
    // its record: there is nothing to do, exit 0, and nothing landed (P13).
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--publish"]);
    let v = report(&r);
    assert!(r.code == 0 && v["outcome"] == "unchanged", "{r:?}");
    assert_eq!((v["landed"]["member"].as_str(), v["landed"]["record"].as_str()), (Some(member.as_str()), Some(link.as_str())), "{v}");
    assert!(r.err.contains(&format!("version 3 of {d} already holds this merge")) && !r.err.contains("resume"), "{}", r.err);
    assert_eq!(position(), before, "nothing landed");
    assert_eq!(rig.publishes_under(&token, &d), publishes, "no second publish");

    // --INTO a draft, against the head the merge was composed from: the
    // merged list landed by identity IN ONE WRITE, the draft's image M, the
    // report without an edit count; the draft is baseless, so nothing is
    // recorded on it (N4); the trunk's head is the merge, so the newer
    // version is told.
    let into = rig.draft();
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--head", &head_s, "--into", &into.to_string()]);
    let v = report(&r);
    assert_eq!(v["landed"]["draft"].as_str(), Some(into.to_string().as_str()));
    assert!(v["landed"].get("ops").is_none(), "no edit count: the landing is one write: {}", v["landed"]);
    assert!(v["landed"]["position"].as_u64().is_some_and(|p| p > before), "the write's position: {}", v["landed"]);
    assert!(v["landed"]["record"].as_str().is_some());
    assert_eq!(v["landed"]["fresh"], json!(false));
    assert_eq!(v["landed"]["head_moved"].as_str(), Some(member.as_str()), "composed on {head}, the trunk's head is the merge: told: {}", v["landed"]);
    assert_eq!(rig.image(&token, &into, 11), ispans_of(&v), "the draft holds M");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&into.to_string()])));
    assert!(meta["base"].is_null() && meta["merge"].is_null(), "a baseless draft: no base, no marker: {meta}");
    assert!(r.err.contains(&format!("landed in the draft {into} at position")), "{}", r.err);
    assert!(!r.err.contains("fresh draft"), "{}", r.err);
    assert!(r.err.contains(&format!("a newer version of {d} was published since this merge was composed: {member}")), "{}", r.err);
    assert!(r.err.contains(&format!("merge again to include {member}")), "{}", r.err);

    // A GAP BOTH SIDES ADDED AT (§9's case (b)): the head "big " and the
    // daughter "fat " at `D·4|D·5` — an `order` gap, unsettled, the commit
    // order its default; one place needs a choice.
    let d2 = rig.document(&session);
    let base2 = rig.shot(&session, &d2, None, &[Staged::Fresh { text: "the cat sat" }]);
    let head2 = rig.shot(&session, &d2, Some((&base2, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
    let daughter2 = rig.shot(&session, &d2, Some((&base2, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "fat " }, Staged::Own { from: 5, text: "cat sat" }]);
    assert_eq!((head2.to_string(), daughter2.to_string()), (format!("{d2}.2"), format!("{d2}.1.1")));
    let (d2_s, daughter2_s) = (d2.to_string(), daughter2.to_string());
    let r = rig.merge(&["--doc", &d2_s, "--alternative", &daughter2_s, "--kind", &kind_s]);
    let v = report(&r);
    assert_eq!(ispans_of(&v), vec![(format!("{d2}.0.1.1"), "4".into()), (format!("{d2}.0.1.12"), "8".into()), (format!("{d2}.0.1.5"), "7".into())], "the big fat cat sat: the two fresh ispans coalesce");
    let gaps = v["gaps"].as_array().expect("gaps");
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    let gap = &gaps[0];
    assert_eq!((gap["id"].as_u64(), gap["kind"].as_str(), gap["settled"].as_bool()), (Some(1), Some("order"), Some(false)));
    assert!(gap["resolved_by"].is_null(), "{gap}");
    assert_eq!(gap["placed"], json!([0, 1]), "the commit order, the head's group first");
    assert_eq!(gap["default"].as_str(), Some("order:0,1"), "the default in --resolve's spelling");
    assert_eq!((gap["after"].as_str(), gap["before"].as_str()), (Some(format!("{d2}.0.1.4").as_str()), Some(format!("{d2}.0.1.5").as_str())));
    assert_eq!(gap["ispans"].as_array().map(Vec::len), Some(2));
    assert!(r.err.contains(&format!("1 place needs a choice: gap 1 (order) after {d2}.0.1.4, default order:0,1")), "the gap named where it stands: {}", r.err);
    assert!(r.err.contains("--resolve 1=keep:1 makes it: the fat cat sat"), "each choice, with how the place reads by it: {}", r.err);

    // RESOLVED the other way round and published: the merger is the AGENT
    // under the runner, where stdin and stderr are no terminal.
    let as_of = v["as_of"].to_string();
    let r = rig.merge(&["--doc", &d2_s, "--alternative", &daughter2_s, "--kind", &kind_s, "--as-of", &as_of, "--resolve", "1=order:1,0", "--publish"]);
    let v = report(&r);
    let expected = vec![(format!("{d2}.0.1.1"), "4".into()), (format!("{d2}.0.1.16"), "4".into()), (format!("{d2}.0.1.12"), "4".into()), (format!("{d2}.0.1.5"), "7".into())];
    assert_eq!(ispans_of(&v), expected, "the fat big cat sat");
    assert_eq!(v["counts"], json!({"a": 3, "b": 3, "m": 4}));
    let gap = &v["gaps"][0];
    assert_eq!((gap["placed"].clone(), gap["settled"].as_bool(), gap["resolved_by"].as_str()), (json!([1, 0]), Some(true), Some("agent")));
    assert_eq!(gap["default"].as_str(), Some("order:1,0"), "the placement as this run composed it");
    assert_eq!(v["record"]["gaps"][0]["resolved_by"].as_str(), Some("agent"), "the record keeps who the merger was");
    assert_eq!(v["ignored"], json!([]));
    let member2 = v["landed"]["member"].as_str().expect("the member");
    assert_eq!(member2, format!("{d2}.3"));
    assert_eq!(rig.image(&token, &addr(member2), 19), expected, "the member holds the resolved order");
    assert!(!r.err.contains("need a choice") && !r.err.contains("needs a choice"), "resolved, no place needs a choice: {}", r.err);

    // A RESOLUTION NAMING NO GAP is reported and not applied.
    let r = rig.merge(&["--doc", &d2_s, "--alternative", &daughter2_s, "--kind", &kind_s, "--head", &head2.to_string(), "--resolve", "9=both"]);
    let v = report(&r);
    assert_eq!(v["ignored"], json!([9]));
    assert!(r.err.contains("not applied: the resolution of gap 9"), "{}", r.err);
    assert_eq!(v["prior"]["landed"]["member"].as_str(), Some(member2), "the prior for the key stands");

    // THE SAME WORDS ADDED BY BOTH (§9's case (g)): the head and the
    // daughter each "big " at `D·4|D·5` — kept once, the head's, the gap
    // settled by the rule, the place said and reported with the daughter's
    // copy staying in it.
    let d3 = rig.document(&session);
    let base3 = rig.shot(&session, &d3, None, &[Staged::Fresh { text: "the cat sat" }]);
    let big = [Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }];
    rig.shot(&session, &d3, Some((&base3, 11)), &big);
    let daughter3 = rig.shot(&session, &d3, Some((&base3, 11)), &big);
    let r = rig.merge(&["--doc", &d3.to_string(), "--alternative", &daughter3.to_string(), "--kind", &kind_s]);
    let v = report(&r);
    assert_eq!(ispans_of(&v), vec![(format!("{d3}.0.1.1"), "4".into()), (format!("{d3}.0.1.12"), "4".into()), (format!("{d3}.0.1.5"), "7".into())], "the big cat sat: the words once");
    assert_eq!((v["gaps"][0]["settled"].as_bool(), v["gaps"][0]["resolved_by"].as_str()), (Some(true), Some("rule")), "{}", v["gaps"]);
    assert_eq!(v["deduped"], json!([{"gap": 1, "kept": [0], "dropped": [{"side": 1, "i_start": format!("{d3}.0.1.16"), "width": "4"}]}]));
    let kept = "gap 1: matching words were added on both sides — kept once, as the head has them;";
    assert!(r.err.contains(&format!("{kept} the side's copy stays in {daughter3}, and any links on it stay there, not carried into the merge")), "{}", r.err);
    assert!(!r.err.contains("need a choice") && !r.err.contains("needs a choice"), "{}", r.err);

    // --NEW: a fresh draft staged from the head the merge composed on and
    // the merged list landed in it in one write — the base re-recorded on
    // that head, the merge marked beside it with the daughter as its side,
    // the newer version (the merge published above) told. The key's
    // standing record names a member landing, so a draft is staged.
    let (head2_s, member2_s) = (head2.to_string(), member2.to_string());
    let r = rig.merge(&["--doc", &d2_s, "--alternative", &daughter2_s, "--kind", &kind_s, "--head", &head2_s, "--new"]);
    let v = report(&r);
    let fresh = addr(v["landed"]["draft"].as_str().expect("the fresh draft"));
    assert_eq!(v["landed"]["fresh"], json!(true), "{}", v["landed"]);
    assert!(v["landed"].get("ops").is_none());
    let at = v["landed"]["position"].as_u64().expect("the write's position");
    assert_eq!(v["landed"]["head_moved"].as_str(), Some(member2_s.as_str()), "the newer version told: {}", v["landed"]);
    assert!(v["landed"]["record"].as_str().is_some());
    assert_eq!(rig.image(&token, &fresh, 19), ispans_of(&v), "the fresh draft holds M");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&fresh.to_string()])));
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["source"].as_str()), (Some(head2_s.as_str()), Some("15"), Some(head2_s.as_str())), "staged from the head, the base re-recorded on it: {meta}");
    assert_eq!(meta["merge"], json!({"at": at, "head": head2_s, "head_copied": "15", "sides": [daughter2_s]}), "the merge recorded: {meta}");
    assert!(r.err.contains(&format!("landed in the draft {fresh} at position {at}, a fresh draft staged from {head2}")), "{}", r.err);
    assert!(r.err.contains(&format!("a newer version of {d2} was published since this merge was composed: {member2}")), "{}", r.err);
    // Run again: the standing record for the key names the landing, which
    // is reported — nothing staged, nothing written.
    let before = position();
    let r = rig.merge(&["--doc", &d2_s, "--alternative", &daughter2_s, "--kind", &kind_s, "--head", &head2_s, "--new"]);
    let v = report(&r);
    assert_eq!(v["landed"]["draft"].as_str(), Some(fresh.to_string().as_str()), "the standing landing: {}", v["landed"]);
    assert_eq!((v["landed"]["fresh"].clone(), v["landed"]["position"].as_u64(), v["landed"]["head_moved"].is_null()), (json!(false), Some(at), true), "{}", v["landed"]);
    assert_eq!(position(), before, "nothing staged, nothing written");
    assert!(
        r.err.contains(&format!("this merge already stands in the draft {fresh} — it landed at position {at}, before this run; nothing was staged or written now")),
        "found, said as found: {}",
        r.err
    );
    assert!(!r.err.contains("landed in the draft") && !r.err.contains("fresh draft"), "never said as landed now: {}", r.err);
    // --NEW WITH THE OTHER ORDER: the same key, which holds no choice, and
    // another list, so the landing above is no landing of this run's: a draft
    // of its own staged, holding the resolved order. The default order run
    // again still finds its own landing above, nothing staged.
    let (before, as_of) = (position(), v["as_of"].to_string());
    let r = rig.merge(&["--doc", &d2_s, "--alternative", &daughter2_s, "--kind", &kind_s, "--head", &head2_s, "--new", "--as-of", &as_of, "--resolve", "1=order:1,0"]);
    let v = report(&r);
    let resolved = addr(v["landed"]["draft"].as_str().expect("a draft of its own"));
    assert_ne!(resolved, fresh, "a draft of its own: {}", v["landed"]);
    assert_eq!(v["landed"]["fresh"], json!(true), "{}", v["landed"]);
    assert!(position() > before, "staged and landed");
    assert_eq!(ispans_of(&v), expected, "the fat big cat sat");
    assert_eq!(rig.image(&token, &resolved, 19), expected, "the new draft holds the resolved order");
    let defaults: Vec<(String, String)> = vec![(format!("{d2}.0.1.1"), "4".into()), (format!("{d2}.0.1.12"), "8".into()), (format!("{d2}.0.1.5"), "7".into())];
    assert_eq!(rig.image(&token, &fresh, 19), defaults, "the draft above keeps the default order");
    let before = position();
    let r = rig.merge(&["--doc", &d2_s, "--alternative", &daughter2_s, "--kind", &kind_s, "--head", &head2_s, "--new"]);
    let v = report(&r);
    assert_eq!(
        (v["landed"]["draft"].as_str(), v["landed"]["fresh"].clone(), v["landed"]["position"].as_u64()),
        (Some(fresh.to_string().as_str()), json!(false), Some(at)),
        "the default's own landing: {}",
        v["landed"]
    );
    assert_eq!(position(), before, "nothing staged, nothing written");
    session.close().expect("close");
}

/// Every choice beside a spine's order lands at the gap the report numbered.
///
/// The base `D.1` "ABCDEF", the head `D.2` "CrDABE" and the daughter
/// `D.1.1` "ABECRD" reorder overlapping letters and both drop "F", so the
/// report numbers the daughter's reorder 1, the `order` gap of "r" and "R"
/// inside "CD" 2 and the `collision` at "F" 3. `--resolve 1=order:1
/// --resolve 2=omit --resolve 3=both --publish` takes the daughter's order
/// and leaves both words out — gap 2 the `order` gap, `omitted` by the agent,
/// nothing ignored — and the member holds "ABECD"; without the choice at gap 3
/// nothing goes out, and that gap alone is named (skep #1155; the mutant that
/// numbers the gaps by their places under the chosen order omits the
/// collision and publishes both words).
#[test]
fn every_choice_beside_a_spines_order_lands_at_the_gap_the_report_numbered() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let d = rig.document(&session);
    let base = rig.shot(&session, &d, None, &[Staged::Fresh { text: "ABCDEF" }]);
    let crdabe = [Staged::Own { from: 3, text: "C" }, Staged::Fresh { text: "r" }, Staged::Own { from: 4, text: "D" }, Staged::Own { from: 1, text: "AB" }, Staged::Own { from: 5, text: "E" }];
    let abecrd = [Staged::Own { from: 1, text: "AB" }, Staged::Own { from: 5, text: "E" }, Staged::Own { from: 3, text: "C" }, Staged::Fresh { text: "R" }, Staged::Own { from: 4, text: "D" }];
    let head = rig.shot(&session, &d, Some((&base, 6)), &crdabe);
    let daughter = rig.shot(&session, &d, Some((&base, 6)), &abecrd);
    assert_eq!((head.to_string(), daughter.to_string()), (format!("{d}.2"), format!("{d}.1.1")));
    let (d_s, daughter_s) = (d.to_string(), daughter.to_string());
    // The report with no --resolve: the daughter's reorder, the order gap
    // inside "CD", the collision at "F".
    let v = report(&rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind]));
    let numbered: Vec<(Option<u64>, Option<&str>)> = v["gaps"].as_array().expect("gaps").iter().map(|g| (g["id"].as_u64(), g["kind"].as_str())).collect();
    assert_eq!(numbered, vec![(Some(1), Some("moves")), (Some(2), Some("order")), (Some(3), Some("collision"))], "{}", v["gaps"]);
    // The list: the daughter's order chosen at gap 1 and gap 2 omitted,
    // published in the one ispan.
    let as_of = v["as_of"].to_string();
    let chosen = ["--doc", d_s.as_str(), "--alternative", &daughter_s, "--kind", &kind, "--as-of", &as_of, "--resolve", "1=order:1", "--resolve", "2=omit", "--publish"];
    let r = rig.merge(&chosen);
    assert_eq!((r.code, r.out.as_str()), (3, ""), "gap 3 is open: {r:?}");
    assert!(r.err.contains("\ngap 3: ") && !r.err.contains("\ngap 1: ") && !r.err.contains("\ngap 2: "), "gap 3 alone is told: {}", r.err);
    let r = rig.merge(&[chosen.as_slice(), &["--resolve", "3=both"]].concat());
    let v = report(&r);
    let gap = &v["gaps"][1];
    assert_eq!((gap["id"].as_u64(), gap["kind"].as_str(), gap["placed"].clone(), gap["resolved_by"].as_str()), (Some(2), Some("order"), json!("omitted"), Some("agent")), "{}", v["gaps"]);
    assert_eq!(v["ignored"], json!([]));
    assert!(!r.err.contains("not applied"), "{}", r.err);
    let abecd = vec![(format!("{d}.0.1.1"), "2".into()), (format!("{d}.0.1.5"), "1".into()), (format!("{d}.0.1.3"), "2".into())];
    assert_eq!(ispans_of(&v), abecd, "ABECD: the daughter's order, neither word");
    let member = addr(v["landed"]["member"].as_str().expect("the member"));
    assert_eq!(rig.image(&token, &member, 5), abecd, "the member holds ABECD");
    session.close().expect("close");
}

/// Each kind of gap stops a publication, and a line that the command prints publishes it.
///
/// Two versions of a list meet in each way that a report tells apart. `--publish` ends
/// with 3, nothing on stdout and nothing published, no version marked superseded, and so
/// it does with a choice that names no gap. The line printed for the alternative's words
/// everywhere is then typed as it stands, in a folder of its own with nothing of this
/// run's about it: it publishes the merge, the page has each place as the choice was
/// shown, and the record says that the agent chose (CHANGE-SETS-1070, CLIENT-2470).
#[test]
fn each_kind_of_gap_is_published_by_a_line_that_the_command_prints_and_by_nothing_less() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let elsewhere = tempfile::tempdir().unwrap();
    // The list "abcdef" by lines, each a letter and a break: line n stands at 2n - 1.
    let list = "a\nb\nc\nd\ne\nf\n";
    let line = |n: usize| Staged::Own { from: 2 * n as u64 - 1, text: &list[2 * n - 2..2 * n] };
    let new = |text: &'static str| Staged::Fresh { text };
    let kinds: Vec<(&str, Vec<Staged>, Vec<Staged>)> = vec![
        ("order", vec![line(1), line(2), line(3), new("M\n"), line(4), line(5), line(6)], vec![line(1), line(2), line(3), new("B\n"), line(4), line(5), line(6)]),
        ("collision", vec![line(1), new("red\n"), line(3), line(4), line(5), line(6)], vec![line(1), new("blue\n"), line(3), line(4), line(5), line(6)]),
        ("corner", vec![line(1), line(4), line(5), line(6)], vec![line(1), line(2), new("N\n"), line(3), line(4), line(5), line(6)]),
        ("cut", vec![line(1), line(3), line(2), line(4), line(5), line(6)], vec![line(1), line(2), new("N\n"), line(3), line(4), line(5), line(6)]),
        ("line", vec![line(1), line(2), new("M\n"), line(3), line(4), line(5), line(6)], vec![line(1), Staged::Own { from: 3, text: "b" }, new(", two"), Staged::Own { from: 4, text: "\n" }, line(3), line(4), line(5), line(6)]),
        ("moves", vec![line(3), line(4), line(1), line(2), line(5), line(6)], vec![line(1), line(4), line(5), line(6), line(2), line(3)]),
    ];
    for (what, head, side) in &kinds {
        let d = rig.document(&session);
        let base = rig.shot(&session, &d, None, &[Staged::Fresh { text: list }]);
        let headed = rig.shot(&session, &d, Some((&base, 12)), head);
        let alternative = rig.shot(&session, &d, Some((&base, 12)), side).to_string();
        let d_s = d.to_string();
        let merge = ["--doc", d_s.as_str(), "--alternative", &alternative, "--kind", &kind];
        let publishes = rig.publishes_under(&token, &d);
        let report = report(&rig.merge(&merge));
        let as_of = report["as_of"].to_string();
        let none = ["--as-of", as_of.as_str(), "--resolve", "9=both"];
        let mut stopped = None;
        for given in [&[][..], &none[..]] {
            let r = rig.merge(&[&merge[..], given, &["--publish"]].concat());
            assert_eq!((r.code, r.out.as_str()), (3, ""), "{what}: {r:?}");
            assert!(r.err.contains("nothing was published"), "{what}: {}", r.err);
            assert_eq!(rig.publishes_under(&token, &d), publishes, "{what}: nothing went out");
            assert_eq!(rig.read(&token, &frames::in_claims(&alternative))["claims"], json!([]), "{what}: nothing is superseded");
            stopped = stopped.or(Some(r.err));
        }
        assert_eq!(report["unsettled"]["gaps"][0]["kind"].as_str(), Some(*what), "{report}");
        // Landed in a draft first, that draft is published no sooner, by a line of its own
        // or as the side of the next merge.
        let landed = self::report(&rig.merge(&[&merge[..], &["--new"]].concat()));
        let draft = landed["landed"]["draft"].as_str().unwrap();
        let r = rig.merge(&["--doc", &d_s, "--draft", draft, "--kind", &kind, "--publish"]);
        assert_eq!((r.code, r.out.as_str()), (3, ""), "{what}: {r:?}");
        assert!(r.err.contains("a side of this merge was itself made by a merge") && r.err.contains("\ngap 1: "), "{what}: {}", r.err);
        assert_eq!(rig.publishes_under(&token, &d), publishes, "{what}: nothing went out");
        // Nor is a draft that quotes the merged text, which no line can settle there: where
        // to write is said, by the run that composes it as by the one that would publish.
        let quoting = rig.stage(&headed).to_string();
        let whole = |doc: &str| rig.read(&token, &frames::retrieve_v(doc, 1, 99))["items"].as_array().unwrap().iter().map(|item| item["content"].as_str().unwrap().len() as u64).sum::<u64>();
        let now = || rig.board.health().unwrap().log_position();
        Rig::acked(rig.board.op(Some(&rig.bare), &frames::delete(&quoting, 1, whole(&quoting), now(), None)));
        Rig::acked(rig.board.op(Some(&rig.bare), &frames::copy(&quoting, 1, &[(draft, 1, whole(draft))], now(), None)));
        for publish in [&[][..], &["--publish"][..]] {
            let r = rig.merge(&[&["--doc", &d_s, "--draft", &quoting, "--kind", &kind], publish].concat());
            assert_eq!(r.code, if publish.is_empty() { 0 } else { 3 }, "{what}: {r:?}");
            assert!(r.err.contains(&format!("to settle it, write in {quoting}")), "{what}: {}", r.err);
            if publish.is_empty() {
                let brought = &self::report(&r)["brought"][0];
                assert_eq!((brought["landed_in"].as_str(), brought["gaps"][0]["kind"].as_str()), (Some(draft), Some(*what)), "{brought}");
            }
        }
        assert_eq!(rig.publishes_under(&token, &d), publishes, "{what}: nothing went out");
        let told = stopped.unwrap();
        // The head's words everywhere are the page as it is: no line is printed for them.
        assert!(told.contains("  side 0's everywhere: that is the page as it is"), "{what}: {told}");
        let printed = told.lines().skip_while(|l| !l.contains("side 1's everywhere:")).nth(1).unwrap_or_else(|| panic!("{what}: {told}")).trim();
        let words: Vec<&str> = printed.split_whitespace().collect();
        assert_eq!(words[..2], ["skep", "merge"], "{printed}");
        // A choice of one side's order can bring changes together that did not meet: the
        // lines printed then are typed in turn.
        let agreed = |line: &[&str]| {
            let line = with_its_yes(line, |bare| skep_in(elsewhere.path(), bare, &[], None));
            skep_in(elsewhere.path(), &line.iter().map(String::as_str).collect::<Vec<_>>(), &[], None)
        };
        let mut r = agreed(&words[1..]);
        while r.code == 3 {
            let next = r.err.lines().skip_while(|l| !l.contains("side 1's everywhere:")).nth(1).unwrap_or_else(|| panic!("{what}: {}", r.err)).trim().to_string();
            assert_ne!(next, printed, "{what}: no circle");
            r = agreed(&next.split_whitespace().skip(1).collect::<Vec<_>>());
        }
        let landed = self::report(&r);
        let member = landed["landed"]["member"].as_str().unwrap_or_else(|| panic!("{what}: {landed}")).to_string();
        let page: String = rig.read(&token, &frames::retrieve_v(&member, 1, 99))["items"].as_array().unwrap().iter().map(|item| item["content"].as_str().unwrap()).collect();
        for gap in report["unsettled"]["gaps"].as_array().unwrap() {
            // Where a side's words are all that the merge has there, taking them is what it
            // reads already, and no answer of their own is offered.
            let reads = &gap["sides"][1]["reads"]["text"];
            assert!(gap["choices"].as_array().unwrap().iter().any(|choice| choice["reads"]["text"] == *reads), "{what}: {gap}");
            assert!(page.contains(reads.as_str().unwrap()), "{what}: {page:?} has {reads}");
        }
        assert!(landed["record"]["gaps"].as_array().unwrap().iter().all(|gap| gap["resolved_by"] == "agent" || gap["resolved_by"] == "rule"), "{what}: {landed}");
    }
    session.close().expect("close");
}

/// Both sides added the same line. A merge has it once by the rules, and with `--no-dedup`
/// twice, which is a gap. A draft in which the first stands and that quotes the second is
/// asked for that one: what the rules settled in one merge settles nothing of another.
#[test]
fn a_line_that_the_rules_took_once_is_asked_where_another_merge_has_it_twice() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let d = rig.document(&session);
    let base = rig.shot(&session, &d, None, &[Staged::Fresh { text: "a\nb\n" }]);
    let added = [Staged::Own { from: 1, text: "a\n" }, Staged::Fresh { text: "new\n" }, Staged::Own { from: 3, text: "b\n" }];
    let headed = rig.shot(&session, &d, Some((&base, 4)), &added);
    let alternative = rig.shot(&session, &d, Some((&base, 4)), &added).to_string();
    let d_s = d.to_string();
    let merge = ["--doc", d_s.as_str(), "--alternative", &alternative, "--kind", &kind];
    let twice = report(&rig.merge(&[&merge[..], &["--no-dedup", "--new"]].concat()));
    assert_eq!(twice["unsettled"]["gaps"][0]["now"]["text"], "new\nnew\n", "{twice}");
    let into = rig.stage(&headed).to_string();
    let once = report(&rig.merge(&[&merge[..], &["--into", &into]].concat()));
    assert!(once.get("unsettled").is_none_or(serde_json::Value::is_null), "{once}");
    let publishes = rig.publishes_under(&token, &d);
    let now = rig.board.health().unwrap().log_position();
    Rig::acked(rig.board.op(Some(&rig.bare), &frames::copy(&into, 9, &[(twice["landed"]["draft"].as_str().unwrap(), 3, 8)], now, None)));
    let r = rig.merge(&["--doc", &d_s, "--draft", &into, "--kind", &kind, "--publish"]);
    assert_eq!((r.code, r.out.as_str()), (3, ""), "{r:?}");
    assert!(r.err.contains(&format!("to settle it, write in {into}")), "{}", r.err);
    // So is one in which the merge stood twice over, was then landed with the line once, and
    // that was put back to how it stood.
    let into = rig.stage(&headed);
    let into_s = into.to_string();
    report(&rig.merge(&[&merge[..], &["--no-dedup", "--into", &into_s]].concat()));
    let stood: Vec<Value> = rig.image(&token, &into, 12).iter().map(|(i, w)| frames::shot_ispan(&d_s, i, w.parse().unwrap())).collect();
    report(&rig.merge(&[&merge[..], &["--into", &into_s]].concat()));
    let now = rig.board.health().unwrap().log_position();
    Rig::acked(rig.board.op(Some(&rig.bare), &frames::set_arrangement(&into_s, &[frames::placed(1, 8, &stood)], now, None, None, None, None)));
    let r = rig.merge(&["--doc", &d_s, "--draft", &into_s, "--kind", &kind, "--publish"]);
    assert_eq!((r.code, r.out.as_str()), (3, ""), "{r:?}");
    assert_eq!(rig.publishes_under(&token, &d), publishes, "nothing went out");
    session.close().expect("close");
}

/// What was settled in a draft stays settled when the merge is landed there again.
///
/// The page is "a" to "d" by lines. The head and the draft `S` each change "a" and each
/// put a line in after "b". Landed in `L` with `--new`, gap 1 is answered there with `S`'s
/// words. `S` is then written on: `--into L`, and `--new` as well, take in what `S` gained
/// and ask gap 2 alone, gap 1 as it was answered. A choice that moves the words of a gap
/// (`after:`) lands in a draft alone, and the version published from it has the words
/// where they were put, its record too (CHANGE-SETS-1137, CLIENT-2588).
#[test]
fn what_was_settled_in_a_draft_stays_so_when_a_side_moves_on_or_words_are_moved_by_hand() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let text = |doc: &str| -> String { rig.read(&token, &frames::retrieve_v(doc, 1, 99))["items"].as_array().unwrap().iter().map(|item| item["content"].as_str().unwrap_or("")).collect() };
    let write = |doc: &str, at: u64, removed: u64, words: &str| {
        let now = || rig.board.health().unwrap().log_position();
        if removed > 0 {
            Rig::acked(rig.board.op(Some(&rig.bare), &frames::delete(doc, at, removed, now(), None)));
        }
        Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": at.to_string()}, "values": [words], "as_of": now()})));
    };
    for new in [false, true] {
        let d = rig.document(&session);
        let base = rig.shot(&session, &d, None, &[Staged::Fresh { text: "a\nb\nc\nd\n" }]);
        let red = rig.shot(&session, &d, Some((&base, 8)), &[Staged::Fresh { text: "red" }, Staged::Own { from: 2, text: "\nb\nc\nd\n" }]);
        rig.shot(&session, &d, Some((&red, 10)), &[Staged::Own { from: 9, text: "red" }, Staged::Own { from: 2, text: "\nb\n" }, Staged::Fresh { text: "M\n" }, Staged::Own { from: 5, text: "c\nd\n" }]);
        let s = rig.stage(&base).to_string();
        write(&s, 5, 0, "B\n");
        write(&s, 1, 1, "blue");
        let d_s = d.to_string();
        let merge = ["--doc", d_s.as_str(), "--draft", &s, "--kind", &kind];
        let first = report(&rig.merge(&[&merge[..], &["--new"]].concat()));
        let l = first["landed"]["draft"].as_str().unwrap().to_string();
        let as_of = first["unsettled"]["as_of"].to_string();
        let answered = report(&rig.merge(&[&merge[..], &["--into", &l, "--as-of", &as_of, "--resolve", "1=keep:1"]].concat()));
        assert_eq!(answered["unsettled"]["gaps"].as_array().map(Vec::len), Some(1), "{answered}");
        assert_eq!(text(&l), "blue\nb\nM\nB\nc\nd\n");
        // `S` moves on: a word at its end.
        write(&s, text(&s).len() as u64, 0, ", now");
        let into: &[&str] = if new { &["--new"] } else { &["--into", &l] };
        let again = report(&rig.merge(&[&merge[..], into].concat()));
        assert_eq!((again["landed"]["draft"].as_str(), text(&l).as_str()), (Some(l.as_str()), "blue\nb\nM\nB\nc\nd, now\n"), "{again}");
        assert_eq!((&again["gaps"][0]["placed"], &again["gaps"][0]["resolved_by"]), (&json!([1]), &json!("agent")), "{again}");
        let open = again["unsettled"]["gaps"].as_array().unwrap();
        assert!(open.len() == 1 && open[0]["gap"] == "2", "{again}");
    }

    // The head puts a line in after "a" and one after "b", the alternative one after "b":
    // both lines of that gap are put behind "a".
    let d = rig.document(&session);
    let base = rig.shot(&session, &d, None, &[Staged::Fresh { text: "a\nb\nc\n" }]);
    let one = rig.shot(&session, &d, Some((&base, 6)), &[Staged::Own { from: 1, text: "a\n" }, Staged::Fresh { text: "N\n" }, Staged::Own { from: 3, text: "b\nc\n" }]);
    rig.shot(&session, &d, Some((&one, 8)), &[Staged::Own { from: 1, text: "a\n" }, Staged::Own { from: 7, text: "N\n" }, Staged::Own { from: 3, text: "b\n" }, Staged::Fresh { text: "M\n" }, Staged::Own { from: 5, text: "c\n" }]);
    let alternative = rig.shot(&session, &d, Some((&base, 6)), &[Staged::Own { from: 1, text: "a\nb\n" }, Staged::Fresh { text: "B\n" }, Staged::Own { from: 5, text: "c\n" }]).to_string();
    let d_s = d.to_string();
    let merge = ["--doc", d_s.as_str(), "--alternative", &alternative, "--kind", &kind];
    let as_of = report(&rig.merge(&merge))["as_of"].to_string();
    let behind_a = format!("1=after:{d}.0.1.2");
    let moved = ["--as-of", as_of.as_str(), "--resolve", &behind_a];
    let r = rig.merge(&[&merge[..], &moved, &["--publish"]].concat());
    assert_eq!((r.code, r.out.as_str()), (3, ""), "a place that no report has shown: {r:?}");
    let l = report(&rig.merge(&[&merge[..], &moved, &["--new"]].concat()))["landed"]["draft"].as_str().unwrap().to_string();
    assert_eq!(text(&l), "a\nN\nM\nB\nb\nc\n");
    let landed = report(&rig.merge(&["--doc", &d_s, "--draft", &l, "--kind", &kind, "--publish"]));
    assert_eq!(text(landed["landed"]["member"].as_str().unwrap()), "a\nN\nM\nB\nb\nc\n");
    session.close().expect("close");
}

/// A MOVED HEAD IS REFUSED, NEVER RETRIED (decision 17; the merge bridge
/// lane, skep #806): the head moves between the composition and
/// `--publish`; the shot, claiming the daughter superseded, is refused whole
/// by the board — exit 1 under `supersede_refused`, the words saying the
/// head moved, that nothing was published and to run again against the new
/// head — nothing on stdout, no publish in the feed, no claim at the
/// daughter; and the re-run with `--retries 1` lands on the new head with
/// the count in its record and its claim marking the daughter. Where the
/// `--publish` named a `--resolve`, the refusal sends the merger to the new
/// head's report with no `--publish` and no `--resolve`, never to the same
/// line again (the mutant that says the same line again fails it). A choice
/// read from a report made before the head moved is taken for no gap: exit 3,
/// and the newer head's report is named (CHANGE-SETS-1136).
#[test]
fn a_moved_head_is_refused_with_the_head_to_run_again_on_and_never_retried() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, _base, head, daughter) = rig.race(&session);
    let (d_s, daughter_s, head_s) = (d.to_string(), daughter.to_string(), head.to_string());
    // Composed and printed against the head as it stands.
    let v = report(&rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind]));
    assert_eq!(v["head"].as_str(), Some(head_s.as_str()));
    assert!(v["landed"].is_null());
    // THE HEAD MOVES: a third shot off it, "new " before "big " — "the new
    // big cat sat", the fresh word at `D·16`.
    let third = rig.shot(&session, &d, Some((&head, 15)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "new " }, Staged::Own { from: 12, text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
    assert_eq!(third.to_string(), format!("{d}.3"));
    assert_eq!(rig.image(&token, &third, 19), vec![(format!("{d}.0.1.1"), "4".into()), (format!("{d}.0.1.16"), "4".into()), (format!("{d}.0.1.12"), "4".into()), (format!("{d}.0.1.5"), "7".into())]);
    let publishes = rig.publishes_under(&token, &d);
    let before = rig.board.health().unwrap().log_position();
    // --PUBLISH against the head the merge was composed from: refused whole.
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind, "--head", &head_s, "--publish"]);
    assert_eq!(r.code, 3, "seen ahead of the statement, and the board was asked for nothing: {r:?}");
    assert!(r.out.is_empty(), "no statement and no digest: {}", r.out);
    assert!(r.err.contains(&format!("nothing was published: {d}.3 was published first, and a merge is published right behind the version that it was composed on, {head_s}, or not at all")), "{}", r.err);
    let on = r.err.lines().map(str::trim).find(|line| line.starts_with("skep merge ")).unwrap_or_else(|| panic!("{}", r.err));
    assert!(on.contains(&format!("--head {d}.3 ")) && on.contains("--retries 1 --publish") && !on.contains("--yes"), "the line that composes on that one: {on}");
    assert_eq!(rig.publishes_under(&token, &d), publishes, "no publish from the command");
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing committed");
    assert_eq!(rig.read(&token, &frames::in_claims(&daughter_s))["claims"], json!([]), "no claim at the daughter");
    assert_eq!(rig.read(&token, &frames::find_links_ftt(&kind, &daughter_s))["addrs"], json!([]), "no record");
    // THE RE-RUN, as the talk asks: against the new head with --retries 1,
    // the count kept in the record, the claim marking the daughter.
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind, "--retries", "1", "--publish"]);
    let v = report(&r);
    assert_eq!(v["head"].as_str(), Some(format!("{d}.3").as_str()), "the new head");
    assert_eq!(v["landed"]["member"].as_str(), Some(format!("{d}.4").as_str()));
    assert_eq!(v["landed"]["retries"], json!(1));
    assert_eq!(v["record"]["retries"], json!(1), "the contention number, kept in the record");
    assert_eq!(v["landed"]["claims"].as_array().map(Vec::len), Some(1), "{}", v["landed"]);
    assert_eq!(rig.read(&token, &frames::in_claims(&daughter_s))["claims"][0]["new"].as_str(), Some(format!("{d}.4").as_str()), "the daughter superseded by the merge");
    assert_eq!(ispans_of(&v), vec![(format!("{d}.0.1.1"), "4".into()), (format!("{d}.0.1.16"), "4".into()), (format!("{d}.0.1.12"), "4".into()), (format!("{d}.0.1.5"), "3".into())], "the new big cat");
    assert_eq!(v["gaps"], json!([]), "the head's two words between surviving anchors that stand together: no gap");
    assert_eq!(rig.image(&token, &addr(&format!("{d}.4")), 15), ispans_of(&v));
    assert_eq!(rig.publishes_under(&token, &d), publishes + 1);

    // A MOVED HEAD UNDER A RESOLVED MERGE (§1.4 step 7): the head "big " and
    // the daughter "fat " at one spot, gap 1 resolved and published on the
    // head its report numbered; the head moved, so the refusal sends the
    // merger to the new head's report, never to the same line again, whose
    // numbers can name other gaps there.
    let d2 = rig.document(&session);
    let base2 = rig.shot(&session, &d2, None, &[Staged::Fresh { text: "the cat sat" }]);
    let head2 = rig.shot(&session, &d2, Some((&base2, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
    let daughter2 = rig.shot(&session, &d2, Some((&base2, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "fat " }, Staged::Own { from: 5, text: "cat sat" }]);
    let on_head2 = ["--doc", &d2.to_string(), "--alternative", &daughter2.to_string(), "--kind", &kind, "--head", &head2.to_string()].map(str::to_string);
    let line = |rest: &[&str]| rig.merge(&[on_head2.iter().map(String::as_str).collect::<Vec<_>>().as_slice(), rest].concat());
    let before_it_moved = report(&line(&[]))["as_of"].to_string();
    let third2 = rig.shot(
        &session,
        &d2,
        Some((&head2, 15)),
        &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "new " }, Staged::Own { from: 12, text: "big " }, Staged::Own { from: 5, text: "cat sat" }],
    );
    assert_eq!(third2.to_string(), format!("{d2}.3"), "the head moved");
    let publishes = rig.publishes_under(&token, &d2);
    let r = line(&["--as-of", &before_it_moved, "--resolve", "1=order:1,0", "--publish"]);
    assert_eq!((r.code, r.out.as_str()), (3, ""), "{r:?}");
    assert!(
        r.err.contains(&format!("the report at position {before_it_moved} was of another state")) && r.err.contains(&format!("the head is {third2} now: run this again with --head {third2}, or with no --head")),
        "the state it was read at, and the head's own report: {}",
        r.err
    );
    assert_eq!(rig.publishes_under(&token, &d2), publishes, "nothing published");
    let since = report(&line(&[]))["as_of"].to_string();
    let r = line(&["--as-of", &since, "--resolve", "1=order:1,0", "--publish"]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(r.err.contains(&format!("nothing was published: {third2} was published first")) && r.err.contains("read the gaps that it reports"), "{}", r.err);
    let on = r.err.lines().map(str::trim).find(|line| line.starts_with("skep merge ")).unwrap_or_else(|| panic!("{}", r.err));
    assert!(on.contains(&format!("--head {third2}")) && !on.contains("--resolve") && !on.contains("--publish"), "its numbers name other gaps there: {on}");
    assert_eq!(rig.publishes_under(&token, &d2), publishes, "nothing published");
    session.close().expect("close");
}

/// A merge of a draft that another version came before is published nowhere,
/// and names the merge to make next (CLIENT-2504; decision 17).
///
/// The draft `S` is staged from the base `D.1` with "fat " typed where the
/// head `D.2` added "big ": composed, one `order` gap, the talk naming the
/// draft as what stands where nothing lands. The head then moves (`D.3`),
/// and `--draft S --head D.2 --publish`, both words kept at the gap, publishes
/// nothing, exit 3: no daughter of `D.2` stands, and the talk gives the line
/// that composes `S` on `D.3`, with `--retries 1` and with no choice on it,
/// since a gap's number is of one report. Followed, that run composes and
/// publishes nothing; with its gaps settled it lands `D.4`, its record
/// keeping the retry (the mutant that names the alternative as what stands
/// at a draft side fails it).
#[test]
fn a_draft_side_that_another_version_came_before_names_the_merge_to_make_next() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, base, head, _daughter) = rig.race(&session);
    let s = rig.stage(&base);
    let as_of = rig.board.health().unwrap().log_position();
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": s.to_string(), "at": {"subspace": "1", "ordinal": "5"}, "values": ["fat "], "as_of": as_of})));
    let (d_s, s_s, head_s) = (d.to_string(), s.to_string(), head.to_string());

    // COMPOSED: "big " and "fat " at one spot, the draft what stands.
    let r = rig.merge(&["--doc", &d_s, "--draft", &s_s, "--kind", &kind]);
    let v = report(&r);
    let kinds: Vec<Value> = v["gaps"].as_array().expect("gaps").iter().map(|g| g["kind"].clone()).collect();
    assert_eq!(kinds, vec![json!("order")], "{}", v["gaps"]);
    assert!(r.err.contains(&format!("settle none, and the draft {s} stands")), "{}", r.err);
    assert!(!r.err.contains("the alternative stands"), "{}", r.err);

    // THE HEAD MOVES, then --PUBLISH on the head it was composed on:
    // nothing stands behind that head any more.
    let third = rig.shot(
        &session,
        &d,
        Some((&head, 15)),
        &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "new " }, Staged::Own { from: 12, text: "big " }, Staged::Own { from: 5, text: "cat sat" }],
    );
    assert_eq!(third.to_string(), format!("{d}.3"));
    let on_the_head = ["--doc", d_s.as_str(), "--draft", &s_s, "--head", &head_s, "--kind", &kind];
    let as_of = report(&rig.merge(&on_the_head))["as_of"].to_string();
    let publishes = rig.publishes_under(&token, &d);
    let r = rig.merge(&[on_the_head.as_slice(), &["--as-of", &as_of, "--resolve", "1=both", "--publish"]].concat());
    assert!(r.code == 3 && r.out.is_empty(), "{r:?}");
    assert!(r.err.contains(&format!("nothing was published: {third} was published first")), "{}", r.err);
    assert_eq!(rig.publishes_under(&token, &d), publishes, "no daughter of {head}");
    let next = r.err.lines().map(str::trim).find(|line| line.starts_with("skep merge ")).unwrap_or_else(|| panic!("{}", r.err)).to_string();
    assert!(next.contains(&format!("--draft {s} --head {third} --retries 1")) && !next.contains("--resolve") && !next.contains("--publish"), "{next}");

    // FOLLOWED: composed on the new head, its gaps read, and then published.
    let words: Vec<&str> = next.split_whitespace().skip(1).collect();
    let v = report(&skep(&words, &[], None));
    assert_eq!((v["head"].as_str(), &v["landed"]), (Some(third.to_string().as_str()), &Value::Null), "{v}");
    let as_of = v["as_of"].to_string();
    let choices: Vec<String> = (1..=v["gaps"].as_array().expect("gaps").len()).flat_map(|gap| ["--resolve".to_string(), format!("{gap}=both")]).collect();
    let choices: Vec<&str> = choices.iter().map(String::as_str).collect();
    let v = report(&skep_agreed(&[&words[..], &["--as-of", &as_of, "--publish"], &choices].concat()));
    assert_eq!(v["landed"]["member"].as_str(), Some(format!("{d}.4").as_str()), "{}", v["landed"]);
    assert_eq!(v["record"]["retries"], json!(1), "the retry kept in the record");
    session.close().expect("close");
}

/// A landing stopped with its record unwritten names this command's own way
/// on, and the run that takes it on finds the landing and says so (SP-10).
///
/// Every class-scan permit held, the journal's find — the one class scan a
/// landing sends — is refused busy past its reissues, so the landing's
/// write stands with its record unwritten, exit 3. `--into S`: the talk
/// names `--into S`, S marked, no record linked to it; let go, `--into S`
/// again lands the merged list there and writes its record. `--publish`:
/// the talk names `--head` the head it composed on; run again with no
/// `--head`, told that there is nothing to do naming that head, never a `resume`; with
/// it, the version found and its record written, nothing published, the
/// talk saying the version already holds the merge (the mutants that drop
/// either talk line, word `head_holds` in the library's `resume`, or say a
/// version found as published fail it).
#[test]
fn a_stopped_landing_names_this_commands_way_on_and_the_ispan_that_takes_it_on_says_what_it_found() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind_s = rig.draft().to_string();
    let (d, base, head, daughter) = rig.race(&session);
    let s = rig.stage(&base);
    let (d_s, s_s, daughter_s, head_s) = (d.to_string(), s.to_string(), daughter.to_string(), head.to_string());
    let into = ["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--into", &s_s];
    let hold = || {
        let permits: Vec<_> = std::iter::from_fn(|| rig._daemon.as_ref().expect("its own").daemon().try_hold_scan_permit()).collect();
        assert!(!permits.is_empty(), "the premise: the board's class-scan permits held");
        permits
    };

    // --INTO S, its record step stopped: the merge stands in S, unrecorded.
    let permits = hold();
    let r = rig.merge(&into);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(
        r.err.contains(&format!("the merge stands in {s} with its record unwritten: run this again with --into {s}, which lands the merged list there again and writes its record")),
        "the way on in this command's flags: {}",
        r.err
    );
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&s_s])));
    assert_eq!((meta["merge"]["sides"].clone(), meta["merge"]["head"].as_str()), (json!([daughter_s]), Some(head_s.as_str())), "the landing's write stands, S marked: {meta}");
    assert_eq!(rig.read(&token, &frames::find_links_ftt(&kind_s, &s_s))["addrs"], json!([]), "no record linked to S");
    drop(permits);
    let v = report(&rig.merge(&into));
    assert_eq!(v["landed"]["draft"].as_str(), Some(s_s.as_str()), "{}", v["landed"]);
    let link = v["landed"]["record"].as_str().expect("the record, written now").to_string();
    assert_eq!(rig.read(&token, &frames::find_links_ftt(&kind_s, &s_s))["addrs"], json!([link]), "the record linked to S");

    // --PUBLISH, its record step stopped: the version stands, unrecorded.
    let permits = hold();
    let publishes = rig.publishes_under(&token, &d);
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--publish"]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("where this merge was published before the stop, run this again with --head {head}")), "{}", r.err);
    assert_eq!(rig.publishes_under(&token, &d), publishes + 1, "the shot stands");
    drop(permits);
    // No --head: the feed's head is the version. It is found by the daughter that went
    // into it, and its record written.
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--publish"]);
    let v = report(&r);
    assert_eq!((v["outcome"].as_str(), v["landed"]["member"].as_str()), (Some("unchanged"), Some(format!("{d}.3").as_str())), "{r:?}");
    assert!(r.err.contains(&format!("version 3 of {d} already holds this merge")) && !r.err.contains("resume"), "{}", r.err);
    assert!(v["landed"]["record"].is_string(), "the record, written now: {v}");
    // --head named: the version found, by that record.
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--head", &head_s, "--publish"]);
    let v = report(&r);
    assert_eq!(v["landed"]["member"].as_str(), Some(format!("{d}.3").as_str()), "{}", v["landed"]);
    let member_record = v["landed"]["record"].as_str().expect("the record").to_string();
    assert!(
        rig.read(&token, &frames::find_links_ftt(&kind_s, &daughter_s))["addrs"].as_array().is_some_and(|links| links.iter().any(|l| l.as_str() == Some(member_record.as_str()))),
        "the record found from the daughter"
    );
    assert_eq!(rig.publishes_under(&token, &d), publishes + 1, "nothing published twice");
    assert!(r.err.contains(&format!("version 3 of {d} already holds this merge")) && r.err.contains("nothing was published now"), "found, said as found: {}", r.err);
    assert!(!r.err.contains("published version"), "never said as published now: {}", r.err);
    session.close().expect("close");
}

/// A fresh landing stopped before its record is named by the next `--new`,
/// and `--into` that draft lands it with its record (PUB-8.32; SP-10).
///
/// Every class-scan permit held, `--new` stages a fresh draft F from the
/// head and lands the merge there, the journal's find refused busy past its
/// reissues: exit 3, the talk naming `--new` and `landing_begun`, the face
/// naming F, F marked and no record linked to it. Let go, `--new` again
/// stages nothing, refused `landing_begun` naming F and `--into F`, exit 1,
/// never a `resume`; `--into F` then lands the merged list there again and
/// writes its record; and `--new` once more finds that landing and says so
/// (the mutants that drop the `--new` talk line, or word `landing_begun` in
/// the library's `resume`, fail it).
#[test]
fn a_fresh_landing_stopped_before_its_record_is_named_by_new_and_landed_again_by_into() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind_s = rig.draft().to_string();
    let (d, _base, head, daughter) = rig.race(&session);
    let (d_s, daughter_s, head_s) = (d.to_string(), daughter.to_string(), head.to_string());
    let new = ["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--new"];
    let position = || rig.board.health().unwrap().log_position();

    // --NEW, its record step stopped: the merge stands in a fresh draft F.
    let permits: Vec<_> = std::iter::from_fn(|| rig._daemon.as_ref().expect("its own").daemon().try_hold_scan_permit()).collect();
    assert!(!permits.is_empty(), "the premise: the board's class-scan permits held");
    let r = rig.merge(&new);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(
        r.err.contains(
            "the merge stands in a fresh draft of yours with its record unwritten: run this again with --new, which names that draft (landing_begun), then with --into that draft in place of --new"
        ),
        "the way on in this command's flags: {}",
        r.err
    );
    let f_s = r.err.split("the merge stands at ").nth(1).and_then(|rest| rest.split(',').next()).expect("the face names the fresh draft").to_string();
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&f_s])));
    assert_eq!((meta["merge"]["sides"].clone(), meta["merge"]["head"].as_str()), (json!([daughter_s]), Some(head_s.as_str())), "the landing's write stands, F marked: {meta}");
    assert_eq!(rig.read(&token, &frames::find_links_ftt(&kind_s, &f_s))["addrs"], json!([]), "no record linked to F");
    drop(permits);

    // --NEW AGAIN: the landing begun named, nothing staged or written.
    let before = position();
    let r = rig.merge(&new);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(r.err.contains(&format!("refused: landing_begun:this merge already landed in {f_s} at position")), "{}", r.err);
    assert!(
        r.err.contains(&format!("run this again with --into {f_s} in place of --new, which lands the merged list there again and writes its record, replacing any edit made in {f_s} since")),
        "{}",
        r.err
    );
    assert!(!r.err.contains("resume") && !r.err.contains("discard"), "no act this command lacks: {}", r.err);
    assert_eq!(position(), before, "nothing staged, nothing written");

    // --INTO F: the merged list landed there again, its record written.
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--into", &f_s]);
    let v = report(&r);
    assert_eq!((v["landed"]["draft"].as_str(), v["landed"]["fresh"].clone()), (Some(f_s.as_str()), json!(false)), "{}", v["landed"]);
    let link = v["landed"]["record"].as_str().expect("the record, written now").to_string();
    assert_eq!(rig.read(&token, &frames::find_links_ftt(&kind_s, &f_s))["addrs"], json!([link]), "the record linked to F");
    let at = v["landed"]["position"].as_u64().expect("the write's position");

    // --NEW ONCE MORE: that landing found standing and said as found.
    let before = position();
    let r = rig.merge(&new);
    let v = report(&r);
    assert_eq!(v["landed"], json!({"draft": f_s, "position": at, "record": link, "head_moved": null, "fresh": false}), "found standing");
    assert!(r.err.contains(&format!("this merge already stands in the draft {f_s} — it landed at position {at}, before this run; nothing was staged or written now")), "{}", r.err);
    assert_eq!(position(), before, "nothing staged, nothing written");
    session.close().expect("close");
}

/// A VERSION WHOSE ROW LOST ITS RECORD IS STILL THE NEWEST: the board lost the
/// file of its change feed and made it again from its journal, where no row
/// names a document. A merge that names no head goes over the document's newest
/// version all the same, and says so.
#[test]
fn a_merge_goes_over_the_newest_version_once_the_board_lost_its_rows() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let kind = rig.draft().to_string();
    let d = rig.document(&session);
    let first = rig.shot(&session, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
    let draft = rig.stage(&first).to_string();
    let second = rig.shot(&session, &d, Some((&first, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
    session.close().expect("closed");
    let Rig { _daemon: daemon, store, .. } = rig;
    drop(daemon);
    std::fs::remove_file(dir.path().join("board/commits.log")).expect("the feed's file");
    let daemon = spawn(&dir.path().join("board"), true);
    let at = origin(daemon.port());
    let board = Board::new(Origin::parse(&at).unwrap(), PlainHttp::new());
    let d_s = d.to_string();
    // The feed is made again behind the listener: two minutes at the most.
    let rows = (0..2400).find_map(|_| match board.changes(None, &ChangesQuery { under: Some(&d_s), ..ChangesQuery::default() }) {
        Ok(ChangesAnswer::Page(page)) => Some(page.changes),
        _ => {
            std::thread::sleep(std::time::Duration::from_millis(50));
            None
        }
    });
    let rows = rows.expect("the feed is answered again");
    assert!(rows.iter().all(|row| row["docs"].is_null()), "the premise: no row names a document: {rows:?}");
    let run = skep(&["merge", "--board", &at, "--dir", s(&store), "--principal", "1", "--doc", &d_s, "--draft", &draft, "--kind", &kind], &[], None);
    assert_eq!(report(&run)["head"], second.to_string(), "{run:?}");
    assert!(run.err.contains(&format!("with {second}, the head of {d}")), "{}", run.err);
}

/// THE NEWEST VERSION, WHATEVER WROTE IT: the account's own `version` of its
/// document makes the trunk's next one, and its row is no publication's. A
/// merge that names no head goes over it and says so; a document that has no
/// version is refused, and nothing is written.
#[test]
fn a_merge_with_no_head_named_goes_over_a_version_that_no_publication_made() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let kind = rig.draft().to_string();
    let d = rig.document(&session);
    let first = rig.shot(&session, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
    let draft = rig.stage(&first);
    let mut frame = json!({"op": "version", "d_src": d.to_string()});
    frame["attest"] = rig.attest(&addr(ACCOUNT), &entry_body_empty(ContentFreeOp::Version));
    let made = Rig::acked(session.op(&frame));
    assert_eq!(acked_addr(&made), Some(format!("{d}.2").as_str()), "the premise: {made}");
    let (d_s, draft_s) = (d.to_string(), draft.to_string());
    let ChangesAnswer::Page(page) = rig.board.changes(None, &ChangesQuery { under: Some(&d_s), ..ChangesQuery::default() }).expect("the feed") else { panic!("a page") };
    let newest = page.changes.last().map(|row| (row["op"].clone(), row["docs"].clone()));
    assert_eq!(newest, Some((json!("version"), json!([format!("{d}.2")]))), "the premise: the row of the newest version");
    let run = rig.merge(&["--doc", &d_s, "--draft", &draft_s, "--kind", &kind]);
    assert_eq!(report(&run)["head"], format!("{d}.2"), "{run:?}");
    assert!(run.err.contains(&format!("with {d}.2, the head of {d}")), "{}", run.err);

    let bare = rig.document(&session).to_string();
    let before = rig.board.health().unwrap().log_position();
    let run = rig.merge(&["--doc", &bare, "--draft", &draft_s, "--kind", &kind]);
    assert_eq!((run.code, run.out.as_str()), (3, ""), "{run:?}");
    assert!(run.err.contains(&format!("{bare} has no version to merge into")), "{}", run.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");
    session.close().expect("closed");
}

/// `--fork` IS ADMITTED (the fork-source design record's arm A; the merge
/// record's case (j)): the forker's account, delegated under the claimant's,
/// forks the base version `D.1` privately and removes " sat"; the command
/// reads the fork's served source off the board, composes "the big cat" over
/// the base `D.1` — never named — with the fork's role `fork`, and
/// `--publish` lands the trunk's next member with its record found from the
/// fork. A fork of the BARE document, taken before its first version,
/// composes once a version stands over the document as it stood before it,
/// the report's `base` the document itself, the talk naming it, nothing
/// written (skep #1113).
#[test]
fn a_fork_of_a_published_version_is_merged_from_its_served_source() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let d = rig.document(&session);
    let base = rig.shot(&session, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
    let head = rig.shot(&session, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
    let forker = rig.forker();
    let fork = rig.fork(&forker, &base);
    let forked_at = rig.board.health().unwrap().log_position();
    let deleted = Rig::acked(rig.board.op(Some(&forker), &frames::delete(&fork.to_string(), 8, 4, forked_at, None)));
    let deleted_at = acked_at(&deleted).expect("the delete's position");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&fork.to_string()])));
    assert_eq!(meta["source"].as_str(), Some(base.to_string().as_str()), "the premise — the board serves the fork's source: {meta}");
    let (d_s, fork_s, head_s) = (d.to_string(), fork.to_string(), head.to_string());

    // COMPOSE AND PRINT: the base off the served source, never named.
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&["--doc", &d_s, "--fork", &fork_s, "--kind", &kind]);
    let v = report(&r);
    assert_eq!(v["head"].as_str(), Some(head_s.as_str()), "the newest version");
    assert_eq!(v["base"].as_str(), Some(base.to_string().as_str()), "the fork's served source");
    assert_eq!(ispans_of(&v), vec![(format!("{d}.0.1.1"), "4".into()), (format!("{d}.0.1.12"), "4".into()), (format!("{d}.0.1.5"), "3".into())], "the big cat");
    assert_eq!(v["sides"], json!([{"at": head_s, "role": "head"}, {"at": fork_s, "role": "fork", "arranged": deleted_at}]), "the fork with its state, the forker's delete");
    assert_eq!(v["gaps"], json!([]));
    assert!(v["landed"].is_null(), "{v}");
    assert_eq!(rig.board.health().unwrap().log_position(), before, "composing writes nothing");
    assert!(r.err.contains(&format!("merging the fork {fork} with {head}, the head of {d}")), "{}", r.err);
    assert!(r.err.contains(&format!("composed over the base {base}: 3 ispans from the head's 3 and the side's 1, 0 gaps")), "{}", r.err);

    // PUBLISHED: the trunk's next member holds M; the record is found FROM
    // the fork by the kind.
    let r = rig.merge(&["--doc", &d_s, "--fork", &fork_s, "--kind", &kind, "--publish"]);
    let v = report(&r);
    let member = v["landed"]["member"].as_str().expect("the member").to_string();
    assert_eq!(member, format!("{d}.3"), "the trunk's next member");
    assert_eq!(rig.image(&token, &addr(&member), 11), ispans_of(&v), "the member's image over its placed positions is M");
    let link = v["landed"]["record"].as_str().expect("the record's link").to_string();
    assert_eq!(rig.read(&token, &frames::find_links_ftt(&kind, &fork_s))["addrs"], json!([link]), "the record is found FROM the fork");

    // THE SAME LINE AGAIN, as after a lost answer: no row says into which version a fork
    // went, and on that version the fork meets the line that its own merge changed. The
    // version is found all the same, with the yes and without, and once a further version
    // stands; and nothing is published.
    let same = ["--doc", &d_s, "--fork", &fork_s, "--kind", &kind, "--publish"];
    let bare = [&["merge", "--board", &rig.origin, "--dir", s(&rig.store)], &same[..]].concat();
    for further in [false, true] {
        if further {
            rig.shot(&session, &d, Some((&addr(&member), 11)), &[Staged::Fresh { text: "all new" }]);
        }
        let publishes = rig.publishes_under(&token, &d);
        for yes in [&[][..], &["--yes=ab"]] {
            let r = skep(&[&bare[..], yes].concat(), &[], None);
            let v = report(&r);
            assert_eq!((v["outcome"].as_str(), v["landed"]["member"].as_str(), v["landed"]["record"].as_str()), (Some("unchanged"), Some(member.as_str()), Some(link.as_str())), "{r:?}");
        }
        assert_eq!(rig.publishes_under(&token, &d), publishes, "nothing published twice");
    }
    assert!(r.err.contains(&format!("published {member} at position")), "{}", r.err);
    // Composed again, the fork unedited: the prior is that record, its key's
    // states naming the fork's.
    let v = report(&rig.merge(&["--doc", &d_s, "--fork", &fork_s, "--kind", &kind, "--head", &head_s]));
    assert_eq!((v["prior"]["link"].as_str(), v["prior"]["key"]["states"].clone()), (Some(link.as_str()), json!([{"at": fork_s, "arranged": deleted_at}])), "{v}");

    // A FORK OF THE BARE DOCUMENT — a second document, forked before its
    // first version — composes once the document has a head to merge with,
    // over the document as it stood before that version (skep #1113): the
    // base `d2` itself, empty, so M is the head's words; nothing written.
    let d2 = rig.document(&session);
    let bare_fork = rig.fork(&forker, &d2);
    let base2 = rig.shot(&session, &d2, None, &[Staged::Fresh { text: "the cat sat" }]);
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&["--doc", &d2.to_string(), "--fork", &bare_fork.to_string(), "--kind", &kind]);
    let v = report(&r);
    assert_eq!((v["base"].as_str(), v["head"].as_str()), (Some(d2.to_string().as_str()), Some(base2.to_string().as_str())), "the document itself, its newest version: {v}");
    assert_eq!(ispans_of(&v), rig.image(&token, &base2, 11), "the head's words, the fork adding none");
    assert_eq!(v["gaps"], json!([]));
    assert!(r.err.contains(&format!("merging the fork {bare_fork} with {base2}, the head of {d2}")), "the entry line: {}", r.err);
    assert!(r.err.contains(&format!("composed over the base {d2}: ")), "{}", r.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");
    session.close().expect("close");
}

/// A merge of the forker's fork landed in `L`, then edited on both sides.
///
/// The fork of `D.1`, " sat" removed, is merged into `L` — the draft `--into`
/// names, else a fresh one `--new` stages — "the big cat"; the person writes
/// "zz " into `L`, and the forker writes " now" into the fork in place, so
/// the merge's key is another, its fork's state moved. `first` is the first
/// landing's report and `held` is `L` as it then stands, "zz the big cat".
struct Edited {
    kind: String,
    d: Address,
    base: Address,
    head: Address,
    fork: String,
    l: String,
    first: Value,
    held: Vec<(String, String)>,
}

impl Edited {
    /// Lands the merge in `into`, or a fresh draft, and edits both sides.
    ///
    /// The document and the fork are seeded first.
    ///
    /// # Panics
    ///
    /// Panics where a seeding write is refused, or where the first landing is
    /// not the one asked or does not hold the big cat.
    fn new(rig: &Rig, session: &Session<'_>, into: Option<&Address>) -> Edited {
        let token = session.token().clone();
        let kind = rig.draft().to_string();
        let d = rig.document(session);
        let base = rig.shot(session, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
        let head = rig.shot(session, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
        let forker = rig.forker();
        let fork = rig.fork(&forker, &base).to_string();
        let forked_at = rig.board.health().unwrap().log_position();
        let deleted = Rig::acked(rig.board.op(Some(&forker), &frames::delete(&fork, 8, 4, forked_at, None)));
        let mut e = Edited { kind, d, base, head, fork, l: String::new(), first: Value::Null, held: Vec::new() };
        let into = into.map(ToString::to_string);
        let landing = match &into {
            Some(into) => vec!["--into", into.as_str()],
            None => vec!["--new"],
        };
        e.first = report(&e.merge(rig, &landing));
        assert_eq!(e.first["landed"]["fresh"], json!(into.is_none()), "{}", e.first);
        assert!(e.first["landed"].get("replaced").is_none(), "a first landing replaces nothing: {}", e.first);
        e.l = e.first["landed"]["draft"].as_str().expect("L").to_string();
        assert_eq!(rig.image(&token, &addr(&e.l), 11), ispans_of(&e.first), "L holds the big cat");
        let at = rig.board.health().unwrap().log_position();
        Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": e.l, "at": {"subspace": "1", "ordinal": "1"}, "values": ["zz "], "as_of": at})));
        let typed = acked_at(&deleted).expect("the forker's last ack");
        Rig::acked(rig.board.op(Some(&forker), &json!({"op": "insert", "doc": e.fork, "at": {"subspace": "1", "ordinal": "8"}, "values": [" now"], "as_of": typed})));
        e.held = rig.image(&token, &addr(&e.l), 14);
        e
    }

    /// Runs `skep merge` over the fork, landing as `landing` asks.
    fn merge(&self, rig: &Rig, landing: &[&str]) -> Run {
        let d = self.d.to_string();
        let mut args = vec!["--doc", d.as_str(), "--fork", self.fork.as_str(), "--kind", self.kind.as_str()];
        args.extend_from_slice(landing);
        rig.merge(&args)
    }

    /// Returns the report of `r` once it names what the landing replaced.
    ///
    /// `r` is a landing over `L`: it is in `L`, `fresh` false, its
    /// `landed.replaced` the person's insertion — ordinal 1 and width 3 — and
    /// the talk names the stretch, its words, and the whole line of the
    /// `--undo` that puts it back.
    ///
    /// # Panics
    ///
    /// Panics where `r` is no report, or the report or the talk says other.
    fn replaced(&self, rig: &Rig, r: &Run) -> Value {
        let (l, kind) = (self.l.as_str(), self.kind.as_str());
        let v = report(r);
        assert_eq!((v["landed"]["draft"].as_str(), v["landed"]["fresh"].clone()), (Some(l), json!(false)), "landed in L: {v}");
        assert_eq!(v["landed"]["replaced"], json!([{"ordinal": 1, "width": 3, "origin": l, "i_start": 1}]), "the person's insertion: {v}");
        assert!(r.err.contains(&format!("this landing replaced 1 stretch of {l} as it stood at position {}", v["as_of"])), "{}", r.err);
        assert!(r.err.contains(": ordinals 1–3\n") && r.err.contains("put aside, 3 positions from 1: zz"), "{}", r.err);
        assert!(r.err.contains(&format!("skep merge --board {} --dir {} --principal 1 --kind {kind} --undo {l}\n", rig.origin, s(&rig.store))), "the whole line: {}", r.err);
        v
    }
}

/// A fork edited since its landing lands over the draft it landed in.
///
/// It names what it replaced (skep #770; the owner's ruling of 2026-11-20).
/// The fork is merged `--new` into a fresh draft L and both sides are edited
/// since ([`Edited`]). The merge's key is then another, its fork's state
/// moved, and `skep merge --fork … --new` lands in L, never a fresh draft —
/// `landed.fresh` false — its `landed.replaced` the person's insertion,
/// ordinal 1 and width 3, the talk naming the stretch and the `--undo` that
/// puts it back; `skep merge --undo L` then puts it back, L holding "zz the
/// big cat" again (the mutants that land `--new` by the library's key alone,
/// and that say nothing of what was replaced).
#[test]
fn a_fork_edited_since_its_landing_lands_over_the_draft_naming_what_it_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let e = Edited::new(&rig, &session, None);

    // `--new` again: landed over L, naming the person's insertion.
    let v = e.replaced(&rig, &e.merge(&rig, &["--new"]));
    assert_eq!(rig.image(&token, &addr(&e.l), 15), ispans_of(&v), "L holds the new M: the big cat now");
    assert_ne!(v["record"]["sides"][1]["arranged"], e.first["record"]["sides"][1]["arranged"], "the fork's state moved: {v}");

    // `--undo L` puts the insertion back.
    let undone = report(&rig.merge(&["--undo", &e.l, "--kind", &e.kind]));
    assert_eq!(undone["draft"].as_str(), Some(e.l.as_str()), "{undone}");
    assert_eq!(rig.image(&token, &addr(&e.l), 14), e.held, "L as it stood before the landing, \"zz \" and all");
    session.close().expect("close");
}

/// A `--new` landing stopped in the merger's earlier draft names `--into`
/// that draft in place of `--new` (SP-10).
///
/// The fork is merged `--new` into a fresh draft L and both sides are
/// edited since ([`Edited`]), so `--new` lands in L, never a fresh draft.
/// Every class-scan permit held, its record step stops, the journal's find
/// refused busy past its reissues: exit 3, nothing on stdout, the talk
/// naming `--into L` in place of `--new`, a pair the grammar takes (the
/// mutant that says `--into L` alone, which the grammar refuses beside
/// `--new`, fails it). Let go, `--fork F --into L` lands the merged list
/// there again and writes a record of its own.
#[test]
fn a_new_landing_stopped_in_an_earlier_draft_names_into_in_place_of_new() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let e = Edited::new(&rig, &session, None);
    let before = rig.read(&token, &frames::find_links_ftt(&e.kind, &e.l))["addrs"].clone();
    let permits: Vec<_> = std::iter::from_fn(|| rig._daemon.as_ref().expect("its own").daemon().try_hold_scan_permit()).collect();
    assert!(!permits.is_empty(), "the premise: the board's class-scan permits held");
    let r = e.merge(&rig, &["--new"]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    let l = e.l.as_str();
    assert!(
        r.err.contains(&format!("the merge stands in {l} with its record unwritten: run this again with --into {l} in place of --new, which lands the merged list there again and writes its record")),
        "the way on in a pair the grammar takes: {}",
        r.err
    );
    assert_eq!(rig.read(&token, &frames::find_links_ftt(&e.kind, l))["addrs"], before, "no record written");
    drop(permits);
    let v = report(&e.merge(&rig, &["--into", l]));
    assert_eq!((v["landed"]["draft"].as_str(), &v["landed"]["replaced"]), (Some(l), &json!([])), "L holds the merged list already: {v}");
    let link = v["landed"]["record"].as_str().expect("the record, written now").to_string();
    assert!(!before.as_array().expect("the links").iter().any(|x| x.as_str() == Some(link.as_str())), "a record of its own: {v}");
    session.close().expect("close");
}

/// A landing `--into` a draft names what it replaces whatever landed since.
///
/// The fork is merged `--new` into L and both sides are edited since
/// ([`Edited`]); the merge composed again lands `--into L2`, a draft staged
/// from the head, so the merger's newest record of the merge names L2. `skep
/// merge --into L` reads the landing standing in L by L's marker: its
/// `landed.replaced` is the person's insertion, the talk naming it and the
/// `--undo` that puts it back, and `--undo L` puts it back (skep #1153; the
/// mutant that reads the merger's newest record of the merge says nothing
/// was replaced). A landing of another merge in L — the daughter `D.1.1`
/// over the same head — names the insertion alone, which no version holds (the
/// mutant that keeps a record of another merge reports L's other words).
#[test]
fn a_landing_into_a_draft_names_what_it_replaces_after_the_merge_landed_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let e = Edited::new(&rig, &session, None);
    let l2 = rig.stage(&e.head).to_string();
    let elsewhere = report(&e.merge(&rig, &["--into", &l2]));
    assert_eq!(elsewhere["landed"]["draft"].as_str(), Some(l2.as_str()), "{elsewhere}");
    assert!(elsewhere["landed"].get("replaced").is_none(), "no landing stood in L2: {elsewhere}");

    let v = e.replaced(&rig, &e.merge(&rig, &["--into", &e.l]));
    assert_eq!(rig.image(&token, &addr(&e.l), 15), ispans_of(&v), "L holds the new M: the big cat now");
    let undone = report(&rig.merge(&["--undo", &e.l, "--kind", &e.kind]));
    assert_eq!(undone["draft"].as_str(), Some(e.l.as_str()), "{undone}");
    assert_eq!(rig.image(&token, &addr(&e.l), 14), e.held, "L as it stood before the landing, \"zz \" and all");

    // Another merge landed in L: the person's insertion is put aside by it too, and
    // named; of the words that the merge itself takes out nothing is said.
    let daughter = rig.shot(&session, &e.d, Some((&e.base, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
    let r = rig.merge(&["--doc", &e.d.to_string(), "--alternative", &daughter.to_string(), "--kind", &e.kind, "--into", &e.l]);
    e.replaced(&rig, &r);
    session.close().expect("close");
}

/// A landing `--into` names what it replaces once another was taken back.
///
/// As the test above, with L2's landing taken back by `--undo L2` before
/// `--into L`, so the merger's newest record of the merge is the take-back's,
/// which names no draft (skep #1153; the mutant that reads it says nothing
/// was replaced).
#[test]
fn a_landing_into_a_draft_names_what_it_replaces_after_a_landing_elsewhere_was_taken_back() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let e = Edited::new(&rig, &session, None);
    let l2 = rig.stage(&e.head).to_string();
    report(&e.merge(&rig, &["--into", &l2]));
    let undone = report(&rig.merge(&["--undo", &l2, "--kind", &e.kind]));
    assert_eq!(undone["draft"].as_str(), Some(l2.as_str()), "the premise: L2's landing taken back: {undone}");

    let v = e.replaced(&rig, &e.merge(&rig, &["--into", &e.l]));
    assert_eq!(rig.image(&token, &addr(&e.l), 15), ispans_of(&v), "L holds the new M: the big cat now");
    report(&rig.merge(&["--undo", &e.l, "--kind", &e.kind]));
    assert_eq!(rig.image(&token, &addr(&e.l), 14), e.held, "L as it stood before the landing, \"zz \" and all");
    session.close().expect("close");
}

/// A landing `--into` a draft with no recorded base names what it replaces.
///
/// A, minted by `create_new_document`, carries no base and so no marker (N4):
/// the fork is merged `--into A` and both sides are edited since
/// ([`Edited`]), and the merge composed again lands `--into A2`, another such
/// draft. `skep merge --into A` reads the landing standing in A by its latest
/// `set_arrangement` row on the feed: its `landed.replaced` is the person's
/// insertion, and `--undo A`, which goes by that row, puts it back (skep
/// #1153; the mutant that reads no landing in a draft with no marker says
/// nothing was replaced).
#[test]
fn a_landing_into_a_draft_with_no_recorded_base_names_what_it_replaces() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let free = rig.draft();
    let e = Edited::new(&rig, &session, Some(&free));
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&e.l])));
    assert!(meta["base"].is_null() && meta["merge"].is_null(), "the premise: no base, no marker: {meta}");
    let a2 = rig.draft().to_string();
    report(&e.merge(&rig, &["--into", &a2]));

    let v = e.replaced(&rig, &e.merge(&rig, &["--into", &e.l]));
    assert_eq!(rig.image(&token, &addr(&e.l), 15), ispans_of(&v), "A holds the new M: the big cat now");
    report(&rig.merge(&["--undo", &e.l, "--kind", &e.kind]));
    assert_eq!(rig.image(&token, &addr(&e.l), 14), e.held, "A as it stood before the landing, \"zz \" and all");
    session.close().expect("close");
}

/// A landing restored in a draft with no recorded base still stands.
///
/// Skep #914: A carries no base and so no marker (N4); the fork is merged
/// `--into A` and both sides are edited since ([`Edited`]), then `skep
/// restore` puts A back to the state the landing left, a `set_arrangement`
/// naming no merge that leaves the landing standing. `skep merge --into A`
/// reads that landing standing: its `landed.replaced` is `[]`, the merge
/// carrying all A held, the talk saying it replaced nothing (the mutant that
/// reads A's latest row of any kind says nothing of a landing). `--undo A`
/// takes the new landing back, A as restored; `--undo A` again takes the
/// first landing back, standing again — typed against the first undo's
/// write, the put-back, so it lands — A as it stood before the merge, empty
/// (the mutant that never finds the landing beneath answers it already
/// taken back).
#[test]
fn a_landing_restored_in_a_draft_with_no_recorded_base_still_stands() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let free = rig.draft();
    let e = Edited::new(&rig, &session, Some(&free));
    let first_at = e.first["landed"]["position"].as_u64().expect("the first landing's position").to_string();
    let seen = rig.board.health().unwrap().log_position().to_string();
    let restore = ["restore", "--board", &rig.origin, "--dir", s(&rig.store), &e.l, "--at", &first_at, "--as-of", &seen];
    let restored = skep(&restore, &[], None);
    assert_eq!(restored.code, 0, "the restore: {restored:?}");
    let held = rig.image(&token, &addr(&e.l), 11);
    assert_eq!(held, ispans_of(&e.first), "the premise: A as the landing left it, the big cat");

    let r = e.merge(&rig, &["--into", &e.l]);
    let v = report(&r);
    assert_eq!((v["landed"]["draft"].as_str(), v["landed"]["fresh"].clone()), (Some(e.l.as_str()), json!(false)), "landed in A: {v}");
    assert_eq!(v["landed"]["replaced"], json!([]), "the merge carries all A held: {v}");
    assert!(r.err.contains(&format!("this landing replaced nothing of {}", e.l)), "{}", r.err);
    assert_eq!(rig.image(&token, &addr(&e.l), 15), ispans_of(&v), "A holds the new M: the big cat now");
    let undone = report(&rig.merge(&["--undo", &e.l, "--kind", &e.kind]));
    assert_eq!(undone["draft"].as_str(), Some(e.l.as_str()), "{undone}");
    assert_eq!(rig.image(&token, &addr(&e.l), 11), held, "A as restored");
    let again = report(&rig.merge(&["--undo", &e.l, "--kind", &e.kind]));
    assert_eq!(again["draft"].as_str(), Some(e.l.as_str()), "the first landing taken back: {again}");
    let set = rig.read(&token, &frames::span_set(&e.l));
    let content = set["set"].as_array().expect("the span set").iter().find(|s| s["start"].as_str() == Some("1.1"));
    let width = content.map_or(0, |s| s["width"].as_str().and_then(|w| w.strip_prefix("0.")).and_then(|w| w.parse::<u64>().ok()).expect("a content width"));
    assert_eq!(width, 0, "A as it stood before the merge, empty: {set}");
    session.close().expect("close");
}

/// A withdrawal of a draft with no recorded base names the undo that takes
/// its landing back.
///
/// The race's daughter merged `--into F`, F minted by `create_new_document`,
/// which carries no base and so no marker (N4), though the merge stands in
/// it by its row (skep #914): `--withdraw F` has no marker to take out,
/// exit 1, nothing on stdout and nothing written, its words naming `--undo
/// F` and never "nothing to undo"; `--undo F` then takes the landing back,
/// F empty as minted (the mutant that says the library's `no_merge` words
/// fails it).
#[test]
fn a_withdrawal_of_a_draft_with_no_recorded_base_names_the_undo_that_takes_its_landing_back() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind_s = rig.draft().to_string();
    let (d, _base, _head, daughter) = rig.race(&session);
    let f = rig.draft();
    let (d_s, f_s, daughter_s) = (d.to_string(), f.to_string(), daughter.to_string());
    let position = || rig.board.health().unwrap().log_position();
    let v = report(&rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--into", &f_s]));
    assert_eq!(rig.image(&token, &f, 11), ispans_of(&v), "the premise: F holds M");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&f_s])));
    assert!(meta["base"].is_null() && meta["merge"].is_null(), "the premise: no base, no marker: {meta}");
    let before = position();
    let r = rig.merge(&["--withdraw", &f_s, "--kind", &kind_s]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(
        r.err.contains(&format!("refused: no_merge:{f} carries no merge marker, so this withdrawal has nothing to take out — nothing was taken out; a draft with no recorded base carries none even where a merge landed in it, and --undo {f} takes such a landing back")),
        "{}",
        r.err
    );
    assert!(!r.err.contains("nothing to undo"), "a merge stands in F: {}", r.err);
    assert_eq!(position(), before, "nothing written");
    let undone = report(&rig.merge(&["--undo", &f_s, "--kind", &kind_s]));
    assert_eq!((undone["draft"].as_str(), undone["case"].as_str()), (Some(f_s.as_str()), Some("feed")), "taken back by its row: {undone}");
    let set = rig.read(&token, &frames::span_set(&f_s));
    let content = set["set"].as_array().expect("the span set").iter().find(|s| s["start"].as_str() == Some("1.1"));
    let width = content.map_or(0, |s| s["width"].as_str().and_then(|w| w.strip_prefix("0.")).and_then(|w| w.parse::<u64>().ok()).expect("a content width"));
    assert_eq!(width, 0, "F as minted, empty: {set}");
    session.close().expect("close");
}

/// An undo in a draft with no recorded base names the landing standing
/// again.
///
/// Skep #914 with #790: F, minted by `create_new_document`, carries no base
/// and so no marker (N4). The race's daughter is merged `--into F`, then
/// again — the same landing, its record the first's. `--undo F` takes the
/// second write back and leaves the first landing standing by F's rows: the
/// report's `record` and `marker` are null and F still holds M, while the
/// talk names the merge standing again at the first landing's position and
/// the `--undo` that takes it back, never that the merge is taken out or
/// that no record of the landing stood (the mutant that reads no landing
/// after the undo fails it). `--undo F` again takes that landing back, its
/// record replaced, F empty as minted, the talk saying the merge is taken
/// out; a third has nothing to undo, exit 1.
#[test]
fn an_undo_in_a_draft_with_no_recorded_base_names_the_landing_standing_again() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind_s = rig.draft().to_string();
    let (d, _base, _head, daughter) = rig.race(&session);
    let f = rig.draft();
    let (d_s, f_s, daughter_s) = (d.to_string(), f.to_string(), daughter.to_string());
    let land = || report(&rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--into", &f_s]));
    let v = land();
    let m = ispans_of(&v);
    assert_eq!(rig.image(&token, &f, 11), m, "the premise: F holds M");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&f_s])));
    assert!(meta["base"].is_null() && meta["merge"].is_null(), "the premise: no base, no marker: {meta}");
    let first = v["landed"].clone();
    let second = land()["landed"].clone();
    assert!(second["position"].as_u64() > first["position"].as_u64() && second["record"] == first["record"], "the premise: the same landing: {second}");

    // --UNDO F: the second write taken back, the first landing standing again.
    let r = rig.merge(&["--undo", &f_s, "--kind", &kind_s]);
    let v = report(&r);
    assert_eq!((&v["record"], v["case"].as_str(), &v["marker"]), (&Value::Null, Some("feed"), &Value::Null), "{v}");
    assert_eq!(rig.image(&token, &f, 11), m, "F still holds M");
    let at = first["position"].as_u64().expect("the first landing's position");
    let undone_at = v["position"].as_u64().expect("the write's position");
    assert!(
        r.err.contains(&format!("took the merge back out of {f} at position {undone_at}: the draft is back to how it stood before the merge; {f} records no base, so none moved, and the merge landed in it before, at position {at}, stands in it again")),
        "{}",
        r.err
    );
    assert!(r.err.contains(&format!("--undo {f} again takes that merge back as a step of its own; no record was written: the merge standing again keeps the record that stood")), "{}", r.err);
    assert!(!r.err.contains("and the merge is taken out") && !r.err.contains("no record of the landing stood"), "the merge stands in F: {}", r.err);

    // --UNDO F AGAIN: that landing taken back, its record replaced.
    let r = rig.merge(&["--undo", &f_s, "--kind", &kind_s]);
    let v = report(&r);
    let link = v["record"].as_str().expect("the replacing record").to_string();
    assert!(r.err.contains(&format!("{f} records no base, so none moved, and the merge is taken out; the record's link is {link}")), "{}", r.err);
    let set = rig.read(&token, &frames::span_set(&f_s));
    let content = set["set"].as_array().expect("the span set").iter().find(|s| s["start"].as_str() == Some("1.1"));
    let width = content.map_or(0, |s| s["width"].as_str().and_then(|w| w.strip_prefix("0.")).and_then(|w| w.parse::<u64>().ok()).expect("a content width"));
    assert_eq!(width, 0, "F as minted, empty: {set}");

    // A THIRD: it is done.
    let r = rig.merge(&["--undo", &f_s, "--kind", &kind_s]);
    assert_eq!(report(&r)["outcome"], "unchanged", "{r:?}");
    assert!(r.err.contains(&format!("nothing to undo: the merge in {f} was already taken back")), "{}", r.err);
    session.close().expect("close");
}

/// `--fork` STANDS WHERE THE BOARD RECORDS IT (skep #1106): the forker
/// stages `S` from the base version `D.1` and lands `D.2`'s words in it by
/// one `set_arrangement` naming `D.2` as its head and its base, as a
/// merge's landing does, so `S`'s recorded base is `D.2` and its source
/// still `D.1`; the claimant publishes `D.3`, "big " taken out. `skep merge
/// --fork S` prints `base` `D.2`, where `S` now stands, and `D.3`'s words —
/// the head's removal standing — nothing written (the mutant that reads the
/// source first prints `D.1` and "big " back as `S`'s own addition).
#[test]
fn a_fork_its_owner_staged_is_merged_from_the_base_the_board_records() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, base, head, _daughter) = rig.race(&session);
    let forker = rig.forker();
    let staged = Rig::acked(rig.board.op(Some(&forker), &frames::stage(&base.to_string(), None)));
    let s = addr(acked_addr(&staged).expect("the staged fork's address"));
    let (d_s, s_s, head_s) = (d.to_string(), s.to_string(), head.to_string());
    // The forker's landing: `D.2`'s words by identity, in one change over
    // every position the staged fork holds, `D.2` its head and the base to
    // record.
    let ispans: Vec<Value> = rig.image(&token, &head, 15).iter().map(|(i, w)| frames::shot_ispan(&d_s, i, w.parse().unwrap())).collect();
    let held: u64 = sole(&rig.read(&token, &frames::doc_metadata(&[&s_s])))["own_count"].as_str().and_then(|count| count.parse().ok()).expect("the staged fork's count");
    let as_of = rig.board.health().unwrap().log_position();
    Rig::acked(rig.board.op(Some(&forker), &frames::set_arrangement(&s_s, &[frames::placed(1, held, &ispans)], as_of, Some((&head_s, 15)), Some((&head_s, 15)), None, None)));
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&s_s])));
    assert_eq!(
        (meta["base"].as_str(), meta["source"].as_str()),
        (Some(head_s.as_str()), Some(base.to_string().as_str())),
        "the premise — the landing moved S's base to D.2 and kept its source: {meta}"
    );
    let third = rig.shot(&session, &d, Some((&head, 15)), &[Staged::Own { from: 1, text: "the " }, Staged::Own { from: 5, text: "cat sat" }]);
    assert_eq!(third.to_string(), format!("{d}.3"), "the trunk's next member");
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&["--doc", &d_s, "--fork", &s_s, "--kind", &kind]);
    let v = report(&r);
    assert_eq!((v["base"].as_str(), v["head"].as_str()), (Some(head_s.as_str()), Some(third.to_string().as_str())), "composed over D.2, where S now stands: {v}");
    assert_eq!(ispans_of(&v), rig.image(&token, &third, 11), "D.3's words: the head's removal of \"big \" stands");
    assert_eq!(rig.board.health().unwrap().log_position(), before, "composing writes nothing");
    session.close().expect("close");
}

/// `--fork` NAMING THE OWNER's OWN DRAFT IS REFUSED (skep #1107): a fork is
/// another account's document, so a draft of the document owner's account —
/// `stage` minted off the base version `D.1`, its `source` `D.1` — given as
/// `--fork` is refused by name, `fork_of_owner`, exit 1, nothing on stdout,
/// nothing written, the refusal saying to name the owner's draft as the
/// draft side; given as `--draft`, the same draft composes over `D.1`.
#[test]
fn the_owners_own_draft_given_as_a_fork_is_refused_and_composes_as_a_draft() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, base, head, _daughter) = rig.race(&session);
    let staged = rig.stage(&base);
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&staged.to_string()])));
    assert_eq!(
        (meta["source"].as_str(), meta["owner"].as_str()),
        (Some(base.to_string().as_str()), Some(ACCOUNT)),
        "the premise — the owner's own draft, its source D.1: {meta}"
    );
    let (d_s, staged_s) = (d.to_string(), staged.to_string());
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&["--doc", &d_s, "--fork", &staged_s, "--kind", &kind]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(
        r.err.contains(&format!("refused: fork_of_owner:{staged} is of the document owner's own account, not another account's fork: name the owner's draft as the draft side; nothing was merged")),
        "{}",
        r.err
    );
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");
    let r = rig.merge(&["--doc", &d_s, "--draft", &staged_s, "--kind", &kind]);
    let v = report(&r);
    assert_eq!(
        (v["base"].as_str(), v["head"].as_str(), v["sides"][1]["role"].as_str()),
        (Some(base.to_string().as_str()), Some(head.to_string().as_str()), Some("draft")),
        "{v}"
    );
    assert_eq!(rig.board.health().unwrap().log_position(), before, "composing writes nothing");
    session.close().expect("close");
}

/// `--draft` WITHOUT `--base` (skep #743): the draft `stage` minted off the
/// base version `D.1`, "!!!" typed at its end; the command composes it with
/// the head over the base the board records for the draft — nothing named,
/// the talk naming the draft alone — and prints "the big cat sat!!!" with
/// the draft's fresh ispan as its own family, nothing written. `--base` naming
/// the recorded base is taken, and said in the talk; `--base` naming the
/// head is refused by name, exit 1, nothing on stdout, nothing written.
#[test]
fn a_draft_is_merged_over_the_base_the_board_records_and_a_disagreeing_base_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, base, head, _daughter) = rig.race(&session);
    // THE STAGED DRAFT off the base, "!!!" typed at its end, typed against
    // the board's head as the shots type their fresh text.
    let staged = rig.stage(&base);
    let as_of = rig.board.health().unwrap().log_position();
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": staged.to_string(), "at": {"subspace": "1", "ordinal": "12"}, "values": ["!!!"], "as_of": as_of})));
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&staged.to_string()])));
    assert_eq!(meta["base"].as_str(), Some(base.to_string().as_str()), "the premise — the board records the draft's base: {meta}");
    let (d_s, staged_s, base_s, head_s) = (d.to_string(), staged.to_string(), base.to_string(), head.to_string());
    let expected = vec![(format!("{d}.0.1.1"), "4".into()), (format!("{d}.0.1.12"), "4".into()), (format!("{d}.0.1.5"), "7".into()), (format!("{staged}.0.1.1"), "3".into())];

    // COMPOSE with no --base: the base and the head off the board.
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&["--doc", &d_s, "--draft", &staged_s, "--kind", &kind]);
    let v = report(&r);
    assert_eq!(v["head"].as_str(), Some(head_s.as_str()), "the newest version");
    assert_eq!(v["base"].as_str(), Some(base_s.as_str()), "the base the board records for the draft, never named");
    assert_eq!(ispans_of(&v), expected, "the big cat sat!!!");
    assert_eq!((v["ispans"][3]["family"].clone(), v["ispans"][3]["side"].clone()), (json!("draft"), json!(1)), "the draft's fresh ispan, its own family");
    assert_eq!(v["sides"][1]["role"], json!("draft"));
    assert_eq!(v["sides"][1]["at"]["draft"], json!(staged_s), "{}", v["sides"]);
    assert_eq!(v["sides"][1]["at"]["position"], json!(before), "the position the draft was read at, carried in the record's side (skep #453): {}", v["sides"]);
    assert_eq!(v["counts"], json!({"a": 3, "b": 2, "m": 4}));
    assert_eq!(v["gaps"], json!([]), "different material on each side: no gap");
    assert!(v["landed"].is_null(), "{v}");
    assert_eq!(rig.board.health().unwrap().log_position(), before, "composing writes nothing");
    assert!(r.err.contains(&format!("merging the draft {staged} with {head}, the head of {d}, at {}", rig.origin)), "the entry line names the draft alone: {}", r.err);
    assert!(!r.err.contains("staged from"), "no base named, none claimed: {}", r.err);
    assert!(r.err.contains(&format!("composed over the base {base}: 4 ispans from the head's 3 and the side's 2, 0 gaps")), "{}", r.err);

    // --BASE naming the recorded base is taken, and the talk says it.
    let r = rig.merge(&["--doc", &d_s, "--draft", &staged_s, "--base", &base_s, "--kind", &kind]);
    let v = report(&r);
    assert_eq!(v["base"].as_str(), Some(base_s.as_str()));
    assert_eq!(ispans_of(&v), expected);
    assert!(r.err.contains(&format!("merging the draft {staged} (staged from {base}) with {head}")), "{}", r.err);

    // --BASE naming the head is refused by name: exit 1, nothing on stdout,
    // nothing written.
    let r = rig.merge(&["--doc", &d_s, "--draft", &staged_s, "--base", &head_s, "--kind", &kind]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(r.err.contains(&format!("refused: draft_base_disagrees:the base {head} was named for the draft {staged}, whose recorded base (doc_metadata's base) derives the base {base}")), "{}", r.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");
    session.close().expect("close");
}

/// `--draft ⟨S⟩ --publish` (skep #938): the words the shot publishes are
/// taken from the draft in its one commit, so the draft reads as the
/// member's words by identity, not as its own, and its recorded base stands
/// at the head it was staged from, the shot keeping it (skep #944). The same
/// `--publish` again — the draft staged from the head and the head named, so
/// the merge composes what it composed — finds the member and lands nothing;
/// with no head named it composes on the member, which holds the list, and is
/// told that there is nothing to do.
#[test]
fn a_draft_published_by_a_merge_reads_as_the_members_words_and_the_same_publish_lands_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, _base, head, _daughter) = rig.race(&session);
    let s = rig.stage(&head);
    let as_of = rig.board.health().unwrap().log_position();
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": s.to_string(), "at": {"subspace": "1", "ordinal": "16"}, "values": ["!!!"], "as_of": as_of})));
    let (d_s, s_s, head_s) = (d.to_string(), s.to_string(), head.to_string());
    assert_eq!(rig.image(&token, &s, 18)[3], (format!("{s}.0.1.1"), "3".into()), "the premise: the draft's own typed words");
    let position = || rig.board.health().unwrap().log_position();

    let r = rig.merge(&["--doc", &d_s, "--draft", &s_s, "--kind", &kind, "--publish"]);
    let v = report(&r);
    let member = v["landed"]["member"].as_str().expect("the member").to_string();
    assert_eq!(member, format!("{d}.3"), "the trunk's next member");
    assert_eq!(rig.image(&token, &s, 18), rig.image(&token, &addr(&member), 18), "the draft holds the member's words by identity");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&s_s])));
    assert_eq!(meta["base"].as_str(), Some(head_s.as_str()), "the draft's recorded base stands where it was staged: {meta}");

    let before = position();
    let publishes = rig.publishes_under(&token, &d);
    let r = rig.merge(&["--doc", &d_s, "--draft", &s_s, "--head", &head_s, "--kind", &kind, "--publish"]);
    let v = report(&r);
    assert_eq!(v["landed"]["member"].as_str(), Some(member.as_str()), "the same member, read first");
    assert_eq!(position(), before, "nothing landed twice");
    assert_eq!(rig.publishes_under(&token, &d), publishes, "no second publish");

    // The same `--publish` with no head named: composed on the member, the
    // draft's words its own: the member that the draft went into is found,
    // exit 0, nothing landed.
    let r = rig.merge(&["--doc", &d_s, "--draft", &s_s, "--kind", &kind, "--publish"]);
    assert!(r.code == 0 && report(&r)["outcome"] == "unchanged" && report(&r)["landed"]["member"] == json!(member), "{r:?}");
    assert!(r.err.contains(&format!("version 3 of {d} already holds this merge")), "{}", r.err);
    assert_eq!(position(), before, "nothing landed");
    assert_eq!(rig.publishes_under(&token, &d), publishes, "no second publish");
    session.close().expect("close");
}

/// Checks a draft's already-published words merge by reference (skep #939).
///
/// `--draft ⟨S⟩ --publish` over a draft whose words a shot left standing, a
/// word typed since beside them: the words a record names as published go by
/// reference, so the merge lands, exit 0, its version the published words and
/// the word typed since, and the draft reads them by identity where it read
/// its own.
#[test]
fn a_draft_whose_words_are_already_published_merges_them_by_reference() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, _base, head, _daughter) = rig.race(&session);
    let s = rig.stage(&head);
    let as_of = rig.board.health().unwrap().log_position();
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": s.to_string(), "at": {"subspace": "1", "ordinal": "16"}, "values": ["!!!"], "as_of": as_of})));
    let raw = rig.shot(&session, &d, Some((&head, 15)), &[Staged::Own { from: 1, text: "the " }, Staged::Own { from: 12, text: "big " }, Staged::Own { from: 5, text: "cat sat" }, Staged::Draft { draft: &s, from: 1, text: "!!!" }]);
    assert_eq!(raw.to_string(), format!("{d}.3"));
    assert_eq!(rig.image(&token, &s, 18)[3], (format!("{s}.0.1.1"), "3".into()), "the premise: the draft still shows the published words as its own");
    let as_of = rig.board.health().unwrap().log_position();
    Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": s.to_string(), "at": {"subspace": "1", "ordinal": "19"}, "values": ["?"], "as_of": as_of})));
    let (d_s, s_s) = (d.to_string(), s.to_string());
    let r = rig.merge(&["--doc", &d_s, "--draft", &s_s, "--kind", &kind, "--publish"]);
    let v = report(&r);
    let member = v["landed"]["member"].as_str().expect("the member").to_string();
    assert_eq!(member, format!("{d}.4"), "landed, nothing refused");
    let published = rig.image(&token, &raw, 18);
    assert_eq!(rig.image(&token, &addr(&member), 18), published, "the version holds the published words by reference");
    assert_eq!(rig.image(&token, &s, 18), published, "the draft reads them by identity");
    session.close().expect("close");
}

/// Returns a token of a service's, put together as the test runs.
fn a_token() -> String {
    ["gh", "p_", &"a1B2c3".repeat(6)].concat()
}

/// Checks that a merge whose words hold a secret publishes nothing and ends 3.
///
/// The draft's second line holds a token. `--publish` ends 3 with nothing on
/// stdout: the match is a line of its own, by its place in the draft and its
/// kind, with what can be done, the owner's line to type the last of it, and
/// that an agent reports it first, and no word of it; the board stands where it stood. With the token taken out the
/// same command lands.
#[test]
fn a_merge_whose_words_hold_a_secret_publishes_nothing_and_ends_three() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let kind = rig.draft().to_string();
    let (d, base, _head, _daughter) = rig.race(&session);
    let s = rig.stage(&base).to_string();
    let position = || rig.board.health().unwrap().log_position();
    let edit = |frame: &Value| Rig::acked(rig.board.op(Some(&rig.bare), frame));
    let token = a_token();
    edit(&json!({"op": "insert", "doc": s, "at": {"subspace": "1", "ordinal": "12"}, "values": [format!("\nkey {token}")], "as_of": position()}));
    let d = d.to_string();
    let publish = || rig.merge(&["--doc", &d, "--draft", &s, "--kind", &kind, "--publish"]);
    let before = position();
    let r = publish();
    assert_eq!((r.code, r.out.as_str()), (3, ""), "{}", r.err);
    assert_eq!(position(), before, "nothing written at the board");
    let lines: Vec<&str> = r.err.lines().map(str::trim).collect();
    let at = lines.iter().position(|line| *line == "skep: nothing was published: the check for secrets found one in it").unwrap_or_else(|| panic!("{}", r.err));
    assert_eq!(lines[at + 1], format!("draft {s}, line 2, position 17: a token of GitHub's"));
    assert!(lines[at + 2].starts_with("judged by the list secrets-"), "{}", r.err);
    assert_eq!(lines[at + 3], "held against the owner's lines in document 1.0.1.0.1");
    assert!(lines[at + 4].starts_with("an agent first reports this to the person who answers for it"), "{}", r.err);
    assert!(lines[at + 5].starts_with("1. make the secret useless") && lines[at + 6].starts_with("2. take the secret out"), "{}", r.err);
    assert_eq!(lines[at + 7..], [format!("3. or let that exact value pass, where it is no secret or is one no more: the owner of account 1.0.1 does, by `skep allow {s}`, and anyone else asks them to")], "three acts, the last its owner's");
    assert!(!r.err.contains(&token) && !r.err.contains(&token[4..]), "no word of the secret: {}", r.err);
    edit(&json!({"op": "delete", "doc": s, "p": {"subspace": "1", "ordinal": "17"}, "width": token.len().to_string(), "as_of": position()}));
    let landed = report(&publish());
    assert!(landed["landed"]["member"].is_string(), "{}", landed["landed"]);
    session.close().expect("close");
}

/// Checks that a key file of the store that cannot be read stops a merge, as
/// a match does, though the merge is signed by another key.
///
/// Beside the key in use, which `--key` names, stands a key file cut short:
/// `--publish` ends 3 naming that file by its path, why it matters and the way
/// on, nothing published. One that a newer skep wrote is told to upgrade, and
/// never to be moved. With no such file the merge lands.
#[test]
fn a_key_file_that_cannot_be_read_stops_a_merge_signed_by_another() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let kind = rig.draft().to_string();
    let (d, _base, _head, daughter) = rig.race(&session);
    let (d, daughter) = (d.to_string(), daughter.to_string());
    let own = FileStore::open(&rig.store).key_path(&Signer::fingerprint(&rig.device));
    let publish = || rig.merge(&["--doc", &d, "--alternative", &daughter, "--kind", &kind, "--key", s(&own), "--publish"]);
    let text = std::fs::read_to_string(&own).unwrap();
    let beside = own.with_file_name("another.key");
    let before = rig.board.health().unwrap().log_position();
    for (written, way_on, never) in [
        (text[..text.len() / 2].to_string(), "aside, not deleted", "upgrade"),
        (text.replacen("\"v\":1", "\"v\":2", 1), "upgrade skep: a newer skep wrote this key", "move that file"),
    ] {
        assert_ne!(written, text, "the premise: another file");
        std::fs::write(&beside, written).unwrap();
        let r = publish();
        assert_eq!((r.code, r.out.as_str()), (3, ""), "{}", r.err);
        for word in ["there is something the check for secrets could not judge", "`another.key` in this machine's key store", s(&beside), "skep compares what goes out with every key this machine holds, the ones not in use too", way_on] {
            assert!(r.err.contains(word), "{word}: {}", r.err);
        }
        assert!(!r.err.contains(never), "{never}: {}", r.err);
        assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written at the board");
    }
    std::fs::remove_file(&beside).unwrap();
    let landed = report(&publish());
    assert!(landed["landed"]["member"].is_string(), "{}", landed["landed"]);
    session.close().expect("close");
}

/// `merge` naming the daughter and `answers`, the shot's arguments.
fn publish_args<'a>(d: &'a str, side: &'a str, kind: &'a str, answers: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["--doc", d, "--alternative", side, "--kind", kind, "--publish"];
    v.extend_from_slice(answers);
    v
}

/// THE WINDOW PARTS at `--publish`, unnamed (skep #932): the command
/// publishes nothing and refuses, exit 3, every part and its answers said in
/// the command's own words, nothing on stdout, and the merge lands only under
/// an answer given by name: `--keep-private` publishes the placeholder,
/// `left_out` at its origin leaves the words out, a window onto a PUBLISHED
/// document asks nothing, and the talk names the answers and the links' line.
#[test]
fn a_window_part_no_record_names_is_refused_and_lands_under_each_answer() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let o = rig.draft_with("quote");
    let (d, daughter) = rig.windowed(&session, &o);
    let kind = rig.draft().to_string();
    let (d_s, daughter_s, o_s) = (d.to_string(), daughter.to_string(), o.to_string());
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&publish_args(&d_s, &daughter_s, &kind, &[]));
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    let block = format!("nothing was published — 1 passage in this merge needs your answer, and this command never answers for you:\n“quote” — words of {o_s}, which is private; version 1.1 shows a placeholder here — answer --keep-private {o_s}, and readers of version 3 meet a placeholder here: they see that a private passage of {o_s} stands here, whose it is, how long it is and where in {o_s} it was written, never what it says; version 3 keeps it so for good, and only a later version fills it, once those words of {o_s} are published — or --leave-out {o_s}; or publish those words of {o_s} first, then run this again");
    assert!(r.err.contains(&block), "the command's lines, in order: {}", r.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");

    // An answer that fits nothing is refused, nothing published.
    let stray = format!("{o_s}.99");
    let r = rig.merge(&publish_args(&d_s, &daughter_s, &kind, &["--window", &stray]));
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("--window {stray} answers nothing here — no words in this merge are published in {stray}")), "{}", r.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");

    // Two answers for one part.
    let r = rig.merge(&publish_args(&d_s, &daughter_s, &kind, &["--keep-private", &o_s, "--leave-out", &o_s]));
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("--keep-private {o_s} and --leave-out {o_s} both answer the same words — give one")), "{}", r.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");

    // `--leave-out` publishes without the words.
    let r = rig.merge(&publish_args(&d_s, &daughter_s, &kind, &["--leave-out", &o_s]));
    let v = report(&r);
    let member = v["landed"]["member"].as_str().expect("the member").to_string();
    assert_eq!(member, format!("{d}.3"), "the trunk's next member");
    assert!(r.err.contains(&format!("published version 3 of {d}, with its claim that version 1.1 is superseded by it")), "{}", r.err);
    assert!(r.err.contains(&format!("left out: “quote” — its words stay in {o_s}; this command does not ask about them again")), "{}", r.err);
    assert!(r.err.contains("no links were published with this version — the links on its words stay where they were made"), "{}", r.err);
    assert!(!rig.image(&token, &addr(&member), 11).iter().any(|(start, _)| start.starts_with(&format!("{o_s}."))), "the words are out");
    assert_eq!(v["landed"]["answers"][0]["answer"], "leave_out", "{}", v["landed"]);
    session.close().expect("close");
}

/// `--keep-private ⟨origin⟩` publishes the placeholder, the window onto the
/// origin standing in the member; the words stay asked no other way.
#[test]
fn a_keep_private_answer_publishes_the_window_as_a_placeholder() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let o = rig.draft_with("quote");
    let (d, daughter) = rig.windowed(&session, &o);
    let kind = rig.draft().to_string();
    let (d_s, daughter_s, o_s) = (d.to_string(), daughter.to_string(), o.to_string());
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind, "--publish", "--keep-private", &o_s]);
    let v = report(&r);
    let member = v["landed"]["member"].as_str().expect("the member").to_string();
    assert!(r.err.contains("kept private, behind a placeholder: “quote”"), "{}", r.err);
    assert!(rig.image(&token, &addr(&member), 16).iter().any(|(start, _)| start == &format!("{o_s}.0.1.1")), "the window stands: {:?}", rig.image(&token, &addr(&member), 16));
    assert_eq!(v["landed"]["answers"][0]["answer"], "keep_private", "{}", v["landed"]);
    session.close().expect("close");
}

/// THE WINDOW PARTS at `--publish`, a part a record names: the refusal names
/// the pair and the two answers a named part admits, `--keep-private` is
/// refused pointing at the version that publishes the words, `--window` and
/// `--leave-out` by the version answer it, and the member holds the
/// published words by reference.
#[test]
fn a_window_part_a_record_names_is_refused_naming_its_pair_and_windowed_from_its_version() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let o = rig.draft_with("quote");
    let (d, daughter) = rig.windowed(&session, &o);
    let e = rig.document(&session);
    let e1 = rig.publish_draft(&session, &e, &o, "quote");
    let kind = rig.draft().to_string();
    let (d_s, daughter_s, o_s, e_s, e1_s) = (d.to_string(), daughter.to_string(), o.to_string(), e.to_string(), e1.to_string());
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&publish_args(&d_s, &daughter_s, &kind, &[]));
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("“quote” — already published in {e1_s}; version 1.1 shows a placeholder here — here: after “the big cat”; published: {e1_s} {e_s}.0.1.")), "{}", r.err);
    assert!(r.err.contains(&format!("— answer --window {e1_s} to window them from version 1, or --leave-out {e1_s} to leave them out")), "{}", r.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");

    // Keep-private at words a record names is no answer: the two the part admits.
    let r = rig.merge(&publish_args(&d_s, &daughter_s, &kind, &["--keep-private", &o_s]));
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("--keep-private {o_s} answers nothing here — {o_s}’s words in this merge are already published in {e1_s}; answer --window {e1_s} or --leave-out {e1_s}")), "{}", r.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");

    // A version named twice, the same words.
    let r = rig.merge(&publish_args(&d_s, &daughter_s, &kind, &["--window", &e1_s, "--leave-out", &e1_s]));
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("--window {e1_s} and --leave-out {e1_s} both answer the same words — give one")), "{}", r.err);

    let r = rig.merge(&publish_args(&d_s, &daughter_s, &kind, &["--window", &e1_s]));
    let v = report(&r);
    let member = v["landed"]["member"].as_str().expect("the member").to_string();
    assert!(r.err.contains(&format!("windowed from {e1_s}: “quote” — the same words, now in this version too")), "{}", r.err);
    let ispans = rig.image(&token, &addr(&member), 16);
    assert!(ispans.iter().any(|(start, _)| start.starts_with(&format!("{e_s}.0.1."))), "the published words by reference: {ispans:?}");
    assert!(!ispans.iter().any(|(start, _)| start.starts_with(&format!("{o_s}."))), "no placeholder over published words: {ispans:?}");
    session.close().expect("close");
}

/// THE WINDOW PARTS at `--publish`, another account's words (a fork's own
/// words, the merge record's §1.2 (4)): the refusal names the owner and its
/// answers — never publish-first, and `--keep-private ⟨F⟩` publishes the
/// placeholder knowingly — and a window onto a published document asks
/// nothing.
#[test]
fn another_accounts_words_are_asked_naming_their_owner_and_a_published_origin_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let d = rig.document(&session);
    let base = rig.shot(&session, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
    let head = rig.shot(&session, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
    let forker = rig.forker();
    let fork = rig.fork(&forker, &base);
    let as_of = rig.board.health().unwrap().log_position();
    let insert = json!({"op": "insert", "doc": fork.to_string(), "at": {"subspace": "1", "ordinal": "12"}, "values": ["!!!"], "as_of": as_of});
    Rig::acked(rig.board.op(Some(&forker), &insert));
    let (d_s, fork_s) = (d.to_string(), fork.to_string());
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&["--doc", &d_s, "--fork", &fork_s, "--kind", &kind, "--publish"]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("“!!!” — written by {FORKER_ACCOUNT} in {fork_s}, which readers of {d_s} cannot read; they would see a placeholder here — ask {FORKER_ACCOUNT} to publish those words, then run this again; or answer --leave-out {fork_s}, or --keep-private {fork_s} to publish the placeholder knowingly")), "{}", r.err);
    assert!(!r.err.contains("publish those words of"), "the owner's words are not the merger's to publish: {}", r.err);
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");
    let r = rig.merge(&["--doc", &d_s, "--fork", &fork_s, "--kind", &kind, "--publish", "--keep-private", &fork_s]);
    let v = report(&r);
    let member = v["landed"]["member"].as_str().expect("the member").to_string();
    let ispans = rig.image(&token, &addr(&member), 18);
    assert!(ispans.iter().any(|(start, _)| start.starts_with(&format!("{fork_s}.0.1."))), "the placeholder, knowingly: {ispans:?}");
    let _ = head;

    // A window onto a published document is not asked about.
    let p = rig.document(&session);
    let p1 = rig.shot(&session, &p, None, &[Staged::Fresh { text: "public words" }]);
    let d2 = rig.document(&session);
    let base2 = rig.shot(&session, &d2, None, &[Staged::Fresh { text: "the cat sat" }]);
    let head2 = rig.shot(&session, &d2, Some((&base2, 11)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }]);
    let daughter2 = rig.shot(&session, &d2, Some((&base2, 11)), &[Staged::Own { from: 1, text: "the cat" }, Staged::Window { origin: &p, from: 1, width: 12 }]);
    let (d2_s, daughter2_s) = (d2.to_string(), daughter2.to_string());
    let r = rig.merge(&["--doc", &d2_s, "--alternative", &daughter2_s, "--kind", &kind, "--publish"]);
    let v = report(&r);
    assert!(v["landed"]["member"].is_string(), "the published origin asked nothing: {r:?}");
    assert_eq!(v["landed"]["answers"], json!([]), "{}", v["landed"]);
    let _ = (head2, p1);
    session.close().expect("close");
}

/// THE TWO TAKE-BACKS on the real daemon (skep #783). A merge landed in the
/// staged draft `S` by `--into S`; then `--undo S` puts `S` back as it
/// stood — its words C, its base `D.1` at eleven, the marker gone — in one
/// write, the report one JSON document naming the act, the draft, the
/// position, the replacing record, the case and the base restored, the talk
/// saying so in plain words; a second `--undo` is nothing to undo, the
/// merge already taken back, exit 1, nothing on stdout, nothing written. A
/// merge landed in a second draft `T` is taken out by `--withdraw T`: its
/// words stay M, its base stays `D.2` at fifteen, the marker is gone, the
/// report and the talk say so; a second `--withdraw` finds no merge, exit 1,
/// nothing written; `--undo T --withdrawal P` puts the merge back, the
/// marker as the landing left it, a second run nothing to undo (skep #870);
/// and `--undo T` after it puts `T` back as it stood before the merge, typed
/// past the withdrawal's undo (skep #964).
#[test]
fn the_two_take_backs_walk_on_the_real_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft();
    let kind_s = kind.to_string();
    let (d, base, head, _daughter) = rig.race(&session);
    let position = || rig.board.health().unwrap().log_position();
    let typed_insert = |doc: &Address, ordinal: u64, text: &str| {
        let as_of = position();
        Rig::acked(rig.board.op(Some(&rig.bare), &json!({"op": "insert", "doc": doc.to_string(), "at": {"subspace": "1", "ordinal": ordinal.to_string()}, "values": [text], "as_of": as_of})));
    };
    let (d_s, base_s, head_s) = (d.to_string(), base.to_string(), head.to_string());

    // THE UNDO. `S` off the base with "!!!" typed, the merge landed in it.
    let s = rig.stage(&base);
    typed_insert(&s, 12, "!!!");
    let s_s = s.to_string();
    let c = rig.image(&token, &s, 14);
    assert_eq!(c, vec![(format!("{d}.0.1.1"), "11".into()), (format!("{s}.0.1.1"), "3".into())], "C");
    let r = rig.merge(&["--doc", &d_s, "--draft", &s_s, "--into", &s_s, "--kind", &kind_s]);
    let v = report(&r);
    let m = ispans_of(&v);
    let at = v["landed"]["position"].as_u64().expect("the landing's position");
    let link = v["landed"]["record"].as_str().expect("the record's link").to_string();
    assert_eq!(rig.image(&token, &s, 18), m, "the premise: S holds M");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&s_s])));
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["merge"]["at"].as_u64()), (Some(head_s.as_str()), Some("15"), Some(at)), "the premise: the base on the head, the marker at the landing: {meta}");
    let r = rig.merge(&["--undo", &s_s, "--kind", &kind_s]);
    let v = report(&r);
    let undone_at = v["position"].as_u64().expect("the write's position");
    assert!(undone_at > at, "{v}");
    let replacing = v["record"].as_str().expect("the replacing record's link").to_string();
    assert_ne!(replacing, link);
    assert_eq!(v, json!({"act": "undo", "draft": s_s, "position": undone_at, "record": replacing, "case": "marker", "restored": {"at": base_s, "extent": "11"}, "marker": null}), "the report");
    assert_eq!(rig.image(&token, &s, 14), c, "C again");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&s_s])));
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["merge"].is_null()), (Some(base_s.as_str()), Some("11"), true), "the base restored, the marker cleared: {meta}");
    assert!(r.err.contains(&format!("taking the merge back out of {s} at {}", rig.origin)), "the entry line: {}", r.err);
    assert!(r.err.contains(&format!("took the merge back out of {s} at position {undone_at}: the draft is back to how it stood before the merge, its base is {base} at 11 positions again, and the merge is taken out; the record's link is {replacing}")), "{}", r.err);
    // Again: it is done, and nothing is written.
    let before = position();
    let r = rig.merge(&["--undo", &s_s, "--kind", &kind_s]);
    assert_eq!(report(&r), json!({"act": "undo", "draft": s_s, "outcome": "unchanged"}), "{r:?}");
    assert!(r.err.contains(&format!("nothing to undo: the merge in {s} was already taken back")), "{}", r.err);
    assert_eq!(position(), before, "nothing written");

    // THE WITHDRAWAL. `T` off the base with "???" typed, the merge landed
    // in it.
    let t = rig.stage(&base);
    typed_insert(&t, 12, "???");
    let t_s = t.to_string();
    let c_t = rig.image(&token, &t, 14);
    let r = rig.merge(&["--doc", &d_s, "--draft", &t_s, "--into", &t_s, "--kind", &kind_s]);
    let v = report(&r);
    let m_t = ispans_of(&v);
    let at_t = v["landed"]["position"].as_u64().expect("the landing's position");
    let link_t = v["landed"]["record"].as_str().expect("the record's link").to_string();
    let r = rig.merge(&["--withdraw", &t_s, "--kind", &kind_s]);
    let v = report(&r);
    let withdrawn_at = v["position"].as_u64().expect("the write's position");
    assert!(withdrawn_at > at_t, "{v}");
    let replacing_t = v["record"].as_str().expect("the replacing record's link").to_string();
    assert_ne!(replacing_t, link_t);
    assert_eq!(v, json!({"act": "withdraw", "draft": t_s, "position": withdrawn_at, "record": replacing_t, "case": "marker"}), "the report");
    assert_eq!(rig.image(&token, &t, 18), m_t, "the words stay");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&t_s])));
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["merge"].is_null()), (Some(head_s.as_str()), Some("15"), true), "the base unchanged, the marker cleared: {meta}");
    assert!(r.err.contains(&format!("taking the merge out of {t} at {}", rig.origin)), "the entry line: {}", r.err);
    assert!(r.err.contains(&format!("took the merge out of {t} at position {withdrawn_at}: the words stay as they are, and the draft's next version is an ordinary one; the record's link is {replacing_t}")), "{}", r.err);
    // Again: no merge, nothing written.
    let before = position();
    let r = rig.merge(&["--withdraw", &t_s, "--kind", &kind_s]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "nothing on stdout: {}", r.out);
    assert!(r.err.contains(&format!("refused: no_merge:{t} carries no merge marker, so this withdrawal has nothing to take out — nothing was taken out")), "{}", r.err);
    assert_eq!(position(), before, "nothing written");

    // THE WITHDRAWAL TAKEN BACK (skep #870): `--undo T --withdrawal P` puts
    // the marker back as the landing left it, one write; again, nothing to
    // undo, nothing written.
    let r = rig.merge(&["--undo", &t_s, "--withdrawal", &withdrawn_at.to_string(), "--kind", &kind_s]);
    let v = report(&r);
    let unwithdrawn_at = v["position"].as_u64().expect("the write's position");
    assert!(unwithdrawn_at > withdrawn_at, "{v}");
    let landing_again = v["record"].as_str().expect("the landing's record again").to_string();
    assert_eq!(v, json!({"act": "undo", "draft": t_s, "position": unwithdrawn_at, "record": landing_again, "case": "withdrawal", "withdrawal": withdrawn_at, "restored": null}), "the report");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&t_s])));
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["merge"]["at"].as_u64()), (Some(head_s.as_str()), Some("15"), Some(at_t)), "the marker as the landing left it: {meta}");
    assert_eq!(rig.image(&token, &t, 18), m_t, "the words stay");
    assert!(r.err.contains(&format!("put the merge back into {t} at position {unwithdrawn_at}: the withdrawal at position {withdrawn_at} is undone, and the draft carries the merge as it did before it; the record's link is {landing_again}")), "{}", r.err);
    let before = position();
    let r = rig.merge(&["--undo", &t_s, "--withdrawal", &withdrawn_at.to_string(), "--kind", &kind_s]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("refused: nothing_to_undo:nothing to undo: {t} carries a merge again")), "{}", r.err);
    assert_eq!(position(), before, "nothing written");

    // THE LANDING TAKEN BACK after it (skep #964): `--undo T`, with no ack
    // of its own, is typed past the withdrawal's undo — `T`'s words there
    // those at the landing — and puts `T` back as it stood before the merge.
    let r = rig.merge(&["--undo", &t_s, "--kind", &kind_s]);
    let v = report(&r);
    let undone_t = v["position"].as_u64().expect("the write's position");
    assert!(undone_t > unwithdrawn_at, "{v}");
    let replacing_again = v["record"].as_str().expect("the landing's record replaced").to_string();
    assert_eq!(v, json!({"act": "undo", "draft": t_s, "position": undone_t, "record": replacing_again, "case": "marker", "restored": {"at": base_s, "extent": "11"}, "marker": null}), "the report");
    assert_eq!(rig.image(&token, &t, 14), c_t, "T's words before the merge, the ??? kept");
    let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&t_s])));
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["merge"].is_null()), (Some(base_s.as_str()), Some("11"), true), "the base restored, the marker cleared: {meta}");
    assert!(r.err.contains(&format!("took the merge back out of {t} at position {undone_t}: the draft is back to how it stood before the merge, its base is {base} at 11 positions again, and the merge is taken out; the record's link is {replacing_again}")), "{}", r.err);
    session.close().expect("close");
}

/// An undo of a merge landed twice puts the first landing back and says so.
///
/// Skep #964 with #790: the race shape's daughter merged into `S` by
/// `--into S`, then again — the same landing, its record the first's, no
/// `replaced` reported (the mutant that keeps a record of the same key reports
/// one, skep #1153), the
/// marker at the second write, where `--new` finds it standing and says so,
/// writing nothing (skep #980). `--undo S` puts the first landing's marker
/// back as the board stamped it: the report carries it under `marker`, the
/// talk says the merge stands in the draft again with that landing's
/// position, and no record is written, the first landing's standing for it.
/// A second `--undo S`, typed past the first, puts `S` back as staged.
#[test]
fn an_undo_of_a_merge_landed_twice_puts_the_first_landing_back_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind_s = rig.draft().to_string();
    let (d, base, _head, daughter) = rig.race(&session);
    let s = rig.stage(&base);
    let (d_s, s_s, daughter_s) = (d.to_string(), s.to_string(), daughter.to_string());
    let c = rig.image(&token, &s, 11);
    let land = || report(&rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--into", &s_s, "--kind", &kind_s]))["landed"].clone();
    let first = land();
    let marker = sole(&rig.read(&token, &frames::doc_metadata(&[&s_s])))["merge"].clone();
    let second = land();
    assert!(second["position"].as_u64() > first["position"].as_u64() && second["record"] == first["record"], "the premise: the same landing: {second}");
    assert!(second.get("replaced").is_none(), "the same landing replaces nothing of its own: {second}");
    let before = rig.board.health().unwrap().log_position();
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--new", "--kind", &kind_s]);
    assert_eq!(report(&r)["landed"], json!({"draft": s_s, "position": second["position"], "record": first["record"], "head_moved": null, "fresh": false}), "found standing at the second write");
    assert!(
        r.err.contains(&format!(
            "this merge already stands in the draft {s} — it landed at position {}, before this run; nothing was staged or written now; the record's link is {}",
            second["position"],
            first["record"].as_str().unwrap()
        )),
        "found, said as found: {}",
        r.err
    );
    assert_eq!(rig.board.health().unwrap().log_position(), before, "nothing written");
    let r = rig.merge(&["--undo", &s_s, "--kind", &kind_s]);
    let v = report(&r);
    let at = marker["at"].as_u64().expect("the first landing's position");
    assert_eq!(
        (&v["marker"]["at"], &v["marker"]["head"], &v["marker"]["sides"], &v["record"]),
        (&marker["at"], &marker["head"], &marker["sides"], &Value::Null),
        "the first landing's marker, no record: {v}"
    );
    assert_eq!(sole(&rig.read(&token, &frames::doc_metadata(&[&s_s])))["merge"], marker, "the first landing's marker standing again");
    let undone_at = v["position"].as_u64().expect("the write's position");
    assert!(r.err.contains(&format!("took the merge back out of {s} at position {undone_at}: the draft is back to how it stood before the merge, its base is {d}.2 at 15 positions again, and the merge it carried then stands in it again, marked at position {at}; no record was written")), "{}", r.err);
    let r = rig.merge(&["--undo", &s_s, "--kind", &kind_s]);
    let v = report(&r);
    assert_eq!((&v["restored"], &v["marker"]), (&json!({"at": base.to_string(), "extent": "11"}), &Value::Null), "{v}");
    assert_eq!(rig.image(&token, &s, 11), c, "S as staged");
    session.close().expect("close");
}

/// A MERGE'S RECORD AND ITS LINK STAY PRIVATE (skep #893; the merge
/// record's §4, "Its home"): at `--publish`, `--new` and `--undo` each
/// record's link is homed in the journal its atom lies in — a private draft
/// of the claimant's, never its doc 1, each run finding the one journal the
/// first minted by the account's links of the kind — so no link of the kind
/// stands in doc 1, and neither a guest nor a stranger's session finds a
/// record from the daughter or the draft, while the claimant's own find
/// from the daughter answers all three; the same `--publish` again names
/// the same record, nothing written.
#[test]
fn a_merges_record_and_its_link_stay_in_the_private_journal() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind_s = rig.draft().to_string();
    let (d, _, head, daughter) = rig.race(&session);
    let (d_s, daughter_s, head_s) = (d.to_string(), daughter.to_string(), head.to_string());
    let position = || rig.board.health().unwrap().log_position();
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--publish"]);
    let published = report(&r)["landed"]["record"].as_str().expect("the shot's record").to_string();
    let before = position();
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--head", &head_s, "--publish"]);
    assert_eq!(report(&r)["landed"]["record"].as_str(), Some(published.as_str()), "the same record");
    assert_eq!(position(), before, "nothing written twice");
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--head", &head_s, "--new"]);
    let v = report(&r);
    let fresh = v["landed"]["draft"].as_str().expect("the fresh draft").to_string();
    let staged = v["landed"]["record"].as_str().expect("the draft landing's record").to_string();
    let r = rig.merge(&["--undo", &fresh, "--kind", &kind_s]);
    let undone = report(&r)["record"].as_str().expect("the undo's record").to_string();
    let homes: Vec<String> = [&published, &staged, &undone].iter().map(|l| skep_client::address::document_of(l).expect("a link's home")).collect();
    assert!(homes.iter().all(|h| *h == homes[0]), "each run found the account's one journal by its links of the kind, minting none after the first: {homes:?}");
    for link in [&published, &staged, &undone] {
        let home = skep_client::address::document_of(link).expect("a link's home");
        assert_ne!(home, format!("{ACCOUNT}.0.1"), "never doc 1: {link}");
        let atom = sole(&rig.read(&token, &frames::read_link(&[link])))["link"]["slots"][0][0]["start"].as_str().expect("the atom").to_string();
        assert_eq!(skep_client::address::document_of(&atom).as_deref(), Some(home.as_str()), "homed in the journal its atom lies in: {link}");
        let meta = sole(&rig.read(&token, &frames::doc_metadata(&[&home])));
        assert_eq!((meta["published"].as_bool(), meta["owner"].as_str()), (Some(false), Some(ACCOUNT)), "a private draft of the claimant's: {meta}");
    }
    let doc_1 = rig.read(&token, &frames::find_links_ftt_home(&kind_s, &format!("{ACCOUNT}.0.1")));
    assert_eq!(doc_1["addrs"], json!([]), "no link of the kind in doc 1: {doc_1}");
    let (_, stranger) = rig.stranger_account();
    for target in [&daughter_s, &fresh] {
        let find = frames::find_links_ftt(&kind_s, target);
        assert_eq!(rig.board.guest(&find).expect("the guest's read")["addrs"], json!([]), "a guest finds no record from {target}");
        assert_eq!(rig.read(&stranger, &find)["addrs"], json!([]), "a stranger finds no record from {target}");
    }
    let mut own: Vec<String> = rig.read(&token, &frames::find_links_ftt(&kind_s, &daughter_s))["addrs"].as_array().expect("addrs").iter().map(|a| a.as_str().unwrap().to_string()).collect();
    own.sort();
    let mut all = vec![published, staged, undone];
    all.sort();
    assert_eq!(own, all, "the claimant finds every record from the daughter");
    session.close().expect("close");
}

/// THE NEWEST RECORD IS THE ONE WHOSE LINK WAS MINTED LAST (skep #893; the
/// merge record's §4, "Its currency"): `--new` lands in `F`, its record in
/// the account's own journal; `--undo F --journal J0` records the undo in
/// `J0`, a private draft minted before that journal and so at the lower
/// address; and `--new` again finds the undo's record the newest — the
/// report's `prior` — so it stages a fresh draft of its own and lands
/// there, `F` left as the undo put it.
#[test]
fn a_take_back_recorded_in_an_older_journal_leaves_the_key_open() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind_s = rig.draft().to_string();
    let j0 = rig.draft();
    let (d, _, _, daughter) = rig.race(&session);
    let (d_s, daughter_s) = (d.to_string(), daughter.to_string());
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--new"]);
    let v = report(&r);
    let f = v["landed"]["draft"].as_str().expect("F").to_string();
    let first = v["landed"]["record"].as_str().expect("the landing's record").to_string();
    let journal = addr(&skep_client::address::document_of(&first).expect("the account's journal"));
    let last = |a: &Address| a.to_string().rsplit('.').next().unwrap().parse::<u64>().unwrap();
    assert!(last(&j0) < last(&journal), "the premise: J0 {j0} lies below the account's journal {journal}");
    let r = rig.merge(&["--undo", &f, "--kind", &kind_s, "--journal", &j0.to_string()]);
    let undone = report(&r)["record"].as_str().expect("the undo's record").to_string();
    assert_eq!(skep_client::address::document_of(&undone), Some(j0.to_string()), "the undo recorded in J0");
    let f_words = rig.image(&token, &addr(&f), 15);
    assert_eq!(f_words.iter().map(|(_, w)| w.parse::<u64>().unwrap()).sum::<u64>(), 15, "the premise: F back to the head's words, \"the big cat sat\"");
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--kind", &kind_s, "--new"]);
    let v = report(&r);
    assert_eq!(v["prior"]["link"].as_str(), Some(undone.as_str()), "the undo's record, the newest: {}", v["prior"]);
    assert_eq!(v["landed"]["fresh"], json!(true), "{}", v["landed"]);
    let landed_in = v["landed"]["draft"].as_str().expect("the draft");
    assert_ne!(landed_in, f, "a draft of its own: {}", v["landed"]);
    assert_eq!(rig.image(&token, &addr(landed_in), 11), ispans_of(&v), "the fresh draft holds M");
    assert_eq!(rig.image(&token, &addr(&f), 15), f_words, "F as the undo put it");
    session.close().expect("close");
}

/// A landing found standing is reported as found, never as a fresh draft.
///
/// The claimant's `--new` lands in `F_A`. The forker, a sub-account keyed
/// with a file of its own, runs the same `--new`: the claimant's record is
/// the report's `prior`, the trunk owner's records being current over
/// another account's, and the forker's landing is staged in `F_B`, its
/// own, `fresh` true. Run again, the forker's own record is read as the
/// merge lands and its landing answered: `F_B` at the same position,
/// `fresh` false, no fresh draft said and nothing written, while `prior`
/// still names `F_A` (skep #794).
#[test]
fn a_landing_found_standing_for_another_accounts_prior_is_reported_with_nothing_staged() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let kind = rig.draft().to_string();
    let (d, _, head, daughter) = rig.race(&session);
    let (d_s, daughter_s) = (d.to_string(), daughter.to_string());
    let new = ["--doc", d_s.as_str(), "--alternative", daughter_s.as_str(), "--kind", kind.as_str(), "--new"];
    let position = || rig.board.health().unwrap().log_position();
    let v = report(&rig.merge(&new));
    assert_eq!(v["landed"]["fresh"], json!(true), "the premise: the claimant staged F_A: {}", v["landed"]);
    let owners = v["landed"]["draft"].as_str().expect("F_A").to_string();
    // The forker's first ispan: the claimant's record the prior, its own
    // landing staged.
    let forker_store = dir.path().join("forker-store");
    let key = rig.keyed_forker(&forker_store);
    let r = rig.merge_as_forker(&forker_store, &key, &new);
    let v = report(&r);
    assert!(r.err.contains(&format!("merging as principal {FORKER} at account {FORKER_ACCOUNT} with key")), "{}", r.err);
    assert_eq!(v["prior"]["landed"]["draft"].as_str(), Some(owners.as_str()), "the premise: the claimant's record is the prior: {}", v["prior"]);
    assert_eq!(v["landed"]["fresh"], json!(true), "{}", v["landed"]);
    let theirs = v["landed"]["draft"].as_str().expect("F_B").to_string();
    assert_eq!(skep_client::address::account_of(&theirs).as_deref(), Some(FORKER_ACCOUNT), "a draft of the forker's own: {theirs}");
    let at = v["landed"]["position"].as_u64().expect("the landing's position");
    assert!(r.err.contains(&format!("landed in the draft {theirs} at position {at}, a fresh draft staged from {head}")), "{}", r.err);
    // Run again: the forker's own landing, found standing.
    let before = position();
    let r = rig.merge_as_forker(&forker_store, &key, &new);
    let v = report(&r);
    assert_eq!(v["prior"]["landed"]["draft"].as_str(), Some(owners.as_str()), "the prior still the claimant's: {}", v["prior"]);
    assert_eq!((v["landed"]["draft"].as_str(), v["landed"]["position"].as_u64(), v["landed"]["fresh"].clone()), (Some(theirs.as_str()), Some(at), json!(false)), "{}", v["landed"]);
    assert_eq!(position(), before, "nothing staged, nothing written");
    assert!(
        r.err.contains(&format!("this merge already stands in the draft {theirs} — it landed at position {at}, before this run; nothing was staged or written now")),
        "found, said as found: {}",
        r.err
    );
    assert!(!r.err.contains("landed in the draft") && !r.err.contains("fresh draft"), "never said as landed now: {}", r.err);
    session.close().expect("close");
}

/// A stranger's documents are refused, saying what the run did.
///
/// They are a second top-level account's private draft `X` and its private
/// fork `F` of `D.1`, which the claimant may not read. Each `withheld`
/// refusal names the document, and the talk says beside it what the run
/// did, exit 1, nothing on stdout, nothing written: `--fork F` composed
/// nothing; `--into X` composed the merge and merged nothing; `--undo X`
/// took nothing back; `--withdraw X` took nothing out. `X` named as the
/// journal is checked before the shot: `--publish` halts, exit 3, naming
/// the journal and the check it fails, nothing published; the same
/// `--publish` naming no journal lands the next version with its record,
/// and naming `X` again answers that landing, nothing written.
#[test]
fn a_strangers_document_is_refused_with_what_the_ispan_did_and_as_the_journal_before_any_write() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, base, head, daughter) = rig.race(&session);
    let (d_s, daughter_s, head_s) = (d.to_string(), daughter.to_string(), head.to_string());
    let position = || rig.board.health().unwrap().log_position();
    let (x, f) = rig.stranger(&base);
    let x_s = x.to_string();
    let refused = |extra: &[&str], said: &str| {
        let before = position();
        let r = rig.merge(extra);
        assert_eq!(r.code, 1, "{extra:?}: {r:?}");
        assert!(r.out.is_empty(), "{extra:?}: nothing on stdout: {}", r.out);
        assert!(r.err.contains(&format!("the board refused: withheld:{said}")), "{extra:?}: {}", r.err);
        assert_eq!(position(), before, "{extra:?}: nothing written");
        r
    };
    refused(&["--doc", &d_s, "--fork", &f.to_string(), "--kind", &kind], &format!("{f} is not readable to this reader (withheld); nothing was composed"));
    let r = refused(&["--doc", &d_s, "--alternative", &daughter_s, "--into", &x_s, "--kind", &kind], &format!("{x} is not readable to this reader (withheld); the merge was composed, and nothing was merged"));
    assert!(r.err.contains(&format!("composed over the base {base}")), "the composition said before the landing's refusal: {}", r.err);
    refused(&["--undo", &x_s, "--kind", &kind], &format!("{x} is not readable to this reader (withheld); nothing was taken back"));
    refused(&["--withdraw", &x_s, "--kind", &kind], &format!("{x} is not readable to this reader (withheld); nothing was taken out"));

    // The journal, checked before the shot: the stranger's draft refused,
    // nothing published.
    let member = format!("{d}.3");
    let publishes = rig.publishes_under(&token, &d);
    let before = position();
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--publish", "--journal", &x_s, "--kind", &kind]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "no report: {}", r.out);
    assert!(r.err.contains(&format!("the journal {x} is not readable to this merger (withheld), so the merge cannot land")), "{}", r.err);
    assert!(r.err.contains("act: name as the journal a draft this account owns, or none for the account's own; nothing was written"), "{}", r.err);
    assert!(!r.err.contains("nothing was composed") && !r.err.contains("fault in this library"), "{}", r.err);
    assert_eq!(position(), before, "nothing written");
    assert_eq!(rig.publishes_under(&token, &d), publishes, "nothing published");
    // Naming no journal, the next version lands with its record; naming the
    // stranger's draft again, the standing landing is answered, nothing
    // written and no journal checked by the landing.
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--head", &head_s, "--publish", "--kind", &kind]);
    let v = report(&r);
    assert_eq!(v["landed"]["member"].as_str(), Some(member.as_str()), "the next version: {}", v["landed"]);
    let link = v["landed"]["record"].as_str().expect("the record's link").to_string();
    assert_eq!(rig.read(&token, &frames::find_links_ftt(&kind, &daughter_s))["addrs"], json!([link]), "the record found from the daughter");
    assert_eq!(rig.publishes_under(&token, &d), publishes + 1, "one version published");
    let before = position();
    let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--head", &head_s, "--publish", "--journal", &x_s, "--kind", &kind]);
    let v = report(&r);
    assert_eq!((v["landed"]["member"].as_str(), v["landed"]["record"].as_str()), (Some(member.as_str()), Some(link.as_str())), "the standing landing: {}", v["landed"]);
    assert_eq!(position(), before, "nothing written twice");
    session.close().expect("close");
}

/// A window withheld in the text the line rule reads is refused by name.
///
/// The base `D.1` is a window onto `W` — "cc", a private draft of a
/// sub-account beside the forker's — then "de\n"; the head `D.2` adds "X"
/// at the document's start and the daughter `D.1.1` "Y" right after the
/// window, so the merge reads the window to tell whether the two meet at a
/// line's edge. The claimant, who reads `W`, composes two `line` gaps. The
/// forker, who does not, is refused with no switch, with `--no-dedup` and
/// with `--retype`: `withheld`, the library's words naming `W`, the place
/// the claimant's report names — the first gap's `after`, the second's
/// `before` — and the ways on, then "nothing was composed", exit 1,
/// nothing on stdout and nothing written (skep #1174).
#[test]
fn a_window_withheld_in_the_text_the_line_rule_reads_is_refused_naming_its_place_and_the_ways_on() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let kind = rig.draft().to_string();
    let forker_store = dir.path().join("forker-store");
    let key = rig.keyed_forker(&forker_store);
    let w = rig.siblings_draft("cc");
    let d = rig.document(&session);
    let base = rig.shot(&session, &d, None, &[Staged::Window { origin: &w, from: 1, width: 2 }, Staged::Fresh { text: "de\n" }]);
    assert_eq!(base.to_string(), format!("{d}.1"), "the birth version");
    let head = rig.shot(&session, &d, Some((&base, 5)), &[Staged::Fresh { text: "X" }, Staged::Window { origin: &w, from: 1, width: 2 }, Staged::Own { from: 1, text: "de\n" }]);
    assert_eq!(head.to_string(), format!("{d}.2"), "the trunk's next member");
    let daughter = rig.shot(&session, &d, Some((&base, 5)), &[Staged::Window { origin: &w, from: 1, width: 2 }, Staged::Fresh { text: "Y" }, Staged::Own { from: 1, text: "de\n" }]);
    assert_eq!(daughter.to_string(), format!("{d}.1.1"), "the base's daughter");
    let (d_s, daughter_s) = (d.to_string(), daughter.to_string());
    let merge = ["--doc", d_s.as_str(), "--alternative", daughter_s.as_str(), "--kind", kind.as_str()];
    // The premise: the claimant reads `W`, and the rule fires.
    let v = report(&rig.merge(&merge));
    let kinds: Vec<&str> = v["gaps"].as_array().expect("gaps").iter().map(|g| g["kind"].as_str().expect("a kind")).collect();
    assert_eq!(kinds, ["line", "line"], "the premise: the rule reads the window: {}", v["gaps"]);
    let start = format!("{d}.0.1.1");
    assert_eq!(
        (&v["gaps"][0]["after"], v["gaps"][1]["before"].as_str()),
        (&json!(null), Some(start.as_str())),
        "the premise: the pair's place: {}",
        v["gaps"]
    );
    let words = Refusal::LineTextWithheld { doc: w.clone(), after: None, before: Some(addr(&start)) }.to_string();
    let position = || rig.board.health().unwrap().log_position();
    for switch in [&[][..], &["--no-dedup"][..], &["--retype"][..]] {
        let at = position();
        let mut args = merge.to_vec();
        args.extend_from_slice(switch);
        let r = rig.merge_as_forker(&forker_store, &key, &args);
        assert_eq!(r.code, 3, "{switch:?}: {r:?}");
        assert!(r.out.is_empty(), "{switch:?}: nothing on stdout: {}", r.out);
        assert!(r.err.contains(&format!("refused: withheld:{words}; nothing was composed")), "{switch:?}: {}", r.err);
        assert_eq!(position(), at, "{switch:?}: nothing written");
    }
    session.close().expect("close");
}

/// A removal inside a line beside an addition right after its break asks,
/// naming the removal (skep #1176).
///
/// The base `D.1` is "the cat\nsat\n"; the head `D.2` removes "ca"
/// (`D·5–6`) inside line 1 and the daughter `D.1.1` adds "big " right after
/// its break, `D·8`. The report holds one `line` gap, unsettled, after
/// `D·8`, its default its own place, naming the head's removal between
/// `D·4` and `D·7` under `removed` — the record's gap the same — and M is
/// the composition the rule leaves as it was, "the t\nbig sat\n"; the talk
/// names the removal beside the gap and says it stands whatever is chosen.
/// `keep:0`, the remover's side, reads as that side does there, with no words
/// of the daughter's, and `both` as the merge was laid; each settles the gap.
/// `omit` with `--publish`, the agent's, lands "the t\nsat\n", the removal standing and the gap still naming it (the mutant
/// that weighs no removal reports no gap).
#[test]
fn a_removal_inside_a_line_beside_an_addition_after_its_break_asks_naming_the_removal() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let d = rig.document(&session);
    let base = rig.shot(&session, &d, None, &[Staged::Fresh { text: "the cat\nsat\n" }]);
    assert_eq!(base.to_string(), format!("{d}.1"), "the birth version");
    let head = rig.shot(&session, &d, Some((&base, 12)), &[Staged::Own { from: 1, text: "the " }, Staged::Own { from: 7, text: "t\nsat\n" }]);
    assert_eq!(head.to_string(), format!("{d}.2"), "the trunk's next member");
    let daughter = rig.shot(&session, &d, Some((&base, 12)), &[Staged::Own { from: 1, text: "the cat\n" }, Staged::Fresh { text: "big " }, Staged::Own { from: 9, text: "sat\n" }]);
    assert_eq!(daughter.to_string(), format!("{d}.1.1"), "the base's daughter");
    let (d_s, daughter_s) = (d.to_string(), daughter.to_string());
    let merge = ["--doc", d_s.as_str(), "--alternative", daughter_s.as_str(), "--kind", kind.as_str()];
    let at = |n: u64| format!("{d}.0.1.{n}");
    let position = || rig.board.health().unwrap().log_position();
    let before = position();
    let r = rig.merge(&merge);
    let v = report(&r);
    let removed = json!([{"side": 0, "after": at(4), "before": at(7)}]);
    let gaps = v["gaps"].as_array().expect("gaps");
    assert_eq!(gaps.len(), 1, "one place asks: {gaps:?}");
    let gap = &gaps[0];
    assert_eq!((gap["kind"].as_str(), gap["settled"].as_bool(), gap["resolved_by"].is_null()), (Some("line"), Some(false), true), "{gap}");
    assert_eq!((gap["after"].as_str(), gap["before"].as_str()), (Some(at(8).as_str()), Some(at(9).as_str())), "{gap}");
    assert_eq!(gap["default"].as_str(), Some(format!("after:{}", at(8)).as_str()), "{gap}");
    assert_eq!(gap["removed"], removed, "the removal named: {gap}");
    assert_eq!(v["record"]["gaps"][0]["removed"], removed, "the record names it: {}", v["record"]);
    let words = gap["ispans"][0]["i_start"].as_str().expect("the daughter's words").to_string();
    assert_eq!(ispans_of(&v), vec![(at(1), "4".into()), (at(7), "2".into()), (words, "4".into()), (at(9), "4".into())], "the t, then big sat");
    assert_eq!(position(), before, "composing writes nothing");
    let named = format!(
        "1 place needs a choice: gap 1 (line) after {}, beside the words side 0 removed between {} and {}, default after:{} — the removal stands whatever is chosen",
        at(8),
        at(4),
        at(7),
        at(8)
    );
    assert!(r.err.contains(&named), "the gap and its removal named: {}", r.err);
    // The remover's side kept, or both: what each side of the merge has there, by the
    // command as by the tools. The removal stands by either.
    let removers = vec![(at(1), "4".into()), (at(7), "6".into())];
    for (choice, reads) in [("1=keep:0", removers), ("1=both", ispans_of(&v))] {
        let mut args = merge.to_vec();
        args.extend_from_slice(&["--resolve", choice]);
        let r = rig.merge(&args);
        let kept = report(&r);
        assert_eq!((&kept["ignored"], &kept["gaps"][0]["settled"]), (&json!([]), &json!(true)), "{choice}: {}", r.err);
        assert_eq!(ispans_of(&kept), reads, "{choice}");
    }
    // Omitted and published as the agent: the daughter's words out, the
    // removal standing.
    let mut args = merge.to_vec();
    let as_of = v["as_of"].to_string();
    args.extend_from_slice(&["--as-of", &as_of, "--resolve", "1=omit", "--publish"]);
    let r = rig.merge(&args);
    let v = report(&r);
    let member = addr(v["landed"]["member"].as_str().expect("the member"));
    assert_eq!(member.to_string(), format!("{d}.3"), "the trunk's next member");
    let expected = vec![(at(1), "4".into()), (at(7), "6".into())];
    assert_eq!(ispans_of(&v), expected, "the t, then sat");
    assert_eq!(rig.image(&token, &member, 10), expected, "the member holds the removal and not the words");
    let gap = &v["gaps"][0];
    assert_eq!((gap["placed"].as_str(), gap["resolved_by"].as_str(), &gap["removed"]), (Some("omitted"), Some("agent"), &removed), "{gap}");
    assert_eq!(v["ignored"], json!([]));
    session.close().expect("close");
}

/// A published journal is refused in the command's words, before any write.
///
/// `D`, the published trunk, and the account's doc 1, born published, are
/// each named as the journal. With no landing flag the composition's talk
/// says the fact after its own line and the report is printed, exit 0; with
/// `--publish` and with `--new` the talk says it, then the board's refusal
/// `published_target` in the command's words, exit 1, nothing on stdout,
/// nothing written and nothing published — never the library's own fault.
/// `--undo` of a merge `--new` landed is refused the same naming `D`,
/// nothing taken back.
#[test]
fn a_published_journal_is_refused_in_the_commands_words_before_any_write() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let session = rig.session();
    let token = session.token().clone();
    let kind = rig.draft().to_string();
    let (d, base, head, daughter) = rig.race(&session);
    let (d_s, daughter_s, head_s) = (d.to_string(), daughter.to_string(), head.to_string());
    let doc1 = format!("{ACCOUNT}.0.1");
    let position = || rig.board.health().unwrap().log_position();
    let refusal = |journal: &str, undone: &str| {
        format!("refused: published_target:{journal} is published, and a merge record is kept only in a private document — {undone} and nothing was written. Name a private document of yours with --journal, or leave --journal out to use your private journal.")
    };
    for journal in [d_s.as_str(), doc1.as_str()] {
        let clause = format!("{journal} is published, and a merge record is kept only in a private document — landing this merge there is refused");
        let before = position();
        let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--head", &head_s, "--journal", journal, "--kind", &kind]);
        report(&r);
        let composed = r.err.find(&format!("composed over the base {base}")).unwrap_or_else(|| panic!("the composition said: {}", r.err));
        let said = r.err.find(&clause).unwrap_or_else(|| panic!("{journal}: the fact said before any landing: {}", r.err));
        assert!(composed < said, "{journal}: after the composition's line: {}", r.err);
        assert_eq!(position(), before, "{journal}: nothing written");
        for landing in ["--publish", "--new"] {
            let (before, publishes) = (position(), rig.publishes_under(&token, &d));
            let r = rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--head", &head_s, landing, "--journal", journal, "--kind", &kind]);
            assert_eq!(r.code, 3, "{journal} {landing}: {r:?}");
            assert!(r.out.is_empty(), "{journal} {landing}: no report: {}", r.out);
            let said = r.err.find(&clause).unwrap_or_else(|| panic!("{journal} {landing}: the fact said: {}", r.err));
            let refused = r.err.find(&refusal(journal, "nothing was merged")).unwrap_or_else(|| panic!("{journal} {landing}: the refusal in the command's words: {}", r.err));
            assert!(said < refused, "{journal} {landing}: the fact, then the refusal: {}", r.err);
            assert!(!r.err.contains("fault in this library"), "{journal} {landing}: {}", r.err);
            assert_eq!(position(), before, "{journal} {landing}: nothing written");
            assert_eq!(rig.publishes_under(&token, &d), publishes, "{journal} {landing}: nothing published");
        }
    }
    // A take-back names a published journal: refused before its one write.
    let v = report(&rig.merge(&["--doc", &d_s, "--alternative", &daughter_s, "--head", &head_s, "--new", "--kind", &kind]));
    let draft = v["landed"]["draft"].as_str().expect("the fresh draft").to_string();
    let before = position();
    let r = rig.merge(&["--undo", &draft, "--journal", &d_s, "--kind", &kind]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "no report: {}", r.out);
    assert!(r.err.contains(&refusal(&d_s, "nothing was taken back")), "{}", r.err);
    assert_eq!(position(), before, "nothing taken back, nothing written");
    session.close().expect("close");
}

/// A merge that publishes writes the version with its claim on the one it took in, and its
/// record in a private journal: what is public of it reads signed for anybody, by
/// `skep_client::verify::reader`.
#[test]
fn what_a_merge_publishes_reads_signed_for_anybody() {
    use crate::signed::sweep;
    use skep_client::verify::reader::Reader;
    use skep_client::verify::word::{Covers, Word};
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Rig::new(dir.path());
    // It waits for a board that is slow to answer on a busy machine.
    rig.board = Board::new(Origin::parse(&rig.origin).unwrap(), PlainHttp::patient());
    let session = rig.session();
    let kind = rig.draft().to_string();
    let (d, _, _, daughter) = rig.race(&session);
    let v = report(&rig.merge(&["--doc", &d.to_string(), "--alternative", &daughter.to_string(), "--kind", &kind, "--publish"]));
    let member = v["landed"]["member"].as_str().expect("the member");
    let judged = Reader::new(&rig.board, None).word_of(member).unwrap();
    let Word::Signed(signed) = &judged.word else { panic!("{judged:?}") };
    let Covers::Publication(covered) = &signed.covers else { panic!("{judged:?}") };
    assert_eq!(covered.links.iter().map(|link| link.address.as_str()).collect::<Vec<_>>(), [v["landed"]["claims"][0].as_str().unwrap()]);
    let claim = skep_client::derive::records::credential_records(&rig.board, ACCOUNT, &[]).unwrap().claim_entry.expect("the claim");
    for class in [None, Some(session.token())] {
        let swept = sweep::sweep(&rig.board, class, claim);
        assert!(swept.publications >= 4 && swept.rode >= 1, "{swept:?}");
    }
    session.close().unwrap();
}
