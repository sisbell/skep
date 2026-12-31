//! THE DEVICE RECOVERY (`client.md` §4a.2 R0–R6; AUTH-5.60 steps 1–2;
//! AUTH-5.47): the kept file imported, the new key enrolled, the lost one
//! retired, the session closed, the binding appended; the resume at R4 off
//! `key_set`; the paper path; the artifact's facts against the board before
//! any `/challenge`; "I hold neither"; the store path refused; a typed path
//! that names no file never said back; the keyless and `claimant == null`
//! halts; the agent's containment act — and THE STOLEN ARM with its re-read
//! rounds and the recovery read.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use skep_client::board::{Board, KeySetAnswer, Scope};
use skep_client::ceremony::accept::{accept, AcceptOptions};
use skep_client::ceremony::claim::{hosted, HostedOutcome};
use skep_client::ceremony::first_session::document_present;
use skep_client::ceremony::handoff::{handoff, HandoffOptions, HandoffOutcome};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::ceremony::recover::{recover, RecoverOptions};
use skep_client::derive::principal_of;
use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::person::scripted::{Script, Scripted};
use skep_client::person::KeptOrPlaced;
use skep_client::sheet::{Facts, KeyFile, Label, Seed};
use skep_client::sign::signer_from_seed;
use skep_client::store::FileStore;
use skep_client::Origin;
use skep_identity::{encode_enroll, Enrollment, Fingerprint};
use skep_signature::HybridSigner;

use crate::common::{anchor_file, board, claim, claimed_in, entry_of, fill_to_the_cap, fp_of, key_file, keygen, recording_board, spawn, wire_delegate, wire_enroll, wire_retire, wire_session, Hooked};

fn options(anchor: Option<std::path::PathBuf>, stolen: Option<bool>) -> RecoverOptions {
    RecoverOptions { principal: 1, anchor, lost: vec![], stolen, anchor_lost: false, anchor_out: vec![], paper: false, host_name: "testhost".into(), date: "2026-10-04".into() }
}

/// A claimed board with the device key LOST: the old file copied aside,
/// removed from the store, a fresh key generated.
struct Loss {
    dir: tempfile::TempDir,
    sd: skepd::Skepd,
    store: FileStore,
    old: KeyFile,
    old_fp: Fingerprint,
    new_fp: Fingerprint,
    anchors: std::path::PathBuf,
}

fn lose_the_device() -> Loss {
    let dir = tempfile::tempdir().unwrap();
    let (sd, store, old_fp) = claimed_in(dir.path(), false);
    let anchors = dir.path().join("anchors");
    let old = key_file(&store, &old_fp);
    std::fs::remove_file(store.key_path(&old_fp)).unwrap();
    let new_fp = keygen(&store, "notebook again");
    Loss { dir, sd, store, old, old_fp, new_fp, anchors }
}

/// R0–R6 on the LOST arm with the kept file: the enrollment preview, the
/// one default retirement, the close, the binding; then a run interrupted
/// after R3 RESUMES at R4 off `key_set`.
#[test]
fn the_device_recovery_enrolls_the_new_key_retires_the_lost_one_and_resumes_at_r4() {
    let l = lose_the_device();
    let (board, log) = recording_board(crate::common::origin_of(l.sd.port()));
    let (kept, kept_file) = anchor_file(&l.anchors, "a");
    let script = vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::Confirm(true), Script::Confirm(true)];
    let mut person = Scripted::new(script);
    let done = recover(&board, &l.store, &mut person, &options(Some(kept.clone()), Some(false))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let lines = log.lock().unwrap().clone();
    let t = person.transcript.join("\n");
    assert_eq!((done.facts.account.as_str(), done.facts.principal), ("1.0.1", 1));
    assert_eq!(done.enrolled, vec![l.new_fp]);
    assert_eq!(done.retired, vec![l.old_fp]);
    assert!(!done.containment);
    // R0's order: the admitted read priced before the first face.
    assert!(person.said("AUTH-5.68 (cost)"), "{t}");
    // R1: whose account, kept-or-placed, the other paper.
    assert!(person.said("is this account your OWN"), "{t}");
    assert!(person.said("SECRET kept-or-placed") && person.said("PLACED copy is DESTROYED"), "{t}");
    assert!(person.said("is that paper still held?"), "{t}");
    assert!(person.said(&format!("anchor {} ({}) imported: fingerprint first", kept_file.fingerprint, kept_file.label.as_deref().unwrap())), "{t}");
    // R3: the enrollment preview names the account, the artifact's label,
    // the fingerprint and label to be enrolled.
    assert!(person.said("ENROLLMENT PREVIEW") && person.said("under the anchor") && person.said("notebook again"), "{t}");
    // R4: the default retirement with the four clauses and the label.
    assert!(person.said("the DEFAULT: the one enrolled non-anchor fingerprint this store does not hold"), "{t}");
    for clause in ["AUTH-5.46 (1)", "AUTH-5.46 (2)", "AUTH-5.46 (3)", "AUTH-5.46 (4)"] {
        assert!(person.said(clause), "{clause} missing:\n{t}");
    }
    assert!(person.said("label: notebook"), "the lost key's label from the records (AUTH-5.69):\n{t}");
    // The set.
    let KeySetAnswer::Set(set) = board.key_set("1.0.1").unwrap() else { panic!() };
    assert!(set.enrolled(&l.new_fp).is_some_and(|e| !e.anchor));
    assert!(set.retired(&l.old_fp).is_some());
    assert_eq!(set.enrolled.iter().filter(|e| e.anchor).count(), 2, "both anchors stand");
    // R5: the session CLOSED after the last write; the kept file retained.
    let last_op = lines.iter().rposition(|l| l.starts_with("POST /op ")).unwrap();
    let close = lines.iter().rposition(|l| l == "POST /session/close").unwrap();
    assert!(close > last_op, "the close after the last write: {lines:?}");
    assert!(kept.is_file(), "the KEPT artifact is retained");
    assert!(person.said("the imported seed dropped"), "{t}");
    // R6: the binding appended, the newest line for the pair.
    assert_eq!(l.store.enrollment_for(board.dialed(), 1).unwrap().map(|(_, fp)| fp), Some(l.new_fp));
    assert!(person.said("THE EXPECTED END: sign in with the new key"), "{t}");
    // The new key signs in.
    handshake(&board, Scope::Content, &key_file(&l.store, &l.new_fp).signer(), 1, Site::Session).expect("the new key").close().unwrap();

    // THE RESUME: a second board, the new key enrolled by hand (R3 done),
    // the walk re-run resumes at R4.
    let l2 = lose_the_device();
    let board2 = board_of(&l2);
    let (kept2, kept_file2) = anchor_file(&l2.anchors, "a");
    let anchor = kept_file2.signer();
    let token = wire_session(&board2, 1, &anchor);
    wire_enroll(&board2, &token, &anchor, "1.0.1.0.1", "1.0.1", &[entry_of(&key_file(&l2.store, &l2.new_fp), "notebook again")]).expect("R3 by hand");
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::Confirm(true)]);
    let done = recover(&board2, &l2.store, &mut person, &options(Some(kept2), Some(false))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    assert!(person.said("the enrollment stands done, read off `key_set`"), "{}", person.transcript.join("\n"));
    assert!(!person.said("ENROLLMENT PREVIEW"), "no second enrollment");
    assert_eq!(done.retired, vec![l2.old_fp]);
    let KeySetAnswer::Set(set) = board2.key_set("1.0.1").unwrap() else { panic!() };
    assert_eq!(set.enrolled.iter().filter(|e| !e.anchor).count(), 1, "one device key, no second enrollment");
}

fn board_of(l: &Loss) -> skep_client::board::Board {
    board(l.sd.port())
}

/// The PAPER path: the 64 hex typed from the print with a fingerprint
/// prefix, the facts confirmed against the paper; a wrong re-type re-scans.
#[test]
fn the_paper_path_types_the_hex_and_a_prefix() {
    let l = lose_the_device();
    let board = board_of(&l);
    let (_, kept) = anchor_file(&l.anchors, "a");
    let seed_hex = kept.seed_hex();
    let prefix = kept.fingerprint.to_hex()[..8].to_string();
    let script = vec![
        Script::YesNo(true),
        Script::ImportTyped { seed_hex: "00".repeat(32), fingerprint_prefix: prefix.clone() },
        Script::ImportTyped { seed_hex: seed_hex.clone(), fingerprint_prefix: "abcdef".into() },
        Script::ImportTyped { seed_hex, fingerprint_prefix: prefix },
        Script::YesNo(true),
        Script::YesNo(true),
        Script::Confirm(true),
        Script::Confirm(true),
    ];
    let mut person = Scripted::new(script);
    let done = recover(&board, &l.store, &mut person, &options(None, Some(false))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let t = person.transcript.join("\n");
    assert_eq!(person.transcript.iter().filter(|l| l.contains("re-scan")).count(), 2, "a wrong seed and a short/wrong prefix each re-scan:\n{t}");
    assert!(person.said("the paper should name account 1.0.1, principal 1"), "the typed path's facts confirmed (AUTH-5.22):\n{t}");
    assert_eq!(done.enrolled, vec![l.new_fp]);
    assert!(person.said("the paper stays the kept artifact"), "{t}");
}

/// AUTH-5.22: the artifact's facts disagree with `--board`/n ⇒ a halt naming
/// both before any `/challenge`; "I hold neither" ⇒ the no-artifact face
/// with its fork, nothing written; a path inside the store refused; the
/// KEYLESS halt names the two commands in order; `claimant == null` names
/// `skep claim`.
#[test]
fn the_import_halts_name_their_state_and_spend_no_nonce() {
    let l = lose_the_device();
    let (board, log) = recording_board(crate::common::origin_of(l.sd.port()));
    // Another board's anchor file.
    let other = KeyFile::new(Seed::fresh(), true, Some(Label::new("elsewhere").unwrap()), Some(&Facts { account: "1.0.1".into(), principal: 9, origin: skep_client::Origin::parse("http://127.0.0.1:9").unwrap() }));
    let other_path = l.dir.path().join("other.skep-key");
    std::fs::write(&other_path, other.to_json()).unwrap();
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept)]);
    let err = recover(&board, &l.store, &mut person, &options(Some(other_path), Some(false))).expect_err("the facts disagree");
    assert!(err.to_string().contains("principal 9") && err.to_string().contains("http://127.0.0.1:9") && err.to_string().contains("the address/principal read is made off the artifact before any `/challenge`"), "{err}");
    assert!(!log.lock().unwrap().iter().any(|l| l.starts_with("GET /challenge")), "no nonce spent: {:?}", log.lock().unwrap());
    // "I hold neither" — the no-artifact face, DESTROYED: the three acts.
    let before = board.health().unwrap().log_position();
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::ImportNeither, Script::YesNo(true)]);
    let err = recover(&board, &l.store, &mut person, &options(None, Some(false))).expect_err("no artifact");
    let text = err.to_string();
    assert!(person.said("NO ARTIFACT") && person.said("senior credentials nobody holds"), "{}", person.transcript.join("\n"));
    assert!(text.contains("DESTROYED") && text.contains("ENROLL A SECOND DEVICE NOW") && text.contains("COPY THE VOLUME") && text.contains("this client does not perform them"), "{text}");
    assert!(text.contains("a `delegate` from 0"), "the bootstrap tier names the OPS: {text}");
    assert_eq!(board.health().unwrap().log_position(), before, "nothing written");
    // FINDABLE.
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::ImportNeither, Script::YesNo(false)]);
    let err = recover(&board, &l.store, &mut person, &options(None, Some(false))).expect_err("findable");
    assert!(err.to_string().contains("FINDABLE") && err.to_string().contains("abandon this account"), "{err}");
    // A path INSIDE the store.
    let (kept, _) = anchor_file(&l.anchors, "a");
    let inside = l.store.root().join("anchor.skep-key");
    std::fs::copy(&kept, &inside).unwrap();
    let mut person = Scripted::new(vec![Script::YesNo(true)]);
    let err = recover(&board, &l.store, &mut person, &options(Some(inside.clone()), Some(false))).expect_err("inside the store");
    assert!(err.to_string().contains("lies inside the key store"), "{err}");
    assert!(!person.said("SECRET kept-or-placed"), "refused ahead of the kept-or-placed question");
    std::fs::remove_file(inside).unwrap();
    // KEYLESS at R0: the two commands in order.
    let empty = FileStore::open(l.dir.path().join("empty"));
    let mut person = Scripted::new(vec![]);
    let err = recover(&board, &empty, &mut person, &options(Some(kept.clone()), Some(false))).expect_err("keyless");
    let text = err.to_string();
    assert!(text.contains("holds no device key"), "{text}");
    let (a, b) = (text.find("skep keygen").unwrap(), text.find("then `skep recover`").unwrap());
    assert!(a < b, "keygen then recover: {text}");
    // `claimant == null` ⇒ `skep claim`.
    let dir2 = tempfile::tempdir().unwrap();
    let sd2 = spawn(&dir2.path().join("board"), false);
    let board2 = crate::common::board(sd2.port());
    let store2 = FileStore::open(dir2.path().join("store"));
    keygen(&store2, "fresh");
    let mut person = Scripted::new(vec![]);
    let err = recover(&board2, &store2, &mut person, &options(Some(kept), Some(false))).expect_err("unclaimed");
    assert!(err.to_string().contains("UNCLAIMED") && err.to_string().contains("run `skep claim`"), "{err}");
}

/// "An agent's" at R1 ⇒ R3 refuses the enrollment and OFFERS the containment
/// act (AUTH-5.64's anchored arm); taken, the non-anchor set is retired and
/// nothing enrolled; `inc(A, 1)` is NOT delegated (the setup state never
/// runs — RULED 2026-10-04).
#[test]
fn an_agents_account_takes_the_containment_act_and_enrolls_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let sd = spawn(&dir.path().join("board"), false);
    let board = board(sd.port());
    // A hosted account: two custody anchors and a working device key, no
    // agent space (the hosted cascade runs none).
    let working = signer_from_seed(&[31; 32]);
    let a = KeyFile::new(Seed::fresh(), true, Some(Label::new("custody a").unwrap()), None);
    let b = KeyFile::new(Seed::fresh(), true, Some(Label::new("custody b").unwrap()), None);
    let payload = encode_enroll(&[
        Enrollment::new(a.public.clone(), true, Some("custody a".into())).unwrap(),
        Enrollment::new(b.public.clone(), true, Some("custody b".into())).unwrap(),
        Enrollment::new(HybridSigner::public_key(&working).clone(), false, Some("agent host".into())).unwrap(),
    ]);
    let HostedOutcome::Claimed(_) = hosted(&board, payload.as_bytes(), 1).unwrap() else { panic!() };
    let sheet = dir.path().join("custody-a.skep-key");
    std::fs::write(&sheet, a.to_json()).unwrap();
    // The owner's store holds a fresh device key of its own.
    let store = FileStore::open(dir.path().join("owner"));
    let own_fp = keygen(&store, "owner laptop");
    let script = vec![Script::YesNo(false), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::YesNo(true), Script::Confirm(true)];
    let mut person = Scripted::new(script);
    let done = recover(&board, &store, &mut person, &options(Some(sheet), Some(false))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let t = person.transcript.join("\n");
    assert!(done.containment && done.enrolled.is_empty());
    assert_eq!(done.retired, vec![fp_of(&working)]);
    assert!(person.said("THE ENROLLMENT IS REFUSED") && person.said("RETIRE THE NON-ANCHOR SET AND ENROLL NOTHING"), "{t}");
    let KeySetAnswer::Set(set) = board.key_set("1.0.1").unwrap() else { panic!() };
    assert!(set.enrolled.iter().all(|e| e.anchor), "the non-anchor set is retired");
    assert!(set.enrolled(&own_fp).is_none() && set.retired(&own_fp).is_none(), "the owner's key never enters the agent's set");
    assert_eq!(principal_of(&board, "1.0.1.1").unwrap(), None, "inc(A, 1) is NOT delegated: the setup state never ran");
    assert!(store.enrollment_for(board.dialed(), 1).unwrap().is_none(), "no binding appended");
    // Declined: nothing written.
    let mut person = Scripted::new(vec![Script::YesNo(false), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::YesNo(false)]);
    let sheet_b = dir.path().join("custody-b.skep-key");
    std::fs::write(&sheet_b, b.to_json()).unwrap();
    let err = recover(&board, &store, &mut person, &options(Some(sheet_b), Some(false))).expect_err("declined");
    assert!(err.to_string().contains("containment act was declined"), "{err}");
}

/// The daemon, asked for no past state: every read of one is answered as a
/// board answers it that keeps none, its history reclaimed to its head.
///
/// The walk reads the account's records again after each retirement, and the
/// position of each by bisecting the board's past; where a walk of sixteen
/// retirements goes by the keys' labels alone, that is most of its time.
pub(crate) struct NoPast(pub(crate) PlainHttp);

impl Dialer for NoPast {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        if req.path == "/op-at" {
            return Ok(Response { status: 410, headers: Headers::default(), body: br#"{"error":"history_reclaimed","floor":1000000}"#.to_vec() });
        }
        self.0.exchange(origin, req)
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn std::io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.0.stream(origin, head, body, on_interim)
    }
}

/// A hosted agent's account: its custody sheet, both custody anchors and the
/// keys `working`, and the owner's store with a device key of its own.
fn hired(working: &[HybridSigner]) -> (tempfile::TempDir, skepd::Skepd, Board, FileStore, std::path::PathBuf, [KeyFile; 2]) {
    let dir = tempfile::tempdir().unwrap();
    let sd = spawn(&dir.path().join("board"), false);
    let board = board(sd.port());
    let anchors = ["custody a", "custody b"].map(|label| KeyFile::new(Seed::fresh(), true, Some(Label::new(label).unwrap()), None));
    let mut entries: Vec<Enrollment> = anchors.iter().map(|anchor| Enrollment::new(anchor.public.clone(), true, anchor.label.as_ref().map(|label| label.as_str().to_string())).unwrap()).collect();
    entries.extend(working.iter().enumerate().map(|(k, key)| Enrollment::new(HybridSigner::public_key(key).clone(), false, Some(format!("agent host {k}"))).unwrap()));
    let HostedOutcome::Claimed(_) = hosted(&board, encode_enroll(&entries).as_bytes(), 1).unwrap() else { panic!() };
    let sheet = dir.path().join("custody-a.skep-key");
    std::fs::write(&sheet, anchors[0].to_json()).unwrap();
    let board = Board::new(board.dialed().clone(), NoPast(PlainHttp::patient()));
    let store = FileStore::open(dir.path().join("owner"));
    keygen(&store, "owner laptop");
    (dir, sd, board, store, sheet, anchors)
}

/// The script of the containment act with `confirmations` retirements.
fn containing(confirmations: usize) -> Vec<Script> {
    let mut script = vec![Script::YesNo(false), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::YesNo(true)];
    script.extend((0..confirmations).map(|_| Script::Confirm(true)));
    script
}

/// THE CONTAINMENT RETIRES EVERY DEVICE KEY AN ACCOUNT MAY HOLD: fourteen
/// beside the two custody anchors, sixteen in all, the most one set takes. All
/// fourteen are retired, each at its own preview, the anchors left, and the
/// walk says contained, with no warning.
#[test]
fn an_agents_account_at_the_boards_bound_of_keys_is_contained_whole() {
    let working: Vec<HybridSigner> = (0..14).map(|k| signer_from_seed(&[60 + k; 32])).collect();
    let (_dir, _sd, board, store, sheet, _) = hired(&working);
    let mut person = Scripted::new(containing(14));
    let done = recover(&board, &store, &mut person, &options(Some(sheet), Some(false))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let t = person.transcript.join("\n");
    let (mut retired, mut held) = (done.retired.clone(), working.iter().map(fp_of).collect::<Vec<_>>());
    retired.sort_by_key(Fingerprint::to_hex);
    held.sort_by_key(Fingerprint::to_hex);
    assert_eq!(retired, held, "{t}");
    let KeySetAnswer::Set(set) = board.key_set("1.0.1").unwrap() else { panic!() };
    assert_eq!((set.enrolled.len(), set.enrolled.iter().filter(|e| e.anchor).count(), set.retired.len()), (2, 2, 14), "two anchors left");
    assert!(person.said("contained: 14 non-anchor key(s) retired") && !person.said("NOT CONTAINED"), "{t}");
    assert!(done.containment && done.warnings.is_empty(), "{:?}", done.warnings);
}

/// The daemon, every request to it counted.
///
/// A past state never changes, so one asked for again is answered as it was:
/// the count is the walk's, and the time is not.
struct Counting {
    http: PlainHttp,
    past: Mutex<HashMap<Vec<u8>, (u16, Vec<u8>)>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

/// One request counted: its path, and its body where it reads a past state.
type Asked = (String, Vec<u8>);

impl Dialer for Counting {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let past = req.path == "/op-at";
        self.asked.lock().unwrap().push((req.path.clone(), if past { req.body.clone() } else { Vec::new() }));
        if !past {
            return self.http.exchange(origin, req);
        }
        if let Some((status, body)) = self.past.lock().unwrap().get(&req.body) {
            return Ok(Response { status: *status, headers: Headers::default(), body: body.clone() });
        }
        let answer = self.http.exchange(origin, req)?;
        self.past.lock().unwrap().insert(req.body.clone(), (answer.status, answer.body.clone()));
        Ok(answer)
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn std::io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.http.stream(origin, head, body, on_interim)
    }
}

/// A RECOVERY SEARCHES FOR EACH RECORD'S POSITION ONCE (AUTH-1929): the
/// containment of fourteen keys reads the account's records again after each
/// retirement, and searches the board's past for the genesis and for each
/// retirement the one time, though the last reading holds fifteen records. A
/// search opens with the discovery at position 0.
#[test]
fn a_recovery_of_many_keys_searches_for_each_records_position_once() {
    let working: Vec<HybridSigner> = (0..14).map(|k| signer_from_seed(&[60 + k; 32])).collect();
    let (_dir, _sd, board, store, sheet, _) = hired(&working);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let board = Board::new(board.dialed().clone(), Counting { http: PlainHttp::patient(), past: Mutex::default(), asked: Arc::clone(&asked) });
    let mut person = Scripted::new(containing(14));
    let done = recover(&board, &store, &mut person, &options(Some(sheet), Some(false))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    assert!(done.retired.len() == 14 && done.warnings.is_empty(), "contained: {:?}", done.warnings);
    let asked = asked.lock().unwrap();
    let past: Vec<serde_json::Value> = asked.iter().filter(|(path, _)| path == "/op-at").map(|(_, body)| serde_json::from_slice(body).expect("a frame")).collect();
    println!("MEASURE the containment of fourteen keys: {} reads at a position of {} requests", past.len(), asked.len());
    let searches = |ty: &str| past.iter().filter(|read| read["at"] == 0 && read["frame"]["op"] == "find_links_ftt" && read["frame"]["q"]["ty"][0]["start"] == ty).count();
    assert_eq!((searches(skep_client::board::T_ENROLL), searches(skep_client::board::T_RETIRE)), (1, 14), "the genesis, and each retirement, once");
}

/// THE STOLEN ARM THAT STOPS NAMES THE KEYS THAT STILL STAND: a hand holding
/// the other anchor enrolls a key at each retirement's confirmation, past the
/// eighth round before the enrollment and again after it. Each time the walk
/// stops it says that the end is not guaranteed and names the key still
/// enrolled, with its label; it goes on to enroll the new device all the same;
/// and one warning, off the last look, names the last key.
#[test]
fn a_stolen_accounts_recovery_that_stops_names_the_keys_that_still_stand() {
    let l = lose_the_device();
    let board = Board::new(crate::common::origin_of(l.sd.port()), NoPast(PlainHttp::patient()));
    let (kept, _) = anchor_file(&l.anchors, "a");
    let (_, other) = anchor_file(&l.anchors, "b");
    let (hand, theirs) = (other.signer(), board_of(&l));
    let planted = |k: usize| signer_from_seed(&[100 + k as u8; 32]);
    // The old key and eight rounds, the enrollment, and eight rounds more.
    const ENROLLMENT: usize = 9;
    let mut script = vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true)];
    script.extend((0..18).map(|_| Script::Confirm(true)));
    let mut person = Hooked::new(script);
    person.on_confirm = Box::new(move |k, _| {
        if k == ENROLLMENT {
            return;
        }
        let token = wire_session(&theirs, 1, &hand);
        let entry = Enrollment::new(HybridSigner::public_key(&planted(k)).clone(), false, Some(format!("planted {k}"))).unwrap();
        wire_enroll(&theirs, &token, &hand, "1.0.1.0.1", "1.0.1", &[entry]).expect("the plant");
        theirs.session_close(&token).unwrap();
    });
    let done = recover(&board, &l.store, &mut person, &options(Some(kept), Some(true))).unwrap_or_else(|h| panic!("{h}\n{}", person.inner.transcript.join("\n")));
    let t = person.inner.transcript.join("\n");
    let (before, last) = (fp_of(&planted(8)), fp_of(&planted(17)));
    let KeySetAnswer::Set(set) = board.key_set("1.0.1").unwrap() else { panic!() };
    assert!(set.enrolled(&last).is_some() && set.enrolled.iter().filter(|e| !e.anchor).count() == 2, "the premise: the last plant stands beside the new device");
    assert_eq!((done.enrolled.as_slice(), set.enrolled(&l.new_fp).is_some()), (&[l.new_fp][..], true), "the new device is enrolled all the same");
    let stops: Vec<&String> = person.inner.transcript.iter().filter(|line| line.contains("eight rounds and a hand still enrolling")).collect();
    assert_eq!(stops.len(), 2, "{t}");
    for (stop, key, label) in [(stops[0], before, "planted 8"), (stops[1], last, "planted 17")] {
        assert!(stop.contains("TERMINATION IS NOT GUARANTEED") && stop.contains(&key.to_string()) && stop.contains(label) && stop.contains("`skep recover` again"), "{stop}");
    }
    let [warning] = done.warnings.as_slice() else { panic!("one warning: {:?}", done.warnings) };
    assert!(warning.contains(&last.to_string()) && warning.contains("planted 17") && !warning.contains(&before.to_string()), "off the last look: {warning}");
}

/// A SEED TYPED WHERE A LOST ANCHOR IS ASKED FOR IS NEVER SHOWN (SP-15): a
/// sheet spells its seed in the groups its fingerprint is spelled in, so the
/// one can be typed for the other. The loss arm halts, saying that the answer
/// names no single anchor and no part of it.
#[test]
fn a_seed_typed_for_a_lost_anchors_fingerprint_is_never_shown() {
    let l = lose_the_device();
    let groups = ["a1b2", "c3d4", "e5f6", "0718", "293a", "4b5c", "6d7e", "8f90", "1a2b", "3c4d", "5e6f", "7081", "92a3", "b4c5", "d6e7", "f809"];
    for seed in [groups.concat(), groups.join(" ")] {
        let mut person = Scripted::new(vec![Script::Answer(seed)]);
        let halt = recover(&board_of(&l), &l.store, &mut person, &RecoverOptions { anchor_lost: true, ..options(None, Some(false)) }).expect_err("no anchor is named").to_string();
        assert!(halt.contains("the answer names no single anchor"), "{halt}\n{}", person.transcript.join("\n"));
        assert!(!groups.iter().any(|group| halt.contains(group)), "{halt}");
    }
}

/// A SEED TYPED FOR A FILE'S PATH IS NEVER SHOWN (SP-15). A sheet's seed can be
/// typed, whole or in its groups, where the import asks for the kept file's
/// path, or given to `--anchor`. No file stands there: beside the walk, in the
/// key store, beneath a file or in a folder that may not be searched, and
/// where a folder does stand under that name it is no file. The walk halts
/// before it says or asks anything of the path, no part of it is in what it
/// says or in the halt, and no nonce is spent. A file that stands is said, and
/// asked about, by its path, and so named in the halt.
#[cfg(unix)]
#[test]
fn a_seed_typed_for_a_files_path_is_never_shown() {
    use std::os::unix::fs::PermissionsExt;
    const GROUPS: [&str; 16] = ["a1b2", "c3d4", "e5f6", "0718", "293a", "4b5c", "6d7e", "8f90", "1a2b", "3c4d", "5e6f", "7081", "92a3", "b4c5", "d6e7", "f809"];
    let l = lose_the_device();
    let (board, log) = recording_board(crate::common::origin_of(l.sd.port()));
    let (a_file, sealed, folders) = (l.dir.path().join("a-file"), l.dir.path().join("sealed"), l.dir.path().join("folders"));
    std::fs::write(&a_file, "no key file").unwrap();
    std::fs::create_dir(&sealed).unwrap();
    // Each path is given both ways, typed and by the flag, the seed whole the one
    // way and in its groups the other; the next path has them changed about.
    for (turn, seed) in [GROUPS.concat(), GROUPS.join(" ")].into_iter().enumerate() {
        std::fs::create_dir_all(folders.join(&seed)).unwrap();
        for (k, (what, path, state)) in [
            ("a name in the folder the command runs in", std::path::PathBuf::from(&seed), "the path typed names no file"),
            ("a name in the key store", l.store.root().join(&seed), "the path typed names no file"),
            ("a name beneath a file", a_file.join(&seed), "the path typed names no file"),
            ("a name in a folder that may not be searched", sealed.join(&seed), "the path typed could not be looked up"),
            ("a folder's name", folders.join(&seed), "the path typed names a folder, not a file"),
        ]
        .into_iter()
        .enumerate()
        {
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();
            let flag = (turn + k) % 2 == 1;
            let mut script = vec![Script::YesNo(true)];
            if !flag {
                script.push(Script::ImportFile(path.clone()));
            }
            let mut person = Scripted::new(script);
            let halt = recover(&board, &l.store, &mut person, &options(flag.then(|| path.clone()), Some(false))).expect_err(what);
            for shown in [halt.to_string(), format!("{halt:?}"), person.transcript.join("\n")] {
                assert!(!GROUPS.iter().any(|group| shown.contains(group)), "{what}, by `--anchor`: {flag}: {shown}");
            }
            assert!(halt.to_string().contains(state), "{what}: {halt}");
            assert!(!person.said("kept-or-placed"), "{what}: nothing is asked of it: {:?}", person.transcript);
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    assert!(!log.lock().unwrap().iter().any(|line| line.starts_with("GET /challenge")), "no nonce spent: {:?}", log.lock().unwrap());
    // A file stands: its path is said, asked about and named, as it was.
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::ImportFile(a_file.clone()), Script::KeptOrPlaced(KeptOrPlaced::Kept)]);
    let halt = recover(&board, &l.store, &mut person, &options(None, Some(false))).expect_err("no key file").to_string();
    let path = a_file.display().to_string();
    assert!(person.said(&format!("the file at {path} is imported for this ceremony alone")) && person.said(&format!("SECRET kept-or-placed {path}")), "{:?}", person.transcript);
    assert!(halt.contains(&path), "{halt}");
}

/// A walk its person leaves names no pattern by its number.
#[test]
fn an_abandoned_walks_halt_names_no_pattern_by_its_number() {
    let l = lose_the_device();
    let said = recover(&board_of(&l), &l.store, &mut Scripted::new(vec![Script::Abandon]), &options(None, None)).expect_err("the person left").to_string();
    assert!(said.contains("the walk was abandoned") && said.contains("every state resumes by reading"), "{said}");
    assert!(!said.split("(P").skip(1).any(|rest| rest.starts_with(|c: char| c.is_ascii_digit())), "{said}");
}

/// CONTAINED IS SAID ONLY WHERE THE LAST LOOK SHOWS IT: a hand holding the
/// other custody anchor enrolls a device key at each confirmation, so after as
/// many retirements as an account holds keys one stands. The walk names it,
/// with its label, says that the account is not contained, never that it is,
/// and carries the same as a warning; what it retired is answered.
#[test]
fn a_hand_that_goes_on_enrolling_is_named_and_the_account_never_said_contained() {
    let (_dir, sd, board_of_it, store, sheet, anchors) = hired(&[signer_from_seed(&[31; 32])]);
    let other = board(sd.port());
    let hand = anchors[1].signer();
    let planted = |k: usize| signer_from_seed(&[100 + k as u8; 32]);
    let mut person = Hooked::new(containing(16));
    person.on_confirm = Box::new(move |k, _| {
        let token = wire_session(&other, 1, &hand);
        let entry = Enrollment::new(HybridSigner::public_key(&planted(k)).clone(), false, Some(format!("planted {k}"))).unwrap();
        wire_enroll(&other, &token, &hand, "1.0.1.0.1", "1.0.1", &[entry]).expect("the plant");
    });
    let done = recover(&board_of_it, &store, &mut person, &options(Some(sheet), Some(false))).unwrap_or_else(|h| panic!("{h}\n{}", person.inner.transcript.join("\n")));
    let t = person.inner.transcript.join("\n");
    let last = signer_from_seed(&[115; 32]);
    assert_eq!((person.confirms, done.retired.len()), (16, 16), "as many as an account holds: {t}");
    let KeySetAnswer::Set(set) = board_of_it.key_set("1.0.1").unwrap() else { panic!() };
    assert_eq!(set.enrolled.iter().filter(|e| !e.anchor).map(|e| e.fingerprint).collect::<Vec<_>>(), [fp_of(&last)], "the premise: the last plant stands");
    assert!(person.inner.said("NOT CONTAINED") && !person.inner.said("] contained:") && !t.contains("contained: 16"), "{t}");
    let [warning] = done.warnings.as_slice() else { panic!("{:?}", done.warnings) };
    assert!(warning.contains("NOT CONTAINED") && warning.contains(&fp_of(&last).to_string()) && warning.contains("planted 15"), "{warning}");
    assert!(done.containment && done.enrolled.is_empty(), "the act ran");
}

/// THE STOLEN ARM: R4 runs ahead of R3; between R4's rounds the thief
/// enrolls a fresh key from the stolen key's session; the re-read finds it,
/// lists it as enrolled-since with its label, retires it, and completes on
/// the read after R3; the recovery read lists the person's own earlier
/// handoff, the witness marks it, and at a loopback notebook no report is
/// made save a seized account. MUTATION 2: with the re-read loop removed the
/// planted key survives the walk.
#[test]
fn the_stolen_arm_retires_what_the_thief_enrolls_between_rounds() {
    let l = lose_the_device();
    let board = board_of(&l);
    let (kept, kept_file) = anchor_file(&l.anchors, "a");
    // Before the theft: the person handed 1.0.1.2 off (an anchor-grade
    // genesis in their own doc 1).
    let owner = l.old.signer();
    let as_owner = wire_session(&board, 1, &owner);
    wire_delegate(&board, &as_owner, "1.0.1.2", 777).expect("1.0.1.2 delegated");
    let recipient = signer_from_seed(&[55; 32]);
    let anchor = kept_file.signer();
    let as_anchor = wire_session(&board, 1, &anchor);
    wire_enroll(&board, &as_anchor, &anchor, "1.0.1.0.1", "1.0.1.2", &[Enrollment::new(HybridSigner::public_key(&recipient).clone(), false, Some("friend".into())).unwrap()]).expect("the handoff's genesis");
    board.session_close(&as_anchor).unwrap();
    // The thief, holding the stolen key: a delegation of its own (unseeded).
    wire_delegate(&board, &as_owner, "1.0.1.3", 778).expect("the thief's delegation");
    board.session_close(&as_owner).unwrap();
    // The hook: at R4's FIRST confirmation the thief plants a fresh key from
    // the stolen key's session.
    let planted = signer_from_seed(&[66; 32]);
    let planted_fp = fp_of(&planted);
    let thief_key = l.old.signer();
    let thief_board = board_of(&l);
    let mut person = Hooked::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::Confirm(true), Script::Confirm(true), Script::Confirm(true), Script::Answer("a1b2c3d4 1.0.1.2".into())]);
    person.on_confirm = Box::new(move |i, _| {
        if i == 0 {
            let token = wire_session(&thief_board, 1, &thief_key);
            wire_enroll(&thief_board, &token, &thief_key, "1.0.1.0.1", "1.0.1", &[Enrollment::new(HybridSigner::public_key(&planted).clone(), false, Some("thief phone".into())).unwrap()]).expect("the plant");
        }
    });
    let done = recover(&board, &l.store, &mut person, &options(Some(kept), Some(true))).unwrap_or_else(|h| panic!("{h}\n{}", person.inner.transcript.join("\n")));
    let t = person.inner.transcript.join("\n");
    assert_eq!(done.retired, vec![l.old_fp, planted_fp], "the stolen key, then the planted one");
    assert_eq!(done.enrolled, vec![l.new_fp]);
    // R4 ahead of R3: the first retirement's preview before the enrollment preview.
    let first_retire = person.inner.transcript.iter().position(|l| l.contains("RETIREMENT PREVIEW")).unwrap();
    let enroll_preview = person.inner.transcript.iter().position(|l| l.contains("ENROLLMENT PREVIEW")).unwrap();
    assert!(first_retire < enroll_preview, "R4 runs ahead of R3:\n{t}");
    assert!(person.inner.said("ENROLLED SINCE THIS WALK BEGAN") && person.inner.said("thief phone"), "the planted key listed with its label:\n{t}");
    assert!(person.inner.said("TERMINATION IS NOT GUARANTEED"), "{t}");
    let KeySetAnswer::Set(set) = board.key_set("1.0.1").unwrap() else { panic!() };
    assert!(set.retired(&planted_fp).is_some() && set.retired(&l.old_fp).is_some(), "both retired");
    assert!(set.enrolled(&l.new_fp).is_some());
    // The recovery read: the person's own handoff returned and marked; the
    // thief's delegation stands in the cone; the loopback cell's line.
    assert!(person.inner.said("GENESES RETURNED") && person.inner.said("1.0.1.2: genesis written by"), "{t}");
    assert!(person.inner.said("WHICH OF THESE ARE ACTS OF YOUR OWN"), "the witness question (RES-184):\n{t}");
    assert!(person.inner.said("word 1 of the answer is none of the addresses returned") && !t.contains("a1b2c3d4"), "an answer that names none is told by its place, never shown (SP-15):\n{t}");
    assert!(person.inner.said("THE BOUNDARY LINE"), "{t}");
    assert!(done.recovery_read.iter().any(|l| l.contains("NO REPORT at a loopback-bound notebook")), "{:?}", done.recovery_read);
    assert!(!done.recovery_read.iter().any(|l| l.contains("1.0.1.2 (genesis in")), "the marked handoff is not reported: {:?}", done.recovery_read);
}

/// THE STOLEN ARM at a handoff's recipient who never ran `skep bind`, so no
/// doc 1 stands at the account (AUTH-5.90 (iii)): LOST or STOLEN is asked at
/// the walk's HEAD, ahead of every read (§4a.1), and `first_session` runs
/// AHEAD OF R4's FIRST RETIREMENT — the walk's first credential write on
/// this arm, homed in A's doc 1 (§4a.2 R4). MUTATION: with `first_session`
/// left beside R3's enrollment alone, R4's retirement aims at a document the
/// board does not hold and the walk halts.
#[test]
fn the_stolen_arm_mints_the_recipients_doc_one_ahead_of_its_first_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let sd = spawn(&dir.path().join("board"), false);
    let board = board(sd.port());
    // The giver hands 1.0.1.2 off; the recipient accepts and is seeded, and
    // never runs `skep bind`.
    let giver = FileStore::open(dir.path().join("giver"));
    keygen(&giver, "notebook");
    let anchors = dir.path().join("anchors");
    claim(&board, &giver, &anchors);
    let give = |payload: Option<String>, anchor: Option<std::path::PathBuf>| HandoffOptions { principal: 1, account: "1.0.1.2".into(), payload: payload.map(|p| format!("{p}\n").into_bytes()), anchor };
    let HandoffOutcome::Delegated { principal, .. } = handoff(&board, &giver, &mut Scripted::new(vec![]), &give(None, None)).unwrap() else { panic!("beat (a)") };
    let recipient = FileStore::open(dir.path().join("recipient"));
    let papers = dir.path().join("papers");
    let take = AcceptOptions { account: "1.0.1.2".into(), label: None, anchor_out: vec![papers.join("ra"), papers.join("rb")], paper: false, no_anchors: false, hosted: None, host_name: "testhost".into(), date: "2026-10-04".into() };
    let taken = accept(&board, &recipient, &mut Scripted::new(vec![Script::Label("phone".into()), Script::LabelDefault, Script::LabelDefault]), &take).unwrap();
    let (kept, _) = anchor_file(&anchors, "a");
    let mut p = Scripted::new(vec![Script::Confirm(true), Script::Confirm(true), Script::Confirm(true), Script::Typed("1.0.1.2".into()), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true)]);
    let HandoffOutcome::Seeded { .. } = handoff(&board, &giver, &mut p, &give(Some(taken.record.clone()), Some(kept))).unwrap_or_else(|h| panic!("{h}\n{}", p.transcript.join("\n"))) else { panic!("the genesis") };
    assert!(!document_present(&board, "1.0.1.2.0.1").unwrap(), "no doc 1 at the recipient's account");
    // The recipient's device is stolen: its key gone from the store, a fresh one made.
    std::fs::remove_file(recipient.key_path(&taken.device)).unwrap();
    let fresh = keygen(&recipient, "phone again");
    let (paper, _) = anchor_file(&papers, "ra");
    let (rb, log) = recording_board(board.dialed().clone());
    let dialed_at_the_choice = Arc::new(Mutex::new(None));
    let (seen, dialed) = (dialed_at_the_choice.clone(), log.clone());
    let script = vec![Script::YesNo(true), Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::Confirm(true), Script::Confirm(true)];
    let mut person = Hooked::new(script);
    person.on_say = Box::new(move |rule, _| {
        if rule == "AUTH-5.60 step 1" {
            *seen.lock().unwrap() = Some(dialed.lock().unwrap().len());
        }
    });
    let opts = RecoverOptions { principal, anchor: Some(paper), lost: vec![], stolen: None, anchor_lost: false, anchor_out: vec![], paper: false, host_name: "testhost".into(), date: "2026-10-04".into() };
    let done = recover(&rb, &recipient, &mut person, &opts).unwrap_or_else(|h| panic!("{h}\n{}", person.inner.transcript.join("\n")));
    assert_eq!(*dialed_at_the_choice.lock().unwrap(), Some(0), "LOST or STOLEN is chosen ahead of every read");
    assert_eq!((done.retired.clone(), done.enrolled.clone()), (vec![taken.device], vec![fresh]));
    let lines = log.lock().unwrap().clone();
    let mint = lines.iter().position(|l| l == "POST /op create_new_document").expect("the doc-1 mint");
    let insert = lines.iter().position(|l| l == "POST /op insert").expect("R4's insert");
    assert!(mint < insert, "first_session ahead of R4's first retirement: {lines:?}");
    assert!(document_present(&board, "1.0.1.2.0.1").unwrap());
    let KeySetAnswer::Set(set) = board.key_set("1.0.1.2").unwrap() else { panic!() };
    assert!(set.retired(&taken.device).is_some() && set.enrolled(&fresh).is_some());
    // RES-174's rider: a party recovering at an account another party gave
    // them reports to the GIVER as this board's operator — never "no report"
    // at the giver's notebook.
    assert!(done.recovery_read.iter().any(|l| l.starts_with("THE REPORT, to 1.0.1 as this board's operator")), "{:#?}", done.recovery_read);
    assert!(!done.recovery_read.iter().any(|l| l.contains("NO REPORT")), "{:#?}", done.recovery_read);
}

/// THE PERSON-CLASS INVERSION (AUTH-5.13; §4a.2 R3): at a FULL set the lost
/// key is retired ahead of R3 under the same session, then the device key
/// enrolled — one preview and one typed answer per retirement (§4a.2 R4),
/// so the lost key is previewed, confirmed and retired ONCE, and the walk's
/// closing R4 has nothing left to retire. MUTATION: with R4 re-run over
/// the keys the inversion retired, a second preview asks for an answer the
/// script does not hold.
#[test]
fn a_full_set_retires_the_lost_key_once_ahead_of_r3() {
    let l = lose_the_device();
    let board = board_of(&l);
    let old = l.old.signer();
    let token = wire_session(&board, 1, &old);
    fill_to_the_cap(&board, &token, &old);
    board.session_close(&token).unwrap();
    let (kept, _) = anchor_file(&l.anchors, "a");
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::Confirm(true), Script::Confirm(true)]);
    let opts = RecoverOptions { lost: vec![l.old_fp.to_hex()], ..options(Some(kept), Some(false)) };
    let done = recover(&board, &l.store, &mut person, &opts).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let t = person.transcript.join("\n");
    assert_eq!((done.retired.clone(), done.enrolled.clone()), (vec![l.old_fp], vec![l.new_fp]));
    assert!(person.said("the set is full"), "{t}");
    assert_eq!(person.transcript.iter().filter(|line| line.contains("RETIREMENT PREVIEW")).count(), 1, "{t}");
    let at = |needle: &str| person.transcript.iter().position(|line| line.contains(needle)).unwrap_or_else(|| panic!("{needle} missing:\n{t}"));
    assert!(at("ENROLLMENT PREVIEW") < at("[AUTH-5.13]") && at("[AUTH-5.13]") < at("RETIREMENT PREVIEW"), "{t}");
    let KeySetAnswer::Set(set) = board.key_set("1.0.1").unwrap() else { panic!() };
    assert_eq!(set.enrolled.len(), 16);
    assert!(set.retired(&l.old_fp).is_some() && set.enrolled(&l.new_fp).is_some());
}

/// R1's check against the set R0's walk reached (AUTH-5.22; AUTH-5.25
/// (iii)), made before any `/challenge`: a paper whose key stands RETIRED is
/// faced with the position and the hand that retired it, read from the
/// records — ANOTHER hand's (AUTH-5.77) — and the act the other enrolled
/// anchor leaves; a paper of no key of this account is THE WRONG SHEET.
#[test]
fn r1_faces_a_retired_paper_and_another_accounts_paper_before_any_challenge() {
    let l = lose_the_device();
    let plain = board_of(&l);
    let (a_path, a) = anchor_file(&l.anchors, "a");
    let (_, b) = anchor_file(&l.anchors, "b");
    let b_signer = b.signer();
    let token = wire_session(&plain, 1, &b_signer);
    wire_retire(&plain, &token, &b_signer, "1.0.1.0.1", "1.0.1", &[a.fingerprint]).expect("anchor b retires anchor a");
    plain.session_close(&token).unwrap();
    let (board, log) = recording_board(crate::common::origin_of(l.sd.port()));
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept)]);
    let text = recover(&board, &l.store, &mut person, &options(Some(a_path), Some(false))).expect_err("a retired paper").to_string();
    assert!(text.contains("a sheet whose key stands RETIRED opens nothing, ever"), "{text}");
    assert!(text.contains("retired at position") && text.contains(&b.fingerprint.to_string()) && text.contains("ANOTHER hand"), "{text}");
    assert!(text.contains("import your other paper anchor"), "{text}");
    let stranger = KeyFile::new(Seed::fresh(), true, Some(Label::new("stranger").unwrap()), None);
    let stranger_path = l.dir.path().join("stranger.skep-key");
    std::fs::write(&stranger_path, stranger.to_json()).unwrap();
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept)]);
    let text = recover(&board, &l.store, &mut person, &options(Some(stranger_path), Some(false))).expect_err("another account's paper").to_string();
    assert!(text.contains("THE WRONG SHEET: this account's records do not list this key") && text.contains("hand in the paper of THIS account"), "{text}");
    let lines = log.lock().unwrap().clone();
    assert!(!lines.iter().any(|line| line.starts_with("GET /challenge")), "a nonce spent: {lines:?}");
}
