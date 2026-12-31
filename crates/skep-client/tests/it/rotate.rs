//! `rotate` (`client.md` §4a.8 T0–T5; AUTH-5.59's device arm): the new key
//! enrolled, the trail from the OLD enroll link (the genesis link at the
//! notebook) to the new, the old key retired with no close sent, the binding
//! appended; a re-run after T3 writes NO second trail; the `--payload` arm,
//! and each record it refuses with nothing left behind;
//! the box prefilled from the retiring key's label; the reach naming every
//! account of the closure the gesture will not close, at every level; a
//! `closed` before T4 faced with the hand named.

use skep_client::board::{frames, Answer, KeySetAnswer, Scope, T_SUPERSEDES};
use skep_client::ceremony::deposit::{deposit, Deposit, DepositKind, DepositOutcome};
use skep_client::ceremony::enroll::{enroll, EnrollOptions};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::ceremony::rotate::{rotate, RotateOptions};
use skep_client::ceremony::trail::Trail;
use skep_client::derive::records::credential_records;
use skep_client::person::scripted::{Script, Scripted};
use skep_client::sheet::Label;
use skep_client::store::{Binding, FileStore, KeyStore};
use skep_identity::{encode_enroll, Enrollment, Fingerprint};
use skep_signature::HybridSigner;

use crate::common::{anchor_file, board, claim, claimed_in, entry_of, files_in, fp_of, key_file, keygen, recording_board, spawn, wire_delegate, wire_enroll, wire_home, wire_retire, wire_session, Hooked};
use crate::common::sole;

fn opts(label: Option<&str>, payload: Option<&str>) -> RotateOptions {
    RotateOptions { principal: 1, label: label.map(str::to_string), payload: payload.map(|p| format!("{p}\n").into_bytes()) }
}

/// The supersession claims FROM `old`.
fn claims_from(board: &skep_client::board::Board, old: &str) -> Vec<String> {
    let Answer::Document(v) = board.op(None, &frames::find_links_ftt_from(T_SUPERSEDES, old)).unwrap() else { panic!() };
    v["addrs"].as_array().unwrap().iter().filter_map(|a| a.as_str().map(str::to_string)).collect()
}

#[test]
fn rotate_runs_t0_to_t5_and_a_re_run_after_t3_writes_no_second_trail() {
    let dir = tempfile::tempdir().unwrap();
    let (sd, store, old_fp) = claimed_in(dir.path(), false);
    let plain = board(sd.port());
    let genesis_link = credential_records(&plain, "1.0.1", &[]).unwrap().genesis().unwrap().link.clone();
    let (rb, log) = recording_board(plain.dialed().clone());
    let mut person = Scripted::new(vec![Script::LabelDefault, Script::Confirm(true)]);
    let done = rotate(&rb, &store, &mut person, &opts(None, None)).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let t = person.transcript.join("\n");
    // T1: the box prefilled from the retiring key's label.
    assert!(person.said("prefilled from the retiring key's label (`notebook`)"), "{t}");
    assert!(person.said("PUBLIC label [name the NEW device]"), "{t}");
    assert!(!person.said("ENROLLMENT PREVIEW"), "no enrollment preview beside the retirement's (the asymmetry with R3)");
    for clause in ["AUTH-5.46 (1)", "AUTH-5.46 (2)", "AUTH-5.46 (3)", "AUTH-5.46 (4)"] {
        assert!(person.said(clause), "{clause}:\n{t}");
    }
    // T2–T5.
    assert_eq!(done.old, old_fp);
    let KeySetAnswer::Set(set) = plain.key_set("1.0.1").unwrap() else { panic!() };
    assert!(set.enrolled(&done.new).is_some_and(|e| !e.anchor) && set.retired(&old_fp).is_some());
    let records = credential_records(&plain, "1.0.1", &[]).unwrap();
    assert_eq!(records.label_of(&done.new).as_deref(), Some("notebook"), "the label the box fixed (prefilled, taken)");
    let new_link = records.records.iter().find(|r| r.enrolled.iter().any(|e| Fingerprint::of(&e.key) == done.new)).unwrap().link.clone();
    let claims = claims_from(&plain, &genesis_link);
    assert_eq!(claims, vec![done.trail.clone()], "ONE trail from the genesis link");
    let Answer::Document(lv) = plain.op(None, &frames::read_link(&[&done.trail])).unwrap() else { panic!() };
    let lv = sole(&lv);
    assert_eq!(lv["link"]["slots"][1][0]["start"].as_str(), Some(new_link.as_str()), "to the NEW enroll link: {lv}");
    assert!(person.said("the supersession trail is written") && person.said("attested by the old key"), "{t}");
    let lines = log.lock().unwrap().clone();
    assert!(lines.iter().any(|l| l == "POST /op assert_sup"), "{lines:?}");
    assert!(!lines.iter().any(|l| l == "POST /session/close"), "no close sent: {lines:?}");
    assert!(person.said("ROTATION'S EXPECTED END"), "{t}");
    assert_eq!(store.enrollment_for(plain.dialed(), 1).unwrap().map(|(_, fp)| fp), Some(done.new), "the binding appended for the new key");
    assert!(store.key_path(&old_fp).is_file(), "the retired key's file left in place");
    handshake(&plain, Scope::Content, &key_file(&store, &done.new).signer(), 1, Site::Session).expect("the new key signs in").close().unwrap();

    // THE RE-RUN AFTER T3: a board where T2 and T3 stand and T4 does not —
    // the walk resumes, writes NO second trail, retires the old key.
    // MUTATION 3: with the trail-presence read removed a second assert_sup
    // lands and `claims_from` answers two.
    let dir2 = tempfile::tempdir().unwrap();
    let sd2 = spawn(&dir2.path().join("board"), false);
    let board2 = board(sd2.port());
    let store2 = FileStore::open(dir2.path().join("store"));
    let old2 = keygen(&store2, "desk");
    claim(&board2, &store2, &dir2.path().join("anchors"));
    let old_signer = key_file(&store2, &old2).signer();
    let genesis2 = credential_records(&board2, "1.0.1", &[]).unwrap().genesis().unwrap().link.clone();
    let new2 = store2.generate(Some(Label::new("desk").unwrap())).unwrap().0;
    let full = handshake(&board2, Scope::Full, &old_signer, 1, Site::Session).unwrap();
    let DepositOutcome::Deposited { link: new_link2, .. } = deposit(&board2, full.token(), &Deposit { home: "1.0.1.0.1", subject: "1.0.1", kind: DepositKind::Enroll(vec![entry_of(&key_file(&store2, &new2), "desk")]), hand: Some(&old_signer), id: "test.t2" }).unwrap() else { panic!() };
    let trail2 = Trail { home: "1.0.1.0.1", old: &genesis2, new: &new_link2 }.write(&board2, &full, &old_signer, "test.t3").expect("T3 by hand");
    full.close().unwrap();
    let mut person = Scripted::new(vec![Script::Confirm(true)]);
    let done2 = rotate(&board2, &store2, &mut person, &opts(None, None)).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let t = person.transcript.join("\n");
    assert!(person.said("its enrollment stands done, read off `key_set`"), "{t}");
    assert!(person.said("the trail already stands") && person.said("no second trail is written"), "{t}");
    assert!(!person.said("PUBLIC label"), "the box is not asked on a resume");
    assert_eq!((done2.old, done2.new, done2.trail.as_str()), (old2, new2, trail2.as_str()));
    assert_eq!(claims_from(&board2, &genesis2).len(), 1, "NO second trail");
    let KeySetAnswer::Set(set) = board2.key_set("1.0.1").unwrap() else { panic!() };
    assert!(set.retired(&old2).is_some());
}

/// The `--payload` arm: the new key carried in from another device,
/// compared as `enroll` compares it, no binding appended here, the facts
/// answered for `skep bind`; and THE REACH naming an account handed off
/// beneath whose set holds the old key as the act that exists there.
#[test]
fn the_payload_arm_appends_no_binding_and_the_reach_names_an_admitted_account() {
    let dir = tempfile::tempdir().unwrap();
    let (sd, store, old_fp) = claimed_in(dir.path(), false);
    let board = board(sd.port());
    let old = key_file(&store, &old_fp).signer();
    // A subdivision handed off beneath (anchor-grade), whose holder then
    // enrolled the OLD key there as a co-holder: the closure admits it.
    let as_owner = wire_session(&board, 1, &old);
    wire_delegate(&board, &as_owner, "1.0.1.2", 777).unwrap();
    board.session_close(&as_owner).unwrap();
    let (_, kept) = anchor_file(&dir.path().join("anchors"), "a");
    let anchor = kept.signer();
    let as_anchor = wire_session(&board, 1, &anchor);
    let friend = HybridSigner::from_seed(1, &[91; 32]).unwrap();
    wire_enroll(&board, &as_anchor, &anchor, "1.0.1.0.1", "1.0.1.2", &[Enrollment::new(HybridSigner::public_key(&friend).clone(), false, Some("friend".into())).unwrap()]).expect("the handoff");
    board.session_close(&as_anchor).unwrap();
    let as_friend = wire_session(&board, 777, &friend);
    wire_home(&board, &as_friend, &friend, "1.0.1.2").expect("the friend's home, attested");
    wire_enroll(&board, &as_friend, &friend, "1.0.1.2.0.1", "1.0.1.2", &[Enrollment::new(HybridSigner::public_key(&old).clone(), false, Some("the giver's old key".into())).unwrap()]).expect("the co-holder");
    board.session_close(&as_friend).unwrap();
    // The payload from the new device.
    let store_b = FileStore::open(dir.path().join("b"));
    let fp_b = keygen(&store_b, "new laptop");
    let payload = encode_enroll(&[entry_of(&key_file(&store_b, &fp_b), "new laptop")]);
    let lines_before = store.all_bindings().unwrap().len();
    let mut person = Scripted::new(vec![Script::Confirm(true), Script::Confirm(true)]);
    let done = rotate(&board, &store, &mut person, &opts(None, Some(&payload))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let t = person.transcript.join("\n");
    assert_eq!((done.old, done.new), (old_fp, fp_b));
    assert!(done.binding_line.is_none() && store.all_bindings().unwrap().len() == lines_before, "no binding on the payload arm");
    assert_eq!((done.facts.account.as_str(), done.facts.principal), ("1.0.1", 1));
    assert!(person.said("key to enroll — fingerprint re-derived") && person.said("new laptop") && person.said("CONSENT confirm: `skep rotate --payload`"), "{t}");
    assert!(person.said("uncorrectable once enrolled"), "{t}");
    assert!(person.said("THE REACH: this gesture will NOT close 1.0.1.2") && person.said("retire the key THERE"), "the admitted account named:\n{t}");
    // B binds and signs in.
    store_b.bind(&Binding::Enrollment { origin: board.dialed().clone(), principal: 1, account: "1.0.1".into(), fingerprint: fp_b }).unwrap();
    handshake(&board, Scope::Content, &key_file(&store_b, &fp_b).signer(), 1, Site::Session).expect("B signs in").close().unwrap();
    let KeySetAnswer::Set(set) = board.key_set("1.0.1").unwrap() else { panic!() };
    assert!(set.retired(&old_fp).is_some() && set.enrolled(&fp_b).is_some());
}

/// A `closed` BEFORE T4 — the old key retired by another hand under the
/// walk — is faced per AUTH-5.77 with that hand named.
#[test]
fn a_closed_before_t4_names_the_other_hand() {
    let dir = tempfile::tempdir().unwrap();
    let (sd, store, old_fp) = claimed_in(dir.path(), false);
    let board = board(sd.port());
    let old = key_file(&store, &old_fp).signer();
    // Another device of the person's, enrolled.
    let other = HybridSigner::from_seed(1, &[77; 32]).unwrap();
    let other_fp = fp_of(&other);
    let full = handshake(&board, Scope::Full, &old, 1, Site::Session).unwrap();
    deposit(&board, full.token(), &Deposit { home: "1.0.1.0.1", subject: "1.0.1", kind: DepositKind::Enroll(vec![Enrollment::new(HybridSigner::public_key(&other).clone(), false, Some("tablet".into())).unwrap()]), hand: Some(&old), id: "test.other" }).unwrap();
    full.close().unwrap();
    // Under the walk — the OLD key's session open, the new key's file just
    // written, T2's insert not yet sent — the other hand retires the old key.
    let hand_board = crate::common::board(sd.port());
    let mut person = Hooked::new(vec![Script::LabelDefault, Script::Confirm(true)]);
    person.on_say = Box::new(move |rule, _| {
        if rule == "§3a" {
            let token = wire_session(&hand_board, 1, &other);
            wire_retire(&hand_board, &token, &other, "1.0.1.0.1", "1.0.1", &[old_fp]).expect("the other hand's retirement");
        }
    });
    let err = rotate(&board, &store, &mut person, &opts(None, None)).expect_err("closed before T4");
    let text = err.to_string();
    assert!(text.contains("retired under this walk") && text.contains("ANOTHER hand") && text.contains(&other_fp.to_string()) && text.contains("tablet"), "{text}");
    assert!(!person.inner.said("the supersession trail is written"), "halted at the first undone state");
}

/// THE HEAD INVARIANT's ENUMERATION is a CLOSURE, never one level
/// (AUTH-5.59's head): the old key co-holds an account handed off beneath
/// `1.0.1`, and another handed off beneath THAT; both are admitted — the
/// second through the first's doc 1 — and the reach names each as an
/// account the gesture will not close. MUTATION: with the enumeration one
/// level deep, the second is never admitted, and never named.
#[test]
fn the_reach_names_every_level_of_the_closure() {
    let dir = tempfile::tempdir().unwrap();
    let (sd, store, old_fp) = claimed_in(dir.path(), false);
    let board = board(sd.port());
    let old = key_file(&store, &old_fp).signer();
    let old_entry = || Enrollment::new(HybridSigner::public_key(&old).clone(), false, Some("the giver's old key".into())).unwrap();
    let entry = |s: &HybridSigner, label: &str| Enrollment::new(HybridSigner::public_key(s).clone(), false, Some(label.into())).unwrap();
    let (friend, grandchild) = (HybridSigner::from_seed(1, &[91; 32]).unwrap(), HybridSigner::from_seed(1, &[92; 32]).unwrap());
    // Level one: `1.0.1.2` handed to the friend, who enrolls the old key.
    let as_owner = wire_session(&board, 1, &old);
    wire_delegate(&board, &as_owner, "1.0.1.2", 777).unwrap();
    board.session_close(&as_owner).unwrap();
    let anchor = anchor_file(&dir.path().join("anchors"), "a").1.signer();
    let as_anchor = wire_session(&board, 1, &anchor);
    wire_enroll(&board, &as_anchor, &anchor, "1.0.1.0.1", "1.0.1.2", &[entry(&friend, "friend")]).expect("level one's genesis");
    board.session_close(&as_anchor).unwrap();
    let as_friend = wire_session(&board, 777, &friend);
    wire_home(&board, &as_friend, &friend, "1.0.1.2").expect("the friend's home, attested");
    wire_enroll(&board, &as_friend, &friend, "1.0.1.2.0.1", "1.0.1.2", &[old_entry()]).expect("the old key co-holds level one");
    // Level two: `1.0.1.2.1` handed on by the friend, the old key enrolled
    // there too.
    wire_delegate(&board, &as_friend, "1.0.1.2.1", 888).unwrap();
    wire_enroll(&board, &as_friend, &friend, "1.0.1.2.0.1", "1.0.1.2.1", &[entry(&grandchild, "grandchild")]).expect("level two's genesis");
    board.session_close(&as_friend).unwrap();
    let as_grandchild = wire_session(&board, 888, &grandchild);
    wire_home(&board, &as_grandchild, &grandchild, "1.0.1.2.1").expect("the grandchild's home, attested");
    wire_enroll(&board, &as_grandchild, &grandchild, "1.0.1.2.1.0.1", "1.0.1.2.1", &[old_entry()]).expect("the old key co-holds level two");
    board.session_close(&as_grandchild).unwrap();
    let mut person = Scripted::new(vec![Script::LabelDefault, Script::Confirm(true)]);
    rotate(&board, &store, &mut person, &opts(None, None)).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    let t = person.transcript.join("\n");
    assert!(person.said("admitted 1.0.1.2: its honored genesis stands in 1.0.1.0.1"), "{t}");
    assert!(person.said("admitted 1.0.1.2.1: its honored genesis stands in 1.0.1.2.0.1"), "{t}");
    for account in ["1.0.1.2", "1.0.1.2.1"] {
        assert!(person.said(&format!("THE REACH: this gesture will NOT close {account} —")), "{account}:\n{t}");
    }
}

/// A claimed board, the store that rotates there and the new device's key: a
/// record handed to `rotate --payload` is refused with nothing left behind, or
/// goes through.
struct Carried {
    dir: tempfile::TempDir,
    _sd: skepd::Skepd,
    board: skep_client::board::Board,
    store: FileStore,
    old: Fingerprint,
    laptop: FileStore,
    new: Fingerprint,
}

impl Carried {
    fn new() -> Carried {
        let dir = tempfile::tempdir().unwrap();
        let (sd, store, old) = claimed_in(dir.path(), false);
        let laptop = FileStore::open(dir.path().join("laptop"));
        let new = keygen(&laptop, "new laptop");
        Carried { board: board(sd.port()), _sd: sd, store, old, laptop, new, dir }
    }

    fn own(&self) -> Enrollment {
        entry_of(&key_file(&self.laptop, &self.new), "new laptop")
    }

    /// A key that stands on the board for all to read, as a device's entry.
    fn standing(&self, fp: &Fingerprint) -> Enrollment {
        let KeySetAnswer::Set(set) = self.board.key_set("1.0.1").unwrap() else { panic!() };
        Enrollment::new(set.enrolled(fp).expect("it stands").key.clone(), false, Some("new laptop".into())).unwrap()
    }

    /// `record` refused, whatever the person answers: the halt's text. No
    /// question was asked, and the board and the store are as they were.
    fn refused(&self, record: &[Enrollment]) -> String {
        let state = || (self.board.health().unwrap().log_position(), self.board.key_set("1.0.1").unwrap(), files_in(&self.dir.path().join("store/keys")), self.store.all_bindings().unwrap());
        let before = state();
        let mut person = Scripted::new(vec![Script::Confirm(true); 4]);
        let err = rotate(&self.board, &self.store, &mut person, &opts(None, Some(&encode_enroll(record)))).expect_err("refused");
        assert_eq!(err.exit_code(), 3, "{err}");
        assert!(!person.said("CONSENT"), "nothing was asked:\n{}", person.transcript.join("\n"));
        assert_eq!(state(), before, "no key, no retirement and no file: {err}");
        err.to_string()
    }
}

/// A key of neither the account's nor the new device's.
fn another() -> Enrollment {
    Enrollment::new(HybridSigner::public_key(&HybridSigner::from_seed(1, &[78; 32]).unwrap()).clone(), false, Some("new laptop, 2".into())).unwrap()
}

fn holds_two(text: &str) -> bool {
    text.contains("the payload holds 2 keys") && text.contains("a record of ONE") && text.contains("`skep keygen --payload` prints a record of one key")
}

/// A record of more than one key is refused whole, though its first key stands
/// in the account already: that key's standing speaks for no other.
#[test]
fn a_second_key_behind_one_that_stands_is_refused_at_the_rotation() {
    let c = Carried::new();
    for record in [[c.standing(&c.old), another()], [c.standing(&c.old), c.own()]] {
        let text = c.refused(&record);
        assert!(holds_two(&text), "{text}");
    }
}

/// EVERY KEY THAT GOES IN WAS ASKED ABOUT, at `rotate --payload`: a record of
/// more than one key is refused whole, the true key first in it or another;
/// the true key alone goes in by the two answers it takes.
#[test]
fn a_record_of_more_than_one_key_is_refused_whole_at_the_rotation() {
    let c = Carried::new();
    for record in [[c.own(), another()], [another(), c.own()]] {
        let text = c.refused(&record);
        assert!(holds_two(&text), "{text}");
    }
    let mut person = Scripted::new(vec![Script::Typed(c.new.to_hex()[..8].into()), Script::Typed(c.old.to_hex()[..8].into())]);
    let done = rotate(&c.board, &c.store, &mut person, &opts(None, Some(&encode_enroll(&[c.own()])))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    assert_eq!((done.old, done.new), (c.old, c.new), "one key exchanged, by two answers");
}

/// A ROTATION PUTS A NEW DEVICE KEY IN: a record of the old key itself brings
/// none in for the one that goes, and is refused before anything is asked or
/// written, though that key stands in the account.
#[test]
fn a_rotation_to_the_old_key_is_refused() {
    let c = Carried::new();
    let text = c.refused(&[c.standing(&c.old)]);
    assert!(text.contains("is the key this rotation retires") && text.contains("take the record from the new device"), "{text}");
}

/// A paper of the account given as a device's key stands there too, and is no
/// device's: it is refused as the old key is, and never taken for a key that
/// an earlier run let in, which would leave the account no device key at all.
/// The account has rotated once, so the old key's enrollment is not the
/// papers' own and the board has no word against the trail.
#[test]
fn a_rotation_to_a_paper_of_the_account_is_refused() {
    let c = Carried::new();
    let mut person = Scripted::new(vec![Script::LabelDefault, Script::Confirm(true)]);
    rotate(&c.board, &c.store, &mut person, &opts(None, None)).unwrap_or_else(|h| panic!("{h}"));
    let paper = anchor_file(&c.dir.path().join("anchors"), "a").1.fingerprint;
    let text = c.refused(&[c.standing(&paper)]);
    assert!(text.contains("stands at 1.0.1 as a PAPER key") && text.contains("take the record from the new device"), "{text}");
}

/// THE ONE SKIP of the comparison: the record's one key stands in the account
/// already, as a device key — an earlier run's enrollment, or `enroll`'s. It
/// is not asked about again, and is said by its fingerprint and the label it
/// stands under, never the record's own; `no` at the retirement leaves all as
/// it was, and the retirement confirmed ends the rotation.
#[test]
fn a_carried_key_that_stands_already_is_named_and_not_asked_about_again() {
    let c = Carried::new();
    let mut person = Scripted::new(vec![Script::Typed(c.new.to_hex()[..8].into())]);
    enroll(&c.board, &c.store, &mut person, &EnrollOptions { principal: 1, payload: encode_enroll(&[c.own()]).into_bytes() }).unwrap_or_else(|h| panic!("{h}"));
    let relabelled = Enrollment::new(c.own().key.clone(), false, Some("another name".into())).unwrap();
    let before = c.board.health().unwrap().log_position();
    let mut person = Scripted::new(vec![Script::Confirm(false)]);
    rotate(&c.board, &c.store, &mut person, &opts(None, Some(&encode_enroll(&[relabelled])))).expect_err("declined at the retirement");
    let said = person.transcript.iter().find(|l| l.contains("already stands at 1.0.1 as a device key")).expect("the key is named");
    assert!(said.contains(&c.new.to_hex()) && said.contains("label: new laptop") && !said.contains("another name"), "{said}");
    assert!(!person.said("CONSENT confirm: `skep rotate --payload`"), "it is not asked about again");
    assert_eq!(c.board.health().unwrap().log_position(), before, "nothing was written");
    let mut person = Scripted::new(vec![Script::Confirm(true)]);
    let done = rotate(&c.board, &c.store, &mut person, &opts(None, Some(&encode_enroll(&[c.own()])))).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")));
    assert_eq!((done.old, done.new), (c.old, c.new));
}
