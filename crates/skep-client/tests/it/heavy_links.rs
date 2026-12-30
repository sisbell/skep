//! A LINK ANOTHER ACCOUNT WROTE TOO HEAVY TO READ STOPS NO WALK (AUTH-1219;
//! SP-14), against the real daemon. Any account on a board may write, in a
//! published document of its own, a link that a search for another account's
//! credential records answers and whose value no answer carries. Each walk
//! that reads those records runs to its end beside one or two of them: the
//! recovery on its lost and its stolen arm, a retirement, a rotation, a
//! handoff under the giver's anchor and a hire in the place of an agent. And
//! so do the two walks that read a supersession trail, beside such a claim
//! from the old enrollment's link.
//!
//! Such a link is of one of three kinds, by the types that a search finds it by
//! (`types_beside_a_credentials`), and is a frame of megabytes to sign, to
//! judge and to weigh. The walks read an account's records by one function, so
//! each kind stands beside some walk and none beside all: beneath the
//! enrollment's type and beneath the retirement's, beside the recovery, which
//! asks both searches; the enrollment's beside another, beside the retirement
//! and the rotation; and beneath the enrollment's, beside the handoff and the
//! hire.

use std::path::PathBuf;

use skep_client::board::{Board, KeySetAnswer, T_ENROLL, T_SUPERSEDES};
use skep_client::ceremony::handoff::{handoff, HandoffOptions, HandoffOutcome};
use skep_client::ceremony::hire::{hire, HireOptions};
use skep_client::ceremony::recover::{recover, RecoverOptions};
use skep_client::ceremony::retire::{retire, RetireOptions};
use skep_client::ceremony::rotate::{rotate, RotateOptions};
use skep_client::derive::records::credential_records;
use skep_client::person::scripted::{Script, Scripted};
use skep_client::person::KeptOrPlaced;
use skep_client::sheet::KeyFile;
use skep_client::sign::signer_from_seed;
use skep_client::store::FileStore;
use skep_identity::{encode_enroll, Enrollment, Fingerprint};
use skep_signature::HybridSigner;

use crate::common::{anchor_file, assert_too_heavy, board, claimed_in, entry_of, fp_of, key_file, keygen, long_addresses, patient_board, plant_heavy_links, types_beside_a_credentials, wire_enroll, wire_link, wire_session};

/// The person's account, and its home.
const ACCOUNT: &str = "1.0.1";
const HOME: &str = "1.0.1.0.1";

/// A claimed enforcing board: the person's store with its device key, and
/// their two anchors.
struct Rig {
    dir: tempfile::TempDir,
    sd: skepd::Skepd,
    store: FileStore,
    device: Fingerprint,
    anchors: PathBuf,
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().expect("tempdir");
        let (sd, store, device) = claimed_in(dir.path(), false);
        let anchors = dir.path().join("anchors");
        Rig { dir, sd, store, device, anchors }
    }

    /// The board, asked for no past state: a walk goes by the keys' labels.
    fn walked(&self) -> Board {
        patient_board(self.sd.port(), false)
    }

    fn device(&self) -> HybridSigner {
        key_file(&self.store, &self.device).signer()
    }

    fn anchor(&self, which: &str) -> (PathBuf, KeyFile) {
        anchor_file(&self.anchors, which)
    }

    fn set(&self) -> skep_client::KeySet {
        let KeySetAnswer::Set(set) = board(self.sd.port()).key_set(ACCOUNT).expect("the set") else { panic!("{ACCOUNT} is no account") };
        set
    }
}

fn recovering(anchor: PathBuf, stolen: bool) -> RecoverOptions {
    RecoverOptions { principal: 1, anchor: Some(anchor), lost: vec![], stolen: Some(stolen), anchor_lost: false, anchor_out: vec![], paper: false, host_name: "testhost".into(), date: "2026-10-04".into() }
}

/// `walk`'s answer, or its halt with everything it said.
fn ended<T>(what: &str, walk: Result<T, skep_client::Halt>, person: &Scripted) -> T {
    walk.unwrap_or_else(|halt| panic!("{what} halted: {halt}\n{}", person.transcript.join("\n")))
}

/// The read of the account's records answers what it answered before the links
/// were written; and the recovery runs to its end on the lost arm and, the new
/// device lost in its turn, on the stolen one.
#[test]
fn another_accounts_oversized_link_stops_no_recovery() {
    let rig = Rig::new();
    let plain = patient_board(rig.sd.port(), true);
    let walked = rig.walked();
    let before = credential_records(&walked, ACCOUNT, &[]).expect("the records").records;
    assert!(before.len() == 1 && before[0].enrolled.len() == 3, "the premise: the genesis alone: {before:?}");
    let [beneath_the_enrollments, _, beneath_the_retirements] = types_beside_a_credentials();
    plant_heavy_links(&plain, &rig.anchors, &rig.device(), 2, ACCOUNT, &[beneath_the_enrollments, beneath_the_retirements]);
    let after = credential_records(&walked, ACCOUNT, &[]).unwrap_or_else(|halt| panic!("the read halted: {halt}")).records;
    assert_eq!(after, before, "the records that stood without them");

    let (kept, _) = rig.anchor("a");
    std::fs::remove_file(rig.store.key_path(&rig.device)).expect("the device is lost");
    let second = keygen(&rig.store, "notebook again");
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::Confirm(true), Script::Confirm(true)]);
    let done = ended("the lost arm", recover(&walked, &rig.store, &mut person, &recovering(kept.clone(), false)), &person);
    assert_eq!((done.enrolled, done.retired), (vec![second], vec![rig.device]));

    std::fs::remove_file(rig.store.key_path(&second)).expect("the second device is stolen");
    let third = keygen(&rig.store, "notebook a third time");
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::Confirm(true), Script::Confirm(true), Script::Answer("1.0.1.2".into())]);
    let done = ended("the stolen arm", recover(&walked, &rig.store, &mut person, &recovering(kept, true)), &person);
    assert_eq!((done.enrolled, done.retired), (vec![third], vec![second]));
    assert!(!done.recovery_read.is_empty() && done.warnings.is_empty(), "the recovery read ran: {:?}", done.warnings);
    let set = rig.set();
    assert!(set.enrolled(&third).is_some() && set.retired(&rig.device).is_some() && set.retired(&second).is_some());
}

/// `retire` of another device's key and `rotate` of this one's run to their
/// ends.
#[test]
fn another_accounts_oversized_link_stops_no_retirement_and_no_rotation() {
    let rig = Rig::new();
    let plain = patient_board(rig.sd.port(), true);
    let phone = signer_from_seed(&[77; 32]);
    let token = wire_session(&plain, 1, &rig.device());
    let entry = Enrollment::new(HybridSigner::public_key(&phone).clone(), false, Some("phone".into())).expect("a label");
    wire_enroll(&plain, &token, &rig.device(), HOME, ACCOUNT, &[entry]).expect("the second device");
    plain.session_close(&token).expect("the close");
    plant_heavy_links(&plain, &rig.anchors, &rig.device(), 2, ACCOUNT, &types_beside_a_credentials()[1..2]);

    let walked = rig.walked();
    let mut person = Scripted::new(vec![Script::Confirm(true)]);
    let done = ended("the retirement", retire(&walked, &rig.store, &mut person, &RetireOptions { principal: 1, fingerprint_prefix: fp_of(&phone).to_hex()[..8].into() }), &person);
    assert_eq!((done.fingerprint, done.label.as_deref()), (fp_of(&phone), Some("phone")));
    let mut person = Scripted::new(vec![Script::LabelDefault, Script::Confirm(true)]);
    let done = ended("the rotation", rotate(&walked, &rig.store, &mut person, &RotateOptions { principal: 1, label: None, payload: None }), &person);
    let set = rig.set();
    assert!(set.retired(&fp_of(&phone)).is_some() && set.retired(&rig.device).is_some() && set.enrolled(&done.new).is_some());
}

/// `handoff` under the giver's anchor reads the giver's records on that path
/// alone, and `hire` in the place of an agent reads that agent's.
#[test]
fn another_accounts_oversized_link_stops_no_handoff_and_no_hire() {
    let rig = Rig::new();
    let plain = patient_board(rig.sd.port(), true);
    plant_heavy_links(&plain, &rig.anchors, &rig.device(), 2, ACCOUNT, &types_beside_a_credentials()[..1]);
    let walked = rig.walked();
    let giving = |payload: Option<Vec<u8>>, anchor: Option<PathBuf>| HandoffOptions { principal: 1, account: "1.0.1.3".into(), payload, anchor };
    let mut person = Scripted::new(vec![]);
    let HandoffOutcome::Delegated { .. } = ended("the first beat", handoff(&walked, &rig.store, &mut person, &giving(None, None)), &person) else { panic!("delegated") };
    let friend = Enrollment::new(HybridSigner::public_key(&signer_from_seed(&[78; 32])).clone(), false, Some("friend".into())).expect("a label");
    let payload = format!("{}\n", encode_enroll(&[friend])).into_bytes();
    let (kept, _) = rig.anchor("a");
    let mut person = Scripted::new(vec![Script::Confirm(true), Script::Typed("1.0.1.3".into()), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true)]);
    let outcome = ended("the handoff", handoff(&walked, &rig.store, &mut person, &giving(Some(payload), Some(kept))), &person);
    assert!(matches!(&outcome, HandoffOutcome::Seeded { facts, .. } if facts.account == "1.0.1.3"), "{outcome:?}");

    let host = |name: &str| {
        let store = FileStore::open(rig.dir.path().join(name));
        let fp = keygen(&store, name);
        format!("{}\n", encode_enroll(&[entry_of(&key_file(&store, &fp), name)])).into_bytes()
    };
    let hiring = |payload: Vec<u8>, n: usize, replaces: Option<&str>| HireOptions {
        principal: 1,
        payload,
        anchorless: false,
        replaces: replaces.map(str::to_string),
        anchor_out: ["a", "b"].map(|which| rig.dir.path().join(format!("custody-{n}")).join(which)).to_vec(),
        paper: false,
        host_name: "testhost".into(),
        date: "2026-11-15".into(),
    };
    let hired = || Scripted::new(vec![Script::LabelDefault, Script::LabelDefault, Script::Confirm(true)]);
    let mut person = hired();
    let first = ended("the first hire", hire(&walked, &rig.store, &mut person, &hiring(host("scribe"), 1, None)), &person);
    plant_heavy_links(&plain, &rig.anchors, &rig.device(), 4, &first.facts.account, &types_beside_a_credentials()[..1]);
    let mut person = hired();
    let second = ended("the hire in its place", hire(&walked, &rig.store, &mut person, &hiring(host("scribe two"), 2, Some(&first.facts.account))), &person);
    assert!(second.facts.account != first.facts.account && person.said("`scribe`"), "the predecessor's label, off its records: {}", person.transcript.join("\n"));
}

/// A CLAIM ANOTHER ACCOUNT WROTE FROM THE OLD ENROLLMENT'S LINK, TOO HEAVY TO
/// READ, IS NO TRAIL. The claim is typed beneath the supersession's and names
/// thousands of long addresses, so the search for the trail answers it: the
/// rotation writes its own trail beside it, and the arm of a lost anchor,
/// whose fresh pair is enrolled by then, goes on to retire the lost paper.
#[test]
fn a_heavy_claim_from_the_old_enrollment_is_no_trail_and_stops_no_walk() {
    let rig = Rig::new();
    let plain = patient_board(rig.sd.port(), true);
    let genesis = credential_records(&plain, ACCOUNT, &[]).expect("the records").genesis().expect("the genesis").link.clone();
    // Another account's claim from the genesis' link, which both anchors and
    // the device were enrolled by.
    let stranger = signer_from_seed(&[202; 32]);
    let account = crate::common::keyed_sub_account(&plain, &rig.anchors, &rig.device(), 2, 5_002, &stranger, "another's");
    let token = wire_session(&plain, 5_002, &stranger);
    let home = crate::common::wire_home(&plain, &token, &stranger, &account).expect("the other account's own home");
    let (claim, _) = wire_link(&plain, &token, &stranger, &account, &home, std::slice::from_ref(&genesis), &long_addresses(), &[format!("{T_SUPERSEDES}.1")]).expect("the claim");
    plain.session_close(&token).expect("the close");
    let found = plain.guest(&skep_client::board::frames::find_links_ftt_from(T_SUPERSEDES, &genesis)).expect("the search");
    assert_eq!(found["addrs"], serde_json::json!([claim]), "the premise: the search for the trail finds the claim");
    assert_too_heavy(&plain, &claim);

    let walked = rig.walked();
    let mut person = Scripted::new(vec![Script::LabelDefault, Script::Confirm(true)]);
    let rotated = ended("the rotation", rotate(&walked, &rig.store, &mut person, &RotateOptions { principal: 1, label: None, payload: None }), &person);
    assert!(rotated.trail != claim && person.said("the supersession trail is written"), "{}", person.transcript.join("\n"));

    let (surviving, _) = rig.anchor("a");
    let (_, lost) = rig.anchor("b");
    let mut person = Scripted::new(vec![Script::YesNo(false), Script::LabelDefault, Script::LabelDefault, Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(false), Script::Confirm(true)]);
    let losing = RecoverOptions { lost: vec![lost.fingerprint.to_hex()[..8].into()], anchor_lost: true, anchor_out: vec![rig.dir.path().join("fresh-a"), rig.dir.path().join("fresh-b")], ..recovering(surviving.clone(), false) };
    let done = ended("the arm of a lost anchor", recover(&walked, &rig.store, &mut person, &losing), &person);
    assert!(done.retired == [lost.fingerprint] && person.said("the supersession trail is written"), "{}", person.transcript.join("\n"));
}

/// A HEAVY LINK IN THE ACCOUNT'S OWN HOME IS NO ENROLLMENT OF IT. A hand
/// holding the stolen device key writes it there before the stolen arm's
/// recovery read, which is made all the same.
#[test]
fn a_heavy_link_at_home_stops_no_recovery_from_a_stolen_device() {
    let rig = Rig::new();
    let plain = patient_board(rig.sd.port(), true);
    let thief = rig.device();
    let token = wire_session(&plain, 1, &thief);
    let (planted, _) = wire_link(&plain, &token, &thief, ACCOUNT, HOME, &long_addresses(), &["1.0.9".to_string()], &[format!("{T_ENROLL}.1")]).expect("the thief's link");
    plain.session_close(&token).expect("the close");
    assert_too_heavy(&plain, &planted);
    let (surviving, _) = rig.anchor("a");
    std::fs::remove_file(rig.store.key_path(&rig.device)).expect("the stolen device");
    let next = keygen(&rig.store, "a new notebook");
    let mut person = Scripted::new(vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::Confirm(true), Script::Confirm(true), Script::Answer("1.0.1.2".into())]);
    let done = ended("the stolen arm", recover(&rig.walked(), &rig.store, &mut person, &recovering(surviving, true)), &person);
    assert_eq!((done.enrolled, done.retired), (vec![next], vec![rig.device]));
    assert!(!done.recovery_read.is_empty(), "the recovery read ran");
}
