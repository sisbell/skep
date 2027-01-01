//! A key counts as it stood when the act was made: over accounts, over time, and over
//! boards that hide or change a record of keys.

use skep_client::address::doc_1_of;
use skep_client::board::{Scope, T_CLAIM, T_ENROLL};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::derive::principal_of;
use skep_client::derive::records::credential_records;
use skep_client::sign::{signer_from_seed, signer_from_seed_under};
use skep_client::verify::word::{KeyGap, Retired, Side, WayOn};
use skep_identity::{Enrollment, Fingerprint};

use super::lies::{link, row, Told};
use super::*;
use crate::common::{bare, claimed_dir, insert_text, wire_delegate, wire_enroll, wire_home, wire_retire, wire_session};

const T_NOTE: &str = "1.1.0.1.0.1.0.3.13";
const T_DISAVOWAL: &str = "1.1.0.1.0.1.0.3.58.2";

pub(super) fn enrols(signer: &HybridSigner, label: &str) -> [Enrollment; 1] {
    [Enrollment::new(HybridSigner::public_key(signer).clone(), false, Some(label.into())).expect("a label")]
}

/// The hand of `signer` on the board of `rig`, as the principal of `account`.
pub(super) fn hand(rig: &Rig, account: &str, principal: u64, signer: HybridSigner) -> Rig {
    let session = handshake(rig.board, Scope::Content, &signer, principal, Site::Session).expect("a session");
    let token = session.token().clone();
    Rig { bare: bare(rig.board, principal), session, token, signer, board: rig.board, account: account.to_string(), _daemon: None, dir: tempfile::tempdir().expect("a folder") }
}

/// An agent of the account of `above`, whose principal is `principal`: its keys come from
/// the hand of `above`, by a record in the space where that account's agents stand.
pub(super) fn agent_of(above: &Rig, principal: u64, new: u64, seed: u8) -> Rig {
    nth_agent_of(above, principal, 1, new, seed)
}

/// The `n`th agent of the same account, those before it made.
pub(super) fn nth_agent_of(above: &Rig, principal: u64, n: u64, new: u64, seed: u8) -> Rig {
    let (board, space) = (above.board, format!("{}.1", above.account));
    let account = format!("{space}.{n}");
    let of_the_space = match principal_of(board, &space).expect("the read") {
        Some(of_the_space) => of_the_space,
        None => {
            let as_above = wire_session(board, principal, &above.signer);
            wire_delegate(board, &as_above, &space, new + 1).expect("a space for agents");
            let as_the_space = wire_session(board, new + 1, &above.signer);
            wire_home(board, &as_the_space, &above.signer, &space).expect("its home");
            new + 1
        }
    };
    let as_the_space = wire_session(board, of_the_space, &above.signer);
    wire_delegate(board, &as_the_space, &account, new).expect("delegated");
    let signer = signer_from_seed(&[seed; 32]);
    wire_enroll(board, &as_the_space, &above.signer, &doc_1_of(&space), &account, &enrols(&signer, "an agent")).expect("the first record");
    let agent = hand(above, &account, new, signer);
    wire_home(board, &agent.token, &agent.signer, &account).expect("its home");
    agent
}

/// Serves the link at `act` and its row as if they stood at `at`.
fn later(rig: &Rig, act: &str, at: u64) -> Told {
    let stood = rig.link(act).at.unwrap();
    let was = sweep::rows(rig.board, None).into_iter().find(|row| row["at"] == stood).unwrap();
    let (row, link) = (row(at, move |one| { *one = was.clone(); one["at"] = json!(at) }), link(act, move |one| one["at"] = json!(at)));
    super::lies::both(vec![row, link])
}

/// An act signed before its key was retired reads signed, with the position of that beside
/// it; served behind the retirement it does not. So for the owner, for an agent of theirs
/// and for an agent of that one.
#[test]
fn a_key_counts_as_it_stood_when_the_act_was_made() {
    let owner = Rig::new();
    let agent = agent_of(&owner, 1, 790, 90);
    let beneath = agent_of(&agent, 790, 900, 91);
    assert_eq!((agent.account.as_str(), beneath.account.as_str()), ("1.0.1.1.1", "1.0.1.1.1.1.1"));
    for (rig, principal, seed) in [(&owner, 1, 61), (&agent, 790, 62), (&beneath, 900, 63)] {
        let (full, home) = (wire_session(rig.board, principal, &rig.signer), doc_1_of(&rig.account));
        let gone = signer_from_seed(&[seed; 32]);
        wire_enroll(rig.board, &full, &rig.signer, &home, &rig.account, &enrols(&gone, "second")).expect("enrolled");
        let key = Fingerprint::of(HybridSigner::public_key(&gone));
        let second = hand(rig, &rig.account, principal, gone);
        let notes = second.document();
        let (_, version) = second.file("by the second key");
        let note = second.names(&notes, &[], &[&version], T_NOTE, None);
        for act in [&note, &version] {
            let judged = rig.word(act);
            assert_eq!((&signed(&judged).account, signed(&judged).key, signed(&judged).retired), (&rig.account, key, Retired::No), "{}", rig.account);
        }
        let retires = wire_retire(rig.board, &full, &rig.signer, &home, &rig.account, &[key]).expect("retired");
        let since = rig.link(&retires).at.unwrap();
        for act in [&note, &version] {
            assert_eq!((signed(&rig.word(act)).key, signed(&rig.word(act)).retired), (key, Retired::Since(since)));
        }
        let after = rig.names(&notes, &[], &[&version], T_NOTE, None);
        let at = rig.link(&after).at.unwrap();
        assert!(is_signed(&rig.word(&after)));
        let judged = word(&owner.lying(later(rig, &note, at)), &note);
        assert!(matches!(judged.word, Word::Unsigned(WhatWasThere::FitsNoKey { keys: 1.., .. })), "{judged:?}");
    }
    // Every act of the three stands under its own account, and a key record's link is named.
    let swept = sweep::sweep(owner.board, None, owner.claim());
    assert!(swept.publications >= 3 && swept.links >= 6 && swept.named.iter().filter(|one| *one == "record").count() >= 8, "{swept:?}");
}

/// The owner's hand by a key of the other kind that skep makes, on a board that takes such
/// keys.
pub(super) fn of_the_other_kind() -> Rig {
    let (dir, store, key) = claimed_dir();
    let own = |port: u16| {
        let mut opts = skepd::AuthOptions::default();
        (opts.local_trust, opts.allow_preview_keys) = (true, true);
        opts.configured = vec![skepd::Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap()];
        opts
    };
    let daemon = skepd::embed(&dir.path().join("board"), 0, own, skepd::MediaOptions::default(), skepd::DEFAULT_WORKERS).expect("the daemon");
    let board: &'static Board = Box::leak(Box::new(crate::common::board(daemon.port())));
    let signer = store.load(&store.key_path(&key)).expect("the device key").signer();
    let full = wire_session(board, 1, &signer);
    let other = signer_from_seed_under(3, &[64; 32]).expect("a kind that this build makes");
    wire_enroll(board, &full, &signer, &doc_1_of(ACCOUNT), ACCOUNT, &enrols(&other, "preview")).expect("enrolled");
    let session = handshake(board, Scope::Content, &other, 1, Site::Session).expect("a session");
    let token = session.token().clone();
    Rig { session, token, bare: bare(board, 1), signer: other, board, account: ACCOUNT.to_string(), _daemon: Some(daemon), dir }
}

/// A key of the other kind that skep makes, on a board that takes such keys: its acts read
/// signed, and one that no key fits says how many of that kind were tried.
#[test]
fn a_key_of_the_other_kind_signs_too() {
    let rig = of_the_other_kind();
    let fingerprint = Fingerprint::of(HybridSigner::public_key(&rig.signer));
    let (page, version) = rig.file("by the other kind");
    let note = rig.names(&page, &[], &[&version], T_NOTE, None);
    for act in [&version, &note] {
        assert_eq!(signed(&rig.word(act)).key, fingerprint);
    }
    let other = sweep::rows(rig.board, None).into_iter().find(|row| row["at"].as_u64() == rig.link(&note).at).unwrap()["attest"].clone();
    let judged = word(&rig.lying(row(rig.word(&version).act.unwrap().position, move |one| one["attest"] = other.clone())), &version);
    assert!(matches!(&judged.word, Word::Unsigned(WhatWasThere::FitsNoKey { algorithm, keys: 1, .. }) if algorithm == "fndsa512-preview-ed25519"), "{judged:?}");
}

/// A record that its page shows no more counts still, a retirement too.
#[test]
fn a_record_that_its_page_shows_no_more_counts() {
    let rig = Rig::new();
    let (full, home) = (wire_session(rig.board, 1, &rig.signer), doc_1_of(ACCOUNT));
    let gone = signer_from_seed(&[61; 32]);
    let key = Fingerprint::of(HybridSigner::public_key(&gone));
    wire_enroll(rig.board, &full, &rig.signer, &home, ACCOUNT, &enrols(&gone, "second")).expect("enrolled");
    let second = hand(&rig, ACCOUNT, 1, gone);
    let notes = second.document();
    let note = second.names(&notes, &[], &[&notes], T_NOTE, None);
    wire_retire(rig.board, &full, &rig.signer, &home, ACCOUNT, &[key]).expect("retired");
    let stood = signed(&rig.word(&note)).retired;
    assert!(matches!(stood, Retired::Since(_)));
    // An ordinary new version of the page, which holds none of them.
    let meta = rig.metadata(&home);
    let (base, extent) = (meta["head"].as_str().unwrap_or(&home).to_string(), rig.metadata(meta["head"].as_str().unwrap_or(&home))["own_count"].as_str().unwrap().parse().unwrap());
    let blank = rig.publishes(&Publishes { doc: Some(&home), base: Some((&base, extent)), runs: vec![Placed::New(None, "A page.")], ..Publishes::default() });
    assert_eq!(rig.metadata(&blank)["own_count"], "7", "the premise: it shows no record");
    assert_eq!(signed(&rig.word(&note)).retired, stood);
    let judged = rig.word(&blank);
    assert!(matches!(&signed(&judged).beside.begins, skep_client::verify::word::Begins::NotTold { .. }), "{judged:?}");
    let after = rig.names(&notes, &[], &[&notes], T_NOTE, None);
    let judged = word(&rig.lying(later(&rig, &note, rig.link(&after).at.unwrap())), &note);
    assert!(matches!(judged.word, Word::Unsigned(_)), "{judged:?}");
    assert!(is_signed(&rig.word(&after)));
}

/// From a record that this build cannot read on, that account's keys are not known, and
/// before it they are; and so from one that the board does not serve, or without its place.
#[test]
fn a_record_that_is_not_read_leaves_the_keys_unknown_from_there_on() {
    let rig = Rig::new();
    let (full, home, notes) = (wire_session(rig.board, 1, &rig.signer), doc_1_of(ACCOUNT), rig.document());
    let before = rig.names(&notes, &[], &[&notes], T_NOTE, None);
    let second = signer_from_seed(&[61; 32]);
    let record = wire_enroll(rig.board, &full, &rig.signer, &home, ACCOUNT, &enrols(&second, "second")).expect("enrolled");
    let from = rig.link(&record).at.unwrap();
    let after = rig.names(&notes, &[], &[&notes], T_NOTE, None);
    // Each lie is about that record alone, which is fetched by its own address.
    let atom = rig.link(&record).from[0].start.clone();
    let of_the_atom = |change: fn(&mut Value)| {
        let atom = atom.clone();
        move |_: &str, asked: &Value, told: &mut Value| {
            if asked["op"] == "retrieve_i" {
                told["items"].as_array_mut().unwrap().iter_mut().filter(|item| item["at"] == atom.as_str()).for_each(change);
            }
        }
    };
    let newer = rig.lying(of_the_atom(|item| *item = serde_json::from_str(&item.to_string().replace("mldsa65-ed25519", "mldsa99-ed448")).unwrap()));
    let kept_back = rig.lying(of_the_atom(|item| item["value"] = Value::Null));
    for (board, why, side, way_on) in [(&newer, KeyGap::Unread, Side::Reader, WayOn::NewerBuild), (&kept_back, KeyGap::NotServed, Side::Board, WayOn::OperatorRestores)] {
        assert_eq!(signed(&word(board, &before)).retired, Retired::NotKnown);
        let judged = word(board, &after);
        assert_eq!(met(&judged), &Met::KeysNotKnown { account: ACCOUNT.to_string(), from, record: Some(record.clone()), why });
        let Word::NotDeterminable(told) = &judged.word else { panic!() };
        assert_eq!((told.side, told.way_on), (side, way_on));
    }
    // Without its place it could have stood before any act; and one that the search finds and
    // that is not served could be any.
    for lie in [link(&record, |one| one["at"] = Value::Null), link(&record, |one| *one = json!({"link": null, "at": null, "retracted_at": null}))] {
        let judged = word(&rig.lying(lie), &before);
        assert!(matches!(met(&judged), Met::KeysNotKnown { from: 0, .. }), "{judged:?}");
    }
    // A record that somebody wrote for the account elsewhere counts for nothing, read or not.
    let words = rig.file("no record").0;
    let stray = rig.names(&notes, &[words_(&words)], &[ACCOUNT], T_NOTE, None);
    let typed = link(&stray, |one| one["link"]["slots"][2][0]["start"] = json!(T_ENROLL));
    let found = stray.clone();
    let board = rig.lying(move |path, asked, told| {
        typed(path, asked, told);
        if asked["op"] == "find_links_ftt" && asked.to_string().contains(T_ENROLL) {
            told["addrs"].as_array_mut().unwrap().push(json!(found));
        }
    });
    assert!(is_signed(&word(&board, &after)));
}

fn words_(document: &str) -> StoredIspan {
    words(document, 1, 1)
}

/// The claim is a link of its exact type that leads from the claimant alone, and the
/// board's word of who claimed it decides nothing.
#[test]
fn the_claim_is_found_by_its_type_and_by_whom_it_leads_from() {
    let rig = Rig::new();
    let (_, version) = rig.file("words");
    // One written since, and one that stood there before the claim: the first key record's.
    let since = rig.names(&doc_1_of(ACCOUNT), &[], &[&version], T_NOTE, None);
    let before = format!("{}.0.2.1", doc_1_of(ACCOUNT));
    assert!(rig.link(&before).at.unwrap() < rig.claim());
    let board = rig.lying(move |_, asked, told| {
        if asked["op"] == "find_links_ftt" && asked.to_string().contains(T_CLAIM) {
            let found = told["addrs"].as_array_mut().unwrap();
            found.insert(0, json!(since));
            found.insert(0, json!(before));
        }
    });
    assert!(is_signed(&word(&board, &version)));
    // The claim itself stands where it did, and so does what is above it.
    let unsigned = rig.lying(row(rig.word(&version).act.unwrap().position, |one| drop(one.as_object_mut().unwrap().remove("attest"))));
    assert!(matches!(met(&word(&unsigned, &version)), Met::RowCut(_)));
    let another = rig.lying(|path, _, told| {
        if path == "/health" {
            *told = serde_json::from_str(&told.to_string().replace("\"claimant\":\"1.0.1\"", "\"claimant\":\"1.0.2\"")).unwrap();
        }
    });
    assert_eq!(another.health().unwrap().claimant(), Some("1.0.2"), "the premise");
    assert_eq!(met(&word(&another, &version)), &Met::NoClaim { claimant: Some("1.0.2".to_string()) });
    let none = rig.lying(|_, asked, told| {
        if asked["op"] == "find_links_ftt" && asked.to_string().contains(T_CLAIM) {
            told["addrs"] = json!([]);
        }
    });
    assert_eq!(met(&word(&none, &version)), &Met::NoClaim { claimant: Some(ACCOUNT.to_string()) });
    let claim = rig.claim();
    let link = sweep::rows(rig.board, None).into_iter().find(|row| row["at"] == claim).unwrap()["link"].as_str().unwrap().to_string();
    let placeless = rig.lying(super::lies::link(&link, |one| one["at"] = Value::Null));
    assert_eq!(met(&word(&placeless, &version)), &Met::NoPosition(link.clone()));
    assert_eq!(rig.word(&link).word, Word::BeforeAttestation);
}

/// What the keys cost does not grow with the board's past, and an act older than the oldest
/// state that the board keeps reads as any other.
#[test]
fn a_boards_past_costs_nothing_and_an_act_older_than_it_reads_signed() {
    let rig = Rig::new();
    let notes = rig.document();
    let (_, version) = rig.file("early words");
    let early = rig.names(&notes, &[], &[&version], T_NOTE, None);
    let requests = || {
        let (board, sent) = rig.door(None, |_, _, _| {});
        assert!(is_signed(&word(&board, &version)) && is_signed(&word(&board, &early)));
        sent.load(Ordering::SeqCst)
    };
    let (few, stood) = (requests(), rig.board.health().unwrap().log_position());
    let draft = mint(rig.board, &rig.bare, ACCOUNT, false);
    for _ in 0..700 {
        insert_text(rig.board, &rig.bare, &draft, 1, "x");
    }
    let now = rig.board.health().unwrap().log_position();
    assert!(now > stood + 2000, "{stood} to {now}");
    assert_eq!(requests(), few);
    // The board gives up its past states.
    let bulk = "z".repeat(262_144);
    for _ in 0..3 {
        for _ in 0..3 {
            insert_text(rig.board, &rig.bare, &draft, 1, &bulk);
        }
        rig._daemon.as_ref().unwrap().daemon().service_the_checkpoint_now();
    }
    let past = rig.board.op_at(None, stood, &frames::doc_metadata(&[&version])).unwrap();
    assert!(matches!(past, skep_client::board::AtAnswer::HistoryReclaimed { floor: Some(floor) } if floor > stood), "{past:?}");
    assert_eq!(credential_records(rig.board, ACCOUNT, &[]).unwrap().claim_entry, None, "the read of the commands finds no claim there");
    assert_eq!(requests(), few);
    let link = sweep::rows(rig.board, None).into_iter().rfind(|row| row["op"] == "make_link" && row["at"].as_u64() < Some(490) && row["link"].is_string()).unwrap();
    assert_eq!(rig.word(link["link"].as_str().unwrap()).word, Word::BeforeAttestation);
}

/// A link too heavy for any answer, of a key record's type in the author's own first
/// document, is no record, and stops no read.
#[test]
fn a_link_too_heavy_for_an_answer_is_no_key_record() {
    let rig = Rig::new();
    let (_, version) = rig.file("words");
    let heavy = rig.names(&doc_1_of(ACCOUNT), &[], &[&version], T_NOTE, None);
    let found = heavy.clone();
    let board = rig.lying(move |_, asked, told| {
        if asked["op"] == "find_links_ftt" && asked.to_string().contains(T_ENROLL) {
            told["addrs"].as_array_mut().unwrap().push(json!(found));
        }
        if asked["op"] == "read_link" && asked["links"].as_array().unwrap().iter().any(|link| *link == heavy.as_str()) {
            *told = json!({"resp": "rejected", "op": "read_link", "code": "too_many_items", "disposition": "permanent"});
        }
    });
    assert!(is_signed(&word(&board, &version)));
}

/// A link of the disavowal's type in the author's first document withholds the word, and is
/// named; and so does a look for one that the board refuses.
#[test]
fn a_disavowal_withholds_the_word() {
    let rig = Rig::new();
    let (_, version) = rig.file("words");
    let refuses = rig.lying(|_, asked, told| {
        if asked["op"] == "find_links_ftt" && asked.to_string().contains(T_DISAVOWAL) {
            *told = json!({"resp": "rejected", "op": "find_links_ftt", "code": "too_many_items", "disposition": "permanent"});
        }
    });
    assert_eq!(met(&word(&refuses, &version)), &Met::DisavowalsNotLookedFor("too_many_items".to_string()));
    // Another's is none of the author's.
    let elsewhere = rig.names(&rig.document(), &[], &[ACCOUNT], T_DISAVOWAL, None);
    assert!(is_signed(&rig.word(&version)) && is_signed(&rig.word(&elsewhere)));
    let disavowal = rig.names(&doc_1_of(ACCOUNT), &[], &[ACCOUNT], T_DISAVOWAL, None);
    assert_eq!(met(&rig.word(&version)), &Met::Disavowals(vec![disavowal]));
}
