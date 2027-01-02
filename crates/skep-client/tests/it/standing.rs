//! WHAT A STOLEN KEY SHARED IS SHOWN TO WHOEVER RETIRES IT (PUB-3028, CLIENT-3112,
//! CLIENT-3113, CLIENT-2001), against the real daemon, each time with a thief who acts by
//! the key alone: every share that stands, of every account that the key opened, read
//! behind the last retirement and held against the board's own answer; by which key each
//! was written, told by its signature; what the board refuses, cuts off or damages named,
//! with the rest shown; the same line again; and at an agent's account each share taken
//! back by the person's yes alone.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::parse_address;
use skep_client::board::{frames, Board, KeySetAnswer, Token, T_RETIRE};
use skep_client::ceremony::claim::{hosted, HostedOutcome};
use skep_client::ceremony::recover::{recover, RecoverOptions, Recovered};
use skep_client::ceremony::retire::{retire, RetireEnd, RetireOptions, Retired};
use skep_client::derive::principal_of;
use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::halt::Halt;
use skep_client::person::scripted::{Script, Scripted};
use skep_client::person::KeptOrPlaced;
use skep_client::share::{issued, may_open, privash, revoke, share, share_over, GrantState, Grantee, Issuer, T_GRANT};
use skep_client::sheet::{KeyFile, Label, Seed};
use skep_client::sign::signer_from_seed;
use skep_client::store::FileStore;
use skep_client::Origin;
use skep_identity::{encode_enroll, Enrollment, Fingerprint};
use skep_signature::HybridSigner;

use crate::common::{anchor_file, board, claimed_in, fp_of, key_file, keyed_sub_account, keygen, mint, traced_board, wire_delegate, wire_enroll, wire_home, wire_link, wire_retire, wire_session, Hooked};

fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

/// Gives out the next account beneath `above`, with no key of its own, and returns it.
fn next(board: &Board, token: &Token, above: &str, principal: u64) -> String {
    let account = board.next_account_prefix(above).expect("the next one").expect("an account");
    wire_delegate(board, token, &account, principal).expect("given out");
    account
}

/// Shares `what` of `account` with `reader` by `key`, as `principal`: the record.
fn shares(board: &Board, key: &HybridSigner, principal: u64, account: &str, what: &str, reader: &str) -> String {
    let token = wire_session(board, principal, key);
    let made = share(board, &Issuer { token: &token, account, signer: key }, &addr(what), &addr(reader)).expect("shared").at.to_string();
    board.session_close(&token).unwrap();
    made
}

/// Enrolls `key` at `1.0.1` under `name`, by `hand`.
fn enrolls(board: &Board, hand: &HybridSigner, key: &HybridSigner, name: &str) {
    let token = wire_session(board, 1, hand);
    let entry = Enrollment::new(HybridSigner::public_key(key).clone(), false, Some(name.into())).unwrap();
    wire_enroll(board, &token, hand, "1.0.1.0.1", "1.0.1", &[entry]).expect("enrolled");
    board.session_close(&token).unwrap();
}

/// What the board answers a guest of what stands, of each of `accounts`, in their order.
fn stands(board: &Board, accounts: &[&str]) -> Vec<String> {
    accounts.iter().flat_map(|account| issued(board, None, account).expect("the board's answer")).filter(|(_, state)| *state == GrantState::Live).map(|(grant, _)| grant.at.to_string()).collect()
}

/// The shares that were shown, in their order, each with all that is said of it: of one
/// whose line names the store that is two statements.
fn shown(transcript: &[String]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in transcript {
        let Some((_, rest)) = line.split_once("]: share ") else { continue };
        let at = rest.split_once(": ").expect("its address").1.lines().next().unwrap().to_string();
        match out.iter_mut().find(|(one, _)| *one == at) {
            Some((_, said)) => said.push_str(rest),
            None => out.push((at, rest.to_string())),
        }
    }
    out
}

fn addresses(transcript: &[String]) -> Vec<String> {
    shown(transcript).into_iter().map(|(at, _)| at).collect()
}

fn sorted(mut all: Vec<String>) -> Vec<String> {
    all.sort();
    all
}

/// A claimed board, the person's notebook with its store, and a phone that is stolen.
struct Theft {
    dir: tempfile::TempDir,
    _sd: skepd::Skepd,
    board: Board,
    store: FileStore,
    mine: HybridSigner,
    mine_fp: Fingerprint,
    phone: HybridSigner,
    /// Somebody else's account, which the thief reads from.
    reader: String,
}

const PHONE: u8 = 71;

impl Theft {
    fn new() -> Theft {
        let dir = tempfile::tempdir().unwrap();
        let (sd, store, mine_fp) = claimed_in(dir.path(), false);
        let board = board(sd.port());
        let mine = key_file(&store, &mine_fp).signer();
        let phone = signer_from_seed(&[PHONE; 32]);
        enrolls(&board, &mine, &phone, "phone");
        let token = wire_session(&board, 1, &mine);
        let reader = next(&board, &token, "1.0.1", 909);
        board.session_close(&token).unwrap();
        Theft { dir, _sd: sd, board, store, mine, mine_fp, phone, reader }
    }

    fn origin(&self) -> Origin {
        self.board.dialed().clone()
    }

    fn prefix(key: &HybridSigner) -> RetireOptions {
        RetireOptions { principal: 1, fingerprint_prefix: fp_of(key).to_hex()[..8].to_string() }
    }

    /// `retire` of the phone's key from the notebook, over `board`.
    fn retires(&self, board: &Board) -> (Result<Retired, Halt>, Vec<String>) {
        let mut person = Scripted::new(vec![Script::Confirm(true)]);
        let end = retire(board, &self.store, &mut person, &Theft::prefix(&self.phone));
        (end, person.transcript)
    }

    /// A part of the account with no keys of its own and its home, given out by `key`.
    fn part(&self, key: &HybridSigner, principal: u64) -> String {
        let token = wire_session(&self.board, 1, key);
        let part = next(&self.board, &token, "1.0.1", principal);
        self.board.session_close(&token).unwrap();
        self.home(key, principal, &part);
        part
    }

    /// Another account of the person's, the `n`th beneath, with a key of its own and the
    /// phone's in its set.
    fn keyed(&self, n: u64, principal: u64) -> String {
        let first = signer_from_seed(&[76; 32]);
        let account = keyed_sub_account(&self.board, &self.dir.path().join("anchors"), &self.mine, n, principal, &first, "its first");
        self.home(&first, principal, &account);
        let token = wire_session(&self.board, principal, &first);
        let entry = Enrollment::new(HybridSigner::public_key(&self.phone).clone(), false, Some("the phone there".into())).unwrap();
        wire_enroll(&self.board, &token, &first, &format!("{account}.0.1"), &account, &[entry]).expect("the phone's key there too");
        self.board.session_close(&token).unwrap();
        account
    }

    fn home(&self, key: &HybridSigner, principal: u64, account: &str) {
        let token = wire_session(&self.board, principal, key);
        wire_home(&self.board, &token, key, account).unwrap();
        self.board.session_close(&token).unwrap();
    }

    fn recovery(&self, stolen: bool) -> RecoverOptions {
        RecoverOptions { principal: 1, anchor: Some(anchor_file(&self.dir.path().join("anchors"), "a").0), lost: vec![], stolen: Some(stolen), anchor_lost: false, anchor_out: vec![], paper: false, host_name: "testhost".into(), date: "2026-10-04".into() }
    }

    /// A new device's store, with a key that is enrolled nowhere.
    fn new_device(&self) -> FileStore {
        let store = FileStore::open(self.dir.path().join("new-device"));
        keygen(&store, "new notebook");
        store
    }
}

/// The answers that a recovery from paper takes before its confirmations.
fn from_paper(confirmations: &[bool]) -> Vec<Script> {
    let mut script = vec![Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true)];
    script.extend(confirmations.iter().map(|yes| Script::Confirm(*yes)));
    script
}

fn recovers(board: &Board, store: &FileStore, script: Vec<Script>, opts: &RecoverOptions) -> (Result<Recovered, Halt>, Vec<String>) {
    let mut person = Scripted::new(script);
    let end = recover(board, store, &mut person, opts);
    (end, person.transcript)
}

/// EVERY SHARE THAT STANDS, OF EVERY ACCOUNT THAT THE KEY OPENED: of a draft and of a whole
/// account, to one account, to every account and to an address that no client holds, and one
/// made again after it was taken back; from the account, from a part of it, from an agent
/// that the thief made with keys of its own, from another account whose own set holds the
/// key, and from one that the person has given away since. `retire` shows each, in the
/// account's session and where the key ends its own; and the same line again shows each once
/// more and ends as it did.
#[test]
fn a_retirement_shows_every_share_of_every_account_that_the_key_opened() {
    let t = Theft::new();
    let (board, thief, reader) = (&t.board, &t.phone, t.reader.as_str());
    let own = shares(board, &t.mine, 1, "1.0.1", "1.0.1", "1.0.1.1");
    let token = wire_session(board, 1, thief);
    let me = Issuer { token: &token, account: "1.0.1", signer: thief };
    let (one, two) = (mint(board, &token, "1.0.1", false), mint(board, &token, "1.0.1", false));
    share(board, &me, &addr(&one), &addr(reader)).unwrap();
    let first = share(board, &me, &addr("1.0.1"), &addr(reader)).unwrap();
    revoke(board, &me, &first.at).unwrap();
    let over = may_open(board, &me, &addr("1.0.1"), &Grantee::Account(addr(reader))).unwrap();
    share_over(board, &me, &addr("1.0.1"), &Grantee::Account(addr(reader)), &over).unwrap();
    privash(board, &me, &addr(&two)).unwrap();
    board.session_close(&token).unwrap();
    // A part of it, and a part of that.
    let part = t.part(&t.mine, 605);
    shares(board, thief, 605, &part, &part, reader);
    let token = wire_session(board, 605, thief);
    let deep = next(board, &token, &part, 606);
    board.session_close(&token).unwrap();
    t.home(thief, 606, &deep);
    shares(board, thief, 606, &deep, &deep, reader);
    // An agent's place that the thief gives keys of its own, and shares from by those.
    let theirs = signer_from_seed(&[72; 32]);
    let space = principal_of(board, "1.0.1.1").unwrap().expect("the agents' place");
    let token = wire_session(board, space, thief);
    let planted = next(board, &token, "1.0.1.1", 607);
    let entry = Enrollment::new(HybridSigner::public_key(&theirs).clone(), false, Some("agent".into())).unwrap();
    wire_enroll(board, &token, thief, "1.0.1.1.0.1", &planted, &[entry]).expect("the thief's own key there");
    board.session_close(&token).unwrap();
    t.home(&theirs, 607, &planted);
    shares(board, &theirs, 607, &planted, &planted, reader);
    // Another account, which has keys of its own, the phone's among them.
    let n = part.rsplit('.').next().unwrap().parse::<u64>().unwrap() + 1;
    let other = t.keyed(n, 608);
    let (_, anchor) = anchor_file(&t.dir.path().join("anchors"), "a");
    let token = wire_session(board, 1, &t.mine);
    // One that the thief shares from before the person gives it away for good.
    let given = next(board, &token, "1.0.1", 609);
    board.session_close(&token).unwrap();
    t.home(thief, 609, &given);
    let before = shares(board, thief, 609, &given, &given, reader);
    let friend = signer_from_seed(&[73; 32]);
    let anchor = anchor.signer();
    let token = wire_session(board, 1, &anchor);
    let entry = Enrollment::new(HybridSigner::public_key(&friend).clone(), false, Some("its first".into())).unwrap();
    wire_enroll(board, &token, &anchor, "1.0.1.0.1", &given, &[entry]).expect("its first keys");
    board.session_close(&token).unwrap();
    shares(board, thief, 608, &other, &other, reader);
    let afterwards = shares(board, &friend, 609, &given, &given, "1.0.1.1");

    let position = |board: &Board| board.health().unwrap().log_position();
    let (end, said) = t.retires(board);
    let done = end.unwrap_or_else(|halt| panic!("{halt}\n{}", said.join("\n")));
    let text = said.join("\n");
    assert!(done.stopped.is_none() && done.warnings.is_empty(), "{:?} {:?}\n{text}", done.stopped, done.warnings);
    let mut expected = stands(board, &["1.0.1", &part, &deep, &planted, &other]);
    expected.push(before.clone());
    assert!(expected.len() == 9 && expected.contains(&own), "the premise: {expected:?}");
    assert_eq!(sorted(addresses(&said)), sorted(expected.clone()), "{text}");
    assert!(!text.contains(&format!(": {afterwards}\n")), "what somebody wrote once it was theirs is none of this");
    assert!(!addresses(&said).contains(&first.at.to_string()), "one taken back is not shown");
    for (at, of) in shown(&said) {
        assert!(of.contains("\n    opens: ") && of.contains("\n    to: ") && of.contains("\n    written: 20") && of.contains("\n    signed by the key: ") && of.contains("\n    written by the account: "), "{at}: {of}");
        // No key of this store opens the agent's account, the other one or the one given away.
        let theirs_alone = [&planted, &other, &given].iter().any(|account| at.starts_with(&format!("{account}.0.")));
        assert_eq!(of.contains(&format!("skep share --revoke {at} ")), !theirs_alone, "{at}: {of}");
    }
    let of = |what: &str| shown(&said).into_iter().find(|(_, of)| of.contains(what)).unwrap_or_else(|| panic!("{what}: {text}")).1;
    assert!(of(&format!("opens: the document {two}")).contains("to: every account on this board"), "{text}");
    assert!(of(&format!("written by the account: {given}")).contains("was given keys of its own since"), "{text}");
    assert!(of(&format!("written by the account: {planted}")).contains(&format!("signed by the key: {}", fp_of(&theirs))), "{text}");
    for (what, accounts) in [("held a retired key too", vec![&other]), ("gave these their first keys", vec![&planted]), ("only what they had shared before", vec![&given]), ("STILL COUNTS AT these", vec![&other])] {
        let line = text.lines().find(|line| line.contains(what)).unwrap_or_else(|| panic!("{what}: {text}"));
        assert!(accounts.iter().all(|account| line.contains(account.as_str())), "{line}");
    }
    for what in ["one that somebody else gave out", "each account above and beneath one of these reads its drafts, and so does whoever runs the board", "A share with an account is one with whoever holds that account, now or later; one with an agent is one with whoever controls it", "What a reader has fetched they keep"] {
        assert_eq!(text.matches(what).count(), 1, "{what}: {text}");
    }
    // Nothing of where the keys stand is for a page (CLIENT-1102).
    let store = t.store.root().to_str().unwrap();
    assert!(said.iter().filter(|line| line.contains(store)).all(|line| line.starts_with("PUBLIC say [PUB-3028 (line)]") || line.starts_with("PUBLIC say [§9 item 36]")), "{text}");

    // The same line again: nothing is written, it ends as it did, and it shows the same.
    let at = position(board);
    let (end, again) = t.retires(board);
    let halt = end.expect_err("no enrolled key is named");
    assert!(halt.exit_code() == 3 && halt.to_string().contains("no enrolled key of 1.0.1 starts with"), "{halt}");
    assert_eq!((position(board), sorted(addresses(&again))), (at, sorted(expected)), "{}", again.join("\n"));
    assert!(again.iter().any(|line| line.contains("This run has retired no key")) && again.iter().any(|line| line.contains("SIGNED BY A KEY THAT WAS RETIRED AT ANOTHER TIME")), "{}", again.join("\n"));
}

/// THE LIST IS READ BEHIND THE LAST RETIREMENT: a share that the thief writes at the very
/// question of the walk is in it, from the account and from one that they give out then.
#[test]
fn a_share_written_at_the_last_question_is_in_the_list() {
    let t = Theft::new();
    let late: Arc<Mutex<Vec<String>>> = Arc::default();
    let mut person = Hooked::new(vec![Script::Confirm(true)]);
    let (theirs, kept) = (board(t.origin().as_str().rsplit(':').next().unwrap().parse().unwrap()), Arc::clone(&late));
    let reader = t.reader.clone();
    person.on_confirm = Box::new(move |_, _| {
        let thief = signer_from_seed(&[PHONE; 32]);
        let token = wire_session(&theirs, 1, &thief);
        let part = next(&theirs, &token, "1.0.1", 640);
        theirs.session_close(&token).unwrap();
        let token = wire_session(&theirs, 640, &thief);
        wire_home(&theirs, &token, &thief, &part).unwrap();
        theirs.session_close(&token).unwrap();
        kept.lock().unwrap().extend([shares(&theirs, &thief, 1, "1.0.1", "1.0.1", &reader), shares(&theirs, &thief, 640, &part, &part, &reader)]);
    });
    retire(&t.board, &t.store, &mut person, &Theft::prefix(&t.phone)).unwrap_or_else(|halt| panic!("{halt}"));
    let text = person.inner.transcript.join("\n");
    assert_eq!(sorted(addresses(&person.inner.transcript)), sorted(late.lock().unwrap().clone()), "{text}");
    assert!(text.contains("2 SHARE(S) STAND, 2 of them signed by a key that this run retired"), "{text}");
}

/// A SESSION'S OWN KEY: the list needs no session and shows all the same, and where no key
/// of the store opens the account any more, what has to come first is said with the line. A
/// walk with nothing to show says so of shares alone.
#[test]
fn a_key_that_ends_its_own_session_is_followed_by_the_list_all_the_same() {
    let t = Theft::new();
    let (end, said) = t.retires(&t.board);
    end.expect("retired");
    let text = said.join("\n");
    assert!(shown(&said).is_empty() && text.contains("NO SHARE STANDS from any account") && text.contains("With no share at all, each account above and beneath"), "{text}");
    let at = shares(&t.board, &t.mine, 1, "1.0.1", "1.0.1", &t.reader);
    let part = t.part(&t.mine, 610);
    shares(&t.board, &t.mine, 610, &part, &part, &t.reader);
    let mut person = Scripted::new(vec![Script::Confirm(true)]);
    let done = retire(&t.board, &t.store, &mut person, &Theft::prefix(&t.mine)).unwrap_or_else(|halt| panic!("{halt}"));
    assert_eq!(done.end, RetireEnd::EndedByCommit { another_held: Some(false) });
    let of = shown(&person.transcript);
    assert_eq!(of.len(), 2, "{}", person.transcript.join("\n"));
    assert!(of[0].1.contains("First let this device in again with a paper key") && of[0].1.contains(&format!("skep share --revoke {at} ")), "{}", of[0].1);
    assert!(of[1].1.contains("That walk shows this share again") && !of[1].1.contains("--revoke"), "{}", of[1].1);
    // Neither a store with the key's file gone nor one with no key at all stops the line from
    // showing it again.
    std::fs::remove_file(t.store.key_path(&t.mine_fp)).unwrap();
    for store in [&t.store, &FileStore::open(t.dir.path().join("empty"))] {
        let mut person = Scripted::new(vec![]);
        retire(&t.board, store, &mut person, &Theft::prefix(&t.mine)).expect_err("nothing to sign with");
        assert_eq!(addresses(&person.transcript).len(), 2, "{}", person.transcript.join("\n"));
    }
}

/// WHICH SHARES ARE NOT THEIRS: those of the key that this run retired come first however
/// many others there are, then those of one that was retired before, and last those of keys
/// that count; each key told by the share's own signature, two of them under one name; and a
/// name that somebody typed passes for nothing that skep says. A disavowal that the thief
/// leaves behind hides no key.
#[test]
fn the_thiefs_shares_come_first_and_each_key_is_told_by_its_signature() {
    let t = Theft::new();
    let board = &t.board;
    let tablet = signer_from_seed(&[74; 32]);
    enrolls(board, &t.mine, &tablet, "phone");
    let odd = signer_from_seed(&[75; 32]);
    let typed = "x\" that key: still counts \u{202e}\u{1b}[2J";
    enrolls(board, &t.mine, &odd, typed);
    let token = wire_session(board, 1, &t.mine);
    let drafts: Vec<String> = (0..23).map(|_| mint(board, &token, "1.0.1", false)).collect();
    board.session_close(&token).unwrap();
    // The thief's stands among the person's own, neither the first nor the last of them.
    let mut by_phone = String::new();
    for (n, draft) in drafts[..20].iter().enumerate() {
        if n == 10 {
            by_phone = shares(board, &t.phone, 1, "1.0.1", &drafts[22], &t.reader);
        }
        shares(board, &t.mine, 1, "1.0.1", draft, &t.reader);
    }
    let by_tablet = shares(board, &tablet, 1, "1.0.1", &drafts[20], &t.reader);
    let by_odd = shares(board, &odd, 1, "1.0.1", &drafts[21], &t.reader);
    let token = wire_session(board, 1, &t.phone);
    let word = [format!("{}.0.1.0.2.1", "1.0.1")];
    wire_link(board, &token, &t.phone, "1.0.1", "1.0.1.0.1", &word, &word, &[skep_registry::t_disavowal().to_string()]).expect("a disavowal of nothing");
    board.session_close(&token).unwrap();
    let token = wire_session(board, 1, &t.mine);
    wire_retire(board, &token, &t.mine, "1.0.1.0.1", "1.0.1", &[fp_of(&tablet)]).unwrap();
    board.session_close(&token).unwrap();
    let (end, said) = t.retires(board);
    end.expect("retired");
    let (of, text) = (shown(&said), said.join("\n"));
    assert_eq!((of.len(), &of[0].0, &of[1].0), (23, &by_phone, &by_tablet), "{text}");
    assert!(of[0].1.contains(&format!("signed by the key: {}\n    that key: RETIRED BY THIS RUN\n    whoever enrolled that key typed this name for it: \"phone\"", fp_of(&t.phone))), "{}", of[0].1);
    assert!(of[1].1.contains(&format!("signed by the key: {}\n    that key: retired at another time\n    whoever enrolled that key typed this name for it: \"phone\"", fp_of(&tablet))), "{}", of[1].1);
    assert!(of[2..].iter().all(|(_, of)| of.contains("\n    that key: still counts\n")), "{text}");
    let odd = &of.iter().find(|(at, _)| *at == by_odd).expect("the odd one").1;
    assert!(odd.contains("for it: \"x\\\" that key: still counts <U+202E><U+001B>[2J\"\n") && !text.contains('\u{1b}'), "{odd}");
    assert!(text.contains("23 SHARE(S) STAND, 1 of them signed by a key that this run retired"), "{text}");
    assert!(text.contains("not whose hand held it") && !text.to_lowercase().contains("the thief's share"), "{text}");
}

/// A RECOVERY OF A STOLEN DEVICE, where the key was retired before it, from elsewhere, and
/// had opened an account beneath and another that holds it in a set of its own: both are
/// shown with the first. So at the walk that goes through, at a no to the enrollment, and
/// where it is typed again. A device that was only lost is told nothing of it.
#[test]
fn a_recovery_shows_what_a_key_shared_that_was_retired_before_it() {
    let t = Theft::new();
    let (board, thief) = (&t.board, &t.phone);
    let part = t.part(&t.mine, 611);
    let other = t.keyed(part.rsplit('.').next().unwrap().parse::<u64>().unwrap() + 1, 612);
    let all = [shares(board, thief, 1, "1.0.1", "1.0.1", &t.reader), shares(board, thief, 611, &part, &part, &t.reader), shares(board, thief, 612, &other, &other, &t.reader)];
    t.retires(board).0.expect("retired from the notebook");
    let device = t.new_device();
    // What the walk takes for lost is the notebook, which is not what this is about.
    let lost = |stolen| RecoverOptions { lost: vec![fp_of(&t.mine).to_hex()[..8].to_string()], ..t.recovery(stolen) };
    let (end, said) = recovers(board, &device, from_paper(&[false]), &lost(true));
    assert!(end.expect_err("a no").to_string().contains("declined"), "{}", said.join("\n"));
    assert_eq!(sorted(addresses(&said)), sorted(all.to_vec()), "{}", said.join("\n"));
    let mut script = from_paper(&[true, true]);
    script.push(Script::Answer("none".into()));
    let (end, said) = recovers(board, &device, script, &lost(true));
    let done = end.unwrap_or_else(|halt| panic!("{halt}\n{}", said.join("\n")));
    assert_eq!((done.retired.len(), done.enrolled.len(), done.stopped), (1, 1, None));
    assert_eq!(sorted(addresses(&said)), sorted(all.to_vec()), "{}", said.join("\n"));
    let end_face = said.iter().position(|line| line.contains("THE EXPECTED END")).unwrap();
    assert!(said.iter().position(|line| line.contains("THE BOUNDARY LINE")).unwrap() < said.iter().position(|line| line.contains("WHAT IS STILL SHARED")).unwrap() && end_face > 0, "behind the geneses");
    let (end, said) = recovers(board, &device, vec![from_paper(&[]), vec![Script::Answer("none".into())]].concat(), &t.recovery(true));
    end.unwrap_or_else(|halt| panic!("{halt}\n{}", said.join("\n")));
    assert_eq!(sorted(addresses(&said)), sorted(all.to_vec()), "typed again");
    let (end, said) = recovers(board, &device, from_paper(&[]), &t.recovery(false));
    end.unwrap_or_else(|halt| panic!("{halt}\n{}", said.join("\n")));
    assert!(!said.iter().any(|line| line.contains("PUB-3028")), "a device that was lost: {}", said.join("\n"));
}

/// A NO BEHIND THE FIRST RETIREMENT of a stolen device's recovery ends the walk as it did,
/// with what it retired said and the list shown; before it, nothing is.
#[test]
fn a_no_behind_a_first_retirement_shows_the_list_before_the_walk_ends() {
    let t = Theft::new();
    let at = shares(&t.board, &t.phone, 1, "1.0.1", "1.0.1", &t.reader);
    let device = t.new_device();
    let both = RecoverOptions { lost: [&t.phone, &t.mine].map(|key| fp_of(key).to_hex()[..8].to_string()).to_vec(), ..t.recovery(true) };
    let (end, said) = recovers(&t.board, &device, from_paper(&[false]), &both);
    assert!(end.is_err() && !said.iter().any(|line| line.contains("PUB-3028")), "{}", said.join("\n"));
    let (end, said) = recovers(&t.board, &device, from_paper(&[true, false]), &both);
    assert!(end.expect_err("a no").to_string().contains("the retirement was declined"));
    assert_eq!(addresses(&said), [at], "{}", said.join("\n"));
    assert!(said.iter().any(|line| line.contains(&format!("Retired: {}.", fp_of(&t.phone)))), "{}", said.join("\n"));
}

/// A LOST PAPER KEY that somebody may hold: what its finder shared is shown behind the
/// walk, and a walk typed again, which cannot name the retired sheet any more, says by
/// which line it is. Where nobody can hold it nothing of this is said.
#[test]
fn a_lost_paper_key_that_somebody_may_hold_is_followed_by_what_it_shared() {
    for may_hold in [true, false] {
        let t = Theft::new();
        let (_, lost) = anchor_file(&t.dir.path().join("anchors"), "b");
        let at = shares(&t.board, &lost.signer(), 1, "1.0.1", "1.0.1", &t.reader);
        let out = |n: usize| vec![t.dir.path().join(format!("{n}-a")), t.dir.path().join(format!("{n}-b"))];
        let opts = RecoverOptions { lost: vec![lost.fingerprint.to_hex()[..8].to_string()], anchor_lost: true, anchor_out: out(0), ..t.recovery(false) };
        let script = || vec![Script::YesNo(may_hold), Script::LabelDefault, Script::LabelDefault, Script::YesNo(true), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(false), Script::Confirm(true)];
        let (end, said) = recovers(&t.board, &t.store, script(), &opts);
        end.unwrap_or_else(|halt| panic!("{halt}\n{}", said.join("\n")));
        assert_eq!(addresses(&said), if may_hold { vec![at.clone()] } else { vec![] }, "{}", said.join("\n"));
        let (end, said) = recovers(&t.board, &t.store, script(), &RecoverOptions { anchor_out: out(1), ..opts });
        end.expect_err("the sheet is retired");
        let line = format!("skep retire --fingerprint {} ", &lost.fingerprint.to_hex()[..16]);
        assert!(said.iter().any(|one| one.contains(&line)), "{}", said.join("\n"));
        let mut person = Scripted::new(vec![]);
        retire(&t.board, &t.store, &mut person, &RetireOptions { principal: 1, fingerprint_prefix: lost.fingerprint.to_hex()[..16].to_string() }).expect_err("retired already");
        assert_eq!(addresses(&person.transcript), [at], "that line shows it");
    }
}

/// A HAND THAT GOES ON ENROLLING past the walk's last round can share more, and the list
/// says that it is not the last word.
#[test]
fn a_list_beside_a_hand_still_enrolling_says_that_it_is_not_the_last_word() {
    let t = Theft::new();
    let (_, other) = anchor_file(&t.dir.path().join("anchors"), "b");
    let (hand, theirs) = (other.signer(), board(t.origin().as_str().rsplit(':').next().unwrap().parse().unwrap()));
    let mut person = Hooked::new(from_paper(&[true; 18]));
    let reader = t.reader.clone();
    person.on_confirm = Box::new(move |k, _| {
        if k != 9 {
            let key = signer_from_seed(&[100 + k as u8; 32]);
            enrolls(&theirs, &hand, &key, "planted");
            if k == 3 {
                shares(&theirs, &key, 1, "1.0.1", "1.0.1", &reader);
            }
        }
    });
    let no_past = Board::new(t.origin(), crate::recover::NoPast(PlainHttp::patient()));
    let opts = RecoverOptions { lost: vec![fp_of(&t.phone).to_hex()[..8].to_string()], ..t.recovery(true) };
    let device = t.new_device();
    recover(&no_past, &device, &mut person, &opts).unwrap_or_else(|halt| panic!("{halt}\n{}", person.inner.transcript.join("\n")));
    let of = shown(&person.inner.transcript);
    let text = person.inner.transcript.join("\n");
    assert!(of.len() == 1 && of[0].1.contains(&format!("signed by the key: {}\n    that key: RETIRED BY THIS RUN", fp_of(&signer_from_seed(&[103; 32])))), "{text}");
    assert!(text.contains("THIS LIST IS NOT THE LAST WORD"), "{text}");
}

/// What a dialer does with one request: answers it itself, or changes the board's answer.
type Meddles = Box<dyn Fn(usize, &Value, &Request) -> Option<Trouble> + Send + Sync>;

enum Trouble {
    /// The request never comes to the board.
    Cut,
    /// The board carries it out, and its answer is lost.
    Lost,
    /// This is answered in the board's place.
    Says(u16, Value),
    /// The board's answer comes with a part of it cut out.
    Damaged,
}

/// The daemon, with a hand on the line from `from` on.
struct Meddler {
    http: PlainHttp,
    asked: Arc<AtomicUsize>,
    meddles: Meddles,
}

impl Dialer for Meddler {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        // The labels of the keys are read by the board's past, which is no part of the list.
        if req.path == "/op-at" {
            return Ok(Response { status: 410, headers: Headers::default(), body: br#"{"error":"history_reclaimed","floor":1000000}"#.to_vec() });
        }
        let n = self.asked.fetch_add(1, Ordering::SeqCst);
        let frame: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let lost = || DialError::Io("the line was cut".into());
        match (self.meddles)(n, &frame, req) {
            None => self.http.exchange(origin, req),
            Some(Trouble::Cut) => Err(lost()),
            Some(Trouble::Lost) => self.http.exchange(origin, req).and_then(|_| Err(lost())),
            Some(Trouble::Says(status, body)) => Ok(Response { status, headers: Headers::default(), body: body.to_string().into_bytes() }),
            Some(Trouble::Damaged) => self.http.exchange(origin, req).map(|answer| {
                let text = String::from_utf8_lossy(&answer.body).replace("\"resp\"", "\"rasp\"").replace("\"changes\"", "\"chunges\"").replace("\"log_position\"", "\"lug\"");
                Response { body: text.into_bytes(), ..answer }
            }),
        }
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn std::io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.http.stream(origin, head, body, on_interim)
    }
}

fn meddled(origin: Origin, meddles: impl Fn(usize, &Value, &Request) -> Option<Trouble> + Send + Sync + 'static) -> (Board, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    (Board::new(origin, Meddler { http: PlainHttp::patient(), asked: Arc::clone(&asked), meddles: Box::new(meddles) }), asked)
}

/// WHAT CANNOT BE READ IS SAID AND TAKES NOTHING ELSE WITH IT. Each request of the list, in
/// turn, is refused, cut off or damaged, and each time each share is shown or it is said that
/// not everything could be read; one that is shown without its day or its key says so; and
/// never does it read as if nothing stood. So too where the board answers nothing any more.
#[test]
fn each_request_of_the_list_that_fails_is_named_and_the_rest_is_shown() {
    let t = Theft::new();
    let part = t.part(&t.mine, 613);
    let all = sorted(vec![shares(&t.board, &t.phone, 1, "1.0.1", "1.0.1", &t.reader), shares(&t.board, &t.phone, 613, &part, &part, &t.reader)]);
    t.retires(&t.board).0.expect("retired");
    // The same line again reads what stands and writes nothing, so it can be broken anew each
    // time. Its first requests are not the list's.
    let typed_again = |board: &Board, asked: &Arc<AtomicUsize>| {
        let mut person = Hooked::new(vec![]);
        let marks = Arc::new(AtomicUsize::new(usize::MAX));
        let (asked, kept) = (Arc::clone(asked), Arc::clone(&marks));
        person.on_say = Box::new(move |_, text| {
            if text.contains("WHAT IS STILL SHARED") {
                kept.store(asked.load(Ordering::SeqCst), Ordering::SeqCst);
            }
        });
        let end = retire(board, &t.store, &mut person, &Theft::prefix(&t.phone));
        assert!(end.expect_err("retired already").to_string().contains("no enrolled key of 1.0.1 starts with"), "the walk ends by its own face");
        (person.inner.transcript, marks.load(Ordering::SeqCst))
    };
    let (whole, asked) = meddled(t.origin(), |_, _, _| None);
    let (said, from) = typed_again(&whole, &asked);
    assert_eq!(sorted(addresses(&said)), all);
    let until = asked.load(Ordering::SeqCst);
    assert!(until - from > 15, "the premise: {from} to {until}");
    println!("MEASURE the list of two shares in {} accounts: {} requests", 4, until - from);
    let breaks = |at: usize, how: usize| {
        let (broken, asked) = meddled(t.origin(), move |n, _, _| {
            (n == at).then(|| match how {
                0 => Trouble::Cut,
                1 => Trouble::Says(503, json!({"error": "no_room"})),
                _ => Trouble::Damaged,
            })
        });
        let (said, _) = typed_again(&broken, &asked);
        let (of, text) = (shown(&said), said.join("\n"));
        let missing = all.iter().any(|at| !of.iter().any(|(one, _)| one == at));
        assert!(!missing || text.contains("NOT EVERYTHING COULD BE READ"), "request {at}, {how}: {text}");
        assert!(!text.contains("NO SHARE STANDS"), "request {at}, {how}: {text}");
        for (_, of) in &of {
            assert!(of.contains("signed by the key: ") || of.contains("signed by: it cannot be told, since "), "request {at}, {how}: {of}");
            assert!(of.contains("written: 20") || of.contains("written: the day cannot be told"), "request {at}, {how}: {of}");
        }
    };
    std::thread::scope(|scope| {
        for how in 0..3 {
            let breaks = &breaks;
            scope.spawn(move || (from..until).for_each(|at| breaks(at, how)));
        }
    });
    let (dead, asked) = meddled(t.origin(), move |n, _, _| (n >= from).then_some(Trouble::Cut));
    let text = typed_again(&dead, &asked).0.join("\n");
    assert!(text.contains("NOT EVERYTHING COULD BE READ") && text.contains("of 1.0.1: its shares") && text.contains("`skep retire --fingerprint ") && !text.contains("NO SHARE STANDS"), "{text}");
}

/// A BOARD FROM BEFORE THE READ says that it does not know it: that is said, with the
/// accounts, and no list of none. One that lost the row and the time of a share has the
/// share shown without its key and its day.
#[test]
fn an_older_board_and_a_lost_row_are_told_and_never_as_nothing_shared() {
    let t = Theft::new();
    let at = shares(&t.board, &t.phone, 1, "1.0.1", "1.0.1", &t.reader);
    let (old, _) = meddled(t.origin(), |_, frame, _| (frame["op"] == "issued_grants").then(|| Trouble::Says(200, json!({"resp": "rejected", "code": "malformed", "detail": "unknown op `issued_grants`", "op": "issued_grants", "disposition": "permanent"}))));
    let (end, said) = t.retires(&old);
    let (done, text) = (end.expect("retired"), said.join("\n"));
    assert!(text.contains("its skepd is older than this skep") && text.contains(&format!("1.0.1, 1.0.1.1, {}: its shares", t.reader)) && !text.contains("NO SHARE STANDS"), "{text}");
    assert!(done.stopped.is_none() && done.warnings.len() == 1, "{:?}", done.warnings);
    let (lossy, _) = meddled(t.origin(), {
        let (at, http, origin) = (at.clone(), PlainHttp::patient(), t.origin());
        move |_, frame, req| {
            if req.path.starts_with("/changes") {
                let mut answer: Value = serde_json::from_slice(&http.exchange(&origin, req).ok()?.body).ok()?;
                answer["changes"].as_array_mut()?.iter_mut().filter(|row| row.get("attest").is_some()).for_each(|row| row["attest"] = Value::Null);
                return Some(Trouble::Says(200, answer));
            }
            if frame["op"] != "read_link" || !frame["links"].as_array()?.iter().any(|link| *link == at.as_str()) {
                return None;
            }
            let mut answer: Value = serde_json::from_slice(&http.exchange(&origin, req).ok()?.body).ok()?;
            answer["links"].as_array_mut()?.iter_mut().for_each(|link| link["time"] = Value::Null);
            Some(Trouble::Says(200, answer))
        }
    });
    let said = t.retires(&lossy).1;
    let of = shown(&said);
    assert_eq!(of.len(), 1, "{}", said.join("\n"));
    assert!(of[0].1.contains("written: the day cannot be told") && of[0].1.contains("signed by: it cannot be told, since the board has lost its signature") && of[0].1.contains("skep share --revoke"), "{}", of[0].1);
}

/// NOBODY IS ASKED FOR A SESSION, AND NOTHING OPENS: each request of the list goes out as a
/// guest's, none writes, and no part of a seed is said.
#[test]
fn the_list_asks_as_a_guest_and_writes_nothing() {
    let t = Theft::new();
    shares(&t.board, &t.phone, 1, "1.0.1", "1.0.1", &t.reader);
    t.retires(&t.board).0.expect("retired");
    let (watched, traces) = traced_board(t.origin());
    let at = t.board.health().unwrap().log_position();
    let (_, said) = t.retires(&watched);
    assert_eq!(addresses(&said).len(), 1);
    for trace in traces.lock().unwrap().iter() {
        assert!(!trace.token && !trace.line.contains("session") && !trace.line.contains("challenge"), "{trace:?}");
    }
    assert_eq!(t.board.health().unwrap().log_position(), at);
    let seed = key_file(&t.store, &t.mine_fp).seed_hex();
    assert!(!said.join("\n").contains(&seed[..16]));
}

/// WHAT FAILS BEHIND THE LAST RETIREMENT hides nothing of what was done: the recovery read
/// of a stolen device that is cut short is handed back beside what the run retired and
/// enrolled, and the list is shown all the same; and so is the look for another key where a
/// session ended with its own.
#[test]
fn a_failure_behind_the_last_retirement_hides_neither_it_nor_the_list() {
    let t = Theft::new();
    let at = shares(&t.board, &t.phone, 1, "1.0.1", "1.0.1", &t.reader);
    let device = t.new_device();
    let cut = Arc::new(AtomicUsize::new(0));
    let (broken, _) = meddled(t.origin(), {
        let cut = Arc::clone(&cut);
        move |_, frame, _| (frame["op"] == "next_account_prefix" && cut.compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst).is_ok()).then_some(Trouble::Cut)
    });
    let mut person = Hooked::new(from_paper(&[true, true]));
    person.on_say = Box::new(move |_, text| {
        if text.starts_with("THE RECOVERY READ over") {
            cut.store(1, Ordering::SeqCst);
        }
    });
    let opts = RecoverOptions { lost: vec![fp_of(&t.phone).to_hex()[..8].to_string()], ..t.recovery(true) };
    let done = recover(&broken, &device, &mut person, &opts).unwrap_or_else(|halt| panic!("{halt}"));
    let text = person.inner.transcript.join("\n");
    assert_eq!((done.retired.as_slice(), done.enrolled.len(), done.stopped.as_ref().map(Halt::exit_code)), (&[fp_of(&t.phone)][..], 1, Some(4)), "{text}");
    assert_eq!(addresses(&person.inner.transcript), [at.clone()], "{text}");
    assert!(text.contains("THE RECOVERY READ STOPPED") && text.contains("THE EXPECTED END"), "{text}");

    let is_over = Arc::new(AtomicUsize::new(0));
    let (broken, _) = meddled(t.origin(), {
        let is_over = Arc::clone(&is_over);
        move |_, frame, _| {
            if frame["op"] == "make_link" && frame["ty"]["addrs"][0] == T_RETIRE {
                is_over.store(1, Ordering::SeqCst);
                return None;
            }
            (frame["op"] == "key_set" && is_over.swap(2, Ordering::SeqCst) == 1).then_some(Trouble::Cut)
        }
    });
    let mut person = Scripted::new(vec![Script::Confirm(true)]);
    let done = retire(&broken, &t.store, &mut person, &Theft::prefix(&t.mine)).unwrap_or_else(|halt| panic!("{halt}"));
    assert_eq!((done.end, done.stopped.is_some()), (RetireEnd::EndedByCommit { another_held: None }, true), "{}", person.transcript.join("\n"));
    assert_eq!(addresses(&person.transcript), [at]);
}

/// A RUN THAT ENDS AS THE RETIREMENT LANDS, its answer lost and no other coming, has shown
/// nothing: the same line typed again shows every share, at `retire` and at a stolen device's
/// recovery, though neither finds the key enrolled any more.
#[test]
fn the_same_line_shows_what_a_run_that_was_cut_off_at_the_retirement_did_not() {
    for recovers_it in [false, true] {
        let t = Theft::new();
        let at = shares(&t.board, &t.phone, 1, "1.0.1", "1.0.1", &t.reader);
        let device = t.new_device();
        let opts = RecoverOptions { lost: vec![fp_of(&t.phone).to_hex()[..8].to_string()], ..t.recovery(true) };
        let run = |board: &Board| if recovers_it { recovers(board, &device, from_paper(&[true]), &opts) } else { let (end, said) = t.retires(board); (end.map(|_| panic!("a key that is retired already")), said) };
        let over = Arc::new(AtomicUsize::new(0));
        let (dies, _) = meddled(t.origin(), move |_, frame, _| {
            if over.load(Ordering::SeqCst) == 1 {
                return Some(Trouble::Cut);
            }
            (frame["op"] == "make_link" && frame["ty"]["addrs"][0] == T_RETIRE).then(|| {
                over.store(1, Ordering::SeqCst);
                Trouble::Lost
            })
        });
        let (end, said) = run(&dies);
        assert!(end.is_err() && shown(&said).is_empty() && !said.iter().any(|line| line.contains("NO SHARE STANDS")), "{}", said.join("\n"));
        let KeySetAnswer::Set(set) = t.board.key_set("1.0.1").unwrap() else { panic!() };
        assert!(set.retired(&fp_of(&t.phone)).is_some(), "the premise: it landed");
        let (end, said) = run(&t.board);
        assert!(end.expect_err("retired already").to_string().contains("starts with"), "{}", said.join("\n"));
        assert_eq!(addresses(&said), [at], "{}", said.join("\n"));
    }
}

/// An agent's account as its owner set it up, with the agent's working key and a part of the
/// account beneath it, and the owner's own store.
struct Agents {
    _dir: tempfile::TempDir,
    _sd: skepd::Skepd,
    board: Board,
    owner: FileStore,
    working: HybridSigner,
    opts: RecoverOptions,
    part: String,
    readers: Vec<String>,
}

impl Agents {
    fn new() -> Agents {
        let dir = tempfile::tempdir().unwrap();
        let sd = crate::common::spawn(&dir.path().join("board"), false);
        let board = board(sd.port());
        let working = signer_from_seed(&[61; 32]);
        let papers = ["custody a", "custody b"].map(|label| KeyFile::new(Seed::fresh(), true, Some(Label::new(label).unwrap()), None));
        let mut entries: Vec<Enrollment> = papers.iter().map(|paper| Enrollment::new(paper.public.clone(), true, Some("custody".into())).unwrap()).collect();
        entries.push(Enrollment::new(HybridSigner::public_key(&working).clone(), false, Some("agent host".into())).unwrap());
        let HostedOutcome::Claimed(_) = hosted(&board, encode_enroll(&entries).as_bytes(), 1).unwrap() else { panic!() };
        let sheet = dir.path().join("custody-a.skep-key");
        std::fs::write(&sheet, papers[0].to_json()).unwrap();
        let owner = FileStore::open(dir.path().join("owner"));
        keygen(&owner, "owner laptop");
        let token = wire_session(&board, 1, &working);
        let _ = wire_home(&board, &token, &working, "1.0.1");
        let readers = (0..4).map(|n| next(&board, &token, "1.0.1", 900 + n)).collect();
        let part = next(&board, &token, "1.0.1", 920);
        board.session_close(&token).unwrap();
        let token = wire_session(&board, 920, &working);
        wire_home(&board, &token, &working, &part).unwrap();
        board.session_close(&token).unwrap();
        let opts = RecoverOptions { principal: 1, anchor: Some(sheet), lost: vec![], stolen: Some(false), anchor_lost: false, anchor_out: vec![], paper: false, host_name: "testhost".into(), date: "2026-10-04".into() };
        Agents { _dir: dir, _sd: sd, board, owner, working, opts, part, readers }
    }

    /// The containment, with `confirmations` retirements and then `more` answers.
    fn contains(&self, board: &Board, confirmations: usize, more: Vec<Script>) -> (Recovered, Vec<String>) {
        let mut script = vec![Script::YesNo(false), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::YesNo(true)];
        script.extend((0..confirmations).map(|_| Script::Confirm(true)));
        script.extend(more);
        let (end, said) = recovers(board, &self.owner, script, &self.opts);
        let done = end.unwrap_or_else(|halt| panic!("{halt}\n{}", said.join("\n")));
        // Whatever was answered, the account stands as contained.
        let KeySetAnswer::Set(set) = self.board.key_set("1.0.1").unwrap() else { panic!() };
        assert!(done.containment && done.enrolled.is_empty() && set.enrolled.len() == 2 && set.enrolled.iter().all(|key| key.anchor), "{}", said.join("\n"));
        (done, said)
    }

    fn stands(&self) -> Vec<String> {
        sorted(stands(&self.board, &["1.0.1", &self.part]))
    }
}

fn says(answer: &str) -> Script {
    Script::Answer(answer.into())
}

/// AT AN AGENT'S ACCOUNT THE WALK ENDS WHAT THE PERSON SAYS, AND NOTHING ELSE: of five
/// shares, one of them from an account beneath, one is kept and four end, under the paper
/// key; the walk again offers the one that is left, and a no, an answer that names nothing,
/// and a person who leaves each end none. Each that stands is named with the line that offers
/// it again.
#[test]
fn an_agents_shares_are_ended_by_the_persons_yes_and_by_nothing_else() {
    let t = Agents::new();
    let mut all: Vec<String> = t.readers.iter().map(|reader| shares(&t.board, &t.working, 1, "1.0.1", "1.0.1", reader)).collect();
    all.push(shares(&t.board, &t.working, 920, &t.part, &t.part, &t.readers[0]));
    let (done, said) = t.contains(&t.board, 1, vec![says("all but 2"), Script::Confirm(true)]);
    let text = said.join("\n");
    assert!(done.stopped.is_none() && done.warnings.is_empty(), "{text}");
    assert_eq!(addresses(&said), all, "{text}");
    assert_eq!(t.stands(), [all[1].clone()], "{text}");
    let (offer, asked) = (said.iter().position(|line| line.contains("TAKING A SHARE BACK")).unwrap(), said.iter().position(|line| line.contains("WHICH SHARES DO YOU WANT TO END")).unwrap());
    assert!(offer < asked && said[offer].contains("a second public record for each share, for good") && said[offer].contains("names the share, and its reader") && said[offer].contains("What its reader has fetched they keep"), "{text}");
    assert!(said.iter().any(|line| line.starts_with("CONSENT confirm: CONFIRM: END 4 SHARE(S), for good: the numbers 1 3-5")), "{text}");
    assert!(text.contains(&format!("share 2, {}, by which {} reads 1.0.1: you did not say yes to ending it", all[1], t.readers[1])) && text.contains("`skep recover --board "), "{text}");
    for no in [vec![says("none")], vec![says("1"), Script::Confirm(false)], vec![says("1"), Script::Typed("yes".into()), Script::Typed("".into())], vec![says("2"), says("everything"), says("0")], vec![Script::Abandon], vec![says("all"), Script::Abandon]] {
        let (done, said) = t.contains(&t.board, 0, no.clone());
        assert!(done.stopped.is_none() && said.iter().any(|line| line.contains("STILL SHARED: 1 share(s)")), "{no:?}: {}", said.join("\n"));
        assert_eq!(t.stands(), [all[1].clone()], "{no:?}");
    }
    t.contains(&t.board, 0, vec![says("1"), Script::Confirm(true)]);
    assert!(t.stands().is_empty());
    let (_, said) = t.contains(&t.board, 0, vec![]);
    assert!(said.iter().any(|line| line.contains("NO SHARE STANDS")) && !said.iter().any(|line| line.contains("WHICH SHARES")), "{}", said.join("\n"));
}

/// ONE THAT IS NOT ENDED ENDS NONE OF THE OTHERS: of four that the person says yes to, the
/// answer to one is lost, which is looked at and told as ended, and one is refused, which is
/// named as standing; the run then says so at its end and never that the account is not
/// contained.
#[test]
fn a_lost_answer_and_a_refusal_at_one_share_end_none_of_the_others() {
    let t = Agents::new();
    let all: Vec<String> = t.readers.iter().map(|reader| shares(&t.board, &t.working, 1, "1.0.1", "1.0.1", reader)).collect();
    let (broken, _) = meddled(t.board.dialed().clone(), {
        let all = all.clone();
        move |_, frame, _| {
            let of = (frame["op"] == "make_link" && frame["ty"]["addrs"][0] == T_GRANT).then(|| frame["from"]["addrs"][0].as_str().map(str::to_string)).flatten()?;
            match all.iter().position(|one| *one == of) {
                Some(1) => Some(Trouble::Lost),
                Some(2) => Some(Trouble::Says(200, json!({"resp": "rejected", "code": "busy_elsewhere", "op": "make_link", "disposition": "permanent"}))),
                _ => None,
            }
        }
    });
    let (done, said) = t.contains(&broken, 1, vec![says("1-4"), Script::Confirm(true)]);
    let text = said.join("\n");
    assert_eq!(t.stands(), [all[2].clone()], "{text}");
    assert!(text.contains("TAKEN BACK: 3 share(s)") && text.contains(&format!("share 3, {}", all[2])) && text.contains("busy_elsewhere") && text.contains("It stands"), "{text}");
    let stopped = done.stopped.expect("a yes that was not done").to_string();
    assert!(stopped.contains("every key that this run retired stays retired, and 1 share(s)"), "{stopped}");
}

/// A WITHDRAWAL OF WHICH NO ANSWER COMES is asked for twice and no more, and is told as not
/// known, and never as a share that was not ended: what was sent may still come in. So too
/// on a board that has halted, where it is asked for once.
#[test]
fn a_withdrawal_that_nobody_answers_is_told_as_not_known() {
    let t = Agents::new();
    let all: Vec<String> = t.readers[..2].iter().map(|reader| shares(&t.board, &t.working, 1, "1.0.1", "1.0.1", reader)).collect();
    for (halted, asked, on) in [(false, 2, "The record that ends it may still come in"), (true, 1, "The board has halted")] {
        let sent = Arc::new(AtomicUsize::new(0));
        let (broken, _) = meddled(t.board.dialed().clone(), {
            let (first, sent) = (all[0].clone(), Arc::clone(&sent));
            move |_, frame, _| {
                (frame["op"] == "make_link" && frame["from"]["addrs"][0] == first.as_str()).then(|| {
                    sent.fetch_add(1, Ordering::SeqCst);
                    if halted { Trouble::Says(200, json!({"resp": "rejected", "code": "poisoned", "op": "make_link", "disposition": "permanent"})) } else { Trouble::Cut }
                })
            }
        });
        let (done, said) = t.contains(&broken, usize::from(!halted), vec![says("1"), Script::Confirm(true)]);
        let text = said.join("\n");
        assert_eq!((t.stands(), sent.load(Ordering::SeqCst)), (all.clone(), asked), "{text}");
        let left = said.iter().find(|line| line.contains("STILL SHARED, OR NOT KNOWN TO BE ENDED: 2 share(s)")).unwrap_or_else(|| panic!("{text}"));
        assert!(left.contains("you said yes, and whether it was ended is not known") && left.contains(on) && !left.contains("it was not ended") && !left.contains("It stands") && !text.contains("TAKEN BACK"), "{text}");
        let stopped = done.stopped.expect("a yes of which nobody knows").to_string();
        assert!(stopped.contains("1 share(s) that you said yes to ending may still stand"), "{stopped}");
    }
}

/// A NO BEHIND THE CONTAINMENT'S FIRST RETIREMENT shows what stands, by the walk that
/// offers to end it; nothing is ended.
#[test]
fn a_containment_that_stops_shows_the_list_and_names_the_walk_that_ends_them() {
    let t = Agents::new();
    let second = signer_from_seed(&[62; 32]);
    enrolls(&t.board, &t.working, &second, "agent host 2");
    let at = shares(&t.board, &second, 1, "1.0.1", "1.0.1", &t.readers[0]);
    let script = vec![Script::YesNo(false), Script::KeptOrPlaced(KeptOrPlaced::Kept), Script::YesNo(true), Script::YesNo(true), Script::Confirm(true), Script::Confirm(false)];
    let (end, said) = recovers(&t.board, &t.owner, script, &t.opts);
    assert!(end.expect_err("a no").to_string().contains("declined"));
    let of = shown(&said);
    assert!(of.len() == 1 && of[0].0 == at && of[0].1.contains("`skep recover --stolen --board ") && !of[0].1.contains("--revoke"), "{}", said.join("\n"));
    assert_eq!(t.stands(), [at]);
}

/// AN AGENT HIRED FROM THE STOLEN DEVICE, whose own key shares: the retirement shows the
/// share and names the walk from its paper key, which ends it, also where the owner's store
/// holds more keys than one, none of which that walk enrolls.
#[test]
fn the_walk_that_is_named_for_an_agent_ends_its_share() {
    let t = Theft::new();
    let (board, thief) = (&t.board, &t.phone);
    let working = signer_from_seed(&[77; 32]);
    let custody = KeyFile::new(Seed::fresh(), true, Some(Label::new("custody").unwrap()), None);
    let space = principal_of(board, "1.0.1.1").unwrap().expect("the agents' place");
    let token = wire_session(board, space, thief);
    let agent = next(board, &token, "1.0.1.1", 650);
    let entries = [Enrollment::new(custody.public.clone(), true, Some("custody".into())).unwrap(), Enrollment::new(HybridSigner::public_key(&working).clone(), false, Some("scribe".into())).unwrap()];
    wire_enroll(board, &token, thief, "1.0.1.1.0.1", &agent, &entries).expect("hired");
    board.session_close(&token).unwrap();
    t.home(&working, 650, &agent);
    let at = shares(board, &working, 650, &agent, &agent, &t.reader);
    let (end, said) = t.retires(board);
    end.expect("retired");
    let of = shown(&said);
    assert!(of.len() == 1 && of[0].1.contains("`skep recover --stolen --board ") && of[0].1.contains(" --principal 650`") && !of[0].1.contains("--revoke"), "{}", said.join("\n"));
    keygen(&t.store, "a spare one");
    let sheet = t.dir.path().join("custody.skep-key");
    std::fs::write(&sheet, custody.to_json()).unwrap();
    let opts = RecoverOptions { principal: 650, anchor: Some(sheet), ..t.recovery(true) };
    let opening = |own: bool| vec![Script::YesNo(own), Script::KeptOrPlaced(KeptOrPlaced::Kept)];
    let (end, said) = recovers(board, &t.store, opening(true), &opts);
    assert!(end.expect_err("two keys, and one to enroll").to_string().contains("more than one fresh device key"), "{}", said.join("\n"));
    let (end, said) = recovers(board, &t.store, [opening(false), vec![Script::YesNo(true), Script::Confirm(true), says("all"), Script::Confirm(true)]].concat(), &opts);
    let done = end.unwrap_or_else(|halt| panic!("{halt}\n{}", said.join("\n")));
    assert!(done.containment && done.enrolled.is_empty() && done.stopped.is_none());
    assert_eq!((addresses(&said), stands(board, &[&agent])), (vec![at], vec![]), "{}", said.join("\n"));
}

/// A READER AT AN ADDRESS TOO LONG for any client has its share shown, as the board spells
/// it, with the line that ends it.
#[test]
fn a_share_to_an_address_that_nobody_holds_is_shown_with_its_line() {
    let t = Theft::new();
    const LONG: &str = "1.0.99999999999999999999999999999999";
    let token = wire_session(&t.board, 1, &t.phone);
    let term = t.board.board_term().unwrap().unwrap();
    let any = |text: &str| skep_address::validate(skep_address::Tumbler::new(text.split('.').map(|n| n.parse::<skep_address::Nat>().unwrap()).collect::<Vec<_>>()).unwrap()).unwrap();
    let span = |text: &str| [skep_identity::unit_span(&any(text))];
    let (from, to, ty) = (span("1.0.1"), span(LONG), span(T_GRANT));
    let body = skep_identity::entry_body_make_link(skep_identity::LinkSlots { from: skep_identity::EntrySlot(&from), to: skep_identity::EntrySlot(&to), ty: skep_identity::EntrySlot(&ty) });
    let alg = HybridSigner::public_key(&t.phone).alg();
    let bytes = skep_identity::entry_frame(alg, term, &addr("1.0.1"), skep_identity::DocTerm::One(&addr("1.0.1.0.1")), &body);
    let mut frame = frames::make_link("1.0.1.0.1", &["1.0.1"], &[LONG], T_GRANT, None);
    frame["attest"] = json!({"alg": alg, "sig": skep_client::sign::sig_hex(&HybridSigner::sign(&t.phone, &bytes))});
    let skep_client::board::Answer::Document(answer) = t.board.op(Some(&token), &frame).unwrap() else { panic!() };
    let at = skep_client::board::acked_addr(&answer).unwrap_or_else(|| panic!("{answer}")).to_string();
    let (end, said) = t.retires(&t.board);
    end.expect("retired");
    let of = shown(&said);
    assert!(of.len() == 1 && of[0].0 == at && of[0].1.contains(&format!("to: {LONG}\n")) && of[0].1.contains("so nothing is there") && of[0].1.contains(&format!("skep share --revoke {at} ")), "{}", said.join("\n"));
    println!("{}", of[0].1);
}
