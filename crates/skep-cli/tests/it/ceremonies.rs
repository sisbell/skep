//! THE SIX COMMANDS through the binary (`client.md` §2; the build brief §3):
//! the help lists forty and `--yes` at a retirement is exit 2; each
//! person door refuses without a controlling terminal, and opens under a
//! pseudo-terminal only where stdin and stderr are both one, while
//! `accept --reprint`, `enroll --reply`, `handoff` without `--payload`, `merge`
//! and `restore` run without one; a usage refusal — a required flag missing, a
//! setting given badly, a key file a walk cannot take, a flag outside its form
//! — is judged ahead of the door, and an anchor label at its box ahead of
//! `keygen`'s generation, which follows the door-side moment, so a moment
//! stopped short leaves no device key in the store; THE HOP (store B's
//! `keygen --payload`, A's enrollment, `enroll --reply` writing nothing, B's
//! `bind` and `session`, A's whole-set compare naming B's key a later act); THE
//! ONE-BINDING TEST after a claim; beat (a) through the binary, idempotent;
//! `accept --reprint` from the files, writing nothing; a handoff typed at two
//! terminals, each answer read off the other's screen, and a record with a key
//! too many refused at both device doors.

use std::path::Path;

use skep_client::address::{doc_1_of, parse_address};
use skep_client::board::{acked_addr, frames, Answer, Board, Scope, T_ENROLL};
use skep_client::ceremony::claim::{self, ClaimOutcome, NotebookOptions};
use skep_client::ceremony::deposit::{deposit, Deposit, DepositKind};
use skep_client::ceremony::enroll::{enroll, EnrollOptions};
use skep_client::ceremony::first_session::{mint_home, FirstSessionReads};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::dial::PlainHttp;
use skep_client::person::scripted::{Script, Scripted};
use skep_client::sheet::{KeyFile, Label, Seed};
use skep_client::sign::{sig_hex, signer_from_seed, Signer};
use skep_client::store::{FileStore, KeyStore};
use skep_client::Origin;
use skep_identity::{encode_enroll, entry_body_make_link, entry_frame, parse_enroll, unit_span, DocTerm, Enrollment, EntrySlot, Fingerprint, LinkSlots};

use crate::common::{origin, s, skep, skep_os, spawn, spawn_keeping_no_past, tree, Run};

const COMMANDS: [&str; 36] = [
    "keygen",
    "claim",
    "session",
    "fingerprint",
    "verify",
    "health",
    "bind",
    "enroll",
    "recover",
    "retire",
    "rotate",
    "handoff",
    "accept",
    "merge",
    "share",
    "restore",
    "hint",
    "resolve",
    "deposit",
    "hire",
    "register",
    "review",
    "approve",
    "deny",
    "set-policy",
    "import",
    "trees",
    "export",
    "allow",
    "list-tree",
    "read-lines",
    "search-text",
    "edit-text",
    "diff",
    "change",
    "seal",
];

/// A claimed board through the LIBRARY (the notebook arm is a person door
/// the binary refuses without a terminal): the store holds the device key,
/// the account's line and the agent space's persist-first line.
///
/// Where the board was laid claimed ([`crate::common::lay_claimed`]) the store
/// is put there and no walk is run.
pub(crate) fn claim_board(board_origin: &str, store: &Path, anchors: &Path) {
    if crate::common::claimed_already(board_origin, store, anchors) {
        return;
    }
    FileStore::open(store).generate(Some(Label::new("notebook").unwrap())).unwrap();
    claim_under_the_key(board_origin, store, anchors);
}

/// A board claimed as [`claim_board`] claims one, under the one key that the
/// store holds already.
pub(crate) fn claim_under_the_key(board_origin: &str, store: &Path, anchors: &Path) {
    let board = Board::new(Origin::parse(board_origin).unwrap(), PlainHttp::new());
    let store = FileStore::open(store);
    let mut person = Scripted::new(vec![Script::LabelDefault, Script::LabelDefault]);
    let opts = NotebookOptions { principal: None, display_name: Some("a name".into()), anchor_out: vec![anchors.join("a"), anchors.join("b")], paper: false, host_name: "testhost".into(), date: "2026-10-04".into() };
    let ClaimOutcome::Ours(_) = claim::notebook(&board, &store, &mut person, &opts).unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n"))) else { panic!("a stranger's board") };
}

#[test]
fn help_lists_every_command_and_names_none_as_not_in_this_build_and_yes_at_a_retirement_is_exit_2() {
    let run = skep(&["--help"], &[], None);
    assert_eq!(run.code, 0, "{run:?}");
    for c in COMMANDS {
        assert!(run.out.lines().any(|line| line.get(1..).is_some_and(|line| line.starts_with(&format!(" {c} ")))), "{c} listed:\n{}", run.out);
    }
    assert!(!run.out.contains("not in this build"), "{}", run.out);
    for c in ["enroll", "recover", "retire", "rotate", "handoff", "accept"] {
        let r = skep(&[c], &[], None);
        assert!(!r.err.contains("not in this build") && !r.err.contains("unknown command"), "{c}: {}", r.err);
    }
    // `--yes` is `share`'s alone (a share, a privash or a revoke off a
    // terminal): a retirement's confirmation is typed, never a flag
    // (AUTH-5.46), so at `retire` it is refused as another command's flag.
    let r = skep(&["retire", "--yes", "--board", "http://127.0.0.1:1"], &[], None);
    assert_eq!(r.code, 2, "--yes is no flag of retire: {r:?}");
    assert!(r.err.contains("`--yes` is not a flag of `retire`"), "{}", r.err);
}

/// THE TTY: each person door without a controlling terminal is exit 3, a
/// halt's face naming the moments a person answers at THAT door (§2.4, §6)
/// — the backup moment only at `accept`, the one door here that runs it;
/// `accept --reprint`, `enroll --reply`, `handoff` without `--payload`,
/// `merge` and `restore`, no door at all, run without one (they may halt on
/// their state, never on the terminal).
#[test]
fn the_person_doors_refuse_without_a_terminal_and_the_five_non_doors_run() {
    let dir = tempfile::tempdir().unwrap();
    let sd = spawn(&dir.path().join("board"), false);
    let board = origin(sd.port());
    let store = dir.path().join("store");
    let payload = dir.path().join("p.json");
    std::fs::write(&payload, "{}").unwrap();
    let doors: Vec<(Vec<&str>, &str)> = vec![
        (vec!["enroll", "--board", &board, "--dir", s(&store), "--principal", "1", "--payload", s(&payload)], "the fingerprint comparison and its confirmation"),
        (vec!["recover", "--board", &board, "--dir", s(&store), "--principal", "1"], "the kept-or-placed answer, the typed hex and the confirmations"),
        (vec!["retire", "--board", &board, "--dir", s(&store), "--principal", "1", "--fingerprint", "ab"], "the preview's typed confirmation"),
        (vec!["rotate", "--board", &board, "--dir", s(&store), "--principal", "1"], "the device-name box and the preview's typed confirmation"),
        (
            vec!["handoff", "--board", &board, "--dir", s(&store), "--principal", "1", "--account", "1.0.1.2", "--payload", s(&payload)],
            "the fingerprint comparison, the anchor import and the typed confirmation",
        ),
        (vec!["accept", "--board", &board, "--dir", s(&store), "--account", "1.0.1.2"], "the name boxes and the backup moment, or on the decline arm its typed confirmation"),
    ];
    for (args, moments) in doors {
        let r = skep(&args, &[], None);
        assert_eq!(r.code, 3, "{args:?}: {r:?}");
        assert!(r.err.contains("requires a controlling terminal"), "{args:?}: {}", r.err);
        assert!(r.err.contains(&format!("\n  cause: what a person answers here — {moments} —")), "the door's own moments: {args:?}: {}", r.err);
        assert!(r.err.contains("\n  act: run it at a terminal"), "a halt's face: {args:?}: {}", r.err);
        assert_eq!(r.err.contains("backup moment"), args[0] == "accept", "the backup moment named only where it runs: {args:?}: {}", r.err);
    }
    assert!(!store.exists(), "nothing generated before the check");
    for args in [
        vec!["accept", "--dir", s(&store), "--reprint"],
        vec!["enroll", "--board", &board, "--dir", s(&store), "--principal", "1", "--reply", "ab"],
        vec!["handoff", "--board", &board, "--dir", s(&store), "--principal", "1", "--account", "1.0.1.2"],
        vec!["merge", "--board", &board, "--dir", s(&store), "--principal", "1", "--doc", "1.0.1.0.64", "--alternative", "1.0.1.0.64.1.1", "--kind", "1.0.1.0.65"],
        vec!["restore", "--board", &board, "--dir", s(&store), "--principal", "1", "1.0.1.0.66", "--at", "3"],
    ] {
        let r = skep(&args, &[], None);
        assert!(!r.err.contains("requires a controlling terminal"), "{args:?} runs without a terminal: {}", r.err);
        assert_eq!(r.code, 3, "halts on its state, not the terminal: {args:?}: {r:?}");
    }
}

/// THE HOP and THE ONE-BINDING TEST: after `claim` the store holds two lines
/// and `session`/`verify` run WITHOUT `--principal`; store B's `keygen
/// --payload`, A's `enroll` (the library's walk, the terminal's door), the
/// three facts, NO line in A's bindings; `enroll --reply` through the
/// binary; B's `bind` with the facts, then B's `session` opens; a second
/// ACCOUNT bound at the same board makes the omission a halt listing both.
#[test]
fn the_hop_binds_a_second_device_and_one_binding_stands_in_for_the_principal() {
    let dir = tempfile::tempdir().unwrap();
    let sd = spawn(&dir.path().join("board"), false);
    let board = origin(sd.port());
    let store_a = dir.path().join("a");
    claim_board(&board, &store_a, &dir.path().join("anchors"));
    let lines = std::fs::read_to_string(store_a.join("bindings")).unwrap();
    assert_eq!(lines.lines().count(), 2, "the account's line and the agent space's: {lines}");
    // THE ONE-BINDING TEST (cl-W1): `--principal` omitted.
    let r = skep(&["session", "--board", &board, "--dir", s(&store_a)], &[], None);
    assert_eq!(r.code, 0, "the agent space's line does not count: {r:?}");
    let token = r.out.trim().to_string();
    assert_eq!(token.len(), 32);
    let r = skep(&["session", "--close", "-", "--board", &board], &[], Some(token.as_bytes()));
    assert_eq!(r.code, 0);
    let r = skep(&["verify", "--board", &board, "--dir", s(&store_a)], &[], None);
    assert_eq!(r.code, 0, "{r:?}");
    assert!(r.lines().contains(&"account 1.0.1"), "{}", r.out);

    // Store B: `keygen --payload`.
    let store_b = dir.path().join("b");
    let r = skep(&["keygen", "--label", "phone", "--payload", "--dir", s(&store_b)], &[], None);
    assert_eq!(r.code, 0, "{r:?}");
    let payload = r.lines()[0].to_string();
    let fp_b = r.lines()[1].to_string();
    assert_eq!(parse_enroll(payload.as_bytes()).unwrap().len(), 1);
    // A's enrollment: the walk under the scripted person (the binary's door
    // needs a terminal, §2.4).
    let a_board = Board::new(Origin::parse(&board).unwrap(), PlainHttp::new());
    let mut person = Scripted::new(vec![Script::Confirm(true)]);
    let done = enroll(&a_board, &FileStore::open(&store_a), &mut person, &EnrollOptions { principal: 1, payload: format!("{payload}\n").into_bytes() }).unwrap_or_else(|h| panic!("{h}"));
    assert_eq!(done.facts.account, "1.0.1");
    assert_eq!(std::fs::read_to_string(store_a.join("bindings")).unwrap(), lines, "NO line in A's bindings");
    // `enroll --reply` through the binary: the facts, no write — the board's
    // head where it stood, A's bindings as they were.
    let head = || {
        let health = a_board.health().unwrap();
        (health.log_position(), health.body["chain_head"].clone())
    };
    let before = head();
    let r = skep(&["enroll", "--board", &board, "--dir", s(&store_a), "--reply", &fp_b[..8]], &[], None);
    assert_eq!(r.code, 0, "{r:?}");
    assert_eq!(r.lines(), vec!["account 1.0.1", "principal 1", format!("origin {board}").as_str()]);
    assert!(r.err.contains("stands ENROLLED"), "{}", r.err);
    assert_eq!(head(), before, "the reply re-derived writes nothing to the board");
    assert_eq!(std::fs::read_to_string(store_a.join("bindings")).unwrap(), lines, "nor to the store");
    let reply = r.out.clone();
    // A key enrolled after the genesis is a LATER act, listed for the person
    // to recognise and never a difference (§2.2 `verify`; P27): A's
    // whole-set compare from its own anchor files passes and names B's key.
    let anchor_file = |which: &str| std::fs::read_dir(dir.path().join("anchors").join(which)).unwrap().next().expect("the anchor's file").unwrap().path();
    let r = skep(&["verify", "--board", &board, "--dir", s(&store_a), "--anchor", s(&anchor_file("a")), "--anchor", s(&anchor_file("b"))], &[], None);
    assert_eq!(r.code, 0, "{r:?}");
    assert!(r.err.contains(&format!("later act: {fp_b} anchor=false label=phone")), "{}", r.err);
    // B binds with the facts, then B's session opens.
    let r = skep(&["bind", "--board", &board, "--dir", s(&store_b), "--payload", "-"], &[], Some(reply.as_bytes()));
    assert_eq!(r.code, 0, "{r:?}");
    assert!(r.err.contains("no landing was answered before the input ended"), "the reply took stdin, so the landing goes unanswered and nothing is compared: {}", r.err);
    let r = skep(&["session", "--board", &board, "--dir", s(&store_b)], &[], None);
    assert_eq!(r.code, 0, "B's session opens with one binding: {r:?}");
    let token = r.out.trim().to_string();
    assert_eq!(token.len(), 32);
    let r = skep(&["session", "--close", "-", "--board", &board], &[], Some(token.as_bytes()));
    assert_eq!(r.code, 0);
    // A second ACCOUNT bound at the same board: the omission is a halt
    // listing both — never a pick.
    let line = format!("{board} 7 1.0.2 {}\n", "ab".repeat(32));
    let mut text = std::fs::read_to_string(store_a.join("bindings")).unwrap();
    text.push_str(&line);
    std::fs::write(store_a.join("bindings"), text).unwrap();
    let r = skep(&["session", "--board", &board, "--dir", s(&store_a)], &[], None);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains(&format!("the store at {} holds bindings for several principals at {board}: 1, 7", store_a.display())), "{}", r.err);
    assert!(r.err.contains("act: pass --principal with one of 1, 7"), "{}", r.err);
    let r = skep(&["session", "--board", &board, "--dir", s(&store_a), "--principal", "1"], &[], None);
    assert_eq!(r.code, 0, "named, it opens: {r:?}");
}

/// Writes, as the account `1.0.1.2` seated for it, a link that a search for
/// the credential records of `1.0.1` answers and no answer carries: typed
/// beneath the enrollment's type, its `to` that account, its `from` as many
/// long addresses as one end holds. It is homed in the writer's own published
/// home, from its own signed session.
///
/// The premise is asserted: the board refuses the link's read for its weight.
fn plant_a_heavy_link(board: &Board, store: &FileStore, anchor: &Path) {
    let device = store.load(&store.key_path(&store.device_keys().unwrap()[0].fingerprint)).unwrap().signer();
    let paper = KeyFile::parse(&std::fs::read(anchor).unwrap()).unwrap().signer();
    let stranger = signer_from_seed(&[202; 32]);
    let account = "1.0.1.2";
    let owner = handshake(board, Scope::Full, &device, 1, Site::Session).unwrap();
    let Answer::Document(v) = owner.op(&frames::delegate(account, 5_002, None)).unwrap() else { panic!("closed") };
    assert_eq!(acked_addr(&v), Some(account), "{v}");
    owner.close().unwrap();
    let under_paper = handshake(board, Scope::Full, &paper, 1, Site::Session).unwrap();
    let entry = Enrollment::new(Signer::public_key(&stranger).clone(), false, Some("another's".into())).unwrap();
    deposit(board, under_paper.token(), &Deposit { home: "1.0.1.0.1", subject: account, kind: DepositKind::Enroll(vec![entry]), hand: Some(&paper), id: "seat" }).unwrap_or_else(|halt| panic!("{halt}"));
    under_paper.close().unwrap();
    let theirs = handshake(board, Scope::Full, &stranger, 5_002, Site::Session).unwrap();
    let reads = FirstSessionReads::take(board, account, &Signer::fingerprint(&stranger), None).unwrap();
    assert!(mint_home(board, &reads, &theirs, &stranger).unwrap(), "the writer's own home");
    // A `make_link` into a published document, attested over its slots.
    let home = doc_1_of(account);
    let run = format!("{}.", "1".repeat(19)).repeat(92);
    let from: Vec<String> = (0..frames::MAX_WIRE_LIST).map(|k| format!("1.0.1.0.1.0.1.{run}{}", 10_000 + k)).collect();
    let ty = format!("{T_ENROLL}.1");
    let address = |a: &str| parse_address(a).unwrap();
    let (from_spans, to_spans, ty_spans) = (from.iter().map(|a| unit_span(&address(a))).collect::<Vec<_>>(), [unit_span(&address("1.0.1"))], [unit_span(&address(&ty))]);
    let body = entry_body_make_link(LinkSlots { from: EntrySlot(&from_spans), to: EntrySlot(&to_spans), ty: EntrySlot(&ty_spans) });
    let alg = Signer::public_key(&stranger).alg();
    let bytes = entry_frame(alg, board.board_term().unwrap().unwrap(), &address(account), DocTerm::One(&address(&home)), &body);
    let addresses: Vec<&str> = from.iter().map(String::as_str).collect();
    let mut frame = frames::make_link(&home, &addresses, &["1.0.1"], &ty, None);
    frame["attest"] = serde_json::json!({"alg": alg, "sig": sig_hex(&Signer::sign(&stranger, &bytes))});
    // An unoptimised daemon can take longer over a frame of eight megabytes
    // than the client waits for its answer: the link is minted all the same,
    // and what is read after it is asked for until it is answered.
    let sent = theirs.op(&frame);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
    let answered = |frame: &serde_json::Value, wanted: &dyn Fn(&serde_json::Value) -> bool| loop {
        if let Some(answer) = board.guest(frame).ok().filter(|answer| wanted(answer)) {
            break answer;
        }
        assert!(std::time::Instant::now() < deadline, "the board took no such link: {sent:?}");
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let homed = |found: &serde_json::Value| found["addrs"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(str::to_string)).find(|a| a.starts_with(&home));
    let link = homed(&answered(&frames::find_links_ftt(&ty, "1.0.1"), &|found| homed(found).is_some())).expect("the link");
    let read = answered(&frames::read_link(&[&link]), &|_| true);
    assert_eq!(read["code"], "too_many_items", "the premise: no answer carries {link}");
}

/// ANOTHER ACCOUNT'S OVERSIZED LINK ENDS NEITHER `verify` NOR `bind`
/// (AUTH-1219; SP-14): each compares the genesis record with what the person
/// holds, which reads the account's credential records, beside a link that a
/// search for them answers and no answer carries. Both run to their end at the
/// binary, given the anchor files the compare is made against.
#[test]
fn verify_and_bind_end_beside_another_accounts_oversized_link() {
    let dir = tempfile::tempdir().unwrap();
    let (sd, board) = spawn_keeping_no_past(&dir.path().join("board"));
    let store = dir.path().join("store");
    claim_board(&board, &store, &dir.path().join("anchors"));
    let anchors = ["a", "b"].map(|which| std::fs::read_dir(dir.path().join("anchors").join(which)).unwrap().next().expect("the anchor's file").unwrap().path());
    let dialed = Board::new(Origin::parse(&origin(sd.port())).unwrap(), PlainHttp::new());
    plant_a_heavy_link(&dialed, &FileStore::open(&store), &anchors[0]);
    let compared = ["--anchor", s(&anchors[0]), "--anchor", s(&anchors[1])];
    let r = skep(&[&["verify", "--board", &board, "--dir", s(&store)][..], &compared].concat(), &[], None);
    assert_eq!(r.code, 0, "{r:?}");
    assert!(r.lines().contains(&"account 1.0.1"), "{}", r.out);
    let facts = format!("account 1.0.1\nprincipal 1\norigin {board}\n");
    let r = skep(&[&["bind", "--board", &board, "--dir", s(&store), "--payload", "-"][..], &compared].concat(), &[], Some(facts.as_bytes()));
    assert_eq!(r.code, 0, "{r:?}");
}

/// Beat (a) through the binary, idempotent — the address printed, then
/// printed again — and `accept --reprint` composing the record from the
/// files with the store's lone unbound key.
#[test]
fn handoff_beat_a_prints_the_address_twice_and_reprint_composes_from_the_files() {
    let dir = tempfile::tempdir().unwrap();
    let sd = spawn(&dir.path().join("board"), false);
    let board = origin(sd.port());
    let store = dir.path().join("giver");
    claim_board(&board, &store, &dir.path().join("anchors"));
    let r = skep(&["handoff", "--board", &board, "--dir", s(&store), "--account", "1.0.1.2"], &[], None);
    assert_eq!(r.code, 0, "{r:?}");
    assert_eq!(r.lines()[0], "account 1.0.1.2");
    let principal_line = r.lines()[1].to_string();
    assert!(principal_line.starts_with("principal "));
    assert!(r.err.contains("beat (a) done"), "{}", r.err);
    // The persist-first line for 1.0.1.2 now stands beside the account's:
    // two accounts at this board, so the omission halts and the principal is
    // named (§3.5 as ruled: only the first child's line is excluded).
    let omitted = skep(&["handoff", "--board", &board, "--dir", s(&store), "--account", "1.0.1.2"], &[], None);
    assert_eq!(omitted.code, 3, "{omitted:?}");
    assert!(omitted.err.contains("bindings for several principals"), "{}", omitted.err);
    let again = skep(&["handoff", "--board", &board, "--dir", s(&store), "--principal", "1", "--account", "1.0.1.2"], &[], None);
    assert_eq!(again.code, 0, "{again:?}");
    assert_eq!(again.lines()[..2], r.lines()[..2], "the address again");
    assert!(again.err.contains("printed again"), "{}", again.err);
    // A top-level address: no door.
    let r = skep(&["handoff", "--board", &board, "--dir", s(&store), "--principal", "1", "--account", "1.0.2"], &[], None);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains("no handoff and no door"), "{}", r.err);
    // `accept --reprint`: the anchors from two files, the device key the
    // store's lone unbound one; no seed is loaded, nothing written.
    let recipient = dir.path().join("recipient");
    let r = skep(&["keygen", "--label", "tablet", "--dir", s(&recipient)], &[], None);
    assert_eq!(r.code, 0);
    let a = KeyFile::new(Seed::fresh(), true, Some(Label::new("sheet a").unwrap()), None);
    let b = KeyFile::new(Seed::fresh(), true, Some(Label::new("sheet b").unwrap()), None);
    let (pa, pb) = (dir.path().join("a.skep-key"), dir.path().join("b.skep-key"));
    std::fs::write(&pa, a.to_json()).unwrap();
    std::fs::write(&pb, b.to_json()).unwrap();
    let state = || (tree(&recipient), std::fs::read(&pa).unwrap(), std::fs::read(&pb).unwrap());
    let before = state();
    let r = skep(&["accept", "--dir", s(&recipient), "--reprint", "--anchor", s(&pa), "--anchor", s(&pb)], &[], None);
    assert_eq!(r.code, 0, "{r:?}");
    let entries = parse_enroll(r.lines()[0].as_bytes()).expect("a canonical record");
    assert_eq!(entries.len(), 3);
    assert!(entries[0].anchor && entries[1].anchor && !entries[2].anchor);
    assert_eq!(entries[2].label(), Some("tablet"));
    // Every key of it on stderr, for the giver to compare; the record alone on
    // stdout.
    assert_eq!(r.lines().len(), 1, "{}", r.out);
    assert!(r.err.contains("this record holds 3 keys: one device key and two paper keys"), "{}", r.err);
    for entry in &entries {
        let hex = Fingerprint::of(&entry.key).to_hex();
        assert!(r.err.contains(&format!("{} {} {} {}", &hex[..8], &hex[8..16], &hex[16..24], &hex[24..32])), "{hex}: {}", r.err);
    }
    assert!(state() == before, "the reprint writes nothing: the store and the anchor files as they were");
    let r = skep(&["accept", "--dir", s(&recipient), "--reprint", "--anchor", s(&dir.path().join("gone.skep-key"))], &[], None);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains("no artifact remains"), "{}", r.err);
    // One paper of the two makes a record no giver's walk takes.
    let r = skep(&["accept", "--dir", s(&recipient), "--reprint", "--anchor", s(&pa)], &[], None);
    assert_eq!((r.code, r.out.as_str()), (3, ""), "{r:?}");
    assert!(r.err.contains("name both files"), "{}", r.err);
    assert!(state() == before, "nor does a reprint that halts");
}

/// A HANDOFF TYPED AT TWO TERMINALS: the recipient's `skep accept` shows every
/// key of the record it prints, and the giver's `skep handoff --payload` asks
/// for each and takes what that screen shows, in its order. A record with a
/// key too many is refused at `enroll`, at `rotate` and at the handoff, exit
/// 3, though the right answers are typed: nothing is asked, and nothing of the
/// board or of the store is changed.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_handoff_is_typed_from_the_recipients_screen_and_a_key_too_many_is_refused() {
    use crate::common::{on_a_terminal_typing, shell_word};

    let dir = tempfile::tempdir().unwrap();
    let sd = spawn(&dir.path().join("board"), false);
    let origin = origin(sd.port());
    let (giver, recipient, anchors) = (dir.path().join("giver"), dir.path().join("recipient"), dir.path().join("anchors"));
    claim_board(&origin, &giver, &anchors);
    let board = Board::new(Origin::parse(&origin).unwrap(), PlainHttp::new());
    let run = |store: &Path, args: &[&str], typed: &str| {
        let (out, code) = (dir.path().join("out"), dir.path().join("code"));
        let _ = std::fs::remove_file(&code);
        let words: Vec<String> = args.iter().map(|a| shell_word(a)).collect();
        let command = format!("{} {} --board {} --dir {} > {}; echo $? > {}", shell_word(env!("CARGO_BIN_EXE_skep")), words.join(" "), shell_word(&origin), shell_word(s(store)), shell_word(s(&out)), shell_word(s(&code)));
        let seen = on_a_terminal_typing(&command, typed, &code);
        let exit = std::fs::read_to_string(&code).unwrap_or_else(|e| panic!("the run's exit code: {e}: {seen}"));
        (exit.trim().parse::<i32>().unwrap(), std::fs::read_to_string(&out).unwrap(), seen)
    };
    assert_eq!(skep(&["handoff", "--board", &origin, "--dir", s(&giver), "--account", "1.0.1.2"], &[], None).code, 0);
    let (exit, out, seen) = run(&recipient, &["accept", "--account", "1.0.1.2", "--label", "phone", "--anchor-out", s(&dir.path().join("ra")), "--anchor-out", s(&dir.path().join("rb"))], "\n\n");
    assert_eq!(exit, 0, "{seen}");
    let record = out.lines().next().expect("the record").to_string();
    let entries = parse_enroll(record.as_bytes()).unwrap();
    // The screen's own lines, not the record: two of four groups for each key.
    let listing = &seen[seen.find("this record holds 3 keys").unwrap_or_else(|| panic!("the keys on the recipient's screen: {seen}"))..];
    let groups: Vec<&str> = listing.lines().map(str::trim).filter(|l| l.split(' ').count() == 4 && l.split(' ').all(|g| g.len() == 8 && g.bytes().all(|b| b.is_ascii_hexdigit()))).step_by(2).map(|l| &l[..8]).collect();
    assert_eq!(groups.len(), 3, "{listing}");

    // A key too many at each door, the right answers typed all the same.
    let paper = std::fs::read_dir(anchors.join("a")).unwrap().next().unwrap().unwrap().path();
    let stranger = Enrollment::new(Signer::public_key(&signer_from_seed(&[42; 32])).clone(), false, Some("phone, spare".into())).unwrap();
    let file = |name: &str, keys: &[Enrollment]| {
        let path = dir.path().join(name);
        std::fs::write(&path, format!("{}\n", encode_enroll(keys))).unwrap();
        path
    };
    let two = file("two.json", &[entries[2].clone(), stranger.clone()]);
    let four = file("four.json", &[entries.clone(), vec![stranger]].concat());
    let device = Fingerprint::of(&entries[2].key).to_hex()[..8].to_string();
    let state = || (tree(&giver), board.health().unwrap().log_position());
    let before = state();
    for (args, typed, said) in [
        (vec!["enroll", "--principal", "1", "--payload", s(&two)], format!("{device}\n"), "the payload holds 2 keys, and `skep enroll` takes a record of ONE"),
        (vec!["rotate", "--principal", "1", "--payload", s(&two)], format!("{device}\n{device}\n"), "the payload holds 2 keys, and `skep rotate --payload` takes a record of ONE"),
        (vec!["handoff", "--principal", "1", "--account", "1.0.1.2", "--anchor", s(&paper), "--payload", s(&four)], format!("{}\n1.0.1.2\nk\ny\n", groups.join("\n")), "the payload holds 4 key(s), 2 device and 2 paper"),
    ] {
        let (exit, out, seen) = run(&giver, &args, &typed);
        assert_eq!((exit, out.as_str()), (3, ""), "{args:?}: {seen}");
        assert!(seen.contains(said) && !seen.contains("to confirm, or `no`"), "{args:?}: {seen}");
        assert_eq!(state(), before, "{args:?}: nothing was changed");
    }

    let honest = file("honest.json", &entries);
    let (exit, out, seen) = run(&giver, &["handoff", "--principal", "1", "--account", "1.0.1.2", "--anchor", s(&paper), "--payload", s(&honest)], &format!("{}\n1.0.1.2\nk\ny\n", groups.join("\n")));
    assert_eq!(exit, 0, "{seen}");
    assert!(out.starts_with("account 1.0.1.2\n"), "{out}");
    assert!(seen.contains("the record before you holds 3 keys") && !seen.contains("is not the first group"), "{seen}");
}

/// A PERSON DOOR OPENS WHERE BOTH ENDS ARE A TERMINAL, AND ONLY THERE (§2.4;
/// `has_terminal`): under a pseudo-terminal `retire` runs past its door to
/// the dead board behind it (exit 4) — the door seen to open — and with
/// stderr captured to a file, or stdin fed from elsewhere, §2.4's wrapper's
/// two halves, it refuses (exit 3); the store is touched by none of them.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_person_door_opens_only_where_stdin_and_stderr_are_both_a_terminal() {
    use crate::common::{on_a_terminal, shell_word};

    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    assert_eq!(skep(&["keygen", "--label", "k", "--dir", s(&store)], &[], None).code, 0);
    let before = tree(&store);
    let (err, code) = (dir.path().join("err"), dir.path().join("code"));
    let retire = format!("{} retire --board http://127.0.0.1:1 --dir {} --principal 1 --fingerprint ab", shell_word(env!("CARGO_BIN_EXE_skep")), shell_word(s(&store)));
    let run = |redirect: &str| {
        let _ = std::fs::remove_file(&code);
        let seen = on_a_terminal(&format!("{retire} {redirect}; echo $? > {}", shell_word(s(&code))));
        let exit = std::fs::read_to_string(&code).unwrap_or_else(|e| panic!("the run's exit code: {e}: {seen}"));
        (exit.trim().parse::<i32>().unwrap(), seen)
    };
    let (exit, seen) = run("");
    assert_eq!(exit, 4, "both ends a terminal: the door opens and the walk reaches the dead board: {seen}");
    assert!(!seen.contains("requires a controlling terminal"), "{seen}");
    let (exit, seen) = run(&format!("2> {}", shell_word(s(&err))));
    let said = std::fs::read_to_string(&err).unwrap();
    assert_eq!(exit, 3, "stderr captured: {said}{seen}");
    assert!(said.contains("`retire` is a person door and requires a controlling terminal"), "{said}");
    let (exit, seen) = run("< /dev/null");
    assert_eq!(exit, 3, "stdin fed: {seen}");
    assert!(seen.contains("`retire` is a person door and requires a controlling terminal"), "{seen}");
    assert_eq!(tree(&store), before, "nothing touched");
}

/// A USAGE REFUSAL IS JUDGED AHEAD OF THE DOOR (§2.3's exit 2): `retire`
/// without `--fingerprint`, `handoff` without `--account` and `enroll` with
/// neither `--payload` nor `--reply` each name what they require, and
/// `claim`'s notebook arm refuses a store setting given badly, before any
/// terminal check and any read — never a walk handed an empty prefix or
/// address, and never one command line answered 3 without a terminal and 2
/// at one.
#[test]
fn a_usage_refusal_is_judged_ahead_of_the_door() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let dead = "http://127.0.0.1:1";
    let ahead = |r: Run, required: &str| {
        assert_eq!(r.code, 2, "{r:?}");
        assert!(r.err.contains(required), "{}", r.err);
        assert!(!r.err.contains("controlling terminal"), "ahead of the door: {}", r.err);
        assert!(r.out.is_empty(), "{}", r.out);
    };
    ahead(skep(&["retire", "--board", dead, "--dir", s(&store), "--principal", "1"], &[], None), "--fingerprint <fp-prefix> is required");
    ahead(skep(&["handoff", "--board", dead, "--dir", s(&store), "--principal", "1"], &[], None), "--account <address> is required");
    ahead(skep(&["enroll", "--board", dead, "--dir", s(&store), "--principal", "1"], &[], None), "--payload <file|-> is required (or --reply <fp-prefix>)");
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        ahead(skep_os(&["claim", "--board", dead], &[("SKEP_KEYSTORE", OsStr::from_bytes(b"\xff"))], None), "SKEP_KEYSTORE: the value is not UTF-8 text");
    }
    assert!(!store.exists(), "nothing written");
}

/// `--key` WHERE A WALK CANNOT TAKE IT IS REFUSED, NEVER DROPPED (§3.5 arm 1
/// owes `enroll` and `retire` the key file it names; their walks select
/// from the store's lookup alone): `retire` and `enroll` with `--key`, or
/// with `SKEP_KEY`, are exit 2 ahead of the door — never a key the person
/// did not name signing a permanent record — and `enroll --reply`, which
/// selects no key, runs on to the dead board behind it.
#[test]
fn enroll_and_retire_refuse_a_key_file_their_walks_cannot_take() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let payload = dir.path().join("p.json");
    std::fs::write(&payload, "{}").unwrap();
    let dead = "http://127.0.0.1:1";
    let retire = ["retire", "--board", dead, "--dir", s(&store), "--principal", "1", "--fingerprint", "ab"];
    let enroll = ["enroll", "--board", dead, "--dir", s(&store), "--principal", "1", "--payload", s(&payload)];
    for (command, args) in [("retire", &retire[..]), ("enroll", &enroll[..])] {
        let flagged = [args, &["--key", "/x"][..]].concat();
        for (r, how) in [(skep(&flagged, &[], None), "the flag"), (skep(args, &[("SKEP_KEY", "/x")], None), "the variable")] {
            assert_eq!(r.code, 2, "{command} by {how}: {r:?}");
            assert!(r.err.contains(&format!("`--key` (or SKEP_KEY) names a key file, and `skep {command}` selects its key from the store's lookup alone")), "{}", r.err);
            assert!(!r.err.contains("controlling terminal"), "ahead of the door: {}", r.err);
        }
    }
    let r = skep(&["enroll", "--board", dead, "--dir", s(&store), "--principal", "1", "--reply", "ab"], &[("SKEP_KEY", "/x")], None);
    assert_eq!(r.code, 4, "the reply selects no key, and dials the board: {r:?}");
    assert!(!store.exists(), "nothing written");
}

/// A FLAG OUTSIDE ITS FORM IS REFUSED BEFORE ANYTHING RUNS (§2.3's exit 2;
/// the grammar's forms): `accept --anchor` without `--reprint` — the record
/// asked for again, its flag forgotten — is refused naming the form, never
/// run as the beat that makes a fresh key and pair; and `recover
/// --anchor-lost --stolen` is refused, never the loss arm run with the
/// stolen arm's recovery read dropped.
#[test]
fn a_flag_outside_its_form_is_refused_before_anything_runs() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let dead = "http://127.0.0.1:1";
    for (args, refusal) in [
        (
            vec!["accept", "--board", dead, "--dir", s(&store), "--account", "1.0.1.2", "--anchor", "/a", "--anchor", "/b"],
            "`--anchor` belongs to `accept --reprint` and is refused without `--reprint`",
        ),
        (
            vec!["recover", "--board", dead, "--dir", s(&store), "--principal", "1", "--anchor-lost", "--stolen"],
            "`--anchor-lost` and `--stolen` belong to two forms of `recover`: give one",
        ),
    ] {
        let r = skep(&args, &[], None);
        assert_eq!(r.code, 2, "{args:?}: {r:?}");
        assert!(r.err.starts_with(&format!("skep: {refusal}\n\n")) && r.err.ends_with(&format!("`skep help {}` gives its options and all else.\n", args[0])), "the refusal, the opening beneath: {}", r.err);
        assert!(r.out.is_empty(), "{}", r.out);
    }
    assert!(!store.exists(), "nothing generated");
}

/// AN ANCHOR LABEL IS JUDGED AT ITS BOX BEFORE ANYTHING IS GENERATED (§2.2
/// `keygen`; P13): under a pseudo-terminal, past the door, `keygen
/// --anchors` with an `--anchor-label` outside AUTH-1.24's domain halts
/// naming the box, and the store holds nothing — no device key left for the
/// corrected run's to stand beside, where §3.5 arm 3 would then select none.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn keygen_anchors_judges_an_anchor_label_before_the_device_key_is_generated() {
    use crate::common::{on_a_terminal, shell_word};

    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let code = dir.path().join("code");
    let keygen = format!("{} keygen --anchors --label phone --anchor-label {} --dir {}", shell_word(env!("CARGO_BIN_EXE_skep")), "x".repeat(129), shell_word(s(&store)));
    let seen = on_a_terminal(&format!("{keygen}; echo $? > {}", shell_word(s(&code))));
    let exit = std::fs::read_to_string(&code).unwrap_or_else(|e| panic!("the run's exit code: {e}: {seen}"));
    assert_eq!(exit.trim(), "3", "{seen}");
    assert!(seen.contains("an anchor label is refused at the box"), "{seen}");
    assert!(!seen.contains("requires a controlling terminal"), "past the door: {seen}");
    assert!(tree(&store).is_empty(), "nothing generated: {:?}", tree(&store).keys().collect::<Vec<_>>());
}

/// A DOOR-SIDE FORM STOPPED AT ITS MOMENT LEAVES NO DEVICE KEY BEHIND
/// (`keygen`'s ORDER; §2.2 `keygen`; AUTH-5.57 step 2): under a
/// pseudo-terminal, past the door, `keygen --anchors` whose destinations lie
/// inside the key store stops at the backup moment's first destination,
/// reading nothing — and the device key, generated after the moment, is not
/// in the store, so the run again stands no second unbound key beside one,
/// where §3.5 arm 3's "exactly one device key" would then select none. The
/// stop's disposition says so.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn keygen_anchors_stopped_at_its_moment_leaves_no_device_key_behind() {
    use crate::common::{on_a_terminal, shell_word};

    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let code = dir.path().join("code");
    let keygen = format!(
        "{} keygen --anchors --label phone --anchor-label a --anchor-label b --anchor-out {} --anchor-out {} --dir {}",
        shell_word(env!("CARGO_BIN_EXE_skep")),
        shell_word(s(&store.join("a"))),
        shell_word(s(&store.join("b"))),
        shell_word(s(&store))
    );
    let seen = on_a_terminal(&format!("{keygen}; echo $? > {}", shell_word(s(&code))));
    let exit = std::fs::read_to_string(&code).unwrap_or_else(|e| panic!("the run's exit code: {e}: {seen}"));
    assert_eq!(exit.trim(), "3", "{seen}");
    assert!(seen.contains("lies inside the key store"), "the moment's own stop: {seen}");
    assert!(!seen.contains("requires a controlling terminal"), "past the door: {seen}");
    assert!(seen.contains("this form delegates nothing") && seen.contains("nothing of this form is in the key store"), "the disposition: {seen}");
    let keys: Vec<_> = tree(&store).into_keys().filter(|p| p.extension().is_some_and(|x| x == "key")).collect();
    assert!(keys.is_empty(), "no device key left behind: {keys:?}");
}
