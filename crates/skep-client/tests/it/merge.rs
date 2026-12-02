//! THE MERGE against the real daemon (the merge record's §7, "Its tests"):
//! ONE WHOLE MERGE on a claimed permissive board — a base version published,
//! two versions off it so the second lands as a DAUGHTER (wire.md §The
//! publish shot and head-float: "a base the trunk has moved past yields the
//! base's own DAUGHTER"), the head and the daughter composed, the merge
//! landed as a shot — then: the member's image equals M over `placed`; the
//! record is found FROM the daughter by the link of the kind, whose type
//! slot and the record's `type` agree (D13); `verify` says Equal and Differs
//! against another member; `current` returns the record; a second `compose`
//! reports it as prior; a second `land` writes nothing; `head_of` follows
//! the trunk; and `in_claims` at the daughter answers THE CLAIM THE SHOT
//! DEPOSITED — `new` the member, homed in the trunk — the record carrying
//! it (the merge bridge lane). ONE CROSS-ACCOUNT
//! FORK merged back (case (j)): a second account's private fork of a
//! published version, its base the source the board serves for it, composed
//! and landed. And ONE DRAFT SIDE (skep #743): a draft `stage` minted off
//! the base version, its base the one the board records for it and never
//! named — a named base the record does not derive refused — composed and
//! landed as the shot, the draft's fresh text re-minted and its recorded
//! base kept (skep #944), the merge run again from the draft finding the
//! member it made or keeping the head's words; its record naming the
//! position the draft was read at and verifying Equal as of it once a
//! publication of the draft has moved its base and the draft is edited
//! (skep #453), Unreadable to a guest the draft is withheld from, and
//! refused as the record's where it names a position past the board's head
//! (skep #761);
//! THE KEPT PLACES (skep #938): the draft re-windowed onto the words the
//! shot published and landed again over one composition with nothing
//! written; an ispan of M the draft holds at two places sent as two, the
//! draft re-windowed at both; and a draft changed after the composition
//! refused `kept_place_moved` whole, the merge composed again landing.
//! The twins (skep #939): a draft whose words a shot left standing, its
//! words sent by reference and the draft healed, verifying Equal and landed
//! again with nothing written; and words published into another edition,
//! the merge's record keeping them, found by `resume` from a new session.
//! And ONE DRAFT LANDING (the landing lane's brief B; skep #762, #764): the
//! merge composed at one position, the draft edited after it and the
//! landing refused `arrangement_moved` whole; composed again and landed in
//! ONE `set_arrangement` — the draft holding M, its base re-recorded on the
//! head at the extent read and `doc_metadata`'s `merge` read back with the
//! write's position, the record naming that position and verifying Equal;
//! landed again in a second session, which holds no memo of the write,
//! refused naming that landing, which `resume` there answers (skep #852);
//! land and tell against a real newer member, `head_moved`; and a fresh
//! draft staged from the head and landed in, a re-run staging nothing, and
//! once it is undone the same composition landed fresh again in the same
//! session, a draft and a record of its own.
//! THE TWO TAKE-BACKS (skep #783): a landing undone — the pre-landing
//! state read at `/op-at`'s `nearest` for `at − 1`, which the daemon
//! answers `not_a_position` inside the landing's commit — the draft's text
//! and base restored and the marker cleared in one write, the replacing
//! record current, the composition kept across it and landed again in the
//! same session refused `arrangement_moved`, and the merge composed again
//! and landed after it, in the same session and in a fresh one, a write and
//! a record of its own; a landing withdrawn
//! — the words kept, the marker cleared, and a `resume` naming the draft
//! finding no landing (skep #888); a `resume` naming a draft staged from a
//! landed one finding none in the copy, whose marker the stage stamped at
//! the copy's mint (skep #913); an undo after an edit refused with
//! the edit kept; an undo typed at the editor's own last ack landing once
//! its later edits are taken back, and refused past another hand's change
//! (skep #811); words published since the landing brought back by the
//! undo as the published words they became; and a member's own words — a
//! deposit naming the member, minted under its chain — written back as
//! themselves by the withdrawal, its undo and the undo, never as the
//! trunk's words of the same ordinals. And THE TWO
//! LANDINGS THE FAKE ALONE CHECKED (skep #775's note): into a free-standing
//! draft, admitted with no base and no marker — its feed row carrying the
//! request's merge beside a null base, by which the undo finds the landing
//! and takes it back in one write (skep #784) — and into a fork whose
//! source is not the head, refused `fork_base_moved` with nothing
//! committed. And ONE MERGE OF MANY DAUGHTERS (skep #792): twenty daughters
//! off the base version merged with the head, a record key whose text alone
//! passes the daemon's 256-byte id cap, landed on the trunk with its record.
//! And THE ID A REFUSED FRAME LEAVES (skep #779), the daemon's side of the
//! landing's one signed send after a claim: a publish-class frame refused
//! `attestation_required` under an id, the same frame signed under that id
//! admitted, then answered from the memo with nothing committed.
//! And THE HEAP A COMPOSITION TAKES (skep #1173, #1174), counted on the
//! test's thread by the binary's counting allocator (`heap`): the line
//! rule's reads kept only as where their breaks fall, over `compose_ispans`
//! and against the board, where the line ispans it first reads span parts
//! and where it reads on past one.

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::{document_of, parse_address};
use skep_client::board::{
    acked_addr, acked_at, frames, Answer, AtAnswer, Board, ChangesAnswer, ChangesQuery, Scope,
    Token, T_ENROLL,
};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::halt::Halt;
use skep_client::merge::{
    compose, compose_ispans, current, head_of, land, landed_draft, record_published, replaced, resume, undo, unwithdraw, verify, withdraw, Answers, GapKind, Inputs, Landed, Landing, Merger, NoUndo, Options, Record,
    RecordLanding, Refusal, Replaced, Role, Ispan, IspanCounts, Side, SideAt, SideIx, SideState, SupersedeCause, Verdict,
};
use skep_client::publication;
use skep_client::sign::{sig_hex, signer_from_seed, Signer};
use skep_identity::{
    entry_body_empty, entry_body_insert, entry_body_publish, entry_frame, ContentFreeOp, DocTerm,
    EntryBody, ShotBase, ShotSegmentPiece,
};
use skep_signature::HybridSigner;

use crate::common::{
    bare, board, claim, insert_text, keyed_sub_account, keygen, mint, recording_board, sole, spawn,
    typed_at, wire_delegate, wire_session,
};

// The binary's counting allocator, which the heap cells measure a
// composition by.
mod heap;
// What a list answer weighs on the wire and what the reader holds to read
// it, measured at a real daemon.
mod weigh;

/// The claimant's account and principal on a notebook.
const ACCOUNT: &str = "1.0.1";
const PRINCIPAL: u64 = 1;

/// THE FORKER: principal 2 at a sub-account delegated under the claimant's,
/// so the claimant — its ancestor — may read the forker's drafts (PUB-1.33)
/// and merge one back. `1.0.1.2`: the claim ceremony seats `1.0.1.1`.
const FORKER_ACCOUNT: &str = "1.0.1.2";
const FORKER: u64 = 2;

pub(crate) fn addr(text: &str) -> Address {
    parse_address(text).expect("an address")
}

/// The `attest` member over `body` for a write whose `doc` row is `doc`,
/// under `account`, signed by the device key — the one composer,
/// `skep_identity::entry_frame`.
pub(crate) fn attest(
    board: &Board,
    signer: &HybridSigner,
    account: &Address,
    doc: &Address,
    body: &EntryBody,
) -> Value {
    let term =
        board.board_term().expect("the board term read").expect("H.1 stands on a claimed board");
    let alg = Signer::public_key(signer).alg();
    let frame = entry_frame(alg, term, account, DocTerm::One(doc), body);
    json!({"alg": alg, "sig": sig_hex(&Signer::sign(signer, &frame))})
}

/// The response document of an acked exchange.
pub(crate) fn acked(answer: Result<Answer, skep_client::Halt>) -> Value {
    match answer.expect("the exchange") {
        Answer::Document(v) => {
            assert!(
                matches!(v["resp"].as_str(), Some("ack" | "ack_addr")),
                "the board refused: {v}"
            );
            v
        }
        Answer::Closed => panic!("the session was closed"),
    }
}

/// A guest read's document, not a rejection.
pub(crate) fn read(board: &Board, token: Option<&Token>, frame: &Value) -> Value {
    let Answer::Document(v) = board.op(token, frame).expect("the read") else { panic!("closed") };
    assert_ne!(v["resp"].as_str(), Some("rejected"), "{v}");
    v
}

/// A read as of `at` through `/op-at`: its document, not a rejection.
fn read_at(board: &Board, token: Option<&Token>, at: u64, frame: &Value) -> Value {
    let AtAnswer::Document(v) = board.op_at(token, at, frame).expect("the read at a position")
    else {
        panic!("no document as of {at}")
    };
    assert_ne!(v["resp"].as_str(), Some("rejected"), "{v}");
    v
}

/// `image` over content ordinals `1 ..= width` of `doc`: the ispans as
/// `(i_start, width)`.
pub(crate) fn image(board: &Board, token: &Token, doc: &Address, width: u64) -> Vec<(String, u64)> {
    let v = read(board, Some(token), &frames::image(&doc.to_string(), 1, width));
    v["ispans"]
        .as_array()
        .expect("ispans")
        .iter()
        .map(|r| {
            (
                r["i_start"].as_str().unwrap().to_string(),
                r["width"].as_str().unwrap().parse().unwrap(),
            )
        })
        .collect()
}

/// A published document minted into the claimant's account from the signed
/// session with its attest.
pub(crate) fn published_document(board: &Board, session: &Session<'_>, signer: &HybridSigner) -> Address {
    let account = addr(ACCOUNT);
    let mut frame = json!({"op": "create_new_document", "account": ACCOUNT, "published": true});
    frame["attest"] = attest(
        board,
        signer,
        &account,
        &account,
        &entry_body_empty(ContentFreeOp::CreateNewDocument),
    );
    addr(acked_addr(&acked(session.op(&frame))).expect("a minted address"))
}

/// One ispan of a shot as the test stages it: the document's own positions by
/// reference, or a staging draft's fresh text.
pub(crate) enum Staged<'a> {
    /// `width` positions of `doc`'s own I-space from ordinal `from`, whose
    /// bytes are `text`.
    Own { from: u64, text: &'a str },
    /// A draft minted and filled with `text`, re-inserted by the shot.
    Fresh { text: &'a str },
    /// `width` positions of the draft `origin` from ordinal `from`, kept by
    /// reference as a window — signed by address.
    Window { origin: &'a Address, from: u64, width: u64 },
    /// `text` of the draft `draft`, from its ordinal `from`, named by its
    /// address: the shot re-mints the draft's own words and names it. Two
    /// of a shot name one draft.
    Draft { draft: &'a Address, from: u64, text: &'a str },
    /// The draft `draft` named as the rendering draft, placing none of its
    /// own identity: a publication of the draft itself whose ispans the other
    /// entries give, its recorded base moving to the member.
    Names { draft: &'a Address },
}

/// THE SHOT by hand, as the daemon's own suite composes it: `ispans` in V-order,
/// each own ispan by reference and each fresh ispan through a staging draft, the
/// body the copied values one per position with the base group, attested;
/// the member minted.
pub(crate) fn shot(
    board: &Board,
    session: &Session<'_>,
    signer: &HybridSigner,
    bare_token: &Token,
    doc: &Address,
    base: Option<(&Address, u64)>,
    staged: &[Staged<'_>],
) -> Address {
    let account = addr(ACCOUNT);
    let mut ispans = Vec::new();
    let mut values: Vec<u8> = Vec::new();
    let mut windows: Vec<(usize, Address, u64)> = Vec::new();
    let mut draft: Option<Address> = None;
    for s in staged {
        match s {
            Staged::Own { from, text } => {
                ispans.push(frames::shot_ispan(
                    &doc.to_string(),
                    &format!("{doc}.0.1.{from}"),
                    text.len() as u64,
                ));
                values.extend_from_slice(text.as_bytes());
            }
            Staged::Fresh { text } => {
                let d = addr(&mint(board, bare_token, ACCOUNT, false));
                insert_text(board, bare_token, &d.to_string(), 1, text);
                let image = image(board, bare_token, &d, text.len() as u64);
                assert_eq!(image.len(), 1, "one burst at one caret is one ispan: {image:?}");
                ispans.push(frames::shot_ispan(&d.to_string(), &image[0].0, image[0].1));
                values.extend_from_slice(text.as_bytes());
                assert!(draft.is_none(), "one staging draft a shot");
                draft = Some(d);
            }
            Staged::Window { origin, from, width } => {
                let start = format!("{origin}.0.1.{from}");
                ispans.push(frames::shot_ispan(&origin.to_string(), &start, *width));
                windows.push((values.len(), addr(&start), *width));
            }
            Staged::Draft { draft: named, from, text } => {
                ispans.push(frames::shot_ispan(&named.to_string(), &format!("{named}.0.1.{from}"), text.len() as u64));
                values.extend_from_slice(text.as_bytes());
                assert!(draft.is_none() || draft.as_ref() == Some(*named), "one staging draft a shot");
                draft = Some((*named).clone());
            }
            Staged::Names { draft: named } => {
                assert!(draft.is_none(), "one staging draft a shot");
                draft = Some((*named).clone());
            }
        }
    }
    let shot_base = base.map(|(member, extent)| ShotBase { member, extent });
    let bytes: Vec<[u8; 1]> = values.iter().map(|b| [*b]).collect();
    let mut pieces: Vec<ShotSegmentPiece<'_>> = Vec::new();
    let mut at = 0usize;
    for (cut, start, width) in &windows {
        pieces.extend(bytes[at..*cut].iter().map(|b| ShotSegmentPiece::Value(b)));
        pieces.push(ShotSegmentPiece::Window { start, width: std::num::NonZeroU64::new(*width).expect("a width") });
        at = *cut;
    }
    pieces.extend(bytes[at..].iter().map(|b| ShotSegmentPiece::Value(b)));
    let body = entry_body_publish(pieces, shot_base);
    let base_text = base.map(|(m, e)| (m.to_string(), e));
    let draft_text = draft.as_ref().map(ToString::to_string);
    let doc_text = doc.to_string();
    let mut frame = frames::publication(&frames::PublishFrame {
        doc: Some(&doc_text),
        base: base_text.as_ref().map(|(m, e)| (m.as_str(), *e)),
        draft: draft_text.as_deref(),
        ispans: &ispans,
        ..frames::PublishFrame::default()
    });
    frame["attest"] = attest(board, signer, &account, doc, &body);
    addr(acked_addr(&acked(session.op(&frame))).expect("the member's address"))
}

/// A ONE-WORD MERGE LANDS INTO A DOCUMENT OF 5,000 ISPANS, against the daemon.
/// The document's own words stand at every second address: its first
/// version holds 5,000 ispans — a birth past one wire list — its head the same
/// with a word more at the end, sent whole with its base, and a daughter of
/// the first version one word in the middle. The merge of the head and the
/// daughter is 5,002 ispans. `land` sends ONE `publish` that names its
/// change — one ispan, one stretch — and the board mints the trunk's next
/// member from the head: 5,002 positions, the daughter's word where the
/// merge places it, the member's terms the stretch in positions and a depth
/// of 1; the journal grows by the change, not the document; and the record
/// names the member. THE RECORD'S VERIFICATION holds over the same file:
/// its join's oracle, one `compare` of the base's 5,000 ispans against the
/// head's and the daughter's, is past the board's operand budget on both
/// operands and is read in pages at the composition's position — six
/// frames, the base's two pages against the sides' three, every one
/// carrying both operands as first sent, none halved — and agrees with the
/// client's own join.
#[test]
fn a_one_word_merge_lands_into_a_document_of_5_000_ispans_as_one_shot_of_its_change() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let d = published_document(&rig.board, &session, &rig.device);
    // The document's own words: a declared deposit while it holds no member.
    let count = 5_000u64;
    let words = "x".repeat(2 * count as usize + 4);
    let as_of = crate::common::typed_at(&rig.board, &token, &d.to_string());
    let mut deposit = json!({"op": "insert", "doc": d.to_string(), "at": {"subspace": "1", "ordinal": "1"}, "values": [words], "deposit": skep_client::board::T_ENROLL, "as_of": as_of});
    deposit["attest"] = attest(&rig.board, &rig.device, &addr(ACCOUNT), &d, &skep_identity::entry_body_insert(Some(&addr(skep_client::board::T_ENROLL)), words.as_bytes().chunks(1)));
    acked(session.op(&deposit));
    let own = |ordinal: u64| Staged::Own { from: ordinal, text: "x" };
    let base_list = || -> Vec<Staged<'static>> { (1..=count).map(|k| own(2 * k)).collect() };
    let base = shot(&rig.board, &session, &rig.device, &rig.bare, &d, None, &base_list());
    let mut head_list = base_list();
    head_list.push(own(2 * count + 3));
    let head = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, count)), &head_list);
    let mut side_list = base_list();
    side_list.insert(2_499, own(1));
    let daughter = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, count)), &side_list);
    assert_eq!((base.to_string(), head.to_string(), daughter.to_string()), (format!("{d}.1"), format!("{d}.2"), format!("{d}.1.1")));
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Member(daughter.clone())], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    assert_eq!(merged.composed.counts.m, 5_002, "the document, the daughter's word and the head's");
    let journal_bytes = || -> u64 {
        std::fs::read_dir(rig._dir.path().join("board")).expect("the data dir").map(|e| e.expect("an entry")).filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("seg-") && n.ends_with(".wal"))).map(|e| e.metadata().expect("metadata").len()).sum()
    };
    let (before, journaled_before) = (rig.position(), journal_bytes());
    let landed = land(&rig.board, &merged, Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Answers::default(), journal: None }).expect("the document lands by its change");
    let Landed::Member { address: member, record: link, .. } = landed.clone() else { panic!("{landed:?}") };
    assert_eq!(member.to_string(), format!("{d}.3"));
    let under = d.to_string();
    let page = rig.board.changes(Some(&token), &ChangesQuery { since: before, under: Some(&under), drafts: false, limit: None }).expect("the feed");
    let ChangesAnswer::Page(page) = page else { panic!("a page") };
    let publishes: Vec<&Value> = page.changes.iter().filter(|row| row["op"] == "publish").collect();
    assert_eq!(publishes.len(), 1, "one shot: {:?}", page.changes);
    assert_eq!(publishes[0]["docs"][0].as_str(), Some(member.to_string().as_str()));
    let meta = rig.metadata(&token, &member);
    assert_eq!(meta["stretches"], json!([{"start": "2500", "width": "0", "placed": "1"}]), "the change: one word before the head's position 2,500: {meta}");
    assert_eq!((meta["placed"].as_str(), meta["shot_base"].as_str(), meta["base_extent"].as_str(), meta["chain_depth"].as_u64()), (Some("1"), Some(head.to_string().as_str()), Some("5001"), Some(1)), "{meta}");
    assert_eq!(meta["own_count"].as_str(), Some("5002"), "the member holds the merged list");
    let near = read(&rig.board, Some(&token), &frames::image(&member.to_string(), 2_499, 3));
    let held: Vec<(String, u64)> = near["ispans"].as_array().expect("ispans").iter().map(|r| (r["i_start"].as_str().unwrap().to_string(), r["width"].as_str().unwrap().parse().unwrap())).collect();
    assert_eq!(held, vec![(format!("{d}.0.1.4998"), 1), (format!("{d}.0.1.1"), 1), (format!("{d}.0.1.5000"), 1)], "the daughter's word where the merge places it");
    let journaled = journal_bytes() - journaled_before;
    println!("a one-word merge shot into {count} ispans journaled {journaled} B with its claim and record");
    assert!(journaled < 64 * 1024, "the landing's journal follows its change, never an ispan's bytes for each of the document's: {journaled}");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("the record");
    assert_eq!(record.landed, Some(skep_client::merge::RecordLanding::Member { member: member.clone(), position: landed_position(&landed) }), "the record names the member the shot minted");
    let _ = link;
    // The verification, its `compare` read in pages.
    let (traced, traces) = crate::common::traced_board(rig.board.dialed().clone());
    assert_eq!(verify(&traced, Some(&token), &record), Ok(Verdict::Equal), "the client's join agrees with the board's `compare`");
    let compares: Vec<Value> = traces
        .lock()
        .expect("traces")
        .iter()
        .filter(|trace| trace.line.ends_with(" compare"))
        .map(|trace| serde_json::from_slice::<Value>(&trace.body).expect("a frame")["frame"].clone())
        .collect();
    println!("check_join over a file of {count} ispans at the daemon: {} compare frame(s)", compares.len());
    assert_eq!(compares.len(), 6, "two pages of the base against three of the sides, each at the one position");
    assert!(compares[0].get("cur").is_none(), "the first frame is a first page");
    for (k, frame) in compares.iter().enumerate().skip(1) {
        assert_eq!((&frame["rho1"], &frame["rho2"]), (&compares[0]["rho1"], &compares[0]["rho2"]), "frame {k}: both operands as first sent, no halving");
        assert!(frame["cur"]["rho1"]["at"].is_string() && frame["cur"]["rho2"]["at"].is_string(), "frame {k}: the go-on, one an operand");
    }
}

/// The position a member landing answers.
fn landed_position(landed: &Landed) -> u64 {
    match landed {
        Landed::Member { position, .. } => *position,
        other => panic!("{other:?}"),
    }
}

/// The ispans of the race shape over `d`: `(d, s, w)`.
fn rd(d: &Address, s: u64, w: u64) -> Ispan {
    Ispan::new(d.clone(), s, w)
}

/// ONE WHOLE MERGE: the race shape of the record's §9 — the base "the cat
/// sat", the head adding "big " at `D·4|D·5`, the daughter removing " sat"
/// — composed and landed, then every read-back the record names.
#[test]
fn one_whole_merge_lands_on_the_trunk_with_its_record() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(&dir.path().join("board"), true);
    let board = board(sd.port());
    let store = skep_client::store::FileStore::open(dir.path().join("store"));
    let fp = keygen(&store, "notebook");
    claim(&board, &store, &dir.path().join("anchors"));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session)
        .expect("a content session");
    let token = session.token().clone();
    let bare_token = bare(&board, PRINCIPAL);

    // The document, its base version and the two versions off it.
    let d = published_document(&board, &session, &device);
    let base = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        None,
        &[Staged::Fresh { text: "the cat sat" }],
    );
    assert_eq!(base.to_string(), format!("{d}.1"), "the birth version");
    assert_eq!(
        image(&board, &token, &base, 11),
        vec![(format!("{d}.0.1.1"), 11)],
        "one ispan of the document's own chain"
    );
    let head = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&base, 11)),
        &[
            Staged::Own { from: 1, text: "the " },
            Staged::Fresh { text: "big " },
            Staged::Own { from: 5, text: "cat sat" },
        ],
    );
    assert_eq!(head.to_string(), format!("{d}.2"), "the trunk's next member");
    assert_eq!(
        image(&board, &token, &head, 15),
        vec![(format!("{d}.0.1.1"), 4), (format!("{d}.0.1.12"), 4), (format!("{d}.0.1.5"), 7)],
        "the fresh text minted at D·12"
    );
    let daughter = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&base, 11)),
        &[Staged::Own { from: 1, text: "the cat" }],
    );
    assert_eq!(
        daughter.to_string(),
        format!("{d}.1.1"),
        "a base the trunk has moved past yields the base's own DAUGHTER"
    );
    assert_eq!(
        head_of(&board, Some(&token), &d).expect("the feed walk"),
        Some(head.clone()),
        "the head member off the feed"
    );

    // The kind: a document of the account standing as the record kind's type.
    let kind = addr(&mint(&board, &bare_token, ACCOUNT, false));

    // COMPOSE: the reads, the walk, nothing written.
    let before = board.health().unwrap().log_position();
    let inputs = Inputs {
        doc: d.clone(),
        head: head.clone(),
        base: None,
        sides: vec![Side::Member(daughter.clone())],
        options: Default::default(),
        kind: kind.clone(),
    };
    let merged = compose(&board, Some(&token), &inputs).expect("composed");
    assert_eq!(
        merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect::<Vec<_>>(),
        vec![rd(&d, 1, 4), rd(&d, 12, 4), rd(&d, 5, 3)],
        "the big cat"
    );
    assert_eq!(merged.composed.counts, IspanCounts { a: 3, b: 1, m: 3 });
    assert!(merged.composed.gaps.is_empty(), "{:?}", merged.composed.gaps);
    assert_eq!(merged.key.base, base);
    assert_eq!(merged.head_extent, 15);
    assert_eq!(merged.prior, None);
    assert_eq!(merged.record.landed, None);
    assert_eq!(board.health().unwrap().log_position(), before, "compose writes nothing");

    // LAND as a shot, the merger the session's facts and the device key.
    let merger = Merger { token: session.token(), account: session.account(), signer: &device };
    let landed = land(&board, &merged, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None })
        .expect("landed");
    let Landed::Member { address: member, position, claims, record: link, retries, .. } =
        landed.clone()
    else {
        panic!("{landed:?}")
    };
    assert_eq!(member.to_string(), format!("{d}.3"), "the merge is the trunk's next member");
    assert_eq!((claims.len(), retries), (1, 0), "the claim the shot deposited: {claims:?}");
    assert_eq!(
        document_of(&claims[0].to_string()).as_deref(),
        Some(d.to_string().as_str()),
        "homed in the trunk"
    );
    assert!(position > before);
    // The shot named its change against the head — the head's last four
    // positions removed, no ispan placed — so `placed` counts none, the
    // stretch list the board serves says where the change lies, the member
    // stands one deep in its chain of bases, and its arrangement is M.
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[member.to_string()])));
    assert_eq!(meta["placed"].as_str(), Some("0"), "{meta}");
    assert_eq!(meta["stretches"], serde_json::json!([{"start": "12", "width": "4", "placed": "0"}]), "{meta}");
    assert_eq!((meta["shot_base"].as_str(), meta["base_extent"].as_str(), meta["chain_depth"].as_u64()), (Some(head.to_string().as_str()), Some("15"), Some(1)), "{meta}");
    assert_eq!(sole(&read(&board, Some(&token), &frames::doc_metadata(&[head.to_string()])))["chain_depth"].as_u64(), Some(0), "the head a whole arrangement minted");
    assert_eq!(
        image(&board, &token, &member, 11),
        vec![(format!("{d}.0.1.1"), 4), (format!("{d}.0.1.12"), 4), (format!("{d}.0.1.5"), 3)]
    );
    // The claim the shot deposited: `in_claims` at the daughter answers it,
    // `new` the member, `home` the trunk, active.
    let claims_at_daughter = read(&board, Some(&token), &frames::in_claims(&daughter.to_string()));
    let rows = claims_at_daughter["claims"].as_array().expect("claims");
    assert_eq!(rows.len(), 1, "{claims_at_daughter}");
    assert_eq!(
        (rows[0]["claim"].as_str(), rows[0]["new"].as_str(), rows[0]["home"].as_str(), rows[0]["active"].as_bool()),
        (Some(claims[0].to_string().as_str()), Some(member.to_string().as_str()), Some(d.to_string().as_str()), Some(true)),
        "{claims_at_daughter}"
    );
    // The record is found FROM the daughter by the link of the kind, and its
    // `type` agrees with the link's type slot (D13).
    let found = read(
        &board,
        Some(&token),
        &frames::find_links_ftt(&kind.to_string(), &daughter.to_string()),
    );
    assert_eq!(
        found["addrs"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>()),
        Some(vec![link.to_string().as_str()]),
        "{found}"
    );
    let lv = sole(&read(&board, Some(&token), &frames::read_link(&[link.to_string()])));
    let starts = |slot: usize| {
        lv["link"]["slots"][slot]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["start"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(starts(2), vec![kind.to_string()], "the link's type slot is the kind");
    assert_eq!(
        starts(1),
        vec![member.to_string(), daughter.to_string()],
        "to the member and the daughter"
    );
    let atom = &starts(0)[0];
    let journal = addr(&document_of(atom).expect("the atom's document"));
    assert_eq!(
        document_of(&link.to_string()),
        Some(journal.to_string()),
        "homed in the journal, beside the record"
    );
    let journal_meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[journal.to_string()])));
    assert_eq!(
        journal_meta["published"].as_bool(),
        Some(false),
        "the default journal is a private draft: {journal_meta}"
    );
    // No link of the kind homed in the merger's doc 1, and none a guest
    // finds from the daughter: the record and its link are private.
    let doc_1 = read(&board, Some(&token), &frames::find_links_ftt_home(&kind.to_string(), "1.0.1.0.1"));
    assert_eq!(doc_1["addrs"], json!([]), "no link of the kind in doc 1: {doc_1}");
    let guest = read(&board, None, &frames::find_links_ftt(&kind.to_string(), &daughter.to_string()));
    assert_eq!(guest["addrs"], json!([]), "a guest finds no record: {guest}");
    // The record, current for the key, read through the journal.
    let record = current(&board, Some(&token), &kind, &merged.key)
        .expect("the lookup")
        .expect("a current record");
    assert_eq!(record.landed, Some(RecordLanding::Member { member: member.clone(), position }));
    assert_eq!(record.link, Some(link.clone()));
    assert_eq!(record.claims, claims, "the record carries the shot's claim");
    assert_eq!(
        record.to_value()["type"].as_str(),
        Some("merge"),
        "the record's type agrees with the link's class"
    );
    assert_eq!(
        (record.ispans, record.retries, record.replaces.clone()),
        (IspanCounts { a: 3, b: 1, m: 3 }, 0, None)
    );
    assert_eq!(record.key(), merged.key);
    // Its testimony recomputed.
    assert_eq!(verify(&board, Some(&token), &record).expect("verified"), Verdict::Equal);
    let mut wrong = record.clone();
    wrong.landed = Some(RecordLanding::Member { member: head.clone(), position });
    assert_eq!(
        verify(&board, Some(&token), &wrong).expect("verified"),
        Verdict::Differs { at: 12 },
        "the head holds ' sat' past M's eleven positions"
    );
    // A second compose reports the prior; a second land writes nothing.
    let again = compose(&board, Some(&token), &inputs).expect("composed again");
    assert_eq!(again.prior.as_ref().map(|p| p.landed.clone()), Some(record.landed.clone()));
    assert_eq!(
        again.record.replaces, None,
        "the landing, not the composition, names what its record replaces"
    );
    let position_before = board.health().unwrap().log_position();
    let second = land(&board, &merged, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None })
        .expect("landed again");
    assert_eq!(second, landed, "the same landing, read back");
    assert_eq!(board.health().unwrap().log_position(), position_before, "nothing written twice");
    assert_eq!(
        head_of(&board, Some(&token), &d).expect("the feed walk"),
        Some(member),
        "the trunk's head is the merge"
    );
    session.close().expect("close");
}

/// A cross-account fork of a published version merges back on the daemon.
///
/// It is case (j), the merge record's §1.2 shape (4), and the fork-source
/// design record's arm A. The forker's account `1.0.1.2` is delegated under
/// the claimant's, so the claimant, its ancestor, may read the fork; the
/// forker forks the base version `D.1` privately — a fresh document of its
/// own account, born sharing `D.1`, which the board serves as its `source`
/// — and removes " sat", while the head has added "big ". The library reads
/// that source off the fork's `doc_metadata`, takes it as the base, never
/// named (a base named beside the fork is refused), and composes "the big
/// cat". A journal named that cannot take the record — the forker's home,
/// readable to its ancestor and not its own, or the trunk, published — is
/// refused before the shot with nothing written (P13); the merge then lands
/// as the trunk's next member with its record found from the fork, and
/// `verify` recomputes the record against the served source.
#[test]
fn a_cross_account_fork_of_a_published_version_merges_from_its_served_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(&dir.path().join("board"), true);
    let board = board(sd.port());
    let store = skep_client::store::FileStore::open(dir.path().join("store"));
    let fp = keygen(&store, "notebook");
    claim(&board, &store, &dir.path().join("anchors"));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session)
        .expect("a content session");
    let token = session.token().clone();
    let bare_token = bare(&board, PRINCIPAL);

    // The document, its base version and the head.
    let d = published_document(&board, &session, &device);
    let base = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        None,
        &[Staged::Fresh { text: "the cat sat" }],
    );
    let head = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&base, 11)),
        &[
            Staged::Own { from: 1, text: "the " },
            Staged::Fresh { text: "big " },
            Staged::Own { from: 5, text: "cat sat" },
        ],
    );
    assert_eq!((base.to_string(), head.to_string()), (format!("{d}.1"), format!("{d}.2")));

    // THE FORK: the forker's account delegated from the claimant's
    // full-scope session, then its bare session's private `version` of the
    // base member — a fresh document of its own, born sharing `D.1`.
    let as_owner = wire_session(&board, PRINCIPAL, &device);
    wire_delegate(&board, &as_owner, FORKER_ACCOUNT, FORKER).expect("the forker delegated");
    board.session_close(&as_owner).expect("closed");
    let forker = bare(&board, FORKER);
    // Its home first: a mint into an account without one is `mint_home_first`.
    assert_eq!(mint(&board, &forker, FORKER_ACCOUNT, false), format!("{FORKER_ACCOUNT}.0.1"));
    let fork_frame = json!({"op": "version", "d_src": base.to_string(), "published": false});
    let forked = acked(board.op(Some(&forker), &fork_frame));
    let fork = addr(acked_addr(&forked).expect("the fork"));
    let forked_at = forked["at"].as_u64().expect("the fork's position");
    assert!(fork.to_string().starts_with(&format!("{FORKER_ACCOUNT}.0.")), "{fork}");
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[fork.to_string()])));
    assert_eq!(meta["source"].as_str(), Some(base.to_string().as_str()), "the served source: {meta}");
    assert_eq!(meta["published"].as_bool(), Some(false), "{meta}");
    // The forker removes " sat" — positions 8–11 of its own draft, typed
    // against the fork's own mint, the forker's last ack on it.
    let deleted = acked(board.op(Some(&forker), &frames::delete(&fork.to_string(), 8, 4, forked_at, None)));
    let deleted_at = deleted["at"].as_u64().expect("the delete's position");
    assert_eq!(
        image(&board, &token, &fork, 7),
        vec![(format!("{d}.0.1.1"), 7)],
        "the fork, read by the claimant as the forker's ancestor"
    );
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[fork.to_string()])));
    assert_eq!(meta["arranged_at"].as_u64(), Some(deleted_at), "the premise — the fork last arranged by the delete: {meta}");
    let kind = addr(&mint(&board, &bare_token, ACCOUNT, false));

    // COMPOSE from the served source: the base is `D.1`, derived and never
    // named; a base named beside the fork is refused before any read.
    let before = board.health().unwrap().log_position();
    let inputs = Inputs {
        doc: d.clone(),
        head: head.clone(),
        base: None,
        sides: vec![Side::Fork(fork.clone())],
        options: Default::default(),
        kind: kind.clone(),
    };
    let merged = compose(&board, Some(&token), &inputs).expect("composed");
    assert_eq!(
        merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect::<Vec<_>>(),
        vec![rd(&d, 1, 4), rd(&d, 12, 4), rd(&d, 5, 3)],
        "the big cat"
    );
    assert_eq!(merged.key.base, base, "the fork's served source is the base");
    assert!(merged.composed.gaps.is_empty(), "{:?}", merged.composed.gaps);
    assert_eq!(merged.composed.counts, IspanCounts { a: 3, b: 1, m: 3 });
    assert_eq!(
        merged.record.sides.iter().map(|s| s.role()).collect::<Vec<_>>(),
        [Role::Head, Role::Fork]
    );
    // The fork's state (skep #770): the record keeps the position its text
    // last changed at, the forker's delete.
    assert_eq!(merged.record.sides[1], SideAt::Fork { at: fork.clone(), arranged: SideState::At(deleted_at) });
    assert_eq!(merged.record.to_value()["sides"][1]["arranged"], json!(deleted_at), "the body carries it");
    assert_eq!(board.health().unwrap().log_position(), before, "compose writes nothing");
    let named = Inputs { base: Some(base.clone()), ..inputs.clone() };
    assert_eq!(
        compose(&board, Some(&token), &named),
        Err(Refusal::ForkBaseNamed { fork: fork.clone(), base: base.clone() })
    );

    // A journal named that cannot take the record is refused before the
    // shot, nothing written: the forker's home, which the claimant reads as
    // its ancestor and does not own, a halt naming the check; and the trunk,
    // published, the typed refusal naming it — a merge record is kept only
    // in a private document.
    let merger = Merger { token: session.token(), account: session.account(), signer: &device };
    let forker_home = addr(&format!("{FORKER_ACCOUNT}.0.1"));
    for journal in [&forker_home, &d] {
        let before = board.health().unwrap().log_position();
        let named = Landing::Shot { merger, draft: None, answers: Answers::default(), journal: Some(journal.clone()) };
        let err = land(&board, &merged, named).expect_err("the journal refused");
        if journal == &d {
            assert_eq!(err, Refusal::PublishedJournal { journal: d.clone() });
        } else {
            let Refusal::Halt(Halt::Halt(face)) = &err else { panic!("{journal}: {err:?}") };
            assert_eq!(
                face.state,
                format!("the journal {journal} is another account's, so the merge cannot land")
            );
            assert!(face.act.contains("nothing was written"), "{face}");
        }
        assert_eq!(board.health().unwrap().log_position(), before, "{journal}: nothing written");
    }

    // LAND as the shot: the trunk's next member holds M, the record is found
    // FROM the fork by the kind, and verifies against the served source.
    let landed = land(&board, &merged, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None })
        .expect("landed");
    let Landed::Member { address: member, record: link, .. } = landed else { panic!("{landed:?}") };
    assert_eq!(member.to_string(), format!("{d}.3"), "the trunk's next member");
    assert_eq!(
        image(&board, &token, &member, 11),
        vec![(format!("{d}.0.1.1"), 4), (format!("{d}.0.1.12"), 4), (format!("{d}.0.1.5"), 3)]
    );
    let found =
        read(&board, Some(&token), &frames::find_links_ftt(&kind.to_string(), &fork.to_string()));
    assert_eq!(found["addrs"], json!([link.to_string()]), "the record is found FROM the fork");
    let record = current(&board, Some(&token), &kind, &merged.key)
        .expect("the lookup")
        .expect("a current record");
    assert_eq!(record.base, base);
    assert_eq!(record.link, Some(link));
    assert_eq!(verify(&board, Some(&token), &record).expect("verified"), Verdict::Equal);
    // A record written before the states were kept — the fork's `arranged`
    // stripped — reads `Unrecorded` and verifies `Equal` while the fork
    // stands as the landing found it.
    let mut body = record.to_value();
    body["sides"][1].as_object_mut().expect("the fork side").remove("arranged");
    let stripped = Record::from_value(&body).expect("a record");
    assert_eq!(stripped.sides[1], SideAt::Fork { at: fork.clone(), arranged: SideState::Unrecorded });
    assert_eq!(verify(&board, Some(&token), &stripped), Ok(Verdict::Equal));
    // The forker edits the fork in place, removing "the ", typed at its last
    // ack: the record answers `SideMoved` naming the fork, never `Differs`,
    // and so does the stripped record, the fork arranged after its landing.
    let edited = acked(board.op(Some(&forker), &frames::delete(&fork.to_string(), 1, 4, deleted_at, None)));
    let edited_at = edited["at"].as_u64().expect("the edit's position");
    assert_eq!(verify(&board, Some(&token), &record), Ok(Verdict::SideMoved { side: fork.clone(), recorded: SideState::At(deleted_at), now: Some(edited_at) }));
    assert_eq!(verify(&board, Some(&token), &stripped), Ok(Verdict::SideMoved { side: fork.clone(), recorded: SideState::Unrecorded, now: Some(edited_at) }));
    session.close().expect("close");
}

/// A fork edited since its draft landing lands with a record of its own.
///
/// It is skep #770's case. Another account forks the base version `D.1` and
/// removes " sat"; the merge of the fork with the head `D.2`, which added "big
/// ", lands in a fresh draft `L` of the merger's, holding "the big cat". The
/// forker then removes "the " too, and the merge composed again differs from
/// the first in its key's states alone, no record of it standing:
/// `landed_draft` finds the first landing's record, the states ignored, and
/// `replaced` names the stretch of `L` as of the composition that the new M,
/// "big cat", does not carry. Landed into `L`, the merge writes a record of its
/// own naming `L` at the new position — never the same landing (skep #790) —
/// which verifies `Equal`, and the first record answers `SideMoved`.
#[test]
fn a_fork_edited_since_its_draft_landing_lands_again_with_a_record_of_its_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(&dir.path().join("board"), true);
    let board = board(sd.port());
    let store = skep_client::store::FileStore::open(dir.path().join("store"));
    let fp = keygen(&store, "notebook");
    claim(&board, &store, &dir.path().join("anchors"));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session)
        .expect("a content session");
    let token = session.token().clone();
    let bare_token = bare(&board, PRINCIPAL);
    let d = published_document(&board, &session, &device);
    let base = shot(&board, &session, &device, &bare_token, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
    let head = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&base, 11)),
        &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }],
    );
    let as_owner = wire_session(&board, PRINCIPAL, &device);
    wire_delegate(&board, &as_owner, FORKER_ACCOUNT, FORKER).expect("the forker delegated");
    board.session_close(&as_owner).expect("closed");
    let forker = bare(&board, FORKER);
    assert_eq!(mint(&board, &forker, FORKER_ACCOUNT, false), format!("{FORKER_ACCOUNT}.0.1"));
    let forked = acked(board.op(Some(&forker), &json!({"op": "version", "d_src": base.to_string(), "published": false})));
    let fork = addr(acked_addr(&forked).expect("the fork"));
    let forked_at = forked["at"].as_u64().expect("the fork's position");
    let deleted = acked(board.op(Some(&forker), &frames::delete(&fork.to_string(), 8, 4, forked_at, None)));
    let deleted_at = deleted["at"].as_u64().expect("the delete's position");
    let kind = addr(&mint(&board, &bare_token, ACCOUNT, false));
    let inputs = Inputs {
        doc: d.clone(),
        head: head.clone(),
        base: None,
        sides: vec![Side::Fork(fork.clone())],
        options: Default::default(),
        kind: kind.clone(),
    };
    let merger = Merger { token: session.token(), account: session.account(), signer: &device };

    // The first landing, in a fresh draft `L`.
    let merged = compose(&board, Some(&token), &inputs).expect("composed");
    let first = land(&board, &merged, Landing::Draft { merger, into: None, journal: None }).expect("landed");
    let Landed::Draft { into: l, record: first_link, staged: true, .. } = first else { panic!("{first:?}") };
    assert_eq!(image(&board, &token, &l, 11), as_image(&[rd(&d, 1, 4), rd(&d, 12, 4), rd(&d, 5, 3)]), "L holds the big cat");
    let first_record = current(&board, Some(&token), &kind, &merged.key).expect("the lookup").expect("the record");
    assert_eq!(first_record.link, Some(first_link.clone()));

    // The forker edits the fork, and the merge is composed again.
    acked(board.op(Some(&forker), &frames::delete(&fork.to_string(), 1, 4, deleted_at, None)));
    let again = compose(&board, Some(&token), &inputs).expect("composed again");
    assert_eq!(again.key.stateless(), merged.key.stateless(), "the same composition");
    assert_ne!(again.key.states, merged.key.states, "its states alone differ");
    assert_eq!(again.prior, None, "no record of the new key stands");
    assert_eq!(m_of(&again), vec![rd(&d, 12, 4), rd(&d, 5, 3)], "big cat");
    let found = landed_draft(&board, Some(&token), &kind, &again.key, session.account()).expect("the lookup");
    assert_eq!(found.and_then(|r| r.link), Some(first_link.clone()), "the person's own landing, the states ignored");
    assert_eq!(replaced(&board, Some(&token), &l, &again), Ok(vec![Replaced { ordinal: 1, width: 4, origin: d.clone(), i_start: 1 }]), "\"the \", which the new M does not carry");

    // Landed into `L`: a record of its own.
    let second = land(&board, &again, Landing::Draft { merger, into: Some(l.clone()), journal: None }).expect("landed again");
    let Landed::Draft { into, position, record: second_link, staged: false, .. } = second else { panic!("{second:?}") };
    assert_eq!(into, l);
    assert_ne!(second_link, first_link, "never the same landing");
    let second_record = current(&board, Some(&token), &kind, &again.key).expect("the lookup").expect("the record");
    assert_eq!(second_record.link, Some(second_link));
    assert_eq!(second_record.landed, Some(RecordLanding::Draft { draft: l.clone(), position }), "naming L at the new position");
    assert_eq!(second_record.replaces, None, "a key of its own replaces none");
    assert_eq!(image(&board, &token, &l, 7), as_image(&[rd(&d, 12, 4), rd(&d, 5, 3)]), "L holds the new M");
    assert_eq!(verify(&board, Some(&token), &second_record), Ok(Verdict::Equal));
    assert!(
        matches!(verify(&board, Some(&token), &first_record), Ok(Verdict::SideMoved { ref side, recorded: SideState::At(q), .. }) if *side == fork && q == deleted_at),
        "the first record's fork moved since"
    );
    session.close().expect("close");
}

/// A DRAFT SIDE ON THE REAL DAEMON (skep #743; the merge record's §1.2
/// shape (2)): the draft `stage` minted off the base version `D.1` — the
/// board recording `D.1` as its base — with "!!!" typed at its end, merged
/// with the head `D.2`, which added "big ". The library reads the base off
/// the draft's `doc_metadata`, never named, and composes "the big cat
/// sat!!!" with the draft's fresh text as its own family; a base named
/// beside the draft is checked against the one the record derives — the
/// head refused by name, the base taken; the shot lands as the trunk's next
/// member, the draft's text re-minted under the document, with its record
/// found from the draft; and the draft's recorded base stands at `D.1`, the
/// shot keeping it (skep #944), so a merge run again from the draft over the
/// head `D.2` finds the member it made, and one over the head the merge
/// minted composes a list still holding "big " and is refused `HeadHolds`,
/// that member holding the list already (P13). Once a publication of the
/// draft itself moves its base past the record's position, the record
/// verifies Equal as of the position it names for the draft, Unreadable
/// naming the draft to a guest the board withholds it from, and one naming
/// a position past the board's head is refused as the record's, the
/// daemon's head carried.
#[test]
fn a_draft_side_merges_from_the_base_the_board_records() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(&dir.path().join("board"), true);
    let board = board(sd.port());
    let store = skep_client::store::FileStore::open(dir.path().join("store"));
    let fp = keygen(&store, "notebook");
    claim(&board, &store, &dir.path().join("anchors"));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session)
        .expect("a content session");
    let token = session.token().clone();
    let bare_token = bare(&board, PRINCIPAL);

    // The document, its base version and the head.
    let d = published_document(&board, &session, &device);
    let base = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        None,
        &[Staged::Fresh { text: "the cat sat" }],
    );
    let head = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&base, 11)),
        &[
            Staged::Own { from: 1, text: "the " },
            Staged::Fresh { text: "big " },
            Staged::Own { from: 5, text: "cat sat" },
        ],
    );
    assert_eq!((base.to_string(), head.to_string()), (format!("{d}.1"), format!("{d}.2")));

    // THE STAGED DRAFT: `stage` off the base from the bare session — the
    // board records the base and what the copy took — and "!!!" typed at
    // its end.
    let staged = acked(board.op(Some(&bare_token), &frames::stage(&base.to_string(), None)));
    let draft = addr(acked_addr(&staged).expect("the staged draft's address"));
    insert_text(&board, &bare_token, &draft.to_string(), 12, "!!!");
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[draft.to_string()])));
    assert_eq!(
        (meta["base"].as_str(), meta["base_copied"].as_str()),
        (Some(base.to_string().as_str()), Some("11")),
        "the premise — the board records the draft's base: {meta}"
    );
    assert_eq!(
        image(&board, &token, &draft, 14),
        vec![(format!("{d}.0.1.1"), 11), (format!("{draft}.0.1.1"), 3)],
        "the base's text by identity, the draft's own after it"
    );
    let kind = addr(&mint(&board, &bare_token, ACCOUNT, false));

    // COMPOSE with no base named: the base is read off the draft's metadata.
    let before = board.health().unwrap().log_position();
    let side = Side::Draft { at: draft.clone(), position: None };
    let inputs = Inputs {
        doc: d.clone(),
        head: head.clone(),
        base: None,
        sides: vec![side.clone()],
        options: Default::default(),
        kind: kind.clone(),
    };
    let merged = compose(&board, Some(&token), &inputs).expect("composed");
    assert_eq!(
        merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect::<Vec<_>>(),
        vec![rd(&d, 1, 4), rd(&d, 12, 4), rd(&d, 5, 7), Ispan::new(draft.clone(), 1, 3)],
        "the big cat sat!!!"
    );
    assert_eq!(merged.key.base, base, "the base the board records for the draft, never named");
    assert_eq!(merged.composed.counts, IspanCounts { a: 3, b: 2, m: 4 });
    assert!(merged.composed.gaps.is_empty(), "{:?}", merged.composed.gaps);
    assert_eq!(
        merged.record.sides.iter().map(|s| s.role()).collect::<Vec<_>>(),
        [Role::Head, Role::Draft]
    );
    assert_eq!(board.health().unwrap().log_position(), before, "compose writes nothing");
    // A NAMED BASE is checked against the one the record derives: the head
    // refused by name, the base itself taken.
    let named = |b: &Address| Inputs { base: Some(b.clone()), ..inputs.clone() };
    assert_eq!(
        compose(&board, Some(&token), &named(&head)),
        Err(Refusal::DraftBaseDisagrees {
            side: side.clone(),
            named: head.clone(),
            served: base.clone()
        })
    );
    assert_eq!(compose(&board, Some(&token), &named(&base)).expect("composed").key.base, base);
    assert_eq!(board.health().unwrap().log_position(), before, "nothing written");

    // LAND as the shot: the draft's text re-minted under the document at its
    // next fresh ordinals, the trunk's next member holding M, the record
    // found FROM the draft by the kind.
    let merger = Merger { token: session.token(), account: session.account(), signer: &device };
    let landed = land(&board, &merged, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None })
        .expect("landed");
    let Landed::Member { address: member, record: link, .. } = landed.clone() else {
        panic!("{landed:?}")
    };
    assert_eq!(member.to_string(), format!("{d}.3"), "the trunk's next member");
    assert_eq!(
        image(&board, &token, &member, 18),
        vec![
            (format!("{d}.0.1.1"), 4),
            (format!("{d}.0.1.12"), 4),
            (format!("{d}.0.1.5"), 7),
            (format!("{d}.0.1.16"), 3)
        ],
        "the draft's text re-minted under D at D·16"
    );
    // THE KEPT PLACES (wire.md §The publish shot and head-float): the commit
    // re-windowed the draft onto the words it published — the draft holds
    // the member's fresh ispan by identity where it held its own — and the
    // draft holds no word it did not hold before.
    assert_eq!(
        image(&board, &token, &draft, 14),
        vec![(format!("{d}.0.1.1"), 11), (format!("{d}.0.1.16"), 3)],
        "the draft re-windowed: the base's text and the published words"
    );
    // LANDED AGAIN over the one composition: the read-first finds the member
    // by its answered list, whatever the draft now holds, and writes nothing
    // twice.
    let at = board.health().unwrap().log_position();
    assert_eq!(
        land(
            &board,
            &merged,
            Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None }
        )
        .expect("landed"),
        landed,
        "the same landing read back"
    );
    assert_eq!(board.health().unwrap().log_position(), at, "nothing written twice");
    let found =
        read(&board, Some(&token), &frames::find_links_ftt(&kind.to_string(), &draft.to_string()));
    assert_eq!(found["addrs"], json!([link.to_string()]), "the record is found FROM the draft");
    let record = current(&board, Some(&token), &kind, &merged.key)
        .expect("the lookup")
        .expect("a current record");
    assert_eq!((record.base.clone(), record.link.clone()), (base.clone(), Some(link.clone())));
    // The base stands (skep #944; wire.md §Arrangement, `publish`): the
    // merge's shot named the draft for its fresh text and kept its base, so
    // the board still records the version the draft was staged from, the
    // draft standing behind the member the merge published.
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[draft.to_string()])));
    assert_eq!(
        (meta["base"].as_str(), meta["base_copied"].as_str()),
        (Some(base.to_string().as_str()), Some("11")),
        "the draft's recorded base stands: {meta}"
    );
    // The merge run again from the draft composes against its own base:
    // over the head `D.2` the same M, which the read-first finds in the
    // member the shot made, nothing written; over the head the merge minted
    // the head's "big " kept, none of its words read as the draft's removal,
    // and the shot lands the trunk's next member holding them.
    let again = compose(&board, Some(&token), &inputs).expect("composed again");
    assert_eq!(again.key.base, base, "the draft's own base");
    assert_ne!(again.key, merged.key, "the shot re-windowed the draft, so the draft's state is another");
    assert_eq!(again.key.stateless(), merged.key.stateless());
    assert_eq!(
        as_image(&m_of(&again)),
        image(&board, &token, &member, 18),
        "M by identity: the member's words, the draft's text the published words it was re-windowed onto"
    );
    let at = board.health().unwrap().log_position();
    let Landed::Member { address: found, record: found_record, .. } = land(&board, &again, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None }).expect("landed") else {
        panic!("a member")
    };
    assert_eq!(found, member, "the member the first run made");
    assert_eq!(found_record, link, "the record the first run wrote, its key the same but for the draft's state");
    assert_eq!(board.health().unwrap().log_position(), at, "nothing written");
    let over_member = compose(&board, Some(&token), &Inputs { head: member.clone(), ..inputs.clone() }).expect("composed over the merge's member");
    assert_eq!(over_member.key.base, base, "the draft's own base, never the member");
    assert_eq!(
        as_image(&m_of(&over_member)),
        vec![(format!("{d}.0.1.1"), 4), (format!("{d}.0.1.12"), 4), (format!("{d}.0.1.5"), 7), (format!("{d}.0.1.16"), 3)],
        "the big cat sat!!! — the head's words kept"
    );
    let at = board.health().unwrap().log_position();
    assert_eq!(
        land(&board, &over_member, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None }),
        Err(Refusal::HeadHolds { head: member.clone() }),
        "the member holds the list already: no version identical to it is minted"
    );
    assert_eq!(board.health().unwrap().log_position(), at, "nothing written");
    // A publication of the draft itself moves its base (wire.md §Namespace,
    // `stage`): the draft's words as it holds them, off the trunk's head.
    let own = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&member, 18)),
        &[Staged::Names { draft: &draft }, Staged::Own { from: 1, text: "the cat sat" }, Staged::Own { from: 16, text: "!!!" }],
    );
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[draft.to_string()])));
    assert_eq!(meta["base"].as_str(), Some(own.to_string().as_str()), "the premise — the draft's base moved with its own publication: {meta}");
    // THE RECORD NAMES THE POSITION the draft was read at (skep #453) — the
    // board's position when `compose` imaged it — and `verify` reads the
    // draft and its recorded base as of it: the premise, `doc_metadata` on
    // `/op-at` at that position answers the base that stood; then Equal, and
    // Equal still once the draft is edited past its publication, where a
    // record naming no position reads the draft as it stands and is refused
    // by name against the moved base.
    let SideAt::Draft { position: Some(at), .. } = &record.sides[1] else {
        panic!("the record's draft side names no position: {:?}", record.sides)
    };
    assert_eq!(*at, before, "the position the draft was imaged at");
    let meta_at = sole(&read_at(&board, Some(&token), *at, &frames::doc_metadata(&[draft.to_string()])));
    assert_eq!(
        meta_at["base"].as_str(),
        Some(base.to_string().as_str()),
        "the premise — as of the record's position, the base that stood: {meta_at}"
    );
    assert_eq!(verify(&board, Some(&token), &record), Ok(Verdict::Equal));
    // A GUEST may not read the draft: the verdict is withheld, naming the
    // draft, never refused (the merge record's §4, testimony; D14). The
    // premise: as of the record's position, the board answers a guest's read
    // of the draft `withheld`.
    let AtAnswer::Document(masked) = board
        .op_at(None, *at, &frames::doc_metadata(&[draft.to_string()]))
        .expect("the read at a position")
    else {
        panic!("no document as of {at}")
    };
    assert_eq!(
        sole(&masked)["code"].as_str(),
        Some("withheld"),
        "the premise — the draft is withheld from a guest, in its entry's place: {masked}"
    );
    assert_eq!(verify(&board, None, &record), Ok(Verdict::Unreadable(draft.clone())));
    insert_text(&board, &bare_token, &draft.to_string(), 1, "?");
    assert_eq!(
        verify(&board, Some(&token), &record),
        Ok(Verdict::Equal),
        "the testimony is of the state the merge composed from"
    );
    let mut headless = record.clone();
    let SideAt::Draft { position, .. } = &mut headless.sides[1] else { panic!("the draft side") };
    *position = None;
    assert!(
        matches!(
            verify(&board, Some(&token), &headless),
            Err(Refusal::DraftBaseDisagrees { ref named, .. }) if *named == base
        ),
        "a record naming no position reads the draft as it stands"
    );
    // A RECORD NAMING A POSITION PAST THE BOARD'S HEAD is refused as the
    // record's, the daemon's head carried and nothing read at another
    // position in its place (skep #761).
    let now = board.health().unwrap().log_position();
    let mut ahead = record.clone();
    let SideAt::Draft { position, .. } = &mut ahead.sides[1] else { panic!("the draft side") };
    *position = Some(now + 1000);
    assert_eq!(
        verify(&board, Some(&token), &ahead),
        Err(Refusal::BeyondHead { at: now + 1000, head: Some(now), recorded: Some(draft.clone()) })
    );
    session.close().expect("close");
}

/// M's ispans as `image` spells them, `(i_start, width)`.
pub(crate) fn as_image(ispans: &[Ispan]) -> Vec<(String, u64)> {
    ispans.iter().map(|r| (format!("{}.0.1.{}", r.origin, r.i_start), r.width)).collect()
}

/// Returns `landed` as a call that finds it standing answers it.
///
/// A draft landing found standing is the one staged with nothing staged
/// now, `staged` false; every other landing is answered as it is.
fn as_found(landed: &Landed) -> Landed {
    let mut found = landed.clone();
    if let Landed::Draft { staged, .. } = &mut found {
        *staged = false;
    }
    found
}

/// The session, the document and the draft of the shot cells below: a
/// content session on a claimed board, `D` published with `D.1` holding
/// `base_text` and `D.2` the `Staged` list given, and the draft `S` staged
/// from `D.1`.
struct DraftShot {
    board: Board,
    device: HybridSigner,
    bare_token: Token,
    d: Address,
    head: Address,
    draft: Address,
    kind: Address,
    _daemon: skepd::Skepd,
}

fn draft_shot(dir: &std::path::Path, base_text: &str, head_list: &[Staged<'_>]) -> DraftShot {
    let sd = spawn(&dir.join("board"), true);
    let board = board(sd.port());
    let store = skep_client::store::FileStore::open(dir.join("store"));
    let fp = keygen(&store, "notebook");
    claim(&board, &store, &dir.join("anchors"));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session)
        .expect("a content session");
    let bare_token = bare(&board, PRINCIPAL);
    let d = published_document(&board, &session, &device);
    let base = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        None,
        &[Staged::Fresh { text: base_text }],
    );
    let head = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&base, base_text.len() as u64)),
        head_list,
    );
    let staged = acked(board.op(Some(&bare_token), &frames::stage(&base.to_string(), None)));
    let draft = addr(acked_addr(&staged).expect("the staged draft's address"));
    let kind = addr(&mint(&board, &bare_token, ACCOUNT, false));
    session.close().expect("closed");
    DraftShot { board, device, bare_token, d, head, draft, kind, _daemon: sd }
}

impl DraftShot {
    fn inputs(&self) -> Inputs {
        Inputs {
            doc: self.d.clone(),
            head: self.head.clone(),
            base: None,
            sides: vec![Side::Draft { at: self.draft.clone(), position: None }],
            options: Default::default(),
            kind: self.kind.clone(),
        }
    }

    /// A content session, the shot's hand, and the shot of `merged`.
    fn land(&self, merged: &skep_client::merge::Merged) -> Result<Landed, Refusal> {
        let session =
            handshake(&self.board, Scope::Content, &self.device, PRINCIPAL, Site::Session)
                .expect("a content session");
        let merger =
            Merger { token: session.token(), account: session.account(), signer: &self.device };
        land(
            &self.board,
            merged,
            Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None },
        )
    }

    fn position(&self) -> u64 {
        self.board.health().unwrap().log_position()
    }
}

/// ONE ISPAN OF M THE DRAFT HOLDS AT TWO PLACES (the kept places, wire.md §The
/// publish shot and head-float): the draft typed `X` before "abc" and `Y`
/// after it, the head removed "abc", so M coalesces the two typed words into
/// one ispan — the premise — and the shot sends them as two ispans, each at its
/// own place. The shot lands, the member holding M and the draft re-windowed
/// at both places; a single place beside the coalesced ispan would have been
/// refused `kept_place_moved`, which the shot composed right cannot meet.
#[test]
fn an_ispan_the_draft_holds_at_two_places_lands_and_re_windows_the_draft_at_both() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = draft_shot(dir.path(), "abcdef", &[Staged::Own { from: 4, text: "def" }]);
    insert_text(&w.board, &w.bare_token, &w.draft.to_string(), 1, "X");
    insert_text(&w.board, &w.bare_token, &w.draft.to_string(), 5, "Y");
    let d = &w.d;
    assert_eq!(
        image(&w.board, &w.bare_token, &w.draft, 8),
        vec![
            (format!("{}.0.1.1", w.draft), 1),
            (format!("{d}.0.1.1"), 3),
            (format!("{}.0.1.2", w.draft), 1),
            (format!("{d}.0.1.4"), 3)
        ],
        "the premise: X abc Y def, the two typed words I-adjacent"
    );
    let merged = compose(&w.board, Some(&w.bare_token), &w.inputs()).expect("composed");
    assert_eq!(
        merged.composed.ispans[0].ispan,
        Ispan::new(w.draft.clone(), 1, 2),
        "the premise: M coalesced them"
    );
    let landed = w.land(&merged).expect("landed");
    let Landed::Member { address: member, .. } = landed else { panic!("{landed:?}") };
    assert_eq!(
        image(&w.board, &w.bare_token, &member, 5),
        vec![(format!("{d}.0.1.7"), 2), (format!("{d}.0.1.4"), 3)],
        "the member holds M, the two words re-minted"
    );
    assert_eq!(
        image(&w.board, &w.bare_token, &w.draft, 8),
        vec![
            (format!("{d}.0.1.7"), 1),
            (format!("{d}.0.1.1"), 3),
            (format!("{d}.0.1.8"), 1),
            (format!("{d}.0.1.4"), 3)
        ],
        "the draft re-windowed at both places, its words where they stood"
    );
}

/// Checks a draft whose words a shot left standing merges them by reference.
///
/// `S` is staged from the head, "!!!" typed, and a shot of its words names it
/// with no place — the state a shot that re-windowed nothing left, its words
/// `S` still shows as its own though a record names them published (skep
/// #939), with a word typed since. The merge composes them as `S`'s fresh
/// text; the shot sends the published ones by reference, the word typed since
/// re-minted, and the board re-windows `S`, nothing refused. Member and draft
/// hold the published words by identity, `verify` reads Equal, and the same
/// `land` writes nothing.
#[test]
fn a_draft_whose_words_a_shot_left_standing_merges_them_by_reference() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, _base, head) = rig.race(&session);
    let draft = rig.staged(&head, 16, "!!!");
    let raw = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&head, 15)), &[Staged::Own { from: 1, text: "the " }, Staged::Own { from: 12, text: "big " }, Staged::Own { from: 5, text: "cat sat" }, Staged::Draft { draft: &draft, from: 1, text: "!!!" }]);
    assert_eq!(raw.to_string(), format!("{d}.3"));
    assert_eq!(image(&rig.board, &token, &draft, 18).last().cloned(), Some((format!("{draft}.0.1.1"), 3)), "the premise: S still shows the published words as its own");
    insert_text(&rig.board, &rig.bare, &draft.to_string(), 19, "?");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let inputs = Inputs { doc: d.clone(), head: raw.clone(), base: None, sides: vec![Side::Draft { at: draft.clone(), position: None }], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    assert_eq!(m_of(&merged).last(), Some(&rd(&draft, 1, 4)), "the premise: M carries them as S's fresh text, the word typed since beside them");
    let published = image(&rig.board, &token, &raw, 18);
    let landing = || Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Answers::default(), journal: None };
    let landed = land(&rig.board, &merged, landing()).expect("landed");
    let Landed::Member { address: member, .. } = &landed else { panic!("{landed:?}") };
    assert_eq!(member.to_string(), format!("{d}.4"));
    assert_eq!(image(&rig.board, &token, member, 18), published, "the member holds the published words by reference");
    assert_eq!(image(&rig.board, &token, &draft, 18), published, "the draft healed: the published words by identity");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a record");
    assert_eq!(verify(&rig.board, Some(&token), &record), Ok(Verdict::Equal), "the member as sent");
    let at = rig.position();
    assert_eq!(land(&rig.board, &merged, landing()).expect("landed again"), landed, "the same landing");
    assert_eq!(rig.position(), at, "nothing written twice");
    session.close().expect("closed");
}

/// Checks words published into another edition land by address and are found.
///
/// `S`'s words are shot into another edition `E`, named `also` and given no
/// place, so `S` still holds them and its record's `to` lies in `E` (skep
/// #939). The merge sends them by address onto `E`'s words, the draft's place
/// beside them, and the commit re-windows `S`. The record keeps the answer,
/// so `verify` reads Equal, and `resume` from a new session — which holds no
/// memo and composes the list over the records it reads — finds the member:
/// the twins are the step's, at every call.
#[test]
fn words_published_into_another_edition_land_by_reference_and_are_found_from_a_new_session() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, _base, head) = rig.race(&session);
    let draft = rig.staged(&head, 16, "!!!");
    let e = published_document(&rig.board, &session, &rig.device);
    let renderer = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    insert_text(&rig.board, &rig.bare, &renderer.to_string(), 1, "abc");
    let (e_s, r_s, s_s) = (e.to_string(), renderer.to_string(), draft.to_string());
    let ispans = [frames::shot_ispan(&r_s, &format!("{renderer}.0.1.1"), 3), frames::shot_ispan(&s_s, &format!("{draft}.0.1.1"), 3)];
    let places = [frames::place(1), Value::Null];
    let also = [s_s.as_str()];
    let values: Vec<[u8; 1]> = b"abc!!!".iter().map(|b| [*b]).collect();
    let body = entry_body_publish(values.iter().map(|b| ShotSegmentPiece::Value(b)), None);
    let mut frame = frames::publication(&frames::PublishFrame { doc: Some(&e_s), draft: Some(&r_s), also: &also, ispans: &ispans, places: &places, ..frames::PublishFrame::default() });
    frame["attest"] = attest(&rig.board, &rig.device, &addr(ACCOUNT), &e, &body);
    let e1 = addr(acked_addr(&acked(session.op(&frame))).expect("the member"));
    assert_eq!(e1.to_string(), format!("{e}.1"));
    assert_eq!(image(&rig.board, &token, &draft, 18).last().cloned(), Some((format!("{draft}.0.1.1"), 3)), "the premise: S left as it stood");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Draft { at: draft.clone(), position: None }], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let landed = land(&rig.board, &merged, Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Answers::default(), journal: None }).expect("landed");
    let Landed::Member { address: member, .. } = &landed else { panic!("{landed:?}") };
    assert_eq!(member.to_string(), format!("{d}.3"));
    let on_e = (format!("{e}.0.1.4"), 3);
    assert_eq!(image(&rig.board, &token, member, 18).last(), Some(&on_e), "the member windows E's words");
    assert_eq!(image(&rig.board, &token, &draft, 18).last(), Some(&on_e), "the draft re-windowed onto them");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a record");
    assert_eq!(record.answers.len(), 1, "the words kept: {record:?}");
    assert_eq!(verify(&rig.board, Some(&token), &record), Ok(Verdict::Equal), "the member as sent");
    session.close().expect("closed");

    let fresh = rig.session();
    let found = resume(&rig.board, &merged, Landing::Shot { merger: merger(&rig, &fresh), draft: None, answers: Answers::default(), journal: None }).expect("resumed");
    let Some(Landed::Member { address, record: link, .. }) = found else { panic!("{found:?}") };
    assert_eq!(&address, member, "the member found over the records it read");
    assert_eq!(Some(link), record.link.clone(), "the standing record, nothing written again");
    fresh.close().expect("closed");
}

/// THE DRAFT CHANGED AFTER THE COMPOSITION: a word typed at the draft's start
/// moves every place the merge read; the board refuses the shot whole
/// `kept_place_moved`, nothing committed, faced as the board's verdict naming
/// the draft and the position composed at, never this library's fault. The
/// merge composed again, which reads the draft as it stands, lands.
#[test]
fn a_shot_over_a_draft_changed_since_its_composition_is_refused_whole_and_lands_composed_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = draft_shot(
        dir.path(),
        "the cat sat",
        &[
            Staged::Own { from: 1, text: "the " },
            Staged::Fresh { text: "big " },
            Staged::Own { from: 5, text: "cat sat" },
        ],
    );
    let draft = w.draft.to_string();
    insert_text(&w.board, &w.bare_token, &draft, 12, "!!!");
    let merged = compose(&w.board, Some(&w.bare_token), &w.inputs()).expect("composed");
    insert_text(&w.board, &w.bare_token, &draft, 1, ">");
    let (before, d, held) =
        (w.position(), w.d.clone(), image(&w.board, &w.bare_token, &w.draft, 15));
    let err = w.land(&merged).expect_err("refused");
    let Refusal::Halt(Halt::Refused(refused)) = &err else {
        panic!("the board's verdict: {err:?}")
    };
    assert_eq!(refused.code, "kept_place_moved", "{refused}");
    assert_eq!(
        refused.detail.as_deref(),
        Some(format!("{draft} changed after the merge was composed at position {} — nothing was published; run the merge again, which reads the draft as it stands", merged.as_of).as_str()),
        "{refused}"
    );
    assert_eq!(w.position(), before, "nothing committed");
    assert_eq!(image(&w.board, &w.bare_token, &w.draft, 15), held, "the draft as it stood");

    let merged = compose(&w.board, Some(&w.bare_token), &w.inputs()).expect("composed again");
    let landed = w.land(&merged).expect("landed");
    let Landed::Member { address: member, .. } = landed else { panic!("{landed:?}") };
    assert_eq!(member.to_string(), format!("{d}.3"));
    assert_eq!(
        image(&w.board, &w.bare_token, &w.draft, 15),
        vec![(format!("{d}.0.1.16"), 1), (format!("{d}.0.1.1"), 11), (format!("{d}.0.1.17"), 3)],
        "the draft re-windowed at the places it holds now"
    );
}

/// The draft landing on the real daemon is one write, refused whole once moved.
///
/// It is the landing lane's brief B (skep #762, #764): the staged draft `S`
/// off `D.1` with "!!!" typed, merged with the head `D.2` — every read at
/// one position, the record's draft side naming it. An edit to `S` after
/// the composition makes the landing refuse `arrangement_moved` whole,
/// nothing written and nothing wiped. Composed again, the landing is one
/// write: `S` holds M, its base is re-recorded on `D.2` at the fifteen
/// positions read, `doc_metadata`'s `merge` names the head, no side (the
/// draft was the side) and the write's position, the record names that
/// position and verifies Equal; landed again in a second session, the
/// write is refused naming that landing, which `resume` there answers.
/// Land and tell (R5): version 3 published, a second draft `T` staged off
/// `D.2` and merged with `D.2` named as the head lands and carries
/// `head_moved` = `D.3`, its base recorded on `D.2`. A fresh draft: `into`
/// none stages from the head and lands there, the base and the marker
/// recorded, the landing `staged`; composed again, the standing record
/// names the landing and nothing is staged, `staged` false. Undone, the
/// composition that landed it lands fresh again in the same session — a
/// draft, a write and a record of its own, replacing the undo's, `staged`
/// — and the later composition answers that landing found standing.
#[test]
fn a_draft_landing_is_one_write_refused_whole_where_the_draft_changed_and_tells_a_newer_head() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(&dir.path().join("board"), true);
    let board = board(sd.port());
    let store = skep_client::store::FileStore::open(dir.path().join("store"));
    let fp = keygen(&store, "notebook");
    claim(&board, &store, &dir.path().join("anchors"));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session)
        .expect("a content session");
    let token = session.token().clone();
    let bare_token = bare(&board, PRINCIPAL);
    let position = || board.health().unwrap().log_position();

    let d = published_document(&board, &session, &device);
    let base = shot(&board, &session, &device, &bare_token, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
    let head = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&base, 11)),
        &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }],
    );
    assert_eq!((base.to_string(), head.to_string()), (format!("{d}.1"), format!("{d}.2")));
    let staged = acked(board.op(Some(&bare_token), &frames::stage(&base.to_string(), None)));
    let draft = addr(acked_addr(&staged).expect("the staged draft's address"));
    insert_text(&board, &bare_token, &draft.to_string(), 12, "!!!");
    let kind = addr(&mint(&board, &bare_token, ACCOUNT, false));
    let merger = Merger { token: session.token(), account: session.account(), signer: &device };
    let into = |draft: &Address| Landing::Draft { merger, into: Some(draft.clone()), journal: None };

    // COMPOSE at one position: the head when it began.
    let before = position();
    let inputs = Inputs {
        doc: d.clone(),
        head: head.clone(),
        base: None,
        sides: vec![Side::Draft { at: draft.clone(), position: None }],
        options: Default::default(),
        kind: kind.clone(),
    };
    let arranged = sole(&read(&board, Some(&token), &frames::doc_metadata(&[draft.to_string()])))["arranged_at"].as_u64().expect("the draft's last arrangement");
    let merged = compose(&board, Some(&token), &inputs).expect("composed");
    assert_eq!(merged.as_of, before, "the one position the composition stands at: its fences', on a quiet board");
    assert_eq!(merged.record.sides[1], SideAt::Draft { at: draft.clone(), position: Some(before), arranged: SideState::At(arranged) }, "the draft's state as composed");
    assert_eq!(merged.head_extent, 15);
    // ANOTHER HAND's edit after the composition: the landing is refused
    // whole, nothing written, nothing wiped.
    insert_text(&board, &bare_token, &draft.to_string(), 1, "?");
    let edited = image(&board, &token, &draft, 15);
    assert_eq!(edited.len(), 3, "?the cat sat!!!: {edited:?}");
    let untouched = position();
    let err = land(&board, &merged, into(&draft)).expect_err("the draft changed after the merge was composed");
    let Refusal::Halt(Halt::Refused(refused)) = &err else { panic!("{err:?}") };
    assert_eq!(refused.code, "arrangement_moved", "{refused:?}");
    let detail = refused.detail.as_deref().expect("the person's words");
    assert!(detail.contains(&draft.to_string()) && detail.contains("nothing was merged"), "{detail}");
    assert_eq!(position(), untouched, "nothing written");
    assert_eq!(image(&board, &token, &draft, 15), edited, "nothing wiped");
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[draft.to_string()])));
    assert_eq!((meta["base"].as_str(), meta["merge"].is_null()), (Some(base.to_string().as_str()), true), "the base and no marker, as they stood: {meta}");

    // COMPOSED AGAIN and landed: one write.
    let merged = compose(&board, Some(&token), &inputs).expect("composed again");
    let m = merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect::<Vec<_>>();
    assert_eq!(m.len(), 5, "?the big cat sat!!!: {m:?}");
    let landed = land(&board, &merged, into(&draft)).expect("landed");
    let Landed::Draft { into: landed_in, position: at, record: link, head_moved, staged } = landed.clone() else { panic!("{landed:?}") };
    assert_eq!((landed_in, head_moved, staged), (draft.clone(), None, false), "a draft named, never staged");
    let extent: u64 = m.iter().map(|r| r.width).sum();
    assert_eq!(extent, 19, "?the big cat sat!!!");
    assert_eq!(image(&board, &token, &draft, extent), as_image(&m), "the draft holds M, whole");
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[draft.to_string()])));
    assert_eq!(
        (meta["base"].as_str(), meta["base_copied"].as_str()),
        (Some(head.to_string().as_str()), Some("15")),
        "the base re-recorded on the head at the extent read: {meta}"
    );
    assert_eq!(meta["merge"], json!({"at": at, "head": head.to_string(), "head_copied": "15", "sides": []}), "the marker, at the write's position: {meta}");
    let record = current(&board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!(record.landed, Some(RecordLanding::Draft { draft: draft.clone(), position: at }), "the write's position");
    assert_eq!(record.link.as_ref(), Some(&link));
    assert_eq!(verify(&board, Some(&token), &record), Ok(Verdict::Equal));
    // The same landing again in this session: the board answers the id
    // again, and nothing is written twice.
    let standing = position();
    assert_eq!(land(&board, &merged, into(&draft)).expect("landed again"), landed);
    assert_eq!(position(), standing, "nothing written twice");
    // And in another session (skep #852), whose memo holds no answer for the
    // id: the write, typed against the composition's position that the
    // landing moved the draft past, is refused, naming that landing, its
    // record and `resume` — which answers the landing, nothing written.
    let other = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session)
        .expect("a second content session");
    let other_merger = Merger { token: other.token(), account: other.account(), signer: &device };
    let into_other =
        || Landing::Draft { merger: other_merger, into: Some(draft.clone()), journal: None };
    let standing = position();
    let err = land(&board, &merged, into_other()).expect_err("its own landing moved the draft");
    let Refusal::Halt(Halt::Refused(refused)) = &err else { panic!("{err:?}") };
    assert_eq!(refused.code, "arrangement_moved", "{refused:?}");
    let detail = refused.detail.as_deref().expect("the person's words");
    assert!(
        detail.contains(&format!(
            "{draft} already holds this merge: it landed there at position {at}"
        )) && detail.contains(&link.to_string())
            && detail.contains("resume answers that landing"),
        "{detail}"
    );
    assert!(!detail.contains("nothing was merged"), "{detail}");
    assert_eq!(position(), standing, "nothing written");
    assert_eq!(resume(&board, &merged, into_other()).expect("resumed"), Some(landed.clone()));
    assert_eq!(position(), standing, "a resume writes nothing");
    other.close().expect("close the second session");

    // LAND AND TELL: version 3 published since; a draft off version 2 merged
    // with version 2 named lands and is told the newer head.
    let third = shot(
        &board,
        &session,
        &device,
        &bare_token,
        &d,
        Some((&head, 15)),
        &[Staged::Own { from: 1, text: "the " }, Staged::Own { from: 12, text: "big " }, Staged::Own { from: 5, text: "cat sat" }, Staged::Fresh { text: "?" }],
    );
    assert_eq!(third.to_string(), format!("{d}.3"));
    let t = addr(acked_addr(&acked(board.op(Some(&bare_token), &frames::stage(&head.to_string(), None)))).expect("the second draft"));
    insert_text(&board, &bare_token, &t.to_string(), 16, "...");
    let inputs_t = Inputs { sides: vec![Side::Draft { at: t.clone(), position: None }], ..inputs.clone() };
    let merged_t = compose(&board, Some(&token), &inputs_t).expect("composed on version 2");
    let landed_t = land(&board, &merged_t, into(&t)).expect("landed");
    let Landed::Draft { position: at_t, head_moved, .. } = landed_t else { panic!("{landed_t:?}") };
    assert_eq!(head_moved, Some(third.clone()), "the trunk's current head, told");
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[t.to_string()])));
    assert_eq!(meta["base"].as_str(), Some(head.to_string().as_str()), "recorded on the head used: {meta}");
    assert_eq!(meta["merge"]["head"].as_str(), Some(head.to_string().as_str()));
    assert_eq!(meta["merge"]["at"].as_u64(), Some(at_t));

    // A FRESH DRAFT: staged from the head, landed in; composed again, the
    // standing record names the landing and nothing is staged.
    let inputs_fresh = Inputs { head: third.clone(), sides: vec![Side::Draft { at: t.clone(), position: None }], ..inputs.clone() };
    let merged_fresh = compose(&board, Some(&token), &inputs_fresh).expect("composed on version 3");
    let fresh_landing = || Landing::Draft { merger, into: None, journal: None };
    let landed_fresh = land(&board, &merged_fresh, fresh_landing()).expect("landed in a fresh draft");
    let Landed::Draft { into: fresh, position: at_fresh, head_moved, staged, .. } = landed_fresh.clone() else { panic!("{landed_fresh:?}") };
    assert!(fresh != t && fresh != draft, "a fresh draft: {fresh}");
    assert_eq!((head_moved, staged), (None, true), "staged by this call");
    let m = merged_fresh.composed.ispans.iter().map(|p| p.ispan.clone()).collect::<Vec<_>>();
    let extent: u64 = m.iter().map(|r| r.width).sum();
    assert_eq!(image(&board, &token, &fresh, extent), as_image(&m), "the fresh draft holds M");
    let meta = sole(&read(&board, Some(&token), &frames::doc_metadata(&[fresh.to_string()])));
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["source"].as_str()), (Some(third.to_string().as_str()), Some("16"), Some(third.to_string().as_str())), "staged from the head, the base re-recorded on it: {meta}");
    assert_eq!(meta["merge"], json!({"at": at_fresh, "head": third.to_string(), "head_copied": "16", "sides": [t.to_string()]}), "{meta}");
    let standing = position();
    let again = compose(&board, Some(&token), &inputs_fresh).expect("composed again");
    assert!(matches!(again.prior.as_ref().and_then(|p| p.landed.as_ref()), Some(RecordLanding::Draft { draft, .. }) if *draft == fresh), "the standing record names the landing: {:?}", again.prior);
    assert_eq!(land(&board, &again, fresh_landing()).expect("the standing landing"), as_found(&landed_fresh));
    assert_eq!(position(), standing, "nothing staged, nothing written");

    // UNDONE, then the composition that landed it landed fresh again in
    // this session: the undo's record is the merger's newest for the key,
    // so nothing stands for `again`, and the stage's id names the undo's
    // record — a draft and a write of their own, never the board's memo of
    // the first landing — the record replacing the undo's; `again` then
    // answers that landing, nothing written.
    let undone = undo(&board, merger, &fresh, &kind, None, None).expect("the fresh landing undone");
    let replacing = undone.record.clone().expect("the landing's record stood, so one replaces it");
    assert_eq!(resume(&board, &again, fresh_landing()).expect("resumed"), None, "nothing stands for the key");
    let relanded = land(&board, &merged_fresh, fresh_landing()).expect("landed fresh again");
    let Landed::Draft { into: fresh_again, position: at_again, record: link_again, head_moved, staged } = relanded.clone() else { panic!("{relanded:?}") };
    assert!(fresh_again != fresh && at_again > undone.position && head_moved.is_none() && staged, "a draft and a write of its own: {relanded:?}");
    assert_eq!(image(&board, &token, &fresh_again, extent), as_image(&m), "the new draft holds M");
    let record = current(&board, Some(&token), &kind, &merged_fresh.key).expect("the lookup").expect("a current record");
    assert_eq!(
        (record.landed, record.replaces, record.link),
        (Some(RecordLanding::Draft { draft: fresh_again.clone(), position: at_again }), Some(replacing), Some(link_again))
    );
    let standing = position();
    assert_eq!(land(&board, &again, fresh_landing()).expect("the standing landing"), as_found(&relanded));
    assert_eq!(position(), standing, "nothing staged, nothing written");
    session.close().expect("close");
}

/// The take-backs' rig, the restore suite's too (`restore.rs`): a claimed
/// permissive board, the device key's signer and the claimant's bare token.
/// The daemon is dropped before its directory.
pub(crate) struct Rig {
    /// The daemon in-process, its `test-hooks` seam the restore suite's door
    /// to the checkpoint that raises the retention floor.
    pub(crate) sd: skepd::Skepd,
    _dir: tempfile::TempDir,
    pub(crate) board: Board,
    pub(crate) device: HybridSigner,
    pub(crate) bare: Token,
    /// The claim's two anchor files, under `a` and `b`.
    pub(crate) anchors: std::path::PathBuf,
}

impl Rig {
    pub(crate) fn new() -> Rig {
        let dir = tempfile::tempdir().expect("tempdir");
        let sd = spawn(&dir.path().join("board"), true);
        let board = board(sd.port());
        let store = skep_client::store::FileStore::open(dir.path().join("store"));
        let fp = keygen(&store, "notebook");
        let anchors = dir.path().join("anchors");
        claim(&board, &store, &anchors);
        let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
        let bare = bare(&board, PRINCIPAL);
        Rig { sd, _dir: dir, board, device, bare, anchors }
    }

    /// A content session under the device key.
    pub(crate) fn session(&self) -> Session<'_> {
        handshake(&self.board, Scope::Content, &self.device, PRINCIPAL, Site::Session).expect("a content session")
    }

    /// The board's committed head.
    pub(crate) fn position(&self) -> u64 {
        self.board.health().unwrap().log_position()
    }

    pub(crate) fn metadata(&self, token: &Token, doc: &Address) -> Value {
        sole(&read(&self.board, Some(token), &frames::doc_metadata(&[doc.to_string()])))
    }

    /// A fresh document with its base version `D.1` "the cat sat" and its
    /// head `D.2` "the big cat sat".
    pub(crate) fn race(&self, session: &Session<'_>) -> (Address, Address, Address) {
        let d = published_document(&self.board, session, &self.device);
        let base = shot(&self.board, session, &self.device, &self.bare, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
        let head = shot(
            &self.board,
            session,
            &self.device,
            &self.bare,
            &d,
            Some((&base, 11)),
            &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }],
        );
        assert_eq!((base.to_string(), head.to_string()), (format!("{d}.1"), format!("{d}.2")));
        (d, base, head)
    }

    /// A draft staged from `from` with `text` typed at ordinal `at`.
    pub(crate) fn staged(&self, from: &Address, at: u64, text: &str) -> Address {
        let staged = acked(self.board.op(Some(&self.bare), &frames::stage(&from.to_string(), None)));
        let draft = addr(acked_addr(&staged).expect("the staged draft's address"));
        insert_text(&self.board, &self.bare, &draft.to_string(), at, text);
        draft
    }

    /// Every row of the feed under `doc` on the supplement, oldest first.
    pub(crate) fn rows_under(&self, token: &Token, doc: &Address) -> Vec<Value> {
        let under = doc.to_string();
        let (mut since, mut rows) = (0u64, Vec::new());
        loop {
            let query = ChangesQuery { since, under: Some(&under), drafts: true, limit: None };
            match self.board.changes(Some(token), &query).expect("the feed") {
                ChangesAnswer::Page(page) => {
                    rows.extend(page.changes);
                    if !page.more {
                        return rows;
                    }
                    since = page.last;
                }
                other => panic!("the feed answered {other:?}"),
            }
        }
    }
}

/// The merger's facts off a session, with the rig's device key as its hand.
pub(crate) fn merger<'s>(rig: &'s Rig, session: &'s Session<'_>) -> Merger<'s> {
    Merger { token: session.token(), account: session.account(), signer: &rig.device }
}

/// M's ispans off a composition.
pub(crate) fn m_of(merged: &skep_client::merge::Merged) -> Vec<Ispan> {
    merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect()
}

/// A formatting type a mark takes: `3.23.2` strong.
const T_STRONG: &str = "1.1.0.1.0.1.0.3.23.2";

/// A mark in `home`'s own set over its V-positions `from ..`, `width` of
/// them, from the bare session: the stored end is the identity the
/// positions resolve to.
pub(crate) fn mark(rig: &Rig, home: &Address, from: u64, width: u64) -> String {
    let frame = json!({"op": "make_link", "home": home.to_string(), "from": [{"source": home.to_string(), "span": {"start": format!("1.{from}"), "width": format!("0.{width}")}}], "to": {"addrs": []}, "ty": {"addrs": [T_STRONG]}});
    acked_addr(&acked(rig.board.op(Some(&rig.bare), &frame))).expect("the mark").to_string()
}

/// The bytes at content ordinals `1 ..= width` of `doc`.
pub(crate) fn text_of(rig: &Rig, token: &Token, doc: &Address, width: u64) -> String {
    let v = read(&rig.board, Some(token), &frames::retrieve_v(&doc.to_string(), 1, width));
    v["items"].as_array().expect("items").iter().filter_map(|i| i["content"].as_str()).collect()
}

/// THE SHOT'S WINDOW PARTS, unnamed, against the daemon: the daughter windows
/// `O`, a draft of the merger's own, so the merged list carries the window;
/// the shot composes no answer of its own (skep #932), refusing with nothing
/// written, the refusal naming the words, their origin and the side showing
/// the placeholder; `--keep-private` publishes the placeholder by address,
/// a record of the answer written and `verify` reading the member as answered.
#[test]
fn a_window_onto_the_mergers_own_draft_is_refused_and_lands_keep_private() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let o = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    insert_text(&rig.board, &rig.bare, &o.to_string(), 1, "quote");
    let daughter = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }, Staged::Window { origin: &o, from: 1, width: 5 }]);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Member(daughter.clone())], options: Default::default(), kind: addr(&mint(&rig.board, &rig.bare, ACCOUNT, false)) };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    assert_eq!(*m_of(&merged).last().unwrap(), rd(&o, 1, 5), "M ends on the daughter's window");
    let before = rig.position();
    let err = land(&rig.board, &merged, Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Answers::default(), journal: None }).expect_err("owed");
    let Refusal::WindowPartsOwed { parts, misfits, given } = err else { panic!("the shot's own refusal: {err}") };
    assert_eq!((misfits, given), (vec![], vec![]));
    assert_eq!(parts.len(), 1, "{parts:?}");
    assert_eq!((parts[0].origin.clone(), parts[0].words.as_deref(), parts[0].owner.clone()), (o.clone(), Some("quote"), None));
    assert_eq!(parts[0].sides, vec![daughter.clone()], "the published side that windows it");
    assert_eq!(parts[0].after.as_deref(), Some("the big cat"), "where it stands in the merged text");
    assert_eq!(rig.position(), before, "nothing written");

    let landed = land(&rig.board, &merged, Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Answers { keep_private: vec![o.clone()], ..Answers::default() }, journal: None }).expect("landed");
    let Landed::Member { address: member, answers, .. } = &landed else { panic!("{landed:?}") };
    assert_eq!(member.to_string(), format!("{d}.3"));
    assert_eq!(answers.len(), 1, "{answers:?}");
    let member_ispans = image(&rig.board, &token, member, 16);
    assert!(member_ispans.iter().any(|(start, _)| start == &format!("{o}.0.1.1")), "the placeholder stands as a window: {member_ispans:?}");
    let record = current(&rig.board, Some(&token), &merged.inputs.kind, &merged.key).expect("the lookup").expect("a record");
    assert_eq!(record.answers.len(), 1, "the answer kept: {record:?}");
    assert_eq!(verify(&rig.board, Some(&token), &record), Ok(Verdict::Equal), "the member, as answered");
    session.close().expect("closed");
}

/// THE SHOT'S WINDOW PARTS, named, against the daemon: `O` is published after
/// the daughter windowed it, so its words are a named part; the shot refuses
/// naming the pair and the version that published them, and `--window`
/// publishes the counterpart by reference, a window onto the published words.
#[test]
fn a_window_a_record_names_is_refused_naming_its_pair_and_lands_on_its_counterpart() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let o = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    insert_text(&rig.board, &rig.bare, &o.to_string(), 1, "quote");
    let daughter = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }, Staged::Window { origin: &o, from: 1, width: 5 }]);
    let e = published_document(&rig.board, &session, &rig.device);
    let e1 = publish_with_place(&rig, &session, &e, &o, "quote");
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Member(daughter)], options: Default::default(), kind: addr(&mint(&rig.board, &rig.bare, ACCOUNT, false)) };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let before = rig.position();
    let err = land(&rig.board, &merged, Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Answers::default(), journal: None }).expect_err("owed");
    let Refusal::WindowPartsOwed { parts, .. } = err else { panic!("the shot's own refusal: {err}") };
    assert_eq!(parts.len(), 1, "{parts:?}");
    assert_eq!(parts[0].version, Some(e1.clone()), "the version that publishes the words");
    assert_eq!(parts[0].admits.len(), 2, "{parts:?}");
    assert_eq!(parts[0].counterpart.as_ref().and_then(|c| c.document()).as_deref(), Some(e.to_string().as_str()));
    assert_eq!(rig.position(), before, "nothing written");
    let landed = land(&rig.board, &merged, Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Answers { window: vec![e1], ..Answers::default() }, journal: None }).expect("landed");
    let Landed::Member { address: member, .. } = &landed else { panic!("{landed:?}") };
    let member_ispans = image(&rig.board, &token, member, 16);
    assert!(member_ispans.iter().any(|(start, _)| start.starts_with(&format!("{e}.0.1."))), "the published words by reference: {member_ispans:?}");
    let record = current(&rig.board, Some(&token), &merged.inputs.kind, &merged.key).expect("the lookup").expect("a record");
    assert_eq!(verify(&rig.board, Some(&token), &record), Ok(Verdict::Equal), "the member, as answered");
    session.close().expect("closed");
}

/// THE SHOT WITH A KEPT PLACE: `d`'s whole text, `text` at its first
/// positions, published as `e`'s own words with the place the ispan holds in
/// `d` beside it, so the commit re-windows `d` through the record it homes
/// there (wire.md §The publish shot and head-float, the kept places).
pub(crate) fn publish_with_place(rig: &Rig, session: &Session<'_>, e: &Address, d: &Address, text: &str) -> Address {
    publish_with_place_as(&rig.board, session, &rig.device, &addr(ACCOUNT), e, d, text)
}

/// [`publish_with_place`] under `signer`'s hand, attested as `account`'s:
/// another account's publication of a draft of its own.
pub(crate) fn publish_with_place_as(board: &Board, session: &Session<'_>, signer: &HybridSigner, account: &Address, e: &Address, d: &Address, text: &str) -> Address {
    let (e_s, d_s) = (e.to_string(), d.to_string());
    let ispans = [frames::shot_ispan(&d_s, &format!("{d}.0.1.1"), text.len() as u64)];
    let places = [frames::place(1)];
    let pieces: Vec<[u8; 1]> = text.bytes().map(|b| [b]).collect();
    let body = entry_body_publish(pieces.iter().map(|b| ShotSegmentPiece::Value(b)), None);
    let mut frame = frames::publication(&frames::PublishFrame { doc: Some(&e_s), draft: Some(&d_s), ispans: &ispans, places: &places, ..frames::PublishFrame::default() });
    frame["attest"] = attest(board, signer, account, e, &body);
    addr(acked_addr(&acked(session.op(&frame))).expect("the member"))
}

/// THE UNDO ON THE REAL DAEMON (skep #783): the staged draft `S` off `D.1`
/// with "!!!" typed, merged with `D.2` and landed in one write. The premise
/// of the pre-landing read: `/op-at` at the landing's `at − 1` answers
/// `not_a_position` naming the position before the landing as `nearest`.
/// `undo` reads there and sends one `set_arrangement`: `S` holds C again,
/// its base is `D.1` at eleven, the marker is gone, the undo's feed row
/// names the base restored and no merge, and the replacing record —
/// `landed` none, `replaces` the landing's link — is current for the key.
/// A second undo has nothing to undo, the merge already taken back, and
/// writes nothing. The composition kept across the undo and landed again in
/// the same session is refused `arrangement_moved` with nothing written —
/// its ids name the undo's record, so the board judges it, never answering
/// the landing taken back. The merge composed again is another key — the
/// landing and the undo each arranged the draft side, its state a term of
/// the key (skep #770) — and landed in the same session is a write of its
/// own, with a record of its own replacing none, the undo's record current
/// for the first key.
#[test]
fn a_landed_merge_is_undone_in_one_write_restoring_the_text_and_the_base_and_clearing_the_marker() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let draft = rig.staged(&base, 12, "!!!");
    let c = image(&rig.board, &token, &draft, 14);
    assert_eq!(c, vec![(format!("{d}.0.1.1"), 11), (format!("{draft}.0.1.1"), 3)], "C: the base's text and the draft's own");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Draft { at: draft.clone(), position: None }], options: Default::default(), kind: kind.clone() };
    let before = rig.position();
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let landed = land(&rig.board, &merged, Landing::Draft { merger, into: Some(draft.clone()), journal: None }).expect("landed");
    let Landed::Draft { position: at, record: link, .. } = landed else { panic!("{landed:?}") };
    let m = m_of(&merged);
    assert_eq!(image(&rig.board, &token, &draft, 18), as_image(&m), "the premise: the draft holds M");
    let meta = rig.metadata(&token, &draft);
    assert_eq!((meta["base"].as_str(), meta["merge"]["at"].as_u64()), (Some(head.to_string().as_str()), Some(at)), "the premise: the base on the head, the marker at the landing: {meta}");
    // THE PRE-LANDING READ's premise: `at − 1` lies inside the landing's
    // commit, and `nearest` is the position before it.
    let AtAnswer::NotAPosition { nearest } = rig.board.op_at(Some(&token), at - 1, &frames::doc_metadata(&[draft.to_string()])).expect("the read at a position") else {
        panic!("at − 1 answered a document or another refusal")
    };
    assert_eq!(nearest, Some(before), "nearest is the position before the landing");
    // THE UNDO: one write.
    let undone = undo(&rig.board, merger, &draft, &kind, None, None).expect("undone");
    assert_eq!(undone.draft, draft);
    assert_eq!(undone.restored, Some((base.clone(), 11)), "the base read before the landing, address and extent");
    assert!(undone.position > at, "{undone:?}");
    let replacing = undone.record.clone().expect("a record of the landing stood, so one replaces it");
    assert_ne!(replacing, link);
    assert_eq!(image(&rig.board, &token, &draft, 14), c, "C again");
    let meta = rig.metadata(&token, &draft);
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str()), (Some(base.to_string().as_str()), Some("11")), "the base restored: {meta}");
    assert!(meta["merge"].is_null(), "the marker cleared: {meta}");
    let rows = rig.rows_under(&token, &draft);
    let row = rows.iter().rev().find(|r| r["op"] == "set_arrangement").expect("the undo's row");
    assert_eq!((row["at"].as_u64(), row["base"].as_str(), row["merge"].is_null()), (Some(undone.position), Some(base.to_string().as_str()), true), "the undo's row: the base restored, no merge: {row}");
    // The replacing record, current for the key.
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((record.landed.clone(), record.replaces.clone(), record.link.clone()), (None, Some(link.clone()), Some(replacing.clone())));
    // A re-run: nothing to undo, nothing written.
    let standing = rig.position();
    assert_eq!(undo(&rig.board, merger, &draft, &kind, None, None), Err(Refusal::NothingToUndo { draft: draft.clone(), why: NoUndo::TakenBack }));
    assert_eq!(rig.position(), standing, "nothing written");
    // The composition kept and landed again in this session: its ids name
    // the undo's record, so the board judges the write — typed against the
    // position the merge was composed at, which the landing moved the draft
    // past — and refuses it `arrangement_moved`, nothing written, never
    // answering the landing the undo took back.
    let into = || Landing::Draft { merger, into: Some(draft.clone()), journal: None };
    let err = land(&rig.board, &merged, into()).expect_err("the landing was taken back");
    let Refusal::Halt(Halt::Refused(refused)) = &err else { panic!("{err:?}") };
    assert_eq!(refused.code, "arrangement_moved", "{refused:?}");
    assert_eq!(rig.position(), standing, "nothing written");
    assert_eq!(image(&rig.board, &token, &draft, 14), c, "C stands");
    let record = current(&rig.board, Some(&token), &kind, &merged.key)
        .expect("the lookup")
        .expect("a current record");
    assert_eq!(record.link, Some(replacing.clone()), "the undo's record current");
    // Composed again — the undo restored the base, so the composition is
    // the first landing's, but the landing and the undo arranged the draft
    // side, so its state is another, and the key — and landed again in this
    // session: a write of its own, the draft holding M with the marker at
    // the new position, and a record of its own replacing none, current for
    // its key, the undo's record current for the first. A re-run of it is
    // answered by the board's ids, nothing written twice.
    let again = compose(&rig.board, Some(&token), &inputs).expect("composed again");
    assert_eq!(again.key.stateless(), merged.key.stateless(), "the premise: the first landing's composition");
    assert_ne!(again.key, merged.key, "the premise: the draft side arranged since, its state another");
    let relanded = land(&rig.board, &again, into()).expect("landed again");
    let Landed::Draft { position: again_at, record: again_link, .. } = relanded.clone() else { panic!("{relanded:?}") };
    assert!(again_at > undone.position, "{relanded:?}");
    assert_eq!(image(&rig.board, &token, &draft, 18), as_image(&m), "the draft holds M again");
    let meta = rig.metadata(&token, &draft);
    assert_eq!(meta["merge"]["at"].as_u64(), Some(again_at), "the marker at the new landing: {meta}");
    assert!(again_link != link && again_link != replacing, "a record of its own: {again_link}");
    let record = current(&rig.board, Some(&token), &kind, &again.key).expect("the lookup").expect("a current record");
    assert_eq!((record.landed, record.replaces, record.link), (Some(RecordLanding::Draft { draft: draft.clone(), position: again_at }), None, Some(again_link)));
    let first = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!(first.link, Some(replacing), "the undo's record current for the first key");
    let standing = rig.position();
    assert_eq!(land(&rig.board, &again, into()), Ok(relanded), "the board answers the landing's ids again");
    assert_eq!(rig.position(), standing, "nothing written twice");
    session.close().expect("close");
}

/// THE WITHDRAWAL ON THE REAL DAEMON: a merge landed in the staged draft
/// `T` is taken out by one write — `T` still holds M, its base stays `D.2`
/// at fifteen, the marker is gone, the withdrawal's feed row names the base
/// re-sent and no merge — and the replacing record is current; a second
/// withdrawal finds no merge, an undo nothing to undo, and a `resume`
/// naming `T`, which holds M with no marker, no landing (skep #888), none
/// of them writing, the replacing record still current.
#[test]
fn a_landed_merge_is_withdrawn_keeping_the_words_and_clearing_the_marker() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let draft = rig.staged(&base, 12, "???");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Draft { at: draft.clone(), position: None }], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let landed = land(&rig.board, &merged, Landing::Draft { merger, into: Some(draft.clone()), journal: None }).expect("landed");
    let Landed::Draft { position: at, record: link, .. } = landed else { panic!("{landed:?}") };
    let m = m_of(&merged);
    let withdrawn = withdraw(&rig.board, merger, &draft, &kind, None).expect("withdrawn");
    assert_eq!(withdrawn.draft, draft);
    assert!(withdrawn.position > at, "{withdrawn:?}");
    let replacing = withdrawn.record.clone().expect("a record of the landing stood, so one replaces it");
    assert_ne!(replacing, link);
    assert_eq!(image(&rig.board, &token, &draft, 18), as_image(&m), "the words stay: M");
    let meta = rig.metadata(&token, &draft);
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str()), (Some(head.to_string().as_str()), Some("15")), "the base unchanged: {meta}");
    assert!(meta["merge"].is_null(), "the marker cleared: {meta}");
    let rows = rig.rows_under(&token, &draft);
    let row = rows.iter().rev().find(|r| r["op"] == "set_arrangement").expect("the withdrawal's row");
    assert_eq!((row["at"].as_u64(), row["base"].as_str(), row["merge"].is_null()), (Some(withdrawn.position), Some(head.to_string().as_str()), true), "{row}");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((record.landed.clone(), record.replaces.clone(), record.link.clone()), (None, Some(link), Some(replacing.clone())));
    let standing = rig.position();
    assert_eq!(withdraw(&rig.board, merger, &draft, &kind, None), Err(Refusal::NoMerge { draft: draft.clone() }));
    assert_eq!(undo(&rig.board, merger, &draft, &kind, None, None), Err(Refusal::NothingToUndo { draft: draft.clone(), why: NoUndo::TakenBack }));
    assert_eq!(rig.position(), standing, "nothing written");
    // A resume naming the draft: it holds M, and the withdrawal cleared the
    // marker that marks a landing, so there is none to resume.
    let into = Landing::Draft { merger, into: Some(draft.clone()), journal: None };
    assert_eq!(resume(&rig.board, &merged, into), Ok(None), "the landing withdrawn");
    assert_eq!(rig.position(), standing, "nothing written");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!(record.link, Some(replacing), "the withdrawal's record current");
    session.close().expect("close");
}

/// A withdrawal is taken back on the real daemon (skep #870).
///
/// A merge landed in the staged draft `T` and withdrawn is put back by the
/// withdrawal's undo — `doc_metadata` serves the marker with the same sides,
/// head and `at`, the base unmoved, `T` holding M — and the landing's record
/// is current again, its `landed` the landing's, `replaces` the
/// withdrawal's; a second run writes nothing; and the undo after it, with
/// no `own_ack` as the command's, is typed past the withdrawal's undo, the
/// draft's words there those at the landing (skep #964), and takes the
/// landing back: the draft's words and base as they stood before the merge
/// and no marker.
#[test]
fn a_withdrawal_is_taken_back_and_the_undo_after_it_takes_the_landing_back() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let draft = rig.staged(&base, 12, "???");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Draft { at: draft.clone(), position: None }], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let staged = rig.metadata(&token, &draft);
    let c = image(&rig.board, &token, &draft, 14);
    let landed = land(&rig.board, &merged, Landing::Draft { merger, into: Some(draft.clone()), journal: None }).expect("landed");
    let Landed::Draft { position: at, .. } = landed else { panic!("{landed:?}") };
    let marker = rig.metadata(&token, &draft)["merge"].clone();
    assert_eq!(marker["at"].as_u64(), Some(at), "the premise: the landing's marker");
    let withdrawn = withdraw(&rig.board, merger, &draft, &kind, None).expect("withdrawn");
    let unwithdrawn = unwithdraw(&rig.board, merger, &draft, &kind, withdrawn.position, None, None).expect("the withdrawal taken back");
    assert!(unwithdrawn.position > withdrawn.position, "{unwithdrawn:?}");
    let meta = rig.metadata(&token, &draft);
    assert_eq!(meta["merge"], marker, "the marker as the landing left it: {meta}");
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str()), (Some(head.to_string().as_str()), Some("15")), "the base unmoved: {meta}");
    assert_eq!(image(&rig.board, &token, &draft, 18), as_image(&m_of(&merged)), "the words: M");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!(record.landed, Some(RecordLanding::Draft { draft: draft.clone(), position: at }), "the landing's record again");
    assert_eq!((record.replaces.clone(), record.link.clone()), (withdrawn.record.clone(), unwithdrawn.record.clone()));
    let standing = rig.position();
    assert_eq!(
        unwithdraw(&rig.board, merger, &draft, &kind, withdrawn.position, None, None),
        Err(Refusal::NothingToUndo { draft: draft.clone(), why: NoUndo::Remarked }),
        "a second run finds the merge standing"
    );
    assert_eq!(rig.position(), standing, "nothing written");
    let undone = undo(&rig.board, merger, &draft, &kind, None, None).expect("the landing taken back");
    assert_eq!(undone.marker, None, "no marker before the landing: {undone:?}");
    assert_eq!(image(&rig.board, &token, &draft, 14), c, "the words before the merge");
    let meta = rig.metadata(&token, &draft);
    assert_eq!((&meta["base"], &meta["base_copied"]), (&staged["base"], &staged["base_copied"]), "the base before the merge: {meta}");
    assert!(meta["merge"].is_null(), "no marker: {meta}");
    session.close().expect("close");
}

/// The take-backs write a member's own words back as themselves.
///
/// On the real daemon (skep #1121): `e.1` holds "abc", the trunk's words,
/// and "z", a declared deposit naming the member and so minted under its
/// chain at the member's first ordinal, the trunk's "a"'s. `s` is staged
/// from `e.1`, and a merge is landed in it by hand, its words unchanged,
/// its base re-recorded on `e.1` and the marker stamped. The withdrawal,
/// the withdrawal's undo and the undo each set the draft's words in one
/// write: after each the image is the stage's ispans and the bytes are the
/// deposit's.
#[test]
fn the_take_backs_write_a_members_own_words_back_as_themselves() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let e = published_document(&rig.board, &session, &rig.device);
    let e1 = shot(&rig.board, &session, &rig.device, &rig.bare, &e, None, &[Staged::Fresh { text: "abc" }]);
    let (e_s, e1_s) = (e.to_string(), e1.to_string());
    let mut deposit = json!({"op": "insert", "doc": e1_s, "at": {"subspace": "1", "ordinal": "4"}, "values": ["z"], "deposit": T_ENROLL, "as_of": typed_at(&rig.board, &token, &e1_s)});
    // The entry frame of an insert names the trunk, whichever member the
    // frame names.
    deposit["attest"] = attest(&rig.board, &rig.device, &addr(ACCOUNT), &e, &entry_body_insert(Some(&addr(T_ENROLL)), b"z".chunks(1)));
    acked(session.op(&deposit));
    let theirs = vec![(format!("{e}.0.1.1"), 3), (format!("{e1}.0.1.1"), 1)];
    assert_eq!(image(&rig.board, &token, &e1, 4), theirs, "the premise: the deposit minted under the member's chain");
    let s = addr(acked_addr(&acked(rig.board.op(Some(&rig.bare), &frames::stage(&e1_s, None)))).expect("the staged draft"));
    let s_s = s.to_string();
    let staged = rig.metadata(&token, &s);
    // The landing by hand: the stage's ispans, each origin the document that
    // minted it, in one change over the four positions the stage holds.
    let ispans = [frames::shot_ispan(&e_s, &theirs[0].0, 3), frames::shot_ispan(&e1_s, &theirs[1].0, 1)];
    let landing = frames::set_arrangement(&s_s, &[frames::placed(1, 4, &ispans)], typed_at(&rig.board, &token, &s_s), Some((&e1_s, 4)), Some((&e1_s, 4)), Some((&[], None)), None);
    let at = acked_at(&acked(rig.board.op(Some(&rig.bare), &landing))).expect("the landing's position");
    let marker = rig.metadata(&token, &s)["merge"].clone();
    assert_eq!(marker["at"].as_u64(), Some(at), "the premise: the landing's marker: {marker}");
    let held = |after: &str| {
        assert_eq!(image(&rig.board, &token, &s, 4), theirs, "after {after}: the stage's ispans, the deposit under the member's chain");
        assert_eq!(text_of(&rig, &token, &s, 4), "abcz", "after {after}: the deposit's bytes, never the trunk's first");
    };
    held("the landing");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let withdrawn = withdraw(&rig.board, merger, &s, &kind, None).expect("withdrawn");
    held("the withdrawal");
    assert!(rig.metadata(&token, &s)["merge"].is_null(), "the marker cleared");
    unwithdraw(&rig.board, merger, &s, &kind, withdrawn.position, None, None).expect("the withdrawal taken back");
    held("the withdrawal's undo");
    assert_eq!(rig.metadata(&token, &s)["merge"], marker, "the marker as the landing left it");
    let undone = undo(&rig.board, merger, &s, &kind, None, None).expect("the landing taken back");
    assert_eq!(undone.restored, Some((e1.clone(), 4)), "the base read before the landing");
    held("the undo");
    let meta = rig.metadata(&token, &s);
    assert_eq!((&meta["base"], &meta["base_copied"]), (&staged["base"], &staged["base_copied"]), "the base before the landing: {meta}");
    assert!(meta["merge"].is_null(), "no marker: {meta}");
    session.close().expect("close");
}

/// One merge landed twice in a draft is taken back a landing at a time on
/// the real daemon (skep #964 with #790).
///
/// The race shape's daughter merged with `D.2` and landed in `T`, a draft
/// staged from `D.1`, then composed again and landed again with nothing
/// between — the same landing, its record the first's, the marker at the
/// second write, where a fresh landing finds it standing beside the first
/// landing's record, writing nothing (skep #980). The first undo, with no
/// `own_ack`, puts the first landing's marker back as the board stamped
/// it — the same sides, head and `at` — writing no record, the first
/// landing's current for the key; the second, with no `own_ack`, is typed
/// past the first, `T`'s words there those at the first landing, and puts
/// `T` back as staged, its record replacing the first; a third has nothing
/// to undo.
#[test]
fn one_merge_landed_twice_is_taken_back_a_landing_at_a_time() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let daughter = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
    let t = addr(acked_addr(&acked(rig.board.op(Some(&rig.bare), &frames::stage(&base.to_string(), None)))).expect("T"));
    let staged = (image(&rig.board, &token, &t, 11), rig.metadata(&token, &t));
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Member(daughter.clone())], options: Default::default(), kind: kind.clone() };
    let into = || Landing::Draft { merger, into: Some(t.clone()), journal: None };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let Landed::Draft { position: first_at, record: first, .. } = land(&rig.board, &merged, into()).expect("landed") else { panic!("a draft landing") };
    let marker = rig.metadata(&token, &t)["merge"].clone();
    let again = compose(&rig.board, Some(&token), &inputs).expect("composed again");
    let Landed::Draft { position: second_at, record, .. } = land(&rig.board, &again, into()).expect("landed again") else { panic!("a draft landing") };
    assert!(record == first && second_at > first_at, "the premise: the same landing, a write of its own");
    // A fresh landing finds it standing where T's marker names it.
    let standing = rig.position();
    assert_eq!(
        land(&rig.board, &again, Landing::Draft { merger, into: None, journal: None }).expect("found standing"),
        Landed::Draft { into: t.clone(), position: second_at, record: first.clone(), head_moved: None, staged: false },
        "the second write, the first landing's record"
    );
    assert_eq!(rig.position(), standing, "nothing written");
    // The first undo: the first landing's marker back, no record.
    let undone = undo(&rig.board, merger, &t, &kind, None, None).expect("the second landing taken back");
    assert_eq!((undone.record.clone(), undone.marker.as_ref().and_then(|m| m.at)), (None, Some(first_at)), "{undone:?}");
    assert_eq!(rig.metadata(&token, &t)["merge"], marker, "the first landing's marker, as the board stamped it");
    assert_eq!(image(&rig.board, &token, &t, 11), as_image(&m_of(&merged)), "T holds M");
    let found = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((found.link, found.landed), (Some(first.clone()), Some(RecordLanding::Draft { draft: t.clone(), position: first_at })), "the first landing's record current");
    // The second undo: typed past the first, T as staged.
    let back = undo(&rig.board, merger, &t, &kind, None, None).expect("the first landing taken back");
    assert!(back.position > undone.position && back.marker.is_none(), "{back:?}");
    let meta = rig.metadata(&token, &t);
    assert_eq!((image(&rig.board, &token, &t, 11), &meta["base"], &meta["base_copied"]), (staged.0, &staged.1["base"], &staged.1["base_copied"]), "T as staged: {meta}");
    assert!(meta["merge"].is_null(), "no marker: {meta}");
    let found = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((found.landed, found.replaces, found.link), (None, Some(first), back.record), "the first landing's record replaced");
    // A third: nothing to undo, nothing written.
    let standing = rig.position();
    assert_eq!(undo(&rig.board, merger, &t, &kind, None, None), Err(Refusal::NothingToUndo { draft: t.clone(), why: NoUndo::TakenBack }));
    assert_eq!(rig.position(), standing, "nothing written");
    session.close().expect("close");
}

/// A resume finds no landing in a draft staged from the one it landed in.
///
/// The stage copies the draft's words and its marker, the marker stamped at
/// the stage's own commit, the copy's mint (P2; skep #913). The race shape
/// with the daughter `D.1.1` removing " sat" is merged with `D.2` and landed
/// in `T`, a draft staged from `D.1` that no side names; `T′`, staged from
/// `T`, holds M and a marker naming the merge whose `at` is its own in its
/// `doc_metadata`. `resume` naming `T′` answers none with nothing written,
/// `T`'s record current, and `resume` naming `T` answers `T`'s landing.
#[test]
fn a_resume_finds_no_landing_in_a_draft_staged_from_the_one_it_landed_in() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let daughter = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
    assert_eq!(daughter.to_string(), format!("{d}.1.1"), "the premise: the base's daughter");
    let stage = |from: &Address| acked(rig.board.op(Some(&rig.bare), &frames::stage(&from.to_string(), None)));
    let t = addr(acked_addr(&stage(&base)).expect("T"));
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Member(daughter.clone())], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let into = |draft: &Address| Landing::Draft { merger, into: Some(draft.clone()), journal: None };
    let landed = land(&rig.board, &merged, into(&t)).expect("landed in T");
    let Landed::Draft { position: at, record: link, .. } = landed.clone() else { panic!("{landed:?}") };
    let ack = stage(&t);
    let copy = addr(acked_addr(&ack).expect("T′"));
    let staged_at = acked_at(&ack).expect("the stage's position");
    assert_eq!(image(&rig.board, &token, &copy, 11), as_image(&m_of(&merged)), "the premise: T′ holds M");
    let meta = rig.metadata(&token, &copy);
    assert_eq!(
        (meta["at"].as_u64(), meta["merge"]["at"].as_u64(), meta["merge"]["sides"].clone()),
        (Some(staged_at), Some(staged_at), json!([daughter.to_string()])),
        "the premise: the merge's marker, stamped at T′'s mint: {meta}"
    );
    let standing = rig.position();
    assert_eq!(resume(&rig.board, &merged, into(&copy)), Ok(None), "no landing in T′");
    assert_eq!(rig.position(), standing, "nothing written");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((record.link, record.landed), (Some(link), Some(RecordLanding::Draft { draft: t.clone(), position: at })), "T's record current");
    assert_eq!(resume(&rig.board, &merged, into(&t)), Ok(Some(landed)), "T's landing");
    assert_eq!(rig.position(), standing, "nothing written");
    session.close().expect("close");
}

/// An undo after an edit since the landing is refused, the edit kept.
///
/// "?" is typed at the start of the landed draft, then `undo`, typed against
/// the landing's position with `own_ack` none, is refused `arrangement_moved`
/// by the board, its words saying it can no longer land (P3); the edit is
/// kept, the marker stands and nothing is written.
#[test]
fn an_undo_after_an_edit_since_the_landing_is_refused_with_the_edit_kept() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let draft = rig.staged(&base, 12, "!!!");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Draft { at: draft.clone(), position: None }], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let landed = land(&rig.board, &merged, Landing::Draft { merger, into: Some(draft.clone()), journal: None }).expect("landed");
    let Landed::Draft { position: at, .. } = landed else { panic!("{landed:?}") };
    insert_text(&rig.board, &rig.bare, &draft.to_string(), 1, "?");
    let edited = image(&rig.board, &token, &draft, 19);
    assert_eq!(edited.len(), 5, "?the big cat sat!!!: {edited:?}");
    let standing = rig.position();
    let err = undo(&rig.board, merger, &draft, &kind, None, None).expect_err("the draft changed since the merge landed");
    let Refusal::Halt(Halt::Refused(refused)) = &err else { panic!("{err:?}") };
    assert_eq!(refused.code, "arrangement_moved", "{refused:?}");
    let detail = refused.detail.as_deref().expect("the person's words");
    assert!(detail.contains(&draft.to_string()) && detail.contains("changed since the merge landed") && detail.contains("nothing was changed"), "{detail}");
    assert!(detail.contains(&format!("position {at}")) && detail.contains("can no longer land"), "{detail}");
    assert_eq!(image(&rig.board, &token, &draft, 19), edited, "the edit kept");
    let meta = rig.metadata(&token, &draft);
    assert_eq!((meta["base"].as_str(), meta["merge"]["at"].as_u64()), (Some(head.to_string().as_str()), Some(at)), "the base and the marker as they stood: {meta}");
    assert_eq!(rig.position(), standing, "nothing written");
    session.close().expect("close");
}

/// An undo typed at the editor's own last ack lands past its own edits alone.
///
/// After the landing the editor types "?" at the start of the draft and
/// deletes it, each typed at its own last ack (P3; skep #811): the draft
/// holds M again, its arrangement moved past the landing, so the undo typed
/// at the landing is refused, its words saying it can no longer land.
/// Another hand's "#" then lands, and the undo typed at the editor's own last
/// ack is refused `arrangement_moved` naming both positions, the insert kept,
/// the marker standing, nothing written. Once the editor takes the "#" out in
/// turn, the undo typed at that ack lands: C again, the base `D.1` at eleven,
/// the marker gone, the undo's row naming the base and no merge, and the
/// replacing record current for the key.
#[test]
fn an_undo_typed_at_the_editors_own_last_ack_lands_once_its_later_edits_are_taken_back_and_refuses_another_hands() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let draft = rig.staged(&base, 12, "!!!");
    let s = draft.to_string();
    let c = image(&rig.board, &token, &draft, 14);
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Draft { at: draft.clone(), position: None }], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let landed = land(&rig.board, &merged, Landing::Draft { merger, into: Some(draft.clone()), journal: None }).expect("landed");
    let Landed::Draft { position: at, record: link, .. } = landed else { panic!("{landed:?}") };
    let m = as_image(&m_of(&merged));
    // The editor's own edit and its taking back, each typed at its last ack.
    let typed = insert_text(&rig.board, &token, &s, 1, "?");
    let r = acked_at(&acked(rig.board.op(Some(&token), &frames::delete(&s, 1, 1, typed, None)))).expect("the delete's position");
    assert_eq!(image(&rig.board, &token, &draft, 18), m, "the premise: M again");
    let Err(Refusal::Halt(Halt::Refused(moved))) = undo(&rig.board, merger, &draft, &kind, None, None) else { panic!("the landing's typing lands past the editor's own edits") };
    assert_eq!(moved.code, "arrangement_moved", "the premise: typed at the landing, refused: {moved:?}");
    let words = moved.detail.as_deref().expect("the person's words");
    assert!(words.contains("can no longer land") && !words.contains("undo the later changes first"), "taking the edit back left it refused: {words}");
    // Another hand's insert past the editor's last ack: refused.
    let theirs = insert_text(&rig.board, &rig.bare, &s, 1, "#");
    let edited = image(&rig.board, &token, &draft, 19);
    let standing = rig.position();
    let err = undo(&rig.board, merger, &draft, &kind, Some(r), None).expect_err("another hand's change since the editor's last ack");
    let Refusal::Halt(Halt::Refused(refused)) = &err else { panic!("{err:?}") };
    assert_eq!((refused.code.as_str(), refused.body["site"]["as_of"].as_u64(), refused.body["site"]["current"].as_u64()), ("arrangement_moved", Some(r), Some(theirs)), "{refused:?}");
    let detail = refused.detail.as_deref().expect("the person's words");
    assert!(detail.contains("since your last write") && detail.contains(&format!("position {r}")) && detail.contains(&format!("the merge landed at position {at}")), "{detail}");
    assert_eq!(image(&rig.board, &token, &draft, 19), edited, "the other hand's insert kept");
    assert_eq!(rig.metadata(&token, &draft)["merge"]["at"].as_u64(), Some(at), "the marker stands");
    assert_eq!(rig.position(), standing, "nothing written");
    // The editor takes the "#" out: its own last ack, and the undo lands.
    let r2 = acked_at(&acked(rig.board.op(Some(&token), &frames::delete(&s, 1, 1, theirs, None)))).expect("the delete's position");
    let undone = undo(&rig.board, merger, &draft, &kind, Some(r2), None).expect("undone at the editor's own last ack");
    assert_eq!(undone.restored, Some((base.clone(), 11)), "the base read before the landing");
    assert_eq!(image(&rig.board, &token, &draft, 14), c, "C again");
    let meta = rig.metadata(&token, &draft);
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["merge"].is_null()), (Some(base.to_string().as_str()), Some("11"), true), "the base restored, the marker gone: {meta}");
    let rows = rig.rows_under(&token, &draft);
    let row = rows.iter().rev().find(|row| row["op"] == "set_arrangement").expect("the undo's row");
    assert_eq!((row["at"].as_u64(), row["base"].as_str(), row["merge"].is_null()), (Some(undone.position), Some(base.to_string().as_str()), true), "{row}");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((record.landed, record.replaces, record.link), (None, Some(link), undone.record.clone()), "the replacing record, current");
    session.close().expect("close");
}

/// WORDS PUBLISHED SINCE THE LANDING (B3-S11; skep #811): `S` staged off
/// `D.1` with "!!!" typed and the words of `X`, a draft of the claimant's,
/// copied in after them by identity — C — merged with `D.2` and landed; then
/// `X` is published into `E` with its kept place, so the board re-windows
/// `X` and homes a correspondence record in it naming `E`'s identity, and a
/// mark is made on the published words. The undo reads C before the landing
/// and the records at the head: `S` holds `E`'s identity where `X`'s words
/// stood and the base's and its own words as they were, the bytes C's text,
/// the base `D.1` at eleven, the marker gone, and the mark on the published
/// words found at the restored place.
#[test]
fn an_undo_brings_back_words_published_since_the_landing_as_the_published_words_they_became() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let draft = rig.staged(&base, 12, "!!!");
    let s = draft.to_string();
    let x = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    insert_text(&rig.board, &rig.bare, &x.to_string(), 1, "hello");
    let copy = json!({"op": "copy", "doc": s, "at": {"subspace": "1", "ordinal": "15"}, "specs": [{"source": x.to_string(), "span": {"start": "1.1", "width": "0.5"}}], "as_of": crate::common::typed_at(&rig.board, &rig.bare, &s)});
    acked(rig.board.op(Some(&rig.bare), &copy));
    assert_eq!(image(&rig.board, &token, &draft, 19), vec![(format!("{d}.0.1.1"), 11), (format!("{draft}.0.1.1"), 3), (format!("{x}.0.1.1"), 5)], "the premise: C holds X's words by identity");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Draft { at: draft.clone(), position: None }], options: Default::default(), kind };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    land(&rig.board, &merged, Landing::Draft { merger, into: Some(draft.clone()), journal: None }).expect("landed");
    // X's words published since the landing.
    let e = published_document(&rig.board, &session, &rig.device);
    publish_with_place(&rig, &session, &e, &x, "hello");
    assert_eq!(image(&rig.board, &token, &x, 5), vec![(format!("{e}.0.1.1"), 5)], "the premise: X re-windowed at its kept place");
    let link = mark(&rig, &x, 1, 5);
    let undone = undo(&rig.board, merger, &draft, &inputs.kind, None, None).expect("undone");
    assert_eq!(undone.restored, Some((base.clone(), 11)));
    assert_eq!(image(&rig.board, &token, &draft, 19), vec![(format!("{d}.0.1.1"), 11), (format!("{draft}.0.1.1"), 3), (format!("{e}.0.1.1"), 5)], "the published words' identity where X's stood, the rest as read");
    assert_eq!(text_of(&rig, &token, &draft, 19), "the cat sat!!!hello", "C's text");
    let meta = rig.metadata(&token, &draft);
    assert_eq!((meta["base"].as_str(), meta["base_copied"].as_str(), meta["merge"].is_null()), (Some(base.to_string().as_str()), Some("11"), true), "the base restored, the marker gone: {meta}");
    let found = read(&rig.board, Some(&token), &frames::find_links_v(&s, &[(15, 5)]));
    assert!(found["addrs"].as_array().is_some_and(|a| a.contains(&json!(link))), "the mark on the published words is found at the restored place: {found}");
    session.close().expect("close");
}

/// A landing into a free-standing draft is admitted and undone by its row.
///
/// The draft (skep #775's note; N4; skep #784) is a plain mint holding
/// "hello", merged into — the head `D.2` against the daughter `D.1.1` — and
/// admitted: the draft holds M, `doc_metadata`'s `base` and `merge` are
/// null, and the landing is one commit of one record, `at − 1` the position
/// before it, where the draft stands as it stood.
/// Its feed row carries the request's merge beside a null base — the one
/// place the board keeps the landing's position — so the undo finds the
/// landing by it: one write typed against the row's `at`, C read before the
/// landing sent back with no base, no head and no merge. The draft reads C
/// again, nothing is recorded, the undo's row names neither term, and the
/// replacing record is current for the key. A re-run, in the same session
/// and in a fresh one, finds the undo's own row past the landing's, the
/// draft there as C: the merge already taken back, nothing written
/// (skep #889). Composed again in that fresh session and landed, the merge
/// writes a record of its own, replacing the undo's.
#[test]
fn a_landing_into_a_free_standing_draft_is_admitted_with_nothing_recorded_and_undone_by_its_row() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let daughter = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
    assert_eq!(daughter.to_string(), format!("{d}.1.1"), "a base the trunk has moved past yields the base's own DAUGHTER");
    let plain = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    insert_text(&rig.board, &rig.bare, &plain.to_string(), 1, "hello");
    let c = image(&rig.board, &token, &plain, 5);
    let meta = rig.metadata(&token, &plain);
    assert!(meta["base"].is_null() && meta["source"].is_null() && meta["merge"].is_null(), "the premise: free-standing, no base and no source: {meta}");
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let merger = merger(&rig, &session);
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Member(daughter.clone())], options: Default::default(), kind: kind.clone() };
    let before = rig.position();
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let m = m_of(&merged);
    assert_eq!(m, vec![rd(&d, 1, 4), rd(&d, 12, 4), rd(&d, 5, 3)], "the big cat");
    let landed = land(&rig.board, &merged, Landing::Draft { merger, into: Some(plain.clone()), journal: None }).expect("admitted");
    let Landed::Draft { into, position: at, head_moved, record: link, .. } = landed else { panic!("{landed:?}") };
    assert_eq!((into, head_moved), (plain.clone(), None));
    assert_eq!(image(&rig.board, &token, &plain, 11), as_image(&m), "the draft holds M");
    let meta = rig.metadata(&token, &plain);
    assert!(meta["base"].is_null() && meta["merge"].is_null(), "nothing recorded: {meta}");
    assert_eq!(at - 1, before, "one commit of one record: the number below it is the position before");
    let AtAnswer::Document(then) = rig.board.op_at(Some(&token), at - 1, &frames::image(&plain.to_string(), 1, 5)).expect("the read at a position") else {
        panic!("at − 1 answered no document")
    };
    assert_eq!(then["ispans"].as_array().map(Vec::len), Some(c.len()), "the draft as it stood before the landing: {then}");
    // The landing's row: the request's merge beside no base.
    let rows = rig.rows_under(&token, &plain);
    let row = rows.iter().rev().find(|r| r["op"] == "set_arrangement").expect("the landing's row");
    assert_eq!(row["at"].as_u64(), Some(at));
    assert!(row["base"].is_null(), "no base named: {row}");
    assert_eq!(row["merge"], json!({"head": head.to_string(), "sides": [daughter.to_string()]}), "the request's merge beside no base: {row}");
    // THE UNDO, by the row: one write.
    let undone = undo(&rig.board, merger, &plain, &kind, None, None).expect("undone");
    assert_eq!(undone.draft, plain);
    assert_eq!(undone.restored, None, "no base to restore");
    assert!(undone.position > at, "{undone:?}");
    let replacing = undone.record.clone().expect("a record of the landing stood, so one replaces it");
    assert_ne!(replacing, link);
    assert_eq!(image(&rig.board, &token, &plain, 5), c, "C again");
    let meta = rig.metadata(&token, &plain);
    assert!(meta["base"].is_null() && meta["merge"].is_null(), "nothing recorded: {meta}");
    let rows = rig.rows_under(&token, &plain);
    let row = rows.iter().rev().find(|r| r["op"] == "set_arrangement").expect("the undo's row");
    assert_eq!((row["at"].as_u64(), row["base"].is_null(), row["merge"].is_null()), (Some(undone.position), true, true), "the undo's row names neither term: {row}");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((record.landed.clone(), record.replaces.clone(), record.link.clone()), (None, Some(link.clone()), Some(replacing.clone())));
    // A re-run in this session: the merge already taken back, nothing
    // written.
    let standing = rig.position();
    let taken_back = Err(Refusal::NothingToUndo { draft: plain.clone(), why: NoUndo::TakenBack });
    assert_eq!(undo(&rig.board, merger, &plain, &kind, None, None), taken_back, "the undo's own row, the draft there as C");
    assert_eq!(rig.position(), standing, "nothing written");
    session.close().expect("close");
    // In a fresh session, which holds no memo of the undo's write: the same.
    let fresh = rig.session();
    let again = Merger { token: fresh.token(), account: fresh.account(), signer: &rig.device };
    assert_eq!(undo(&rig.board, again, &plain, &kind, None, None), taken_back, "the undo's own row, in a fresh session");
    assert_eq!(rig.position(), standing, "nothing written");
    assert_eq!(image(&rig.board, fresh.token(), &plain, 5), c, "C stands");
    // Composed again in the fresh session and landed in the draft: a landing
    // of its own, whose record replaces the undo's.
    let composed = compose(&rig.board, Some(fresh.token()), &inputs).expect("composed again");
    assert_eq!(composed.prior.as_ref().and_then(|p| p.link.clone()), Some(replacing.clone()), "the premise: the undo's record is the prior");
    let relanded = land(&rig.board, &composed, Landing::Draft { merger: again, into: Some(plain.clone()), journal: None }).expect("landed again");
    let Landed::Draft { position: again_at, record: again_link, .. } = relanded else { panic!("{relanded:?}") };
    assert!(again_link != link && again_link != replacing, "a record of its own: {again_link}");
    assert_eq!(image(&rig.board, fresh.token(), &plain, 11), as_image(&m), "the draft holds M again");
    let record = current(&rig.board, Some(fresh.token()), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!(
        (record.landed, record.replaces, record.link),
        (Some(RecordLanding::Draft { draft: plain.clone(), position: again_at }), Some(replacing), Some(again_link))
    );
    fresh.close().expect("close");
}

/// A FORK WHOSE SOURCE IS NOT THE HEAD (skep #775's note; N4, P5). The
/// board refuses its owner a private `version` of a published member
/// (`private_version_of_published`), so the fork is another account's: the
/// forker, keyed at a sub-account delegated under the claimant's, takes a
/// private `version` of `D.1` and removes " sat"; then `D.2` is published.
/// The forker, as the merger that owns the fork, composes on `D.2` with the
/// fork as its side, and the landing into the fork is refused
/// `fork_base_moved` — the fork, its source `D.1` and the head named — the
/// fork's position and words as they were, nothing committed, no record.
#[test]
fn a_landing_into_a_fork_whose_source_is_not_the_head_is_refused_with_nothing_committed() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let d = published_document(&rig.board, &session, &rig.device);
    let base = shot(&rig.board, &session, &rig.device, &rig.bare, &d, None, &[Staged::Fresh { text: "the cat sat" }]);
    // The owner's own private version of a published member is refused.
    let Answer::Document(refused) = rig.board.op(Some(&rig.bare), &json!({"op": "version", "d_src": base.to_string(), "published": false})).expect("the exchange") else { panic!("closed") };
    assert_eq!(refused["code"].as_str(), Some("private_version_of_published"), "the premise: {refused}");
    // The forker, keyed at a sub-account, and its private fork of D.1.
    let forker_key = signer_from_seed(&[7; 32]);
    assert_eq!(keyed_sub_account(&rig.board, &rig.anchors, &rig.device, 2, FORKER, &forker_key, "forker"), FORKER_ACCOUNT);
    let forker_bare = bare(&rig.board, FORKER);
    assert_eq!(mint(&rig.board, &forker_bare, FORKER_ACCOUNT, false), format!("{FORKER_ACCOUNT}.0.1"), "the forker's home first");
    let forked = acked(rig.board.op(Some(&forker_bare), &json!({"op": "version", "d_src": base.to_string(), "published": false})));
    let fork = addr(acked_addr(&forked).expect("the fork"));
    let forked_at = acked_at(&forked).expect("the fork's position");
    acked(rig.board.op(Some(&forker_bare), &frames::delete(&fork.to_string(), 8, 4, forked_at, None)));
    let meta = rig.metadata(&token, &fork);
    assert_eq!((meta["source"].as_str(), meta["base"].is_null(), meta["published"].as_bool()), (Some(base.to_string().as_str()), true, Some(false)), "the premise: a fork of D.1, no base: {meta}");
    // The head, published after the fork.
    let head = shot(
        &rig.board,
        &session,
        &rig.device,
        &rig.bare,
        &d,
        Some((&base, 11)),
        &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }],
    );
    assert_eq!(head.to_string(), format!("{d}.2"));
    session.close().expect("close");
    // The forker composes on D.2 with its fork as the side, and lands into
    // the fork it owns.
    let kind = addr(&mint(&rig.board, &forker_bare, FORKER_ACCOUNT, false));
    let forker = handshake(&rig.board, Scope::Content, &forker_key, FORKER, Site::Session).expect("the forker's content session");
    let merger = Merger { token: forker.token(), account: forker.account(), signer: &forker_key };
    assert_eq!(forker.account(), FORKER_ACCOUNT, "the merger is the fork's owner");
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Fork(fork.clone())], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(forker.token()), &inputs).expect("composed");
    assert_eq!(m_of(&merged), vec![rd(&d, 1, 4), rd(&d, 12, 4), rd(&d, 5, 3)], "the big cat");
    assert_eq!(merged.key.base, base, "the fork's served source is the base");
    let words = image(&rig.board, forker.token(), &fork, 7);
    let standing = rig.position();
    assert_eq!(
        land(&rig.board, &merged, Landing::Draft { merger, into: Some(fork.clone()), journal: None }),
        Err(Refusal::ForkBaseMoved { fork: fork.clone(), source: base.clone(), head: head.clone() })
    );
    assert_eq!(rig.position(), standing, "nothing committed");
    assert_eq!(image(&rig.board, forker.token(), &fork, 7), words, "the fork's words as they were");
    let meta = rig.metadata(forker.token(), &fork);
    assert!(meta["base"].is_null() && meta["merge"].is_null(), "nothing recorded: {meta}");
    assert_eq!(read(&rig.board, Some(forker.token()), &frames::find_links_ftt(&kind.to_string(), &fork.to_string()))["addrs"], json!([]), "no record");
    forker.close().expect("close");
}

/// A MERGE OF MANY DAUGHTERS ON THE REAL DAEMON (skep #792): the head and
/// twenty daughters off the base version, each removing " sat", spell a
/// record key whose text alone passes the 256-byte id cap the daemon holds
/// at parse, yet the merge lands as the trunk's next member under ids the
/// daemon admits — its record current for the key with every side, its
/// testimony verifying Equal — and a second landing in the session is
/// answered by the board's ids, nothing written twice.
#[test]
fn a_merge_of_many_daughters_lands_on_the_trunk_with_its_record() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let daughters: Vec<Address> = (1..=20)
        .map(|k| {
            let daughter = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
            assert_eq!(daughter.to_string(), format!("{d}.1.{k}"), "a base the trunk has moved past yields its own daughter");
            daughter
        })
        .collect();
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let inputs = Inputs {
        doc: d.clone(),
        head: head.clone(),
        base: None,
        sides: daughters.iter().cloned().map(Side::Member).collect(),
        options: Default::default(),
        kind: kind.clone(),
    };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    assert!(merged.key.text().len() > 256, "the premise: the key's text alone passes the cap, {} bytes", merged.key.text().len());
    assert_eq!(m_of(&merged), vec![rd(&d, 1, 4), rd(&d, 12, 4), rd(&d, 5, 3)], "the big cat");
    let merger = merger(&rig, &session);
    let shot_landing = || Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None };
    let landed = land(&rig.board, &merged, shot_landing()).expect("landed");
    let Landed::Member { address: member, position, claims, record: link, .. } = landed.clone() else { panic!("{landed:?}") };
    assert_eq!(member.to_string(), format!("{d}.3"), "the merge is the trunk's next member");
    assert_eq!(image(&rig.board, &token, &member, 11), as_image(&m_of(&merged)), "the member holds M");
    assert_eq!(claims.len(), 20, "one claim per daughter: {claims:?}");
    for daughter in &daughters {
        let at_daughter = read(&rig.board, Some(&token), &frames::in_claims(&daughter.to_string()));
        assert_eq!(at_daughter["claims"][0]["new"].as_str(), Some(member.to_string().as_str()), "{daughter}: {at_daughter}");
        assert_eq!(at_daughter["claims"].as_array().map(Vec::len), Some(1), "{daughter}: one claim");
    }
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((record.landed.clone(), record.link.clone(), record.claims.clone()), (Some(RecordLanding::Member { member: member.clone(), position }), Some(link), claims));
    assert_eq!(record.sides.len(), 21, "the head and every daughter");
    assert_eq!(verify(&rig.board, Some(&token), &record).expect("verified"), Verdict::Equal);
    let standing = rig.position();
    assert_eq!(land(&rig.board, &merged, shot_landing()), Ok(landed), "the board answers the landing's ids again");
    assert_eq!(rig.position(), standing, "nothing written twice");
    session.close().expect("close");
}

/// THE RECORD AFTER THE PERSON's OWN PUBLICATION on the real daemon (the
/// merge bridge lane): the merge composed, M landed by hand in a draft
/// staged from the head and edited — "!" typed after it, so the member will
/// differ from M — and published through THE PUBLICATION LIBRARY's own
/// composition, `Inputs` naming the daughter in `supersede`, the request's
/// one group signed as the daemon's verifier composes it; the
/// acknowledgment carries the daughter that rode, the claim stands in the
/// trunk and `in_claims` at the daughter answers the member. Then
/// `record_published` writes the record with NO `publish` sent — its claims
/// the shot's, `current` answering it — and a second call writes nothing;
/// the shot landing's read-first finds no member holding M (`resume`
/// answers none). And THE RACE the daemon refuses: a second daughter merged
/// on the OLD head, now behind, and landed as the shot is refused whole
/// `supersede_refused` / `head_moved` naming the trunk's head, typed, with
/// nothing committed and no claim at that daughter.
#[test]
fn the_record_call_after_a_publication_through_the_publication_library_writes_it_once() {
    let rig = Rig::new();
    let session = rig.session();
    let token = session.token().clone();
    let (d, base, head) = rig.race(&session);
    let daughter = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
    let daughter2 = shot(&rig.board, &session, &rig.device, &rig.bare, &d, Some((&base, 11)), &[Staged::Own { from: 1, text: "the cat" }]);
    assert_eq!((daughter.to_string(), daughter2.to_string()), (format!("{d}.1.1"), format!("{d}.1.2")));
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    let inputs = Inputs { doc: d.clone(), head: head.clone(), base: None, sides: vec![Side::Member(daughter.clone())], options: Default::default(), kind: kind.clone() };
    let merged = compose(&rig.board, Some(&token), &inputs).expect("composed");
    let m = m_of(&merged);
    assert_eq!(m, vec![rd(&d, 1, 4), rd(&d, 12, 4), rd(&d, 5, 3)], "the big cat");
    // The draft the merge is landed in, by hand: staged from the head, " sat"
    // deleted, "!" typed — the person's edit past M.
    let staged = acked(rig.board.op(Some(&rig.bare), &frames::stage(&head.to_string(), None)));
    let draft = addr(acked_addr(&staged).expect("the staged draft"));
    let at = acked_at(&staged).expect("the stage's position");
    acked(rig.board.op(Some(&rig.bare), &frames::delete(&draft.to_string(), 12, 4, at, None)));
    insert_text(&rig.board, &rig.bare, &draft.to_string(), 12, "!");
    let image_now = image(&rig.board, &token, &draft, 12);
    assert_eq!(image_now[..3], as_image(&m)[..], "the draft holds M then the edit: {image_now:?}");
    let selection: Vec<publication::Ispan> = image_now.iter().map(|(start, width)| publication::Ispan::new(addr(&document_of(start).expect("a document")), start.rsplit('.').next().unwrap().parse().unwrap(), *width)).collect();
    // THE PUBLICATION through the library, the daughter in `supersede`.
    let p = publication::Publisher { board: &rig.board, token: &token, account: session.account(), signer: &rig.device };
    let pub_inputs = publication::Inputs {
        doc: Some(d.clone()),
        mint: None,
        claim: false,
        base: Some((head.clone(), 15)),
        draft: draft.clone(),
        also: vec![],
        selection,
        notes: vec![],
        readable_drafts: vec![draft.clone()],
        published: vec![d.clone()],
        supersede: vec![daughter.clone()],
        merge_landing: false,
    };
    let e = publication::enumerate(&p, &pub_inputs).expect("enumerated");
    let panel = publication::panel(&p, &pub_inputs, &e).expect("the panel");
    let publication::Built::Request(mut request) = publication::build(&p, &pub_inputs, &e, &panel, &publication::Confirmed::default()).expect("built") else { panic!("inert") };
    assert_eq!(request.supersede, vec![daughter.clone()], "no claim names the daughter yet");
    let publication::Sent::Acknowledged(ack) = publication::send(&p, &pub_inputs, &mut request).expect("sent") else { panic!("refused") };
    assert_eq!((ack.member.to_string(), ack.supersede.clone()), (format!("{d}.3"), vec![daughter.clone()]));
    let at_daughter = read(&rig.board, Some(&token), &frames::in_claims(&daughter.to_string()));
    assert_eq!(at_daughter["claims"].as_array().map(Vec::len), Some(1), "{at_daughter}");
    assert_eq!((at_daughter["claims"][0]["new"].as_str(), at_daughter["claims"][0]["home"].as_str()), (Some(format!("{d}.3").as_str()), Some(d.to_string().as_str())), "{at_daughter}");
    let claim = addr(at_daughter["claims"][0]["claim"].as_str().expect("the claim's address"));
    // THE RECORD, no shot.
    let publishes = rig.rows_under(&token, &d).iter().filter(|r| r["op"] == "publish").count();
    let landed = record_published(&rig.board, &merged, merger(&rig, &session), &ack.member, ack.at, None, &[]).expect("recorded");
    let Landed::Member { address, position, claims, record: link, retries, .. } = landed.clone() else { panic!("{landed:?}") };
    assert_eq!((address, position, claims.clone(), retries), (ack.member.clone(), ack.at, vec![claim], 0));
    assert_eq!(rig.rows_under(&token, &d).iter().filter(|r| r["op"] == "publish").count(), publishes, "no publish sent");
    let record = current(&rig.board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!((record.landed.clone(), record.link.clone(), record.claims.clone()), (Some(RecordLanding::Member { member: ack.member.clone(), position: ack.at }), Some(link), claims));
    let standing = rig.position();
    assert_eq!(record_published(&rig.board, &merged, merger(&rig, &session), &ack.member, ack.at, None, &[]), Ok(landed), "the standing record");
    assert_eq!(rig.position(), standing, "nothing written twice");
    assert_eq!(resume(&rig.board, &merged, Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Default::default(), journal: None }), Ok(None), "the read-first finds no member holding M: the person's edit");
    // THE RACE: the second daughter merged on the old head, the shot refused.
    let behind = Inputs { sides: vec![Side::Member(daughter2.clone())], ..inputs.clone() };
    let merged2 = compose(&rig.board, Some(&token), &behind).expect("composed on the old head");
    let standing = rig.position();
    let err = land(&rig.board, &merged2, Landing::Shot { merger: merger(&rig, &session), draft: None, answers: Default::default(), journal: None }).expect_err("refused");
    assert_eq!(err, Refusal::SupersedeRefused { index: 0, cause: SupersedeCause::HeadMoved { head: Some(ack.member.clone()) } });
    assert_eq!(rig.position(), standing, "nothing committed");
    assert_eq!(read(&rig.board, Some(&token), &frames::in_claims(&daughter2.to_string()))["claims"], json!([]), "no claim at the daughter");
    session.close().expect("close");
}

/// A FRAME REFUSED FOR WANT OF ITS SIGNATURE LEAVES ITS ID TO THE SIGNED
/// SEND (wire.md §Correlation and idempotency): a landing whose shot or
/// record's link went unsigned past a claim sends that frame once more,
/// signed, under the frame's own id, so the daemon must judge the id afresh
/// once it refused the first frame before its transaction, and answer it
/// from the memo once it commits. A publish-class mint sent unsigned under
/// an id is refused `attestation_required`; the same frame signed under the
/// same id is admitted; sent again, it is answered the same acknowledgment,
/// nothing committed.
#[test]
fn a_frame_refused_for_want_of_its_signature_leaves_its_id_to_the_signed_send() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = spawn(&dir.path().join("board"), true);
    let board = board(sd.port());
    let store = skep_client::store::FileStore::open(dir.path().join("store"));
    let fp = keygen(&store, "notebook");
    claim(&board, &store, &dir.path().join("anchors"));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session)
        .expect("a content session");
    let account = addr(ACCOUNT);
    let unsigned = json!({"op": "create_new_document", "account": ACCOUNT, "published": true, "id": "merge:resent.publish"});
    let Answer::Document(refused) = session.op(&unsigned).expect("the exchange") else {
        panic!("closed")
    };
    assert_eq!(
        (refused["code"].as_str(), refused["detail"].as_str()),
        (Some("credential_refused"), Some("attestation_required")),
        "{refused}"
    );
    let mut signed = unsigned.clone();
    signed["attest"] = attest(
        &board,
        &device,
        &account,
        &account,
        &entry_body_empty(ContentFreeOp::CreateNewDocument),
    );
    let first = acked(session.op(&signed));
    let committed = board.health().unwrap().log_position();
    let again = acked(session.op(&signed));
    assert_eq!(
        (&again["addr"], &again["at"]),
        (&first["addr"], &first["at"]),
        "the memo's acknowledgment"
    );
    assert_eq!(board.health().unwrap().log_position(), committed, "nothing committed twice");
    session.close().expect("close");
}

/// A board claimed for the cells of a version begun before version 1: the
/// board, its daemon — kept while the cell runs — and the device key.
fn claimed(dir: &std::path::Path) -> (Board, skepd::Skepd, HybridSigner) {
    let sd = spawn(&dir.join("board"), true);
    let board = board(sd.port());
    let store = skep_client::store::FileStore::open(dir.join("store"));
    let fp = keygen(&store, "notebook");
    claim(&board, &store, &dir.join("anchors"));
    let device = store.load(&store.key_path(&fp)).expect("the device key").signer();
    (board, sd, device)
}

/// A VERSION BEGUN BEFORE VERSION 1, against the daemon (skep #1113): `B`
/// and `C` are staged from the memberless `X`, each with words of its own;
/// `B`'s shot births `X.1` ("ab") and `C`'s, its base still the bare
/// document, lands `X.1.1` ("wxyz") — recorded against `X` (`shot_base`)
/// while its address says `X.1` — the board moving `C`'s recorded base
/// there. Merged with the head, `X.1.1` composes over `X`'s own arrangement
/// from before version 1, empty (`own_count` 0): the key's base `X`, both
/// texts kept, the head's first, in one unsettled `order` gap. `C` as the
/// draft side composes over `X` the same, its base walked up from `X.1.1`.
/// Landed as the shot, its record names `X` and verifies `Equal`.
#[test]
fn a_version_begun_before_version_1_merges_over_the_documents_own_arrangement() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (board, _sd, device) = claimed(dir.path());
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session).expect("a content session");
    let token = session.token().clone();
    let bare_token = bare(&board, PRINCIPAL);
    let x = published_document(&board, &session, &device);
    let staged = |text: &str| -> Address {
        let d = addr(acked_addr(&acked(board.op(Some(&bare_token), &frames::stage(&x.to_string(), None)))).expect("the staged draft"));
        insert_text(&board, &bare_token, &d.to_string(), 1, text);
        d
    };
    let (b, c) = (staged("ab"), staged("wxyz"));
    let x1 = shot(&board, &session, &device, &bare_token, &x, Some((&x, 0)), &[Staged::Draft { draft: &b, from: 1, text: "ab" }]);
    let x11 = shot(&board, &session, &device, &bare_token, &x, Some((&x, 0)), &[Staged::Draft { draft: &c, from: 1, text: "wxyz" }]);
    assert_eq!((x1.to_string(), x11.to_string()), (format!("{x}.1"), format!("{x}.1.1")), "the birth version, then its daughter");
    let daughter = sole(&read(&board, Some(&token), &frames::doc_metadata(&[x11.to_string()])));
    assert_eq!(daughter["shot_base"].as_str(), Some(x.to_string().as_str()), "the premise — the board recorded the daughter against X: {daughter}");
    let trunk = sole(&read(&board, Some(&token), &frames::doc_metadata(&[x.to_string()])));
    assert_eq!(trunk["own_count"].as_str(), Some("0"), "X held nothing before version 1: {trunk}");
    let kind = addr(&mint(&board, &bare_token, ACCOUNT, false));
    let inputs = |side: Side| Inputs { doc: x.clone(), head: x1.clone(), base: None, sides: vec![side], options: Default::default(), kind: kind.clone() };
    let merged = compose(&board, Some(&token), &inputs(Side::Member(x11.clone()))).expect("composed");
    assert_eq!(merged.key.base, x, "the base the board recorded, never the address's X.1");
    assert_eq!(m_of(&merged), vec![rd(&x, 1, 6)], "ab, then wxyz: both kept, the head's first");
    assert_eq!(merged.composed.gaps.iter().map(|g| (g.kind, g.settled)).collect::<Vec<_>>(), vec![(GapKind::Order, false)]);
    let drafted = compose(&board, Some(&token), &inputs(Side::Draft { at: c.clone(), position: None })).expect("composed");
    assert_eq!(drafted.key.base, x, "C's base moved to X.1.1, which the board recorded against X");
    let merger = Merger { token: session.token(), account: session.account(), signer: &device };
    let landed = land(&board, &merged, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None }).expect("landed");
    let Landed::Member { address: member, .. } = &landed else { panic!("{landed:?}") };
    assert_eq!(member.to_string(), format!("{x}.2"), "the trunk's next member");
    assert_eq!(read(&board, Some(&token), &frames::retrieve_v(&member.to_string(), 1, 6))["items"][0]["content"], "abwxyz");
    let record = current(&board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!(record.base, x);
    assert_eq!(verify(&board, Some(&token), &record).expect("verified"), Verdict::Equal);
    session.close().expect("close");
}

/// THE DOCUMENT'S OWN ARRANGEMENT read where it holds words, against the
/// daemon (PUB-2.66; the arrangement suite's shape, `stage.rs`'s): `Y`
/// takes "abcz" by a declared deposit while memberless, `own_count` 4;
/// version 1 is "abc"; the daughter `Y.1.1`, made against `Y`, is "abcwz".
/// `image` with `own` over `Y` answers its four positions, and so does a
/// `compare` whose first region carries `own`. The merge of the head with
/// the daughter is composed over "abcz" and is "abcw": the head's removal
/// of "z" stands, the daughter's "w" placed beside the surviving "c", an
/// `anchor` gap the rules settle. Landed, its record verifies `Equal`, the
/// join's `compare` reading the base region with `own`.
#[test]
fn a_documents_own_arrangement_is_read_with_own_and_merged_over() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (board, _sd, device) = claimed(dir.path());
    let session = handshake(&board, Scope::Content, &device, PRINCIPAL, Site::Session).expect("a content session");
    let token = session.token().clone();
    let bare_token = bare(&board, PRINCIPAL);
    let y = published_document(&board, &session, &device);
    let ty = addr(T_ENROLL);
    let as_of = typed_at(&board, &token, &y.to_string());
    let mut deposit = json!({"op": "insert", "doc": y.to_string(), "at": {"subspace": "1", "ordinal": "1"}, "values": ["abcz"], "deposit": T_ENROLL, "as_of": as_of});
    deposit["attest"] = attest(&board, &device, &addr(ACCOUNT), &y, &entry_body_insert(Some(&ty), b"abcz".chunks(1)));
    acked(session.op(&deposit));
    let y1 = shot(&board, &session, &device, &bare_token, &y, Some((&y, 4)), &[Staged::Own { from: 1, text: "abc" }]);
    let y11 = shot(&board, &session, &device, &bare_token, &y, Some((&y, 4)), &[Staged::Own { from: 1, text: "abc" }, Staged::Fresh { text: "w" }, Staged::Own { from: 4, text: "z" }]);
    assert_eq!((y1.to_string(), y11.to_string()), (format!("{y}.1"), format!("{y}.1.1")), "the birth version, then its daughter");
    let trunk = sole(&read(&board, Some(&token), &frames::doc_metadata(&[y.to_string()])));
    assert_eq!(trunk["own_count"].as_str(), Some("4"), "{trunk}");
    let own = read(&board, Some(&token), &frames::image_own(&y.to_string(), 1, 4));
    assert_eq!(own["ispans"], json!([{"i_start": format!("{y}.0.1.1"), "width": "4"}]), "the arrangement before version 1, never floated: {own}");
    let compared = read(&board, Some(&token), &frames::compare(&[frames::region_own(&y.to_string(), 1, 4)], &[frames::region(&y11.to_string(), 1, 5)]));
    assert_eq!(compared["resp"], "compare", "a region carrying `own` is answered: {compared}");
    let kind = addr(&mint(&board, &bare_token, ACCOUNT, false));
    let inputs = Inputs { doc: y.clone(), head: y1.clone(), base: None, sides: vec![Side::Member(y11.clone())], options: Default::default(), kind: kind.clone() };
    let merged = compose(&board, Some(&token), &inputs).expect("composed");
    assert_eq!(merged.key.base, y);
    assert_eq!(merged.composed.gaps.iter().map(|g| (g.kind, g.settled)).collect::<Vec<_>>(), vec![(GapKind::Anchor, true)], "the daughter's `w` beside the surviving `c`");
    let merger = Merger { token: session.token(), account: session.account(), signer: &device };
    let landed = land(&board, &merged, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None }).expect("landed");
    let Landed::Member { address: member, .. } = &landed else { panic!("{landed:?}") };
    assert_eq!(read(&board, Some(&token), &frames::retrieve_v(&member.to_string(), 1, 4))["items"][0]["content"], "abcw", "the head's removal of `z` stands");
    let record = current(&board, Some(&token), &kind, &merged.key).expect("the lookup").expect("a current record");
    assert_eq!(verify(&board, Some(&token), &record).expect("verified"), Verdict::Equal);
    session.close().expect("close");
}

/// A COMPOSITION AND ITS LANDINGS DIAL NO `/op-at` (skep #1144; the
/// owner's ruling of 2026-11-22): against the board itself, a draft side
/// composed and landed by a shot — the draft's words read by the addresses
/// its image served (`retrieve_i`), the head's by its V-ordinals — then a
/// second draft staged from the version that shot minted, composed and
/// landed in that draft, dial nothing through `/op-at` from the first read
/// to the last record: every read at the head, the sides that can change
/// fenced, and no past state rebuilt.
#[test]
fn a_composition_and_its_landings_dial_no_op_at() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = draft_shot(
        dir.path(),
        "the cat sat",
        &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: "cat sat" }],
    );
    insert_text(&w.board, &w.bare_token, &w.draft.to_string(), 12, "!!!");
    let (rb, log) = recording_board(w.board.dialed().clone());
    let session = handshake(&rb, Scope::Content, &w.device, PRINCIPAL, Site::Session).expect("a content session");
    let token = session.token().clone();
    let merger = Merger { token: session.token(), account: session.account(), signer: &w.device };
    log.lock().expect("log").clear();
    let merged = compose(&rb, Some(&token), &w.inputs()).expect("composed");
    let landed = land(&rb, &merged, Landing::Shot { merger, draft: None, answers: Answers::default(), journal: None })
        .expect("landed by a shot");
    let Landed::Member { address: v3, .. } = &landed else { panic!("{landed:?}") };
    assert_eq!(v3.to_string(), format!("{}.3", w.d), "the trunk's next version");
    // A second draft, staged from the new head, a word typed at its start.
    let staged = acked(rb.op(Some(&w.bare_token), &frames::stage(&v3.to_string(), None)));
    let second = addr(acked_addr(&staged).expect("the staged draft's address"));
    insert_text(&rb, &w.bare_token, &second.to_string(), 1, "?");
    let inputs = Inputs { head: v3.clone(), sides: vec![Side::Draft { at: second.clone(), position: None }], ..w.inputs() };
    let again = compose(&rb, Some(&token), &inputs).expect("composed over the new head");
    land(&rb, &again, Landing::Draft { merger, into: Some(second), journal: None }).expect("landed in the draft");
    let dialed = log.lock().expect("log").clone();
    assert!(dialed.iter().all(|line| !line.starts_with("POST /op-at")), "nothing dialed at a position: {dialed:?}");
    for read in ["POST /op retrieve_v", "POST /op retrieve_i"] {
        assert!(dialed.iter().any(|line| line == read), "the shot's values, {read}: {dialed:?}");
    }
    session.close().expect("close");
}

/// THE LINE RULE KEEPS NO BYTE IT READS (skep #1173, #1174): over a base
/// of `W` one-byte positions with no line break, one side adding a word at
/// the document's start and the other at its end, the rule reads all `W`
/// positions to find the two meet, two `line` gaps. The composition asks
/// for under 40 bytes a position and holds under 20 at once, at `W` = 2¹⁴
/// and 2¹⁶ — the 25 a position the value closure builds for every read
/// among them, held a read at a time, the largest about half the text —
/// where the mutant keeping the items each read answers holds all 25, and
/// the one copying each item it reads asks for some 50.
#[test]
fn the_line_rule_keeps_no_byte_it_reads() {
    let d = addr("1.0.1.0.1");
    for w in [1u64 << 14, 1 << 16] {
        let base = vec![rd(&d, 1, w)];
        let sides = [
            (SideIx(0), vec![rd(&d, w + 1, 1), rd(&d, 1, w)]),
            (SideIx(1), vec![rd(&d, 1, w), rd(&d, w + 2, 1)]),
        ];
        let values = |_: SideIx, r: &Ispan| Some(vec![b"a".to_vec(); r.width as usize]);
        let options = Options::default();
        let (composed, heap) =
            heap::measured(|| compose_ispans(&base, &d, &sides, None, &options, &values));
        let kinds: Vec<(GapKind, bool)> =
            composed.gaps.iter().map(|g| (g.kind, g.settled)).collect();
        assert_eq!(kinds, [(GapKind::Line, false), (GapKind::Line, false)], "W = {w}");
        let (requested, peak) = (heap.requested / w, heap.peak / w);
        assert!(
            requested < 40 && peak < 20,
            "W = {w}: {requested} bytes a position asked for, {peak} held at once"
        );
    }
}

/// A published document whose last version holds `text`: the document
/// and that version.
///
/// The text is typed in versions of at most 2¹⁷ fresh positions each — a
/// publication prices every value it re-inserts, and the transaction budget
/// takes no more — each version the one before it and the next burst.
fn typed_document(rig: &Rig, session: &Session<'_>, text: &str) -> (Address, Address) {
    let d = published_document(&rig.board, session, &rig.device);
    let mut base: Option<Address> = None;
    let mut typed = 0usize;
    for burst in text.as_bytes().chunks(1 << 17) {
        let burst = std::str::from_utf8(burst).expect("a burst of whole characters");
        let mut staged = Vec::new();
        if typed > 0 {
            staged.push(Staged::Own { from: 1, text: &text[..typed] });
        }
        staged.push(Staged::Fresh { text: burst });
        let on = base.as_ref().map(|member| (member, typed as u64));
        base = Some(shot(&rig.board, session, &rig.device, &rig.bare, &d, on, &staged));
        typed += burst.len();
    }
    (d, base.expect("a version"))
}

/// A version of `d` published on the member `on` names with its extent:
/// `text`, the document's own words from `D·1`, with the one word `word`
/// typed before each ordinal of `at`, rising, one past the text its end.
fn adding(rig: &Rig, session: &Session<'_>, d: &Address, text: &str, on: (&Address, u64), at: &[u64], word: &str) -> Address {
    let draft = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    insert_text(&rig.board, &rig.bare, &draft.to_string(), 1, &word.repeat(at.len()));
    let mut staged = Vec::new();
    let mut from = 1;
    for (k, &cut) in (1u64..).zip(at) {
        if cut > from {
            staged.push(Staged::Own { from, text: &text[from as usize - 1..cut as usize - 1] });
        }
        staged.push(Staged::Draft { draft: &draft, from: k, text: word });
        from = cut;
    }
    if from as usize <= text.len() {
        staged.push(Staged::Own { from, text: &text[from as usize - 1..] });
    }
    shot(&rig.board, session, &rig.device, &rig.bare, d, Some(on), &staged)
}

/// A COMPOSITION HOLDS NO BYTE ITS LINE RULE READS (skep #1173, #1174),
/// against the board itself, its heap counted on the test's thread alone,
/// the daemon's own threads uncounted. Over a base of `W` one-byte
/// positions with no line break, the head adding a word at the document's
/// start and the daughter one at its end, the rule reads all `W` positions
/// and asks two `line` gaps: the composition asks for under 140 bytes a
/// position and holds under 30 at once, at `W` = 2¹⁴ and 2¹⁶ — the rule
/// reading on past its first 4,096 positions in parts that double, the
/// largest about half the text, each part's delivery and items held only
/// while it is read — where the mutants keeping each part's items, or the
/// items of the line ispans the first reads answer, hold some 35 at 2¹⁶ and
/// some 32 at 2¹⁴. Over a base of 2¹⁹ positions in 128 stretches of 4,096,
/// the head adding a word at every other stretch's start and the daughter
/// at the others', the 127 pairs' first reads — four parts' worth — are
/// read a part at a time and kept only as where their breaks fall, and the
/// composition holds under 18 bytes a position at once, where the mutant
/// reading every part at once holds some 31. And one pair over that whole
/// base, read on past a part, holds under 18 too, where the mutant reading
/// an ispan whole holds some 25.
#[test]
fn a_composition_holds_no_byte_its_line_rule_reads() {
    let rig = Rig::new();
    let session = rig.session();
    let kind = addr(&mint(&rig.board, &rig.bare, ACCOUNT, false));
    // The bytes a position of `w` a composition of the head and the
    // daughter asks for and holds at once, its two `line` gaps checked.
    let per_position = |d: &Address, head: &Address, daughter: &Address, w: u64| -> (u64, u64) {
        let inputs = Inputs {
            doc: d.clone(),
            head: head.clone(),
            base: None,
            sides: vec![Side::Member(daughter.clone())],
            options: Default::default(),
            kind: kind.clone(),
        };
        let (merged, heap) =
            heap::measured(|| compose(&rig.board, Some(session.token()), &inputs).expect("composed"));
        let kinds: Vec<(GapKind, bool)> =
            merged.composed.gaps.iter().map(|g| (g.kind, g.settled)).collect();
        assert_eq!(kinds, [(GapKind::Line, false), (GapKind::Line, false)], "W = {w}");
        (heap.requested / w, heap.peak / w)
    };
    for w in [1u64 << 14, 1 << 16] {
        let text = "a".repeat(w as usize);
        let (d, base) = typed_document(&rig, &session, &text);
        let head = adding(&rig, &session, &d, &text, (&base, w), &[1], "X");
        let daughter = adding(&rig, &session, &d, &text, (&base, w), &[w + 1], "Y");
        let (requested, peak) = per_position(&d, &head, &daughter, w);
        assert!(
            requested < 140 && peak < 30,
            "W = {w}: {requested} bytes a position asked for, {peak} held at once"
        );
    }
    let (stretches, stretch) = (128u64, 4096u64);
    let w = stretches * stretch;
    let text = "a".repeat(w as usize);
    let (d, base) = typed_document(&rig, &session, &text);
    let starts: Vec<u64> = (0..stretches).map(|k| 1 + k * stretch).collect();
    let even: Vec<u64> = starts.iter().copied().step_by(2).collect();
    let odd: Vec<u64> = starts.iter().copied().skip(1).step_by(2).collect();
    let head = adding(&rig, &session, &d, &text, (&base, w), &even, "X");
    let daughter = adding(&rig, &session, &d, &text, (&base, w), &odd, "Y");
    let (requested, peak) = per_position(&d, &head, &daughter, w);
    assert!(
        requested < 140 && peak < 18,
        "{} pairs: {requested} bytes a position asked for, {peak} held at once",
        stretches - 1
    );
    let later = adding(&rig, &session, &d, &text, (&head, w + stretches / 2), &[1], "X");
    let daughter = adding(&rig, &session, &d, &text, (&base, w), &[w + 1], "Y");
    let (requested, peak) = per_position(&d, &later, &daughter, w);
    assert!(
        requested < 140 && peak < 18,
        "one pair over W = {w}: {requested} bytes a position asked for, {peak} held at once"
    );
    session.close().expect("close");
}
