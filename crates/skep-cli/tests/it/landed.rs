//! A PROJECT WHOSE LIST OF JUDGES HAS LANDED: no command lands a change yet, so the landing
//! is written by hand, as the one signed act that the board takes, over an import, a change and
//! a yes that skep's own commands made. Whom the list names is then told by signatures
//! (CHANGE-SETS-1435), and no command says that it looked at none; and what a landing of the
//! next change would rest on reads signed, with the judge's yes by `skep judge`
//! (CHANGE-SETS-1250, CHANGE-SETS-1289, CHANGE-SETS-1487).

use serde_json::{json, Value};
use skep_client::address::document_of as page_of;
use skep_client::board::frames::{self, T_SEALED_FOR, T_SNAPSHOT};
use skep_client::board::{acked_addr, Board};
use skep_client::change::judges::{Judges, PATH};
use skep_client::change::rests::{Asks, Stretch};
use skep_client::dial::PlainHttp;
use skep_client::publication::StoredIspan;
use skep_client::tree::known::sha256;
use skep_client::tree::landed::{BaseHeld, Beneath, FileLanded, FileNow, Landed};
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;
use skep_client::Origin;
use skep_identity::{entry_body_land, unit_span, LandedEnd, LandedLink, Landing, LinkHome, MadeDocument, NextVersion, ShotBase, ShotSegmentPiece};

use crate::change::{asked, begun, new, publishes};
use crate::common::{s, skep, Run};
use crate::handing_in::sealed_at;
use crate::import::{document_of, Stand};
use crate::judging::agent;
use crate::showing::{as_a_guest, causes, Hand};

fn address(text: &str) -> skep_address::Address {
    skep_client::address::parse_address(text).unwrap()
}

/// Lands the change that was sealed as `seal`, which puts other words into one file, by the
/// owner's hand, in one commit: the file's next version, which quotes the words where they are
/// public, the record, its link to the seal, and the new state.
pub(crate) fn lands(stand: &Stand, project: &str, seal: &str) -> String {
    let (board, token) = stand.past_the_door();
    let mut reader = Reader::new(&board, Some(&token));
    let found = reader.current(project).unwrap();
    let base = found.acted.snapshot;
    let rests = Asks::new(&board, None).about(seal, &base).unwrap();
    let read = rests.digest.clone().unwrap();
    let before = first_word_of(&board, &base);
    let options: Value = serde_json::from_str(&before).unwrap();
    let record = Landed {
        base,
        base_statement: Some(sha256(before.as_bytes())),
        base_held: BaseHeld::Kept,
        read: std::array::from_fn(|k| u8::from_str_radix(&read[2 * k..2 * k + 2], 16).unwrap()),
        read_at: 1,
        files: rests.files.iter().map(|file| FileLanded { path: file.path.clone(), now: Some(FileNow { executable: file.after.executable, sha256: sha256(&file.after.bytes) }), beneath: Some(Beneath::Signed) }).collect(),
        exclude: Vec::new(),
        per_byte: Vec::new(),
        per_file_cap: options["per_file_cap"].as_u64().or(Some(1 << 20)),
        by: "a test".to_string(),
    };
    lands_with(stand, project, seal, &String::from_utf8(record.bytes()).unwrap())
}

/// The first word of the record of the state at `state`.
pub(crate) fn first_word_of(board: &Board, state: &str) -> String {
    let link = asked(board, None, &frames::read_link(&[state]))["links"][0]["link"]["slots"].clone();
    let first = link[0][0]["start"].as_str().unwrap().to_string();
    let told = asked(board, None, &frames::retrieve_i(&[(&first, 1)]));
    told["items"][0]["value"]["atom"].as_str().unwrap_or_else(|| panic!("{told}")).to_string()
}

/// The same, `says` the statement in the record of the landing.
pub(crate) fn lands_with(stand: &Stand, project: &str, seal: &str, says: &str) -> String {
    let hand = Hand::of(stand, &stand.store, 1, "1.0.1");
    let mut reader = Reader::new(&hand.board, None);
    let found = reader.current(project).unwrap();
    let base_state = found.acted.snapshot.clone();
    let rests = Asks::new(&hand.board, None).about(seal, &base_state).unwrap();
    let [file] = &rests.files[..] else { panic!("{:?}", rests.files) };
    let slots = asked(&hand.board, None, &frames::read_link(&[&base_state]))["links"][0]["link"]["slots"].clone();
    let names: Vec<String> = slots[1].as_array().unwrap().iter().map(|span| span["start"].as_str().unwrap().to_string()).collect();

    // The version: each stretch by its public address, and none of it typed anew.
    let mut spans: Vec<StoredIspan> = Vec::new();
    for part in &file.parts {
        match part {
            Stretch::Stays(place) | Stretch::Moved { from: place, .. } => {
                let image = asked(&hand.board, None, &frames::image(&file.version, place.at, place.width));
                spans.extend(image["ispans"].as_array().unwrap().iter().map(|run| {
                    let (chain, first) = run["i_start"].as_str().unwrap().rsplit_once('.').unwrap();
                    StoredIspan { chain: chain.to_string(), first: first.parse().unwrap(), width: run["width"].as_str().unwrap().parse().unwrap() }
                }));
            }
            Stretch::New { words } => spans.extend(words.iter().cloned()),
            Stretch::Quoted { words } => spans.push(words.clone()),
        }
    }
    let mut joined: Vec<StoredIspan> = Vec::new();
    for span in spans {
        match joined.last_mut().filter(|last| last.chain == span.chain && last.first + last.width == span.first) {
            Some(last) => last.width += span.width,
            None => joined.push(span),
        }
    }
    let start = |span: &StoredIspan| format!("{}.{}", span.chain, span.first);
    let starts: Vec<skep_address::Address> = joined.iter().map(|span| address(&start(span))).collect();
    let (base, document) = (address(&file.version), address(&file.file));
    let extent = file.before.bytes.len() as u64;
    let ispans: Vec<Value> = joined.iter().map(|span| frames::shot_ispan(&page_of(&start(span)).unwrap(), &start(span), span.width)).collect();
    // A file's own words are signed by their values, and any other by where they stand.
    let (mut pieces, mut at) = (Vec::new(), 0);
    for (start, span) in starts.iter().zip(&joined) {
        let words = &file.after.bytes[at..at + span.width as usize];
        at += words.len();
        if page_of(&start.to_string()).as_deref() == Some(file.file.as_str()) {
            pieces.extend(words.chunks(1).map(ShotSegmentPiece::Value));
        } else {
            pieces.push(ShotSegmentPiece::Window { start, width: std::num::NonZeroU64::new(span.width).unwrap() });
        }
    }
    pieces.push(ShotSegmentPiece::Stretch { start: 1, width: extent });

    // The record, whose one word is the statement.
    let draft = acked_addr(&asked(&hand.board, Some(&hand.token), &json!({"op": "create_new_document", "account": "1.0.1", "published": false}))).unwrap().to_string();
    let now = hand.board.health().unwrap().log_position();
    asked(&hand.board, Some(&hand.token), &frames::insert_plain_atom(&draft, 1, says, now, None));

    // The state: as it was, but for that version.
    let of_record = json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": "1"}]}});
    let to: Vec<Value> = names.iter().map(|name| if *name == file.version { json!({"part": 1}) } else { json!(name) }).collect();
    let parts = json!([
        {"make": "record", "draft": draft, "ispans": [frames::shot_ispan(&draft, &format!("{draft}.0.1.1"), 1)]},
        {"make": "version", "doc": file.file, "base": file.version, "base_extent": extent.to_string(), "stretches": [{"start": "1", "width": extent.to_string(), "count": ispans.len().to_string()}], "ispans": ispans},
        {"make": "link", "home": project, "from": of_record, "to": {"addrs": to}, "ty": {"addrs": [T_SNAPSHOT]}, "replaces": base_state},
        {"make": "link", "home": project, "from": of_record, "to": {"addrs": [seal]}, "ty": {"addrs": [T_SEALED_FOR]}},
    ]);
    let tree = address(project);
    let home = LinkHome::Standing(tree.clone());
    let spans: Vec<_> = names.iter().map(|name| unit_span(&address(name))).collect();
    let [snapshot, sealed_for, of_seal] = [T_SNAPSHOT, T_SEALED_FOR, seal].map(|one| unit_span(&address(one)));
    let own = || vec![LandedEnd::Words { document: 1, ordinal: 1, width: 1 }];
    let ends = names.iter().zip(&spans).map(|(name, span)| if *name == file.version { LandedEnd::NextVersion(document.clone()) } else { LandedEnd::Span(span) }).collect();
    let landing = Landing {
        tree: &tree,
        account: address("1.0.1"),
        documents: vec![MadeDocument { first_version: Some(vec![ShotSegmentPiece::Value(says.as_bytes())]) }],
        versions: vec![NextVersion { file: document.clone(), base: ShotBase { member: &base, extent }, pieces }],
        links: vec![
            LandedLink { home: home.clone(), ty: vec![LandedEnd::Span(&snapshot)], from: own(), to: ends, replaces: Some(address(&base_state)) },
            LandedLink { home, ty: vec![LandedEnd::Span(&sealed_for)], from: own(), to: vec![LandedEnd::Span(&of_seal)], replaces: None },
        ],
    };
    let body = entry_body_land(&landing, usize::MAX).expect("the signed body");
    let answer = hand.writes(json!({"op": "land", "tree": project, "parts": parts}), project, &body);
    acked_addr(&answer).unwrap_or_else(|| panic!("{answer}")).to_string()
}

fn on(stand: &Stand, args: &[&str]) -> Run {
    skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None)
}

/// Edits `path` in the change and hands it in: the seal, and the digest of a look at it.
pub(crate) fn hands_in(stand: &Stand, change: &str, path: &str, from: &str, to: &str) -> (String, String) {
    let run = on(stand, &["edit-text", path, "--change", change, "--old", from, "--new", to]);
    assert_eq!(run.code, 0, "{run:?}");
    let owed = document_of(&on(stand, &["seal", "-m", "Another.", "--change", change, "--dry-run", "--json"]));
    let seal = sealed_at(&on(stand, &["seal", "-m", "Another.", "--change", change, &format!("--yes={}", owed["digest"].as_str().unwrap())]));
    let read = document_of(&as_a_guest(stand, &[&seal, "--json"]))["digest"].as_str().unwrap().to_string();
    (seal, read)
}

/// Has the person say yes at a terminal to the list of judges that was sealed as `seal`, whose
/// look gave the digest `read`.
pub(crate) fn says_yes(stand: &Stand, seal: &str, read: &str) {
    let (code, _, seen) = crate::publish::at_a_terminal(stand, &["judge", seal, "--accept", "-m", "They judge well.", "--read", read], "accept\n");
    assert_eq!(code, 0, "{seen}");
}

/// The same, and lands it by hand: the new state.
pub(crate) fn lands_on_a_yes(stand: &Stand, project: &str, seal: &str, read: &str) -> String {
    says_yes(stand, seal, read);
    lands(stand, project, seal)
}

const READS_SIGNED: &str = "The seal reads signed, for 1.0.1.";

#[test]
fn where_a_list_of_judges_has_landed_signatures_tell_whom_it_names() {
    let of = |judge: &str| Judges { judges: vec![judge.to_string()], ..Judges::default() }.text();
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", b"red\ngreen\nblue\n"), ("src/b.txt", b"b\n"), (PATH, of("1.0.1.1.9").as_bytes())]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let judge = agent(&stand, "judge");
    let begins = || begun(&new(&stand, &["--hidden", "-m", "A change", "--tree", &project]));

    // The list, sealed by skep, said yes to by the person at a terminal, and landed.
    let (listed, read) = hands_in(&stand, &begins(), PATH, "1.0.1.1.9", &judge.account);
    let before = as_a_guest(&stand, &[&listed]);
    assert!(before.code == 0 && before.out.contains(READS_SIGNED), "{before:?}");
    let state = lands_on_a_yes(&stand, &project, &listed, &read);

    // The next change: a line put in and one moved.
    let (seal, read) = hands_in(&stand, &begins(), "a.txt", "red\ngreen\n", "green\nyellow\nred\n");
    let shown = as_a_guest(&stand, &[&seal]);
    assert!(shown.code == 0 && shown.out.contains(READS_SIGNED), "{}", shown.out);
    let told = document_of(&as_a_guest(&stand, &[&seal, "--json"]));
    assert_eq!((&told["signed"], causes(&told)), (&json!("signed"), vec!["no_yes_of_a_judge", "build_lands_nothing"]), "{told}");
    let of_the_list = as_a_guest(&stand, &[&listed]);
    assert!(of_the_list.out.contains(READS_SIGNED), "{}", of_the_list.out);
    assert_eq!(document_of(&as_a_guest(&stand, &[&listed, "--json"]))["signed"], json!("signed"));

    // The judge's own yes, by their own command.
    let line = ["judge", &seal, "--accept", "-m", "Good.", "--read", &read];
    let owed = judge.runs(&stand, &line);
    assert!(owed.out.contains(READS_SIGNED), "{}", owed.out);
    let owed = document_of(&judge.runs(&stand, &[&line[..], &["--json"]].concat()));
    assert_eq!(owed["counts"], json!(true), "{owed}");
    let given = judge.runs(&stand, &[&line[..], &[&format!("--yes={}", owed["digest"].as_str().unwrap())]].concat());
    assert_eq!(given.code, 0, "{given:?}");
    // Whoever shows the change tells now that the yes is signed, and no cause is left but that
    // no build lands.
    let accepted = as_a_guest(&stand, &[&seal]);
    assert!(accepted.out.contains("That word counts, and reads signed."), "{}", accepted.out);
    let told = document_of(&as_a_guest(&stand, &[&seal, "--json"]));
    assert_eq!(causes(&told), ["build_lands_nothing"], "{told}");

    // What a landing of it would rest on.
    let board = Board::new(Origin::parse(&stand.at).unwrap(), PlainHttp::patient());
    let rests = Asks::new(&board, None).about(&seal, &state).unwrap();
    assert!(rests.is_signed(), "{:?} {:?}", rests.digest, rests.amiss().map(ToString::to_string).collect::<Vec<_>>());
    assert_eq!(rests.digest, Ok(read));
    assert_eq!(rests.voices.iter().map(|voice| (voice.account.as_str(), voice.yes().is_some())).collect::<Vec<_>>(), [("1.0.1", false), (&*judge.account, true)]);
    assert_eq!(rests.files[0].after.bytes, b"green\nyellow\nred\nblue\n");
    let mut reader = Reader::new(&board, None);
    let found = reader.current(&project).unwrap();
    assert!(matches!(found.state.names().at("a.txt"), Some(Entry::File(file)) if file.version.as_ref() == Some(&rests.files[0].version)));
}
