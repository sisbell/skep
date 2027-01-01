//! A PROJECT WHOSE LIST OF JUDGES HAS LANDED: no command lands a change yet, so the landing
//! is written by hand, as several signed acts, over an import, a change and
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
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;
use skep_client::tree::statement;
use skep_client::Origin;
use skep_identity::{entry_body_make_link_replacing, entry_body_publish, unit_span, EntrySlot, LinkSlots, ShotBase, ShotSegmentPiece};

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
/// owner's hand: the file's next version, which quotes the words where they are public, the
/// record, its link to the seal, and the new state.
pub(crate) fn lands(stand: &Stand, project: &str, seal: &str) -> String {
    lands_with(stand, project, seal, &json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_LANDING}).to_string())
}

/// The same, `says` the statement in the record of the landing.
pub(crate) fn lands_with(stand: &Stand, project: &str, seal: &str, says: &str) -> String {
    let hand = Hand::of(stand, &stand.store, 1, "1.0.1");
    let mut reader = Reader::new(&hand.board, None);
    let found = reader.current(project).unwrap();
    let rests = Asks::new(&hand.board, None).about(seal, &found.acted.snapshot).unwrap();
    let [file] = &rests.files[..] else { panic!("{:?}", rests.files) };
    let (_, mut names) = {
        let link = asked(&hand.board, None, &frames::read_link(&[&found.acted.snapshot]))["links"][0]["link"]["slots"].clone();
        (link[0].clone(), link[1].as_array().unwrap().iter().map(|span| span["start"].as_str().unwrap().to_string()).collect::<Vec<_>>())
    };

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
    let base = address(&file.version);
    let extent = file.before.bytes.len() as u64;
    let windows = starts.iter().zip(&joined).map(|(start, span)| ShotSegmentPiece::Window { start, width: std::num::NonZeroU64::new(span.width).unwrap() });
    let body = entry_body_publish(windows, Some(ShotBase { member: &base, extent }));
    let ispans: Vec<Value> = joined.iter().map(|span| frames::shot_ispan(&page_of(&start(span)).unwrap(), &start(span), span.width)).collect();
    let publish = json!({"op": "publish", "doc": file.file, "base": file.version, "base_extent": extent.to_string(), "ispans": ispans});
    let answer = hand.writes(publish, &file.file, &body);
    let version = acked_addr(&answer).unwrap_or_else(|| panic!("{answer}")).to_string();

    // The record, whose one word is the statement.
    let draft = acked_addr(&asked(&hand.board, Some(&hand.token), &json!({"op": "create_new_document", "account": "1.0.1", "published": false}))).unwrap().to_string();
    let now = hand.board.health().unwrap().log_position();
    asked(&hand.board, Some(&hand.token), &frames::insert_plain_atom(&draft, 1, says, now, None));
    let publish = json!({"op": "publish", "account": "1.0.1", "mint": true, "draft": draft, "ispans": [frames::shot_ispan(&draft, &format!("{draft}.0.1.1"), 1)]});
    let answer = hand.writes(publish, "1.0.1", &entry_body_publish([ShotSegmentPiece::Value(says.as_bytes())], None));
    let record = page_of(acked_addr(&answer).unwrap_or_else(|| panic!("{answer}"))).unwrap();
    let first = (format!("{record}.0.1.1"), 1);
    hand.says(&first, &[seal], T_SEALED_FOR);

    // The state: as it was, but for that version.
    names.iter_mut().filter(|name| **name == file.version).for_each(|name| name.clone_from(&version));
    let to: Vec<&str> = names.iter().map(String::as_str).collect();
    let (from, ends, kind) = ([unit_span(&address(&first.0))], to.iter().map(|to| unit_span(&address(to))).collect::<Vec<_>>(), [unit_span(&address(T_SNAPSHOT))]);
    let body = entry_body_make_link_replacing(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&ends), ty: EntrySlot(&kind) }, &address(&found.acted.snapshot));
    let mut frame = frames::make_link_ends(project, frames::spans_end(&[frames::end_span(&first.0, 1)]), frames::addrs_end(&to), T_SNAPSHOT, None);
    frame["replaces"] = json!(found.acted.snapshot);
    let answer = hand.writes(frame, project, &body);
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
