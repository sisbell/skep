//! The restore's unit suite: the core ispans' mapping and `covered` over
//! hand-built records, the mapping of images at their own spelling, and THE
//! READS AND THE ONE WRITE over the crate's fake board — the frames in
//! order, the position pre-check that reads nothing at a position, the
//! published document refused at the one read, the write byte-checked, a
//! member's own words written under the member's chain, the cap counted on
//! the ispans the write sends, a record mapping past the range faced, and the
//! session's end at each of them typed. Beside them, the one records' read
//! over several images, the diff's: each origin's records held to its own
//! account, another account's mapped through its owner's record, and a
//! record homed in a third account never read; and the restore's read of
//! the same records: another account's words written as the words its owner
//! published, and as read where no record of them is answered, the board's
//! `withheld` at the write naming that account's draft and the stretches of
//! the state its words stand in, and one naming no document the board's
//! refusal verbatim.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use skep_address::Address;

use super::{covered, mapped, mapped_image, past, records, restore, Restored};
use crate::address::parse_address;
use crate::board::answers::MAX_IMAGE_ISPANS;
use crate::board::fake::{self, Fake};
use crate::board::frames::{self, T_CORRESPONDENCE};
use crate::board::{whole_image, Image, Token};
use crate::dial::{Request, Response};
use crate::halt::Halt;
use crate::merge::shared::OnEnd;
use crate::merge::{Refusal, Ispan, SHOT_ISPAN_CAP};
use crate::publication::{StoredIspan, Record};

const TOKEN: &str = "9f3a6c21d4b8e07a5c1b2d4e6f708192";
/// The person's account; `S` their draft, `E` the trunk its words were
/// published into, `Z` another account's document an ispan windows.
const ACCOUNT: &str = "1.0.1";
const S: &str = "1.0.1.0.66";
const E: &str = "1.0.1.0.64";
const Z: &str = "1.0.2.0.65";

fn a(text: &str) -> Address {
    parse_address(text).expect("an address")
}

fn ispan(doc: &str, s: u64, w: u64) -> Ispan {
    Ispan::new(a(doc), s, w)
}

fn span(doc: &str, first: u64, width: u64) -> StoredIspan {
    StoredIspan { chain: format!("{doc}.0.1"), first, width }
}

/// A record homed in `home`, its link the `k`-th of the home.
fn record(home: &str, k: u64, from: StoredIspan, to: StoredIspan) -> Record {
    Record { link: a(&format!("{home}.0.2.{k}")), home: a(home), from, to, at: Some(15) }
}

fn token() -> Token {
    Token::parse(TOKEN).expect("a token")
}

/// How many positions `S` holds at position 20, as its `doc_metadata`
/// answers: a count no state these cells restore has.
const HELD: u64 = 9;

/// A `doc_metadata` answer for `S` at position 20: a private draft of the
/// person's, holding [`HELD`] positions, no marker.
fn metadata(published: bool) -> Value {
    json!({"resp": "doc_metadata", "as_of": 20, "docs": [{"doc": S, "published": published, "owner": ACCOUNT, "merge": null, "own_count": HELD.to_string()}]})
}

/// The ispans a restore's write places, read off its frame: the one change it
/// carries, over every position the draft held at the first read.
fn placed_whole(write: &Value) -> &Value {
    let changes = write["changes"].as_array().expect("the write's `changes`");
    assert_eq!(changes.len(), 1, "one change: {write}");
    assert_eq!((&changes[0]["at"], &changes[0]["width"]), (&frames::place(1), &json!(HELD.to_string())), "over every position the draft held: {write}");
    assert!(write.get("ispans").is_none(), "no whole list beside the changes: {write}");
    &changes[0]["ispans"]
}

// ── the mapping ──────────────────────────────────────────────────────────

/// An ispan a record covers whole comes back as the published span, its origin
/// the trunk; one covered at its head, its tail or its middle is split into
/// the mapped piece and the pieces kept as read.
#[test]
fn a_covered_ispan_is_mapped_whole_or_split_at_the_records_edges() {
    let state = vec![ispan(S, 1, 11)];
    let whole = [record(S, 1, span(S, 1, 11), span(E, 20, 11))];
    assert_eq!(mapped(&state, &whole), vec![ispan(E, 20, 11)]);
    assert_eq!(covered(&state, &whole), 11);
    let head = [record(S, 1, span(S, 1, 4), span(E, 20, 4))];
    assert_eq!(mapped(&state, &head), vec![ispan(E, 20, 4), ispan(S, 5, 7)]);
    assert_eq!(covered(&state, &head), 4);
    let tail = [record(S, 1, span(S, 8, 4), span(E, 30, 4))];
    assert_eq!(mapped(&state, &tail), vec![ispan(S, 1, 7), ispan(E, 30, 4)]);
    let middle = [record(S, 1, span(S, 4, 3), span(E, 40, 3))];
    assert_eq!(mapped(&state, &middle), vec![ispan(S, 1, 3), ispan(E, 40, 3), ispan(S, 7, 5)]);
    assert_eq!(covered(&state, &middle), 3);
}

/// Two adjoining records whose published spans are I-adjacent map to one
/// ispan; two whose spans lie apart map to two, in the state's order.
#[test]
fn adjoining_records_merge_where_their_published_spans_adjoin() {
    let state = vec![ispan(S, 1, 11)];
    let adjoining = [record(S, 1, span(S, 1, 5), span(E, 20, 5)), record(S, 2, span(S, 6, 6), span(E, 25, 6))];
    assert_eq!(mapped(&state, &adjoining), vec![ispan(E, 20, 11)]);
    assert_eq!(covered(&state, &adjoining), 11);
    let apart = [record(S, 1, span(S, 1, 5), span(E, 20, 5)), record(S, 2, span(S, 6, 6), span(E, 40, 6))];
    assert_eq!(mapped(&state, &apart), vec![ispan(E, 20, 5), ispan(E, 40, 6)]);
}

/// An ispan of an origin no record names passes through unchanged, in its
/// place; a record on another chain touches nothing; no records is the
/// state itself.
#[test]
fn ispans_no_record_names_pass_through_in_order() {
    let state = vec![ispan(Z, 1, 5), ispan(S, 1, 3), ispan(S, 20, 3)];
    let records = [record(S, 1, span(S, 1, 3), span(E, 7, 3)), record(E, 2, span(E, 1, 50), span(E, 60, 50))];
    assert_eq!(mapped(&state, &records), vec![ispan(Z, 1, 5), ispan(E, 7, 3), ispan(S, 20, 3)]);
    assert_eq!(covered(&state, &records), 3);
    assert_eq!(mapped(&state, &[]), state);
    assert_eq!(covered(&state, &[]), 0);
}

// ── the mapping of images ────────────────────────────────────────────────

/// A member of `E`'s chain, whose own words a deposit naming it mints under
/// its chain, `M.0.1`.
const M: &str = "1.0.1.0.64.1";

/// Returns an `image` answer as of 12 holding `ispans`, each an I-address
/// prefix, a first ordinal and a width, in V order.
fn ispans_at(ispans: &[(&str, u64, u64)]) -> Value {
    let ispans: Vec<Value> = ispans.iter().map(|(prefix, first, width)| json!({"i_start": format!("{prefix}.{first}"), "width": width.to_string()})).collect();
    json!({"resp": "ispans", "as_of": 12, "ispans": ispans})
}

/// Returns the image of `ispans`, as [`ispans_at`] takes them, decoded as a
/// board's answer is.
fn image(ispans: &[(&str, u64, u64)]) -> Image {
    whole_image(&ispans_at(ispans)).expect("an image")
}

/// A draft ispan a record covers in part comes back as the trunk's span where
/// the record covers it and as its own words around it; a window no record
/// names, and an ispan minted under a member's chain, keep their own prefixes —
/// the member's never spelled as its trunk's, as the merge's ispans spell it;
/// the ordinals are tiled again from 1, the extent unchanged (the mutants
/// that map through the merge's ispans, keep the old ordinals, or drop an ispan
/// answer another image).
#[test]
fn an_image_is_mapped_at_its_own_spelling_and_tiled_again_from_one() {
    let (s, z, e, m) = (format!("{S}.0.1"), format!("{Z}.0.1"), format!("{E}.0.1"), format!("{M}.0.1"));
    let before = image(&[(&s, 1, 10), (&z, 1, 4), (&m, 7, 3)]);
    let records = [record(S, 1, span(S, 3, 5), span(E, 20, 5))];
    let after = mapped_image(&before, &records).expect("mapped");
    assert_eq!(after, image(&[(&s, 1, 2), (&e, 20, 5), (&s, 8, 3), (&z, 1, 4), (&m, 7, 3)]));
    assert_eq!(after.ispans().iter().map(|ispan| ispan.ordinal).collect::<Vec<_>>(), [1, 3, 8, 11, 15], "tiled again from 1");
    assert_eq!((after.extent(), before.extent()), (17, 17), "the extent unchanged");
    assert_eq!(after.ispans()[4].prefix, m, "the member's own chain, never its trunk's");
}

/// Two mapped pieces I-adjacent on one chain are one ispan, and so are a
/// mapped piece and an ispan of the trunk's words beside it; an image no record
/// touches comes back equal (a board answers I-adjacent ispans joined).
#[test]
fn mapped_pieces_adjacent_on_one_chain_are_one_ispan_and_an_untouched_image_is_itself() {
    let (s, z, e) = (format!("{S}.0.1"), format!("{Z}.0.1"), format!("{E}.0.1"));
    let adjoining = [record(S, 1, span(S, 1, 4), span(E, 20, 4)), record(S, 2, span(S, 5, 6), span(E, 24, 6))];
    assert_eq!(mapped_image(&image(&[(&s, 1, 10)]), &adjoining), Ok(image(&[(&e, 20, 10)])));
    let beside = image(&[(&s, 1, 4), (&e, 24, 6)]);
    assert_eq!(mapped_image(&beside, &adjoining[..1]), Ok(image(&[(&e, 20, 10)])), "the re-minted words and the trunk's beside them");
    let untouched = image(&[(&z, 1, 5), (&s, 1, 3), (&e, 40, 2)]);
    assert_eq!(mapped_image(&untouched, &[]), Ok(untouched.clone()));
    assert_eq!(mapped_image(&untouched, &[record(S, 1, span(S, 50, 4), span(E, 7, 4))]), Ok(untouched.clone()), "a record of positions it does not hold");
    assert_eq!(mapped_image(&Image::default(), &adjoining), Ok(Image::default()));
}

/// A record mapping words past the largest ordinal is the board's fault,
/// faced, never a panic or a wrapped sum: at the piece's first I-address,
/// and at its last.
#[test]
fn a_record_mapping_past_the_largest_ordinal_is_faced_and_maps_nothing() {
    let s = format!("{S}.0.1");
    let faced = |answer: Result<Image, Halt>| matches!(answer, Err(Halt::Halt(face)) if face.state.contains("past the largest ordinal") && face.act.contains("board fault"));
    let first = [record(S, 1, span(S, 1, 10), span(E, u64::MAX, 10))];
    assert!(faced(mapped_image(&image(&[(&s, 5, 1)]), &first)), "the offset past the range");
    let last = [record(S, 1, span(S, 1, 10), span(E, u64::MAX - 3, 10))];
    assert!(faced(mapped_image(&image(&[(&s, 1, 10)]), &last)), "the piece's last I-address past the range");
    assert!(mapped_image(&image(&[(&s, 1, 4)]), &last).is_ok(), "within the range, mapped");
}

/// The records of several images are read at once, each span asked once.
///
/// Each origin's spans of both images go in one four-set query, in ispan
/// order, a span two images hold asked once; a hit homed in another account
/// than the origin's is never read, the origin's own hits are read in one
/// list, one of another type is read and
/// dropped, and a record is kept once; images holding no ispan read nothing;
/// the death signal at the query and at a link's read is the typed session
/// end (the mutants that read per image, or keep a span twice, ask another
/// query).
#[test]
fn the_records_of_several_images_are_read_at_once_each_span_asked_once() {
    let (s, z) = (format!("{S}.0.1"), format!("{Z}.0.1"));
    let (mark, draft) = (image(&[(&s, 1, 11), (&z, 1, 4)]), image(&[(&s, 1, 11), (&s, 20, 3)]));
    let fake = scripted();
    let found = records(&fake::board(&fake), &token(), &[&mark, &draft]).expect("the records");
    assert_eq!(found, vec![record(S, 1, span(S, 1, 11), span(E, 20, 11))]);
    let log = ["POST /op find_links_ftt", "POST /op read_link", "POST /op find_links_ftt", "POST /op read_link"];
    assert_eq!(fake.log(), log, "one query per origin, and its hits of the origin's account read in one list");
    let reads = served(&fake);
    assert_eq!(reads[0].2["q"]["home"], frames::unit_span(S));
    assert_eq!(reads[0].2["q"]["from"], json!([frames::i_span(&format!("{s}.1"), 11), frames::i_span(&format!("{s}.20"), 3)]), "each span once");
    assert_eq!(reads[1].2["links"], json!([format!("{S}.0.2.1"), format!("{S}.0.2.2")]), "S's hits in one list, the other account's hit judged off its address and never read");
    assert_eq!((&reads[2].2["q"]["home"], &reads[2].2["q"]["from"]), (&frames::unit_span(Z), &json!([frames::i_span(&format!("{z}.1"), 4)])), "Z's own query");
    assert_eq!(reads[3].2["links"], json!([format!("{Z}.0.2.9")]), "Z's hit read in Z's account, the person's hits not again");
    assert_eq!(records(&fake::board(&Fake::unread()), &token(), &[&Image::default(), &Image::default()]), Ok(Vec::new()), "no ispan: nothing read");
    for n in 1..=2 {
        let dying = dying_at(n);
        let answer = records(&fake::board(&dying), &token(), &[&mark, &draft]);
        assert!(matches!(&answer, Err(Refusal::SessionEnded(Halt::Halt(face))) if face.act == OnEnd::Rerun.act()), "the death at read {n}: {answer:?}");
    }
}

/// The edition `Z`'s owner published `Z`'s words into, of `Z`'s account.
const F: &str = "1.0.2.0.64";

/// Returns the answer to a records' read over `S`, `Z`, `E` and `F`.
///
/// Each query is answered by its `home` — `S`'s by `S.0.2.1`, `Z`'s by
/// `z_hits`, and `E`'s and `F`'s by none, as a board answers a home that
/// holds no record, or one the reader may not read — and each link is read
/// as a record: `S`'s of `S`'s first eleven positions as `E`'s twentieth on,
/// any other of `Z`'s first four as `F`'s thirtieth on. `None` for another
/// frame.
fn by_home(req: &Request, z_hits: &[String]) -> Option<Response> {
    let f = fake::frame(req);
    match f["op"].as_str()? {
        "find_links_ftt" => {
            let home = &f["q"]["home"];
            let hits = if *home == frames::unit_span(S) {
                vec![format!("{S}.0.2.1")]
            } else if *home == frames::unit_span(Z) {
                z_hits.to_vec()
            } else {
                Vec::new()
            };
            Some(fake::json(200, json!({"resp": "addrs", "as_of": 20, "addrs": hits})))
        }
        "read_link" => {
            let entries: Vec<Value> = f["links"]
                .as_array()?
                .iter()
                .map(|link| {
                    let (from, to, width) = match link.as_str() {
                        Some(a) if a.starts_with(S) => (format!("{S}.0.1.1"), format!("{E}.0.1.20"), 11),
                        _ => (format!("{Z}.0.1.1"), format!("{F}.0.1.30"), 4),
                    };
                    let slots = json!([[frames::i_span(&from, width)], [frames::i_span(&to, width)], frames::unit_span(T_CORRESPONDENCE)]);
                    json!({"at": 15, "link": {"slots": slots}, "time": null, "time_from": null})
                })
                .collect();
            Some(fake::json(200, json!({"resp": "link_value", "as_of": 20, "links": entries})))
        }
        _ => None,
    }
}

/// Returns the fake board of [`by_home`], answering no other frame.
fn homed(z_hits: Vec<String>) -> Arc<Fake> {
    Fake::new(move |req: &Request| by_home(req, &z_hits).unwrap_or_else(|| panic!("the records' read sent another frame: {}", fake::frame(req))))
}

/// Returns the homes the records' read queried and the links it read.
///
/// Each list is in the order the reads were made.
fn asked(fake: &Fake) -> (Vec<Value>, Vec<Value>) {
    let reads = served(fake);
    let homes = reads.iter().filter(|(_, _, f)| f["op"] == "find_links_ftt").map(|(_, _, f)| f["q"]["home"].clone()).collect();
    let links = reads.iter().filter(|(_, _, f)| f["op"] == "read_link").flat_map(|(_, _, f)| f["links"].as_array().cloned().unwrap_or_default()).collect();
    (homes, links)
}

/// Another account's words map through its owner's record (skep #1120).
///
/// A mark holds the words of the person's draft `S` and of `Z`, a draft of
/// the account `1.0.2`; each draft was published since, `S`'s words into `E`
/// and `Z`'s into `F`, so the draft as it stands holds the published words.
/// Every origin of the two images is queried once, in ispan order, and `Z`'s
/// record — homed in `Z`, so held to `Z`'s account, never the person's — is
/// read and kept beside `S`'s, so the two images map onto one (the mutants
/// that read the person's origins alone, or hold `Z`'s hits to another
/// account than `Z`'s, keep `S`'s record alone and leave `Z`'s words
/// apart).
#[test]
fn a_foreign_origins_words_map_through_its_owners_record() {
    let (s, z, e, f) = (format!("{S}.0.1"), format!("{Z}.0.1"), format!("{E}.0.1"), format!("{F}.0.1"));
    let (mark, draft) = (image(&[(&s, 1, 11), (&z, 1, 4)]), image(&[(&e, 20, 11), (&f, 30, 4)]));
    let fake = homed(vec![format!("{Z}.0.2.1")]);
    let found = records(&fake::board(&fake), &token(), &[&mark, &draft]).expect("the records");
    assert_eq!(found, vec![record(S, 1, span(S, 1, 11), span(E, 20, 11)), record(Z, 1, span(Z, 1, 4), span(F, 30, 4))], "Z's record kept, held to Z's account");
    let (homes, links) = asked(&fake);
    assert_eq!(homes, [S, Z, E, F].map(frames::unit_span), "one query per origin, in ispan order");
    assert_eq!(links, [json!(format!("{S}.0.2.1")), json!(format!("{Z}.0.2.1"))], "each kept hit read once");
    assert_eq!(mapped_image(&mark, &found), Ok(draft.clone()), "the mark maps onto the draft as it stands");
    assert_eq!(mapped_image(&draft, &found), Ok(draft), "the published words map to themselves");
}

/// A record not homed in its origin's account is never read.
///
/// `Z`'s query answers a link homed in a document of a third account,
/// `1.0.3`: judged off its address against `Z`'s account, it is never read,
/// no record of `Z`'s is kept, and `Z`'s ispan maps to itself (the mutant that
/// holds each hit to its own home's account reads the link and keeps it).
#[test]
fn a_record_not_homed_in_its_origins_account_is_not_kept() {
    let (s, z, e) = (format!("{S}.0.1"), format!("{Z}.0.1"), format!("{E}.0.1"));
    let mark = image(&[(&s, 1, 11), (&z, 1, 4)]);
    let fake = homed(vec!["1.0.3.0.5.0.2.1".to_string()]);
    let found = records(&fake::board(&fake), &token(), &[&mark]).expect("the records");
    assert_eq!(found, vec![record(S, 1, span(S, 1, 11), span(E, 20, 11))], "S's record alone");
    assert_eq!(asked(&fake), (vec![frames::unit_span(S), frames::unit_span(Z)], vec![json!(format!("{S}.0.2.1"))]), "the third account's link never read");
    assert_eq!(mapped_image(&mark, &found), Ok(image(&[(&e, 20, 11), (&z, 1, 4)])), "Z's ispan as read");
}

/// Returns the fake board of a restore of `S` whose state as of 12 holds
/// `state`, each ispan as [`ispans_at`] takes it.
///
/// The records' reads are [`by_home`]'s, `Z`'s query answered `z_hits`,
/// and the write is answered `write`.
fn holding_z(state: &[(&str, u64, u64)], z_hits: Vec<String>, write: Value) -> Arc<Fake> {
    let extent: u64 = state.iter().map(|(_, _, width)| width).sum();
    let state = ispans_at(state);
    Fake::new(move |req: &Request| {
        by_home(req, &z_hits).unwrap_or_else(|| match (req.path.as_str(), fake::frame(req)["op"].as_str().unwrap_or("?")) {
            ("/op", "doc_metadata") => fake::json(200, metadata(false)),
            ("/op-at", "retrieve_doc_v_span_set") => fake::json(200, json!({"resp": "span_set", "as_of": 12, "set": [{"start": "1.1", "width": format!("0.{extent}")}]})),
            ("/op-at", "image") => fake::json(200, state.clone()),
            ("/op", "set_arrangement") => fake::json(200, write.clone()),
            other => panic!("the restore sent a frame the fake does not answer: {other:?}"),
        })
    })
}

/// The restore maps another account's words through its owner's record.
///
/// A state holding the words of the person's draft `S` and of `Z`, a draft
/// of the account `1.0.2` the person reads, while each draft's record
/// stands — `S`'s words published into `E`, and `Z`'s into `F` by `Z`'s
/// owner — reads the records with one query per origin, in ispan order, `Z`'s
/// hit read in `Z`'s account, and writes both as the published words they
/// became, fifteen positions covered (the mutant that reads the person's
/// origins alone queries `S` alone and writes `Z`'s words as the state held
/// them, where the board's fence takes them for words `Z` already
/// published).
#[test]
fn the_restore_maps_another_accounts_words_through_its_owners_record() {
    let (s, z, e, f) =
        (format!("{S}.0.1"), format!("{Z}.0.1"), format!("{E}.0.1"), format!("{F}.0.1"));
    let fake = holding_z(
        &[(&s, 1, 11), (&z, 1, 4)],
        vec![format!("{Z}.0.2.1")],
        json!({"resp": "ack", "at": 21}),
    );
    let board = fake::board(&fake);
    let p = past(&board, &token(), &a(S), 12).expect("the past read");
    assert_eq!(p.written, image(&[(&e, 20, 11), (&f, 30, 4)]), "Z's words written as the words its owner published");
    assert_eq!((p.covered(), p.extent()), (15, 15));
    let links = vec![json!(format!("{S}.0.2.1")), json!(format!("{Z}.0.2.1"))];
    assert_eq!(asked(&fake), (vec![frames::unit_span(S), frames::unit_span(Z)], links), "one query per origin in ispan order, Z's hit read in Z's account");
    restore(&board, &token(), &p).expect("restored");
    let (_, _, write) = served(&fake).pop().expect("the write");
    assert_eq!(*placed_whole(&write), json!([frames::shot_ispan(E, &format!("{e}.20"), 11), frames::shot_ispan(F, &format!("{f}.30"), 4)]));
}

/// The board's `withheld` at a restore's write, naming `Z`.
fn z_withheld() -> Value {
    json!({"resp": "rejected", "code": "withheld", "disposition": "reorder", "op": "set_arrangement", "site": {"addr": Z}})
}

/// Another account's words no record is answered for are written as read.
///
/// `Z`'s query answers no hit, as the board answers a reader for a draft it
/// may not read, every link homed there withheld from it: `Z`'s ispan is
/// written as the state held it and no link of `Z`'s is read, nothing
/// refused at the reads. The board's `withheld` at the write, naming `Z`,
/// is [`Refusal::WindowWithheld`] naming `Z` and its words at 12–15 of the
/// state, after `S`'s eleven (the mutant that answers the restored draft in
/// place of the board's site names `S` and its words at 1–11).
#[test]
fn another_accounts_words_with_no_record_answered_are_written_as_read() {
    let (s, z, e) = (format!("{S}.0.1"), format!("{Z}.0.1"), format!("{E}.0.1"));
    let fake = holding_z(&[(&s, 1, 11), (&z, 1, 4)], Vec::new(), z_withheld());
    let board = fake::board(&fake);
    let p = past(&board, &token(), &a(S), 12).expect("the past read");
    assert_eq!(p.state, vec![ispan(S, 1, 11), ispan(Z, 1, 4)]);
    assert_eq!(p.written, image(&[(&e, 20, 11), (&z, 1, 4)]), "Z's words as the state held them");
    assert_eq!(asked(&fake), (vec![frames::unit_span(S), frames::unit_span(Z)], vec![json!(format!("{S}.0.2.1"))]), "Z queried, no link of Z's read");
    assert_eq!(
        restore(&board, &token(), &p),
        Err(Refusal::WindowWithheld { origin: a(Z), positions: vec![(12, 4)] })
    );
    assert_eq!(served(&fake).pop().map(|(_, _, f)| placed_whole(&f)[1].clone()), Some(frames::shot_ispan(Z, &format!("{z}.1"), 4)), "the write sent Z's ispan as read");
}

/// The words a restore's `withheld` names are the stretches of the state
/// the write sends that the named document's ispans fill.
///
/// The state holds `Z`'s words, no record of them answered, in two
/// stretches with `S`'s eleven words between: the first two ispans of `Z`
/// back to back but not I-adjacent, so the image keeps them two ispans, and
/// one ispan after `S`'s. The refusal names `Z` at 1–5 and 17–20, counted from
/// 1, `S`'s words mapped to `E`'s never among them (the mutants that count
/// from 0, join across `S`'s ispan, or leave `Z`'s two ispans apart answer
/// another list).
#[test]
fn a_restores_withheld_names_each_stretch_of_the_documents_words_in_the_state() {
    let (s, z, e) = (format!("{S}.0.1"), format!("{Z}.0.1"), format!("{E}.0.1"));
    let fake =
        holding_z(&[(&z, 1, 2), (&z, 10, 3), (&s, 1, 11), (&z, 5, 4)], Vec::new(), z_withheld());
    let board = fake::board(&fake);
    let p = past(&board, &token(), &a(S), 12).expect("the past read");
    assert_eq!(
        p.written,
        image(&[(&z, 1, 2), (&z, 10, 3), (&e, 20, 11), (&z, 5, 4)]),
        "Z's three ispans as read, S's words as E's"
    );
    assert_eq!(
        restore(&board, &token(), &p),
        Err(Refusal::WindowWithheld { origin: a(Z), positions: vec![(1, 5), (17, 4)] })
    );
}

/// A restore's `withheld` naming no document is the board's refusal
/// verbatim.
///
/// The wire names the origin on every `withheld`: an answer with no `site`,
/// or one whose `site.addr` is no address, names none, and the restore types
/// none in its place — never the restored draft, whose own words the board
/// never consults (the mutant that names it answers `WindowWithheld` naming
/// `S`). The restore reaches `judge` directly, never through the
/// take-backs' `send`, so this cell alone holds the check in `judge`.
#[test]
fn a_restores_withheld_naming_no_document_is_the_boards_refusal_verbatim() {
    let (s, z) = (format!("{S}.0.1"), format!("{Z}.0.1"));
    for site in [None, Some(json!({"addr": "x"}))] {
        let mut answer = z_withheld();
        let rejection = answer.as_object_mut().expect("a rejection");
        match site.clone() {
            Some(named) => rejection.insert("site".to_string(), named),
            None => rejection.remove("site"),
        };
        let fake = holding_z(&[(&s, 1, 11), (&z, 1, 4)], Vec::new(), answer);
        let board = fake::board(&fake);
        let p = past(&board, &token(), &a(S), 12).expect("the past read");
        let err = restore(&board, &token(), &p).expect_err("withheld");
        let Refusal::Halt(Halt::Refused(verbatim)) = &err else {
            panic!("{site:?}: {err:?}")
        };
        assert_eq!(
            (verbatim.code.as_str(), verbatim.detail.as_deref()),
            ("withheld", None),
            "{site:?}"
        );
    }
}

// ── the reads and the one write ──────────────────────────────────────────

/// The fake board: `S` at position 20 holding fourteen positions in two
/// ispans as of 12, one record in `S` naming its first eleven as `E`'s
/// twentieth on, a hit in another account's home, a hit of another type,
/// and the write acknowledged at 21.
fn scripted() -> Arc<Fake> {
    Fake::new(answer)
}

/// The fake board of [`scripted`], the session dying before its `n`-th
/// request is answered: that answer carries the death signal.
fn dying_at(n: usize) -> Arc<Fake> {
    let served = AtomicUsize::new(0);
    Fake::new(move |req: &Request| if served.fetch_add(1, Ordering::SeqCst) + 1 == n { fake::closed() } else { answer(req) })
}

/// The answer of [`scripted`]'s board to one request.
fn answer(req: &Request) -> Response {
    let f = fake::frame(req);
    match (req.path.as_str(), f["op"].as_str().unwrap_or("?")) {
        ("/op", "doc_metadata") => fake::json(200, metadata(false)),
        ("/op-at", "retrieve_doc_v_span_set") => fake::json(200, json!({"resp": "span_set", "as_of": 12, "set": [{"start": "1.1", "width": "0.14"}]})),
        ("/op-at", "image") => fake::json(200, json!({"resp": "ispans", "as_of": 12, "ispans": [{"i_start": format!("{S}.0.1.1"), "width": "11"}, {"i_start": format!("{S}.0.1.20"), "width": "3"}]})),
        ("/op", "find_links_ftt") => fake::json(200, json!({"resp": "addrs", "as_of": 20, "addrs": [format!("{S}.0.2.1"), format!("{Z}.0.2.9"), format!("{S}.0.2.2")]})),
        ("/op", "read_link") => {
            let entries: Vec<Value> = f["links"]
                .as_array()
                .expect("a list of links")
                .iter()
                .map(|link| {
                    let ty = if *link == format!("{S}.0.2.1") { frames::unit_span(T_CORRESPONDENCE) } else { frames::unit_span("1.1.0.1.0.1.0.3.13") };
                    json!({"at": 15, "link": {"slots": [[frames::i_span(&format!("{S}.0.1.1"), 11)], [frames::i_span(&format!("{E}.0.1.20"), 11)], ty]}, "time": null, "time_from": null})
                })
                .collect();
            fake::json(200, json!({"resp": "link_value", "as_of": 20, "links": entries}))
        }
        ("/op", "set_arrangement") => fake::json(200, json!({"resp": "ack", "at": 21})),
        other => panic!("the restore sent a frame the fake does not answer: {other:?}"),
    }
}

/// Returns the fake board of a draft `S` whose state as of 12 holds
/// `extent` positions.
///
/// `region(from, width)` is the `image` answer of a region of the state,
/// `hits` the records' query's addresses and `link` every record's read;
/// the write is acknowledged at 21.
fn holding(extent: u64, region: impl Fn(u64, u64) -> Value + Send + Sync + 'static, hits: Vec<String>, link: Value) -> Arc<Fake> {
    Fake::new(move |req: &Request| {
        let f = fake::frame(req);
        // The region's first ordinal, `1.from`, and its width, `0.width`.
        let part = |key: &str, lead: &str| f["region"][0][key].as_str().and_then(|s| s.strip_prefix(lead)?.parse::<u64>().ok());
        match (req.path.as_str(), f["op"].as_str().unwrap_or("?")) {
            ("/op", "doc_metadata") => fake::json(200, metadata(false)),
            ("/op-at", "retrieve_doc_v_span_set") => fake::json(200, json!({"resp": "span_set", "as_of": 12, "set": [{"start": "1.1", "width": format!("0.{extent}")}]})),
            ("/op-at", "image") => fake::json(200, region(part("start", "1.").expect("a region"), part("width", "0.").expect("a width"))),
            ("/op", "find_links_ftt") => fake::json(200, json!({"resp": "addrs", "as_of": 20, "addrs": hits})),
            ("/op", "read_link") => fake::json(200, link.clone()),
            ("/op", "set_arrangement") => fake::json(200, json!({"resp": "ack", "at": 21})),
            other => panic!("the restore sent a frame the fake does not answer: {other:?}"),
        }
    })
}

/// The frames the fake served, each as the board read it: an `/op-at`
/// body's inner frame beside its position, an `/op` frame whole.
fn served(fake: &Fake) -> Vec<(String, Option<u64>, Value)> {
    fake.sent
        .lock()
        .unwrap()
        .iter()
        .map(|(_, req)| {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            (req.path.clone(), body["at"].as_u64().filter(|_| req.path == "/op-at"), fake::frame(req))
        })
        .collect()
}

/// THE READS IN ORDER — the metadata at the head, the extent and the image
/// as of `at`, the records at the head (one query, home-constrained, over
/// the state's spans; the other account's hit never read; the hit of
/// another type read and dropped) — the state, the written image and its
/// core ispans, and the count; then THE ONE WRITE: the written ispans, `as_of`
/// the first read's position, no head, no base, no merge, the id naming the
/// draft and the two positions.
#[test]
fn the_reads_run_in_order_and_the_one_write_sends_the_mapped_state() {
    let fake = scripted();
    let board = fake::board(&fake);
    let p = past(&board, &token(), &a(S), 12).expect("the past read");
    assert_eq!(p.state, vec![ispan(S, 1, 11), ispan(S, 20, 3)]);
    assert_eq!(p.written, image(&[(&format!("{E}.0.1"), 20, 11), (&format!("{S}.0.1"), 20, 3)]), "the image the write sends, mapped");
    assert_eq!(p.sent, vec![ispan(E, 20, 11), ispan(S, 20, 3)], "the first eleven come back as E's words, the trunk their origin");
    assert_eq!((p.at, p.as_of, p.records.len(), p.covered(), p.extent(), p.marker.is_none()), (12, 20, 1, 11, 14, true));
    assert_eq!(fake.log(), ["POST /op doc_metadata", "POST /op-at retrieve_doc_v_span_set", "POST /op-at image", "POST /op find_links_ftt", "POST /op read_link"]);
    let reads = served(&fake);
    assert_eq!(reads.iter().filter_map(|(_, at, _)| *at).collect::<Vec<_>>(), [12, 12], "the state read as of `at`, nothing else at a position");
    let query = &reads[3].2["q"];
    assert_eq!(query["home"], frames::unit_span(S));
    assert_eq!(query["from"], json!([frames::i_span(&format!("{S}.0.1.1"), 11), frames::i_span(&format!("{S}.0.1.20"), 3)]));
    assert_eq!((query["to"].as_str(), query["ty"].clone()), (Some("any"), frames::unit_span(T_CORRESPONDENCE)));
    assert_eq!(reads[4].2["links"], json!([format!("{S}.0.2.1"), format!("{S}.0.2.2")]), "the draft's own hits in one list; the other account's hit is judged off its address and never read");
    let restored = restore(&board, &token(), &p).expect("restored");
    assert_eq!(restored, Restored { draft: a(S), at: 12, position: 21 });
    let (path, at, write) = served(&fake).pop().expect("the write");
    assert_eq!((path.as_str(), at), ("/op", None));
    let ispans = [frames::shot_ispan(E, &format!("{E}.0.1.20"), 11), frames::shot_ispan(S, &format!("{S}.0.1.20"), 3)];
    let whole = frames::placed(1, HELD, &ispans);
    assert_eq!(write, json!({"op": "set_arrangement", "doc": S, "as_of": 20, "changes": [whole], "id": format!("restore:{S}:12:20.arrangement")}), "one change over every position the draft held; no head, no base, no merge");
}

/// A member's own words are written under the member's chain.
///
/// A deposit naming `M` is minted under `M`'s chain, and a draft staged
/// from `M` holds it I-adjacent to the trunk's words: the core's ispans join
/// the two as one ispan of `E`, and the write sends each ispan as itself, its
/// `origin` the document that minted it (the mutants that spell the write
/// from the core's ispans, map through them, or state the trunk as the
/// member's origin send another frame).
#[test]
fn a_members_own_words_are_written_under_the_members_chain() {
    let (e, m) = (format!("{E}.0.1"), format!("{M}.0.1"));
    let held = ispans_at(&[(&e, 1, 2), (&m, 3, 1)]);
    let fake = holding(3, move |_, _| held.clone(), Vec::new(), Value::Null);
    let board = fake::board(&fake);
    let p = past(&board, &token(), &a(S), 12).expect("the past read");
    assert_eq!((p.state.clone(), p.sent.clone()), (vec![ispan(E, 1, 3)], vec![ispan(E, 1, 3)]), "the premise: the core's ispans spell the member's word as the trunk's");
    assert_eq!(p.written, image(&[(&e, 1, 2), (&m, 3, 1)]), "each ispan on the chain that minted it");
    restore(&board, &token(), &p).expect("restored");
    let (_, _, write) = served(&fake).pop().expect("the write");
    assert_eq!(*placed_whole(&write), json!([frames::shot_ispan(E, &format!("{e}.1"), 2), frames::shot_ispan(M, &format!("{m}.3"), 1)]));
}

/// A state is refused at the cap counted on the ispans its write would send.
///
/// The trunk's words and a member's alternate I-adjacent, one core ispan of
/// `E` and one written ispan more than a write may place, read whole in pages
/// past the board's ispan budget, each through `/op-at`: [`Refusal::OverCap`]
/// with the written count, nothing sent (the mutant that counts the core's
/// ispans answers the state; the one that takes the first page for the image
/// counts 4,096 and sends it).
#[test]
fn a_state_whose_written_ispans_pass_the_cap_is_refused_however_few_its_core_ispans() {
    let (e, m) = (format!("{E}.0.1"), format!("{M}.0.1"));
    let region = move |from: u64, width: u64| {
        let page = width.min(MAX_IMAGE_ISPANS as u64);
        let ispans: Vec<(&str, u64, u64)> = (from..from + page).map(|p| (if p % 2 == 1 { e.as_str() } else { m.as_str() }, p, 1)).collect();
        let mut answer = ispans_at(&ispans);
        // Past the budget: the page under its own `resp`, and the go-on.
        if width > page {
            answer["resp"] = json!("image_page");
            answer["next"] = json!({"at": (from + page).to_string(), "surface": S, "arranged_at": null});
        }
        answer
    };
    let fake = holding(SHOT_ISPAN_CAP as u64 + 1, region, Vec::new(), Value::Null);
    assert_eq!(past(&fake::board(&fake), &token(), &a(S), 12), Err(Refusal::OverCap { ispans: SHOT_ISPAN_CAP + 1, cap: SHOT_ISPAN_CAP }));
    let pages = (SHOT_ISPAN_CAP + 1).div_ceil(MAX_IMAGE_ISPANS);
    let mut reads = vec!["POST /op doc_metadata", "POST /op-at retrieve_doc_v_span_set"];
    reads.extend(std::iter::repeat_n("POST /op-at image", pages));
    reads.push("POST /op find_links_ftt");
    assert_eq!(fake.log(), reads, "the image read in pages past the budget, each at the position; nothing sent");
}

/// A board's record mapping the state past the largest ordinal is faced.
///
/// It is the board's fault, faced at the read before any core ispan is mapped
/// through the record, never a panic or a wrapped sum (SP-19; the mutant
/// that maps the core's ispans first panics).
#[test]
fn a_record_mapping_the_state_past_the_range_is_faced_at_the_read() {
    let s = format!("{S}.0.1");
    let held = ispans_at(&[(&s, 5, 3)]);
    let to = frames::i_span(&format!("{E}.0.1.{}", u64::MAX - 2), 11);
    let link = json!({"resp": "link_value", "as_of": 20, "links": [{"at": 15, "link": {"slots": [[frames::i_span(&format!("{s}.1"), 11)], [to], frames::unit_span(T_CORRESPONDENCE)]}, "time": null, "time_from": null}]});
    let fake = holding(3, move |_, _| held.clone(), vec![format!("{S}.0.2.1")], link);
    let answer = past(&fake::board(&fake), &token(), &a(S), 12);
    assert!(
        matches!(&answer, Err(Refusal::Halt(Halt::Halt(face))) if face.state.contains("past the largest ordinal") && face.act.contains("board fault") && face.act.contains("written")),
        "{answer:?}"
    );
    assert_eq!(fake.log().last().map(String::as_str), Some("POST /op read_link"), "nothing read or sent past the record");
}

/// A position at or past the draft's own is refused before any read at a
/// position: the one `doc_metadata` read, nothing on `/op-at`, nothing
/// sent.
#[test]
fn a_position_at_or_past_the_drafts_own_is_refused_before_any_read_at_a_position() {
    let fake = Fake::new(|req: &Request| {
        assert_eq!(req.path, "/op", "a read at a position: {}", req.path);
        assert_eq!(fake::frame(req)["op"], "doc_metadata", "another read: {}", fake::frame(req));
        fake::json(200, metadata(false))
    });
    let board = fake::board(&fake);
    for at in [20, 21, 1_000] {
        assert_eq!(past(&board, &token(), &a(S), at), Err(Refusal::NotPast { draft: a(S), at, current: 20 }));
    }
    assert_eq!(fake.log().len(), 3, "one read each");
    let said = Refusal::NotPast { draft: a(S), at: 20, current: 20 }.to_string();
    assert!(said.contains("position 20") && said.contains("nothing was read or sent"), "{said}");
}

/// A published document is refused at the one read, nothing else read.
#[test]
fn a_published_document_is_refused_at_the_one_read() {
    let fake = Fake::new(|_: &Request| fake::json(200, metadata(true)));
    let board = fake::board(&fake);
    assert_eq!(past(&board, &token(), &a(S), 3), Err(Refusal::Published { doc: a(S) }));
    assert_eq!(fake.log(), ["POST /op doc_metadata"]);
}

/// THE SESSION'S END (skep #812): the death signal at each of the reads —
/// the metadata at the head, the extent and the image at the position, the
/// records' find and the one list its links are read in — and at the one write is
/// `Refusal::SessionEnded`, nothing asked past it, its face naming the
/// session's end and saying to run this again: nothing was restored.
#[test]
fn a_death_at_any_read_or_at_the_write_is_the_typed_session_end() {
    let ended = |answer: &Result<(), Refusal>| matches!(answer, Err(Refusal::SessionEnded(Halt::Halt(face))) if face.state.starts_with("the session ended while") && face.act == OnEnd::Rerun.act());
    let reads = scripted();
    past(&fake::board(&reads), &token(), &a(S), 12).expect("the past read");
    assert_eq!(reads.log().len(), 5, "the premise: five reads");
    for n in 1..=5 {
        let fake = dying_at(n);
        let answer = past(&fake::board(&fake), &token(), &a(S), 12).map(drop);
        assert!(ended(&answer), "the death at read {n}, {}: {answer:?}", fake.log()[n - 1]);
        assert_eq!(fake.log().len(), n, "nothing asked past it");
    }
    let fake = dying_at(6);
    let board = fake::board(&fake);
    let p = past(&board, &token(), &a(S), 12).expect("the past read");
    let answer = restore(&board, &token(), &p).map(drop);
    assert!(ended(&answer), "the death at the write: {answer:?}");
    assert_eq!(fake.log().last().map(String::as_str), Some("POST /op set_arrangement"));
}

/// A restore on a board that serves no content count is faced, nothing
/// written.
///
/// The write replaces every position the draft holds by one change, and
/// the count of them is the metadata read's own: where the answer names
/// none the restore says so and sends no frame (the mutant that takes an
/// absent count for an empty draft sends a change of no width, which a
/// draft holding anything keeps its words beside).
#[test]
fn a_restore_on_a_board_serving_no_count_is_faced_with_nothing_written() {
    let fake = Fake::new(|req: &Request| {
        let mut answered = answer(req);
        if fake::frame(req)["op"] == "doc_metadata" {
            let mut meta = metadata(false);
            meta["docs"][0].as_object_mut().expect("an object").remove("own_count");
            answered = fake::json(200, meta);
        }
        answered
    });
    let board = fake::board(&fake);
    let p = past(&board, &token(), &a(S), 12).expect("the past read");
    assert_eq!(p.held, None, "the premise: no count served");
    let Err(Refusal::Halt(Halt::Halt(face))) = restore(&board, &token(), &p) else { panic!("a board serving no count was written to") };
    assert!(face.state.contains("own_count") && face.act.contains("nothing was written"), "{face:?}");
    assert!(!fake.log().iter().any(|line| line.ends_with("set_arrangement")), "no write sent: {:?}", fake.log());
}

// ── a draft's records, read in lists ─────────────────────────────────────

/// The spans a `read_link` list's link values may carry in all, as the board
/// counts them before it builds one: past them the list is refused whole.
const LIST_SPANS: u64 = 1 << 17;

/// The fake board of a draft `S` holding `count` records, record `k` naming
/// `S`'s position `2k − 1` as `E`'s `100 + k`: the records' query answers
/// every record's link, and a `read_link` list answers each link it names in
/// its place — its record, with `wide` more spans in its `from` — or is
/// refused whole `too_many_items` where the values asked carry more spans
/// than one list answers.
fn recorded(count: u64, wide: u64) -> Arc<Fake> {
    Fake::new(move |req: &Request| {
        let f = fake::frame(req);
        match f["op"].as_str().unwrap_or("?") {
            "find_links_ftt" => fake::json(200, json!({"resp": "addrs", "as_of": 20, "addrs": (1..=count).map(|k| format!("{S}.0.2.{k}")).collect::<Vec<_>>()})),
            "read_link" => {
                let asked = f["links"].as_array().expect("a list of links");
                if asked.len() as u64 * (3 + wide) > LIST_SPANS {
                    return fake::json(200, json!({"resp": "rejected", "op": "read_link", "code": "too_many_items"}));
                }
                let entries: Vec<Value> = asked
                    .iter()
                    .map(|link| {
                        let k: u64 = link.as_str().and_then(|a| a.rsplit('.').next()?.parse().ok()).expect("a link of S");
                        let mut from = vec![frames::i_span(&format!("{S}.0.1.{}", 2 * k - 1), 1)];
                        from.extend((0..wide).map(|w| frames::i_span(&format!("{S}.0.1.{}", 1_000_000 + 2 * w), 1)));
                        json!({"at": 15, "link": {"slots": [from, [frames::i_span(&format!("{E}.0.1.{}", 100 + k), 1)], frames::unit_span(T_CORRESPONDENCE)]}, "time": null, "time_from": null})
                    })
                    .collect();
                fake::json(200, json!({"resp": "link_value", "as_of": 20, "links": entries}))
            }
            other => panic!("the records' read sent another frame: {other}"),
        }
    })
}

/// A DRAFT's RECORDS ARE READ IN LISTS. A draft of 1, of 100 and of 1,613
/// records — the pieces a publication minted of it — is read by one query
/// and one `read_link` list of every hit, where a read a hit made 2, 101 and
/// 1,614 frames; the records are the ones a list of one a hit answers, in
/// the hits' order. And a list the board refuses for the spans its values
/// carry is halved until each part is answered: records whose `from` holds
/// the most spans a slot may are read whole, none refused, in more lists.
#[test]
fn a_drafts_records_are_read_one_list_a_chunk_of_hits() {
    let s = format!("{S}.0.1");
    for count in [1u64, 100, 1_613] {
        let draft = Image::tiled((1..=count).map(|k| (s.clone(), 2 * k - 1, 1))).expect("an image");
        let fake = recorded(count, 0);
        let board = fake::board(&fake);
        let found = records(&board, &token(), &[&draft]).expect("the records");
        let frames_made = fake.log().len();
        // The oracle: a list of one a hit, each read as one entry.
        let one_by_one: Vec<Record> = (1..=count)
            .map(|k| {
                let hit = format!("{S}.0.2.{k}");
                let crate::board::Answer::Document(v) = board.op(Some(&token()), &frames::read_link(&[&hit])).expect("a read") else { panic!("the session stands") };
                let value = crate::board::answers::sole_entry(&v).and_then(crate::board::answers::link_value).flatten().expect("a link");
                Record::of(&hit, &value, ACCOUNT).expect("a record")
            })
            .collect();
        assert_eq!(found, one_by_one, "{count} records: the ones a read a hit answers, in the hits' order");
        println!("{count} records: {frames_made} frames");
        assert_eq!(frames_made, 2, "{count} records: one query and one list");
    }
    // Records each carrying the most spans a slot may: a list of all of them
    // is past what one list answers, and is read in halves.
    let (count, wide) = (64u64, crate::publication::MAX_WIRE_LIST as u64 - 1);
    let draft = Image::tiled((1..=count).map(|k| (s.clone(), 2 * k - 1, 1))).expect("an image");
    let fake = recorded(count, wide);
    let found = records(&fake::board(&fake), &token(), &[&draft]).expect("no list is the call's refusal");
    assert_eq!(found.len() as u64, count, "every record read");
    let lists = served(&fake).iter().filter(|(_, _, f)| f["op"] == "read_link").map(|(_, _, f)| f["links"].as_array().map_or(0, Vec::len) as u64).collect::<Vec<_>>();
    assert!(lists.iter().any(|asked| asked * (3 + wide) > LIST_SPANS) && lists.iter().filter(|asked| **asked * (3 + wide) <= LIST_SPANS).sum::<u64>() == count, "refused lists halved, and every hit read once in a list the board answers: {lists:?}");
}
