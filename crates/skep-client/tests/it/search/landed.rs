//! A WHOLE LANDING, READ BY SKEP'S OWN CLIENT off the row that the board
//! itself writes: the operation's name and the order of its documents are one
//! thing at the board and here (CHANGE-SETS-1393, CHANGE-SETS-1414).

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::parse_address;
use skep_client::merge::head_of;
use skep_client::search::{SearchOpts, Who};
use skep_identity::{entry_body_land, unit_span, LandedEnd, LandedLink, Landing, LinkHome, MadeDocument, NextVersion, ShotBase, ShotSegmentPiece};

use super::{attest, document, Fixture, CLAIMANT};
use crate::common::wire_link;

const T_PIECE: &str = "1.1.0.1.0.1.0.3.31.2";
const T_SNAPSHOT: &str = "1.1.0.1.0.1.0.3.31.1";
const T_SEALED_FOR: &str = "1.1.0.1.0.1.0.3.67.1";

/// After a landing the search finds the new words of its file and no longer the
/// old ones, and a merge goes over the version that the landing made.
#[test]
fn the_client_reads_a_landing_off_the_boards_own_row() {
    let fx = Fixture::claimed();
    let signed = fx.signed(&fx.board);
    let device = fx.device();
    let a = |text: &str| parse_address(text).expect("an address");
    let (tree, _) = fx.published(&signed, "a project");
    let (old, new) = ("the harbour sleeps", "lighthouses answer");
    let (file, first) = fx.published(&signed, old);
    let (edition, sealed) = fx.published(&signed, new);
    let link = |to: &Address, ty: &str| -> Address {
        let made = wire_link(&fx.board, signed.token(), &device, CLAIMANT, &tree.to_string(), &[], &[to.to_string()], &[ty.to_string()]);
        a(&made.expect("the link").0)
    };
    let state = link(&link(&first, T_PIECE), T_SNAPSHOT);
    let words = "landed: one file";
    let draft = fx.draft(&fx.bare(), CLAIMANT, words);

    let consumer = fx.consumer(&fx.board);
    consumer.poll().expect("the first build");
    let found = |word: &str| -> Vec<String> {
        let answer = consumer.search(Who::Guest, word, &SearchOpts::default()).expect("searched");
        answer.hits.iter().map(|hit| hit.doc.to_string()).collect()
    };
    assert_eq!(found("harbour"), [file.to_string()]);
    assert!(!found("lighthouses").contains(&file.to_string()));

    // The landing: the record, the file's next version with every word of it
    // changed, the piece, the new state, and the link to what was sealed.
    let of_record = json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": "6"}]}});
    let start = format!("{edition}.0.1.1");
    let parts = json!([
        {"make": "record", "draft": draft.to_string(), "ispans": [{"origin": draft.to_string(), "i_start": format!("{draft}.0.1.1"), "width": words.len().to_string()}]},
        {"make": "version", "doc": file.to_string(), "base": first.to_string(), "base_extent": old.len().to_string(),
         "stretches": [{"start": "1", "width": old.len().to_string(), "count": "1"}],
         "ispans": [{"origin": edition.to_string(), "i_start": start, "width": new.len().to_string()}]},
        {"make": "link", "home": tree.to_string(), "from": {"addrs": []}, "to": {"addrs": [{"part": 1}]}, "ty": {"addrs": [T_PIECE]}},
        {"make": "link", "home": tree.to_string(), "from": of_record, "to": {"addrs": [{"part": 2}]}, "ty": {"addrs": [T_SNAPSHOT]}, "replaces": state.to_string()},
        {"make": "link", "home": tree.to_string(), "from": of_record, "to": {"addrs": [sealed.to_string()]}, "ty": {"addrs": [T_SEALED_FOR]}},
    ]);
    let home = LinkHome::Standing(tree.clone());
    let own = || vec![LandedEnd::Words { document: 1, ordinal: 1, width: 6 }];
    let spans = [T_PIECE, T_SNAPSHOT, T_SEALED_FOR, &sealed.to_string()].map(|address| unit_span(&a(address)));
    let typed = |n: usize| vec![LandedEnd::Span(&spans[n])];
    let start = a(&start);
    let width = |n: usize| std::num::NonZeroU64::new(n as u64).expect("some words");
    let landed = |ty, from, to, replaces: Option<&Address>| LandedLink { home: home.clone(), ty, from, to, replaces: replaces.cloned() };
    let landing = Landing {
        tree: &tree,
        account: a(CLAIMANT),
        documents: vec![MadeDocument { first_version: Some(words.as_bytes().chunks(1).map(ShotSegmentPiece::Value).collect()) }],
        versions: vec![NextVersion {
            file: file.clone(),
            base: ShotBase { member: &first, extent: old.len() as u64 },
            pieces: vec![ShotSegmentPiece::Window { start: &start, width: width(new.len()) }, ShotSegmentPiece::Stretch { start: 1, width: old.len() as u64 }],
        }],
        links: vec![
            landed(typed(0), vec![], vec![LandedEnd::NextVersion(file.clone())], None),
            landed(typed(1), own(), vec![LandedEnd::Link { home: home.clone(), number: 1 }], Some(&state)),
            landed(typed(2), own(), typed(3), None),
        ],
    };
    let body = entry_body_land(&landing, usize::MAX).expect("the signed body");
    let frame: Value = json!({"op": "land", "tree": tree.to_string(), "parts": parts, "attest": attest(&fx.board, &device, &a(CLAIMANT), &tree, &body)});
    let answer = document(signed.op(&frame));
    assert!(answer["addr"].as_str().expect("the new state").starts_with(&tree.to_string()), "{answer}");

    consumer.poll().expect("the landing's row");
    assert!(found("lighthouses").contains(&file.to_string()), "the new words");
    assert_eq!(found("harbour"), Vec::<String>::new(), "the old ones no more");
    let head = head_of(&fx.board, None, &file).expect("read").expect("a version");
    assert_eq!(head.to_string(), format!("{file}.2"));
}
