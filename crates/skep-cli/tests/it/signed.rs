//! WHAT SKEP'S OWN COMMANDS WRITE READS SIGNED, by `skep_client::verify::reader`: every
//! publication and every link of a board on which they were played through, for somebody
//! with no account and for the owner. The merge's own board is swept in `merge`.

use skep_client::board::frames::doc_metadata;
use skep_client::board::Board;
use skep_client::change::sealed::of_the_project;
use skep_client::derive::records::credential_records;
use skep_client::dial::PlainHttp;
use skep_client::tree::read::Reader as Files;
use skep_client::verify::reader::Reader;
use skep_client::verify::word::{Before, Begins, Covers, Word};
use skep_client::Origin;

use crate::change::asked;
use crate::import::document_of;
use crate::sealing::Made;

#[path = "../../../skep-client/tests/it/tree/signed/sweep.rs"]
pub mod sweep;

/// An import that was published and a change that was handed in twice: each act that they wrote reads signed, a seal by every version before it.
#[test]
fn what_the_commands_publish_reads_signed_for_anybody() {
    let made = Made::new();
    for (old, new, says) in [("red", "blue", "First."), ("grey", "GREY", "Second.")] {
        made.edit("a.txt", old, new);
        let told = document_of(&made.on(&made.change, &["seal", "-m", says, "--dry-run", "--json"]));
        let yes = format!("--yes={}", told["digest"].as_str().unwrap());
        let run = made.on(&made.change, &["seal", "-m", says, &yes, "--json"]);
        assert_eq!(run.code, 0, "{run:?}");
    }
    // It waits for a board that is slow to answer on a busy machine.
    let patient = |at: &str| Board::new(Origin::parse(at).unwrap(), PlainHttp::patient());
    made.stand.asked(|_, token| {
        let board = &patient(&made.stand.at);
        let edition = of_the_project(&Files::new(board, Some(token)), &made.project).unwrap()[0].clone();
        assert_eq!(asked(board, None, &doc_metadata(&[&edition]))["docs"][0]["head"], format!("{edition}.2"));
        for (number, before) in [(1, Before::None), (2, Before::ReadNotJudged)] {
            let judged = Reader::new(board, None).word_of(&format!("{edition}.{number}")).unwrap();
            let Word::Signed(signed) = &judged.word else { panic!("{judged:?}") };
            let Covers::Publication(covered) = &signed.covers else { panic!("{judged:?}") };
            assert_eq!((signed.beside.before, &signed.beside.begins, covered.made_the_document), (before, &Begins::Next, number == 1));
            assert_eq!(covered.links.len(), usize::from(number == 1), "the link to the project");
        }
        let claim = credential_records(board, "1.0.1", &[]).unwrap().claim_entry.expect("the claim");
        for class in [None, Some(token)] {
            let swept = sweep::sweep(board, class, claim);
            assert!(swept.publications >= 5 && swept.links >= 6 && swept.rode >= 1 && swept.before > 0, "{swept:?}");
        }
    });
}

/// A share, its revocation and a share that follows it, which names what it replaces.
#[test]
fn what_a_share_writes_reads_signed() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = crate::share::Rig::new(dir.path());
    rig.board = Board::new(Origin::parse(&rig.origin).unwrap(), PlainHttp::patient());
    let grants = || {
        let rows = sweep::rows(&rig.board, None);
        rows.into_iter().filter(|row| row["op"] == "make_link").last().unwrap()["link"].as_str().unwrap().to_string()
    };
    let shared = |extra: &[&str]| {
        let run = rig.share(&[extra, &["--yes"]].concat());
        assert_eq!(run.code, 0, "{run:?}");
    };
    shared(&["--whole-account", "--to", "1.0.1.2"]);
    shared(&["--revoke", &grants()]);
    shared(&["--whole-account", "--to", "1.0.1.2"]);
    let judged = Reader::new(&rig.board, None).word_of(&grants()).unwrap();
    let Word::Signed(signed) = &judged.word else { panic!("{judged:?}") };
    assert!(matches!(&signed.covers, Covers::Link(link) if link.replaces.is_some()), "{judged:?}");
    let claim = credential_records(&rig.board, "1.0.1", &[]).unwrap().claim_entry.expect("the claim");
    let swept = sweep::sweep(&rig.board, None, claim);
    assert!(swept.links >= 3, "{swept:?}");
}
