//! The check for secrets through the crate's public face.
//!
//! The suite checks what no unit test of the check can show. An act that it
//! stops sends nothing, to be judged or for any other reason: seen at a board
//! that records every request, over a policy that holds a secret. And no file
//! of the four crates that carry the check to a person holds a whole made-up
//! secret, their tests among them, so that skep's own source passes its own
//! check.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use skep_client::board::{frames, Answer, Scope};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::ceremony::policy::{policy_document, set_policy, PolicyRefusal};
use skep_client::leak_gate::{look, Matter};
use skep_client::store::FileStore;
use skep_registry::{encode_policy, Admission, AdmissionPolicy, Digits};

use crate::common::{board, claim, key_file, keygen, origin_of, recording_board, sole, spawn, NO_KEYS};

/// A door's policy, as its file spells it, `contact` its contact.
fn policy(contact: &str) -> String {
    let digits = |text: &str| Digits::new(text).expect("digits");
    encode_policy(&AdmissionPolicy {
        admission: Admission::Open,
        approval: "officer".into(),
        intake: Vec::new(),
        intake_rate: digits("60"),
        intake_window: digits("3600"),
        intake_per_device: digits("3"),
        collection_interval: digits("1209600"),
        stale_request_interval: digits("2592000"),
        transcription_interval: digits("3600"),
        contact: contact.into(),
        sponsors: None,
        grounds: vec!["One registration a board.".into()],
    })
}

/// NOTHING GOES OUT TO BE JUDGED, AND NOTHING IS WRITTEN AT A MATCH. Over an
/// open session of the door's own, a policy that holds a service's token, and
/// one that holds the token of that very session, are each stopped with three
/// reads more at the board and no write: whose lines count, whether any
/// stands, and whether the same words are public already. The document the policy
/// is kept in, which is made with a public write, is not made. The same policy without the secret is published.
#[test]
fn a_policy_the_check_stops_writes_nothing() {
    let dir = tempfile::tempdir().expect("a directory");
    let sd = spawn(&dir.path().join("board"), true);
    let store = FileStore::open(dir.path().join("store"));
    let device = keygen(&store, "a laptop");
    let door = claim(&board(sd.port()), &store, &dir.path().join("anchors")).0.account;
    let device = key_file(&store, &device).signer();
    let (board, asked) = recording_board(origin_of(sd.port()));
    let session = handshake(&board, Scope::Content, &device, 1, Site::Console).expect("a session");
    let sent = || asked.lock().expect("the log").len();
    let service = ["gh", "p_", &"a1B2c3".repeat(6)].concat();
    for (secret, kind) in [(service.as_str(), "a token of GitHub's"), (session.token().as_str(), "the token of a session of yours")] {
        let before = sent();
        let stopped = match set_policy(&board, &session, &device, policy(&format!("the registrar, {secret}")).as_bytes(), &NO_KEYS) {
            Err(PolicyRefusal::LeakGate(stopped)) => stopped,
            other => panic!("{kind}: the check stops it: {other:?}"),
        };
        assert_eq!(stopped.matches.iter().map(ToString::to_string).collect::<Vec<_>>(), [format!("the policy, line 1: {kind}")]);
        let more = asked.lock().expect("the log")[before..].to_vec();
        assert_eq!(more, ["POST /op key_set", "POST /op find_links_ftt", "POST /op doc_metadata"], "{kind}: three reads and no write");
    }
    let document = policy_document(&door);
    let read = || match board.op(None, &frames::doc_metadata(&[&document])).expect("the read") {
        Answer::Document(v) => sole(&v),
        Answer::Closed => panic!("closed"),
    };
    assert_eq!(read()["code"], "doc_not_registered", "no empty document stands");
    let set = set_policy(&board, &session, &device, policy("the registrar").as_bytes(), &NO_KEYS).unwrap_or_else(|refused| panic!("{refused}"));
    assert_eq!((set.created, set.published, set.version), (true, true, format!("{document}.1")));
    session.close().expect("closed");
}

/// Every file under `folder`.
fn files_under(folder: &Path, files: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(folder).unwrap_or_else(|e| panic!("{}: {e}", folder.display()));
    for entry in entries {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            files_under(&path, files);
        } else {
            files.push(path);
        }
    }
}

/// NO FILE OF SKEP'S HOLDS A WHOLE MADE-UP SECRET. The check goes over every
/// file under `src` and `tests` of the four crates that carry it to a person,
/// and finds nothing: a test puts its secrets together as it runs, so that the
/// source itself can be published and imported through the check.
#[test]
fn no_source_or_test_file_of_the_four_crates_holds_a_whole_secret() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the folder of crates");
    let mut files = Vec::new();
    for name in ["skep-client", "skep-cli", "skep-shell", "skep-mcp"] {
        let before = files.len();
        for folder in ["src", "tests"] {
            files_under(&crates.join(name).join(folder), &mut files);
        }
        assert!(files.len() > before + 5, "{name}: its files were read");
    }
    // What is found in one file, and how long the file is.
    let found_in = |file: &PathBuf| -> (Vec<String>, usize) {
        let text = std::fs::read(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let name = file.strip_prefix(crates).expect("a file of a crate").display().to_string();
        let found = look(Matter::of_text(&name, &text, &NO_KEYS)).err().map(|stopped| {
            let matches = stopped.matches.iter().map(ToString::to_string);
            matches.chain(stopped.unjudged.iter().map(ToString::to_string)).collect()
        });
        (found.unwrap_or_default(), text.len())
    };
    let (started, next) = (Instant::now(), AtomicUsize::new(0));
    let (mut found, mut bytes) = (Vec::new(), 0);
    std::thread::scope(|scope| {
        let hands: Vec<_> = (0..4).map(|_| scope.spawn(|| std::iter::from_fn(|| files.get(next.fetch_add(1, Ordering::Relaxed))).map(found_in).collect::<Vec<_>>())).collect();
        for (one, len) in hands.into_iter().flat_map(|hand| hand.join().expect("a hand")) {
            found.extend(one);
            bytes += len;
        }
    });
    println!("{} files, {bytes} bytes, in {:?} over four threads", files.len(), started.elapsed());
    assert_eq!(found, Vec::<String>::new(), "a secret written whole, by its file and line");
}
