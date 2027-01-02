//! What a landing over a project that was published by an import would rest on
//! (`skep_client::change::rests`): a yes for somebody with no account, and how many requests
//! it takes, which grow with the names in the pieces on the way and with nothing else of the
//! project.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use skep_client::board::{Board, Scope};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::change::judges::{Judges, PATH};
use skep_client::change::rests::Asks;
use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::tree::names::Entry;

use super::*;
use crate::common::{bare, origin_of};
use crate::tree::by_hand::{Changes, Part};
use crate::tree::Rig;

struct Counting(PlainHttp, Arc<AtomicUsize>);

impl Dialer for Counting {
    fn exchange(&self, origin: &skep_client::origin::Origin, req: &Request) -> Result<Response, DialError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.exchange(origin, req)
    }

    fn stream(&self, origin: &skep_client::origin::Origin, head: &RequestHead, body: &mut dyn std::io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.0.stream(origin, head, body, on_interim)
    }
}

/// Publishes `count` files in one folder and `others` more in each of five others, hands in
/// a change of one of the first, and asks what its landing would rest on: how many requests
/// that took, and how long. With `a_list` the project has a list of its judges.
fn asked(name: &str, count: usize, others: usize, a_list: bool) -> (usize, Duration) {
    let bench = Bench::new();
    let of = |folder: &str, n: usize| (format!("{folder}/f{n:03}.txt"), format!("file {n}\n").into_bytes());
    let mut files: Vec<(String, Vec<u8>)> = (0..count).map(|n| of("d", n)).collect();
    files.extend((0..5).flat_map(|folder| (0..others).map(move |n| (folder, n))).map(|(folder, n)| of(&format!("e{folder}"), n)));
    files.extend(a_list.then(|| (PATH.to_string(), Judges::default().text().into_bytes())));
    let given: Vec<(&str, &[u8])> = files.iter().map(|(path, bytes)| (path.as_str(), bytes.as_slice())).collect();
    let at = bench.folder(name, &given);
    let (answer, _) = published(&bench, &publishes(&at, &committed(&at)));
    let tree = answer.tree.clone().expect("a project");

    let board: &'static Board = Box::leak(Box::new(bench.board()));
    let session = handshake(board, Scope::Content, &bench.device_again(), 1, Site::Session).expect("a session");
    let rig = Rig { token: session.token().clone(), session, bare: bare(board, 1), signer: bench.device_again(), board, account: ACCOUNT.to_string(), _daemon: None, dir: tempfile::tempdir().unwrap() };
    let found = skep_client::tree::read::Reader::new(board, None).current(&tree).expect("the state");
    let Some(Entry::File(file)) = found.state.names().at("d/f001.txt") else { panic!("no such file") };
    let change = Changes { path: "d/f001.txt", file: file.document.clone(), version: file.version.clone().unwrap(), executable: false, parts: vec![Part::New("new\n"), Part::Kept(1, 7)], moves: Vec::new() };
    let seal = rig.seals(None, &found.acted.snapshot, &[change]);

    let sent = Arc::new(AtomicUsize::new(0));
    let counted = Board::new(origin_of(bench.daemon.as_ref().unwrap().port()), Counting(PlainHttp::patient(), sent.clone()));
    let started = Instant::now();
    let rests = Asks::new(&counted, None).about(&seal, &found.acted.snapshot).expect("an answer");
    let took = started.elapsed();
    assert!(rests.is_signed(), "{:?} {:?}", rests.digest, rests.amiss().map(ToString::to_string).collect::<Vec<_>>());
    let sent = sent.load(Ordering::SeqCst);
    println!("{count} files in one folder and {} elsewhere: {sent} requests in {took:?}", others * 5);
    (sent, took)
}

/// The requests grow by some for each name in the folder of the changed file, and the files
/// of other folders add none where the project has a list of its judges: each such folder costs
/// the same, however many it holds. Where it has none each file adds one, since any could be
/// the list (CHANGE-SETS-1567), and some few lists are read beside.
#[test]
fn the_requests_grow_with_the_names_on_the_way_alone() {
    let module = module_path!();
    alone_of(module, "the_requests_grow_with_the_names_on_the_way_alone", || {
        let [five, sixty, beside_ten, beside_forty] = [("five", 5, 0), ("sixty", 60, 0), ("ten", 60, 10), ("forty", 60, 40)].map(|(name, count, others)| asked(name, count, others, true).0);
        assert!(sixty - five <= 55 * 12, "{five} and {sixty}");
        assert!(beside_forty <= beside_ten + 5 * 4, "{beside_ten} and {beside_forty}");
        assert!(beside_forty <= sixty + 5 * 30, "{sixty} and {beside_forty}");
        let [few, many] = [("few", 10), ("many", 40)].map(|(name, others)| asked(name, 5, others, false).0);
        assert!(many <= few + 5 * 30 + 40, "{few} and {many}");
    });
}

/// With five hundred files in the one folder the answer comes within a minute.
#[test]
#[ignore = "timing test - gate-full only"]
fn with_five_hundred_files_it_comes_within_a_minute() {
    let (_, took) = asked("many", 500, 0, true);
    assert!(took < Duration::from_secs(60), "{took:?}");
}
