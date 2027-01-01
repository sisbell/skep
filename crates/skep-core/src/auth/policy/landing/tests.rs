use serde_json::{json, Value};
use skep_engine::landing::Fault;
use skep_engine::{CheckpointPolicy, Durability, Engine, KernelConfig, SaltSource};
use skep_febe::{Codec, OperationSurface, SessionId};
use skep_kernel::{Seq, Snapshot};
use skep_links::HasLinks;

use super::*;
use crate::codec::land::landing_reply;
use crate::codec::{wire_address, DaemonOp, JsonCodec};

const LANDER: PrincipalId = PrincipalId(41);
const T_PIECE: &str = "1.1.0.1.0.1.0.3.31.2";
const T_SNAPSHOT: &str = "1.1.0.1.0.1.0.3.31.1";
const T_SEALED_FOR: &str = "1.1.0.1.0.1.0.3.67.1";
const T_READ_WITH: &str = "1.1.0.1.0.1.0.3.71";
const T_PATH: &str = "1.1.0.1.0.1.0.3.27.1";
const RECORD: &str = "landed: \"some\" files\n\u{1}";

/// A board in memory with a tree of `n` files, a state, a sealed change and a
/// record's words in a draft. It is claimed by nobody: the steps ask nothing
/// of that, and the served board's suite does.
struct Board {
    engine: Engine,
    febe: OperationSurface<World>,
    sid: SessionId,
    tree: String,
    state: String,
    files: Vec<String>,
    sealed: String,
    draft: String,
}

impl Board {
    fn new(n: usize) -> Board {
        Board::over(n, Durability::InMemory)
    }

    fn over(n: usize, durability: Durability) -> Board {
        let engine = Engine::open(KernelConfig {
            durability,
            checkpoint: CheckpointPolicy::Manual,
            salt: SaltSource::Seeded(1),
        })
        .expect("a new board");
        let febe = OperationSurface::new(Box::new(engine.stores()), std::num::NonZeroUsize::MIN);
        let boot = febe.bootstrap_session();
        exec(&febe, boot, json!({"op": "delegate", "new_prefix": "1.0.1", "new_id": LANDER.0}));
        let sid = febe.open_session(LANDER);
        let make = |published: bool| exec(&febe, sid, json!({"op": "create_new_document", "account": "1.0.1", "published": published}));
        make(true);
        let (words, draft, tree) = (make(false), make(false), make(true));
        let type_in = |doc: &str, text: &str| {
            let as_of = febe.log_position().0;
            exec(&febe, sid, json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": [text], "as_of": as_of}));
        };
        type_in(&words, "abcdefghij");
        type_in(&draft, RECORD);
        // Each file is a first version that takes the ten words by a window
        // onto the first file's, so the draft's words go out once.
        let mut files: Vec<String> = Vec::new();
        for _ in 0..n {
            let file = make(true);
            let ispans = match files.first() {
                None => json!([{"origin": words, "i_start": format!("{words}.0.1.1"), "width": "10"}]),
                Some(first) => json!([{"origin": first, "i_start": format!("{first}.0.1.1"), "width": "10"}]),
            };
            let mut frame = json!({"op": "publish", "doc": file, "ispans": ispans});
            if files.is_empty() {
                frame["draft"] = json!(words);
            }
            exec(&febe, sid, frame);
            files.push(file);
        }
        let link = |to: Vec<String>, ty: &str| exec(&febe, sid, json!({"op": "make_link", "home": tree, "from": {"addrs": []}, "to": {"addrs": to}, "ty": {"addrs": [ty]}}));
        let pieces = files.chunks(4000).map(|files| link(files.iter().map(|f| format!("{f}.1")).collect(), T_PIECE)).collect();
        let state = link(pieces, T_SNAPSHOT);
        let sealed = format!("{}.1", files[0]);
        Board { tree, state, sealed, draft, files, sid, febe, engine }
    }

    /// A sound landing of every file, which makes the document of links.
    fn parts(&self) -> Vec<Value> {
        let n = RECORD.len();
        let mut parts = vec![
            json!({"make": "record", "draft": self.draft, "ispans": [{"origin": self.draft, "i_start": format!("{}.0.1.1", self.draft), "width": n.to_string()}]}),
            json!({"make": "links_document"}),
            json!({"make": "link", "home": {"part": 1}, "from": {"addrs": [self.tree]}, "to": {"addrs": [{"part": 1}]}, "ty": {"addrs": [T_READ_WITH]}}),
        ];
        let quoted = &self.files[0];
        parts.extend(self.files.iter().map(|file| json!({"make": "version", "doc": file, "base": format!("{file}.1"), "base_extent": "10",
            "stretches": [{"start": "2", "width": "3", "count": "1"}, {"start": "9", "width": "1", "count": "0"}],
            "ispans": [{"origin": quoted, "i_start": format!("{quoted}.0.1.7"), "width": "4"}]})));
        let words = json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": "6"}]}});
        let versions: Vec<usize> = (3..parts.len()).collect();
        let mut pieces = Vec::new();
        for versions in versions.chunks(4000) {
            pieces.push(json!({"part": parts.len()}));
            let to: Vec<Value> = versions.iter().map(|at| json!({"part": at})).collect();
            parts.push(json!({"make": "link", "home": self.tree, "from": {"addrs": []}, "to": {"addrs": to}, "ty": {"addrs": [T_PIECE]}}));
        }
        parts.push(json!({"make": "link", "home": self.tree, "from": words, "to": {"addrs": pieces}, "ty": {"addrs": [T_SNAPSHOT]}, "replaces": self.state}));
        parts.push(json!({"make": "link", "home": {"part": 1}, "from": words, "to": {"addrs": [self.sealed]}, "ty": {"addrs": [T_SEALED_FOR]}}));
        parts
    }

    /// A sound landing of `n` new files and no other, in `names` or so many
    /// that each has a short one, the record behind them: each file quotes
    /// `runs` runs of the sealed words.
    fn new_files(&self, n: usize, runs: usize) -> Vec<Value> {
        let quoted = &self.files[0];
        let run = |at: usize| json!({"origin": quoted, "i_start": format!("{quoted}.0.1.{}", 1 + at % 7), "width": "3"});
        let mut parts: Vec<Value> = (0..n).map(|_| json!({"make": "file", "ispans": (0..runs).map(run).collect::<Vec<_>>()})).collect();
        parts.push(self.parts()[0].clone());
        let record = n;
        // A path of eight of the ten letters, another for each file.
        let name = |file: usize| -> Vec<Value> {
            (0..8).map(|digit| json!({"start": format!("{quoted}.0.1.{}", 1 + file / 7usize.pow(digit) % 7), "width": "1"})).collect()
        };
        parts.extend((0..n).map(|file| json!({"make": "link", "home": self.tree, "from": {"spans": name(file)}, "to": {"addrs": [{"document": file}]}, "ty": {"addrs": [T_PATH]}})));
        let all: Vec<usize> = (0..n).chain(record + 1..parts.len()).collect();
        let mut pieces = Vec::new();
        for some in all.chunks(4000) {
            pieces.push(json!({"part": parts.len()}));
            let to: Vec<Value> = some.iter().map(|at| json!({"part": at})).collect();
            parts.push(json!({"make": "link", "home": self.tree, "from": {"addrs": []}, "to": {"addrs": to}, "ty": {"addrs": [T_PIECE]}}));
        }
        let words = json!({"words": {"part": record, "spans": [{"ordinal": "1", "width": "6"}]}});
        parts.push(json!({"make": "link", "home": self.tree, "from": words, "to": {"addrs": pieces}, "ty": {"addrs": [T_SNAPSHOT]}, "replaces": self.state}));
        parts.push(json!({"make": "link", "home": self.tree, "from": words, "to": {"addrs": [self.sealed]}, "ty": {"addrs": [T_SEALED_FOR]}}));
        parts
    }

    fn landing(&self, parts: &[Value]) -> (Landing, usize) {
        let body = json!({"op": "land_preview", "tree": self.tree, "parts": parts}).to_string();
        match JsonCodec.parse_daemon(body.as_bytes()) {
            Ok(DaemonOp::LandPreview { landing }) => (*landing, body.len()),
            Ok(_) => panic!("another frame"),
            Err(e) => panic!("{:?}", e.detail),
        }
    }

    fn snapshot(&self) -> Snapshot<World> {
        self.engine.kernel().snapshot()
    }

    fn foretell(&self, landing: &Landing) -> Result<Foretold, TxnError<LandingStop>> {
        self.engine.kernel().foretell(&self.snapshot(), |stg| landing_steps(stg, landing, LANDER, |_, _| None))
    }

    /// How long the body is that is signed of `landing`.
    fn signed(&self, landing: &Landing) -> u64 {
        let body = self.engine.kernel().foretell(&self.snapshot(), |stg| {
            let made = landing_steps(stg, landing, LANDER, |_, _| None)?;
            Ok::<_, LandingStop>(body(stg.working(), &landing.tree, &made).expect("it can be checked"))
        });
        body.expect("a sound landing").as_bytes().len() as u64
    }

    /// The figure of `landing` by its name, of the whole or of a part.
    fn figure(&self, parts: &[Value], name: &str) -> Measured {
        let (landing, body) = self.landing(parts);
        let price = landing_price(self.snapshot().world(), &landing, LANDER, body);
        price.into_iter().find(|m| m.figure == name).unwrap_or_else(|| panic!("no figure {name}"))
    }
}

fn exec(febe: &OperationSurface<World>, sid: SessionId, frame: Value) -> String {
    let req = JsonCodec.parse(frame.to_string().as_bytes()).unwrap_or_else(|e| panic!("{frame}: {:?}", e.detail));
    match febe.execute(sid, req) {
        Response::AckAddr { addr, .. } => addr.to_string(),
        other => panic!("{}", String::from_utf8_lossy(&JsonCodec.marshal(&other))),
    }
}

/// Checks that the steps, run inside a commit, make what the word said, for
/// ten files and for as many as skep has (CHANGE-SETS-1341): the same answer,
/// each link and version standing at the address that was told, and nothing
/// before the commit. Every reckoned figure is at or above what it bounds, the
/// journal's by what the commit of ten files adds to a journal on disk.
#[test]
fn what_the_word_says_is_what_the_commit_makes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let on_disk = Durability::Fsync {
        journal_path: dir.path().to_path_buf(),
        retain_checkpoints: 1,
        reclaim: skep_kernel::Reclaim::BelowOldestRetained,
        burned_seq: skep_engine::BurnedSeqPolicy::Rollback,
        cut_damaged_tail: false,
    };
    let journal = || -> u64 {
        let files = std::fs::read_dir(dir.path()).expect("the journal").filter_map(Result::ok);
        files.filter(|f| f.file_name().to_string_lossy().ends_with(".wal")).map(|f| f.metadata().expect("a file").len()).sum()
    };
    for (n, durability) in [(10, on_disk), (1_667, Durability::InMemory)] {
        let board = Board::over(n, durability);
        let (landing, body) = board.landing(&board.parts());
        let at = board.snapshot().seq();
        let price = landing_price(board.snapshot().world(), &landing, LANDER, body);
        assert!(price.iter().all(|m| m.value <= m.limit), "{n} files fit: {price:?}");
        let word = board.foretell(&landing).expect("a sound landing");
        assert_eq!(board.snapshot().seq(), at, "nothing is committed");
        assert_eq!(board.foretell(&landing).expect("again"), word);

        let signed = board.signed(&landing);
        let before = journal();
        let steps = |stg: &mut Staging<World>| landing_steps(stg, &landing, LANDER, |_, _| None);
        let (made, _) = board.engine.kernel().transact(&[], steps).expect("it commits");
        let staged = journal() - before;
        assert_eq!(made, word, "{n} files");
        let after = board.snapshot();
        let world = after.world();
        for link in &word.links {
            assert_eq!(world.links().readlink(&link.address).map(|l| l.to_link()), Some(link.link.clone()));
        }
        for version in &word.versions {
            assert_eq!(skep_arrangement::trunk_head(world.m3(), &version.doc).as_ref(), Some(&version.version));
            assert_eq!(world.m5().content_count(&version.version), version.extent);
        }
        let states: Vec<_> = word.links.iter().filter(|l| l.address.to_string().starts_with(&board.tree)).collect();
        assert_eq!(world.current_snapshot(&landing.tree).as_ref(), Some(&states[states.len() - 2].address), "it is the tree's newest state");

        let reckoned = |name: &str| price.iter().find(|m| m.figure == name).expect("a figure").value;
        let answer = landing_reply(at, &word).len() as u64;
        assert!(reckoned("answer_bytes") >= answer, "{} reckoned, {answer} given", reckoned("answer_bytes"));
        assert!(reckoned("journal_bytes") >= staged, "{} reckoned, {staged} staged", reckoned("journal_bytes"));
        assert!(reckoned("answer_bytes") < 2 * answer + 4096, "near what it bounds: {price:?}");
        assert!(reckoned("signed_bytes") >= signed, "{} reckoned, {signed} signed", reckoned("signed_bytes"));
        assert!(reckoned("signed_bytes") < 2 * signed + 4096, "near what it bounds: {signed}, {price:?}");
        // The row in the feed: every version, and the documents beside them.
        let row = word.versions.iter().map(|v| v.version.to_string().len() as u64 + 3).sum::<u64>();
        assert!(reckoned("row_bytes") > row, "{} reckoned, {row} and more served", reckoned("row_bytes"));
        assert_eq!(staged > 0, n == 10, "the premise: ten files go to disk");
        assert!(n != 10 || reckoned("journal_bytes") < 2 * staged + 4096, "near what it bounds: {staged}, {price:?}");
    }
}

/// Checks that the answer's figure counts the newer seal that the word can
/// name, and that whoever does not ask for an older seal is priced as ever.
#[test]
fn the_answers_figure_counts_the_newer_seal() {
    let board = Board::new(1);
    // What is sealed is no file of the landing, and has thirteen versions.
    let edition = exec(&board.febe, board.sid, json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    let words = json!([{"origin": board.files[0], "i_start": format!("{}.0.1.1", board.files[0]), "width": "10"}]);
    for n in 0..13 {
        let mut frame = json!({"op": "publish", "doc": edition, "ispans": words});
        if n > 0 {
            frame["base"] = json!(format!("{edition}.{n}"));
            frame["base_extent"] = json!("10");
        }
        exec(&board.febe, board.sid, frame);
    }
    let sealed = format!("{edition}.1");
    let mut parts = board.parts();
    parts.last_mut().expect("the link to the seal")["to"] = json!({"addrs": [sealed]});
    let (held, length) = board.landing(&parts);
    assert_eq!(held.sealed().expect("a seal").1.to_string(), sealed);
    let free = Landing { allow_older_seal: true, ..held.clone() };
    let world = board.snapshot();
    let answer = |landing: &Landing| {
        landing_price(world.world(), landing, LANDER, length).into_iter().find(|m| m.figure == "answer_bytes").expect("a figure").value
    };
    let word = board.foretell(&free).expect("a sound landing");
    assert_eq!(word.newer_seal.as_ref().map(ToString::to_string), Some(format!("{edition}.13")));
    let told = landing_reply(world.seq(), &word).len() as u64;
    let untold = landing_reply(world.seq(), &Foretold { newer_seal: None, ..word }).len() as u64;
    assert!(answer(&free) >= told);
    let more = answer(&free) - answer(&held);
    assert!(more >= told - untold && more < told - untold + 32, "{more} reckoned, {} came", told - untold);
    assert!(matches!(board.foretell(&held), Err(TxnError::Rejected(LandingStop::Landing(LandingError::Moved(_))))));
}

/// Checks that every figure of a landing of new files is at or above what it
/// bounds, and near it: for few and for more than 4,096, each of many runs or
/// of one or of none (CHANGE-SETS-1353). The record stands behind them, so its
/// words are kept under a number that nobody knew; the journal is the one on
/// disk.
#[test]
fn every_figure_counts_the_new_files() {
    for (n, runs) in [(3, 1), (3, 0), (40, 60), (4_100, 1)] {
        let dir = tempfile::tempdir().expect("tempdir");
        let board = Board::over(1, Durability::Fsync {
            journal_path: dir.path().to_path_buf(),
            retain_checkpoints: 1,
            reclaim: skep_kernel::Reclaim::BelowOldestRetained,
            burned_seq: skep_engine::BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        });
        let journal = || -> u64 {
            let files = std::fs::read_dir(dir.path()).expect("the journal").filter_map(Result::ok);
            files.filter(|f| f.file_name().to_string_lossy().ends_with(".wal")).map(|f| f.metadata().expect("a file").len()).sum()
        };
        let (landing, length) = board.landing(&board.new_files(n, runs));
        let at = board.snapshot().seq();
        let price = landing_price(board.snapshot().world(), &landing, LANDER, length);
        assert!(price.iter().all(|m| m.value <= m.limit), "{n} new files fit: {price:?}");
        let before = journal();
        let steps = |stg: &mut Staging<World>| {
            let word = landing_steps(stg, &landing, LANDER, |_, _| None)?;
            let signed = body(stg.working(), &landing.tree, &word).expect("it can be checked").as_bytes().len() as u64;
            Ok::<_, LandingStop>((word, signed))
        };
        let committed = board.engine.kernel().transact(&[], steps);
        let ((word, signed), _) = committed.unwrap_or_else(|e| panic!("{n} new files of {runs} runs: {e:?}"));
        let staged = journal() - before;
        assert_eq!((word.documents.len(), word.versions.len()), (n + 1, n));
        assert!(word.versions.iter().all(|v| v.base.is_none() && v.extent == Nat::from(3 * runs)));
        let row = word.documents.iter().map(|(_, doc)| 2 * doc.to_string().len() as u64 + 8).sum::<u64>();
        let reckoned = |name: &str| price.iter().find(|m| m.figure == name).expect("a figure").value;
        for (figure, is) in [("answer_bytes", landing_reply(at, &word).len() as u64), ("signed_bytes", signed), ("journal_bytes", staged), ("row_bytes", row)] {
            assert!(reckoned(figure) >= is, "{n} files of {runs} runs, {figure}: {} reckoned, {is} came", reckoned(figure));
            assert!(reckoned(figure) < 3 * is + 16_384, "{n} files of {runs} runs, {figure}: {} reckoned, {is} came", reckoned(figure));
        }
        let spans = 8 * n as u64;
        let (pieces, reads) = (reckoned("pieces"), reckoned("reads"));
        assert_eq!(pieces, (n * runs) as u64 + 1);
        assert!(reads >= pieces + spans + 2 * n as u64, "{reads}");
    }
}

/// Checks that the price of new files goes by the widest number that one of
/// their documents can get, and not by the next one of the account: it is the
/// same once the account has so many documents that a number takes a byte more.
/// The files of one landing can pass that width by themselves.
#[test]
fn the_price_of_new_files_goes_by_no_number_that_stands() {
    let board = Board::new(1);
    let parts = board.new_files(3, 2);
    let figures = || {
        let (landing, body) = board.landing(&parts);
        landing_price(board.snapshot().world(), &landing, LANDER, body)
    };
    let before = figures();
    let mut last = String::new();
    for _ in 0..130 {
        last = exec(&board.febe, board.sid, json!({"op": "create_new_document", "account": "1.0.1", "published": true}));
    }
    assert!(last.rsplit('.').next().and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n > 127), "the premise: {last}");
    assert_eq!(figures(), before);
}

/// Checks that a landing of new files alone is held at the limits that they
/// reach ahead of any other, and that a name of much text counts as a read for
/// each 64 bytes past a path's ordinary length, and one of a document that the
/// lander may not read does not.
#[test]
fn new_files_alone_are_held_at_a_limit_and_a_long_name_is_counted() {
    let board = Board::new(1);
    let most = |n: usize, runs: usize| {
        let (landing, body) = board.landing(&board.new_files(n, runs));
        landing_price(board.snapshot().world(), &landing, LANDER, body)
    };
    // The record takes one piece, so one file of 65,535 runs is the largest.
    for (runs, value) in [(65_535, 65_536), (65_536, 65_537)] {
        let pieces = most(1, runs).into_iter().find(|m| m.figure == "pieces").expect("a figure");
        assert_eq!((pieces.value, pieces.limit), (value, 65_536));
    }
    // By their number: as long as no piece more is needed each adds the same, so
    // the largest landing is worked out from two smaller ones, and that one and
    // the next are looked at.
    let answer = |n: usize| {
        let figures = most(n, 1);
        let over: Vec<&str> = figures.iter().filter(|m| m.value > m.limit).map(|m| m.figure).collect();
        (figures.iter().find(|m| m.figure == "answer_bytes").expect("a figure").clone(), over.join(" "))
    };
    let (some, more) = (answer(6_100).0, answer(6_110).0);
    let each = (more.value - some.value) / 10;
    let fits = 6_100 + ((some.limit - some.value) / each) as usize;
    assert!(fits > 4_096, "{fits}");
    let (last, over) = answer(fits);
    assert!(last.value <= last.limit && over.is_empty(), "{fits} files: {last:?}, {over}");
    let (past, over) = answer(fits + 1);
    assert!(past.value > past.limit && over == "answer_bytes", "{} files: {past:?}, {over}", fits + 1);

    // A name of 10,000 letters.
    let as_of = board.febe.log_position().0;
    exec(&board.febe, board.sid, json!({"op": "insert", "doc": board.draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["n".repeat(10_000)], "as_of": as_of}));
    let first = RECORD.len() + 1;
    let named = |doc: &str, width: u64| {
        let mut parts = board.new_files(1, 1);
        parts[2]["from"] = json!({"spans": [{"start": format!("{doc}.0.1.{first}"), "width": width.to_string()}]});
        board.figure(&parts, "reads").value
    };
    let ordinary = named(&board.draft, 200);
    assert_eq!(named(&board.draft, 4_032), ordinary, "a path of ordinary length costs nothing more");
    assert_eq!(named(&board.draft, 10_000), ordinary + (10_000u64 + 64 - 4_096).div_ceil(64));
    // The same letters as words of the record, which hold an atom before them
    // that the name does not take.
    let of_record = |first: u64, width: u64| {
        let as_of = board.febe.log_position().0;
        let long = exec(&board.febe, board.sid, json!({"op": "create_new_document", "account": "1.0.1", "published": false}));
        exec(&board.febe, board.sid, json!({"op": "insert", "doc": long, "at": {"subspace": "1", "ordinal": "1"}, "values": [{"atom": "x".repeat(50_000)}, "n".repeat(10_000)], "as_of": as_of + 1}));
        let mut parts = board.new_files(1, 1);
        parts[1]["draft"] = json!(long);
        parts[1]["ispans"] = json!([{"origin": long, "i_start": format!("{long}.0.1.1"), "width": "3"}, {"origin": long, "i_start": format!("{long}.0.1.4"), "width": "9998"}]);
        parts[2]["from"] = json!({"words": {"part": 1, "spans": [{"ordinal": first.to_string(), "width": width.to_string()}]}});
        board.figure(&parts, "reads").value
    };
    let short = of_record(2, 200);
    assert_eq!(of_record(2, 3_900), short);
    assert_eq!(of_record(2, 10_000), short + (10_000u64 + 2 * 64 - 4_096).div_ceil(64));
    // The first two words lie in one run of the record, where the others lie in
    // two, and a run is a read of its own.
    assert_eq!(of_record(1, 2), short - 1 + (50_001u64 + 2 * 64 - 4_096).div_ceil(64));

    let boot = board.febe.bootstrap_session();
    exec(&board.febe, boot, json!({"op": "delegate", "new_prefix": "1.0.2", "new_id": 42}));
    let other = board.febe.open_session(PrincipalId(42));
    exec(&board.febe, other, json!({"op": "create_new_document", "account": "1.0.2"}));
    let theirs = exec(&board.febe, other, json!({"op": "create_new_document", "account": "1.0.2"}));
    let as_of = board.febe.log_position().0;
    exec(&board.febe, other, json!({"op": "insert", "doc": theirs, "at": {"subspace": "1", "ordinal": "1"}, "values": ["n".repeat(12_000)], "as_of": as_of}));
    assert_eq!(named(&theirs, 10_000), ordinary, "nothing that the lander may not read is counted");
}

/// Checks each limit that is counted at one below and one past
/// (CHANGE-SETS-1353), those of one part alone among them.
#[test]
fn each_limit_is_told_with_the_figure_that_passes_it() {
    let board = Board::new(2);
    let sound = board.parts();
    let quote = sound[3]["ispans"][0].clone();
    let link = sound.last().expect("a link").clone();
    // A link of the change with `n` addresses at its end.
    let ends = |n: usize| {
        let mut link = link.clone();
        link["from"] = json!({"addrs": []});
        link["ty"] = json!({"addrs": ["1.1.0.1.0.1.0.3.63.1"]});
        link["to"] = json!({"addrs": vec![board.tree.clone(); n]});
        link
    };
    let whole = |name: &str, parts: &dyn Fn(usize) -> Vec<Value>, at: usize| {
        let (below, past) = (board.figure(&parts(at), name), board.figure(&parts(at + 1), name));
        assert_eq!((below.value, past.value), (below.limit, below.limit + 1), "{name}");
    };
    let pieces = |n: usize| {
        let mut parts = sound.clone();
        parts[3]["ispans"] = json!(vec![quote.clone(); n]);
        parts[3]["stretches"] = json!([{"start": "1", "width": "0", "count": n.to_string()}]);
        parts
    };
    whole("pieces", &pieces, MAX_PLACED_ISPANS - 2);
    // One part alone: its stretches, and what an end names.
    let stretches = |n: usize| {
        let mut parts = sound.clone();
        parts[3]["ispans"] = json!([]);
        parts[3]["stretches"] = json!(vec![json!({"start": "1", "width": "0", "count": "0"}); n]);
        parts
    };
    let named = |n: usize| [sound.clone(), vec![ends(n)]].concat();
    for (name, parts) in [("stretches", &stretches as &dyn Fn(usize) -> Vec<Value>), ("end_spans", &named)] {
        let over = |n| {
            let (landing, body) = board.landing(&parts(n));
            landing_price(board.snapshot().world(), &landing, LANDER, body).into_iter().filter(|m| m.value > m.limit).collect::<Vec<_>>()
        };
        assert_eq!(over(MAX_SLOT_SPANS), []);
        let part = if name == "stretches" { 3 } else { sound.len() };
        assert_eq!(over(MAX_SLOT_SPANS + 1), [Measured { figure: name, part: Some(part), value: 4097, limit: 4096, reckoned: false }]);
    }
    // The request, with the signature that will come with it.
    let (landing, body) = board.landing(&sound);
    let request = |body| landing_price(board.snapshot().world(), &landing, LANDER, body)[0].clone();
    assert_eq!(request(body).value, (body + LANDING_SIGNATURE_BYTES) as u64);
    let most = MAX_REQUEST_BODY - LANDING_SIGNATURE_BYTES;
    assert!(request(most).value == request(most).limit && request(most + 1).value == request(most).limit + 1);
}

/// Checks the figures that are reckoned, and the reads, at the last landing
/// that fits and at the first that does not.
fn a_figure_is_held_at_its_limit(figure: &str, limit: u64, name: &str) {
    let board = Board::new(2);
    let sound = board.landing(&board.parts()).0;
    let name = wire_address(name).expect("an address");
    // Each grows by a fixed step a name, so the two are worked out from three
    // sizes, and the first that is past is then looked at.
    let value = |n: usize| {
        let mut landing = sound.clone();
        let link = |n: usize| Part::Link(NewLink {
            home: Named::Address(sound.tree.clone()),
            from: End::Named(Vec::new()),
            to: End::Named(vec![Named::Address(name.clone()); n]),
            ty: SlotArg::Addrs(vec![sound.tree.clone()]),
            replaces: None,
        });
        landing.parts.extend(std::iter::repeat_with(|| link(4096)).take(n / 4096).chain([link(n % 4096)]));
        let price = landing_price(board.snapshot().world(), &landing, LANDER, 1);
        price.into_iter().find(|m| m.figure == figure).expect("a figure")
    };
    assert_eq!(value(0).limit, limit);
    let (none, one, link) = (value(0).value, value(1).value, value(4096).value);
    let links = ((limit - none) / (link - none)) as usize;
    let rest = (limit - none - links as u64 * (link - none)) / (one - none);
    let fits = links * 4096 + rest as usize;
    // One name fewer is one step less, so one look at the size past the limit
    // holds both.
    let past = value(fits + 1).value;
    assert!(past > limit && past - (one - none) <= limit, "{figure}: {fits} names, {past}");
}

/// Checks that the question and the write are priced at one figure, whatever
/// signature came with the write, and that a landing whose row in the feed
/// would be longer than a page may be is past a limit.
#[test]
fn the_write_is_priced_as_the_question_and_its_row_fits_a_page() {
    let row = &SIG_ALGS[0];
    let attest = Attestation::new(row.tag, vec![7; row.sig_len()]).expect("an attestation");
    let question = json!({"op": "land_preview", "tree": "1.0.1.0.7", "parts": []}).to_string().len();
    let sig = "07".repeat(row.sig_len());
    let write = json!({"op": "land", "tree": "1.0.1.0.7", "parts": [], "attest": {"alg": row.token, "sig": sig}}).to_string().len();
    assert_eq!(landing_question_bytes(write, Some(&attest)), question);
    assert_eq!(landing_question_bytes(write, None), write + 8);

    // Links into many documents of a deep account: each is named in the row.
    let board = Board::new(1);
    let mut landing = board.landing(&board.parts()).0;
    let home = |n: u32| wire_address(&format!("1.0.1{}.0.{n}", ".1".repeat(60))).expect("an address");
    let link = |n: u32| Part::Link(NewLink {
        home: Named::Address(home(n)),
        from: End::Named(Vec::new()),
        to: End::Named(Vec::new()),
        ty: SlotArg::Addrs(vec![landing_type()]),
        replaces: None,
    });
    landing.parts.extend((100_000..116_500).map(link));
    let price = landing_price(board.snapshot().world(), &landing, LANDER, 1);
    let row = price.iter().find(|m| m.figure == "row_bytes").expect("a figure");
    assert!(row.value > row.limit, "{row:?}");
}

fn landing_type() -> Address {
    wire_address("1.1.0.1.0.1.0.3.63.1").expect("an address")
}

/// An address of some 2,200 characters: it reaches a limit on bytes with few
/// names.
fn long_name() -> String {
    format!("1.{}0.1.0.1.0.1.7", "4294967295.".repeat(200))
}

#[test]
fn the_answers_and_the_signed_bytes_are_held_at_their_limits() {
    a_figure_is_held_at_its_limit("answer_bytes", 8_454_144, &long_name());
    a_figure_is_held_at_its_limit("signed_bytes", 8_388_608, &long_name());
}

#[test]
fn the_journals_bytes_are_held_at_their_limit() {
    a_figure_is_held_at_its_limit("journal_bytes", 67_108_864, &long_name());
}

#[test]
fn the_reads_are_held_at_their_limit() {
    a_figure_is_held_at_its_limit("reads", 708_608, "1");
}

/// Checks that more links than one list of any other request holds are no
/// fault of their own (CHANGE-SETS-1355).
#[test]
fn more_than_4096_links_are_taken() {
    let board = Board::new(2);
    let small = |_| json!({"make": "link", "home": {"part": 1}, "from": {"addrs": []}, "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.63.1"]}});
    let (landing, _) = board.landing(&[board.parts(), (0..4_100).map(small).collect()].concat());
    assert_eq!(board.foretell(&landing).expect("4,100 links").links.len(), 4_100 + 5);
    let price = landing_price(board.snapshot().world(), &landing, LANDER, 1);
    let figure = price.iter().find(|m| m.figure == "signed_bytes").expect("a figure").value;
    assert!(figure >= board.signed(&landing), "{figure} reckoned for many links");
}

/// Checks that a record of odd words is never reckoned too small: text that
/// JSON writes at six characters a byte, values of several bytes, and the
/// same words named twice.
#[test]
fn a_records_answer_is_never_longer_than_reckoned() {
    let board = Board::new(1);
    let as_of = |board: &Board| board.febe.log_position().0;
    let odd = json!(["\u{1}\u{2}\u{3}\"\\", {"atom": "a value"}, {"atom_hex": "00ff00ff"}, {"hex": "fffe"}]);
    exec(&board.febe, board.sid, json!({"op": "insert", "doc": board.draft, "at": {"subspace": "1", "ordinal": "1"}, "values": odd, "as_of": as_of(&board)}));
    let first = RECORD.len() as u64 + 1;
    let ispan = |start: u64, width: u64| json!({"origin": board.draft, "i_start": format!("{}.0.1.{start}", board.draft), "width": width.to_string()});
    for ispans in [
        json!([ispan(first, 9)]),
        json!([ispan(first, 5), ispan(1, 8), ispan(first + 5, 4)]),
        json!([ispan(first + 2, 3), ispan(first, 9), ispan(first + 1, 6)]),
    ] {
        let mut parts = board.parts();
        parts[0]["ispans"] = ispans;
        for part in parts.iter_mut().skip(4) {
            if part["from"].get("words").is_some() {
                part["from"]["words"]["spans"] = json!([{"ordinal": "1", "width": "9"}, {"ordinal": "2", "width": "4"}]);
            }
        }
        let reckoned = board.figure(&parts, "answer_bytes").value;
        let word = board.foretell(&board.landing(&parts).0).expect("a sound landing");
        let given = landing_reply(Seq(1), &word).len() as u64;
        assert!(reckoned >= given, "{reckoned} reckoned, {given} given: {parts:?}");
        let (figure, signed) = (board.figure(&parts, "signed_bytes").value, board.signed(&board.landing(&parts).0));
        assert!(figure >= signed, "{figure} reckoned, {signed} signed: {parts:?}");
        let word_spans: usize = word.links.iter().map(|l| l.link.from_slot().len()).max().unwrap_or(0);
        assert!(word_spans > 0);
    }
}

/// Checks that the media door is asked of the record, behind what has moved
/// and ahead of the stores.
#[test]
fn the_media_door_judges_the_record() {
    let board = Board::new(1);
    let (landing, _) = board.landing(&board.parts());
    let refuse = |landing: &Landing| {
        board.engine.kernel().foretell(&board.snapshot(), |stg| {
            landing_steps(stg, landing, LANDER, |_, op| {
                assert!(matches!(op, Op::Publish { .. }));
                Some(MediaRefusal::UnboundCell)
            })
        })
    };
    assert!(matches!(refuse(&landing), Err(TxnError::Rejected(LandingStop::Media { part: 0, .. }))));
    let mut parts = board.parts();
    parts[2]["ty"] = json!({"addrs": ["1.1.0.1.0.1.0.3.1"]});
    let gated = refuse(&board.landing(&parts).0);
    assert!(matches!(gated, Err(TxnError::Rejected(LandingStop::Landing(LandingError::Refused { part: Some(2), fault: Fault::GatedType })))), "{gated:?}");
}
