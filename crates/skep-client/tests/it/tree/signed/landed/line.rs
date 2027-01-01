//! Files, states and seals held to the records of the landings (`verify::line`).

use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::board::Scope;
use skep_client::tree::known::{Kept, Known, Shown, Text, Verdict};
use skep_client::tree::landed::{Beneath, Landed};
use skep_client::verify::line::{Compared, FileWord, Files, Held, NotCompared, Project, Seal, NEWEST_HELD_BY_NOTHING};
use skep_client::verify::word::{Side, WayOn};

use super::super::lies::in_the_place_of;
use super::whole::hidden;
use super::*;
use crate::common::{bare, board, spawn};

const T_NOTE: &str = "1.1.0.1.0.1.0.3.13";
const T_DISAVOWAL: &str = "1.1.0.1.0.1.0.3.58.2";
const ALL: [&str; 4] = ["a.txt", "run.sh", "still.txt", "sub/b.txt"];

/// What a board says of `paths` in `state` of the project.
#[track_caller]
fn files_on(board: &Board, tree: &str, state: Option<&str>, paths: &[&str]) -> Files {
    Reader::new(board, None).project(tree).expect("the project").files(state, paths).expect("words")
}

#[track_caller]
fn one_on(board: &Board, ground: &Ground, state: Option<&str>, path: &str) -> FileWord {
    files_on(board, &ground.tree, state, &[path]).files.remove(0)
}

/// By which state's record a file that reads signed was held.
#[track_caller]
fn held_by(file: &FileWord) -> &str {
    assert!(matches!(file.word, Word::Signed(_)), "{file:?}");
    match &file.held {
        Held::ByRecord(by) => &by.state,
        Held::NoRecord { beneath } => beneath,
        other => panic!("{other:?}"),
    }
}

fn open(ground: &Ground) -> Reader<'static> {
    ground.guest()
}

/// Three landings in a row: each file reads signed by the newest record that names it, one
/// that none touched by the state beneath the first, and one of an older state by the record
/// that stood then.
#[test]
fn each_file_is_held_to_the_newest_record_that_names_it() {
    let ground = Ground::new();
    let board = ground.rig.board;
    // Nothing has landed: the file has its own word, and no record is spoken of.
    let before = files_on(board, &ground.tree, None, &ALL);
    assert_eq!(before.newest, None);
    for file in &before.files {
        assert!(matches!((&file.word, &file.held), (Word::Signed(_), Held::NothingLanded)), "{file:?}");
    }
    let one = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let two = ground.lands(&one, &of(&[("run.sh", Some("#!/bin/sh\ntwo\n"))]));
    let three = ground.lands(&two, &of(&[("a.txt", Some("three\n")), ("sub/b.txt", Some("three\n"))]));
    let now = files_on(board, &ground.tree, None, &ALL);
    assert_eq!((now.current.as_str(), now.state.as_str(), now.newest), (three.state.as_str(), three.state.as_str(), Some(NEWEST_HELD_BY_NOTHING)));
    assert_eq!(now.files.iter().map(held_by).collect::<Vec<_>>(), [&three.state, &two.state, &ground.first.state, &three.state]);
    for (file, path) in now.files.iter().zip(ALL) {
        assert_eq!((file.path.as_str(), file.version.as_ref()), (path, Some(&three.files[path].version)));
        if let Held::ByRecord(by) = &file.held {
            assert_eq!(hex(&by.sha256), sum(three.files[path].text.as_bytes()));
        }
    }
    // Two states ago, and the one beneath the first landing.
    let then = files_on(board, &ground.tree, Some(&one.state), &ALL);
    assert_eq!(then.files.iter().map(held_by).collect::<Vec<_>>(), [&one.state, &ground.first.state, &ground.first.state, &ground.first.state]);
    let first = files_on(board, &ground.tree, Some(&ground.first.state), &ALL);
    assert!(first.files.iter().all(|file| held_by(file) == ground.first.state), "{first:?}");
    let gone = one_on(board, &ground, None, "nowhere.txt");
    assert!(matches!(why(&gone.word), Met::NoFile { .. }), "{gone:?}");
    assert!(ground.rig._daemon.is_some());
}

/// Boards that serve something else than a record says: each file has the word that it has
/// to have, and what differs is named.
#[test]
fn a_file_that_is_not_as_its_record_says_never_reads_signed() {
    let ground = Ground::new();
    let rig = &ground.rig;
    let one = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let two = ground.lands(&one, &of(&[("run.sh", Some("two\n"))]));
    let three = ground.lands(&two, &of(&[("sub/b.txt", Some("three\n"))]));
    let told = |lie: Told, state: Option<&str>, path: &str| one_on(&rig.lying(lie), &ground, state, path);
    let a_version = one.files["a.txt"].version.clone();

    // Other words, at the address that the landing signed.
    let file = told(values(&a_version, |each| each[0] = json!({"content": "X"})), None, "a.txt");
    assert!(matches!(why(&file.word), Met::NotAsRecorded { by, differs, .. } if *by == one.state && *differs == [FileDiffers::Bytes]), "{file:?}");
    // One byte of a record in the middle: what the newest one names is held all the same.
    let middle = format!("{}.0.1.1", two.record);
    let lie = || in_answers("retrieve_i", &middle, |_, told| {
        let atom = told["items"][0]["value"]["atom"].as_str().unwrap().replace("a test", "a tesT");
        told["items"][0]["value"]["atom"] = json!(atom);
    });
    let broken = |file: &FileWord| matches!(why(&file.word), Met::RecordDoesNotHold { state, why: RecordFault::AnotherThanRecorded { by } } if *state == two.state && *by == three.state);
    assert_eq!(held_by(&told(lie(), None, "sub/b.txt")), three.state);
    for path in ["a.txt", "run.sh", "still.txt"] {
        let file = told(lie(), None, path);
        assert!(broken(&file), "{file:?}");
    }
    // A current state that nobody signed.
    let file = told(row(three.at, |one| one["attest"]["sig"] = json!("00")), None, "a.txt");
    assert!(matches!(why(&file.word), Met::NotSigned { address, word } if *address == three.state && matches!(**word, Word::Unsigned(_))), "{file:?}");
    // The act that made the version reads unsigned, and its record fits.
    let file = told(row(one.at, |one| one["attest"]["sig"] = json!("00")), None, "a.txt");
    assert!(matches!(file.word, Word::Unsigned(_)) && file.held == Held::Not, "{file:?}");
    // No record names it, and the state beneath the first landing has another version there.
    let still = ground.first.files["still.txt"].clone();
    let stray = rig.version(&still.document, Some((&still.version, 10)), None, &[Run::New { atom: None, text: "stray" }]);
    let piece = rig.link(&ground.first.state).to[0].start.clone();
    let names = || { let (from, to) = (still.version.clone(), stray.clone()); link(&piece, move |one| *one = serde_json::from_str(&one.to_string().replace(&format!("\"{from}\""), &format!("\"{to}\""))).unwrap()) };
    // Served as it was made, behind that state, it breaks the state.
    let file = told(names(), None, "still.txt");
    assert!(matches!(why(&file.word), Met::StateNotRead { state, .. } if *state == ground.first.state), "{file:?}");
    let older = ground.first.at - 1;
    let lie = || both(vec![names(), meta(&stray, move |one| one["at"] = json!(older))]);
    let file = told(lie(), None, "still.txt");
    assert!(matches!(why(&file.word), Met::NoRecordNames { beneath, there, .. } if *beneath == ground.first.state && there.as_ref() == Some(&stray)), "{file:?}");
    // That state has the very version, and its snapshot is one that nobody signed.
    let file = told(row(ground.first.at, |one| one["attest"]["sig"] = json!("00")), None, "still.txt");
    assert!(matches!(why(&file.word), Met::NotSigned { address, .. } if *address == ground.first.state), "{file:?}");
    // Another file, asked about in that state itself, whose piece then does not read signed.
    let file = told(lie(), Some(&ground.first.state), "a.txt");
    assert!(matches!(why(&file.word), Met::NotSigned { address, .. } if *address == piece), "{file:?}");
    // The name that it has there, by other words.
    let words = rig.link(&still.name).from[0].start.clone();
    let record = words.rsplit_once(".0.1.").unwrap().0.to_string();
    let lie = both(vec![in_answers("retrieve_i", &words, |_, told| *told = serde_json::from_str(&told.to_string().replace("still.txt", "stale.txt")).unwrap()), no_lie()]);
    let file = told(lie, Some(&ground.first.state), "stale.txt");
    assert!(!matches!(file.word, Word::Signed(_)), "{file:?}, in {record}");

    // A disavowal behind all of it.
    let disavowal = rig.names(&skep_client::address::doc_1_of(ACCOUNT), &[], &[&one.state], T_DISAVOWAL, None);
    let file = one_on(rig.board, &ground, None, "a.txt");
    assert_eq!(why(&file.word), &Met::Disavowals(vec![disavowal]));
}

/// A landing that puts an older version of a neighbour back, or makes a program a note, and
/// does not say so, holds neither: the newest record that names it says otherwise. Asked
/// about whole, the state names each such path.
#[test]
fn what_a_landing_changes_and_does_not_say_is_found() {
    let mut ground = Ground::new();
    let a_file = of(&[("a.txt", Some("one\n")), ("run.sh", Some("two\n"))]);
    type Alters = fn(&mut BTreeMap<String, Stands>);
    let back: Alters = |files| {
        let stands = files.get_mut("a.txt").unwrap();
        stands.version = format!("{}.1", stands.document);
    };
    let a_note: Alters = |files| files.get_mut("run.sh").unwrap().runs = None;
    let gone: Alters = |files| drop(files.remove("still.txt"));
    for (what, alters, path) in [("an older version", back, "a.txt"), ("a program is a note", a_note, "run.sh"), ("a file dropped", gone, "still.txt")] {
        let one = ground.lands(&ground.first, &a_file);
        let two = ground.lands(&one, &Change { unsaid: Some(alters), ..of(&[("sub/b.txt", Some("x\n"))]) });
        let reader = open(&ground);
        let mut project = reader.project(&ground.tree).unwrap();
        let file = project.files(None, &[path]).unwrap().files.remove(0);
        match what {
            "a file dropped" => assert!(matches!(why(&file.word), Met::NoFile { .. }), "{file:?}"),
            "an older version" => assert!(matches!(why(&file.word), Met::NotAsRecorded { differs, .. } if *differs == [FileDiffers::Bytes]), "{file:?}"),
            _ => assert!(matches!(why(&file.word), Met::NotAsRecorded { differs, .. } if *differs == [FileDiffers::Mode]), "{file:?}"),
        }
        // The board serves what was landed: nobody is told that it is the board's doing.
        let Word::NotDeterminable(told) = &file.word else { unreachable!() };
        assert_ne!(told.side, Side::Board, "{what}");
        let whole = project.whole(None).unwrap();
        let Compared::NotDeterminable { why, not_signed } = &whole.answer else { panic!("{what}: {whole:?}") };
        assert_eq!((&why.met, not_signed.as_slice()), (&Met::Unsaid { state: two.state.clone(), paths: vec![path.to_string()] }, [].as_slice()), "{what}");
        let whole = project.whole(Some(&one.state)).unwrap();
        assert_eq!((whole.before.as_deref(), &whole.answer), (Some(ground.first.state.as_str()), &Compared::NothingUnsaid), "{what}: {whole:?}");
        assert_eq!(project.whole(Some(&ground.first.state)).unwrap().answer, Compared::NotAsked);
        ground.anew();
    }
}

/// Another version with the same bytes shows in no file, and in the state asked about whole.
#[test]
fn another_version_with_the_same_bytes_is_found_in_the_whole_state() {
    let ground = Ground::new();
    let still = &ground.first.files["still.txt"];
    let again = ground.rig.version(&still.document, Some((&still.version, 10)), None, &[Run::New { atom: None, text: "as it was\n" }]);
    assert!(again.ends_with(".2"));
    let made = ground.lands(&ground.first, &Change { unsaid: Some(|files| { let stands = files.get_mut("still.txt").unwrap(); stands.version = format!("{}.2", stands.document); }), ..of(&[("a.txt", Some("x\n"))]) });
    let whole = open(&ground).project(&ground.tree).unwrap().whole(None).unwrap();
    assert!(matches!(&whole.answer, Compared::NotDeterminable { why, .. } if why.met == Met::Unsaid { state: made.state.clone(), paths: vec!["still.txt".to_string()] }), "{whole:?}");
}

/// Where a piece or a name by which two states were compared does not read signed it is
/// named, and nobody is told that nothing differs.
#[test]
fn a_comparison_by_what_nobody_signed_says_so() {
    let ground = Ground::new();
    let rig = &ground.rig;
    ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    // Both states go by this name.
    let name = ground.first.files["still.txt"].name.clone();
    let at = rig.link(&name).at.unwrap();
    let inner = rig.link(&rig.link(&ground.first.state).to[0].start).to.iter().map(|span| span.start.clone()).find(|one| one.contains(".0.2.") && rig.link(one).typed_exactly(T_PIECE)).unwrap();
    for (what, address, lie) in [
        ("a name that nobody signed", name.clone(), row(at, |one| one["attest"]["sig"] = json!("00"))),
        ("a piece without one of its names", inner.clone(), link(&inner, |one| one["link"]["slots"][1].as_array_mut().unwrap().truncate(0))),
    ] {
        let board = rig.lying(lie);
        let reader = Reader::new(&board, None);
        let mut project = reader.project(&ground.tree).unwrap();
        let whole = project.whole(None).unwrap();
        let Compared::NotDeterminable { not_signed, .. } = &whole.answer else { panic!("{what}: {whole:?}") };
        assert!(not_signed.iter().any(|(link, met)| *link == address && matches!(met, Met::NotSigned { .. })), "{what}: {not_signed:?}");
    }
    // A piece that is served whole only once its signature is looked at.
    let (asked_before, lie) = (AtomicUsize::new(0), link(&inner, |one| one["link"]["slots"][1].as_array_mut().unwrap().truncate(0)));
    let of_the_piece = format!("\"{inner}\"");
    let board = rig.lying(move |path, asked, told| {
        if asked["op"] == "read_link" && asked.to_string().contains(&of_the_piece) && asked_before.fetch_add(1, Ordering::SeqCst) == 0 {
            lie(path, asked, told);
        }
    });
    let whole = Reader::new(&board, None).project(&ground.tree).unwrap().whole(None).unwrap();
    assert!(matches!(&whole.answer, Compared::NotDeterminable { not_signed, .. } if not_signed.contains(&(inner.clone(), Met::ServedOtherwise(inner.clone())))), "{whole:?}");
}

/// A hand on a board that stands in `dir`, as the owner.
fn hand_on(dir: &std::path::Path, signer: HybridSigner) -> Rig {
    let daemon = spawn(dir, true);
    let board: &'static Board = Box::leak(Box::new(board(daemon.port())));
    let device: &'static HybridSigner = Box::leak(Box::new(signer));
    let session = handshake(board, Scope::Content, device, 1, Site::Session).expect("a session");
    let signer = skep_client::sign::signer_from_seed(&[61; 32]);
    Rig { token: session.token().clone(), session, bare: bare(board, 1), signer, board, account: ACCOUNT.to_string(), _daemon: Some(daemon), dir: TempDir::new().expect("a folder") }
}

/// Two boards that were one until both seals were handed in, each with a landing of its own
/// at the same address, and a third over the first's.
struct Twins {
    ours: Ground,
    /// What was landed on ours and on the other, and what stands on ours behind it.
    made: Made,
    other: Made,
    last: Made,
    theirs: Rig,
}

impl Twins {
    /// `ours` and `theirs` are what each lands; the third landing changes `run.sh`.
    fn new(ours: &Change, theirs: &Change) -> Twins {
        let mut ground = Ground::new();
        // A second key, so that each copy has a hand of its own.
        let second = || skep_client::sign::signer_from_seed(&[61; 32]);
        let full = crate::common::wire_session(ground.rig.board, 1, &ground.rig.signer);
        let entry = [skep_identity::Enrollment::new(HybridSigner::public_key(&second()).clone(), false, Some("second".into())).unwrap()];
        crate::common::wire_enroll(ground.rig.board, &full, &ground.rig.signer, &skep_client::address::doc_1_of(ACCOUNT), ACCOUNT, &entry).expect("enrolled");
        let sealed = [ground.seals(&ground.first, ours), ground.seals(&ground.first, theirs)];
        ground.rig._daemon.take().unwrap().shutdown();
        let from = ground.rig.dir.path().join("board");
        let to = ground.rig.dir.path().join("other");
        assert!(std::process::Command::new("cp").arg("-R").arg(&from).arg(&to).status().unwrap().success());
        let Ground { rig, tree, links, first } = ground;
        let on = |dir: &std::path::Path| Ground { rig: hand_on(dir, second()), tree: tree.clone(), links: links.clone(), first: first.clone() };
        let (mut one, two) = (on(&from), on(&to));
        one.rig.dir = rig.dir;
        let (made, other) = (one.lands_sealed(&first, ours, &sealed[0]), two.lands_sealed(&first, theirs, &sealed[1]));
        assert_eq!((&made.state, made.at, &made.wrote), (&other.state, other.at, &other.wrote), "the premise: one address and one position");
        let last = one.lands(&made, &of(&[("run.sh", Some("last\n"))]));
        Twins { ours: one, made, other, last, theirs: two.rig }
    }

    /// Our board with the other landing served whole in the place of ours, but for what it
    /// answers to `honest_at`.
    fn exchanged(&self, honest_at: &'static str) -> Board {
        let honest = Board::new(origin_of(self.theirs.port()), PlainHttp::patient());
        let (at, wrote) = (self.made.at, self.made.wrote.clone());
        self.ours.rig.lying(move |path, asked, told| {
            if asked["op"] == honest_at {
                return;
            }
            if path.starts_with(&format!("/changes?since={}&", at - 1)) {
                let skep_client::board::ChangesAnswer::Page(page) = honest.changes(None, &skep_client::board::ChangesQuery { since: at - 1, limit: Some(1), ..Default::default() }).unwrap() else { panic!("no page") };
                told["changes"][0] = page.changes[0].clone();
                return;
            }
            let list = match asked["op"].as_str() {
                Some("read_link") => "links",
                Some("doc_metadata") => "docs",
                Some("image" | "retrieve_v" | "retrieve_i") => "",
                _ => return,
            };
            if list.is_empty() {
                if wrote.iter().any(|one| asked.to_string().contains(&format!("\"{one}\"")) || asked.to_string().contains(&format!("\"{one}.0.1."))) {
                    *told = read(&honest, None, asked);
                }
                return;
            }
            let theirs = read(&honest, None, asked);
            for (index, one) in asked[list].as_array().unwrap().iter().enumerate() {
                if wrote.iter().any(|wrote| one == wrote.as_str()) {
                    told[list][index] = theirs[list][index].clone();
                }
            }
        })
    }
}

/// Of two landings that were signed over one state the one that was not sent is told from
/// the other once a third stands on that, though it reads signed itself and its files are
/// the same: no file is held by it, and its seal is not told as the one that landed.
#[test]
fn another_landing_in_the_place_of_the_true_one_is_told_from_it() {
    let change = |text: &'static str, summary: &'static str| Change { summary, ..of(&[("a.txt", Some(text))]) };
    for (theirs, differs) in [(change("ours\n", "another"), "in their seals alone"), (change("theirs\n", "another"), "in the file too")] {
        let twins = Twins::new(&change("ours\n", "s"), &theirs);
        let board = twins.exchanged("");
        assert_ne!(twins.made.statement, twins.other.statement);
        assert!(is_signed(&word(&board, &twins.made.state)), "{differs}: the premise: it is the owner's own landing");
        let reader = Reader::new(&board, None);
        let mut project = reader.project(&twins.ours.tree).unwrap();
        let another = |met: &Met| matches!(met, Met::RecordDoesNotHold { state, why: RecordFault::AnotherThanRecorded { by } } if *state == twins.made.state && *by == twins.last.state);
        for state in [None, Some(twins.made.state.as_str())] {
            let files = project.files(state, &["a.txt", "still.txt"]).unwrap();
            assert!(files.files.iter().all(|file| another(why(&file.word))), "{differs}: {files:?}");
        }
        assert_eq!(held_by(&project.files(None, &["run.sh"]).unwrap().files[0]), twins.last.state);
        let seal = project.seal(Some(&twins.made.state)).unwrap();
        assert!(matches!(&seal.answer, Seal::NotDeterminable(told) if another(&told.met)), "{differs}: {seal:?}");
        // The true record for the walk, and the other landing for whoever reads that whole.
        let board = twins.exchanged("retrieve_i");
        let seal = Reader::new(&board, None).project(&twins.ours.tree).unwrap().seal(Some(&twins.made.state)).unwrap();
        assert!(matches!(&seal.answer, Seal::NotDeterminable(told) if told.met == Met::ServedOtherwise(twins.made.state.clone())), "{differs}: {seal:?}");
        // On the honest board it is the one.
        let seal = Reader::new(twins.ours.rig.board, None).project(&twins.ours.tree).unwrap().seal(Some(&twins.made.state)).unwrap();
        assert!(matches!(&seal.answer, Seal::TheSame { seal, .. } if *seal == twins.made.sealed.as_ref().unwrap().1), "{seal:?}");
    }
}

/// A record counts in its one spelling alone, over the state that its snapshot replaces, and
/// where it says that there was no record beneath there was none. One of a later form is
/// this reader's own limit.
#[test]
fn a_record_that_is_not_as_it_has_to_be_holds_nothing() {
    let mut ground = Ground::new();
    type Alters = fn(String) -> String;
    let spelled: [(&str, Alters, fn(&RecordFault) -> bool); 11] = [
        ("a member twice", |text| text.replace(r#""base_held":"kept","#, r#""base_held":"kept","base_held":"kept","#), |why| matches!(why, RecordFault::Misspelt(_))),
        ("a member too many", |text| text.replace(r#","ran":"#, r#","also":1,"ran":"#), |why| matches!(why, RecordFault::Misspelt(_))),
        ("a member in another place", |text| text.replace(r#""type":"snapshot","act":"landing","#, r#""act":"landing","type":"snapshot","#), |why| matches!(why, RecordFault::Misspelt(_))),
        ("a path twice", |text| { let (one, rest) = text.split_once(r#""files":["#).unwrap(); let first = &rest[..rest.find('}').unwrap() + 1]; format!(r#"{one}"files":[{first},{rest}"#) }, |why| matches!(why, RecordFault::Misspelt(_))),
        ("paths out of their order", |text| { let (one, rest) = text.split_once(r#""files":["#).unwrap(); let (list, rest) = rest.split_once(']').unwrap(); let (a, b) = list.split_once("},").unwrap(); format!(r#"{one}"files":[{b},{a}}}]{rest}"#) }, |why| matches!(why, RecordFault::Misspelt(_))),
        ("a number spelled otherwise", |text| text.replace(r#""per_file_cap":1048576"#, r#""per_file_cap":1048576.0"#), |why| matches!(why, RecordFault::Misspelt(_))),
        ("a text spelled otherwise", |text| text.replace("a test", r"a t\u0065st"), |why| matches!(why, RecordFault::Misspelt(_))),
        ("a space", |text| text.replace(r#","ran""#, r#", "ran""#), |why| matches!(why, RecordFault::Misspelt(_))),
        ("plain words", |_| "landed".to_string(), |why| matches!(why, RecordFault::Misspelt(_))),
        ("the next number of the form", |text| text.replace(r#""schema":1"#, r#""schema":2"#), |why| *why == RecordFault::LaterForm(2)),
        ("no record beneath, where there is one", |text| { let at = text.find(r#""base_statement_sha256":""#).unwrap() + 24; format!("{}null{}", &text[..at], &text[at + 66..]) }, |why| matches!(why, RecordFault::SaysNoneBeneath { .. })),
    ];
    for (what, statement, is) in spelled {
        let made = ground.lands(&ground.first, &Change { statement: Some(statement), ..of(&[("a.txt", Some("one\n")), ("still.txt", Some("two\n"))]) });
        assert!(is_signed(&ground.rig.word(&made.state)), "{what}: the landing itself is signed");
        let reader = open(&ground);
        let mut project = reader.project(&ground.tree).unwrap();
        for path in ["a.txt", "sub/b.txt"] {
            let file = project.files(None, &[path]).unwrap().files.remove(0);
            let Word::NotDeterminable(told) = &file.word else { panic!("{what}: {file:?}") };
            assert!(matches!(&told.met, Met::RecordDoesNotHold { state, why } if *state == made.state && is(why)), "{what}: {told:?}");
            if what.starts_with("the next") {
                assert_eq!((told.side, told.way_on), (Side::Reader, WayOn::NewerBuild));
            }
        }
        let seal = project.seal(None).unwrap();
        let named = matches!(&seal.answer, Seal::NotCompared { why: NotCompared::Record(_), .. });
        assert!(named || matches!(&seal.answer, Seal::NotDeterminable(_)), "{what}: {seal:?}");
        ground.anew();
    }
    // Another state than the one replaced, and a path taken out that the state still has.
    let made = ground.lands(&ground.first, &Change { says: Some(|says| says.base = says.base.replace(".0.2.", ".0.2.1")), ..of(&[("a.txt", Some("one\n"))]) });
    let file = one_on(ground.rig.board, &ground, None, "a.txt");
    assert!(matches!(why(&file.word), Met::RecordDoesNotHold { state, why: RecordFault::BaseIsNotTheReplaced { .. } } if *state == made.state), "{file:?}");
    ground.anew();
    let made = ground.lands(&ground.first, &Change { says: Some(|says| says.files[0].1 = None), ..of(&[("a.txt", Some("one\n"))]) });
    let file = one_on(ground.rig.board, &ground, None, "a.txt");
    assert!(matches!(why(&file.word), Met::NotAsRecorded { by, differs, .. } if *by == made.state && *differs == [FileDiffers::TakenOut]), "{file:?}");
}

/// Each word by which a record says how the text beneath was held is told, an older record's
/// with it where the one leads there, and each state whose lander held the one beneath to
/// nothing.
#[test]
fn how_the_text_beneath_was_held_is_told_and_so_on_back() {
    let ground = Ground::new();
    let says = |alter: fn(&mut Spells), text: &'static str| Change { says: Some(alter), ..of(&[("a.txt", Some(text))]) };
    let one = ground.lands(&ground.first, &says(|says| (says.files[0].2, says.base_held) = ("not_looked_at", "nothing_kept"), "one\n"));
    let two = ground.lands(&one, &says(|says| (says.files[0].2, says.base_held) = ("recorded", "follows"), "two\n"));
    let three = ground.lands(&two, &says(|says| says.files[0].2 = "recorded", "three\n"));
    let by = |state: Option<&str>| {
        let file = one_on(ground.rig.board, &ground, state, "a.txt");
        let Held::ByRecord(by) = file.held else { panic!("{file:?}") };
        *by
    };
    let now = by(None);
    let told: Vec<_> = now.beneath.iter().map(|under| (under.state.as_str(), under.says, under.landing)).collect();
    assert_eq!(told, [(three.state.as_str(), Some(Beneath::Recorded), true), (&two.state, Some(Beneath::Recorded), true), (&one.state, Some(Beneath::NotLookedAt), true)]);
    assert_eq!(now.nothing_kept, Vec::<String>::new());
    assert_eq!(by(Some(&one.state)).nothing_kept, [one.state.clone()]);
    for (word, is) in [("signed", Beneath::Signed), ("kept", Beneath::Kept), ("none", Beneath::None)] {
        let alter: fn(&mut Spells) = match word {
            "signed" => |says| says.files[0].2 = "signed",
            "kept" => |says| says.files[0].2 = "kept",
            _ => |says| says.files[0].2 = "none",
        };
        let mut other = Ground { rig: hand_of(&ground), tree: String::new(), links: String::new(), first: ground.first.clone() };
        other.anew();
        other.lands(&other.first, &says(alter, "x\n"));
        let Held::ByRecord(by) = one_on(ground.rig.board, &other, None, "a.txt").held else { panic!("{word}") };
        assert_eq!(by.beneath.iter().map(|under| under.says).collect::<Vec<_>>(), [Some(is)]);
    }
    // The newest one kept back whole: nobody can tell, and that is said.
    let board = ground.rig.lying(without(&three));
    let files = files_on(&board, &ground.tree, None, &["a.txt"]);
    assert_eq!((files.current.as_str(), files.newest), (two.state.as_str(), Some(NEWEST_HELD_BY_NOTHING)));
    assert_eq!(held_by(&files.files[0]), two.state);
}

/// Another hand of the same owner on the same board.
fn hand_of(ground: &Ground) -> Rig {
    let device: &'static HybridSigner = Box::leak(Box::new(skep_client::sign::signer_from_seed(&[62; 32])));
    let full = crate::common::wire_session(ground.rig.board, 1, &ground.rig.signer);
    let home = skep_client::address::doc_1_of(ACCOUNT);
    let entry = [skep_identity::Enrollment::new(HybridSigner::public_key(device).clone(), false, Some("third".into())).unwrap()];
    let _ = crate::common::wire_enroll(ground.rig.board, &full, &ground.rig.signer, &home, ACCOUNT, &entry);
    super::super::keys::hand(&ground.rig, ACCOUNT, 1, skep_client::sign::signer_from_seed(&[62; 32]))
}

/// The board without a landing: none of its links stands, nor in any list.
fn without(made: &Made) -> Told {
    let links: Vec<String> = made.wrote.iter().filter(|one| one.contains(".0.2.")).cloned().collect();
    let hides: Vec<Told> = links.iter().map(|one| hidden(one)).collect();
    both(vec![both(hides), Box::new(move |_, _, told| {
        for list in ["links", "addrs", "batch"] {
            if let Some(rows) = told[list].as_array_mut() {
                rows.retain(|one| !links.iter().any(|link| one == link.as_str() || one["a"] == link.as_str()));
            }
        }
    })])
}

/// An act that is no landing, made between two: `gives` says whether its record gives what
/// a landing's does.
fn an_act(ground: &Ground, before: &Made, gives: bool, names: bool) -> Made {
    let rig = &ground.rig;
    let stands = before.files["still.txt"].clone();
    let text = "by an act\n";
    let version = rig.version(&stands.document, Some((&stands.version, stands.text.len() as u64)), None, &[Run::New { atom: None, text }]);
    let mut says = json!({"type": "snapshot", "act": "undo", "base": before.state});
    if gives {
        says["base_statement_sha256"] = json!(sum(before.statement.as_ref().unwrap().as_bytes()));
        says["files"] = json!([]);
    }
    let mut statement = says.to_string();
    if gives && names {
        statement = statement.replace(r#""files":[]"#, &format!(r#""files":[{{"path":"still.txt","executable":false,"sha256":"{}","beneath":"not_looked_at"}}]"#, sum(text.as_bytes())));
    }
    let record = rig.document();
    rig.version(&record, None, None, &[Run::New { atom: Some(&statement), text: "" }]);
    let mut files = before.files.clone();
    let stands = files.get_mut("still.txt").unwrap();
    (stands.version, stands.text) = (version, text.to_string());
    let named: Vec<String> = files.values().flat_map(|file| [Some(file.version.clone()), Some(file.name.clone()), file.runs.clone()]).flatten().collect();
    let piece = rig.names(&ground.tree, &[], &named.iter().map(String::as_str).collect::<Vec<_>>(), T_PIECE, None);
    let state = rig.names(&ground.tree, &[words(&record, 1, 1)], &[&piece], T_SNAPSHOT, Some(&before.state));
    Made { at: rig.link(&state).at.unwrap(), state, statement: Some(statement), files, record, ..before.clone() }
}

/// Between two landings an act of another kind: where its record gives what a landing's does
/// each file is held through it, and where it gives nothing the walk ends there, and whoever
/// asks is told which act that was.
#[test]
fn an_act_that_is_no_landing_holds_what_its_record_gives() {
    let mut ground = Ground::new();
    for (gives, names) in [(true, true), (false, false), (true, false)] {
        let one = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
        let act = an_act(&ground, &one, gives, names);
        // By itself, it is the project's current state.
        let now = files_on(ground.rig.board, &ground.tree, None, &["still.txt", "a.txt", "run.sh"]);
        let last = ground.lands(&act, &of(&[("run.sh", Some("last\n"))]));
        let then = files_on(ground.rig.board, &ground.tree, None, &["still.txt", "a.txt", "run.sh"]);
        assert_eq!(held_by(&then.files[2]), last.state);
        let behind = |file: &FileWord| {
            let Word::NotDeterminable(told) = &file.word else { panic!("{file:?}") };
            assert!(matches!(&told.met, Met::BehindAnAct { path: Some(_), state, act: name } if *state == act.state && name.as_deref() == Some("undo")), "{told:?}");
            assert_eq!(told.way_on, WayOn::LandTheFileAgain);
        };
        match (gives, names) {
            (true, true) => {
                for files in [&now, &then] {
                    assert_eq!((held_by(&files.files[0]), held_by(&files.files[1])), (act.state.as_str(), one.state.as_str()));
                }
                let Held::ByRecord(by) = &then.files[0].held else { panic!("{then:?}") };
                assert_eq!((by.beneath[0].landing, by.beneath[0].says), (false, Some(Beneath::NotLookedAt)), "nothing held it");
                assert_eq!(held_by(&now.files[2]), ground.first.state);
            }
            (false, _) => {
                now.files.iter().for_each(behind);
                then.files[..2].iter().for_each(behind);
            }
            // Its silence on the file that it changed is never taken for a yes.
            (true, false) => {
                assert!(matches!(why(&then.files[0].word), Met::NoRecordNames { .. }), "{then:?}");
                assert_eq!(held_by(&then.files[1]), one.state);
                let whole = open(&ground).project(&ground.tree).unwrap().whole(Some(&act.state)).unwrap();
                assert!(matches!(&whole.answer, Compared::NotDeterminable { why, .. } if why.met == Met::Unsaid { state: act.state.clone(), paths: vec!["still.txt".to_string()] }), "{whole:?}");
            }
        }
        ground.anew();
    }
}

/// The seal that a landing brought in is named from the link that its signature covers, and
/// held to the digest in its record.
#[test]
fn the_seal_of_a_landing_is_the_one_that_it_signed_and_is_held_to_its_digest() {
    let mut ground = Ground::new();
    let change = of(&[("a.txt", Some("one\n"))]);
    let other = ground.seals(&ground.first, &Change { summary: "another", ..change.clone() });
    let sealed = ground.seals(&ground.first, &change);
    let made = ground.lands_sealed(&ground.first, &change, &sealed);
    let seal_on = |board: &Board, tree: &str| Reader::new(board, None).project(tree).unwrap().seal(None).unwrap();
    let honest = seal_on(ground.rig.board, &ground.tree);
    assert_eq!((&honest.answer, honest.newest), (&Seal::TheSame { seal: sealed.0.clone(), digest: sealed.2.clone() }, Some(NEWEST_HELD_BY_NOTHING)));
    // One more link to another seal, by hand, afterwards; and one at the landing's own
    // position in a document that it did not write into.
    let record_words = [words(&made.record, 1, 1)];
    let more = ground.rig.names(&ground.links, &record_words, &[&other.0], T_SEALED_FOR, None);
    assert_eq!(seal_on(ground.rig.board, &ground.tree).answer, honest.answer);
    let at = made.at;
    let elsewhere = ground.rig.document();
    let stray = ground.rig.names(&elsewhere, &record_words, &[&other.0], T_SEALED_FOR, None);
    assert_eq!(seal_on(&ground.rig.lying(link(&stray, move |one| one["at"] = json!(at))), &ground.tree).answer, honest.answer);
    assert_ne!(more, stray);

    // Another signed seal of the same change at that address.
    let board = ground.rig.lying(in_the_place_of(&ground.rig, &sealed.0, &other.0));
    let seal = seal_on(&board, &ground.tree);
    assert!(matches!(&seal.answer, Seal::Another { seal, recorded, served } if *seal == sealed.0 && *recorded == sealed.2 && served != recorded), "{seal:?}");
    // A part of it that is not served.
    let board = ground.rig.lying(values(&sealed.0, |each| drop(each.pop())));
    let seal = seal_on(&board, &ground.tree);
    assert!(matches!(&seal.answer, Seal::NotCompared { why: NotCompared::NoDigest(_), .. } | Seal::Another { .. }), "{seal:?}");
    let board = ground.rig.lying(meta(&sealed.0, |one| *one = json!({"code": "doc_not_registered"})));
    assert!(matches!(&seal_on(&board, &ground.tree).answer, Seal::NotCompared { why: NotCompared::NoDigest(_), .. }));

    // Two links that count, signed by hand.
    let twice = ground.composes(&ground.first, &Change { second_seal: Some(other.0.clone()), ..change.clone() }, &sealed);
    let attest = ground.rig.attest_by(&ground.rig.signer, ACCOUNT, &ground.tree, &twice.body);
    let number = made.wrote.iter().filter_map(|one| one.strip_prefix(&format!("{}.0.2.", ground.tree))).filter_map(|one| one.parse::<u64>().ok()).max().unwrap() + 1;
    let mut entry = read(ground.rig.board, None, &frames::read_link(&[&more]))["links"][0].clone();
    entry["at"] = json!(at);
    let put = link(&format!("{}.0.2.{number}", ground.tree), move |one| *one = entry.clone());
    let board = ground.rig.lying(both(vec![row(at, move |one| one["attest"] = attest.clone()), put]));
    let seal = seal_on(&board, &ground.tree);
    let Seal::Two(mut two) = seal.answer else { panic!("{seal:?}") };
    two.sort();
    assert_eq!(two, [other.0.clone(), sealed.0.clone()]);

    // A record whose digest is off by its last figure.
    ground.anew();
    ground.lands(&ground.first, &Change { says: Some(|says| { let last = if says.read.ends_with('0') { '1' } else { '0' }; says.read.pop(); says.read.push(last); }), ..change });
    let seal = seal_on(ground.rig.board, &ground.tree);
    assert!(matches!(&seal.answer, Seal::Another { recorded, served, .. } if recorded[..63] == served[..63]), "{seal:?}");
    assert_eq!(open(&ground).project(&ground.tree).unwrap().seal(Some(&ground.first.state)).unwrap().answer, Seal::NoLanding);
}

/// What this machine kept of a project is followed by the newest state where each landing
/// on the way reads signed and says all that it changed. One that does not stops it, and is
/// named with its word; where a name does not read signed it is said that this was not told.
#[test]
fn a_later_state_follows_what_was_kept_where_each_on_the_way_is_signed() {
    let ground = Ground::new();
    let chain = hex(&ground.rig.board.board_term().unwrap().unwrap().chain);
    let store = TempDir::new().unwrap();
    let keeps = |name: &str, held: bool| {
        let known = Known::in_store(&store.path().join(name));
        let found = Trees::new(ground.rig.board, None).current(&ground.tree).unwrap();
        let statement = ground.first.statement.as_ref().unwrap();
        known.keep(&Kept { held, ..Kept::of(&chain, "http://127.0.0.1:1", &found.state, Some(statement.as_bytes()), |_| Text::NotHad) }, None).expect("kept");
        known
    };
    let (held, served) = (keeps("held", true), keeps("served", false));
    let asked = |known: &Known, board: &Board| -> Shown {
        let mut trees = Trees::new(board, None);
        let newest = trees.current(&ground.tree).unwrap();
        known.beside(board, &mut trees, &ground.tree, Some(&newest)).expect("an answer")
    };
    assert_eq!(asked(&held, ground.rig.board).verdict, Verdict::Same);
    let one = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let two = ground.lands(&one, &of(&[("a.txt", Some("two\n")), ("still.txt", None)]));
    let way = vec![one.state.clone(), two.state.clone()];
    let shown = asked(&held, ground.rig.board);
    assert_eq!((&shown.verdict, shown.verdict.word()), (&Verdict::Follows { way: way.clone(), not_compared: Vec::new() }, "follows"), "{:?}", shown.said());
    assert_eq!(asked(&served, ground.rig.board).verdict, Verdict::HeldToNothing { way: way.clone() });
    // By the SHA-256 that was kept, and not by what the board serves of the kept state now.
    let follows = open(&ground).project(&ground.tree).unwrap().follows(&ground.first.state, Some([0; 32])).unwrap();
    assert!(matches!(&follows.stopped_by, Some((state, Met::RecordDoesNotHold { why: RecordFault::AnotherThanRecorded { .. }, .. })) if *state == one.state), "{follows:?}");

    let spoiled = row(one.at, |row| row["attest"]["sig"] = json!("00"));
    let shown = asked(&held, &ground.rig.lying(spoiled));
    assert!(matches!(&shown.verdict, Verdict::Later { way: led, stopped_by, why } if *led == way && *stopped_by == one.state && matches!(&**why, Met::NotSigned { word, .. } if matches!(**word, Word::Unsigned(_)))), "{:?}", shown.verdict);
    let said = shown.said().join("\n");
    assert!(said.contains("may have been kept back") && said.contains(&one.state), "{said}");

    let name = ground.first.files["run.sh"].name.clone();
    let unsigned = row(ground.rig.link(&name).at.unwrap(), |row| row["attest"]["sig"] = json!("00"));
    let shown = asked(&held, &ground.rig.lying(unsigned));
    assert!(matches!(&shown.verdict, Verdict::Follows { not_compared, .. } if not_compared.iter().map(|(state, _)| state.clone()).collect::<Vec<_>>() == way), "{:?}", shown.verdict);
    assert!(shown.said().join("\n").contains("was not told"), "{:?}", shown.said());

    ground.lands(&two, &Change { unsaid: Some(|files| drop(files.remove("sub/b.txt"))), ..of(&[("a.txt", Some("three\n"))]) });
    let shown = asked(&held, ground.rig.board);
    assert!(matches!(&shown.verdict, Verdict::Later { why, .. } if matches!(&**why, Met::Unsaid { paths, .. } if *paths == ["sub/b.txt"])), "{:?}", shown.verdict);
    assert!(shown.said().join("\n").contains("sub/b.txt"), "{:?}", shown.said());
}

/// The library spells a statement as this test does, and a request that fails gives no word
/// on a file.
#[test]
fn a_request_that_fails_gives_no_word_on_a_file() {
    let ground = Ground::new();
    let one = ground.lands(&ground.first, &of(&[("a.txt", Some("one\n"))]));
    let two = ground.lands(&one, &of(&[("still.txt", None), ("run.sh", Some("two\n"))]));
    for made in [&one, &two] {
        let text = made.statement.as_ref().unwrap();
        assert_eq!(String::from_utf8(Landed::of(text.as_bytes()).unwrap().bytes()).unwrap(), *text);
    }
    let ask = |board: &Board| -> Result<_, skep_client::tree::read::Refusal> {
        let reader = Reader::new(board, None);
        let mut project: Project<'_, '_> = reader.project(&ground.tree)?;
        Ok((project.files(None, &["a.txt", "run.sh", "sub/b.txt"])?, project.seal(Some(&one.state))?))
    };
    let (honest, sent) = ground.rig.door(None, |_, _, _| {});
    let expected = ask(&honest).unwrap();
    assert!(expected.0.files.iter().all(|file| is_signed_word(&file.word)) && matches!(expected.1.answer, Seal::TheSame { .. }), "{expected:?}");
    let requests = sent.load(Ordering::SeqCst);
    for cut in (0..requests).step_by(7) {
        let (board, _) = ground.rig.door(Some(cut), |_, _, _| {});
        // A busy board is asked again, and a line that was cut is none.
        if let Ok(answer) = ask(&board) {
            assert_eq!(answer, expected, "request {cut} of {requests}");
        }
        assert_eq!(ask(&board).unwrap(), expected);
    }
    let note = ground.rig.names(&ground.links, &[], &[&ground.links], T_NOTE, None);
    assert!(is_signed(&ground.rig.word(&note)));
}

fn is_signed_word(word: &Word) -> bool {
    matches!(word, Word::Signed(_))
}
