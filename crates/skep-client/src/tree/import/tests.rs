//! The claims of an import that need no board of their own: the list of what a
//! plan took, how each stop ends, the state that is judged before its snapshot
//! is sent, and what is refused over a look's folder. Each board here is
//! scripted.

use std::path::Path;
use std::sync::Arc;

use serde_json::json;

use super::staging::{part_of, Stood, Took};
use super::*;
use crate::board::fake::{self, Fake};
use crate::board::frames::T_TREE_DESIGNATION;
use crate::dial::DialError;
use crate::allow::Lines;
use crate::leak_gate::NO_SECRETS;
use crate::publication::StoredIspan;
use crate::tree::read::tests::{rejected, span, World};
use crate::tree::source::class::Format;
use crate::tree::source::folder::{By, Folder};
use crate::tree::source::tests::no_rule;

const ACCOUNT: &str = "1.0.1";
const DOC_1: &str = "1.0.1.0.1";
const TREE: &str = "1.0.1.0.9";
const RECORD: &str = "1.0.1.0.10";
const DRAFTS: [&str; 2] = ["1.0.1.0.11", "1.0.1.0.12"];

/// Whoever is told and asked nothing, and has no session.
struct Nobody;

impl Seat for Nobody {
    fn session(&mut self) -> Result<Opened, Halt> {
        Err(Halt::face("no session", "none is wanted here", ""))
    }

    fn own_secrets(&self) -> OwnSecrets {
        OwnSecrets::none()
    }
}

fn wanted(folder: &Path) -> Wanted {
    Wanted { source: SourceAt::Folder(folder.to_path_buf()), published: false, rule: no_rule(), name: None, act: Act::Make }
}

// ── THE LIST ──────────────────────────────────────────────────────────────

#[test]
fn a_list_reads_back_from_as_many_atoms_as_it_needs() {
    let many: Took = (0..20_000).map(|k| (format!("a folder \"{}\"/{k:05}/{}", k % 7, "é".repeat(20)), ("100644".to_string(), format!("{k:040x}")))).collect();
    for (took, atoms) in [(Took::new(), 1), (many, 3)] {
        let list = list_of(&took);
        assert_eq!(list.len(), atoms);
        let mut read = Took::new();
        for (k, atom) in list.iter().enumerate() {
            assert!(atom.len() < (1 << 20) + 4096, "{} bytes", atom.len());
            let (of, rows) = part_of(atom.as_bytes(), k as u64 + 1).expect("it reads");
            assert_eq!(of, atoms as u64);
            read.extend(rows);
            assert_eq!(part_of(atom.as_bytes(), k as u64 + 2), None, "it is told by its place");
        }
        assert_eq!(read, took);
    }
    // No record's statement is taken for one, nor a part that says too little.
    for other in [json!({"type": "snapshot", "act": "first_import"}), json!({"type": "source_took", "part": 2, "of": 1, "files": []}), json!({"type": "source_took", "part": 1, "of": 1, "files": [["a"]]})] {
        assert_eq!(part_of(other.to_string().as_bytes(), other["part"].as_u64().unwrap_or(1)), None, "{other}");
    }
}

// ── THE ENDINGS ───────────────────────────────────────────────────────────

/// How far a run had come when it stopped.
fn came(tree: bool, designated: bool, titled: bool, wrote: bool) -> Answer {
    Answer { tree: tree.then(|| TREE.to_string()), designated, titled, wrote, ..Answer::new() }
}

#[test]
fn each_stop_ends_by_whether_anything_was_written_and_says_what_comes_next() {
    let lost = || Stop::Lost(Halt::Dial(DialError::Connect("refused".into())));
    let nothing = || came(false, false, false, false);
    let changed = || Stop::Changed(vec!["a".into()]);
    let differs = || Stop::Mismatched(vec!["a".into()]);
    let by_address = Some(Next::Abandon { tree: Some(TREE.into()) });
    let table = [
        ("a check of the client's", nothing(), Act::Make, Stop::refused("no"), (Ending::Refused, 3, None)),
        ("the board's refusal", nothing(), Act::Make, Stop::Board("no".into()), (Ending::Refused, 1, None)),
        ("the board lost before a write", nothing(), Act::Make, lost(), (Ending::Stopped, 4, Some(Next::Same))),
        ("a file that moved", nothing(), Act::Make, changed(), (Ending::Refused, 3, Some(Next::Same))),
        ("after the mint alone", came(true, false, false, true), Act::Make, lost(), (Ending::Stopped, 3, Some(Next::Same))),
        ("after the designation", came(true, true, false, true), Act::Make, lost(), (Ending::Stopped, 3, by_address.clone())),
        ("a file that moved there", came(true, true, false, true), Act::Make, changed(), (Ending::Stopped, 3, by_address)),
        ("after the title", came(true, true, true, true), Act::Make, lost(), (Ending::Stopped, 3, Some(Next::Continue))),
        ("the board's refusal there", came(true, true, true, true), Act::Make, Stop::Board("no".into()), (Ending::Stopped, 3, Some(Next::Continue))),
        ("a file that moved then", came(true, true, true, true), Act::Make, changed(), (Ending::Stopped, 3, Some(Next::Abandon { tree: None }))),
        ("a state that differs", came(true, true, true, true), Act::Make, differs(), (Ending::Mismatched, 3, Some(Next::Continue))),
        ("one that differs again", came(true, true, true, false), Act::Continue, differs(), (Ending::Mismatched, 3, Some(Next::Abandon { tree: None }))),
        ("a file that did not come back in time", came(true, true, true, true), Act::Make, Stop::NotRead { why: "late".into(), busy: false }, (Ending::Stopped, 3, Some(Next::Continue))),
        ("the same as it was gone on with", came(true, true, true, false), Act::Continue, Stop::NotRead { why: "late".into(), busy: false }, (Ending::Stopped, 4, Some(Next::Same))),
        ("a busy board then", came(true, true, true, false), Act::Continue, Stop::NotRead { why: "busy".into(), busy: true }, (Ending::Stopped, 3, Some(Next::Same))),
        ("a write with no answer", came(true, true, true, true), Act::Make, Stop::Unknown("no answer".into()), (Ending::Unknown, 3, Some(Next::Same))),
    ];
    for (what, answer, act, stop, ends) in table {
        let ended = ended(answer, act, stop);
        assert_eq!((ended.ending, ended.exit_code(), ended.next.clone()), ends, "{what}: {:?}", ended.said);
        assert_eq!(ended.said.iter().any(|line| line.contains("stays on this board")), ended.wrote, "{what}: {:?}", ended.said);
    }
}

// ── THE STATE BEFORE ITS SNAPSHOT ─────────────────────────────────────────

#[test]
fn no_snapshot_is_sent_that_a_reader_would_refuse() {
    // A piece that names one path twice, and one that names more than a walk
    // takes.
    for (second, most, why) in [("a.txt", None, "a.txt"), ("b.txt", Some(4), "more than 4 addresses")] {
        let mut world = World::default();
        world.doc(DOC_1, true).doc(TREE, false).doc(RECORD, false).doc(DRAFTS[0], false).doc(DRAFTS[1], false);
        let designation = world.typed(TREE, vec![span(DOC_1, 1)], vec![span(TREE, 1)], T_TREE_DESIGNATION);
        let one = world.path(TREE, RECORD, "a.txt", DRAFTS[0]);
        let other = world.path(TREE, RECORD, second, DRAFTS[1]);
        let root = world.piece(TREE, &[DRAFTS[0], &one, DRAFTS[1], &other]);
        let fake = Fake::new(move |req| {
            let frame = fake::frame(req);
            fake::json(200, if frame["op"] == "make_link" { rejected("make_link", "ill_formed_link", None) } else { world.answer(&frame) })
        });
        let board = fake::board(&fake);
        let opened = Opened { token: Token::parse(&"a".repeat(32)).expect("a token"), principal: 3, account: ACCOUNT.into() };
        let wanted = wanted(Path::new("/somewhere/made"));

        let folder = Folder { real: "/somewhere/made".into(), key: Key::of(b"/somewhere/made"), nested: Vec::new(), taken_back: Vec::new(), unreached: Vec::new(), by: By::ItsFiles };
        let source = Source { entries: Vec::new(), left_out: Vec::new(), format: Format::Sha1, origin: Origin::Folder(folder) };
        let ground = Ground::nothing("no board was asked");
        let terms = Terms { published: false, rule: &wanted.rule, label: b"made", ground: &ground, own: NO_SECRETS.beside(None), lines: &Lines::none };
        let plan = plan(source, &terms, Told::nothing("no board was asked"), &BTreeMap::new(), &Bounds::default()).expect("no bound is passed");

        let mut seat = Nobody;
        let mut run = Run::new(&board, &opened, &wanted, &NO_SECRETS, &mut seat, &record::System);
        run.bounds.addresses = most.unwrap_or(run.bounds.addresses);
        let words = Stood { spans: vec![StoredIspan { chain: format!("{RECORD}.0.1"), first: 1, width: 1 }] };
        let sealed = run.seal(TREE, &designation, &plan, &words, &[], &[root]);
        assert!(matches!(&sealed, Err(Stop::Failed(said)) if said.contains(why)), "{sealed:?}");
        assert!(!fake.log().iter().any(|line| line.ends_with(" make_link")), "{:?}", fake.log());
    }
}

// ── WHAT A BOARD SAYS OF ITSELF ───────────────────────────────────────────

/// A board whose health says of its machine what it does, with no session
/// opened there and with one: a plan has the board's own word, and a board
/// that did not say is told as one that did not, never as one that said no.
#[test]
fn a_plan_has_the_boards_own_word_on_its_machine_or_that_it_gave_none() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    std::fs::write(tmp.path().join("a.txt"), b"one\n").expect("a file");
    for (auth, word) in [(json!({"claimant": ACCOUNT, "local_trust": true}), Ok(true)), (json!({"claimant": ACCOUNT, "local_trust": false}), Ok(false)), (json!({"claimant": ACCOUNT}), Err("the board does not say".to_string()))] {
        let fake = Fake::new(move |req| {
            if req.path == "/health" {
                return fake::json(200, json!({"ok": true, "log_position": 9, "auth": auth}));
            }
            let op = fake::frame(req)["op"].as_str().unwrap_or("?").to_string();
            fake::json(200, rejected(&op, "doc_not_registered", None))
        });
        let board = fake::board(&fake);
        let asked = Wanted { act: Act::Plan, ..wanted(tmp.path()) };
        let plan = import(Some(&board), &asked, &mut Nobody, &record::System).plan.expect("a plan with no session");
        assert_eq!(plan.told.trusts_its_machine, word);
        assert_eq!(plan.said().iter().any(|line| line.contains("anything running on the machine this board runs on")), word == Ok(true), "{word:?}");

        let opened = Opened { token: Token::parse(&"a".repeat(32)).expect("a token"), principal: 3, account: ACCOUNT.into() };
        let mut seat = Nobody;
        let run = Run::new(&board, &opened, &asked, &NO_SECRETS, &mut seat, &record::System);
        assert_eq!(run.told(&board.health().expect("its health"), false).trusts_its_machine, word, "under a session");
    }
}

// ── A WRITE ON A LOOK ─────────────────────────────────────────────────────

/// An act, asked of a board over a folder.
type Asked = fn(&Board, &Path) -> Answer;

/// Every act that writes in a tree that stands.
const WRITING: [(&str, Asked); 1] = [("an import with neither kind", |board, folder| without_a_kind(Some(board), &SourceAt::Folder(folder.to_path_buf())))];

/// A board that a guest asks of [`TREE`] alone: `answer` is what it says.
fn asked_of_the_tree(answer: Value) -> (Arc<Fake>, Board) {
    let fake = Fake::new(move |req| {
        let frame = fake::frame(req);
        assert!(!req.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("skepd-session")), "a guest asks");
        fake::json(200, if frame["op"] == "doc_metadata" { json!({"resp": "doc_metadata", "as_of": 9, "docs": [answer]}) } else { json!({"resp": "delivery", "items": [{"atom": json!({"type": "skep-head", "position": 1, "chain": "ab".repeat(32)}).to_string()}]}) })
    });
    let board = fake::board(&fake);
    (fake, board)
}

#[test]
fn a_look_is_refused_by_name_by_whatever_would_write_in_it() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let folder = std::fs::canonicalize(tmp.path()).expect("its own path").join("project");
    std::fs::create_dir_all(folder.join("src/deep")).expect("folders");
    // Which board it is, the chain says and the address does not.
    let config = |chain: &str| Config {
        origin: fake::origin().to_string(),
        chain: chain.repeat(32),
        tree: TREE.into(),
        principal: Some(3),
        change: None,
        sealed: None,
        base: Some(Base { snapshot: format!("{TREE}.0.2.7"), position: Some(7) }),
        going: None,
        passed: Vec::new(),
        made_by: record::MadeBy::Import,
    };
    let write = |chain: &str| record::take(&folder, &mut || {}).and_then(|held| held.write(&config(chain), &[])).expect("the record is written");
    let withheld = json!({"code": "withheld", "disposition": "reorder", "site": {"addr": TREE}});

    // With no record there is no tree, and both kinds are named.
    let (fake, board) = asked_of_the_tree(withheld.clone());
    for (what, act) in WRITING {
        let answer = act(&board, &folder);
        assert_eq!((answer.ending, answer.exit_code(), answer.next), (Ending::Refused, 3, None), "{what}");
        assert!(["`--private` makes", "`--published` makes"].iter().all(|kind| answer.said[0].contains(kind)), "{what}: {:?}", answer.said);
        assert_eq!(fake.log(), [""; 0], "{what}");
    }

    write("ab");
    for (what, act) in WRITING {
        for at in [folder.clone(), folder.join("src/deep")] {
            let answer = act(&board, &at);
            assert_eq!((answer.ending, answer.exit_code(), answer.tree.as_deref()), (Ending::Refused, 3, Some(TREE)), "{what}");
            assert_eq!(answer.next, Some(Next::Look(folder.clone())), "{what}: of the look's own folder");
            for part in [TREE, "a private look", "`skep import --private`", "`skep import --published`", "a board of your own"] {
                assert!(answer.said[0].contains(part), "{what}: {part} of {:?}", answer.said);
            }
            assert!(!answer.said[0].contains("becom"), "{what}: {:?}", answer.said);
            assert!(answer.said[0].contains("which this build does not have yet") && !answer.said[0].contains("secrets"), "{what}: a published import waits for its own building: {:?}", answer.said);
        }
    }

    // A tree that is published is none, and one of another board is not asked
    // about here.
    let published = World::new().metadata(TREE);
    let (_, board) = asked_of_the_tree(published);
    let answer = without_a_kind(Some(&board), &SourceAt::Folder(folder.clone()));
    assert!(answer.exit_code() == 3 && answer.said[0].contains("which is published") && answer.said[0].contains("does not stand yet"), "{:?}", answer.said);
    write("cd");
    let (fake, board) = asked_of_the_tree(withheld);
    let answer = without_a_kind(Some(&board), &SourceAt::Folder(folder.clone()));
    assert!(answer.exit_code() == 3 && answer.said[0].contains("on another board"), "{:?}", answer.said);
    assert!(!fake.log().iter().any(|line| line.ends_with(" doc_metadata")), "{:?}", fake.log());
    let answer = without_a_kind(None, &SourceAt::Folder(folder));
    assert!(answer.exit_code() == 3 && answer.said[0].contains("no board was named"), "{:?}", answer.said);
}
