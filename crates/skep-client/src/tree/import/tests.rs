//! The claims of an import that need no board of their own: the second read of
//! a file, the list of what a plan took, how each stop ends, the state that is
//! judged before its snapshot is sent, and what is refused over a look's
//! folder. Each board here is scripted.

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use serde_json::json;

use super::ask::Makes;
use super::ended::{ended, Then};
use super::staging::{part_of, Row as ListRow, Stood, Took};
use super::*;
use crate::board::fake::{self, Fake};
use crate::board::frames::T_TREE_DESIGNATION;
use crate::dial::DialError;
use crate::allow::Lines;
use crate::leak_gate::NO_SECRETS;
use crate::publication::StoredIspan;
use crate::tree::read::tests::{rejected, span, World};
use crate::tree::plan::{plan, Ground, Terms, Told};
use crate::tree::record::Config;
use crate::tree::source::folder::{By, Folder, Key};
use crate::tree::source::tests::no_rule;
use crate::tree::source::{Idle, Source};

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

    fn key_stores(&self) -> Vec<std::path::PathBuf> {
        Vec::new()
    }

    fn known(&self) -> Option<Known> {
        None
    }
}

fn wanted(folder: &Path) -> Wanted {
    Wanted { source: SourceAt::Folder(folder.to_path_buf()), published: false, rule: no_rule(), name: None, act: Act::Make, settings: Settings::default(), built_from: None, reference: None, yes: None, proof: None, allow_dirty: false }
}

/// Asks an import with neither kind of `board`, as somebody who has no session.
fn with_no_kind(board: Option<&Board>, folder: &Path) -> Answer {
    without_a_kind(board, &SourceAt::Folder(folder.to_path_buf()), false, &Settings::default(), &mut Nobody, &record::System)
}

// ── THE SECOND READ ───────────────────────────────────────────────────────

/// Two files that git's id cannot tell apart are two files at every later use
/// (TREE-RECORD-1022): the one that stands here now has the id that the plan
/// read, and other bytes of the same size. It is not sent for the plan's, not
/// taken for unmoved, and not the same to a plan made again.
#[test]
fn two_files_of_one_git_id_are_told_apart() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let at = tmp.path().join("a.bin");
    std::fs::write(&at, b"\0one").expect("a file");
    let read = |id: &str| {
        let mut source = crate::tree::source::folder::read(tmp.path(), &no_rule()).expect("the folder is read");
        source.entries[0].id = Some(id.to_string());
        source
    };
    let first = read("one id of both");
    let sent = |source: &Source| {
        let mut taken = 0;
        let ended = Again::of(source).each(&[0], |_, _| {
            taken += 1;
            Ok(())
        });
        (taken, matches!(ended, Err(Stop::Changed(files)) if files == ["a.bin"]))
    };
    assert_eq!(sent(&first), (1, false));
    std::fs::write(&at, b"\0two").expect("a file");
    let second = read("one id of both");
    assert_eq!(first.entries[0].id, second.entries[0].id);
    assert_eq!(sent(&first), (0, true), "none of its bytes are handed on");
    assert!(matches!(Again::of(&first).unmoved(), Err(Stop::Changed(_))));
    assert!(matches!(Again::of(&first).stands_as_read(0), Err(Stop::Changed(_))));
    assert!(!first.entries[0].is_as(&second.entries[0]));
}

// ── THE LIST ──────────────────────────────────────────────────────────────

#[test]
fn a_list_reads_back_from_as_many_atoms_as_it_needs() {
    let many: Took = (0..20_000).map(|k| (format!("a folder \"{}\"/{k:05}/{}", k % 7, "é".repeat(20)), ListRow { mode: [0o100_644, 0o100_755, 0o120_000][k % 3], cell: skep_cell::Cell { hash: *blake3::hash(&k.to_le_bytes()).as_bytes(), size: k as u64 }, upload: k % 5 == 0 })).collect();
    for (took, atoms) in [(Took::new(), 1), (many, 4)] {
        let list = list_of(&took, None);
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
    // Each row gives both figures as a cell gives them, by the function's name.
    let row = |path: &str, row: ListRow| list_of(&Took::from([(path.to_string(), row)]), None)[0].clone();
    let written: Value = serde_json::from_str(&row("a", ListRow { mode: 0o100_755, cell: skep_cell::Cell { hash: [7; 32], size: 9 }, upload: true })).expect("an atom is JSON");
    assert_eq!(written["files"], json!([{"path": "a", "mode": "100755", "size": 9, "hash": {"blake3": "07".repeat(32)}, "upload": true}]));
    // No record's statement is taken for one, nor a part that says too little.
    for other in [json!({"type": "snapshot", "act": "first_import"}), json!({"type": "source_took", "part": 2, "of": 1, "files": []}), json!({"type": "source_took", "part": 1, "of": 1, "files": [["a"]]}), json!({"type": "source_took", "part": 1, "of": 1, "files": [{"path": "a", "mode": "100644", "size": 1, "hash": {"sha3": "07".repeat(32)}, "upload": false}]})] {
        assert_eq!(part_of(other.to_string().as_bytes(), other["part"].as_u64().unwrap_or(1)), None, "{other}");
    }
}

// ── THE ENDINGS ───────────────────────────────────────────────────────────

/// What a look was begun with.
fn begun(rule: Rule, name: &[u8]) -> Begun {
    Begun { published: false, rule, name: name.to_vec(), reference: None, allow_dirty: false }
}

/// How far a run had come when it stopped, over a folder of a board's own.
fn came(tree: bool, designated: bool, titled: bool, wrote: bool) -> Answer {
    let wanted = wanted(Path::new("/somewhere/made"));
    let settings = Settings { board: Some("http://127.0.0.1:4000".into()), ..Settings::default() };
    let typed = Typed::over(Path::new("/somewhere/made"), None, settings);
    let begun = Some(begun(Rule::new(vec![b"*.log".to_vec()], Vec::new(), PER_FILE_CAP).expect("a pattern"), b"made"));
    Answer { tree: tree.then(|| TREE.to_string()), record: titled.then(|| RECORD.to_string()), designated, titled, wrote, stood: titled && !wrote, begun, ..Answer::new(typed, Some(&wanted)) }
}

/// EACH STOP ENDS BY WHAT STANDS: its word, its exit status and what comes
/// next. No line that would give up an import is next while the import can be
/// finished, and none is next at all where a file of the source stands in its
/// way.
#[test]
fn each_stop_ends_by_whether_anything_was_written_and_says_what_comes_next() {
    let lost = || Stop::Lost(Halt::Dial(DialError::Connect("refused".into())));
    let nothing = || came(false, false, false, false);
    let changed = || Stop::Changed(vec!["a".into()]);
    let differs = |stands| Stop::Mismatched { files: vec!["a".into()], stands };
    let gives_up = Some(Next::Abandon { tree: TREE.into() });
    let named = |answer: Answer| Answer { snapshot: Some(Base { snapshot: format!("{TREE}.0.2.9"), position: Some(9), change: None }), ..answer };
    let stood = || came(true, true, true, false);
    let whole = || came(true, true, true, true);
    let table = [
        ("a check of the client's", nothing(), Act::Make, Stop::refused("no"), (Ending::Refused, 3, None)),
        ("the board's refusal", nothing(), Act::Make, Stop::Board("no".into()), (Ending::Refused, 1, None)),
        ("the board lost before a write", nothing(), Act::Make, lost(), (Ending::Stopped, 4, Some(Next::Same))),
        ("a board that stays busy", nothing(), Act::Make, Stop::Busy("busy".into()), (Ending::Stopped, 3, Some(Next::Same))),
        ("an interrupt before a write", nothing(), Act::Make, Stop::Interrupted, (Ending::Stopped, 3, Some(Next::Same))),
        ("the session's end before a write", nothing(), Act::Make, Stop::SessionEnded, (Ending::Stopped, 3, Some(Next::Same))),
        ("a file that moved a second time", nothing(), Act::Make, changed(), (Ending::Refused, 3, Some(Next::Same))),
        ("a first write with no answer", nothing(), Act::Make, Stop::Unknown { why: "no answer".into(), makes: None }, (Ending::Unknown, 3, Some(Next::Trees))),
        ("after the mint alone", came(true, false, false, true), Act::Make, lost(), (Ending::Stopped, 3, Some(Next::Same))),
        ("after the designation", came(true, true, false, true), Act::Make, lost(), (Ending::Stopped, 3, gives_up.clone())),
        ("after the title", whole(), Act::Make, lost(), (Ending::Stopped, 3, Some(Next::Continue))),
        ("the board's refusal there", whole(), Act::Make, Stop::Board("no".into()), (Ending::Stopped, 3, Some(Next::Continue))),
        ("an interrupt there", whole(), Act::Make, Stop::Interrupted, (Ending::Stopped, 3, Some(Next::Continue))),
        ("a busy board there", whole(), Act::Make, Stop::Busy("busy".into()), (Ending::Stopped, 3, Some(Next::Continue))),
        ("a file that moved then", whole(), Act::Make, changed(), (Ending::Stopped, 3, None)),
        ("the same at a continue", whole(), Act::Continue, changed(), (Ending::Stopped, 3, None)),
        ("given up meanwhile", whole(), Act::Make, Stop::GivenUp, (Ending::Stopped, 3, Some(Next::Begin))),
        ("a state that differs", whole(), Act::Make, differs(true), (Ending::Mismatched, 3, Some(Next::Continue))),
        ("one that differs again", stood(), Act::Continue, differs(true), (Ending::Mismatched, 3, gives_up)),
        ("one reading that came otherwise", whole(), Act::Make, differs(false), (Ending::Mismatched, 3, Some(Next::Continue))),
        ("the same at a continue", stood(), Act::Continue, differs(false), (Ending::Mismatched, 3, Some(Next::Continue))),
        ("a file that did not come back in time", whole(), Act::Make, Stop::NotRead("late".into()), (Ending::Stopped, 3, Some(Next::Continue))),
        ("a continue that lost the board at once", stood(), Act::Continue, lost(), (Ending::Stopped, 4, Some(Next::Continue))),
        ("a file it needs that is not as it was", stood(), Act::Continue, Stop::Refused { said: vec!["no".into()], then: Then::Nothing }, (Ending::Refused, 3, None)),
        ("a write with no answer", whole(), Act::Make, Stop::Unknown { why: "no answer".into(), makes: None }, (Ending::Unknown, 3, Some(Next::Trees))),
        ("behind the snapshot", named(whole()), Act::Make, lost(), (Ending::Stopped, 3, Some(Next::Begin))),
        ("the same at a continue that wrote it", named(whole()), Act::Continue, Stop::Failed("the disk".into()), (Ending::Stopped, 3, Some(Next::Begin))),
        ("a plan whose board was lost", nothing(), Act::Plan, lost(), (Ending::Stopped, 4, Some(Next::Same))),
    ];
    for (what, answer, act, stop, ends) in table {
        let (wrote, stands) = (answer.wrote, answer.tree.is_some() && answer.snapshot.is_none());
        let ended = ended(answer, act, stop);
        assert_eq!((ended.ending, ended.exit_code(), ended.next.clone()), ends, "{what}: {:?}", ended.said);
        let said = ended.said.join(" ");
        assert_eq!(said.contains("Nothing was written"), !wrote && ended.ending != Ending::Unknown && act != Act::Plan, "{what}: {said}");
        assert_eq!(said.contains("stays on this board"), stands, "{what}: {said}");
        // Wherever the going on is named, what it asks stands beside it.
        let goes_on = "`skep import /somewhere/made --continue --board http://127.0.0.1:4000`";
        assert_eq!(said.contains(goes_on), said.contains("at this path alone and with the files that it still needs as they were"), "{what}: {said}");
        assert!(ended.next != Some(Next::Continue) || said.contains(goes_on), "{what}: {said}");
    }
    let begins = came(true, true, true, true).line_of(&Next::Begin);
    assert_eq!(begins.as_deref(), Some("skep import /somewhere/made --private --exclude '*.log' --name made --board http://127.0.0.1:4000"));
}

/// EACH SENT FILE THAT NOTHING NAMES IS TOLD wherever a run ends, with until
/// when it lies there; and a run whose only trace is such a file has written
/// nothing.
#[test]
fn a_sent_file_is_told_and_is_no_write() {
    let sent = Sent { path: "a.png".into(), size: 9, expires: Some(1_798_133_460_000), lies: Lies::Unplaced, content: ([1; 32], 9) };
    for stop in [Stop::Interrupted, Stop::Busy("busy".into()), Stop::Board("no".into()), Stop::Changed(vec!["b".into()])] {
        let answer = Answer { sent: vec![sent.clone()], ..came(false, false, false, false) };
        let said = ended(answer, Act::Make, stop).said.join(" ");
        assert!(said.contains("Nothing was written") && said.contains("Sent and not yet placed") && said.contains("a.png until 2026-12-24"), "{said}");
    }
}

/// WHAT A WRITE WITH NO VERDICT WAS TO MAKE IS NOT SAID TO BE MISSING, nor to
/// be there: the tree's state, its place on the list, a file that the write was
/// to place, and the giving up itself. The answer of it is `unknown` and names
/// the read that tells.
#[test]
fn what_an_unanswered_write_was_to_make_is_not_said_to_be_missing() {
    let unknown = |makes| Stop::Unknown { why: "no answer".into(), makes: Some(makes) };
    let table = [
        (came(true, false, false, true), Makes::Listing, "Whether it is on the list of your trees is not known", &["nothing names", "no state"][..]),
        (came(true, true, true, true), Makes::State, "Whether it has its state is not known", &["has no state"]),
        (came(true, true, true, true), Makes::Words, "What the write that has no answer was to make may stand beside it.", &[]),
        (came(true, true, true, true), Makes::GivingUp, &format!("Whether the import of {TREE} is given up is not known"), &["has no state", "No import goes on"]),
    ];
    for (answer, makes, says, never) in table {
        let ended = ended(answer, Act::Make, unknown(makes));
        let said = ended.said.join(" ");
        assert_eq!((ended.ending, &ended.next), (Ending::Unknown, &Some(Next::Trees)), "{makes:?}");
        assert!(said.contains(says) && never.iter().all(|word| !said.contains(word)), "{makes:?}: {said}");
    }
    let sent = |path: &str, lies, expires| Sent { path: path.into(), size: 9, expires, lies, content: ([1; 32], 9) };
    let answer = Answer { sent: vec![sent("a.png", Lies::PerhapsPlaced, Some(1_798_133_460_000)), sent("b.png", Lies::Unplaced, Some(1_798_133_460_000)), sent("c.png", Lies::PerhapsSent, None), sent("d.png", Lies::PerhapsAnothers, None)], ..came(true, true, true, true) };
    let ended = ended(answer, Act::Make, unknown(Makes::Words));
    for line in ["Sent, and placed where the write that has no answer landed", "Sent and not yet placed, each counted against the account until the board lets it go: b.png until 2026-12-24.", "Whether the board took this one is not known", "Sent, and named by nothing of this import: d.png. Whether a record of another tree of yours names it was not looked at"] {
        assert_eq!(ended.said.iter().filter(|said| said.contains(line)).count(), 1, "{line}: {:?}", ended.said);
    }
    let of = |name: &str| ended.document()["uploads"]["sent"].as_array().expect("a list").iter().find(|sent| sent["path"] == name).expect("it is told")["is"].clone();
    assert_eq!([of("a.png"), of("b.png"), of("c.png"), of("d.png")], [json!("perhaps_placed"), json!("unplaced"), json!("perhaps_sent"), json!("perhaps_anothers")]);
}

/// THE LINE THAT BEGINS AN IMPORT AGAIN GIVES ITS NAME, but for a folder's own
/// that no line could give: the folder has it again with none given. A name
/// that is not the folder's own is given whatever it is.
#[test]
fn a_name_that_no_line_can_give_is_left_to_the_folder() {
    // No line spells the board that a variable names.
    let by_a_variable = || Settings { besides: crate::tree::typed::Besides { board: Some("http://127.0.0.1:4000".to_string()), ..Default::default() }, ..Settings::default() };
    let begins = |folder: &str, name: &[u8]| {
        let at = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&[b"/somewhere/", folder.as_bytes()].concat()));
        let answer = Answer { begun: Some(begun(no_rule(), name)), ..Answer::new(Typed::over(&at, None, by_a_variable()), Some(&wanted(&at))) };
        answer.line_of(&Next::Begin).expect("a line")
    };
    for own in ["two\nlines", "--name", "-n", "--private"] {
        assert!(begins(own, own.as_bytes()).ends_with(" --private"), "{own:?}: {}", begins(own, own.as_bytes()));
    }
    for own in ["made", "a b", "$HOME", "it's"] {
        assert!(begins(own, own.as_bytes()).contains(" --private --name "), "{own:?}");
    }
    assert!(begins("made", b"-x").ends_with(" --private --name -x"));
}

/// NO SECRET THAT STANDS IN A NAME IS PRINTED, in a refusal ahead of the plan
/// as little as behind one; and a line that lost one is said not to be whole.
#[test]
fn a_secret_in_a_name_is_told_in_no_answer() {
    let token = ["gh", "p_", &"a1B2c3".repeat(6)].concat();
    let folder = format!("/somewhere/it's {token}");
    let wanted = Wanted { name: Some(format!("a {token}").into_bytes()), ..wanted(Path::new(&folder)) };
    let answer = Answer { begun: Some(begun(no_rule(), format!("a {token}").as_bytes())), ..Answer::new(Typed::over(Path::new(&folder), None, Settings::default()), Some(&wanted)) };
    for stop in [Stop::before(format!("{folder} is no folder."), Next::Same), Stop::GivenUp, Stop::Changed(vec![format!("{token}.txt")])] {
        let ended = ended(answer.clone(), Act::Make, stop).told(NO_SECRETS.beside(None));
        let printed = [ended.on_the_screen().join("\n"), ended.next_line().unwrap_or_default(), ended.document().to_string()].join("\n");
        assert!(!printed.contains(&token) && printed.contains("(a secret)"), "{printed}");
        assert!(ended.said.iter().any(|line| line.contains("is not whole")), "{printed}");
        assert_eq!(ended.document()["next"]["whole"], json!(false));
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
        let opened = Opened { token: Token::parse(&"a".repeat(32)).expect("a token"), principal: 3, account: ACCOUNT.into(), signer: None };
        let wanted = wanted(Path::new("/somewhere/made"));

        let folder = Folder { real: "/somewhere/made".into(), key: Key::of(b"/somewhere/made"), nested: Vec::new(), taken_back: Vec::new(), came: Default::default(), by: By::ItsFiles };
        let source = Source { entries: Vec::new(), left_out: Vec::new(), capped: Vec::new(), idle: Idle::default(), format: None, origin: Origin::Folder(folder) };
        let typed = Typed::default();
        let ground = Ground::nothing("no board was asked");
        let terms = Terms { published: false, rule: &wanted.rule, label: b"made", ground: &ground, typed: &typed, commit: None, own: NO_SECRETS.beside(None), lines: &Lines::none, named: false };
        let plan = plan(source, &terms, Told::nothing("no board was asked"), &BTreeMap::new(), &Bounds::default()).expect("no bound is passed");

        let mut seat = Nobody;
        let mut run = Run::new(&board, &opened, &wanted, &NO_SECRETS, &mut seat, &record::System, Answer::new(Typed::default(), None));
        run.bounds.addresses = most.unwrap_or(run.bounds.addresses);
        let words = Stood { spans: vec![StoredIspan { chain: format!("{RECORD}.0.1"), first: 1, width: 1 }] };
        let sealed = run.seal(TREE, &designation, &plan, &words, &[], &[root], None);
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
        assert_eq!(plan.said().iter().any(|line| line.contains("anything running on the machine this board runs on")), word != Ok(false), "{word:?}");

        let opened = Opened { token: Token::parse(&"a".repeat(32)).expect("a token"), principal: 3, account: ACCOUNT.into(), signer: None };
        let mut seat = Nobody;
        let mut run = Run::new(&board, &opened, &asked, &NO_SECRETS, &mut seat, &record::System, Answer::new(Typed::default(), None));
        assert_eq!(run.told(&board.health().expect("its health")).0.trusts_its_machine, word, "under a session");
    }
}

// ── A WRITE ON A LOOK ─────────────────────────────────────────────────────

/// An act, asked of a board over a folder.
type Asked = fn(&Board, &Path) -> Answer;

/// Every act that writes in a tree that stands.
const WRITING: [(&str, Asked); 1] = [("an import with neither kind", |board, folder| with_no_kind(Some(board), folder))];

/// A board that a guest asks of [`TREE`] alone: `answer` is what it says.
fn asked_of_the_tree(answer: Value) -> (Arc<Fake>, Board) {
    let fake = Fake::new(move |req| {
        // It has no claim, so nobody signs in.
        if req.body.is_empty() {
            return fake::json(200, json!({"ok": true}));
        }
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
        base: Some(Base { snapshot: format!("{TREE}.0.2.7"), position: Some(7), change: None }),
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
        // Which project may be this folder's, an account alone is told.
        assert!(answer.said[1].contains("Whether a project of yours was made of this folder was not asked"), "{what}: {:?}", answer.said);
        assert!(fake.log().iter().all(|line| line.contains("/health")), "{what}: {:?}", fake.log());
    }

    write("ab");
    for (what, act) in WRITING {
        for at in [folder.clone(), folder.join("src/deep")] {
            let answer = act(&board, &at);
            assert_eq!((answer.ending, answer.exit_code(), answer.tree.as_deref()), (Ending::Refused, 3, Some(TREE)), "{what}");
            assert_eq!(answer.next, Some(Next::Look(folder.clone())), "{what}: of the look's own folder");
            let again = format!("`skep import {} --private`", crate::sheet::shell_path(&folder));
            for part in [TREE, "a private look", &again, "with `--published`", "a published project on a board of your own"] {
                assert!(answer.said[0].contains(part), "{what}: {part} of {:?}", answer.said);
            }
            assert!(!answer.said[0].contains("becom"), "{what}: {:?}", answer.said);
            assert!(!answer.said[0].contains("does not have yet"), "{what}: {:?}", answer.said);
        }
    }

    // A tree that is published is none, and one of another board is not asked
    // about here.
    let published = World::new().metadata(TREE);
    let (_, board) = asked_of_the_tree(published);
    let answer = with_no_kind(Some(&board), &folder);
    assert!(answer.exit_code() == 3 && answer.said[0].contains("which is published") && answer.said[0].contains("does not have yet"), "{:?}", answer.said);
    write("cd");
    let (fake, board) = asked_of_the_tree(withheld);
    let answer = with_no_kind(Some(&board), &folder);
    let there = format!("move {}/.skep-folder to a place outside the folder", folder.display());
    assert!(answer.said.iter().any(|line| line.contains(&there) && line.contains(&format!("skep import {} --board {}", crate::sheet::shell_path(&folder), fake::origin()))), "{:?}", answer.said);
    assert!(answer.exit_code() == 3 && answer.said[0].contains("on another board"), "{:?}", answer.said);
    assert!(!fake.log().iter().any(|line| line.ends_with(" doc_metadata")), "{:?}", fake.log());
    let answer = with_no_kind(None, &folder);
    assert!(answer.exit_code() == 3 && answer.said[0].contains("no board was named"), "{:?}", answer.said);
}
