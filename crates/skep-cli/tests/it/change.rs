//! THE THIRTY-FOURTH COMMAND through the binary (`skep change new`,
//! SOURCE-CLIENT-1139): A CHANGE BEGUN in private and found again, with the folder
//! and the project as they were; WHAT IS NOT BUILT refused, with a line that works;
//! WHO CAN READ IT, said before, and the yes that a share of the whole account asks
//! for; WHAT ANYBODY ELSE SEES of it, which is nothing; WHERE A CHANGE COULD LEAD
//! NOWHERE; A START CUT OFF at each of its writes; TWO STARTS AT ONE MOMENT; and A
//! DOCUMENT IN A STRANGER's FORM, into which nothing is written.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};

use serde_json::{json, Value};
use skep_client::board::frames::{self, T_SNAPSHOT, T_STAGES_FOR, T_WORKS_ON};
use skep_client::board::{acked_addr, link_value, sole_entry, Answer, Board, SessionBody, Token, Opened};
use skep_client::change::document::{File, Met};
use skep_client::change::{open, read, NoTitle, NotEntered, Open, Unread};
use skep_client::sign::{sig_hex, Signer};
use skep_client::store::FileStore;
use skep_client::tree::read::Reader;
use skep_identity::{entry_body_make_link_replacing, entry_frame, unit_span, DocTerm, EntrySlot, LinkSlots};

use crate::common::{s, skep, skep_in, spawn, origin, tree, Passing, Run};
use crate::hire::{agent_keygen, claimed, hired};
use crate::import::{committed, document_of, op_of, typed, Stand, NO_GIT_SETTINGS};
use crate::publish::{at_a_terminal, digest_of, project_of};
use crate::share::Rig;

/// The files of the project here.
const FILES: [(&str, &[u8]); 2] = [("a.txt", b"one\n"), ("src/b.txt", b"two\n")];

/// Publishes `folder` on the board at `at`: the project's address.
pub fn publishes(at: &str, store: &Path, args: &[&str]) -> String {
    let run = |more: &[&str]| skep(&[&["import"], args, &["--published", "--board", at, "--dir", s(store)], more].concat(), &NO_GIT_SETTINGS, None);
    let landed = run(&[&format!("--yes={}", digest_of(&run(&[])))]);
    assert_eq!(landed.code, 0, "{landed:?}");
    project_of(&landed)
}

/// A board with a project published of a folder, which follows no branch.
pub fn project() -> (Stand, PathBuf, String) {
    let stand = Stand::new();
    let folder = stand.folder("project", &FILES);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    (stand, folder, project)
}

/// Runs `skep change new` with `args`, the board and the store named by flags.
pub fn new(stand: &Stand, args: &[&str]) -> Run {
    skep(&[&["change", "new"], args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None)
}

pub fn head(stand: &Stand) -> u64 {
    stand.asked(|board, _| board.health().unwrap().log_position())
}

/// The address of the change that a run began.
#[track_caller]
pub fn begun(run: &Run) -> String {
    assert!(run.code == 0 && run.out.lines().count() == 1, "{run:?}");
    run.out.trim_end().strip_prefix("begun ").unwrap_or_else(|| panic!("{run:?}")).to_string()
}

/// The changes that the claimant has open on `project`.
fn opened(stand: &Stand, project: &str) -> Vec<Open> {
    stand.asked(|board, token| open(&Reader::new(board, Some(token)), "1.0.1", project).unwrap())
}

/// A change's address and title, as it is listed.
fn listed(address: &str, title: &str) -> Open {
    Open { address: address.to_string(), title: Ok(title.as_bytes().to_vec()) }
}

/// Asserts that a run began nothing, ends `code` and says `words`.
#[track_caller]
fn begins_nothing(run: &Run, code: i32, words: &str) {
    assert!(run.code == code && run.out.is_empty() && run.err.contains(words), "`{words}`: {run:?}");
}

/// The lines that an answer gives to be typed.
pub fn lines_of(said: &str) -> Vec<String> {
    said.split('`').filter(|words| words.starts_with("skep ") && !words.contains('<') && words.contains(" --")).map(str::to_string).collect()
}

/// A change is begun over the project's current state, in its folder and outside of it.
/// The folder is left byte for byte, and an export into it answers as before; a second
/// one names the first, and both are found, each with its own title.
#[test]
fn a_change_is_begun_and_found_again_and_the_folder_is_left() {
    let (stand, folder, project) = project();
    let state = stand.asked(|board, token| Reader::new(board, Some(token)).current(&project).unwrap().acted.snapshot);
    let export = || skep_in(&folder, &["export", "--dir", s(&stand.store)], &[], None);
    let first_export = export();
    let seen = || {
        let times = |path: &str| fs::metadata(folder.join(path)).unwrap().modified().unwrap();
        (tree(&folder), times("a.txt"), times("src/b.txt"), times(".skep-folder"))
    };
    let was = seen();

    let first = skep_in(&folder, &["change", "new", "--hidden", "-m", "  Mend the red door ", "--dir", s(&stand.store)], &[], None);
    let one = begun(&first);
    assert_eq!(seen(), was);
    for words in ["title:    Mend the red door\n", &format!("over its current state, {state}"), "account:  1.0.1, principal 1, whose name the change bears: the record of this folder says so", "no account stands above it", "whoever runs this board.", "How long hidden holds: until you hand the change in, by `skep seal`", "public while the project still has the hole", &format!("To edit a file of the project in it: `skep edit-text <path> --change {one} --old <words> --new <words>"), "This folder is not in the change"] {
        assert!(first.err.contains(words), "`{words}`: {}", first.err);
    }
    assert!(!first.err.contains("open on this project already") && !first.err.contains("shows an older state"), "{}", first.err);

    let second = new(&stand, &["--hidden", "-m", "Mend the red door", "--tree", &project]);
    let two = begun(&second);
    assert!(second.err.contains(&format!("1.0.1 has one change open on this project already. The new one is another, and holds nothing of it:\n  {one}  Mend the red door\n")), "{}", second.err);
    assert!(!second.err.contains("This folder"), "{}", second.err);
    assert_eq!(opened(&stand, &project), [listed(&one, "Mend the red door"), listed(&two, "Mend the red door")]);

    let third = document_of(&new(&stand, &["--hidden", "-m", "naïve \u{202e}words", "--tree", &project, "--json"]));
    assert_eq!((&third["outcome"], &third["ending"], &third["hidden"], &third["title"], &third["state"]["address"]), (&json!("begun"), &json!("done"), &json!(true), &json!("naïve \u{202e}words"), &json!(state)), "{third}");
    assert_eq!(third["open_before"], json!([{"change": one, "title": "Mend the red door"}, {"change": two, "title": "Mend the red door"}]));

    // The document names the state and the title; the links name their two ends by
    // their own addresses, and stand in the one staging draft.
    stand.asked(|board, token| {
        let reader = Reader::new(board, Some(token));
        let kept = read(&reader, &one).unwrap();
        assert_eq!((&kept.document().state, kept.document().files.len()), (&state, 0));
        let draft = kept.document().title.document().unwrap();
        assert_eq!(third["words_in"], json!(draft));
        for (ty, from, count) in [(T_STAGES_FOR, &draft, 1), (T_WORKS_ON, &one, 3)] {
            let links = links_of(board, Some(token), ty, &project);
            assert_eq!(links.len(), count, "{ty}: {links:?}");
            assert!(links.iter().all(|link| link.starts_with(&format!("{draft}.0.2."))), "{links:?}");
            let value = link_value(sole_entry(&asked(board, Some(token), &frames::read_link(&links[..1]))).unwrap()).unwrap().unwrap();
            let ends = [&value.from, &value.to].map(|slot| slot.iter().map(|span| (span.start.clone(), span.is_unit())).collect::<Vec<_>>());
            assert_eq!(ends, [vec![(from.clone(), true)], vec![(project.clone(), true)]]);
        }
    });

    // Each line that the answers give works, and the folder is exported as before: the
    // one that writes the change is for the folder alone, and is typed in it below.
    let (enters, lines): (Vec<String>, Vec<String>) = [&first, &second].iter().flat_map(|run| lines_of(&run.err)).partition(|line| line.starts_with("skep export "));
    assert_eq!((lines.len(), enters.len()), (4, 1), "{lines:?} {enters:?}");
    assert!(enters[0].starts_with(&format!("skep export --change {one} ")), "{enters:?}");
    for line in lines {
        let run = typed(&line, stand.dir.path(), &[]);
        assert!(run.code == 0 && run.out.contains(if line.starts_with("skep diff") { "it edits no file" } else { "src/b.txt" }), "{line}: {run:?}");
    }
    let last_export = export();
    assert_eq!((last_export.code, &last_export.out), (first_export.code, &first_export.out), "{first_export:?} {last_export:?}");
}

pub fn asked(board: &Board, token: Option<&Token>, frame: &Value) -> Value {
    let Answer::Document(answer) = board.op(token, frame).unwrap() else { panic!("the session ended") };
    assert_ne!(answer["resp"], "rejected", "{answer}");
    answer
}

/// The links of the type `ty` that lead to `to`, for whoever holds `token`.
fn links_of(board: &Board, token: Option<&Token>, ty: &str, to: &str) -> Vec<String> {
    let answer = asked(board, token, &frames::find_links_ftt(ty, to));
    answer["addrs"].as_array().unwrap_or_else(|| panic!("{answer}")).iter().map(|link| link.as_str().unwrap().to_string()).collect()
}

/// What is not built is refused before a board is asked, and what is wrong is named;
/// the line that the refusal gives begins one. No refused line writes.
#[test]
fn what_is_not_built_is_refused_with_the_line_that_works() {
    let (stand, _, project) = project();
    let before = head(&stand);
    let open = new(&stand, &["-m", "A door's hinge", "--tree", &project]);
    begins_nothing(&open, 3, "a change is one that everybody sees from its start, with its title and its maker, and that is not built yet. Nothing was written.");
    let issue = new(&stand, &["--hidden", "-m", "A door's hinge", "--for", "1.0.1.0.99", "--tree", &project]);
    begins_nothing(&issue, 3, "names the issue it is for is not built yet");
    for (args, code, words) in [
        (&["change", "new", "--hidden"][..], 2, "a title is required, by `-m`"),
        (&["change", "new", "--hidden", "-m", "  "], 2, "the title is empty"),
        (&["change", "new", "--hidden", "-m", "a\nb"], 2, "the title is one line"),
        (&["change", "new", "--hidden", "-m", &"x".repeat(501)], 2, "longer than 500 bytes"),
        (&["change", "new", "--hidden", "-m", "x"], 2, "no project is named"),
        (&["change", "new", "--hidden", "-m", "x", "--tree", "door"], 2, "is no project's address"),
        (&["change"], 2, "what is to be done is required"),
        (&["change", "list"], 3, "`skep change list` is not built yet"),
        (&["change", "begin"], 2, "is nothing that is done with a change"),
    ] {
        let run = skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
        begins_nothing(&run, code, words);
    }
    let document = document_of(&new(&stand, &["-m", "x", "--tree", &project, "--json"]));
    assert_eq!((&document["outcome"], &document["ending"]), (&json!("refused"), &json!("refused")));
    assert_eq!(head(&stand), before);

    for refused in [open, issue] {
        let line = lines_of(&refused.err).pop().expect("the line that works");
        begun(&typed(&line, stand.dir.path(), &[]));
    }
    assert_eq!(opened(&stand, &project).len(), 2);
}

/// Nobody else learns of a change: neither another account nor a guest finds it, its
/// maker's draft or a word of its title, from the project or in the feed.
#[test]
fn nobody_else_learns_of_a_change() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let folder = dir.path().join("project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.txt"), "one\n").unwrap();
    let project = publishes(&rig.origin, &rig.store, &[s(&folder)]);
    let stranger = stranger(&rig);
    let since = rig.position();
    let seen = |who: Option<&Token>| {
        let ask = |frame: &Value| {
            let mut answer = asked(&rig.board, who, frame);
            // The board's own position moves with every write.
            answer.as_object_mut().unwrap().remove("as_of");
            answer
        };
        [T_WORKS_ON, T_STAGES_FOR, "1.1.0.1.0.1.0.3.65"].map(|ty| ask(&frames::find_links_ftt(ty, &project))).into_iter().chain([ask(&frames::doc_metadata(&[&project])), ask(&frames::window_four(frames::Slot::Any, frames::Slot::Any, frames::Slot::Spans(frames::unit_span(&project).as_array().unwrap()), frames::Slot::Any, None, 100))]).collect::<Vec<_>>()
    };
    let before = [None, Some(&stranger)].map(seen);
    let run = skep(&["change", "new", "--hidden", "-m", "quincunx", "--tree", &project, "--board", &rig.origin, "--dir", s(&rig.store), "--json"], &[], None);
    let made = document_of(&run);
    assert!(run.err.contains("; and anything that runs on the machine that the board is on, since the board trusts that machine."), "{}", run.err);
    assert_eq!([None, Some(&stranger)].map(seen), before);
    let [change, draft] = ["change", "words_in"].map(|member| made[member].as_str().unwrap().to_string());
    for who in [None, Some(&stranger)] {
        for document in [&change, &draft] {
            let Answer::Document(refused) = rig.board.op(who, &frames::retrieve_v(document, 1, 9)).unwrap() else { panic!("closed") };
            assert_eq!(refused["code"], "withheld", "{refused}");
        }
        for drafts in [false, true] {
            let query = skep_client::board::ChangesQuery { since, drafts, ..Default::default() };
            let page = format!("{:?}", rig.board.changes(who, &query).unwrap());
            assert!(!page.contains(&change) && !page.contains(&draft) && !page.contains("quincunx"), "{page}");
        }
    }
}

/// An account of nobody's kin, `1.0.2`, and a session of it.
pub fn stranger(rig: &Rig) -> Token {
    stranger_on(&rig.board)
}

/// [`stranger`], on a board that another rig has.
pub fn stranger_on(board: &Board) -> Token {
    let bare = |principal: u64| match board.session_open(SessionBody::Bare { principal }).unwrap() {
        Opened::Token(token) => token,
        other => panic!("{other:?}"),
    };
    asked(board, Some(&bare(0)), &frames::delegate("1.0.2", 904, None));
    bare(904)
}

/// A share of the whole account is named, and waits for the yes to exactly what was
/// said; one with an account beneath, which reads it anyway, is named and waits for
/// none; and one that was taken back is neither.
#[test]
fn a_share_of_the_whole_account_is_named_and_waits_for_a_yes() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let folder = dir.path().join("project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.txt"), "one\n").unwrap();
    let project = publishes(&rig.origin, &rig.store, &[s(&folder)]);
    stranger(&rig);
    let new = |title: &str, more: &[&str]| skep(&[&["change", "new", "--hidden", "-m", title, "--tree", &project, "--board", &rig.origin, "--dir", s(&rig.store)], more].concat(), &[], None);
    assert!(!new("none", &[]).err.contains("by a share"));

    let shares = |to: &str| serde_json::from_str::<Value>(&rig.share(&["--whole-account", "--to", to, "--yes"]).out).unwrap()["at"].as_str().expect("the grant").to_string();
    shares("1.0.1.2");
    let beneath = new("beneath", &[]);
    begun(&beneath);
    assert!(beneath.err.contains("And by a share of the whole account 1.0.1: the account 1.0.1.2."), "{}", beneath.err);

    let grant = shares("1.0.2");
    let before = rig.position();
    let waits = new("a hole in the door", &[]);
    begins_nothing(&waits, 3, "the account 1.0.2. What was read is not taken back by ending the share.");
    let digest = waits.err.split("--yes=").nth(1).expect("the digest")[..64].to_string();
    let document = document_of(&new("a hole in the door", &["--json"]));
    assert_eq!((&document["digest"], &document["outcome"]), (&json!(digest), &json!("refused")), "{document}");
    // The yes is to that title and no other.
    let other = new("another", &[&format!("--yes={digest}")]);
    begins_nothing(&other, 3, "is that of another statement");
    assert_eq!(rig.position(), before);
    begun(&new("a hole in the door", &[&format!("--yes={digest}")]));

    assert_eq!(rig.share(&["--revoke", &grant, "--yes"]).code, 0);
    let ended = new("after", &[]);
    begun(&ended);
    assert!(!ended.err.contains("1.0.2."), "{}", ended.err);
}

/// At a terminal the yes is a typed word, and a `no` begins none.
#[test]
fn a_person_begins_a_change_that_another_reads_by_a_typed_word() {
    let (stand, _, project) = project();
    // Every account on the board is such a reader too.
    stand.asked(|board, token| signed_grant(&stand, board, token));
    let line = ["change", "new", "--hidden", "-m", "typed", "--tree", &project];
    let (code, out, seen) = at_a_terminal(&stand, &line, "no\n");
    assert!(code == 3 && out.is_empty() && seen.contains("every account on this board"), "{seen}");
    assert_eq!(opened(&stand, &project), []);
    let (code, out, seen) = at_a_terminal(&stand, &line, "y\nbegin\n");
    assert!(code == 0 && out.starts_with("begun ") && !seen.contains("has changed"), "{seen}");
    assert_eq!(seen.matches("A hidden change is to be begun:").count(), 1, "said once: {seen}");
}

/// Shares the claimant's whole account with every account.
fn signed_grant(stand: &Stand, board: &Board, token: &Token) {
    let slots = ["1.0.1", frames::T_GRANT].map(|address| [unit_span(&skep_client::address::parse_address(address).unwrap())]);
    let body = skep_identity::entry_body_make_link(LinkSlots { from: EntrySlot(&slots[0]), to: EntrySlot(&[]), ty: EntrySlot(&slots[1]) });
    signed(&stand.store, board, token, frames::make_link("1.0.1.0.1", &["1.0.1"], &[], frames::T_GRANT, None), "1.0.1.0.1", &body);
}

/// Sends `frame`, a write into the claimant's published document `doc`, signed over
/// `body`.
pub fn signed(store: &Path, board: &Board, token: &Token, mut frame: Value, doc: &str, body: &skep_identity::EntryBody) -> Value {
    let store = FileStore::open(store);
    let key = store.device_keys().unwrap().remove(0);
    let signer = store.load(&store.key_path(&key.fingerprint)).unwrap().signer();
    let of = |address: &str| skep_client::address::parse_address(address).unwrap();
    let alg = Signer::public_key(&signer).alg();
    let bytes = entry_frame(alg, board.board_term().unwrap().unwrap(), &of("1.0.1"), DocTerm::One(&of(doc)), body);
    frame["attest"] = json!({"alg": alg, "sig": sig_hex(&Signer::sign(&signer, &bytes))});
    asked(board, Some(token), &frame)
}

/// Gives the claimant's `project` a later state, of the same names and versions but for
/// `swap`, a version and the one that takes its place: the state that was current, and
/// the later one.
pub fn later_state(store: &Path, board: &Board, token: &Token, project: &str, swap: Option<(&str, &str)>) -> (String, String) {
    later_state_of(store, board, token, project, |names| {
        let to: Vec<String> = names.into_iter().map(|name| swap.filter(|(old, _)| *old == name).map_or(name, |(_, new)| new.to_string())).collect();
        assert!(swap.is_none_or(|(_, new)| to.iter().any(|address| address == new)), "{to:?}");
        to
    })
}

/// The same, with the names that `of_them` makes of those of the state that is current.
pub fn later_state_of(store: &Path, board: &Board, token: &Token, project: &str, of_them: impl FnOnce(Vec<String>) -> Vec<String>) -> (String, String) {
    let first = Reader::new(board, Some(token)).current(project).unwrap().acted.snapshot;
    let value = link_value(sole_entry(&asked(board, Some(token), &frames::read_link(&[&first]))).unwrap()).unwrap().unwrap();
    let of = |address: &str| skep_client::address::parse_address(address).unwrap();
    let to = of_them(value.to.iter().map(|span| span.start.clone()).collect());
    let to_spans: Vec<_> = to.iter().map(|address| unit_span(&of(address))).collect();
    let ty = [unit_span(&of(T_SNAPSHOT))];
    // The same words made it, by where they were written.
    let words: Vec<_> = value.from.iter().map(|span| (span.start.clone(), span.count().unwrap())).collect();
    let from: Vec<_> = words.iter().map(|(start, width)| frames::end_span(start, *width)).collect();
    let from_spans: Vec<_> = words
        .iter()
        .map(|(start, width)| {
            let start = of(start).tumbler().clone();
            let zeros = std::iter::repeat_n(skep_address::Nat::from(0u32), start.len() - 1);
            let width = skep_address::Tumbler::new(zeros.chain([skep_address::Nat::from(*width)]).collect::<Vec<_>>()).unwrap();
            skep_address::Span::new(start, width).unwrap()
        })
        .collect();
    let body = entry_body_make_link_replacing(LinkSlots { from: EntrySlot(&from_spans), to: EntrySlot(&to_spans), ty: EntrySlot(&ty) }, &of(&first));
    let mut frame = frames::make_link_ends(project, frames::spans_end(&from), frames::addrs_end(&to.iter().map(String::as_str).collect::<Vec<_>>()), T_SNAPSHOT, None);
    frame["replaces"] = json!(first);
    let later = signed(store, board, token, frame, project, &body);
    (first, acked_addr(&later).unwrap().to_string())
}

/// Where the project has a later state than the folder shows, the change is over the
/// later one, and the folder is said to show an older.
#[test]
fn a_change_is_over_the_current_state_where_the_folder_shows_an_older() {
    let (stand, folder, project) = project();
    let (first, later) = stand.asked(|board, token| later_state(&stand.store, board, token, &project, None));
    let run = skep_in(&folder, &["change", "new", "--hidden", "-m", "x", "--dir", s(&stand.store), "--json"], &[], None);
    let document = document_of(&run);
    assert_eq!((&document["state"]["address"], &document["folder_shows"]), (&json!(later), &json!(first)), "{document}");
    assert!(run.err.contains(&format!("This folder shows an older state of the project, {first}, by its record. The change is over the current one, {later}")), "{}", run.err);
    let kept = stand.asked(|board, token| read(&Reader::new(board, Some(token)), document["change"].as_str().unwrap()).unwrap());
    assert_eq!(kept.document().state, later);
}

/// Where a change could lead nowhere none is begun, and it is said why: in a look, on
/// a project that follows a branch, on one whose import has not ended, and where there
/// is no project.
#[test]
fn no_change_is_begun_where_it_could_lead_nowhere() {
    let stand = Stand::new();
    let look = stand.folder("look", &FILES);
    let look = document_of(&stand.import(&[s(&look), "--private", "--json"]))["tree"].as_str().unwrap().to_string();
    let repository = stand.folder("repository", &FILES);
    committed(&repository);
    let follows = publishes(&stand.at, &stand.store, &[s(&repository), "--git", "main"]);
    // One import stops before its state.
    let stopped = stand.folder("stopped", &FILES);
    stand.under(|_, body| if String::from_utf8_lossy(body).contains(frames::T_PIECE) || String::from_utf8_lossy(body).contains(T_SNAPSHOT) && op_of(body) == "make_link" { Passing::Lost } else { Passing::On });
    let stopped = document_of(&stand.import(&[s(&stopped), "--private", "--json"]))["tree"].as_str().unwrap().to_string();
    stand.under(|_, _| Passing::On);
    let before = head(&stand);
    for (project, words) in [(&look, "is a private look at a project"), (&follows, "follows the branch refs/heads/main of a git repository"), (&stopped, "has no state yet"), (&"1.0.1.0.1".to_string(), "is no project"), (&"1.0.1.0.9999".to_string(), "nothing stands at")] {
        let run = new(&stand, &["--hidden", "-m", "x", "--tree", project]);
        begins_nothing(&run, 3, words);
        assert!(run.err.contains("Nothing was written."), "{}", run.err);
        assert!(!run.err.contains("skep sync"), "no act that this build lacks: {}", run.err);
        for line in lines_of(&run.err) {
            assert_eq!(typed(&line, stand.dir.path(), &[]).code, 0, "{line}");
        }
    }
    assert_eq!(head(&stand), before);
    // A commit that is named by its id follows nothing, and takes a change.
    let another = stand.folder("another", &[("c.txt", b"three\n")]);
    let id = committed(&another);
    let by_id = publishes(&stand.at, &stand.store, &[s(&another), "--git", &id]);
    begun(&new(&stand, &["--hidden", "-m", "x", "--tree", &by_id]));
}

/// A start that is cut off at any of its writes, before the board has it or after,
/// leaves no change that is listed and cannot be read; an answer that was lost once is
/// asked for again, and the change is begun once.
#[test]
fn a_start_cut_off_at_any_write_lists_nothing_that_cannot_be_read() {
    let writes = |body: &[u8]| ["create_new_document", "insert", "make_link"].contains(&op_of(body).as_str());
    let (stand, _, project) = project();
    // The first start on a project writes six times, and a later one four.
    for (starts, count) in [("first", 6), ("later", 4)] {
        let mut stood = opened(&stand, &project);
        for cut in 1..=count {
            for lost_answer in [false, true] {
                let mut met = 0;
                stand.under(move |_, body| {
                    met += usize::from(writes(body));
                    match met {
                        n if n < cut => Passing::On,
                        n if n == cut && lost_answer && writes(body) => Passing::AnswerLost,
                        _ => Passing::Lost,
                    }
                });
                // One staging draft that stands makes every start a later one.
                let on = if starts == "first" { None } else { Some(()) };
                if on.is_none() && stand_has_a_draft(&stand, &project) {
                    stand.under(|_, _| Passing::On);
                    continue;
                }
                let run = new(&stand, &["--hidden", "-m", &format!("{starts} {cut}"), "--tree", &project]);
                stand.under(|_, _| Passing::On);
                assert!(run.code == 3 && run.out.is_empty() && !run.err.contains("othing was written"), "{starts}, {cut}, {lost_answer}: {run:?}");
                let now = opened(&stand, &project);
                assert!(now.iter().all(|change| change.title.is_ok()), "{now:?}");
                // The last write alone lists it.
                let is_in = cut == count && lost_answer;
                assert_eq!(now.len(), stood.len() + usize::from(is_in), "{starts}, {cut}, {lost_answer}: {now:?}");
                let known = if cut == count { "whether the change is begun is not known" } else { "no change was begun. " };
                assert!(run.err.contains(known), "{starts}, {cut}, {lost_answer}: {}", run.err);
                stood = now;
            }
        }
    }
    // Each answer lost once, one after another.
    for cut in 1..=4 {
        let stood = opened(&stand, &project).len();
        let mut met = 0;
        stand.under(move |_, body| {
            met += usize::from(writes(body));
            if met == cut && writes(body) { Passing::AnswerLost } else { Passing::On }
        });
        let run = new(&stand, &["--hidden", "-m", "once", "--tree", &project]);
        stand.under(|_, _| Passing::On);
        begun(&run);
        assert_eq!(opened(&stand, &project).len(), stood + 1, "{cut}");
    }
}

fn stand_has_a_draft(stand: &Stand, project: &str) -> bool {
    stand.asked(|board, token| skep_client::change::staging_draft(&Reader::new(board, Some(token)), "1.0.1", project).unwrap()).is_some()
}

/// Starts at one moment are all found, each with its own title, whether they made a
/// staging draft each or wrote into one.
#[test]
fn starts_at_one_moment_are_all_found_each_with_its_own_title() {
    let (stand, _, project) = project();
    for round in 0..2 {
        let stood = opened(&stand, &project).len();
        let begins = Arc::new(Barrier::new(3));
        let made: Arc<Mutex<Vec<Open>>> = Arc::default();
        std::thread::scope(|scope| {
            for k in 0..3 {
                let (begins, made, stand, project) = (Arc::clone(&begins), Arc::clone(&made), &stand, &project);
                scope.spawn(move || {
                    let title = format!("round {round}, start {k}");
                    begins.wait();
                    let run = new(stand, &["--hidden", "-m", &title, "--tree", project]);
                    made.lock().unwrap().push(listed(&begun(&run), &title));
                });
            }
        });
        let now = opened(&stand, &project);
        assert_eq!(now.len(), stood + 3);
        assert!(made.lock().unwrap().iter().all(|change| now.contains(change)), "{now:?}");
    }
}

/// An agent of the claimant's begins one in its own name, under its own account; and in
/// its person's folder with the person's key it is told that the name is the person's.
#[test]
fn an_agent_is_told_whose_name_a_change_bears() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = spawn(&dir.path().join("board"), false);
    let at = origin(daemon.port());
    let owner = dir.path().join("owner");
    let board = claimed(&at, &owner, &dir.path().join("anchors"));
    let agent = dir.path().join("agent");
    let (payload, _) = agent_keygen(&agent, "scribe");
    let done = hired(&board, &owner, &payload, &dir.path().join("custody"));
    let (account, principal) = (done.facts.account, done.facts.principal.to_string());
    let folder = dir.path().join("project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.txt"), "one\n").unwrap();
    let project = publishes(&at, &owner, &[s(&folder)]);

    let as_itself = skep(&["change", "new", "--hidden", "-m", "x", "--tree", &project, "--board", &at, "--dir", s(&agent), "--principal", &principal], &[], None);
    begun(&as_itself);
    for words in [format!("account:  {account}, principal {principal}, whose name the change bears\n"), format!("{account} is the account of an agent that 1.0.1 hired, and not 1.0.1 itself."), "(above it 1.0.1.1 and 1.0.1;".to_string()] {
        assert!(as_itself.err.contains(&words), "`{words}`: {}", as_itself.err);
    }
    // The variable names the agent, and the folder its person, who holds.
    let in_the_folder = skep_in(&folder, &["change", "new", "--hidden", "-m", "x", "--dir", s(&owner)], &[("SKEP_PRINCIPAL", &principal)], None);
    begun(&in_the_folder);
    assert!(in_the_folder.err.contains("SKEP_PRINCIPAL names another principal than this folder does.") && in_the_folder.err.contains("account:  1.0.1, principal 1, whose name the change bears: the record of this folder says so"), "{}", in_the_folder.err);
    // Neither names the other's as its own.
    assert!(!in_the_folder.err.contains("open on this project already"), "{}", in_the_folder.err);
}

/// A document with two files is written by the library's own means and read back the
/// same. One in a stranger's form is refused by what was met, nothing is written into
/// it, and it is named where another change is begun.
#[test]
fn a_document_in_a_strangers_form_is_named_and_not_written() {
    let (stand, _, project) = project();
    let change = begun(&new(&stand, &["--hidden", "-m", "kept", "--tree", &project]));
    let (board, token) = stand.past_the_door();
    let reader = Reader::new(&board, Some(&token));
    let file = |n: u64, position: u64| File { file: format!("1.0.1.0.{}", 100 + n), draft: format!("1.0.1.0.{}", 200 + n), position, imported: Vec::new() };
    let empty = read(&reader, &change).unwrap();
    let one = empty.enter(&board, &token, &[file(1, 7), file(2, 8)]).unwrap();
    let same = |a: &skep_client::change::Kept, b: &skep_client::change::Kept| assert_eq!(a.document(), b.document());
    same(&read(&reader, &change).unwrap(), &one);
    // The first alone is written again, a third behind; and one that was read before
    // that is no longer written by.
    let two = one.enter(&board, &token, &[file(1, 9), file(3, 9)]).unwrap();
    assert_eq!(two.document().files, [file(1, 9), file(2, 8), file(3, 9)]);
    same(&read(&reader, &change).unwrap(), &two);
    assert_eq!(one.enter(&board, &token, &[file(2, 10)]), Err(NotEntered::Moved));
    assert!(matches!(two.enter(&board, &token, &[File { draft: file(1, 9).draft, ..file(4, 9) }]), Err(NotEntered::Fault(_))));
    same(&read(&reader, &change).unwrap(), &two);

    let head_of = two.document().values().remove(0);
    let entry = two.document().values().remove(1);
    let put = |at: u64, value: &str| {
        let now = board.health().unwrap().log_position();
        asked(&board, Some(&token), &frames::edit(&change, &[frames::minted_atoms(at, 1, &[value.to_string()])], now, None));
    };
    for (at, own, other, met) in [
        (1, &head_of, head_of.replace("\"schema\":1", "\"schema\":7"), Met::Schema(Some("7".to_string()))),
        (1, &head_of, head_of.replace("\"title\"", "\"given_up\":true,\"title\""), Met::Member("given_up".to_string())),
        (1, &head_of, head_of.replace(&format!("\"{}\"", two.document().state), "7"), Met::Value("state")),
        (2, &entry, entry.replace("\"position\":9", "\"position\":\"9\""), Met::Value("position")),
        (2, &entry, entry.replace("\"type\":\"file\"", "\"type\":\"removed\""), Met::Type(Some("removed".to_string()))),
    ] {
        assert_ne!(own, &other);
        put(at, &other);
        let Err(Unread::Unknown(fault)) = read(&reader, &change) else { panic!("{other} is read") };
        assert_eq!((fault.position, &fault.met), (at, &met), "{other}");
        // It is listed by what was met, and another is begun beside it.
        assert_eq!(opened(&stand, &project)[0], Open { address: change.clone(), title: Err(NoTitle::Unknown(fault.clone())) });
        let beside = new(&stand, &["--hidden", "-m", "beside", "--tree", &project]);
        begun(&beside);
        assert!(beside.err.contains(&format!("{change}  is not read by this build, which writes nothing in it: {fault}.")), "{}", beside.err);
        let answer = asked(&board, Some(&token), &frames::retrieve_v(&change, at, 1));
        assert_eq!(answer["items"], json!([{"atom": other}]), "as it was left");
        put(at, own);
    }
    same(&read(&reader, &change).unwrap(), &two);
}

/// Puts `new` in the place of `old` in the project's file at `path`, in `change`.
#[track_caller]
fn edits(stand: &Stand, change: &str, path: &str, old: &str, new: &str) {
    let run = skep(&["edit-text", path, "--change", change, "--old", old, "--new", new, "--board", &stand.at, "--dir", s(&stand.store)], &[], None);
    assert_eq!(run.code, 0, "{run:?}");
}

/// The line that `change new` gives in a project's folder writes the change into it, and
/// `skep export` alone goes on with it from beneath the root. The answer and the folder's
/// record name the change and its state, and another change is sent to a new folder, where
/// the lines that say so bring it.
#[test]
fn the_folder_shows_the_change_by_the_line_that_begins_it_gives() {
    let (stand, folder, project) = project();
    let within = |at: &Path, args: &[&str]| skep_in(at, &[args, &["--dir", s(&stand.store)]].concat(), &[], None);
    let first = within(&folder, &["change", "new", "--hidden", "-m", "Mend the red door"]);
    let change = begun(&first);
    let state = stand.asked(|board, token| read(&Reader::new(board, Some(token)), &change).unwrap().document().state.clone());
    edits(&stand, &change, "src/b.txt", "two", "two, mended");
    let line = lines_of(&first.err).into_iter().find(|line| line.starts_with("skep export ")).expect("the line");
    let a_time = || fs::metadata(folder.join("a.txt")).unwrap().modified().unwrap();
    let before = a_time();
    let entered = typed(&line, &folder, &[]);
    assert_eq!((entered.code, entered.out.as_str()), (0, format!("done {state} {change}\nwritten    src/b.txt\n").as_str()), "{entered:?}");
    assert!(entered.err.contains(&format!("holds the change \"Mend the red door\" ({change}), laid over the state {state} of the published tree {project}.")), "{}", entered.err);
    assert_eq!((fs::read_to_string(folder.join("src/b.txt")).unwrap(), a_time()), ("two, mended\n".to_string(), before));
    let config: Value = serde_json::from_slice(&fs::read(folder.join(".skep-folder/config")).unwrap()).unwrap();
    assert_eq!((&config["change"], &config["base"]["address"], &config["going"]), (&json!(change), &json!(state), &Value::Null));

    // From beneath the root, with nothing more, in words and as a document.
    let src = folder.join("src");
    assert_eq!(within(&src, &["export"]).out, format!("unchanged {state} {change}\n"));
    edits(&stand, &change, "a.txt", "one", "one, mended");
    let document = document_of(&within(&src, &["export", "--json"]));
    assert_eq!((&document["outcome"], &document["written"], &document["change"]), (&json!("done"), &json!(["a.txt"]), &json!({"address": change, "title": "Mend the red door"})), "{document}");
    assert_eq!((&document["snapshot"]["address"], &document["snapshot"]["change"]), (&json!(state), &json!(change)));
    let listed = within(&src, &["list-tree"]);
    assert!(listed.code == 0 && listed.err.contains(&format!("This folder shows the change {change} too, laid over its state.")), "{listed:?}");

    // Another one begun here is said to go elsewhere, and does by those lines.
    let second = within(&folder, &["change", "new", "--hidden", "-m", "The blue one"]);
    let other = begun(&second);
    assert!(second.err.contains(&format!("It is in the change {change}, and a folder is in one change.")), "{}", second.err);
    let refused = within(&folder, &["export", "--change", &other]);
    assert!(refused.code == 3 && refused.out == "refused\n" && refused.err.contains("write the project into a new folder") && refused.err.contains("No file of the folder was changed."), "{refused:?}");
    for (k, said) in [&second.err, &refused.err].into_iter().enumerate() {
        let into = stand.dir.path().join(format!("another {k}"));
        let lines: Vec<&str> = said.split('`').filter(|words| words.starts_with("skep export ")).collect();
        let anew = lines.iter().find(|line| line.contains("<a new folder>")).expect("a new folder's line").replace("<a new folder>", &format!("'{}'", s(&into)));
        assert_eq!(typed(&anew, stand.dir.path(), &[]).code, 0, "{anew}");
        let enters = lines.iter().find(|line| line.contains(&format!("--change {other}"))).expect("the change's line");
        assert_eq!(typed(enters, &into, &[]).out, format!("done {state} {other}\n"), "{enters}");
    }
    // Outside of any folder there is none to write it into.
    let nowhere = stand.folder("nowhere", &[]);
    let run = skep_in(&nowhere, &["export", "--change", &change, "--board", &stand.at, "--dir", s(&stand.store)], &[], None);
    assert!(run.code == 3 && run.err.contains("So write the project out first") && fs::read_dir(&nowhere).unwrap().count() == 0, "{run:?}");
}

/// In a folder that is in a change the lines name none: an edit, what the change did and
/// a file as it has it are of the folder's own, from beneath the root too. Each edit
/// stands in the folder once `skep export` is typed, which writes that one file. In a
/// folder of the same project that is in no change they are refused, or are of the
/// project.
#[test]
fn in_a_folder_of_a_change_the_lines_that_work_in_it_name_none() {
    let (stand, folder, project) = project();
    let within = |at: &Path, args: &[&str]| skep_in(at, &[args, &["--dir", s(&stand.store)]].concat(), &[], None);
    let first = within(&folder, &["change", "new", "--hidden", "-m", "Mend the red door"]);
    let change = begun(&first);
    let src = folder.join("src");
    // Before the folder is in it, an edit without its name is of none.
    let none = within(&src, &["edit-text", "b.txt", "--old", "two", "--new", "2"]);
    assert!(none.code == 2 && none.err.contains("no change is named"), "{none:?}");
    edits(&stand, &change, "src/b.txt", "two", "two, mended");
    let line = lines_of(&first.err).into_iter().find(|line| line.starts_with("skep export ")).expect("the line");
    assert_eq!(typed(&line, &folder, &[]).code, 0, "{line}");

    let seen = || ["a.txt", "src/b.txt"].map(|path| (fs::read_to_string(folder.join(path)).unwrap(), fs::metadata(folder.join(path)).unwrap().modified().unwrap()));
    let was = seen();
    let edited = within(&src, &["edit-text", "../a.txt", "--old", "one", "--new", "one, mended"]);
    assert!(edited.code == 0 && edited.lines()[0].starts_with(&format!("../a.txt in the change {change}, over the state ")), "{edited:?}");
    assert_eq!(seen(), was, "the edit is in the change, and in no file here");
    let did = within(&src, &["diff"]);
    assert!(did.code == 0 && did.lines()[0].starts_with(&format!("change {change} of the project {project}, ")) && did.lines()[0].ends_with("it edits 2 files"), "{did:?}");
    let one = within(&src, &["diff", "b.txt"]);
    assert!(one.code == 0 && one.out.contains("+1\ttwo, mended") && !one.out.contains("one, mended"), "{one:?}");
    let read = within(&folder, &["read-lines", "a.txt"]);
    assert!(read.code == 0 && read.out.contains("1\tone, mended\n") && read.err.contains(&format!("a.txt is given as the change {change} has it")) && !read.err.contains("has nothing of the change"), "{read:?}");
    let state = stand.asked(|board, token| Reader::new(board, Some(token)).current(&project).unwrap().acted.snapshot);
    let own = within(&folder, &["read-lines", "a.txt", "--at", &state]);
    assert!(own.code == 0 && own.out.contains("1\tone\n") && own.err.contains("has nothing of the change"), "{own:?}");

    let written = within(&src, &["export"]);
    assert_eq!((written.code, written.out), (0, format!("done {state} {change}\nwritten    ../a.txt\n")), "{}", written.err);
    let now = seen();
    assert_eq!((now[0].0.as_str(), &now[1]), ("one, mended\n", &was[1]));

    // Another folder of the project is in none.
    let other = stand.dir.path().join("other");
    assert_eq!(stand.export(&[&project, s(&other)]).code, 0);
    assert!(within(&other, &["read-lines", "a.txt"]).out.contains("1\tone\n"));
    assert_eq!(within(&other, &["diff"]).code, 2);
}

/// A change of one project is not written into the folder of another, and a line that is
/// spelled wrong is refused before a board is asked.
#[test]
fn a_change_goes_into_no_folder_of_another_project() {
    let (stand, _, project) = project();
    let other = stand.folder("other", &[("c.txt", b"three\n")]);
    publishes(&stand.at, &stand.store, &[s(&other)]);
    let change = begun(&new(&stand, &["--hidden", "-m", "x", "--tree", &project]));
    let was = tree(&other);
    let run = skep_in(&other, &["export", "--change", &change, "--dir", s(&stand.store)], &[], None);
    assert!(run.code == 3 && run.err.contains(&format!("is a change of the project {project}, and this folder is one of")), "{run:?}");
    assert_eq!(tree(&other), was);
    for (args, words) in [(&["--change", "door"][..], "'door' is no change's address"), (&["--change", &change, "--at", "9"], "`--change` and `--at` belong to two forms of `export`"), (&["--change", &change, "--commit", "abcd"], "`--change` and `--commit` belong to two forms of `export`")] {
        let run = skep_in(&other, &[&["export"], args].concat(), &[], None);
        assert!(run.code == 2 && run.err.contains(words) && run.out.is_empty(), "{run:?}");
    }
}

/// An import of a folder whose export of a change has not ended is refused with the
/// line that finishes it, and that line does.
#[test]
fn an_import_of_a_folder_half_way_into_a_change_names_the_line_that_finishes_it() {
    let (stand, folder, _) = project();
    let within = |args: &[&str]| skep_in(&folder, &[args, &["--dir", s(&stand.store)]].concat(), &[], None);
    let change = begun(&within(&["change", "new", "--hidden", "-m", "x"]));
    edits(&stand, &change, "src/b.txt", "two", "two, mended");
    assert_eq!(within(&["export", "--change", &change]).code, 0);
    // As a kill leaves it among its writes.
    let at = folder.join(".skep-folder/config");
    let mut config: Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    config["going"] = config["base"].clone();
    config["going"]["change"] = config["change"].take();
    fs::write(&at, config.to_string()).unwrap();
    let list = within(&["list-tree"]);
    assert!(list.err.contains("the files here may be of two states") && !list.err.contains("shows the change"), "{}", list.err);
    // Nobody is sent to begin another: a line that names no change is on that one.
    let edited = within(&["edit-text", "a.txt", "--old", "one", "--new", "one more"]);
    assert!(edited.code == 0 && edited.out.contains(&format!("a.txt in the change {change}, ")) && edited.err.contains("the files here may be of two states"), "{edited:?}");
    let run = stand.import(&[s(&folder), "--private"]);
    let next = run.err.lines().find_map(|line| line.trim().strip_prefix("next: ")).unwrap_or_else(|| panic!("{run:?}"));
    assert!(run.code == 3 && !next.contains("--at"), "{run:?}");
    let run = typed(next, stand.dir.path(), &[]);
    assert!(run.code == 0 && run.out.contains(&change), "{run:?}");
}

/// What `skep export` says of a published project leads into a change of it, by lines that
/// stand: of the project at its first export, and of a file that was edited by hand, in a
/// folder that is in no change and in one that is.
#[test]
fn an_export_leads_into_a_change_by_lines_that_work() {
    let (stand, _, project) = project();
    let folder = stand.dir.path().join("out");
    let first = stand.export(&[&project, s(&folder)]);
    assert!(first.code == 0 && !first.err.contains("none of which stands yet") && !first.err.contains("can change nothing of it") && first.err.contains("`skep seal -m <summary> --change <change>"), "{first:?}");
    // A line with its places filled in, typed in the folder.
    let fills = |said: &str, opens: &str, places: &[(&str, &str)]| {
        let line = said.split('`').find(|line| line.starts_with(opens) && line.contains(" --")).unwrap_or_else(|| panic!("`{opens}`: {said}"));
        let line = places.iter().fold(line.to_string(), |line, (place, word)| line.replace(place, word));
        assert!(!line.contains('<'), "{line}");
        let run = typed(&line, &folder, &[]);
        assert_eq!(run.code, 0, "{line}: {run:?}");
        run
    };
    let change = begun(&fills(&first.err, "skep change new", &[("<title>", "'One'")]));
    let edited = fills(&first.err, "skep edit-text", &[("<path>", "a.txt"), ("<change>", &change), ("--old <words>", "--old one"), ("--new <words>", "--new 1")]);
    assert!(edited.out.contains("+1\t1\n"), "{edited:?}");

    // Edited by hand, in a folder that is in no change.
    fs::write(folder.join("src/b.txt"), "by hand\n").unwrap();
    fs::write(folder.join("a.txt"), b"\0\xff").unwrap();
    let within = |args: &[&str]| skep_in(&folder, &[args, &["--dir", s(&stand.store)]].concat(), &[], None);
    let left = within(&["export"]);
    let of = |run: &Run, path: &str| run.err.lines().find(|line| line.trim().starts_with(&format!("{path} was edited here"))).unwrap_or_else(|| panic!("{run:?}")).to_string();
    assert!(!left.err.contains("as another project alone") && of(&left, "a.txt").contains("what yours holds is no text"), "{left:?}");
    let other = begun(&fills(&of(&left, "src/b.txt"), "skep change new", &[("<title>", "'Two'")]));
    let words = [("<change>", other.as_str()), ("--old <words>", "--old two"), ("--new <words>", "--new 'by hand'")];
    fills(&of(&left, "src/b.txt"), "skep edit-text", &words);

    // In one that is in a change the line names that change.
    fs::write(folder.join("a.txt"), "one\n").unwrap();
    let entered = within(&["export", "--change", &change]);
    let line = of(&entered, "src/b.txt");
    assert!(entered.code == 0 && !line.contains("as another project alone") && !line.contains("skep change new") && line.contains(&format!("--change {change}")), "{entered:?}");
    fills(&line, "skep edit-text", &words[1..]);
    let level = within(&["export"]);
    assert!(level.code == 0 && !level.err.contains("was edited here"), "{level:?}");
    assert_eq!(fs::read_to_string(folder.join("src/b.txt")).unwrap(), "by hand\n");
}
