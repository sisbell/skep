//! What the owner's machine keeps of a project that it published, and what it answers
//! where the board shows that project otherwise: at the same state, at a later one, at an
//! older one, at another, and at none; and where the machine knows nothing.
//!
//! No command makes a second state of a project yet, so each is made here by hand, on the
//! board that the import was made on or on a copy of its folder. A copy is a board that
//! was put back: it has the same chain, and gives out the same addresses again.

use sha2::{Digest, Sha256};
use skep_client::ceremony::handshake::Session;
use skep_client::verify::word::Met;
use skep_client::tree::known::{Differs, Entry as Is, Kept, NotKept, Shown, Text, Verdict};
use tempfile::TempDir;

use super::*;

/// The SHA-256 of `bytes`, by no code of the client's.
fn sum(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The owner's hand on a board, for what no command writes.
pub(super) fn hand_on(board: Board, bench: &Bench) -> Rig {
    let board: &'static Board = Box::leak(Box::new(board));
    let device: &'static HybridSigner = Box::leak(Box::new(bench.device_again()));
    let session: Session<'static> = handshake(board, Scope::Content, device, 1, Site::Session).expect("a session");
    Rig { token: session.token().clone(), session, bare: bare(board, 1), signer: bench.device_again(), board, account: ACCOUNT.to_string(), _daemon: None, dir: TempDir::new().expect("a folder") }
}

/// Copies the folder of the board, which nobody serves meanwhile, to `name`.
fn copied(bench: &mut Bench, name: &str) -> PathBuf {
    drop(bench.daemon.take());
    let to = bench.dir.path().join(name);
    let copied = std::process::Command::new("cp").arg("-R").arg(bench.dir.path().join("board")).arg(&to).status().expect("cp");
    assert!(copied.success());
    bench.again(MediaOptions::default());
    to
}

/// What the machine that has the key store answers of `tree` on `board`.
fn asked(bench: &Bench, board: &Board, tree: &str) -> Shown {
    asked_of(&Known::in_store(&bench.dir.path().join("store")), board, tree)
}

fn asked_of(known: &Known, board: &Board, tree: &str) -> Shown {
    let mut reader = Reader::new(board, None);
    let newest = reader.current(tree).ok();
    known.beside(board, &mut reader, tree, newest.as_ref()).expect("an answer")
}

fn chain(board: &Board) -> String {
    board.board_term().expect("the term").expect("a chain").chain.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Makes the state behind `before` that names what that one does, and `more`; its record
/// says `also` besides what each landing's does.
fn lands(rig: &Rig, tree: &str, before: &str, more: &[&str], also: Value) -> String {
    let link = rig.link(before);
    let record = link.from[0].start.rsplit_once(".0.1.").expect("a record").0.to_string();
    let first = read(rig.board, Some(&rig.token), &frames::retrieve_i(&[(link.from[0].start.as_str(), 1)]));
    let beneath = first["items"][0]["value"]["atom"].as_str().unwrap_or_else(|| panic!("the statement of {record}: {first}")).to_string();
    let mut says = json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_LANDING, statement::BASE: before, "base_statement_sha256": hex(&sum(beneath.as_bytes()))});
    for (name, value) in also.as_object().expect("members") {
        says[name] = value.clone();
    }
    let record = rig.record(&says, "");
    let holds: Vec<&str> = link.to.iter().map(|span| span.start.as_str()).chain(more.iter().copied()).collect();
    rig.names(tree, &[words(&record, 1, 1)], &holds, T_SNAPSHOT, Some(before))
}

/// Makes a file of the project, and returns the two addresses that a state names it by.
pub(super) fn brings_in(rig: &Rig, tree: &str, path: &str) -> [String; 2] {
    let (document, version) = rig.file("new\n");
    let said = Said { record: rig.record(&json!({statement::TYPE: "words"}), path), text: path.to_string() };
    [version, rig.name(meta::path(tree, &[said.at(path)], &document, None))]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A project that was published on this machine, and its state.
fn made(bench: &Bench, name: &str) -> (Ended, String, String) {
    let (folder, _) = little_project(bench, name);
    let (answer, _) = published(bench, &publishes(&folder, "main"));
    let (tree, state) = (answer.tree.clone().expect("a tree"), answer.snapshot.clone().expect("a state").snapshot);
    (answer, tree, state)
}

/// Every file beneath `at`, whole.
fn beneath(at: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(at).expect("a folder") {
        let path = entry.expect("an entry").path();
        if path.is_dir() && !path.is_symlink() {
            found.extend(beneath(&path));
        } else {
            found.push((path.clone(), fs::read(&path).unwrap_or_default()));
        }
    }
    found
}

/// WHAT IS KEPT: the state's address, the statement of its record as it was sent, and of
/// each path the version, the mode and the SHA-256 of the bytes, held to the source. It
/// stands beside the keys, for its owner alone, and nothing of it in the working folder.
/// A private look is not kept.
#[test]
fn an_import_keeps_the_state_that_it_made_and_no_working_folder_holds_it() {
    alone_of(module_path!(), "an_import_keeps_the_state_that_it_made_and_no_working_folder_holds_it", || {
        let bench = Bench::new();
        let folder = little(&bench, "made", 1);
        let (answer, _) = published(&bench, &Wanted { published: true, ..look_at(&folder) });
        assert!(!answer.said.join("\n").contains("did not keep"), "{:?}", answer.said);
        let (tree, state) = (answer.tree.expect("a tree"), answer.snapshot.expect("a state").snapshot);
        let (board, known) = (bench.board(), Known::in_store(&bench.dir.path().join("store")));
        let kept = known.kept(&chain(&board), &tree).expect("it reads").expect("it is kept");
        let sent = answer.plan.expect("a plan").statement;
        assert_eq!((kept.state.as_deref(), kept.statement, kept.held), (Some(state.as_str()), Some(sum(sent.as_bytes())), true));

        let mut reader = Reader::new(&board, None);
        let found = reader.current(&tree).expect("the state");
        let version = |path: &str| match found.state.names().at(path) {
            Some(Entry::File(file)) => file.version.clone().expect("a version"),
            other => panic!("{path}: {other:?}"),
        };
        let file = |path: &str, executable: bool, bytes: &[u8]| (path.to_string(), Is::File { version: version(path), executable, text: Text::Held(sum(bytes)) });
        let wants = BTreeMap::from([
            file("d/run.sh", true, b"#!/bin/sh\n"),
            file("empty", false, b""),
            ("latest".to_string(), Is::Symlink(sum(b"d/run.sh"))),
            file("logo.png", false, &binary(300, 1)),
        ]);
        assert_eq!(kept.entries, Some(wants));

        let path = known.path_of(&chain(&board), &tree);
        let mode = |at: &Path| fs::metadata(at).expect("it stands").permissions().mode() & 0o777;
        assert_eq!((mode(&path), mode(path.parent().unwrap()), mode(path.parent().unwrap().parent().unwrap())), (0o600, 0o700, 0o700));
        let hash = hex(&sum(b"#!/bin/sh\n"));
        assert!(String::from_utf8(fs::read(&path).unwrap()).unwrap().contains(&hash));
        for (at, bytes) in beneath(&folder) {
            assert!(!String::from_utf8_lossy(&bytes).contains(&hash), "{} holds what is kept", at.display());
        }
        let shown = asked(&bench, &board, &tree);
        assert_eq!((&shown.verdict, shown.kept.as_ref()), (&Verdict::Same, Some(&kept)), "{:?}", shown.said());

        let look = bench.landed(&look_at(&bench.folder("look", &[("a.txt", b"a\n")]))).0.tree.expect("a look");
        assert_eq!(known.kept(&chain(&board), &look), Ok(None));
    });
}

/// THE FOUR ANSWERS, on real boards. A later state is told as one, with what stops it
/// from being told as following; one whose record does not give the statement beneath it is another. The
/// board put back to a copy from before the state that was kept is told so, and what was
/// kept stays as it is. A second machine knows nothing.
#[test]
fn the_same_a_later_one_an_older_one_and_nothing_kept_are_told_apart() {
    alone_of(module_path!(), "the_same_a_later_one_an_older_one_and_nothing_kept_are_told_apart", || {
        let mut bench = Bench::new();
        let (_, tree, first) = made(&bench, "made");
        let known = Known::in_store(&bench.dir.path().join("store"));
        let old = copied(&mut bench, "old");
        let board = bench.board();
        assert_eq!(asked(&bench, &board, &tree).verdict, Verdict::Same);

        let rig = hand_on(bench.board(), &bench);
        let more = brings_in(&rig, &tree, "new.txt");
        let second = lands(&rig, &tree, &first, &[&more[0], &more[1]], json!({}));
        let third = lands(&rig, &tree, &second, &[], json!({}));
        let shown = asked(&bench, &board, &tree);
        // Each is several acts by hand, and the record of the first is spelled in no landing's
        // way: so the newest is not told as following what was kept. Where it does, see
        // `tree::signed::landed`.
        assert!(matches!(&shown.verdict, Verdict::Later { way, stopped_by, why } if *way == [second.clone(), third.clone()] && *stopped_by == second && matches!(**why, Met::RecordDoesNotHold { .. })), "{:?}", shown.verdict);
        let said = shown.said().join("\n");
        for words in [&first, &second, &third, "It is not told that the newest follows the one that was kept", "does not stand in the one spelling that counts", "Kept here: ", "On the board: "] {
            assert!(said.contains(words), "`{words}`: {said}");
        }

        // The owner's machine lands over it, and keeps that.
        let mut reader = Reader::new(&board, None);
        let newest = reader.current(&tree).expect("the state");
        let before = shown.kept.expect("what was kept");
        let now = Kept { state: Some(third.clone()), held: true, ..shown.newest.expect("the newest") };
        assert!(matches!(known.keep(&now, None), Err(NotKept::Another { .. })), "nobody who did not know it writes over it");
        known.keep(&now, Some(&before)).expect("kept");
        assert_eq!(newest.state.snapshot(), third);
        assert_eq!(asked(&bench, &board, &tree).verdict, Verdict::Same);

        // The board is put back to the copy.
        let path = known.path_of(&chain(&board), &tree);
        let stands = fs::read(&path).unwrap();
        let back = spawn_with(&old, true, MediaOptions::default());
        let back = (crate::common::board(back.port()), back);
        let shown = asked(&bench, &back.0, &tree);
        assert_eq!(shown.verdict, Verdict::Another(vec![Differs::NotLedTo]));
        let said = shown.said().join("\n");
        for words in [&first, &third, "put back to an older copy looks the same", path.to_str().unwrap(), "stays as it is"] {
            assert!(said.contains(words), "`{words}`: {said}");
        }
        let older = Kept { state: Some(first), ..shown.newest.expect("the older") };
        assert!(matches!(known.keep(&older, None), Err(NotKept::Another { .. })));
        assert_eq!(fs::read(&path).unwrap(), stands, "nothing kept is overwritten");

        // A record that gives no hash of the statement beneath it leads nowhere.
        let state = lands(&rig, &tree, &third, &[], json!({"base_statement_sha256": null}));
        assert_eq!(asked(&bench, &board, &tree).verdict, Verdict::Another(vec![Differs::Broken { state, before: third }]));

        let elsewhere = Known::in_store(&bench.dir.path().join("another-machine"));
        let shown = asked_of(&elsewhere, &board, &tree);
        assert_eq!((&shown.verdict, shown.kept.as_ref()), (&Verdict::Nothing, None));
        assert!(!elsewhere.path_of(&chain(&board), &tree).exists(), "asking writes nothing");
    });
}

/// TWO LANDINGS WITH THE SAME FILES, at one address of two copies of the board, differ in
/// their records alone: the one that is served in the other's place is another.
#[test]
fn a_landing_with_the_same_files_served_in_anothers_place_is_another() {
    alone_of(module_path!(), "a_landing_with_the_same_files_served_in_anothers_place_is_another", || {
        let mut bench = Bench::new();
        let (_, tree, first) = made(&bench, "made");
        let known = Known::in_store(&bench.dir.path().join("store"));
        let other = copied(&mut bench, "other");
        let other = spawn_with(&other, true, MediaOptions::default());
        let (ours, theirs) = (hand_on(bench.board(), &bench), hand_on(board(other.port()), &bench));
        let states = [(&ours, "aa"), (&theirs, "bb")].map(|(rig, read)| lands(rig, &tree, &first, &[], json!({"read": read.repeat(32)})));
        assert_eq!(states[0], states[1], "the premise: one address");

        let shown = asked(&bench, ours.board, &tree);
        let (before, newest) = (shown.kept.expect("kept"), shown.newest.expect("the newest"));
        known.keep(&Kept { held: true, ..newest }, Some(&before)).expect("kept");
        assert_eq!(asked(&bench, ours.board, &tree).verdict, Verdict::Same);
        let shown = asked(&bench, theirs.board, &tree);
        assert_eq!(shown.verdict, Verdict::Another(vec![Differs::Record]), "{:?}", shown.said());
    });
}

/// A STATE THAT WAS ONLY SERVED HOLDS NOTHING: a machine that knew nothing and kept what it
/// was shown says still that nothing is kept, at that state and at a later one, and what it
/// has in words. A board that shows another is told so all the same. Once this machine has
/// made a state, that one is known.
#[test]
fn a_state_that_was_only_served_is_nothing_kept_and_stops_another_all_the_same() {
    alone_of(module_path!(), "a_state_that_was_only_served_is_nothing_kept_and_stops_another_all_the_same", || {
        let mut bench = Bench::new();
        let (_, tree, first) = made(&bench, "made");
        let old = copied(&mut bench, "old");
        let (board, second) = (bench.board(), Known::in_store(&bench.dir.path().join("another-machine")));
        let nothing = asked_of(&second, &board, &tree);
        assert_eq!(nothing.verdict, Verdict::Nothing);
        second.keep(&nothing.newest.expect("the newest"), None).expect("kept");
        let shown = asked_of(&second, &board, &tree);
        assert_eq!((&shown.verdict, shown.verdict.word()), (&Verdict::HeldToNothing { way: Vec::new() }, "nothing_kept"));
        let said = shown.said().join("\n");
        assert!(said.contains("only a state that a board had served to it") && said.contains("as a board served it, held to nothing") && !said.contains("last knew"), "{said}");

        let rig = hand_on(bench.board(), &bench);
        let next = lands(&rig, &tree, &first, &[], json!({}));
        let shown = asked_of(&second, &board, &tree);
        assert_eq!((&shown.verdict, shown.verdict.word()), (&Verdict::HeldToNothing { way: vec![next] }, "nothing_kept"));
        assert!(shown.said().join("\n").contains("Whether each of these states reads signed was not looked at"), "{:?}", shown.said());

        // Kept as served again, and then the older board.
        let (before, newest) = (shown.kept.expect("kept"), shown.newest.expect("the newest"));
        second.keep(&newest, Some(&before)).expect("kept");
        let back = spawn_with(&old, true, MediaOptions::default());
        let shown = asked_of(&second, &crate::common::board(back.port()), &tree);
        assert_eq!(shown.verdict, Verdict::Another(vec![Differs::NotLedTo]), "{:?}", shown.said());
        second.keep(&Kept { held: true, ..newest }, None).expect("the same state, held");
        assert_eq!(asked_of(&second, &board, &tree).verdict, Verdict::Same);
    });
}

/// A MACHINE THAT ONLY BEGAN AN IMPORT, which another one finished, knows by which record
/// and none of the files: so it holds the state to nothing, and does not call it the same.
#[test]
fn a_machine_that_only_began_an_import_has_kept_nothing_of_its_state() {
    alone_of(module_path!(), "a_machine_that_only_began_an_import_has_kept_nothing_of_its_state", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let wanted = publishes(&folder, "main");
        agreed(&bench, &wanted, ended_after(WORDS + 2));
        let next = going_on(&wanted);
        let next = with_yes(&next, &digest(&bench, &next));
        let elsewhere = Known::in_store(&bench.dir.path().join("another-machine"));
        let (answer, _) = bench.made_as(&next, passes(), &mut Hand { known: Some(elsewhere.clone()), ..owner(&bench) });
        assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
        let tree = answer.tree.expect("a tree");
        let shown = asked(&bench, &bench.board(), &tree);
        assert_eq!((&shown.verdict, shown.verdict.word()), (&Verdict::HeldToNothing { way: Vec::new() }, "nothing_kept"), "{:?}", shown.said());
        assert!(shown.said()[0].contains("only the statement of the record that an import began with here"), "{:?}", shown.said());
        assert_eq!(asked_of(&elsewhere, &bench.board(), &tree).verdict, Verdict::Same);
    });
}

/// AN ANSWER THAT IS LOST loses nothing of what is known: the state was kept before it
/// went out, and is known by what it holds once the board shows it.
#[test]
fn a_state_whose_answer_was_lost_is_known_all_the_same() {
    alone_of(module_path!(), "a_state_whose_answer_was_lost_is_known_all_the_same", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let judge: Judge = Box::new(|_, frame| if frame["ty"].to_string().contains(T_SNAPSHOT) && is_a_write(frame) { Fate::AnswerLost } else { Fate::Passes });
        let (answer, _) = agreed(&bench, &publishes(&folder, "main"), judge);
        assert_ne!(answer.ending, Ending::Landed, "{:?}", answer.said);
        let tree = answer.tree.expect("a tree");
        let shown = asked(&bench, &bench.board(), &tree);
        let kept = shown.kept.as_ref().expect("kept ahead of the write");
        assert_eq!((&kept.state, kept.entries.as_ref().map(BTreeMap::len)), (&None, Some(4)));
        assert_eq!(shown.verdict, Verdict::Same, "{:?}", shown.said());
    });
}

/// AN IMPORT THAT STOPPED AND WAS GONE ON WITH keeps the statement that this machine sent
/// at its start, whatever the board gave the second run for it.
#[test]
fn a_continue_keeps_the_statement_that_the_first_run_sent() {
    alone_of(module_path!(), "a_continue_keeps_the_statement_that_the_first_run_sent", || {
        let bench = Bench::new();
        let (folder, _) = little_project(&bench, "made");
        let wanted = publishes(&folder, "main");
        let (stopped, _) = agreed(&bench, &wanted, ended_after(WORDS + 2));
        let sent = sum(stopped.plan.expect("a plan").statement.as_bytes());
        let (wanted, lies) = (going_on(&wanted), || -> Judge { Box::new(|_, frame| if frame.is_null() { Fate::Passes } else { Fate::Respelled("(of no commit)", "(of no Commit)") }) });
        let (asks, _) = bench.made_as(&wanted, lies(), &mut owner(&bench));
        let plan = asks.plan.expect("a plan");
        assert_ne!(sum(plan.statement.as_bytes()), sent, "the premise: the board gives another statement");
        let (answer, _) = bench.made_as(&with_yes(&wanted, &plan.digest().expect("a digest")), lies(), &mut owner(&bench));
        assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
        let shown = asked(&bench, &bench.board(), answer.tree.as_deref().expect("a tree"));
        assert_eq!((shown.kept.as_ref().expect("kept").statement, &shown.verdict), (Some(sent), &Verdict::Same), "{:?}", shown.said());
    });
}

/// A STATE THAT ANOTHER RUN OF THE SAME IMPORT MADE, right before this one would have, is
/// kept by the machine that found it too: with that run's address, and by the statement
/// that the import goes by, whatever the board gives for it by then.
#[test]
fn a_state_that_another_run_made_is_known_to_the_one_that_found_it() {
    alone_of(module_path!(), "a_state_that_another_run_made_is_known_to_the_one_that_found_it", || {
        // A continue that lacks the snapshot alone, with its yes.
        let staged = || {
            let bench = Bench::new();
            let (folder, _) = little_project(&bench, "made");
            let wanted = publishes(&folder, "main");
            agreed(&bench, &wanted, ended_after(WRITES.len() - 1));
            let next = going_on(&wanted);
            let next = with_yes(&next, &digest(&bench, &next));
            (bench, next)
        };
        // Whether one stands, and whether it was given up, is the last read ahead of the
        // state: which of its form that is, a run with nobody beside it tells.
        let asks_both = |frame: &Value| !is_a_write(frame) && [T_SNAPSHOT, T_TREE_DESIGNATION].iter().all(|kind| frame.to_string().contains(kind));
        let last = {
            let (bench, next) = staged();
            let (_, went) = bench.made_as(&next, passes(), &mut owner(&bench));
            let state = went.iter().position(|went| is_a_write(&went.frame)).expect("the snapshot");
            went[..state].iter().filter(|went| asks_both(&went.frame)).count()
        };
        let (bench, next) = staged();
        let elsewhere = Known::in_store(&bench.dir.path().join("another-machine"));
        let ((asks, asked_for), (tells, told)) = (std::sync::mpsc::channel::<()>(), std::sync::mpsc::channel::<()>());
        let (mut made, mut met) = (false, 0);
        let judge: Judge = Box::new(move |_, frame| {
            met += usize::from(asks_both(frame));
            if !made && met == last {
                made = true;
                asks.send(()).expect("the other run waits");
                told.recv().expect("the other run ended");
            }
            if made && !frame.is_null() { Fate::Respelled("(of no commit)", "(of no Commit)") } else { Fate::Passes }
        });
        let (first, second) = std::thread::scope(|scope| {
            let (bench, next) = (&bench, &next);
            let other = scope.spawn(move || {
                asked_for.recv().expect("the moment");
                let came = published_as(bench, next);
                tells.send(()).expect("it waits");
                came
            });
            let mut hand = Hand { known: Some(elsewhere.clone()), ..owner(bench) };
            let (found, _) = bench.made_as(next, judge, &mut hand);
            (other.join().expect("the other run"), found)
        });
        assert_eq!((second.ending, &second.snapshot), (Ending::Landed, &first.snapshot), "{:?}", second.said);
        assert!(second.said.join("\n").contains("Another run made that state"), "{:?}", second.said);
        let tree = first.tree.expect("a tree");
        for known in [Known::in_store(&bench.dir.path().join("store")), elsewhere] {
            let shown = asked_of(&known, &bench.board(), &tree);
            assert_eq!((&shown.verdict, shown.kept.as_ref().and_then(|kept| kept.state.clone())), (&Verdict::Same, first.snapshot.as_ref().map(|state| state.snapshot.clone())), "{:?}", shown.said());
        }
    });
}

/// Makes `wanted`, which has its yes, over a wire that lets all pass.
fn published_as(bench: &Bench, wanted: &Wanted) -> Ended {
    let (answer, _) = bench.made_as(wanted, passes(), &mut owner(bench));
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    answer
}

/// A BOARD THAT WAS PUT BACK TO BEFORE THE PROJECT shows no state of it, which is told as
/// another. The next import there is given the same address: it says that this machine did
/// not keep it, and what was kept stays.
#[test]
fn an_address_that_is_given_out_again_overwrites_nothing_that_was_kept() {
    alone_of(module_path!(), "an_address_that_is_given_out_again_overwrites_nothing_that_was_kept", || {
        let mut bench = Bench::new();
        let before = copied(&mut bench, "before");
        let (_, tree, _) = made(&bench, "made");
        let known = Known::in_store(&bench.dir.path().join("store"));
        let path = known.path_of(&chain(&bench.board()), &tree);
        let stands = fs::read(&path).unwrap();
        drop(bench.daemon.take());
        fs::rename(bench.dir.path().join("board"), bench.dir.path().join("lost")).unwrap();
        fs::rename(before, bench.dir.path().join("board")).unwrap();
        bench.again(MediaOptions::default());
        let shown = asked(&bench, &bench.board(), &tree);
        assert_eq!((shown.verdict, shown.newest), (Verdict::Another(vec![Differs::NoState]), None));

        let folder = bench.folder("other", &[("other.txt", b"another\n")]);
        committed(&folder);
        let (answer, _) = published(&bench, &publishes(&folder, "main"));
        assert_eq!(answer.tree.as_ref(), Some(&tree), "the premise: the address is given out again");
        let said = answer.said.join("\n");
        assert!(said.contains("this machine did not keep which state") && said.contains(path.to_str().unwrap()), "{said}");
        assert_eq!(fs::read(&path).unwrap(), stands);
        assert!(matches!(asked(&bench, &bench.board(), &tree).verdict, Verdict::Another(_)));
    });
}

/// WHAT WAS KEPT AND DOES NOT READ stops the asking with its name and is left as it is by
/// an import; taken away, it is nothing kept.
#[test]
fn a_kept_file_that_does_not_read_stops_with_its_name() {
    alone_of(module_path!(), "a_kept_file_that_does_not_read_stops_with_its_name", || {
        let bench = Bench::new();
        let (_, tree, _) = made(&bench, "made");
        let (board, known) = (bench.board(), Known::in_store(&bench.dir.path().join("store")));
        let path = known.path_of(&chain(&board), &tree);
        let whole = fs::read(&path).unwrap();
        fs::write(&path, &whole[..whole.len() / 2]).unwrap();
        let mut reader = Reader::new(&board, None);
        let newest = reader.current(&tree).expect("the state");
        let fault = known.beside(&board, &mut reader, &tree, Some(&newest)).expect_err("it does not read").to_string();
        assert!(fault.contains(path.to_str().unwrap()) && fault.contains("not taken for nothing kept"), "{fault}");
        assert_eq!(fs::read(&path).unwrap(), whole[..whole.len() / 2]);
        fs::rename(&path, bench.dir.path().join("moved-away")).unwrap();
        assert_eq!(asked(&bench, &board, &tree).verdict, Verdict::Nothing);
    });
}

/// AN IMPORT THAT LOST AN ANSWER AT ANY OF ITS WRITES, and stopped there, and was then gone
/// on with or typed again: wherever the project has a state in the end, this machine knows
/// it, by its address or by what it holds, and by the statement that was sent.
#[test]
fn whichever_write_an_import_stopped_at_its_state_is_known_in_the_end() {
    alone_of(module_path!(), "whichever_write_an_import_stopped_at_its_state_is_known_in_the_end", || {
        let cases = each(|n| {
            if n > WRITES.len() {
                return false;
            }
            let bench = Bench::new();
            let (folder, _) = little_project(&bench, "made");
            let wanted = publishes(&folder, "main");
            let (mut wrote, mut cut) = (0, false);
            let judge: Judge = Box::new(move |_, frame| {
                wrote += usize::from(is_a_write(frame));
                if cut {
                    return Fate::NotSent;
                }
                cut = wrote == n;
                if cut { Fate::AnswerLost } else { Fate::Passes }
            });
            let (stopped, _) = agreed(&bench, &wanted, judge);
            assert_ne!(stopped.ending, Ending::Landed, "{}: {:?}", WRITES[n - 1], stopped.said);
            let next = if n > LISTED { going_on(&wanted) } else { wanted };
            let (asks, _) = bench.made_as(&next, passes(), &mut owner(&bench));
            if let (Ending::Refused, Some(plan)) = (asks.ending, &asks.plan) {
                let (answer, _) = bench.made_as(&with_yes(&next, &plan.digest().expect("a digest")), passes(), &mut owner(&bench));
                assert_eq!(answer.ending, Ending::Landed, "{}: {:?}", WRITES[n - 1], answer.said);
                assert!(!answer.said.join("\n").contains("did not keep"), "{}: {:?}", WRITES[n - 1], answer.said);
            }
            let board = bench.board();
            let mut whole = 0;
            for listed in trees(&Reader::new(&board, None), ACCOUNT).expect("the projects").iter().filter(|listed| listed.came.snapshot().is_some()) {
                let shown = asked(&bench, &board, &listed.tree.address);
                assert_eq!(shown.verdict, Verdict::Same, "{}: {:?}", WRITES[n - 1], shown.said());
                whole += 1;
            }
            assert_eq!(whole, 1, "{}: one project stands whole", WRITES[n - 1]);
            true
        });
        assert_eq!(cases, WRITES.len());
    });
}
