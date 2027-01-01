//! HOW A RUN ENDS SAYS WHETHER SOMETHING WAS WRITTEN (CLIENT-2230, CLIENT-2233,
//! CLIENT-2960). Each command that writes is run again and again on a board behind a
//! door. The door lets one request more by each time, and there the connection breaks:
//! before the board has the request, or with its answer lost. In other runs the board
//! halts at one write after the other. Whatever stopped the run, its exit is held to the
//! board's own position, asked past the door:
//!
//! - where the board has moved, the run ends 0 or 3, and says nowhere that nothing was
//!   written, and neither does one that got no answer to a write;
//! - so where it ends 1 or 4, the board has not moved, and a halted board is no refusal;
//! - what it says was written stands at the position that it names;
//! - a request that was let by after the act, the close of its session, changes nothing;
//! - one that says that it names what it sent does name it, on a busy board too.

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use skep_client::board::{acked_addr, acked_at, Board};
use skep_client::dial::PlainHttp;
use skep_client::Origin;
use skepd::Skepd;

use crate::change::{begun, head, lines_of, new, project};
use crate::changing::cut;
use crate::common::{on_a_terminal_typing, origin, s, shell_word, skep, skep_in, spawn_behind_a_door, with_its_yes, Passing, Run};
use crate::handing_in::sealed_at;
use crate::hire::agent_keygen;
use crate::import::{document_of, op_of, typed as typed_in, Stand};
use crate::judging::{agent, Agent};
use crate::mending::dropped_before;
use crate::merge::Rig;
use crate::updating::with_two_places;

/// The writes that the commands send.
const WRITES: [&str; 14] =
    ["delegate", "create_new_document", "create_well_known_document", "stage", "insert", "delete", "copy", "reinstate", "set_arrangement", "edit", "make_link", "nullify", "assert_sup", "publish"];

/// What becomes of the request that a run is stopped at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Met {
    /// It never reaches the board, and neither does one after it.
    Lost,
    /// The board carries it out, and no answer comes, to it or to one after it.
    AnswerLost,
    /// The board has halted: it takes neither this write nor one after it.
    Halted,
    /// The board halts at this write, which stands.
    HaltedAfter,
    /// The board is busy from this write on: it takes neither it nor anything after it.
    Busy,
    /// This write stands, and the board is busy from then on.
    BusyAfter,
}

const EACH: [Met; 4] = [Met::Lost, Met::AnswerLost, Met::Halted, Met::HaltedAfter];

/// What a door is told to do with each request.
type Judge = Box<dyn FnMut(&str, &[u8]) -> Passing + Send>;

/// What the door saw of a run.
#[derive(Default)]
struct Seen {
    /// The requests that count, up to the one that the run is stopped at.
    count: AtomicUsize,
    /// Whether that one was a write, of which the run then does not know what became.
    at_a_write: AtomicBool,
    /// Whether a write went out by then that makes something public.
    in_public: AtomicBool,
    /// Whether that one was the close of a session.
    at_the_close: AtomicBool,
}

/// Returns the judge that stops a run at its `n`th request, from 0; at its `n`th write
/// where `writes`, or where the board halts.
fn stops_at(n: usize, met: Met, writes: bool, seen: &Arc<Seen>) -> Judge {
    let seen = Arc::clone(seen);
    let halts = matches!(met, Met::Halted | Met::HaltedAfter);
    Box::new(move |line, body| {
        let op = op_of(body);
        let is_write = line.starts_with("POST /op ") && WRITES.contains(&op.as_str());
        let counts = is_write || !(writes || halts);
        let at = seen.count.load(Ordering::SeqCst);
        if at <= n {
            let frame: Value = serde_json::from_slice(body).unwrap_or_default();
            if is_write && (["publish", "create_well_known_document"].contains(&op.as_str()) || frame["published"] == true) {
                seen.in_public.store(true, Ordering::SeqCst);
            }
            if !counts {
                return Passing::On;
            }
            seen.count.fetch_add(1, Ordering::SeqCst);
            if at < n {
                return Passing::On;
            }
            // What a busy board took nothing of is in no doubt.
            seen.at_a_write.store(is_write && !matches!(met, Met::Busy | Met::BusyAfter), Ordering::SeqCst);
            seen.at_the_close.store(line.contains("/session/close"), Ordering::SeqCst);
        }
        let poisoned = || json!({"resp": "rejected", "op": op, "code": "poisoned", "disposition": "halt"}).to_string();
        match met {
            Met::Lost => Passing::Lost,
            Met::AnswerLost if at == n => Passing::AnswerLost,
            Met::AnswerLost => Passing::Lost,
            Met::BusyAfter if at == n => Passing::On,
            Met::Busy | Met::BusyAfter => Passing::Answered(503, json!({"error": "busy"}).to_string()),
            _ if !is_write => Passing::On,
            Met::HaltedAfter if at == n => Passing::AnsweredAfter(200, poisoned()),
            _ => Passing::Answered(200, poisoned()),
        }
    })
}

/// The board's position, asked past the door.
fn position(port: u16) -> u64 {
    Board::new(Origin::parse(&origin(port)).unwrap(), PlainHttp::new()).health().unwrap().log_position()
}

/// Holds how `run` ended to what the board has.
fn holds(what: &str, run: &Run, seen: &Seen, n: usize, met: Met, before: u64, after: u64) {
    let said = format!("{}\n{}", run.out, run.err);
    let moved = after > before;
    assert!((0..=4).contains(&run.code) && run.code != 2, "{what}: {run:?}");
    assert!(!moved || [0, 3].contains(&run.code), "{what}: the board went from {before} to {after}, and the run ended {}: {}", run.code, run.err);
    if seen.count.load(Ordering::SeqCst) <= n {
        assert_eq!(run.code, 0, "{what}: nothing stopped it: {run:?}");
        return;
    }
    let in_doubt = seen.at_a_write.load(Ordering::SeqCst);
    assert!(!in_doubt || [0, 3].contains(&run.code), "{what}: nobody answered a write, and the run ended {}: {}", run.code, run.err);
    if (moved || in_doubt) && run.code == 3 {
        let published = if seen.in_public.load(Ordering::SeqCst) { "othing was published" } else { "never landed" };
        for untrue in ["othing was written", "othing was settled", "othing was changed", "othing was sent", published, "never landed", "the board refused"] {
            assert!(!said.contains(untrue), "{what}: `{untrue}`, and the board went from {before} to {after}, by a write with no answer {in_doubt}: {}", run.err);
        }
    }
    assert!(run.code != 0 || !said.contains("no word was given"), "{what}: the act is done, and it says that it is not: {}", run.err);
    if said.contains("said here too") {
        assert!(said.contains("written by this run before it stopped, and standing: ") || said.contains("sent by this run "), "{what}: it names nothing of what it sent: {}", run.err);
    }
    if matches!(met, Met::Halted | Met::HaltedAfter) {
        assert_ne!(run.code, 1, "{what}: a halted board has refused nothing: {}", run.err);
        assert_ne!(run.code, 4, "{what}: it was reached: {}", run.err);
        assert!(!said.contains("the board refused"), "{what}: {}", run.err);
    }
    for line in run.err.lines().filter(|line| line.contains("written by this run before it stopped, and standing: ")) {
        let at: u64 = line.split("at position ").nth(1).map(|at| at.chars().take_while(char::is_ascii_digit).collect::<String>()).and_then(|at| at.parse().ok()).unwrap_or_else(|| panic!("{what}: {line}"));
        assert!(before < at && at <= after, "{what}: from {before} to {after}: {line}");
    }
    if seen.at_the_close.load(Ordering::SeqCst) && moved {
        assert_eq!(run.code, 0, "{what}: all but the close of the session was done: {}", run.err);
    }
}

/// Stops a command at each of its requests, or of its writes, in each way of `mets`:
/// `ready` makes a board and `line` what the command is to act on there, anew for each
/// run, and answers the run itself.
#[allow(clippy::too_many_arguments)]
fn sweeps<B>(what: &str, mets: &[Met], writes: bool, ready: impl Fn() -> B + Sync, under: impl Fn(&B, Judge) + Sync, port: impl Fn(&B) -> u16 + Sync, line: impl Fn(&B, usize) -> Box<dyn FnOnce() -> Run> + Sync, afresh: bool) {
    sweeps_on(1, what, mets, writes, ready, under, port, line, afresh);
}

/// The same on `boards` boards side by side, for a command that reads much: each takes every
/// so many'th request, and together they stop it at every one.
#[allow(clippy::too_many_arguments)]
fn sweeps_on<B>(boards: usize, what: &str, mets: &[Met], writes: bool, ready: impl Fn() -> B + Sync, under: impl Fn(&B, Judge) + Sync, port: impl Fn(&B) -> u16 + Sync, line: impl Fn(&B, usize) -> Box<dyn FnOnce() -> Run> + Sync, afresh: bool) {
    std::thread::scope(|scope| {
        for (met, first) in mets.iter().copied().flat_map(|met| (0..boards).map(move |first| (met, first))) {
            let (ready, under, port, line) = (&ready, &under, &port, &line);
            scope.spawn(move || {
                let mut board = ready();
                for n in (first..).step_by(boards) {
                    assert!(n < 400, "{what}: it never ends");
                    if afresh && n > first {
                        board = ready();
                    }
                    let run = line(&board, n);
                    let (seen, before) = (Arc::new(Seen::default()), position(port(&board)));
                    under(&board, stops_at(n, met, writes, &seen));
                    let run = run();
                    under(&board, Box::new(|_, _| Passing::On));
                    let after = position(port(&board));
                    holds(&format!("{what}, {met:?}, {n}"), &run, &seen, n, met, before, after);
                    // The close of the session is the last request of all. A run that is
                    // stopped there has done its act, and leaves the next one more to read.
                    if seen.count.load(Ordering::SeqCst) <= n || (run.code == 0 && seen.at_the_close.load(Ordering::SeqCst)) {
                        assert!(n > 0 && after > before, "{what}: it wrote nothing at all: {run:?}");
                        println!("{what}, {met:?}: stopped at each of {n}");
                        break;
                    }
                }
            });
        }
    });
}

/// Sweeps a command over a claimed board that all its runs share.
fn over_a_claimed_board(what: &str, mets: &[Met], writes: bool, line: impl Fn(&Stand, usize) -> Box<dyn FnOnce() -> Run> + Sync) {
    sweeps(what, mets, writes, Stand::new, |stand, judge| stand.under(judge), |stand| stand._daemon.port(), line, false);
}

/// Sweeps a command whose every run leaves the next one more to read, each over a board of
/// its own.
fn over_a_board_of_its_own(what: &str, writes: bool, line: impl Fn(&Stand, usize) -> Box<dyn FnOnce() -> Run> + Sync) {
    sweeps(what, &[Met::AnswerLost, Met::Halted], writes, Stand::new, |stand, judge| stand.under(judge), |stand| stand._daemon.port(), line, true);
}

/// `skep <args>` at the board and under the key of `stand`, to be run: with the digest of
/// its statement on it where it waits for a yes, which is asked for ahead of the run.
fn line(stand: &Stand, args: &[&str]) -> Box<dyn FnOnce() -> Run> {
    let whole: Vec<&str> = args.iter().copied().chain(["--board", &stand.at, "--dir", s(&stand.store)]).collect();
    let args = with_its_yes(&whole, |bare| skep(bare, &[], None));
    Box::new(move || skep(&args.iter().map(String::as_str).collect::<Vec<_>>(), &[("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_CONFIG_SYSTEM", "/dev/null")], None))
}

/// The same at a pseudo-terminal, `typed` typed at it.
fn typed(stand: &Stand, args: &[&str], typed: &str) -> Box<dyn FnOnce() -> Run> {
    let (out, code) = (stand.dir.path().join("out"), stand.dir.path().join("code"));
    let words: Vec<String> = [env!("CARGO_BIN_EXE_skep")].iter().chain(args).copied().chain(["--board", &stand.at, "--dir", s(&stand.store)]).map(shell_word).collect();
    let command = format!("{} > {}; echo $? > {}", words.join(" "), shell_word(s(&out)), shell_word(s(&code)));
    let typed = typed.to_string();
    Box::new(move || {
        let _ = (fs::remove_file(&out), fs::remove_file(&code));
        let err = on_a_terminal_typing(&command, &typed, &code);
        Run { code: fs::read_to_string(&code).expect("the exit").trim().parse().unwrap(), out: fs::read_to_string(&out).unwrap_or_default(), err }
    })
}

/// A private draft that was typed in two parts, and the position of the first.
fn draft(stand: &Stand) -> (String, u64) {
    stand.asked(|board, token| {
        let made = Rig::acked(board.op(Some(token), &json!({"op": "create_new_document", "account": "1.0.1"})));
        let draft = acked_addr(&made).unwrap().to_string();
        let mut as_of = acked_at(&made).unwrap();
        let mut first = 0;
        for (ordinal, text) in [("1", "one red"), ("8", " door")] {
            as_of = acked_at(&Rig::acked(board.op(Some(token), &json!({"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": ordinal}, "values": [text], "as_of": as_of})))).unwrap();
            first = if first == 0 { as_of } else { first };
        }
        (draft, first)
    })
}

#[test]
fn a_share_and_its_end() {
    over_a_claimed_board("share", &EACH, false, |stand, _| line(stand, &["share", "--doc", &draft(stand).0, "--privash", "--yes"]));
    over_a_claimed_board("share --revoke", &EACH, false, |stand, _| {
        let shared = line(stand, &["share", "--doc", &draft(stand).0, "--privash", "--yes"])();
        line(stand, &["share", "--revoke", document_of(&shared)["at"].as_str().unwrap(), "--yes"])
    });
}

#[test]
fn a_restore_and_an_edit() {
    over_a_claimed_board("restore", &EACH, false, |stand, _| {
        let (draft, first) = draft(stand);
        let seen = position(stand._daemon.port());
        line(stand, &["restore", &draft, "--at", &first.to_string(), "--as-of", &seen.to_string()])
    });
    over_a_claimed_board("edit-text", &EACH, false, |stand, _| line(stand, &["edit-text", &draft(stand).0, "--old", "red", "--new", "blue"]));
}

#[test]
fn a_change_that_is_begun() {
    let ready = || {
        let (stand, _, project) = project();
        (stand, project)
    };
    // A change that stands is one more to read for the next, and with its last answer lost
    // it stands: each of those runs has a board of its own.
    for (mets, afresh) in [(&[Met::Lost, Met::Halted, Met::HaltedAfter][..], false), (&[Met::AnswerLost], true)] {
        sweeps("change new", mets, false, ready, |(stand, _), judge| stand.under(judge), |(stand, _)| stand._daemon.port(), |(stand, project), _| line(stand, &["change", "new", "--hidden", "-m", "x", "--tree", project]), afresh);
    }
}

/// A new change of `project`, and the line of its first edit, which writes the most.
fn changes(stand: &Stand, project: &str) -> (String, Box<dyn FnOnce() -> Run>) {
    let change = begun(&new(stand, &["--hidden", "-m", "x", "--tree", project]));
    let edit = line(stand, &["edit-text", "a.txt", "--change", &change, "--tree", project, "--old", "one", "--new", "vermilion"]);
    (change, edit)
}

#[test]
fn an_edit_in_a_change() {
    let ready = || {
        let (stand, _, project) = project();
        (stand, project)
    };
    sweeps("edit-text --change", &[Met::Lost, Met::AnswerLost, Met::Halted], false, ready, |(stand, _), judge| stand.under(judge), |(stand, _)| stand._daemon.port(), |(stand, project), _| changes(stand, project).1, false);
}

/// The line that brings two new files of the project's folder into a new change of it.
fn brings_in(stand: &Stand, folder: &std::path::Path, project: &str, n: usize) -> Box<dyn FnOnce() -> Run> {
    let change = begun(&new(stand, &["--hidden", "-m", "x", "--tree", project]));
    let names = [format!("new-{n}.txt"), format!("other-{n}.txt")];
    names.iter().for_each(|name| fs::write(folder.join(name), format!("{name} is new\n")).unwrap());
    let args: Vec<String> = ["import"].into_iter().chain(names.iter().map(String::as_str)).chain(["--change", &change, "--board", &stand.at, "--dir", s(&stand.store)]).map(str::to_string).collect();
    let folder = folder.to_path_buf();
    Box::new(move || skep_in(&folder, &args.iter().map(String::as_str).collect::<Vec<_>>(), &[], None))
}

/// New files that come into a change: the run is stopped at each of its requests, and where
/// the board stays busy behind a write it names what it had sent.
#[test]
fn new_files_in_a_change() {
    let ready = || {
        let (stand, folder, project) = project();
        (stand, folder, project)
    };
    let over = |what: &str, mets: &[Met], writes: bool| sweeps(what, mets, writes, ready, |(stand, ..), judge| stand.under(judge), |(stand, ..)| stand._daemon.port(), |(stand, folder, project), n| brings_in(stand, folder, project, n), false);
    std::thread::scope(|scope| {
        scope.spawn(|| over("import <file>", &[Met::Lost, Met::AnswerLost], false));
        scope.spawn(|| over("import <file>", &[Met::Halted, Met::HaltedAfter], true));
        scope.spawn(|| over("import <file>, busy", &[Met::Busy, Met::BusyAfter], true));
    });
}

#[test]
fn a_change_that_is_handed_in() {
    let ready = || {
        let (stand, _, project) = project();
        (stand, project)
    };
    sweeps("seal", &[Met::AnswerLost, Met::Halted], false, ready, |(stand, _), judge| stand.under(judge), |(stand, _)| stand._daemon.port(), |(stand, project), _| hands_in(stand, project), false);
}

/// The line that hands in a new change of `project` with one edit, with the yes to it.
fn hands_in(stand: &Stand, project: &str) -> Box<dyn FnOnce() -> Run> {
    let (change, edit) = changes(stand, project);
    assert_eq!(edit().code, 0);
    let seal = |more: &[&str]| line(stand, &[&["seal", "-m", "x", "--change", &change, "--tree", project], more].concat());
    let digest = document_of(&seal(&["--dry-run", "--json"])())["digest"].as_str().unwrap().to_string();
    seal(&[&format!("--yes={digest}")])
}

/// A BOARD THAT STAYS BUSY behind a write of a change: the run ends 3, and names what it
/// sent before.
#[test]
fn a_change_on_a_board_that_stays_busy() {
    let ready = || {
        let (stand, _, project) = project();
        (stand, project)
    };
    let over = |what: &str, line: &(dyn Fn(&(Stand, String), usize) -> Box<dyn FnOnce() -> Run> + Sync)| {
        sweeps(what, &[Met::Busy, Met::BusyAfter], true, ready, |(stand, _), judge| stand.under(judge), |(stand, _)| stand._daemon.port(), line, true);
    };
    std::thread::scope(|scope| {
        scope.spawn(|| over("change new, busy", &|(stand, project), _| line(stand, &["change", "new", "--hidden", "-m", "x", "--tree", project])));
        scope.spawn(|| over("edit-text --change, busy", &|(stand, project), _| changes(stand, project).1));
        scope.spawn(|| over("seal, busy", &|(stand, project), _| hands_in(stand, project)));
    });
}

/// An agent's word on a new change of `project`, with the yes to it.
fn judges(stand: &Stand, project: &str, reader: &Agent) -> Box<dyn FnOnce() -> Run> {
    let (change, edit) = changes(stand, project);
    assert_eq!(edit().code, 0);
    let seal = |more: &str| line(stand, &["seal", "-m", "x", "--change", &change, "--tree", project, more])();
    let digest = document_of(&line(stand, &["seal", "-m", "x", "--change", &change, "--tree", project, "--dry-run", "--json"])())["digest"].as_str().unwrap().to_string();
    let seal = sealed_at(&seal(&format!("--yes={digest}")));
    let read = document_of(&line(stand, &["change", "show", &seal, "--json"])())["digest"].as_str().unwrap().to_string();
    let word = ["judge", &seal, "--decline", "-m", "It sticks.", "--read", &read, "--board", &stand.at, "--dir", s(&reader.store), "--principal", &reader.principal];
    let owed = document_of(&skep(&[&word[..], &["--json"]].concat(), &[], None));
    let args: Vec<String> = word.iter().map(|word| word.to_string()).chain([format!("--yes={}", owed["digest"].as_str().unwrap_or_else(|| panic!("{owed}")))]).collect();
    Box::new(move || skep(&args.iter().map(String::as_str).collect::<Vec<_>>(), &[], None))
}

fn over_a_change_handed_in(boards: usize, what: &str, mets: &[Met], writes: bool, afresh: bool) {
    let ready = || {
        let (stand, _, project) = project();
        let reader = agent(&stand, "reader");
        (stand, project, reader)
    };
    sweeps_on(boards, what, mets, writes, ready, |(stand, ..), judge| stand.under(judge), |(stand, ..)| stand._daemon.port(), |(stand, project, reader), _| judges(stand, project, reader), afresh);
}

/// A word on a change is public for good, so one whose answer was lost is never told as not
/// given. The line reads much, each signature that it tells of among it, so its connection is
/// broken at each request in one way, on several boards side by side.
#[test]
fn a_word_on_a_change() {
    over_a_change_handed_in(8, "judge", &[Met::Lost], false, false);
}

/// In the other ways it ends at each write: to a read that got no answer it is one whether the
/// board was asked.
#[test]
fn a_word_on_a_change_at_its_writes() {
    over_a_change_handed_in(1, "judge, at its writes", &[Met::AnswerLost, Met::Halted], true, false);
}

/// The first one of an account in a project makes two documents ahead of it: it is stopped at
/// each of its writes, on a board of its own.
#[test]
fn a_first_word_on_a_change() {
    over_a_change_handed_in(1, "a first judge", &EACH, true, true);
}

/// The line of `shown`, an answer of `change mend`, that settles a.txt by `word`, to be run.
fn settles(stand: &Stand, shown: &Run, word: &str) -> Box<dyn FnOnce() -> Run> {
    let line = lines_of(&shown.err).into_iter().find(|line| line.starts_with("skep change mend") && line.contains(&format!(" {word} a.txt "))).unwrap_or_else(|| panic!("{word}: {shown:?}"));
    let at = stand.dir.path().to_path_buf();
    Box::new(move || typed_in(&line, &at, &[]))
}

/// What a move left out is settled by one write. The line reads much, so its connection is
/// broken at each request in one way, and in the others at the write alone.
#[test]
fn a_place_that_is_settled() {
    let ready = || {
        let (made, ..) = with_two_places();
        let left_out_at = head(&made.stand);
        (made, left_out_at)
    };
    for (mets, writes) in [(&[Met::Lost][..], false), (&[Met::AnswerLost, Met::Halted, Met::HaltedAfter], true)] {
        sweeps("change mend --keep", mets, writes, ready, |(made, _), judge| made.stand.under(judge), |(made, _)| made.stand._daemon.port(), |(made, left_out_at), _| {
            if made.change_as_kept(&made.change).document().places.is_empty() {
                assert_eq!(line(&made.stand, &["restore", &made.change, "--at", &left_out_at.to_string(), "--as-of", &head(&made.stand).to_string()])().code, 0);
            }
            settles(&made.stand, &made.on(&made.change, &["change", "mend"]), "--keep")
        }, false);
    }
}

/// A file is made again by two writes, where the board no longer keeps it as the change had
/// it: a draft, and the change's document, which names it.
#[test]
fn a_file_that_is_made_again() {
    let ready = || {
        let made = crate::changing::Made::new();
        (made, Arc::new(AtomicU64::new(0)))
    };
    sweeps("change mend --anew", &EACH, false, ready, |(made, floor), mut judge| {
        let floor = Arc::clone(floor);
        made.stand.under(move |line, body| dropped_before(floor.load(Ordering::SeqCst), line, body).unwrap_or_else(|| judge(line, body)));
    }, |(made, _)| made.stand._daemon.port(), |(made, floor), _| {
        if made.is_whole(&made.change) {
            floor.store(0, Ordering::SeqCst);
            assert_eq!(made.edit(&made.change, "a.txt", "red", "blue").code, 0);
            cut(&made.stand, 3, false);
            assert_eq!(made.edit(&made.change, "a.txt", "grey", "pink").code, 3);
            made.stand.under(|_, _| Passing::On);
            floor.store(head(&made.stand), Ordering::SeqCst);
            let floor = Arc::clone(floor);
            made.stand.under(move |line, body| dropped_before(floor.load(Ordering::SeqCst), line, body).unwrap_or(Passing::On));
        }
        settles(&made.stand, &made.on(&made.change, &["change", "mend"]), "--anew")
    }, false);
}

/// The merges: published, into a draft, and each taken back.
#[test]
fn a_merge_that_is_published() {
    over_a_claimed_board("merge --publish", &EACH, false, |stand, _| {
        let (rig, kind) = (Rig::over(stand), Rig::over(stand).draft().to_string());
        let session = rig.session();
        let (d, _, _, daughter) = rig.race(&session);
        session.close().unwrap();
        line(stand, &["merge", "--doc", &d.to_string(), "--alternative", &daughter.to_string(), "--kind", &kind, "--publish"])
    });
}

/// The line of a merge that lands in a new draft, and its kind.
fn merges(stand: &Stand) -> (Box<dyn FnOnce() -> Run>, String) {
    let (rig, kind) = (Rig::over(stand), Rig::over(stand).draft().to_string());
    let session = rig.session();
    let (d, _, _, daughter) = rig.race(&session);
    session.close().unwrap();
    (line(stand, &["merge", "--doc", &d.to_string(), "--alternative", &daughter.to_string(), "--kind", &kind, "--new"]), kind)
}

#[test]
fn a_merge_in_a_draft() {
    over_a_claimed_board("merge --new", &EACH, false, |stand, _| merges(stand).0);
}

/// Stops the way back from a merge in a draft, `back`.
fn a_way_back(back: &str) {
    over_a_claimed_board(&format!("merge {back}"), &[Met::AnswerLost, Met::Halted, Met::HaltedAfter], false, |stand, _| {
        let (merge, kind) = merges(stand);
        let landed = merge();
        let into = document_of(&landed)["landed"]["draft"].as_str().unwrap_or_else(|| panic!("{landed:?}")).to_string();
        line(stand, &["merge", back, &into, "--kind", &kind])
    });
}

#[test]
fn a_merge_that_is_taken_back() {
    a_way_back("--undo");
}

#[test]
fn a_merge_that_is_taken_out() {
    a_way_back("--withdraw");
}

/// A folder that no other run has imported.
fn folder(stand: &Stand, n: usize) -> std::path::PathBuf {
    stand.folder(&format!("of-{n}"), &[("a.txt", format!("one {n}\n").as_bytes()), ("b.txt", format!("two {n}\n").as_bytes())])
}

#[test]
fn an_import_of_ones_own() {
    over_a_board_of_its_own("import --private", false, |stand, n| line(stand, &["import", s(&folder(stand, n)), "--private"]));
}

/// It asks for a hundred things and more, so it is stopped at its writes alone.
#[test]
fn an_import_that_is_published() {
    over_a_board_of_its_own("import --published", true, |stand, n| {
        let folder = folder(stand, n);
        let digest = crate::publish::digest_of(&line(stand, &["import", s(&folder), "--published"])());
        line(stand, &["import", s(&folder), "--published", &format!("--yes={digest}")])
    });
}

/// A board that is claimed for a customer, whose account has made nothing yet.
struct Hosted {
    dir: tempfile::TempDir,
    daemon: Skepd,
    at: String,
    judge: Arc<std::sync::Mutex<Judge>>,
    payload: String,
}

impl Hosted {
    fn new(claimed: bool) -> Hosted {
        let dir = tempfile::tempdir().unwrap();
        let judge: Arc<std::sync::Mutex<Judge>> = Arc::new(std::sync::Mutex::new(Box::new(|_, _| Passing::On)));
        let (daemon, at) = spawn_behind_a_door(&dir.path().join("board"), {
            let judge = Arc::clone(&judge);
            move |line, body| judge.lock().unwrap()(line, body)
        });
        let made = skep(&["keygen", "--label", "mine", "--payload", "--dir", s(&dir.path().join("store"))], &[], None);
        assert_eq!(made.code, 0, "{made:?}");
        let hosted = Hosted { payload: made.lines()[0].to_string(), dir, daemon, at, judge };
        if claimed {
            let run = hosted.claims()();
            assert_eq!(run.code, 0, "{run:?}");
        }
        hosted
    }

    fn claims(&self) -> Box<dyn FnOnce() -> Run> {
        let (at, payload) = (self.at.clone(), self.payload.clone());
        Box::new(move || skep(&["claim", "--hosted", "-", "--board", &at], &[], Some(payload.as_bytes())))
    }

    fn runs(&self, args: &[&str]) -> Box<dyn FnOnce() -> Run> {
        let args: Vec<String> = args.iter().copied().chain(["--board", &self.at, "--dir", s(&self.dir.path().join("store"))]).map(str::to_string).collect();
        Box::new(move || skep(&args.iter().map(String::as_str).collect::<Vec<_>>(), &[], None))
    }
}

fn over_a_new_account(what: &str, mets: &[Met], claimed: bool, line: impl Fn(&Hosted) -> Box<dyn FnOnce() -> Run> + Sync) {
    sweeps(what, mets, false, || Hosted::new(claimed), |hosted, judge| *hosted.judge.lock().unwrap() = judge, |hosted| hosted.daemon.port(), |hosted, _| line(hosted), true);
}

/// The first deposit of an account makes its home page ahead of the endpoint.
#[test]
fn a_first_deposit() {
    over_a_new_account("deposit", &EACH, true, |hosted| hosted.runs(&["deposit", "--account", "1.0.1", "--origin", "https://one.example"]));
}

#[test]
fn a_hosted_claim_and_a_bind() {
    over_a_new_account("claim --hosted", &[Met::Lost, Met::AnswerLost], false, Hosted::claims);
    over_a_new_account("bind", &EACH, true, |hosted| hosted.runs(&["bind", "--account", "1.0.1", "--principal", "1"]));
}

/// What asks a person is stopped at each of its writes, at a terminal.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn what_a_person_answers() {
    over_a_claimed_board("allow", &EACH, true, |stand, n| {
        let secret = ["gh", "p_", &format!("Qw7{n:0>4}x9Zr{n:0>4}Lk2Pq8Vt5Ns3Hd6Yb1Mc9")].concat();
        let held = stand.folder(&format!("held-{n}"), &[("a.txt", format!("key = {secret}\n").as_bytes())]);
        typed(stand, &["allow", s(&held.join("a.txt"))], "allow\n")
    });
    over_a_claimed_board("set-policy", &EACH, true, |stand, n| {
        let file = stand.dir.path().join(format!("policy-{n}.json"));
        fs::write(&file, crate::console::closed_policy(&format!("registrar-{n}@registry.example"))).unwrap();
        typed(stand, &["set-policy", s(&file)], "publish\n")
    });
}

/// An agent is hired: its account, its keys and its home page are a write each.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_hire() {
    let ready = || {
        let stand = Stand::of_its_own();
        let (payload, fingerprint) = agent_keygen(&stand.dir.path().join("agent"), "scribe");
        fs::write(stand.dir.path().join("scribe.json"), format!("{payload}\n")).unwrap();
        (stand, fingerprint)
    };
    sweeps("hire", &[Met::Lost, Met::AnswerLost, Met::HaltedAfter], true, ready, |(stand, _), judge| stand.under(judge), |(stand, _)| stand._daemon.port(), |(stand, fingerprint), _| {
        let at = |name: &str| s(&stand.dir.path().join(name)).to_string();
        typed(stand, &["hire", "--payload", &at("scribe.json"), "--anchor-out", &at("custody-a"), "--anchor-out", &at("custody-b")], &format!("\n\n{}\n", &fingerprint[..8]))
    }, true);
}

/// A request at a registry's door is approved: the account, its keys, the binding and the
/// answer are a write each, and more.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn an_approval() {
    let ready = || {
        let rig = crate::console::rig();
        let waits = rig.waits(1);
        (Arc::new(rig), waits)
    };
    sweeps("approve", &[Met::Lost, Met::AnswerLost, Met::HaltedAfter], true, ready, |(rig, _), judge| rig.under(judge), |(rig, _)| rig.port(), |(rig, (request, typed)), _| {
        let (rig, request, typed) = (Arc::clone(rig), request.clone(), typed.clone());
        Box::new(move || {
            let (code, out, err) = rig.at_a_terminal(&["approve", &request], &typed);
            Run { code, out, err }
        })
    }, true);
}

/// Where there is nothing to do the run says what stands, and ends 0.
#[test]
fn what_stands_already_is_no_failure() {
    let stand = Stand::new();
    let (draft, _) = draft(&stand);
    let share = ["share", "--doc", &draft, "--privash", "--yes"];
    let grant = document_of(&line(&stand, &share)())["at"].as_str().unwrap().to_string();
    let unchanged = |args: &[&str]| {
        let before = position(stand._daemon.port());
        let run = line(&stand, args)();
        let document = document_of(&run);
        assert_eq!((run.code, document["outcome"].as_str(), position(stand._daemon.port())), (0, Some("unchanged"), before), "{run:?}");
        document
    };
    assert_eq!(unchanged(&share)["at"], grant.as_str());
    let revoke = ["share", "--revoke", &grant, "--yes"];
    assert_eq!(line(&stand, &revoke)().code, 0);
    assert_eq!(unchanged(&revoke)["revokes"], grant.as_str());
}

/// 1 is the board's own refusal, and a refusal that skep makes itself is 3.
#[test]
fn only_the_boards_refusal_ends_one() {
    let stand = Stand::new();
    let (draft, _) = draft(&stand);
    let own = line(&stand, &["share", "--doc", &draft, "--to", "1.0.1", "--yes"])();
    assert!(own.code == 3 && own.err.contains("refused: to_yourself") && !own.err.contains("the board refused"), "{own:?}");
    stand.under(|_, body| match op_of(body).as_str() {
        "make_link" => Passing::Answered(200, json!({"resp": "rejected", "op": "make_link", "code": "publish_rate", "disposition": "permanent"}).to_string()),
        _ => Passing::On,
    });
    let boards = line(&stand, &["share", "--doc", &draft, "--privash", "--yes"])();
    assert!(boards.code == 1 && boards.err.contains("the board refused: publish_rate"), "{boards:?}");
}
