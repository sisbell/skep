//! AN IMPORT INTERRUPTED, through the binary (TREE-RECORD-1845): the keyboard's
//! interrupt, the signal by which a program ends another, and a closing
//! terminal's, each while a request of the run is held at a door: before the
//! first file is sent, at a file on its way, and at each kind of write. Once,
//! the run makes no other write and still gives its answer, whose next line
//! finishes the import; twice, it ends at once. And a run that was started to
//! pass a signal over passes it over. The line by which a person finds out whether
//! a run is at work lists the one that is held.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::common::{s, scrub, shell_word, Passing, Run};
use crate::import::{committed, next_of, op_of, typed, Stand, NO_GIT_SETTINGS};

/// Each signal, by the name `kill` takes, with its number.
const SIGNALS: [(&str, i32); 3] = [("INT", 2), ("TERM", 15), ("HUP", 1)];

/// How long a signal is given to come in.
const COMES_IN: Duration = Duration::from_millis(150);

/// The `op`s that write.
const WRITES: [&str; 5] = ["create_new_document", "insert", "make_link", "publish", "reinstate"];

/// A door that holds one request until it is told to let it go.
struct Door {
    /// Is told once the request has come.
    came: Receiver<()>,
    /// Lets it go.
    goes: Sender<()>,
    /// What came after it: each request's line, or its `op`.
    after: Arc<Mutex<Vec<String>>>,
}

impl Door {
    /// Has the door of `stand` hold the `n`th request that `is_it` is true of,
    /// by its line and its `op`.
    fn holds(stand: &Stand, n: usize, is_it: impl Fn(&str, &str) -> bool + Send + 'static) -> Door {
        let ((has_come, came), (goes, let_go)) = (channel(), channel::<()>());
        let after = Arc::new(Mutex::new(Vec::new()));
        let (kept, mut count) = (Arc::clone(&after), 0);
        stand.under(move |line, body| {
            let op = op_of(body);
            if count >= n {
                kept.lock().unwrap().push(if op.is_empty() { line.to_string() } else { op });
                return Passing::On;
            }
            count += usize::from(is_it(line, &op));
            if count == n {
                has_come.send(()).unwrap();
                // One whose process has ended is let go by the end of the test.
                let _ = let_go.recv_timeout(Duration::from_secs(30));
            }
            Passing::On
        });
        Door { came, goes, after }
    }
}

/// Starts `skep import <folder> --private` over `stand`; with `before`, a
/// shell's words ahead of it.
fn started(stand: &Stand, folder: &Path, before: &str) -> Child {
    started_as(stand, &[s(folder), "--private"], before)
}

/// Starts `skep import` with `args`.
fn started_as(stand: &Stand, args: &[&str], before: &str) -> Child {
    started_by(Path::new(env!("CARGO_BIN_EXE_skep")), stand, args, before)
}

/// Does so by the copy of the program that stands at `program`.
fn started_by(program: &Path, stand: &Stand, args: &[&str], before: &str) -> Child {
    let words = [&["import"], args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat().into_iter().map(shell_word).collect::<Vec<String>>().join(" ");
    let mut shell = Command::new("/bin/sh");
    shell.args(["-c", &format!("{before} exec {} {words}", shell_word(s(program)))]).envs(NO_GIT_SETTINGS).env("TMPDIR", stand.dir.path());
    scrub(&mut shell).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("it starts")
}

/// Sends `signal` to `child`, and waits until it has come in.
fn send(child: &Child, signal: &str) {
    assert!(Command::new("kill").args(["-s", signal, &child.id().to_string()]).status().unwrap().success());
    std::thread::sleep(COMES_IN);
}

/// How a run ended: its exit, or the signal's number behind 128 where that
/// ended it, and what it said.
fn ended(child: Child) -> Run {
    use std::os::unix::process::ExitStatusExt;
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().or_else(|| out.status.signal().map(|signal| 128 + signal)).expect("an end");
    Run { code, out: String::from_utf8(out.stdout).unwrap(), err: String::from_utf8(out.stderr).unwrap() }
}

/// The files of each folder here: a text, and a file that goes by the upload.
const FILES: [(&str, &[u8]); 2] = [("a.txt", b"one\n"), ("logo.png", b"\x89PNG\0\0")];

/// The signals that reach a run started here. A shell that starts a suite
/// behind `&` has it, and all that it starts, pass over the keyboard's.
fn signals() -> impl Iterator<Item = (&'static str, i32)> {
    let comes_in = |name: &str| !Command::new("/bin/sh").args(["-c", &format!("kill -s {name} $$; exit 0")]).status().unwrap().success();
    SIGNALS.into_iter().filter(move |(name, _)| comes_in(name))
}

/// Holds one request of a run, sends it a signal, and once more where `twice`
/// says so; returns how the run ended, with what it sent after that request.
fn interrupted(stand: &Stand, folder: &Path, door: &Door, signal: &str, twice: bool) -> (Run, Vec<String>) {
    interrupted_as(started(stand, folder, ""), door, signal, twice)
}

/// Does the same to a run that has been started.
fn interrupted_as(child: Child, door: &Door, signal: &str, twice: bool) -> (Run, Vec<String>) {
    door.came.recv_timeout(Duration::from_secs(30)).expect("the request comes");
    send(&child, signal);
    if twice {
        send(&child, signal);
        // It ends while its request is still held.
        let run = ended(child);
        let _ = door.goes.send(());
        return (run, door.after.lock().unwrap().clone());
    }
    door.goes.send(()).unwrap();
    let run = ended(child);
    let after = door.after.lock().unwrap().clone();
    (run, after)
}

/// Asks that the requests after an interrupt are none that writes or sends a
/// file; to end an upload is neither.
#[track_caller]
fn no_other_write(after: &[String], run: &Run) {
    let wrote: Vec<&String> = after.iter().filter(|asked| WRITES.contains(&asked.as_str()) || asked.starts_with("POST /blob/upload") || asked.starts_with("PATCH ")).collect();
    assert!(wrote.is_empty(), "{wrote:?} came after the interrupt: {run:?}");
}

/// Before the act has begun a signal ends the run as it ends any program, and
/// nothing stands.
#[test]
fn an_interrupt_ahead_of_the_first_write_ends_the_run_with_nothing_written() {
    let stand = Stand::new();
    for (signal, number) in signals() {
        let folder = stand.folder(&format!("early-{signal}"), &FILES);
        let door = Door::holds(&stand, 1, |line, _| line.starts_with("GET /health"));
        let child = started(&stand, &folder, "");
        door.came.recv_timeout(Duration::from_secs(30)).expect("the request comes");
        send(&child, signal);
        assert_eq!(ended(child).code, 128 + number);
        door.goes.send(()).unwrap();
        assert!(!folder.join(".skep-folder").exists());
    }
}

/// At a file on its way, once: that file is not sent to its end, the one before
/// it is told with its day, nothing is written, and the same line lands,
/// sending the first file no second time.
#[test]
fn an_interrupt_at_an_upload_writes_nothing_and_tells_of_the_file_before_it() {
    let stand = Stand::new();
    for (signal, _) in signals() {
        let file = |name: &str| [b"\x89PNG\0", signal.as_bytes(), name.as_bytes()].concat();
        let folder = stand.folder(&format!("sent-{signal}"), &[("a.png", &file("a")), ("b.png", &file("b")), ("c.txt", b"one\n")]);
        let door = Door::holds(&stand, 2, |line, _| line.starts_with("PATCH /blob/upload"));
        let (run, after) = interrupted(&stand, &folder, &door, signal, false);
        assert_eq!((run.code, run.out.as_str()), (3, "stopped\n"), "{run:?}");
        assert!(run.err.contains("This run was interrupted, and made no other write.") && run.err.contains("Nothing was written."), "{}", run.err);
        let told = run.err.lines().find(|line| line.contains("Sent and not yet placed")).unwrap_or_else(|| panic!("the file is told: {}", run.err));
        assert!(told.contains("a.png until ") && !told.contains("b.png"), "{told}");
        no_other_write(&after, &run);
        // The one that was not sent to its end takes no place on the board.
        assert!(after.iter().any(|asked| asked.starts_with("DELETE /blob/upload/")), "{after:?}");

        let asked = Arc::new(Mutex::new(Vec::new()));
        stand.under({
            let asked = Arc::clone(&asked);
            move |line, _| {
                asked.lock().unwrap().push(line.to_string());
                Passing::On
            }
        });
        let landed = typed(&next_of(&run), stand.dir.path(), &[]);
        assert!(landed.out.starts_with("landed "), "{landed:?}");
        let sends = asked.lock().unwrap().iter().filter(|line| line.starts_with("PATCH ")).count();
        assert_eq!(sends, 1, "the first file is there already");
    }
}

/// At each kind of write, once: that write lands, no other one is sent, the
/// answer says what stands, and its next line finishes the import or begins it
/// again.
#[test]
fn an_interrupt_at_a_write_makes_no_other_and_the_next_line_goes_on() {
    let stand = Stand::new();
    for (k, (n, op)) in [(1, "create_new_document"), (2, "insert"), (2, "make_link"), (3, "make_link"), (3, "create_new_document"), (5, "make_link")].into_iter().enumerate() {
        let (signal, _) = signals().nth(k % signals().count()).unwrap();
        let folder = stand.folder(&format!("wrote-{k}"), &FILES);
        let door = Door::holds(&stand, n, move |_, asked| asked == op);
        let (run, after) = interrupted(&stand, &folder, &door, signal, false);
        assert_eq!((run.code, run.out.as_str()), (3, "stopped\n"), "{op} {n}: {run:?}");
        assert!(run.err.contains("This run was interrupted, and made no other write.") && !run.err.contains("Nothing was written"), "{op} {n}: {}", run.err);
        no_other_write(&after, &run);
        stand.under(|_, _| Passing::On);
        let next = typed(&next_of(&run), stand.dir.path(), &[]);
        assert!(next.out.starts_with("landed ") || next.out.starts_with("done"), "{op} {n}: {next:?}");
    }
}

/// AT A KEYBOARD the interrupt goes to every process in front, a git that the
/// import of a commit has at work among them: the run answers it as any other,
/// and tells no failure of git's.
#[test]
fn an_interrupt_at_the_keyboard_is_no_failure_of_git() {
    use std::os::unix::process::CommandExt;
    if !signals().any(|(name, _)| name == "INT") {
        return;
    }
    let stand = Stand::new();
    for (k, (held, n, wrote)) in [("PATCH /blob/upload", 1, false), ("PATCH /blob/upload", 2, false), ("insert", 2, true), ("create_new_document", 3, true)].into_iter().enumerate() {
        let folder = stand.folder(&format!("at-the-keyboard-{k}"), &[("a.png", &[b"\x89PNG\0a", held.as_bytes(), &[k as u8]].concat()), ("b.png", &[b"\x89PNG\0b", held.as_bytes(), &[k as u8]].concat()), ("c.txt", b"one\n")]);
        committed(&folder);
        let door = Door::holds(&stand, n, move |line, op| line.starts_with(held) || op == held);
        let mut skep = Command::new(env!("CARGO_BIN_EXE_skep"));
        skep.args(["import", s(&folder), "--git", "HEAD", "--private", "--board", &stand.at, "--dir", s(&stand.store)]).envs(NO_GIT_SETTINGS);
        // A group of its own, as a shell gives each line that is typed.
        let child = scrub(&mut skep).process_group(0).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("it starts");
        door.came.recv_timeout(Duration::from_secs(30)).expect("the request comes");
        assert!(Command::new("kill").args(["-s", "INT", "--", &format!("-{}", child.id())]).status().unwrap().success());
        std::thread::sleep(COMES_IN);
        door.goes.send(()).unwrap();
        let run = ended(child);
        assert_eq!((run.code, run.out.as_str()), (3, "stopped\n"), "{held} {n}: {run:?}");
        assert!(run.err.contains("This run was interrupted, and made no other write.") && !run.err.contains("failed"), "{held} {n}: {}", run.err);
        assert_eq!(run.err.contains("Nothing was written."), !wrote, "{held} {n}: {}", run.err);
        no_other_write(&door.after.lock().unwrap(), &run);
        stand.under(|_, _| Passing::On);
        assert!(typed(&next_of(&run), stand.dir.path(), &[]).out.starts_with("landed "), "{held} {n}: {run:?}");
    }
}

/// Twice: the run ends at once, by the status of its signal, and says nothing
/// more.
#[test]
fn a_second_interrupt_ends_the_run_at_once() {
    let stand = Stand::new();
    for (signal, number) in signals() {
        for (name, held) in [("sent", "PATCH /blob/upload"), ("wrote", "make_link")] {
            let folder = stand.folder(&format!("twice-{name}-{signal}"), &[("a.txt", b"one\n"), ("logo.png", [b"\x89PNG\0", signal.as_bytes(), name.as_bytes()].concat().as_slice())]);
            let door = Door::holds(&stand, 1, move |line, op| line.starts_with(held) || op == held);
            let (run, after) = interrupted(&stand, &folder, &door, signal, true);
            assert_eq!((run.code, run.out.as_str()), (128 + number, ""), "{run:?}");
            no_other_write(&after, &run);
        }
    }
}

/// A run that was started to pass over a closing terminal's signal, as `nohup`
/// starts one, goes on past it, twice too, and is still interrupted by another.
#[test]
fn a_signal_that_the_run_was_started_to_pass_over_is_passed_over() {
    let stand = Stand::new();
    let folder = stand.folder("nohup", &FILES);
    let door = Door::holds(&stand, 2, |_, op| op == "make_link");
    let child = started(&stand, &folder, "trap '' HUP;");
    door.came.recv_timeout(Duration::from_secs(30)).expect("the request comes");
    send(&child, "HUP");
    send(&child, "HUP");
    door.goes.send(()).unwrap();
    let run = ended(child);
    assert!(run.code == 0 && run.out.starts_with("landed "), "{run:?}");

    let folder = stand.folder("nohup-and-term", &[("a.txt", b"two\n")]);
    let door = Door::holds(&stand, 2, |_, op| op == "make_link");
    let child = started(&stand, &folder, "trap '' HUP;");
    door.came.recv_timeout(Duration::from_secs(30)).expect("the request comes");
    send(&child, "HUP");
    send(&child, "TERM");
    door.goes.send(()).unwrap();
    assert_eq!(ended(child).out, "stopped\n");
}

/// A PUBLICATION INTERRUPTED at each kind of its writes, once: that one lands, no
/// other goes out, the answer says what is public, and its next line goes on under a
/// yes of its own; twice, the run ends at once.
#[test]
fn an_interrupt_at_a_public_write_makes_no_other_and_says_what_is_public() {
    let stand = Stand::new();
    let cases = [(1, "create_new_document", "Nothing was published."), (2, "create_new_document", "An empty page is public"), (1, "make_link", "is listed as a project of yours"), (1, "publish", "Public for good, of the project"), (2, "publish", "1 of 2 files has a page."), (2, "make_link", "2 of 2 files have a page.")];
    for (k, (n, op, says)) in cases.into_iter().enumerate() {
        for twice in [false, true] {
            let (signal, number) = signals().nth(k % signals().count()).unwrap();
            let folder = stand.folder(&format!("public-{k}-{twice}"), &FILES);
            committed(&folder);
            let line = [s(&folder), "--published", "--git", "main"];
            let yes = format!("--yes={}", crate::publish::digest_of(&stand.import(&line)));
            let door = Door::holds(&stand, n, move |_, asked| asked == op);
            let child = started_as(&stand, &[&line[..], &[&yes]].concat(), "");
            let (run, after) = interrupted_as(child, &door, signal, twice);
            no_other_write(&after, &run);
            // The folder of the proof stands while it is tried and while it is written.
            let left = std::fs::read_dir(stand.dir.path()).unwrap().filter(|entry| entry.as_ref().unwrap().file_name().to_string_lossy().starts_with("skep-proof")).count();
            assert_eq!(left, 0, "{op} {n}, twice {twice}");
            stand.under(|_, _| Passing::On);
            if twice {
                assert_eq!((run.code, run.out.as_str()), (128 + number, ""), "{op} {n}: {run:?}");
                continue;
            }
            assert_eq!((run.code, run.out.as_str()), (3, "stopped\n"), "{op} {n}: {run:?}");
            assert!(run.err.contains("This run was interrupted, and made no other write.") && run.err.contains(says), "{op} {n}: {}", run.err);
            assert!(!run.err.contains("--yes="), "{op} {n}: {}", run.err);
            let next = typed(&next_of(&run), stand.dir.path(), &[]);
            assert_eq!((next.code, next.out.lines().next()), (3, Some("refused")), "it waits for a yes: {op} {n}: {next:?}");
        }
    }
}

/// THE LINE THAT TELLS WHETHER A RUN IS AT WORK lists one that is, by the folder that it
/// reads, on the machine that it runs on; it lists neither itself nor a shell whose own
/// line has the words, and it finds a program at a path with a space in it; and once the
/// run has ended it lists that no more (TREE-RECORD-1425).
#[test]
fn the_line_that_lists_the_imports_at_work_lists_this_one_until_it_ends() {
    let stand = Stand::new();
    let folder = stand.folder("listed-while-at-work", &FILES);
    let listed = || {
        let line = "ps axwwo ucomm,command | grep '^skep .*skep import' # skep import listed-while-at-work";
        let out = Command::new("/bin/sh").args(["-c", line]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).lines().filter(|line| line.contains("listed-while-at-work")).map(str::to_string).collect::<Vec<String>>()
    };
    let door = Door::holds(&stand, 1, |_, op| WRITES.contains(&op));
    let spaced = stand.dir.path().join("a path with spaces");
    std::fs::create_dir(&spaced).unwrap();
    let program = spaced.join("skep");
    std::fs::copy(env!("CARGO_BIN_EXE_skep"), &program).unwrap();
    let child = started_by(&program, &stand, &[s(&folder), "--private"], "");
    door.came.recv_timeout(Duration::from_secs(30)).expect("the request comes");
    let at_work = listed();
    door.goes.send(()).unwrap();
    assert_eq!(ended(child).code, 0);
    assert!(at_work.len() == 1 && at_work[0].contains(" import ") && at_work[0].contains(s(&folder)), "{at_work:?}");
    assert_eq!(listed(), Vec::<String>::new());
}
