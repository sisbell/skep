//! The fixture: a daemon in-process (skepd's spawn pattern) — alone, or
//! behind a [`Tap`] that keeps what a client put on the wire — or a
//! [`canned`] board that answers every request with the bytes a test
//! chose; the built `skep` binary run with its environment scrubbed of every
//! setting's variable ([`VARIABLES`]) and of `HOME` ([`scrub`], which every
//! suite's runs share), stdin fed, stdout and stderr captured —
//! or one of them closed, its reader gone before the run writes, or all
//! three a pseudo-terminal, its prompts unanswered or typed at; and
//! [`tree`], a directory's state, for the commands that write nothing.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use skep_client::address::FIRST_ORDINARY_DOCUMENT;
use skepd::{embed, AuthOptions, MediaOptions, Skepd, DEFAULT_WORKERS};

/// The daemon suite's own: a fresh board whose registry is seeded already.
#[path = "../../../skepd/tests/it/common/seeded.rs"]
pub mod seeded;

/// Where [`lay_claimed`] leaves the store that claimed the board, beside it.
const LAID: &str = "laid";

/// Lays a claimed board at `dir`'s `board`, no daemon at work over it yet, and
/// beside it, out of the way, what claimed it: [`claimed_already`] puts that
/// where a test wants it.
///
/// It is a copy of one that [`a_claimed_board_is_served_again`] made
/// ([`seeded`]).
pub fn lay_claimed(dir: &Path) {
    let laid = dir.join(LAID);
    seeded::lay_made_by("common::a_claimed_board_is_served_again", &laid);
    std::fs::rename(laid.join("board"), dir.join("board")).expect("the test's own");
}

/// Returns whether the board served at `origin` was laid claimed beside `store`:
/// the store that claimed it then stands there, with the claim's anchors at
/// `anchors`, and says that it was claimed at `origin`.
pub fn claimed_already(origin: &str, store: &Path, anchors: &Path) -> bool {
    let laid = store.with_file_name(LAID);
    if !laid.join("store").is_dir() {
        return false;
    }
    std::fs::rename(laid.join("store"), store).expect("the test's own");
    std::fs::rename(laid.join("anchors"), anchors).expect("the test's own");
    seeded::claimed_at(&laid, store, anchors, origin);
    std::fs::remove_dir_all(&laid).expect("the test's own");
    true
}

/// A claimed board served again, at another port, is its store's.
///
/// It is also the test that makes the board of [`lay_claimed`].
#[test]
fn a_claimed_board_is_served_again() {
    if let Some(at) = seeded::made_at() {
        let sd = spawn(&at.join("board"), true);
        crate::ceremonies::claim_board(&origin(sd.port()), &at.join("store"), &at.join("anchors"));
        seeded::note_where_it_was_claimed(&at, &origin(sd.port()));
        sd.shutdown();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    lay_claimed(dir.path());
    let sd = spawn(&dir.path().join("board"), true);
    let (at, store) = (origin(sd.port()), dir.path().join("store"));
    crate::ceremonies::claim_board(&at, &store, &dir.path().join("anchors"));
    let run = skep(&["verify", "--board", &at, "--dir", store.to_str().unwrap()], &[], None);
    assert_eq!(run.code, 0, "{run:?}");
    sd.shutdown();
}

pub fn spawn(dir: &Path, local_trust: bool) -> Skepd {
    spawn_also_at(dir, local_trust, &[])
}

/// [`spawn`], the daemon accepting signed sessions at each of `also` beside
/// its own origin — a [`Tap`]'s: the daemon's own start (`skepd::embed`),
/// the port bound first and named in the origin, then the wait for its cell
/// index.
fn spawn_also_at(dir: &Path, local_trust: bool, also: &[String]) -> Skepd {
    let configured = |port: u16| {
        let mut opts = AuthOptions::default();
        opts.local_trust = local_trust;
        opts.configured = std::iter::once(origin(port)).chain(also.iter().cloned()).map(|o| skepd::Origin::parse(&o).expect("a canonical origin")).collect();
        opts
    };
    seeded::lay(dir);
    let sd = embed(dir, 0, configured, MediaOptions::default(), DEFAULT_WORKERS).unwrap_or_else(|e| panic!("daemon start at {}: {e}", dir.display()));
    sd.wait_for_the_index(Duration::from_secs(60)).unwrap_or_else(|e| panic!("{e}"));
    sd
}

pub fn origin(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

/// Returns the address of `account`'s k-th document, its home page first.
///
/// Past an account's home page, this is the one place these suites say the
/// number of a document a board hands out: a test names the claimant's
/// second document `nth_document("1.0.1", 2)`, not by its number. The
/// counter numbers an account's documents 1 and then from the first
/// ordinary document's number on, past the namespace's reserved block of
/// well-known slots. So the home page is 1 and the k-th document past it is
/// worked out from that number, which this body reads and never spells. It
/// reads the client's copy, `skep_client::address::FIRST_ORDINARY_DOCUMENT`:
/// this suite links no namespace, and the client's suite holds its copy
/// equal to the namespace's constant.
///
/// `skepd`'s live suite holds a copy of this function in its own
/// `tests/it/common.rs`, since the two suites share no crate; its body reads
/// the namespace's constant itself. The two answer alike.
///
/// # Panics
///
/// If `k` is 0: an account has no 0th document.
pub fn nth_document(account: &str, k: u64) -> String {
    assert_ne!(k, 0, "an account has no 0th document");
    let first = FIRST_ORDINARY_DOCUMENT;
    format!("{account}.0.{}", if k == 1 { 1 } else { first + k - 2 })
}

/// A recording proxy in front of a daemon: every connection made to
/// [`Tap::origin`] is piped to the daemon both ways, and the bytes the
/// clients sent are kept in arrival order — what a request carried on the
/// wire, a session's scope among it, which no read of the board can see.
pub struct Tap {
    pub origin: String,
    sent: Arc<Mutex<Vec<u8>>>,
}

impl Tap {
    /// The requests the clients sent through the tap so far, in order: each
    /// one's request line, and its body as its `Content-Length` measures it.
    pub fn requests(&self) -> Vec<(String, String)> {
        let sent = self.sent.lock().expect("the tap's record").clone();
        let mut requests = Vec::new();
        let mut at = 0;
        while let Some(head_len) = sent[at..].windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&sent[at..at + head_len]).into_owned();
            let declared: usize =
                head.lines().find_map(|l| l.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, n)| n.trim().parse().ok())).unwrap_or(0);
            let body_at = at + head_len + 4;
            let body_end = (body_at + declared).min(sent.len());
            requests.push((head.lines().next().unwrap_or_default().to_string(), String::from_utf8_lossy(&sent[body_at..body_end]).into_owned()));
            at = body_end;
        }
        requests
    }
}

/// What a door in front of a daemon does with one request.
pub enum Passing {
    /// It goes on whole, and its answer comes back whole.
    On,
    /// The door answers it, and the daemon is never asked.
    Answered(u16, String),
    /// It goes on whole, and its answer never comes back.
    AnswerLost,
    /// It goes on whole, and the door gives this answer in the place of its own.
    AnsweredAfter(u16, String),
    /// It goes on whole, its answer comes back whole, and nobody is at the door from then
    /// on: each connection after it is refused.
    Last,
    /// The door answers it as a board does by which the session has ended.
    SessionEnded,
    /// It goes nowhere: the connection ends.
    Lost,
    /// It goes on with this body, of the same length, in the place of its own.
    With(Vec<u8>),
}

/// A daemon that accepts signed sessions at a second origin, and that origin:
/// a door in front of the daemon that asks `judge` of each request, by its
/// request line and its body. Each request is one connection, its body
/// measured by its `Content-Length`. One that waits for the daemon's word
/// before it sends its body, a file's upload, is judged by its line alone, and
/// is piped both ways where it goes on.
pub fn spawn_behind_a_door(dir: &Path, judge: impl Fn(&str, &[u8]) -> Passing + Send + Sync + 'static) -> (Skepd, String) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("the door's port");
    let at = listener.local_addr().expect("the door's address");
    let door = origin(at.port());
    let sd = spawn_also_at(dir, false, std::slice::from_ref(&door));
    let upstream = sd.port();
    let judge = Arc::new(judge);
    let shut = Arc::new(AtomicBool::new(false));
    std::thread::spawn(move || {
        for client in listener.incoming() {
            if shut.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut client) = client else { continue };
            let (judge, shut) = (Arc::clone(&judge), Arc::clone(&shut));
            std::thread::spawn(move || {
                let (mut request, mut buf, mut waits) = (Vec::new(), [0u8; 8192], false);
                let body_at = loop {
                    let head = request.windows(4).position(|w| w == b"\r\n\r\n");
                    let declared = head.map(|end| (end + 4, String::from_utf8_lossy(&request[..end]).into_owned())).map(|(at, head)| {
                        waits = head.lines().any(|l| l.to_ascii_lowercase().starts_with("expect:"));
                        (at, at + if waits { 0 } else { 1 } * head.lines().find_map(|l| l.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, n)| n.trim().parse::<usize>().ok())).unwrap_or(0))
                    });
                    match declared {
                        Some((at, end)) if request.len() >= end => break Some(at),
                        _ => {}
                    }
                    match client.read(&mut buf) {
                        Ok(n @ 1..) => request.extend_from_slice(&buf[..n]),
                        _ => break None,
                    }
                };
                let Some(body_at) = body_at else { return };
                let line = String::from_utf8_lossy(&request[..body_at]).lines().next().unwrap_or_default().to_string();
                let passing = judge(&line, &request[body_at..]);
                if let Passing::With(body) = &passing {
                    assert_eq!(body.len(), request.len() - body_at, "the head still measures it");
                    request.splice(body_at.., body.iter().copied());
                }
                if matches!(passing, Passing::Last) {
                    // Each knock wakes the door, until it is gone.
                    shut.store(true, Ordering::SeqCst);
                    while TcpStream::connect(at).is_ok() {}
                }
                match passing {
                    Passing::Lost => {}
                    Passing::SessionEnded => {
                        let _ = write!(client, "HTTP/1.1 200 answered\r\nSkepd-Session: closed\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
                    }
                    Passing::Answered(status, body) => {
                        let _ = write!(client, "HTTP/1.1 {status} answered\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    }
                    Passing::On | Passing::Last | Passing::With(_) | Passing::AnswerLost | Passing::AnsweredAfter(..) => {
                        if let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)) {
                            let mut answer = Vec::new();
                            if let (true, Ok(mut from), Ok(mut to)) = (waits, client.try_clone(), server.try_clone()) {
                                std::thread::spawn(move || {
                                    let _ = std::io::copy(&mut from, &mut to);
                                    // A client that is gone is gone for the
                                    // daemon too.
                                    let _ = to.shutdown(Shutdown::Write);
                                });
                            }
                            if server.write_all(&request).is_ok() && !matches!(passing, Passing::AnswerLost | Passing::AnsweredAfter(..)) {
                                let _ = std::io::copy(&mut server, &mut client);
                            } else {
                                // It is read to its end, so that what was asked
                                // has been done before the client is told
                                // nothing.
                                let _ = server.read_to_end(&mut answer);
                                if let Passing::AnsweredAfter(status, body) = &passing {
                                    let _ = write!(client, "HTTP/1.1 {status} answered\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                                }
                            }
                        }
                    }
                }
                let _ = client.shutdown(Shutdown::Both);
            });
        }
    });
    (sd, door)
}

/// A daemon behind a door that passes every request on whole but one of a past
/// state (`/op-at`), which it answers as a board that keeps none, its history
/// reclaimed.
///
/// A command that reads an account's records asks for the position of each by
/// probes of the board's past, and an unoptimised daemon takes longer over a
/// past that holds a commit of megabytes than the client waits for an answer.
pub fn spawn_keeping_no_past(dir: &Path) -> (Skepd, String) {
    const RECLAIMED: &str = r#"{"error":"history_reclaimed","floor":1000000}"#;
    spawn_behind_a_door(dir, |line, _| if line.starts_with("POST /op-at ") { Passing::Answered(410, RECLAIMED.to_string()) } else { Passing::On })
}

/// A daemon that accepts signed sessions at a second origin, a [`Tap`]'s,
/// and the tap in front of it. Each request is one connection
/// (`Connection: close`) and a client makes them one after another, so the
/// tap pipes each connection whole and its record holds the requests in
/// turn, which [`Tap::requests`] reads apart.
pub fn spawn_tapped(dir: &Path) -> (Skepd, Tap) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("the tap's port");
    let tapped = origin(listener.local_addr().expect("the tap's address").port());
    let sd = spawn_also_at(dir, false, std::slice::from_ref(&tapped));
    let upstream = sd.port();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&sent);
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let (Ok(client), Ok(server)) = (client, TcpStream::connect(("127.0.0.1", upstream))) else { continue };
            let (mut from_client, mut to_server) = (client.try_clone().expect("the client's half"), server.try_clone().expect("the server's half"));
            let kept = Arc::clone(&kept);
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(n @ 1..) = from_client.read(&mut buf) {
                    kept.lock().expect("the tap's record").extend_from_slice(&buf[..n]);
                    if to_server.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                let _ = to_server.shutdown(Shutdown::Write);
            });
            let (mut from_server, mut to_client) = (server, client);
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut from_server, &mut to_client);
                let _ = to_client.shutdown(Shutdown::Write);
            });
        }
    });
    (sd, Tap { origin: tapped, sent })
}

/// A board that is no daemon: every request it is sent answered with
/// `status` and `body` whole, one connection per request — the request read
/// through its head and the body its `Content-Length` declares first, so
/// the client's write never meets a reset. Answers its origin. What a
/// hostile board can say, a test says through it.
pub fn canned(status: u16, body: &'static [u8]) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("the canned board's port");
    let board = origin(listener.local_addr().expect("the canned board's address").port());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let (mut seen, mut buf) = (Vec::new(), [0u8; 8192]);
            let body_at = loop {
                if let Some(head_len) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(head_len + 4);
                }
                match conn.read(&mut buf) {
                    Ok(n @ 1..) => seen.extend_from_slice(&buf[..n]),
                    _ => break None,
                }
            };
            let Some(body_at) = body_at else { continue };
            let head = String::from_utf8_lossy(&seen[..body_at]).into_owned();
            let declared: usize =
                head.lines().find_map(|l| l.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, n)| n.trim().parse().ok())).unwrap_or(0);
            let mut read = seen.len() - body_at;
            while read < declared {
                match conn.read(&mut buf) {
                    Ok(n @ 1..) => read += n,
                    _ => break,
                }
            }
            let answer = format!("HTTP/1.1 {status} canned\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = conn.write_all(answer.as_bytes()).and_then(|()| conn.write_all(body));
            let _ = conn.shutdown(Shutdown::Write);
        }
    });
    board
}

/// A path as the `&str` an argv takes.
pub fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// One run of the binary: exit code, stdout, stderr.
#[derive(Debug)]
pub struct Run {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl Run {
    pub fn lines(&self) -> Vec<&str> {
        self.out.lines().collect()
    }
}

/// Run `skep` with `args`, the environment scrubbed ([`scrub`]) then `envs`
/// set, `stdin` fed (closed at once where `None`).
pub fn skep(args: &[&str], envs: &[(&str, &str)], stdin: Option<&[u8]>) -> Run {
    skep_os(args, &text_envs(envs), stdin)
}

/// Returns `args`, a line as somebody types it who has read what it would do and says yes:
/// where it shares, by a bare `--yes` in them, or publishes a merge, `run` types it once
/// without the yes, and the digest that this gave is on the line that is returned. A line
/// that is given none, since there is nothing to say yes to, stands without one.
pub fn with_its_yes(args: &[&str], run: impl FnOnce(&[&str]) -> Run) -> Vec<String> {
    let has = |word: &str| args.contains(&word);
    let waits = (has("share") && has("--yes") && !has("--revoke")) || (has("merge") && has("--publish") && !args.iter().any(|arg| arg.starts_with("--yes")));
    if !waits {
        return args.iter().map(ToString::to_string).collect();
    }
    let bare: Vec<&str> = args.iter().copied().filter(|arg| *arg != "--yes").collect();
    let digest = digest_in(&run(&bare));
    bare.into_iter().map(str::to_string).chain(digest.map(|digest| format!("--yes={digest}"))).collect()
}

/// Returns the digest that the document of `run` gives, where it waits for a yes.
pub fn digest_in(run: &Run) -> Option<String> {
    let document: serde_json::Value = serde_json::from_str(&run.out).ok().filter(|_| run.code == 3)?;
    document["digest"].as_str().map(str::to_string)
}

/// Runs `args` so ([`with_its_yes`]).
pub fn skep_agreed(args: &[&str]) -> Run {
    let line = with_its_yes(args, |bare| skep(bare, &[], None));
    skep(&line.iter().map(String::as_str).collect::<Vec<_>>(), &[], None)
}

/// [`skep`], each argument and each variable's value whatever the platform
/// carries — bytes that are not UTF-8 text among them.
pub fn skep_os<A: AsRef<OsStr>>(args: &[A], envs: &[(&str, &OsStr)], stdin: Option<&[u8]>) -> Run {
    let mut child = command(args, envs).spawn().expect("spawn skep");
    feed(&mut child, stdin);
    run_of(child.wait_with_output().expect("wait"))
}

/// [`skep`] run from `cwd` — where a store at an empty path would land.
pub fn skep_in(cwd: &Path, args: &[&str], envs: &[(&str, &str)], stdin: Option<&[u8]>) -> Run {
    let mut child = command(args, &text_envs(envs)).current_dir(cwd).spawn().expect("spawn skep");
    feed(&mut child, stdin);
    run_of(child.wait_with_output().expect("wait"))
}

/// [`skep`] with stdout a pipe whose reader is gone before the run starts:
/// every write the run makes to stdout meets a pipe with no reader, with no
/// race against the run. `out` is empty — nothing reads it.
pub fn skep_stdout_closed(args: &[&str], stdin: &[u8]) -> Run {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut child = command(args, &[]).stdout(writer).spawn().expect("spawn skep");
    feed(&mut child, Some(stdin));
    run_of(child.wait_with_output().expect("wait"))
}

/// [`skep`] with stderr a pipe whose reader is gone before the run starts:
/// every line the run says meets a pipe with no reader. `err` is empty —
/// nothing reads it.
pub fn skep_stderr_closed(args: &[&str], stdin: Option<&[u8]>) -> Run {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut child = command(args, &[]).stderr(writer).spawn().expect("spawn skep");
    feed(&mut child, stdin);
    run_of(child.wait_with_output().expect("wait"))
}

/// `inner`, one `/bin/sh` command line, run under script(1)'s pseudo-
/// terminal — its stdin, stdout and stderr that terminal unless `inner`
/// redirects one — the environment scrubbed as [`skep`]'s. Answers what the
/// run wrote to the terminal (`\r\n`-ended). Every other run's streams are
/// pipes, so this is the one place a person door can be seen to open.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn on_a_terminal(inner: &str) -> String {
    let mut cmd = Command::new("script");
    if cfg!(target_os = "macos") {
        cmd.args(["-q", "/dev/null", "/bin/sh", "-c", inner]);
    } else {
        cmd.args(["-q", "-e", "-c", inner, "/dev/null"]).env("SHELL", "/bin/sh");
    }
    let out = scrub(&mut cmd).stdin(Stdio::null()).output().expect("script(1): the pseudo-terminal these runs need");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// [`on_a_terminal`], with `typed` written to the pseudo-terminal as a
/// person types it: each line answers the run's next prompt, read by the
/// terminal's own line discipline. So a person door can be walked to its
/// end, and the one place `skep`'s `Person` over the terminal is driven
/// whole is here.
///
/// The terminal's input stays open until the run is over — `done`, a file
/// `inner` writes last, stands, or script(1) has exited, or two minutes
/// have passed — and only then ends: script(1) hands the terminal its end
/// of input as soon as its own input ends, and on macOS ahead of lines
/// still unread, which a run would meet as a person gone at its first
/// prompt. What the run wrote is read as it is written, so a long walk's
/// talk never fills the pipe it is read from.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn on_a_terminal_typing(inner: &str, typed: &str, done: &Path) -> String {
    let mut cmd = Command::new("script");
    if cfg!(target_os = "macos") {
        cmd.args(["-q", "/dev/null", "/bin/sh", "-c", inner]);
    } else {
        cmd.args(["-q", "-e", "-c", inner, "/dev/null"]).env("SHELL", "/bin/sh");
    }
    let mut child = scrub(&mut cmd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("script(1): the pseudo-terminal these runs need");
    let mut keyboard = child.stdin.take().expect("stdin");
    keyboard.write_all(typed.as_bytes()).expect("type the answers");
    let mut screen = child.stdout.take().expect("stdout");
    let reader = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let _ = screen.read_to_end(&mut seen);
        seen
    });
    let started = std::time::Instant::now();
    while !done.exists() && started.elapsed() < Duration::from_secs(120) && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(keyboard);
    let _ = child.wait();
    String::from_utf8_lossy(&reader.join().expect("the screen's reader")).into_owned()
}

/// `program` with `args` under `/bin/sh`'s file-size limit of `blocks`
/// blocks (`ulimit -f`: 512 bytes each where the shell is POSIX's, 1024 in
/// bash's own mode) with `SIGXFSZ` ignored, so a write past the limit fails
/// `EFBIG` — partway where it straddles the limit, the short write a full
/// volume makes — on the regular files the run writes alone, its pipes
/// untouched; the environment scrubbed ([`scrub`]), stdin null and the two
/// output streams piped. `exec` keeps the limit and the ignored signal, so
/// the program itself is the child. macOS checks the limit against the
/// descriptor's own offset, so the first write on a freshly opened
/// `O_APPEND` descriptor is never limited there — only a limit of `0`
/// refuses it.
#[cfg(unix)]
pub fn under_a_file_size_limit<A: AsRef<OsStr>>(program: &str, args: &[A], blocks: u32) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &format!("trap '' XFSZ; ulimit -f {blocks} && exec \"$0\" \"$@\""), program]).args(args);
    scrub(&mut cmd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd
}

/// `program` with `args` under `/bin/sh`'s file-size limit of `blocks`
/// blocks, as [`under_a_file_size_limit`]'s, with `SIGXFSZ` left at its
/// default: a write past the limit kills the program inside it, where no
/// failure path of its own runs. Core dumps are off and the working
/// directory is `cwd`, so nothing of the kill lands outside the test's own
/// directory; the environment is scrubbed ([`scrub`]), stdin null and the
/// two output streams piped.
#[cfg(unix)]
pub fn killed_at_a_file_size_limit<A: AsRef<OsStr>>(program: &str, args: &[A], blocks: u32, cwd: &Path) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &format!("ulimit -c 0 && ulimit -f {blocks} && exec \"$0\" \"$@\""), program]).args(args).current_dir(cwd);
    scrub(&mut cmd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd
}

/// `text` quoted as one `/bin/sh` word.
pub fn shell_word(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Every entry under `dir` by its path relative to `dir`, a file's bytes
/// beside it and `None` beside a directory — empty where `dir` is absent:
/// the state a command that writes nothing leaves as it found it.
pub fn tree(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(root: &Path, at: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        let Ok(entries) = std::fs::read_dir(at) else { return };
        for entry in entries {
            let path = entry.expect("a readable entry").path();
            let relative = path.strip_prefix(root).expect("under the root").to_path_buf();
            if path.is_dir() {
                out.insert(relative, None);
                walk(root, &path, out);
            } else {
                out.insert(relative, Some(std::fs::read(&path).expect("a readable file")));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// The built `skep` with `args`, the environment scrubbed then `envs` set,
/// its three streams piped.
fn command<A: AsRef<OsStr>>(args: &[A], envs: &[(&str, &OsStr)]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_skep"));
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    scrub(&mut cmd);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd
}

/// Every variable either program reads as a setting — §9 item 21's five,
/// `merge`'s `SKEP_MERGE_KIND`, `resolve`'s `SKEP_ROOT_HINT`, the
/// `SKEP_TREE` of the commands on a tree and the dev binary's `SKEP_SEARCH_CORPUS`, in order — the one list `tidy` holds
/// `src/args.rs` to and [`scrub`] clears from every run.
pub const VARIABLES: [&str; 9] = ["SKEP_BOARD", "SKEP_KEY", "SKEP_KEYSTORE", "SKEP_MERGE_KIND", "SKEP_PRINCIPAL", "SKEP_ROOT_HINT", "SKEP_SEARCH_CORPUS", "SKEP_SESSION", "SKEP_TREE"];

/// `cmd` without the settings a developer's shell may hold — every one of
/// [`VARIABLES`], and `HOME` and `USERPROFILE`, whose `.skep` is the default
/// store, so a run that means `~/.skep` names its own HOME — for every
/// program a suite here runs, `skep`, `skep-dev` and the pseudo-terminal's
/// shell alike.
pub fn scrub(cmd: &mut Command) -> &mut Command {
    for var in VARIABLES.iter().chain(&["HOME", "USERPROFILE"]) {
        cmd.env_remove(var);
    }
    cmd
}

/// Variables given as text, as [`skep_os`] takes them.
fn text_envs<'a>(envs: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a OsStr)> {
    envs.iter().map(|(k, v)| (*k, OsStr::new(*v))).collect()
}

/// `stdin` fed to the run, then closed — EOF; closed at once where `None`. A run that
/// ended before it read any, as one that refuses its line does, takes none.
fn feed(child: &mut Child, stdin: Option<&[u8]>) {
    let mut pipe = child.stdin.take().expect("stdin");
    if let Some(bytes) = stdin {
        match pipe.write_all(bytes) {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            fed => fed.expect("feed stdin"),
        }
    }
}

/// A finished run: its exit code and both streams as text.
fn run_of(out: Output) -> Run {
    Run { code: out.status.code().unwrap_or(-1), out: String::from_utf8_lossy(&out.stdout).to_string(), err: String::from_utf8_lossy(&out.stderr).to_string() }
}
