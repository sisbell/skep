//! The `skepd` binary: it binds, opens and serves one board, and exits 1.
//!
//! The sequence is the panic hook, then flags/env → the board judged
//! against `--create` ([`judge_the_board`]) → [`bind`] →
//! [`Daemon::open_started`] → [`serve_bound`] → wait → exit 1. The board is
//! judged first, read-only: a start on a directory holding no journal is
//! refused without `--create`, nothing created. The listener is bound
//! before the open, so a held port is refused in milliseconds with the
//! open's whole cost unpaid and no `kernel.lock` taken; `wait` returns only
//! when every worker thread has ended, which the
//! binary says and exits 1 on — a failure, on a code a supervisor reads as
//! one. Crash-stop is the shutdown story (M2's WAL recovers), so there is
//! no signal handling to get wrong. The binary's own lines — the refusals
//! before each exit, on stderr, and the serving line, on stdout — are
//! written with the write's result discarded, as the operator stream
//! writes, so a lost reader costs the line and never the daemon or its exit
//! code; the hook's line and the exit's go through the stream's classed
//! door. Every drain of the stream gives up on a reader that has taken no
//! line for `DRAIN_STALL`; a refusal before the stream's first line is
//! waited for that long and no longer (`refuse`), and one after it is
//! written only behind a stream that drained, so a reader that has stopped
//! costs the lines and never the exit. The serving line is written by a
//! thread `main` does not wait for (`say_serving`), so a stdout whose
//! reader has stopped costs the line and never the workers' end or its
//! exit 1. Where the OS refuses a refusal's thread or the serving line's,
//! that line is written on `main`, and a reader that has stopped holds it
//! there without bound, as it holds every line of the operator stream's
//! where the OS refused the stream its own thread, each then written on the
//! thread that says it. And the operator's two tools over a board
//! directory, run with no server — `skepd inventory` and `skepd pull`
//! (`skepd::tools`) — a leading verb parsed before any flag; and
//! `skepd --version`, read the same way, the one line a release's check
//! holds the shipped binaries to. The tools' outputs, the version line and
//! the usage text wait for their reader, as any program's output does,
//! since each is the whole of what was asked.

use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Condvar, Mutex};
use skep_util::caught::note_site;
use skep_util::notice::{self, Class};
use skep_util::source::Source;
// `DEFAULT_WORKERS` and `MIN_WORKERS` are the library's, not this binary's:
// the default is the eighth term of a relation whose other seven are the
// daemon's permit pools, the minimum is that relation's own floor — one more
// than the seven pools' slots together — and the library holds the assertion
// that keeps them in step. The parse below refuses a count under the floor,
// and the help renders both figures from the constants. The default
// per-account limit's two constants are the media resource's, re-exported
// the same way, so the help's `--uploads` sentence renders the default it
// describes from the constants that supply it; and so are the blob store's
// directory and the deposit's designation, so the `--data-dir` and `pull`
// sentences name where the store stands and where a pulled file lands from
// the names the gate uses. `DEFAULT_PORT` is the library's too, because other
// programs' defaults are written to meet it — `skep-mcp`'s `SKEPD_URL`,
// `skep-dev serve --own`'s `--port` — and their suites read it there.
use skepd::{
    BUILT_FROM,
    bind, serve_bound, tools, AuthOptions, Daemon, JournalReclamation, MediaOptions, NodePrefix,
    Origin, StartOptions, DEFAULT_LIMIT_FLOOR_BYTES, DEFAULT_LIMIT_SHARE, DEFAULT_PORT,
    DEFAULT_WORKERS, DESIGNATION, MIN_WORKERS, REGISTRY_ROOT_PREFIX, STORE_DIR,
};

/// The bind's default: the loopback address (AUTH-4.57 (a)).
///
/// The flag's default is loopback, so a notebook, a developer's machine and
/// a self-run board run the plain binary with no container around it. The
/// hosted image alone sets the variable to the container's address, where
/// the container's network is the boundary; the peer rule (`Peer::of`, off
/// the socket at accept) is what makes that widening widen nothing of the
/// trust model.
const DEFAULT_BIND: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// One environment setting: the variable's name and what its value must be.
///
/// The two are paired so they cannot be handed over in the wrong order —
/// the same reason [`skepd::HttpRequest`] is one value rather than a list of
/// arguments. A swap reads an unset variable, answers `None`, and silently
/// falls back to the default, so the setting stops working with no message
/// anywhere.
struct EnvSetting {
    var: &'static str,
    expected: &'static str,
}

const SKEPD_PORT: EnvSetting = EnvSetting { var: "SKEPD_PORT", expected: "a port" };
/// The bind's variable: an IPv4 address and nothing wider.
///
/// A dual-stack `::` bind would class every IPv4 loopback client `Remote`
/// through its mapped address (`::ffff:127.0.0.1`), a mapping this daemon
/// does not perform — so the type is `Ipv4Addr` and `::1` is refused at the
/// parse.
const SKEPD_BIND: EnvSetting = EnvSetting { var: "SKEPD_BIND", expected: "an IPv4 address" };
const SKEPD_WORKERS: EnvSetting = EnvSetting { var: "SKEPD_WORKERS", expected: "a count" };
const SKEPD_LOCAL_TRUST: EnvSetting =
    EnvSetting { var: "SKEPD_LOCAL_TRUST", expected: "true or false" };
/// The upload setting's variable (wire.md §Media, the upload setting).
///
/// `false` closes the upload's creation and resume, as `--no-uploads` does.
const SKEPD_UPLOADS: EnvSetting = EnvSetting { var: "SKEPD_UPLOADS", expected: "true or false" };
/// The damaged tail's acceptance, as a variable (`--cut-damaged-tail`).
///
/// `true` accepts the cut of a damaged journal tail at this one start, as
/// the flag does. A variable under the daemon's rule that every flag has
/// one — and the one setting that must not stand in a unit file: a start
/// that needs no cut says so and goes on, and a later damage would then be
/// cut unasked.
const SKEPD_CUT_DAMAGED_TAIL: EnvSetting =
    EnvSetting { var: "SKEPD_CUT_DAMAGED_TAIL", expected: "true or false" };
/// The checkpoint cadence's variable (`--checkpoint-every`): a commit count.
///
/// A checkpoint every this many commits; `0` parses as a count and is
/// refused after the flag loop, where the worker floor is held, so the
/// variable meets the same refusal as the flag. One of the three checkpoint
/// settings, each read at every start and persisted nowhere, the default
/// where neither its flag nor its variable is given.
const SKEPD_CHECKPOINT_EVERY: EnvSetting =
    EnvSetting { var: "SKEPD_CHECKPOINT_EVERY", expected: "a count" };
/// The retained count's variable (`--retain-checkpoints`): a count.
///
/// The newest this many checkpoints are kept; `0` is refused as the
/// cadence's is.
const SKEPD_RETAIN_CHECKPOINTS: EnvSetting =
    EnvSetting { var: "SKEPD_RETAIN_CHECKPOINTS", expected: "a count" };
/// The journal reclamation's variable (`--reclaim-journal`): one of two words.
///
/// `below-oldest-checkpoint` or `never`, [`JournalReclamation`]'s own
/// spellings, which its `FromStr` reads; any other word is refused at the
/// parse naming both.
const SKEPD_RECLAIM_JOURNAL: EnvSetting =
    EnvSetting { var: "SKEPD_RECLAIM_JOURNAL", expected: JournalReclamation::ADMITTED };

/// The data dir's variable, a bare name rather than an [`EnvSetting`].
///
/// Its value is a path, which is whatever bytes the platform says and never
/// owes being text, so it is read with `var_os` and nothing about it can be
/// "not what was expected" at the parse.
const SKEPD_DATA_DIR: &str = "SKEPD_DATA_DIR";

/// The origin list's variable, a bare name rather than an [`EnvSetting`].
///
/// Its value is a list, so [`from_env`] cannot carry it, and the phrase
/// that pair exists to hold is [`skepd::NotCanonical`]'s — one home for
/// what a canonical origin is, shared with the `--origin` flag.
const SKEPD_ORIGIN: &str = "SKEPD_ORIGIN";

/// The blocked-prefix list's variable, a bare name as the data dir's is.
///
/// Its value is a path, which is whatever bytes the platform says and never
/// owes being text, so it is read with `var_os` and nothing about it can be
/// "not what was expected" at the parse. Whether the file it names is a
/// list is [`Daemon::open_with`]'s to say.
const SKEPD_BLOCKED_PREFIXES: &str = "SKEPD_BLOCKED_PREFIXES";

/// The worker fault's variable: a test seam, read by `test-hooks` builds alone.
///
/// Its value is `inside`, `outside` or `every`, the arm
/// `Daemon::panic_the_next_worker` is handed before the workers spawn, so a
/// suite drives the binary's panic hook and the workers' end in the real
/// binary — `every` taking each worker after its one reply, so the end is
/// reached under the worker floor the parse holds. A shipped build reads no
/// such variable: the read below it does not compile without the feature.
#[cfg(feature = "test-hooks")]
const SKEPD_TEST_WORKER_FAULT: &str = "SKEPD_TEST_WORKER_FAULT";

/// The feed walk hold's variable: a test seam.
///
/// It is read by `test-hooks` builds alone. Set to anything, the hold
/// `Daemon::hold_the_feed_walk` is armed before the open, so a walk of a
/// lost or torn `commits.log`'s region parks after its `open:` line,
/// writing `Daemon::FEED_WALK_HOLD_NOTICE` on the stream, and the
/// dirty-crash harness can SIGKILL the real binary mid-walk and judge the
/// reopen. A shipped build reads no such variable: the read below it does
/// not compile without the feature.
#[cfg(feature = "test-hooks")]
const SKEPD_TEST_FEED_WALK_HOLD: &str = "SKEPD_TEST_FEED_WALK_HOLD";

/// The feed walk's progress cadence's variable: a test seam.
///
/// It is read by `test-hooks` builds alone. Its value is a count of
/// boundaries, and the walk of this start says its `progress:` line once in
/// so many (`Daemon::set_feed_walk_progress_cadence`), so a suite reads the
/// line off the real binary over a board of a hundred positions, where the
/// shipped cadence asks for a thousand. The walk is held from before the open
/// until the cadence is set, and says that it was. A shipped build reads no
/// such variable: the reads below it do not compile without the feature.
#[cfg(feature = "test-hooks")]
const SKEPD_TEST_FEED_WALK_PROGRESS: &str = "SKEPD_TEST_FEED_WALK_PROGRESS";

/// The index walk fault's variable: a test seam.
///
/// It is read by `test-hooks` builds alone. Set to anything,
/// `Daemon::fail_the_index_walk` is armed before the open, so the cell
/// index's walk at open panics once, on its own thread, and a suite holds
/// the hook's line and the walk catch's line to one site in the real binary
/// while the board serves on (`operations.md` §1.1 row 41; §4 row 26). A
/// shipped build reads no such variable: the read below it does not compile
/// without the feature.
#[cfg(feature = "test-hooks")]
const SKEPD_TEST_WALK_FAULT: &str = "SKEPD_TEST_WALK_FAULT";

/// The main fault's variable: a test seam, read by `test-hooks` builds alone.
///
/// Set to anything, `main` panics once the open has returned — its lines
/// queued — and before the workers spawn: the shape a panic in the open has,
/// so a suite holds the hook's line, and the open's before it, to the stream
/// ahead of exit 101. A shipped build reads no such variable: the read below
/// it does not compile without the feature.
#[cfg(feature = "test-hooks")]
const SKEPD_TEST_MAIN_FAULT: &str = "SKEPD_TEST_MAIN_FAULT";

/// The exit's line (`operations.md` §1.1 m16; §4 row 32).
///
/// It is what the binary says when `wait` returns — every worker thread has
/// ended, a panic past the handler's catch having taken each — before it
/// exits 1. The class word is the emitter's (`Class::Failure`); the words
/// stand alone here so the unit suite pins them.
const WORKERS_ENDED: &str = "every worker thread has ended; the board serves nothing";

/// How long a drain waits on an operator stream that takes no line.
///
/// Each of the binary's drains waits until the lines queued at its call
/// have reached the stream, and gives up once the stream has taken no line
/// for this long, counted from the call and afresh at each line that lands
/// (`operations.md` §0 fact 1: a lost reader costs the line and never the
/// exit, held for a reader that has stopped). So a slow reader still taking
/// lines receives every line that explains the exit, and one that has
/// stopped — a log driver that blocks, a terminal held by `^S` — holds the
/// exit this long and not for the stall's whole life, which a supervisor
/// restarting on failure would wait out. It is past any pause a live reader
/// takes under load, and short beside a restart's backoff.
const DRAIN_STALL: Duration = Duration::from_secs(10);

/// Returns the hook's line, the words alone (`operations.md` §1.1 row 41).
///
/// A pure function the unit suite pins: the thread by its name
/// (`an unnamed thread` where it has none), `a thread panicked at` the site
/// in the words a library's catch names it in too, then `while serving
/// {route}` where the thread was serving a route, named in the router's
/// own words (`skepd::RouteName`), and the payload only where it is a
/// `&'static str`, a literal the code wrote, which no request can have
/// formatted: so a formatted panic (`expect`, `assert_eq!`, an index) shows
/// its site alone, which identifies it, and nothing of §1's never list can
/// ride the line. Where `repeats` is above zero — the panics of this
/// condition, its site and its route, the hook counted and no tick said
/// since its last line (`skepd::admit_panic`) — the line ends `; {repeats}
/// more at this site since its last line`, or `… at this site on this route
/// since its last line` where a route rides. The class word is the
/// emitter's (`Class::Failure`).
fn panic_line(
    thread: Option<&str>,
    site: &str,
    route: Option<&str>,
    payload: Option<&str>,
    repeats: u64,
) -> String {
    let thread = thread.unwrap_or("an unnamed thread");
    let serving = route.map_or_else(String::new, |route| format!(" while serving {route}"));
    let literal = payload.map_or_else(String::new, |payload| format!(": {payload}"));
    let repeated = match (repeats, route) {
        (0, _) => String::new(),
        (n, None) => format!("; {n} more at this site since its last line"),
        (n, Some(_)) => format!("; {n} more at this site on this route since its last line"),
    };
    format!("{thread}: a thread panicked at {site}{serving}{literal}{repeated}")
}

/// Installs the panic hook: the binary's, never the library's.
///
/// It is a process-global an embedder must be free to set itself: one
/// prefixed, timed line through the operator stream's classed door at a panic,
/// before any catch — Rust's own unprefixed text never reaches the stream — at
/// the rate the library's tally holds it to (`skepd::admit_panic`;
/// `operations.md` §1, the rates; SP-11, SP-19): once per condition, a site
/// and the route its thread was serving, whatever the thread, the panics after
/// it there counted and said within the hour — by the standing line, by the
/// condition's own next line where no standing line has come for an hour, and
/// by the workers' end below. It notes the site first ([`note_site`]), whether
/// or not the rate lets the line be said, so a catch on that thread — the cell
/// index's walk, the change feed's, a worker's — names in its own line the
/// site this line names (`operations.md` §1.1 row 41; §4 rows 26 and 32). The
/// tally's lock is never held across the emit. Installed first, before the
/// command line is read, so no thread of this process's panics outside it. The
/// line is enqueued as every notice is and written by the stream's thread: a
/// worker's panic lands while the daemon serves on; a panic on `main`'s own
/// thread — the open's, a tool's — unwinds to exit 101, so the hook drains the
/// stream before the unwind goes on, as every exit of the binary's does, and
/// its line and the open's before it reach the stream (`operations.md`
/// §0 fact 1). A panic on `main` that a catch contains — the cell index's
/// walk, run at the open where the OS refused its thread — finds the drain
/// only a wait for the lines already queued, and the open goes on. A reader
/// that takes no line holds that drain [`DRAIN_STALL`] and no longer, as it
/// holds every exit's, and the unwind goes on without the lines.
fn install_the_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        note_site(info.location());
        let thread = std::thread::current();
        if let Some(admitted) = skepd::admit_panic(info.location()) {
            let payload = info.payload().downcast_ref::<&'static str>().copied();
            let route = admitted.route().map(|route| route.to_string());
            let line = panic_line(
                thread.name(),
                admitted.site(),
                route.as_deref(),
                payload,
                admitted.repeats(),
            );
            notice::emit(Class::Failure, line);
        }
        // A panic on `main` ends the process at exit 101 with the stream's
        // thread wherever it is, unless a catch contains it (the cell index's
        // walk at the open): drained first, whether or not the rate let this
        // line be said, so the lines queued before it reach the stream — or
        // the stream has taken none for `DRAIN_STALL`, and nothing after
        // this writes stderr.
        if thread.name() == Some("main") {
            let _ = notice::drain(DRAIN_STALL);
        }
    }));
}

/// Writes one line of the binary's own on stderr: a refusal before its exit.
///
/// It is written with the write's result discarded (`operations.md` §0
/// fact 1): a lost reader costs the line and never the exit code, where
/// `eprintln!` would panic and turn an exit 1 or 2 into 101. The write runs
/// on a thread of its own and is waited for [`DRAIN_STALL`] and no longer —
/// a reader that has stopped, its pipe full, would hold a write on this
/// thread for as long as it stands still, and the exit that follows at once
/// must not wait on it; the exit ends the parked write with the process.
/// Where the OS refuses the thread, the line is written on the calling
/// thread, and a reader that has stopped holds that write without bound.
/// Where a line of the open's could still be waiting,
/// [`refuse_once_drained`] drains the stream first and writes the refusal
/// only behind a stream that drained.
fn refuse(line: fmt::Arguments<'_>) {
    let text = format!("{line}\n");
    let written = Arc::new((Mutex::new(false), Condvar::new()));
    let flag = Arc::clone(&written);
    let spawned = std::thread::Builder::new().name("skepd-refusal".into()).spawn(move || {
        let _ = io::stderr().write_all(text.as_bytes());
        let (done, taken) = &*flag;
        *done.lock() = true;
        taken.notify_all();
    });
    match spawned {
        Ok(_) => {
            let (done, taken) = &*written;
            let mut guard = done.lock();
            if !*guard {
                taken.wait_for(&mut guard, DRAIN_STALL);
            }
        }
        Err(_) => {
            let _ = writeln!(io::stderr(), "{line}");
        }
    }
}

/// Writes an exit's refusal behind the operator stream's queued lines.
///
/// The stream is drained first, so the open's lines reach it ahead of the
/// refusal that ends them, and the refusal is written only where the drain
/// landed them. Where the stream has taken no line for [`DRAIN_STALL`], its
/// thread is parked in a write to stderr holding stderr's lock, and a
/// refusal written now would wait behind it for as long as the reader
/// stands still: the line could reach no reader, so it is not written, and
/// the exit code stands without it (`operations.md` §0 fact 1).
fn refuse_once_drained(line: fmt::Arguments<'_>) {
    if notice::drain(DRAIN_STALL).is_ok() {
        refuse(line);
    }
}

/// Writes the serving line on stdout from a thread `main` does not wait for.
///
/// Between the serve and `wait`, `main` waits on no reader past the start
/// drain's bound (`operations.md` §0 fact 1), so a stdout whose reader has
/// stopped costs this line and never the workers' end or its exit 1. The
/// thread, `skepd-serving`, writes `line` with one `write_all` and discards
/// the result: a stdout with no reader fails the write at once, the runtime
/// ignoring `SIGPIPE`. Nothing joins the thread, so on a stopped stdout it
/// stays parked in the write, holding stdout's lock, until the exit ends it
/// with the process. Nothing else on the serve path writes stdout, and
/// `process::exit` only tries to take that lock as it cleans stdout up:
/// that is std's implementation and no documented guarantee, so a
/// toolchain that changes it fails
/// `the_workers_end_exits_1_on_a_stdout_whose_reader_has_stopped`
/// (`tests/it/open.rs`). On a pipe, a line under its atomic write size
/// (`PIPE_BUF`: 512 bytes on macOS, 4096 on Linux) lands whole or not at
/// all; a longer one, a long data directory's, can land in part where the
/// process ends mid-write, as a kill can. Where the OS refuses the thread,
/// the line is written on the calling thread, and a reader that has stopped
/// holds that write without bound.
fn say_serving(line: String) {
    let line: Arc<str> = Arc::from(line);
    let copy = Arc::clone(&line);
    let spawned = std::thread::Builder::new().name("skepd-serving".into()).spawn(move || {
        let _ = io::stdout().write_all(copy.as_bytes());
    });
    if spawned.is_err() {
        let _ = io::stdout().write_all(line.as_bytes());
    }
}

/// Returns the refusal of a command line the binary cannot read, `e` its cause.
///
/// At a terminal the usage text follows the line, for the person who typed
/// it. Anywhere else — a service manager's log, a pipe — the line ends by
/// naming `--help` instead: a unit that restarts on failure writes the
/// refusal at every attempt, and the usage text there is a hundred lines a
/// try. The binary exits 2 behind it. Pure, so the unit suite pins both
/// arms; [`main`] asks stderr whether it is a terminal.
fn usage_refusal(e: &str, at_a_terminal: bool) -> String {
    if at_a_terminal {
        format!("skepd: {e}\n\n{}", usage())
    } else {
        format!("skepd: {e}; skepd --help prints the usage")
    }
}

/// The loose data directory's refusal.
///
/// A data directory that stands and that other users of this machine can
/// read — any group or other bit set — is refused before the open, in these
/// words: the directory as the operator named it, the mode found, in octal,
/// and the one act that fixes it, named once. The posture is
/// refuse-never-repair: nothing is chmod'd and nothing is created inside
/// the directory. A pure value the unit suite pins by `to_string()`;
/// [`loose_data_dir`] is what finds one.
struct LooseDataDir<'a> {
    path: &'a Path,
    mode: u32,
}

impl fmt::Display for LooseDataDir<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the data directory {} is mode {:o}: other users of this machine can read the board; \
             chmod 700 {} and start again",
            self.path.display(),
            self.mode,
            self.path.display()
        )
    }
}

/// Returns the refusal for `path` where other users can read the directory.
///
/// That is a directory that stands with `mode & 0o077 != 0`, on unix. It
/// answers `None` where `path` does not exist (the kernel then creates it
/// owner-only, and no mode is ever refused on a directory the board made)
/// or its metadata cannot be read, where it is no directory (the open's own
/// refusal names that), and on every other platform, which has no mode to
/// read.
fn loose_data_dir(path: &Path) -> Option<LooseDataDir<'_>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Some(LooseDataDir { path, mode });
        }
    }
    None
}

/// The node prefix's variable (REG-1.69), carried by [`from_env`].
///
/// It is carried like every other [`EnvSetting`]: [`NodePrefix`]'s
/// `FromStr` is what lets it, so the two rules that pair holds — a
/// non-UTF-8 value refused rather than read as absent, and one message
/// shape — are stated once and spent here too.
const SKEPD_NODE_PREFIX: EnvSetting =
    EnvSetting { var: "SKEPD_NODE_PREFIX", expected: NODE_PREFIX_FORM };

/// What `--node-prefix` takes (REG-1.66, REG-1.69).
///
/// It is said once for the flag and the variable.
const NODE_PREFIX_FORM: &str =
    "a node prefix of the form 1.N — the board's node address under the root 1, never the root itself";

/// Every variable the daemon reads, by name.
///
/// It is the one list [`refuse_unknown_variables`] reads, built from the
/// settings' own constants so the two cannot part. The unit suite holds the
/// help's `SKEPD_` names to it, so a setting the help documents and this
/// list omits fails there, and one the parse reads and this list omits is
/// refused the first time anyone sets it.
const VARIABLES: [&str; 13] = [
    SKEPD_DATA_DIR,
    SKEPD_PORT.var,
    SKEPD_BIND.var,
    SKEPD_WORKERS.var,
    SKEPD_LOCAL_TRUST.var,
    SKEPD_UPLOADS.var,
    SKEPD_ORIGIN,
    SKEPD_BLOCKED_PREFIXES,
    SKEPD_NODE_PREFIX.var,
    SKEPD_CUT_DAMAGED_TAIL.var,
    SKEPD_CHECKPOINT_EVERY.var,
    SKEPD_RETAIN_CHECKPOINTS.var,
    SKEPD_RECLAIM_JOURNAL.var,
];

/// The `SKEPD_` variables another program of the workspace reads.
///
/// They pass unread: `SKEPD_URL` is the daemon's origin as `skep-mcp` dials
/// it, and one shell may export it for both programs.
const OTHER_PROGRAMS_VARIABLES: [&str; 1] = ["SKEPD_URL"];

/// Refuses every `SKEPD_` variable the daemon does not read.
///
/// A misspelled name would otherwise leave its setting at the default and
/// let the start go on (`operations.md` §2, validated at start). The
/// blocked-prefix list's is the worst: the board would start with no list,
/// every takedown the operator wrote out of force, and the open's line for
/// an absent supply would read as a board that names none by choice. A
/// misspelled flag is refused as an unknown argument, and this is its
/// variable's twin. The daemon's parse and a tool's both call it first,
/// and a tool counts the daemon's own
/// variables as known, so an image's baked settings never stop `skepd
/// inventory`. A test build passes the `SKEPD_TEST_` seams (the worker and
/// main faults, the feed walk's hold and its progress cadence, the index walk's fault, the unit
/// suite's child markers); a shipped build reads none of them, and refuses
/// them too.
///
/// # Errors
///
/// Every unknown name, sorted, beside the names the daemon reads.
fn refuse_unknown_variables() -> Result<(), String> {
    let seam =
        |name: &str| cfg!(any(test, feature = "test-hooks")) && name.starts_with("SKEPD_TEST_");
    let mut unknown: Vec<String> = std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| name.as_encoded_bytes().starts_with(b"SKEPD_"))
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| {
            !VARIABLES.contains(&name.as_str())
                && !OTHER_PROGRAMS_VARIABLES.contains(&name.as_str())
                && !seam(name)
        })
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    unknown.sort();
    let what = if unknown.len() == 1 { "no such variable" } else { "no such variables" };
    Err(format!(
        "{}: the daemon reads {what} — it reads {}",
        unknown.join(", "),
        VARIABLES.join(", ")
    ))
}

/// Returns the help text, every default a constant supplies read from it.
///
/// So the program cannot describe a default it does not use, wherever a
/// constant supplies the default — and the local-trust pair's default arm
/// is read off `AuthOptions::default()`, the setting's one home, as the
/// three checkpoint settings' defaults are read off
/// `StartOptions::default()`, theirs.
fn usage() -> String {
    let local_trust_default =
        if AuthOptions::default().local_trust { "--local-trust" } else { "--no-local-trust" };
    let start = StartOptions::default();
    format!(
        "\
usage: skepd --data-dir <DIR> [--create] [--bind <ADDR>] [--port <PORT>]
             [--workers <N>] [--local-trust | --no-local-trust]
             [--allow-preview-keys] [--uploads | --no-uploads]
             [--origin <ORIGIN>]... [--blocked-prefixes <FILE>]
             [--node-prefix <PREFIX>] [--cut-damaged-tail]
             [--checkpoint-every <COMMITS>] [--retain-checkpoints <N>]
             [--reclaim-journal <POLICY>]
       skepd inventory --data-dir <DIR> [--no-rehash]
       skepd pull --data-dir <DIR> [--hash <HEX>] <FILE>

  --data-dir <DIR>   the board's directory (env: SKEPD_DATA_DIR): the
                     journal and its checkpoints, the blob store under
                     {STORE_DIR}/, and the change feed's files — commits.log,
                     the four index files feed-index.log, feed-offsets.log,
                     feed-masked.log and feed-streams.log, and
                     feed-attest.log; recovered where a board stands there,
                     and refused where none does unless --create is given.
                     Created owner-only — the directory 0700
                     and every file in it 0600, set at creation whatever
                     the umask — and a directory other users of this
                     machine can read is refused at start: chmod 700 it
                     and start again
  --create           begin a new board where none stands: the directory
                     created if absent, the journal begun at genesis. A
                     start without it on a directory holding no journal
                     segment is refused (exit 2) — a mistyped path, a
                     volume not mounted — and a start with it on a
                     directory holding a board is refused too; give it to
                     the first start alone
  --cut-damaged-tail
                     accept, for this one start, the cut of a journal tail
                     the open refuses as damage (env:
                     SKEPD_CUT_DAMAGED_TAIL=true|false): an intact commit
                     marker committing nothing, a frame that does not
                     decode, or more bytes past the last committed marker
                     than one interrupted append leaves — a write the
                     board acknowledged may be among them, so without the
                     flag the open refuses, naming the frame and the two
                     acts (restore the segment from a copy, or start once
                     with this flag). Under it the open keeps every byte of
                     the tail beside the journal (seg-<n>.wal.cut-<byte>),
                     cuts it, hands out no position the tail claimed, and
                     says the cut as a failure. A start that needs no cut
                     says so; never keep the flag in a unit file
  --port <PORT>      TCP port on the address --bind names (env: SKEPD_PORT;
                     default {DEFAULT_PORT}; 0 picks an ephemeral port)
  --bind <ADDR>      the address to listen on (env: SKEPD_BIND; default
                     {DEFAULT_BIND} — the only safe value outside a
                     container whose network is the boundary)
  --workers <N>      request worker threads (env: SKEPD_WORKERS; default \
{DEFAULT_WORKERS};
                     minimum {MIN_WORKERS})
  --checkpoint-every <COMMITS>
                     a checkpoint every this many commits (env:
                     SKEPD_CHECKPOINT_EVERY; default {checkpoint_every}), or
                     sooner where the journal's byte bound crosses first — a
                     quarter of the newest checkpoint's size, never below
                     24 MiB, which no setting moves. 0 is refused. With
                     --retain-checkpoints it sets how far behind the head
                     the oldest kept checkpoint stands — the oldest moment a
                     history read can rebuild where the journal is reclaimed
                     below it
  --retain-checkpoints <N>
                     keep the newest N checkpoints, each a whole copy of the
                     board on the volume (env: SKEPD_RETAIN_CHECKPOINTS;
                     default {retain_checkpoints}); the oldest is where the
                     open falls back to when a newer one refuses. One older
                     stands beside them while the change feed's lines are not
                     yet safe on the disk without it. 0 is refused
  --reclaim-journal <POLICY>
                     what a checkpoint's landing does to the journal below
                     the oldest kept checkpoint (env: SKEPD_RECLAIM_JOURNAL;
                     default {reclaim_journal}): below-oldest-checkpoint
                     reclaims it, once the change feed's lines made from it
                     are safe on the disk, so a history read below the
                     oldest kept checkpoint answers 410 history_reclaimed;
                     never keeps every journal segment since genesis while
                     the usual checkpoints stand, so every past state stays
                     readable at the journal's cost on disk. Read at every
                     start, like the two above: a board run under never and
                     restarted without it reclaims at its next landing.
                     Board {registry_root}, the registry root, keeps its journal
                     from genesis and starts under never alone: a start
                     with --node-prefix {registry_root} under the default or any
                     other word is refused (exit 2)
  --local-trust      honor bare (unsigned) loopback sessions after the
                     board is claimed
  --no-local-trust   refuse every bare session once the board is claimed
                     (env: SKEPD_LOCAL_TRUST=true|false); the default is
                     {local_trust_default} — a hosted image must pass
                     --no-local-trust affirmatively
  --uploads          admit the blob upload family (the default), under a
                     per-account limit of one part in {DEFAULT_LIMIT_SHARE} of
                     the volume's capacity, never below \
{DEFAULT_LIMIT_FLOOR_BYTES} bytes, the
                     capacity read once at start; this build installs no
                     limits record, so no setting moves the limit or sets
                     a venue total; echoed on /health as media.uploads
  --no-uploads       refuse the upload's creation and resume before any
                     body byte (403 upload_refused, detail uploads_closed);
                     the reads, the termination, the door and the pruner
                     serve as before (env: SKEPD_UPLOADS=true|false)
  --allow-preview-keys
                     a DEV setting: admit the ENROLLMENT of PREVIEW keys
                     (the tag-3 row, fndsa512-preview-ed25519). Off — the
                     default — an enrollment record naming one is refused
                     credential_refused preview_key, a genesis included;
                     a served board runs without it. It gates enrollment
                     alone: verification of tag 3 stays compiled in, and
                     the fold admits the row as syntax
  --origin <ORIGIN>  a canonical origin this board answers for, e.g.
                     https://board.example — repeatable; the signed
                     session arm accepts ONLY these once the board is
                     claimed (env: SKEPD_ORIGIN, comma-separated; any
                     --origin replaces the variable's list)
  --blocked-prefixes <FILE>
                     the blocked-prefix list the operator maintains
                     (env: SKEPD_BLOCKED_PREFIXES): one JSON object,
                     {{\"operator\": <account>, \"binding_writer\": <account>,
                      \"entries\": [{{\"prefix\": <address>,
                                   \"record\": <address>}}, ...]}}
                     — the two header fields optional; operator and each
                     record in the registry's global form (the node prefix
                     in place of the local form's leading 1), binding_writer
                     and each prefix in this board's local form. A session
                     under a listed prefix is refused 403 prefix_blocked
                     and a live one ends. The PATH is read at start alone:
                     a board started without one blocks nothing until a
                     restart names a file, so start one that may need a
                     takedown on a file holding {{\"entries\": []}}. The
                     FILE is read at EVERY start, before the data
                     directory is touched (a file that cannot be read, or
                     is not a list, stops the start) and re-read
                     whenever it is REPLACED — write the new list beside it
                     and rename it over, a container mounting its
                     directory and never the file; the next request
                     installs it; no restart, no signal
  --node-prefix <PREFIX>
                     the board's full node prefix in the registry, 1.N
                     (env: SKEPD_NODE_PREFIX) — an address under the root
                     1, never the root itself. Egress and assertion
                     config, per daemon, supplied at every start and
                     never journaled; a fresh prefix is a reconfigure
                     and restart. What it decides here: the blocked-
                     prefix list's off-board test — whether the list's
                     configured operator account is an account of this
                     board — runs against it; and {registry_root}, the registry's own
                     board (the registry root, under the root 1), starts
                     under --reclaim-journal never alone. Without a
                     prefix that test is OFF (every operator reads as
                     this board's own): a hosted board must supply one
  --help             this text
  --version          this binary's version and the commit it was built from

Every line but --version refuses a SKEPD_ variable this binary does not
read, naming it beside the ones it reads, so a misspelled one never leaves
its setting at the default.

The operator's two tools run over a board directory with NO server — no
port, no session — and write no log line of the daemon's:

  skepd inventory --data-dir <DIR> [--no-rehash]
                     over a directory no daemon serves (a stopped board, a
                     backup, one moment's copy): one JSON object on stdout
                     — the holes (every picture cell whose file is absent,
                     of another length, or — re-hashed, one whole read per
                     file, skipped by --no-rehash — of other bytes), each
                     account's base and pending bytes, the bytes whose key
                     names no account, and the venue total they all sum to,
                     the standing and expired uploads, the halt marks and
                     any foreign designation directory. Recording no read.
                     The journal is opened as the daemon opens it: a
                     directory a daemon serves is refused at the kernel's
                     lock; a torn tail is cut as every open cuts it and
                     reported as journal.tail_cut; a copy the open cannot
                     write is refused by name — run it over a writable copy
  skepd pull --data-dir <DIR> [--hash <HEX>] <FILE>
                     restore <FILE> at {STORE_DIR}/{DESIGNATION}/<its hash> by the PUT's
                     own install order — REPLACE where a file stands — with
                     no lease, no record and no journal entry: a restore,
                     never a deposit. Without --hash the board's journal is
                     read and a file no committed cell names is refused;
                     with --hash <HEX> (the inventory's listing) the file is
                     held to that hash and the journal left unopened, the
                     form that runs beside a serving daemon

The wire protocol is specified in skep/docs/wire.md.",
        checkpoint_every = start.checkpoint_every,
        retain_checkpoints = start.retain_checkpoints,
        reclaim_journal = start.reclaim_journal,
        registry_root = REGISTRY_ROOT_PREFIX,
    )
}

/// What the command line asked for.
///
/// It is the daemon, one of the two tools, or the version line.
enum Command {
    Serve(Args),
    Inventory { data_dir: PathBuf, check: tools::HoleCheck },
    Pull { data_dir: PathBuf, hash: Option<String>, file: PathBuf },
    /// `--version`, the first argument.
    ///
    /// It asks for the line [`version_line`] renders, printed by [`main`]
    /// as the usage text is.
    Version,
}

/// Returns the version line (`--version`): `skepd <crate version> (<commit>)`.
///
/// It names the version Cargo compiled in and the commit that was built, or
/// that none holds it ([`BUILT_FROM`]). Both are read at compile time, so the
/// run consults no file and no variable; a release's scripts hold the four
/// shipped binaries to one version and one commit. A pure value the unit suite
/// pins.
fn version_line() -> String {
    format!(
        "skepd {} ({})",
        env!("CARGO_PKG_VERSION"),
        BUILT_FROM
    )
}

/// Which of the operator's two tools a line names.
///
/// It is read off the line's leading verb, and it is what the tool's own
/// flags are admitted by.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tool {
    Inventory,
    Pull,
}

impl Tool {
    /// Returns the tool's verb, as the line spells it.
    ///
    /// The refusals of an unknown argument and of a missing data directory
    /// name the tool by it.
    fn verb(self) -> &'static str {
        match self {
            Tool::Inventory => "inventory",
            Tool::Pull => "pull",
        }
    }
}

struct Args {
    data_dir: PathBuf,
    /// `--bind` / `SKEPD_BIND`: the address the listener binds.
    ///
    /// It is the loopback address by default ([`DEFAULT_BIND`]) and the
    /// container's in the hosted image. It enters no origin set and
    /// `/health` echoes nothing of it: the serving line and the bind's
    /// refusal are its only echoes.
    bind: Ipv4Addr,
    port: u16,
    workers: usize,
    /// The local-trust setting, where a flag or its variable set it.
    ///
    /// The flags are `--local-trust` and `--no-local-trust`, the variable
    /// `SKEPD_LOCAL_TRUST`. `None` where none did: the setting is then
    /// `AuthOptions`' own default, read there and restated nowhere here.
    local_trust: Option<bool>,
    /// Where `local_trust` came from: the default, the flag or the variable.
    ///
    /// The open's `auth:` line names it beside the flag's value
    /// (`operations.md` §1.1 m14).
    local_trust_source: Source,
    /// `--uploads` / `--no-uploads`: the upload family's switch.
    ///
    /// It is open by default (wire.md §Media).
    uploads: bool,
    /// Where `uploads` came from, which line 8 names (§1.1 row 8).
    uploads_source: Source,
    /// `--allow-preview-keys` (AUTH-1.44): whether the flag was given.
    ///
    /// A flag and no environment variable: it is a dev setting a served
    /// board never sets, so nothing can turn it on in silence from the
    /// image's environment. Not given, the setting is `AuthOptions`' own
    /// default.
    allow_preview_keys: bool,
    origins: Vec<Origin>,
    /// Where `origins` came from: the default, the flag or the variable.
    ///
    /// The open's `auth:` line names it beside the configured set
    /// (`operations.md` §1.1 m14).
    origins_source: Source,
    blocked_prefixes: Option<PathBuf>,
    node_prefix: Option<NodePrefix>,
    /// Where `node_prefix` came from, which line 19 names (§1.1 row 19).
    node_prefix_source: Source,
    /// `--cut-damaged-tail` / `SKEPD_CUT_DAMAGED_TAIL`: the damaged tail's
    /// cut, accepted for this one start.
    cut_damaged_tail: bool,
    /// `--checkpoint-every` / `SKEPD_CHECKPOINT_EVERY`: the cadence's count.
    ///
    /// A checkpoint every this many commits; the default is
    /// `StartOptions`' own, read there and restated nowhere here. Zero is
    /// refused after the flag loop, beside the worker floor.
    checkpoint_every: NonZeroU64,
    /// `--retain-checkpoints` / `SKEPD_RETAIN_CHECKPOINTS`: the kept count.
    ///
    /// The newest this many checkpoints stand; zero is refused as the
    /// cadence's is.
    retain_checkpoints: NonZeroUsize,
    /// `--reclaim-journal` / `SKEPD_RECLAIM_JOURNAL`: the journal's reclamation.
    ///
    /// Below the oldest kept checkpoint, or never; the word parsed by
    /// `JournalReclamation`'s own `FromStr`, so the flag, the variable and
    /// the help spell it once.
    reclaim_journal: JournalReclamation,
    /// `--create`: begin a board where none stands.
    ///
    /// A flag and no variable: it is given to one start, the first, and a
    /// variable in a unit's environment would stand at every start, which
    /// the refusal of `--create` on a standing board would then meet.
    create: bool,
}

/// One setting as the parse resolves it, with the arm that set it.
///
/// It is seeded from its variable, then overwritten by its flag — so the
/// source is known where the value is decided, and not lost at the
/// `unwrap_or` that resolves the default. The three settings the open's
/// report names with their source ride this, and so does the origin list,
/// whose first flag replaces the variable's list as every flag beats its
/// variable ([`Sourced::push_by_flag`]); the rest keep their bare `Option`.
struct Sourced<T> {
    value: Option<T>,
    source: Source,
}

impl<T: std::str::FromStr> Sourced<T> {
    /// Returns the setting as its variable seeds it, before the flag loop.
    ///
    /// Its source is `Env` where the variable is set, `Default` where it is
    /// not.
    ///
    /// # Errors
    ///
    /// [`from_env`]'s: a variable set to bytes that are not text, or to a
    /// value that does not parse.
    fn from_env(setting: EnvSetting) -> Result<Sourced<T>, String> {
        let value = from_env(setting)?;
        let source = if value.is_some() { Source::Env } else { Source::Default };
        Ok(Sourced { value, source })
    }
}

impl<T> Sourced<T> {
    /// Sets the value by its flag, the source the flag's.
    ///
    /// The last flag given wins, as it does for every pair.
    fn set_by_flag(&mut self, value: T) {
        self.value = Some(value);
        self.source = Source::Flag;
    }
}

impl<T> Sourced<Vec<T>> {
    /// Adds one element of a list setting by its flag, the source the flag's.
    ///
    /// A list's flags beat its variable as every flag does, and repeat to
    /// name several values: the first flag given starts the list afresh,
    /// whatever the variable seeded, and each later one adds to it.
    fn push_by_flag(&mut self, item: T) {
        if self.source != Source::Flag {
            self.value = None;
            self.source = Source::Flag;
        }
        self.value.get_or_insert_with(Vec::new).push(item);
    }
}

/// Reads one setting from the environment, or `None` when it is unset.
///
/// Each setting is seeded from its variable before the flag loop, so a flag
/// always wins over a variable and the precedence is stated once.
///
/// # Errors
///
/// A variable that is set but is not UTF-8 text, or whose value does not
/// parse; the message names the variable and, for the second, what it must
/// be.
fn from_env<T: std::str::FromStr>(setting: EnvSetting) -> Result<Option<T>, String> {
    use std::env::VarError;
    match std::env::var(setting.var) {
        Err(VarError::NotPresent) => Ok(None),
        // Set, and not readable as text. Refused rather than treated as
        // absent: silently falling back to the default is the one failure
        // [`EnvSetting`] exists to prevent, and it does not become
        // acceptable because the bad value is bytes rather than the wrong
        // word.
        Err(VarError::NotUnicode(_)) => {
            Err(format!("{}: the value is not UTF-8 text", setting.var))
        }
        Ok(v) => v.parse().map(Some).map_err(|_| {
            format!("{}: '{v}' is not {}", setting.var, setting.expected)
        }),
    }
}

/// Parses the command line, or `None` when the caller asked for the usage.
///
/// A leading verb names a tool, read before any flag, and a leading
/// `--version` asks for the version line, what follows it unread as what
/// follows `--help` is; anything else is the daemon's own line. Parsing
/// decides what was asked for; ending the process is [`main`]'s.
///
/// # Errors
///
/// The refusal of the line's own parse — [`parse_tool`]'s for a tool's
/// line, [`parse_args`]'s for the daemon's — as its message.
fn parse_command(argv: impl Iterator<Item = String>) -> Result<Option<Command>, String> {
    let mut it = argv.peekable();
    match it.peek().map(String::as_str) {
        Some("inventory") => {
            it.next();
            parse_tool(it, Tool::Inventory)
        }
        Some("pull") => {
            it.next();
            parse_tool(it, Tool::Pull)
        }
        // Read here, where the verbs are, and not inside `parse_args`: that
        // parse answers a run or the usage and nothing third, and it reads
        // the daemon's variables before its flags — where a version check
        // must answer under any environment, with nothing consulted.
        Some("--version") => Ok(Some(Command::Version)),
        _ => Ok(parse_args(it)?.map(Command::Serve)),
    }
}

/// Parses the line of `tool`, its verb already read.
///
/// It takes `--data-dir <DIR>` (or the variable), `--no-rehash` for the
/// inventory, `--hash <HEX>` and the one positional `<FILE>` for the pull;
/// `--help` the usage text.
///
/// # Errors
///
/// First, a `SKEPD_` variable the daemon does not read
/// ([`refuse_unknown_variables`]); then, as the arguments are read: a flag
/// with no value; an unknown argument — a flag of the other tool's among
/// them — refused naming this tool; then a missing data directory, refused
/// naming this tool, and, for the pull, a missing file.
fn parse_tool(mut it: impl Iterator<Item = String>, tool: Tool) -> Result<Option<Command>, String> {
    refuse_unknown_variables()?;
    let verb = tool.verb();
    let mut data_dir = std::env::var_os(SKEPD_DATA_DIR).map(PathBuf::from);
    let mut check = tools::HoleCheck::Rehash;
    let mut hash: Option<String> = None;
    let mut file: Option<PathBuf> = None;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--data-dir" => {
                let v = it.next().ok_or("--data-dir needs a value")?;
                data_dir = Some(PathBuf::from(v));
            }
            "--no-rehash" if tool == Tool::Inventory => check = tools::HoleCheck::LengthOnly,
            "--hash" if tool == Tool::Pull => {
                let v = it.next().ok_or("--hash needs a value")?;
                hash = Some(v);
            }
            "--help" | "-h" => return Ok(None),
            other if tool == Tool::Pull && !other.starts_with("--") && file.is_none() => {
                file = Some(PathBuf::from(other));
            }
            other => return Err(format!("{verb}: unknown argument '{other}'")),
        }
    }
    let data_dir =
        data_dir.ok_or_else(|| format!("{verb}: --data-dir (or {SKEPD_DATA_DIR}) is required"))?;
    Ok(Some(match tool {
        Tool::Pull => {
            let file = file.ok_or("pull: the file to restore is required")?;
            Command::Pull { data_dir, hash, file }
        }
        Tool::Inventory => Command::Inventory { data_dir, check },
    }))
}

/// Parses the daemon's own command line, or `None` for the usage text.
///
/// # Errors
///
/// In order, each as its message: a `SKEPD_` variable the daemon does not
/// read ([`refuse_unknown_variables`]); then a variable that is not text or
/// does not parse — a reclamation word that is neither of the two among
/// them; then, as the arguments are read, a flag with no value, a flag
/// value that does not parse, `--version` past the first argument, or an
/// unknown argument; then a worker count under [`MIN_WORKERS`], a checkpoint
/// cadence of zero commits and a retained count of zero, each named with
/// what the setting admits; then the registry root's prefix under any
/// reclamation but `never` ([`JournalReclamation::refuse_a_reclaiming_root`],
/// REG-3.15), in the refusal's own words; then a missing data directory.
fn parse_args(argv: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    refuse_unknown_variables()?;
    let mut data_dir = std::env::var_os(SKEPD_DATA_DIR).map(PathBuf::from);
    let mut bind: Option<Ipv4Addr> = from_env(SKEPD_BIND)?;
    let mut port: Option<u16> = from_env(SKEPD_PORT)?;
    let mut workers: Option<usize> = from_env(SKEPD_WORKERS)?;
    // The three settings the open's report names with their source: which
    // arm set each is recorded here, where the parse knows it.
    let mut local_trust: Sourced<bool> = Sourced::from_env(SKEPD_LOCAL_TRUST)?;
    let mut uploads: Sourced<bool> = Sourced::from_env(SKEPD_UPLOADS)?;
    // The one list setting, which [`from_env`] cannot carry — so the two
    // rules that helper holds are restated here and nowhere else: a
    // variable set to bytes that are not text is refused rather than read
    // as absent, and each element goes through [`Origin`]'s own `FromStr`.
    // The flags replace the variable's list, as every flag beats its
    // variable; repeated, they add to one another
    // ([`Sourced::push_by_flag`]).
    let mut origins: Sourced<Vec<Origin>> = match std::env::var(SKEPD_ORIGIN) {
        Err(std::env::VarError::NotPresent) => Sourced { value: None, source: Source::Default },
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{}: the value is not UTF-8 text", SKEPD_ORIGIN))
        }
        Ok(v) => {
            let list = v
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse::<Origin>().map_err(|e| format!("{}: '{s}' is {e}", SKEPD_ORIGIN))
                })
                .collect::<Result<_, _>>()?;
            Sourced { value: Some(list), source: Source::Env }
        }
    };
    let mut blocked_prefixes = std::env::var_os(SKEPD_BLOCKED_PREFIXES).map(PathBuf::from);
    let mut node_prefix: Sourced<NodePrefix> = Sourced::from_env(SKEPD_NODE_PREFIX)?;
    // Whether the flag was given, which no variable seeds (AUTH-1.44: "the
    // daemon refuses enrollment of a tag-3 key unless this setting allows
    // it"); the default is `AuthOptions`'.
    let mut allow_preview_keys = false;
    // The damaged tail's acceptance, seeded from its variable; the flag
    // sets it as every flag beats its variable.
    let mut cut_damaged_tail: Option<bool> = from_env(SKEPD_CUT_DAMAGED_TAIL)?;
    // The three checkpoint settings, seeded from their variables; each flag
    // sets its own as every flag beats its variable. The two counts are
    // read as plain counts here and held to `1` or more after the loop,
    // beside the worker floor, so a zero from the flag and a zero from the
    // variable meet one refusal; the reclamation's word is read by the
    // setting's own `FromStr`, which names both words it admits.
    let mut checkpoint_every: Option<u64> = from_env(SKEPD_CHECKPOINT_EVERY)?;
    let mut retain_checkpoints: Option<usize> = from_env(SKEPD_RETAIN_CHECKPOINTS)?;
    let mut reclaim_journal: Option<JournalReclamation> = from_env(SKEPD_RECLAIM_JOURNAL)?;
    // Whether the start was told to begin a board, which no variable seeds.
    let mut create = false;
    let mut it = argv;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--data-dir" => {
                let v = it.next().ok_or("--data-dir needs a value")?;
                data_dir = Some(PathBuf::from(v));
            }
            "--port" => {
                let v = it.next().ok_or("--port needs a value")?;
                port = Some(v.parse().map_err(|_| format!("--port: '{v}' is not a port"))?);
            }
            "--bind" => {
                let v = it.next().ok_or("--bind needs a value")?;
                bind =
                    Some(v.parse().map_err(|_| format!("--bind: '{v}' is not an IPv4 address"))?);
            }
            "--workers" => {
                let v = it.next().ok_or("--workers needs a value")?;
                workers =
                    Some(v.parse().map_err(|_| format!("--workers: '{v}' is not a count"))?);
            }
            "--local-trust" => local_trust.set_by_flag(true),
            "--no-local-trust" => local_trust.set_by_flag(false),
            "--uploads" => uploads.set_by_flag(true),
            "--no-uploads" => uploads.set_by_flag(false),
            "--allow-preview-keys" => allow_preview_keys = true,
            "--cut-damaged-tail" => cut_damaged_tail = Some(true),
            "--checkpoint-every" => {
                let v = it.next().ok_or("--checkpoint-every needs a value")?;
                checkpoint_every = Some(
                    v.parse().map_err(|_| format!("--checkpoint-every: '{v}' is not a count"))?,
                );
            }
            "--retain-checkpoints" => {
                let v = it.next().ok_or("--retain-checkpoints needs a value")?;
                retain_checkpoints = Some(
                    v.parse().map_err(|_| format!("--retain-checkpoints: '{v}' is not a count"))?,
                );
            }
            "--reclaim-journal" => {
                let v = it.next().ok_or("--reclaim-journal needs a value")?;
                reclaim_journal = Some(v.parse::<JournalReclamation>().map_err(|()| {
                    format!("--reclaim-journal: '{v}' is not {}", JournalReclamation::ADMITTED)
                })?);
            }
            "--create" => create = true,
            "--origin" => {
                let v = it.next().ok_or("--origin needs a value")?;
                origins.push_by_flag(
                    v.parse::<Origin>().map_err(|e| format!("--origin: '{v}' is {e}"))?,
                );
            }
            "--blocked-prefixes" => {
                let v = it.next().ok_or("--blocked-prefixes needs a value")?;
                blocked_prefixes = Some(PathBuf::from(v));
            }
            "--node-prefix" => {
                let v = it.next().ok_or("--node-prefix needs a value")?;
                node_prefix.set_by_flag(
                    v.parse::<NodePrefix>()
                        .map_err(|_| format!("--node-prefix: '{v}' is not {NODE_PREFIX_FORM}"))?,
                );
            }
            "--help" | "-h" => return Ok(None),
            // Known, and read as the first argument alone (`parse_command`):
            // this parse answers a run or the usage, so among the daemon's
            // flags it names the form rather than calling the flag unknown.
            "--version" => {
                return Err("--version is read as the first argument: skepd --version".into())
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    // Refused, never repaired (`operations.md` §2.3 F1, and its decision
    // op-D7). `serve` states `workers >= MIN_WORKERS` as the obligation its
    // count carries — one more than the permit pools' slots together — and
    // deliberately does not re-check it, so this parse is where the relation
    // is held, for the flag and the variable alike: below it a caller holding
    // every permit leaves no worker for `/health`, `/session` or a write, and
    // the daemon answers nothing with every structure healthy. Zero is
    // refused by the same arm — one refusal, one relation. The wire surface
    // refuses an out-of-range page size rather than clamping it; a count
    // silently raised to the minimum here would be the third answer to that
    // one question, and the one that teaches a caller its count was fine. The
    // minimum is rendered from the constant and never written as a figure:
    // it is derived from the pools and moves by itself.
    let workers = workers.unwrap_or(DEFAULT_WORKERS);
    if workers < MIN_WORKERS {
        return Err(format!(
            "--workers: {workers} is below the minimum {MIN_WORKERS} — one more than the permit \
             pools' slots together; below it a caller holding every permit leaves no worker for \
             /health, /session or a write"
        ));
    }
    // The two checkpoint counts, refused at zero by the same arm, for the
    // flag and the variable alike: a cadence of zero commits is no cadence
    // — the kernel refuses it at the open as a configuration it does not
    // offer — and a board keeping no checkpoint has no base to recover
    // from. Never repaired to one: a count silently raised would teach a
    // caller its zero was fine. The defaults are `StartOptions`' own, so
    // the refusal names the figure the help names.
    let defaults = StartOptions::default();
    let checkpoint_every = checkpoint_every.unwrap_or(defaults.checkpoint_every.get());
    let Some(checkpoint_every) = NonZeroU64::new(checkpoint_every) else {
        return Err(format!(
            "--checkpoint-every: 0 is refused — a checkpoint after every zero commits is no \
             cadence; give a count of 1 or more, or leave it unset for the default {}",
            defaults.checkpoint_every
        ));
    };
    let retain_checkpoints = retain_checkpoints.unwrap_or(defaults.retain_checkpoints.get());
    let Some(retain_checkpoints) = NonZeroUsize::new(retain_checkpoints) else {
        return Err(format!(
            "--retain-checkpoints: 0 is refused — a board keeping no checkpoint has no base to \
             recover from; give a count of 1 or more, or leave it unset for the default {}",
            defaults.retain_checkpoints
        ));
    };
    // The registry root's retention (REG-3.15): a start at `1.1` under any
    // word but `never` — the reclaiming default among them — is refused
    // here, for the flags and the variables alike, as a usage refusal
    // before the board is judged, the port bound or the board opened. The
    // rule is the library's, stated once, and the open makes the same
    // check for every other door.
    let reclaim_journal = reclaim_journal.unwrap_or(defaults.reclaim_journal);
    reclaim_journal
        .refuse_a_reclaiming_root(node_prefix.value.as_ref())
        .map_err(|e| e.to_string())?;
    Ok(Some(Args {
        data_dir: data_dir
            .ok_or_else(|| format!("--data-dir (or {SKEPD_DATA_DIR}) is required"))?,
        // Loopback unless the flag or the variable names another address: a
        // notebook, a developer's machine and a self-run board never set it.
        bind: bind.unwrap_or(DEFAULT_BIND),
        port: port.unwrap_or(DEFAULT_PORT),
        workers,
        // Unset is `AuthOptions`' default (AUTH-1.45, Phase A on: a hosted
        // image sets the flag affirmatively false), which `main` leaves as
        // the library builds it.
        local_trust: local_trust.value,
        local_trust_source: local_trust.source,
        // Open by default, the default per-account limit in force from
        // start; the off switch is affirmative.
        uploads: uploads.value.unwrap_or(true),
        uploads_source: uploads.source,
        allow_preview_keys,
        origins: origins.value.unwrap_or_default(),
        origins_source: origins.source,
        blocked_prefixes,
        node_prefix: node_prefix.value,
        node_prefix_source: node_prefix.source,
        cut_damaged_tail: cut_damaged_tail.unwrap_or(false),
        checkpoint_every,
        retain_checkpoints,
        // The reclaiming arm unless the flag or the variable said `never`.
        reclaim_journal,
        create,
    }))
}

/// Judges the data directory against `--create`, before anything is touched.
///
/// The binary begins a board only under the word, and refuses the word on a
/// board that stands (`operations.md` §3.1 step 2): a start on a directory
/// holding no journal segment — a mistyped path, a volume not mounted over
/// its mount point, an empty directory — is a usage refusal without
/// `--create`, since the open would otherwise make and serve an empty board
/// there, and `--create` on a directory holding a board is one too. Judged
/// by the kernel's own test of a segment's name ([`tools::board_stands`]),
/// read-only, so nothing is created under either refusal. A directory that
/// does not stand holds no board.
///
/// # Errors
///
/// `Ok(Err(message))` is the usage refusal, exit 2; `Err` the directory's
/// read failing other than for its absence — a permission, a device —
/// which is no answer about the board, exit 1.
fn judge_the_board(data_dir: &Path, create: bool) -> io::Result<Result<(), String>> {
    let stands = match tools::board_stands(data_dir) {
        Ok(stands) => stands,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    Ok(match (stands, create) {
        (true, true) => Err(format!(
            "--create: a board stands at {} already; start it without --create",
            data_dir.display()
        )),
        (false, false) => Err(format!(
            "no board at {}: no journal segment stands there; pass --create to begin one there, \
             or name the board's directory",
            data_dir.display()
        )),
        _ => Ok(()),
    })
}

fn main() {
    install_the_panic_hook();
    let args = match parse_command(std::env::args().skip(1)) {
        Ok(Some(Command::Serve(a))) => a,
        // The tools: one object or one line on stdout, one line on stderr
        // where refused, no server bound. A tool's answer is its whole work,
        // so it is written with `println!`: an answer that cannot be written
        // fails the tool loudly rather than exiting 0 as if it had been
        // delivered.
        Ok(Some(Command::Inventory { data_dir, check })) => match tools::inventory(&data_dir, check) {
            Ok(v) => {
                println!("{}", serde_json::to_string_pretty(&v).expect("a JSON value renders"));
                exit(0);
            }
            Err(e) => {
                refuse(format_args!("skepd inventory: {e}"));
                exit(1);
            }
        },
        Ok(Some(Command::Pull { data_dir, hash, file })) => match tools::pull(&data_dir, &file, hash.as_deref()) {
            Ok(pulled) => {
                println!("pulled {} ({} bytes) into {}", pulled.hex, pulled.size, pulled.path.display());
                exit(0);
            }
            Err(e) => {
                refuse(format_args!("skepd pull: {e}"));
                exit(1);
            }
        },
        // The version line, printed as the usage text is: an answer that
        // cannot be written fails loudly rather than exiting 0 undelivered.
        Ok(Some(Command::Version)) => {
            println!("{}", version_line());
            exit(0);
        }
        Ok(None) => {
            println!("{}", usage());
            exit(0);
        }
        Err(e) => {
            refuse(format_args!("{}", usage_refusal(&e, io::stderr().is_terminal())));
            exit(2);
        }
    };
    // The board, before the bind: whether a journal stands where the start
    // points is decidable by one listing, so a start on a directory holding
    // no board is refused here without `--create` — a usage refusal, exit
    // 2, nothing created, no port held — and `--create` on a standing board
    // the same way; a directory the process cannot read is the read's own
    // failure, exit 1, and no answer about the board.
    match judge_the_board(&args.data_dir, args.create) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            refuse(format_args!("{}", usage_refusal(&e, io::stderr().is_terminal())));
            exit(2);
        }
        Err(e) => {
            refuse(format_args!("skepd: {e}"));
            exit(1);
        }
    }
    // The bind, first: a port another process holds is decidable before any
    // byte of the journal is read, so it is refused here — at once, exit 1,
    // with no `kernel.lock` taken and nothing created under the data
    // directory — and not after the open's whole cost. The port is held
    // through the open; a connect meanwhile waits in the backlog for the
    // first worker. No line of the stream's has been said yet, so nothing
    // waits to be drained before this refusal. The address is `--bind`'s,
    // loopback by default; the refusal names the pair it asked for.
    let listener = match bind((args.bind, args.port)) {
        Ok(l) => l,
        Err(e) => {
            refuse(format_args!("skepd: bind {}:{}: {e}", args.bind, args.port));
            exit(1);
        }
    };
    // The bound pair, read back off the listener and not off the command
    // line: the serving line below names what was bound — the port under
    // `--port 0`, and the address — never what was asked for.
    let (bound_addr, bound_port) = (listener.addr(), listener.port());
    // The worker fault's arm (test seam, `test-hooks` builds alone): the
    // variable names the arm, before any worker exists.
    #[cfg(feature = "test-hooks")]
    if let Some(arm) = std::env::var_os(SKEPD_TEST_WORKER_FAULT) {
        Daemon::panic_the_next_worker(arm.to_str().expect("the worker fault's arm is text"));
    }
    // The feed walk's hold (test seam, `test-hooks` builds alone): armed
    // before the open, where the walk starts.
    #[cfg(feature = "test-hooks")]
    if std::env::var_os(SKEPD_TEST_FEED_WALK_HOLD).is_some() {
        Daemon::hold_the_feed_walk();
    }
    // The feed walk's progress cadence (test seam, `test-hooks` builds alone):
    // the walk held from before the open until the daemon that owns it stands.
    #[cfg(feature = "test-hooks")]
    let feed_walk_progress = std::env::var(SKEPD_TEST_FEED_WALK_PROGRESS)
        .ok()
        .map(|count| count.parse::<u64>().expect("the progress cadence is a count of boundaries"));
    #[cfg(feature = "test-hooks")]
    if feed_walk_progress.is_some() {
        Daemon::hold_the_feed_walk();
    }
    // The index walk's fault (test seam, `test-hooks` builds alone): armed
    // before the open, where the walk starts.
    #[cfg(feature = "test-hooks")]
    if std::env::var_os(SKEPD_TEST_WALK_FAULT).is_some() {
        Daemon::fail_the_index_walk();
    }
    // The loose directory, refused (unix): a data directory that stands and
    // that other users of this machine can read is refused here — before
    // the open, so no `kernel.lock` is taken and nothing is created inside
    // it — naming the directory, the mode found and the one act that fixes
    // it, repairing nothing. A directory that does not exist is the
    // kernel's to create, owner-only, and is never refused. This is the
    // served start's door alone: the library's open and the two tools open
    // the directory the caller names as they find it. No line of the
    // stream's has been said yet, so nothing waits to be drained.
    if let Some(loose) = loose_data_dir(&args.data_dir) {
        refuse(format_args!("skepd: {loose}"));
        exit(1);
    }
    // Genesis-or-recover; every refusal is reported and stops the binary —
    // an operator condition (corrupt journal, bad checkpoint), or an engine
    // `Io` a retry may clear, which stops it all the same.
    // `--origin` names the configured set — the flag's own vocabulary and
    // the field's meet here, at the two lines that carry them across. Built
    // from the defaults and then set, which is what `AuthOptions` being
    // `#[non_exhaustive]` asks: a knob this binary grows no flag for arrives
    // at its own default rather than at whatever a literal here omitted.
    // Local trust and the preview keys keep the value the library built
    // them with where no flag or variable set them, so each default has one
    // home: `AuthOptions`'.
    let mut opts = AuthOptions::default();
    if let Some(local_trust) = args.local_trust {
        opts.local_trust = local_trust;
        opts.local_trust_source = args.local_trust_source;
    }
    // The dev setting (AUTH-1.44): enrollment of tag-3 keys, refused unless
    // the flag says otherwise; a served board is launched without it.
    if args.allow_preview_keys {
        opts.allow_preview_keys = true;
    }
    opts.configured = args.origins;
    opts.configured_source = args.origins_source;
    // Supplied at every start, as `--origin` is (AUTH-4.70): the open reads
    // the file first, before it touches the data directory, and one that is
    // not a list stops the start with the directory as it was.
    opts.blocked_supply_path = args.blocked_prefixes;
    // The node prefix (REG-1.69): egress and assertion config, supplied at
    // every start and never journaled — a fresh one is this binary
    // relaunched (REG-1.70). `serve` names it, or its absence, at start,
    // with the source the parse recorded.
    opts.node_prefix = args.node_prefix;
    opts.node_prefix_source = args.node_prefix_source;
    // The media resource's setting (wire.md §Media): the upload switch,
    // open unless `--no-uploads` or its variable closed it, and where it
    // came from, which the open names beside it.
    let mut media = MediaOptions::default();
    media.uploads = args.uploads;
    media.uploads_source = args.uploads_source;
    // The start's own words (`operations.md` §3.1): the damaged tail's cut
    // accepted for this start alone, whether the start was told to begin a
    // board — judged above, so the open's beginning is the one the operator
    // asked for — and the three checkpoint settings, each the flag's or the
    // variable's where one was given and the default otherwise, which the
    // open says on one line and the kernel reads once.
    let mut start = StartOptions::default();
    start.cut_damaged_tail = args.cut_damaged_tail;
    start.create = args.create;
    start.checkpoint_every = args.checkpoint_every;
    start.retain_checkpoints = args.retain_checkpoints;
    start.reclaim_journal = args.reclaim_journal;
    let daemon = match Daemon::open_started(&args.data_dir, opts, media, start) {
        Ok(d) => d,
        Err(e) => {
            refuse_once_drained(format_args!("skepd: {e}"));
            exit(1);
        }
    };
    let seq = daemon.log_position();
    #[cfg(feature = "test-hooks")]
    if let Some(boundaries) = feed_walk_progress {
        daemon.set_feed_walk_progress_cadence(boundaries, u64::MAX);
        Daemon::release_the_feed_walk();
    }
    // The main fault (test seam, `test-hooks` builds alone): a panic on
    // `main` with the open's lines queued, which the hook drains.
    #[cfg(feature = "test-hooks")]
    if std::env::var_os(SKEPD_TEST_MAIN_FAULT).is_some() {
        panic!("the test seam's fault on main");
    }
    // The serve over the bound listener: the auth port bound to the port
    // the bind answered, the warnings, then the workers. What can fail here
    // is the OS refusing a worker thread — the bind's own refusal was said
    // above — so the line says that: the act, the cause, what the start left
    // and the act that clears it.
    let running = match serve_bound(daemon, listener, args.workers) {
        Ok(s) => s,
        Err(e) => {
            refuse_once_drained(format_args!(
                "skepd: the OS refused a worker thread at start: {e}; the workers that started \
                 are stopped, the port and the data directory released, and nothing serves; \
                 retry under a higher thread limit"
            ));
            exit(1);
        }
    };
    // The serving line, on stdout — a line that names the port under
    // `--port 0`, as the `auth:` line's loopback origins do on an unclaimed
    // board, and the one echo of the bound address, outside the stream's
    // grammar — handed to its writer once the open's report has reached the
    // stream, so an operator reads the board's standing before the line
    // that says it serves, or once the stream has taken no line for
    // `DRAIN_STALL`: a stderr whose reader has stopped costs the report and
    // never the wait below, nor the exit it leads to. The line is built
    // whole here and written by a thread `main` does not wait for
    // (`say_serving`), so between this drain and `wait` nothing waits on a
    // reader save where the OS refuses that thread: a stdout whose reader
    // has stopped costs the line and never the workers' end, and one whose
    // reader is gone fails the write at once and costs the line and never
    // the daemon, which serves on.
    let _ = notice::drain(DRAIN_STALL);
    say_serving(format!(
        "skepd: serving http://{bound_addr}:{bound_port}/ data-dir {} log-position {} workers {}\n",
        args.data_dir.display(),
        seq.0,
        args.workers
    ));
    running.wait();
    // The counts not yet said (`skepd::take_unsaid_panics`): every panic the
    // hook counted since the last tick — the deaths that ended the workers
    // among them — said as one line before the exit's. `wait` has dropped the
    // server, whose stop joined every other thread, so no tick races the take.
    let unsaid = skepd::take_unsaid_panics();
    if !unsaid.is_empty() {
        notice::emit(Class::Failure, unsaid);
    }
    // The workers' end: `wait` returns only when every worker thread has
    // ended — a failure in serve mode, said as one and exited 1 on, never
    // the fall-off's 0 a supervisor reads as a clean end. The queue is
    // drained so the line, and the hook's before it, reach the stream; a
    // stream that has taken no line for `DRAIN_STALL` costs them, and never
    // the exit.
    notice::emit(Class::Failure, WORKERS_ENDED);
    let _ = notice::drain(DRAIN_STALL);
    exit(1);
}

#[cfg(test)]
mod tests;
