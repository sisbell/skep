//! The backend: the one module of the adapter that calls the shell.
//!
//! It opens the shell over the one board in the signed mode with the refusing
//! arm (`ArmConfig::Refuse`: no person is present, so every secret and consent
//! moment is refused `person_required`, and a merge made through it is the
//! agent's — a gap it settles recorded `resolved_by` `agent`, a take-back of
//! its landing or withdrawal typed against that write's own position, never
//! the agent's last ack), checks the board and the key as
//! `skep-dev serve` does, opens one signed content-scoped session for the
//! configured principal before any tool is served, and from then on supplies
//! that session's reference to every call that runs under it, and the board's
//! to each call whose row requires it, so no tool's arguments name either. The
//! references are the shell's opaque names (the pin of `client.md` §4b.1):
//! never a token, never a credential. Every session it opens goes through one
//! door, `open_session`, the one reader of the row's answer, whose refusal
//! carries no answer's text, since the answer to `POST /session` carries the
//! token.
//!
//! **The session's life.** The calls run under one session, its state held in
//! the child `watch` (`SessionState`, in a `SessionWatch` that wakes a waiting
//! call when it moves): the session every call names, or the one that died and
//! what its end left. A death signal the shell meets — at one of this adapter's
//! calls, or at the board's feed thread first — ends the session by the shell's
//! one sequence (`Sessions::end`), and on the restart arm the shell re-opens a
//! signed session silently under a fresh reference (AUTH-5.31), named in the
//! death's reason. That reason is emitted once, as `session-died`, and
//! [`Backend::drain`] alone settles the session's state by it. A burst whose
//! own dial met the death — or the shell's read after the board refused it
//! `arrangement_moved` — is no call to reissue: the shell holds it,
//! `session_died`, answers `held`, and sends its line itself under the session
//! that stands next (client.md §3c.4). A call the shell
//! answers `session_died` or `session_ended` waits for the drain to settle it
//! (within `SETTLE_WAIT`), reading no reason itself and opening no second
//! session early, which would leave the shell's re-open adopted by nothing. It
//! is then reissued once under what stands — the session in the dead one's
//! place, one it opens itself where the last lapsed, or the reference that died
//! where the adapter stopped (a frame the death met executed nothing: the
//! board refuses a dead token before it runs the frame; a call of several
//! writes, a merge row, may have made the writes before the one the death
//! met, and its reissue answers as the board then stands — what each row's
//! reissue does is `Backend::session_call`'s; and a publication's panel dies
//! with the session it was held under, the shell's watcher dropping it at
//! the death, so a reissued `publication.count` or `publication.confirm`
//! answers `no_panel` and sends nothing — a confirm whose request may have
//! landed before the death met its landed test is never sent twice — and so
//! does a merge's composition, a reissued `merge.land` answering
//! `no_merge`) — save that a death after which no session stands is the
//! answer to the call that met it.
//! A death the shell does not re-open — the key retired (AUTH-5.28,
//! AUTH-5.77), the account seeded, the prefix blocked, the board's mode moved,
//! or a restart whose re-open was refused for any cause but `busy` or a board
//! that did not answer — stops the adapter: one plain line naming the arm goes
//! to the process's stop, and the loop serves no line queued behind it; the
//! person stops an agent by retiring its key, and the adapter's end is what the
//! agent's client sees. A board that does not answer, or does not accept the
//! sign-in twice in a row (`busy`, transient by skep-client's own face,
//! AUTH-5.25), is served through: no session stands, and each call that runs
//! under one opens one afresh, answering its refusal until the board takes it,
//! a refusal of it judged as a refused re-open is.
//!
//! The bus is subscribed in `Backend::open` before the session opens, so no
//! death of it is emitted unheard, and drained on a thread of its own for the
//! shell's life: an undrained subscriber's channel grows without bound
//! (`EventBus::emit` clones every event to every subscriber). The events this
//! adapter acts on are `session-died`; `daemon`, whose outage's end — the
//! board answering in whatever state it returned to — is said with how long
//! it lasted and that state; `mode`, a move of the board's pair; `index`,
//! whose states that ask an act of whoever runs the adapter, and each face's
//! build's end, are said in the log; and `another-window`, another shell's
//! hold on the board's held store at each edge (client.md §3c.3; skep #827),
//! whose state `session_info` reports beside `writes`, the startup open's
//! answer seeding it; every other is read and dropped.
//!
//! Each line of the session's life names the session by its reference — the
//! one opened, the one that died, the one that replaced it — so the log joins
//! the shell's own lines (its stop's, naming a session it could not close)
//! and the refusal an agent was answered (`session_died`, `session_ended`,
//! each naming its session).

mod watch;

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use skep_client::address::is_address_text;
use skep_client::search::SearchDir;
use skep_client::sheet::render_inert;
use skep_client::store::KeyFacts;
use skep_client::{DialError, Origin};
use skep_shell::{ArmConfig, CopiesOwed, Event, EventName, Fetched, Name, Refusal, SessionMode, Shell, ShellOptions, Talk};

use self::watch::{classify, lapse_cause, refused_afresh, Death, SessionState, SessionWatch};

/// The longest a call waits for the drain to settle a session the shell ended.
///
/// The drain settles the session's state by the death's `session-died`. The
/// shell's end derives its reason from the board and, on the restart arm,
/// re-opens over several exchanges, each under skep-client's dial bounds
/// (`CONNECT_TIMEOUT`, `IO_TIMEOUT`): milliseconds at a loopback board, seconds
/// at a far one. A call that opened its own session first would leave the
/// shell's re-open in the shell's table, adopted by nothing, so the call waits
/// for the drain and does not guess at it. The wait runs out only where an end
/// outlasts it or never reports — one that panicked — and the call then opens a
/// session itself.
const SETTLE_WAIT: Duration = Duration::from_secs(60);

/// The process's stop: it hands on the plain line the adapter stops with.
///
/// The backend stops the adapter at most once in its life, since the
/// session's state never moves off a stop, and with no lock held: from the
/// drain's thread, where a death's reason asks the stop (`classify`), or from
/// the thread making a call, where the fresh session that call needed was
/// refused (`Backend::open_afresh`). That thread may be the very loop
/// that takes the line, so the stop must never wait, and an unbounded
/// channel's sender alone builds one (`OnStop::new`): its send returns at
/// once, where a send into a bounded channel full of stdin's lines would hold
/// the one thread that empties it.
#[derive(Clone)]
pub struct OnStop(Arc<dyn Fn(String) + Send + Sync>);

impl OnStop {
    /// Returns the stop that sends its line on `sender`, as `wrap` makes it.
    ///
    /// `sender` is an unbounded channel's (`mpsc::channel`; a bounded one's
    /// `SyncSender` is refused by its type), so the send never waits; a line
    /// sent once the receiver has gone is dropped, no one being left to say
    /// it.
    pub fn new<T: Send + 'static>(sender: Sender<T>, wrap: fn(String) -> T) -> OnStop {
        OnStop(Arc::new(move |line| {
            let _ = sender.send(wrap(line));
        }))
    }

    /// Hands `line` on, naming the session `died` whose end it is.
    ///
    /// The receiver's holder says it and stops with it. The session's
    /// reference rides the line's end, so the line joins the shell's own lines
    /// and the agent's refusals that name the session.
    fn stop(&self, died: &str, line: String) {
        (self.0)(format!("{line} (session {died})"));
    }
}

impl fmt::Debug for OnStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OnStop").finish_non_exhaustive()
    }
}

/// Returns whether `refusal` is the shell's own, named `named`.
fn is_shell(refusal: &Refusal, named: Name) -> bool {
    matches!(refusal, Refusal::Shell { name, .. } if *name == named)
}

/// Returns the line a refused startup check stops the adapter with.
///
/// It names what did not hold, then the shell's refusal in the library's own
/// words (`Refusal`'s `Display`), said once. Where the board did not answer,
/// it says the act too: a start makes one attempt at the board and does not
/// wait for it, though an adapter that serves serves through an outage, so the
/// adapter is started again once the board answers.
fn stopped_before_serving(what: &str, refusal: &Refusal) -> String {
    let act = match refusal {
        Refusal::Unreachable(_) => " — a start does not wait for a board that is not answering, though one met while serving is served through: start the adapter again once the board answers",
        _ => "",
    };
    format!("stopped before serving: {what}: {refusal}{act}")
}

/// Returns whether a held line waits on the agent's `resolve`.
///
/// `line` is one of the `held` row's lines (skep-shell's `HeldRow`). It waits
/// where it is a moved document's, or a refused burst's, which carries its
/// `refusal` (client.md §3c.4, §3c.5): the shell never resends either, nor
/// any burst behind them on their documents. A line held `head_unreadable`
/// or `session_died` carries a refusal too, saying why it waits, and awaits
/// no act: the shell sends it once the board's head record reads, or once a
/// session of the principal's that may write stands — at a board restart,
/// the one the shell re-opens.
fn awaits_resolve(line: &Value) -> bool {
    let cause = line["cause"].as_str().unwrap_or_default();
    cause == "moved" || (!line["refusal"].is_null() && !matches!(cause, "head_unreadable" | "session_died"))
}

/// Returns the line that says the held bursts an earlier run left, if any.
///
/// `lines` is the `held` row's answer at the session's open (skep-shell's
/// `HeldRow[]`): the principal's held file, read whole there (client.md
/// §3c.7). The line counts the bursts, those `sent` — perhaps landed, their
/// answer lost (§3c.2) — and those waiting on the agent's `resolve`
/// ([`awaits_resolve`]). `None` where no burst stands.
fn carried_line(lines: &Value) -> Option<String> {
    let lines = lines.as_array().filter(|lines| !lines.is_empty())?;
    let sent = lines.iter().filter(|line| line["sent"] == true).count();
    let waiting = lines.iter().filter(|line| awaits_resolve(line)).count();
    let bursts = bursts(lines.len());
    Some(format!(
        "held: an earlier run left {bursts} held at this board ({sent} sent and so perhaps landed, {waiting} waiting on the agent's `resolve`, refused or moved): the shell resends held bursts in order as the board takes writes, save a waiting one and every burst behind it on its document"
    ))
}

/// Returns `n` bursts as the log spells them.
fn bursts(n: usize) -> String {
    if n == 1 {
        "1 burst".to_string()
    } else {
        format!("{n} bursts")
    }
}

/// Returns what the clean stop says of the bursts it leaves held, if any.
///
/// `lines` is the `held` row's answer as the session stands at the stop: the
/// principal's queue. `owed` is what the held file still owes it, read beside
/// it (`Shell::copies_owed`): its `lines` are those no file holds, kept in
/// memory alone, which go with the process (client.md §3c.3), each answered
/// `unwritable` when it was held; every other line is read whole and counted
/// at the next start (`carried_line`). The line counts the bursts, and those
/// `sent` and so perhaps landed (client.md §3c.2). `None` where none stands.
fn left_held(lines: &Value, owed: CopiesOwed) -> Option<String> {
    let lines = lines.as_array().filter(|lines| !lines.is_empty())?;
    let sent = lines.iter().filter(|line| line["sent"] == true).count();
    let alone = owed.lines.min(lines.len());
    let filed = lines.len() - alone;
    let counted = (filed > 0).then(|| format!("the next start counts the {filed} its held file holds"));
    let gone = (alone > 0).then(|| {
        let (was, goes) = if alone == 1 { ("was", "goes") } else { ("were", "go") };
        format!("the {alone} the shell answered `unwritable` {was} kept in memory alone and {goes} with this process")
    });
    let fate: Vec<String> = counted.into_iter().chain(gone).collect();
    Some(format!("; it leaves {} held at this board ({sent} sent and so perhaps landed): {}", bursts(lines.len()), fate.join(", and ")))
}

/// Returns what the clean stop says of the settled bursts the file still
/// lists, where there are any.
///
/// `owed` is what the held file still owes (`Shell::copies_owed`; client.md
/// §3c.3): each burst it counts was settled at this run, the board having
/// taken it or the agent having dropped it, and the device refused the copy
/// that says so, a stop taking the copy with it (skep #860). The `held` row
/// lists none of them, and the next start lists each as held again. One the
/// board took is read for its landing and kept where it landed where the file
/// marks it sent; any other goes out again and comes back moved. One dropped
/// comes back as it stood before the drop. The empty string where none is.
fn settled_left(owed: CopiesOwed) -> String {
    let settled = |n: usize, how: &str, then: &str| {
        let stand = if n == 1 { "stands" } else { "stand" };
        (n > 0).then(|| format!("; {} {how} {stand} in the held file unsettled, the device having refused the copy: the next start lists each as held again, {then}", bursts(n)))
    };
    let kept = settled(owed.kept, "the board took", "reads one the file marks sent for its landing and keeps it where it landed, and sends any other again, which comes back moved");
    let dropped = settled(owed.dropped, "dropped here", "as it stood before the drop");
    kept.into_iter().chain(dropped).collect()
}

/// Returns what an ended session's stop says of the bursts no file holds.
///
/// `n` is the count the shell holds (`Shell::copies_owed`), since no session
/// stands to list them. The empty string where none stands.
fn kept_alone(n: usize) -> String {
    match n {
        0 => String::new(),
        1 => ", save 1 the shell kept in memory alone, which goes with this process".to_string(),
        n => format!(", save {n} the shell kept in memory alone, which go with this process"),
    }
}

/// Returns the line that says a held file the shell halted (client.md §3c.3).
///
/// `path` is the file, left as found, read off the shell natively
/// (`Shell::halted_file`), since no path crosses the bridge; `why` is the
/// `store_halted` refusal's, why the shell reads it no further. Every burst at
/// the board is refused so, at this run and every later one, until the file
/// is set aside, which loses its lines. The act follows the why: a file a
/// newer skep wrote, or one whose header this skep does not read, is read by
/// the skep that wrote it; a damaged one — what a crash before its header's
/// sync leaves, or a copy a full disk cut short with another written after
/// it — is read whole by none, and set aside, the next start beginning a
/// fresh one.
fn halted_line(path: &Path, why: &str) -> String {
    let run_the_writer = "run the skep that wrote it, or, with the adapter stopped, set the file aside";
    let (why, act) = match why {
        "newer" => ("written by a newer skep", run_the_writer),
        "unknown_member" => ("its header is not one this skep reads", run_the_writer),
        "damaged" => (
            "damaged: a line of it is not one this skep reads whole — what a crash before its header's sync leaves, or a copy a full disk cut short with another written after it",
            "no skep reads it whole: with the adapter stopped, set the file aside, and the next start begins a fresh one",
        ),
        other => (other, run_the_writer),
    };
    format!(
        "held: the held file {} is halted ({why}): every burst the agent makes at this board — insert, delete, copy, reinstate, rearrange — is refused `store_halted`, at this run and every later one, and the file is left as found: {act} — its whole lines are bursts not known to have landed",
        path.display()
    )
}

/// Returns the line an `index` event's state asks of the log, with its arm.
///
/// The state is skep-shell's `IndexState`, five of whose arms ask an act of
/// whoever runs the adapter (search.md §5.1, §5.6, §7.4): `busy`, another
/// process holding the index's directory, as a dev provider over the same
/// `--dir` does — a second adapter waits for the first at the start, the
/// store's lock its own — `newer_skep`, the file a newer skep's,
/// faced and searched not; `older_board`, a board that does not know the
/// index's read; `past_the_ceiling`, units left out past the index's ceiling;
/// and `refused_for_size`, documents left out for their size. `index_dir` is
/// the directory the line names. `None` for every other arm.
fn index_line(state: &Value, index_dir: &str) -> Option<(&'static str, String)> {
    match state["arm"].as_str()? {
        "busy" => Some((
            "busy",
            format!(
                "the search index at {index_dir} answers busy: another process holds this directory — a dev provider over this --dir, whose shell locks the index and not the store — so search and places answer no hit for this process's life, and where the other holds the board's held store too, every write this process makes at the board is refused `another_window`, nothing sent and nothing held: stop the other and start this one again (a busy the next commit clears was the board's history, busy at the index's resume)"
            ),
        )),
        "newer_skep" => {
            let which = match (state["v"]["version"].as_u64(), state["v"]["tokenizer"].as_str()) {
                (Some(v), _) => format!("index version {v}"),
                (None, Some(revision)) => format!("tokenizer revision {revision}"),
                (None, None) => "a version this skep does not read".to_string(),
            };
            Some((
                "newer_skep",
                format!(
                    "the search index at {index_dir} was written by a newer skep ({which}): it is left as found and searched not, so search and places answer no hit — run the adapter that wrote it, or, with this one stopped, move {index_dir} aside to have it rebuilt from the board"
                ),
            ))
        }
        "older_board" => Some((
            "older_board",
            format!(
                "the search index at {index_dir} stands still: the board does not know the read the index makes and may run an older skep than this adapter, so nothing published or written since is found — run the board on this adapter's skep; the index then goes on by itself"
            ),
        )),
        "refused_for_size" => Some((
            "refused_for_size",
            format!(
                "the search index at {index_dir} leaves out {} documents the board would not answer for their size, and search and places answer without them: the index's refresh, in a shell's window, asks for them again",
                state["count"]
            ),
        )),
        "past_the_ceiling" => Some((
            "past_the_ceiling",
            format!(
                "the search index at {index_dir} is past its ceiling of {} bytes of text: {} units offered past it are left out, and search and places answer without them",
                state["limit"], state["seen"]
            ),
        )),
        _ => None,
    }
}

/// Returns the line a face's build of the index says at its end.
///
/// A build is its face's `building` or `widening`, `took` from the first
/// heard to the first arm past both, `busy`, `none` and `older_board` aside:
/// `complete`, as of the position the index reached, or another the state
/// names — a floor, a ceiling, units unplaced, documents refused for their
/// size, a newer skep's file — in which the build ended all the same. `face` is the session the face is, `None` for the published
/// face.
fn built_line(index_dir: &str, face: Option<&str>, state: &Value, took: Duration) -> String {
    let whose = face.map_or_else(|| "the published documents".to_string(), |session| format!("session {session}'s reading"));
    let secs = took.as_secs_f64();
    match state["arm"].as_str() {
        Some("complete") => format!("the search index at {index_dir} is complete for {whose} as of position {}, built in {secs:.1} s", state["as_of"]),
        arm => format!("the search index at {index_dir} is built for {whose} in {secs:.1} s, its state `{}`", arm.unwrap_or("unnamed")),
    }
}

/// What the drain has said of the search index.
///
/// A state that asks an act of whoever runs the adapter (`index_line`) is said
/// once for the process's life, save `busy`, said again only after the face it
/// was said for has answered otherwise, which is said too — a busy the board's
/// history caused at the index's resume ends at a later poll, and one another
/// process's lock causes never does. A face's build is timed from its first
/// `building` or `widening` to the first arm past both, `busy`, `none` and
/// `older_board` aside, and its end said once (`built_line`).
#[derive(Debug, Default)]
struct IndexSaid {
    /// The arms said, of those `index_line` reads.
    said: Vec<&'static str>,
    /// The face `busy` was said for, while it stands.
    ///
    /// It is `None` within for the published face, a session's reference for
    /// that session's.
    busy: Option<Option<String>>,
    /// Each building face, by the session it is, and when its build began.
    building: HashMap<Option<String>, Instant>,
}

impl IndexSaid {
    /// Returns the lines an `index` event of `face` asks, in the order said.
    fn hear(&mut self, face: Option<&str>, state: &Value, index_dir: &str) -> Vec<String> {
        let face = face.map(str::to_string);
        let arm = state["arm"].as_str().unwrap_or_default();
        let mut lines = Vec::new();
        if arm != "busy" && self.busy.as_ref() == Some(&face) {
            self.busy = None;
            self.said.retain(|said| *said != "busy");
            lines.push(format!("the search index at {index_dir} answers again: its busy was the board's history at the index's resume, now past"));
        }
        match arm {
            "building" | "widening" => {
                self.building.entry(face.clone()).or_insert_with(Instant::now);
            }
            // A build an older board holds up has not ended.
            "busy" | "none" | "older_board" | "" => {}
            _ => {
                if let Some(began) = self.building.remove(&face) {
                    lines.push(built_line(index_dir, face.as_deref(), state, began.elapsed()));
                }
            }
        }
        if let Some((said, line)) = index_line(state, index_dir) {
            if !self.said.contains(&said) {
                self.said.push(said);
                if said == "busy" {
                    self.busy = Some(face);
                }
                lines.push(line);
            }
        }
        lines
    }
}

/// A session the shell opened, as its `session` row answers it.
///
/// The answer is skep-shell's `SessionOpened`: the fresh reference, the
/// principal, its account where the board named one, whether the session
/// itself may write, and whether another shell held the board's held store
/// as it opened.
#[derive(Debug)]
struct SessionOpened {
    /// The session's opaque reference, in the token's place.
    reference: String,
    /// The principal's account, where the board named one.
    account: Option<String>,
    /// Whether the session itself may write.
    ///
    /// It is the session's own right; the board's own state can refuse a
    /// write beside it — another shell's hold on its held store among them
    /// (`another_window`).
    writes: bool,
    /// Whether another shell held the board's held store as the session
    /// opened (`client.md` §3c.3; skep #827).
    ///
    /// While one does, every write at the board is refused `another_window`,
    /// nothing held and nothing sent: the answer's `another_window: true`, a
    /// member present only then.
    another_window: bool,
}

/// Opens a session at the board `board` names: the shell's `session` row.
///
/// It is the one way this adapter opens a session — at startup, and afresh
/// where a death left none — and the one reader of the row's answer, so every
/// refusal of an open it reads comes back `unquoted`.
///
/// # Errors
///
/// The shell's refusal of the open, with no answer's text in it.
///
/// # Panics
///
/// Where the answer is no `SessionOpened` — a `session` string and a
/// `writes` boolean — which skep-shell's row always answers.
fn open_session(shell: &Shell, board: &str) -> Result<SessionOpened, Refusal> {
    let opened = shell.call("session", &json!({"board": board})).map_err(unquoted)?;
    let promised = "the shell's `session` row answers `SessionOpened`";
    Ok(SessionOpened {
        reference: opened["session"].as_str().expect(promised).to_string(),
        account: opened["account"].as_str().map(str::to_string),
        writes: opened["writes"].as_bool().expect(promised),
        another_window: opened["another_window"] == true,
    })
}

/// Returns a refusal of a session's open with no answer's text in it.
///
/// The open reads the answer to `POST /session` (AUTH-6.2), whose body
/// carries the session's token — a bearer credential this adapter would hand
/// the agent in a tool result, and whoever reads its log in a line of it,
/// were a refusal to quote that answer. The client tells an answer it cannot
/// parse by its length, a `200` an intermediary re-framed or cut short among
/// them, and quotes others of the wire's answers in part. This adapter does
/// not rest on which: a dial fault stands only where its variant names the
/// fault and no answer's bytes, and any other — a malformed answer, or a
/// variant this crate does not know — is replaced by one sentence,
/// `UNQUOTED`. The refusal's kind and name stand, and the open is judged by
/// them (`refused_open`), never by its text.
fn unquoted(refusal: Refusal) -> Refusal {
    match refusal {
        Refusal::Unreachable(dial) => Refusal::Unreachable(match dial {
            DialError::NotHeld(_)
            | DialError::Resolve(_)
            | DialError::Connect(_)
            | DialError::Timeout(_)
            | DialError::Io(_)
            | DialError::Truncated { .. }
            | DialError::TooLarge { .. }
            | DialError::Tls(_)
            | DialError::NotQuantumSafe(_)
            | DialError::Request(_) => dial,
            _ => DialError::Response(UNQUOTED.to_string()),
        }),
        other => other,
    }
}

/// The text that stands in for a dial fault that may quote an answer.
///
/// A refusal of a session's open carries it where `unquoted` replaces one.
const UNQUOTED: &str = "the session's open met an answer this client could not read; its text is not shown, since the answer to `POST /session` carries the session's token";

/// The backend: the shell, and what the adapter holds beside it for the calls.
///
/// It holds the shell, the one board's reference, the one session's state, the
/// process's stop, and the facts `session_info` reports; its `Debug` shows all
/// but the `talk` sink, a bare closure.
pub struct Backend {
    shell: Shell,
    /// The board's opaque reference, fixed at the open.
    board: String,
    origin: Origin,
    principal: u64,
    /// The principal's account, as the startup session's open answered it.
    account: Option<String>,
    /// Whether the session itself may write.
    ///
    /// It is as the startup session's open answered it: the session's own
    /// right, which the board's own state can refuse a write beside.
    writes: bool,
    /// Whether another shell over the store holds the board's held store.
    ///
    /// While one does, every write at the board is refused `another_window`
    /// (`client.md` §3c.3; skep #827). It is seeded by the startup session's
    /// open and moved by the drain at each `another-window` event after it,
    /// the shell's one telling of each edge, so `session_info` answers the
    /// state as the shell last told it.
    another_window: Arc<AtomicBool>,
    /// The store's key the adapter signs with, as the start selected it.
    key: KeyFacts,
    /// The session the calls run under, watched.
    ///
    /// The drain settles it by a death's reason, and the call that opens a
    /// session itself moves it to that session, or settles it by a refusal of
    /// the open (`open_afresh`).
    session: Arc<SessionWatch>,
    /// The process's stop, taking every line that stops the serving adapter.
    on_stop: OnStop,
    talk: Talk,
}

impl fmt::Debug for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Backend")
            .field("shell", &self.shell)
            .field("board", &self.board)
            .field("origin", &self.origin)
            .field("principal", &self.principal)
            .field("account", &self.account)
            .field("writes", &self.writes)
            .field("another_window", &self.another_window)
            .field("key", &self.key)
            .field("session", &self.session)
            .field("on_stop", &self.on_stop)
            .finish_non_exhaustive()
    }
}

impl Backend {
    /// Opens the shell over the one board, checks it, and opens the session.
    ///
    /// The shell runs over `origin` in the signed mode with the refusing arm;
    /// the board's `/health` is read and said, with the position the adapter
    /// attaches at, the store's key for `principal` checked and said, and one
    /// signed session opened — before any tool is served — and said by its
    /// reference, with the principal's held bursts that open read: those an
    /// earlier run left standing, or the shell's halt of their file.
    /// The bus is subscribed before that session opens and drained from the
    /// open's end (`Backend::drain`), so no death of it goes unheard, and the
    /// search index under `store_dir` — where skep-client's `SearchDir` puts
    /// it, the shell's feed opening it there — is named in the states it
    /// says. Each line goes to `talk`, and `on_stop` is the process's stop,
    /// kept for the backend's life.
    ///
    /// # Errors
    ///
    /// The line naming the first check that refused, the shell's refusal
    /// after it in the library's own words, in this order:
    ///
    /// 1. the board's `/health` unanswered or refused;
    /// 2. no key to sign with: `no_key` or `store_unreadable`;
    /// 3. the signed session not opened: its armed names (`no_key` or
    ///    `store_unreadable` where the store's key, selected anew, fails it,
    ///    `origin_state`, `not_registered`, `retired`, `not_enrolled`,
    ///    `busy`), the unreachable board, the block, or the board's own
    ///    verdict.
    ///
    /// The shell is dropped before the error is returned, so its stop has
    /// run.
    ///
    /// # Panics
    ///
    /// Where skep-shell breaks a promise the open reads: one reference for the
    /// one board its options name (`Shell::open`), the store's key at every
    /// board under the signed mode (`Shell::check_signed_key`), the `session`
    /// row's `SessionOpened` (`open_session`), and the halted held file
    /// wherever `held` answers `store_halted` (`Shell::halted_file`).
    pub fn open(origin: Origin, store_dir: PathBuf, principal: u64, talk: Talk, on_stop: OnStop) -> Result<Backend, String> {
        let mut options = ShellOptions::new(vec![origin.clone()], store_dir.clone(), SessionMode::Signed { principal }, Arc::clone(&talk));
        options.arm = ArmConfig::Refuse;
        // The person seam's name is read off the options the shell is opened
        // with, so the startup line says what the shell holds and never a
        // literal.
        let person_seam = match &options.arm {
            ArmConfig::Refuse => "refuse",
            ArmConfig::Auto => "auto",
            _ => "script",
        };
        let shell = Shell::open(options);
        // Subscribed before the session opens, so the drain hears every
        // death of it: the bus keeps nothing for a later subscriber.
        let events = shell.subscribe();
        let board = shell.board_references().into_iter().next().expect("`Shell::open` issues one reference per board, and these options name one");
        let health = shell.call("health", &json!({"board": board})).map_err(|r| stopped_before_serving("the board's health was not read", &r))?;
        let halted = if health["health"]["writes"]["halted"].as_bool() == Some(true) {
            "; writes HALTED until the board restarts: a burst is held for the shell's resend, and any other write refused `poisoned`"
        } else {
            ""
        };
        talk(&format!(
            "board {origin} (reference {board}) at position {}: mode {} (claimant {}, local_trust {}){halted}",
            health["health"]["log_position"],
            health["mode"].as_str().unwrap_or("?"),
            health["health"]["auth"]["claimant"].as_str().unwrap_or("null"),
            health["health"]["auth"]["local_trust"]
        ));
        let keys = shell.check_signed_key().map_err(|r| stopped_before_serving("no key to sign with", &r))?;
        let key = keys.into_iter().next().expect("the signed mode's check answers the store's key at every board, and the shell holds one");
        let SessionOpened { reference, account, writes, another_window } = open_session(&shell, &board).map_err(|r| stopped_before_serving("the signed session did not open", &r))?;
        talk(&format!(
            "signed as principal {principal} (account {}) with the key {} ({}) from {} under session {reference}: enrolled in that account's set or the nearest set above it; the person who enrolled it stops this adapter by retiring it",
            account.as_deref().unwrap_or("none"),
            key.fingerprint,
            key.label.as_deref().map(render_inert).unwrap_or_default(),
            store_dir.display()
        ));
        talk(&format!("person seam: {person_seam} — no secret or consent moment is answered here: no key or claim ceremony runs through this adapter"));
        // The principal's held file was read whole at the session's open
        // (client.md §3c.7): what an earlier run left standing there, or a
        // file the shell halted, is said once here, since every burst after
        // depends on it.
        match shell.call("held", &json!({"session": reference})) {
            Ok(lines) => {
                if let Some(line) = carried_line(&lines) {
                    talk(&line);
                }
            }
            // The refusal carries the halt's `why` alone; the file is the
            // native side's, read off the shell (client.md §3c.3).
            Err(Refusal::Shell { name, detail }) if name == Name::STORE_HALTED => {
                let file = shell.halted_file(&board, principal).ok().flatten().expect("`Shell::halted_file` answers the file wherever `held` answers `store_halted`");
                talk(&halted_line(&file, detail["why"].as_str().unwrap_or("halted")));
            }
            Err(_) => {}
        }
        let session = Arc::new(SessionWatch::new(reference));
        let another_window = Arc::new(AtomicBool::new(another_window));
        let backend = Backend { shell, board, origin, principal, account, writes, another_window, key, session, on_stop, talk };
        backend.drain(events, SearchDir::new(store_dir).root());
        Ok(backend)
    }

    fn say(&self, line: &str) {
        (self.talk)(line);
    }

    /// Reads the bus on a thread of its own for the shell's life.
    ///
    /// `events` is the subscription `open` took before the session opened. A
    /// `session-died` of the session the calls run under carries that death's
    /// reason — the drain its one reader, which a call that met the death waits
    /// on — and the drain settles the session's state by it
    /// (`SessionWatch::settle`): to the fresh session on the restart arm's
    /// re-open, to a lapse where the adapter serves on — each said, naming the
    /// session that died and, at a re-open, the one in its place — and to the
    /// stop on every other arm, its plain line handed to the stop. A `daemon`
    /// event of a state in which the board answers — `running`, `halted` or
    /// `head_unreadable` (skep #865) — after its `unreachable` closes the
    /// outage, saying how long the board did not answer and the state it
    /// returned to, the outage's start being the shell's own line; a `mode`
    /// event says the board's pair moved. An
    /// `index` event is said as `IndexSaid` hears it, naming `index_dir`: a
    /// state that asks an act of whoever runs the adapter — busy, a newer
    /// skep's file, past the ceiling (`index_line`) — and a face's build's end.
    /// An `another-window` event moves the state `session_info` reports
    /// (`Backend::another_window`) and says nothing, the shell's own `held:`
    /// line saying each edge. Every other event is read and dropped.
    ///
    /// # Panics
    ///
    /// Where the OS refuses the thread, `skep-mcp-drain`, as `thread::spawn`
    /// panics.
    fn drain(&self, events: Receiver<Event>, index_dir: &Path) {
        let (watch, talk, on_stop) = (Arc::clone(&self.session), Arc::clone(&self.talk), self.on_stop.clone());
        let another_window = Arc::clone(&self.another_window);
        let index_dir = index_dir.display().to_string();
        let drain = move || {
            let (mut index, mut outage) = (IndexSaid::default(), None::<Instant>);
            for event in events {
                match event.name {
                    EventName::SessionDied => {
                        let Some(died) = event.data["session"].as_str() else { continue };
                        let reason = &event.data["reason"];
                        let death = classify(reason);
                        let said = match &death {
                            Death::Reopened(fresh) => {
                                Some(format!("the board restarted: the session was re-opened under a fresh reference, {fresh} in {died}'s place, and every call is served under it"))
                            }
                            Death::ServeOn => Some(format!(
                                "the session {died} ended and was not re-opened ({}): every call answers its refusal until one opens a session afresh, which each call tries, and the held bursts, which the shell resends under a session alone, wait for it",
                                lapse_cause(reason)
                            )),
                            Death::Stop(_) => None,
                        };
                        if watch.settle(died, death, &|line| on_stop.stop(died, line)) {
                            if let Some(line) = said {
                                talk(&line);
                            }
                        }
                    }
                    EventName::Daemon => match event.data["state"].as_str() {
                        Some("unreachable") => {
                            outage.get_or_insert_with(Instant::now);
                        }
                        Some(state @ ("running" | "halted" | "head_unreadable")) => {
                            if let Some(began) = outage.take() {
                                talk(&format!("the board answers again, {:.1} s after it stopped answering: its state is `{state}`", began.elapsed().as_secs_f64()));
                            }
                        }
                        _ => {}
                    },
                    EventName::Mode => talk(&format!(
                        "the board's mode moved to {} (claimant {}, local_trust {})",
                        event.data["mode"].as_str().unwrap_or("unnamed"),
                        event.data["claimant"].as_str().unwrap_or("null"),
                        event.data["local_trust"]
                    )),
                    EventName::Index => {
                        for line in index.hear(event.data["session"].as_str(), &event.data["state"], &index_dir) {
                            talk(&line);
                        }
                    }
                    // The shell's own `held:` line says each edge in this log.
                    EventName::AnotherWindow => another_window.store(event.data["another_window"] == true, Ordering::SeqCst),
                    _ => {}
                }
            }
        };
        thread::Builder::new().name("skep-mcp-drain".into()).spawn(drain).expect("the OS starts the adapter's drain thread");
    }

    /// Opens a session afresh where the session `died` left none.
    ///
    /// The calls run under it once it opens, and the log says so, naming the
    /// session that died and the one opened. A refusal of it is judged as a
    /// refused re-open is (`refused_afresh`, by way of `refused_open`), where
    /// the state still names `died`: a board that does not answer, or does not
    /// accept the sign-in, leaves the session's state lapsed, and any other
    /// refusal stops the adapter, its line naming this open handed to the stop
    /// from the calling thread (`OnStop`). Where the drain settled the
    /// session's state while the session opened, the session is closed, so
    /// none stands that no call names — said first, with what stands instead,
    /// since the shell's stop names any it could not close.
    ///
    /// # Errors
    ///
    /// The shell's refusal of the open, with no answer's text in it
    /// (`open_session`).
    ///
    /// # Panics
    ///
    /// As `open_session` does: where the `session` row's answer is no
    /// `SessionOpened`.
    fn open_afresh(&self, died: &str) -> Result<(), Refusal> {
        let fresh = match open_session(&self.shell, &self.board) {
            Ok(opened) => opened.reference,
            Err(refusal) => {
                self.session.settle(died, refused_afresh(refusal.name()), &|line| self.on_stop.stop(died, line));
                return Err(refusal);
            }
        };
        if self.session.move_off(died, SessionState::Open(fresh.clone())) {
            self.say(&format!("the session {died} had ended with no re-open: session {fresh} was opened afresh, and the call is served under it"));
        } else {
            let after = match self.session.current() {
                SessionState::Open(standing) => format!("{standing} stands"),
                SessionState::Lapsed(_) | SessionState::Stopped(_) => "no session stands".to_string(),
            };
            self.say(&format!("session {fresh}, opened afresh for a call, is closed at the board: the drain settled {died} first, and {after}"));
            let _ = self.shell.call("close", &json!({"session": fresh}));
        }
        Ok(())
    }

    /// Runs `attempt` under the session, and the session's life around it.
    ///
    /// The session is the one the calls run under. Where the last session
    /// lapsed, one is opened first (`open_afresh`); where the adapter has
    /// stopped, the attempt runs under the reference that died, and the shell
    /// answers it. An attempt the shell answers `session_died` or
    /// `session_ended` met an end the shell ran, which the drain settles: the
    /// call waits for that (`SessionWatch::settled_within`), opens a session
    /// itself where it never comes — said, since a re-open that end makes
    /// later is adopted by nothing — and is reissued once under what stands
    /// then — a session opened afresh where the death lapsed the last, the
    /// reference that died where it stopped the adapter. One answer stands
    /// instead: a `session_died` after which no session stands, which carries
    /// the death's reason; a `session_ended` carries none, so the call that met
    /// it takes what stands. Every other answer is the attempt's own, and a
    /// second death is answered as it stands.
    ///
    /// `attempt` runs once, and once more on a reissue, one run after the
    /// other: an `FnMut`, so a caller sets its arguments in place for each run
    /// and never copies them.
    ///
    /// # Errors
    ///
    /// The attempt's refusal, or the shell's refusal of a session the
    /// adapter opened itself.
    fn under_session<T>(&self, mut attempt: impl FnMut(&str) -> Result<T, Refusal>) -> Result<T, Refusal> {
        let mut reissued = false;
        loop {
            let state = self.session.current();
            let reference = match state {
                SessionState::Open(reference) => reference,
                SessionState::Lapsed(died) => {
                    self.open_afresh(&died)?;
                    continue;
                }
                SessionState::Stopped(died) => return attempt(&died),
            };
            let outcome = attempt(&reference);
            let Err(refusal) = &outcome else { return outcome };
            let met_death = is_shell(refusal, Name::SESSION_DIED);
            let met_end = is_shell(refusal, Name::SESSION_ENDED);
            if reissued || !(met_death || met_end) {
                return outcome;
            }
            // The shell ran the session's end, and the drain settles the
            // session's state by its `session-died`: wait for that, opening a
            // session where it never comes.
            if !self.session.settled_within(&reference, SETTLE_WAIT) {
                self.say(&format!(
                    "the session {reference} ended, and the drain heard no `session-died` of it within {} s: this call opens a session itself, and a re-open that end makes later is adopted by nothing — the shell's stop closes it",
                    SETTLE_WAIT.as_secs()
                ));
                self.open_afresh(&reference)?;
            }
            // A death the call met itself, after which no session stands, is
            // the call's answer: its refusal carries the reason. A session
            // found already ended (`session_ended`) carries none, and the call
            // takes what stands.
            if met_death && !matches!(self.session.current(), SessionState::Open(_)) {
                return outcome;
            }
            reissued = true;
        }
    }

    /// Returns the shell's `boards()`: the one board it holds.
    ///
    /// The answer is `[{board, name, origin}]`; the row takes no member.
    ///
    /// # Errors
    ///
    /// The shell's refusal of the call, where it gives one.
    pub fn boards(&self) -> Result<Value, Refusal> {
        self.shell.call("boards", &json!({}))
    }

    /// Returns the shell's `health(board)` of the adapter's one board.
    ///
    /// The answer is the board's `/health` reading verbatim with its derived
    /// mode: a live reading with no address of its own, not the published head
    /// document that records its pair (wire.md §The other endpoints). The
    /// board's reference is supplied.
    ///
    /// # Errors
    ///
    /// The unreachable board, or the board's refusal of the read.
    pub fn health(&self) -> Result<Value, Refusal> {
        self.shell.call("health", &json!({"board": self.board}))
    }

    /// Returns the shell's `probe()`: the board's state.
    ///
    /// The answer names the board's state — the one the `daemon` event says,
    /// `reason` beside `head_unreadable` — and the origins it is dialed and
    /// signed at; the row takes no member.
    ///
    /// # Errors
    ///
    /// The shell's refusal of the call, where it gives one.
    pub fn probe(&self) -> Result<Value, Refusal> {
        self.shell.call("probe", &json!({}))
    }

    /// Makes a call of the shell's under the adapter's one session.
    ///
    /// The calls are `op`, `search`, `places`, `held`, `resolve`, `changes`,
    /// the read of a draft's standing, `publication.standing`, the
    /// `publication` family's four (`publication.open`, `publication.count`,
    /// `publication.confirm`, `publication.cancel`), the `merge` family's
    /// four (`merge.compose`, `merge.land`, `merge.undo`, `merge.withdraw`),
    /// the `text` family's five (`text.replace`, `text.edit`, `text.move`,
    /// `text.mark`, `text.diff`), and the restore of a draft's past state,
    /// `history.restore`:
    /// `args` is the call's own members, the row's object, and the session's
    /// reference is set in it beside them before each attempt. A row
    /// whose session form takes a board too (`search`, `places`) reads at the
    /// session's own where none is given, which is this adapter's one board.
    /// A text call reissued after its session ended makes its edit afresh: a
    /// refusal either answers leaves nothing of the edit standing. A restore
    /// reissued after its session ended reads the draft and writes afresh,
    /// typed at the same `as_of`: the end ran nothing of it.
    ///
    /// A `merge.compose` reissued after its session ended composes afresh.
    /// The end the first attempt met left no record of it, the record's link
    /// being the landing's last write, so with `into` named the reissue
    /// re-opens `into` where the first landing stood there, else lands
    /// there; with none, it stages a fresh draft, and a draft the first
    /// attempt staged stands beside it, no record naming it. A `merge.land`,
    /// or a landing's `merge.undo`, reissued answers `no_merge` naming the
    /// session, the composition gone with the one that ended. A withdrawal,
    /// or a withdrawal's undo, whose write landed before the end has taken
    /// effect, and its reissue answers as the draft now stands: `no_merge`
    /// naming the draft for the withdrawal, `nothing_to_undo` `remarked` for
    /// its undo.
    ///
    /// # Errors
    ///
    /// The shell's refusal of the call, after the session's life has been
    /// run around it (`under_session`): the board's verdict, the unreachable
    /// board, a halt, or the shell's own by name — `session_died` with the
    /// reason where no session stands after the death, `session_ended` where
    /// the adapter has stopped, and either where a reissue met a second end;
    /// `held_lines {doc, held}` where a `publication.confirm` names a draft
    /// — the rendering draft, or one its panel named `also` — a
    /// `history.restore` its `draft`, a `merge.compose` its `into` or the
    /// draft a merge record of the agent's names, a `merge.land` the draft
    /// the composition landed in or the draft side, or a `merge.undo` or
    /// `merge.withdraw` the draft it sets, holding lines of the agent's the
    /// board has not kept (client.md §3c.4's held-lines gate): nothing was
    /// sent, and the act is the agent's, `held` then `resolve` on each line
    /// of that draft, then the call again, as the catalog's
    /// `publication_confirm` card, its `restore_text` and merge tools'
    /// references and its help topic REJECTIONS ARE DATA say (`tools.json`)
    /// — or the shell's refusal of a session the adapter opened itself.
    pub fn session_call(&self, name: &str, args: Map<String, Value>) -> Result<Value, Refusal> {
        // An object by construction, so setting a member of it cannot panic.
        let mut args = Value::Object(args);
        self.under_session(|reference| {
            args["session"] = Value::from(reference);
            self.shell.call(name, &args)
        })
    }

    /// Fetches a picture's file by the I-address `i` of its cell.
    ///
    /// The fetch runs under the session, and `i` goes to the shell as the
    /// agent gave it: the shell refuses one that is no address in its one
    /// spelling, as it refuses every row's argument. The answer is the shell's
    /// streamed fetch (wire.md §Media, the fetch), its head and its body still
    /// unread, which [`read_whole`](crate::media::read_whole) reads under the
    /// adapter's cap and deadline.
    ///
    /// # Errors
    ///
    /// The shell's refusal of the fetch: `malformed_args` naming `i`; the
    /// board's verdict on the address (`withheld`, `not_a_cell`, `no_value`,
    /// `blob_missing`, …) under its own status; the unreachable board; or the
    /// session's end as `session_call` carries it, or the shell's refusal of a
    /// session the adapter opened itself.
    pub fn fetch(&self, i: &Value) -> Result<Fetched, Refusal> {
        self.under_session(|reference| self.shell.fetch(&json!({"session": reference, "i": i})))
    }

    /// Returns the URI of a picture's file by the I-address `i` of its cell.
    ///
    /// It is the route the shell's fetch dials, `GET /blob?i=<i>` at the
    /// board's origin (wire.md §Media, the fetch), which a resource block
    /// names; `i` rides the query as written.
    ///
    /// # Panics
    ///
    /// Panics in a debug build where `i` is no address in its one spelling
    /// (`is_address_text`): the caller's obligation, which every `i` the
    /// shell's `fetch` row admits meets.
    pub fn blob_uri(&self, i: &str) -> String {
        debug_assert!(is_address_text(i), "blob_uri's precondition: `{i}` is an address in its one spelling, as the shell's `fetch` row admits alone");
        format!("{}/blob?i={i}", self.origin.as_str())
    }

    /// Returns who this adapter acts as, and its session's facts.
    ///
    /// The answer is the principal, its account, the signing key's
    /// fingerprint and label, the board's origin, `writes`, and the board's
    /// `health` with its derived `mode` — the shell's `health` call, made now;
    /// the rest is the session's open's, kept since startup, save
    /// `another_window: true`, present only while another shell over the
    /// store holds the board's held store — every write at the board refused
    /// `another_window`, though `writes`, the session's own right, stays true
    /// — the state as the shell last told it (`client.md` §3c.3; skep #827).
    /// The key is the store's as the start selected it: the shell selects the
    /// store's key anew at each session it opens (`open_signed`), so a key
    /// bound into the store since signs from the next session the shell
    /// opens, which this answer does not name.
    ///
    /// # Errors
    ///
    /// `Backend::health`'s: the unreachable board, or the board's refusal of
    /// the read — its verdict, which *a refusal as a result* renders as data.
    pub fn session_info(&self) -> Result<Value, Refusal> {
        let health = self.health()?;
        let mut info = json!({
            "principal": self.principal,
            "account": self.account,
            "key": {"fingerprint": self.key.fingerprint.to_hex(), "label": self.key.label.as_deref().map(render_inert)},
            "board": self.origin.as_str(),
            "writes": self.writes,
            "mode": health["mode"],
            "health": health["health"],
        });
        if self.another_window.load(Ordering::SeqCst) {
            info["another_window"] = Value::Bool(true);
        }
        Ok(info)
    }

    /// Returns what the held file still owes (`Shell::copies_owed`).
    ///
    /// The reference is the one the shell issued at the open, so its
    /// `unknown_board` never stands, and a read that cannot fail owes nothing.
    fn copies_owed(&self) -> CopiesOwed {
        self.shell.copies_owed(&self.board, self.principal).unwrap_or_default()
    }

    /// Runs the clean stop, said first as the session's state has it.
    ///
    /// The stop is the shell's: every session in its table closed at the
    /// board, every index saved, the feed threads joined. A session the calls
    /// run under is said closed at the board, with the bursts it leaves held
    /// (`left_held`); where none stands — a death or a refused open stopped
    /// the adapter, the board did not answer or did not accept the sign-in, or
    /// a death of another arm that serves on lapsed it — the session already
    /// ended there, its end having left the shell's table, and the line says
    /// so, and that a burst still held stays in its held file for the next
    /// start, save those the shell kept in memory alone: no session stands to
    /// read the held lines under, so the held bursts go uncounted, what the
    /// file owes being read off the shell (`Shell::copies_owed`). Either way
    /// the line names the session, carries `served`, what the loop answered
    /// over the run, and names the settled bursts the file still lists
    /// (`settled_left`).
    ///
    /// The stop's time is said once it returns. Its closing save rewrites
    /// every face of the index whole, clean or not, and each session's close
    /// waits on the board up to one exchange's bound, so the stop's cost grows
    /// with the index, and the harness bounds it with the grace it gives
    /// before a signal.
    ///
    /// It takes the backend, since nothing is served after it: a call made
    /// through it then would find its session closed, wait out `SETTLE_WAIT`
    /// for a death the stop never announces, and meet a dialer that dials no
    /// more.
    pub fn shutdown(self, served: &str) {
        let state = self.session.current();
        let lines = match &state {
            SessionState::Open(reference) => self.shell.call("held", &json!({"session": reference})).ok(),
            SessionState::Lapsed(_) | SessionState::Stopped(_) => None,
        };
        let owed = self.copies_owed();
        let settled = settled_left(owed);
        let said = match state {
            SessionState::Open(reference) => {
                let left = lines.and_then(|lines| left_held(&lines, owed)).unwrap_or_default();
                format!("stopping: closing the session at the board, saving the index (session {reference}) — {served}{left}{settled}")
            }
            SessionState::Lapsed(reference) | SessionState::Stopped(reference) => {
                format!("stopping: the session already ended at the board; saving the index (session {reference}) — {served}; any burst held at this board stays in its held file for the next start to count{}{settled}", kept_alone(owed.lines))
            }
        };
        self.say(&said);
        let stopping = Instant::now();
        self.shell.shutdown();
        self.say(&format!("the shell's stop took {:.1} s: the close of its sessions at the board, the save of the index and the end of its feed threads", stopping.elapsed().as_secs_f64()));
    }
}

#[cfg(test)]
mod tests;
