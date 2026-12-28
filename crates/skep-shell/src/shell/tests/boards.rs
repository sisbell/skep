//! Each board's own: its node's state, its feed and the shell's stop.
//!
//! The suite checks the own node's state announced at its board — a deliberate
//! stop said once, its feed adding no `unreachable` while it stands, while
//! another board's stream failure is still announced, and its `Running` handing
//! the probe to the board's feed thread; this machine's notebook started by
//! the door's act alone, listed once started and said `running` once, stopped
//! and taken out of the list by its claim's cancel while unclaimed, `stopped`
//! said before the node goes down, and left running by a cancel at a claimed
//! notebook; the person's stop said once, a claimed notebook kept listed
//! and an unclaimed one taken out; the restart bringing back a notebook
//! that stopped answering, clearing a halted one and landing its held
//! burst, starting a stopped one, and leaving one stopped whose start is
//! refused; the page's `health(board)` read the board's verdict, ending its
//! silence; a search held at one board holding back no call at another; a
//! shell dropped unstopped closing its sessions and
//! freeing its board's held lock; a board paging without end holding no stop;
//! and a board down at the open fed from its first answer, never replaying the
//! history before it.

use std::io::{Read, Write};

use super::*;
use crate::sessions::{Facts, Open};

/// Checks that the own node's state is announced at its board.
///
/// A shell that runs the node announces each state its owner reports on the
/// `daemon` event at the node's board, and `probe` answers it; a shell that
/// runs none has none to report.
#[test]
fn the_own_nodes_state_is_announced_at_its_board() {
    let dir = TempDir::new().unwrap();
    let sd = spawn(&dir.path().join("board"), true);
    let origin = format!("http://127.0.0.1:{}", sd.port());
    let (talk, _) = talk();
    let own = Shell::open(ShellOptions { boards: vec![Origin::parse(&origin).unwrap()], store_dir: dir.path().join("own-store"), session_mode: SessionMode::Bare { principal: 1 }, arm: ArmConfig::Auto, talk, own_node: Some(Origin::parse(&origin).unwrap()), node_control: None });
    let rx = own.subscribe();
    let board = own.board_references().remove(0);
    let daemon = |rx: &Receiver<Event>| -> Vec<Value> { rx.try_iter().filter(|e| e.name == EventName::Daemon).map(|e| e.data).collect() };
    own.set_node_state(NodeState::Stopped);
    assert_eq!(daemon(&rx), [json!({"board": board, "state": "stopped"})]);
    assert_eq!(own.call("probe", &json!({})).unwrap()["daemon"], "stopped");
    own.set_node_state(NodeState::Running);
    assert_eq!(daemon(&rx), [json!({"board": board, "state": "running"})]);
    assert_eq!(own.call("probe", &json!({})).unwrap()["daemon"], "running");
    own.shutdown();
    let (other, _) = open_shell(&origin, &dir.path().join("store"), SessionMode::Bare { principal: 1 });
    let rx = other.subscribe();
    other.set_node_state(NodeState::Stopped);
    assert!(daemon(&rx).is_empty(), "a shell that runs no node announces none");
    assert_eq!(other.call("probe", &json!({})).unwrap()["daemon"], "running", "its probe reads the first board, and no stop it was told of");
    other.shutdown();
    sd.shutdown();
}

/// Checks that a deliberate stop of the own node is said once.
///
/// With the own node running and its feed live, `set_node_state(Stopped)`
/// and then the node's shutdown — within three probe cadences the board's
/// `daemon` events are exactly one `stopped` and no `unreachable` (the
/// mutant that keeps the feed's emit under the stop); the node back at the
/// same port and `set_node_state(Running)`: exactly one `running`, the feed's
/// first tick after the restart adding none of its own (the mutant that
/// marks the stream unreachable under the stop and so says `running`
/// twice). A second board that is not the own node, shut down the same way,
/// still announces `unreachable`: the `daemon` event reaches every board the
/// shell dials, each naming its board.
#[test]
fn a_deliberate_stop_of_the_own_node_is_said_once() {
    let dir = TempDir::new().unwrap();
    let own_sd = spawn(&dir.path().join("own"), true);
    let other_sd = spawn(&dir.path().join("other"), true);
    let port = own_sd.port();
    let own_origin = format!("http://127.0.0.1:{port}");
    let other_origin = format!("http://127.0.0.1:{}", other_sd.port());
    let store = dir.path().join("store");
    claim_board(&own_origin, &store);
    let (talk, lines) = talk();
    let boards = vec![Origin::parse(&own_origin).unwrap(), Origin::parse(&other_origin).unwrap()];
    let shell = Shell::open(ShellOptions { boards, store_dir: store, session_mode: SessionMode::Signed { principal: 1 }, arm: ArmConfig::Auto, talk, own_node: Some(Origin::parse(&own_origin).unwrap()), node_control: None });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let _answerer = answer_moments(shell.subscribe(), Arc::clone(&shell.pending), Arc::clone(&seen));
    let refs = shell.board_references();
    let (own, other) = (refs[0].clone(), refs[1].clone());
    let daemon_states = |board: &str| -> Vec<String> { seen.lock().unwrap().iter().filter(|e| e.name == EventName::Daemon && e.data["board"] == board).map(|e| e.data["state"].as_str().unwrap_or("?").to_string()).collect() };
    // The own node's feed is live: a session's supplement widened on its
    // thread.
    let session = shell.call("session", &json!({"board": own})).unwrap()["session"].as_str().unwrap().to_string();
    wait_for(&seen, |e| e.name == EventName::Index && e.data["session"] == session);
    // The stop, deliberate: said once; then both nodes go down.
    shell.set_node_state(NodeState::Stopped);
    let stopped_at = Instant::now();
    own_sd.shutdown();
    other_sd.shutdown();
    // The other board goes silent: its stream fails, and its `/health` verdict
    // is `unreachable`, as every board's is.
    wait_for(&seen, |e| e.name == EventName::Daemon && e.data["board"] == other && e.data["state"] == "unreachable");
    thread::sleep((stopped_at + PROBE_CADENCE * 3).saturating_duration_since(Instant::now()));
    assert_eq!(daemon_states(&own), ["stopped"], "a deliberate stop is said once, no unreachable beside it:\n{}", lines.lock().unwrap().join("\n"));
    assert!(lines.lock().unwrap().iter().any(|l| l.contains("the commit stream is not answering")), "TALK still says the stream is down:\n{}", lines.lock().unwrap().join("\n"));
    // The node back at the same port, `running` said once by its owner; the
    // old session dies, a fresh signed one's write makes the stream tick, and
    // the tick adds no `running` of its own.
    let own_sd = spawn_at(&dir.path().join("own"), true, port);
    shell.set_node_state(NodeState::Running);
    wait_for(&seen, |e| e.name == EventName::SessionDied && e.data["session"] == session);
    let session2 = shell.call("session", &json!({"board": own})).unwrap()["session"].as_str().unwrap().to_string();
    shell.call("op", &json!({"session": session2, "frame": {"op": "create_new_document", "account": "1.0.1"}})).unwrap();
    wait_for(&seen, |e| e.name == EventName::Feed && e.data["board"] == own && e.data["update"]["class"] == "drafts");
    assert_eq!(daemon_states(&own), ["stopped", "running"], "the restart's running is said once");
    assert_eq!(daemon_states(&other), ["unreachable"], "the other board's silence is announced, and nothing more");
    shell.shutdown();
    own_sd.shutdown();
}

/// Returns the `daemon` events said so far at `board`, by their state.
fn daemon_states(rx: &Receiver<Event>, board: &str) -> Vec<String> {
    rx.try_iter().filter(|e| e.name == EventName::Daemon && e.data["board"] == board).map(|e| e.data["state"].as_str().unwrap_or("?").to_string()).collect()
}

/// Runs `claim` at `board`, the page's side of it played here.
///
/// The call runs on a thread of its own; each answerable moment is
/// answered as `act` answers it, or cancelled where it answers `None`, until
/// the call answers.
///
/// # Errors
///
/// Returns the call's refusal.
fn claim_with(shell: &Shell, board: &str, mut act: impl FnMut(&Event) -> Option<Value>) -> Result<Value, Refusal> {
    let rx = shell.subscribe();
    thread::scope(|s| {
        let walk = s.spawn(|| shell.call("claim", &json!({"board": board})));
        while !walk.is_finished() {
            let Ok(event) = rx.recv_timeout(Duration::from_millis(20)) else { continue };
            if event.name == EventName::Moment && event.data["answerable"] == true {
                let id = event.data["id"].as_str().unwrap();
                let acted = match act(&event) {
                    Some(answer) => shell.answer(id, answer),
                    None => shell.cancel(id),
                };
                acted.unwrap_or_else(|r| panic!("the page's act on {id}: {r}"));
            }
        }
        walk.join().unwrap()
    })
}

/// Checks that the notebook starts at the door's act alone (L1).
///
/// A shell handed the node's control opens with the node unstarted: its
/// board out of `boards()`, `probe` answering `stopped`, no `daemon` event
/// said over two probe cadences and the control never asked (the mutant
/// that sets no stop at the open has the probe and the feed find the board
/// silent and say so). `node.start` answers the declared probe, `running`,
/// the board listed at its origin; a second start starts nothing and says
/// no second `running`, and two cadences on `running` is the one `daemon`
/// event.
#[test]
fn the_notebook_starts_at_the_doors_act_alone() {
    let dir = TempDir::new().unwrap();
    let control = Control::over(&dir.path().join("notebook"));
    let (shell, lines) = notebook_shell(&control, &dir.path().join("store"));
    let rx = shell.subscribe();
    let board = shell.board_references().remove(0);
    let opened = Instant::now();
    assert_eq!(shell.call("boards", &json!({})).unwrap(), json!([]), "no board of this machine's before the door's act");
    assert_eq!(shell.call("probe", &json!({})).unwrap()["daemon"], "stopped");
    thread::sleep((opened + PROBE_CADENCE * 2).saturating_duration_since(Instant::now()));
    assert!(daemon_states(&rx, &board).is_empty(), "nothing is said of a notebook nobody began:\n{}", lines.lock().unwrap().join("\n"));
    assert_eq!(control.counts(), (0, 0), "the open starts nothing");
    let started = shell.call("node.start", &json!({})).unwrap();
    crate::shapes::assert_declared("Probe", &started);
    assert_eq!(started["daemon"], "running", "{started}");
    let origin = control.origin();
    assert_eq!(shell.call("boards", &json!({})).unwrap(), json!([{"board": board, "name": origin, "origin": origin}]));
    let again = shell.call("node.start", &json!({})).unwrap();
    assert_eq!(again["daemon"], "running", "{again}");
    assert_eq!(control.counts(), (1, 0), "a second start starts nothing");
    thread::sleep(PROBE_CADENCE * 2);
    assert_eq!(daemon_states(&rx, &board), ["running"], "`running` said once:\n{}", lines.lock().unwrap().join("\n"));
    shell.shutdown();
}

/// Checks that a claim's cancel stops the notebook it left unclaimed.
///
/// The notebook started and a key made, the claim's first answerable moment
/// is cancelled: the call answers `abandoned`, the control's stop is asked
/// once, the board leaves `boards()` and `probe` answers `stopped`; and
/// over two probe cadences the board's `daemon` events are `running` then
/// `stopped`, no `unreachable` between — `stopped` said before the node
/// goes down, so an orderly stop that runs past a probe's cadence is no
/// silence (the mutant that stops the node first lets the probe in that
/// stop find the board silent and say so). The door's act starts it again,
/// the board listed once more, and the claim then lands (L1 part 1; F-C4).
#[test]
fn a_claims_cancel_stops_the_notebook_it_left_unclaimed() {
    let dir = TempDir::new().unwrap();
    let control = Control::stopping_slowly(&dir.path().join("notebook"), PROBE_CADENCE + Duration::from_millis(500));
    let (shell, lines) = notebook_shell(&control, &dir.path().join("store"));
    let rx = shell.subscribe();
    let board = shell.board_references().remove(0);
    shell.call("keygen", &json!({"label": "notebook"})).unwrap();
    shell.call("node.start", &json!({})).unwrap();
    let refused = claim_with(&shell, &board, |_| None).unwrap_err();
    assert_eq!(refused.name(), "abandoned", "{refused}");
    let cancelled = Instant::now();
    assert_eq!(control.counts(), (1, 1), "the cancel stops the node once");
    assert_eq!(shell.call("boards", &json!({})).unwrap(), json!([]), "the board leaves the list");
    assert_eq!(shell.call("probe", &json!({})).unwrap()["daemon"], "stopped");
    thread::sleep((cancelled + PROBE_CADENCE * 2).saturating_duration_since(Instant::now()));
    assert_eq!(daemon_states(&rx, &board), ["running", "stopped"], "no `unreachable` beside the stop:\n{}", lines.lock().unwrap().join("\n"));
    assert_eq!(shell.call("node.start", &json!({})).unwrap()["daemon"], "running");
    assert_eq!(shell.call("boards", &json!({})).unwrap().as_array().map(Vec::len), Some(1), "the door's act lists it again");
    let claimed = claim_with(&shell, &board, |moment| Some(page_answer(moment))).unwrap_or_else(|r| panic!("{r}\n{}", lines.lock().unwrap().join("\n")));
    assert_eq!(claimed["account"], "1.0.1", "{claimed}");
    assert_eq!(control.counts(), (2, 1));
    shell.shutdown();
}

/// Checks that a cancel at a claimed notebook stops nothing.
///
/// The claim is cancelled at its first question, once the same person claimed
/// the notebook with the same key from another store: the walk halts
/// there, answered `abandoned` though the board stands claimed — and the
/// board's `/health`, read first, keeps the shell from stopping it: the
/// control's stop is never asked, the board stays listed and `probe` answers
/// `running` (the mutant keyed on `abandoned` alone stops a claimed notebook).
/// A second `claim` there reaches its display-name question, which swallows a
/// cancel: the walk ends as one left empty does, and stops nothing either.
#[test]
fn a_cancel_at_a_claimed_notebook_stops_nothing() {
    let dir = TempDir::new().unwrap();
    let store = dir.path().join("store");
    let control = Control::over(&dir.path().join("notebook"));
    let (shell, lines) = notebook_shell(&control, &store);
    let board = shell.board_references().remove(0);
    shell.call("keygen", &json!({"label": "notebook"})).unwrap();
    shell.call("node.start", &json!({})).unwrap();
    let stands = |what: &str| {
        assert_eq!(control.counts(), (1, 0), "a claimed notebook is not stopped, {what}");
        assert_eq!(shell.call("boards", &json!({})).unwrap().as_array().map(Vec::len), Some(1), "the board stays listed, {what}");
        assert_eq!(shell.call("probe", &json!({})).unwrap()["daemon"], "running", "{what}");
    };
    let refused = claim_with(&shell, &board, |_| {
        let copy = dir.path().join("copy");
        std::fs::create_dir_all(copy.join("keys")).unwrap();
        for key in std::fs::read_dir(store.join("keys")).unwrap().map(Result::unwrap) {
            std::fs::copy(key.path(), copy.join("keys").join(key.file_name())).unwrap();
        }
        let (other, said) = open_shell(&control.origin(), &copy, SessionMode::Bare { principal: 1 });
        let theirs = other.board_references().remove(0);
        let claimed = claim_with(&other, &theirs, |moment| Some(page_answer(moment))).unwrap_or_else(|r| panic!("{r}\n{}", said.lock().unwrap().join("\n")));
        assert_eq!(claimed["account"], "1.0.1", "premise: the other shell claims it: {claimed}");
        other.shutdown();
        None
    })
    .unwrap_err();
    assert_eq!(refused.name(), "abandoned", "premise: the walk halted at the cancel: {refused}");
    stands("claimed meanwhile");
    let mut asked = false;
    let claimed = claim_with(&shell, &board, |moment| {
        let names = moment.data["kind"] == "ask";
        asked |= names;
        (!names).then(|| page_answer(moment))
    })
    .unwrap_or_else(|r| panic!("{r}\n{}", lines.lock().unwrap().join("\n")));
    assert!(asked, "premise: the walk asked the display name");
    assert_eq!((&claimed["account"], &claimed["display_name"]), (&json!("1.0.1"), &Value::Null), "{claimed}");
    stands("left at its name");
    shell.shutdown();
}

/// Returns the `daemon` states said at `board`, drained until one is `state`.
///
/// It waits at most thirty seconds for that state, and panics past them.
fn daemon_states_until(rx: &Receiver<Event>, board: &str, state: &str) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut said = Vec::new();
    while said.last().map(String::as_str) != Some(state) {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no `{state}` said at {board}: {said:?}");
        let Ok(event) = rx.recv_timeout(left) else { continue };
        if event.name == EventName::Daemon && event.data["board"] == board {
            said.push(event.data["state"].as_str().unwrap_or("?").to_string());
        }
    }
    said
}

/// Checks that the notebook's stop is said once and keeps a claimed one listed.
///
/// The notebook started and claimed, `node.stop` answers the declared probe,
/// `stopped`, the control's stop asked once and the board left listed: its
/// `/health`, read first, finds it claimed, the person's notebook stopped or
/// not (L1). Over two probe cadences the board's one `daemon` event since
/// the stop is `stopped`, though the orderly stop runs past a cadence (the
/// mutant that runs the control's stop first lets the probe in that stop
/// find the board silent and say so); and a second `node.stop` asks the
/// control nothing and says nothing.
#[test]
fn the_notebooks_stop_is_said_once_and_keeps_a_claimed_notebook_listed() {
    let dir = TempDir::new().unwrap();
    let control = Control::stopping_slowly(&dir.path().join("notebook"), PROBE_CADENCE + Duration::from_millis(500));
    let (shell, lines) = notebook_shell(&control, &dir.path().join("store"));
    let board = shell.board_references().remove(0);
    shell.call("keygen", &json!({"label": "notebook"})).unwrap();
    shell.call("node.start", &json!({})).unwrap();
    let claimed = claim_with(&shell, &board, |moment| Some(page_answer(moment))).unwrap_or_else(|r| panic!("{r}\n{}", lines.lock().unwrap().join("\n")));
    assert_eq!(claimed["account"], "1.0.1", "{claimed}");
    let rx = shell.subscribe();
    let stopped = shell.call("node.stop", &json!({})).unwrap();
    let at = Instant::now();
    crate::shapes::assert_declared("Probe", &stopped);
    assert_eq!(stopped["daemon"], "stopped", "{stopped}");
    assert_eq!(control.counts(), (1, 1), "the stop asks the control once");
    assert_eq!(shell.call("boards", &json!({})).unwrap().as_array().map(Vec::len), Some(1), "a claimed notebook stays listed");
    thread::sleep((at + PROBE_CADENCE * 2).saturating_duration_since(Instant::now()));
    assert_eq!(daemon_states(&rx, &board), ["stopped"], "no `unreachable` beside the stop:\n{}", lines.lock().unwrap().join("\n"));
    assert_eq!(shell.call("node.stop", &json!({})).unwrap()["daemon"], "stopped");
    assert_eq!(control.counts(), (1, 1), "a second stop asks the control nothing");
    assert!(daemon_states(&rx, &board).is_empty(), "and says nothing");
    shell.shutdown();
}

/// Checks that the notebook's stop takes an unclaimed notebook out of the list.
///
/// The notebook started and never claimed, `node.stop` stops it, and its
/// `/health`, read first, finding it unclaimed takes its board out of
/// `boards()`: an unbegun notebook's end, as at the cancel on the claim's
/// panel, where no `claim` call runs (L1 part 1; F-C4; the mutant that keeps
/// every stopped board listed leaves the doors over a notebook nobody
/// began). The door's act starts it again and lists it once more.
#[test]
fn the_notebooks_stop_takes_an_unclaimed_notebook_out_of_the_list() {
    let dir = TempDir::new().unwrap();
    let control = Control::over(&dir.path().join("notebook"));
    let (shell, _) = notebook_shell(&control, &dir.path().join("store"));
    shell.call("node.start", &json!({})).unwrap();
    assert_eq!(shell.call("node.stop", &json!({})).unwrap()["daemon"], "stopped");
    assert_eq!(control.counts(), (1, 1));
    assert_eq!(shell.call("boards", &json!({})).unwrap(), json!([]), "the board leaves the list");
    assert_eq!(shell.call("node.start", &json!({})).unwrap()["daemon"], "running");
    assert_eq!(shell.call("boards", &json!({})).unwrap().as_array().map(Vec::len), Some(1), "the door's act lists it again");
    assert_eq!(control.counts(), (2, 1));
    shell.shutdown();
}

/// Checks that a restart brings back a notebook that stopped answering.
///
/// The notebook's daemon lost behind the shell, the board's `daemon` event
/// says `unreachable`; `node.restart` stops the node and starts it again at
/// its origin, answering the declared probe, `running`, the control's stop
/// asked once and its start once more, the board listed as it stood, and the
/// board's events are `running`, `unreachable`, `stopped`, `running` and no
/// more over two probe cadences (foundations §3.1's daemon segment: "if it
/// stays so, stop it and start it again here").
#[test]
fn a_restart_brings_back_a_notebook_that_stopped_answering() {
    let dir = TempDir::new().unwrap();
    let control = Control::over(&dir.path().join("notebook"));
    let (shell, lines) = notebook_shell(&control, &dir.path().join("store"));
    let rx = shell.subscribe();
    let board = shell.board_references().remove(0);
    shell.call("node.start", &json!({})).unwrap();
    control.lose_node();
    let mut said = daemon_states_until(&rx, &board, "unreachable");
    let restarted = shell.call("node.restart", &json!({})).unwrap();
    crate::shapes::assert_declared("Probe", &restarted);
    assert_eq!(restarted["daemon"], "running", "{restarted}");
    assert_eq!(control.counts(), (2, 1), "the restart stops the node once and starts it again");
    assert_eq!(shell.call("boards", &json!({})).unwrap().as_array().map(Vec::len), Some(1), "the board stays listed");
    thread::sleep(PROBE_CADENCE * 2);
    said.extend(daemon_states(&rx, &board));
    assert_eq!(said, ["running", "unreachable", "stopped", "running"], "{}", lines.lock().unwrap().join("\n"));
    shell.shutdown();
}

/// Checks that a restart clears a halted notebook and its held burst lands.
///
/// The notebook claimed and its kernel poisoned, a signed session's burst is
/// held `poisoned` and the board's `daemon` event says `halted`, as `probe`
/// answers. `node.restart`, under an orderly stop that runs past a probe's
/// cadence, answers `running`, the control's stop asked once and its start
/// once more; the board's events are `running`, `halted`, `stopped`,
/// `running`, `stopped` said before the node goes down (the mutant that runs
/// the control's stop first lets the probe in that stop find the board
/// silent and say so); the session ends with the restart arm, re-opened
/// under its key, and the held line, its frames replayed by the start, is
/// kept, the draft holding the burst once (§3c.4: a restart alone clears
/// `poisoned` and `halted`; foundations §3.1's daemon segment).
#[test]
fn a_restart_clears_a_halted_notebook_and_its_held_burst_lands() {
    let dir = TempDir::new().unwrap();
    let control = Control::stopping_slowly(&dir.path().join("notebook"), PROBE_CADENCE + Duration::from_millis(500));
    let (shell, lines) = notebook_shell_in(&control, &dir.path().join("store"), SessionMode::Signed { principal: 1 });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let _answerer = answer_moments(shell.subscribe(), Arc::clone(&shell.pending), Arc::clone(&seen));
    let board = shell.board_references().remove(0);
    shell.call("keygen", &json!({"label": "notebook"})).unwrap();
    shell.call("node.start", &json!({})).unwrap();
    shell.call("claim", &json!({"board": board})).unwrap_or_else(|r| panic!("{r}\n{}", lines.lock().unwrap().join("\n")));
    let session = shell.call("session", &json!({"board": board})).unwrap()["session"].as_str().unwrap().to_string();
    let minted = shell.call("op", &json!({"session": session, "frame": {"op": "create_new_document", "account": "1.0.1"}})).unwrap();
    let draft = minted["addr"].as_str().unwrap().to_string();
    let acked = shell.call("op", &json!({"session": session, "frame": {"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["a"], "as_of": minted["at"]}})).unwrap();
    control.poison();
    let held = shell.call("op", &json!({"session": session, "frame": {"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": "2"}, "values": ["bc"], "as_of": acked["at"]}})).unwrap();
    assert_eq!((held["resp"].as_str(), held["cause"].as_str()), (Some("held"), Some("poisoned")), "{held}");
    wait_for(&seen, |e| e.name == EventName::Daemon && e.data["board"] == board && e.data["state"] == "halted");
    assert_eq!(shell.call("probe", &json!({})).unwrap()["daemon"], "halted");
    let restarted = shell.call("node.restart", &json!({})).unwrap();
    assert_eq!(restarted["daemon"], "running", "{restarted}");
    assert_eq!(control.counts(), (2, 1), "the restart stops the node once and starts it again");
    let died = wait_for(&seen, |e| e.name == EventName::SessionDied && e.data["session"] == session);
    assert_eq!((died.data["reason"]["arm"].as_str(), died.data["reason"]["reopened"].as_bool()), (Some("restart"), Some(true)), "{}", died.data);
    wait_for(&seen, |e| e.name == EventName::Held && e.data["doc"] == draft && e.data["state"] == "kept");
    let reopened = died.data["reason"]["session"].as_str().unwrap().to_string();
    let read = shell.call("op", &json!({"session": reopened, "frame": skep_client::board::frames::retrieve_v(&draft, 1, 3)})).unwrap();
    let text: String = read["items"].as_array().unwrap().iter().map(|item| item["content"].as_str().unwrap_or("")).collect();
    assert_eq!(text, "abc", "the burst is on the board: {read}");
    let token = shell.sessions.get(&reopened).unwrap().token.clone();
    assert_eq!(changes_under(&shell.boards[0].board, &token, &draft, 0).len(), 3, "the mint, the first insert, the burst once");
    let said: Vec<String> = seen.lock().unwrap().iter().filter(|e| e.name == EventName::Daemon && e.data["board"] == board).map(|e| e.data["state"].as_str().unwrap_or("?").to_string()).collect();
    assert_eq!(said, ["running", "halted", "stopped", "running"], "{}", lines.lock().unwrap().join("\n"));
    shell.shutdown();
    assert_events_declared(&seen.lock().unwrap());
}

/// Checks that a restart of a stopped notebook is its start.
///
/// At the open, the notebook unstarted, `node.restart` asks the control's
/// start alone, lists the board at its origin and says `running` once, no
/// `stopped` said of a node that never ran (L1).
#[test]
fn a_restart_of_a_stopped_notebook_is_its_start() {
    let dir = TempDir::new().unwrap();
    let control = Control::over(&dir.path().join("notebook"));
    let (shell, lines) = notebook_shell(&control, &dir.path().join("store"));
    let rx = shell.subscribe();
    let board = shell.board_references().remove(0);
    assert_eq!(shell.call("node.restart", &json!({})).unwrap()["daemon"], "running");
    assert_eq!(control.counts(), (1, 0), "nothing is stopped");
    let origin = control.origin();
    assert_eq!(shell.call("boards", &json!({})).unwrap(), json!([{"board": board, "name": origin, "origin": origin}]));
    thread::sleep(PROBE_CADENCE * 2);
    assert_eq!(daemon_states(&rx, &board), ["running"], "`running` said once:\n{}", lines.lock().unwrap().join("\n"));
    shell.shutdown();
}

/// Checks that a restart whose start is refused leaves the notebook stopped.
///
/// The notebook started, its control then refusing every start with a face
/// about the node's data directory: `node.restart` stops the node and its
/// start is refused, the call's refusal the face's three words, the path in
/// none of them and said on `Talk` beside the call (§4b.3; SP-15); `probe`
/// answers `stopped`, the board stays listed as it stood, and the board's
/// events are `running` and `stopped` alone.
#[test]
fn a_restart_whose_start_is_refused_leaves_the_notebook_stopped() {
    let dir = TempDir::new().unwrap();
    let control = Control::over(&dir.path().join("notebook"));
    let (shell, lines) = notebook_shell(&control, &dir.path().join("store"));
    let rx = shell.subscribe();
    let board = shell.board_references().remove(0);
    shell.call("node.start", &json!({})).unwrap();
    control.refuse(Halt::face_at("/a/notebook", "the daemon could not open its data directory", "another daemon holds its lock", "stop the daemon that holds it"));
    let refused = shell.call("node.restart", &json!({})).unwrap_err().to_value();
    assert_eq!(
        refused,
        json!({"kind": "halt", "name": "halt", "state": "the daemon could not open its data directory", "cause": "another daemon holds its lock", "act": "stop the daemon that holds it"}),
        "the face's three words, the path in none of them"
    );
    assert!(lines.lock().unwrap().iter().any(|l| l.starts_with("node.restart: ") && l.contains("/a/notebook")), "the path said in the shell's own window: {:?}", lines.lock().unwrap());
    assert_eq!(shell.call("probe", &json!({})).unwrap()["daemon"], "stopped");
    assert_eq!(control.counts(), (2, 1));
    assert_eq!(shell.call("boards", &json!({})).unwrap().as_array().map(Vec::len), Some(1), "the board stays listed as it stood");
    assert_eq!(daemon_states(&rx, &board), ["running", "stopped"]);
    shell.shutdown();
}

/// Returns the origin of a listener that holds every connection for `delay`.
///
/// It lets each go unanswered: a board each of whose dials takes that long
/// and answers nothing.
fn tarpit(delay: Duration) -> String {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                thread::sleep(delay);
                drop(stream);
            });
        }
    });
    origin
}

/// Returns a board that pages without end, its reads counted.
///
/// Every `/changes` read is answered with an empty page whose `last` passes
/// its `since` by one and whose `more` stands — each read counted — its
/// `/events` stream one commit and then silence, its `/health` a board at
/// position 10 that takes writes, and every `/op` an empty delivery (no
/// `H.1`, so no index opens). Each page moves its reader on as the wire's
/// paging rule asks, so no reader refuses one, and a read to the head never
/// ends.
fn endless_pages() -> (String, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let pages = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&pages);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let counted = Arc::clone(&counted);
            thread::spawn(move || answer_one_request(stream, &counted));
        }
    });
    (origin, pages)
}

/// Answers one request off `stream` as `endless_pages`' board.
///
/// The request is its head through the blank line, its body as long as its
/// `Content-Length` says.
fn answer_one_request(mut stream: std::net::TcpStream, pages: &AtomicUsize) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let declared = head.lines().filter_map(|line| line.split_once(':')).find(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, n)| n.trim().parse().ok()).unwrap_or(0);
    if stream.read_exact(&mut vec![0u8; declared]).is_err() {
        return;
    }
    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
    if path.starts_with("/events") {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: commit\ndata: {\"log_position\": 11}\n\n");
        thread::sleep(Duration::from_secs(60));
        return;
    }
    let answer = if path.starts_with("/changes") {
        pages.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(2));
        let since = path.split_once("since=").and_then(|(_, rest)| rest.split('&').next()).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0);
        json!({"changes": [], "last": since + 1, "more": true})
    } else if path.starts_with("/health") {
        json!({"ok": true, "log_position": 10, "auth": {"claimant": null, "local_trust": true, "origins": [], "signed_origins": []}, "writes": {"halted": false}})
    } else {
        json!({"resp": "delivery", "items": []})
    };
    let body = answer.to_string();
    let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

/// Checks that a board paging without end holds no stop.
///
/// The board's feed thread reads pages that never end — each one's `more`
/// standing, its `last` one past its `since`, as the wire's paging rule
/// admits — and the shell's stop returns all the same, the dialer refusing
/// every dial once the stop stands so the read ends at its next exchange;
/// once the stop returns no page is read (the mutant that dials past the
/// stop waits for a feed thread that never takes its `Stop`, and the
/// shell's `Drop` with it).
#[test]
fn a_board_paging_without_end_holds_no_stop() {
    let dir = TempDir::new().unwrap();
    let (origin, pages) = endless_pages();
    let (talk, _) = talk();
    let shell = Arc::new(Shell::open(ShellOptions::new(vec![Origin::parse(&origin).unwrap()], dir.path().join("store"), SessionMode::Bare { principal: 1 }, talk)));
    let deadline = Instant::now() + Duration::from_secs(30);
    while pages.load(Ordering::SeqCst) < 64 {
        assert!(Instant::now() < deadline, "the feed thread never read the board's pages");
        thread::sleep(Duration::from_millis(10));
    }
    // The stop on a thread of its own, so a stop that never returns fails
    // the cell at its deadline rather than hanging the suite.
    let (stopped, rx) = std::sync::mpsc::channel();
    let stopping = Arc::clone(&shell);
    thread::spawn(move || {
        stopping.shutdown();
        let _ = stopped.send(());
    });
    assert!(rx.recv_timeout(Duration::from_secs(30)).is_ok(), "the stop waited on a board paging without end");
    let read = pages.load(Ordering::SeqCst);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(pages.load(Ordering::SeqCst), read, "no page is read once the stop returns");
}

/// Checks that one board's wait holds back no call at another.
///
/// A guest `search` queued behind a board whose feed thread waits out dial
/// after dial does not hold back a `session` at another board, which is
/// answered while the search still waits (the mutant that runs a board's
/// command under one lock over every board's handle makes the session wait
/// the search out).
#[test]
fn a_search_waiting_on_one_board_holds_back_no_call_at_another() {
    let dir = TempDir::new().unwrap();
    let sd = spawn(&dir.path().join("board"), true);
    let origin = format!("http://127.0.0.1:{}", sd.port());
    let slow = tarpit(Duration::from_secs(2));
    let (talk, _) = talk();
    let boards = vec![Origin::parse(&origin).unwrap(), Origin::parse(&slow).unwrap()];
    let shell = Shell::open(ShellOptions::new(boards, dir.path().join("store"), SessionMode::Bare { principal: 0 }, talk));
    let refs = shell.board_references();
    thread::scope(|s| {
        let searching = s.spawn(|| shell.call("search", &json!({"guest": true, "board": refs[1], "query": "x"})));
        thread::sleep(Duration::from_millis(300));
        let opened = shell.call("session", &json!({"board": refs[0], "principal": 0}));
        assert!(opened.is_ok(), "{opened:?}");
        assert!(!searching.is_finished(), "the session is answered while the search still waits");
        let answer = searching.join().unwrap().unwrap();
        assert_eq!(answer["state"]["arm"], "none", "a board whose index never opened answers none: {answer}");
    });
    shell.shutdown();
    sd.shutdown();
}

/// Returns the origin of a board that answers every read and says nothing.
///
/// Its `/health` answers a board at position 10 that takes writes, its
/// `/events` stream stands open and says nothing — no commit, no close —
/// its `/changes` an empty page at its `since`, and every `/op` an empty
/// delivery (no `H.1`, so no index opens).
fn quiet_board() -> String {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let declared = head.lines().filter_map(|line| line.split_once(':')).find(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, n)| n.trim().parse().ok()).unwrap_or(0);
                if stream.read_exact(&mut vec![0u8; declared]).is_err() {
                    return;
                }
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                if path.starts_with("/events") {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n");
                    thread::sleep(Duration::from_secs(60));
                    return;
                }
                let answer = if path.starts_with("/changes") {
                    let since = path.split_once("since=").and_then(|(_, rest)| rest.split('&').next()).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0);
                    json!({"changes": [], "last": since, "more": false})
                } else if path.starts_with("/health") {
                    json!({"ok": true, "log_position": 10, "auth": {"claimant": null, "local_trust": true, "origins": [], "signed_origins": []}, "writes": {"halted": false}})
                } else {
                    json!({"resp": "delivery", "items": []})
                };
                let body = answer.to_string();
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            });
        }
    });
    origin
}

/// Checks that the page's `health(board)` read is the board's verdict too.
///
/// It is §3c.4's THE END: the hold ends at the first answer to a `/health`
/// (skep #863). The own node stopped, so no probe reads, and the board's
/// stream open and silent, so no tick does: the hold told the board silent,
/// the page's `health(board)`, answered, ends that silence by itself (the
/// mutant that reads the page's `/health` for the page alone keeps the board
/// silent until the next probe, every burst there held `unreachable`
/// meanwhile at a board that has just answered).
#[test]
fn the_pages_health_read_ends_the_boards_silence() {
    let dir = TempDir::new().unwrap();
    let origin = quiet_board();
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(vec![Origin::parse(&origin).unwrap()], dir.path().join("store"), SessionMode::Bare { principal: 1 }, talk);
    opts.own_node = Some(Origin::parse(&origin).unwrap());
    let shell = Shell::open(opts);
    let board = shell.board_references().remove(0);
    // The feed thread's start, its own `/health` read among it, runs before
    // the search it serves.
    shell.call("search", &json!({"guest": true, "board": board, "query": "x"})).unwrap();
    shell.set_node_state(NodeState::Stopped);
    shell.holds.note_health_read(&board, &Err(Halt::Dial(skep_client::DialError::Timeout("the board takes the read and sends nothing".into()))));
    assert!(shell.holds.silent(&board), "premise: the board found silent");
    let health = shell.call("health", &json!({"board": board})).unwrap();
    assert_eq!(health["health"]["log_position"], 10, "{health}");
    assert!(!shell.holds.silent(&board), "the page's answered `/health` ends the board's silence");
    shell.shutdown();
}

/// Checks that the node's `Running` hands its probe over (§3c.4).
///
/// With a line held at the own node's board, and the board a tarpit holding
/// each dial two seconds, `set_node_state(Running)` answers at once — the
/// hold ended and the probe handed to the board's feed thread, as
/// `resolve(send)` hands it, never run on the caller's thread (the mutant
/// that probes inline waits the tarpit's `/health` read out before the verb
/// that owns the node is answered).
#[test]
fn the_nodes_running_hands_its_probe_to_the_boards_feed_thread() {
    let dir = TempDir::new().unwrap();
    let slow = tarpit(Duration::from_secs(2));
    let (talk, _) = talk();
    let mut opts = ShellOptions::new(vec![Origin::parse(&slow).unwrap()], dir.path().join("store"), SessionMode::Bare { principal: 1 }, talk);
    opts.own_node = Some(Origin::parse(&slow).unwrap());
    let shell = Shell::open(opts);
    let board = shell.board_references().remove(0);
    shell.set_node_state(NodeState::Stopped);
    let facts = Facts { principal: 1, account: Some("1.0.1".into()), kind: SessionKind::Bare };
    let session = shell.sessions.register(&shell.boards[0], Open { token: Token::parse(&"9f".repeat(16)).unwrap(), facts, opened_at: 0 }, &mut shell.feed(&board));
    // Typed at genesis: the board is a tarpit that answers no state, and
    // what is under test is the probe's hand-over, never the frame's fate.
    let frame = json!({"op": "insert", "doc": "1.0.1.0.1", "at": {"subspace": "1", "ordinal": "1"}, "values": ["a"], "as_of": 0});
    let held = shell.holds.hold(&session, Burst::admit(frame, &session).unwrap(), Reason::of("stopped", false), None, 0).answered().unwrap();
    assert_eq!(held["resp"], "held", "{held}");
    let started = Instant::now();
    shell.set_node_state(NodeState::Running);
    let took = started.elapsed();
    assert!(took < Duration::from_millis(500), "`set_node_state(Running)` waited {took:?} on the board's probe");
    drop(shell);
}

/// Checks that the drop is the stop: a dropped shell frees its board's lock.
///
/// A shell dropped with a session open and never stopped closes the session
/// at its board — the token answers the death signal — joins its threads
/// and frees its board's held lock, so a second holder takes it (the mutant
/// whose stop leaves the token live at the board, and the one whose feed
/// threads outlive their shell holding the lock for the process's life).
#[test]
fn a_dropped_shell_frees_its_boards_held_lock() {
    let dir = TempDir::new().unwrap();
    let sd = spawn(&dir.path().join("board"), true);
    let origin = format!("http://127.0.0.1:{}", sd.port());
    let store = dir.path().join("store");
    claim_board(&origin, &store);
    let (shell, _) = open_shell(&origin, &store, SessionMode::Bare { principal: 1 });
    let board = shell.board_references().remove(0);
    let session = shell.call("session", &json!({"board": board})).unwrap()["session"].as_str().unwrap().to_string();
    let token = shell.sessions.get(&session).unwrap().token.clone();
    let term = shell.boards[0].board.board_term().unwrap().expect("H.1 stands on a claimed board");
    let held = HeldDir::new(&store, skep_search::Chain::from_bytes(term.chain));
    assert!(held.try_lock().unwrap().is_none(), "the open shell holds the board's held text");
    drop(shell);
    assert!(held.try_lock().unwrap().is_some(), "the dropped shell freed it");
    let fresh = Board::new(Origin::parse(&origin).unwrap(), skep_client::PlainHttp::new());
    let answer = fresh.op(Some(&token), &skep_client::board::frames::key_set("1.0.1")).unwrap();
    assert!(matches!(answer, Answer::Closed), "the dropped shell closed its session at the board");
    sd.shutdown();
}

/// Checks that a board down at the open is fed from its first answer.
///
/// A shell opened while its board's port refuses — the feed's own first read
/// of it failing, which its `daemon` event says — the board started there
/// after, never replays the history before the shell could read it — every
/// `feed` row it emits lies past the position the board had reached before
/// the open — while the draft a signed session mints after is fed, from the
/// session's own open (the mutant that starts a board it could not read at 0
/// replays the board's whole feed to every subscriber).
#[test]
fn a_board_down_at_the_open_is_fed_from_its_first_answer() {
    let dir = TempDir::new().unwrap();
    let sd = spawn(&dir.path().join("board"), true);
    let port = sd.port();
    let origin = format!("http://127.0.0.1:{port}");
    let store = dir.path().join("store");
    claim_board(&origin, &store);
    let probe = Board::new(Origin::parse(&origin).unwrap(), skep_client::PlainHttp::new());
    let before = probe.health().unwrap().log_position();
    sd.shutdown();
    let deadline = Instant::now() + Duration::from_secs(10);
    while probe.health().is_ok() {
        assert!(Instant::now() < deadline, "the stopped board still answers");
        thread::sleep(Duration::from_millis(20));
    }
    let (shell, _) = open_shell(&origin, &store, SessionMode::Signed { principal: 1 });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let _answerer = answer_moments(shell.subscribe(), Arc::clone(&shell.pending), Arc::clone(&seen));
    // The feed thread reads `/health` once before it takes its first
    // command, so its `unreachable` says that read has failed.
    wait_for(&seen, |e| e.name == EventName::Daemon && e.data["state"] == "unreachable");
    let sd = spawn_at(&dir.path().join("board"), true, port);
    let board = shell.board_references().remove(0);
    let session = shell.call("session", &json!({"board": board})).unwrap()["session"].as_str().unwrap().to_string();
    let draft = shell.call("op", &json!({"session": session, "frame": {"op": "create_new_document", "account": "1.0.1"}})).unwrap()["addr"].as_str().unwrap().to_string();
    wait_for(&seen, |e| e.name == EventName::Feed && e.data["update"]["docs"] == json!([draft]));
    let replayed: Vec<Value> = seen.lock().unwrap().iter().filter(|e| e.name == EventName::Feed && e.data["update"]["at"].as_u64().is_none_or(|at| at <= before)).map(|e| e.data.clone()).collect();
    assert!(replayed.is_empty(), "the feed replayed the board's history up to {before}: {replayed:?}");
    shell.shutdown();
    sd.shutdown();
}
