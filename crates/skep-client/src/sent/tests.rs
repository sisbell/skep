use serde_json::json;

use super::*;
use crate::board::fake::{json as answer, origin, Fake};

/// One request and what comes of it.
type Asked = (Value, Result<Response, DialError>);

/// What a run is known by that made each of `asked` in turn.
fn after(asked: Vec<Asked>) -> Arc<Sent> {
    let sent = Arc::new(Sent::default());
    for (frame, answered) in asked {
        let fake = Fake::failing(move |_| answered.clone());
        let _ = sent.watches(fake).exchange(&origin(), &Request::post("/op", frame.to_string().into_bytes()));
    }
    sent
}

fn write(id: &str) -> Value {
    json!({"op": "insert", "doc": "1.0.1.0.64", "id": id})
}

fn acked() -> Result<Response, DialError> {
    Ok(answer(200, json!({"resp": "ack_addr", "addr": "1.0.1.0.64.0.1.1", "at": 9})))
}

fn rejected(code: &str) -> Result<Response, DialError> {
    Ok(answer(200, json!({"resp": "rejected", "op": "insert", "code": code})))
}

fn lost() -> Result<Response, DialError> {
    Err(DialError::Io("cut".into()))
}

/// Each way that a write can be answered, and whether the run may still end as one that
/// wrote nothing.
#[test]
fn a_write_counts_unless_the_board_refused_it_or_never_had_it() {
    let failed = |status, body: Value| Ok(answer(status, body));
    for (answered, is_nothing, in_doubt) in [
        (acked(), false, false),
        (rejected("not_owner"), true, false),
        (rejected("durability"), true, false),
        (rejected("poisoned"), false, true),
        (lost(), false, true),
        (Err(DialError::Timeout("read".into())), false, true),
        (Err(DialError::Response("no answer of a board's".into())), false, true),
        (Err(DialError::Connect("refused".into())), true, false),
        (Err(DialError::NotQuantumSafe("refused".into())), true, false),
        (failed(503, json!({"error": "write_busy"})), true, false),
        (failed(502, json!({})), false, true),
        (failed(500, json!({"error": "internal_panic"})), false, true),
        (failed(413, json!({"error": "payload_too_large"})), true, false),
        (failed(200, json!({"resp": "ack_addr", "addr": "1.0.1.0.64", "at": 3, "committed": false})), true, false),
        (failed(200, json!("no answer of the wire's")), false, true),
    ] {
        let sent = after(vec![(write("a"), answered.clone())]);
        assert_eq!((sent.is_nothing(), sent.is_in_doubt()), (is_nothing, in_doubt), "{answered:?}");
        assert_eq!([1, 2, 3, 4].map(|code| sent.status(code)), if is_nothing { [1, 2, 3, 4] } else { [3, 2, 3, 3] }, "{answered:?}");
        assert_eq!(sent.lines().is_empty(), is_nothing);
    }
}

/// The same request, asked again under its id, settles a lost answer once it is answered
/// itself; another write does not, and neither does an asking that got nowhere.
#[test]
fn a_lost_answer_is_settled_by_the_same_request_alone() {
    let settled = |again: Result<Response, DialError>| after(vec![(write("a"), lost()), (write("a"), again)]);
    assert!(!settled(acked()).is_in_doubt() && !settled(acked()).is_nothing());
    assert_eq!(settled(acked()).lines(), ["written by this run before it stopped, and standing: what was written in 1.0.1.0.64, at position 9"]);
    assert!(settled(rejected("not_owner")).is_nothing());
    for again in [lost(), Err(DialError::Connect("refused".into())), Err(DialError::NotQuantumSafe("refused".into())), Ok(answer(503, json!({"error": "write_busy"}))), Ok(answer(401, json!({"error": "session_rejected"})))] {
        assert!(settled(again.clone()).is_in_doubt(), "{again:?}");
    }
    let doubt = after(vec![(write("a"), lost()), (write("b"), rejected("not_owner"))]);
    assert!(doubt.is_in_doubt() && doubt.is_in_doubt_of("insert") && !doubt.is_in_doubt_of("make_link"));
}

/// A landing is the exception: a refusal of the second sending can be for the first one, which
/// is in. So it leaves that in doubt, and only an answer that takes it settles it. A refusal of
/// the first sending says that nothing was written, as of any other write.
#[test]
fn a_refused_landing_settles_no_earlier_sending_of_it() {
    let lands = || json!({"op": "land", "tree": "1.0.1.0.64", "id": "a"});
    let moved = || Ok(answer(200, json!({"resp": "rejected", "op": "land", "code": "landing_moved", "moved": {"state": "1.0.1.0.64.0.2.8"}})));
    let twice = |again: Result<Response, DialError>| after(vec![(lands(), lost()), (lands(), again)]);
    let doubt = twice(moved());
    assert!(doubt.is_in_doubt() && !doubt.is_nothing() && doubt.status(4) == 3);
    assert!(doubt.lines().concat().contains("the landing of a change, a project's new state") && doubt.lines().concat().contains("1.0.1.0.64"), "{:?}", doubt.lines());
    assert!(after(vec![(lands(), moved())]).is_nothing());
    assert!(!twice(acked()).is_in_doubt() && !twice(acked()).is_nothing());
}

/// A read is no write, whatever becomes of it; and what the board refused with is known,
/// in a list's entry too.
#[test]
fn a_read_writes_nothing_and_a_refusal_is_the_boards_where_it_said_so() {
    let read = json!({"op": "doc_metadata", "docs": ["1.0.1.0.64"]});
    assert!(after(vec![(read.clone(), lost())]).is_nothing());
    let sent = after(vec![(read, Ok(answer(200, json!({"resp": "doc_metadata", "docs": [{"code": "withheld"}]}))))]);
    assert!(sent.board_said("withheld") && !sent.board_said("not_owner") && sent.is_nothing());
}

/// Every private draft that stands is told by its address, past the bound of what is said
/// one by one: none that is public, was refused, or of which no answer came.
#[test]
fn each_private_draft_that_stands_is_told_by_its_address() {
    let makes = |n: usize, op: &str| json!({"op": op, "doc": "1.0.1.0.64", "id": n.to_string()});
    let made = |n: usize| Ok(answer(200, json!({"resp": "ack_addr", "addr": format!("1.0.1.0.{n}"), "at": n})));
    let mut asked: Vec<Asked> = (100..100 + NAMED + 3).map(|n| (makes(n, "stage"), made(n))).collect();
    asked.extend([(makes(1, "stage"), lost()), (makes(2, "stage"), rejected("not_owner")), (makes(3, "insert"), made(3))]);
    asked.push((json!({"op": "create_new_document", "account": "1.0.1", "published": true, "id": "4"}), made(4)));
    asked.push((json!({"op": "create_new_document", "account": "1.0.1", "id": "5"}), made(5)));
    let of: Vec<String> = (100..100 + NAMED + 3).chain([5]).map(|n| format!("1.0.1.0.{n}")).collect();
    assert_eq!(after(asked).drafts(), of);
}

/// One act that is over leaves nothing to the next.
#[test]
fn an_act_that_is_over_is_forgotten() {
    let sent = after(vec![(write("a"), acked())]);
    sent.is_over();
    assert!(sent.is_nothing() && sent.status(4) == 4);
}
