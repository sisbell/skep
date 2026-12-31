//! What is answered of a draft that has gone out, and where that cannot be told
//! (PUB-1782 to PUB-1784, PUB-1988 to PUB-1990; the `gone_out` module of
//! `skep_client::publication`).
//!
//! `already_published` names the version that holds the draft's words, the
//! stretches it lacks and the WAYS on. A way is a list of calls to make in order,
//! each `{call, with}`: `call` the call's name and `with` its arguments. A step
//! that makes a draft or writes in one is answered with an address and a position
//! that a later step needs: `$stage.addr` stands for the address that the way's
//! `stage` answers, and `$last.at` for the `at` of the step before, as `$last.into` and
//! `$last.as_of` stand for those members of it.

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::halt::{Face, Halt};
use skep_client::publication::{self as lib, Fault, GoneOut, Named, Step, Unsure};

use crate::refusal::{Name, Refusal};

use super::{addresses_json, stretches_json};

/// The staged draft's address, in a step behind the one that makes it.
const STAGED: &str = "$stage.addr";

/// The position the step before was answered with.
const LAST: &str = "$last.at";

/// The draft that the step before landed a merge in, and the position of its report,
/// by which the landing on the page names it (PUB-2908).
const MERGED_IN: &str = "$last.into";
const MERGED_AT: &str = "$last.as_of";

/// Returns the document a version is of.
fn page_of(member: &Address) -> String {
    lib::trunk_of(&member.to_string()).unwrap_or_else(|| member.to_string())
}

/// Returns a draft that has gone out as `already_published` tells it.
pub(super) fn gone_out_json(out: &GoneOut) -> Value {
    let mut ways = json!({});
    for (name, steps) in [("next_version", &out.ways.next_version), ("own_page", &out.ways.own_page)] {
        if !steps.is_empty() {
            ways[name] = steps.iter().map(step_json).collect();
        }
    }
    json!({"member": out.member.to_string(), "doc": page_of(&out.member), "own": out.own, "lacks": stretches_json(&out.lacks), "ways": ways})
}

/// Returns one step of a way.
fn step_json(step: &Step) -> Value {
    let (call, with) = match step {
        Step::Stage { from } => ("stage", json!({"from_": from.to_string()})),
        Step::Copy { at, source, spans } => {
            let specs: Vec<Value> = spans.iter().map(|(from, width)| json!({"source": source.to_string(), "span": {"start": format!("1.{from}"), "width": format!("0.{width}")}})).collect();
            ("copy", json!({"doc": STAGED, "at": {"subspace": "1", "ordinal": at.to_string()}, "specs": specs, "as_of": LAST}))
        }
        Step::Open { draft, doc, also, selection, claim } => {
            let mut with = json!({"draft": match draft {
                Named::Draft(draft) => draft.to_string(),
                Named::Staged => STAGED.to_string(),
            }});
            match doc {
                Ok(doc) => with["doc"] = json!(doc.to_string()),
                Err(mint) => with["mint"] = json!(mint.to_string()),
            }
            if !also.is_empty() {
                with["also"] = addresses_json(also);
            }
            if !selection.is_empty() {
                with["selection"] = selection.iter().map(|ispan| json!({"origin": ispan.origin.to_string(), "i_start": ispan.i_start, "width": ispan.width})).collect();
            }
            if *claim {
                with["claim"] = json!(true);
            }
            ("publication.open", with)
        }
        Step::Compose { doc, draft } => ("merge.compose", json!({"doc": doc.to_string(), "draft": draft.to_string()})),
        Step::Land => ("merge.land", json!({"into": MERGED_IN, "as_of": MERGED_AT})),
    };
    json!({"call": call, "with": with})
}

/// Returns the refusal of a publication as a new page of a draft of which it
/// cannot be told whether it went out: nothing went out by this call, why it
/// cannot be told, and what gets on from there. `None` where the session ended,
/// which the caller faces.
pub(super) fn unsure_refusal(draft: &Address, unsure: &Unsure) -> Option<Refusal> {
    let state = format!("nothing was published now: it cannot be told whether the draft {draft} went out before, and published as a new page once more its words would stand twice for good");
    let (cause, act) = match unsure {
        Unsure::Unread(Fault::SessionEnded) => return None,
        Unsure::Unread(fault) => {
            let rebuilding = matches!(fault, Fault::Halt(Halt::Refused(refused)) if refused.code == "feed_rebuilding");
            let why = match fault {
                Fault::Halt(halt) => halt.to_string(),
                fault => fault.to_string(),
            };
            let act = if rebuilding { "wait until the board has rebuilt its change feed, then open the draft again: nothing of it is lost" } else { "open the draft again in a moment: nothing of it is lost" };
            (format!("the board's record of the draft's publications did not read: {why}"), act.to_string())
        }
        Unsure::Lost { what, page } => {
            let act = match page {
                Some(page) => format!("read {page}: where words of the draft stand there, it went out as that page. What is new then goes out as its next version: stage a draft from {page}, put what is new into it and open that one with `doc` {page}. Where none of them does, write the text into a new draft (create_new_document, then insert) and open that one"),
                None => "look through your published documents (places, search) for the draft's words: where they stand on a page, stage a draft from that page, put what is new into it and open that one with `doc`, the page. Where they stand on none, write the text into a new draft (create_new_document, then insert) and open that one".to_string(),
            };
            (what.clone(), act)
        }
    };
    Some(Refusal::named(Name::GONE_OUT_UNKNOWN, Face { state, cause, act, path: None }))
}
