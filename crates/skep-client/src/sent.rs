//! What one run of a command has sent to its board, and how the run may end by it.
//!
//! A script goes by the exit of a command. 1 says that the board refused, and 4 that
//! it was not reached: after either the act was not begun, and can be typed again. So
//! neither may stand once the run has written something, or has sent a write that
//! nobody has answered (CLIENT-2960). No step of an act can tell that for the steps
//! before it, so it is kept in one place, under every one of them: [`Sent::watches`]
//! puts itself between a run and the dialer it sends by, reads each write that goes
//! out and its answer, and [`Sent::status`] is the one function that makes an exit of
//! why a run stopped.
//!
//! **What is a write.** A frame of `POST /op` that names one of [`WRITES`]. A session
//! that is opened or closed is none, and neither is a file that is uploaded, which
//! nothing names yet (SOURCE-CLIENT-1598). One that the board answers with something
//! that stood already (`"committed": false`) wrote nothing.
//!
//! **What became of it.** Acknowledged, it stands. Refused, it is as if it was never
//! sent. With no answer, with one that is no board's, with a failure of the board's
//! own, and where the board has halted (`poisoned`), it is not known: the write at
//! which a board halts can stand once it is started again. The same request asked again
//! under its id settles it, when that is answered (CLIENT-2961); a read that does not
//! find it settles nothing. A landing is the one exception: a second sending of it is
//! refused as moved where the first one is in, in another session or once the board was
//! started again (wire.md §Landings, "After a lost answer"). So a refusal of that one says
//! nothing of an earlier sending, and whoever sent it looks.
//!
//! **What the board refused.** The refusals of an act are typed, and some are raised by
//! this client before the board is asked for anything. Which it was is seen here too:
//! [`Sent::board_said`] answers whether the board itself gave a code in this run.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::Value;

use crate::board::{acked_addr, acked_at, acked_nothing, Rejection};
use crate::dial::{DialError, Dialer, Headers, Method, Request, RequestHead, Response, StreamedResponse};
use crate::halt::{Refused, HALTED};
use crate::origin::Origin;

/// The operations that write, by their names on the wire.
pub const WRITES: &[&str] = &[
    "delegate",
    "register_node",
    "create_new_document",
    "create_well_known_document",
    "fork",
    "version",
    "stage",
    "insert",
    "delete",
    "rearrange",
    "copy",
    "reinstate",
    "set_arrangement",
    "edit",
    "make_link",
    "emit",
    "nullify",
    "assert_sup",
    "edit_link",
    "publish",
    "land",
];

/// The one of them that its own first sending can have refused.
const LAND: &str = "land";

/// How many of a run's writes are named one by one; the rest are counted.
const NAMED: usize = 24;

/// The most bytes of an answer that are looked through for a refusal's code.
const REFUSAL: usize = 64 * 1024;

/// What became of a write that was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Became {
    /// The board acknowledged it.
    Stands,
    /// No answer says what became of it.
    NotKnown,
    /// The board has halted: what it was sent may stand once it is started again.
    Halted,
}

/// One write of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Write {
    op: String,
    id: Option<String>,
    /// What it was sent to: the document or the account that its frame names.
    on: Option<String>,
    /// What the board made by it.
    made: Option<String>,
    /// Whether it is public, for good.
    public: bool,
    at: Option<u64>,
    became: Became,
}

impl Write {
    /// Reads the write that `request` sends; `None` where it sends none.
    fn of(request: &Request) -> Option<Write> {
        if request.path != "/op" || request.method != Method::Post {
            return None;
        }
        let frame: Value = serde_json::from_slice(&request.body).ok()?;
        let op = frame["op"].as_str().filter(|op| WRITES.contains(op))?;
        let text = |member: &str| frame[member].as_str().map(str::to_string);
        Some(Write {
            op: op.to_string(),
            id: text("id"),
            on: ["doc", "home", "account", "tree", "from", "new_prefix"].into_iter().find_map(text),
            made: if op == "delegate" { text("new_prefix") } else { None },
            public: op == "publish" || op == LAND || frame["published"] == true || op == "create_well_known_document",
            at: None,
            became: Became::NotKnown,
        })
    }

    /// Says the write as one thing that stands, or that may.
    fn said(&self) -> String {
        let on = self.on.as_deref().unwrap_or("a place that it did not name");
        let made = |what: &str| self.made.as_ref().map_or_else(|| format!("{what}, of {on}"), |made| format!("{what}, {made}"));
        let what = match self.op.as_str() {
            "delegate" => format!("an account, {on}"),
            "create_new_document" if self.public => made("a public page"),
            "create_new_document" => made("a private draft"),
            "create_well_known_document" => made("a public document"),
            "stage" | "fork" | "version" => made("a private draft"),
            "publish" => made("a publication"),
            LAND => made("the landing of a change, a project's new state"),
            "make_link" | "emit" | "nullify" | "assert_sup" | "edit_link" => match &self.made {
                Some(made) => format!("a link, {made}"),
                None => format!("a link in {on}"),
            },
            _ => format!("what was written in {on}"),
        };
        let at = self.at.map(|at| format!(", at position {at}")).unwrap_or_default();
        format!("{what}{at}{}", if self.public { " (public for good)" } else { "" })
    }
}

#[derive(Debug, Default)]
struct Told {
    writes: Vec<Write>,
    /// The codes that the board refused with.
    codes: BTreeSet<String>,
}

/// What a run has sent, and what became of it.
#[derive(Debug, Default)]
pub struct Sent(Mutex<Told>);

impl Sent {
    /// Returns `dialer`, with each write that goes by it kept here.
    pub fn watches<D: Dialer>(self: &Arc<Self>, dialer: D) -> Watched<D> {
        Watched { dialer, sent: Arc::clone(self) }
    }

    fn told(&self) -> MutexGuard<'_, Told> {
        // Each change of it is whole, so what a thread left as it ended reads.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the exit of a run that stopped, where by what stopped it alone it
    /// would be `stopped`: 3 in the place of 1 and of 4 once anything was written, or
    /// may have been (CLIENT-2960), and else that one.
    pub fn status(&self, stopped: i32) -> i32 {
        if matches!(stopped, 1 | 4) && !self.is_nothing() { 3 } else { stopped }
    }

    /// Returns whether the board has nothing of this run, and has been sent nothing that
    /// it may have.
    pub fn is_nothing(&self) -> bool {
        self.told().writes.is_empty()
    }

    /// Returns whether a write was sent of which it is not known whether it stands.
    pub fn is_in_doubt(&self) -> bool {
        self.told().writes.iter().any(|write| write.became != Became::Stands)
    }

    /// Returns whether one of those is an `op`.
    pub fn is_in_doubt_of(&self, op: &str) -> bool {
        self.told().writes.iter().any(|write| write.became != Became::Stands && write.op == op)
    }

    /// Returns whether the board itself gave `code` as it refused something in this run.
    pub fn board_said(&self, code: &str) -> bool {
        self.told().codes.contains(code)
    }

    /// Begins anew: what was sent up to here was an act of its own, which is over.
    pub fn is_over(&self) {
        *self.told() = Told::default();
    }

    /// Says what of this run stands and what may, a line each; none where it wrote
    /// nothing.
    pub fn lines(&self) -> Vec<String> {
        let told = self.told();
        let mut said = Vec::new();
        for (opens, is) in [
            ("written by this run before it stopped, and standing", &[Became::Stands][..]),
            ("sent by this run with no answer that says what became of it, so it may stand", &[Became::NotKnown]),
            ("sent by this run to a board that has halted, so it may stand once the board is started again", &[Became::Halted]),
        ] {
            let mut things: Vec<String> = Vec::new();
            for thing in told.writes.iter().filter(|write| is.contains(&write.became)).map(Write::said) {
                if !things.contains(&thing) {
                    things.push(thing);
                }
            }
            let more = things.len().saturating_sub(NAMED);
            said.extend(things.into_iter().take(NAMED).map(|thing| format!("{opens}: {thing}")));
            if more > 0 {
                said.push(format!("{opens}: {more} more"));
            }
        }
        if told.writes.iter().any(|write| write.became != Became::Stands) {
            said.push("a read that does not find it is no proof that it did not land".to_string());
        }
        said
    }

    /// Returns the address of each private draft that the run made and that stands, in the
    /// order in which they were made: all of them, where [`lines`](Sent::lines) counts what
    /// is past its bound.
    pub fn drafts(&self) -> Vec<String> {
        let makes = |op: &str| matches!(op, "create_new_document" | "stage" | "fork" | "version");
        self.told().writes.iter().filter(|write| write.became == Became::Stands && !write.public && makes(&write.op)).filter_map(|write| write.made.clone()).collect()
    }

    /// Keeps what became of `write`.
    fn keep(&self, mut write: Write, answered: &Result<Response, DialError>) {
        let mut told = self.told();
        // The same request, asked again under its id.
        let before = write.id.as_ref().and_then(|id| told.writes.iter().position(|one| one.id.as_ref() == Some(id) && one.op == write.op));
        let settled = match answered {
            Err(fault) if !fault.reached() => return,
            Err(_) => Some(Became::NotKnown),
            Ok(resp) => match serde_json::from_slice::<Value>(&resp.body).ok().filter(|_| resp.status == 200) {
                Some(answer) => match Rejection::of(&answer) {
                    Some(rejection) if rejection.code() == HALTED => Some(Became::Halted),
                    // A dead session's request is judged as nobody's: that says nothing
                    // of an earlier asking.
                    Some(_) if before.is_some() && (resp.session_closed() || write.op == LAND) => return,
                    Some(_) => None,
                    None if acked_nothing(&answer) => None,
                    None if acked_at(&answer).is_some() => {
                        write.at = acked_at(&answer);
                        write.made = acked_addr(&answer).map(str::to_string).or(write.made);
                        Some(Became::Stands)
                    }
                    None => Some(Became::NotKnown),
                },
                None if resp.status == 200 => Some(Became::NotKnown),
                None => match refused(resp) {
                    // It took nothing of this asking, and says nothing of an earlier one.
                    refused if refused.is_busy() && refused.is_the_boards() => return,
                    refused if refused.status >= 500 || !refused.is_the_boards() => Some(Became::NotKnown),
                    _ if before.is_some() => return,
                    _ => None,
                },
            },
        };
        match (settled, before) {
            (Some(became), Some(before)) => told.writes[before] = Write { became, ..write },
            (Some(became), None) => told.writes.push(Write { became, ..write }),
            (None, Some(before)) => {
                told.writes.remove(before);
            }
            (None, None) => {}
        }
    }

    /// Keeps the codes that an answer refuses with: the whole request, or one entry of a
    /// list's.
    fn hears(&self, resp: &Response) {
        if resp.body.len() > REFUSAL {
            return;
        }
        let Ok(answer) = serde_json::from_slice::<Value>(&resp.body) else { return };
        let entries = answer.as_object().into_iter().flat_map(|members| members.values()).filter_map(Value::as_array).flatten();
        let codes: Vec<String> = std::iter::once(&answer).chain(entries).filter_map(|one| one["code"].as_str().or(one["error"].as_str())).map(str::to_string).collect();
        if !codes.is_empty() {
            self.told().codes.extend(codes);
        }
    }
}

/// Reads an answer that is no `200` as the refusal it is.
fn refused(resp: &Response) -> Refused {
    match crate::board::transport_refused(resp) {
        crate::halt::Halt::Refused(refused) => refused,
        _ => unreachable!("a refusal of the transport is a refusal"),
    }
}

/// A dialer whose writes a [`Sent`] keeps.
#[derive(Debug)]
pub struct Watched<D> {
    dialer: D,
    sent: Arc<Sent>,
}

impl<D: Dialer> Dialer for Watched<D> {
    fn exchange(&self, origin: &Origin, req: &Request) -> Result<Response, DialError> {
        let write = Write::of(req);
        let answered = self.dialer.exchange(origin, req);
        if let Ok(resp) = &answered {
            self.sent.hears(resp);
        }
        if let Some(write) = write {
            self.sent.keep(write, &answered);
        }
        answered
    }

    fn stream(&self, origin: &Origin, head: &RequestHead, body: &mut dyn Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.dialer.stream(origin, head, body, on_interim)
    }
}

#[cfg(test)]
mod tests;
