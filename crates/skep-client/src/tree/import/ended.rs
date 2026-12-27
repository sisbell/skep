//! How a run ends: why it went no further, and what its answer then says of
//! what stands and of what comes next.
//!
//! **An answer says no more than is known.** That nothing was written is said
//! only where no write can have landed, on the board or in the folder. The
//! folder's lock, the folder made for it and a file that was sent are no write;
//! each sent file that nothing names is told all the same, wherever a run ends
//! (TREE-RECORD-1463). Where a write got no verdict the ending is
//! [`Ending::Unknown`], and what comes next is a read: which trees stand, or at
//! a plan, which wrote nothing, the plan again.
//!
//! **What comes next is what finishes the act** (SOURCE-CLIENT-1280,
//! SOURCE-CLIENT-1281). A line that would give up what can still be finished is
//! handed to nobody, since a script runs whatever comes next: an import with
//! its label that stopped at a file of its own source has no next command at
//! all. The giving up is next where no other way is left, and by the tree's
//! address, so that it means that one tree.

use super::{first_line, record, Act, Answer, Base, Ending, Next, Sent};
use crate::halt::Halt;
use crate::media::upload::ActFault;
use crate::tree::plan::said::{day, goes_on_with, sentence};
use crate::tree::read::Refusal;
use crate::tree::source::shown;

/// What comes next after a stop, where the stop itself says so.
#[derive(Debug)]
pub(super) enum Then {
    /// What stands says it.
    AsItStands,
    /// This.
    Next(Next),
    /// Nothing: whoever reads the answer has something to decide.
    Nothing,
}

/// Why a run went no further.
#[derive(Debug)]
pub(super) enum Stop {
    /// A check of this client's own.
    Refused { said: Vec<String>, then: Then },
    /// The board refused a request, in these words.
    Board(String),
    /// No answer came to a request that wrote nothing, or none was sent.
    Lost(Halt),
    /// The board was busy, or could not store a write, as often as it was
    /// asked.
    Busy(String),
    /// No verdict came to a write.
    Unknown(String),
    /// What was read back is not the source's.
    Mismatched(Vec<String>),
    /// These files are not as the plan read them.
    Changed(Vec<String>),
    /// A stored file did not come back, for a cause that says nothing of it:
    /// the line, or the time it is given.
    NotRead(String),
    /// The tree was given up while the import went on.
    GivenUp,
    /// The person or the program that started the run interrupted it.
    Interrupted,
    /// The session ended.
    SessionEnded,
    /// Something of this machine, or of the source, failed on the way.
    Failed(String),
}

impl Stop {
    /// Returns the refusal that says `said`, with nothing to do next.
    pub(super) fn refused(said: impl Into<String>) -> Stop {
        Stop::Refused { said: vec![said.into()], then: Then::Nothing }
    }

    /// Returns the refusal that names what to do next.
    pub(super) fn before(said: impl Into<String>, next: Next) -> Stop {
        Stop::Refused { said: vec![said.into()], then: Then::Next(next) }
    }

    /// Returns what a request that wrote nothing, or was refused whole, came
    /// to.
    pub(super) fn halt(halt: Halt) -> Stop {
        match &halt {
            Halt::Dial(_) => Stop::Lost(halt),
            Halt::Refused(refused) if refused.is_busy() && refused.is_the_boards() => Stop::Busy(format!("the board is busy (`{}`)", refused.token())),
            // A fault in the place of an answer says nothing of what was asked.
            Halt::Refused(refused) if refused.status >= 500 => Stop::Lost(halt),
            Halt::Refused(_) => Stop::Board(first_line(&halt)),
            Halt::Halt(_) | Halt::Blocked(_) => Stop::Failed(halt.to_string()),
        }
    }

    /// Returns whether it is a read that got no answer, so that what was asked
    /// is not known.
    pub(super) fn is_unanswered(&self) -> bool {
        matches!(self, Stop::Lost(_) | Stop::Busy(_) | Stop::NotRead(_) | Stop::SessionEnded)
    }

    /// Returns the reason alone, for a plan that says what it could not ask.
    pub(super) fn said(&self) -> String {
        match self {
            Stop::Refused { said, .. } => said.join(" "),
            Stop::Board(why) | Stop::Busy(why) | Stop::Unknown(why) | Stop::NotRead(why) | Stop::Failed(why) => why.clone(),
            Stop::Lost(halt) => first_line(halt),
            Stop::Mismatched(files) | Stop::Changed(files) => shown_all(files),
            Stop::GivenUp => "the tree was given up".to_string(),
            Stop::Interrupted => "the run was interrupted".to_string(),
            Stop::SessionEnded => "the session has ended".to_string(),
        }
    }
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Stop {
        match refusal {
            Refusal::Halt(halt) => Stop::halt(halt),
            Refusal::SessionEnded => Stop::SessionEnded,
            refusal => Stop::Failed(refusal.to_string()),
        }
    }
}

impl From<record::Fault> for Stop {
    fn from(fault: record::Fault) -> Stop {
        match &fault {
            // With that record gone the import finds the folder's look by the
            // folder's own name, and writes the record anew.
            record::Fault::Older { path, .. } | record::Fault::Config { path, .. } => {
                let skeps = path.parent().unwrap_or(path);
                Stop::refused(format!("{fault}. Move {} out of the folder, and run the same line again: name the board on it, where no variable does.", shown(skeps.as_os_str().as_encoded_bytes())))
            }
            _ => Stop::refused(format!("{fault}.")),
        }
    }
}

impl From<ActFault> for Stop {
    fn from(fault: ActFault) -> Stop {
        match fault {
            ActFault::Halt(halt) => Stop::halt(halt),
            ActFault::Refused(refusal) if refusal.is_busy() => Stop::Busy(refusal.to_string()),
            ActFault::Refused(refusal) => Stop::Board(refusal.to_string()),
            ActFault::SessionEnded => Stop::SessionEnded,
        }
    }
}

/// Returns paths, joined for a person.
pub(super) fn shown_all<'p>(paths: impl IntoIterator<Item = &'p String>) -> String {
    paths.into_iter().map(|path| shown(path.as_bytes())).collect::<Vec<String>>().join(", ")
}

/// Returns the answer a run ends with where it went no further.
pub(super) fn ended(mut answer: Answer, act: Act, stop: Stop) -> Answer {
    let wrote = answer.wrote;
    let stopped_or_refused = if wrote { Ending::Stopped } else { Ending::Refused };
    let (ending, mut said, then) = match stop {
        Stop::Refused { said, then } => (stopped_or_refused, said, then),
        Stop::Board(why) => {
            answer.by_the_board = !wrote;
            (stopped_or_refused, vec![sentence(&why)], if wrote { Then::AsItStands } else { Then::Nothing })
        }
        Stop::Lost(halt) => {
            let said = vec![sentence(&first_line(&halt))];
            answer.halt = Some(halt);
            answer.out_of_reach = !wrote;
            (Ending::Stopped, said, Then::AsItStands)
        }
        Stop::NotRead(why) => {
            answer.out_of_reach = !wrote;
            (Ending::Stopped, vec![sentence(&why)], Then::AsItStands)
        }
        Stop::Busy(why) => (Ending::Stopped, vec![sentence(&why), format!("It was asked again {} times, to the same end.", crate::board::PAUSES.len())], Then::AsItStands),
        Stop::SessionEnded => (Ending::Stopped, vec!["The session has ended.".to_string()], Then::AsItStands),
        Stop::Interrupted => (Ending::Stopped, vec!["This run was interrupted, and made no other write.".to_string()], Then::AsItStands),
        Stop::Failed(why) => (stopped_or_refused, vec![sentence(&why)], if wrote { Then::AsItStands } else { Then::Nothing }),
        // A plan wrote nothing, so the read that comes next is the plan's own.
        Stop::Unknown(why) => (Ending::Unknown, vec![sentence(&why)], Then::Next(if act == Act::Plan { Next::Same } else { Next::Trees })),
        Stop::Changed(files) => {
            let it = if files.len() == 1 { "it" } else { "them" };
            let mut said = vec![format!("Not as the plan read {it}: {}. Nothing of {it} was sent.", shown_all(&files))];
            // An import that has its label can be finished once they are as
            // they were, or be given up: which of the two is a person's to say.
            let then = match (wrote, answer.titled) {
                (true, true) => {
                    said.push("The import goes on once they are as they were and nothing leaves one out. Otherwise give it up, and import again.".to_string());
                    Then::Nothing
                }
                (true, false) => Then::AsItStands,
                (false, _) => Then::Next(Next::Same),
            };
            answer.differing_files = files;
            (stopped_or_refused, said, then)
        }
        Stop::GivenUp => {
            let line = answer.line_of(&Next::Begin).map_or_else(String::new, |line| format!(" `{line}` began it, and begins a new one."));
            (Ending::Stopped, vec![format!("The tree was given up while this import went on. It brought in no words after that but those already on their way, and no state was made.{line}")], Then::Next(Next::Begin))
        }
        Stop::Mismatched(files) => {
            let said = vec![format!("What the board holds is not what was read, at: {}. No state was made of it.", shown_all(&files))];
            answer.differing_files = files;
            (Ending::Mismatched, said, Then::AsItStands)
        }
    };
    answer.ending = ending;
    if act != Act::Plan && ending != Ending::Unknown {
        said.extend(answer.says_if_nothing_was_written(&said));
    }
    if act != Act::Plan {
        said.extend(answer.leavings(ending));
    }
    said.extend(answer.unplaced());
    let ways = answer.ways(ending, act, &then);
    said.extend(ways);
    answer.next = match then {
        Then::Next(next) => Some(next),
        Then::Nothing => None,
        Then::AsItStands => answer.way_on(ending, act),
    };
    answer.said = said;
    answer
}

impl Answer {
    /// Says that nothing was written, where no write can have landed; of a
    /// continue, of its own run.
    fn says_if_nothing_was_written(&self, said: &[String]) -> Option<String> {
        const NOTHING: &str = "Nothing was written";
        if self.wrote || said.iter().any(|line| line.contains(NOTHING)) {
            return None;
        }
        Some(if self.stood { format!("{NOTHING} by this run.") } else { format!("{NOTHING}.") })
    }

    /// Says what stands on the board of the act: what a stop left, or what an
    /// earlier run did.
    fn leavings(&self, ending: Ending) -> Option<String> {
        if !self.wrote && !self.stood {
            return None;
        }
        let Some(tree) = &self.tree else {
            return Some("If the tree was made, it stands on this board as one empty private page that nothing names.".to_string());
        };
        if let Some(Base { snapshot, .. }) = &self.snapshot {
            return Some(format!("The tree {tree} stands, with its state {snapshot}. What is still owed is {}: `{}` makes that good.", self.owed, self.line_of(&Next::Begin).unwrap_or_default()));
        }
        if !self.designated {
            return Some(format!("What landed stays on this board: {tree}, one empty private page that nothing names."));
        }
        let what = match &self.record {
            Some(record) => format!("the private tree {tree}, which has no state, with the words that came in until then in {record}"),
            None => format!("the private tree {tree}, one empty page"),
        };
        let before = if self.wrote { format!("It stopped {}. ", self.step.told()) } else { String::new() };
        let may = if ending == Ending::Unknown { " The write that has no answer may stand beside it." } else { "" };
        Some(format!("{before}What landed stays on this board: {what}.{may}"))
    }

    /// Says which files lie on the board with nothing to name them, and until
    /// when.
    pub(super) fn unplaced(&self) -> Option<String> {
        if self.sent.is_empty() {
            return None;
        }
        let first = self.sent.iter().filter_map(|sent| sent.expires).min();
        let named: Vec<String> = self.sent.iter().map(|Sent { path, expires, .. }| format!("{}{}", shown(path.as_bytes()), expires.map_or_else(String::new, |expires| format!(" until {}", day(expires))))).collect();
        Some(format!(
            "Sent and not yet placed, each counted against the account until the board lets it go: {}. A start{} finds them there and does not send them again.",
            named.join(", "),
            first.map_or_else(|| " before then".to_string(), |first| format!(" before {}", day(first)))
        ))
    }

    /// Says which ways there are on with an import that stopped, each with what
    /// it asks.
    fn ways(&self, ending: Ending, act: Act, then: &Then) -> Vec<String> {
        let stopped = self.titled && self.snapshot.is_none() && act != Act::Plan;
        let said_already = matches!(then, Then::Nothing | Then::Next(_)) && ending == Ending::Refused;
        let (Some(tree), true, false) = (&self.tree, stopped, said_already) else { return Vec::new() };
        if matches!(then, Then::Next(Next::Begin | Next::Trees)) {
            return Vec::new();
        }
        let gives_up = self.typed.gives_up_tree(tree);
        if ending == Ending::Mismatched && act == Act::Continue {
            return vec![format!("It was gone on with already, and what stands is still another. To give it up: `{gives_up}`.")];
        }
        vec![format!("To go on with it: `{}`, which goes on {}. To give it up: `{gives_up}`.", self.typed.goes_on(), self.asks())]
    }

    /// Says what the going on with this import asks of its source.
    pub(super) fn asks(&self) -> String {
        goes_on_with(self.of_a_folder, self.commit.as_deref())
    }

    /// Returns what comes after a stop that says nothing of it itself.
    fn way_on(&self, ending: Ending, act: Act) -> Option<Next> {
        if act == Act::Plan {
            return if ending == Ending::Stopped { Some(Next::Same) } else { None };
        }
        if self.snapshot.is_some() {
            // The state stands: the line that began the import finds it whole.
            return Some(Next::Begin);
        }
        if !self.wrote && ending != Ending::Mismatched {
            // The continue's own line gives no option, since the record does.
            let again = if act == Act::Continue { Next::Continue } else { Next::Same };
            return (ending == Ending::Stopped).then_some(again);
        }
        Some(match &self.tree {
            Some(tree) if self.titled && ending == Ending::Mismatched && act == Act::Continue => Next::Abandon { tree: tree.clone() },
            Some(_) if self.titled => Next::Continue,
            Some(tree) if self.designated => Next::Abandon { tree: tree.clone() },
            _ => Next::Same,
        })
    }
}
