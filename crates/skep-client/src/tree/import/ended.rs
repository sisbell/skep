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
//!
//! **One reading is not what the board holds.** Where what is read back is not
//! the source's, the fault may be in the line that brought it. It is read once
//! more, and only where it differs again, at a run that went on with a stopped
//! import, is the look held for one that no line can finish.
//!
//! **Of a published import the answer says what is public**, wherever the run ends
//! ([`Public`](super::Public)), in the place of what stands on the board of a look.
//! That nothing was published is said only where nothing can be.
//!
//! **What a lost write was to make is not said to be missing.** A write with no
//! answer may have landed: each word on what stands, and on where a sent file
//! lies, says so for that one write ([`Makes`], [`Lies`]).

use std::path::{Path, PathBuf};

use super::ask::Makes;
use super::checks::STOPPED_BY_A_SECRET;
use super::public::{Of, Stands, NOTHING, NOT_READ, THIS_RUN};
use super::{first_line, record, Act, Answer, Base, Ending, Lies, Next, Sent};
use crate::halt::Halt;
use crate::media::upload::ActFault;
use crate::tree::export::kept_in;
use crate::tree::plan::said::{day, goes_on_with, sentence};
use crate::tree::plan::{MetAt, Plan};
use crate::tree::read::Refusal;
use crate::tree::source::shown;
use crate::tree::typed::A_BOARD;

/// What comes next after a stop, where the stop itself says so.
#[derive(Debug)]
pub(super) enum Then {
    /// What stands says it.
    AsItStands,
    /// This.
    Next(Next),
    /// Nothing: whoever reads the answer has something to decide.
    Nothing,
    /// The same line, once a person has taken skep's own folder out of this one: what
    /// that takes with it is said, and nothing comes next by itself.
    TakenOut(PathBuf),
}

/// Where a published import stood as the check for secrets stopped it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Out {
    /// At its plan.
    Nothing,
    /// With words in the draft, and none public.
    Staged,
    /// With words public.
    Taken,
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
    /// No verdict came to a write, or at a plan no answer to a read; and what
    /// the write was to make.
    Unknown { why: String, makes: Option<Makes> },
    /// What was read back is not the source's, at these files.
    Mismatched {
        files: Vec<String>,
        /// Whether it is so on the board, as a second reading found; else the
        /// fault may lie in the one reading alone.
        stands: bool,
    },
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
    /// The check for secrets stops the import, as this plan tells.
    Secrets { plan: Box<Plan>, out: Out },
    /// The act waits for a yes to this plan, and nobody is there to ask.
    NoYes { plan: Box<Plan> },
    /// What would go out is not what the yes was given to: this plan is.
    Restated { plan: Box<Plan> },
    /// A person was asked, and typed no yes.
    Declined,
    /// The giving up of a published import waits for a yes, which `digest` gives;
    /// `restated` where the line gave another's.
    GivingUpWaits { said: Vec<String>, digest: String, restated: bool },
}

impl Stop {
    /// Returns the refusal that says `said`, with nothing to do next.
    pub(super) fn refused(said: impl Into<String>) -> Stop {
        Stop::Refused { said: vec![said.into()], then: Then::Nothing }
    }

    /// Returns the stop of a dry run that cannot tell how the act would end.
    pub(super) fn not_known(why: &str) -> Stop {
        Stop::Unknown { why: format!("how the act would end is not known: {why}"), makes: None }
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
            Halt::Refused(_) => Stop::Board(halt.in_a_line()),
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
            Stop::Board(why) | Stop::Busy(why) | Stop::Unknown { why, .. } | Stop::NotRead(why) | Stop::Failed(why) => why.clone(),
            Stop::Lost(halt) => halt.in_a_line(),
            Stop::Mismatched { files, .. } | Stop::Changed(files) => shown_all(files),
            Stop::GivenUp => "the tree was given up".to_string(),
            Stop::Interrupted => "the run was interrupted".to_string(),
            Stop::SessionEnded => "the session has ended".to_string(),
            Stop::Secrets { .. } => "the check for secrets stops it".to_string(),
            Stop::NoYes { .. } | Stop::GivingUpWaits { .. } | Stop::Declined => "it has no yes".to_string(),
            Stop::Restated { .. } => "what the yes was given to has moved".to_string(),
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
                let at = fault.folder().map_or_else(|| path.clone(), std::path::Path::to_path_buf);
                Stop::Refused { said: vec![format!("{fault}.")], then: Then::TakenOut(at) }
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

/// Returns in one line what a request of the media upload's came to.
pub(super) fn said_of_an_upload(fault: &ActFault) -> String {
    if let ActFault::Halt(halt) = fault { halt.in_a_line() } else { first_line(fault) }
}

/// Returns paths, joined for a person.
pub(super) fn shown_all<'p>(paths: impl IntoIterator<Item = &'p String>) -> String {
    paths.into_iter().map(|path| shown(path.as_bytes())).collect::<Vec<String>>().join(", ")
}

/// Names who would read the look of `plan` at once.
fn readers(plan: &Plan) -> String {
    let named: Vec<String> = plan.read_at_once_by().iter().map(|reader| reader.account().map_or_else(|| "every account on this board".to_string(), |account| format!("the account {account}"))).collect();
    named.join(" and ")
}

/// Returns the answer a run ends with where it went no further.
pub(super) fn ended(mut answer: Answer, act: Act, stop: Stop) -> Answer {
    let wrote = answer.wrote;
    if let Stop::Unknown { makes, .. } = &stop {
        answer.unanswered = *makes;
    }
    let publishes = answer.public.publishes();
    if publishes && matches!(stop, Stop::GivenUp) {
        // It is on its account's list no more, and there is no way on with it.
        answer.designated = false;
    }
    // What stops a published import before its tree is made refuses it: nothing but
    // private words stand (TREE-RECORD-1455).
    let made = if publishes { wrote && (answer.stood || answer.tree.is_some()) } else { wrote };
    let stopped_or_refused = if made { Ending::Stopped } else { Ending::Refused };
    // Of what an earlier run published the plan tells: this is of the run alone.
    let nothing = if answer.stood { "This run sent and wrote nothing" } else { "Nothing was sent or written" };
    let (ending, mut said, then) = match stop {
        Stop::Secrets { mut plan, out } => {
            plan.met_at = match out {
                Out::Nothing => MetAt::ThePlan,
                Out::Staged => MetAt::TheDraft,
                Out::Taken => MetAt::ThePublicWords,
            };
            answer.found_in(&plan);
            let said = vec![match out {
                Out::Nothing if !answer.stood => STOPPED_BY_A_SECRET.to_string(),
                Out::Nothing => format!("The check for secrets stops this import. {nothing}."),
                _ => "The check for secrets stops this import.".to_string(),
            }];
            // Its person says what is done next.
            let is_public = out == Out::Taken || out == Out::Staged && answer.tree.is_some();
            let then = if is_public { Then::AsItStands } else { Then::Nothing };
            answer.states = out == Out::Nothing;
            answer.plan = Some(plan);
            (if is_public { Ending::Stopped } else { Ending::Refused }, said, then)
        }
        Stop::NoYes { plan } => {
            let why = if plan.published { "this act publishes for good".to_string() } else { format!("{} would read each word of this look as it comes in, for good", readers(&plan)) };
            let mut said = vec![format!("{nothing}: {why}, so it waits for a yes to exactly the plan that is shown, and this line gave none.")];
            said.extend(plan.digest().ok().map(|digest| format!("The yes to this plan is the same line with `--yes={digest}`. Whoever gives it has read the plan.")));
            answer.states = true;
            answer.plan = Some(plan);
            (Ending::Refused, said, Then::Nothing)
        }
        Stop::Restated { plan } => {
            let nothing = match (wrote, answer.public.alone) {
                _ if !plan.published => "Nothing was written",
                (false, _) => nothing,
                (true, true) => "Nothing was published, and no project was made",
                (true, false) => "This run published nothing, and made no project",
            };
            let mut said = vec![format!("{nothing}: what would {} is not what the yes of this line was given to. The plan as it is now is stated again.", if plan.published { "go out" } else { "come in, or who would read it at once," })];
            said.extend(plan.digest().ok().map(|digest| format!("The yes to this plan is the same line with `--yes={digest}`. Whoever gives it has read the plan.")));
            answer.states = true;
            answer.plan = Some(plan);
            (Ending::Restated, said, Then::Nothing)
        }
        Stop::GivingUpWaits { said: stated, digest, restated } => {
            let mut said = vec![if restated { "Nothing was given up: the yes of this line was given to something else than this. What it would do is stated again.".to_string() } else { "Nothing was given up yet: this waits for a yes, and this line gave none.".to_string() }];
            said.extend(stated);
            said.push(format!("The yes to this is the same line with `--yes={digest}`."));
            answer.states = true;
            (if restated { Ending::Restated } else { Ending::Refused }, said, Then::Nothing)
        }
        Stop::Declined => (Ending::Refused, vec!["No yes was given, so this ends here.".to_string()], Then::Nothing),
        Stop::Refused { said, then } => (stopped_or_refused, said, then),
        Stop::Board(why) => {
            answer.by_the_board = !wrote;
            (stopped_or_refused, vec![sentence(&why)], if wrote { Then::AsItStands } else { Then::Nothing })
        }
        Stop::Lost(halt) => {
            let said = vec![sentence(&halt.in_a_line())];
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
        Stop::Unknown { why, .. } => (Ending::Unknown, vec![sentence(&why)], Then::Next(if act == Act::Plan { Next::Same } else { Next::Trees })),
        // Its words were being gathered: none is public, and no project was made of them
        // (SOURCE-CLIENT-1675).
        Stop::Changed(files) if publishes && wrote && !answer.titled => {
            let it = if files.len() == 1 { "it" } else { "them" };
            let said = vec![format!("Not as the plan read {it}: {}. The import stops here, and sent nothing of {it}: no word of it is public, and no project was made.", shown_all(&files))];
            answer.differing_files = files;
            (Ending::Stopped, said, Then::Next(Next::Begin))
        }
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
        Stop::GivenUp if publishes && answer.snapshot.is_some() => {
            let state = answer.snapshot.as_ref().map_or("", |base| base.snapshot.as_str());
            let said = format!("The project was given up while its state was on its way to the board. That landed: the project {} is whole, with its state {state}, for everyone to read and for good, and is on no list of yours. This run published nothing after it.{}", answer.tree.as_deref().unwrap_or_default(), answer.publishes_again());
            answer.public.told = true;
            let said = std::iter::once(said).chain(answer.public.stays_private(None)).collect();
            (Ending::Stopped, said, Then::Nothing)
        }
        Stop::GivenUp if publishes => {
            (Ending::Stopped, vec![format!("The project was given up while this import went on. No word went out after that but what was on its way already, and no state was made.{}", answer.publishes_again())], Then::Nothing)
        }
        Stop::GivenUp => {
            let line = answer.line_of(&Next::Begin).map_or_else(String::new, |line| format!(" `{line}` began it, and begins a new one."));
            (Ending::Stopped, vec![format!("The tree was given up while this import went on. It brought in no words after that but those already on their way, and no state was made.{line}")], Then::Next(Next::Begin))
        }
        Stop::Mismatched { files, stands } => {
            let mut said = vec![format!("What the board holds is not what was read, at: {}. No state was made of it.", shown_all(&files))];
            let then = match (stands, act) {
                (false, _) => {
                    said[0] = format!("What came back from the board is not what was read, at: {}. No state was made of it.", shown_all(&files));
                    said.push("Read once more, it did not come so again: the fault may lie in that one reading, and to go on reads all of it anew.".to_string());
                    Then::Next(Next::Continue)
                }
                // A continue has written what was missing, and what stands was
                // read twice: another would end the same.
                (true, Act::Continue) => answer.tree.clone().map_or(Then::AsItStands, |tree| Then::Next(Next::Abandon { tree })),
                (true, _) => Then::AsItStands,
            };
            answer.differing_files = files;
            (Ending::Mismatched, said, then)
        }
    };
    answer.ending = ending;
    if publishes && act != Act::Plan {
        // What is stated again tells it already, with the plan that it states.
        if (wrote || !answer.states) && !answer.public.told {
            // That nothing went out is said once, in whichever words come first; and a
            // refusal over a project that stands has told some of the rest.
            let nothing_went = said.iter().any(|line| ["Nothing was sent", "Nothing was published", "This run published nothing", "no word of it is public"].iter().any(|says| line.contains(says)));
            let says_it_again = |line: &str| nothing_went && (line == NOTHING || line == THIS_RUN);
            let more: Vec<String> = answer.what_is_public(ending).into_iter().filter(|line| !said.contains(line) && !says_it_again(line)).collect();
            said.extend(more);
        }
    } else if act != Act::Plan {
        if ending != Ending::Unknown {
            said.extend(answer.says_if_nothing_was_written(&said));
        }
        said.extend(answer.leavings(ending));
        if answer.public.import == Of::NotRead && answer.public.stands == Stands::NotRead {
            said.push(NOT_READ.to_string());
        }
    }
    // A plan that is stated has told them too.
    let stated: Vec<String> = answer.plan.as_ref().filter(|_| answer.states).map(|plan| plan.so_far.clone()).unwrap_or_default();
    said.extend(answer.unplaced().into_iter().filter(|line| !stated.contains(line)));
    let ways = answer.ways(ending, act, &then);
    said.extend(ways);
    answer.next = match then {
        Then::Next(next) => Some(next),
        Then::Nothing => None,
        Then::TakenOut(at) => {
            if answer.kept_files.is_empty() {
                answer.kept_files = kept_in(&at, None);
            }
            said.push(answer.frees(&at));
            None
        }
        Then::AsItStands => answer.way_on(ending, act),
    };
    answer.said = said;
    answer
}

impl Answer {
    /// Says how the folder at `at` is freed of what skep keeps in it, what goes with
    /// that, and the line that comes then: it names the board and the person, since the
    /// record that named them is gone by then (SOURCE-CLIENT-1663, SOURCE-CLIENT-1787).
    /// Where no board is known, as where that record does not read, it says that one is to
    /// be named: also at a plan, which asks none, since the act behind it does.
    fn frees(&self, at: &Path) -> String {
        let with_it = match self.kept_files.len() {
            0 => String::new(),
            1 => " The file set aside in it, named below, goes with it, and nothing names it afterwards.".to_string(),
            n => format!(" The {n} files set aside in it, each named below, go with it, and nothing names them afterwards."),
        };
        let typed = self.typed.with_no_record();
        let line = self.given(&self.board.as_ref().map_or_else(|| typed.clone(), |board| typed.on_board(board)));
        let line = if line.contains(" --board ") { line } else { format!("{line} --board {A_BOARD}") };
        format!("To free it, move {}/{} to a place outside the folder; every other file stays as it is.{with_it} Then type: `{line}`.", shown(at.as_os_str().as_encoded_bytes()), record::FOLDER)
    }

    /// Says of the line that began an import which was given up what it would do, as
    /// a sentence behind another: nobody is handed it as the next command.
    pub(super) fn publishes_again(&self) -> String {
        self.line_of(&Next::Begin).map_or_else(String::new, |line| format!(" `{line}` would begin a new one, and publish every word again."))
    }

    /// Says what is public of a published import, and what stays private.
    fn what_is_public(&self, ending: Ending) -> Vec<String> {
        let unanswered = self.unanswered.filter(|_| ending == Ending::Unknown);
        let mut said = self.public.said(self.tree.as_deref(), self.designated, self.record.as_deref(), unanswered);
        match (&self.snapshot, unanswered) {
            (Some(Base { snapshot, .. }), _) => said.push(format!("The project has its state, {snapshot}. What is still owed is {}: `{}` looks at it again.", self.owed, self.line_of(&Next::Begin).unwrap_or_default())),
            (None, Some(Makes::State)) => said.push("Whether the project has its state is not known, since the write that gives it one has no answer. Where it has, the project is whole.".to_string()),
            (None, Some(Makes::GivingUp)) => said.push("Whether the import is given up is not known: it is where the project is on the list of yours no more.".to_string()),
            (None, _) if self.public.has_words() && self.designated && self.public.stands != Stands::Whole => said.push("The project has no state yet, so nobody reads it as one.".to_string()),
            _ => {}
        }
        said
    }

    /// Says that nothing was written, where no write can have landed; of a
    /// continue, of its own run.
    fn says_if_nothing_was_written(&self, said: &[String]) -> Option<String> {
        const NONE: &str = "Nothing was written";
        if self.wrote || said.iter().any(|line| line.contains(NONE) || line.contains("Nothing was sent or written")) {
            return None;
        }
        Some(if self.stood { format!("{NONE} by this run.") } else { format!("{NONE}.") })
    }

    /// Says what stands on the board of the act: what a stop left, or what an
    /// earlier run did. Of what a write with no verdict was to make it says
    /// that it is not known, and never that it is not there.
    fn leavings(&self, ending: Ending) -> Option<String> {
        if !self.wrote && !self.stood {
            return None;
        }
        let unanswered = self.unanswered.filter(|_| ending == Ending::Unknown);
        let Some(tree) = &self.tree else {
            return Some("If the tree was made, it stands on this board as one empty private page that nothing names.".to_string());
        };
        if unanswered == Some(Makes::GivingUp) {
            return Some(format!("Whether the import of {tree} is given up is not known: it is where the tree is on the list of your trees no more. What it brought in stays on this board either way."));
        }
        if let Some(Base { snapshot, .. }) = &self.snapshot {
            return Some(format!("The tree {tree} stands, with its state {snapshot}. What is still owed is {}: `{}` makes that good.", self.owed, self.line_of(&Next::Begin).unwrap_or_default()));
        }
        if !self.designated {
            return Some(match unanswered {
                Some(Makes::Listing) => format!("What landed stays on this board: {tree}, one empty private page. Whether it is on the list of your trees is not known: the write that puts it there has no answer."),
                _ => format!("What landed stays on this board: {tree}, one empty private page that nothing names."),
            });
        }
        let has_no_state = if unanswered == Some(Makes::State) { "" } else { ", which has no state" };
        let what = match &self.record {
            Some(record) => format!("the private tree {tree}{has_no_state}, with the words that came in until then in {record}"),
            None => format!("the private tree {tree}, one empty page"),
        };
        let before = if self.wrote { format!("It stopped {}. ", self.step.told()) } else { String::new() };
        let may = match unanswered {
            Some(Makes::State) => " Whether it has its state is not known: the write that gives it one has no answer. Where it has, the look is whole.",
            Some(_) => " What the write that has no answer was to make may stand beside it.",
            None => "",
        };
        Some(format!("{before}What landed stays on this board: {what}.{may}"))
    }

    /// Says which files lie on the board with nothing to name them, and until
    /// when; and of which that is not known.
    pub(super) fn unplaced(&self) -> Vec<String> {
        let until = |sent: &Sent| format!("{}{}", shown(sent.path.as_bytes()), sent.expires.map_or_else(String::new, |expires| format!(" until {}", day(expires))));
        let of = |lies: Lies| self.sent.iter().filter(|sent| sent.lies == lies).map(until).collect::<Vec<String>>().join(", ");
        let first = self.sent.iter().filter_map(|sent| sent.expires).min();
        let again = format!("A start{} finds them there and does not send them again.", first.map_or_else(|| " before then".to_string(), |first| format!(" before {}", day(first))));
        let mut said = Vec::new();
        let (unplaced, perhaps, not_heard) = (of(Lies::Unplaced), of(Lies::PerhapsPlaced), of(Lies::PerhapsSent));
        let anothers = of(Lies::PerhapsAnothers);
        if !anothers.is_empty() {
            said.push(format!("Sent, and named by nothing of this import: {anothers}. Whether a record of another tree of yours names it was not looked at: where one does, the file stays, and counts for good. Where none does, it counts against the account until the board lets it go. {again}"));
        }
        if !unplaced.is_empty() {
            said.push(format!("Sent and not yet placed, each counted against the account until the board lets it go: {unplaced}. {again}"));
        }
        if !perhaps.is_empty() {
            said.push(format!("Sent, and placed where the write that has no answer landed; where it did not, each lies there and counts against the account until the board lets it go: {perhaps}. {again}"));
        }
        if !not_heard.is_empty() {
            said.push(format!("Whether the board took this one is not known, since no answer came and what the account has sent was not read: {not_heard}. Where it did, it lies there and counts against the account until the board lets it go."));
        }
        said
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
        if self.public.publishes() && !self.designated {
            return Vec::new();
        }
        if ending == Ending::Mismatched && act == Act::Continue && matches!(then, Then::Next(Next::Abandon { .. })) {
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
            Some(_) if self.titled => Next::Continue,
            // Nothing can be finished: the page that is listed is given up, and the
            // line that began the import begins it anew (SOURCE-CLIENT-1671).
            Some(tree) if self.designated => Next::Abandon { tree: tree.clone() },
            _ => Next::Same,
        })
    }
}
