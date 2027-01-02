//! The act: a sealed change put into its project, by the board's one commit
//! (CHANGE-SETS-1138, CHANGE-SETS-1152).
//!
//! [`land`] goes on from a first look ([`first_look`]) that found nothing in the way. Its steps,
//! in their order:
//!
//! 1. **The last look** (CHANGE-SETS-1222): the whole plan is made once more, from nothing that
//!    the first was answered. What lands is what this one handed back. Where it finds anything
//!    that keeps the change out, or the board answers it otherwise than the first
//!    (CHANGE-SETS-1289), nothing is written; and nothing where a key was retired since that
//!    signed what the landing rests on, which whoever lands is told before (CHANGE-SETS-1514).
//! 2. Each new word is read at its address by nobody in particular ([`foretold::by_a_guest`]).
//! 3. **The record is staged:** its one value is typed into the private draft into which this
//!    account types its new words for the project ([`staging_draft`], CODE-ORGANIZATION-1129),
//!    and that is made, with the link by which it is found, where the account has none. The
//!    request quotes the record from there, so the board can be asked only then
//!    (CHANGE-SETS-1387).
//! 4. **The board's word** is asked and held to the plan ([`foretold::held`]).
//! 5. **Only then it is signed**, and the very request that was asked about is sent with that
//!    signature (CHANGE-SETS-1344).
//! 6. Once the new state stands this machine keeps it, as it was sent and not as the board gives
//!    it back (CHANGE-SETS-1497); it is read back; and what came since the last look is asked for
//!    ([`since`], CHANGE-SETS-1303).
//!
//! **Until the commit is sent nothing of the landing is public.** Of a run that ends before that
//! there can be the record's words, private, in the draft ([`Outcome::staged`]).
//!
//! **A fault that passes by itself is no stop** (CHANGE-SETS-1156). Each step is tried again
//! after each of [`PAUSES`]. Where a commit that was sent had no answer, or one by which the
//! board itself failed, it is looked for first (CHANGE-SETS-1358), and the same request is sent
//! again only where it does not stand (CHANGE-SETS-1359). The board takes one of two at the
//! most.
//!
//! **Where the board refuses a commit that was sent** the run looks once more before it goes by
//! that, since an earlier sending can be in. That nothing stands at this look is all that it
//! says: the board holds the signed request still (CHANGE-SETS-1502).
//!
//! **Where the board has halted** nothing is known, whatever a look finds (CHANGE-SETS-1396): the
//! commit at which it halts can stand once it is started again.

use std::thread::sleep;
use std::time::Duration;

use serde_json::{json, Value};

use super::composed::{Landing, Over};
use super::foretold::{self, Differs};
use super::since::{self, Meanwhile};
use super::signed;
use super::stands::{stood, Stood};
use super::{plan, Asked, KeepsOut, NoPlan, Planned};
use crate::address::parse_address;
use crate::board::frames::Content;
use crate::board::{acked_addr, acked_at, Answer, Board, Rejection, Token};
use crate::change::standing::Since;
use crate::change::{id, staging_draft, staging_made, types_all, Unwritten};
use crate::dial::DialError;
use crate::halt::{Halt, HALTED};
use crate::sign::Signer;
use crate::tree::known::{sha256, Entry, Kept, Known, Text};
use crate::tree::landed::Beneath;
use crate::tree::read::{home_of, Reader, Refusal};
use crate::tree::signed::{attested, NotSigned};

/// How long is waited ahead of each further try of a step that met a fault which passes by
/// itself. There are as many further tries as there are pauses.
pub const PAUSES: [Duration; 3] = [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(5)];

/// How a run ended, with all that it went by.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// What the landing was planned as: by the last look, where the run came so far.
    pub planned: Planned,
    /// The private draft in which the words of the record were left, where they were staged.
    pub staged: Option<String>,
    /// How it ended.
    pub ended: Ended,
}

/// How a run ended.
#[derive(Debug, Clone)]
pub enum Ended {
    /// The change is in the project, by this run.
    Landed(Box<Landed>),
    /// It is in the project by another landing of the same seal, and this run landed nothing.
    Unchanged(Box<Since>),
    /// The last look, or the board's word on the size, keeps it out: [`Planned::keeps_out`].
    KeptOut,
    /// What the board says beforehand is another than what was meant. Nothing was sent.
    Differs(Differs),
    /// The board refused the landing. Nothing stands at this look.
    Refused {
        /// Why.
        why: Refused,
        /// Whether the commit itself was sent, with its signature, which the board then holds.
        was_sent: bool,
    },
    /// Whether it is in is not known.
    NotKnown {
        /// Why, as a clause.
        why: String,
        /// Whether the board has halted.
        is_halted: bool,
    },
    /// It was stopped, and nothing of it landed.
    Stopped {
        /// Why, as a clause.
        why: String,
        /// As what was done.
        step: Step,
        /// Whether the board has halted: then somebody has to start it again first.
        is_halted: bool,
        /// Whether the board gave no answer, or was not reached.
        is_lost: bool,
    },
}

/// What a run was doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The last look.
    LastLook,
    /// The read of the new words by nobody in particular.
    Words,
    /// The writes into the private draft.
    Staging,
    /// The question what the commit would make.
    Foretold,
    /// The signature.
    Signing,
    /// The commit.
    Commit,
}

/// Why the board refused a landing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Something that it was made over has moved.
    Moved(Moved),
    /// For another cause, by the board's own name for it.
    Board {
        /// Its code, with its detail.
        token: String,
    },
}

/// All that has moved under a landing (CHANGE-SETS-1324).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Moved {
    /// The project's newest state; the inner `None` where it has none that counts.
    pub state: Option<Option<String>>,
    /// Each file that has a newer version, by its path, with that version.
    pub files: Vec<(String, String)>,
    /// The newest version of what was sealed.
    pub sealed: Option<String>,
}

/// A change that is in its project.
#[derive(Debug, Clone)]
pub struct Landed {
    /// The project's new state.
    pub state: String,
    /// The position of the board at which all of the landing stands, where that is known.
    pub at: Option<u64>,
    /// Whether no answer said so, and it was found by a look.
    pub was_found: bool,
    /// Whether it was read back, signed, as it was sent; or why that is owed, as a clause.
    pub read_back: Result<(), String>,
    /// What came since the last look; or why nobody looked, as a clause.
    pub since: Result<Meanwhile, String>,
    /// Whether this machine keeps the new state; or why it does not, as a clause.
    pub kept: Result<(), String>,
}

/// Returns whether `halt` is a fault that passes by itself: the board is busy, could not store
/// something, failed, or its answer was lost on the way. One that was not reached at all is such
/// a fault only once it was reached before, `was_reached`.
fn passes(halt: &Halt, was_reached: bool) -> bool {
    match halt {
        Halt::Dial(DialError::Connect(_)) => was_reached,
        Halt::Dial(fault) => matches!(fault, DialError::Timeout(_) | DialError::Io(_) | DialError::Truncated { .. } | DialError::Response(_)),
        Halt::Refused(refused) => refused.status >= 500 || ["durability", "index_rebuilding"].contains(&refused.code.as_str()) || refused.detail.as_deref() == Some(NO_HEAD),
        _ => false,
    }
}

/// The detail by which the board says that it has no record yet to sign over, and that the same
/// request is to be sent again as it is (wire.md §Landings).
const NO_HEAD: &str = "attestation_invalid:board_unavailable";

/// Returns whether `halt` says that no answer came from the board.
fn is_lost(halt: &Halt) -> bool {
    match halt {
        Halt::Dial(_) => true,
        Halt::Refused(refused) => refused.status >= 500 && !refused.is_busy(),
        _ => false,
    }
}

/// Makes `step`, and again where a fault passes by itself: for whoever opens the session ahead
/// of a landing.
///
/// # Errors
///
/// That of the last try.
pub fn tried<T>(step: impl FnMut() -> Result<T, Halt>) -> Result<T, Halt> {
    again(step, |halt| passes(halt, false))
}

/// Makes `step` again after each of [`PAUSES`] while `passes` says so of its failure.
fn again<T, E>(mut step: impl FnMut() -> Result<T, E>, passes: impl Fn(&E) -> bool) -> Result<T, E> {
    for pause in PAUSES {
        match step() {
            Err(why) if passes(&why) => sleep(pause),
            done => return done,
        }
    }
    step()
}

fn of_a_read(refusal: &Refusal, was_reached: bool) -> bool {
    matches!(refusal, Refusal::Halt(halt) if passes(halt, was_reached))
}

/// Makes the first look at the landing of `asked`: [`plan`], tried again where a fault passes by
/// itself.
///
/// # Errors
///
/// [`plan`]'s, of the last try.
pub fn first_look(asked: &Asked<'_>) -> Result<Planned, NoPlan> {
    again(|| plan(asked), |no| matches!(no, NoPlan::Refused(refusal) if of_a_read(refusal, false)))
}

/// Returns each thing that the board gives otherwise in `last` than it did in `first`, two looks
/// at one seal.
fn otherwise(first: &Planned, last: &Planned) -> Vec<&'static str> {
    let (one, other) = (&first.standing.rests, &last.standing.rests);
    let same_state = first.standing.current == last.standing.current;
    let differs = [
        (first.sealed != last.sealed || one.digest != other.digest, "what was sealed"),
        (one.files != other.files, "the files of the change, as they were or as it makes them"),
        (one.pieces != other.pieces || (same_state && first.ground.found.state != last.ground.found.state), "the project's state beneath it"),
        (one.record != other.record, "the record of that state"),
    ];
    differs.into_iter().filter_map(|(differs, what)| differs.then_some(what)).collect()
}

/// Lands the change that `first`, a first look, found nothing in the way of, signed by `signer`.
///
/// **Cost.** Two plans, and where it lands what [`since::behind`] reads; the reads of the new
/// words; one write into the private draft, and three where that is made; the question; the
/// commit; and the look whether it stands.
///
/// It gives no error: each way in which it can end is an [`Outcome`].
///
/// **Precondition.** [`Planned::lands`] holds of `first`; the session of `asked` was opened by
/// the key of `signer`, for the account that owns the project.
pub fn land(asked: &Asked<'_>, signer: &dyn Signer, first: Planned) -> Outcome {
    let Some(token) = asked.token else { return Outcome { planned: first, staged: None, ended: stopped("nobody is signed in", Step::LastLook) } };
    let _patiently = asked.board.patiently();
    let mut run = Run { board: asked.board, known: asked.known, token, signer, planned: first, staged: None };
    let ended = match run.looks_again(asked) {
        Ok(()) => run.goes_on(),
        Err(ended) => ended,
    };
    Outcome { planned: run.planned, staged: run.staged, ended }
}

fn stopped(why: impl Into<String>, step: Step) -> Ended {
    Ended::Stopped { why: why.into(), step, is_halted: false, is_lost: false }
}

/// Ends a run that `halt` stopped, `why` saying as what.
fn halted_by(halt: &Halt, why: impl FnOnce(&str) -> String, step: Step) -> Ended {
    Ended::Stopped { why: why(&halt.in_a_line()), step, is_halted: false, is_lost: is_lost(halt) }
}

struct Run<'r> {
    board: &'r Board,
    known: &'r Known,
    token: &'r Token,
    signer: &'r dyn Signer,
    planned: Planned,
    staged: Option<String>,
}

/// What the board answered to a sending of the commit.
enum Sent {
    Ack(Option<String>, Option<u64>),
    /// It refused, and wrote nothing.
    Refused(Refused),
    /// It took nothing of it for now.
    Busy(String),
    Halted,
    /// Nobody knows what became of it.
    Lost(String),
    /// It reached no board.
    Unreached(String),
    SessionEnded,
}

impl Run<'_> {
    /// Makes the last look, and goes on by it alone.
    fn looks_again(&mut self, asked: &Asked<'_>) -> Result<(), Ended> {
        let last = again(|| plan(asked), |no| matches!(no, NoPlan::Refused(refusal) if of_a_read(refusal, true)));
        let mut last = match last {
            Ok(last) => last,
            Err(NoPlan::Refused(refusal)) => return Err(self.failed(refusal, Step::LastLook)),
            // What was a seal of this project a moment ago is none by now.
            Err(NoPlan::NoSeal(_) | NoPlan::AnotherText(..) | NoPlan::NotTheOwners(_)) => {
                self.planned.keeps_out.push(KeepsOut::ReadOtherwise(vec!["what was sealed"]));
                self.turns();
                return Err(Ended::KeptOut);
            }
        };
        let otherwise = otherwise(&self.planned, &last);
        if !otherwise.is_empty() {
            last.keeps_out.push(KeepsOut::ReadOtherwise(otherwise));
        }
        let told = self.planned.standing.rests.retired_since();
        let retired: Vec<_> = last.standing.rests.retired_since().into_iter().filter(|one| !told.contains(one)).collect();
        if !retired.is_empty() {
            last.keeps_out.push(KeepsOut::RetiredMeanwhile(retired));
        }
        self.planned = last;
        if let Some(since) = self.planned.is_in_since() {
            return Err(Ended::Unchanged(Box::new(since.clone())));
        }
        if self.planned.lands() { Ok(()) } else { Err(Ended::KeptOut) }
    }

    /// Works out anew whose turn it is, by all that keeps the change out.
    fn turns(&mut self) {
        let mends: Vec<_> = self.planned.keeps_out.iter().filter_map(KeepsOut::mended_by).collect();
        self.planned.standing.turns_with(&self.planned.sealed.says.maker, &mends);
    }

    fn goes_on(&mut self) -> Ended {
        let Some(landing) = self.planned.landing.clone() else { return Ended::KeptOut };
        match again(|| foretold::by_a_guest(self.board, &landing), |refusal| of_a_read(refusal, true)) {
            Ok(Ok(())) => {}
            Ok(Err(differs)) => return Ended::Differs(differs),
            Err(refusal) => return self.failed(refusal, Step::Words),
        }
        let (draft, stands) = match self.stages(&landing) {
            Ok(staged) => staged,
            Err(ended) => return ended,
        };
        // One id for the question and for the commit, so that the two are one request.
        let request = json!({"op": "land_preview", "tree": landing.tree, "parts": landing.parts(&draft, &stands), "id": id()});
        if let Err(ended) = self.is_as_meant(&request, &landing, &draft) {
            return ended;
        }
        let commit = match self.signs(request, &landing) {
            Ok(commit) => commit,
            Err(ended) => return ended,
        };
        self.sends(&commit, &landing)
    }

    /// Types the record's words into the private draft, and returns the draft and the address at
    /// which they stand.
    fn stages(&mut self, landing: &Landing) -> Result<(String, String), Ended> {
        let Run { board, token, .. } = *self;
        let statement = String::from_utf8_lossy(&landing.statement).into_owned();
        let mut left = false;
        let mut draft = None::<String>;
        let staged = again(
            || {
                let reader = Reader::new(board, Some(token));
                let own = match &draft {
                    Some(own) => own.clone(),
                    None => match staging_draft(&reader, &landing.owner, &landing.tree) {
                        Ok(Some(own)) => own,
                        Ok(None) => staging_made(board, token, &landing.owner, &landing.tree, &mut left)?,
                        Err(Refusal::Halt(halt)) => return Err(Unwritten::Failed(halt)),
                        Err(Refusal::SessionEnded) => return Err(Unwritten::SessionEnded),
                        Err(refusal) => return Err(Unwritten::Failed(Halt::face("the private draft was not looked for", refusal.to_string(), "type the same line again"))),
                    },
                };
                draft = Some(own.clone());
                let stands = types_all(board, token, &reader, &own, &[Content::Atom(&statement)], 1, &mut left)?;
                Ok((own, format!("{}.{}", stands.chain, stands.first)))
            },
            |unwritten| match unwritten {
                // What it typed, where it did, is private, and is used for nothing then.
                Unwritten::Unknown(why) => !why.contains(HALTED),
                Unwritten::Failed(halt) => passes(halt, true),
                Unwritten::Refused(rejection, _) => rejection.says_to_wait(),
                Unwritten::SessionEnded => false,
            },
        );
        match staged {
            Ok((draft, stands)) => {
                self.staged = Some(draft.clone());
                Ok((draft, stands))
            }
            Err(unwritten) => {
                self.staged = draft.filter(|_| left);
                let is_halted = matches!(&unwritten, Unwritten::Unknown(why) if why.contains(HALTED));
                let is_lost = matches!(&unwritten, Unwritten::Failed(halt) if is_lost(halt)) || matches!(&unwritten, Unwritten::Unknown(_)) && !is_halted;
                let why = match unwritten {
                    Unwritten::Unknown(why) => format!("whether the words of its record were typed into your private draft is not known ({why})"),
                    Unwritten::Failed(halt) | Unwritten::Refused(_, halt) => format!("the words of its record were not typed into your private draft ({})", halt.in_a_line()),
                    Unwritten::SessionEnded => "the board ended the session meanwhile".to_string(),
                };
                Err(Ended::Stopped { why, step: Step::Staging, is_halted, is_lost })
            }
        }
    }

    /// Asks the board what `request` would make, and holds that to the plan.
    fn is_as_meant(&mut self, request: &Value, landing: &Landing, draft: &str) -> Result<(), Ended> {
        let asked = again(
            || match self.board.op(Some(self.token), request) {
                Ok(Answer::Document(answer)) => match Rejection::of(&answer).filter(Rejection::says_to_wait) {
                    Some(rejection) => Err(rejection.refused(&answer)),
                    None => Ok(Some(answer)),
                },
                Ok(Answer::Closed) => Ok(None),
                Err(halt) => Err(halt),
            },
            |halt| passes(halt, true),
        );
        let answer = match asked {
            Ok(Some(answer)) => answer,
            Ok(None) => return Err(stopped("the board ended the session meanwhile", Step::Foretold)),
            Err(halt) => return Err(halted_by(&halt, |line| format!("the board did not say what the landing would make ({line})"), Step::Foretold)),
        };
        let Some(rejection) = Rejection::of(&answer) else {
            return foretold::held(&answer, &self.planned, landing, draft).map(drop).map_err(Ended::Differs);
        };
        Err(match rejection.code() {
            HALTED => Ended::Stopped { why: "the board has halted (`poisoned`), and takes no write until whoever runs it starts it again".to_string(), step: Step::Foretold, is_halted: true, is_lost: false },
            "landing_over_budget" => match Over::of(&answer, landing) {
                Some(over) => {
                    self.planned.keeps_out.push(KeepsOut::TooLarge(over));
                    self.turns();
                    Ended::KeptOut
                }
                None => Ended::Refused { why: Refused::Board { token: rejection.token() }, was_sent: false },
            },
            _ => self.refused(refusal_of(&rejection, &answer, landing), landing, None),
        })
    }

    /// Returns `request` as the commit, with the signature over what the plan makes.
    fn signs(&self, mut request: Value, landing: &Landing) -> Result<Value, Ended> {
        let body = signed::body(landing).map_err(|no| stopped(format!("the landing has no form that can be signed ({no:?}), which is a fault of skep's own"), Step::Signing))?;
        request["op"] = json!("land");
        let signed = again(|| attested(self.board, Some(self.signer), &landing.owner, request.clone(), &landing.tree, &body), |not| matches!(not, NotSigned::Halt(halt) if passes(halt, true)));
        match signed {
            Ok(frame) if frame.get("attest").is_some() => Ok(frame),
            Ok(_) | Err(NotSigned::NoRecord) => Err(stopped("the board serves no first record of its own, over which each public write is signed", Step::Signing)),
            Err(NotSigned::Halt(halt)) => Err(halted_by(&halt, |line| format!("the board's first record was not read ({line})"), Step::Signing)),
            Err(NotSigned::NoKey) => Err(stopped("the session came with no key to sign by", Step::Signing)),
            Err(NotSigned::NoAddress(text)) => Err(stopped(format!("{text} is no address"), Step::Signing)),
        }
    }

    /// Sends the commit, and again as it is where a fault passes by itself: each time after the
    /// look that shows whether it stands.
    fn sends(&mut self, commit: &Value, landing: &Landing) -> Ended {
        let (mut in_doubt, mut why) = (false, String::new());
        for turn in 0..=PAUSES.len() {
            if turn > 0 {
                sleep(PAUSES[turn - 1]);
                match self.stood(landing) {
                    Ok(Stood::Nothing) => {}
                    Ok(stood) => return self.settled(stood, in_doubt, &why, landing),
                    Err(_) => continue,
                }
            }
            match self.sent(commit, landing) {
                Sent::Ack(Some(state), at) => return self.landed(landing, state, at, false),
                Sent::Ack(None, _) => (in_doubt, why) = (true, "the board took it, and its answer names no state".to_string()),
                Sent::Lost(lost) => (in_doubt, why) = (true, lost),
                Sent::Busy(busy) => why = busy,
                Sent::Unreached(lost) => why = lost,
                Sent::Halted => return Ended::NotKnown { why: "the board has halted (`poisoned`), and what it was sent can turn out to be in once it has been started again".to_string(), is_halted: true },
                Sent::Refused(refused) => return self.refused(refused, landing, Some(in_doubt)),
                Sent::SessionEnded => {
                    why = "the board ended the session meanwhile".to_string();
                    break;
                }
            }
        }
        match self.stood(landing) {
            Ok(stood) => self.settled(stood, in_doubt, &why, landing),
            Err(refusal) if in_doubt => Ended::NotKnown { why: format!("{why}; and whether it stands could not be read ({refusal})"), is_halted: false },
            Err(_) => stopped(why, Step::Commit),
        }
    }

    /// Sends the commit once.
    fn sent(&self, commit: &Value, landing: &Landing) -> Sent {
        match self.board.op(Some(self.token), commit) {
            Ok(Answer::Document(answer)) => match Rejection::of(&answer) {
                // The new state is a link of the project's own, whatever else the board names.
                None => Sent::Ack(acked_addr(&answer).filter(|state| parse_address(state).is_some() && home_of(state) == Some(&*landing.tree)).map(str::to_string), acked_at(&answer)),
                Some(rejection) if rejection.code() == HALTED => Sent::Halted,
                Some(rejection) if rejection.says_to_wait() || rejection.detail() == Some(NO_HEAD) => Sent::Busy(format!("the board could not take it for now (`{}`)", rejection.token())),
                Some(rejection) => Sent::Refused(refusal_of(&rejection, &answer, landing)),
            },
            Ok(Answer::Closed) => Sent::SessionEnded,
            Err(Halt::Refused(refused)) if refused.is_busy() && refused.is_the_boards() => Sent::Busy("the board is busy".to_string()),
            Err(Halt::Refused(refused)) if refused.status >= 500 || !refused.is_the_boards() => Sent::Lost(Halt::Refused(refused).in_a_line()),
            Err(Halt::Refused(refused)) => Sent::Refused(Refused::Board { token: refused.token() }),
            Err(Halt::Dial(fault)) if fault.reached() => Sent::Lost(format!("no whole answer came ({fault})")),
            Err(halt) => Sent::Unreached(halt.in_a_line()),
        }
    }

    fn stood(&self, landing: &Landing) -> Result<Stood, Refusal> {
        let digest = self.planned.standing.rests.digest.clone().unwrap_or_default();
        stood(self.board, landing, &digest)
    }

    /// Ends the run by what a look found, `in_doubt` whether anything was sent of which nobody
    /// knows what became of it.
    fn settled(&mut self, stood: Stood, in_doubt: bool, why: &str, landing: &Landing) -> Ended {
        match stood {
            Stood::Ours(since) => self.landed(landing, since.state.clone(), Some(since.at), true),
            Stood::Anothers(since) => Ended::Unchanged(since),
            // One state at the most follows another: what was sent can be taken no more here.
            Stood::Elsewhere(state) => Ended::Refused { why: Refused::Moved(Moved { state: Some(Some(state)), ..Moved::default() }), was_sent: true },
            Stood::Nothing if in_doubt => Ended::NotKnown { why: format!("{why}; and a look did not find it"), is_halted: false },
            Stood::Nothing => stopped(why, Step::Commit),
            // What no look tells is sent no second time.
            Stood::NotTold(what) => Ended::NotKnown { why: what, is_halted: false },
        }
    }

    /// Goes by a refusal of the board's once a look has shown that the change is not in: one of
    /// the question, or of the commit, of which `sent` says whether an earlier sending of it had
    /// no answer.
    ///
    /// Two runs at once can write one record word for word. What was refused is no landing, so
    /// one that stands is this run's only where an earlier sending can have made it.
    fn refused(&mut self, why: Refused, landing: &Landing, sent: Option<bool>) -> Ended {
        let (was_sent, can_be_ours) = (sent.is_some(), sent == Some(true));
        let looked = again(|| self.stood(landing), |refusal| of_a_read(refusal, true));
        match looked {
            Ok(Stood::Ours(since)) if can_be_ours => self.landed(landing, since.state.clone(), Some(since.at), true),
            Ok(Stood::Ours(since) | Stood::Anothers(since)) => Ended::Unchanged(since),
            Ok(Stood::NotTold(what)) => Ended::NotKnown { why: what, is_halted: false },
            Err(refusal) if was_sent => Ended::NotKnown { why: format!("the board refused it, and whether an earlier sending of it stands could not be read ({refusal})"), is_halted: false },
            Ok(Stood::Nothing | Stood::Elsewhere(_)) | Err(_) => Ended::Refused { why, was_sent },
        }
    }

    /// Ends a run whose landing the board took as the project's new state `state`, or that a look
    /// found.
    ///
    /// Where the board then shows no such landing its answer and its pages say two things, and
    /// which is so is not known. Where what it shows cannot be told, or is not read, its answer
    /// stands, and the reading is owed.
    fn landed(&mut self, landing: &Landing, state: String, at: Option<u64>, was_found: bool) -> Ended {
        let looked = again(|| self.stood(landing), |refusal| of_a_read(refusal, true));
        // The address is the one that the landing's signature is read under, where it was read.
        let (state, at) = match &looked {
            Ok(Stood::Ours(since)) => (since.state.clone(), Some(since.at)),
            _ => (state, at),
        };
        // What is kept is what was sent and signed, whatever the board shows by now.
        let kept = self.keeps(landing, &state);
        let read_back = match looked {
            Ok(Stood::Ours(_)) => Ok(()),
            Ok(Stood::NotTold(why)) => Err(why),
            Err(refusal) => Err(refusal.to_string()),
            Ok(Stood::Anothers(since)) => return Ended::Unchanged(since),
            Ok(Stood::Nothing | Stood::Elsewhere(_)) => return Ended::NotKnown { why: format!("the board answered that it took the landing, as the state {state}, and shows no such landing"), is_halted: false },
        };
        let since = match &read_back {
            Ok(()) => again(|| since::behind(self.board, &self.planned), |refusal| of_a_read(refusal, true)).map_err(|refusal| refusal.to_string()),
            Err(_) => Err("the new state was not read back".to_string()),
        };
        Ended::Landed(Box::new(Landed { state, at, was_found, read_back, since, kept }))
    }

    /// Keeps the new state on this machine, as it was sent and signed (CHANGE-SETS-1497).
    fn keeps(&self, landing: &Landing, state: &str) -> Result<(), String> {
        let known = self.planned.known.as_ref().ok_or("what stood here before was not read")?;
        let next = next_kept(&self.planned, landing, state).ok_or("the state beneath was not read whole")?;
        self.known.keep(&next, known.kept.as_ref()).map_err(|not| not.to_string())
    }

    /// Ends a run that a read stopped, with nothing of the landing sent.
    fn failed(&self, refusal: Refusal, step: Step) -> Ended {
        match refusal {
            Refusal::SessionEnded => stopped("the board ended the session meanwhile", step),
            Refusal::Halt(halt) => halted_by(&halt, str::to_string, step),
            refusal => stopped(refusal.to_string(), step),
        }
    }
}

/// Returns the state that `landing` makes, for this machine to keep: the state beneath, by the
/// reading that it was planned by, with the version and the text of each file that it changes.
///
/// A text is held where the one beneath it was held to something, and else only served.
fn next_kept(planned: &Planned, landing: &Landing, state: &str) -> Option<Kept> {
    let known = planned.known.as_ref()?;
    let mut next = known.newest.clone()?;
    let before = known.kept.as_ref().and_then(|kept| kept.entries.as_ref());
    for (path, entry) in next.entries.as_mut()? {
        let Entry::File { version, text, .. } = entry else { continue };
        if let Some(own) = landing.versions.iter().find(|own| own.path == *path) {
            let file = planned.standing.rests.files.iter().find(|file| file.path == *path)?;
            let was_held = landing.record.files.iter().any(|file| file.path == *path && matches!(file.beneath, Some(Beneath::Signed | Beneath::Recorded | Beneath::Kept)));
            let hash = sha256(&file.after.bytes);
            (*version, *text) = (own.next()?, if was_held { Text::Held(hash) } else { Text::Served(hash) });
        } else if let Some(Entry::File { version: same, text: held, .. }) = before.and_then(|entries| entries.get(path)) {
            if same == version {
                *text = *held;
            }
        }
    }
    Some(Kept { state: Some(state.to_string()), statement: Some(sha256(&landing.statement)), held: true, ..next })
}

/// Reads why the board refused.
fn refusal_of(rejection: &Rejection, answer: &Value, landing: &Landing) -> Refused {
    let text = |value: &Value| value.as_str().map(str::to_string);
    if rejection.code() != "landing_moved" {
        return Refused::Board { token: rejection.token() };
    }
    let moved = &answer["moved"];
    let path = |document: &str| landing.versions.iter().find(|version| version.file == document).map_or_else(|| document.to_string(), |version| version.path.clone());
    let files = moved["files"].as_array().into_iter().flatten().filter_map(|file| Some((path(file["doc"].as_str()?), text(&file["newest"])?))).collect();
    Refused::Moved(Moved { state: moved.get("state").map(text), files, sealed: text(&moved["sealed"]) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::halt::Refused as Said;

    /// What passes by itself is tried again as often as there are pauses, and no more; and a board
    /// that was never reached is not waited for.
    #[test]
    fn a_fault_that_passes_is_told_from_one_that_lasts() {
        let refused = |status, code: &str, detail: Option<&str>| Halt::Refused(Said { status, code: code.to_string(), detail: detail.map(str::to_string), op: None, body: Value::Null });
        for halt in [Halt::Dial(DialError::Io(String::new())), Halt::Dial(DialError::Timeout(String::new())), Halt::Dial(DialError::Truncated { declared: 2, got: 1 }), refused(503, "write_busy", None), refused(503, "landing_busy", None), refused(500, "internal_panic", None), refused(200, "durability", None), refused(200, "credential_refused", Some(NO_HEAD))] {
            assert!(passes(&halt, true) && passes(&halt, false), "{halt:?}");
        }
        let unreached = Halt::Dial(DialError::Connect(String::new()));
        assert!(passes(&unreached, true) && !passes(&unreached, false));
        for halt in [refused(200, "not_owner", None), refused(200, HALTED, None), refused(413, "payload_too_large", None), Halt::Dial(DialError::NotHeld(String::new()))] {
            assert!(!passes(&halt, true), "{halt:?}");
        }
        let mut count = 0;
        let ended: Result<(), &str> = again(|| { count += 1; Err("lasts") }, |_| false);
        assert_eq!((ended, count), (Err("lasts"), 1));
    }

    /// All that moved is named, the files by their paths, and nothing that did not.
    #[test]
    fn a_refusal_names_all_that_moved() {
        let version = super::super::composed::Version { path: "a.txt".to_string(), file: "1.0.1.0.65".to_string(), base: "1.0.1.0.65.3".to_string(), extent: 0, stretches: vec![], pieces: vec![], texts: vec![], words: (0, 0) };
        let record = crate::tree::landed::Landed { base: String::new(), base_statement: None, base_held: crate::tree::landed::BaseHeld::Kept, read: [0; 32], read_at: 0, files: vec![], exclude: vec![], per_byte: vec![], per_file_cap: None, by: String::new() };
        let landing = Landing { tree: String::new(), owner: String::new(), base: String::new(), seal: String::new(), record, statement: vec![], versions: vec![version], links: vec![], document_of_links: None };
        let of = |moved: Value| {
            let answer = json!({"resp": "rejected", "op": "land", "code": "landing_moved", "disposition": "permanent", "moved": moved});
            refusal_of(&Rejection::of(&answer).unwrap(), &answer, &landing)
        };
        let all = of(json!({"state": "1.0.1.0.64.0.2.8", "files": [{"part": 3, "doc": "1.0.1.0.65", "newest": "1.0.1.0.65.4"}], "sealed": "1.0.1.0.70.2"}));
        assert_eq!(all, Refused::Moved(Moved { state: Some(Some("1.0.1.0.64.0.2.8".to_string())), files: vec![("a.txt".to_string(), "1.0.1.0.65.4".to_string())], sealed: Some("1.0.1.0.70.2".to_string()) }));
        assert_eq!(of(json!({"state": null})), Refused::Moved(Moved { state: Some(None), ..Moved::default() }));
        assert_eq!(of(json!({"sealed": "1.0.1.0.70.2"})), Refused::Moved(Moved { sealed: Some("1.0.1.0.70.2".to_string()), ..Moved::default() }));
    }
}
