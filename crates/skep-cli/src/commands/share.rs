//! `skep share`, the fifteenth command, over `skep_client::share`.
//!
//! It is a draft or the caller's whole account shared with one account, a
//! draft privashed — opened to every account on the board and never a
//! guest (PUB-5.108, Nelson's term) — either revoked, a share made again
//! after a revoke, and the grants issued and held listed. The board honours
//! every record this command writes (wire.md §The read predicate);
//! the library composes and reads them, and this file is the talk, the
//! confirmation and the JSON. Five forms: `--doc <D> --to <account>`, the
//! default document grant; `--whole-account --to <account>`, the caller's
//! own account prefix, every draft under it including those written later
//! (PUB-5.9); `--doc <D> --privash`, the any-principal grant on one draft —
//! privashing a whole account is refused; `--revoke <grant>`, a privash
//! grant revoked the same way; and `--list`, which writes nothing and asks
//! nothing. Every usage form is refused before any socket opens (§2.3's
//! exit 2).
//!
//! The session is the command's own: the selected signing key (the file
//! `--key` or `SKEP_KEY` names, else the store's), a content-scoped signed
//! session opened as `skep session` opens its, and closed on every exit —
//! every record carries that key's entry signature on a claimed board — so
//! `SKEP_SESSION` is never read here: a token cannot sign.
//!
//! **Which board, and as whom** (`settled`): in a project's folder that project's board and
//! that folder's person, unless the line names another, and each is said.
//!
//! **A share and a privash wait for a yes** to a statement of just that (PUB-5.29;
//! PUB-5.108–5.111 at the privash; CLIENT-2241). Its first sentence has what is
//! opened, to whom, on which board and until when (PUB-2204). Behind it stand the account
//! that acts; what the grant reaches and its history (every revision, removed text
//! included, from before the share); that skep has looked for
//! secrets neither in what it opens nor in its past (PUB-2972); what
//! revoking will not take back (future delivery alone, never the record,
//! never what the grantee's client fetched — PUB-5.110); what it discloses
//! beyond what it reaches (a published fork or a copy by the grantee,
//! permanently); that the grantee is not notified; the key-loss clause —
//! only the issuer can revoke, so a share outlives the loss of its keys
//! (AUTH-5.72; PUB-5.13, PUB-5.14); the custody note on every surface that shows a
//! grant (PUB-5.4); and, where the key's latest record is a revocation,
//! which one, and that this shares it again.
//!
//! The yes is the address that the act names, typed at a terminal behind the statement, or
//! `--yes=<digest>`, the digest of the statement (`skep_client::share::digest`;
//! SOURCE-CLIENT-1291). It covers all of the statement, the board by its chain and its
//! address, and the withdrawal that the share follows. So a line that is typed once more
//! after the share was taken back carries the digest of another statement, and opens
//! nothing (PUB-1293). Off a terminal with no yes the statement is the answer, and the line
//! ends 3 with nothing written. A bare `--yes` names no statement, and ends 2
//! (SOURCE-CLIENT-1294). The statement is said on stderr on every run that goes on to the
//! act, also where the line carries the yes (CLIENT-2978).
//!
//! What would refuse the share is asked before any of it is said (PUB-3025). The share is
//! written over the very state that the statement named or not at all (PUB-3030); and what
//! is told behind it is what stands once its key was read again (PUB-3032).
//!
//! **Where an answer is lost** (PUB-1295) the library asks for it once more, and what is said
//! goes by what is known then, and by nothing else. That somebody reads is said only of a
//! share that was found standing; whose it is, only where the board gave this run its
//! record's address. That another run was quicker is said only where this run asked once: of
//! one that asked twice, the grant that stands may be its own first one. A share that was
//! taken back is told as that, and ends 3, `refused`. What is not known ends 3, `unknown`,
//! with the list as the line that shows it, and, of a share, how to be sure that it opens
//! nothing. The list and that way settle nothing while the board has halted, and then that is
//! said in its place. Each of these gives a script a document too: `at` is `null` where the
//! run's own record has no address that it knows, and `written_by_this_run` is `null` where
//! the grant that stands may be this run's or another's.
//!
//! **A board that is claimed between two requests of a run** refuses the record that went
//! unsigned, and nothing is sent again: the run ends 3, with nothing written (PUB-3057).
//!
//! **A revoke asks for nothing** (SOURCE-CLIENT-1726): it says what it leaves, and does it.
//! A `--yes` is taken there, bare or with a value, and changes nothing. It says of the one
//! grant that it opens nothing from now on, and names each other one over the same thing by
//! which the reader reads on, also where the grant was revoked before (PUB-3024). No person
//! door: the command runs without a terminal. No line that it gives carries a yes.
//! It needs the one grant that it takes back and no other: where the board answers that
//! one and not the rest, the grant is taken back all the same, and it is said that what
//! else was shared could not be read, never that the reader reads no further (PUB-2964).
//! `still_open_by` is then `null`, and never an empty list.
//!
//! **The lists stand apart.** `--list` asks for three things, and one that cannot be read
//! takes neither of the others with it: it is `null` in the answer and named under
//! `not_read` with the reason, and the run ends by that reason's exit. An address longer
//! than this client holds is given as the board spells it, and where such a grant stands,
//! with the line that takes it back (PUB-2965).
//!
//! **The draft that holds the new words of one's changes** is shared with nobody by
//! itself (CHANGE-SETS-1363): it holds those of every change of the project that is not
//! handed in, a hidden one's among them. The command says so ahead of any statement and
//! of any question, and prints this same share for each file's own draft, whose reader
//! sees the file as the change has it and finds the new words withheld. Nothing is
//! written, and it ends 3. A share that stood before is listed and revoked as any is, and
//! a share of the whole account goes as before, since `skep change new` tells of it.
//!
//! **One file's draft of a private tree** holds its words by reference, and a
//! grant on it alone opens none of them (TREE-RECORD-1753, TREE-RECORD-1754).
//! The statement of a share or a privash says so right behind its first sentence, and names
//! the draft that holds them.
//!
//! **After.** One JSON document goes on stdout — the grant with its
//! address, prefix, grantee (`privashed` for the any-principal grant) and
//! `replaces`; the revocation with the grant it revokes; or, for `--list`,
//! `{issued, held, privashed}`, the last the board's privashed set. A grant that
//! reaches less than it names says what, as `opens`. The
//! grantee is echoed by address: this client holds no read of an account's
//! display name. A share that stands already, and a revoke of what was revoked
//! before, write nothing, answer what stands with `outcome` `unchanged`, and end
//! 0. A share that is done gives the line that takes it back, `take_back`. Where a yes is
//! owed the document is the statement, with its `digest`. The board's refusal is exit 1; the library's own, and a halt, 3.

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::{is_held, parse_address};
use skep_client::board::{Board, Token};
use skep_client::ceremony::handshake::Session;
use skep_client::halt::Halt;
use skep_client::person::{Confirmation, Consent, Person};
use skep_client::share::{self, agent_space_of, Grant, GrantState, Grantee, Issuer, KeyState, NotKnown, Privashed, Record, Refusal, Revocation, Shared, Unanswered};
use skep_client::sign::Signer;
use skep_client::tree::home;
use skep_client::tree::read::{Reader, Refusal as Unread};

use super::settled::{Acting, SignedIn};
use super::{closed, data_verbatim, has_terminal, refused_under, talk, Stop};
use crate::args::{CommandLine, Usage, GIVEN_WITH_IT};
use crate::terminal::Terminal;

/// The custody note every surface showing a grant states (PUB-5.4).
const CUSTODY_NOTE: &str = "a grant to an agent is a grant to whoever controls it, and its operator: an agent keeps no secret of its own";

/// What whoever runs a command that waits for a yes does first, where somebody asked them
/// to run it: an agent can give the digest by itself, and nobody would have seen what the
/// yes is to (PUB-1722).
pub(super) const PUT_FIRST: &str = "Whoever does this because somebody asked for it, an agent say, puts the statement to that person first, where they are there, and gives the yes once they have said it.";

/// What a share reaches: one document, or the caller's whole account.
enum Reach {
    /// `--doc <D>`.
    Document(Address),
    /// `--whole-account`: the session's own account prefix.
    WholeAccount,
}

/// The act the command line asks.
enum Act {
    /// A share with one account, or with every one: what is opened, and to whom; and the
    /// digest that the line gives as its yes, where it gives one.
    Open {
        reach: Reach,
        grantee: Grantee,
        yes: Option<String>,
    },
    /// A grant revoked.
    Revoke {
        grant: Address,
    },
    /// The lists, writing nothing.
    List,
}

pub fn share(c: &CommandLine) -> Result<(), Stop> {
    let act = Act::of(c)?;
    let acting = Acting::of(c)?;
    let SignedIn { session, signer, principal, known, .. } = acting.signs_in(c, "acting")?;
    let outcome = run(&acting.board, &session, &*signer, principal, &act, &known);
    // The session is closed on every exit.
    closed(session, outcome)
}

impl Act {
    /// Reads the line whole, before any socket opens.
    ///
    /// Every address is parsed, the form found, the yes judged by its shape. The
    /// grammar's forms refuse two forms together ahead of this; what is left
    /// is which form, and whether it is whole.
    ///
    /// # Errors
    ///
    /// In this order: an address that is none; `--doc` with
    /// `--whole-account`, or no form; a share with neither `--to` nor
    /// `--privash`, `--to` with `--privash`, or `--privash` with
    /// `--whole-account`; and at a share or a privash a `--yes` that names no
    /// statement (SOURCE-CLIENT-1294).
    fn of(c: &CommandLine) -> Result<Act, Usage> {
        let doc = c.value("--doc").map(|d| address("--doc", d)).transpose()?;
        let whole = c.switch("--whole-account");
        let to = c.value("--to").map(|t| address("--to", t)).transpose()?;
        let privash = c.switch("--privash");
        let revoke = c.value("--revoke").map(|g| address("--revoke", g)).transpose()?;
        if c.switch("--list") {
            return Ok(Act::List);
        }
        // It asks for no yes, and one that is given all the same changes nothing
        // (SOURCE-CLIENT-1726).
        if let Some(grant) = revoke {
            return Ok(Act::Revoke { grant });
        }
        let reach = match (doc, whole) {
            (Some(d), false) => Reach::Document(d),
            (None, true) => Reach::WholeAccount,
            // The grammar refuses the two together ahead of this; said
            // again rather than assumed.
            (Some(_), true) => return Err(Usage("`--doc` and `--whole-account` belong to two forms of `share`: give one".into())),
            (None, false) => {
                return Err(Usage(
                    "one form is required: a share (--doc <D> or --whole-account, with --to <account> or --privash), --revoke <grant>, or --list".into(),
                ))
            }
        };
        let grantee = match (to, privash, &reach) {
            (Some(grantee), false, _) => Grantee::Account(grantee),
            (None, true, Reach::Document(_)) => Grantee::Privashed,
            (None, true, Reach::WholeAccount) => {
                return Err(Usage(
                    "privashing a whole account is not available: --privash opens ONE draft to every account on this board, so give --doc <D> with it; to share your whole account, name one account with --to".into(),
                ))
            }
            (Some(_), true, _) => return Err(Usage("`--to` and `--privash` belong to two forms of `share`: give one".into())),
            (None, false, _) => {
                return Err(Usage(
                    "a share names its reader: --to <account>, or --privash to open the draft to every account on this board (never a guest)".into(),
                ))
            }
        };
        if c.switch("--yes") {
            return Err(Usage(format!("`--yes` needs its value joined to it: {GIVEN_WITH_IT}. The same line without it says what the share would open, and gives the digest")));
        }
        Ok(Act::Open { reach, grantee, yes: c.value("--yes").map(str::to_string) })
    }
}

/// Returns the address `text` spells at `flag`.
///
/// # Errors
///
/// Returns the usage refusal naming both where `text` spells none.
fn address(flag: &str, text: &str) -> Result<Address, Usage> {
    parse_address(text).ok_or_else(|| Usage(format!("{flag}: '{text}' is not an address (the wire's dotted spelling)")))
}

/// Runs the act under the session.
///
/// # Errors
///
/// A halt where the session's account cannot be spelled; [`opens`]'s and [`revokes`]'s;
/// and the halt a read, or a write stdout refuses, comes to.
fn run(board: &Board, session: &Session<'_>, signer: &dyn Signer, principal: u64, act: &Act, known: &str) -> Result<(), Stop> {
    let token = session.token();
    let account = parse_address(session.account()).ok_or_else(|| {
        Halt::face("the session's account cannot be spelled", session.account().to_string(), "this is a fault in the board's answer, not in your act; nothing was written")
    })?;
    let issuer = Issuer { token, account: session.account(), signer };
    match act {
        Act::List => list(&Run { board, issuer, account: &account, principal, known }),
        Act::Open { reach, grantee, yes } => opens(&Run { board, issuer, account: &account, principal, known }, reach, grantee, yes.as_deref()),
        Act::Revoke { grant } => revokes(&Run { board, issuer, account: &account, principal, known }, grant),
    }
}

/// One line at work.
struct Run<'r> {
    board: &'r Board,
    issuer: Issuer<'r>,
    account: &'r Address,
    principal: u64,
    /// The flags that each line which is handed on carries of this run's own.
    known: &'r str,
}

impl Run<'_> {
    /// Returns the line that takes the grant at `at` back.
    fn takes_back(&self, at: &Address) -> String {
        format!("skep share --revoke {at} {}", self.known)
    }

    /// Returns the line that lists what the account has shared.
    fn lists(&self) -> String {
        format!("skep share --list {}", self.known)
    }

    /// Returns what is said, in the place of what would settle it, of a board that has halted
    /// with this run's write in doubt (SOURCE-CLIENT-1270).
    fn halted(&self) -> String {
        let list = self.lists();
        format!("The board has halted: it takes no write until it has been started again, and what this run sent may stand then. Before that neither `{list}` nor the same line settles anything. Once it has been started again, `{list}` shows what stands")
    }
}

/// Shares, or privashes, once a yes was given to the statement of just that.
///
/// All that would refuse it is asked first (PUB-3025). The statement is said on every run
/// that goes on, on stderr, also where the line carries the yes (CLIENT-2978). Behind a
/// typed word the whole is made again, and where something of it has changed it is said
/// anew and asked anew.
///
/// # Errors
///
/// [`refused`]'s, and that of a document that is not shared by itself ([`of_a_change`]); a
/// yes that is owed, or that was given to another statement, exit 3 with nothing written;
/// the decline or the abandonment of the confirmation ([`confirm_by`]); what [`tells`]
/// ends with; and the halt a read, or a write stdout refuses, comes to.
fn opens(run: &Run<'_>, reach: &Reach, grantee: &Grantee, yes: Option<&str>) -> Result<(), Stop> {
    let prefix = match reach {
        Reach::Document(d) => d.clone(),
        Reach::WholeAccount => run.account.clone(),
    };
    let (what, reader, answer, act) = match grantee {
        Grantee::Account(reader) => (format!("the share of {} with {reader}", reach_named(reach, &prefix)), format!("--to {reader}"), reader.to_string(), "share"),
        Grantee::Privashed => (format!("the privash of {prefix}"), "--privash".to_string(), prefix.to_string(), "privash"),
    };
    // A document that is refused by itself is told with the line of this very share for
    // what can be shared in its place: another share, which has a statement of its own.
    let faced = |refusal| match refusal {
        Refusal::OfAChange(refused) => of_a_change(refused.said(&|draft| format!("skep share {} --doc {draft} {reader}", run.known))),
        other => refused(other),
    };
    let (mut agreed, mut asked) = (yes.map(str::to_string), false);
    loop {
        let over = match share::may_open(run.board, &run.issuer, &prefix, grantee) {
            Err(Refusal::AlreadyShared(standing)) => return stands_already(&standing),
            asked => asked.map_err(faced)?,
        };
        let mut said = match grantee {
            Grantee::Account(reader) => said_of_a_share(run, reach, &prefix, reader, &over),
            Grantee::Privashed => said_of_a_privash(run, &prefix, &over),
        };
        if let Reach::Document(document) = reach {
            // Next to the sentence that says what is opened, since it says what of it is.
            said.splice(1..1, where_its_words_stand(run.board, run.issuer.token, document)?);
        }
        let digest = share::digest(run.board, run.issuer.account, &prefix, grantee, &over, &said)?;
        let is_agreed = agreed.as_ref() == Some(&digest);
        if !(asked && is_agreed) {
            if asked {
                talk("Since this was said something of it has changed, so nothing was shared. As it is now:");
            }
            said.iter().for_each(talk);
        }
        if !is_agreed {
            let restated = agreed.is_some() && !asked;
            if restated || !has_terminal() {
                let follows = if let KeyState::Revoked(revocation) = &over { Some(revocation.at.to_string()) } else { None };
                let document = json!({
                    "kind": "statement",
                    "outcome": if restated { "restated" } else { "refused" },
                    "act": act,
                    "board": run.board.dialed().to_string(),
                    "account": run.issuer.account,
                    "principal": run.principal,
                    "prefix": prefix.to_string(),
                    "grantee": grantee.text(),
                    "follows": follows,
                    "statement": said,
                    "digest": digest,
                    "next": null,
                });
                data_verbatim(document.to_string().as_bytes())?;
                let why = if restated {
                    format!("nothing was shared: the digest of `--yes` is that of another statement, so something of it has changed since, or it was given to something else. It is as is said above. The yes to exactly that is `--yes={digest}`, on the same line. {PUT_FIRST}")
                } else {
                    format!("nothing was shared: this waits for a yes to what is said above. {PUT_FIRST} At a terminal, answer the question with the address that it names; elsewhere, give `--yes={digest}`, on the same line.")
                };
                return Err(Stop::Ended { said: why, code: 3 });
            }
            confirm_by(&mut Terminal, &mut |line| talk(line), &what, &answer, act)?;
            (agreed, asked) = (Some(digest), true);
            continue;
        }
        match share::share_over(run.board, &run.issuer, &prefix, grantee, &over) {
            // Another run was quicker by a moment: what stands now is said anew.
            Err(Refusal::Moved) => continue,
            Err(Refusal::AlreadyShared(standing)) => return stands_already(&standing),
            Err(Refusal::ClaimedMeanwhile) => {
                let document = json!({"kind": "grant", "at": null, "issuer": run.issuer.account, "prefix": prefix.to_string(), "grantee": grantee.text()});
                return claimed_meanwhile(run, document, "It reads a claimed board then, and signs. What it says is then another statement, since the board is another by its claim: a digest from before is no yes to it, and it waits for a new one");
            }
            made => return tells(run, reach, &made.map_err(faced)?),
        }
    }
}

/// Tells a share that was sent, by what stands once its key was read again (PUB-3032,
/// PUB-1295).
///
/// # Errors
///
/// Where the share opens nothing, exit 3, and where that is not known, exit 3 too.
fn tells(run: &Run<'_>, reach: &Reach, shared: &Shared) -> Result<(), Stop> {
    let found = match &shared.found {
        Ok(found) => found,
        Err(halt) => {
            return match &shared.record {
                Record::Taken { at, .. } => taken_and_not_known(run, shared, at, &format!("its key could not be read again ({})", halt.in_a_line())),
                Record::NotKnown(unanswered) => not_known(run, reach, shared, unanswered, Some(halt)),
            }
        }
    };
    if let Some(standing) = &found.standing {
        return stands(run, reach, shared, standing);
    }
    let same_line = "The same line says what a further share would open, and waits for a yes to that";
    let mut document = sent_json(run, shared);
    document["outcome"] = json!("refused");
    document["opens"] = json!(false);
    document["taken_back_by"] = Value::Null;
    document["next"] = Value::Null;
    let said = match (&shared.record, &found.own, &found.ended) {
        (Record::Taken { at, .. }, Some(GrantState::Revoked { by }), _) => {
            document["taken_back_by"] = json!(by.to_string());
            format!("the board took the record {at}, and this very share was taken back meanwhile, by the record {by}")
        }
        (Record::Taken { at, .. }, Some(GrantState::Inert), ended) => {
            document["counts_for_nothing"] = json!(at.to_string());
            let why = ended.as_ref().map_or_else(String::new, |ended| {
                document["earlier"] = earlier_json(ended);
                format!(": another share of the same landed before it, {}, which was taken back by the record {}", ended.revokes, ended.at)
            });
            format!("the board took the record {at}, and it counts for nothing{why}")
        }
        (Record::Taken { at, .. }, ..) => return taken_and_not_known(run, shared, at, "what the board answers of your shares does not show it"),
        (Record::NotKnown(unanswered), _, Some(ended)) => {
            document["taken_back_by"] = json!(ended.at.to_string());
            document["earlier"] = earlier_json(ended);
            format!(
                "a share of this kind landed, {}, and was taken back, by the record {}. Whether it was this run's is not known: {unanswered}. Where it was not, this run's own may still come in, and would count for nothing",
                ended.revokes, ended.at
            )
        }
        (Record::NotKnown(unanswered), _, None) => return not_known(run, reach, shared, unanswered, None),
    };
    data_verbatim(document.to_string().as_bytes())?;
    Err(Stop::Ended { said: format!("nothing is opened by this: {said}. {same_line}"), code: 3 })
}

/// Tells that the reader reads by `standing`, which was found behind the write, and what is
/// known of this run's own record beside it.
fn stands(run: &Run<'_>, reach: &Reach, shared: &Shared, standing: &Grant) -> Result<(), Stop> {
    let what = reach_named(reach, &standing.prefix);
    talk(match &standing.grantee {
        Grantee::Account(reader) => format!("shared: {reader} reads {what} from now on; the grant is {}", standing.at),
        Grantee::Privashed => format!("the draft is now privashed: every account on this board reads {what}, never a guest; the grant is {}", standing.at),
    });
    let mut document = grant_json(standing);
    document["board"] = json!(run.board.dialed().to_string());
    document["outcome"] = json!("done");
    document["take_back"] = json!(run.takes_back(&standing.at));
    let found = shared.found.as_ref().ok();
    // The grant that stands was made over a later state, so the one before it is over.
    let ended = found.and_then(|found| found.ended.as_ref()).filter(|_| standing.replaces != shared.replaces);
    let before = |ended: &Revocation| format!("An earlier share of the same, {}, was taken back by the record {}, and the grant that stands was made after that", ended.revokes, ended.at);
    match &shared.record {
        Record::Taken { at, .. } if *at == standing.at => {}
        Record::Taken { at, again } => {
            if let Some(GrantState::Revoked { by }) = found.and_then(|found| found.own.as_ref()) {
                talk(format!("the record that this run wrote, {at}, was taken back meanwhile, by the record {by}. The grant that stands was made after that"));
                document["earlier"] = json!({"at": at.to_string(), "taken_back_by": by.to_string()});
            } else {
                document["counts_for_nothing"] = json!(at.to_string());
                let beside = format!("The record that this run wrote, {at}, stands beside it and counts for nothing");
                if let Some(ended) = ended {
                    talk(format!("{beside}. {}", before(ended)));
                    document["earlier"] = earlier_json(ended);
                } else if *again {
                    talk(format!("{beside}. Whether the grant that stands is this run's too, by the first of its two requests, or another's is not known"));
                    document["written_by_this_run"] = Value::Null;
                } else {
                    talk(format!("another run shared it first, and that grant is the one that stands. {beside}"));
                }
            }
        }
        Record::NotKnown(unanswered) => {
            if standing.replaces == shared.replaces {
                talk(format!("whether this run wrote that grant or another did is not known: of what this run sent, {unanswered}. Another record of this run may stand beside it or still come in, and would count for nothing"));
                document["written_by_this_run"] = Value::Null;
            } else {
                // It names a later state than this run's share does, so it is another's.
                talk(format!("another run made that grant. Of what this run sent, {unanswered}. A record of this run may stand beside it or still come in, and would count for nothing"));
                document["written_by_this_run"] = json!(false);
            }
            if let Some(ended) = ended {
                talk(format!("{}. Whether that earlier one was this run's is not known", before(ended)));
                document["earlier"] = earlier_json(ended);
            }
            if unanswered.is_halted() {
                talk("the board has halted: it takes no write until it has been started again, the line that takes the grant back among them");
            }
        }
    }
    talk(format!("to take it back: `{}`. What was read by then stays with whoever read it", run.takes_back(&standing.at)));
    Ok(data_verbatim(document.to_string().as_bytes())?)
}

/// Ends a share that the board took at `at`, where it is not known whether it counts.
fn taken_and_not_known(run: &Run<'_>, shared: &Shared, at: &Address, why: &str) -> Result<(), Stop> {
    let list = run.lists();
    let mut document = sent_json(run, shared);
    document["outcome"] = json!("unknown");
    document["next"] = json!({"command": list, "same": false});
    data_verbatim(document.to_string().as_bytes())?;
    Err(Stop::NotKnown(format!("the board took the record {at}, and whether it counts is not known: {why}. `{list}` shows what stands")))
}

/// Ends a share of which nobody knows whether it was made, with how to be sure that it opens
/// nothing (PUB-1295).
///
/// Whatever this run sent names the state that the share would follow. Once a share over that
/// state was made and taken back, nothing else that names it opens anything (PUB-1270).
fn not_known(run: &Run<'_>, reach: &Reach, shared: &Shared, unanswered: &Unanswered, not_read: Option<&Halt>) -> Result<(), Stop> {
    let what = reach_named(reach, &shared.prefix);
    let opened = match &shared.grantee {
        Grantee::Account(reader) => format!("whether {reader} reads {what} by this share"),
        Grantee::Privashed => format!("whether every account on this board reads {what} by this privash"),
    };
    let list = run.lists();
    let read = match not_read {
        Some(halt) => format!("What you have shared could not be read behind it ({})", halt.in_a_line()),
        None => "No such share was found behind it, which is no proof".to_string(),
    };
    let on = if unanswered.is_halted() {
        run.halted()
    } else {
        format!("What was sent may still come in, and open it then: `{list}` shows it once it has. To be sure that it opens nothing, type the same line once more, which opens it meanwhile, and then take back the grant that it names: `skep share --revoke <grant> {}`", run.known)
    };
    let mut document = sent_json(run, shared);
    document["outcome"] = json!("unknown");
    document["halted"] = json!(unanswered.is_halted());
    document["next"] = json!({"command": list, "same": false});
    data_verbatim(document.to_string().as_bytes())?;
    Err(Stop::NotKnown(format!("{opened} is not known: {unanswered}. {read}. {on}")))
}

/// Ends a run whose board was claimed while it was at work (PUB-3057): nothing was written,
/// and `then` is what the same line does now.
fn claimed_meanwhile(run: &Run<'_>, mut document: Value, then: &str) -> Result<(), Stop> {
    document["board"] = json!(run.board.dialed().to_string());
    document["outcome"] = json!("refused");
    document["claimed_meanwhile"] = json!(true);
    document["next"] = Value::Null;
    data_verbatim(document.to_string().as_bytes())?;
    Err(Stop::Ended { said: format!("nothing was written: the board was claimed while this was at work, and a claimed board takes no such record without its signature. Type the same line again. {then}"), code: 3 })
}

/// Takes a grant back: what that leaves is said first, and nothing is asked
/// (SOURCE-CLIENT-1726).
///
/// # Errors
///
/// [`refused`]'s where the record is no grant, another's or one that counts for nothing.
fn revokes(run: &Run<'_>, at: &Address) -> Result<(), Stop> {
    let Run { board, issuer, account, .. } = run;
    let rest = |grant: &Grant| Rest::of(run, Some(issuer.token), grant);
    // Behind the write no session is needed, and it may have ended (PUB-3050).
    let rest_behind = |grant: &Grant| Rest::of(run, None, grant);
    let Some((grant, state)) = share::grant_at(board, Some(issuer.token), at)? else { return Err(refused(Refusal::NotAGrant(at.clone()))) };
    if grant.issuer != **account {
        return Err(refused(Refusal::NotYours { grant: at.clone(), issuer: Some(grant.issuer) }));
    }
    match state {
        GrantState::Revoked { by } => return revoked_already(run, &Revocation { at: by, revokes: at.clone(), issuer: (*account).clone() }, &grant, &rest(&grant)),
        GrantState::Inert => {
            rest(&grant).said(&grant, run).iter().for_each(talk);
            return Err(refused(Refusal::NotStanding(at.clone())));
        }
        GrantState::Live => {}
    }
    say_revoke(run, &grant, &rest(&grant));
    let revocation = match share::revoke(board, issuer, at) {
        Err(Refusal::AlreadyRevoked { grant: of, by }) => return revoked_already(run, &Revocation { at: by, revokes: of, issuer: (*account).clone() }, &grant, &rest(&grant)),
        Err(Refusal::NotKnown(what)) => return revoke_not_known(run, &grant, &what),
        Err(Refusal::ClaimedMeanwhile) => return claimed_meanwhile(run, unwritten_revocation_json(run, &grant), "It reads a claimed board then, signs, and takes the grant back. Until then the grant stands"),
        made => made.map_err(refused)?,
    };
    talk(keep_clause(&grant));
    // What stands may have changed since it was read before the write, so it is read again;
    // and where it is not, that is what is said.
    let after = rest_behind(&grant);
    after.said(&grant, run).iter().for_each(talk);
    let mut document = revocation_json(&revocation, &grant);
    document["board"] = json!(board.dialed().to_string());
    document["outcome"] = json!("done");
    document["still_open_by"] = after.at();
    data_verbatim(document.to_string().as_bytes())?;
    Ok(())
}

/// Ends a revoke of which nobody knows whether it was made (PUB-1295).
///
/// What was said ahead of the write speaks of the grant as ended, so it is said outright that
/// it may not be.
///
/// # Errors
///
/// Always: exit 3, `unknown`.
fn revoke_not_known(run: &Run<'_>, grant: &Grant, what: &NotKnown) -> Result<(), Stop> {
    let (list, unanswered) = (run.lists(), &what.unanswered);
    let rest = match &what.not_read {
        Some(halt) => Rest::NotRead(halt.clone()),
        None => Rest::of(run, None, grant),
    };
    rest.said(grant, run).iter().for_each(talk);
    let on = if unanswered.is_halted() {
        run.halted()
    } else {
        format!("The revoke may still come in: `{list}` shows it once it has. The same line can be typed again, and does no harm: it takes the grant back where it still stands")
    };
    let mut document = unwritten_revocation_json(run, grant);
    document["outcome"] = json!("unknown");
    // The grant itself may be open still, so no list of the others is the whole.
    document["still_open_by"] = Value::Null;
    document["halted"] = json!(unanswered.is_halted());
    document["next"] = json!({"command": list, "same": false});
    data_verbatim(document.to_string().as_bytes())?;
    Err(Stop::NotKnown(format!("whether the grant {} is taken back is not known: {unanswered}. {} may be reading {} by it still, whatever is said above of its end. {on}", grant.at, reader_named(grant), grant.prefix)))
}

/// What is known, beside one grant, of the others by which its reader still reads what it
/// was over.
enum Rest {
    /// Each of them.
    Read(Vec<Grant>),
    /// What else the account has shared could not be read, so none is known to stand, and
    /// none is known not to (PUB-2964).
    NotRead(Halt),
}

impl Rest {
    /// Reads it for the account at work, under its session where `token` is given.
    fn of(run: &Run<'_>, token: Option<&Token>, grant: &Grant) -> Rest {
        share::issued(run.board, token, run.issuer.account).map_or_else(Rest::NotRead, |issued| Rest::Read(others_that_stand(grant, issued)))
    }

    /// Returns what is said of it, a line each.
    fn said(&self, grant: &Grant, run: &Run<'_>) -> Vec<String> {
        match self {
            Rest::Read(others) => others.iter().map(|other| format!("another grant over the same stands: {}, by which {} still reads {}. To take that one back: `{}`", other.at, reader_named(other), other.prefix, run.takes_back(&other.at))).collect(),
            Rest::NotRead(halt) => vec![format!(
                "what else you have shared could not be read ({}), so it is not known whether another grant lets {} read {}. `skep share --list {}` shows each, once the board answers it",
                halt.in_a_line(),
                reader_named(grant),
                grant.prefix,
                run.known
            )],
        }
    }

    /// Returns their addresses for a script; `null`, and never an empty list, where they
    /// are not known.
    fn at(&self) -> Value {
        match self {
            Rest::Read(others) => json!(others.iter().map(|other| other.at.to_string()).collect::<Vec<_>>()),
            Rest::NotRead(_) => Value::Null,
        }
    }
}

/// Returns each other grant of `issued` that stands over the same thing for the reader of
/// `grant`: one to them, one to every account, and, where `grant` is to every account,
/// each to one of them (PUB-3024, in part).
fn others_that_stand(grant: &Grant, issued: Vec<(Grant, GrantState)>) -> Vec<Grant> {
    let is_another = |(other, state): &(Grant, GrantState)| {
        *state == GrantState::Live && other.at != grant.at && other.prefix == grant.prefix && (other.grantee == grant.grantee || other.grantee == Grantee::Privashed || grant.grantee == Grantee::Privashed)
    };
    issued.into_iter().filter(is_another).map(|(other, _)| other).collect()
}

/// Answers a share of what is shared so already: nothing was written, and the grant
/// that stands is the answer (CLIENT-2228).
fn stands_already(standing: &Grant) -> Result<(), Stop> {
    talk(Refusal::AlreadyShared(Box::new(standing.clone())).to_string());
    let mut document = grant_json(standing);
    document["outcome"] = json!("unchanged");
    Ok(data_verbatim(document.to_string().as_bytes())?)
}

/// Answers a revoke of what was revoked before, as [`stands_already`] does, and names each
/// other grant by which its reader still reads, as far as `rest` knows them.
fn revoked_already(run: &Run<'_>, standing: &Revocation, grant: &Grant, rest: &Rest) -> Result<(), Stop> {
    talk(Refusal::AlreadyRevoked { grant: standing.revokes.clone(), by: standing.at.clone() }.to_string());
    rest.said(grant, run).iter().for_each(talk);
    let mut document = revocation_json(standing, grant);
    document["outcome"] = json!("unchanged");
    document["still_open_by"] = rest.at();
    Ok(data_verbatim(document.to_string().as_bytes())?)
}

/// Answers `--list`: what the account shared, and what is shared with it.
///
/// It also answers what any account on this board reads by privash — the
/// three reads, one JSON document, the custody note beside it (PUB-5.4). The
/// three stand apart: one that cannot be read is `null` and named under
/// `not_read`, and the other two are given whole.
///
/// # Errors
///
/// Where a list was not read, the halt its read came to, said with the list's
/// name, by that halt's own exit, once the others are given; where none of the
/// three was, the first's, with no document: the board answers nothing. And the
/// halt a write stdout refuses comes to.
fn list(run: &Run<'_>) -> Result<(), Stop> {
    let Run { board, issuer: Issuer { token, .. }, account, .. } = run;
    let issued = share::issued(board, Some(token), &account.to_string());
    let held = share::held(board, token, &account.to_string());
    let privashed = share::privashed(board, Some(token));
    let (issued, held, privashed) = match (issued, held, privashed) {
        (Err(halt), Err(_), Err(_)) => return Err(Stop::Halt(halt)),
        lists => lists,
    };
    let counted = [
        issued.as_ref().ok().map(|issued| {
            let live = issued.iter().filter(|(_, s)| *s == GrantState::Live).count();
            format!("{} grant record{} issued from {account}, {live} live", issued.len(), if issued.len() == 1 { "" } else { "s" })
        }),
        held.as_ref().ok().map(|held| format!("{} held", held.len())),
        privashed.as_ref().ok().map(|privashed| format!("{} prefix{} privashed on this board", privashed.len(), if privashed.len() == 1 { "" } else { "es" })),
    ];
    talk(counted.into_iter().flatten().collect::<Vec<_>>().join("; "));
    for (grant, _) in issued.iter().flatten().filter(|(grant, state)| *state == GrantState::Live && names_a_long_one(grant)) {
        talk(format!("the grant {} names an address with a number too long for any account or document to have, so nothing is there. The grant stands all the same. To take it back: `{}`", grant.at, run.takes_back(&grant.at)));
    }
    talk(CUSTODY_NOTE);
    let mut document = json!({
        "issued": issued.as_ref().ok().map(|issued| issued.iter().map(|(g, s)| issued_json(run, g, s)).collect::<Vec<_>>()),
        "held": held.as_ref().ok().map(|held| held.iter().map(grant_json).collect::<Vec<_>>()),
        "privashed": privashed.as_ref().ok().map(|privashed| privashed.iter().map(privashed_json).collect::<Vec<_>>()),
    });
    let not_read: Vec<(&str, &str, Halt)> = [
        ("issued", "what you have shared", issued.err()),
        ("held", "what is shared with you", held.err()),
        ("privashed", "what is open to every account on this board", privashed.err()),
    ]
    .into_iter()
    .filter_map(|(list, what, halt)| Some((list, what, halt?)))
    .collect();
    if !not_read.is_empty() {
        document["not_read"] = not_read.iter().map(|(list, _, halt)| json!({"list": list, "why": halt.in_a_line()})).collect();
    }
    data_verbatim(document.to_string().as_bytes())?;
    for (_, what, halt) in &not_read {
        talk(format!("the list of {what} could not be read, and is not in the answer. That is not to say that it is empty: {}", halt.in_a_line()));
    }
    not_read.into_iter().next().map_or(Ok(()), |(_, _, halt)| Err(Stop::Halt(halt)))
}

/// Returns whether a grant names an address longer than this client holds, at which
/// nothing stands.
fn names_a_long_one(grant: &Grant) -> bool {
    !is_held(&grant.prefix) || grant.grantee.account().is_some_and(|reader| !is_held(reader))
}

/// Returns what a share reaches, as the talk names it.
fn reach_named(reach: &Reach, prefix: &Address) -> String {
    match reach {
        Reach::Document(d) => d.to_string(),
        Reach::WholeAccount => format!("everything under {prefix} that is yours"),
    }
}

/// Returns, of one file's draft in a private tree, which draft holds its words
/// (TREE-RECORD-1753); of any other document, nothing.
///
/// # Errors
///
/// Returns the halt of a read that failed: whether the grant opens anything is
/// then not known, and nothing was written.
fn where_its_words_stand(board: &Board, token: &Token, document: &Address) -> Result<Option<String>, Halt> {
    let kept = home::words_of(&mut Reader::new(board, Some(token)), &document.to_string()).map_err(|refusal| match refusal {
        Unread::Halt(halt) => halt,
        refusal => Halt::face("whether this draft holds its own words is not known", refusal.to_string(), "nothing was written; run the same line again"),
    })?;
    Ok(kept.map(|home::Kept { tree, record }| {
        format!(
            "{document} is one file of the private tree {tree}, and holds no words of its own: they stand in the draft {record}, with those of every other file. Whoever may read {document} alone reads none of them; to let someone read the files, share {record}, and {tree} with it"
        )
    }))
}

/// What is said of secrets before one draft is opened, to one account or to
/// every account: that nothing looked for one (PUB-2842, PUB-2972).
const UNSEARCHED: &str = "skep has not looked through this draft for secrets, nor through its past";

/// The same, before a whole account is opened to one account.
const UNSEARCHED_ACCOUNT: &str = "skep has looked through none of these drafts for secrets, nor through their past, and will look through none you write there later";

/// Says under which account a share is written.
fn by_whom(run: &Run<'_>) -> String {
    format!("it is shared by the account {}, as principal {}, and stands under its name", run.issuer.account, run.principal)
}

/// Returns the share gesture's statement (PUB-5.29), a line each.
///
/// It opens with one sentence that says what is opened, to whom, on which board and until
/// when (PUB-2204), and then under which account. Then come the record at its rung, the history, that nothing
/// was looked through for secrets, the revocation, the act with its repeated
/// form, the arrival, the key-loss clause, the custody note, and the re-share
/// where the key's latest record is a revocation. The grantee is echoed by
/// address alone.
fn said_of_a_share(run: &Run<'_>, reach: &Reach, prefix: &Address, grantee: &Address, before: &KeyState) -> Vec<String> {
    let who = grantee.to_string();
    let board = run.board.dialed();
    let opened = match reach {
        Reach::Document(d) => format!("This opens the document {d}, as it stands and with whatever is written in it later, to {who}, on the board {board}, until you withdraw the share."),
        Reach::WholeAccount => format!("This opens everything under {prefix} that is yours, each draft that you have there now and each that you write there later, to {who}, on the board {board}, until you withdraw the share."),
    };
    let mut said = vec![opened, by_whom(run)];
    said.push(format!("sharing with {who}"));
    said.push(match reach {
        Reach::Document(d) => format!("this share goes on the public record, permanently: {who} may read {d} — the record names you both, and nothing removes it"),
        Reach::WholeAccount => format!(
            "this share goes on the public record, permanently: {who} may read everything under {prefix} that is yours — every draft you have there now, every draft you write there later, and the records this board keeps for you under it"
        ),
    });
    said.push("sharing a document shares its retained history: every revision, removed text included, with each commit's time and device, back to this board's floor — history from before this share included".to_string());
    said.push(match reach {
        Reach::Document(_) => UNSEARCHED.to_string(),
        Reach::WholeAccount => UNSEARCHED_ACCOUNT.to_string(),
    });
    said.push(format!("revoking withdraws future delivery alone: it never removes the record, and it never takes back what {who}'s client has already fetched"));
    said.push(format!(
        "{who} can publish what they read: a published fork discloses this draft's arrangement permanently, and revoking does not reach it; they need not publish — a private copy of their own, shared with every account, discloses the same, and only they can withdraw that; they can re-create the links homed in this document on a page of their own, which makes its link structure public at the documents those links name, permanently; and they can do that repeatedly, for as long as they hold access, the series showing how this draft was shaped"
    ));
    said.push(format!("{who} is not notified: their client finds this grant by its own discovery read, at its next poll"));
    said.push("only you can revoke this share, and only while you hold a key: if you lose every key, it stays shared, as it is, forever".to_string());
    said.push(CUSTODY_NOTE.to_string());
    if let Some(owner) = agent_space_of(grantee) {
        said.push(format!("{who} is in {owner}'s agent space: this share reaches whoever controls that agent, and its operator"));
    }
    if let KeyState::Revoked(r) = before {
        said.push(format!(
            "you revoked this share before (the revocation at {}); this shares it again, as a fresh grant beside the old one — the earlier grant and its revocation stay on the record",
            r.at
        ));
    }
    said
}

/// Returns the privash's statement (PUB-5.108–5.111), a line each.
///
/// It opens as a share's does (PUB-2204). It is in the future tense, with PUB-5.29's clauses at any-principal:
/// every account on this board and never a guest, still a draft with
/// changes attributed, the record, the history as everything this board
/// retains, that nothing was looked through for secrets, revoking and the
/// dead reference (R59), the act, the arrival, the key-loss clause, the
/// custody note, and the re-privash where the key's latest record is a
/// revocation.
fn said_of_a_privash(run: &Run<'_>, document: &Address, before: &KeyState) -> Vec<String> {
    let opened = format!("This opens the draft {document}, as it stands and with whatever is written in it later, to every account on the board {}, those that join later among them and never a guest, until you withdraw it.", run.board.dialed());
    let mut said = vec![opened, by_whom(run)];
    said.push(format!("{document} will be privashed: every account on this board can read it, including accounts that join later — never a guest"));
    said.push("it stays a draft you may keep changing, and readers see your changes as yours; to change it past recognition without that, privash a new draft and revoke this one".to_string());
    said.push(format!("this goes on the public record, permanently: every account on this board, {document} — and your name is on it where theirs is not"));
    said.push("sharing it shares its retained history: every revision, removed text included, with each commit's time and device — everything this board retains, never forever".to_string());
    said.push(UNSEARCHED.to_string());
    said.push("revoking stops future reads and takes back nothing already fetched; any document that links to or quotes it then shows a dead reference in its place — those who linked to it may complain to you, and that is a matter for private recourse".to_string());
    said.push(
        "any account on this board can publish what it reads: a published fork discloses this draft's arrangement permanently, and revoking does not reach it; a private copy of their own shared with every account discloses the same, and only that account can withdraw it; any of them can re-create the links homed in this document on a page of their own, which makes its link structure public at the documents those links name, permanently; and any of them can do that repeatedly, for as long as this stands"
            .to_string(),
    );
    said.push("nobody is notified: each client finds this by its own discovery read, at its next poll".to_string());
    said.push("only you can revoke it, and only while you hold a key: if you lose every key, it stays privashed, as it is, forever".to_string());
    said.push(format!("every account includes agents, and {CUSTODY_NOTE}"));
    if let KeyState::Revoked(r) = before {
        said.push(format!("you revoked this before (the revocation at {}); this privashes it again, as a fresh grant beside the old one", r.at));
    }
    said
}

/// Returns who a grant names, as the revoke's talk says it.
fn reader_named(grant: &Grant) -> String {
    match &grant.grantee {
        Grantee::Account(a) => a.to_string(),
        Grantee::Privashed => "every account on this board".to_string(),
    }
}

/// Says the revoke's statement before the act (PUB-5.14).
///
/// It names the board, the second permanent record, and what the reader keeps
/// (PUB-5.110). It says of this one grant that it opens nothing from then on, and names
/// each other grant over the same thing by which the reader reads on (PUB-3024).
fn say_revoke(run: &Run<'_>, grant: &Grant, rest: &Rest) {
    let who = reader_named(grant);
    talk(format!("This takes the grant {} back, by which {who} reads {}, on the board {}. It is taken back by the account {}, as principal {}.", grant.at, grant.prefix, run.board.dialed(), run.issuer.account, run.principal));
    talk(format!("revoking deposits a second permanent public record here, naming {who}: the share and its withdrawal both stay on the record, permanently"));
    talk(format!(
        "it withdraws future delivery alone: {who} keeps what their client has already fetched, and whatever they re-inserted as their own bytes or published as a fork stays theirs — this grant opens nothing of {} from the next read on",
        grant.prefix
    ));
    if grant.grantee == Grantee::Privashed {
        talk("any document that links to or quotes it then shows a dead reference in its place");
    }
    talk(CUSTODY_NOTE);
    rest.said(grant, run).iter().for_each(talk);
}

/// Returns what the reader keeps, said after the revocation landed (PUB-5.110).
fn keep_clause(grant: &Grant) -> String {
    format!(
        "revoked: the grant {}, by which {} read {}, opens nothing from now on; they keep what their client already fetched, and the share and this revocation both stand on the record",
        grant.at,
        reader_named(grant),
        grant.prefix
    )
}

/// Asks the typed confirmation of `person`, saying each wrong answer by `say`.
///
/// A wrong answer is asked again, three times in all. It is never shown back: a seed can
/// be pasted at any prompt, and what the act names is all the person needs (SP-15).
///
/// # Errors
///
/// Returns the end of the run on `no`, `n` or an empty answer, and
/// after the third wrong one, each as it was; and a halt where the confirmation is not
/// answered, the act abandoned.
pub(super) fn confirm_by(person: &mut dyn Person, say: &mut dyn FnMut(String), what: &str, expected: &str, act: &str) -> Result<(), Stop> {
    let declined = |why: &str| Err(Stop::Halt(Halt::face(format!("the {act} was declined: nothing was written"), why, "run it again when ready")));
    for _ in 0..3 {
        let typed = person
            .confirm_typed(Consent(Confirmation { text: format!("CONFIRM {what}"), expected: expected.to_string() }))
            .map_err(|_| Halt::face(format!("the {act} was abandoned"), "the confirmation was not answered", "run it again when ready; nothing was written"))?;
        let typed = typed.trim();
        if typed == expected {
            return Ok(());
        }
        if typed.is_empty() {
            return declined("no yes was given: the answer was empty");
        }
        if typed == "no" || typed == "n" {
            return declined("the typed answer was `no`");
        }
        say(format!("the answer is not what this act names ({expected}); type that, or `no`"));
    }
    declined("no yes was given: three answers were typed, and none was what this act names")
}

/// Returns the stop of a share of the draft that holds the new words of changes that are
/// not handed in, `said` in this command's own lines (CHANGE-SETS-1363).
///
/// It is this client's own refusal, the board having refused nothing: it ends 3.
fn of_a_change(said: String) -> Stop {
    Stop::Ended { said, code: 3 }
}

/// Returns the stop a library refusal comes to.
///
/// A halt the library faced keeps its own code; every typed refusal is told under
/// a code named for it, the act that would help among its words, and ends 1 only
/// where the board gave it ([`refused_under`]).
fn refused(r: Refusal) -> Stop {
    let code = match &r {
        Refusal::Halt(_) => "",
        Refusal::OfAChange(refused) => return of_a_change(refused.to_string()),
        Refusal::AlreadyShared(_) => "already_shared",
        Refusal::Moved => "moved",
        Refusal::NotAPrefix(_) | Refusal::AVersion { .. } => "not_a_prefix",
        Refusal::NotADocument(_) => "not_a_document",
        Refusal::NotADraft(_) => "not_a_draft",
        Refusal::NoSuchDocument(_) => "doc_not_registered",
        Refusal::NotOwner { .. } | Refusal::NotYours { .. } => "not_owner",
        Refusal::NoSuchAccount(_) => "not_an_account",
        Refusal::ToYourself(_) => "to_yourself",
        Refusal::NotAGrant(_) => "not_a_grant",
        Refusal::AlreadyRevoked { .. } => "already_revoked",
        Refusal::NotStanding(_) => "not_standing",
        Refusal::NeedsSignedSession => "signed_session_required",
        Refusal::ClaimedMeanwhile => "claimed_meanwhile",
        Refusal::TakenBack { .. } => "taken_back",
        Refusal::NotKnown(what) => return Stop::NotKnown(what.to_string()),
    };
    match r {
        Refusal::Halt(h) => Stop::Halt(h),
        other => refused_under(code, other.to_string()),
    }
}

/// Returns a grant as the JSON carries it.
///
/// It carries its address, issuer, prefix, grantee (`privashed` at the
/// any-principal grant) and `replaces`; and, only where the grant reaches less
/// than the prefix, what of it, as `opens`.
fn grant_json(g: &Grant) -> Value {
    let mut v = json!({
        "kind": "grant",
        "at": g.at.to_string(),
        "issuer": g.issuer.to_string(),
        "prefix": g.prefix.to_string(),
        "grantee": g.grantee.text(),
        "replaces": g.replaces.as_ref().map(ToString::to_string),
    });
    if let Some(opens) = &g.opens {
        v["opens"] = json!(opens.to_string());
    }
    v
}

/// Returns a share that was sent as the JSON carries it: a grant's, its address `null` where
/// the run was not given it, with the board.
fn sent_json(run: &Run<'_>, shared: &Shared) -> Value {
    json!({
        "kind": "grant",
        "at": match &shared.record {
            Record::Taken { at, .. } => Some(at.to_string()),
            Record::NotKnown(_) => None,
        },
        "issuer": shared.issuer.to_string(),
        "prefix": shared.prefix.to_string(),
        "grantee": shared.grantee.text(),
        "replaces": shared.replaces.as_ref().map(ToString::to_string),
        "board": run.board.dialed().to_string(),
    })
}

/// Returns a share of the same that was taken back, with the record that did.
fn earlier_json(ended: &Revocation) -> Value {
    json!({"at": ended.revokes.to_string(), "taken_back_by": ended.at.to_string()})
}

/// Returns an issued grant with its state.
///
/// The state is `live`, `revoked` with `revoked_by`, or `inert`. A live one that
/// names an address longer than this client holds has the line that takes it
/// back, `take_back`, as the answer to a share has it: whoever finds one did not
/// write it (PUB-2965).
fn issued_json(run: &Run<'_>, g: &Grant, state: &GrantState) -> Value {
    let mut v = grant_json(g);
    let (name, by) = match state {
        GrantState::Live => ("live", None),
        GrantState::Revoked { by } => ("revoked", Some(by.to_string())),
        GrantState::Inert => ("inert", None),
    };
    v["state"] = Value::from(name);
    v["revoked_by"] = by.map_or(Value::Null, Value::from);
    if *state == GrantState::Live && names_a_long_one(g) {
        v["take_back"] = json!(run.takes_back(&g.at));
    }
    v
}

/// Returns a revocation as the JSON carries it, with the grant it withdrew.
fn revocation_json(r: &Revocation, g: &Grant) -> Value {
    json!({
        "kind": "revocation",
        "at": r.at.to_string(),
        "revokes": r.revokes.to_string(),
        "issuer": r.issuer.to_string(),
        "prefix": g.prefix.to_string(),
        "grantee": g.grantee.text(),
    })
}

/// Returns a revocation of `g` that is not known to stand, with the board.
fn unwritten_revocation_json(run: &Run<'_>, g: &Grant) -> Value {
    json!({
        "kind": "revocation",
        "at": null,
        "revokes": g.at.to_string(),
        "issuer": g.issuer.to_string(),
        "prefix": g.prefix.to_string(),
        "grantee": g.grantee.text(),
        "board": run.board.dialed().to_string(),
    })
}

/// Returns one privashed prefix with its issuers.
fn privashed_json(p: &Privashed) -> Value {
    json!({"prefix": p.prefix.to_string(), "issuers": p.issuers.iter().map(ToString::to_string).collect::<Vec<_>>()})
}
