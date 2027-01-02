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
//! nothing, of the caller's own account or, with an account beside it, of that one. Every usage form is refused before any socket opens (§2.3's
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
//! PUB-5.108–5.111 at the privash; CLIENT-2241): six paragraphs, always ([`statement`]).
//! Beside each address of a draft of the caller's stands its first line, and beside each
//! reader's the name that their first device key was given (PUB-3031), before the act and
//! behind it. What of these could not be read is said, and the act goes on.
//!
//! The yes is the address that the act names, typed at a terminal behind the statement, or
//! `--yes=<digest>`, the digest of the statement (`skep_client::share::digest`;
//! SOURCE-CLIENT-1291). It covers all of the statement but what stands in brackets beside an
//! address, the board by its chain and its address, and the withdrawal that the share
//! follows. The statement names each withdrawal of another share that this one would undo,
//! wider, narrower or with everybody. So a line from before any of them carries the digest
//! of another statement, and opens nothing (PUB-1293). Off a terminal with no yes the statement is the answer, and the line
//! ends 3 with nothing written. A bare `--yes` names no statement, and ends 2
//! (SOURCE-CLIENT-1294). The statement is said on stderr on every run that goes on to the
//! act, also where the line carries the yes (CLIENT-2978).
//!
//! What would refuse the share is asked before any of it is said (PUB-3025): a published
//! document, which everybody has (PUB-1294), and another account's draft, with the line for
//! that account to run, among it. Behind the yes everything that the statement names of other
//! shares is looked at once more, and where any of it has come or gone nothing is written
//! (PUB-3030). One gap stays: a wider or a narrower share that is taken back between that last
//! look and the write is passed over, and the reader is let in. What is told behind the write
//! is what stands once its key was read again (PUB-3032).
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
//! grant that it opens nothing from now on, and names everything by which the reader reads
//! on ([`left`]), before the write, behind it, and where nothing is written (PUB-3024). No person
//! door: the command runs without a terminal. No line that it gives carries a yes.
//! It needs the one grant that it takes back and no other: where the board answers that
//! one and not the rest, the grant is taken back all the same, and what was not read is said
//! to be not known, never that the reader reads no further (PUB-2964). `still_open_by` is
//! then `null`, and never an empty list.
//!
//! **The lists** are [`list`]'s. That of another account opens no session and needs no key.
//!
//! **The draft that holds the new words of one's changes** is shared with nobody by
//! itself (CHANGE-SETS-1418): it holds those of every change of the project that is not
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
//! reaches less than it names says what, as `opens`. A share that stands already, and a revoke of what was revoked
//! before, write nothing, answer what stands with `outcome` `unchanged`, and end
//! 0. A share that is done gives the line that takes it back, `take_back`. Where a yes is
//! owed the document is the statement, with its `digest`. The board's refusal is exit 1; the library's own, and a halt, 3.

use serde_json::{json, Value};
use skep_address::{Address, Level};
use skep_client::address::{is_held, parse_address};
use skep_client::board::{Board, Token};
use skep_client::ceremony::handshake::Session;
use skep_client::halt::Halt;
use skep_client::person::{Confirmation, Consent, Person};
use skep_client::share::shown::Labels;
use skep_client::share::{self, in_one_line, Grant, GrantState, Grantee, Issuer, KeyState, NotKnown, Record, Refusal, Revocation, Shared, Unanswered, CUSTODY_NOTE};
use skep_client::sign::Signer;
use skep_client::tree::home;
use skep_client::tree::read::{Reader, Refusal as Unread};

use self::left::{Left, When};
use self::statement::{beside, statement, KEY_NAME_NOTE};
use super::settled::{Acting, SignedIn};
use super::{closed, data_verbatim, has_terminal, refused_under, talk, Stop};
use crate::args::{CommandLine, Usage, GIVEN_WITH_IT};
use crate::terminal::Terminal;

mod left;
mod list;
mod statement;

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
    /// The lists, writing nothing: the caller's own, or that of the account named.
    List {
        of: Option<Address>,
    },
}

pub fn share(c: &CommandLine) -> Result<(), Stop> {
    let act = Act::of(c)?;
    let acting = Acting::of(c)?;
    if let Act::List { of: Some(account) } = &act {
        return list::of_another(&acting.board, account);
    }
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
        let of = c.operand().map(|account| address("--list", account)).transpose()?;
        if c.switch("--list") {
            return Ok(Act::List { of });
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
        Act::List { .. } => list::own(&Run { board, issuer, account: &account, principal, known }),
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
        Grantee::Account(reader) => (format!("the share of {} with {reader}", if let Reach::WholeAccount = reach { format!("everything of yours under {prefix}") } else { prefix.to_string() }), format!("--to {reader}"), reader.to_string(), "share"),
        Grantee::Privashed => (format!("the privash of {prefix}"), "--privash".to_string(), prefix.to_string(), "privash"),
    };
    // A document that is refused by itself is told with the line of this very share for
    // what can be shared in its place: another share, which has a statement of its own.
    let faced = |refusal| match refusal {
        Refusal::OfAChange(refused) => of_a_change(refused.said(&|draft| format!("skep share {} --doc {draft} {reader}", run.known))),
        Refusal::NotOwner { prefix, owner: Some(owner) } => for_its_owner(run, prefix, owner, grantee, &reader),
        other => refused(other),
    };
    let labels = Labels::new(run.board, Some(run.issuer.token));
    let (mut agreed, mut asked) = (yes.map(str::to_string), false);
    loop {
        let over = match share::may_open(run.board, &run.issuer, &prefix, grantee) {
            Err(Refusal::AlreadyShared(standing)) => return stands_already(&standing, &labels),
            asked => asked.map_err(faced)?,
        };
        let told = statement(run, &labels, reach, &prefix, grantee, &over)?;
        let digest = share::digest(run.board, run.issuer.account, &prefix, grantee, &over.key, &told.sworn)?;
        let is_agreed = agreed.as_ref() == Some(&digest);
        if !(asked && is_agreed) {
            if asked {
                talk("Since this was said something of it has changed, so nothing was shared. As it is now:");
            }
            // A line apart, so that six long ones read as six.
            told.said.iter().for_each(|paragraph| talk(format!("{paragraph}\n")));
        }
        if !is_agreed {
            let restated = agreed.is_some() && !asked;
            if restated || !has_terminal() {
                let follows = if let KeyState::Revoked(revocation) = &over.key { Some(revocation.at.to_string()) } else { None };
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
                    "statement": told.said,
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
            Err(Refusal::AlreadyShared(standing)) => return stands_already(&standing, &labels),
            Err(Refusal::ClaimedMeanwhile) => {
                let document = json!({"kind": "grant", "at": null, "issuer": run.issuer.account, "prefix": prefix.to_string(), "grantee": grantee.text()});
                return claimed_meanwhile(run, document, "It reads a claimed board then, and signs. What it says is then another statement, since the board is another by its claim: a digest from before is no yes to it, and it waits for a new one");
            }
            made => return tells(run, reach, &made.map_err(faced)?, &labels.with_no_session()),
        }
    }
}

/// Tells a share that was sent, by what stands once its key was read again (PUB-3032,
/// PUB-1295).
///
/// # Errors
///
/// Where the share opens nothing, exit 3, and where that is not known, exit 3 too.
fn tells(run: &Run<'_>, reach: &Reach, shared: &Shared, labels: &Labels<'_>) -> Result<(), Stop> {
    let found = match &shared.found {
        Ok(found) => found,
        Err(halt) => {
            return match &shared.record {
                Record::Taken { at, .. } => taken_and_not_known(run, shared, at, &format!("its key could not be read again ({})", halt.in_a_line())),
                Record::NotKnown(unanswered) => not_known(run, reach, shared, unanswered, Some(halt), labels),
            }
        }
    };
    if let Some(standing) = &found.standing {
        return stands(run, reach, shared, standing, labels);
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
        (Record::NotKnown(unanswered), _, None) => return not_known(run, reach, shared, unanswered, None, labels),
    };
    data_verbatim(document.to_string().as_bytes())?;
    Err(Stop::Ended { said: format!("nothing is opened by this: {said}. {same_line}"), code: 3 })
}

/// Tells that the reader reads by `standing`, which was found behind the write, and what is
/// known of this run's own record beside it.
fn stands(run: &Run<'_>, reach: &Reach, shared: &Shared, standing: &Grant, labels: &Labels<'_>) -> Result<(), Stop> {
    let what = reach_named(reach, &standing.prefix, labels);
    talk(match &standing.grantee {
        Grantee::Account(reader) => format!("shared: {} reads {what} from now on; the grant is {}", beside(labels, reader), standing.at),
        Grantee::Privashed => format!("the draft is now privashed: every account on this board reads {what}, never a guest; the grant is {}", standing.at),
    });
    if standing.grantee.account().is_some_and(|reader| in_one_line(reader, run.account)) {
        talk("they read it before this too, with no share, since their account stands on one line with yours, above or beneath it: no revoke ends that");
    }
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
fn not_known(run: &Run<'_>, reach: &Reach, shared: &Shared, unanswered: &Unanswered, not_read: Option<&Halt>, labels: &Labels<'_>) -> Result<(), Stop> {
    let what = reach_named(reach, &shared.prefix, labels);
    let opened = match &shared.grantee {
        Grantee::Account(reader) => format!("whether {} reads {what} by this share", beside(labels, reader)),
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
/// It needs the one grant that it ends. All else that it reads is for what it says, and
/// what of that fails is said to be not known (PUB-2964).
///
/// # Errors
///
/// [`refused`]'s where the record is no grant, another's or one that counts for nothing, of
/// which a document tells what its reader still reads by all the same.
fn revokes(run: &Run<'_>, at: &Address) -> Result<(), Stop> {
    let Run { board, issuer, account, .. } = run;
    let Some((grant, state)) = share::grant_at(board, Some(issuer.token), at)? else { return Err(refused(Refusal::NotAGrant(at.clone()))) };
    if grant.issuer != **account {
        return Err(refused(Refusal::NotYours { grant: at.clone(), issuer: Some(grant.issuer) }));
    }
    let labels = Labels::new(board, Some(issuer.token));
    let left = Left::of(run, Some(issuer.token), &grant);
    match state {
        GrantState::Revoked { by } => return revoked_already(run, &Revocation { at: by, revokes: at.clone(), issuer: (*account).clone() }, &grant, &left, &labels),
        GrantState::Inert => {
            left.said(run, &grant, &labels, When::Now).iter().for_each(talk);
            let mut document = unwritten_revocation_json(run, &grant);
            document["outcome"] = json!("refused");
            left.told(run, &mut document);
            data_verbatim(document.to_string().as_bytes())?;
            return Err(refused(Refusal::NotStanding(at.clone())));
        }
        GrantState::Live => {}
    }
    say_revoke(run, &grant, &labels);
    left.said(run, &grant, &labels, When::Ahead).iter().for_each(talk);
    let made = share::revoke(board, issuer, at);
    // Behind the write no session is needed, and it may have ended (PUB-3050).
    let labels = labels.with_no_session();
    let revocation = match made {
        Err(Refusal::AlreadyRevoked { grant: of, by }) => return revoked_already(run, &Revocation { at: by, revokes: of, issuer: (*account).clone() }, &grant, &Left::of(run, Some(issuer.token), &grant), &labels),
        Err(Refusal::NotKnown(what)) => return revoke_not_known(run, &grant, &what, &labels),
        Err(Refusal::ClaimedMeanwhile) => return claimed_meanwhile(run, unwritten_revocation_json(run, &grant), "It reads a claimed board then, signs, and takes the grant back. Until then the grant stands"),
        made => made.map_err(refused)?,
    };
    talk(keep_clause(&grant, &labels));
    // What stands may have changed since it was read before the write, so it is read again;
    // and where it is not, that is what is said.
    let after = behind(run, &grant);
    after.said(run, &grant, &labels, When::Now).iter().for_each(talk);
    says_no_further(run, &grant, &after);
    let mut document = revocation_json(&revocation, &grant);
    document["board"] = json!(board.dialed().to_string());
    document["outcome"] = json!("done");
    after.told(run, &mut document);
    data_verbatim(document.to_string().as_bytes())?;
    Ok(())
}

/// Reads what is left behind a write. A published document is read by everybody, a draft by
/// no guest, so each of these reads answers under no session.
fn behind(run: &Run<'_>, grant: &Grant) -> Left {
    Left::of(run, None, grant)
}

/// Says that the reader reads no further, where that is known.
fn says_no_further(run: &Run<'_>, grant: &Grant, left: &Left) {
    if left.is_none() {
        talk(match &grant.grantee {
            Grantee::Account(reader) => format!("no other way in is left: {reader} reads no further in it. That is of this one account: `{}` shows each other share of yours", run.lists()),
            Grantee::Privashed => "no other way in is left: no account but yours reads any further in it".to_string(),
        });
    }
}

/// Ends a revoke of which nobody knows whether it was made (PUB-1295).
///
/// What was said ahead of the write speaks of the grant as ended, so it is said outright that
/// it may not be.
///
/// # Errors
///
/// Always: exit 3, `unknown`.
fn revoke_not_known(run: &Run<'_>, grant: &Grant, what: &NotKnown, labels: &Labels<'_>) -> Result<(), Stop> {
    let (list, unanswered) = (run.lists(), &what.unanswered);
    let left = match &what.not_read {
        Some(halt) => Left::not_read(run, grant, halt),
        None => behind(run, grant),
    };
    left.said(run, grant, labels, When::Now).iter().for_each(talk);
    let on = if unanswered.is_halted() {
        run.halted()
    } else {
        format!("The revoke may still come in: `{list}` shows it once it has. The same line can be typed again, and does no harm: it takes the grant back where it still stands")
    };
    let mut document = unwritten_revocation_json(run, grant);
    document["outcome"] = json!("unknown");
    left.told(run, &mut document);
    // The grant itself may be open still, so no list of the others is the whole.
    document["still_open_by"] = Value::Null;
    document["halted"] = json!(unanswered.is_halted());
    document["next"] = json!({"command": list, "same": false});
    data_verbatim(document.to_string().as_bytes())?;
    Err(Stop::NotKnown(format!("whether the grant {} is taken back is not known: {unanswered}. {} may be reading {} by it still, whatever is said above of its end. {on}", grant.at, grant.grantee.account().map_or_else(|| "every account on this board".to_string(), ToString::to_string), grant.prefix)))
}

/// Answers a share of what is shared so already: nothing was written, and the grant
/// that stands is the answer (CLIENT-2228).
fn stands_already(standing: &Grant, labels: &Labels<'_>) -> Result<(), Stop> {
    talk(Refusal::AlreadyShared(Box::new(standing.clone())).to_string());
    let what = if standing.prefix.level() == Level::Document { vec![beside(labels, &standing.prefix)] } else { Vec::new() };
    let known = what.into_iter().chain(standing.grantee.account().map(|reader| beside(labels, reader))).collect::<Vec<_>>();
    talk(format!("that is {}", known.join(", with ")));
    let mut document = grant_json(standing);
    document["outcome"] = json!("unchanged");
    Ok(data_verbatim(document.to_string().as_bytes())?)
}

/// Answers a revoke of what was revoked before, as [`stands_already`] does, and names
/// everything by which its reader still reads.
fn revoked_already(run: &Run<'_>, standing: &Revocation, grant: &Grant, left: &Left, labels: &Labels<'_>) -> Result<(), Stop> {
    talk(Refusal::AlreadyRevoked { grant: standing.revokes.clone(), by: standing.at.clone() }.to_string());
    talk(format!("by it {} read {}", reader_named(grant, labels), opened_named(grant, labels)));
    left.said(run, grant, labels, When::Now).iter().for_each(talk);
    says_no_further(run, grant, left);
    let mut document = revocation_json(standing, grant);
    document["outcome"] = json!("unchanged");
    left.told(run, &mut document);
    Ok(data_verbatim(document.to_string().as_bytes())?)
}

/// Returns the refusal of a share of what is `owner`'s, with the line for that account to
/// run (PUB-1294).
///
/// The line has this draft, this reader and this board, nothing of who typed this one, and
/// no yes: typed by its owner it gives them the statement.
fn for_its_owner(run: &Run<'_>, prefix: Address, owner: Address, grantee: &Grantee, reader: &str) -> Stop {
    let detail = Refusal::NotOwner { prefix: prefix.clone(), owner: Some(owner.clone()) }.to_string();
    let on = if grantee.account() == Some(&owner) {
        format!("{owner} reads it as their own, so there is nothing to share with them")
    } else {
        format!("For whoever holds {owner} to run, which says first what it opens: `skep share --doc {prefix} {reader} --board {}`", run.board.dialed())
    };
    refused_under("not_owner", format!("{detail}. {on}"))
}

/// Returns what a share reaches, as the talk names it.
fn reach_named(reach: &Reach, prefix: &Address, labels: &Labels<'_>) -> String {
    match reach {
        Reach::Document(d) => beside(labels, d),
        Reach::WholeAccount => format!("everything of yours under {prefix}"),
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

/// Returns who a grant names, as the revoke's talk says it.
fn reader_named(grant: &Grant, labels: &Labels<'_>) -> String {
    match &grant.grantee {
        Grantee::Account(reader) if grant.names_a_long_one() => reader.to_string(),
        grantee => statement::reader_of(grantee, &|address| beside(labels, address)),
    }
}

/// Returns what a grant opens, as the revoke's talk says it.
fn opened_named(grant: &Grant, labels: &Labels<'_>) -> String {
    statement::opened_by(grant, &|address| beside(labels, address))
}

/// Says the revoke's statement before the act (PUB-1259).
///
/// It names the board, the second permanent record and whom that names, what the reader
/// keeps, and what then shows a dead reference to whoever this shuts out; and at a whole
/// account what that buys (PUB-3061). Of this one grant it says that it opens nothing from
/// then on.
fn say_revoke(run: &Run<'_>, grant: &Grant, labels: &Labels<'_>) {
    talk(format!(
        "This takes back the grant {}, by which {} reads {}, on the board {}. Your account {} takes it back. It opens nothing from then on.",
        grant.at,
        reader_named(grant, labels),
        opened_named(grant, labels),
        run.board.dialed(),
        run.issuer.account
    ));
    let (they, shuts_out) = if grant.grantee == Grantee::Privashed { ("Every account keeps", "To whoever this shuts out") } else { ("They keep", "Once nothing else lets them in") };
    if grant.reach().level() == Level::Account {
        talk("It ends what they get by it of everything of yours there, and what you write there from now on is no longer covered.");
    }
    let named = match &grant.grantee {
        Grantee::Account(reader) if is_held(reader) => format!("naming {reader} too"),
        Grantee::Account(_) => "naming nobody, since the address of its reader is too long to hold".to_string(),
        Grantee::Privashed => "naming nobody, as the share names nobody".to_string(),
    };
    talk(format!("It writes a second public record, {named}. The record of the share and that of this both stay, for good."));
    talk(format!("{they} what their program has fetched, opened or not, and what they put in again as their own words or published. {shuts_out}, whatever links to what this opened or quotes it shows a dead reference, in your own documents too."));
    talk(CUSTODY_NOTE);
    if grant.grantee.account().is_some_and(is_held) {
        talk(KEY_NAME_NOTE);
    }
}

/// Returns what the reader keeps, said after the revocation landed (PUB-1259).
fn keep_clause(grant: &Grant, labels: &Labels<'_>) -> String {
    format!(
        "revoked: the grant {}, by which {} read {}, opens nothing from now on; they keep what their program already fetched, and the share and this revocation both stand on the record",
        grant.at,
        reader_named(grant, labels),
        opened_named(grant, labels)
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
/// not handed in, `said` in this command's own lines (CHANGE-SETS-1418).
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
