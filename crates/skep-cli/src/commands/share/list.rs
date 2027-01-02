//! `skep share --list`: what the account at work shared, what is shared with it, and what
//! every account on this board reads; and with an account beside it, what that one shared.
//!
//! **It is a list of shares, and not of who can read** (PUB-1297, PUB-3070). That is said
//! each time, where it is empty too: accounts above and beneath, and whoever runs the
//! board, read with no share; and what an agent of the caller's has shared is in that
//! agent's list, with the line that shows it.
//!
//! **Each share** has its state, its day, and, where it stands, the line that ends it
//! (`take_back`). Beside the address of a draft stands its first line, and beside that of a
//! reader the name of their first key (PUB-3031). What of this was not read is said of the
//! share, and the share is shown all the same.
//!
//! **The three lists stand apart.** One that cannot be read takes neither of the others with
//! it: it is `null` in the answer and named under `not_read` with the reason, and the run
//! ends by that reason's exit. The list of what is open to every account comes in pages
//! (PUB-1299). One that breaks off behind the first gives what came, and is named under
//! `not_whole` with the address past which nothing is known and the reason. Its count is not
//! said to be the count of all, and the run ends as where a list was not read.
//!
//! **Another account's list** (PUB-3069) is asked for under no session, with no key and no
//! key store, since the board answers it to everybody. It has that account's shares alone,
//! each as in the caller's own list, but with no line that ends one, and with no first line:
//! those are another's drafts.

use std::cell::Cell;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use skep_address::{Address, Level};
use skep_client::address::parent_account;
use skep_client::board::{Board, Token};
use skep_client::halt::Halt;
use skep_client::share::shown::{Label, Labels};
use skep_client::share::{self, BreaksOff, Grant, GrantState, Issuer, Privashed, Privashes, CUSTODY_NOTE};

use super::super::{civil_date, data_verbatim, talk, Stop};
use super::statement::KEY_NAME_NOTE;
use super::{grant_json, Run};

/// How long a list is at work before it says so, and then again.
const SAYS_SO: Duration = Duration::from_secs(3);

/// Of how many shares the list says at once that it is at work.
const MANY: usize = 200;

/// How many accounts' names are read between two looks at the clock.
const A_GO: usize = 200;

/// Returns what the list says of itself: that it is of shares, and who reads with none.
fn shares_alone(account: &Address) -> String {
    let above: Vec<String> = std::iter::successors(parent_account(&account.to_string()), |next| parent_account(next)).collect();
    let above = if above.is_empty() { String::new() } else { format!("the accounts above {account} ({}), ", above.join(", ")) };
    format!("This is a list of shares, and not of everybody who can read. With no share at all {above}each account beneath {account}, every agent's among them, and whoever runs this board read its drafts.")
}

/// Answers `--list` for the account at work.
///
/// # Errors
///
/// Where a list was not read, or not to its end, the halt its read came to, said with the
/// list's name, by that halt's own exit, once the others are given; where none of the three
/// was, the first's, with no document: the board answers nothing. And the halt a write stdout
/// refuses comes to.
pub(super) fn own(run: &Run<'_>) -> Result<(), Stop> {
    let Run { board, issuer: Issuer { token, .. }, account, .. } = run;
    let issued = share::issued(board, Some(token), &account.to_string());
    let held = share::held(board, token, &account.to_string());
    let privashed = share::privashed(board, Some(token));
    let (issued, held, privashed) = match (issued, held, privashed) {
        (Err(halt), Err(_), Err(_)) => return Err(Stop::Halt(halt)),
        lists => lists,
    };
    let counted = [
        issued.as_ref().ok().map(|issued| counted(issued, account)),
        held.as_ref().ok().map(|held| format!("{} held", held.len())),
        privashed.as_ref().ok().map(|Privashes { listed, breaks_off }| {
            let counted = format!("{} prefix{} privashed on this board", listed.len(), if listed.len() == 1 { "" } else { "es" });
            if breaks_off.is_some() { format!("{counted} read, and not all of them") } else { counted }
        }),
    ];
    talk(counted.into_iter().flatten().collect::<Vec<_>>().join("; "));
    for (grant, _) in issued.iter().flatten().filter(|(grant, state)| *state == GrantState::Live && grant.names_a_long_one()) {
        talk(format!("the grant {} names an address with a number too long for any account or document to have, so nothing is there. The grant stands all the same. To take it back: `{}`", grant.at, run.takes_back(&grant.at)));
    }
    let mut document = json!({
        "issued": issued.as_ref().ok().map(|issued| rows(board, Some(token), issued, Some(run))),
        "held": held.as_ref().ok().map(|held| held.iter().map(grant_json).collect::<Vec<_>>()),
        "privashed": privashed.as_ref().ok().map(|privashed| privashed.listed.iter().map(privashed_json).collect::<Vec<_>>()),
    });
    talk(shares_alone(account));
    talk(format!("What an agent of yours has shared is not in it. For each agent, `skep share --list <agent> --board {}` shows that: their addresses are {account}.1.1, {account}.1.2 and so on.", board.dialed()));
    talk(CUSTODY_NOTE);
    talk(KEY_NAME_NOTE);
    let (breaks_off, privashed) = match privashed {
        Ok(Privashes { breaks_off, .. }) => (breaks_off, None),
        Err(halt) => (None, Some(halt)),
    };
    let not_read: Vec<(&str, &str, Halt)> = [
        ("issued", "what you have shared", issued.err()),
        ("held", "what is shared with you", held.err()),
        ("privashed", "what is open to every account on this board", privashed),
    ]
    .into_iter()
    .filter_map(|(list, what, halt)| Some((list, what, halt?)))
    .collect();
    if !not_read.is_empty() {
        document["not_read"] = not_read.iter().map(|(list, _, halt)| json!({"list": list, "why": halt.in_a_line()})).collect();
    }
    if let Some(BreaksOff { past, why }) = &breaks_off {
        document["not_whole"] = json!([{"list": "privashed", "past": past.to_string(), "why": why.in_a_line()}]);
    }
    data_verbatim(document.to_string().as_bytes())?;
    for (_, what, halt) in &not_read {
        talk(format!("the list of {what} could not be read, and is not in the answer. That is not to say that it is empty: {}", halt.in_a_line()));
    }
    if let Some(BreaksOff { past, why }) = &breaks_off {
        talk(format!("the list of what is open to every account on this board is not whole. It breaks off at {}: past that address nothing is known, and more may be open there. {}", in_short(past), why.in_a_line()));
    }
    not_read.into_iter().map(|(_, _, halt)| halt).chain(breaks_off.map(|breaks_off| breaks_off.why)).next().map_or(Ok(()), |halt| Err(Stop::Halt(halt)))
}

/// Returns `address` as a person can read it: whole, or, where it is longer than
/// a line, how it begins and how long it is. Any account can have a list end at
/// an address of 1 MB.
fn in_short(address: &Address) -> String {
    /// More than an address that a board gives out has.
    const WHOLE: usize = 100;
    let text = address.to_string();
    if text.len() <= WHOLE {
        return text;
    }
    format!("an address of {} characters that begins {}", text.len(), &text[..WHOLE / 2])
}

/// Answers `--list <account>`: what that account shared, and nothing else.
///
/// # Errors
///
/// The halt its read came to, with no document: an address at which no account stands is
/// one, the board's own refusal, and never an account that has shared nothing. And the halt
/// a write stdout refuses comes to.
pub(super) fn of_another(board: &Board, account: &Address) -> Result<(), Stop> {
    let issued = match share::issued(board, None, &account.to_string()) {
        Err(Halt::Refused(refused)) if refused.code == "not_an_account" => {
            talk(format!("No account stands at {account} on the board {}, so this is no list, and not to say that nothing was shared.", board.dialed()));
            return Err(Stop::Halt(Halt::Refused(refused)));
        }
        issued => issued?,
    };
    talk(format!("{}, on the board {}", counted(&issued, account), board.dialed()));
    let document = json!({"account": account.to_string(), "issued": rows(board, None, &issued, None)});
    talk(shares_alone(account));
    talk(format!("Only whoever holds the keys of {account} can take one of its shares back."));
    talk(CUSTODY_NOTE);
    talk(KEY_NAME_NOTE);
    Ok(data_verbatim(document.to_string().as_bytes())?)
}

fn counted(issued: &[(Grant, GrantState)], account: &Address) -> String {
    let live = issued.iter().filter(|(_, state)| *state == GrantState::Live).count();
    format!("{} grant record{} issued from {account}, {live} live", issued.len(), if issued.len() == 1 { "" } else { "s" })
}

/// Returns the shares as the JSON carries them, for their giver where `run` is theirs, and
/// says what of them could not be read.
fn rows(board: &Board, token: Option<&Token>, issued: &[(Grant, GrantState)], run: Option<&Run<'_>>) -> Vec<Value> {
    let began = Cell::new(Instant::now());
    let says = |done: usize, of: usize, what: &str| {
        if began.get().elapsed() >= SAYS_SO {
            began.set(Instant::now());
            talk(format!("at work: {done} of {of} {what} read so far"));
        }
    };
    if issued.len() > MANY {
        talk(format!("at work: reading the day and the names of {} shares", issued.len()));
    }
    let labels = Labels::new(board, token);
    let addresses: Vec<Address> = issued.iter().map(|(grant, _)| grant.at.clone()).collect();
    let (days, no_day) = match share::written(board, token, &addresses) {
        Ok(days) => (days, "the board does not give it"),
        Err(halt) => {
            talk(format!("the days on which these were shared could not be read: {}", halt.in_a_line()));
            (vec![None; issued.len()], "it could not be read")
        }
    };
    let readers: Vec<Address> = issued.iter().filter(|(grant, _)| !grant.names_a_long_one()).filter_map(|(grant, _)| grant.grantee.account().cloned()).collect();
    for (n, some) in readers.chunks(A_GO).enumerate() {
        labels.names(some);
        says((n * A_GO + some.len()).min(readers.len()), readers.len(), "readers' key names");
    }
    let (mut no_names, mut no_lines) = (0, 0);
    let mut rows = Vec::with_capacity(issued.len());
    for (n, ((grant, state), time)) in issued.iter().zip(days).enumerate() {
        let mut row = issued_json(grant, state);
        row["day"] = json!(time.map(|time| civil_date(time / 1_000)));
        if time.is_none() {
            row["no_day"] = json!(no_day);
        }
        let mut put = |member: &str, label: &Label, missing: &mut usize| {
            row[member] = json!(label.text());
            match label {
                Label::Text(_) => {}
                Label::None(why) => row[format!("no_{member}")] = json!(why),
                Label::NotRead => {
                    *missing += 1;
                    row[format!("no_{member}")] = json!("it could not be read");
                }
            }
        };
        if !grant.names_a_long_one() {
            if let Some(reader) = grant.grantee.account() {
                put("key_name", &labels.name(reader), &mut no_names);
            }
            if run.is_some() && grant.reach().level() == Level::Document {
                put("first_line", &labels.first_line(grant.reach()), &mut no_lines);
            }
        }
        if let Some(run) = run.filter(|_| *state == GrantState::Live) {
            row["take_back"] = json!(run.takes_back(&grant.at));
        }
        rows.push(row);
        says(n + 1, issued.len(), "shares");
    }
    for (count, what) in [(no_names, "the key name of the reader"), (no_lines, "the first line of the draft")] {
        if count > 0 {
            talk(format!("at {count} of the shares {what} could not be read. Each is in the list all the same"));
        }
    }
    rows
}

/// Returns an issued grant with its state.
///
/// The state is `live`, `revoked` with `revoked_by`, or `inert`.
fn issued_json(g: &Grant, state: &GrantState) -> Value {
    let mut v = grant_json(g);
    let (name, by) = match state {
        GrantState::Live => ("live", None),
        GrantState::Revoked { by } => ("revoked", Some(by.to_string())),
        GrantState::Inert => ("inert", None),
    };
    v["state"] = Value::from(name);
    v["revoked_by"] = by.map_or(Value::Null, Value::from);
    v
}

/// Returns one privashed prefix with its issuers.
fn privashed_json(p: &Privashed) -> Value {
    json!({"prefix": p.prefix.to_string(), "issuers": p.issuers.iter().map(ToString::to_string).collect::<Vec<_>>()})
}
