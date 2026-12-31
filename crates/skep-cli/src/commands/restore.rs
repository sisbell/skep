//! `skep restore`, the sixteenth command, over `skep_client::history`.
//!
//! Its design is B3-S7 — a draft's past state made current — and
//! `client.md` §4b.1's `history.restore` row, the library's two calls under
//! it: `past`, the reads, and `restore`, the one write. The board, the
//! draft and a position are named; the command reads the draft's state as
//! of that position and, at the head, the correspondence records of every
//! draft the state holds words of, each in its owner's account, says what
//! the draft will hold — the ispans and positions, how many of its words come
//! back as the published words they became, and the merge marker where the
//! draft carries one — then sends ONE `set_arrangement` typed against the
//! read, refused whole where the draft changed since, and prints one JSON
//! document on stdout, exit 0. The board's refusal is exit 1 under the code
//! the library's refusal is named for, through the renderer the commands
//! share (`commands.rs`'s `refused`); a halt is exit 3.
//!
//! **What it is held to.** `--as-of` names the state its caller decided from,
//! and the write is typed against it (SOURCE-CLIENT-1225): a draft that has
//! changed since that position is refused whole, `arrangement_moved`, and the
//! refusal gives the line that shows the draft and the one that takes the later
//! change back as well. The board takes a write typed past its own head, so a
//! position that it has not reached is refused here, `beyond_head`, before the
//! write: nobody read the draft there. An `--at` that is not before the
//! `--as-of` is refused as the line is read, the two having been given the wrong
//! way round. Without the flag the write is typed against the command's own
//! read, and that is said before it, with what it takes back.
//!
//! **The marker is said, never taken out.** A restore to a state before a
//! merge landed leaves the draft's marker standing, so the draft's next
//! publication would still carry the merge's claim: the talk names the
//! marker before the write and the withdrawal beside it (`skep merge
//! --withdraw`), and the report carries it. A restore takes no merge out
//! of a draft with a recorded base. A draft with none carries no marker,
//! and its landings are read off its rows (`skep_client::merge`'s
//! `baseless_landing`; skep #914): there a restore that leaves the draft
//! as it stood before the landing standing in it takes that landing back,
//! as `skep merge --undo` would, and a restore to any other state leaves
//! the landing standing.
//!
//! **No restore writes in a look** (TREE-RECORD-1749): not in its tree, not in
//! the draft that holds every word of it, not in a file's draft, and not in one
//! that a stopped import had filled and not named yet, whether or not the look
//! was given up. The words of a look stand once and its files' drafts window
//! them, so a restore of one would change what the others show. It is refused
//! before the draft's past is read, exit 3.
//!
//! **The way back.** The command has no undo stack, so it prints the line that
//! puts the restore back, whole: `--at` the position the draft stood at before,
//! the report's `as_of`, and `--as-of` the restore's own, the report's
//! `position`, so that it takes back the restore and nothing written after it.
//! The line carries the board, the key store, the key and the principal, and
//! holds in a new terminal.
//!
//! The session is the command's own, as `merge`'s: the selected signing
//! key, a content-scoped signed session opened as `skep session` opens its
//! and closed on every exit, its token the one the reads and the write go
//! under. The write signs nothing, and the records' read holds each record
//! to the account its home lies in, never to the session's, so the account
//! is named in the talk alone; `SKEP_SESSION` is `skep session --close`'s
//! alone, never read here. No person door: the command runs without a
//! terminal.
//!
//! The report's members: `act` (`restore`), `draft`, `at`, `as_of`,
//! `position` (the write's), `ispans` (what the write sent, each `origin`,
//! `i_start`, `width`), `extent` and `covered` (the state's positions, and
//! how many a record re-composed), `marker` (the merge marker as it stands,
//! `{at, head, head_copied, sides}`, else null), `restore` (the line that puts
//! the restore back), and where the draft is that of a file in a change of a project
//! `in_change`, which says that the change is not whole now, and gives the line that
//! shows and settles it. `--json` is every command's flag and changes nothing here:
//! the report is JSON always.

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::{document_of, parse_address};
use skep_client::board::{frames, sole_entry, Answer, Board, Scope};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::history::{past, restore as make_current, written_ispans, Past, Restored};
use skep_client::merge::Refusal as Refused;
use skep_client::store::{KeySelector, KeyStore, Purpose};
use skep_client::tree::home::{of_a_look, OfALook};
use skep_client::tree::read::{Reader, Refusal};

use super::{
    board_of, data_verbatim, key_named, known_flags, principal_or_bound, refused, select_key, store_of, talk,
    Step, Stop,
};
use super::texting::of_a_change;
use crate::args::{CommandLine, Usage};

/// What the command line asks, judged whole before any socket opens.
///
/// §2.3's exit 2 is the flags' shape alone.
struct Asked {
    /// The draft put back.
    draft: Address,
    /// The position its state is read as of.
    at: u64,
    /// The position its caller read it at, where the line names one: the write
    /// lands only where the draft has not changed since.
    as_of: Option<u64>,
}

impl Asked {
    /// Reads the line whole, before any socket opens.
    ///
    /// The draft is the operand (SOURCE-CLIENT-1164), or `--draft`'s value.
    ///
    /// # Errors
    ///
    /// In this order: the draft absent or no address; `--at` absent or no
    /// position — a non-negative integer, a commit's number as the change
    /// feed and the acknowledgments give it; `--as-of` no position; and an
    /// `--at` that is not before the `--as-of`.
    fn of(c: &CommandLine) -> Result<Asked, Usage> {
        let (named, draft) = match (c.operand(), c.value("--draft")) {
            (Some(d), _) => ("<draft>", d),
            (None, Some(d)) => ("--draft", d),
            (None, None) => return Err(Usage("<draft> is required: the address of the draft to put back, as `skep restore <draft> --at <n>`".into())),
        };
        let draft = parse_address(draft).ok_or_else(|| Usage(format!("{named}: '{draft}' is not an address (the wire's dotted spelling)")))?;
        let position = |flag: &str| {
            c.value(flag)
                .map(|n| n.parse::<u64>().map_err(|_| Usage(format!("{flag}: '{n}' is not a position (a non-negative integer, a commit's number on the change feed)"))))
                .transpose()
        };
        let at = position("--at")?.ok_or_else(|| Usage("--at <n> is required: the position the draft is put back to".into()))?;
        let as_of = position("--as-of")?;
        if let Some(as_of) = as_of.filter(|as_of| at >= *as_of) {
            return Err(Usage(format!("--at {at} is not before --as-of {as_of}: --at names the earlier position, the one the draft is put back to, and --as-of the later one, at which you read it")));
        }
        Ok(Asked { draft, at, as_of })
    }
}

pub fn restore(c: &CommandLine) -> Result<(), Stop> {
    let board = board_of(c)?;
    let store = store_of(c)?;
    let given = c.principal()?;
    let key_file = c.key_file()?;
    let asked = Asked::of(c)?;
    // The plaintext non-loopback warning, ahead of everything a signed
    // session needs (AUTH-4.53; §9 item 23: a warning, never a refusal).
    if let Some(w) = plaintext_non_loopback_warning(board.dialed()) {
        talk(w);
    }
    let principal = principal_or_bound(given, &store, &board)?;
    let key = select_key(key_file.as_deref(), &store, &board, principal, Purpose::Sign)?;
    let signer = store.signer(&KeySelector::Path(&key.path))?;
    // Content scope, as `skep session` opens its (RES-63): the one write is
    // a content write under this account.
    let session = handshake(&board, Scope::Content, &*signer, principal, Site::Session)?;
    talk(format!(
        "restoring as principal {principal} at account {} with key {}",
        session.account(),
        key_named(&key)
    ));
    let outcome = run(&board, &session, &asked, &known_flags(c, &board, principal));
    // The session is closed on every exit; a close the board refuses speaks
    // only where the run itself passed.
    match session.close() {
        Ok(_) => outcome,
        Err(h) => {
            outcome?;
            Err(h.into())
        }
    }
}

/// Runs the act under the session: the reads, the statement, the one write
/// and the report.
///
/// `known` is what each line it prints carries of this run's own.
///
/// # Errors
///
/// In this order: a look's draft; the reads' refusals (`refused`); a position
/// at `--as-of` that the board has not reached; the write's refusals, a draft
/// changed since among them ([`moved`]); and the halt a write stdout refuses
/// comes to.
fn run(board: &Board, session: &Session<'_>, asked: &Asked, known: &str) -> Result<(), Stop> {
    let Asked { draft, at, as_of } = asked;
    if let Some(of) = of_a_look(board, session.token(), &draft.to_string()).map_err(|refusal| match refusal {
        Refusal::Halt(halt) => halt,
        refusal => Halt::face("whether the draft is one of a look was not read", refusal.to_string(), "nothing was written; run the same line again"),
    })? {
        return Err(in_a_look(draft, &of).into());
    }
    talk(format!("restoring {draft} to how it stood at position {at}, at {}", board.dialed()));
    let mut p = past(board, session.token(), draft, *at).map_err(|r| not_put_back(board, session, r))?;
    let read_at = p.as_of;
    if let Some(ahead) = as_of.filter(|as_of| *as_of > read_at) {
        return Err(not_reached(draft, ahead, read_at));
    }
    say_past(&p);
    if as_of.is_none() {
        talk(format!("no --as-of was given, so this goes by {draft} as it stands now, at position {read_at}: whatever was written in it since position {at} is taken back, whether you have seen it or not. With `--as-of <n>`, the position you read it at, nothing is written where it has changed since"));
    }
    // The write is typed at the caller's state. The way back goes to the read's,
    // where the draft stands as it did there if the write lands.
    let typed = as_of.unwrap_or(read_at);
    p.as_of = typed;
    let made = make_current(board, session.token(), &p);
    p.as_of = read_at;
    let restored = made.map_err(|refusal| match refusal {
        Refused::Halt(Halt::Refused(verdict)) if verdict.code == "arrangement_moved" => moved(board, session, asked, typed, known, verdict),
        refusal => not_put_back(board, session, refusal),
    })?;
    let back = format!("skep restore {draft} --at {read_at} --as-of {} {known}", restored.position);
    say_restored(&restored, &back);
    let mut report = report(&p, &restored)?;
    report["restore"] = json!(back);
    if let Some(of) = of_a_change(board, session.token(), session.account(), &draft.to_string(), &format!(" {known}")) {
        talk(&of.said);
        report["in_change"] = of.facts;
    }
    data_verbatim(report.to_string().as_bytes())?;
    Ok(())
}

/// Returns the refusal of a restore, as every command gives it but for a document that is
/// published: of that one it says that it stays, and of a project that was given up, that
/// it was (TREE-RECORD-1434).
fn not_put_back(board: &Board, session: &Session<'_>, refusal: Refused) -> Stop {
    let Refused::Published { doc } = &refusal else { return refused(refusal, Step::Restore) };
    let mut detail = format!("{doc} is published (published_target), and what is published stays as it is, for good: a restore puts back a draft alone. Nothing was written");
    if let Err(gone @ Refusal::GivenUp { .. }) = Reader::new(board, Some(session.token())).current(&doc.to_string()) {
        detail.push_str(&format!(". And {gone}"));
    }
    Stop::Halt(Halt::Refused(skep_client::halt::Refused { status: 200, code: "published_target".to_string(), detail: Some(detail), op: None, body: Value::Null }))
}

/// Returns the refusal of an `--as-of` past the board's head: nobody read the
/// draft there, and the board would take the write.
fn not_reached(draft: &Address, as_of: u64, head: u64) -> Stop {
    let detail = format!("--as-of {as_of} names a position that the board has not reached, and it stands at {head}: nobody has read {draft} there. Give the position that you read it at. Nothing was written");
    Stop::Halt(Halt::Refused(skep_client::halt::Refused { status: 200, code: "beyond_head".to_string(), detail: Some(detail), op: None, body: Value::Null }))
}

/// Returns the refusal of a draft that has changed since the position `typed`:
/// how to see it as it stands, and the line that takes back what was written since too.
///
/// That line is held in its turn to the change that the board named, so what is
/// written after it is not taken back unseen either.
fn moved(board: &Board, session: &Session<'_>, asked: &Asked, typed: u64, known: &str, mut verdict: skep_client::halt::Refused) -> Stop {
    let Asked { draft, at, .. } = asked;
    let current = verdict.body["site"]["current"].as_u64();
    let changed = current.map(|current| format!(", at position {current}")).unwrap_or_default();
    let mut detail = format!("{draft} has changed since position {typed}{changed}. Nothing was written, and the draft stands as it is. {}", how_to_look(board, session, draft, known));
    if let Some(current) = current {
        detail.push_str(&format!(". Once you have seen it, `skep restore {draft} --at {at} --as-of {current} {known}` takes back what was written since as well"));
    }
    verdict.detail = Some(detail);
    Stop::Halt(Halt::Refused(verdict))
}

/// Says what shows `draft` as it stands: `skep diff`, which needs to be told what
/// to compare with where the draft was made from no version.
fn how_to_look(board: &Board, session: &Session<'_>, draft: &Address, known: &str) -> String {
    let base = match board.op(Some(session.token()), &frames::doc_metadata(&[draft.to_string()])) {
        Ok(Answer::Document(answer)) => sole_entry(&answer).and_then(|entry| entry["base"].as_str().map(str::to_string)),
        _ => None,
    };
    // A document's own address is no version: it stands for whichever is newest.
    if base.is_some_and(|base| document_of(&base).is_some_and(|document| document != base)) {
        format!("To see what it holds now beside the version it was made from, type `skep diff {draft} {known}`")
    } else {
        format!("To see what it holds now, name what to compare it with, a version, a mark or a draft: `skep diff {draft} --since <address> {known}`")
    }
}

/// Returns the refusal of a write in a look's own draft, which names the look
/// where the board says which it is, or of the draft that a project was gathered in.
pub(super) fn in_a_look(draft: &Address, of: &OfALook) -> Halt {
    let (what, look) = match of {
        OfALook::Gathered => {
            return Halt::face(
                format!("{draft} is the private draft that an import gathered a published project in"),
                "its words are that import's, and no other act writes in it",
                "nothing was written; what is public of the project stays as it is",
            )
        }
        OfALook::Tree => (format!("{draft} is a private look at a project's files"), None),
        OfALook::Record(tree) => (format!("{draft} holds the words of a private look at a project's files"), tree.as_ref()),
        OfALook::File(tree) => (format!("{draft} is a file of a private look at a project"), Some(tree)),
        OfALook::Unnamed(tree) => (format!("{draft} is what a stopped import of a private look left of a file"), Some(tree)),
    };
    Halt::face(
        look.map_or_else(|| what.clone(), |tree| format!("{what}, {tree}")),
        "a look is for reading, and no act writes in it",
        "nothing was written; to see the project as it now is, import it again with `--private`, which makes another look beside this one",
    )
}

/// Says the statement before the write: what the draft held at the
/// position — its positions and ispans, how many come back as the published
/// words they became — and the merge marker where one stands, with the
/// withdrawal named beside it.
fn say_past(p: &Past) {
    let (extent, ispans, covered) = (p.extent(), p.written.ispans().len() as u64, p.covered());
    talk(format!(
        "at position {} {} held {extent} position{} in {ispans} ispan{}{}",
        p.at,
        p.draft,
        plural(extent),
        plural(ispans),
        if covered > 0 {
            format!("; {covered} of them come back as the published words they became")
        } else {
            String::new()
        }
    ));
    if let Some(m) = &p.marker {
        let at = m.at.map_or_else(
            || "a position the board did not name".to_string(),
            |a| format!("position {a}"),
        );
        let sides = if m.sides.is_empty() {
            String::new()
        } else {
            format!(", with the side{} {}", plural(m.sides.len() as u64), m.sides.join(", "))
        };
        talk(format!(
            "{} carries a merge landed at {at}, composed on {}{sides}; the restore leaves it standing — to take the merge out and keep the words, run `skep merge --withdraw {} --kind <address>`",
            p.draft, m.head, p.draft
        ));
    }
}

/// Says the talk after the write: the draft holds what it held, and `back`, the
/// line that puts the restore back.
fn say_restored(r: &Restored, back: &str) {
    talk(format!(
        "restored {} at position {}: it holds what it held at position {}; to put it back as it stood before this restore, run `{back}`, which writes nothing once the draft has changed again",
        r.draft, r.position, r.at
    ));
}

/// Returns the restore as the report carries it (the module's doc), but for the
/// line that puts it back.
///
/// Its `ispans` are the write's own, spelled by the library's one speller of
/// them (`written_ispans`).
///
/// # Errors
///
/// An ispan of `p.written` that is no content I-address, the board's fault,
/// faced: never after the write, which spelled the same ispans.
fn report(p: &Past, r: &Restored) -> Result<Value, Halt> {
    Ok(json!({
        "act": "restore",
        "draft": r.draft.to_string(),
        "at": r.at,
        "as_of": p.as_of,
        "position": r.position,
        "ispans": written_ispans(&p.written)?,
        "extent": p.extent(),
        "covered": p.covered(),
        "marker": p.marker.as_ref().map(|m| json!({"at": m.at, "head": m.head, "head_copied": m.head_copied.map(|c| c.to_string()), "sides": m.sides})),
    }))
}

/// Returns the plural's `s` where `n` is not one.
fn plural(n: u64) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

#[cfg(test)]
mod tests {
    use skep_client::board::whole_image;
    use skep_client::merge::Ispan;

    use super::*;

    /// The report's ispans are the ones the write sent, each under its own
    /// chain.
    ///
    /// A member's own words keep the member as their `origin` and their own
    /// I-address, where the core's ispans of the same state spell them as the
    /// trunk's word of the same ordinal (the mutant that reports the core's
    /// ispans names one ispan of the trunk).
    #[test]
    fn the_reports_ispans_are_the_ispans_the_write_sent() {
        let (e, m) = ("1.0.1.0.64", "1.0.1.0.64.1");
        let a = |text: &str| parse_address(text).expect("an address");
        let held = json!({"resp": "ispans", "ispans": [{"i_start": format!("{e}.0.1.1"), "width": "2"}, {"i_start": format!("{m}.0.1.3"), "width": "1"}]});
        let state = vec![Ispan::new(a(e), 1, 3)];
        let written = whole_image(&held).expect("an image");
        let p = Past {
            draft: a("1.0.1.0.66"),
            at: 12,
            as_of: 20,
            state: state.clone(),
            sent: state,
            written,
            records: Vec::new(),
            marker: None,
            held: Some(3),
        };
        let r = Restored { draft: a("1.0.1.0.66"), at: 12, position: 21 };
        let ispans = json!([{"origin": e, "i_start": format!("{e}.0.1.1"), "width": "2"}, {"origin": m, "i_start": format!("{m}.0.1.3"), "width": "1"}]);
        assert_eq!(report(&p, &r).expect("the report")["ispans"], ispans);
    }
}
