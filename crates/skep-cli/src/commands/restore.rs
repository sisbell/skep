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
//! document on stdout, exit 0. A refusal is told under the code that the
//! library's is named for, through the renderer the commands share
//! (`commands.rs`'s `refused`): exit 1 where it is the board's, and 3 where it
//! is the library's own; a halt is exit 3.
//!
//! **What it is held to.** `--as-of` names the state its caller decided from,
//! and the write is typed against it (SOURCE-CLIENT-1225): a draft that has
//! changed since that position is refused whole, `arrangement_moved`, and the
//! refusal gives the line that shows the draft and the one that takes the later
//! change back as well. The board takes a write typed past its own head, so a
//! position that it has not reached is refused here, `beyond_head`, before the
//! write: nobody read the draft there. An `--at` that is not before the
//! `--as-of` is refused as the line is read, the two having been given the wrong
//! way round. Without the flag nothing is written where the draft was written in
//! since `--at`: whoever wrote there may be somebody whom the caller never saw, so the
//! line is given with the position filled in, beside the one that shows the draft
//! (CLIENT-2642), and it ends 3. Where nothing was written since, nothing can be taken
//! back unseen, and the write is typed against `--at` itself.
//!
//! **Which board, and as whom** (`settled`): in a project's folder that project's board and
//! that folder's person, unless the line names another, and each is said.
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
//! **The document of a change of a project** is a draft too, and its restore is the line that
//! takes a move of the change back (SOURCE-CLIENT-1601; `skep_client::change::back`). The
//! board holds that write to the document alone, and an edit that the change does not
//! count yet stands in a file's draft alone. So where the restore would put the change over
//! another state, each of its drafts is held to its position first: where the change was
//! edited since, in either way, nothing is written, exit 3. It is looked for once more
//! behind the write. What the change is by then is said, at each restore of such a document.
//! Where something was written in the change since, whatever the line says, no line is given
//! that takes that back as well: it would put every later edit out of the change
//! (SOURCE-CLIENT-1862).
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
//! shows and settles it; and `change`, where the draft is a change's own document and the
//! restore put it over another state: that `state`, whether it is `whole`, and each draft
//! that was written in meanwhile (`not_in_the_change`). `--json` is every command's flag and changes nothing here:
//! the report is JSON always.

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::{document_of, parse_address};
use skep_client::board::{frames, sole_entry, Answer, Board};
use skep_client::ceremony::handshake::Session;
use skep_client::change::back::{takes_back, TakesBack};
use skep_client::change::{doubts, read as change_at};
use skep_client::halt::Halt;
use skep_client::history::{past, restore as make_current, written_ispans, Past, Restored};
use skep_client::merge::Refusal as Refused;
use skep_client::tree::home::{of_a_look, OfALook};
use skep_client::tree::read::{Reader, Refusal};

use super::settled::{Acting, SignedIn};
use super::{closed, data_verbatim, refused, refused_under, talk, Step, Stop};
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
    /// The draft is the operand (SOURCE-CLIENT-1164).
    ///
    /// # Errors
    ///
    /// In this order: the draft absent or no address; `--at` absent or no
    /// position — a non-negative integer, a commit's number as the change
    /// feed and the acknowledgments give it; `--as-of` no position; and an
    /// `--at` that is not before the `--as-of`.
    fn of(c: &CommandLine) -> Result<Asked, Usage> {
        let draft = c.operand().ok_or_else(|| Usage("<draft> is required: the address of the draft to put back, as `skep restore <draft> --at <n> --as-of <n>`".into()))?;
        let draft = parse_address(draft).ok_or_else(|| Usage(format!("<draft>: '{draft}' is not an address (the wire's dotted spelling). `restore` puts a draft back in skep and never touches a file in a folder: `skep export`, typed in the project's folder, writes the files there again that were edited or deleted")))?;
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
    // What is put back, first: git's `restore <path>` is told what does it here.
    let asked = Asked::of(c)?;
    let acting = Acting::of(c)?;
    let SignedIn { session, known, .. } = acting.signs_in(c, "restoring")?;
    let outcome = run(&acting.board, &session, &asked, &known);
    // The session is closed on every exit.
    closed(session, outcome)
}

/// Runs the act under the session: the reads, the statement, the one write
/// and the report.
///
/// `known` is what each line it prints carries of this run's own.
///
/// # Errors
///
/// In this order: a look's draft; a change that was edited since it was moved
/// ([`edited`]); the reads' refusals (`refused`); a position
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
    let reader = Reader::new(board, Some(session.token()));
    let takes = takes_back(&reader, &draft.to_string(), *at).map_err(|refusal| match refusal {
        Refusal::Halt(halt) => halt,
        refusal => Halt::face("whether the draft is a change's document was not read", refusal.to_string(), "nothing was written; run the same line again"),
    })?;
    if let Some(takes) = &takes {
        if !takes.doubts.is_empty() || takes.written_at.zip(*as_of).is_some_and(|(written, as_of)| written > as_of) {
            return Err(edited(takes, *as_of, known).into());
        }
    }
    talk(format!("restoring {draft} to how it stood at position {at}, at {}", board.dialed()));
    let mut p = past(board, session.token(), draft, *at).map_err(|r| not_put_back(board, session, r))?;
    let read_at = p.as_of;
    if let Some(ahead) = as_of.filter(|as_of| *as_of > read_at) {
        return Err(not_reached(draft, ahead, read_at));
    }
    // What stands was written by somebody whom the caller may not have seen write
    // (CLIENT-2642).
    if as_of.is_none() {
        if let Some(changed) = written_since(board, session, draft, *at)? {
            return Err(unseen(board, session, asked, changed, known));
        }
    }
    say_past(&p);
    // The write is typed at the caller's state. Where the line names none, that is the
    // position it goes back to: nothing was written since, and where something is by now
    // the board refuses the write. The way back goes to the read's,
    // where the draft stands as it did there if the write lands.
    let typed = as_of.unwrap_or(*at);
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
    if let Some(takes) = takes {
        let (said, facts) = of_the_change(&reader, &takes, known);
        said.iter().for_each(talk);
        report["change"] = facts;
    } else if let Ok(kept) = change_at(&reader, &draft.to_string()) {
        let tree = kept.tree().unwrap_or_default();
        let is_whole = doubts(&reader, &kept).ok().map(|doubts| doubts.is_empty() && !kept.has_left_out());
        let line = |act: &str| format!("skep {act} --change {draft} --tree {tree} {known}");
        talk(format!("{draft} is the document of a change of the project {tree}: the change has each file now as it had it at position {at}, and no folder was touched. {}", match is_whole {
            Some(false) => format!("It is NOT whole. `{}` shows why, and what gets on.", line("change mend")),
            _ => format!("`{}` shows all that it does.", line("diff")),
        }));
        report["change"] = json!({"address": kept.address(), "tree": tree, "state": kept.document().state, "whole": is_whole});
    }
    data_verbatim(report.to_string().as_bytes())?;
    Ok(())
}

/// Returns the refusal of a restore that would put a change over another state, where the
/// change was edited since: the edit would be out of it with nothing to say so.
fn edited(takes: &TakesBack, as_of: Option<u64>, known: &str) -> Halt {
    let (change, over) = (takes.kept.address(), &takes.kept.document().state);
    let tree = takes.kept.tree().unwrap_or_default();
    let why = if takes.doubts.is_empty() {
        format!("its document was written at position {}, after position {}", takes.written_at.unwrap_or_default(), as_of.unwrap_or_default())
    } else {
        let each: Vec<String> = takes.doubts.iter().map(|doubt| format!("the draft {} of the file {}{}, after position {}, up to which the change counts it", doubt.file.draft, doubt.file.file, doubt.changed_at.map_or_else(|| " is not there, or was written".to_string(), |at| format!(" was written at position {at}")), doubt.file.position)).collect();
        each.join("; ")
    };
    Halt::face(
        format!("the change {change} was edited since it was put over the state {over}, so it is not put back over {}", takes.state),
        format!("{why}. What was edited there would be out of the change, with nothing to say so"),
        format!("nothing was written, and the change stands as it is. `skep diff --change {change} --tree {tree} {known}` shows all that it has, and `skep change mend --change {change} --tree {tree} {known}` what it does not count yet"),
    )
}

/// Says what a change is once a restore has put it over another state.
fn of_the_change(reader: &Reader<'_>, takes: &TakesBack, known: &str) -> (Vec<String>, Value) {
    let (change, tree) = (takes.kept.address(), takes.kept.tree().unwrap_or_default());
    let now = change_at(reader, change).ok().and_then(|kept| Some((doubts(reader, &kept).ok()?.is_empty() && !kept.has_left_out(), kept)));
    let line = |act: &str| format!("skep {act} --change {change} --tree {tree} {known}");
    let mut said = vec![format!("{change} is the document of a change of the project {tree}. The change is over the state {} now, with each file as it had it there; nothing of the project was touched. A folder that it was written to shows the state that it was written over until the next `skep export` there.", takes.state)];
    let is_whole = now.as_ref().map(|(is_whole, _)| *is_whole);
    said.push(match is_whole {
        Some(true) => format!("It is whole. `{}` shows all that it does.", line("diff")),
        Some(false) => format!("It is NOT whole. `{}` shows why, and what gets on.", line("change mend")),
        None => format!("Whether it is whole was not read: `{}` says it.", line("change mend")),
    });
    // One that came in between the look ahead of the write and the write.
    let strays: Vec<String> = match (&now, doubts(reader, &takes.kept)) {
        (Some((_, kept)), Ok(late)) => {
            let is_named = |draft: &str| kept.document().drafts().any(|file| file.draft == draft);
            takes.kept.document().drafts().map(|file| file.draft).filter(|draft| !is_named(draft) && late.iter().any(|doubt| doubt.file.draft == *draft)).collect()
        }
        _ => Vec::new(),
    };
    if !strays.is_empty() {
        said.push(format!("Another run wrote meanwhile in what was a draft of the change, and what it put there is NOT in the change: {}. `skep read-lines <draft> {known}` shows one.", strays.join(", ")));
    }
    (said, json!({"address": change, "tree": tree, "state": takes.state, "whole": is_whole, "not_in_the_change": strays}))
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

/// Returns the position at which `draft` was last written in, where that is after `at`;
/// `None` where nothing was written since.
///
/// # Errors
///
/// The read's halt, and the one of an answer that does not say it: nobody then knows what
/// a restore would take back.
fn written_since(board: &Board, session: &Session<'_>, draft: &Address, at: u64) -> Result<Option<u64>, Stop> {
    let not_said = |why: String| Halt::face(format!("whether {draft} was written in since position {at} is not known"), why, "nothing was written; run the same line again, or name by `--as-of <n>` the position that you read the draft at");
    let answer = match board.op(Some(session.token()), &frames::doc_metadata(&[draft.to_string()]))? {
        Answer::Document(answer) => answer,
        Answer::Closed => return Err(not_said("the board ended the session".to_string()).into()),
    };
    match sole_entry(&answer).and_then(|entry| entry.get("arranged_at")) {
        // Nothing was ever written in it.
        Some(Value::Null) => Ok(None),
        Some(changed) if changed.is_u64() => Ok(changed.as_u64().filter(|changed| *changed > at)),
        _ => Err(not_said("the board did not say when it was last written in".to_string()).into()),
    }
}

/// Returns the refusal of a line that does not say up to where its caller saw the draft,
/// which was written in since: how to look, and the line filled in.
fn unseen(board: &Board, session: &Session<'_>, asked: &Asked, changed: u64, known: &str) -> Stop {
    let Asked { draft, at, .. } = asked;
    if let Some(shows) = of_its_change(board, session, draft, known) {
        return Stop::Ended { said: format!("nothing was written: {draft} was written in since position {at}, last at position {changed}, and this line does not say up to where you have seen it. {shows}"), code: 3 };
    }
    Stop::Ended {
        said: format!(
            "nothing was written: {draft} was written in since position {at}, last at position {changed}, by you or by somebody else, and this line does not say up to where you have seen it. A restore takes all of that back. {}. Once you have seen it, this does it, and writes nothing where the draft has changed again by then:\n  skep restore {draft} --at {at} --as-of {changed} {known}",
            how_to_look(board, session, draft, known)
        ),
        code: 3,
    }
}

/// Returns the refusal of an `--as-of` past the board's head: nobody read the
/// draft there, and the board would take the write.
fn not_reached(draft: &Address, as_of: u64, head: u64) -> Stop {
    let detail = format!("--as-of {as_of} names a position that the board has not reached, and it stands at {head}: nobody has read {draft} there. Give the position that you read it at. Nothing was written");
    refused_under("beyond_head", detail)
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
    let of_a_change = of_its_change(board, session, draft, known);
    let shows = of_a_change.clone().unwrap_or_else(|| how_to_look(board, session, draft, known));
    let mut detail = format!("{draft} has changed since position {typed}{changed}. Nothing was written, and the draft stands as it is. {shows}");
    if let Some(current) = current.filter(|_| of_a_change.is_none()) {
        detail.push_str(&format!(". Once you have seen it, `skep restore {draft} --at {at} --as-of {current} {known}` takes back what was written since as well"));
    }
    verdict.detail = Some(detail);
    Stop::Halt(Halt::Refused(verdict))
}

/// Says of the document of a change, which was written in since, why no line is given that
/// puts it back all the same (SOURCE-CLIENT-1862), and what gets on; `None` of any other
/// draft.
fn of_its_change(board: &Board, session: &Session<'_>, draft: &Address, known: &str) -> Option<String> {
    let kept = change_at(&Reader::new(board, Some(session.token())), &draft.to_string()).ok()?;
    let tree = kept.tree().unwrap_or_default();
    let out = if kept.document().removed.is_empty() { "" } else { ". A file that it takes out comes back by `skep import <path>`, typed in the project's folder, where that has the file as the project does" };
    Some(format!("It is the document of a change, and something else was done in the change since: to put it back would take every later edit out of the change too, so no line is given for that. `skep diff --change {draft} --tree {tree} {known}` shows all that the change does{out}"))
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
