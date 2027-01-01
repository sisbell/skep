//! All that an import checks before its first write, and the plan it makes.
//!
//! **What the folder says of itself comes first** ([`InTheFolder`]): it takes
//! no board, so a dry run with none ends by it as the act would. A folder that
//! an export did not finish is refused, and one beneath such a folder that has
//! no record of its own (TREE-RECORD-1809). Of whose board the folder is, its
//! own record alone says, and none above it.
//!
//! **What the account has is told by a source's outside key**, and never by an
//! address: a stopped import of it, before a finished one. A tree whose record
//! does not read is no tree of another source for that: the plan names it
//! (TREE-RECORD-1838), and where it says that it is of this one the run stops
//! there (TREE-RECORD-1832).
//!
//! **A dry run ends as the act would** (TREE-RECORD-1709), its plan shown all
//! the same: refused at each check that refuses the act; and where a read got
//! no answer, [`Ending::Unknown`], since then nobody knows how the act would
//! end. The lack of a board or of a session fails nothing. What only a write
//! could tell is said not to have been tried (TREE-RECORD-1828).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::ended::{ended, said_of_an_upload, shown_all, Stop, Then};
use super::goes_on::{held_to, laid_out};
use super::keys;
use super::public::Of;
use super::staging::Row as ListRow;
use super::stands::{told_without_a_session, Far};
use super::uploads::uploaded;
use super::working::Look;
use super::{Act, Answer, Begun, Checked, Ending, Next, Opened, Run, Seat, SourceAt, Wanted, Way, is_a_name, NAME_BYTES, PLACES, WAITS};
use crate::address::{account_of, doc_1_of};
use crate::allow::Lines;
use crate::board::{Board, Health, Venue};
use crate::derive::{agent_space_of, makes_the_home, principal_of, MakesTheHome};
use crate::halt::Halt;
use crate::hex;
use crate::leak_gate::{Own, OwnSecrets};
use crate::media::upload::{deposits, end, ActFault, Deposits, Why as UploadWhy};
use crate::share::{issued, GrantState, Grantee};
use crate::tree::export::{kept_in, what_it_holds};
use crate::tree::home::{newest_writes, stated, trees, with_their_folders, Came, Listed, Unstated};
use crate::tree::plan::editions::EditionBound;
use crate::tree::plan::said::{clock, day, goes_on_with, unfinished, who_reads};
use crate::tree::plan::since::Since;
use crate::tree::plan::uploads::Stored;
use crate::tree::plan::{plan, Bounds, Given, Ground, Named, Past, Plan, Terms, Told};
use crate::tree::read::{OutsideKey, Reached, Reader, Refusal, Statement};
use crate::tree::record::{self, Config, Filesystem, Held, Record, Standing};
use crate::tree::source::class::Rule;
use crate::tree::source::folder::{self, Key, Recorded};
use crate::tree::source::{commit, shown, Origin, Source};
use crate::tree::plan::public::{Publishing, NO_PROOF};
use crate::tree::typed::{pattern_of, Settings, Typed};

// ── the ways in ───────────────────────────────────────────────────────────

/// Imports as [`super::import`] does; its answer is not yet told.
pub(super) fn imported(board: Option<&Board>, wanted: &Wanted, own: &OwnSecrets, seat: &mut dyn Seat, filesystem: &dyn Filesystem) -> Answer {
    let mut answer = Answer::new(wanted.source.typed(&wanted.settings), Some(wanted));
    let of_a_commit = matches!(wanted.source, SourceAt::Commit { .. });
    if wanted.published && of_a_commit || wanted.reference.is_some() {
        if let Err(stop) = resolved_commit(wanted, &mut answer) {
            return ended(answer, wanted.act, stop);
        }
    }
    answer.public.import = match wanted.act {
        _ if wanted.published => Of::AProject,
        Act::Continue => Of::NotRead,
        _ => Of::ALook,
    };
    if let Some(board) = board {
        answer.typed.dials(board.dialed());
    }
    planned_or_made(board, wanted, own, seat, filesystem, answer)
}

/// Reads which commit a line means, and which branch its tree is to follow, before
/// anything else is asked: every line that the answer gives then names both, and
/// goes on meaning them once the branch has moved (TREE-RECORD-1839,
/// TREE-RECORD-1842).
fn resolved_commit(wanted: &Wanted, answer: &mut Answer) -> Result<(), Stop> {
    let SourceAt::Commit { folder, revision } = &wanted.source else { return Err(Stop::refused("`--ref` names the branch of a commit, and no commit is named: `--git` names one.")) };
    let refused = |refused: crate::tree::source::Refused| Stop::refused(format!("Nothing was sent or written: {refused}."));
    let (commit, through) = commit::named_with_its_branch(folder, revision).map_err(refused)?;
    let reference = match (&wanted.reference, wanted.act) {
        (None, _) => through.filter(|_| wanted.published),
        // A continue is held to its record's branch, which may have moved on.
        (Some(reference), Act::Continue) => Some(commit::full_name(folder, reference).map_err(refused)?),
        (Some(reference), _) => Some(commit::branch_holding(folder, reference, &commit).map_err(refused)?),
    };
    answer.typed = answer.typed.over_commit(&commit);
    if let Some(line) = &mut answer.line {
        line.reference = reference;
    }
    Ok(())
}

/// Shows the plan of `wanted`, or makes the import, once its source is one that it
/// takes.
fn planned_or_made(board: Option<&Board>, wanted: &Wanted, own: &OwnSecrets, seat: &mut dyn Seat, filesystem: &dyn Filesystem, mut answer: Answer) -> Answer {
    let planned = wanted.act == Act::Plan;
    let stores = seat.key_stores();
    if let Err(stop) = keys::kept_from(&wanted.source, &stores) {
        return ended(answer, wanted.act, stop);
    }
    if let Some(name) = &wanted.name {
        if !is_a_name(name) {
            return ended(answer, wanted.act, Stop::refused(format!("A tree's name is one line of 1 to {NAME_BYTES} bytes.")));
        }
    }
    answer.board = board.map(|board| board.dialed().to_string());
    const NONE: &str = "no board was named (`--board`, or SKEP_BOARD)";
    let Some(board) = board else {
        if !planned {
            return ended(answer, wanted.act, Stop::refused(format!("An import writes to a board, and {NONE}.")));
        }
        seat.doing(Some(super::doing::PLANS).filter(|_| wanted.published));
        let made = plain_plan(None, wanted, own, &stores, Told::nothing(NONE), Ground::nothing(NONE), &mut answer);
        return done(answer, wanted.act, made);
    };
    let named = |reached_at: String| Named { origin: board.dialed().to_string(), reached_at, chain: None };
    let (health, session) = match open(board, seat, &answer.typed) {
        Ok(opened) => opened,
        Err(none) if planned => {
            let NoSession { uploads, trusts_its_machine, claimant, reached_at, why, stop } = *none;
            let mut unread = None;
            let bound = match claimant {
                Some(claimant) => EditionBound::read(board, &claimant).map_err(|halt| {
                    let why = no_bound(&halt);
                    unread = Stop::halt(halt).is_unanswered().then(|| why.clone());
                    why
                }),
                None => Err(why.clone()),
            };
            let told = Told { uploads, bound, trusts_its_machine, ..Told::nothing(&why) };
            let made = plain_plan(Some(board), wanted, own, &stores, told, Ground { board: Some(named(reached_at)), ..Ground::nothing(&why) }, &mut answer);
            return done(answer, wanted.act, made.and_then(|()| unanswered(stop)).and_then(|()| unread.map_or(Ok(()), |why| Err(Stop::not_known(&why)))));
        }
        Err(none) => {
            let answer = told_without_a_session(board, wanted, own, seat, filesystem, answer, &none.stop);
            return ended(answer, wanted.act, none.stop);
        }
    };
    let mut session = session;
    let mut health = health;
    let mut said_yes_to: Option<String> = None;
    let (made, mut answer) = loop {
        answer.public.trusts_its_machine = said_of_itself(&health).1.ok();
        let mut run = Run::new(board, &session, wanted, own, seat, filesystem, answer);
        run.reached = Some((health.venue(board.dialed()).map_err(|halt| halt.in_a_line()), health.reached_at(board.dialed())));
        let again = said_yes_to.is_some();
        if again {
            run.yes = said_yes_to.take();
        }
        let made = (|| {
            let publishes = wanted.published || wanted.act == Act::Continue && run.continues_a_published_one()?;
            if publishes {
                return run.publishes(&health);
            }
            run.answer.public.import = Of::ALook;
            run.made(&health)
        })();
        if made.is_err() {
            run.asks_whether_others_name_one();
            run.looks_once_more();
        }
        let Run { yes, sent_any, answer: mut so_far, .. } = run;
        // The session ended while a person read the plan: the yes stands for that
        // plan still, so another session is opened, and the plan made anew under it.
        if let (Err(Stop::SessionEnded), Some(yes), None, false, false) = (&made, yes, &wanted.yes, so_far.wrote || sent_any, again) {
            match open(board, seat, &so_far.typed) {
                Ok(opened) => {
                    const AGAIN: &str = "The session had ended by the time the yes was given. Another was opened, and the plan is made anew under it.";
                    seat.told(AGAIN);
                    so_far.before.push(AGAIN.to_string());
                    (health, session) = opened;
                    said_yes_to = Some(yes);
                    let fresh = Answer::new(so_far.typed.clone(), Some(wanted));
                    let line = so_far.line.clone();
                    answer = Answer { before: so_far.before, line, public: so_far.public.anew(), board: so_far.board, ..fresh };
                    continue;
                }
                Err(none) => break (Err(none.stop), so_far),
            }
        }
        break (made, so_far);
    };
    match made {
        // A read that got no answer leaves a dry run its plan, with what was
        // not asked for want of it.
        Err(stop) if planned && stop.is_unanswered() => {
            let why = format!("a read of the board's got no answer ({})", stop.said());
            let mut again = Answer { halt: None, line: answer.line.clone(), public: answer.public.anew(), board: answer.board.clone(), ..Answer::new(answer.typed.clone(), Some(wanted)) };
            let told = Told { account: Ok(session.account.clone()), ..Told::nothing(&why) };
            match plain_plan(Some(board), wanted, own, &stores, told, Ground { board: Some(named(health.reached_at(board.dialed()))), ..Ground::nothing(&why) }, &mut again) {
                Ok(()) => done(again, wanted.act, Err(Stop::not_known(&why))),
                refused => done(again, wanted.act, refused),
            }
        }
        made => {
            answer.halt = answer.halt.take();
            done(answer, wanted.act, made)
        }
    }
}

/// Returns `answer` as it stands, or as it ends by `stop`.
fn done(answer: Answer, act: Act, stop: Result<(), Stop>) -> Answer {
    match stop {
        Ok(()) => answer,
        Err(stop) => ended(answer, act, stop),
    }
}

/// Returns how a dry run ends that had no session, for the cause `stop`: well,
/// but where the board was out of reach or gave no answer.
fn unanswered(stop: Stop) -> Result<(), Stop> {
    match stop {
        Stop::Lost(halt) => Err(Stop::Lost(halt)),
        stop if stop.is_unanswered() => Err(Stop::not_known(&stop.said())),
        _ => Ok(()),
    }
}

/// Answers an import given neither kind, which is to bring its files into the
/// tree that its folder is of: one that stands already (SOURCE-CLIENT-1500).
///
/// Of a folder that a published project of the account was made of it says what stands,
/// and writes the folder's record where that is lacking (TREE-RECORD-1624), or, where
/// `plans`, says that it would; which project that is stands in a private draft, so it
/// opens a session. Nothing else is written, and it says of what it met why. Where no
/// tree is found it names the two kinds (SOURCE-CLIENT-1501); a look it refuses by the
/// look's name (TREE-RECORD-1749); and into a published tree it cannot bring a
/// whole folder: files come in by their names ([`named`](super::named)).
///
/// Whether a tree that a folder's record names is a look, the board alone says, and a
/// guest is told it: so where no session opens it is said all the same.
pub fn without_a_kind(board: Option<&Board>, source: &SourceAt, plans: bool, settings: &Settings, seat: &mut dyn Seat, filesystem: &dyn Filesystem) -> Answer {
    let own = seat.own_secrets();
    let act = if plans { Act::Plan } else { Act::Make };
    let kept_from = keys::kept_from(source, &seat.key_stores());
    let _patiently = board.map(Board::patiently);
    let anew = || {
        let mut answer = Answer::new(source.typed(settings), None);
        answer.gave_no_kind = true;
        answer.of_a_folder = matches!(source, SourceAt::Folder(_));
        answer.own_name = Some(answer.typed.name());
        if let Some(board) = board {
            answer.typed.dials(board.dialed());
            answer.board = Some(board.dialed().to_string());
        }
        answer
    };
    let mut answer = anew();
    if let Err(stop) = kept_from {
        return ended(answer, act, stop).told(own.beside(None));
    }
    let mut not_asked = None;
    let mut asked = false;
    if let (Some(board), SourceAt::Folder(folder)) = (board, source) {
        // Another board's record is met below, by nothing but a read.
        let is_anothers = std::fs::canonicalize(folder).ok().and_then(|at| record::own(&at).ok().flatten()).is_some_and(|config| !of_this_board(board, &config).unwrap_or(true));
        match if is_anothers { None } else { Some(open(board, seat, &answer.typed)) } {
            Some(Ok((health, session))) => {
                let wanted = Wanted { source: source.clone(), published: true, rule: Rule::default(), name: None, act, settings: settings.clone(), built_from: None, reference: None, yes: None, proof: None, allow_dirty: true };
                let mut run = Run::new(board, &session, &wanted, &own, seat, filesystem, answer);
                run.answer.public.import = Of::AProject;
                run.reached = Some((health.venue(board.dialed()).map_err(|halt| halt.in_a_line()), health.reached_at(board.dialed())));
                let ended_by = run.goes_on_with_no_kind(&health);
                let Run { answer: so_far, .. } = run;
                match ended_by {
                    Ok(Look::Ended) => return so_far.told(own.beside(None)),
                    Err(stop) => return ended(so_far, act, stop).told(own.beside(None)),
                    Ok(look) => {
                        asked = matches!(look, Look::None);
                        answer = anew();
                    }
                }
            }
            Some(Err(none)) => not_asked = Some(none.why),
            None => {}
        }
    }
    let stop = (|| {
        let (SourceAt::Folder(folder) | SourceAt::Commit { folder, .. }) = source;
        let folder = resolved(folder)?;
        let Some((at, config)) = record::nearest(&folder)? else {
            // What stands on a board is said only where one was asked.
            let none = if asked { "no tree stands at this folder" } else { "neither this folder nor one above it has a record that names a tree" };
            let mut said = vec![format!(
                "This line gives no kind, and {none} to bring its files into. `--private` makes a private tree of them, a look: {} can read it, and what it brings in stays on the board for good. `--published` makes a project of them that everyone reads, for good: it shows its plan first, and waits for a yes.",
                who_reads(None)
            )];
            let of_a_folder = matches!(source, SourceAt::Folder(_));
            said.extend(not_asked.as_ref().map(|why| format!("Whether a project of yours was made of this folder was not asked: {why}.")));
            if board.is_none() && of_a_folder {
                said.push(format!("Whether a project of yours was made of this folder was not asked, since no board was named: `{}` asks, and where one was, says which and writes the folder's record again.", answer.typed.with_no_record().into_the_tree()));
            }
            return Err(Stop::Refused { said, then: Then::Nothing });
        };
        answer.tree = Some(config.tree.clone());
        answer.kept_files = kept_in(&at, Some(&config.chain));
        finished(&at, &config)?;
        let Some(board) = board else {
            return Err(Stop::refused(format!("{} is the folder of the tree {}, and whether that is a look was not asked: no board was named (`--board`, or SKEP_BOARD).", shown(at.as_os_str().as_encoded_bytes()), config.tree)));
        };
        writes_in(board, &at, &config, &answer.typed)?;
        Err(into_a_tree(&at, &config, &answer.typed))
    })();
    let stop: Result<(), Stop> = stop;
    done(answer, act, stop).told(own.beside(None))
}

/// Returns the answer of an import that a caller turned away before anything
/// was asked of a board, for what `said` says: by whose board or whose person
/// the folder's own record goes, say.
pub fn turned_away(source: Option<&SourceAt>, settings: &Settings, said: String, own: &OwnSecrets) -> Answer {
    let typed = source.map_or_else(Typed::default, |source| source.typed(settings));
    let mut answer = Answer::new(typed, None);
    if let Some(SourceAt::Folder(folder)) = source {
        answer.kept_files = kept_in(folder, None);
    }
    ended(answer, Act::Make, Stop::refused(said)).told(own.beside(None))
}

fn resolved(folder: &Path) -> Result<PathBuf, Stop> {
    std::fs::canonicalize(folder).map_err(|e| Stop::refused(format!("{} is no folder to import: {e}", shown(folder.as_os_str().as_encoded_bytes()))))
}

/// Refuses where the tree that the folder at `at` is of is a look, in which
/// no act writes (TREE-RECORD-1749).
///
/// The refusal names the look, and the ways on: another look, which shows the
/// folder as it now is, a published project on this board, and one on a board of
/// one's own, where this is none (TREE-RECORD-1750, TREE-RECORD-1787).
fn writes_in(board: &Board, at: &Path, config: &Config, typed: &Typed) -> Result<(), Stop> {
    let tree = &config.tree;
    if !of_this_board(board, config)? {
        return Err(another_boards(at, config));
    }
    if published(&Reader::new(board, None), at, config)? {
        return Ok(());
    }
    Err(Stop::before(
        format!(
            "{} is the folder of {tree}, a private look: it is for reading, and no act writes in it. To see the folder as it now is, make another look beside it with `{}`; to have a project that others read, publish these files with `--published`: {}.",
            shown(at.as_os_str().as_encoded_bytes()),
            typed.looks_at(at),
            who_reads_a_published_one(board)
        ),
        Next::Look(at.to_path_buf()),
    ))
}

/// Says who can read a project that is published on `board`, and, where that is not
/// the person's own board, the way there is for work that is to stay private
/// (TREE-RECORD-1750).
fn who_reads_a_published_one(board: &Board) -> &'static str {
    match board.health().ok().and_then(|health| health.venue(board.dialed()).ok()) {
        Some(Venue::Notebook { on_a_network: false }) => "whatever can reach this notebook can then read it, for good, which is this device alone",
        Some(Venue::Notebook { on_a_network: true }) => "whatever can reach this notebook can then read it, for good, the devices of its network among them",
        _ => "anyone who can read this board can then read it, for good; or, for work that is to stay private, make a published project on a board of your own, the same way, which whoever can reach that board can read",
    }
}

/// Refuses where the record of the folder at `at` names a state that an export
/// was still going to: the files there are of two states, or not all there
/// (TREE-RECORD-1809).
fn finished(at: &Path, config: &Config) -> Result<(), Stop> {
    let Some(going) = &config.going else { return Ok(()) };
    let tree = &config.tree;
    Err(Stop::before(
        format!(
            "{} is the folder of {tree}, and an export that was bringing it to {} has not ended: its files may be of two states, or not all there. That export is to be finished first.",
            shown(at.as_os_str().as_encoded_bytes()),
            going.snapshot
        ),
        Next::Export { tree: tree.clone(), folder: at.to_path_buf(), at: going.change.is_none().then(|| going.snapshot.clone()) },
    ))
}

/// Reads the first value of the board's chain, in hexadecimal.
///
/// # Errors
///
/// A read that failed, as itself; and [`record::NO_CHAIN`] where the board
/// answered that it has none.
pub(super) fn chain_of(board: &Board) -> Result<String, Stop> {
    let term = board.board_term().map_err(Stop::halt)?;
    term.map(|term| hex::encode(&term.chain)).ok_or_else(|| Stop::refused(record::NO_CHAIN))
}

/// Returns whether the board is the one that a folder's record names, by the
/// first value of its chain.
pub(super) fn of_this_board(board: &Board, config: &Config) -> Result<bool, Stop> {
    Ok(chain_of(board)? == config.chain)
}

/// Returns the refusal of a folder whose record names another board. What its tree is
/// there this board cannot say, and the way on is the same whatever it is
/// (SOURCE-CLIENT-1664).
fn another_boards(at: &Path, config: &Config) -> Stop {
    let shown_at = shown(at.as_os_str().as_encoded_bytes());
    Stop::Refused {
        said: vec![
            format!("{shown_at} is the working folder of {} on another board, {}: a folder is one tree's.", config.tree, shown(config.origin.as_bytes())),
            "Where that board is gone, or the tree there is a private look, which nobody works in, the folder can be freed of it. What stands on that board stays as it is.".to_string(),
        ],
        then: Then::TakenOut(at.to_path_buf()),
    }
}

/// Returns whether the tree that the folder at `at` is of is a published one.
fn published(reader: &Reader<'_>, at: &Path, config: &Config) -> Result<bool, Stop> {
    let tree = &config.tree;
    match reader.metadata(tree) {
        Ok(Some(entry)) => crate::board::answers::metadata(&entry).map(|meta| meta.published).ok_or_else(|| Stop::from(Refusal::shape("doc_metadata"))),
        Ok(None) => {
            let shown = shown(at.as_os_str().as_encoded_bytes());
            Err(Stop::Refused { said: vec![format!("{shown} is the working folder of {tree}, which is not on this board. Where the board was begun anew, the folder is to be freed of what stood on the old one.")], then: Then::TakenOut(at.to_path_buf()) })
        }
        // The board says so of a private document alone.
        Err(Refusal::Withheld { .. }) => Ok(false),
        Err(refusal) => Err(refusal.into()),
    }
}

/// Refuses to make a tree in the folder of a published one that this source is not known
/// to be of (SOURCE-CLIENT-1109, SOURCE-CLIENT-1666): one that an export made, say. It
/// names the tree, what would bring the files here into it, and how another is made all
/// the same. Nothing comes next by itself. An export there is named where skep writes the
/// folder's files, and nowhere else: of any other it would be refused.
pub(super) fn into_a_tree(at: &Path, config: &Config, typed: &Typed) -> Stop {
    let tree = &config.tree;
    if let Some(holds) = what_it_holds(at, config, &typed.settings) {
        return Stop::refused(format!("{holds} Nothing was brought in from it, and nothing was sent or written. For a project or a look of these files, import a copy of the folder at another path, without its `{}`.", record::FOLDER));
    }
    let exports = if config.base.is_some() || config.going.is_some() {
        let to = config.in_change().map_or_else(|| "the tree's state".to_string(), |change| format!("the change {change}, which it is in"));
        format!(" `{}` brings the folder to {to}, and loses nothing that was edited here.", typed.exports(tree, at, None))
    } else {
        String::new()
    };
    Stop::refused(format!(
        "{} is the folder of the tree {tree}, which is published, and a folder is one tree's: nothing was made here, and nothing was sent or written. To bring the whole folder into that tree is an act that this build does not have yet. A new text file of it comes into a change of the project by its name, `skep import <file>{}`, and this build lands no change that has one.{exports} For a project or a look of these files, import a copy of the folder at another path, without its `{}`.",
        shown(at.as_os_str().as_encoded_bytes()),
        typed.settings.words(),
        record::FOLDER,
    ))
}

// ── the session ───────────────────────────────────────────────────────────

/// Why no session stands, with what is known of the board all the same.
pub(super) struct NoSession {
    /// Whether the board takes uploads.
    uploads: Result<bool, String>,
    /// Whether it trusts the machine it runs on.
    trusts_its_machine: Result<bool, String>,
    /// The account that claimed it.
    claimant: Option<String>,
    /// The origin that others reach it at.
    reached_at: String,
    /// The reason, for a plan.
    why: String,
    /// The stop an act comes to.
    pub(super) stop: Stop,
}

/// Reads the board's health, and has a session opened. `typed` are the lines of the run,
/// for a board that nobody claimed yet.
pub(super) fn open(board: &Board, seat: &mut dyn Seat, typed: &Typed) -> Result<(Health, Opened), Box<NoSession>> {
    let health = board.health().map_err(|halt| {
        let why = format!("the board gave no answer that reads ({})", halt.in_a_line());
        Box::new(NoSession { uploads: Err(why.clone()), trusts_its_machine: Err(why.clone()), claimant: None, reached_at: board.dialed().to_string(), why, stop: Stop::halt(halt) })
    })?;
    let (uploads, trusts_its_machine) = said_of_itself(&health);
    let reached_at = health.reached_at(board.dialed());
    let Some(claimant) = health.claimant().map(str::to_string) else {
        let why = "this board has not been claimed, so no account can import into it yet".to_string();
        let stop = Stop::refused(format!("This board has not been claimed, so no account can import into it yet. On a board of your own `{}` claims it, once a key stands in your key store: `{}` makes one.", typed.on_board(&board.dialed().to_string()).claims(), typed.makes_a_key()));
        return Err(Box::new(NoSession { uploads, trusts_its_machine, claimant: None, reached_at, why, stop }));
    };
    match seat.session() {
        Ok(session) => Ok((health, session)),
        Err(halt) => {
            let why = format!("no session of an account's was opened ({})", halt.in_a_line());
            // The board answered a moment ago: a read that is lost now is one
            // that got no answer, and not a board out of reach.
            let stop = match Stop::halt(halt) {
                Stop::Lost(halt) => Stop::NotRead(format!("no session was opened: {}", halt.in_a_line())),
                stop => stop,
            };
            Err(Box::new(NoSession { uploads, trusts_its_machine, claimant: Some(claimant), reached_at, why, stop }))
        }
    }
}

/// Returns what a board's health says of the board: whether it takes uploads,
/// and whether it trusts the machine it runs on.
///
/// Each is read off the answer's own member, so that a board that did not say
/// is never taken for one that said no (SP-14).
pub(super) fn said_of_itself(health: &Health) -> (Result<bool, String>, Result<bool, String>) {
    let said = |of: &str, member: &str| health.body[of][member].as_bool().ok_or_else(|| "the board does not say".to_string());
    (said("media", "uploads"), said("auth", "local_trust"))
}

fn no_bound(halt: &Halt) -> String {
    format!("the board gave no bound on an edition ({})", halt.in_a_line())
}

// ── the folder ────────────────────────────────────────────────────────────

/// What stands in the folder, or above it, that a run goes by.
#[derive(Default)]
struct InTheFolder {
    /// The folder, as the system resolves it, with what of skep's stands in it;
    /// `None` where a commit is read.
    at: Option<(PathBuf, Standing)>,
    /// What is said of a record above it that does not read.
    note: Option<String>,
}

/// Looks at what skep keeps in the folder of `wanted`, and in the nearest above
/// it that has a record where it has none of its own.
///
/// # Errors
///
/// [`Stop::Refused`] where the folder is no folder, where its [`record::FOLDER`] is
/// another thing than a record, and where its files are of an export that did not end.
fn in_the_folder(wanted: &Wanted, answer: &mut Answer) -> Result<InTheFolder, Stop> {
    let SourceAt::Folder(folder) = &wanted.source else { return Ok(InTheFolder::default()) };
    let at = resolved(folder)?;
    let standing = record::look(&at)?;
    answer.kept_files = kept_in(&at, if let Standing::Record(record) = &standing { Some(&record.config.chain) } else { None });
    let mut note = None;
    match &standing {
        Standing::Others { holds } => return Err(others(&at, holds)),
        Standing::Exporting => {
            return Err(Stop::Refused {
                said: vec![format!("The `{}` in {} is of an export that stopped before it wrote the folder's record. Run that export again; or, where it is not wanted, free the folder of it.", record::FOLDER, shown(at.as_os_str().as_encoded_bytes()))],
                then: Then::TakenOut(at),
            })
        }
        Standing::Record(record) => finished(&at, &record.config)?,
        Standing::Nothing | Standing::Unfinished => match at.parent().map(record::nearest) {
            Some(Ok(Some((above, config)))) => finished(&above, &config)?,
            Some(Err(fault)) => note = Some(format!("A record of a folder above this one does not read, so whether its files are of an export that did not end is not known: {fault}.")),
            _ => {}
        },
    }
    Ok(InTheFolder { at: Some((at, standing)), note })
}

/// Returns the refusal over a [`record::FOLDER`] that is not a folder's record: skep
/// makes nothing but its own there, so what stands in it is left as it is, and the
/// person may move it out (SOURCE-CLIENT-1070).
fn others(at: &Path, holds: &str) -> Stop {
    let (own, shown) = (record::FOLDER, shown(at.as_os_str().as_encoded_bytes()));
    let is = match holds {
        "a symlink" | "a file" => format!("is {holds}, and no folder of skep's"),
        _ => format!("is no record of a working folder: it holds {holds}"),
    };
    Stop::Refused { said: vec![format!("The `{own}` in {shown} {is}. It is left as it is.")], then: Then::TakenOut(at.to_path_buf()) }
}

/// Reads the source of `wanted` by `rule`, and by what the records of the
/// folders in it say, and looks through each file as it is read, `own` among
/// what is looked for.
///
/// No path comes in because a look's record names it (TREE-RECORD-1873).
pub(super) fn read_source(wanted: &Wanted, rule: &Rule, own: Own<'_>) -> Result<Source, Stop> {
    match &wanted.source {
        SourceAt::Folder(folder) => folder::read_recorded(folder, rule, &Recorded { paths: BTreeSet::new(), within: &record::within }, own),
        SourceAt::Commit { folder, revision } => commit::read_beside(folder, revision, rule, own),
    }
    .map_err(|refused| Stop::refused(refused.to_string()))
}

/// Returns what the tree is called: the name given, or the folder's own, or
/// that of the repository's root where a commit is read.
pub(super) fn label_of(wanted: &Wanted, source: &Source) -> Vec<u8> {
    wanted.name.clone().unwrap_or_else(|| own_name(source))
}

fn own_name(source: &Source) -> Vec<u8> {
    match &source.origin {
        Origin::Folder(folder) => folder.key.name.clone(),
        Origin::Commit(read) => Key::of(read.root.as_os_str().as_encoded_bytes()).name,
    }
}

// ── a plan by itself ──────────────────────────────────────────────────────

/// Makes the plan where no session is there to judge the act by, and puts it
/// in `answer`.
fn plain_plan(board: Option<&Board>, wanted: &Wanted, own_secrets: &OwnSecrets, stores: &[PathBuf], told: Told, ground: Ground, answer: &mut Answer) -> Result<(), Stop> {
    let own = own_secrets.beside(None);
    let InTheFolder { note, .. } = in_the_folder(wanted, answer)?;
    let mut source = read_source(wanted, &wanted.rule, own)?;
    keys::in_the_commit(&source, stores)?;
    let label = label_of(wanted, &source);
    let mut ground = ground;
    if wanted.published {
        if let (true, Some(line)) = (wanted.reference.is_some(), &answer.line) {
            super::ground::following(&mut source, line.reference.clone());
        }
        let why = ground.trees.clone().err().unwrap_or_default();
        ground.publishing = Some(Publishing::nothing(&why, super::ground::branches(&wanted.source, &source)));
        // Which board it is, a guest is told too.
        if let (Some(board), Some(named)) = (board, &mut ground.board) {
            named.chain = board.board_term().ok().flatten().map(|term| hex::encode(&term.chain));
        }
    }
    // With no session nobody reads whose lines count, nor the key they are made
    // under: what was found is told, and that none of them was held against it.
    let why = ground.readers.clone().err().unwrap_or_default();
    let terms = Terms { published: wanted.published, rule: &wanted.rule, label: &label, ground: &ground, typed: &answer.typed, commit: wanted.built_from.as_deref(), own, lines: &|| Lines::not_read(why.clone()), named: wanted.name.is_some() };
    let closed = told.uploads == Ok(false);
    let mut plan = plan(source, &terms, told, &BTreeMap::new(), &Bounds::default()).map_err(past)?;
    plan.given = given_by(wanted);
    if wanted.published {
        let words = super::publish::words_of(&plan, &BTreeMap::new())?;
        plan.takes_in(&words, own_secrets, &words.looked_through(&plan, own_secrets, None, 0, || Lines::not_read(why.clone())));
    }
    planned(answer, plan);
    answer.said.extend(note);
    let refused = match &answer.plan {
        Some(plan) => nothing_comes_in(plan).or_else(|| lacks_a_commit(plan)).or_else(|| if closed { needs_an_upload(plan) } else { None }),
        None => None,
    };
    refused.map_or(Ok(()), Err)
}

/// Returns what the line of `wanted` gives that is no part of what comes in.
pub(super) fn given_by(wanted: &Wanted) -> Given {
    Given { plans: wanted.act == Act::Plan, proof: wanted.proof.clone(), allow_dirty: wanted.allow_dirty }
}

pub(super) fn past(past: Past) -> Stop {
    Stop::refused(past.to_string())
}

/// Ends a run at its plan, as the act would end that the plan is of: one that
/// the check for secrets would stop is a refusal, and shows its whole plan.
pub(super) fn planned(answer: &mut Answer, plan: Plan) {
    answer.ending = if plan.stops() { Ending::Refused } else { Ending::Done };
    answer.said = vec![if plan.stops() { STOPPED_BY_A_SECRET.to_string() } else { plan.sentence() }];
    if answer.of_a_folder {
        answer.said.push(NOT_TRIED.to_string());
    }
    if plan.published && plan.publishes() && !plan.stops() || !plan.read_at_once_by().is_empty() {
        answer.said.extend(plan.published.then(|| NO_PROOF.to_string()));
        answer.said.push(match plan.digest() {
            Ok(digest) => format!("The yes to this plan is the line of the import, without `--dry-run` and with `--yes={digest}`. Whoever gives it has read the plan."),
            Err(lacks) => format!("No digest is given, by which a yes would name this plan: {}.", lacks.join("; ")),
        });
    }
    answer.found_in(&plan);
    answer.plan = Some(Box::new(plan));
}

/// What the refusal of a published import opens with that a secret stops at its plan.
pub(super) const STOPPED_BY_A_SECRET: &str = "The check for secrets stops this import. Nothing was sent, written or published.";

/// What a plan of a folder leaves untried, since to try it takes a write.
const NOT_TRIED: &str = "Whether two files of this folder can be exchanged in one step, which the import asks of the disk before it writes, was not tried.";

/// Returns the refusal of a source from which no file comes in
/// (TREE-RECORD-1658).
pub(super) fn nothing_comes_in(plan: &Plan) -> Option<Stop> {
    plan.source.entries.is_empty().then(|| Stop::refused(if plan.published { "No file comes in, so there is nothing to publish. What leaves each one out stands beside it in the plan." } else { "No file here comes in, so there is nothing to look at." }))
}

/// Returns the refusal of a folder that is to be published and holds what its commit
/// does not (TREE-RECORD-1869). It names two ways on, and which one is meant only a
/// person can say: so neither is the next command.
pub(super) fn lacks_a_commit(plan: &Plan) -> Option<Stop> {
    plan.holds_what_head_lacks().map(|said| Stop::Refused { said, then: Then::Nothing })
}

/// Returns the refusal of a plan that sends a file to a board which takes none,
/// with the line that goes on without them (SOURCE-CLIENT-1711).
fn needs_an_upload(plan: &Plan) -> Option<Stop> {
    let to_send = &plan.uploads.to_send;
    if to_send.is_empty() {
        return None;
    }
    let others = plan.source.entries.iter().map(|entry| entry.path.as_str()).filter(|path| to_send.binary_search_by(|sent| sent.as_str().cmp(path)).is_err());
    let named = folder::named_whole(to_send.iter().map(String::as_str), others);
    let patterns = named.iter().map(|path| match path.strip_suffix(b"/") {
        Some(folder) => pattern_of(folder, true),
        None => pattern_of(path, false),
    });
    let n = to_send.len();
    Some(Stop::Refused {
        said: vec![
            format!("Nothing was written: this board takes no uploads, and {n} of these files {} one: {}.", if n == 1 { "needs" } else { "need" }, shown_all(to_send)),
            "The next line goes on without them. To bring one in a byte at a time, name it by `--per-byte`.".to_string(),
        ],
        then: Then::Next(Next::Without(patterns.collect())),
    })
}

// ── the checks of the act ─────────────────────────────────────────────────

/// The account's trees, each with what its record states.
pub(super) type Stated = Vec<(Listed, Option<Result<Statement, Unstated>>)>;

/// What a finished look is beside its source.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Compared {
    /// The same files, by the same options, but for those changed ones that the
    /// cap keeps out by now.
    Same(Vec<String>),
    /// A file has come, gone or changed, or an option differs.
    Differs,
    /// The look has no list that reads, so nothing says what it took.
    Unread,
}

impl Run<'_> {
    /// Reads what the board tells of itself and of the account, each thing it
    /// does not with the reason; and beside it why the account's deposits were
    /// not read, where they were not.
    ///
    /// The plan goes without either of the two; why one of them got no answer
    /// is kept, since a dry run is then not to say how the act would end.
    pub(super) fn told(&mut self, health: &Health) -> (Told, Option<Stop>) {
        let (uploads, trusts_its_machine) = said_of_itself(health);
        // A board that takes no uploads any more still says what it holds.
        let (deposits, unread) = match deposits(self.board, Some(self.token)) {
            Ok(deposits) => (Ok(deposits), None),
            Err(fault) => (Err(format!("the board did not say what the account has left ({})", said_of_an_upload(&fault))), Some(Stop::from(fault))),
        };
        let mut unasked = deposits.as_ref().err().filter(|_| unread.as_ref().is_some_and(Stop::is_unanswered)).cloned();
        let bound = EditionBound::read(self.board, &self.account).map_err(|halt| {
            let why = no_bound(&halt);
            if Stop::halt(halt).is_unanswered() {
                unasked.get_or_insert_with(|| why.clone());
            }
            why
        });
        let space_of = self.is_the_space_of().unwrap_or_else(|halt| {
            unasked.get_or_insert_with(|| format!("whose account {} is was not read ({})", self.account, halt.in_a_line()));
            None
        });
        self.unasked = unasked.or(self.unasked.take());
        let told = Told {
            uploads,
            bound,
            deposits,
            account: Ok(self.account.clone()),
            space_of,
            trusts_its_machine,
        };
        (told, unread)
    }

    /// Reads whose space for their agents the account is, once; `None` where it is an
    /// account by itself, an agent's among them.
    fn is_the_space_of(&mut self) -> Result<Option<String>, Halt> {
        if self.space_of.is_none() {
            self.space_of = Some(agent_space_of(self.board, &self.account)?);
        }
        Ok(self.space_of.clone().flatten())
    }

    /// Refuses to publish as the space that an account keeps for its agents: a project
    /// stays with the account that it was made in, and that one is nobody's own
    /// (TREE-RECORD-1974, TREE-RECORD-1196). An agent's account in that space is its own.
    ///
    /// The line that comes next writes as the owner; but where the folder's record is of
    /// that space's own look, it is the line for a copy of the folder, since in this one
    /// the owner would meet somebody else's look.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`]; and what fails of a read.
    pub(super) fn is_nobodys_space(&mut self, standing: Option<&Standing>) -> Result<(), Stop> {
        let Some(owner) = self.is_the_space_of().map_err(Stop::halt)? else { return Ok(()) };
        let principal = principal_of(self.board, &owner).map_err(Stop::halt)?;
        let account = &self.account;
        let mut said = vec![format!("This line would publish as {account}, which is no account of a person's own: it is the space that {owner} keeps for its agents. A project stays with the account that it was made in, so this one is to be made by {owner}.")];
        let Some(principal) = principal else {
            said.push(format!("The board gives no principal for {owner}, by which a line would write as that account."));
            return Err(Stop::Refused { said, then: Then::Nothing });
        };
        if matches!(standing, Some(Standing::Record(_))) {
            let line = self.answer.line.as_ref().map(|line| self.answer.typed.with_no_record().as_principal(principal).over_words("<the copy>").makes(line.options(), self.wanted.act == Act::Plan));
            said.push(format!("This folder is that of a look of {account}'s. Import a copy of it at another path, without its `{}`: `{}`.", record::FOLDER, line.unwrap_or_default()));
            return Err(Stop::Refused { said, then: Then::Nothing });
        }
        said.push(format!("To publish it as {owner}: `{}`. Where your key store has no key that opens {owner}, the claim or the sign-in of {owner} was cut short: `skep claim`, or `skep bind` where another hand gave you the account, typed again finishes it.", self.answer.line_of(&Next::As(principal)).unwrap_or_default()));
        Err(Stop::Refused { said, then: Then::Next(Next::As(principal)) })
    }

    /// Refuses to go on with the published import of `address` as the space that an account
    /// keeps for its agents, by which it was begun: as [`Run::is_nobodys_space`], with the
    /// line that gives it up and the one that begins it as the owner. Which of them is
    /// typed first is a person's to say, since the second publishes every word again.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`]; and what fails of a read.
    pub(super) fn goes_on_as_nobodys_space(&mut self, address: &str) -> Result<(), Stop> {
        let Some(owner) = self.is_the_space_of().map_err(Stop::halt)? else { return Ok(()) };
        let principal = principal_of(self.board, &owner).map_err(Stop::halt)?;
        let mut said = vec![
            format!("The import of {address} was begun as {}, which is no account of a person's own: it is the space that {owner} keeps for its agents, and nothing is published as that.", self.account),
            format!("To give it up: `{}`.", self.answer.typed.gives_up_tree(address)),
        ];
        said.extend(principal.and_then(|principal| self.answer.begins_by(&self.answer.typed.as_principal(principal))).map(|line| format!("To publish these files as {owner}, every word again: `{line}`, which shows its plan first.")));
        Err(Stop::Refused { said, then: Then::Nothing })
    }

    pub(super) fn ground(&mut self, readers: Result<Vec<Grantee>, String>, trees: Result<Vec<Listed>, String>, older_look: Option<Listed>) -> Ground {
        // Of a commit no record is written, and a plan may lack it.
        let chain = self.chain.clone().or_else(|| match self.board.board_term() {
            Ok(term) => term.map(|term| hex::encode(&term.chain)),
            Err(halt) => {
                let why = format!("the board did not say which board it is ({})", halt.in_a_line());
                if Stop::halt(halt).is_unanswered() {
                    self.unasked.get_or_insert(why);
                }
                None
            }
        });
        let reached_at = self.reached.as_ref().map_or_else(|| self.board.dialed().to_string(), |(_, at)| at.clone());
        Ground { board: Some(Named { origin: self.board.dialed().to_string(), reached_at, chain }), readers, trees, unread: Vec::new(), stored: BTreeSet::new(), older_look, publishing: None }
    }

    /// Returns the account's trees, as [`Run::trees`] reads them: those that this run read
    /// just before, once.
    pub(super) fn trees_as_read(&mut self) -> Result<Stated, Stop> {
        self.trees_read.take().map_or_else(|| self.trees(), Ok)
    }

    /// Reads the account's trees, and what each one's record states.
    ///
    /// One whose statement does not read is kept, with what is wrong with it.
    pub(super) fn trees(&self) -> Result<Stated, Stop> {
        let reader = self.reader();
        let listed = trees(&reader, &self.account)?;
        self.with_what_they_state(listed)
    }

    /// Returns `listed`, trees of this account's, each with what its record states and,
    /// of a folder that was published, with which folder that is.
    pub(super) fn with_what_they_state(&self, listed: Vec<Listed>) -> Result<Stated, Stop> {
        let reader = self.reader();
        let mut stated = stated(&reader, &listed)?;
        // A guest is shown no draft, and none is an account's own then.
        if !self.stranger {
            with_their_folders(&reader, &self.account, &listed, &mut stated)?;
        }
        Ok(listed.into_iter().zip(stated).collect())
    }

    /// Makes every check there is before a look's first write, in the order of
    /// TREE-RECORD-1664, each file held to the limits (TREE-RECORD-1083,
    /// TREE-RECORD-1669), and plans.
    pub(super) fn checked(&mut self, health: &Health) -> Result<Checked, Stop> {
        let (planning, goes_on) = (self.wanted.act == Act::Plan, self.wanted.act == Act::Continue);
        // The folder's own record, ahead of the read that goes by it.
        let InTheFolder { at: folder, note } = in_the_folder(self.wanted, &mut self.answer)?;
        self.has_a_home(health)?;
        if folder.is_some() {
            // The act ends by writing the folder's record, which names the
            // board by it.
            self.chain = Some(chain_of(self.board)?);
        }
        let mut a_projects = None;
        if let Some((at, Standing::Record(record))) = &folder {
            if self.is_of_a_project(at, record)? {
                a_projects = Some((at.clone(), record.config.clone()));
            }
        }
        if let Some(note) = note {
            self.tell(&note);
        }

        let key = key_of_source(&self.wanted.source)?;
        let stated = self.trees_as_read()?;
        self.of_this_one_and_unread(&stated, &key)?;
        let of_it: Vec<(Listed, Statement)> = listed_with(&stated, &key).collect();
        if let Some(((at, standing), (listed, _))) = folder.as_ref().and_then(|found| Some((found, Run::made_of(&found.1, &stated, &key)?))) {
            self.answer.tree = Some(listed.tree.address.clone());
            self.answer.trees = vec![listed.clone()];
            return Err(self.no_look_in_a_projects_folder(at, standing, &listed));
        }
        if let Some((at, config)) = a_projects {
            return Err(into_a_tree(&at, &config, &self.answer.typed));
        }
        // A stopped one of the same source, before a finished one.
        let stopped = self.latest_stopped(&of_it)?;
        // The newest look is the one whose snapshot landed last, and never the
        // one minted last: of two looks the one begun first may end last
        // (TREE-RECORD-1767).
        let mut looks: Vec<(Listed, Statement)> = of_it.into_iter().filter(|(listed, _)| !listed.tree.published && listed.came.snapshot().is_some()).collect();
        looks.sort_by_key(|(listed, _)| std::cmp::Reverse(listed.came.snapshot().and_then(|(_, at)| at)));

        let own = self.own.beside(Some(self.token));
        let ground = |run: &mut Self, readers, older| Ground { unread: unread_trees(&stated), ..run.ground(readers, Ok(of_trees(&stated, None)), older) };
        match (stopped, goes_on) {
            (Some((tree, statement)), false) => Err(self.stopped_already(&tree, &statement, folder.as_ref().map(|(at, _)| at.as_path()))?),
            (Some((tree, statement)), true) => {
                let readers = self.readers()?;
                let ground = ground(self, Ok(readers), None);
                self.gone_on_with(health, folder, &tree, &statement, ground, own)
            }
            (None, true) => {
                let Some((look, statement)) = looks.into_iter().next() else {
                    return Err(self.none_stopped());
                };
                // The import that was to be gone on with is finished: nothing
                // is compared, so the folder is not read, and nothing is said
                // of what it is by now.
                self.begun_by(&statement, look.label.as_deref());
                Ok(Checked { folder, way: Way::Finished(Box::new(look)) })
            }
            (None, false) => {
                let source = self.read_by(&self.wanted.rule, own)?;
                let label = label_of(self.wanted, &source);
                let mut found = None;
                // Of a commit any look by these options is the one that the
                // line means; of a folder the newest alone.
                let meant = if matches!(key, OutsideKey::Commit { .. }) { looks.len() } else { 1 };
                for (look, statement) in looks.iter().take(meant) {
                    if let Compared::Same(capped) = self.compared(look, statement, &source)? {
                        found = Some((look.clone(), statement.clone(), capped));
                        break;
                    }
                }
                let readers = self.readers()?;
                let older = looks.first().filter(|_| found.is_none()).map(|(look, _)| look.clone());
                let mut ground = Ground { trees: Ok(of_trees(&stated, commit_id(&source))), ..ground(self, Ok(readers), older) };
                let (told, unread) = self.told(health);
                let rule = self.wanted.rule.clone();
                if let Some((look, statement, capped)) = found {
                    self.begun_by(&statement, look.label.as_deref());
                    // The look holds each stored file that the source has.
                    ground.stored = source.entries.iter().filter_map(uploaded).map(|cell| (cell.hash, cell.size)).collect();
                    let plan = self.planned_by(source, &rule, &label, &ground, told, own)?;
                    return Ok(Checked { folder, way: Way::Unchanged(Box::new(look), capped, Box::new(plan)) });
                }
                ground.stored = self.stored_by(&looks, &source, own)?;
                let plan = self.planned_by(source, &rule, &label, &ground, told, own)?;
                self.begun(&plan);
                if let Some(refused) = nothing_comes_in(&plan) {
                    return Err(self.with_its_plan(plan, refused));
                }
                let plan = self.ready_to_send(plan, unread, planning)?;
                if let (Some((at, _)), true) = (&folder, planning) {
                    self.apart(at, &plan)?;
                }
                Ok(Checked { folder, way: Way::Make(Box::new(plan)) })
            }
        }
    }

    /// Reads the source by `rule`, which the run goes by from here on, and
    /// keeps what it is called where no name is given.
    ///
    /// A revision can name another commit each time that it is read, and go through
    /// another branch: each line that the answer gives names what this reading found.
    pub(super) fn read_by(&mut self, rule: &Rule, own: Own<'_>) -> Result<Source, Stop> {
        let source = read_source(self.wanted, rule, own)?;
        keys::in_the_commit(&source, &self.seat.key_stores())?;
        self.rule = rule.clone();
        if let Origin::Commit(read) = &source.origin {
            self.answer.typed = self.answer.typed.over_commit(&read.commit);
            if let (true, None, Some(line)) = (self.wanted.published, &self.wanted.reference, &mut self.answer.line) {
                line.reference.clone_from(&read.reference);
            }
        }
        self.answer.own_name = Some(own_name(&source));
        Ok(source)
    }

    /// Plans `source` by `rule`, as a private tree called `label`.
    fn planned_by(&mut self, source: Source, rule: &Rule, label: &[u8], ground: &Ground, told: Told, own: Own<'_>) -> Result<Plan, Stop> {
        let (board, token, account) = (self.board, self.token, self.account.clone());
        let terms = Terms { published: false, rule, label, ground, typed: &self.answer.typed, commit: self.wanted.built_from.as_deref(), own, lines: &|| Lines::read_for(board, token, &account), named: self.wanted.name.is_some() };
        let plan = plan(source, &terms, told, &BTreeMap::new(), &self.bounds).map_err(past)?;
        self.lines_unasked(&plan);
        Ok(plan)
    }

    /// Keeps why the owner's lines were not read, where no answer came.
    pub(super) fn lines_unasked(&mut self, plan: &Plan) {
        if let Some(why) = plan.lines.unread.as_ref().filter(|_| plan.lines.unanswered) {
            self.unasked.get_or_insert_with(|| format!("the lines by which the owner lets a value pass were not read ({})", why.lines().next().unwrap_or_default()));
        }
    }

    /// Keeps the plan of a refusal in the answer, which a dry run shows all the
    /// same.
    pub(super) fn with_its_plan(&mut self, plan: Plan, stop: Stop) -> Stop {
        self.answer.found_in(&plan);
        self.answer.plan = Some(Box::new(plan));
        stop
    }

    /// Holds a plan to what the board takes: that it takes uploads where a file
    /// is still to be sent, that what the account has sent is known, and that a
    /// place is free.
    pub(super) fn ready_to_send(&mut self, plan: Plan, unread: Option<Stop>, planning: bool) -> Result<Plan, Stop> {
        if plan.uploads.to_send.is_empty() {
            return Ok(plan);
        }
        if plan.told.uploads == Ok(false) {
            let refused = needs_an_upload(&plan);
            return refused.map_or(Ok(plan.clone()), |refused| Err(self.with_its_plan(plan, refused)));
        }
        match unread {
            // A read of the plan's that got no answer.
            Some(stop) if stop.is_unanswered() || !planning => Err(match stop {
                Stop::Board(why) => Stop::Board(format!("what this account has sent was not read, and a file is only sent where it is known not to be there already: {why}. The list is of every file sent in the last days, and one too long to read is read again once they lapse")),
                stop => stop,
            }),
            _ => self.with_a_place(plan, planning),
        }
    }

    /// Says what the import that a statement is of was begun with.
    pub(super) fn begun_by(&mut self, statement: &Statement, label: Option<&[u8]>) {
        self.answer.begun = label.map(|label| Begun { published: statement.options.published == Some(true), rule: rule_of(statement), name: label.to_vec(), reference: statement.reference.clone(), allow_dirty: self.wanted.allow_dirty });
        self.answer.commit.clone_from(&statement.commit);
        self.answer.built = statement.by.clone().map(|by| (by, statement.git_version.clone()));
    }

    /// Says the same of an import that is to begin by `plan`.
    pub(super) fn begun(&mut self, plan: &Plan) {
        // A path that is left out stands in no record.
        let per_byte = self.wanted.rule.per_byte().iter().filter(|path| !plan.source.leaves_out(path)).cloned().collect();
        let rule = Rule::new(self.wanted.rule.exclude().to_vec(), per_byte, self.wanted.rule.per_file_cap()).unwrap_or_else(|_| self.wanted.rule.clone());
        let reference = plan.names_a_commit().and_then(|(commit, _)| commit.reference.map(<[u8]>::to_vec)).filter(|_| plan.published);
        self.answer.begun = Some(Begun { published: plan.published, rule, name: plan.label.clone(), reference, allow_dirty: plan.is_dirty() });
        self.answer.commit = commit_id(&plan.source).map(str::to_string);
        self.answer.built = Some((crate::tree::plan::by(self.wanted.built_from.as_deref()), super::git_of(&plan.source.origin).map(str::to_string)));
    }

    /// Refuses where a tree of the account says that it is of this source and
    /// its import stopped, and its record does not read: no run can say what it
    /// was begun with (TREE-RECORD-1832).
    pub(super) fn of_this_one_and_unread(&mut self, stated: &Stated, key: &OutsideKey) -> Result<(), Stop> {
        let of_it = stated.iter().find_map(|(listed, stated)| match stated {
            Some(Err(unread)) if unread.key.as_ref() == Some(key) && listed.came.is_stopped() => Some((listed, unread)),
            _ => None,
        });
        let Some((listed, unread)) = of_it else { return Ok(()) };
        let address = &listed.tree.address;
        if listed.tree.published {
            self.stands_there(listed);
        } else {
            self.answer.tree = Some(address.clone());
            self.answer.record.clone_from(&listed.record);
            self.answer.public.import = Of::ALook;
        }
        self.answer.trees = vec![listed.clone()];
        Err(unknown_member(address, listed.record.as_deref(), &unread.fault.to_string(), unread.by.as_deref(), &self.answer.typed.gives_up_tree(address)))
    }

    /// Goes by a stopped import's own record: its options, and of a folder the
    /// files that it took.
    fn gone_on_with(&mut self, health: &Health, folder: Option<(PathBuf, Standing)>, tree: &Listed, statement: &Statement, mut ground: Ground, own: Own<'_>) -> Result<Checked, Stop> {
        let address = tree.tree.address.clone();
        self.stands_there(tree);
        self.begun_by(statement, tree.label.as_deref());
        if let Some(member) = statement.unknown.first() {
            return Err(unknown_member(&address, tree.record.as_deref(), &format!("holds a member that this build cannot go by, `{}`", shown(member.as_bytes())), statement.by.as_deref(), &self.answer.typed.gives_up_tree(&address)));
        }
        let (landed, opening) = self.landed(tree, statement)?;
        let rule = rule_of(statement);
        let source = self.read_by(&rule, own)?;
        let differs = self.differing(statement, tree.label.as_deref(), &source, true);
        if !differs.is_empty() {
            let begun = self.answer.line_of(&Next::Begin).unwrap_or_default();
            let said = format!("The import of {address} was started under other options than this line gives: {}. It goes on under its own, with none of them on the line: `{}`. It was begun as `{begun}`.", named_options(&differs), self.answer.typed.goes_on());
            self.answer.differing_options = differs.into_iter().map(|(option, _)| option.to_string()).collect();
            return Err(Stop::before(said, Next::Continue));
        }
        let label = tree.label.clone().unwrap_or_default();
        let at = folder.as_ref().map_or_else(PathBuf::new, |(at, _)| at.clone());
        let super::goes_on::GoesOn { landed, source, stored } = self.to_go_on(landed, opening, source, &label, &rule, own, &at)?;
        ground.stored = stored;
        let (told, unread) = self.told(health);
        let mut plan = self.planned_by(source, &rule, &label, &ground, told, own)?;
        // The one that stands is the one the tree will have.
        plan.statement.clone_from(&landed.statement);
        plan.since = Some(self.answer.since.clone().unwrap_or_default());
        plan.of_look = Some(address.clone());
        plan.of_commit.clone_from(&statement.commit);
        if plan.told.uploads == Ok(false) && !plan.uploads.to_send.is_empty() {
            let gives_up = self.answer.typed.gives_up_tree(&address);
            let said = format!(
                "This board takes no uploads now, and the import of {address} still has to send {}: {}. It goes on once the board takes them again: `{}`. The other way is to give it up: `{gives_up}`.",
                if plan.uploads.to_send.len() == 1 { "a file" } else { "files" },
                shown_all(&plan.uploads.to_send),
                self.answer.typed.goes_on()
            );
            return Err(self.with_its_plan(plan, Stop::refused(said)));
        }
        let plan = self.ready_to_send(plan, unread, false)?;
        Ok(Checked { folder, way: Way::GoOn(Box::new(landed), Box::new(plan)) })
    }

    /// Says in the answer that the stopped `tree` stands.
    pub(super) fn stands_there(&mut self, tree: &Listed) {
        self.answer.tree = Some(tree.tree.address.clone());
        self.answer.record.clone_from(&tree.record);
        (self.answer.designated, self.answer.titled, self.answer.stood) = (true, true, true);
        if tree.tree.published {
            self.answer.titled = tree.record.is_some();
            self.answer.public.stopped(tree.record.is_none());
        } else {
            self.answer.public.import = Of::ALook;
        }
    }

    /// Holds `source` to what `look` took (TREE-RECORD-1763 to
    /// TREE-RECORD-1765).
    ///
    /// A file the look lacks counts as come, though it was left out by a lower
    /// cap. One that only a cap lowered since keeps out does not count as gone
    /// (TREE-RECORD-1788); where it changed it is named, and makes no other
    /// look (TREE-RECORD-1836).
    fn compared(&self, look: &Listed, statement: &Statement, source: &Source) -> Result<Compared, Stop> {
        if !statement.unknown.is_empty() || !self.differing(statement, look.label.as_deref(), source, false).is_empty() {
            return Ok(Compared::Differs);
        }
        if matches!(source.origin, Origin::Commit(_)) {
            // A commit's files are its id's; what the look can lack is what was
            // above the cap then.
            let cap = statement.options.per_file_cap.unwrap_or(u64::MAX);
            let lacked = source.entries.iter().any(|entry| uploaded(entry).is_some() && entry.size() > cap);
            return Ok(if lacked { Compared::Differs } else { Compared::Same(Vec::new()) });
        }
        let Some(record) = &look.record else { return Ok(Compared::Unread) };
        let Some(before) = self.opening(record)?.took else { return Ok(Compared::Unread) };
        let now = super::staging::took(&source.entries);
        let mut capped = Vec::new();
        for (path, file) in &before {
            if now.get(path) == Some(file) {
                continue;
            }
            match source.capped.iter().find(|capped| capped.path == *path) {
                Some(kept_out) if now.get(path).is_none() => {
                    let mode = if kept_out.executable { 0o100_755 } else { 0o100_644 };
                    if !(ListRow { mode, cell: kept_out.cell.clone(), upload: true }).same(file) {
                        capped.push(path.clone());
                    }
                }
                _ => return Ok(Compared::Differs),
            }
        }
        let come = now.keys().any(|path| !before.contains_key(path));
        Ok(if come { Compared::Differs } else { Compared::Same(capped) })
    }

    /// Returns the options of a person's in which this line differs from a
    /// record (TREE-RECORD-1738), each by the name it is given under, with the
    /// record's own. A continue is held to those alone that its line gives
    /// (TREE-RECORD-1426), and a name counts at a commit only where one is
    /// given (TREE-RECORD-1759).
    pub(super) fn differing(&self, statement: &Statement, stands: Option<&[u8]>, source: &Source, given_alone: bool) -> Vec<(&'static str, String)> {
        let (options, rule) = (&statement.options, &self.wanted.rule);
        let listed = |values: Option<&[Vec<u8>]>| match values {
            None | Some([]) => "none".to_string(),
            Some(values) => values.iter().map(|value| shown(value)).collect::<Vec<String>>().join(", "),
        };
        let mut differs = Vec::new();
        if options.published != Some(self.wanted.published) && !given_alone {
            differs.push(if self.wanted.published { ("--published", "a private tree".to_string()) } else { ("--private", "a published tree".to_string()) });
        }
        if options.exclude.as_deref() != Some(rule.exclude()) && !(given_alone && rule.exclude().is_empty()) {
            differs.push(("--exclude", listed(options.exclude.as_deref())));
        }
        // A path that is left out stands in no record, and is no difference.
        let per_byte: Vec<&Vec<u8>> = rule.per_byte().iter().filter(|path| !source.leaves_out(path)).collect();
        if options.per_byte.as_ref().is_none_or(|own| !own.iter().eq(per_byte.iter().copied())) && !(given_alone && per_byte.is_empty()) {
            differs.push(("--per-byte", listed(options.per_byte.as_deref())));
        }
        let by_name = self.wanted.name.is_some() || !given_alone && self.answer.of_a_folder;
        if by_name && stands != Some(&label_of(self.wanted, source)[..]) {
            differs.push(("--name", stands.map_or_else(|| "none".to_string(), shown)));
        }
        // The branch counts where the line names one by its flag: which one a
        // revision goes through is what git says of it (TREE-RECORD-1741).
        let given = self.answer.line.as_ref().and_then(|line| line.reference.as_ref()).filter(|_| self.wanted.reference.is_some());
        if given.is_some_and(|given| statement.reference.as_ref() != Some(given)) {
            differs.push(("--ref", statement.reference.as_deref().map_or_else(|| "none".to_string(), shown)));
        }
        differs
    }

    /// Returns the stored files that the finished `looks` of this source name,
    /// as far as `source` has a use for them: none of those is sent again
    /// (TREE-RECORD-1670).
    pub(super) fn stored_by(&self, looks: &[(Listed, Statement)], source: &Source, own: Own<'_>) -> Result<BTreeSet<Stored>, Stop> {
        let mut wanted: BTreeSet<Stored> = source.entries.iter().filter_map(uploaded).map(|cell| (cell.hash, cell.size)).collect();
        let mut stored = BTreeSet::new();
        for (look, statement) in looks {
            if wanted.is_empty() {
                break;
            }
            let holds: Vec<Stored> = match (&source.origin, &look.record) {
                (Origin::Folder(_), Some(record)) => self.opening(record)?.took.into_iter().flatten().filter(|(_, row)| row.upload).map(|(_, row)| (row.cell.hash, row.cell.size)).collect(),
                // A commit's look has no list: its files are the commit's, by
                // the rule that its record states.
                (Origin::Commit(_), _) if statement.unknown.is_empty() => read_source(self.wanted, &rule_of(statement), own)?.entries.iter().filter_map(uploaded).map(|cell| (cell.hash, cell.size)).collect(),
                _ => Vec::new(),
            };
            stored.extend(holds.into_iter().filter(|content| wanted.remove(content)));
        }
        Ok(stored)
    }

    /// Looks at what skep keeps in the folder that the line names, and keeps it for the
    /// act: where a commit is read there is none.
    pub(super) fn looks_at_the_folder(&mut self) -> Result<Option<(PathBuf, Standing)>, Stop> {
        let InTheFolder { at, note } = in_the_folder(self.wanted, &mut self.answer)?;
        if let Some(note) = note.filter(|note| !self.answer.before.contains(note)) {
            self.tell(&note);
        }
        self.folder.clone_from(&at);
        Ok(at)
    }

    /// Takes the folder's lock, where this run does not hold it, and returns whether the
    /// checks are to be made again: another run was at work there meanwhile
    /// (SOURCE-CLIENT-1595).
    pub(super) fn takes_the_folder(&mut self, held: &mut Option<Held>) -> Result<bool, Stop> {
        let (Some((at, standing)), None) = (self.folder.clone(), &held) else { return Ok(false) };
        let mut waited = false;
        let seat = &mut self.seat;
        *held = Some(record::take(&at, &mut || {
            waited = true;
            seat.waiting();
        })?);
        self.holds_the_folder = true;
        if waited {
            self.answer.before.push(WAITS.to_string());
        }
        Ok(waited || !record::look(&at)?.is_as(&standing))
    }

    /// Says, at a plan alone, which paths stand on another filesystem than the
    /// folder's own. Whether that one exchanges two files is asked by the act,
    /// since it takes a write.
    pub(super) fn apart(&self, at: &Path, plan: &Plan) -> Result<(), Stop> {
        use std::os::unix::fs::MetadataExt;
        let own = std::fs::metadata(at).map_err(|e| Stop::Failed(format!("{}: {e}", shown(at.as_os_str().as_encoded_bytes()))))?.dev();
        let own = self.filesystem.device(at, own);
        Ok(record::apart(at, own, self.filesystem, plan.source.entries.iter().map(|entry| entry.path.as_str()))?)
    }

    /// Refuses where the account has no home: a tree is never its first
    /// document (TREE-RECORD-1192, TREE-RECORD-1193). What comes next is the act
    /// that makes one, which was cut short before it did.
    pub(super) fn has_a_home(&self, health: &Health) -> Result<(), Stop> {
        if self.reader().metadata(&doc_1_of(&self.account))?.is_some() {
            return Ok(());
        }
        Err(match makes_the_home(self.board, health.claimant(), &self.account).map_err(Stop::halt)? {
            MakesTheHome::Claim => Stop::before("This account has no home page yet: the claim of this board was cut short before it made one. `skep claim` typed again finishes it, and makes nothing twice.", Next::Claim),
            MakesTheHome::Hire(owner) => Stop::refused(format!("This account has no home page yet: it is an agent's, and its hire was cut short before it made one. The `skep hire` that began it, typed again by its owner {owner}, finishes it.")),
            MakesTheHome::Bind { account, principal } => Stop::before("This account has no home page yet. Run `skep bind` first; it makes one.", Next::Bind { account, principal }),
        })
    }

    /// Returns whether the folder's record at `at` names a published tree of this
    /// board's; a look's record gives way to what this run would make there
    /// (SOURCE-CLIENT-1109, SOURCE-CLIENT-1111).
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where it is of another board, or another account's look.
    pub(super) fn is_of_a_project(&mut self, at: &Path, record: &Record) -> Result<bool, Stop> {
        let Config { tree, principal, .. } = &record.config;
        self.answer.tree = Some(tree.clone());
        if !of_this_board(self.board, &record.config)? {
            return Err(another_boards(at, &record.config));
        }
        if published(&self.reader(), at, &record.config)? {
            self.answer.public.is_anothers();
            return Ok(true);
        }
        let account = account_of(tree).unwrap_or_default();
        if account != self.account {
            // An export into the folder may have been made by a third.
            let (whose, next) = match principal.filter(|principal| *principal != self.principal) {
                Some(principal) => (format!(" as principal {principal}"), Then::Next(Next::As(principal))),
                None => (String::new(), Then::Nothing),
            };
            return Err(Stop::Refused {
                said: vec![format!(
                    "{} is the folder of {tree}, a look of another account, {account}. Whoever holds that account's key can go on{whose}; anyone else can import a copy of the folder, without its `{}`, under their own account.",
                    shown(at.as_os_str().as_encoded_bytes()),
                    record::FOLDER
                )],
                then: next,
            });
        }
        self.answer.tree = None;
        Ok(false)
    }

    /// Reads who holds a live grant of the whole account, and so reads each
    /// document of it, those yet to be made among them.
    fn readers(&self) -> Result<Vec<Grantee>, Stop> {
        let issued = issued(self.board, Some(self.token), &self.account).map_err(Stop::halt)?;
        Ok(issued.into_iter().filter(|(grant, state)| *state == GrantState::Live && grant.is_over(&self.account)).map(|(grant, _)| grant.grantee).collect())
    }

    /// Returns the refusal of a plain start whose source is a stopped tree's
    /// (TREE-RECORD-1424 to TREE-RECORD-1426), with all that whoever reads it
    /// needs to choose between the two ways on, and with neither of them as the
    /// next command.
    pub(super) fn stopped_already(&mut self, tree: &Listed, statement: &Statement, folder: Option<&Path>) -> Result<Stop, Stop> {
        let address = tree.tree.address.clone();
        let Came::Short(reached) = tree.came else { return Err(Stop::Failed(format!("{address} has a state"))) };
        self.stands_there(tree);
        self.begun_by(statement, tree.label.as_deref());
        let far = tree.record.as_ref().filter(|_| tree.tree.published).map(|record| self.reads_how_far(&address, record)).transpose()?;
        let mut said = vec![format!(
            "An import of this stopped {}, or still goes on: its {} is {address}, and its record {}.",
            reached.stopped().unwrap_or("on its way"),
            if tree.tree.published { "published project" } else { "tree" },
            tree.record.as_deref().unwrap_or("does not stand yet")
        )];
        if let Some(newest) = tree.newest.or(tree.started) {
            said.push(format!("Its newest write is at position {}{}.", newest.at, newest.time.map_or_else(String::new, |time| format!(", {}", clock(time)))));
        }
        if folder.is_none() {
            said.push(how_to_tell());
        }
        let others: Vec<String> = self.answer.trees.iter().skip(1).map(|other| if other.tree.published { format!("{}, a published project, whose words are public as far as they had gone out", other.tree.address) } else { other.tree.address.clone() }).collect();
        if !others.is_empty() {
            said.push(format!("Another of this source stopped too: {}.", others.join("; ")));
        }
        let rule = rule_of(statement);
        let own = self.own.beside(Some(self.token));
        let source = self.read_by(&rule, own);
        let differs = match &source {
            Ok(source) => self.differing(statement, tree.label.as_deref(), source, false),
            Err(_) => Vec::new(),
        };
        if !differs.is_empty() {
            said.push(format!("It was started under other options than this line gives: {}. To go on with it takes none of them.", named_options(&differs)));
        }
        self.answer.differing_options = differs.into_iter().map(|(option, _)| option.to_string()).collect();
        if let Some(far) = &far {
            // Which files' words are out goes by the list of what was taken of a folder,
            // which may hold others by now, and by a commit's own files.
            let entries = if folder.is_some() { self.entries_taken(far.draft.as_deref())? } else { source.as_ref().ok().map(|source| source.entries.clone()) };
            if let Some(entries) = entries {
                let words = laid_out(tree.label.as_deref().unwrap_or_default(), &entries);
                self.reaches_into(&entries, &words, far.head.extent);
                if folder.is_none() {
                    self.sent_and_unnamed(&entries, &words, far)?;
                }
            }
        }
        if tree.tree.published {
            said.extend(self.answer.public.said(Some(&address), true, tree.record.as_deref(), None));
        }
        if let Some(at) = folder {
            said.push(match record::is_held(at) {
                // This run took the folder itself, once the one that it waited for was gone.
                _ if self.holds_the_folder => "No other run on this machine holds this folder now.".to_string(),
                Ok(true) => "A run on this machine holds this folder now, so it is still at work here: let it come to its end, unless the import is to be given up.".to_string(),
                Ok(false) => "No run on this machine holds this folder now.".to_string(),
                Err(fault) => format!("Whether a run holds this folder now is not known: {fault}."),
            });
            let since = self.how_it_stands(tree, statement, source, at, far.as_ref())?;
            said.extend(since.in_the_way());
            if !since.goes_on() {
                said.push("It can be gone on with once those are as they were and nothing leaves one out, and is refused until then.".to_string());
            }
            said.extend(if tree.tree.published { since.beside_a_project(statement.reference.is_some()) } else { since.beside_it() });
            self.answer.differing_files = since.needed.iter().map(|(path, _)| path).chain(since.left_out.iter().map(|(path, _)| path)).cloned().collect();
            self.answer.since = Some(since);
            said.push("It may be of a folder at this same path on another machine: then no act on it is this folder's, which comes in from another path.".to_string());
        }
        said.push(format!("To go on with it: `{}`, which goes on {}. To give it up: `{}`.", self.answer.typed.goes_on(), goes_on_with(folder.is_some(), statement.commit.as_deref()), self.answer.typed.gives_up_tree(&address)));
        Ok(Stop::Refused { said, then: Then::Nothing })
    }

    /// Holds the folder at `at` to what the stopped import of `tree` took of
    /// it; `far` is how far a published one has come.
    fn how_it_stands(&mut self, tree: &Listed, statement: &Statement, source: Result<Source, Stop>, at: &Path, far: Option<&Far>) -> Result<Since, Stop> {
        let unread = |why: String| Since { unread: Some(why), ..Since::default() };
        let source = match source {
            Ok(source) => source,
            Err(stop) => return Ok(unread(stop.said())),
        };
        if tree.tree.published {
            let took = far.and_then(|far| far.draft.as_ref()).map(|draft| self.begun_with(draft)).transpose()?.and_then(|opening| opening.took);
            let extent = far.map_or(0, |far| far.head.extent);
            return Ok(took.map_or_else(|| unread("the list of what was taken of it does not read.".to_string()), |took| held_to(&took, &source, tree.label.as_deref().unwrap_or_default(), extent, at).0));
        }
        match self.landed(tree, statement) {
            Ok((landed, opening)) => Ok(opening.took.map_or_else(|| unread("its list does not read.".to_string()), |took| self.since(&landed, &took, &source, tree.label.as_deref().unwrap_or_default(), at))),
            Err(stop @ Stop::Refused { .. }) => Ok(unread(stop.said())),
            Err(stop) => Err(stop),
        }
    }

    /// Returns, of the trees of one source, the stopped one that a run goes on
    /// with or gives up: the one written to last, by its newest write. Every
    /// stopped one stands in the answer, that one first.
    pub(super) fn latest_stopped(&mut self, of_it: &[(Listed, Statement)]) -> Result<Option<(Listed, Statement)>, Stop> {
        let (mut listed, statements): (Vec<Listed>, Vec<Statement>) = of_it.iter().filter(|(listed, _)| listed.came.is_stopped()).cloned().unzip();
        if listed.is_empty() {
            return Ok(None);
        }
        newest_writes(&self.reader(), &self.account, &mut listed)?;
        let mut both: Vec<(Listed, Statement)> = listed.into_iter().zip(statements).collect();
        both.sort_by_key(|(listed, _)| std::cmp::Reverse(listed.newest.or(listed.started).map(|moment| moment.at)));
        self.answer.trees = both.iter().map(|(listed, _)| listed.clone()).collect();
        Ok(Some(both.swap_remove(0)))
    }

    // ── a place for the uploads ───────────────────────────────────────

    /// Refuses where the account has no place left for an upload that the plan
    /// makes, unless a person's typed word makes one (TREE-RECORD-1669,
    /// TREE-RECORD-1671, TREE-RECORD-1676), which leaves one that is still being sent
    /// (TREE-RECORD-1672); returns the plan by what the board
    /// tells after it.
    fn with_a_place(&mut self, mut plan: Plan, planning: bool) -> Result<Plan, Stop> {
        let taken = |deposits: &Deposits| deposits.uploads.len() >= PLACES;
        let open = match &plan.told.deposits {
            Ok(deposits) if taken(deposits) => deposits.uploads.clone(),
            _ => return Ok(plan),
        };
        let mut said = vec!["This account has no place left for another upload.".to_string()];
        said.extend(open.iter().map(unfinished));
        let ends = !planning && self.seat.ends(&said, &open);
        if !ends {
            let first = open.iter().map(|open| open.expires).min().unwrap_or_default();
            said.push(format!("The first lapses on {}. From that day the same line can go on.", day(first)));
            return Err(self.with_its_plan(plan, Stop::Refused { said, then: Then::Next(if self.answer.stood { Next::Continue } else { Next::Same }) }));
        }
        let mut sending = Vec::new();
        for upload in &open {
            match end(self.board, Some(self.token), &upload.id) {
                Ok(()) => {}
                // It lapsed, or another ended it.
                Err(ActFault::Refused(refusal)) if refusal.why == UploadWhy::NoUpload => {}
                Err(ActFault::Refused(refusal)) if refusal.why == UploadWhy::UploadHeld => sending.push(unfinished(upload)),
                Err(fault) => return Err(fault.into()),
            }
        }
        if !sending.is_empty() {
            self.tell(&format!("Still being sent, and left: {}.", sending.join("; ")));
        }
        let deposits = deposits(self.board, Some(self.token))?;
        if taken(&deposits) {
            return Err(Stop::before("Every upload of this account is still being sent, so no place is free yet.", if self.answer.stood { Next::Continue } else { Next::Same }));
        }
        self.tell("The uploads are ended, and the import goes on.");
        self.ended_uploads = true;
        plan.told.deposits = Ok(deposits);
        Ok(plan)
    }
}

/// The line that lists the imports at work on the machine it is typed on, each with what
/// it reads, on a Mac as on Linux. It goes by the program's own name, which stands ahead of
/// its line, so one at a path with a space in it is listed, and a shell or a script whose
/// own line has the words is not.
pub(super) const LISTS_THE_RUNS: &str = "ps axwwo ucomm,command | grep '^skep .*skep import'";

/// Returns how whoever meets an import of a commit that has not ended finds out whether
/// a run is still at work on it, which no read of the board can tell (TREE-RECORD-1425).
///
/// The one time that a run at work writes nothing for long is while it reads the
/// project back and proves it, which took 14 to 23 seconds of 44.5 million
/// positions beside the board; what is said allows it three times that.
fn how_to_tell() -> String {
    format!("Whether a run is still at work on it no read of the board tells. On the machine that began it, `{LISTS_THE_RUNS}` lists each import that is at work there. From anywhere, type this line again after a while: a run at work has a newer write by then. The longest that one goes without a write is while it reads the whole project back, once all its words are public: about a minute for each 40 million positions beside the board, and longer over a network.")
}

/// Returns the refusal of a run that cannot go by a record: it names the
/// record, what is wrong with it, the build that wrote it, and the way on
/// (TREE-RECORD-1832).
pub(super) fn unknown_member(tree: &str, record: Option<&str>, wrong: &str, by: Option<&str>, gives_up: &str) -> Stop {
    Stop::refused(format!(
        "The import of {tree} stopped, and this build cannot go on with it: the statement of its record {} {wrong}. The build that wrote it, {}, or a newer one goes on with it. The other way is to give it up: `{gives_up}`.",
        record.unwrap_or("that stands"),
        by.map_or_else(|| "which it does not name".to_string(), |by| shown(by.as_bytes()))
    ))
}

/// Returns the rule that a look's record states, by which its files were read.
pub(super) fn rule_of(statement: &Statement) -> Rule {
    let options = &statement.options;
    let (exclude, per_byte) = (options.exclude.clone().unwrap_or_default(), options.per_byte.clone().unwrap_or_default());
    // The patterns were taken by the build that wrote them.
    Rule::new(exclude, per_byte, options.per_file_cap.unwrap_or(super::PER_FILE_CAP)).unwrap_or_default()
}

/// Returns what the board knows a source by (TREE-RECORD-1769), of one that is
/// not read.
pub(super) fn key_of_source(source: &SourceAt) -> Result<OutsideKey, Stop> {
    match source {
        SourceAt::Folder(folder) => {
            let Key { name, path_sha256 } = Key::of(resolved(folder)?.as_os_str().as_encoded_bytes());
            Ok(OutsideKey::Folder { name, path_sha256 })
        }
        SourceAt::Commit { folder, revision } => commit::named(folder, revision).map(|id| OutsideKey::Commit { id }).map_err(|refused| Stop::refused(refused.to_string())),
    }
}

/// Returns the trees whose record says that it was made of what `key` names.
pub(super) fn listed_with<'s>(stated: &'s Stated, key: &'s OutsideKey) -> impl Iterator<Item = (Listed, Statement)> + 's {
    stated.iter().filter_map(move |(listed, stated)| match stated {
        Some(Ok(statement)) if statement.key.as_ref() == Some(key) => Some((listed.clone(), statement.clone())),
        _ => None,
    })
}

/// Returns the trees whose record does not read, each with what is wrong.
fn unread_trees(stated: &Stated) -> Vec<(Listed, String)> {
    stated.iter().filter_map(|(listed, stated)| if let Some(Err(unread)) = stated { Some((listed.clone(), format!("its statement {}", unread.fault))) } else { None }).collect()
}

/// Returns the commit whose files a source is, whole.
pub(super) fn commit_id(source: &Source) -> Option<&str> {
    match &source.origin {
        Origin::Commit(read) => Some(&read.commit),
        Origin::Folder(folder::Folder { by: folder::By::Git(folder::WorkTree { head: Some(folder::Head { commit, whole: true, .. }), .. }), .. }) => Some(commit),
        Origin::Folder(_) => None,
    }
}

/// Returns the trees a plan names: each with no title, and each published one
/// that was made of `commit`.
fn of_trees(stated: &Stated, commit: Option<&str>) -> Vec<Listed> {
    let bears = |(listed, stated): &&(Listed, Option<Result<Statement, Unstated>>)| match listed.came {
        Came::Short(Reached::Tree) => true,
        Came::Finished { .. } => listed.tree.published && commit.is_some() && matches!(stated, Some(Ok(statement)) if statement.commit.as_deref() == commit),
        Came::Short(_) => false,
    };
    stated.iter().filter(bears).map(|(listed, _)| listed.clone()).collect()
}

pub(super) fn named_options(differs: &[(&'static str, String)]) -> String {
    differs.iter().map(|(option, own)| format!("`{option}` (its record has {own})")).collect::<Vec<String>>().join(", ")
}
