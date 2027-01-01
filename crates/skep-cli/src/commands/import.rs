//! `skep import`, the twenty-sixth command, over `skep_client::tree::import`:
//! a project's files brought in as a private look, or published as a project, or the
//! plan of either printed.
//!
//! The library reads the files, makes every check, does the act and says how
//! it ended; this file is the line, the key, the typed word and the two
//! streams.
//!
//! **The forms.** A folder as it stands, or with `--git` a commit, comes in as a
//! look with `--private` and is published with `--published`; `--dry-run` prints the
//! plan of either and ends. A folder in git that holds what its commit does not is
//! published with `--allow-dirty` alone. `--continue` goes on
//! with an import that stopped, and `--abandon` gives one up; each takes the
//! folder it is run in where none is given. With neither kind an import is into
//! a tree that stands (SOURCE-CLIENT-1500): files, each by its name, come into an open
//! change of it, which is `bringing`'s. A whole folder does not yet: in the
//! folder of a project it says what stands, and writes the folder's record where that
//! is lost, and a look it refuses by its name.
//!
//! **Whose board, and as whom** (`settled`). What a flag says, then what the
//! record of the very folder that the line names says, then a variable: neither
//! a folder above that one nor the one that the line is typed in counts, since
//! a private import asks no yes and nothing takes its words off a board again.
//! With neither kind the nearest folder above counts too. A giving up by a
//! tree's address goes by no folder. A board that the folder alone names, and
//! that the store knows nothing of, is sent nothing until the line names it
//! (SOURCE-CLIENT-1745).
//!
//! **A board is needed for all but a plan.** A dry run asks one by reads alone,
//! where it is named, and says each thing it could not ask, ending 0 all the
//! same (TREE-RECORD-1710).
//!
//! **What comes in is looked through for secrets**, the keys of this machine's
//! store among them, with a board or without one. A private import tells each
//! match and goes on. A published dry run ends as the act would
//! (TREE-RECORD-1682, TREE-RECORD-1709): at a match, 3, with its rows and every
//! line of the plan printed all the same. Each match is a line of its own on
//! stderr, by its place and its kind.
//!
//! **What it prints.** On stdout one line, the ending's word first and the
//! state's address after it (SOURCE-CLIENT-1284), and beneath it, at a dry run,
//! the plan's rows; or with `--json` the one document. On stderr what is said:
//! the plan before the act, a count while it runs, with how far words are public by
//! then, at a terminal alone (SOURCE-CLIENT-1581), and the answer, whose last
//! line repeats the import (TREE-RECORD-1780). Every line that is given to be
//! typed is the library's.
//!
//! **An interrupt** ends the command at once while it has sent nothing: the
//! system's own answer to it stands till then. From the first file or the first
//! write on, the keyboard's, and the two by which a program or a closing
//! terminal ends one, set a flag that the library reads between two requests:
//! it makes no other write, and says what stands (TREE-RECORD-1845). A second
//! one ends the command at once. One that the command was started to pass over,
//! as by `nohup`, it passes over still.
//!
//! **The yes to a publication** (SOURCE-CLIENT-1291 to 1294) is a word that a
//! person types at a terminal behind the whole plan, [`PUBLISH`] or, at a giving
//! up, [`GIVE_UP`], and [`IMPORT`] at a look that another account would read at once; or
//! the plan's digest on the line, `--yes=<digest>`. Off a
//! terminal with neither, the plan is the answer, with its digest, and is printed as
//! a dry run's is: 3. No line that comes next holds a digest.
//!
//! **The word that ends uploads** is typed at a terminal and nowhere else
//! (TREE-RECORD-1676): off one the refusal says when a place is free.
//!
//! **The exits** are the library's ([`Answer::exit_code`]): 3 for a refusal of
//! its own and for a stop, 1 for the board's refusal and 4 for a board out of
//! reach, each of the last two with nothing written.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use skep_client::address::account_of;
use skep_client::board::{Board, Scope};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::leak_gate::OwnSecrets;
use skep_client::media::upload::Upload;
use skep_client::media::MAX_FILE_BYTES;
use skep_client::sign::Signer;
use skep_client::store::{FileStore, KeySelector, KeyStore, Purpose};
use skep_client::tree::import::{abandon, import as bring_in, turned_away, without_a_kind, Act, Answer, Doing, Ending, HowFar, Opened, Seat, SourceAt, Stopped, Wanted, Word, WAITS};
use skep_client::tree::known::Known;
use skep_client::tree::plan::Plan;
use skep_client::tree::record::{self, Config, System};
use skep_client::tree::source::class::Rule;
use skep_client::tree::source::shown;
use skep_client::tree::typed::Settings;

use super::settled::Settled;
use super::share::confirm_by;
use super::{act_of, data, data_verbatim, dialer, has_terminal, principal_or_bound, select_key, sent, store_of, talk, Stop};
use crate::args::{built_from, CommandLine, Usage};
use crate::terminal::Terminal;

/// The word a person types to end the uploads that take every place.
const END: &str = "end";

/// The word a person types to publish, or to publish what is still to go.
const PUBLISH: &str = "publish";

/// The word a person types to bring in a look that another account reads at once.
const IMPORT: &str = "import";

/// The words a person types to give a published import up.
const GIVE_UP: &str = "give up";

/// How often a count is said while the files come in.
pub(super) const EVERY: Duration = Duration::from_secs(1);

/// What a line does.
enum Does {
    /// It makes a tree of a source, goes on with one, or shows the plan.
    BringsIn(Wanted),
    /// It brings files into the tree that stands at a folder, or shows what it would do.
    WithNoKind(SourceAt, bool),
    /// It gives up an import that stopped, by this yes where the line gives one.
    GivesUp(Stopped, Option<String>),
}

/// What the command line asks, judged whole before anything is read.
struct Asked {
    does: Does,
    /// Whether the answer is printed as one document.
    json: bool,
    /// The board, where one is named, and the key.
    board: Option<Asking>,
    /// The key store whose keys what comes in is compared with.
    store: Option<FileStore>,
    /// Each folder that this person's keys may stand in, that one among them.
    key_stores: Vec<PathBuf>,
    /// What stands behind each line that the answer gives to be typed.
    settings: Settings,
    /// What was said of the settings, before anything was done.
    told: Vec<String>,
    /// Why the act is turned away before anything is asked of a board.
    turned_away: Option<String>,
    /// Whose the folder is, where its record alone names the person: what one
    /// who is another is told.
    theirs: Option<String>,
}

/// A board, and by which key a session is opened there.
pub(super) struct Asking {
    pub(super) board: Board,
    store: FileStore,
    principal: Option<u64>,
    key_file: Option<PathBuf>,
}

impl Asking {
    /// Reads the key's settings for `board`, as `principal` where one is named.
    pub(super) fn at(c: &CommandLine, board: Board, principal: Option<u64>) -> Result<Asking, Usage> {
        Ok(Asking { board, store: store_of(c)?, principal, key_file: c.key_file()? })
    }
}

impl Asked {
    /// Reads the line whole, before a file or a board is.
    ///
    /// # Errors
    ///
    /// In this order: the folder absent where a tree is made; an `--exclude`
    /// pattern that would leave nothing out; a setting given badly; the board
    /// absent where the act needs one, exit 2; and a key store that does not
    /// read.
    fn of(c: &CommandLine) -> Result<Asked, Stop> {
        let (goes_on, gives_up) = (c.switch("--continue"), c.switch("--abandon"));
        let folder = match c.folder() {
            Some(folder) => folder,
            None if goes_on || gives_up => PathBuf::from("."),
            None => return Err(Usage("<folder> is required: the folder to bring in, or any folder of the repository `--git` reads".into()).into()),
        };
        let source = match c.value("--git") {
            Some(revision) => SourceAt::Commit { folder: folder.clone(), revision: revision.to_string() },
            None => SourceAt::Folder(folder.clone()),
        };
        let bytes = |values: &[String]| values.iter().map(|value| value.as_bytes().to_vec()).collect::<Vec<Vec<u8>>>();
        let rule = Rule::new(bytes(c.values("--exclude")), bytes(c.values("--per-byte")), MAX_FILE_BYTES).map_err(|fault| Usage(format!("--exclude: {fault}")))?;
        let (published, plans) = (c.switch("--published"), c.is_a_dry_run());
        let yes = c.value("--yes").map(str::to_string);
        if yes.as_ref().is_some_and(|yes| yes.len() != 64 || !yes.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))) {
            return Err(Usage("--yes: the digest of a plan is 64 of the digits 0 to 9 and a to f, whole as the plan gives it".into()).into());
        }
        let by_address = c.value("--tree").filter(|_| gives_up);
        let with_no_kind = !(gives_up || published || c.switch("--private") || goes_on);
        if with_no_kind {
            if let Some(flag) = ["--yes", "--ref", "--proof"].into_iter().find(|flag| c.value(flag).is_some()) {
                return Err(Usage(format!("`{flag}` belongs to an import with --published{}, and is refused without it", if flag == "--ref" { "" } else { ", or to --continue" })).into());
            }
        }
        // A record that does not read is the library's to tell of.
        let own: Option<(PathBuf, Config)> = match by_address {
            Some(_) => None,
            None if with_no_kind => record::nearest(&std::fs::canonicalize(&folder).unwrap_or_else(|_| folder.clone())).ok().flatten(),
            None => record::own(&folder).ok().flatten().map(|config| (folder.clone(), config)),
        };
        let (at, record) = own.map_or((folder, None), |(at, config)| (at, Some(config)));
        let settled = Settled::of(c, record.as_ref())?;
        let (settings, told) = (settled.settings.clone(), settled.told.clone());
        let store = c.store_dir_if_any()?.map(FileStore::open);
        let does = if gives_up {
            Does::GivesUp(by_address.map_or(Stopped::Of(source), |tree| Stopped::Tree(tree.to_string())), yes)
        } else if with_no_kind {
            Does::WithNoKind(source, plans)
        } else {
            let act = match (goes_on, plans) {
                (true, _) => Act::Continue,
                (_, true) => Act::Plan,
                _ => Act::Make,
            };
            Does::BringsIn(Wanted { source, published, rule, name: c.value("--name").map(|name| name.as_bytes().to_vec()), act, settings: settings.clone(), built_from: built_from().map(str::to_string), reference: c.value("--ref").map(str::to_string), yes, proof: c.proof(), allow_dirty: c.switch("--allow-dirty") })
        };
        let needs_a_board = match &does {
            Does::BringsIn(wanted) => wanted.act != Act::Plan,
            Does::WithNoKind(..) => false,
            Does::GivesUp(..) => true,
        };
        let mut turned_away = settled.unknown_board(store.as_ref())?.map(|origin| {
            let skeps = std::fs::canonicalize(&at).unwrap_or(at.clone()).join(record::FOLDER);
            format!(
                "This folder's own record names the board {origin}, which neither this line nor SKEP_BOARD names, and at which this key store has never signed in. Nothing was sent there. Where that board is meant, name it: `--board {origin}`. To bring the folder onto another board, move {} out of the folder, and what is set aside in it goes with it and is named by nothing afterwards; then run the same line again with `--board` and that other board's address.",
                shown(skeps.as_os_str().as_encoded_bytes())
            )
        });
        let board = match settled.origin {
            // Nothing is asked of it, nor of the key store.
            _ if turned_away.is_some() => None,
            Some(origin) => Some(Asking::at(c, Board::new(origin, dialer()), settled.principal)?),
            None if needs_a_board => return Err(Usage("--board (or SKEP_BOARD) is required: neither the line nor the folder that it names says to which board".into()).into()),
            None => None,
        };
        let theirs = record.as_ref().filter(|_| settled.principal_by_the_record && !with_no_kind).map(whose);
        if let (None, Some(asking), Some(theirs)) = (&turned_away, &board, &theirs) {
            if !asking.has_a_key() {
                turned_away = Some(format!("No key of that principal's is in this key store. {theirs}"));
            }
        }
        Ok(Asked { does, json: c.switch("--json"), board, store, key_stores: c.key_stores()?, settings, told, turned_away, theirs })
    }
}

/// Says whose a folder is, by its record, and what anyone else can do.
fn whose(config: &Config) -> String {
    format!(
        "This folder is that of a tree of the account {}, which principal {} made. Whoever holds that key can go on. Anyone else can import a copy of the folder, without its `{}`, under their own account.",
        account_of(&config.tree).unwrap_or_default(),
        config.principal.unwrap_or_default(),
        record::FOLDER
    )
}

/// Imports what the line names, or shows what it would bring in, goes on with
/// an import that stopped, or gives one up.
///
/// # Errors
///
/// A line that does not say what it must, exit 2; every ending but the three
/// good ones, by its own exit; and the halt a write stdout refuses comes to.
pub fn import(c: &CommandLine) -> Result<(), Stop> {
    let mut asked = Asked::of(c)?;
    let mut told = std::mem::take(&mut asked.told);
    let board = asked.board.as_ref().map(|asking| &asking.board);
    // The session's end is a request of the run's too.
    let _patiently = board.map(Board::patiently);
    let mut hand = Hand { asking: asked.board.as_ref(), theirs: asked.theirs.as_deref(), store: asked.store.as_ref(), key_stores: &asked.key_stores, session: None, said: BTreeMap::new(), saying: Saying::begun(), interrupts: None };
    let own = hand.own_secrets();
    let answer = match (&asked.turned_away, &asked.does) {
        (Some(said), does) => turned_away(does.source(), &asked.settings, said.clone(), &own),
        (None, does) => {
            if let Some(warning) = board.and_then(|board| plaintext_non_loopback_warning(board.dialed())) {
                talk(&warning);
                told.push(warning);
            }
            match does {
                Does::BringsIn(wanted) => bring_in(board, wanted, &mut hand, &System),
                Does::WithNoKind(source, plans) => without_a_kind(board, source, *plans, &asked.settings, &mut hand, &System),
                Does::GivesUp(which, yes) => abandon(&needed(&asked)?.board, which, yes.as_deref(), &asked.settings, &mut hand),
            }
        }
    };
    let answer = answer.behind(told).with(hand.close());
    if asked.json {
        data_verbatim(answer.document().to_string().as_bytes())?;
    } else {
        data(opening(&answer))?;
        // The whole plan, however a run that ends at it ended.
        if let (true, Some(plan)) = (answer.answers_its_plan(), &answer.plan) {
            for row in plan.rows() {
                data(row)?;
            }
            // Whoever keeps the plan alone has the yes to it too.
            if let Ok(digest) = plan.digest() {
                data(format!("The digest of this plan: {digest}"))?;
            }
        }
    }
    if answer.exit_code() != 0 {
        return Err(stopped(&answer));
    }
    answer.on_the_screen().iter().for_each(talk);
    Ok(())
}

impl Does {
    /// Returns the source that the line names, where it names one.
    fn source(&self) -> Option<&SourceAt> {
        match self {
            Does::BringsIn(wanted) => Some(&wanted.source),
            Does::WithNoKind(source, _) | Does::GivesUp(Stopped::Of(source), _) => Some(source),
            Does::GivesUp(Stopped::Tree(_), _) => None,
        }
    }
}

/// Returns the board that a line which needs one named.
fn needed(asked: &Asked) -> Result<&Asking, Usage> {
    asked.board.as_ref().ok_or_else(|| Usage("--board (or SKEP_BOARD) is required".into()))
}

/// Returns the one line an ending opens stdout with: its word, and the address
/// of the state that stands.
fn opening(answer: &Answer) -> String {
    match (&answer.snapshot, answer.ending) {
        (Some(state), Ending::Landed | Ending::Unchanged) => format!("{} {}", answer.ending.word(), state.snapshot),
        _ => answer.ending.word().to_string(),
    }
}

/// Returns the stop of an ending that is not a good one: what it says, the act
/// beneath a transport fault, and the line that comes next.
fn stopped(answer: &Answer) -> Stop {
    let mut said: Vec<String> = answer.on_the_screen();
    // Only of a board that nothing reached is there something to mend: what
    // else came of a request is told by the answer itself.
    let nothing_reached = answer.halt.as_ref().filter(|halt| matches!(halt, Halt::Dial(fault) if !fault.reached()));
    said.extend(nothing_reached.and_then(|halt| act_of(halt, sent())).map(|act| format!("act: {act}")));
    said.extend(answer.next_line().map(|next| format!("next: {next}")));
    Stop::Ended { said: said.join("\n  "), code: answer.exit_code() }
}

// ── the hand ──────────────────────────────────────────────────────────────

/// What a person is told right before the first words go out.
const GOES_PUBLIC: &str = "From here on words go out, and each is public for good: to interrupt this keeps in only what has not gone out.";

/// How long at the most a person at a terminal sees nothing of an import that is at
/// work.
const SILENT_FOR: Duration = Duration::from_secs(4);

/// How often the time since the last word is looked at.
const LOOKS: Duration = Duration::from_millis(250);

/// Says at a terminal what a run is at, wherever nothing else was said for
/// [`SILENT_FOR`]: while a file is read or an answer waited for too, since it goes by a
/// clock of its own.
struct Saying {
    at: Arc<Mutex<At>>,
    ended: Arc<AtomicBool>,
    clock: Option<JoinHandle<()>>,
}

/// What a run is at, by when, and when a person was last told anything.
struct At {
    what: Option<&'static str>,
    since: Instant,
    said: Instant,
}

impl At {
    /// Returns what is to be said by `now`, where nothing was for long enough.
    fn due(&mut self, now: Instant) -> Option<String> {
        let what = self.what.filter(|_| now.duration_since(self.said) >= SILENT_FOR)?;
        self.said = now;
        Some(format!("{what} ({} seconds so far)", now.duration_since(self.since).as_secs()))
    }
}

impl Saying {
    fn begun() -> Saying {
        let now = Instant::now();
        let at = Arc::new(Mutex::new(At { what: None, since: now, said: now }));
        let ended = Arc::new(AtomicBool::new(false));
        let clock = has_terminal().then(|| {
            let (at, ended) = (Arc::clone(&at), Arc::clone(&ended));
            std::thread::spawn(move || {
                while !ended.load(Ordering::Relaxed) {
                    std::thread::sleep(LOOKS);
                    // Said under the lock, so that no word of the run's own comes
                    // between the look and the saying.
                    let mut at = at.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(line) = at.due(Instant::now()).filter(|_| !ended.load(Ordering::Relaxed)) {
                        talk(line);
                    }
                }
            })
        });
        Saying { at, ended, clock }
    }

    fn at(&self) -> MutexGuard<'_, At> {
        self.at.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Says `lines`, which count as a word to whoever waits.
    fn says(&self, lines: impl IntoIterator<Item = impl Display>) {
        let mut at = self.at();
        lines.into_iter().for_each(talk);
        at.said = Instant::now();
    }

    /// Keeps what the run is at from here on.
    fn doing(&self, what: Option<&'static str>) {
        let mut at = self.at();
        (at.what, at.since) = (what, Instant::now());
    }
}

impl Drop for Saying {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::Relaxed);
        if let Some(clock) = self.clock.take() {
            let _ = clock.join();
        }
    }
}

/// Whoever runs the command: their key, and what they are shown and asked.
struct Hand<'c> {
    asking: Option<&'c Asking>,
    /// Whose the folder is, where its record alone names the person.
    theirs: Option<&'c str>,
    store: Option<&'c FileStore>,
    /// Each folder that their keys may stand in.
    key_stores: &'c [PathBuf],
    session: Option<Session<'c>>,
    /// When a count of each kind was last said.
    said: BTreeMap<&'static str, Instant>,
    /// What says what the run is at where nothing else does.
    saying: Saying,
    /// What the signals that interrupt the run set, once it has begun.
    interrupts: Option<Arc<AtomicBool>>,
}

impl Hand<'_> {
    /// Closes the session where one stands; returns what to say where the
    /// board did not close it. The act stands as it ended all the same.
    fn close(self) -> Option<String> {
        let halt = self.session?.close().err()?;
        Some(format!("The session was not closed, and lapses by itself: {}.", halt.to_string().lines().next().unwrap_or_default()))
    }

    /// Says a count of the kind `what`, at a terminal alone and no oftener than
    /// [`EVERY`] but for the last. Each kind goes by its own time: that words are
    /// public waits for no count of what was sent before them.
    fn count(&mut self, done: u64, of: u64, what: &'static str, also: &str) {
        let due = self.said.get(what).is_none_or(|said| said.elapsed() >= EVERY) || done == of;
        if due && has_terminal() {
            self.said.insert(what, Instant::now());
            self.saying.says([format!("{done} of {of} {what}{also}")]);
        }
    }
}

impl Seat for Hand<'_> {
    fn session(&mut self) -> Result<Opened, Halt> {
        let Some(asking) = self.asking else { return Err(Halt::face("no session was opened", "no board was named", "name one with --board, or SKEP_BOARD")) };
        let opened = asking.session_with_its_key().map_err(|halt| match (halt, self.theirs) {
            // The key that stands here is not one of that account's.
            (Halt::Halt(mut face), Some(theirs)) => {
                face.state = format!("{}. {theirs}", face.state.trim_end_matches('.'));
                Halt::Halt(face)
            }
            (halt, _) => halt,
        })?;
        let (opened, signer) = opened;
        let session = self.session.insert(opened);
        Ok(Opened { token: session.token().clone(), principal: session.principal(), account: session.account().to_string(), signer: Some(signer) })
    }

    fn own_secrets(&self) -> OwnSecrets {
        self.store.map_or_else(OwnSecrets::none, FileStore::own_secrets)
    }

    fn key_stores(&self) -> Vec<PathBuf> {
        self.key_stores.to_vec()
    }

    fn known(&self) -> Option<Known> {
        self.store.map(|store| Known::in_store(store.root()))
    }

    fn shown(&mut self, plan: &Plan) {
        self.saying.says(plan.before_the_act());
    }

    fn waiting(&mut self) {
        self.saying.says([WAITS]);
    }

    fn ends(&mut self, said: &[String], _open: &[Upload]) -> bool {
        if !has_terminal() {
            return false;
        }
        self.saying.doing(None);
        self.saying.says(said);
        let what = format!("Type `{END}` to end them. Nothing they had sent is kept.");
        confirm_by(&mut Terminal, &mut |line| talk(line), &what, END, "ending of the uploads").is_ok()
    }

    fn can_say_yes(&self) -> bool {
        has_terminal()
    }

    fn says_yes(&mut self, word: Word) -> bool {
        let (what, expected, act) = match word {
            Word::Publishes => ("Type `publish` to publish all of this, for good, or `no` to publish nothing.", PUBLISH, "publication"),
            Word::GoesOn => ("Type `publish` to publish what is still to go, for good, or `no` to publish nothing more.", PUBLISH, "publication"),
            Word::IsRead => ("Type `import` to bring this in all the same, or `no` to bring nothing in.", IMPORT, "import"),
            Word::GivesUp => ("Type `give up` to give this import up, or `no` to leave it as it is.", GIVE_UP, "giving up"),
        };
        confirm_by(&mut Terminal, &mut |line| talk(line), what, expected, act).is_ok()
    }

    fn told(&mut self, line: &str) {
        self.saying.says([line]);
    }

    fn doing(&mut self, what: Option<Doing>) {
        self.saying.doing(what.map(|what| what.words));
        if let Some(what) = what.filter(|what| what.at_once && has_terminal()) {
            self.saying.says([what.words]);
        }
    }

    fn begins(&mut self) {
        if self.interrupts.is_some() {
            return;
        }
        let interrupted = Arc::new(AtomicBool::new(false));
        for (_, signal) in INTERRUPTS.into_iter().filter(|(name, _)| !passed_over(name)) {
            // In this order: the first one sets the flag, and one that finds it
            // set ends the process, by the status a shell gives that signal.
            // Where no handler can be set the system's own answer to it stands.
            let _ = signal_hook::flag::register_conditional_shutdown(signal, 128 + signal, Arc::clone(&interrupted));
            let _ = signal_hook::flag::register(signal, Arc::clone(&interrupted));
        }
        self.interrupts = Some(interrupted);
    }

    fn interrupted(&self) -> bool {
        self.interrupts.as_ref().is_some_and(|interrupted| interrupted.load(Ordering::Relaxed))
    }

    fn sent(&mut self, files: u64, of: u64) {
        self.count(files, of, "files sent by the upload", "");
    }

    fn goes_public(&mut self) {
        if has_terminal() {
            self.saying.says([GOES_PUBLIC]);
        }
    }

    fn public(&mut self, how_far: HowFar) {
        let HowFar { positions, of, files, of_files } = how_far;
        self.count(positions, of, "positions are public", &format!(", and {files} of {of_files} files' words are public whole"));
    }

    fn came(&mut self, files: u64, of: u64) {
        self.count(files, of, "files have their page", "");
    }
}

/// The signals that interrupt a run: the keyboard's, the one by which a program
/// ends another, and a closing terminal's.
const INTERRUPTS: [(&str, i32); 3] = [("INT", signal_hook::consts::SIGINT), ("TERM", signal_hook::consts::SIGTERM), ("HUP", signal_hook::consts::SIGHUP)];

/// Returns whether this process was started to pass over the signal `name`.
///
/// A process that is started here passes over what this one does, so a shell
/// that outlives the signal it sends to itself says so. No safe call asks the
/// system.
fn passed_over(name: &str) -> bool {
    let line = format!("kill -s {name} $$; exit 0");
    Command::new("/bin/sh").args(["-c", &line]).output().is_ok_and(|ended| ended.status.success())
}

impl Asking {
    /// Returns whether the line, the environment or the store names a key or
    /// a principal for this board.
    ///
    /// # Errors
    ///
    /// A store that does not read.
    pub(super) fn names_a_key(&self) -> Result<bool, Halt> {
        Ok(self.principal.is_some() || self.key_file.is_some() || !self.store.principals_at(self.board.dialed())?.is_empty())
    }

    /// Returns whether a key stands here that the line, or the store, selects
    /// for the principal: none is asked of the board.
    pub(super) fn has_a_key(&self) -> bool {
        let selected = match (&self.key_file, self.principal) {
            (Some(path), _) => self.store.select(&KeySelector::Path(path), Purpose::Sign),
            (None, principal) => self.store.select(&KeySelector::Board { origin: self.board.dialed(), principal }, Purpose::Sign),
        };
        selected.is_ok()
    }

    /// Opens a session by the key the line or the store names.
    ///
    /// # Errors
    ///
    /// The halt of the selection or of the handshake.
    pub(super) fn session(&self) -> Result<Session<'_>, Halt> {
        self.session_with_its_key().map(|(session, _)| session)
    }

    /// Opens one so, and returns the key that opened it beside it: each public write
    /// of an import is signed by that.
    ///
    /// # Errors
    ///
    /// [`Asking::session`]'s.
    pub(super) fn session_with_its_key(&self) -> Result<(Session<'_>, Arc<dyn Signer>), Halt> {
        let Asking { board, store, .. } = self;
        let principal = principal_or_bound(self.principal, store, board)?;
        let key = select_key(self.key_file.as_deref().map(Path::new), store, board, principal, Purpose::Sign)?;
        let signer: Arc<dyn Signer> = Arc::from(store.signer(&KeySelector::Path(&key.path))?);
        let session = handshake(board, Scope::Content, &*signer, principal, Site::Session)?;
        Ok((session, signer))
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use skep_client::sheet::shell_word as quoted;

    use super::{At, LOOKS, SILENT_FOR};

    /// Whoever waits at a terminal has a word of what is being done before five seconds
    /// have gone by without one, again and again, and none too many: not while a count
    /// was said a moment ago, and not while they are asked something.
    #[test]
    fn no_stretch_of_five_seconds_goes_by_without_a_word() {
        assert!(SILENT_FOR + LOOKS < Duration::from_secs(5));
        let now = Instant::now();
        let after = |seconds: u64| now + Duration::from_secs(seconds);
        let mut at = At { what: Some("It reads."), since: now, said: now };
        assert_eq!(at.due(after(3)), None);
        assert_eq!(at.due(after(4)).as_deref(), Some("It reads. (4 seconds so far)"));
        assert_eq!(at.due(after(7)), None);
        assert_eq!(at.due(after(8)).as_deref(), Some("It reads. (8 seconds so far)"));
        at.said = after(10);
        assert_eq!(at.due(after(13)), None, "a count was said meanwhile");
        at.what = None;
        assert_eq!(at.due(after(60)), None, "a person is asked");
    }

    /// Each word comes back from a shell as it went in, whatever is in it, and
    /// none holds what a terminal would act on.
    #[test]
    fn a_word_of_the_line_is_read_back_by_a_shell_as_it_was() {
        for text in ["src/a.txt", "a b", "*.key", "!keep", "it's", "$HOME `x` \"y\" \\", "", "naïve/é", "a\tb\u{1b}[2J\u{202e}'\\x", "-n"] {
            let word = quoted(text);
            assert!(!word.chars().any(|c| c.is_control() || c == '\u{202e}'), "{word}");
            let out = std::process::Command::new("bash").args(["-c", &format!("printf %s {word}")]).output().expect("a shell runs");
            // An option's dash is a word like any other to the shell.
            if text != "-n" {
                assert_eq!(String::from_utf8_lossy(&out.stdout), text, "{word}");
            }
        }
        assert_eq!((quoted("src/a.txt"), quoted("a b")), ("src/a.txt".to_string(), "'a b'".to_string()));
    }
}
