//! `skep import`, the twenty-sixth command, over `skep_client::tree::import`:
//! a project's files brought in as a private tree, or the plan of it printed.
//!
//! The library reads the files, makes every check, does the act and says how
//! it ended; this file is the line, the key, the typed word and the two
//! streams.
//!
//! **The forms.** With `--private` a folder, or with `--git` a commit, comes in
//! as a look; `--dry-run` prints the plan and ends. With `--published` the plan
//! alone is made: the library refuses the act, which is not built yet.
//! `--continue` goes on with an import that stopped, and `--abandon`
//! gives one up; each takes the folder it is run in where none is given. With
//! neither kind an import is into a tree that stands (SOURCE-CLIENT-1500),
//! which a look refuses by its name and which does not stand yet elsewhere.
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
//! the plan before the act, a count while it runs at a terminal alone
//! (SOURCE-CLIENT-1581), and the answer, whose last line repeats the import
//! (TREE-RECORD-1780).
//!
//! **The word that ends uploads** is typed at a terminal and nowhere else
//! (TREE-RECORD-1676): off one the refusal says when a place is free.
//!
//! **The exits** are the library's ([`Answer::exit_code`]): 3 for a refusal of
//! its own and for a stop after a write, 1 for the board's refusal and 4 for a
//! board out of reach, each with nothing written.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use skep_client::board::{Board, Scope};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::leak_gate::OwnSecrets;
use skep_client::media::upload::Upload;
use skep_client::media::MAX_FILE_BYTES;
use skep_client::sheet::{shell_path, shell_word};
use skep_client::store::{FileStore, KeySelector, KeyStore, Purpose};
use skep_client::tree::import::{abandon, import as bring_in, without_a_kind, Act, Answer, Ending, Next, Opened, Seat, SourceAt, Stopped, Wanted};
use skep_client::tree::plan::Plan;
use skep_client::tree::record::System;
use skep_client::tree::source::class::Rule;

use super::share::confirm_by;
use super::{board_of, data, data_verbatim, has_terminal, principal_or_bound, select_key, store_of, talk, Stop};
use crate::args::{build, CommandLine, Usage};
use crate::terminal::Terminal;

/// The word a person types to end the uploads that take every place.
const END: &str = "end";

/// How often a count is said while the files come in.
pub(super) const EVERY: Duration = Duration::from_secs(1);

/// What a line does.
enum Does {
    /// It makes a tree of a source, goes on with one, or shows the plan.
    BringsIn(Wanted),
    /// It brings files into the tree that stands at a folder.
    WithNoKind(SourceAt),
    /// It gives up an import that stopped.
    GivesUp(Stopped),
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
}

/// A board, and by which key a session is opened there.
pub(super) struct Asking {
    pub(super) board: Board,
    store: FileStore,
    principal: Option<u64>,
    key_file: Option<PathBuf>,
}

impl Asking {
    /// Reads the settings, the board among them.
    pub(super) fn of(c: &CommandLine) -> Result<Asking, Usage> {
        Asking::at(c, board_of(c)?, c.principal()?)
    }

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
    /// pattern that would leave nothing out; the board absent where the act
    /// needs one; and a setting given badly.
    fn of(c: &CommandLine) -> Result<Asked, Usage> {
        let (goes_on, gives_up) = (c.switch("--continue"), c.switch("--abandon"));
        let folder = match c.operand() {
            Some(folder) => PathBuf::from(folder),
            None if goes_on || gives_up => PathBuf::from("."),
            None => return Err(Usage("<folder> is required: the folder to bring in, or any folder of the repository `--git` reads".into())),
        };
        let source = match c.value("--git") {
            Some(revision) => SourceAt::Commit { folder, revision: revision.to_string() },
            None => SourceAt::Folder(folder),
        };
        let bytes = |values: &[String]| values.iter().map(|value| value.as_bytes().to_vec()).collect::<Vec<Vec<u8>>>();
        let rule = Rule::new(bytes(c.values("--exclude")), bytes(c.values("--per-byte")), MAX_FILE_BYTES).map_err(|fault| Usage(format!("--exclude: {fault}")))?;
        let (published, plans) = (c.switch("--published"), c.switch("--dry-run") || c.switch("-n"));
        let does = if gives_up {
            Does::GivesUp(c.value("--tree").map_or(Stopped::Of(source), |tree| Stopped::Tree(tree.to_string())))
        } else if published || c.switch("--private") || goes_on {
            let act = if goes_on {
                Act::Continue
            } else if plans {
                Act::Plan
            } else {
                Act::Make
            };
            Does::BringsIn(Wanted { source, published, rule, name: c.value("--name").map(|name| name.as_bytes().to_vec()), act })
        } else {
            Does::WithNoKind(source)
        };
        // A published import is refused with no request, so it wants no board.
        let needs_a_board = match &does {
            Does::BringsIn(wanted) => !wanted.published && wanted.act != Act::Plan,
            Does::WithNoKind(_) => false,
            Does::GivesUp(_) => true,
        };
        let board = if needs_a_board || c.origin_given()?.is_some() { Some(Asking::of(c)?) } else { None };
        let store = c.store_dir_if_any()?.map(FileStore::open);
        Ok(Asked { does, json: c.switch("--json"), board, store })
    }
}

/// Imports what the line names, or shows what it would bring in, goes on with
/// an import that stopped, or gives one up.
///
/// # Errors
///
/// A line that does not say what it must, exit 2; every ending but the three
/// good ones, by its own exit; and the halt a write stdout refuses comes to.
pub fn import(c: &CommandLine) -> Result<(), Stop> {
    let asked = Asked::of(c)?;
    if let Some(warning) = asked.board.as_ref().and_then(|asking| plaintext_non_loopback_warning(asking.board.dialed())) {
        talk(warning);
    }
    let board = asked.board.as_ref().map(|asking| &asking.board);
    let mut hand = Hand { asking: asked.board.as_ref(), store: asked.store.as_ref(), session: None, said: None };
    let answer = match &asked.does {
        Does::BringsIn(wanted) => bring_in(board, wanted, &mut hand, &System),
        Does::WithNoKind(source) => without_a_kind(board, source),
        Does::GivesUp(which) => abandon(&needed(&asked)?.board, which, &mut hand),
    };
    let closed = hand.close();
    let line = Written { c };
    // A name on the line can hold a secret, as a name of the plan's can.
    let next = answer.next.as_ref().map(|next| answer.without_secrets(&line.next(next)));
    let repeat = matches!((&asked.does, answer.ending), (Does::BringsIn(_), Ending::Landed | Ending::Unchanged)).then(|| answer.without_secrets(&line.repeat()));
    if asked.json {
        data_verbatim(answer.document(repeat.as_deref(), next.as_deref()).to_string().as_bytes())?;
    } else {
        data(opening(&answer))?;
        // The whole plan, however a run that ends at it ended.
        if let (Does::BringsIn(Wanted { act: Act::Plan, .. }), Some(plan)) = (&asked.does, &answer.plan) {
            for row in plan.rows() {
                data(row)?;
            }
        }
    }
    if answer.exit_code() != 0 {
        return Err(stopped(&answer, closed, next.as_deref()));
    }
    for line in answer.said.iter().chain(&closed) {
        talk(line);
    }
    if let Some(repeat) = repeat {
        let git = answer.git_version().map_or_else(String::new, |version| format!(", git {version}"));
        talk(format!("To make this import again: {repeat} (skep {}{git}).", build()));
    }
    Ok(())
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
fn stopped(answer: &Answer, closed: Option<String>, next: Option<&str>) -> Stop {
    let mut said: Vec<String> = answer.said.iter().cloned().chain(closed).collect();
    said.extend(answer.halt.as_ref().and_then(super::act_beside).map(|act| format!("act: {act}")));
    said.extend(next.map(|next| format!("next: {next}")));
    Stop::Ended { said: said.join("\n  "), code: answer.exit_code() }
}

// ── the hand ──────────────────────────────────────────────────────────────

/// Whoever runs the command: their key, and what they are shown and asked.
struct Hand<'c> {
    asking: Option<&'c Asking>,
    store: Option<&'c FileStore>,
    session: Option<Session<'c>>,
    /// When a count was last said.
    said: Option<Instant>,
}

impl Hand<'_> {
    /// Closes the session where one stands; returns what to say where the
    /// board did not close it. The act stands as it ended all the same.
    fn close(self) -> Option<String> {
        let halt = self.session?.close().err()?;
        Some(format!("The session was not closed, and lapses by itself: {}.", halt.to_string().lines().next().unwrap_or_default()))
    }

    /// Says a count, at a terminal alone and no oftener than [`EVERY`] but for
    /// the last.
    fn count(&mut self, done: u64, of: u64, what: &str) {
        let due = self.said.is_none_or(|said| said.elapsed() >= EVERY) || done == of;
        if due && has_terminal() {
            self.said = Some(Instant::now());
            talk(format!("{done} of {of} {what}"));
        }
    }
}

impl Seat for Hand<'_> {
    fn session(&mut self) -> Result<Opened, Halt> {
        let Some(asking) = self.asking else { return Err(Halt::face("no session was opened", "no board was named", "name one with --board, or SKEP_BOARD")) };
        let session = self.session.insert(asking.session()?);
        Ok(Opened { token: session.token().clone(), principal: session.principal(), account: session.account().to_string() })
    }

    fn own_secrets(&self) -> OwnSecrets {
        self.store.map_or_else(OwnSecrets::none, FileStore::own_secrets)
    }

    fn shown(&mut self, plan: &Plan) {
        plan.before_the_act().iter().for_each(talk);
    }

    fn waiting(&mut self) {
        talk("Another run holds this folder. This one waits until it has ended, and then looks again.");
    }

    fn ends(&mut self, said: &[String], _open: &[Upload]) -> bool {
        if !has_terminal() {
            return false;
        }
        said.iter().for_each(talk);
        let what = format!("Type `{END}` to end them. Nothing they had sent is kept.");
        confirm_by(&mut Terminal, &mut |line| talk(line), &what, END, "ending of the uploads").is_ok()
    }

    fn told(&mut self, line: &str) {
        talk(line);
    }

    fn sent(&mut self, files: u64, of: u64) {
        self.count(files, of, "files sent by the upload");
    }

    fn came(&mut self, files: u64, of: u64) {
        self.count(files, of, "files are in");
    }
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
        let Asking { board, store, .. } = self;
        let principal = principal_or_bound(self.principal, store, board)?;
        let key = select_key(self.key_file.as_deref().map(Path::new), store, board, principal, Purpose::Sign)?;
        let signer = store.signer(&KeySelector::Path(&key.path))?;
        handshake(board, Scope::Content, &*signer, principal, Site::Session)
    }
}

// ── the line, written back ────────────────────────────────────────────────

/// The line as it was typed, to be written again as one a shell takes.
///
/// It holds each setting that a flag gave, and none that a variable did: what
/// a variable says is the shell's, and holds for the next line too. The folder
/// stands by its whole path, so that the line can be run from anywhere.
struct Written<'c> {
    c: &'c CommandLine,
}

/// How an import's line is opened: its kind, or what it does with one that
/// stopped.
type Flags<'f> = &'f [&'f str];

impl Written<'_> {
    /// Returns the line that makes the import again.
    fn repeat(&self) -> String {
        self.line(&[self.kind()], None)
    }

    /// Returns the line that `next` names.
    fn next(&self, next: &Next) -> String {
        match next {
            Next::Same => self.line(&self.given(), None),
            Next::As(principal) => self.line(&self.given(), Some(*principal)),
            Next::WithNoKind => self.line(&[], None),
            Next::Continue => self.line(&["--continue"], None),
            Next::Abandon { tree: None } => joined([self.source(), vec!["--abandon".into()], self.settings(None)].concat()),
            Next::Abandon { tree: Some(tree) } => joined([vec!["--abandon".into(), "--tree".into(), tree.clone()], self.settings(None)].concat()),
            Next::Look(folder) => joined([vec![folder.display().to_string(), "--private".into()], self.settings(None)].concat()),
            Next::Bind => "skep bind".to_string(),
            Next::Export { tree, folder, at } => format!("{} {}", line_of("export", vec![tree.clone()]), [shell_path(folder), line_of_words([vec!["--at".into(), at.clone()], self.settings(None)].concat())].join(" ")),
        }
    }

    fn kind(&self) -> &'static str {
        if self.c.switch("--published") { "--published" } else { "--private" }
    }

    /// Returns the switches that say what the line does, as they were given.
    fn given(&self) -> Vec<&'static str> {
        ["--published", "--private", "--continue", "--abandon", "--dry-run", "-n"].into_iter().filter(|flag| self.c.switch(flag)).collect()
    }

    fn line(&self, flags: Flags<'_>, principal: Option<u64>) -> String {
        let mut parts = if self.c.value("--tree").is_some() { Vec::new() } else { self.source() };
        parts.extend(flags.iter().map(|flag| flag.to_string()));
        for flag in ["--tree", "--exclude", "--per-byte", "--name"] {
            parts.extend(self.c.values(flag).iter().flat_map(|value| [flag.to_string(), value.clone()]));
        }
        parts.extend(self.settings(principal));
        joined(parts)
    }

    /// Returns the folder, and the revision where one is read.
    fn source(&self) -> Vec<String> {
        let typed = self.c.operand().unwrap_or(".");
        let whole = std::fs::canonicalize(typed).ok().and_then(|whole| whole.to_str().map(str::to_string));
        let mut source = vec![whole.unwrap_or_else(|| typed.to_string())];
        source.extend(self.c.value("--git").into_iter().flat_map(|revision| ["--git".to_string(), revision.to_string()]));
        source
    }

    fn settings(&self, principal: Option<u64>) -> Vec<String> {
        let mut settings = Vec::new();
        for flag in ["--board", "--dir", "--key", "--principal"] {
            let value = match (flag, principal) {
                ("--principal", Some(principal)) => Some(principal.to_string()),
                // A path stands whole, like the folder's.
                ("--dir" | "--key", _) => self.c.value(flag).map(|path| std::path::absolute(path).ok().and_then(|whole| whole.to_str().map(str::to_string)).unwrap_or_else(|| path.to_string())),
                _ => self.c.value(flag).map(str::to_string),
            };
            settings.extend(value.into_iter().flat_map(|value| [flag.to_string(), value]));
        }
        settings
    }
}

/// Returns an import's line of these parts, each as a shell reads it back.
fn joined(parts: Vec<String>) -> String {
    line_of("import", parts)
}

/// Returns a line of the command `verb` of these parts, each as a shell reads
/// it back.
fn line_of(verb: &str, parts: Vec<String>) -> String {
    format!("skep {verb} {}", line_of_words(parts))
}

fn line_of_words(parts: Vec<String>) -> String {
    parts.iter().map(|part| shell_word(part)).collect::<Vec<String>>().join(" ")
}

#[cfg(test)]
mod tests {
    use skep_client::sheet::shell_word as quoted;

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
