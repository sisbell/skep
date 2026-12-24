//! `skep import`, the twenty-sixth command, over `skep_client::tree`: what an
//! import would bring in, printed.
//!
//! It reads a folder, or with `--git` a commit, plans a first import of it and
//! prints the plan (TREE-1155, TREE-1157). It writes nothing, on a board or in
//! the folder, and makes no import: a line without `--dry-run` is refused as
//! usage, before anything is read, since a person who typed one would else
//! take the plan for the act.
//!
//! **Published or private is always said** (TREE-1153), by `--published` or
//! `--private`: neither is safe to take for granted, so a line with neither is
//! refused in the same way.
//!
//! **A board is not needed.** What a board alone knows, whether it takes
//! uploads, how it bounds an edition and what the account has left, is asked
//! where one is named, by reads alone; each thing it did not tell stands in
//! the plan with the reason, and the command ends 0 all the same. A board that
//! failed to answer is never taken for one that said no (SP-14). With a key of
//! the store's the command opens a session of content scope for the account's
//! own figures, and closes it on every way out.
//!
//! **What it prints.** The plan's rows on stdout, or with `--json` the whole
//! plan as one document; on stderr one sentence of what would happen. The
//! library draws all three (SOURCE-CLIENT-1244).
//!
//! **What stops it** beside a usage refusal: a source that is not read whole,
//! a git that fails among them, and a plan past a bound. Both are the
//! command's own refusal, exit 1.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use skep_client::board::{Board, Scope};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::media::upload::deposits;
use skep_client::media::MAX_FILE_BYTES;
use skep_client::store::{FileStore, KeySelector, KeyStore, Purpose};
use skep_client::tree::plan::editions::EditionBound;
use skep_client::tree::plan::{plan, Bounds, Terms, Told};
use skep_client::tree::source::class::Rule;
use skep_client::tree::source::{commit, folder, Origin, Source};

use super::{board_of, data, data_verbatim, principal_or_bound, select_key, store_of, talk, Stop};
use crate::args::{CommandLine, Usage};

/// What the command line asks, judged whole before anything is read.
struct Asked {
    /// The folder read, or the one whose repository is.
    folder: PathBuf,
    /// The revision whose commit comes in, where one is named.
    revision: Option<String>,
    /// Whether the tree would be published, or private.
    published: bool,
    /// What is left out and how a file is classed.
    rule: Rule,
    /// Whether the plan is printed as one document.
    json: bool,
    /// The board asked, where one is named.
    board: Option<Asking>,
}

/// A board, and by which key its account's figures are asked.
struct Asking {
    board: Board,
    store: FileStore,
    principal: Option<u64>,
    key_file: Option<PathBuf>,
}

impl Asked {
    /// Reads the line whole, before a file or a board is.
    ///
    /// # Errors
    ///
    /// In this order: the folder absent; neither `--published` nor
    /// `--private`; `--dry-run` absent; an `--exclude` pattern that would
    /// leave nothing out; and a setting given badly.
    fn of(c: &CommandLine) -> Result<Asked, Usage> {
        let Some(folder) = c.operand() else {
            return Err(Usage("<folder> is required: the folder to bring in, or any folder of the repository `--git` reads".into()));
        };
        let published = match (c.switch("--published"), c.switch("--private")) {
            (true, _) => true,
            (_, true) => false,
            _ => {
                return Err(Usage(
                    "`--published` or `--private` is required: published, anyone can read it for good; private, it is a look that keeps no history".into(),
                ))
            }
        };
        if !(c.switch("--dry-run") || c.switch("-n")) {
            return Err(Usage("`--dry-run` is required: the import itself does not stand yet, and this command prints its plan alone".into()));
        }
        let given = |flag: &str| c.values(flag).iter().map(|value| value.as_bytes().to_vec()).collect::<Vec<Vec<u8>>>();
        let rule = Rule::new(given("--exclude"), given("--per-byte"), MAX_FILE_BYTES).map_err(|fault| Usage(format!("--exclude: {fault}")))?;
        let (principal, key_file) = (c.principal()?, c.key_file()?);
        let board = match c.origin_given()? {
            Some(_) => Some(Asking { board: board_of(c)?, store: store_of(c)?, principal, key_file }),
            None => None,
        };
        Ok(Asked { folder: PathBuf::from(folder), revision: c.value("--git").map(str::to_string), published, rule, json: c.switch("--json"), board })
    }

    /// Reads the files.
    ///
    /// # Errors
    ///
    /// The source's own refusal, in its words.
    fn source(&self) -> Result<Source, Stop> {
        match &self.revision {
            Some(revision) => commit::read(&self.folder, revision, &self.rule),
            None => folder::read(&self.folder, &self.rule),
        }
        .map_err(|refused| Stop::Refusal(refused.to_string()))
    }
}

/// Prints the plan of an import.
///
/// # Errors
///
/// A line that asks for no plan, exit 2; a source that is not read, and a plan
/// past a bound, exit 1; the halt a write stdout refuses comes to; and, where
/// all else passed, the board's refusal to close the session.
pub fn import(c: &CommandLine) -> Result<(), Stop> {
    let asked = Asked::of(c)?;
    let source = asked.source()?;
    let (told, closed) = match &asked.board {
        Some(asking) => asking.ask(),
        None => (Told::nothing("no board was named (`--board`, or SKEP_BOARD)"), Ok(())),
    };
    let label = label_of(&source);
    let terms = Terms { published: asked.published, rule: &asked.rule, label: &label };
    let plan = plan(source, &terms, told, &BTreeMap::new(), &Bounds::default()).map_err(|past| Stop::Refusal(past.to_string()))?;
    if asked.json {
        data_verbatim(plan.document().to_string().as_bytes())?;
    } else {
        for row in plan.rows() {
            data(row)?;
        }
    }
    talk(plan.sentence());
    closed.map_err(Stop::from)
}

/// Returns what the tree would be called: the folder's own name, or that of
/// the repository's root where a commit is read.
fn label_of(source: &Source) -> Vec<u8> {
    match &source.origin {
        Origin::Folder(folder) => folder.key.name.clone(),
        Origin::Commit(read) => folder::Key::of(read.root.as_os_str().as_encoded_bytes()).name,
    }
}

impl Asking {
    /// Asks the board what a plan needs of it, and whether the session closed.
    ///
    /// Nothing here fails the command: what the board did not tell is told in
    /// its place, with the reason.
    fn ask(&self) -> (Told, Result<(), Halt>) {
        let Asking { board, store, .. } = self;
        if let Some(warning) = plaintext_non_loopback_warning(board.dialed()) {
            talk(warning);
        }
        let health = match board.health() {
            Ok(health) => health,
            Err(halt) => return (Told::nothing(&format!("the board gave no answer that reads ({})", first_line(&halt))), Ok(())),
        };
        // Whether it said, and not `false` where it did not.
        let uploads = health.body["media"]["uploads"].as_bool().ok_or_else(|| "the board does not say".to_string());
        let Some(claimant) = health.claimant() else {
            let unclaimed = "this board has not been claimed, so no account can import into it yet";
            return (Told { uploads, ..Told::nothing(unclaimed) }, Ok(()));
        };
        let (deposits, account, closed) = match self.session(board, store) {
            Err(halt) => (Err(format!("no session of an account's was opened ({})", first_line(&halt))), None, Ok(())),
            Ok(session) => {
                let read = deposits(board, Some(session.token())).map_err(|fault| format!("the board did not say what the account has left ({})", first_line(&fault)));
                let account = session.account().to_string();
                (read, Some(account), session.close().map(drop))
            }
        };
        let bound = EditionBound::read(board, account.as_deref().unwrap_or(claimant)).map_err(|halt| format!("the board gave no bound on an edition ({})", first_line(&halt)));
        (Told { uploads, bound, deposits, account }, closed)
    }

    /// Opens a session by the key the line or the store names.
    ///
    /// # Errors
    ///
    /// The halt of the selection or of the handshake.
    fn session<'b>(&self, board: &'b Board, store: &FileStore) -> Result<Session<'b>, Halt> {
        let principal = principal_or_bound(self.principal, store, board)?;
        let key = select_key(self.key_file.as_deref().map(Path::new), store, board, principal, Purpose::Sign)?;
        let signer = store.signer(&KeySelector::Path(&key.path))?;
        handshake(board, Scope::Content, &*signer, principal, Site::Session)
    }
}

/// Returns the first line of a fault's block, which names it.
fn first_line(fault: &impl std::fmt::Display) -> String {
    fault.to_string().lines().next().unwrap_or_default().to_string()
}
