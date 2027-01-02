//! Whose board and whose person a line on a folder is on.
//!
//! What a flag says holds first, then what the folder's own record says, then a
//! variable, and of the principal last the store's one binding
//! (SOURCE-CLIENT-1008, SOURCE-CLIENT-1009). A variable that says otherwise
//! than the folder is told, and the folder goes on (SOURCE-CLIENT-1004).
//!
//! **A folder can come from somebody else**, with skep's record in it. So where
//! that record alone names a board, and the store holds no binding there,
//! nobody signs in there and nothing goes there until the line names the board
//! (SOURCE-CLIENT-1745).
//!
//! **A line that acts by an address** ([`Acting`]) goes by the folder that it is typed in
//! all the same: `share`, `merge`, `restore` and `allow` name a draft or a version and no
//! project, and two boards can hold the same addresses. So whoever stands in a project's
//! folder acts on that project's board and as that folder's person, as at every command
//! of a project, and each says which board that is before it acts. Where the board that
//! answers is not the folder's, one made again at the same address say, the address on the
//! line is not taken for one of this board's unless the line names the board
//! ([`held`], TREE-RECORD-1774).
//!
//! **What stands behind a line that is handed on** ([`Settings`]) is what a
//! flag gave and what the folder's record gave, so that the line can be typed
//! from any folder; what a variable gave holds there too, and is not spelled, but in
//! a line for where no record stands, which is to hold in another shell as well.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use skep_client::board::{Board, Scope};
use skep_client::ceremony::handshake::{handshake, Session, Site};
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::origin::Origin;
use skep_client::sign::Signer;
use skep_client::store::{FileStore, KeySelector, KeyStore, Purpose};
use skep_client::tree::record::{self, Config};
use skep_client::tree::source::shown;
use skep_client::tree::typed::{Besides, Settings};

use super::reading::{held, By, Unread};
use super::{clipped, dialer, key_named, known_flags, principal_or_bound, select_key, store_of, talk, Stop};
use crate::args::{CommandLine, Usage, BOARD_VARIABLE, PRINCIPAL_VARIABLE};

/// The board and the person that a line goes by.
pub(super) struct Settled {
    /// The board; `None` where nothing names one.
    pub(super) origin: Option<Origin>,
    /// The principal; `None` where the store's one binding is to say.
    pub(super) principal: Option<u64>,
    /// Whether the folder's record alone names the board: neither the line nor
    /// a variable does.
    pub(super) board_by_the_record: bool,
    /// Whether it alone names the principal.
    pub(super) principal_by_the_record: bool,
    /// What names the principal.
    pub(super) named_by: NamedBy,
    /// What stands behind each line that is handed on.
    pub(super) settings: Settings,
    /// What was said of a variable that says otherwise than the folder, for an
    /// answer's document to have too.
    pub(super) told: Vec<String>,
}

/// What names the principal that a line goes by, and so its account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NamedBy {
    /// `--principal` on the line.
    TheLine,
    /// The record of the folder that the line is typed in.
    TheFolder,
    /// The variable.
    TheVariable,
    /// The key store, which holds one for the board.
    TheStore,
}

impl NamedBy {
    /// Returns it as an answer says it.
    pub(super) fn told(self) -> String {
        match self {
            NamedBy::TheLine => "named by --principal on this line".to_string(),
            NamedBy::TheFolder => "named by the record of this folder".to_string(),
            NamedBy::TheVariable => format!("named by the variable {PRINCIPAL_VARIABLE}"),
            NamedBy::TheStore => "the only one that your key store holds for this board".to_string(),
        }
    }

    /// Returns it as a document says it.
    pub(super) fn word(self) -> &'static str {
        match self {
            NamedBy::TheLine => "line",
            NamedBy::TheFolder => "folder",
            NamedBy::TheVariable => "variable",
            NamedBy::TheStore => "store",
        }
    }
}

/// Says that a variable names another `what` than the folder, which goes on,
/// and returns the words.
pub(super) fn told_apart(variable: &str, what: &str, folder: &str) -> String {
    let said = format!("{variable} names another {what} than this folder does. The folder's holds: {folder}.");
    talk(&said);
    said
}

/// Returns what the line of `c` itself gives to stand behind the lines that are handed on,
/// and where the variables say that the keys are; `principal` is the one that it goes by.
/// The board and the person that a variable gives are the caller's to add, since the
/// folder's record comes first.
///
/// # Errors
///
/// A variable whose value is not UTF-8 text.
pub(super) fn behind(c: &CommandLine, principal: Option<u64>) -> Result<Settings, Usage> {
    let whole = |path: PathBuf| std::path::absolute(&path).unwrap_or(path);
    let (dir, key) = (c.path("--dir").map(whole), c.path("--key").map(whole));
    let besides = Besides {
        dir: if dir.is_none() { c.store_by_variable()?.map(whole) } else { None },
        key: if key.is_none() { c.key_file()?.map(whole) } else { None },
        ..Besides::default()
    };
    Ok(Settings { board: c.value("--board").map(str::to_string), dir, key, principal: c.value("--principal").and(principal), besides })
}

/// Returns the board that a folder's record names.
///
/// # Errors
///
/// A record whose board is no origin.
pub(super) fn of_the_record(config: &Config) -> Result<Origin, Usage> {
    config.origin.parse().map_err(|e| Usage(format!("the folder's record names the board '{}', which is {e}", clipped(&shown(config.origin.as_bytes())))))
}

impl Settled {
    /// Reads the settings of `c`, where `record` is what the folder it is on
    /// says of itself.
    ///
    /// # Errors
    ///
    /// A setting that is given badly, a variable whose value is not UTF-8 text among
    /// them, and a record whose board is no origin.
    pub(super) fn of(c: &CommandLine, record: Option<&Config>) -> Result<Settled, Usage> {
        let (mut origin, mut principal) = (c.origin_given()?, c.principal()?);
        let (mut board_by_the_record, mut principal_by_the_record) = (false, false);
        let mut told = Vec::new();
        let mut named_by = match (c.value("--principal"), principal) {
            (Some(_), _) => NamedBy::TheLine,
            (None, Some(_)) => NamedBy::TheVariable,
            (None, None) => NamedBy::TheStore,
        };
        let mut settings = behind(c, principal)?;
        if let Some(config) = record {
            let theirs = shown(config.origin.as_bytes());
            let named = c.value("--board").is_some();
            if !named {
                let own = of_the_record(config)?;
                let agrees = origin.as_ref().is_some_and(|origin| *origin == own);
                if origin.is_some() && !agrees {
                    told.push(told_apart(BOARD_VARIABLE, "board", &theirs));
                }
                board_by_the_record = !agrees;
                settings.board = Some(config.origin.clone());
                origin = Some(own);
            }
            // A line for another board leaves the folder's person with its
            // board.
            let same_board = origin.as_ref().is_some_and(|origin| origin.to_string() == config.origin);
            if let (None, Some(theirs), true) = (c.value("--principal"), config.principal, same_board) {
                if principal.is_some_and(|who| who != theirs) {
                    told.push(told_apart(PRINCIPAL_VARIABLE, "principal", &theirs.to_string()));
                }
                principal_by_the_record = principal != Some(theirs);
                settings.principal = Some(theirs);
                principal = Some(theirs);
                named_by = NamedBy::TheFolder;
            }
        }
        settings.besides.board = origin.as_ref().filter(|_| settings.board.is_none()).map(ToString::to_string);
        settings.besides.principal = principal.filter(|_| settings.principal.is_none());
        Ok(Settled { origin, principal, board_by_the_record, principal_by_the_record, named_by, settings, told })
    }

    /// Returns the board where the folder's record alone names it and `store`
    /// holds no binding there: one that nobody here has ever signed in at.
    ///
    /// # Errors
    ///
    /// A store that does not read.
    pub(super) fn unknown_board(&self, store: Option<&FileStore>) -> Result<Option<&Origin>, Halt> {
        let Some(origin) = self.origin.as_ref().filter(|_| self.board_by_the_record) else { return Ok(None) };
        let known = match store {
            Some(store) => !store.principals_at(origin)?.is_empty(),
            None => false,
        };
        Ok((!known).then_some(origin))
    }
}

/// What a line that acts by an address did not do where it goes by no folder.
const UNSENT: &str = "nothing was sent to the board";

/// What a line goes by that acts on a board by an address, and is on no project.
pub(super) struct Acting {
    pub(super) board: Board,
    pub(super) store: FileStore,
    /// What stands behind each line that is handed on.
    pub(super) settings: Settings,
    principal: Option<u64>,
    /// What named it, where the line did not.
    named_by: Option<&'static str>,
    key_file: Option<PathBuf>,
}

impl Acting {
    /// Settles the board and the person of `c`, by the folder that it is typed in where
    /// that is a project's. The board is asked for its chain alone, and not where the line
    /// names another origin than the folder's.
    ///
    /// # Errors
    ///
    /// In this order: a folder's record that does not read; a setting given badly, and a
    /// board that nothing names, exit 2; and a board that the folder's record alone names
    /// and that this key store has never signed in at, exit 3 (SOURCE-CLIENT-1745); and what
    /// [`held`] gives, where the board is the one that the record names.
    pub(super) fn of(c: &CommandLine) -> Result<Acting, Stop> {
        let here = std::env::current_dir().map_err(|e| Halt::face("where this runs is not known", e.to_string(), "run it in a folder that stands"))?;
        let folder = record::nearest(&here).map_err(|fault| Halt::face("the record of this folder does not read", fault.to_string(), "nothing was asked of the board: run the line in another folder"))?;
        let mut config = folder.as_ref().map(|(_, config)| config);
        let given = c.origin_given()?.filter(|_| c.value("--board").is_some());
        let mut asked = None;
        // A line that names the board goes by nothing of the record of another one.
        if let (Some((root, own)), Some(origin)) = (&folder, given.filter(|origin| config.is_some_and(|config| config.origin == origin.to_string()))) {
            c.principal()?;
            let board = asked.insert(Board::new(origin, dialer()));
            if let Some(anothers) = held(c, board, (root, own), By::AnAddress, UNSENT).map_err(Unread::stop)? {
                talk(format!("{} This line names the board, and goes by the line.", anothers.is()));
                config = None;
            }
        }
        let settled = Settled::of(c, config)?;
        let origin = match &settled.origin {
            Some(origin) => origin.clone(),
            None => c.origin()?,
        };
        if let Some(config) = config.filter(|config| c.value("--board").is_some() && config.origin != origin.to_string()) {
            talk(format!("This folder is that of the project {}, on the board {}. This line names another board, and goes by the line: {origin}.", config.tree, shown(config.origin.as_bytes())));
        }
        let store = store_of(c)?;
        if let Some(origin) = settled.unknown_board(Some(&store))? {
            return Err(Stop::Ended { said: format!("nothing was sent to the board {origin}: this folder's record alone names it, and this key store has never signed in there. A folder can come from somebody else, with that record in it. Where that board is meant, name it on the same line: `--board {origin}`"), code: 3 });
        }
        if let Some(warning) = plaintext_non_loopback_warning(&origin) {
            talk(warning);
        }
        let board = asked.unwrap_or_else(|| Board::new(origin, dialer()));
        if let (Some((root, own)), None) = (&folder, c.value("--board")) {
            held(c, &board, (root, own), By::AnAddress, UNSENT).map_err(Unread::stop)?;
        }
        let named_by = match (settled.principal, c.value("--principal")) {
            (_, Some(_)) => None,
            (Some(_), None) if settled.settings.principal.is_some() => Some("this folder's record names that principal"),
            (Some(_), None) => Some("the variable SKEP_PRINCIPAL names that principal"),
            (None, None) => Some("it is the one principal that the key store has for this board"),
        };
        Ok(Acting { board, store, settings: settled.settings, principal: settled.principal, named_by, key_file: c.key_file()? })
    }

    /// Opens the run's own session, of content scope, by the key that the line or the
    /// store names, and says on which board it acts and as whom, `doing` what.
    ///
    /// Content scope, as `skep session` opens its (RES-63): each write of these commands is
    /// a content write under that key, never a credential act.
    ///
    /// # Errors
    ///
    /// The halt of the selection or of the handshake.
    pub(super) fn signs_in(&self, c: &CommandLine, doing: &str) -> Result<SignedIn<'_>, Stop> {
        let Acting { board, store, .. } = self;
        let principal = principal_or_bound(self.principal, store, board)?;
        let key = select_key(self.key_file.as_deref().map(Path::new), store, board, principal, Purpose::Sign)?;
        let signer: Arc<dyn Signer> = Arc::from(store.signer(&KeySelector::Path(&key.path))?);
        let session = handshake(board, Scope::Content, &*signer, principal, Site::Session)?;
        let key = key_named(&key);
        let named_by = self.named_by.map(|by| format!("; {by}")).unwrap_or_default();
        talk(format!("{doing} as principal {principal} at account {} with key {key}, on the board {}{named_by}", session.account(), board.dialed()));
        Ok(SignedIn { session, signer, principal, key, known: known_flags(c, board, principal) })
    }
}

/// A session that a line acts in.
pub(super) struct SignedIn<'b> {
    pub(super) session: Session<'b>,
    pub(super) signer: Arc<dyn Signer>,
    pub(super) principal: u64,
    /// The key, as a line names it.
    pub(super) key: String,
    /// The flags that each line which is handed on carries of this run's own.
    pub(super) known: String,
}
