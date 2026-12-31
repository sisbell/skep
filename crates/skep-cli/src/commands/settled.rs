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
//! **What stands behind a line that is handed on** ([`Settings`]) is what a
//! flag gave and what the folder's record gave, so that the line can be typed
//! from any folder; what a variable gave holds there too, and is not spelled, but in
//! a line for where no record stands, which is to hold in another shell as well.

use std::path::PathBuf;

use skep_client::halt::Halt;
use skep_client::origin::Origin;
use skep_client::store::FileStore;
use skep_client::tree::record::Config;
use skep_client::tree::source::shown;
use skep_client::tree::typed::{Besides, Settings};

use super::{clipped, talk};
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
                let own = config.origin.parse::<Origin>().map_err(|e| Usage(format!("the folder's record names the board '{}', which is {e}", clipped(&theirs))))?;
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
