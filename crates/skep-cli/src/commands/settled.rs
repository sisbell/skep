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
//! from any folder; what a variable gave holds there too, and is not spelled.

use skep_client::halt::Halt;
use skep_client::origin::Origin;
use skep_client::store::FileStore;
use skep_client::tree::record::Config;
use skep_client::tree::source::shown;
use skep_client::tree::typed::Settings;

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
    /// What stands behind each line that is handed on.
    pub(super) settings: Settings,
    /// What was said of a variable that says otherwise than the folder, for an
    /// answer's document to have too.
    pub(super) told: Vec<String>,
}

/// Says that a variable names another `what` than the folder, which goes on,
/// and returns the words.
pub(super) fn told_apart(variable: &str, what: &str, folder: &str) -> String {
    let said = format!("{variable} names another {what} than this folder does. The folder's holds: {folder}.");
    talk(&said);
    said
}

impl Settled {
    /// Reads the settings of `c`, where `record` is what the folder it is on
    /// says of itself.
    ///
    /// # Errors
    ///
    /// A setting that is given badly, and a record whose board is no origin.
    pub(super) fn of(c: &CommandLine, record: Option<&Config>) -> Result<Settled, Usage> {
        let (mut origin, mut principal) = (c.origin_given()?, c.principal()?);
        let (mut board_by_the_record, mut principal_by_the_record) = (false, false);
        let mut told = Vec::new();
        let whole = |flag: &str| c.path(flag).map(|path| std::path::absolute(&path).unwrap_or(path));
        let mut settings = Settings { board: c.value("--board").map(str::to_string), dir: whole("--dir"), key: whole("--key"), principal: c.value("--principal").and(principal), ..Settings::default() };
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
            }
        }
        settings.by_variable = (origin.as_ref().filter(|_| settings.board.is_none()).map(ToString::to_string), principal.filter(|_| settings.principal.is_none()));
        Ok(Settled { origin, principal, board_by_the_record, principal_by_the_record, settings, told })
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
