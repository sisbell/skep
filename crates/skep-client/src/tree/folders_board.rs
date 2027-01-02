//! Whether a working folder is that of the board that answers.
//!
//! A folder's record names a tree, a change and states by their addresses, and an
//! address is one board's alone. A board that is made again at the same origin gives
//! out the same addresses for other things. So nobody goes by an address of a record
//! before the board's chain was held against the one that the record has ([`hold`]):
//! the chain alone tells two boards apart (SOURCE-CLIENT-1044), and after a wipe no
//! address of such a record is used (TREE-RECORD-1774).
//!
//! **One comparison, and one refusal.** An export is refused over another board's
//! folder (TREE-RECORD-1584), and so is each line that goes by the record of the folder
//! it is typed in. Both say it by [`Anothers::said`].
//!
//! **What was not told is no answer.** A board that gives no chain, and one whose chain
//! does not read, is taken neither for the folder's board nor for another
//! ([`Untold`], SP-14).
//!
//! It is one read, of the board's first record, and none where the same [`Board`] has
//! read it before. Nothing of the folder is written.

use std::path::Path;

use crate::board::Board;
use crate::halt::Halt;
use crate::hex;

use super::record::Config;
use super::source::shown;
use super::typed::Settings;

/// Whose a folder is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whose {
    /// The board's that answers.
    ThisBoards,
    /// Another board's.
    Anothers(Anothers),
}

/// A folder of another board than the one that answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anothers {
    /// The folder, as it is printed.
    at: String,
    /// The tree that its record names.
    tree: String,
    /// The origin that the record names, as it is printed.
    origin: String,
    /// The chain that it names.
    chain: String,
    /// The principal that it names.
    principal: Option<u64>,
    /// The origin that answers, and its chain.
    here: (String, String),
    /// Whether the two are at one origin, so that this board was made after that one.
    made_again: bool,
}

/// Why it was not told whose a folder is.
#[derive(Debug, Clone)]
pub enum Untold {
    /// The board gives no chain.
    NoChain,
    /// Its chain was not read.
    Halt(Halt),
}

/// What a board does that leaves it untold whose a folder is, behind the board's origin.
pub const NO_CHAIN: &str = "gives no chain, the value by which two boards are told apart";

/// Says that it was not told whose the folder at `folder` is, as a sentence opens.
pub fn not_told(folder: &Path) -> String {
    format!("Whether {} is the working folder of this board, or of another one that stood at its address, could not be told", shown(folder.as_os_str().as_encoded_bytes()))
}

/// Holds the chain of `board` against the one that `config`, the record of the folder at
/// `folder`, has.
///
/// # Errors
///
/// [`Untold`], where the board gives no chain or its chain was not read.
pub fn hold(board: &Board, folder: &Path, config: &Config) -> Result<Whose, Untold> {
    let _patiently = board.patiently();
    let term = board.board_term().map_err(Untold::Halt)?.ok_or(Untold::NoChain)?;
    Ok(whose(folder, config, &board.dialed().to_string(), &hex::encode(&term.chain)))
}

/// Returns whose the folder at `folder` is, where the board at `origin` has the chain
/// `chain`.
pub(in crate::tree) fn whose(folder: &Path, config: &Config, origin: &str, chain: &str) -> Whose {
    if config.chain == chain {
        return Whose::ThisBoards;
    }
    Whose::Anothers(Anothers {
        at: shown(folder.as_os_str().as_encoded_bytes()),
        tree: shown(config.tree.as_bytes()),
        origin: shown(config.origin.as_bytes()),
        chain: config.chain.clone(),
        principal: config.principal,
        here: (origin.to_string(), chain.to_string()),
        made_again: config.origin == origin,
    })
}

impl Anothers {
    /// Returns what the folder is, as the opening of a sentence.
    pub fn is(&self) -> String {
        let made_again = if self.made_again { ", made at the same address before this one was" } else { "" };
        format!("{} is the working folder of {} on another board, {} (chain {}…){made_again}; this one is {} (chain {}…).", self.at, self.tree, self.origin, shown(opening(&self.chain).as_bytes()), self.here.0, opening(&self.here.1))
    }

    /// Returns the refusal of the folder: what it is, that its files are left alone, and
    /// the lines that write a project and a change of this board into a new folder.
    /// `settings` are what stands behind those lines. The principal that the record
    /// names is not among them, since a number is one board's too.
    pub fn said(&self, settings: &Settings) -> String {
        let words = Settings { board: Some(self.here.0.clone()), principal: settings.principal.filter(|who| Some(*who) != self.principal), ..settings.clone() }.words();
        format!(
            "{} Nothing of that board's can be given back by this one, so its files are left alone, and no address that its record names is gone by: here it can be that of something else. Export into a new folder: `skep trees{words}` lists your projects on this board, `skep export <project> <a new folder>{words}` writes one, and `skep export --change <change>{words}`, typed in that new folder, lays a change over it.",
            self.is()
        )
    }
}

/// Returns the opening of a chain's value, as many digits as tell two apart.
pub(in crate::tree) fn opening(chain: &str) -> String {
    chain.chars().take(12).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::record::MadeBy;

    fn of(origin: &str, chain: &str, principal: Option<u64>) -> Config {
        Config { origin: origin.to_string(), chain: chain.to_string(), tree: "1.0.1.0.64".to_string(), principal, change: None, sealed: None, base: None, going: None, passed: Vec::new(), made_by: MadeBy::Export }
    }

    fn anothers(config: &Config) -> Anothers {
        match whose(Path::new("/there"), config, "http://here", "dada") {
            Whose::Anothers(anothers) => anothers,
            Whose::ThisBoards => panic!("{config:?}"),
        }
    }

    /// The chain alone tells two boards apart: a board that moved is the same one.
    #[test]
    fn a_board_is_the_folders_by_its_chain_alone() {
        assert_eq!(whose(Path::new("/there"), &of("http://elsewhere", "dada", None), "http://here", "dada"), Whose::ThisBoards);
        assert!(anothers(&of("http://here", "cece", None)).is().contains("made at the same address before this one was"));
        assert!(!anothers(&of("http://elsewhere", "cece", None)).is().contains("made at the same address"));
    }

    /// The lines of the refusal go to the board that answers, and as nobody whom the record
    /// names; what the line itself gave stands in them.
    #[test]
    fn the_refusals_lines_take_nothing_of_the_record() {
        let anothers = anothers(&of("http://elsewhere", "cece", Some(7)));
        let settings = |principal| Settings { principal, ..Settings::at_the_board("http://elsewhere") };
        let said = anothers.said(&settings(Some(7)));
        assert!(said.contains("`skep export <project> <a new folder> --board http://here`") && !said.contains("--board http://elsewhere") && !said.contains("--principal"), "{said}");
        assert!(anothers.said(&settings(Some(2))).contains("`skep trees --board http://here --principal 2`"));
    }

    /// What the record holds is its writer's word, and stays in its line.
    #[test]
    fn a_record_says_nothing_in_a_line_of_its_own() {
        let said = anothers(&of("x\n  next: y", "ce\nce", None)).said(&Settings::default());
        assert!(!said.contains('\n') && said.contains("x\\n  next: y"), "{said}");
    }
}
