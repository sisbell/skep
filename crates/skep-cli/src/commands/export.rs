//! `skep export`, the twenty-eighth command, over
//! `skep_client::tree::export`: a state of a tree written into a folder, and
//! that folder brought up to date (SOURCE-CLIENT-1127).
//!
//! The library reads the state, makes every check, writes the folder and says
//! how it ended; this file is the line, whose settings hold, the key and the
//! two streams.
//!
//! **Which folder.** The one the line names; or, typed in a working folder,
//! that one, found from any folder beneath it (SOURCE-CLIENT-1069); or a new
//! one here, called what the tree is (SOURCE-CLIENT-1333).
//!
//! **A change of the project** is written by `--change`, into a folder that shows the
//! project already: that folder is in the change from then on, and the line alone
//! writes it again (TREE-RECORD-1885).
//!
//! **A sealed change** is written by `--seal` and the seal's address into a new or an empty
//! folder, which the line has to name; its project is told by the seal, so none is typed
//! (SOURCE-CLIENT-1722). Anybody may type it. What the folder will hold is said on stderr
//! ahead of the first file.
//!
//! **Which tree, which board and as whom.** What the line says holds first;
//! then what the folder's own record says; then the variables, and of the
//! principal last the store's one binding (SOURCE-CLIENT-1002 to
//! SOURCE-CLIENT-1009). A variable that says otherwise than the folder is told,
//! and the folder goes on (SOURCE-CLIENT-1004). A `--board` that is not the
//! folder's leaves the folder (SOURCE-CLIENT-1322). Where nothing names a tree
//! the refusal lists the account's, and picks none (SOURCE-CLIENT-1007).
//!
//! **With no key at hand the board is asked as a guest**, who may read any
//! published tree; whose key a line or the store names is signed in as. A person
//! that the folder's record alone names, and whose key is not here, is none that
//! the line named: the board is asked as a guest then too, and that is said.
//!
//! **What it prints.** On stdout one line, the ending's word and the state's
//! address, with the change's or the seal's behind it where one is laid over the state, and beneath it a row for each path that was set aside, left,
//! removed or written, spelled from where the line was typed
//! (SOURCE-CLIENT-1590); or with `--json` the one document, at every ending. On
//! stderr what is said, the files set aside and left first; and a count while
//! it runs, at a terminal alone. A stdout that takes nothing keeps none of that
//! from being said: it may be the only word of where an edit now stands.
//!
//! **The exits** are the library's ([`Answer::exit_code`]): 0 where the folder
//! holds the state, whatever was left or set aside; 3 for a refusal of its own
//! and for a stop; 1 for the board's refusal; and 4 for a board out of reach
//! before the folder was touched, so that a line that goes on past this one
//! builds no folder that is as it was.

use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use skep_client::address::{account_of, document_of, is_address_text};
use skep_client::board::Board;
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::sheet::{shell_path, shell_word};
use skep_client::tree::export::{export as write_out, halted, record_refused, turned_away, Answer, At, Next, Reads, Seat, Wanted, Where};
use skep_client::tree::folders_board::{hold, not_told, Untold, Whose, NO_CHAIN};
use skep_client::tree::home::trees;
use skep_client::tree::plan::said;
use skep_client::change::standing::on_it;
use skep_client::tree::read::Reader;
use skep_client::tree::record::{self, Standing, System};
use skep_client::tree::source::shown;
use skep_client::tree::typed::Settings;

use super::import::{Asking, EVERY};
use super::in_change::heard_or_not;
use super::settled::{behind, of_the_record, told_apart};
use super::{clipped, data, data_verbatim, dialer, has_terminal, talk, Stop};
use crate::args::{as_a_path, CommandLine, Usage, BOARD_VARIABLE, PRINCIPAL_VARIABLE, TREE_VARIABLE};

/// What the line asks, with what the folder's record says beside it.
struct Asked {
    wanted: Wanted,
    asking: Asking,
    /// The principal, where the folder's record alone names one.
    recorded: Option<u64>,
}

/// What reading the line came to.
enum Line {
    /// An act to be run.
    Asks(Box<Asked>),
    /// The answer: the folder's record, or the board it is held to, ended the
    /// act before it was one.
    Ends(Box<Answer>, Wanted),
}

/// Returns the tree and the folder that the line names: at a seal the folder alone.
fn operands(c: &CommandLine) -> Result<(Option<String>, Option<PathBuf>), Usage> {
    if c.value("--seal").is_some() {
        const FORM: &str = "`skep export --seal <seal> <folder>`";
        return match c.operands() {
            [] => Err(Usage(format!("a folder is required: a sealed change is written into a new or an empty one, by {FORM}"))),
            [folder] if is_address_text(folder) && !c.is_behind_the_dashes(0) => Err(Usage(format!("'{folder}' is an address, and what is asked for is a folder: {FORM}. The seal says itself of which project it is. A folder called so is typed ./{folder}"))),
            [folder] if c.is_behind_the_dashes(0) => Ok((None, Some(PathBuf::from(as_a_path(folder.into()))))),
            [folder] => Ok((None, Some(PathBuf::from(folder)))),
            _ => Err(Usage(format!("a seal says itself of which project it is, so the folder alone is typed: {FORM}"))),
        };
    }
    let tree = c.operands().first();
    if let Some(tree) = tree.filter(|tree| document_of(tree).as_ref() != Some(tree)) {
        return Err(Usage(format!("'{}' is no tree's address: `skep export <tree> [<folder>]`, or in a working folder `skep export` alone", clipped(tree))));
    }
    Ok((tree.cloned(), c.folder()))
}

/// Returns the state that the line names.
fn state(c: &CommandLine) -> Result<At, Usage> {
    if let Some(seal) = c.value("--seal") {
        // Which of the two it is, the edition's own or a version's, the library tells.
        if !is_address_text(seal) || seal.contains(".0.2.") || document_of(seal).is_none() {
            return Err(Usage(format!("--seal: '{}' is no seal's address: it has the form 1.0.1.0.72.1, and `skep seal` gave it to whoever handed the change in", clipped(seal))));
        }
        return Ok(At::Seal(seal.to_string()));
    }
    Ok(match (c.value("--at"), c.value("--commit")) {
        (Some(at), _) if at.bytes().all(|b| b.is_ascii_digit()) => At::Position(at.parse().map_err(|_| Usage(format!("--at: '{}' is no position of a board", clipped(at))))?),
        (Some(at), _) if at.contains(".0.2.") && document_of(at).is_some() => At::Snapshot(at.to_string()),
        (Some(at), _) => return Err(Usage(format!("--at: '{}' is neither a state's address nor a position of the board; `--commit` takes a git commit's id", clipped(at)))),
        (None, Some(commit)) => At::Commit(commit.to_string()),
        (None, None) => At::Current,
    })
}

/// Returns the change that the line names.
fn change(c: &CommandLine) -> Result<Option<String>, Usage> {
    let Some(change) = c.value("--change") else { return Ok(None) };
    if document_of(change).as_deref() != Some(change) {
        return Err(Usage(format!("--change: '{}' is no change's address: it has the form 1.0.1.0.72, and `skep change new` gives it as it begins the change", clipped(change))));
    }
    Ok(Some(change.to_string()))
}

impl Asked {
    /// Reads the line whole, and the record of the folder it is on.
    ///
    /// A record that does not read, and a board that the line names and that did
    /// not say whether it is the folder's, end the act with an answer like any
    /// other's. So does a folder of another board's.
    ///
    /// # Errors
    ///
    /// In this order: a tree, a state, a change or a setting given badly, exit 2; a folder
    /// that cannot be told, exit 3; the board named nowhere, exit 2.
    fn of(c: &CommandLine) -> Result<Line, Stop> {
        let (tree, folder) = operands(c)?;
        let (at, change) = (state(c)?, change(c)?);
        let (given, principal) = (c.origin_given()?, c.principal()?);
        let mut settings = behind(c, principal)?;
        settings.besides.board = given.as_ref().filter(|_| settings.board.is_none()).map(ToString::to_string);
        settings.besides.principal = principal.filter(|_| settings.principal.is_none());
        let by_the_line = settings.clone();
        let here = std::env::current_dir().map_err(|e| Halt::face("where this runs is not known", e.to_string(), "run it in a folder that stands"))?;
        let ends = |folder: PathBuf, answer: &dyn Fn(&Wanted) -> Answer| {
            let wanted = Wanted { tree: tree.clone(), at: at.clone(), change: change.clone(), into: Where::Folder(folder), settings: by_the_line.clone() };
            Ok(Line::Ends(Box::new(answer(&wanted)), wanted))
        };

        let mut own = match &folder {
            // What stands there is the library's to judge; a record that reads
            // names the settings.
            Some(folder) => match record::look(folder) {
                Ok(Standing::Record(record)) => Some((folder.clone(), record.config)),
                _ => None,
            },
            None => match record::nearest(&here) {
                Ok(own) => own,
                Err(fault) => return ends(fault.folder().map_or_else(|| here.clone(), Path::to_path_buf), &|wanted| turned_away(vec![record_refused(&fault)], wanted)),
            },
        };
        // The folder is held against the board before anything of its record is gone by, its
        // person among it (TREE-RECORD-1584).
        let mut board = None;
        if let Some((at, config)) = &own {
            let named = given.as_ref().filter(|_| c.value("--board").is_some());
            let origin = named.cloned().map_or_else(|| of_the_record(config), Ok)?;
            let elsewhere = config.origin != origin.to_string();
            match hold(board.insert(Board::new(origin.clone(), dialer())), at, config) {
                Ok(Whose::ThisBoards) => {}
                // Another board named on the line leaves the folder one stands in.
                Ok(Whose::Anothers(_)) if elsewhere && folder.is_none() => {
                    talk(format!("{} is the working folder of {} on another board, {}, so this line is run as outside of it.", at.display(), config.tree, shown(config.origin.as_bytes())));
                    own = None;
                }
                Ok(Whose::Anothers(anothers)) => return ends(at.clone(), &|wanted| turned_away(vec![anothers.said(&Settings { board: Some(origin.to_string()), ..wanted.settings.clone() })], wanted)),
                Err(untold) => {
                    let which = not_told(at);
                    return ends(at.clone(), &|wanted| match &untold {
                        Untold::NoChain => turned_away(vec![format!("{which}: the board {origin} {NO_CHAIN}. Its files are left alone.")], wanted),
                        Untold::Halt(halt) => {
                            let mut answer = halted(halt.clone(), wanted);
                            answer.said.push(format!("{which}."));
                            answer
                        }
                    });
                }
            }
        }

        let mut origin = given;
        let mut who = principal;
        let mut recorded = None;
        if let Some((_, config)) = &own {
            if c.value("--board").is_none() {
                if origin.as_ref().is_some_and(|origin| origin.to_string() != config.origin) {
                    told_apart(BOARD_VARIABLE, "board", &shown(config.origin.as_bytes()));
                }
                origin = Some(of_the_record(config)?);
                settings.board = Some(config.origin.clone());
            }
            if let (None, Some(theirs)) = (c.value("--principal"), config.principal) {
                if who.is_some_and(|who| who != theirs) {
                    told_apart(PRINCIPAL_VARIABLE, "principal", &theirs.to_string());
                }
                recorded = who.is_none_or(|who| who != theirs).then_some(theirs);
                who = Some(theirs);
                settings.principal = who;
            }
        }
        let variable = if matches!(at, At::Seal(_)) { None } else { c.tree_named()? };
        let named = match (&tree, &own) {
            // The seal says which.
            _ if matches!(at, At::Seal(_)) => None,
            (Some(tree), _) => Some(tree.clone()),
            (None, Some((_, config))) => {
                if variable.is_some_and(|tree| tree != config.tree) {
                    told_apart(TREE_VARIABLE, "tree", &config.tree);
                }
                Some(config.tree.clone())
            }
            (None, None) => match variable {
                Some(tree) if document_of(&tree).as_ref() != Some(&tree) => return Err(Usage(format!("{TREE_VARIABLE}: '{}' is no tree's address", clipped(&tree))).into()),
                variable => variable,
            },
        };
        let Some(origin) = origin else { return Err(Usage("--board (or SKEP_BOARD) is required".into()).into()) };
        let into = match (folder, &own) {
            (Some(folder), _) => Where::Folder(folder),
            (None, Some((at, _))) => Where::Folder(at.clone()),
            (None, None) => Where::NamedIn(here),
        };
        let board = board.filter(|board| *board.dialed() == origin).unwrap_or_else(|| Board::new(origin, dialer()));
        let asking = Asking::at(c, board, who)?;
        Ok(Line::Asks(Box::new(Asked { wanted: Wanted { tree: named, at, change, into, settings }, asking, recorded })))
    }
}

/// Writes a state of a tree into a folder.
///
/// # Errors
///
/// A line that does not say what it must, exit 2; every ending but the two
/// good ones, by its own exit; and the halt a write stdout refuses comes to.
pub fn export(c: &CommandLine) -> Result<(), Stop> {
    let Asked { mut wanted, asking, recorded } = match Asked::of(c)? {
        Line::Asks(asked) => *asked,
        Line::Ends(answer, wanted) => return tells(c, &answer, &wanted, None),
    };
    if let Some(warning) = plaintext_non_loopback_warning(asking.board.dialed()) {
        talk(warning);
    }
    // A key that is named signs in; with none a guest reads what is published.
    let session = match recorded {
        Some(principal) if !asking.has_a_key() => {
            talk(format!("This folder's record names principal {principal}, whose key is not here, so the board is asked as a guest."));
            // Nor is a line of the answer's to ask for that key.
            wanted.settings.principal = None;
            Ok(None)
        }
        _ => asking.names_a_key().and_then(|named| if named { asking.session().map(Some) } else { Ok(None) }),
    };
    let (answer, closed) = match session {
        Err(halt) => (halted(halt, &wanted), None),
        Ok(session) => {
            let reads = session.as_ref().map(|session| Reads { token: session.token().clone(), principal: session.principal(), account: session.account().to_string() });
            let mut answer = write_out(&asking.board, reads.as_ref(), &wanted, &mut Counts { said: None }, &System);
            if wanted.tree.is_none() && !matches!(wanted.at, At::Seal(_)) {
                let account = session.as_ref().map(|session| session.account().to_string());
                answer.said.extend(listed(&asking.board, reads.as_ref(), account.as_deref()));
            }
            // Here its maker works, and nobody sends them word of a judgment.
            if let Some((change, edition)) = answer.change.as_ref().and_then(|change| Some((&change.address, change.edition.as_ref()?))) {
                let mut reader = Reader::new(&asking.board, reads.as_ref().map(|reads| &reads.token));
                let words = on_it(&asking.board, &mut reader, edition);
                answer.said.extend(heard_or_not(&words, &account_of(change).unwrap_or_default(), &wanted.settings.words()));
            }
            (answer, session.and_then(|session| session.close().err()))
        }
    };
    tells(c, &answer, &wanted, closed.map(|_| "The session was not closed, and lapses by itself.".to_string()))
}

/// Says how it ended, on both streams.
fn tells(c: &CommandLine, answer: &Answer, wanted: &Wanted, closed: Option<String>) -> Result<(), Stop> {
    let next = answer.next.as_ref().map(|Next::Same| line(c, answer, wanted));
    let printed = prints(c, answer, next.as_deref());
    let said = answer.said.iter().chain(&closed);
    if answer.exit_code() == 0 || printed.is_err() {
        // Said before what stdout refused is: that ends the command, and says
        // nothing of the folder.
        said.for_each(talk);
        return Ok(printed?);
    }
    let mut said: Vec<String> = said.cloned().collect();
    said.extend(answer.halt.as_ref().and_then(super::act_beside).map(|act| format!("act: {act}")));
    said.extend(next.map(|next| format!("next: {next}")));
    Err(Stop::Ended { said: said.join("\n  "), code: answer.exit_code() })
}

/// Prints the answer on stdout: as a document, or as its word and its rows.
fn prints(c: &CommandLine, answer: &Answer, next: Option<&str>) -> Result<(), Halt> {
    if c.switch("--json") {
        return data_verbatim(answer.document(next).to_string().as_bytes());
    }
    data(match &answer.snapshot {
        Some(state) if answer.exit_code() == 0 => {
            let change = answer.change.as_ref().map_or_else(String::new, |change| format!(" {}", change.address));
            let seal = answer.seal.as_ref().map_or_else(String::new, |seal| format!(" {}", seal.address));
            format!("{} {}{change}{seal}", answer.ending.word(), state.snapshot)
        }
        _ => answer.ending.word().to_string(),
    })?;
    let from = answer.folder.as_deref().and_then(from_here);
    answer.rows(|path| from.as_ref().map_or_else(|| path.to_string(), |from| spelled(from, path))).into_iter().try_for_each(data)
}

/// Lists the trees of `account`, for a line that names none; what the list
/// could not tell where a read of it failed.
fn listed(board: &Board, reads: Option<&Reads>, account: Option<&str>) -> Vec<String> {
    let Some(account) = account else { return vec!["Whose trees to list is not known either, since no key was named.".to_string()] };
    match trees(&Reader::new(board, reads.map(|reads| &reads.token)), account) {
        Ok(trees) if trees.is_empty() => vec![format!("{account} holds no tree.")],
        Ok(trees) => std::iter::once(format!("{account} holds:")).chain(trees.iter().map(said::line)).collect(),
        Err(refusal) => vec![format!("The trees of {account} were not listed: {}.", refusal.to_string().lines().next().unwrap_or_default())],
    }
}

// ── the paths, as they are typed here ─────────────────────────────────────

/// Returns the names from the root of `folder` to where this runs, where it
/// runs in it.
fn from_here(folder: &Path) -> Option<Vec<String>> {
    let here = std::env::current_dir().and_then(std::fs::canonicalize).ok()?;
    let within = here.strip_prefix(folder).ok()?;
    within.components().map(|part| if let Component::Normal(name) = part { name.to_str().map(str::to_string) } else { None }).collect()
}

/// Returns `path`, from a folder's root, as it is typed in the folder that
/// `from` leads to.
pub(super) fn spelled(from: &[String], path: &str) -> String {
    let names: Vec<&str> = path.split('/').collect();
    let shared = from.iter().zip(&names[..names.len() - 1]).take_while(|(from, name)| from.as_str() == **name).count();
    std::iter::repeat_n("..", from.len() - shared).chain(names[shared..].iter().copied()).collect::<Vec<&str>>().join("/")
}

/// Returns the line that does this again from anywhere: the tree and the folder
/// that it came to, the state, and each setting that a flag gave.
fn line(c: &CommandLine, answer: &Answer, wanted: &Wanted) -> String {
    let mut words = vec!["skep".to_string(), "export".to_string()];
    if let At::Seal(seal) = &wanted.at {
        words.extend(["--seal".to_string(), shell_word(seal)]);
        words.extend(answer.folder.as_deref().map(shell_path));
    } else if let Some(tree) = answer.tree.as_ref().or(wanted.tree.as_ref()) {
        words.push(shell_word(tree));
        words.extend(answer.folder.as_deref().map(shell_path));
    }
    for flag in ["--at", "--commit", "--change", "--board", "--principal"] {
        words.extend(c.value(flag).into_iter().flat_map(|value| [flag.to_string(), shell_word(value)]));
    }
    for flag in ["--dir", "--key"] {
        let whole = |path: PathBuf| shell_path(&std::path::absolute(&path).unwrap_or(path));
        words.extend(c.path(flag).into_iter().flat_map(|path| [flag.to_string(), whole(path)]));
    }
    if c.switch("--json") {
        words.push("--json".to_string());
    }
    words.join(" ")
}

// ── the counts ────────────────────────────────────────────────────────────

/// Whoever runs the command, told how far it is at a terminal.
struct Counts {
    said: Option<Instant>,
}

impl Counts {
    fn count(&mut self, done: u64, of: u64, what: &str) {
        let due = self.said.is_none_or(|said| said.elapsed() >= EVERY) || done == of;
        if due && has_terminal() {
            self.said = Some(Instant::now());
            talk(format!("{done} of {of} {what}"));
        }
    }
}

impl Seat for Counts {
    fn foretold(&mut self, said: &[String]) {
        said.iter().for_each(talk);
    }

    fn waiting(&mut self) {
        talk("Another run holds this folder. This one waits until it has ended, and then looks again.");
    }

    fn staged(&mut self, files: u64, of: u64) {
        self.count(files, of, "files are read");
    }

    fn wrote(&mut self, files: u64, of: u64) {
        self.count(files, of, "files stand in the folder");
    }
}

#[cfg(test)]
mod tests {
    use super::spelled;

    #[test]
    fn a_path_is_spelled_from_where_the_line_is_typed() {
        let from = |here: &str| here.split('/').filter(|name| !name.is_empty()).map(str::to_string).collect::<Vec<String>>();
        for (here, path, typed) in [("", "src/a.rs", "src/a.rs"), ("src", "src/a.rs", "a.rs"), ("src", "b.rs", "../b.rs"), ("src/deep", "src/a.rs", "../a.rs"), ("src", "src2/a.rs", "../src2/a.rs"), ("a", "a", "../a")] {
            assert_eq!(spelled(&from(here), path), typed, "{path} from {here}");
        }
    }
}
