//! What `list-tree`, `read-lines` and `search-text` share, `edit-text` and `diff` with
//! them (`texting`, `in_change`), and `change new`: which project, on which board and
//! as whom; which state of it; how a name and a word of a file are printed; and
//! how a read ends that got no answer.
//!
//! **Which project.** The one that the line names; else the one whose folder the
//! line is typed in, found upward (SOURCE-CLIENT-1069); else the one that
//! `SKEP_TREE` names. With none of them nothing is read, and none is picked.
//!
//! **In its folder or outside of it.** A line is in the folder where neither its
//! project nor its board is another than the folder's: a path is then typed and
//! printed from where one stands. Else it is outside, its paths are from the
//! project's root, and that is said. The board and the person come from the
//! folder's record all the same where the line names none (`settled`), and a
//! board that the record alone names, and that the store knows nothing of, is
//! read as a guest (SOURCE-CLIENT-1745).
//!
//! **In the folder of another board**, one made at the same address before this one was
//! among them, nothing goes by the record ([`held`]): a line that needs it is refused, and
//! one that names its project itself is read as outside of the folder. A line that is on an
//! address alone needs the record to say of which board that is, unless it names the board.
//! Where the board does not tell its chain the line stops.
//!
//! **Which state.** The current one, or the one that `--at` names, by its
//! address or by a position of the board (SOURCE-CLIENT-1224). A position that
//! the board had not come to when it was asked is refused, since what will stand
//! then is not known.
//!
//! **What a file's writer chose passes for nothing of skep's.** A name, and a
//! symlink's target, is printed as one word of a shell's line ([`named`]): as it
//! stands where it is plain, in quotes where a shell needs them, and by its bytes
//! where it holds a sign that a terminal acts on or does not show. No two names
//! come out alike. A name that would be taken for an address or a flag has `./`
//! before it ([`as_typed`]). In a file's words such a sign is written as its
//! number ([`inert`]).
//!
//! **A read changes nothing**, so what is said where no answer came is that, and
//! that the same line can be typed again. A board that is busy is asked again at
//! every request ([`Board::patiently`]); one that stays so ends the read by 3,
//! and no answer by 4.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde_json::{json, Map, Value};
use skep_client::address::{account_of, document_of, is_address_text, parse_address};
use skep_client::board::{Board, PAUSES};
use skep_client::ceremony::handshake::Session;
use skep_client::dial::plaintext_non_loopback_warning;
use skep_client::halt::Halt;
use skep_client::sheet::{by_its_bytes, shell_word};
use skep_client::sign::Signer;
use skep_client::tree::export::what_it_holds;
use skep_client::tree::folders_board::{hold, not_told, Anothers, Untold, Whose, NO_CHAIN};
use skep_client::tree::read::{Found, Notice, Reader, Refusal};
use skep_client::tree::record::{self, Config};
use skep_client::tree::source::shown;
use skep_client::tree::typed::Settings;

use super::export::spelled;
use super::import::Asking;
use super::settled::{behind, of_the_record, told_apart, NamedBy, Settled};
use super::{clipped, data_verbatim, dialer, end_of, sent, store_of, talk, End, Stop};
use crate::args::{Command, CommandLine, Usage, TREE_VARIABLE};

// ── how a read ends that gives nothing, or not all ────────────────────────

/// Why a read did not give what was asked for.
pub(super) struct Unread {
    stop: Box<Stop>,
    /// What is known all the same, for the document.
    facts: Value,
    /// What was said of the line's settings before it, for the document to have
    /// too.
    before: Vec<String>,
    /// Whether the answer is printed already: a part of what was asked.
    printed: bool,
    /// Of a command whose outcome is one of six words: the line itself, where one was read
    /// whole ([`Unread::in_six_words`]).
    six_words: Option<Option<String>>,
    /// Of a request that got no answer: why, by itself. What the line did not do, and what
    /// it wrote, is said of the line's own ending, and of no answer that goes on.
    cause: Option<String>,
}

impl From<Stop> for Unread {
    fn from(stop: Stop) -> Unread {
        Unread { stop: Box::new(stop), facts: json!({}), before: Vec::new(), printed: false, six_words: None, cause: None }
    }
}

impl From<Usage> for Unread {
    fn from(usage: Usage) -> Unread {
        Stop::from(usage).into()
    }
}

impl From<Halt> for Unread {
    fn from(halt: Halt) -> Unread {
        Stop::from(halt).into()
    }
}

impl Unread {
    /// Returns a refusal of skep's own, which ends 3.
    pub(super) fn refused(said: impl Into<String>) -> Unread {
        Stop::Ended { said: said.into(), code: 3 }.into()
    }

    /// Returns a refusal of the board's, which ends 1.
    pub(super) fn by_the_board(said: impl Into<String>) -> Unread {
        Stop::Ended { said: said.into(), code: 1 }.into()
    }

    /// Returns the end of an act that may have been done, and to which no answer
    /// came: it ends 3, `unknown` (CLIENT-2960).
    pub(super) fn not_known(said: impl Into<String>) -> Unread {
        Stop::NotKnown(said.into()).into()
    }

    /// Returns the end of an answer that is printed, and lacks something.
    pub(super) fn in_part(said: impl Into<String>) -> Unread {
        Unread { printed: true, ..Unread::refused(said) }
    }

    /// Returns the end of an act whose answer is printed already, `said` by itself.
    pub(super) fn printed(self) -> Unread {
        Unread { printed: true, ..self }
    }

    /// Returns the same with each of `more` said beneath it, a line each, where
    /// nothing is printed yet that says it.
    pub(super) fn also<'m>(mut self, more: impl IntoIterator<Item = &'m String>) -> Unread {
        if let (Stop::Ended { said, .. } | Stop::NotKnown(said), false) = (&mut *self.stop, self.printed) {
            more.into_iter().for_each(|more| said.push_str(&format!("\n  {more}")));
        }
        self
    }

    /// Returns the same with what the run wrote, or may have, said beneath it, each thing
    /// once. An ending of skep's own says that itself, for [`end_of`] leaves it to it; and
    /// it is said of an answer that is printed too.
    pub(super) fn with_what_stands(mut self) -> Unread {
        if let Stop::Ended { said, code: 3 } | Stop::NotKnown(said) = &mut *self.stop {
            for line in sent().lines() {
                if !said.lines().any(|one| one.trim() == line) {
                    said.push_str(&format!("\n  {line}"));
                }
            }
        }
        self
    }

    /// Returns the same with `ahead` said before it, where nothing is printed yet that says
    /// it.
    pub(super) fn behind(mut self, ahead: &[String]) -> Unread {
        if let (Stop::Ended { said, .. } | Stop::NotKnown(said), false) = (&mut *self.stop, self.printed) {
            *said = [ahead, std::slice::from_ref(said)].concat().join("\n  ");
        }
        self
    }

    /// Returns the refusal of something that was read: beneath it stands of what,
    /// `read` naming it as the first line of an answer does, and then `beside`,
    /// what an answer says beside it (TREE-RECORD-1330).
    pub(super) fn of(self, read: &str, beside: &[String]) -> Unread {
        self.also([&format!("Read: {read}.")]).also(beside)
    }

    /// Returns the same, `before` having been said ahead of it.
    pub(super) fn after(self, before: &[String]) -> Unread {
        Unread { before: before.to_vec(), ..self }
    }

    /// Returns the same as an act ends that says its outcome in one of six words
    /// (SOURCE-CLIENT-1279), `again` the line itself where one was read whole: it is what
    /// comes next where the act was stopped, or where it is not known whether it was done,
    /// and the same line finishes it or finds it
    /// (SOURCE-CLIENT-1280, SOURCE-CLIENT-1281). Which word it is [`ended`] says.
    pub(super) fn in_six_words(mut self, again: Option<&str>) -> Unread {
        self.six_words.get_or_insert_with(|| again.map(str::to_string));
        self
    }

    /// Returns whether the line itself was wrong.
    pub(super) fn is_usage(&self) -> bool {
        matches!(&*self.stop, Stop::Usage(_))
    }

    /// Returns what the run stopped at.
    pub(super) fn stop(self) -> Stop {
        *self.stop
    }

    /// Returns why, in one line: of a request that got no answer the cause alone, since the
    /// answer that it is put into goes on, and its act can stand.
    pub(super) fn in_a_line(&self) -> String {
        if let Some(cause) = &self.cause {
            return cause.clone();
        }
        let told = match &*self.stop {
            Stop::Usage(usage) => usage.to_string(),
            Stop::Halt(halt) => halt.to_string(),
            Stop::Ended { said, .. } | Stop::NotKnown(said) => said.clone(),
        };
        told.lines().map(str::trim).collect::<Vec<_>>().join(" ")
    }

    /// Returns the same with `facts` beside it.
    pub(super) fn knowing(self, facts: Value) -> Unread {
        Unread { facts: joined(self.facts, facts), ..self }
    }
}

/// Returns the members of `one` and those of `other`, which come last.
pub(super) fn joined(one: Value, other: Value) -> Value {
    let members = |value: Value| if let Value::Object(members) = value { members } else { Map::new() };
    let mut all = members(one);
    all.extend(members(other));
    Value::Object(all)
}

/// Ends a command: where nothing was given under `--json`, the document says so
/// too, by its `ending`.
///
/// Once the run has written, or may have, `outcome` is `stopped` or `unknown`, as its
/// exit is 3 ([`end_of`]), and a finer word that the command has of it is the `ending`.
pub(super) fn ended(c: &CommandLine, came: Result<(), Unread>) -> Result<(), Stop> {
    let Err(Unread { stop, facts, before, printed, six_words, .. }) = came else { return Ok(()) };
    if c.switch("--json") && !printed {
        let word = match &*stop {
            Stop::Usage(_) => "usage",
            Stop::Halt(_) => "refused",
            Stop::Ended { code: 4, .. } | Stop::NotKnown(_) => "no_answer",
            Stop::Ended { .. } => "refused",
        };
        let is_the_boards = matches!(&*stop, Stop::Ended { code: 1, .. });
        let End { said, code, outcome } = end_of(*stop, sent());
        let all = json!({"said": before.iter().map(String::as_str).chain(said.lines().map(str::trim)).collect::<Vec<&str>>()});
        let own = facts["outcome"].as_str();
        let how = match (six_words, outcome) {
            (Some(again), outcome) => of_six_words(&facts, outcome, if is_the_boards { "refused_by_the_board" } else { word }, again.as_deref()),
            // An edit and a comparison have an outcome of their own.
            (None, "refused") => json!({"outcome": own.unwrap_or(word), "ending": word}),
            (None, "stopped") if code == 4 => json!({"outcome": own.unwrap_or(word), "ending": word}),
            // Its own word says how to go on, as `restated` does.
            (None, "stopped") => json!({"outcome": own.filter(|own| *own != "refused").unwrap_or(outcome), "ending": word}),
            (None, outcome) => json!({"outcome": outcome, "ending": own.unwrap_or(word)}),
        };
        prints(&document_text(&joined(facts, joined(how, all))))?;
        return Err(Stop::Ended { said, code });
    }
    Err(*stop)
}

/// Returns how a command ends whose outcome is one of six words: `outcome` is that of
/// [`end_of`], and `word` the finer one where the facts have none. What comes next is the
/// line itself, `again`, where it finishes what was stopped, or finds what was done.
fn of_six_words(facts: &Value, outcome: &str, word: &str, again: Option<&str>) -> Value {
    let outcome = match outcome {
        "refused" if facts["is"] == "busy" => "stopped",
        "refused" => facts["outcome"].as_str().unwrap_or(outcome),
        outcome => outcome,
    };
    let ending = facts["ends"].as_str().or(facts["is"].as_str()).unwrap_or(word);
    let next = again.filter(|_| ["stopped", "unknown"].contains(&outcome)).map(|again| json!({"command": again, "same": true}));
    json!({"outcome": outcome, "ending": ending, "next": next})
}

/// Prints an answer on stdout, whole.
///
/// # Errors
///
/// Where stdout does not take all of it: what it took is no whole answer.
pub(super) fn prints(text: &str) -> Result<(), Stop> {
    data_verbatim(text.as_bytes()).map_err(|halt| {
        let cause = if let Halt::Halt(face) = &halt { face.cause.clone() } else { String::new() };
        let again = if sent().is_nothing() { " Nothing was changed: the same line can be typed again." } else { "" };
        Stop::Ended { said: format!("whoever reads this output took no more of it, so what was printed is not the whole answer ({cause}).{again}"), code: 3 }
    })
}

/// Returns a document as its text, in which each sign that a terminal acts on
/// or does not show stands by its number, which reads back as the sign.
pub(super) fn document_text(document: &Value) -> String {
    let mut text = String::new();
    for c in document.to_string().chars() {
        if is_unseen(c) {
            c.encode_utf16(&mut [0; 2]).iter().for_each(|unit| text.push_str(&format!("\\u{unit:04x}")));
        } else {
            text.push(c);
        }
    }
    text
}

// ── what the line names ───────────────────────────────────────────────────

/// The state that a line names.
pub(super) enum At {
    Current,
    State(String),
    Position(u64),
}

impl At {
    /// Reads `--at`.
    ///
    /// # Errors
    ///
    /// A value that is neither a state's address nor a position.
    pub(super) fn of(c: &CommandLine) -> Result<At, Usage> {
        let Some(at) = c.value("--at") else { return Ok(At::Current) };
        let neither = || Usage(format!("--at: '{}' is neither a state's address nor a position of the board", clipped(at)));
        if at.bytes().all(|b| b.is_ascii_digit()) {
            return at.parse().map(At::Position).map_err(|_| neither());
        }
        let is_a_links = at.rsplit_once(".0.2.").is_some_and(|(home, _)| is_a_document(home));
        if is_a_links && is_address_text(at) { Ok(At::State(at.to_string())) } else { Err(neither()) }
    }
}

/// Returns whether `text` is a document's own address, as it is spelled.
pub(super) fn is_a_document(text: &str) -> bool {
    is_address_text(text) && parse_address(text).is_some() && document_of(text).as_deref() == Some(text)
}

/// Returns whether `text` reads as the address of a document or of something in
/// one: what is typed in the place of a path and is taken for no path.
pub(super) fn is_an_address(text: &str) -> bool {
    is_address_text(text) && parse_address(text).is_some() && document_of(text).is_some()
}

/// Returns `tree`, where it is a project's address in its one spelling.
///
/// # Errors
///
/// What it is not, with the line that takes what it seems to be.
pub(super) fn a_tree(tree: &str) -> Result<String, Usage> {
    if is_a_document(tree) {
        return Ok(tree.to_string());
    }
    let instead = match document_of(tree) {
        Some(document) if is_an_address(tree) && tree.contains(".0.2.") => format!(": a state of a project is listed by `skep list-tree {document} --at {tree}`, with the board and the key as on this line"),
        None if account_of(tree).as_deref() == Some(tree) => format!(": the projects of an account are listed by `skep trees {tree}`, with the board and the key as on this line"),
        _ => ": it has the form 1.0.1.0.64, and `skep trees`, with the board and the key as on this line, lists those of your account".to_string(),
    };
    Err(Usage(format!("'{}' is no project's address{instead}", clipped(tree))))
}

/// What a line goes by where the folder that it is typed in turns out to be another board's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum By {
    /// By what the folder's record names, or by the folder's files.
    TheFolder,
    /// By an address that it names itself. One that was had in the folder is of the folder's
    /// board, so it is one of this board's only where the line names the board too.
    AnAddress,
    /// By what it names itself, or by another board than the folder's.
    Itself,
}

/// Holds the record of a folder, the one that a line goes by, against the board that the
/// line asks: nobody goes by an address of it before (TREE-RECORD-1774). Every command that
/// reads the record of the folder it is typed in comes by here, but for an export, which
/// answers in its own document.
///
/// It is `None` where the folder is that board's. Where it is another's, a line that
/// needs nothing of it goes on, and what the folder is comes back.
///
/// # Errors
///
/// A folder of another board's that the line goes by; and a board that does not tell its
/// chain, which is taken neither for the folder's nor for another.
pub(super) fn held(c: &CommandLine, board: &Board, (root, config): (&Path, &Config), by: By, undone: &str) -> Result<Option<Anothers>, Unread> {
    let origin = board.dialed().to_string();
    let anothers = match hold(board, root, config) {
        Ok(Whose::ThisBoards) => return Ok(None),
        Ok(Whose::Anothers(anothers)) => anothers,
        Err(untold) => {
            let which = not_told(root);
            return Err(match untold {
                Untold::NoChain => Unread::refused(format!("{undone}: {which}: the board {origin} {NO_CHAIN}. The folder is left as it is, and nothing was written. A line that goes by nothing of it is typed in another folder.")).knowing(json!({"is": "board_not_told"})),
                Untold::Halt(Halt::Halt(face)) => Halt::face(format!("{undone}: {which}"), format!("{}: {}", face.state, face.cause), face.act).into(),
                Untold::Halt(halt) => no_answer(halt, undone, &origin).also([&format!("{which}.")]),
            });
        }
    };
    let goes_on = match by {
        By::TheFolder => false,
        By::AnAddress => c.value("--board").is_some(),
        By::Itself => true,
    };
    if goes_on {
        return Ok(Some(anothers));
    }
    let own_way = match by {
        By::AnAddress => format!("An address that was had in this folder is of the board that is gone. Where the one on this line is of the board that answers now, name that board on the line: `--board {origin}`."),
        _ if c.command == Command::Import => "A file of it comes into a project of this board once it stands in a folder of that project.".to_string(),
        _ => "A line that names its project itself, and its change where it is on one, needs nothing of this folder and can be typed here.".to_string(),
    };
    Err(Unread::refused(format!("{undone}: {} Nothing that this line is on was read, and nothing was written. {own_way}", anothers.said(&behind(c, c.principal()?)?))).knowing(json!({"is": "another_boards_folder"})))
}

/// Returns what is said of the paths of a line that is read as outside of the folder it is
/// typed in; nothing at one that takes none.
fn from_the_root(c: &CommandLine) -> &'static str {
    if matches!(c.command, Command::ChangeNew | Command::ChangeShow | Command::ChangeMend | Command::ChangeUpdate | Command::ListTree) { "" } else { ", each path from the root of the project" }
}

/// The folder of the project that a line is typed in.
pub(super) struct Inside {
    /// Its root.
    pub(super) root: PathBuf,
    /// What its record says.
    pub(super) config: Config,
    /// The names from its root to where the line is typed.
    pub(super) within: Vec<String>,
}

/// What a line is on.
pub(super) enum On {
    /// An address, which needs no project.
    Address,
    /// A project: the one that the line names, where it names one.
    Project(Option<String>),
}

/// What a line reads of, and as whom.
pub(super) struct Reading {
    asking: Asking,
    /// What stands behind each line that is handed on.
    pub(super) settings: Settings,
    /// The project; `None` where nothing names one.
    tree: Option<String>,
    /// The project's folder, where the line is typed in it.
    pub(super) inside: Option<Inside>,
    /// Whether the line is typed in the folder of any project.
    pub(super) in_a_folder: bool,
    /// What names the principal that the line goes by.
    pub(super) named_by: NamedBy,
    /// Why the board is asked as a guest, where it is.
    pub(super) guest: Option<String>,
    /// What was said of these settings as they were read, for the document to
    /// have too.
    pub(super) said: Vec<String>,
    /// What a read of this line that fails leaves undone, as a sentence opens.
    undone: &'static str,
}

impl Reading {
    /// Settles the line of `c`, `undone` saying what does not come of it where a
    /// read fails.
    ///
    /// # Errors
    ///
    /// In this order: a folder that cannot be told, and a folder's record that
    /// does not read; a setting given badly, exit 2; a board that is not told
    /// from the folder's; and the board named nowhere, exit 2.
    pub(super) fn of(c: &CommandLine, on: On, undone: &'static str) -> Result<Reading, Unread> {
        Reading::from(c, on, undone, None)
    }

    /// Settles the line so where the files that it names stand in a folder of their own,
    /// `folder`: that one is gone by, whichever the line is typed in (SOURCE-CLIENT-1753).
    ///
    /// # Errors
    ///
    /// [`Reading::of`]'s.
    pub(super) fn from(c: &CommandLine, on: On, undone: &'static str, folder: Option<&Path>) -> Result<Reading, Unread> {
        let here = std::env::current_dir().map_err(|e| Halt::face("where this runs is not known", e.to_string(), "run it in a folder that stands"))?;
        let mut folder = record::nearest(folder.unwrap_or(&here)).map_err(|fault| Halt::face("the record of this folder does not read", fault.to_string(), "nothing was read of the board: run the line in another folder"))?;
        let mut said = Vec::new();
        let given = c.origin_given()?;
        c.principal()?;
        // Each read of the line is of this one, which keeps its chain once it was read.
        let mut board = None;
        let mut outside = None;
        if let Some((root, config)) = &folder {
            let named = given.as_ref().filter(|_| c.value("--board").is_some());
            let origin = named.cloned().map_or_else(|| of_the_record(config), Ok)?;
            let by = match &on {
                // A board of another origin is asked whether it is the folder's all the same:
                // one can have moved.
                _ if config.origin != origin.to_string() => By::Itself,
                On::Project(None) => By::TheFolder,
                On::Project(Some(_)) => By::Itself,
                On::Address => By::AnAddress,
            };
            let asked = board.insert(Board::new(origin, dialer()));
            if let Some(anothers) = held(c, asked, (root, config), by, undone)? {
                if config.origin != asked.dialed().to_string() {
                    said.push(format!("This folder is that of {}, on another board, {}, so this line is read as outside of it.", config.tree, shown(config.origin.as_bytes())));
                } else {
                    let paths = if matches!(on, On::Address) { "" } else { from_the_root(c) };
                    said.push(format!("{} So this line is read as outside of that folder, and goes by nothing of its record but that address{paths}.", anothers.is()));
                    outside = Some(Config { principal: None, ..config.clone() });
                }
                folder = None;
            }
        }
        said.iter().for_each(talk);
        let settled = Settled::of(c, outside.as_ref().or(folder.as_ref().map(|(_, config)| config)))?;
        said.extend(settled.told.iter().cloned());
        let tree = match (on, &folder) {
            (On::Address, _) => None,
            (On::Project(Some(tree)), _) => Some(tree),
            (On::Project(None), Some((_, config))) => {
                if c.tree_named()?.is_some_and(|tree| tree != config.tree) {
                    said.push(told_apart(TREE_VARIABLE, "tree", &config.tree));
                }
                Some(config.tree.clone())
            }
            (On::Project(None), None) => c.tree_named()?.map(|tree| a_tree(&tree).map_err(|Usage(said)| Usage(format!("{TREE_VARIABLE}: {said}")))).transpose()?,
        };
        let in_a_folder = folder.is_some();
        let inside = folder.filter(|(_, config)| tree.as_ref() == Some(&config.tree)).map(|(root, config)| {
            let within = here.strip_prefix(&root).map(|within| within.components().filter_map(|part| if let Component::Normal(name) = part { Some(name.to_string_lossy().into_owned()) } else { None }).collect()).unwrap_or_default();
            Inside { root, config, within }
        });
        // It holds for a path, whose root is then another.
        if let (Some(tree), None, true, true) = (&tree, &inside, in_a_folder, c.command == Command::SearchText || c.operands().first() != tree.as_ref()) {
            let paths = match c.command {
                _ if from_the_root(c).is_empty() => String::new(),
                Command::SearchText => format!(", each path from the root of {tree}"),
                _ => format!(", its path from the root of {tree}"),
            };
            let line = format!("This folder is that of another project than {tree}, so this line is read as outside of it{paths}.");
            talk(&line);
            said.push(line);
        }
        // A read goes on there, of the project, whose files are not the folder's.
        if let (Command::ListTree | Command::ReadLines | Command::SearchText, Some(holds)) = (c.command, inside.as_ref().and_then(|inside| what_it_holds(&inside.root, &inside.config, &settled.settings))) {
            let line = format!("{holds} This line reads the board, and nothing of the sealed change is in its answer.");
            talk(&line);
            said.push(line);
        }
        let store = store_of(c)?;
        let unknown = settled.unknown_board(Some(&store))?.is_some();
        let mut settings = settled.settings;
        let Some(origin) = settled.origin else { return Err(Usage("--board (or SKEP_BOARD) is required".into()).into()) };
        let by_the_line = ["--key", "--principal"].iter().any(|flag| c.value(flag).is_some());
        let board = board.filter(|board| *board.dialed() == origin).unwrap_or_else(|| Board::new(origin, dialer()));
        let asking = Asking::at(c, board, settled.principal)?;
        let mut more: Vec<String> = plaintext_non_loopback_warning(asking.board.dialed()).into_iter().collect();
        // A person whom the folder or a variable names, and whose key is not
        // here, is none that this line asked to be.
        let absent = !by_the_line && c.key_file()?.is_none() && settled.principal.is_some() && !asking.has_a_key();
        let guest = if unknown {
            Some("this folder's record alone names the board, and this key store has never signed in there: name the board with `--board` to sign in".to_string())
        } else if absent {
            // Nor is a line that is handed on to ask for that key.
            settings.principal = None;
            Some(format!("the key of principal {} is not in this key store", settled.principal.unwrap_or_default()))
        } else {
            (!asking.names_a_key()?).then(|| NO_KEY.to_string())
        };
        more.extend(guest.iter().filter(|why| *why != NO_KEY).map(|why| format!("The board is asked as a guest: {why}.")));
        more.iter().for_each(talk);
        said.extend(more);
        Ok(Reading { asking, settings, tree, inside, in_a_folder, named_by: settled.named_by, guest, said, undone })
    }

    /// Returns the project that the line is on.
    ///
    /// # Errors
    ///
    /// Where nothing names one: how one is named, by `form`, and how they are
    /// listed.
    pub(super) fn tree(&self, form: &str) -> Result<String, Usage> {
        self.tree.clone().ok_or_else(|| Usage(format!("no project is named, and none is picked: name one by its address, `{form}`, or type the line in the project's folder, or set {TREE_VARIABLE}. `skep trees{}` lists your projects", self.settings.words())))
    }

    /// Returns what the folder holds that the line is typed in, where that is a sealed
    /// change.
    pub(super) fn holds_a_seal(&self) -> Option<String> {
        self.inside.as_ref().and_then(|inside| what_it_holds(&inside.root, &inside.config, &self.settings))
    }

    /// Asks that the line is not typed in the folder of a sealed change, whose files a line
    /// that names no change would else be taken to mean.
    ///
    /// # Errors
    ///
    /// What the folder holds, and where the project is worked on.
    pub(super) fn is_no_seals_folder(&self) -> Result<(), Unread> {
        let Some(holds) = self.holds_a_seal() else { return Ok(()) };
        Err(Unread::refused(format!("{}: {holds} Nothing was written. A change of the project is named by `--change <change>`; for a folder to work in: `skep export {} <a new folder>{}`.", self.undone, self.tree_named().unwrap_or("<tree>"), self.settings.words())).knowing(json!({"is": "a_sealed_changes_folder"})))
    }

    /// Returns the project that the line is on, where anything names one.
    pub(super) fn tree_named(&self) -> Option<&str> {
        self.tree.as_deref()
    }

    /// Opens a session where a key is named, has `act` read, and closes it.
    ///
    /// # Errors
    ///
    /// What the session comes to; `act`'s.
    pub(super) fn asks<T>(&self, act: impl FnOnce(&mut Reader<'_>) -> Result<T, Unread>) -> Result<T, Unread> {
        self.asks_as(|reader, _| act(reader))
    }

    /// As [`Reading::asks`], `act` given the account too that it reads as: `None` for a
    /// guest.
    ///
    /// # Errors
    ///
    /// [`Reading::asks`]'.
    pub(super) fn asks_as<T>(&self, act: impl FnOnce(&mut Reader<'_>, Option<&str>) -> Result<T, Unread>) -> Result<T, Unread> {
        let _patiently = self.asking.board.patiently();
        let session = match self.guest {
            Some(_) => None,
            None => Some(self.asking.session().map_err(|halt| self.no_answer(halt))?),
        };
        let read = act(&mut Reader::new(&self.asking.board, session.as_ref().map(|session| session.token())), session.as_ref().map(|session| session.account()));
        // One that the board did not close lapses by itself, and the read stands.
        let _ = session.map(|session| session.close());
        read
    }

    /// Returns the board that the line reads of.
    pub(super) fn board(&self) -> &Board {
        &self.asking.board
    }

    /// Opens a session for what no guest is given: a private draft.
    ///
    /// # Errors
    ///
    /// Where the board would be asked as a guest, which ends 3; and what the
    /// session comes to.
    pub(super) fn signed_in(&self) -> Result<Session<'_>, Unread> {
        self.signed_in_with_its_key().map(|(session, _)| session)
    }

    /// Opens one so, and returns the key that opened it beside it, by which each public
    /// write is signed.
    ///
    /// # Errors
    ///
    /// [`Reading::signed_in`]'s.
    pub(super) fn signed_in_with_its_key(&self) -> Result<(Session<'_>, Arc<dyn Signer>), Unread> {
        if let Some(why) = &self.guest {
            return Err(Unread::refused(format!("{}: a draft is given to nobody who does not sign in, and {why}. A key is named by `--dir` or `--key`.", self.undone)));
        }
        self.asking.session_with_its_key().map_err(|halt| self.no_answer(halt))
    }

    /// Opens one so, and again where a fault of the board's passes by itself, as often as the
    /// steps of a landing are made again.
    ///
    /// # Errors
    ///
    /// [`Reading::signed_in`]'s.
    pub(super) fn signed_in_to_land(&self) -> Result<(Session<'_>, Arc<dyn Signer>), Unread> {
        if self.guest.is_some() {
            return self.signed_in_with_its_key();
        }
        skep_client::landing::act::tried(|| self.asking.session_with_its_key()).map_err(|halt| self.no_answer(halt))
    }

    /// Opens another in the place of one that the board has ended.
    ///
    /// # Errors
    ///
    /// The halt of the selection or of the handshake.
    pub(super) fn session_again(&self) -> Result<Session<'_>, Halt> {
        self.asking.session()
    }

    /// Returns how a line ends whose request `halt` stopped, with nothing
    /// changed.
    pub(super) fn no_answer(&self, halt: Halt) -> Unread {
        no_answer(halt, self.undone, &self.asking.board.dialed().to_string())
    }

    /// Finds the state of `tree` that `at` names.
    ///
    /// # Errors
    ///
    /// A state of another project, before a read; the refusal of the read; and a
    /// position that the board had not come to.
    pub(super) fn found(&self, reader: &mut Reader<'_>, tree: &str, at: &At) -> Result<Found, Unread> {
        let about = json!({"tree": tree});
        let found = match at {
            At::Current => reader.current(tree),
            At::State(state) => match document_of(state).filter(|other| other != tree) {
                Some(other) => return Err(Unread::refused(format!("{state} is no state of {tree}: it is of {other}.")).knowing(about)),
                None => reader.at_address(state),
            },
            At::Position(position) => reader.at_position(tree, *position),
        };
        let found = found.map_err(|refusal| self.refused(reader, refusal).knowing(about.clone()))?;
        // The first read says how far the board had come: a state that landed
        // after it is then none that the chain could lack.
        let come = reader.oldest();
        match at {
            At::Position(position) if come.is_none_or(|come| *position > come) => {
                let was = come.map_or_else(|| "it did not say how far it has come".to_string(), |come| format!("it was at {come} when it was asked"));
                Err(Unread::refused(format!("the board has not come to position {position} yet: {was}. Without `--at` the current state is read.")).knowing(about))
            }
            _ => Ok(found),
        }
    }

    /// Returns what a refusal of the reader's comes to.
    pub(super) fn refused(&self, reader: &Reader<'_>, refusal: Refusal) -> Unread {
        let undone = self.undone;
        match refusal {
            Refusal::Halt(halt) => self.no_answer(halt),
            Refusal::SessionEnded => {
                let again = if sent().is_nothing() { "Nothing was changed: the same line can be typed again." } else { "The same line can be typed again." };
                let ended = "the board ended the session meanwhile";
                Unread { cause: Some(ended.to_string()), ..Unread::refused(format!("{undone}: {ended}. {again}")).also(&sent().lines()) }
            }
            Refusal::Withheld { address } => Unread::by_the_board(match &self.guest {
                Some(why) => format!("the board does not let a guest read {address}, and says nothing of what is in it. It was asked as a guest: {why}. An account that may read it is named by its key, with `--dir` or `--key`."),
                None => format!("the board does not let you read {address}, and says nothing of what is in it."),
            }),
            // Whether it is nothing or something else is one read more.
            Refusal::NoTree { address } => match reader.stands(&address) {
                Ok(true) => Unread::refused(format!("what stands at {address} is no project: `skep trees{}` lists your projects.", self.settings.words())),
                Ok(false) => Unread::refused(format!("nothing stands at {address}.")),
                Err(refusal) => self.refused(reader, refusal),
            },
            Refusal::NoDocument { address } => Unread::refused(format!("nothing stands at {address}.")),
            Refusal::NotASnapshot { address } => Unread::refused(format!("no state of a project stands at {address}.")),
            Refusal::NoState { tree, reached } if reached.stopped().is_some() => {
                let account = account_of(&tree).unwrap_or_default();
                Unread::refused(format!("{tree} has no state yet, so it has no paths and no files: its import stopped {}, or still goes on. `skep trees {account}{}` tells its owner how to go on with it, or to give it up.", reached.stopped().unwrap_or_default(), self.settings.words()))
            }
            refusal => Unread::refused(format!("{undone}: {refusal}.")),
        }
    }
}

/// Why the board is asked as a guest where nothing names a key: it is said only
/// where that keeps something back.
const NO_KEY: &str = "neither the line nor the key store names a key for this board";

/// Returns how a read ends that `halt` stopped, `undone` what did not come of
/// it: by that read nothing is changed, whatever the board did with the request.
fn no_answer(halt: Halt, undone: &str, origin: &str) -> Unread {
    // A read behind a write says nothing of that one, which is said beneath: here where the
    // board is busy, and else by `end_of`, which adds it to each ending but one of 3.
    let again = if sent().is_nothing() { "Nothing was changed: the same line can be typed again." } else { "That request changed nothing; what this run had sent before it is said here too." };
    let (why, code) = match &halt {
        Halt::Refused(refused) if refused.is_busy() && refused.is_the_boards() => (format!("the board is busy. It was asked again {} times, to the same end", PAUSES.len()), 3),
        Halt::Refused(refused) if refused.status >= 500 => (halt.in_a_line(), 4),
        Halt::Refused(_) => (halt.in_a_line(), 1),
        Halt::Dial(fault) if fault.reached() => (format!("no whole answer came from {origin} ({fault})"), 4),
        Halt::Dial(fault) => (format!("{origin} was not reached ({fault})"), 4),
        Halt::Halt(_) | Halt::Blocked(_) => return halt.into(),
    };
    let is = if code == 3 { json!({"is": "busy"}) } else { json!({}) };
    let said = format!("{undone}: {why}. {again}");
    Unread { cause: Some(why), ..Stop::Ended { said, code }.into() }.with_what_stands().knowing(is)
}

// ── what an answer says of the state ──────────────────────────────────────

/// Returns the position that an answer over `found` is of: the first that a
/// read of it was answered at, or the later one that the state, or the words of
/// a draft that last changed at `changed`, were made at.
pub(super) fn position(reader: &Reader<'_>, found: &Found, changed: Option<u64>) -> Option<u64> {
    reader.oldest().map(|come| come.max(found.state.at().unwrap_or_default()).max(changed.unwrap_or_default()))
}

/// Returns a position's words.
pub(super) fn as_of(position: Option<u64>) -> String {
    position.map_or_else(|| "as of a position that the board did not say".to_string(), |at| format!("as of position {at}"))
}

/// Returns the project and the state that an answer is of, as its first line
/// names them.
pub(super) fn of_the_state(found: &Found) -> String {
    let kind = if found.acted.tree.published { "project" } else { "private look" };
    let current = found.acted.notices.iter().find_map(|notice| if let Notice::NotCurrent { current } = notice { Some(current) } else { None });
    let which = match current {
        None => String::new(),
        Some(current) => {
            let is = found.acted.notices.iter().find_map(|notice| match notice {
                Notice::NeverCurrent => Some("which never was the current one"),
                Notice::TakenBack { .. } => Some("which its owner took back"),
                _ => None,
            });
            format!(", {} ({})", is.unwrap_or("an earlier one"), current.as_ref().map_or_else(|| "it has no current one".to_string(), |current| format!("the current one is {current}")))
        }
    };
    format!("{kind} {}, state {}{which}", found.acted.tree.address, found.acted.snapshot)
}

/// Returns the members of a document that say which state it is of.
pub(super) fn facts(found: &Found, position: Option<u64>) -> Value {
    let notices = &found.acted.notices;
    let older = notices.iter().find_map(|notice| if let Notice::NotCurrent { current } = notice { Some(current.clone()) } else { None });
    let is_current = older.is_none();
    json!({
        "tree": found.acted.tree.address,
        "published": found.acted.tree.published,
        "state": {
            "address": found.acted.snapshot,
            "position": found.state.at(),
            "is_current": is_current,
            "never_was_current": notices.contains(&Notice::NeverCurrent),
            "taken_back": notices.iter().any(|notice| matches!(notice, Notice::TakenBack { .. })),
            "current": older.unwrap_or_else(|| Some(found.acted.snapshot.clone())),
        },
        "is_listed": !notices.contains(&Notice::OffTheListing),
        "as_of": position,
    })
}

impl Reading {
    /// Returns what is still to be said of the state beside the answer: that it is not the
    /// current one, that the project is off its owner's list, and what the
    /// folder that the line is typed in holds instead.
    pub(super) fn beside(&self, found: &Found) -> Vec<String> {
        let (tree, state) = (&found.acted.tree.address, &found.acted.snapshot);
        let mut said = Vec::new();
        for notice in &found.acted.notices {
            said.extend(match notice {
                Notice::NotCurrent { current: Some(current) } if found.acted.notices.contains(&Notice::NeverCurrent) => Some(format!("This state never was the current one of {tree}. The current one is {current}.")),
                Notice::NotCurrent { current: Some(current) } => Some(format!("This is an earlier state of {tree}. The current one is {current}.")),
                Notice::NotCurrent { current: None } => Some(format!("{tree} has no current state.")),
                Notice::TakenBack { .. } => Some("Its owner took this state back.".to_string()),
                Notice::OffTheListing => Some(format!("The owner of {tree} has taken it off their list.")),
                _ => None,
            });
        }
        let Some(Inside { config, .. }) = &self.inside else { return said };
        if let Some(going) = config.going.as_ref() {
            said.push(format!("An export into this folder was stopped, or still goes on: it was bringing the folder to {}, so the files here may be of two states. This answer is of what skep holds at {state}.", going.snapshot));
        } else if let Some(base) = config.base.as_ref().filter(|base| base.snapshot != *state) {
            said.push(format!("This folder holds another state than the one that was read: {}, by its record. `--at {}` reads that one.", base.snapshot, base.snapshot));
        }
        said.extend(self.shows_a_change().map(|shows| format!("{shows} This answer is of the project, and has nothing of the change.")));
        said
    }

    /// Returns what is said of the change that the folder shows; `None` where it shows none, or
    /// where an export has not ended.
    pub(super) fn shows_a_change(&self) -> Option<String> {
        let config = &self.inside.as_ref()?.config;
        config.change.as_ref().filter(|_| config.going.is_none()).map(|change| format!("This folder shows the change {change} too, laid over its state."))
    }

    /// Returns what is to be said beside a change that is begun over `found`, the current
    /// state: that the project is off its owner's list, and what the folder that the line
    /// is typed in shows instead.
    pub(super) fn beside_a_change(&self, found: &Found) -> Vec<String> {
        let (tree, state) = (&found.acted.tree.address, &found.acted.snapshot);
        let mut said = Vec::new();
        if found.acted.notices.contains(&Notice::OffTheListing) {
            said.push(format!("The owner of {tree} has taken it off their list."));
        }
        let Some(Inside { config, .. }) = &self.inside else { return said };
        if let Some(going) = &config.going {
            said.push(format!("An export into this folder was stopped, or still goes on: it was bringing the folder to {}, so the files here may be of two states. The change is over {state}.", going.snapshot));
        } else if let Some(base) = config.base.as_ref().filter(|base| base.snapshot != *state) {
            let is_older = base.position.zip(found.state.at()).is_some_and(|(shown, current)| shown < current);
            said.push(format!("This folder shows {} state of the project, {}, by its record. The change is over the current one, {state}, and not over what this folder shows.", if is_older { "an older" } else { "another" }, base.snapshot));
        }
        said
    }

    /// Returns the members of a document that say what the folder holds.
    pub(super) fn of_the_folder(&self) -> Value {
        let Some(Inside { root, config, .. }) = &self.inside else { return json!({"folder": null}) };
        json!({"folder": {
            "root": root.to_string_lossy(),
            "holds": config.base.as_ref().map(|base| &base.snapshot),
            "going_to": config.going.as_ref().map(|going| &going.snapshot),
        }})
    }

    /// Returns `path`, from the project's root, as it is typed where this line
    /// was.
    pub(super) fn typed(&self, path: &str) -> String {
        as_typed(self.inside.as_ref().map_or_else(|| path.to_string(), |inside| spelled(&inside.within, path)))
    }
}

// ── what a file's writer chose ────────────────────────────────────────────

/// Returns `path` with `./` before it where it would else be taken for a flag
/// or an address.
pub(super) fn as_typed(path: String) -> String {
    if path.starts_with('-') || is_an_address(&path) { format!("./{path}") } else { path }
}

/// Returns whether a terminal acts on `c`, or shows nothing where it stands: a
/// control, a line's or a paragraph's end of Unicode's, a sign that turns the
/// reading direction, and one that has no shape of its own.
fn is_unseen(c: char) -> bool {
    c.is_control()
        || matches!(u32::from(c),
            0xAD | 0x034F | 0x061C | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F
            | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0x2800 | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0
            | 0xFFF0..=0xFFFB | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// Returns a name, or a symlink's target, as one word of a shell's line.
///
/// Beside what [`is_unseen`] tells, a sign that joins the letter before it and a
/// space that is not ASCII's have it written by its bytes: two names that differ
/// by such a one look alike.
pub(super) fn named(name: &[u8]) -> String {
    let alike = |c: char| is_unseen(c) || matches!(u32::from(c), 0x0300..=0x036F) || (c.is_whitespace() && c != ' ');
    match std::str::from_utf8(name) {
        Ok(text) if !text.contains(alike) => shell_word(text),
        _ => by_its_bytes(name),
    }
}

/// Returns words of a file as they may be printed, and whether that is
/// otherwise than they stand: each sign that [`is_unseen`] tells, but the tab,
/// as `<U+001B>`, and each byte that is no UTF-8 as `<0xE9>`.
pub(super) fn inert(words: &[u8]) -> (String, bool) {
    let (mut text, mut otherwise) = (String::with_capacity(words.len()), false);
    for chunk in words.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c != '\t' && is_unseen(c) {
                text.push_str(&format!("<U+{:04X}>", u32::from(c)));
                otherwise = true;
            } else {
                text.push(c);
            }
        }
        for byte in chunk.invalid() {
            text.push_str(&format!("<0x{byte:02X}>"));
            otherwise = true;
        }
    }
    (text, otherwise)
}

/// Returns `bytes` as the member `name` of a document, or, where they are no
/// UTF-8, as its twin (SOURCE-CLIENT-1239).
pub(super) fn text_or_hex(name: &str, bytes: &[u8]) -> (String, Value) {
    match std::str::from_utf8(bytes) {
        Ok(text) => (name.to_string(), json!(text)),
        Err(_) => (format!("{name}_hex"), json!(bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>())),
    }
}
