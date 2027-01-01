//! What the owner's own machine last knew of a project, and what the board shows
//! beside it.
//!
//! A signature says that the owner signed something, and not that it is the newest
//! thing that they signed (SIGNED-OPS-1823). Whoever runs a board can serve an older
//! state that was truly signed, with the judges that it named; and a board that was put
//! back from last week's copy looks the same. Only what the owner's machine kept can
//! tell (CHANGE-SETS-1497).
//!
//! **What is kept** ([`Kept`]), for each published project that this machine brought in:
//! the address of its newest state; the SHA-256 of the statement of that state's record,
//! over the bytes that the board stores; and of each path its version, whether it may
//! be run, and the SHA-256 of its file's bytes, with whether those bytes were held to
//! anything or only served ([`Text`]). Of a state that this machine made it is what the
//! machine sent and signed, and not what the board gave back. A private look is not
//! kept: it pins no version, and nothing lands on one.
//!
//! **A state that was only served is kept as such** ([`Kept::held`]): a machine that knew
//! nothing keeps what it was shown, which nobody held to anything. A board that shows
//! another afterwards is told so by it as by any. A board that shows it again has shown
//! nothing: that is answered as nothing kept, since the first one may have been false.
//!
//! **Where** ([`Known`]): in the folder [`FOLDER`] of the person's key store, a file for
//! each project under the board's chain. No import takes a folder that a key store
//! stands in, and one that lies in a working folder is refused here ([`Fault::InAFolder`]):
//! a run of what somebody else made is given its working folder, and could else write
//! what it is held to (CHANGE-SETS-1440).
//!
//! **It is no cache.** What a reader keeps ([`super::read`]) may be thrown away at any
//! time, and one that does not read is set aside in silence. This is held against the
//! board. One that does not read stops whoever asks, by its name, and is never taken for
//! nothing kept ([`Fault::Unread`], SP-14); and one that stands is replaced by whoever
//! knew it alone ([`Known::keep`]).
//!
//! **The answer** ([`Verdict`]) is one of five: the same; one that follows it; a later one
//! that leads back to what was kept and cannot be told as following it; an older one or
//! another; and nothing kept, which is said too where what was kept holds the state to
//! nothing ([`Verdict::HeldToNothing`]). A state follows the kept one where each state on
//! the way reads *signed*, its record with it, where each record has the SHA-256 that the
//! next one gives, and where none holds a path otherwise than the state before it without
//! its record saying so (CHANGE-SETS-1500). The reader of signatures looks at all three
//! ([`Project::follows`](crate::verify::line::Project::follows)).
//!
//! **What is not held here:** the bytes of the files. A state names versions, and a
//! board could serve other bytes for one; whoever goes by the text of a file holds it to
//! [`Text`].

mod file;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::names;
use super::read::{Found, Reader, Refusal};
use super::source::shown;
use super::state::State;
use super::statement;
use crate::address::is_address_text;
use crate::board::Board;
use crate::hex;
use crate::verify::reader::Reader as Signatures;
use crate::verify::word::{FileDiffers, Met, RecordFault, WhatWasThere, Word};

pub use file::{Known, NotKept, FOLDER};

/// Returns the SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// What is known of the bytes of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text {
    /// Their SHA-256, of bytes that were held to something: this machine's own import
    /// held them to its source, or a landing went over a text that was itself held.
    Held([u8; 32]),
    /// Their SHA-256, of bytes that a board served and nobody held to anything.
    Served([u8; 32]),
    /// Nothing: nobody had them here.
    NotHad,
}

/// What stands at a path of a state that was kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A file.
    File {
        /// The version that the state holds.
        version: String,
        /// Whether it may be run.
        executable: bool,
        /// What is known of its bytes.
        text: Text,
    },
    /// A symlink, by the SHA-256 of its target.
    Symlink([u8; 32]),
}

impl Entry {
    /// Returns whether a state that has `self` and one that has `other` name the same.
    /// What is known of a file's bytes no state says.
    fn names_the_same(&self, other: &Entry) -> bool {
        match (self, other) {
            (Entry::File { version, executable, .. }, Entry::File { version: others, executable: runs, .. }) => version == others && executable == runs,
            (one, other) => one == other,
        }
    }

    fn told(&self) -> String {
        match self {
            Entry::File { version, executable, .. } => format!("{version}{}", if *executable { ", which may be run" } else { "" }),
            Entry::Symlink(_) => "a symlink".to_string(),
        }
    }
}

/// A state of a project, as this machine knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The first value of the board's chain, in hexadecimal.
    pub board: String,
    /// The origin that the board was asked at.
    pub origin: String,
    /// The project's address.
    pub tree: String,
    /// The state's address. `None` of one that was on its way to the board when it was
    /// kept, so that a lost answer loses nothing of it: it is the project's first.
    pub state: Option<String>,
    /// The SHA-256 of the statement of its record; `None` where it names no record.
    pub statement: Option<[u8; 32]>,
    /// What stands at each path; `None` where the import that was to make the state
    /// has not come so far.
    pub entries: Option<BTreeMap<String, Entry>>,
    /// Whether the state was held to something: this machine made it, or its import held it
    /// to the source. `false` of one that
    /// a board served and nobody held to anything.
    pub held: bool,
}

impl Kept {
    /// Returns `state` as a board served it, held to nothing: its record's `statement`, and
    /// of each file what `text` knows by its path. Whoever made the state says so by
    /// [`Kept::held`].
    ///
    /// A file that names no version, as in a private tree, is kept by its document.
    pub fn of(board: &str, origin: &str, state: &State, statement: Option<&[u8]>, text: impl Fn(&str) -> Text) -> Kept {
        let entry = |entry: &names::Entry| match entry {
            names::Entry::File(file) => Entry::File { version: file.version.clone().unwrap_or_else(|| file.document.clone()), executable: file.executable.is_some(), text: text(&file.path) },
            names::Entry::Symlink(symlink) => Entry::Symlink(sha256(&symlink.target)),
        };
        Kept {
            board: board.to_string(),
            origin: origin.to_string(),
            tree: state.tree().address.clone(),
            state: Some(state.snapshot().to_string()),
            statement: statement.map(sha256),
            entries: Some(state.names().iter().map(|named| (named.path().to_string(), entry(named))).collect()),
            held: false,
        }
    }

    /// Returns whether a board that shows this state shows one that was held to something:
    /// it was made here, and its files are known.
    fn holds(&self) -> bool {
        self.held && self.entries.is_some()
    }

    /// Returns whether it is the state that `other` is, whatever either knows of its texts
    /// and of whether it was held.
    fn is_the_state(&self, other: &Kept) -> bool {
        self.state.is_some() && (&self.board, &self.tree, &self.state) == (&other.board, &other.tree, &other.state) && self.entries.is_some() == other.entries.is_some() && differing(self, other).is_empty()
    }

    /// Returns whether it says of the project what `other` does, at whichever origin
    /// the board was asked.
    fn says_the_same(&self, other: &Kept) -> bool {
        *self == Kept { origin: self.origin.clone(), ..other.clone() }
    }

    fn told(&self) -> String {
        let state = self.state.as_ref().map_or_else(|| "the project's first state, whose address no answer gave".to_string(), |state| format!("the state {state}"));
        let entries = self.entries.as_ref().map_or_else(|| "its files not known here".to_string(), |entries| format!("{} {}", entries.len(), if entries.len() == 1 { "path" } else { "paths" }));
        let record = self.statement.map_or_else(|| "with no record".to_string(), |hash| format!("the SHA-256 of its record's statement {}", hex::encode(&hash)));
        let held = if self.held { "" } else { ", as a board served it, held to nothing" };
        format!("{state}, {entries}, {record}{held}")
    }
}

/// One thing by which the board shows another state than was kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Differs {
    /// The board at this origin gives another chain than the one that was kept.
    Board {
        /// The chain that was kept.
        kept: String,
    },
    /// The board shows no state of the project.
    NoState,
    /// The newest state is not the kept one, and does not lead back to it.
    NotLedTo,
    /// The record of the kept state is another.
    Record,
    /// Another thing stands at a path, or nothing, on either side.
    Path {
        /// The path.
        path: String,
        /// What was kept there.
        kept: Option<Entry>,
        /// What the board shows there.
        shown: Option<Entry>,
    },
    /// A later state's record does not name the state before it, or not by the SHA-256
    /// of that one's statement.
    Broken {
        /// The later state.
        state: String,
        /// The one before it.
        before: String,
    },
}

/// What the board shows of a project, beside what this machine kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The same state, and it reads as it was kept.
    Same,
    /// A later one that follows the kept state, which reads as it was kept: each state on
    /// the way reads *signed*, each record names the one before by the SHA-256 of its
    /// statement, and none was found to hold what its record does not say.
    Follows {
        /// Each state behind the kept one, the newest last.
        way: Vec<String>,
        /// Each of them of which it could not be told whether it holds a path otherwise
        /// than the state before it and its record does not say so, with why.
        not_compared: Vec<(String, Met)>,
    },
    /// A later one that leads back to the kept state by the SHA-256 in each record, and is
    /// not told as following it: this state stands on the way, and does not read *signed*,
    /// or its record does not hold, or it holds what that does not say.
    Later {
        /// Each state behind the kept one, the newest last.
        way: Vec<String>,
        /// The first state that stops it.
        stopped_by: String,
        /// Why: its word, or what was met.
        why: Box<Met>,
    },
    /// An older one, or another.
    Another(Vec<Differs>),
    /// Nothing is kept here of the project.
    Nothing,
    /// The board shows what was kept, or a later state that leads back to it by the SHA-256
    /// in each record; and what was kept holds it to nothing, so that this is
    /// nothing kept too. The kept state was itself only served; or an import that began
    /// here kept its record's statement, and never came to know the files.
    HeldToNothing {
        /// Each state behind the kept one, the newest last; none where it is the newest.
        way: Vec<String>,
    },
}

impl Verdict {
    /// Returns its word.
    pub fn word(&self) -> &'static str {
        match self {
            Verdict::Same => "same",
            Verdict::Follows { .. } => "follows",
            Verdict::Later { .. } => "later_not_followed",
            Verdict::Another(_) => "another",
            Verdict::Nothing | Verdict::HeldToNothing { .. } => "nothing_kept",
        }
    }
}

/// The answer to what the board shows of a project, with both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// What it comes to.
    pub verdict: Verdict,
    /// The project.
    pub tree: String,
    /// The file that holds what was kept, or that would.
    pub path: PathBuf,
    /// What was kept.
    pub kept: Option<Kept>,
    /// What the board shows, as it served it, and no text of a file among it; `None` where
    /// it shows no state.
    pub newest: Option<Kept>,
}

/// How many of the things that differ an answer names.
const NAMED: usize = 10;

impl Shown {
    /// Returns what it says, a line for each thing, both sides among them.
    pub fn said(&self) -> Vec<String> {
        let tree = &self.tree;
        let path = told(&self.path);
        let mut said = vec![match &self.verdict {
            Verdict::Same => format!("The board shows the state of {tree} that this machine last knew."),
            Verdict::Follows { way, .. } => format!("The board shows a later state of {tree} that follows the one that this machine last knew: each state on the way reads signed, and each record names the one before it, by way of: {}.", way.join(", ")),
            Verdict::Later { way, .. } => format!("The board shows a later state of {tree} than this machine last knew. It leads back to that one, record by record, by way of: {}.", way.join(", ")),
            Verdict::Another(_) => format!("The board does not show the state of {tree} that this machine last knew: it shows an older one, or another. A board that was put back to an older copy looks the same."),
            Verdict::Nothing => format!("This machine has kept nothing of {tree}, so what the board shows was held to nothing."),
            Verdict::HeldToNothing { way } => {
                let kept = if self.kept.as_ref().is_some_and(|kept| kept.held) { "only the statement of the record that an import began with here, and not the files that it came to" } else { "only a state that a board had served to it, and that nobody held to anything" };
                let shows = if way.is_empty() { "It shows the same now".to_string() } else { format!("It shows a later one now, which leads back to that, record by record, by way of: {}", way.join(", ")) };
                format!("This machine has kept nothing of {tree} that the board can be held to: {kept}. {shows}, and that was held to nothing either.")
            }
        }];
        match &self.verdict {
            Verdict::Later { stopped_by, why, .. } => said.push(format!("It is not told that the newest follows the one that was kept, for this state on the way: {stopped_by}. {}", met(why))),
            Verdict::Follows { not_compared, .. } => said.extend(not_compared.iter().map(|(state, why)| format!("Whether {state} holds a file otherwise than the state before it, and its record does not say so, was not told. {}", met(why)))),
            Verdict::HeldToNothing { way } if !way.is_empty() => said.push("Whether each of these states reads signed was not looked at, since nothing that is kept here would be held by it.".to_string()),
            _ => {}
        }
        said.push(self.kept.as_ref().map_or_else(|| "Kept here: nothing.".to_string(), |kept| format!("Kept here: {}.", kept.told())));
        said.push(self.newest.as_ref().map_or_else(|| "On the board: no state of it.".to_string(), |newest| format!("On the board: {}.", newest.told())));
        if let Verdict::Another(differs) = &self.verdict {
            said.extend(differs.iter().take(NAMED).map(Differs::told));
            if differs.len() > NAMED {
                said.push(format!("And {} more.", differs.len() - NAMED));
            }
            said.push(format!("What was kept stands in {path}, and stays as it is. Whoever moves that file away goes on the board's word alone."));
        }
        said
    }
}

impl Differs {
    fn told(&self) -> String {
        let side = |entry: &Option<Entry>| entry.as_ref().map_or_else(|| "nothing".to_string(), Entry::told);
        match self {
            Differs::Board { kept } => format!("The board at this address is another than the one that was kept: that one's chain begins with {kept}."),
            Differs::NoState => "The board shows no state of the project.".to_string(),
            Differs::NotLedTo => "The state that the board shows does not lead back to the one that was kept.".to_string(),
            Differs::Record => "The record of the kept state is another than it was.".to_string(),
            Differs::Path { path, kept, shown: now } => format!("At {}: kept {}; on the board {}.", shown(path.as_bytes()), side(kept), side(now)),
            Differs::Broken { state, before } => format!("The record of {state} does not name {before}, the state before it, by the SHA-256 of its record's statement."),
        }
    }
}

/// Why nobody can say what was kept, or what the board shows beside it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Fault {
    /// What was kept stands there and does not read.
    Unread {
        /// The file, or the folder that it stands in.
        path: PathBuf,
        /// Why.
        why: String,
    },
    /// What is kept would stand in a working folder.
    InAFolder {
        /// Where it would stand.
        path: PathBuf,
        /// The working folder.
        folder: PathBuf,
    },
    /// The board serves no chain, by which it is told from another.
    NoChain,
    /// The board did not answer what was asked of it.
    Read(Box<Refusal>),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Unread { path, why } => write!(f, "what this machine last knew of the project stands in {} and does not read: {why}. That is not taken for nothing kept. Whoever moves it away goes on the board's word alone", told(path)),
            Fault::InAFolder { path, folder } => write!(f, "what this machine knows of a project would stand in {}, in the working folder {}, where a program that is run there could write it. Name a key store outside every working folder", told(path), told(folder)),
            Fault::NoChain => f.write_str("the board names no chain, so it cannot be told from another"),
            Fault::Read(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl std::error::Error for Fault {}

impl From<Refusal> for Fault {
    fn from(refusal: Refusal) -> Fault {
        Fault::Read(Box::new(refusal))
    }
}

/// Says what stood in the way of a state on the way, for a person.
fn met(why: &Met) -> String {
    match why {
        Met::NotSigned { address, word } => format!("{address} {}.", word_of(word)),
        Met::Unsaid { paths, .. } => format!("It holds otherwise than the state before it, and its record does not say so: {}.", paths.iter().map(|path| shown(path.as_bytes())).collect::<Vec<_>>().join(", ")),
        Met::RecordDoesNotHold { state, why } => format!("The record of {state} does not hold: {}.", match why {
            RecordFault::Misspelt(why) => format!("its statement does not stand in the one spelling that counts, since {why}"),
            RecordFault::LaterForm(form) => format!("it is of the form {form}, which this build does not know"),
            RecordFault::BaseIsNotTheReplaced { .. } => "the state that it names as the one beneath is not the one that was replaced".to_string(),
            RecordFault::AnotherThanRecorded { by } => format!("it has not the SHA-256 that the record of {by} gives"),
            _ => "it does not fit the record after it or the state beneath it".to_string(),
        }),
        Met::NotAsRecorded { path, differs, .. } => format!("{} is not as its record says{}.", shown(path.as_bytes()), if differs.contains(&FileDiffers::Mode) { ", in whether it may be run" } else { "" }),
        other => format!("What was met: {other:?}."),
    }
}

/// Says by which word an act reads, for a person.
fn word_of(word: &Word) -> String {
    match word {
        Word::Signed(_) => "reads signed".to_string(),
        Word::BeforeAttestation => "stands at or below the board's claim, where nothing was signed".to_string(),
        // An honest owner's landing reads so too where a board hides a link of it.
        Word::Unsigned(WhatWasThere::OverALanding(unfit)) if unfit.a_link_may_be_kept_back => "reads unsigned: a signature is there, and no key of the account fits it. One of its links may have been kept back by the board".to_string(),
        Word::Unsigned(WhatWasThere::Nothing) => "reads unsigned: no signature is there".to_string(),
        Word::Unsigned(_) => "reads unsigned: a signature is there, and it does not fit".to_string(),
        Word::NotDeterminable(told) => format!("cannot be told here: {:?}", told.met),
    }
}

/// Returns a path as a person reads it.
fn told(path: &Path) -> String {
    shown(path.as_os_str().as_encoded_bytes())
}

impl Known {
    /// Holds what `board` shows of the project `tree` to what this machine kept of it.
    ///
    /// `newest` is the project's newest state, by the reading that the caller goes by;
    /// `None` where the board shows none. Nothing is written.
    ///
    /// **Cost.** Where nothing was kept: the statement of the newest state's record. Else
    /// that of each state from the kept one on, a request each; and the kept state, where
    /// it is not the newest. Where the board shows a later one, and what was kept holds it,
    /// each state on the way is read by the act that made it, and compared with the one
    /// before ([`Project::follows`](crate::verify::line::Project::follows)).
    ///
    /// # Errors
    ///
    /// In this order: [`Fault::InAFolder`]; [`Refusal::NoTree`] where `tree` is no
    /// address; [`Fault::NoChain`]; [`Fault::Unread`]; and
    /// what fails of a read, as itself.
    pub fn beside(&self, board: &Board, reader: &mut Reader<'_>, tree: &str, newest: Option<&Found>) -> Result<Shown, Fault> {
        self.outside_every_folder()?;
        if !is_address_text(tree) {
            return Err(Refusal::NoTree { address: tree.to_string() }.into());
        }
        let chain = board.board_term().map_err(|halt| Fault::from(Refusal::Halt(halt)))?.map(|term| hex::encode(&term.chain)).ok_or(Fault::NoChain)?;
        let origin = board.dialed().to_string();
        let (path, kept) = self.found(&chain, &origin, tree)?;
        let side = |found: &Found, statement: Option<&[u8]>| Kept::of(&chain, &origin, &found.state, statement, |_| Text::NotHad);
        let shown = match newest {
            Some(found) => Some(side(found, reader.statement_bytes(tree, found.state.snapshot())?.as_deref())),
            None => None,
        };
        let verdict = match (&kept, newest, &shown) {
            (None, ..) => Verdict::Nothing,
            (Some(kept), ..) if kept.board != chain => Verdict::Another(vec![Differs::Board { kept: kept.board.clone() }]),
            (Some(kept), Some(newest), Some(shown)) => {
                let states = reader.led_to(tree, newest.state.snapshot())?;
                let from = match &kept.state {
                    Some(state) => states.iter().position(|led| led == state),
                    None => (!states.is_empty()).then_some(0),
                };
                match from {
                    None => Verdict::Another(vec![Differs::NotLedTo]),
                    Some(from) => {
                        let there = if from + 1 == states.len() {
                            shown.clone()
                        } else {
                            let found = reader.at_address(&states[from])?;
                            let statement = reader.statement_bytes(tree, &states[from])?;
                            side(&found, statement.as_deref())
                        };
                        let differs = differing(kept, &there);
                        if !differs.is_empty() {
                            Verdict::Another(differs)
                        } else {
                            match on_the_way(reader, tree, &states[from..])? {
                                Verdict::Same if !kept.holds() => Verdict::HeldToNothing { way: Vec::new() },
                                Verdict::HeldToNothing { way } if kept.holds() => followed(reader, tree, kept, way)?,
                                verdict => verdict,
                            }
                        }
                    }
                }
            }
            (Some(_), ..) => Verdict::Another(vec![Differs::NoState]),
        };
        Ok(Shown { verdict, tree: tree.to_string(), path, kept, newest: shown })
    }
}

/// Returns each thing by which `there`, the state as the board shows it, is not `kept`.
fn differing(kept: &Kept, there: &Kept) -> Vec<Differs> {
    let mut differs = Vec::new();
    if kept.statement != there.statement {
        differs.push(Differs::Record);
    }
    let (Some(ours), Some(theirs)) = (&kept.entries, &there.entries) else { return differs };
    let paths = ours.keys().chain(theirs.keys().filter(|path| !ours.contains_key(*path)));
    for path in paths {
        let (one, other) = (ours.get(path), theirs.get(path));
        if !one.zip(other).is_some_and(|(one, other)| one.names_the_same(other)) {
            differs.push(Differs::Path { path: path.clone(), kept: one.cloned(), shown: other.cloned() });
        }
    }
    differs
}

/// Returns whether the states of `way`, which lead back to `kept` record by record, follow
/// it: each by the signature of the act that made it.
fn followed(reader: &Reader<'_>, tree: &str, kept: &Kept, way: Vec<String>) -> Result<Verdict, Fault> {
    let (board, token) = reader.under();
    let signatures = Signatures::new(board, token);
    // Of an import whose answer was lost the address was never known: it is the first.
    let mut project = signatures.project(tree)?;
    let from = kept.state.clone().or_else(|| project.first().map(str::to_string)).unwrap_or_default();
    let follows = project.follows(&from, kept.statement)?;
    Ok(match follows.stopped_by {
        Some((stopped_by, why)) => Verdict::Later { way, stopped_by, why: Box::new(why) },
        None => Verdict::Follows { way, not_compared: follows.not_compared },
    })
}

/// Returns what `states`, the kept one first and the newest last, come to by their records
/// alone: each later one's has to name the one before it, by its address and by the SHA-256
/// of its record's statement. Where they do the way is given, held to nothing so far.
fn on_the_way(reader: &mut Reader<'_>, tree: &str, states: &[String]) -> Result<Verdict, Fault> {
    let [first, way @ ..] = states else { return Ok(Verdict::Same) };
    if way.is_empty() {
        return Ok(Verdict::Same);
    }
    let mut before = (first, reader.statement_bytes(tree, first)?);
    for state in way {
        let statement = reader.statement_bytes(tree, state)?;
        let says: Value = statement.as_deref().and_then(|bytes| serde_json::from_slice(bytes).ok()).unwrap_or(Value::Null);
        let hash = before.1.as_deref().map(|bytes| hex::encode(&sha256(bytes)));
        let leads = hash.is_some() && says[statement::BASE_STATEMENT_SHA256].as_str() == hash.as_deref() && says[statement::BASE].as_str() == Some(before.0);
        if !leads {
            return Ok(Verdict::Another(vec![Differs::Broken { state: state.clone(), before: before.0.clone() }]));
        }
        before = (state, statement);
    }
    Ok(Verdict::HeldToNothing { way: way.to_vec() })
}
