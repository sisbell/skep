//! A change that is sealed, judged and landed by hand, as skep's own programs write each:
//! the page of a seal with its statement ([`Rig::seals`]), a word on it with what it says
//! was read ([`Rig::judges`]), a state cut into pieces as an import cuts one
//! ([`Files::state`]), and by it a landing of several signed acts.

use std::collections::BTreeMap;

use skep_client::board::frames::{T_ACCEPTED, T_ASKED, T_DECLINED, T_SEALED_FOR};
use skep_client::change::judged::says::Says as Statement;
use skep_client::change::judged::Verdict;
use skep_client::change::sealed::{self, says};
use skep_client::tree::read::Reader;
use skep_client::tree::state::divide::{divide, Named, Placed, PlacedKind};

use super::*;

/// What a stretch of a changed file is made of.
#[derive(Clone)]
pub(super) enum Part<'p> {
    /// So many words of the version beneath from this place on.
    Kept(u64, u64),
    /// New words.
    New(&'p str),
    /// So many words of another document from this address on.
    Quoted(String, u64),
}

/// A file that a change touches, as its seal gives it.
#[derive(Clone)]
pub(super) struct Changes<'c> {
    pub(super) path: &'c str,
    pub(super) file: String,
    pub(super) version: String,
    pub(super) executable: bool,
    pub(super) parts: Vec<Part<'c>>,
    pub(super) moves: Vec<says::Moved>,
}

/// The version behind which a further seal stands, with how many places it has.
pub(super) type Prior<'p> = Option<(&'p str, u64)>;

pub(super) fn type_of(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Accepted => T_ACCEPTED,
        Verdict::Declined => T_DECLINED,
        Verdict::Asked => T_ASKED,
    }
}

impl Rig {
    /// The statement and the page behind it of a seal of `files` over `state`.
    pub(super) fn page_of(&self, state: &str, files: &[Changes<'_>]) -> (String, String) {
        let (title, summary) = ("A title", "Why.");
        let mut page = format!("{title}{summary}");
        let place = |at: usize, width: usize| says::Place { at: at as u64 + 2, width: width as u64 };
        let named = files.iter().map(|file| {
            let parts = file.parts.iter().map(|part| match part {
                Part::Kept(at, width) => says::Part::Kept(says::Place { at: *at, width: *width }),
                Part::Quoted(address, width) => says::Part::Public { address: address.clone(), width: *width },
                Part::New(text) => {
                    page.push_str(text);
                    says::Part::New(place(page.len() - text.len(), text.len()))
                }
            });
            let parts = parts.collect();
            let lines = says::Counted { come: 1, go: 0, moved: file.moves.len() as u64, is_exact: true, moves: file.moves.clone() };
            says::File::Edited(says::Edited { path: file.path.to_string(), file: file.file.clone(), version: file.version.clone(), executable: file.executable, sha256: None, lines, parts })
        });
        let files = named.collect();
        let says = says::Says { form: says::Form::First, exclude: Vec::new(), per_byte: Vec::new(), maker: self.account.clone(), state: state.to_string(), read_at: 1, title: place(0, title.len()), summary: place(title.len(), summary.len()), files, by: "a test".to_string() };
        (says.value(), page)
    }

    /// Hands a change of `files` in over `state`: the seal, the first of its page or the one
    /// behind `prior`.
    pub(super) fn seals(&self, prior: Prior<'_>, state: &str, files: &[Changes<'_>]) -> String {
        let (statement, page) = self.page_of(state, files);
        let runs = [Run::New { atom: Some(&statement), text: &page }];
        let edition = prior.map_or_else(|| self.document(), |(seal, _)| skep_client::address::document_of(seal).unwrap());
        self.version(&edition, prior, None, &runs)
    }

    /// How many places the version `seal` has, as the next one names them.
    pub(super) fn places(&self, seal: &str) -> u64 {
        self.metadata(seal)["placed"].as_str().unwrap().parse().unwrap()
    }

    /// The digest of what anybody reads of `seal`.
    #[track_caller]
    pub(super) fn digest_of(&self, seal: &str) -> String {
        let mut reader = Reader::new(self.board, None);
        let sealed = sealed::read(&reader, seal).unwrap().expect("a seal");
        sealed::look(&mut reader, &sealed).unwrap().expect("a digest").1.digest
    }

    /// The statement of a word on `seal`, by the digest `read`.
    pub(super) fn statement_of(seal: &str, verdict: Verdict, read: &str) -> String {
        Statement { verdict, of: seal.to_string(), read: read.to_string(), by: "a test".to_string() }.value()
    }

    /// Publishes words behind `statement`, and returns where they stand.
    pub(super) fn says_why(&self, statement: Option<&str>, why: &str) -> StoredIspan {
        let document = self.document();
        self.version(&document, None, None, &[Run::New { atom: statement, text: why }]);
        words(&document, 1 + statement.iter().len() as u64, why.len() as u64)
    }

    /// Gives a word on `seal` out of `home`, which corrects `corrects` and says what anybody
    /// reads there: its link.
    #[track_caller]
    pub(super) fn judges(&self, home: &str, seal: &str, verdict: Verdict, corrects: &[&str]) -> String {
        let why = self.says_why(Some(&Rig::statement_of(seal, verdict, &self.digest_of(seal))), "Because.");
        self.names(home, &[why], &[&[seal], corrects].concat(), type_of(verdict), None)
    }
}

/// A file of a project.
#[derive(Clone)]
pub(super) struct Held {
    pub(super) file: String,
    pub(super) version: String,
    pub(super) text: String,
    /// The link that gives its path, and the one that lets it be run.
    pub(super) path: String,
    pub(super) runs: Option<String>,
}

/// A project by its files, each state of it cut as an import cuts one.
pub(super) struct Files {
    pub(super) rig: Rig,
    pub(super) tree: String,
    pub(super) held: BTreeMap<String, Held>,
    pub(super) last: Option<String>,
    /// The record whose words the paths are.
    pub(super) paths: String,
    /// The pieces of the last state, each with what it names.
    pub(super) pieces: Vec<(String, Vec<String>)>,
    /// The record of the last state.
    pub(super) record: String,
}

impl Files {
    /// A project of `rig`'s of these files, each with whether it may be run, as an import
    /// brings one in: its first record holds the words of every path.
    pub(super) fn new(rig: Rig, files: &[(&str, &str, bool)]) -> Files {
        let tree = rig.document();
        rig.designate(&tree);
        let text: String = files.iter().map(|(path, ..)| format!("{path}\n")).collect();
        let first = json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_FIRST_IMPORT, statement::EXCLUDE: ["*.env"]});
        let paths = rig.record(&first, &text);
        let mut held = BTreeMap::new();
        let mut at = 2;
        for (path, text, runs) in files {
            let (file, version) = rig.file(text);
            let link = rig.name(meta::path(&tree, &[words(&paths, at, path.len() as u64)], &file, None));
            let runs = runs.then(|| rig.name(meta::executable(&tree, &file, None)));
            held.insert(path.to_string(), Held { file, version, text: text.to_string(), path: link, runs });
            at += path.len() as u64 + 1;
        }
        let mut files = Files { rig, tree, held, last: None, record: paths.clone(), paths, pieces: Vec::new() };
        files.writes(&files.paths.clone());
        files
    }

    /// Writes the pieces of what the project holds now, and the snapshot that leads from
    /// `record`.
    pub(super) fn writes(&mut self, record: &str) -> String {
        let held: Vec<(&String, &Held)> = self.held.iter().collect();
        let placed: Vec<Placed<'_>> = held.iter().map(|(path, held)| Placed { path, kind: if held.runs.is_some() { PlacedKind::Executable } else { PlacedKind::File } }).collect();
        let division = divide(&placed);
        let mut pieces: Vec<(String, Vec<String>)> = Vec::new();
        let named = |names: &[Named], pieces: &[(String, Vec<String>)]| -> Vec<String> {
            let address = |name: &Named| match name {
                Named::Version(n) => held[*n].1.version.clone(),
                Named::Path(n) | Named::Symlink(n) => held[*n].1.path.clone(),
                Named::Executable(n) => held[*n].1.runs.clone().expect("one that runs"),
                Named::Piece(n) => pieces[*n].0.clone(),
            };
            names.iter().map(address).collect()
        };
        for piece in &division.pieces {
            let names = named(piece, &pieces);
            let link = self.rig.names(&self.tree, &[], &names.iter().map(String::as_str).collect::<Vec<_>>(), T_PIECE, None);
            pieces.push((link, names));
        }
        let names = named(&division.snapshot, &pieces);
        let state = self.rig.names(&self.tree, &[words(record, 1, 1)], &names.iter().map(String::as_str).collect::<Vec<_>>(), T_SNAPSHOT, self.last.as_deref());
        pieces.push((state.clone(), names));
        (self.pieces, self.record, self.last) = (pieces, record.to_string(), Some(state.clone()));
        state
    }

    /// Makes the state of what the project holds now, by the act `act`, sealed as `seals`.
    pub(super) fn state(&mut self, act: &str, seals: &[&str]) -> String {
        let record = self.rig.record(&json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: act}), "");
        for seal in seals {
            self.rig.names(&self.tree, &[words(&record, 1, 1)], &[seal], T_SEALED_FOR, None);
        }
        self.writes(&record)
    }

    pub(super) fn now(&self) -> &str {
        self.last.as_deref().expect("a state")
    }

    /// What a change of the file at `path` names of it.
    pub(super) fn changes<'c>(&self, path: &'c str, parts: Vec<Part<'c>>) -> Changes<'c> {
        let held = &self.held[path];
        Changes { path, file: held.file.clone(), version: held.version.clone(), executable: held.runs.is_some(), parts, moves: Vec::new() }
    }

    /// Puts a next version that holds `text` in at `path`.
    pub(super) fn puts(&mut self, path: &str, text: &str) {
        let held = &self.held[path];
        let version = self.rig.version(&held.file, Some((&held.version, held.text.len() as u64)), None, &[Run::New { atom: None, text }]);
        let held = self.held.get_mut(path).unwrap();
        (held.version, held.text) = (version, text.to_string());
    }

    /// The piece that names `address`.
    pub(super) fn piece_of(&self, address: &str) -> &str {
        &self.pieces.iter().find(|(_, names)| names.iter().any(|name| name == address)).expect("a piece").0
    }
}
