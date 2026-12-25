//! What an import that stopped left on the board, read from the board alone;
//! and the giving up of one.
//!
//! **A run that goes on is told nothing** but the source and the options
//! (TREE-RECORD-1380). The tree is found by what its record says it was made
//! of, the staging draft by the words the tree's title leads from, and the rest
//! by what the run would write next: each kind by the read that shows it
//! (TREE-RECORD-1392).
//!
//! - *The words*: the draft is read from its start and held to the source, and
//!   goes on where it ends.
//! - *A file's draft*: by the name link that leads to it, and else by the
//!   stretch of the record it windows, asked of the drafts the account has made
//!   since the tree.
//! - *A draft that holds nothing*: a run that ended between a draft's mint and
//!   its filling leaves one, and so does each empty file. Nothing in it says
//!   whose it is, so it goes by the order of the writes: it is a file's only
//!   where the account's write just before its mint was the one that an import
//!   makes just before that file's draft, the filling of the draft before it or
//!   the last of the record's words. A person's own new page is so left alone,
//!   but for one made straight after such a write; and one that is not told
//!   apart stays as it is, empty.
//! - *The names and the pieces*: by the tree's own links.
//!
//! **The source is held to what the first start took** (TREE-RECORD-1420,
//! TREE-RECORD-1421), before anything is sent: a file that is gone, changed or
//! new since stops the run, and what it lacks cannot be brought in by it. At a
//! look the two ways on are then to give the import up and to make it again
//! (TREE-RECORD-1422).
//!
//! **To give one up is to take its designation back** (TREE-RECORD-1432).
//! Nothing else is taken back, and nothing can be: what landed stays, private,
//! and counts against the account.

use std::collections::{BTreeMap, BTreeSet};

use super::look::{apart, path_words, Links};
use super::staging::{took, Draft, Stood};
use super::uploads::{uploaded, Held as Sent};
use super::{ended, first_line, key_of_source, listed_with, open, shown_all, Act, Answer, Ending, Next, Run, Seat, SourceAt, Stop, Stopped, Wanted};
use crate::address::account_of;
use crate::board::frames::{T_EXECUTABLE, T_PATH, T_PIECE, T_SYMLINK};
use crate::board::{frames, Board, ChangesQuery, Walked};
use crate::leak_gate::NO_SECRETS;
use crate::meta::Link;
use crate::publication::StoredIspan;
use crate::tree::home::{designated_by, Came, Listed};
use crate::tree::plan::editions::Record;
use crate::tree::plan::said::{bytes, day, unfinished};
use crate::tree::plan::Plan;
use crate::tree::read::{home_of, Statement};
use crate::tree::source::class::Rule;
use crate::tree::source::{Content, Source};

/// What an earlier run left, as far as the title: all of it empty where the
/// import is a new one.
#[derive(Debug, Clone, Default)]
pub(super) struct Landed {
    /// The tree.
    pub tree: Option<String>,
    /// The position it was minted at.
    pub at: u64,
    /// The link that designates it.
    pub designation: String,
    /// Its staging draft.
    pub draft: Draft,
    /// How many positions the list takes ahead of the record.
    pub ahead: u64,
    /// The record's statement, as it stands: the run goes by it, and writes no
    /// other.
    pub statement: String,
    /// The contents whose cells the record holds.
    pub placed: BTreeSet<Sent>,
}

/// What an earlier run left past the record's words, each by the place of its
/// entry in the plan.
#[derive(Debug, Default)]
pub(super) struct Found {
    /// The files' drafts that hold what they must.
    pub documents: Vec<Option<String>>,
    /// The drafts that hold nothing yet and are this import's, each with the
    /// position it was minted at.
    pub empty: BTreeMap<usize, (String, u64)>,
    /// The links that name the files.
    pub links: Links,
    /// The pieces, by what they name.
    pub pieces: BTreeMap<Vec<String>, String>,
}

impl Found {
    /// Returns what a new import finds: nothing, for `entries` entries.
    pub(super) fn nothing(entries: usize) -> Found {
        Found { documents: vec![None; entries], links: Links { path: vec![None; entries], executable: vec![None; entries] }, ..Found::default() }
    }
}

impl Run<'_> {
    /// Reads how far the stopped import of `tree` came, and holds `source` to
    /// what its first start took. `uploads` says whether the plan takes the
    /// files that go by one.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where the source is not as it was, with the giving up
    /// next; what fails of a read.
    pub(super) fn landed(&mut self, tree: &Listed, source: &Source, label: &[u8], uploads: bool) -> Result<Landed, Stop> {
        let address = tree.tree.address.clone();
        let no = |what: &str| Stop::before(format!("The import of {address} cannot be gone on with: {what}. Give it up, and import again."), Next::Abandon { tree: Some(address.clone()) });
        let record = tree.record.clone().ok_or_else(|| no("nothing leads to its record"))?;
        let designation = designated_by(&self.reader(), &address)?.ok_or_else(|| no("its designation is not there"))?;
        self.answer.tree = Some(address.clone());
        self.answer.record = Some(record.clone());
        (self.answer.designated, self.answer.titled) = (true, true);
        let opening = self.opening(&record)?;
        let statement = opening.statement.ok_or_else(|| no("its record does not begin with a statement"))?;
        let taken: Vec<&crate::tree::source::Entry> = source.entries.iter().filter(|entry| uploads || uploaded(entry).is_none()).collect();
        if let Some(before) = &opening.took {
            let apart = apart(before, &took(taken.iter().copied()));
            if !apart.is_empty() {
                self.answer.differing_files = apart.keys().cloned().collect();
                let named: Vec<String> = apart.iter().map(|(path, how)| format!("{} ({how})", shown_all(std::slice::from_ref(path)))).collect();
                return Err(Stop::Refused {
                    said: vec![format!(
                        "The folder is not as it was when the import of {address} was started: {}. That import cannot take them in. Put them back as they were to go on with it, or give it up and import the folder again.",
                        named.join(", ")
                    )],
                    next: Some(Next::Abandon { tree: None }),
                });
            }
        } else if matches!(source.origin, crate::tree::source::Origin::Folder(_)) {
            return Err(no("the list of what it took does not read"));
        }
        let draft = self.draft(&record)?;
        // Where each word stands turns on no more of the statement than that
        // it is one position.
        let entries: Vec<crate::tree::source::Entry> = taken.into_iter().cloned().collect();
        let words = Record { statement: 1, label, entries: &entries, published: &BTreeMap::new() }.words();
        let stands = draft.stands.saturating_sub(opening.ahead);
        let placed = entries.iter().zip(&words.entries).filter(|(_, words)| words.content.end <= stands).filter_map(|(entry, _)| uploaded(entry)).map(|cell| (cell.hash, cell.size)).collect();
        Ok(Landed { tree: Some(address.clone()), at: tree.started.map_or(0, |started| started.at), designation, draft, ahead: opening.ahead, statement, placed })
    }

    /// Reads which of the files' drafts, their names and the pieces stand
    /// already.
    pub(super) fn found(&mut self, tree: &str, since: u64, plan: &Plan, words: &Stood) -> Result<Found, Stop> {
        let entries = &plan.source.entries;
        let mut found = Found::nothing(entries.len());
        let reader = self.reader();
        let links = reader.every_in(&[tree.to_string()], &[T_PATH, T_EXECUTABLE, T_SYMLINK, T_PIECE])?;

        // A name's words stand once in the record, so where they stand tells
        // whose they are.
        let mut whose: BTreeMap<Vec<(String, u64, u64)>, usize> = BTreeMap::new();
        for k in 0..entries.len() {
            whose.insert(spelled(&path_words(plan, words, k)), k);
        }
        let mut executable = Vec::new();
        for (link, value) in &links {
            match Link::of(value) {
                Some(Link::Path { words, document }) => {
                    if let Some(k) = whose.get(&spelled(&words)).filter(|k| found.links.path[**k].is_none() && matches!(entries[**k].content, Content::File { .. })) {
                        found.links.path[*k] = Some(link.clone());
                        found.documents[*k] = Some(document);
                    }
                }
                Some(Link::Symlink { words: own, target }) => {
                    let of = |k: &&usize| {
                        let at = &plan.words.entries[**k].content;
                        found.links.path[**k].is_none() && matches!(entries[**k].content, Content::Symlink { .. }) && words.of(at.start, at.end - at.start) == target
                    };
                    if let Some(k) = whose.get(&spelled(&own)).filter(of) {
                        found.links.path[*k] = Some(link.clone());
                    }
                }
                Some(Link::Executable { document }) => executable.push((document, link.clone())),
                None if value.typed_exactly(T_PIECE) => {
                    let names: Vec<String> = value.to.iter().map(|span| span.start.clone()).collect();
                    found.pieces.entry(names).or_insert_with(|| link.clone());
                }
                None => {}
            }
        }
        for (document, link) in executable {
            if let Some(k) = found.documents.iter().position(|named| named.as_deref() == Some(&document)) {
                found.links.executable[k].get_or_insert(link);
            }
        }
        self.kept.names += found.links.path.iter().chain(&found.links.executable).flatten().count() as u64;
        self.unnamed(tree, since, plan, words, &mut found)?;
        self.kept.files += found.documents.iter().flatten().count() as u64;
        Ok(found)
    }

    /// Finds the drafts of this import that no name leads to yet, among those
    /// that the account has made since the tree.
    fn unnamed(&mut self, tree: &str, since: u64, plan: &Plan, words: &Stood, found: &mut Found) -> Result<(), Stop> {
        let entries = &plan.source.entries;
        let lacking = |found: &Found| (0..entries.len()).filter(|k| found.documents[*k].is_none() && matches!(entries[*k].content, Content::File { .. })).collect::<Vec<usize>>();
        if lacking(found).is_empty() {
            return Ok(());
        }
        let record = self.answer.record.clone().unwrap_or_default();
        // Every write of the account's since the tree was made, oldest first:
        // whether it made a document, and the document it was made in or made.
        // An account beneath it has its rows in the same answer.
        let mut rows: Vec<(bool, String)> = Vec::new();
        let query = ChangesQuery { since, under: Some(&self.account), limit: Some(4096), ..ChangesQuery::default() };
        let account = &self.account;
        let walked = self.reader().feed_after(&query, |row| {
            let own = |doc: &&str| account_of(doc).as_ref() == Some(account);
            if let Some(doc) = row["docs"].as_array().into_iter().flatten().filter_map(|doc| doc.as_str()).find(own) {
                rows.push((row["op"] == "create_new_document", doc.to_string()));
            }
        })?;
        if matches!(walked, Walked::Reclaimed { .. }) {
            let said = "The board no longer says what this account has written since the import began, so its files cannot be told apart. Give it up, and import again.";
            return Err(Stop::before(said, Next::Abandon { tree: None }));
        }

        let named: BTreeSet<&str> = found.documents.iter().flatten().map(String::as_str).chain([tree, &record]).collect();
        let made: Vec<&str> = rows.iter().filter(|(made, _)| *made).map(|(_, doc)| doc.as_str()).filter(|doc| !named.contains(doc)).collect();
        // The stretch that each file's draft is to window, by its addresses.
        let mut windowed: BTreeMap<Vec<(String, u64, u64)>, usize> = BTreeMap::new();
        for k in lacking(found) {
            let at = &plan.words.entries[k].content;
            if at.start < at.end {
                windowed.insert(spelled(&words.of(at.start, at.end - at.start)), k);
            }
        }
        let widths: BTreeSet<u64> = windowed.values().map(|k| plan.words.entries[*k].content.end - plan.words.entries[*k].content.start).collect();
        let mut holds: Vec<(String, usize)> = Vec::new();
        let mut bare: BTreeMap<&str, u64> = BTreeMap::new();
        for (document, described) in made.iter().zip(self.described(&made)?) {
            let Some(described) = described.filter(|described| !described.published) else { continue };
            match described.own_count {
                Some(0) => drop(bare.insert(document, described.arranged_at.position().or(described.at).unwrap_or_default())),
                Some(count) if widths.contains(&count) => {
                    if let Some(k) = windowed.get(&spelled(self.arranged(document, count)?.all())) {
                        holds.push(((*document).to_string(), *k));
                    }
                }
                _ => {}
            }
        }
        for (document, k) in holds {
            found.documents[k].get_or_insert(document);
        }

        // The drafts are made in the order of the files, after the last of the
        // words: which file one was made for is told by the write before it.
        let files: Vec<usize> = (0..entries.len()).filter(|k| matches!(entries[*k].content, Content::File { .. })).collect();
        let after = |k: Option<usize>| files.iter().copied().find(|file| k.is_none_or(|k| *file > k));
        let mut whose: BTreeMap<&str, usize> = BTreeMap::new();
        for (k, document) in found.documents.iter().enumerate() {
            if let Some((_, own)) = document.as_ref().and_then(|document| rows.iter().find(|(_, doc)| doc == document)) {
                whose.insert(own, k);
            }
        }
        let filled = rows.iter().rposition(|(_, doc)| *doc == record);
        for (row, (_, document)) in rows.iter().enumerate() {
            let Some(at) = bare.remove(document.as_str()) else { continue };
            let k = match row.checked_sub(1) {
                before if before.is_some() && before == filled => after(None),
                Some(before) => whose.get(rows[before].1.as_str()).and_then(|k| after(Some(*k))),
                None => None,
            };
            if let Some(k) = k.filter(|k| found.documents[*k].is_none() && !found.empty.contains_key(k)) {
                whose.insert(document, k);
                found.empty.insert(k, (document.clone(), at));
            }
        }
        Ok(())
    }
}

/// Returns spans as a value that two are compared by.
fn spelled(spans: &[StoredIspan]) -> Vec<(String, u64, u64)> {
    spans.iter().map(|span| (span.chain.clone(), span.first, span.width)).collect()
}

// ── the giving up ─────────────────────────────────────────────────────────

/// Gives up an import that stopped: its tree's designation is taken back, and
/// the tree is on no list from then on.
///
/// The tree is the one of a source, by what its record says it was made of;
/// or the one at an address, which serves a tree that stopped before its title
/// and so says nothing of a source. `seat` is told what stays before anything
/// is written.
///
/// A published tree is refused: its designation stands in a published
/// document, and to take one back there is signed.
pub fn abandon(board: &Board, which: &Stopped, seat: &mut dyn Seat) -> Answer {
    // The options play no part: a tree is given up whatever it was made under.
    let wanted = Wanted {
        source: match which {
            Stopped::Of(source) => source.clone(),
            Stopped::Tree(_) => SourceAt::Folder(std::path::PathBuf::new()),
        },
        published: false,
        rule: Rule::default(),
        name: None,
        act: Act::Continue,
    };
    let (_, session) = match open(board, seat) {
        Ok(opened) => opened,
        Err(none) => return ended(Answer::new(), wanted.act, none.stop),
    };
    // It brings nothing in, so nothing is compared with a secret.
    let mut run = Run::new(board, &session, &wanted, &NO_SECRETS, seat, &super::record::System);
    let given_up = run.given_up(which);
    let Run { answer, .. } = run;
    match given_up {
        Ok(()) => answer,
        Err(stop) => ended(answer, wanted.act, stop),
    }
}

impl Run<'_> {
    fn given_up(&mut self, which: &Stopped) -> Result<(), Stop> {
        let stated = self.trees()?;
        let tree = match which {
            Stopped::Tree(address) => {
                let listed = stated.into_iter().map(|(listed, _)| listed).find(|listed| listed.tree.address == *address);
                listed.ok_or_else(|| Stop::refused(format!("{address} is no tree of your account {}. `skep trees` lists them.", self.account)))?
            }
            Stopped::Of(source) => {
                let key = key_of_source(source)?;
                let of_it: Vec<(Listed, Statement)> = listed_with(&stated, &key).filter_map(|(listed, statement)| Some((listed.clone(), statement.clone()?))).collect();
                match self.latest_stopped(&of_it)? {
                    Some((listed, _)) => listed,
                    None => match of_it.into_iter().find(|(listed, _)| listed.came.snapshot().is_some()) {
                        Some((finished, _)) => finished,
                        None => return Err(Stop::refused("No import of this stopped, so there is none to give up. One that stopped before its tree was named after its source is given by its address, with `--tree`: `skep trees` lists it.")),
                    },
                }
            }
        };
        let address = tree.tree.address.clone();
        self.answer.tree = Some(address.clone());
        self.answer.record.clone_from(&tree.record);
        match &tree.came {
            Came::Finished { snapshot, .. } => {
                return Err(Stop::refused(format!("{address} is whole, with its state {snapshot}: only an import that stopped is given up.")));
            }
            Came::Short(reached) if !reached.is_stopped() => {
                return Err(Stop::refused(format!("The import of {address} did not stop: its state was taken back since, and there is nothing to give up.")));
            }
            Came::Short(_) if tree.tree.published => {
                return Err(Stop::refused(format!("{address} is a published tree, whose designation is taken back under a signature. This build gives up private ones alone.")));
            }
            Came::Short(_) => {}
        }
        let designation = designated_by(&self.reader(), &address)?.ok_or_else(|| Stop::Failed(format!("the designation of {address} is not there")))?;
        let holds = match &tree.record {
            Some(record) => self.reader().holding(record)?.len().saturating_sub(1),
            None => 0,
        };
        let stays = match (&tree.record, holds) {
            (None, _) => format!("the tree {address}, one empty private page"),
            (Some(record), 0) => format!("the tree {address} and the draft of its record {record}"),
            (Some(record), files) => format!("the tree {address}, the draft of its record {record}, and {files} {} of its files", if files == 1 { "draft" } else { "drafts" }),
        };
        self.seat.told(&format!("What landed of this import stays on this board for good, private, and counts against {}: {stays}. No link will lead to it.", self.account));

        let id = self.id();
        let home = home_of(&designation).unwrap_or(&address).to_string();
        self.write(&frames::nullify(&home, &designation, Some(&id)))?;
        self.answer.ending = Ending::Done;
        self.answer.trees = vec![tree];
        self.answer.said = vec![format!("The import is given up: the tree {address} is on no list any more. What stays on this board: {stays}.")];
        // What it sent is told by the board alone, and to miss it stops
        // nothing: the tree is given up.
        match crate::media::upload::deposits(self.board, Some(self.token)) {
            Ok(deposits) => {
                if deposits.pending > 0 {
                    let last = deposits.deposits.iter().map(|deposit| deposit.expires).max();
                    self.answer.said.push(format!(
                        "This account has {} of files on the board that nothing names, what this import sent among them. The board lets them go{}.",
                        bytes(deposits.pending),
                        last.map_or_else(String::new, |last| format!(" by {}", day(last)))
                    ));
                }
                self.answer.said.extend(deposits.uploads.iter().map(unfinished));
            }
            Err(fault) => self.answer.said.push(format!("What the account has sent and nothing names was not read: {}.", first_line(&fault))),
        }
        Ok(())
    }
}
