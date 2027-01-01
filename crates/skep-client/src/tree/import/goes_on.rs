//! What an import that stopped left on the board, read from the board alone;
//! and what its source is beside it by now.
//!
//! **A run that goes on is told nothing** but the source (TREE-RECORD-1380).
//! The tree is found by what its record says it was made of, the options by
//! what the record states (TREE-RECORD-1426), the staging draft by the words
//! the tree's title leads from, and the rest by what the run would write next:
//! each kind by the read that shows it (TREE-RECORD-1392).
//!
//! - *The words*: the draft goes on where it ends. What came in is not sent
//!   again, and not read again either until all of it is, before the snapshot.
//! - *The names and the pieces*: by the tree's own links.
//! - *A file's draft*: by the name link that leads to it. A name goes out right
//!   behind its file, so that one draft at the most stands without one, and it
//!   is looked for from the newest name on, and no further back: by the stretch
//!   of the record it windows (TREE-RECORD-1394).
//! - *A draft that holds nothing* is adopted by nobody, whoever made it:
//!   nothing in it says whose it is, and it may be a page that somebody has
//!   just made. One that the stop may have left is told as that, and stays as
//!   it is; one that a link leads to is somebody's, and is not told.
//! - *A published file's page* always has its name, which is a part of the write
//!   that makes it: so none is looked for.
//!
//! **What a folder is by now is held to what the first start took**
//! (TREE-RECORD-1420, TREE-RECORD-1421, TREE-RECORD-1855), before anything is
//! sent ([`Since`]). A file whose words are still to come in and that is
//! another or gone stops the run, and so does any file of the list that is
//! there and that a line, or git, by now leaves out: what is to stay out wins.
//! A file whose words are in stops nothing, whatever became of it since, and
//! neither does a new one. What a continue says of the look is said of what the
//! look holds: a text that changed since is read back from the draft and looked
//! through as it came in, and of a stored file it is said that it was not.

use std::collections::{BTreeMap, BTreeSet};

use super::ended::Then;
use super::look::{path_words, Links};
use super::staging::{Draft, Opening, Row, Stood, Took};
use super::uploads::uploaded;
use super::publish::Resumes;
use super::{Next, Run, Stop};
use crate::address::account_of;
use crate::board::frames::{T_EXECUTABLE, T_PATH, T_PIECE, T_SYMLINK, T_TITLE};
use crate::board::{ChangesQuery, Walked};
use crate::leak_gate::kinds::holds_keys_by_name;
use crate::leak_gate::Own;
use crate::meta::Link;
use crate::publication::StoredIspan;
use crate::tree::home::{designated_by, Listed};
use crate::tree::plan::afterwards::LANDS;
use crate::tree::plan::editions::{Record, Words};
use crate::tree::plan::since::{How, Since};
use crate::tree::plan::uploads::Stored;
use crate::tree::plan::Plan;
use crate::tree::read::Statement;
use crate::tree::source::class::{Reading, Rule, Why};
use crate::tree::source::{Content, Entry, Idle, Source};

/// What an earlier run left, as far as the words: all that a run needs to go
/// on.
#[derive(Debug, Clone)]
pub(super) struct Landed {
    /// The tree.
    pub tree: String,
    /// The position of its newest link that names a file, or of its title.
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
    /// How many positions of the record stand.
    pub stands: u64,
}

/// What an earlier run left past the record's words, each by the place of its
/// entry in the plan.
#[derive(Debug, Default)]
pub(super) struct Found {
    /// The files' drafts that hold what they must.
    pub documents: Vec<Option<String>>,
    /// The links that name the files.
    pub links: Links,
    /// The pieces, by what they name.
    pub pieces: BTreeMap<Vec<String>, String>,
    /// How many documents the tree names as files, those that name one twice among
    /// them.
    pub named: u64,
}

impl Found {
    /// Returns what a new import finds: nothing, for `entries` entries.
    pub(super) fn nothing(entries: usize) -> Found {
        Found { documents: vec![None; entries], links: Links { path: vec![None; entries], executable: vec![None; entries] }, ..Found::default() }
    }
}

// ── the source beside it ──────────────────────────────────────────────────

/// A look's source as it came in: what its list gives, with what the folder
/// says of each file that is as it was.
pub(super) struct Held {
    entries: Vec<Entry>,
    /// The places of the entries that only the draft holds by now.
    only_there: Vec<usize>,
}

/// Returns the entry of a list's row, with nothing of the file but its figures.
fn stub(path: &str, row: &Row) -> Entry {
    let content = match row.mode {
        // Its target is read off the draft; till then its length tells where
        // the words behind it stand.
        0o120_000 => Content::Symlink { target: vec![0; usize::try_from(row.cell.size).unwrap_or_default()] },
        mode => Content::File { executable: mode == 0o100_755, upload: row.upload, reading: Reading::known(row.cell.clone()) },
    };
    Entry { path: path.to_string(), id: None, content, seen: None }
}

/// Returns where the words of `entries` stand in their record. The statement is
/// one position, whatever its length.
pub(super) fn laid_out(label: &[u8], entries: &[Entry]) -> Words {
    Record { statement: 1, label, entries, published: &BTreeMap::new() }.words()
}

/// Returns the entries of a list, with nothing of the files but their figures.
fn entries_of(took: &Took) -> Vec<Entry> {
    took.iter().map(|(path, row)| stub(path, row)).collect()
}

/// Returns where the content of each row of a list ends in its record.
pub(super) fn ends_of_the_words(label: &[u8], took: &Took) -> Vec<u64> {
    let entries = entries_of(took);
    laid_out(label, &entries).entries.into_iter().map(|words| words.content.end).collect()
}

/// Returns what leaves `path` out of `source`, which was read from the folder at `at`, where
/// something stands there all the same. One that is another kind of thing by now, or past
/// the cap, is left out by no rule: it changed.
pub(super) fn left_out_there(source: &Source, at: &std::path::Path, path: &str) -> Option<String> {
    std::fs::symlink_metadata(at.join(path)).ok()?;
    let left = source.left_out_at(path.as_bytes())?;
    matches!(left.why, Why::Ignored(_) | Why::Excluded { .. } | Why::Git | Why::Exported | Why::RecordUnread | Why::Nested | Why::GitDirectory | Why::Skeps | Why::KeyStore | Why::Finders).then(|| left.why.to_string())
}

/// Holds the folder that `source` was read from to `took`, of which `stands`
/// positions of the record are in.
pub(super) fn held_to(took: &Took, source: &Source, label: &[u8], stands: u64, at: &std::path::Path) -> (Since, Held) {
    let mut entries = entries_of(took);
    let words = laid_out(label, &entries);
    let now: BTreeMap<&str, &Entry> = source.entries.iter().map(|entry| (entry.path.as_str(), entry)).collect();
    let mut since = Since { new: now.keys().filter(|path| !took.contains_key(**path)).map(ToString::to_string).collect(), ..Since::default() };
    let mut only_there = Vec::new();
    for (k, (path, row)) in took.iter().enumerate() {
        match now.get(path.as_str()) {
            Some(entry) if Row::of(entry).same(row) => {
                entries[k] = (*entry).clone();
                continue;
            }
            Some(_) => {}
            None => {
                // One that stands there and that a rule takes is no gone file.
                if let Some(why) = left_out_there(source, at, path) {
                    since.left_out.push((path.clone(), why));
                    only_there.push(k);
                    continue;
                }
            }
        }
        let how = if now.contains_key(path.as_str()) || std::fs::symlink_metadata(at.join(path)).is_ok() { How::Changed } else { How::Gone };
        if words.entries[k].content.end <= stands {
            since.changed.push((path.clone(), how));
            only_there.push(k);
        } else {
            since.needed.push((path.clone(), how));
        }
    }
    (since, Held { entries, only_there })
}

/// What a stopped import and its source come to.
pub(super) struct GoesOn {
    pub landed: Landed,
    /// What the look holds and will: the source to plan by.
    pub source: Source,
    /// The stored files that its record names already.
    pub stored: BTreeSet<Stored>,
}

impl Run<'_> {
    /// Reads what stands of the stopped import `tree`, as far as its words.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where nothing can go on with it, the giving up then next,
    /// since no other way is left; what fails of a read.
    pub(super) fn landed(&mut self, tree: &Listed, statement: &Statement) -> Result<(Landed, Opening), Stop> {
        let address = tree.tree.address.clone();
        let no = |what: &str| Stop::before(format!("The import of {address} cannot be gone on with: {what}. Give it up, and import again."), Next::Abandon { tree: address.clone() });
        let record = tree.record.clone().ok_or_else(|| no("nothing leads to its record"))?;
        let designation = designated_by(&self.reader(), &tree.tree)?.into_iter().next().ok_or_else(|| no("its designation is not there"))?;
        let opening = self.opening(&record)?;
        let text = opening.statement.clone().ok_or_else(|| no("its record does not begin with a statement"))?;
        if self.answer.of_a_folder && opening.took.is_none() {
            return Err(no("the list of what it took does not read"));
        }
        self.answer.commit.clone_from(&statement.commit);
        let draft = self.draft(&record)?;
        let links = self.reader().every_in(std::slice::from_ref(&address), &[T_TITLE, T_PATH, T_EXECUTABLE, T_SYMLINK])?;
        let at = links.iter().filter_map(|(_, value)| value.at).max().or(tree.started.map(|started| started.at)).unwrap_or_default();
        let stands = draft.stands.saturating_sub(opening.ahead);
        Ok((Landed { tree: address, at, designation, draft, ahead: opening.ahead, statement: text, stands }, opening))
    }

    /// Reads which files an import took of a folder, off the list in its private draft
    /// `draft`, and notes that it stands there; `None` where that has none, as a commit's.
    ///
    /// # Errors
    ///
    /// What fails of a read.
    pub(super) fn entries_taken(&mut self, draft: Option<&str>) -> Result<Option<Vec<Entry>>, Stop> {
        let Some(draft) = draft else { return Ok(None) };
        let opening = self.begun_with(draft)?;
        self.answer.public.lists = opening.took.as_ref().map_or(0, |_| opening.ahead);
        Ok(opening.took.map(|took| entries_of(&took)))
    }

    /// Reads the same of a published import, of which `resumes` stands: its list stands in
    /// its private draft, ahead of the words that went out, and what of the record is
    /// public is in.
    pub(super) fn landed_in_public(&mut self, resumes: &Resumes, statement: &Statement) -> Result<(Landed, Opening), Stop> {
        let address = resumes.tree.address.clone();
        let no = |what: &str| Stop::before(format!("The import of {address} cannot be gone on with: {what}. The way that is left is to give it up."), Next::Abandon { tree: address.clone() });
        let draft = resumes.draft.as_ref().ok_or_else(|| no("its private draft is not found"))?;
        let opening = self.begun_with(draft)?;
        if opening.took.is_none() {
            return Err(no("the list of what it took of the folder does not read"));
        }
        self.answer.public.lists = opening.ahead;
        self.answer.commit.clone_from(&statement.commit);
        let landed = Landed {
            tree: address.clone(),
            at: 0,
            designation: resumes.designation.clone(),
            draft: self.draft(draft)?,
            ahead: 0,
            statement: resumes.statement.clone(),
            stands: resumes.head.extent,
        };
        Ok((landed, opening))
    }

    /// Returns the source that a continue of a published folder is planned by: what the
    /// first start took, each file as it was then; and the bytes of each whose words are
    /// public and that the folder does not hold any more, as the record has them.
    ///
    /// # Errors
    ///
    /// As [`Run::to_go_on`]'s.
    pub(super) fn as_it_was_taken(&mut self, (landed, opening): (Landed, Opening), source: Source, label: &[u8], rule: &Rule, own: Own<'_>, at: &std::path::Path) -> Result<(Source, BTreeMap<usize, Vec<u8>>), Stop> {
        let record = self.answer.record.clone().unwrap_or_default();
        // The record's own positions, which its newest version arranges.
        let landed = Landed { draft: Draft { address: self.head_of(&record)?.member, ..landed.draft }, ..landed };
        self.held_there.clear();
        let GoesOn { source, .. } = self.to_go_on(landed, opening, source, label, rule, own, at)?;
        Ok((source, std::mem::take(&mut self.held_there)))
    }

    /// Holds `source`, a folder as it is now, to what the stopped import took.
    pub(super) fn since(&self, landed: &Landed, took: &Took, source: &Source, label: &[u8], at: &std::path::Path) -> Since {
        held_to(took, source, label, landed.stands, at).0
    }

    /// Returns what a continue is to be planned by: of a commit its files, and
    /// of a folder those that the first start took, each as it was then.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where a file that is still needed is not as it was, or
    /// one of them is left out by now, with nothing next: the import goes on
    /// once they are as they were, which no command brings about.
    pub(super) fn to_go_on(&mut self, landed: Landed, opening: Opening, source: Source, label: &[u8], rule: &Rule, own: Own<'_>, at: &std::path::Path) -> Result<GoesOn, Stop> {
        let source = match opening.took {
            None => source,
            Some(took) => {
                let (mut since, held) = held_to(&took, &source, label, landed.stands, at);
                let mut source = Source { entries: held.entries, left_out: Vec::new(), capped: Vec::new(), idle: Idle::default(), ..source };
                if since.goes_on() {
                    self.as_it_came_in(&landed, &mut source, &held.only_there, label, rule, own, &mut since)?;
                }
                let stops = !since.goes_on();
                self.answer.differing_files = since.needed.iter().map(|(path, _)| path).chain(since.left_out.iter().map(|(path, _)| path)).cloned().collect();
                self.answer.since = Some(since);
                if stops {
                    return Err(self.not_as_it_was(&landed.tree));
                }
                source
            }
        };
        let words = laid_out(label, &source.entries);
        let stored = source.entries.iter().zip(&words.entries).filter(|(_, words)| words.content.end <= landed.stands).filter_map(|(entry, _)| uploaded(entry)).map(|cell| (cell.hash, cell.size)).collect();
        Ok(GoesOn { landed, source, stored })
    }

    /// Returns the refusal of a continue whose folder is not as it needs it.
    fn not_as_it_was(&self, tree: &str) -> Stop {
        if self.answer.public.publishes() {
            return self.a_project_not_as_it_was(tree);
        }
        let mut said = vec![format!("The import of {tree} cannot go on with this folder as it is.")];
        if let Some(since) = &self.answer.since {
            said.extend(since.in_the_way());
            said.extend(since.beside_it());
        }
        said.push(format!(
            "It goes on once those files are as they were when it began and nothing leaves one out: `{}`. The other way is to give it up, `{}`, and then to import the folder again, `{}`.",
            self.answer.typed.goes_on(),
            self.answer.typed.gives_up_tree(tree),
            self.answer.line_of(&Next::Begin).unwrap_or_default()
        ));
        Stop::Refused { said, then: Then::Nothing }
    }

    /// Returns the same refusal of a published import: what is to be put back first, then
    /// what stops nothing, and what brings each change in afterwards (TREE-RECORD-1421).
    fn a_project_not_as_it_was(&self, tree: &str) -> Stop {
        let follows = self.answer.begun.as_ref().is_some_and(|begun| begun.reference.is_some());
        let mut said = vec![format!("The import of {tree} goes on once each file named here is put back as it was when it began, and nothing leaves one out. Until then it does not, and this run sent and wrote nothing.")];
        if let Some(since) = &self.answer.since {
            said.extend(since.in_the_way());
            said.push(if follows {
                "What brings a change of theirs in, once the import has finished, is a commit on the branch, and then `skep sync`, which this build does not have yet. Until it does, such a change goes out as another project alone.".to_string()
            } else {
                format!("What brings a change of theirs in, once the import has finished, is a change in skep that lands. {LANDS} Any other goes out as another project alone.")
            });
            said.extend(since.beside_a_project(follows));
        }
        said.push(format!(
            "Once they are as they were: `{}`. The other way is to give the import up, `{}`: what is public of it stays public, and `{}` then begins anew, and publishes every word again.",
            self.answer.typed.goes_on(),
            self.answer.typed.gives_up_tree(tree),
            self.answer.line_of(&Next::Begin).unwrap_or_default()
        ));
        Stop::Refused { said, then: Then::Nothing }
    }

    /// Fills in, for the entries at `which`, what the folder does not hold any
    /// more: a text and a symlink's target as the draft has them, the text
    /// looked through for secrets; a stored file stays as its figures say, and
    /// is named as not looked through.
    #[allow(clippy::too_many_arguments)]
    fn as_it_came_in(&mut self, landed: &Landed, source: &mut Source, which: &[usize], label: &[u8], rule: &Rule, own: Own<'_>, since: &mut Since) -> Result<(), Stop> {
        let words = laid_out(label, &source.entries);
        let texts: Vec<usize> = which.iter().copied().filter(|k| uploaded(&source.entries[*k]).is_none()).collect();
        since.unseen = which.iter().filter(|k| uploaded(&source.entries[**k]).is_some()).map(|k| source.entries[*k].path.clone()).collect();
        let stretches: Vec<(&str, u64, u64)> = texts.iter().map(|k| (landed.draft.address.as_str(), landed.ahead + words.entries[*k].content.start, words.entries[*k].content.end - words.entries[*k].content.start)).collect();
        let mut held: Vec<Vec<u8>> = vec![Vec::new(); texts.len()];
        self.each_value(&stretches, |n, value| held[n].extend(value))?;
        for ((k, bytes), stretch) in texts.into_iter().zip(held).zip(stretches) {
            if self.answer.public.publishes() {
                self.held_there.insert(k, bytes.clone());
            }
            let entry = &mut source.entries[k];
            let by_byte = rule.per_byte().contains(entry.path.as_bytes());
            match &mut entry.content {
                Content::Symlink { target } => *target = bytes,
                Content::File { reading, .. } => {
                    let read = Reading::of(&bytes[..], bytes.len() as u64, None, by_byte, own, holds_keys_by_name(entry.path.as_bytes(), true)).ok().flatten();
                    match read.filter(|read| read.cell == reading.cell) {
                        Some(read) => *reading = read,
                        None => {
                            // Once more, to tell what stands from what came.
                            let mut again = Vec::new();
                            self.each_value(&[stretch], |_, value| again.extend(value))?;
                            let stands = *blake3::hash(&again).as_bytes() != reading.cell.hash;
                            return Err(Stop::Mismatched { files: vec![entry.path.clone()], stands });
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Reads which of the files' drafts, their names and the pieces stand
    /// already; `newest` is the position of the newest name.
    pub(super) fn found(&mut self, tree: &str, newest: u64, plan: &Plan, words: &Stood) -> Result<Found, Stop> {
        let entries = &plan.source.entries;
        let mut found = Found::nothing(entries.len());
        let links = self.reader().every_in(&[tree.to_string()], &[T_PATH, T_EXECUTABLE, T_SYMLINK, T_PIECE])?;

        // A name's words stand once in the record, so where they stand tells
        // whose they are.
        let whose: BTreeMap<Vec<(String, u64, u64)>, usize> = (0..entries.len()).map(|k| (spelled(&path_words(plan, words, k)), k)).collect();
        let mut executable: BTreeMap<String, String> = BTreeMap::new();
        for (link, value) in &links {
            match Link::of(value) {
                Some(Link::Path { words, document }) => {
                    found.named += 1;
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
                // Of two equal ones the first is taken, and the other left
                // (TREE-RECORD-1416).
                Some(Link::Executable { document }) => drop(executable.entry(document).or_insert_with(|| link.clone())),
                None if value.typed_exactly(T_PIECE) => {
                    let names: Vec<String> = value.to.iter().map(|span| span.start.clone()).collect();
                    found.pieces.entry(names).or_insert_with(|| link.clone());
                }
                None => {}
            }
        }
        for (k, document) in found.documents.iter().enumerate() {
            found.links.executable[k] = document.as_ref().and_then(|document| executable.get(document).cloned());
        }
        self.kept.names += found.links.path.iter().chain(&found.links.executable).flatten().count() as u64;
        if !self.answer.public.publishes() {
            self.unnamed(newest, plan, words, &mut found)?;
        }
        self.kept.files += found.documents.iter().flatten().count() as u64;
        Ok(found)
    }

    /// Finds the draft of this import that the stop left without its name,
    /// among those that the account has made since the newest name.
    ///
    /// It is one that windows a file's stretch of the record: no other document
    /// does. What holds nothing is left as it is.
    fn unnamed(&mut self, newest: u64, plan: &Plan, words: &Stood, found: &mut Found) -> Result<(), Stop> {
        let entries = &plan.source.entries;
        let lacking: Vec<usize> = (0..entries.len()).filter(|k| found.documents[*k].is_none() && matches!(entries[*k].content, Content::File { .. })).collect();
        if lacking.is_empty() {
            return Ok(());
        }
        let mut made: Vec<String> = Vec::new();
        let query = ChangesQuery { since: newest, under: Some(&self.account), limit: Some(4096), ..ChangesQuery::default() };
        let account = &self.account;
        let walked = self.reader().feed_after(&query, |row| {
            // An account beneath it has its rows in the same answer.
            let own = |doc: &&str| account_of(doc).as_ref() == Some(account);
            if row["op"] == "create_new_document" {
                made.extend(row["docs"].as_array().into_iter().flatten().filter_map(|doc| doc.as_str()).filter(own).map(str::to_string));
            }
        })?;
        if matches!(walked, Walked::Reclaimed { .. }) {
            // What was left half-done stays: its file gets a draft of its own.
            self.tell("The board no longer says what this account has written since the stop, so a page that it left without a name is not looked for, and may stay.");
            return Ok(());
        }
        let named: BTreeSet<&str> = found.documents.iter().flatten().map(String::as_str).chain(self.answer.tree.as_deref()).chain(self.answer.record.as_deref()).collect();
        let made: Vec<&str> = made.iter().map(String::as_str).filter(|doc| !named.contains(doc)).collect();
        // The stretch that each file's draft is to window, by its addresses.
        let stretch = |k: &usize| (&plan.words.entries[*k].content.start, &plan.words.entries[*k].content.end);
        let windowed: BTreeMap<Vec<(String, u64, u64)>, usize> = lacking.iter().filter(|k| stretch(k).0 < stretch(k).1).map(|k| (spelled(&words.of(*stretch(k).0, stretch(k).1 - stretch(k).0)), *k)).collect();
        let widths: BTreeSet<u64> = windowed.values().map(|k| stretch(k).1 - stretch(k).0).collect();
        let mut empty: Vec<String> = Vec::new();
        let mut holds: Vec<(usize, String)> = Vec::new();
        for (document, described) in made.iter().zip(self.described(&made)?) {
            let Some(described) = described.filter(|described| !described.published) else { continue };
            match described.own_count {
                Some(0) => empty.push((*document).to_string()),
                Some(count) if widths.contains(&count) => {
                    if let Some(k) = windowed.get(&spelled(self.arranged(document, count)?.all())) {
                        holds.push((*k, (*document).to_string()));
                    }
                }
                _ => {}
            }
        }
        for (k, document) in holds {
            found.documents[k].get_or_insert(document);
        }
        // One that a link leads to is some act's: another look's tree, say, or
        // a file of one that holds nothing.
        let linked = if empty.is_empty() { BTreeSet::new() } else { self.reader().linked_to(&empty)? };
        empty.retain(|document| !linked.contains(document));
        if !empty.is_empty() {
            let one = empty.len() == 1;
            self.answer.left_over = Some(format!(
                "Made since that stop's newest name, holding nothing and named by nothing: {}. {} be left over from the stop. {} stays as it is.",
                empty.join(", "),
                if one { "It may" } else { "One of them may" },
                if one { "It" } else { "Each" }
            ));
        }
        Ok(())
    }
}

/// Returns spans as a value that two are compared by.
fn spelled(spans: &[StoredIspan]) -> Vec<(String, u64, u64)> {
    spans.iter().map(|span| (span.chain.clone(), span.first, span.width)).collect()
}
