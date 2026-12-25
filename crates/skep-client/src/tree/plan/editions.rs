//! A record's words, in their order, and where they are cut into editions.
//!
//! **The order** (TREE-RECORD-1718, TREE-RECORD-1719). The statement is the
//! first position, one atom. After it, a byte a position, stand the texts that
//! links name: the source's label, each path, each symlink's target, every one
//! ended by a line break that no link names. Then every file's words in the
//! order of the paths, and in the place of a file that went by the upload its
//! cell, one position. A path that a record of the tree has published before is
//! not written again: the plan names the words that stand.
//!
//! **The cut** (TREE-RECORD-1745 to TREE-RECORD-1747). An edition ends at the
//! last file or line that fits, and is held to three bounds at once: the
//! positions and the units the board answers, and the bytes of a signed body,
//! five for a single-byte value and an atom's length and four. A unit is an
//! atom or a whole run of single bytes. A line that no edition could hold
//! begins one and is cut at the bound, the one cut inside a line there is. The
//! texts after the statement are cut as the words are (TREE-RECORD-1745).
//!
//! No bound of the board's stands here: with none in hand there is no telling
//! how many editions a record would take (TREE-RECORD-1746).

use std::collections::BTreeMap;
use std::ops::Range;

use crate::board::frames::{self, PriceFrame, PublishMembers};
use crate::board::{answers, off_the_wire, Board, LinkSpan, Rejection};
use crate::halt::Halt;
use crate::tree::source::{Content, Entry};

/// The bytes a signed body holds for each single-byte value.
const VALUE_BYTES: u64 = 5;

/// The bytes it holds for an atom beside the atom's own.
const ATOM_BYTES: u64 = 4;

/// The board's bound on one edition, as `publish_cost` answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditionBound {
    /// The most positions an edition may bring, `position_budget`.
    pub positions: u64,
    /// The most units it may be staged as, `unit_budget`.
    pub units: u64,
}

impl EditionBound {
    /// Reads the bound `board` holds an edition to.
    ///
    /// It is the price of a new document under `account` that holds nothing,
    /// a read that needs no session and writes nothing. Every account is held
    /// to the same bound, so any the board has serves.
    ///
    /// # Errors
    ///
    /// Those of [`Board::guest`]; the board's refusal; and an answer that is
    /// no price.
    pub fn read(board: &Board, account: &str) -> Result<EditionBound, Halt> {
        let mint = PublishMembers { account: Some(account), mint: true, ..PublishMembers::default() };
        let answer = board.guest(&frames::price(&PriceFrame { ispans: &[], members: mint }))?;
        if let Some(refused) = Rejection::of(&answer) {
            return Err(refused.refused(&answer));
        }
        let cost = answers::publish_cost(&answer).ok_or_else(|| off_the_wire("`publish_cost`", "it is no price"))?;
        Ok(EditionBound { positions: cost.position_budget, units: cost.unit_budget })
    }
}

/// One edition of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edition {
    /// The record's positions it brings, counted from 0 at the statement.
    pub positions: Range<u64>,
    /// The units they are staged as.
    pub units: u64,
    /// The bytes they take in the signed body.
    pub body: u64,
}

/// Where a record's words stand, each stretch counted from 0 at the statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    /// The label's.
    pub label: Range<u64>,
    /// Each entry's, in the order of the entries.
    pub entries: Vec<EntryWords>,
    /// How many positions the record has.
    pub positions: u64,
}

/// Where the words of one entry stand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryWords {
    /// Its path's.
    pub path: PathWords,
    /// Its target's, where it is a symlink; else its file's own words, or the
    /// one position of its cell.
    pub content: Range<u64>,
}

/// Where the words of a path stand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathWords {
    /// In this record.
    Here(Range<u64>),
    /// In a record that published it before.
    Published(LinkSpan),
}

/// One stretch of a record that no cut falls in, but one longer than an
/// edition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stretch {
    /// An atom of so many bytes, at one position.
    Atom(u64),
    /// A line of so many bytes, its break among them, each at a position.
    Line(u64),
}

/// A record's words, to be laid out and cut.
#[derive(Debug, Clone, Copy)]
pub struct Record<'r> {
    /// How many bytes its statement has.
    pub statement: u64,
    /// The source's label.
    pub label: &'r [u8],
    /// What comes in, in the order of the paths.
    pub entries: &'r [Entry],
    /// The paths the tree's records have published before, each with its
    /// words' own span.
    pub published: &'r BTreeMap<String, LinkSpan>,
}

impl<'r> Record<'r> {
    /// Returns where every word of the record stands.
    pub fn words(&self) -> Words {
        let mut at = 1;
        let mut stand = |length: u64, broken: bool| {
            let from = at;
            at += length + u64::from(broken);
            from..from + length
        };
        let label = stand(self.label.len() as u64, true);
        let paths: Vec<PathWords> = self.entries.iter().map(|entry| self.published.get(&entry.path).cloned().map_or_else(|| PathWords::Here(stand(entry.path.len() as u64, true)), PathWords::Published)).collect();
        let targets: Vec<Option<Range<u64>>> = self.entries.iter().map(|entry| target(entry).map(|target| stand(target.len() as u64, true))).collect();
        let entries = self.entries.iter().zip(paths).zip(targets).map(|((entry, path), target)| {
            let content = target.unwrap_or_else(|| match &entry.content {
                Content::File { upload: true, .. } => stand(1, false),
                _ => stand(entry.size(), false),
            });
            EntryWords { path, content }
        });
        let entries = entries.collect();
        Words { label, entries, positions: at }
    }

    /// Returns the record's stretches, in order.
    fn stretches(&self) -> impl Iterator<Item = Stretch> + 'r {
        let Record { statement, label, entries, published } = *self;
        let line = |text: &[u8]| Stretch::Line(text.len() as u64 + 1);
        let paths = entries.iter().filter(|entry| !published.contains_key(&entry.path)).map(move |entry| line(entry.path.as_bytes()));
        let targets = entries.iter().filter_map(target).map(line);
        let files = entries.iter().flat_map(|entry| -> Box<dyn Iterator<Item = Stretch> + 'r> {
            match &entry.content {
                Content::Symlink { .. } => Box::new(std::iter::empty()),
                Content::File { upload: true, reading, .. } => Box::new(std::iter::once(Stretch::Atom(skep_cell::encode(&reading.cell).len() as u64))),
                Content::File { reading, .. } => Box::new(reading.lines.iter().map(Stretch::Line)),
            }
        });
        [Stretch::Atom(statement), line(label)].into_iter().chain(paths).chain(targets).chain(files)
    }

    /// Cuts the record into editions, each within `bound` and with at most
    /// `body` bytes of values.
    pub fn editions(&self, bound: EditionBound, body: u64) -> Vec<Edition> {
        let mut cut = Cut { bound, body, done: Vec::new(), open: Edition { positions: 0..0, units: 0, body: 0 }, in_run: false };
        for stretch in self.stretches() {
            match stretch {
                Stretch::Atom(length) => cut.atom(length),
                Stretch::Line(length) => cut.line(length),
            }
        }
        cut.close();
        cut.done
    }
}

/// Returns the target of a symlink.
fn target(entry: &Entry) -> Option<&[u8]> {
    match &entry.content {
        Content::Symlink { target } => Some(target),
        Content::File { .. } => None,
    }
}

/// A cut under way.
struct Cut {
    bound: EditionBound,
    body: u64,
    done: Vec<Edition>,
    /// The edition being filled.
    open: Edition,
    /// Whether its last position is a single byte, which the next one joins.
    in_run: bool,
}

impl Cut {
    /// Ends the open edition where it holds anything.
    fn close(&mut self) {
        let from = self.open.positions.end;
        if self.open.positions.is_empty() {
            return;
        }
        self.done.push(std::mem::replace(&mut self.open, Edition { positions: from..from, units: 0, body: 0 }));
        self.in_run = false;
    }

    /// Returns whether so much more fits the open edition.
    fn fits(&self, positions: u64, units: u64, body: u64) -> bool {
        let Edition { positions: held, units: staged, body: weight } = &self.open;
        held.end - held.start + positions <= self.bound.positions && staged + units <= self.bound.units && weight.saturating_add(body) <= self.body
    }

    fn take(&mut self, positions: u64, units: u64, body: u64) {
        self.open.positions.end += positions;
        self.open.units += units;
        self.open.body += body;
    }

    fn atom(&mut self, length: u64) {
        let body = length + ATOM_BYTES;
        if !self.fits(1, 1, body) {
            self.close();
        }
        self.take(1, 1, body);
        self.in_run = false;
    }

    fn line(&mut self, mut length: u64) {
        let unit = u64::from(!self.in_run);
        if !self.fits(length, unit, length.saturating_mul(VALUE_BYTES)) {
            self.close();
        }
        // The most that one edition could hold of single bytes alone; one at
        // least, so that a board which allows none still ends the cut.
        let most = self.bound.positions.min(self.body / VALUE_BYTES).max(1);
        while length > most {
            self.take(most, 1, most * VALUE_BYTES);
            self.close();
            length -= most;
        }
        self.take(length, u64::from(!self.in_run), length * VALUE_BYTES);
        self.in_run = length > 0 || self.in_run;
    }
}

/// Returns how many of `editions` each of `stretches` stands in, both in
/// order: a version that windows the stretch names a run in each.
pub fn runs_in<'s>(editions: &'s [Edition], stretches: impl Iterator<Item = &'s Range<u64>> + 's) -> impl Iterator<Item = u64> + 's {
    let mut first = 0;
    stretches.map(move |stretch| {
        while editions.get(first).is_some_and(|edition| edition.positions.end <= stretch.start) {
            first += 1;
        }
        editions[first.min(editions.len())..].iter().take_while(|edition| edition.positions.start < stretch.end).count() as u64
    })
}
