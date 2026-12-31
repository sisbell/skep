//! What stands in a thing the owner points to, for them to pick from.
//!
//! `skep allow` and its `--undo` name a draft, a file, or a folder or a commit,
//! and never a value (PUB-2847). Each is looked through whole, old words and new
//! (PUB-2999), by the very search that would stop an act over it, so that a value
//! picked here is the one that the check meets there. What is found is brought
//! together: one exact value is told once, with every place it stands at.
//!
//! **Two that look alike are told apart by where they stand** ([`Spot`]). A place
//! names a line and no more, so where several of one kind stand on one line each
//! says which of them it is, from the left. They are counted as they stand in the
//! text, line by line, whatever was let pass already and whichever lines or values
//! are listed: a number that stood for another one would have its owner let the
//! wrong secret out for good.
//!
//! And its owner is shown the words around each place ([`Spot::words`]), with every
//! value left out of them, since a place alone does not say whose key it is. They are
//! for the owner's own terminal and go into no document, no log and no answer.
//!
//! What was left out, and so not looked through, is named too ([`Values::left_out`]).
//!
//! A value whose end was not seen has none to make a line over. It is told with
//! the rest, and that no line can let it pass ([`Value::can_pass`]).

use std::collections::HashMap;
use std::fmt;

use skep_address::Address;
use skep_registry::Day;

use super::Lines;
use crate::address::{document_of, parse_address};
use crate::board::{Board, Token};
use crate::halt::Halt;
use crate::leak_gate::kinds::Secret;
use crate::leak_gate::near::{Near, Stretch};
use crate::leak_gate::{values_in, InThing, Kind, LinesRead, Matter, OwnSecrets, Passage, Place, Unjudged, Unlooked, WordsAround};
use crate::publication::{Door, Fault, Ispan};

/// One place that a value stands at, and which one it is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spot {
    /// The place.
    pub place: Place,
    /// Which of those of its kind at that very place it is, from the left, and how
    /// many they are; nothing where it is the only one.
    pub nth: Option<(usize, usize)>,
    /// The words around it, with every value left out, for its owner's own terminal
    /// alone (PUB-3009); nothing where it stands in a name, or where what holds it
    /// could not be read again as it was.
    pub words: Option<WordsAround>,
    /// How far into the text it stands.
    at: u64,
}

/// The place, and which one it is there.
impl fmt::Display for Spot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.place)?;
        self.nth.map_or(Ok(()), |(n, of)| write!(f, " (number {n} of {of} there, from the left)"))
    }
}

/// One value that was found, wherever it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// Its kinds: more than one where two kinds know the same bytes, and nothing
    /// at a text that the check fails on, which a line lets pass as it stands
    /// (PUB-2837).
    pub kinds: Vec<Kind>,
    /// Every place it stands at, in order.
    pub places: Vec<Spot>,
    /// The line that lets it pass, where one does.
    pub by: Option<Address>,
    /// Since when its owner says that it is dead, where that line does.
    pub dead_since: Option<Day>,
    secret: Option<Secret>,
}

impl Value {
    /// Returns what it is, in plain words.
    pub fn told(&self) -> String {
        if self.kinds.is_empty() {
            return "a text that the check for secrets fails on".to_string();
        }
        self.kinds.iter().map(|kind| kind.told()).collect::<Vec<_>>().join(" and ")
    }

    /// Returns whether a line can let it pass: where its end was not seen, or it is
    /// longer than is kept of one, there is no whole value to make one over.
    pub fn can_pass(&self) -> bool {
        self.secret.is_some()
    }

    /// Returns the bytes a line is made over.
    pub(crate) fn whole(&self) -> Option<&[u8]> {
        self.secret.as_ref().map(Secret::bytes)
    }

    /// Returns whether something makes it useless, so that it can be said to be
    /// dead: nothing does so to the key of the owner's lines, nor to a text that
    /// was not judged.
    pub fn can_be_dead(&self) -> bool {
        !self.kinds.is_empty() && !self.kinds.contains(&Kind::LinesKey)
    }

    /// Returns the line numbers it starts on.
    fn starts_on(&self) -> impl Iterator<Item = u64> + '_ {
        self.places.iter().filter_map(|spot| line_of(&spot.place))
    }
}

/// Returns the line a place gives.
fn line_of(place: &Place) -> Option<u64> {
    match place {
        Place::Draft { line, .. } | Place::File { line, .. } => *line,
        Place::Text { line, .. } => Some(*line),
        Place::Between { .. } | Place::Thing(_) => None,
    }
}

/// All that was found in a thing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Values {
    /// Each value, once, in the order they first stand in.
    pub values: Vec<Value>,
    /// What could not be judged, and no line can let pass.
    pub not_judged: Vec<Unjudged>,
    /// What was not looked into.
    pub not_looked_into: Vec<Unlooked>,
    /// Each path that was left out of a folder or a commit, and why: an import
    /// would leave it out too. Nothing in one was looked through.
    pub left_out: Vec<String>,
    /// Whose lines they were held against.
    pub lines: LinesRead,
}

impl Values {
    /// Brings together what was found: one entry a value, whatever its places.
    pub(crate) fn of(found: InThing, lines: &Lines) -> Values {
        let mut all = Values { not_judged: found.unjudged, not_looked_into: found.unlooked, lines: lines.read(), ..Values::default() };
        let matches = found.matches.into_iter().map(|one| (Some(one.kind), one.whole().cloned(), one.at(), one.place));
        let let_pass = found.let_pass.into_iter().map(|one| (one.kind, Some(one.whole().clone()), one.at(), one.place));
        let failed = found.failed.into_iter().map(|(place, text)| (None, text, 0, place));
        for (kind, secret, at, place) in matches.chain(let_pass).chain(failed) {
            let spot = Spot { place, nth: None, words: None, at };
            let known = all.values.iter_mut().find(|value| secret.is_some() && value.secret == secret);
            match known {
                Some(value) => {
                    if !value.places.contains(&spot) {
                        value.places.push(spot);
                    }
                    value.kinds.extend(kind.filter(|kind| !value.kinds.contains(kind)));
                }
                None => {
                    let line = secret.as_ref().and_then(|secret| lines.standing(secret.bytes()));
                    all.values.push(Value { kinds: kind.into_iter().collect(), places: vec![spot], by: line.map(|line| line.link.clone()), dead_since: line.and_then(|line| line.dead_since().cloned()), secret });
                }
            }
        }
        all.values.iter_mut().for_each(|value| value.places.sort_by_key(order));
        all.numbered();
        all.values.sort_by_key(|value| value.places.first().map(order));
        all
    }

    /// Puts the words around each place that `near` has the text of.
    pub(crate) fn with_words<'n>(mut self, near: impl Fn(&Place) -> Option<&'n Near>) -> Values {
        for value in &mut self.values {
            let secret = value.secret.as_ref().map(Secret::bytes);
            for spot in &mut value.places {
                let position = match &spot.place {
                    Place::Draft { position, .. } => *position,
                    Place::File { line: Some(_), .. } => Some(0),
                    Place::File { line: None, .. } | Place::Text { .. } | Place::Between { .. } | Place::Thing(_) => None,
                };
                spot.words = position.and_then(|position| near(&spot.place)?.around(position, spot.at, secret));
            }
        }
        self
    }

    /// Numbers those that look alike at one and the same place, as they stand there
    /// from the left.
    fn numbered(&mut self) {
        let mut alike: HashMap<(String, String), Vec<u64>> = HashMap::new();
        for value in &self.values {
            for spot in &value.places {
                alike.entry((value.told(), spot.place.to_string())).or_default().push(spot.at);
            }
        }
        alike.values_mut().for_each(|there| {
            there.sort_unstable();
            there.dedup();
        });
        for value in &mut self.values {
            let told = value.told();
            for spot in &mut value.places {
                let there = &alike[&(told.clone(), spot.place.to_string())];
                spot.nth = there.binary_search(&spot.at).ok().filter(|_| there.len() > 1).map(|n| (n + 1, there.len()));
            }
        }
    }

    /// Keeps the values that start on one of the lines `from` to `upto`
    /// (SOURCE-CLIENT-1691), in the order they stand in there, each with every place
    /// it stands at: a line lets it pass at the others too.
    pub fn on_lines(&mut self, from: u64, upto: u64) {
        let asked = |line: u64| (from..=upto).contains(&line);
        self.values.retain(|value| value.starts_on().any(asked));
        self.values.sort_by_key(|value| value.places.iter().find(|spot| line_of(&spot.place).is_some_and(asked)).map(order));
    }
}

/// Where a spot stands among the others of one thing.
fn order(spot: &Spot) -> (String, u64, u64) {
    match &spot.place {
        Place::Draft { position, .. } => (String::new(), 0, position.unwrap_or(0)),
        Place::File { path, line, .. } => (path.clone(), line.unwrap_or(0), spot.at),
        Place::Text { what, line } => (what.clone(), *line, spot.at),
        Place::Between { first, .. } => (first.clone(), 0, spot.at),
        Place::Thing(what) => (what.clone(), 0, spot.at),
    }
}

/// Looks through all that the document `document` holds now, as `token` reads
/// it.
///
/// # Errors
///
/// The reads', faced: a document the reader may not read or that is none, the
/// session's end, and an answer that does not read.
pub fn in_document(board: &Board, token: &Token, document: &Address, own: &OwnSecrets, lines: &Lines) -> Result<Values, Halt> {
    let door = Door::new(board, token);
    let name = document.to_string();
    let read = || -> Result<(Vec<Passage>, Vec<Stretch>), Fault> {
        let extent = door.extent(&name)?;
        if extent == 0 {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut values = door.readable(&name, &[(1, extent)])?.into_iter();
        let (mut passages, mut stretches) = (Vec::new(), Vec::new());
        for ispan in door.image(&name, 1, extent)? {
            let mut held = values.by_ref().take(ispan.width as usize).peekable();
            let mut from = 0;
            while let Some(first) = held.peek() {
                let shown = first.is_some();
                let part: Vec<Option<Vec<u8>>> = std::iter::from_fn(|| held.next_if(|value| value.is_some() == shown)).collect();
                let width = part.len() as u64;
                if shown {
                    let part: Vec<Vec<u8>> = part.into_iter().flatten().collect();
                    passages.push(Passage::in_place(ispan.ordinal + from, &part));
                    stretches.extend(Stretch::of(ispan.ordinal + from, part));
                } else if let Some(origin) = document_of(&format!("{}.{}", ispan.prefix, ispan.first)).and_then(|origin| parse_address(&origin)) {
                    stretches.push(Stretch::Other(format!("words of document {origin}, which you may not read")));
                    passages.push(Passage::withheld(Ispan::new(origin, ispan.first + from, width)));
                }
                from += width;
            }
        }
        Ok((passages, stretches))
    };
    let (passages, stretches) = read().map_err(|fault| match fault {
        Fault::Halt(halt) => halt,
        Fault::NoSuchDocument(_) | Fault::Unreadable(_) => Halt::face(format!("the document {name} could not be looked through"), fault.to_string(), "check the address, and that this account may read it; nothing was written"),
        other => Halt::face(format!("the document {name} could not be looked through"), other.to_string(), "nothing was written; run the same line again"),
    })?;
    let mut found = values_in(Matter::of_version(document, passages, own, token), lines);
    door.on_lines_of(&name, &mut found);
    let found = Values::of(found, lines);
    if found.values.is_empty() {
        return Ok(found);
    }
    let near = Near::of_document(own.beside(Some(token)), &stretches);
    Ok(found.with_words(|_| Some(&near)))
}

/// Looks through the bytes of a file that is told as `path`.
pub fn in_file(path: &str, commit: Option<&str>, bytes: &[u8], made_for_keys: bool, own: &OwnSecrets, token: &Token, lines: &Lines) -> Values {
    let place = |line: Option<u64>| Place::File { path: path.to_string(), line, commit: commit.map(str::to_string) };
    let own = own.beside(Some(token));
    let found = Values::of(crate::leak_gate::in_a_file(bytes, made_for_keys, own, place, lines), lines);
    if found.values.is_empty() {
        return found;
    }
    let near = Near::of_file(own, bytes);
    found.with_words(|_| Some(&near))
}
