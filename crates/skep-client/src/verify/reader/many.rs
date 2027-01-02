//! Very many links judged one after another, each by the act that wrote it.
//!
//! Whoever has to know that no name of a project gives some path asks about every name of
//! it. An import writes each of them with the page of its file, so the signature of a name
//! covers that file's words, and all of them are read. [`Reader::hears_each`] asks for what
//! many acts need in lists, and lets go of each page once its act was judged: what it keeps
//! of the board's answers does not grow with the words of the project.
//!
//! **What is read ahead decides nothing.** It is there when the reader of one act asks for
//! it. What a list does not give is asked for by itself, and told there. A request that
//! fails ends the look, in a list too.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::*;
use crate::verify::state::MOST_WORDS;

/// How many acts are read ahead at once.
const ACTS: usize = 256;

/// How many places of their pages are held at once, but for those of one act.
const PLACES: u64 = 1 << 18;

/// The numbers of a page's own links that are looked at to find how far they go.
const FIRST: [u64; 5] = [1, 2, 3, 4, 8];

/// Ends the passing, whatever ended the look.
struct Passing<'r, 'b>(&'r Reader<'b>);

impl Drop for Passing<'_, '_> {
    fn drop(&mut self) {
        self.0.door.in_passing(false);
    }
}

/// Returns what was read, or `None` where the board has it not for this reader: whoever asks
/// for that by itself is told so.
fn there<T>(read: Result<T, Stop>) -> Result<Option<T>, Halt> {
    match read {
        Ok(read) => Ok(Some(read)),
        Err(Stop::Met(_)) => Ok(None),
        Err(Stop::Halt(halt)) => Err(halt),
    }
}

impl Reader<'_> {
    /// Judges the act that wrote each of `links`, as [`Reader::hears`] does without every
    /// version before, and hands each to `take`: those of one act one behind another.
    ///
    /// **Precondition.** It is of one reading.
    ///
    /// **Cost.** For each [`ACTS`] acts some few lists: of the links, of the feed's rows, of
    /// the terms of what they made and of its words; and one `image` for each publication
    /// among them.
    ///
    /// # Errors
    ///
    /// A request that failed.
    pub(crate) fn hears_each(&self, links: &[String], mut take: impl FnMut(&str, Heard)) -> Result<(), Halt> {
        let Some(served) = there(self.door.links(links))? else {
            return links.iter().try_for_each(|link| Ok(take(link, self.hears(link, false)?)));
        };
        let mut acts: BTreeMap<Option<u64>, Vec<&String>> = BTreeMap::new();
        for (link, value) in links.iter().zip(&served) {
            acts.entry(value.as_ref().and_then(|value| value.at)).or_default().push(link);
        }
        let acts: Vec<(Option<u64>, Vec<&String>)> = acts.into_iter().collect();
        let known: HashSet<String> = self.acts.borrow().keys().cloned().collect();
        let _passing = Passing(self);
        for several in acts.chunks(ACTS) {
            self.door.in_passing(true);
            let made = self.reads_acts_ahead(several)?;
            let mut left = several.iter().zip(made).peekable();
            while left.peek().is_some() {
                let (mut some, mut places) = (Vec::new(), 0);
                while let Some((act, made)) = left.next_if(|(_, made)| some.is_empty() || places + made.as_ref().map_or(0, |(_, count)| *count) <= PLACES) {
                    places += made.as_ref().map_or(0, |(_, count)| *count);
                    some.push((act, made));
                }
                let pages: Vec<(String, u64)> = some.iter().filter_map(|(_, made)| made.clone()).collect();
                there(self.door.words_ahead(&pages))?;
                for link in some.iter().flat_map(|(act, _)| &act.1) {
                    take(link, self.hears(link, false)?);
                }
                self.door.lets_go_of_pages();
                self.acts.borrow_mut().retain(|version, _| known.contains(version));
            }
        }
        Ok(())
    }

    /// Reads the rows, the terms and the links that each of `acts` needs, and returns the
    /// version that each made, with how many places it has, where it is a publication whose
    /// page is read whole.
    fn reads_acts_ahead(&self, acts: &[(Option<u64>, Vec<&String>)]) -> Result<Vec<Option<(String, u64)>>, Halt> {
        there(self.door.rows_ahead(&acts.iter().filter_map(|(at, _)| *at).collect::<Vec<_>>()))?;
        let row = |at: &Option<u64>| match at {
            Some(at) => there(self.door.row(*at)),
            None => Ok(None),
        };
        let rows: Vec<Option<Value>> = acts.iter().map(|(at, _)| row(at)).collect::<Result<_, _>>()?;
        let version_of = |row: &Option<Value>| row.as_ref().filter(|row| row["op"] == "publish").and_then(|row| versions_made(row).first().map(|version| version.to_string()));
        let versions: Vec<Option<String>> = rows.iter().map(version_of).collect();

        // The terms of each version, of its document and of whatever else its commit wrote.
        let mut documents: BTreeSet<String> = versions.iter().flatten().flat_map(|version| std::iter::once(version.clone()).chain(document_of(version))).collect();
        documents.extend(rows.iter().flatten().flat_map(|row| row_docs(row).unwrap_or_default()).map(str::to_string));
        let documents: Vec<String> = documents.into_iter().collect();
        there(self.door.metadata_of(&documents))?;

        // The links of a document that many of these acts wrote in stand one behind another:
        // the one behind the last of them too, which can say what that one replaces.
        let mut homes: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for (home, number) in acts.iter().flat_map(|(_, links)| links).filter_map(|link| home_of(link)) {
            homes.entry(home.to_string()).or_default().push(number);
        }
        let mut links: Vec<String> = Vec::new();
        for (home, numbers) in &homes {
            let (least, most) = (numbers.iter().min().copied().unwrap_or(1), numbers.iter().max().copied().unwrap_or(1));
            let all: BTreeSet<u64> = if most - least <= 4 * numbers.len() as u64 { (least..=most + 2).collect() } else { numbers.iter().flat_map(|number| [*number, number + 1]).collect() };
            links.extend(all.into_iter().map(|number| format!("{home}.0.2.{number}")));
        }
        // A page mostly has no link of its own, which is told by the first of its numbers.
        let pages = versions.iter().flatten().flat_map(|version| std::iter::once(version.clone()).chain(document_of(version))).filter(|home| !homes.contains_key(home));
        links.extend(pages.flat_map(|home| FIRST.map(|number| format!("{home}.0.2.{number}"))));
        there(self.door.links(&links))?;

        versions.into_iter().map(|version| {
            let Some(version) = version else { return Ok(None) };
            let count = there(self.door.metadata(&version))?.and_then(|meta| meta.own_count);
            Ok(count.filter(|count| *count <= MOST_WORDS).map(|count| (version, count)))
        }).collect()
    }
}
