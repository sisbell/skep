//! The words of a published record, whole and in hand, and the check for secrets
//! over them as the one text that they will be.
//!
//! **One reading serves every use** (TREE-RECORD-1021, TREE-RECORD-1371). What is
//! judged here is what is staged and what is signed: the words that this run read
//! of its source, each file held to the hash that the plan has of it. Nothing that
//! stands on the board takes their place.
//!
//! **A record is judged as one text** (TREE-RECORD-1821), beside each of its files
//! by itself: two files that stand side by side there can make a secret between
//! them that neither holds. Such a match is told by both files, and by no line of
//! `skep allow`, which looks through one thing at a time.
//!
//! The record goes out in parts, and each part is compared with the answer over
//! the whole before its request is built ([`RecordWords::part`], `PATTERNS.md`
//! SP-41).

use std::collections::BTreeSet;
use std::ops::Range;

use super::{Plan, THE_PATH};
use crate::allow::Lines;
use crate::board::Token;
use crate::leak_gate::{look, look_past, still_let_pass, Answer, File, LetPass, Matter, OwnSecrets, Place, Stopped, Thing, Unjudged};
use crate::tree::plan::editions::PathWords;
use crate::tree::source::{shown, Content, Origin};

/// What stands at a stretch of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Statement,
    Label,
    /// The path of the entry at this place, with its break.
    Path(usize),
    /// The target of the symlink there, with its break.
    Target(usize),
    /// The words of the file there, or its cell.
    File(usize),
}

/// One stretch of a record: its words, from the position it begins at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stretch {
    at: u64,
    what: What,
    holds: Holds,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Holds {
    Text(Vec<u8>),
    Value(Vec<u8>),
}

impl Stretch {
    fn end(&self) -> u64 {
        self.at + match &self.holds {
            Holds::Text(text) => text.len() as u64,
            Holds::Value(_) => 1,
        }
    }
}

/// The words of a record, in their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::tree) struct RecordWords {
    /// None is empty, and none leaves a gap before the next.
    stretches: Vec<Stretch>,
    positions: u64,
}

impl RecordWords {
    /// Gathers the words of the record that `plan` lays out. `each` reads the
    /// files at the places it is given, in that order, and hands on the bytes of
    /// each, held to the plan's own reading.
    ///
    /// # Errors
    ///
    /// What `each` gives.
    pub(in crate::tree) fn gathered<E>(plan: &Plan, each: impl FnOnce(&[usize], &mut dyn FnMut(usize, Vec<u8>) -> Result<(), E>) -> Result<(), E>) -> Result<RecordWords, E> {
        let entries = &plan.source.entries;
        let line = |text: &[u8]| Holds::Text([text, b"\n"].concat());
        let mut stretches = vec![
            Stretch { at: 0, what: What::Statement, holds: Holds::Value(plan.statement.clone().into_bytes()) },
            Stretch { at: plan.words.label.start, what: What::Label, holds: line(&plan.label) },
        ];
        let mut texts = Vec::new();
        for (k, (entry, words)) in entries.iter().zip(&plan.words.entries).enumerate() {
            if let PathWords::Here(at) = &words.path {
                stretches.push(Stretch { at: at.start, what: What::Path(k), holds: line(entry.path.as_bytes()) });
            }
            match &entry.content {
                Content::Symlink { target } => stretches.push(Stretch { at: words.content.start, what: What::Target(k), holds: line(target) }),
                Content::File { upload: true, reading, .. } => stretches.push(Stretch { at: words.content.start, what: What::File(k), holds: Holds::Value(skep_cell::encode(&reading.cell).into_bytes()) }),
                Content::File { .. } if words.content.is_empty() => {}
                Content::File { .. } => texts.push(k),
            }
        }
        each(&texts, &mut |k, bytes| {
            stretches.push(Stretch { at: plan.words.entries[k].content.start, what: What::File(k), holds: Holds::Text(bytes) });
            Ok(())
        })?;
        stretches.sort_by_key(|stretch| stretch.at);
        Ok(RecordWords { stretches, positions: plan.words.positions })
    }

    /// Returns whether the words stand one behind the other to the record's end,
    /// as its layout has them.
    pub(in crate::tree) fn is_whole(&self) -> bool {
        self.stretches.iter().try_fold(0, |at, stretch| (stretch.at == at).then(|| stretch.end())) == Some(self.positions)
    }

    /// Returns the words that stand at `positions`, each a text or one value.
    pub(in crate::tree) fn part(&self, positions: &Range<u64>) -> Vec<Thing<'_>> {
        let first = self.stretches.partition_point(|stretch| stretch.end() <= positions.start);
        let within = self.stretches[first..].iter().take_while(|stretch| stretch.at < positions.end);
        within
            .map(|stretch| match &stretch.holds {
                Holds::Value(value) => Thing::Value(value),
                Holds::Text(text) => {
                    let from = positions.start.saturating_sub(stretch.at) as usize;
                    let upto = (positions.end - stretch.at).min(text.len() as u64) as usize;
                    Thing::Text(&text[from..upto])
                }
            })
            .collect()
    }

    /// Looks the record through as one text, with the stored files that its cells
    /// name; `lines` is asked for the owner's, where something was found.
    ///
    /// The first `out` positions are public already: what lies in them alone stops
    /// nothing, and a match that a later word is a part of does (PUB-2851).
    ///
    /// # Errors
    ///
    /// [`Stopped`], with every match that no line lets pass and all that could not
    /// be judged.
    pub(in crate::tree) fn looked_through(&self, plan: &Plan, own: &OwnSecrets, token: Option<&Token>, out: u64, lines: impl FnOnce() -> Lines) -> Result<Answer, Stopped> {
        let entries = &plan.source.entries;
        let files: Vec<File<'_>> = self
            .stretches
            .iter()
            .filter(|stretch| stretch.at >= out)
            .filter_map(|stretch| match (stretch.what, &stretch.holds) {
                (What::File(k), Holds::Value(_)) => match &entries[k].content {
                    Content::File { reading, .. } => Some(File::seen(&reading.cell, &reading.finds, stretch.at)),
                    Content::Symlink { .. } => None,
                },
                _ => None,
            })
            .collect();
        let place = |at: Range<u64>| self.place(plan, &at);
        // The one stretch that the public words end in is two.
        let things = self.stretches.iter().flat_map(|stretch| match &stretch.holds {
            Holds::Value(value) => vec![(stretch.at, Thing::Value(value), stretch.at >= out)],
            Holds::Text(text) => {
                let (old, new) = text.split_at(out.saturating_sub(stretch.at).min(text.len() as u64) as usize);
                [(stretch.at, Thing::Text(old), false), (stretch.at + old.len() as u64, Thing::Text(new), true)].into_iter().filter(|(_, thing, _)| !matches!(thing, Thing::Text([]))).collect()
            }
        });
        let mut matter = Matter::of_a_record(&place, things, own).with_files(&files);
        if let Some(token) = token {
            matter = matter.under(token);
        }
        look_past(matter, lines)
    }

    /// Returns the files to leave out so that nothing is left of a match that begins in
    /// the file at `first` and ends in the one at `last`; `None` where either has no words.
    ///
    /// Whole files that it goes on through hold nothing but a part of it, while the last may
    /// hold a mere byte that would fit: so those in its middle come first, where there are
    /// any. Where the check finds one without them all the same, made of what stands at both
    /// sides of the gap, they are the first of these without which it finds none: the last,
    /// the middle with the last, the first, or all.
    fn without_which_none(&self, first: usize, last: usize, own: &OwnSecrets) -> Option<Vec<usize>> {
        let at = |k: usize| self.stretches.iter().position(|stretch| stretch.what == What::File(k));
        let (from, upto) = (at(first)?, at(last)?);
        let of = |stretch: &Stretch| if let What::File(k) = stretch.what { Some(k) } else { None };
        let within: Vec<usize> = self.stretches.get(from + 1..upto)?.iter().filter_map(of).collect();
        let behind = [&within[..], &[last]].concat();
        let ways = [within, vec![last], behind.clone(), vec![first]];
        let all = [&[first][..], &behind].concat();
        Some(ways.into_iter().find(|out| !out.is_empty() && !self.makes_one_without(out, from, own)).unwrap_or(all))
    }

    /// Returns whether the check finds a match that begins at the stretch `upto`, or at the
    /// one ahead of it, and goes on into what stands behind, once the files `out` are left
    /// out of the record.
    fn makes_one_without(&self, out: &[usize], upto: usize, own: &OwnSecrets) -> bool {
        let mut things: Vec<(u64, Thing<'_>, bool)> = Vec::new();
        let (mut end, mut cut) = (0, 0);
        for (n, stretch) in self.stretches.iter().enumerate().skip(upto.saturating_sub(1)) {
            if matches!(stretch.what, What::File(k) if out.contains(&k)) {
                continue;
            }
            // No text goes on over a value, and what a cell names is judged by itself.
            let thing = if let Holds::Text(text) = &stretch.holds { Thing::Text(text) } else { Thing::Value(b"") };
            things.push((end, thing, true));
            end += stretch.end() - stretch.at;
            if n <= upto {
                cut = end;
            }
        }
        let place = |at: Range<u64>| Place::Thing(if at.start < cut && at.end > cut { "over the cut" } else { "elsewhere" }.to_string());
        let over = place(cut.saturating_sub(1)..cut + 1);
        look(Matter::of_a_record(&place, things, own)).is_err_and(|stopped| stopped.matches.iter().any(|one| one.place == over))
    }

    /// Returns the stretch that the position `at` lies in.
    fn stretch_at(&self, at: u64) -> Option<&Stretch> {
        self.stretches.get(self.stretches.partition_point(|stretch| stretch.end() <= at))
    }

    /// Returns the place of what stands at `positions`: one file by its line, a name
    /// by what it is, and what lies over two things by both.
    fn place(&self, plan: &Plan, positions: &Range<u64>) -> Place {
        let commit = if let Origin::Commit(read) = &plan.source.origin { Some(read.commit.clone()) } else { None };
        let named = |stretch: &Stretch| match stretch.what {
            What::Statement => "the record's statement".to_string(),
            What::Label => "the project's name".to_string(),
            What::Path(k) => format!("the path {}", plan.told_path(k)),
            What::Target(k) => format!("what the symlink {} points to", plan.told_path(k)),
            What::File(k) => plan.told_path(k),
        };
        let (Some(first), Some(last)) = (self.stretch_at(positions.start), self.stretch_at(positions.end.saturating_sub(1).max(positions.start))) else { return Place::Thing("the project's record".to_string()) };
        if first.at != last.at {
            return Place::Between { first: named(first), last: named(last), commit };
        }
        match (first.what, &first.holds) {
            (What::File(k), holds) => {
                let line = if let Holds::Text(text) = holds { Some(1 + text[..(positions.start - first.at) as usize].iter().filter(|byte| **byte == b'\n').count() as u64) } else { None };
                Place::File { path: plan.told_path(k), line, commit }
            }
            // A path that holds one is told by which file it is, as the plan does.
            (What::Path(k), _) => Place::Thing(format!("{THE_PATH}file {} of those that come in", k + 1)),
            _ => Place::Thing(named(first)),
        }
    }
}

impl Plan {
    /// Returns whether what stands at `place` is public already, of a record whose
    /// first `out` positions are.
    pub(super) fn is_public(&self, place: &Place) -> bool {
        match place {
            // The look over what is still to go says whether it is part of it.
            Place::Between { .. } => self.out > 0 && !self.rest_stops,
            place => self.has_gone_out(place, self.out),
        }
    }

    /// Returns whether all that stands at `place` lies in the first `out` positions
    /// of the record.
    pub(in crate::tree) fn has_gone_out(&self, place: &Place, out: u64) -> bool {
        // Two paths that a secret was struck out of can be told alike.
        let ends = |path: &str| (0..self.source.entries.len()).filter(|k| self.told_path(*k) == path).map(|k| self.words.entries[k].content.end).max();
        let named = || self.words.entries.iter().map(|words| if let PathWords::Here(at) = &words.path { at.end } else { 0 }).max().unwrap_or(0);
        out > 0
            && match place {
                Place::File { path, .. } | Place::Between { last: path, .. } => ends(path).is_some_and(|end| end <= out),
                Place::Thing(_) => named() <= out,
                Place::Draft { .. } | Place::Text { .. } => false,
            }
    }

    /// Takes in how far the record is public by now, and what the look over the rest
    /// of it came to.
    pub(in crate::tree) fn is_out(&mut self, out: u64, rest: &Result<Answer, Stopped>) {
        (self.out, self.rest_stops) = (out, rest.is_err());
    }

    /// Holds what the owner let pass against their lines as they stand now
    /// (PUB-2917).
    pub(in crate::tree) fn by_these_lines(&mut self, lines: &Lines) {
        let (let_pass, matches, unjudged) = still_let_pass(std::mem::take(&mut self.let_pass), lines);
        self.let_pass = let_pass;
        self.matches.extend(matches);
        self.not_judged.extend(unjudged);
        self.lines = lines.read();
    }

    /// Takes in that lines were taken back while the import ran, its record public as
    /// far as `out`.
    pub(in crate::tree) fn takes_back(&mut self, stopped: &Stopped, out: u64) {
        self.let_pass.clone_from(&stopped.let_pass);
        self.matches.extend(stopped.matches.iter().cloned());
        self.not_judged.extend(stopped.unjudged.iter().cloned());
        self.lines = stopped.lines.clone();
        (self.out, self.rest_stops) = (out, true);
    }

    /// Takes in which key files of this machine's do not read now.
    pub(in crate::tree) fn unread_keys(&mut self, own: &OwnSecrets) {
        self.not_judged.retain(|one| !matches!(one, Unjudged::Key(_)));
        self.not_judged.extend(own.beside(None).unread().iter().cloned().map(Unjudged::Key));
    }

    /// Returns the path of the entry at `k`, with no secret in it.
    pub(in crate::tree) fn told_path(&self, k: usize) -> String {
        self.hidden.over(&shown(self.source.entries[k].path.as_bytes()))
    }

    /// Returns whether one secret can have been met at both: at `told` by the look at each
    /// file and name by itself, and at `whole` by the one through the whole record. What
    /// is no file the two word each in its own way, so two of such are taken for one.
    fn may_be_one(&self, told: &Place, whole: &Place) -> bool {
        let is_a_file = |name: &String| (0..self.source.entries.len()).any(|k| self.told_path(k) == *name);
        match (told, whole) {
            (Place::File { path, .. }, Place::File { path: other, .. }) => path == other,
            (Place::File { path, .. }, Place::Between { first, last, .. }) => path == first || path == last,
            (Place::Thing(_), Place::Between { first, last, .. }) => !(is_a_file(first) && is_a_file(last)),
            (Place::Thing(_), Place::File { .. }) | (Place::File { .. }, Place::Thing(_)) => false,
            _ => true,
        }
    }

    /// Takes in what a look through the whole record found beside what each file
    /// and each name gave by itself: what two of them make between them, and what
    /// is met in a file only as its readers will meet it there.
    ///
    /// A secret that both looks met is told once, by the first. One and the same value
    /// in two files is two of them: whoever leaves out the one that was told would be
    /// stopped by the other.
    ///
    /// `looked` is what the look through `words` came to, by the keys of `own`.
    pub(in crate::tree) fn takes_in(&mut self, words: &RecordWords, own: &OwnSecrets, looked: &Result<Answer, Stopped>) {
        let (matches, let_pass, unjudged): (&[_], &[LetPass], &[Unjudged]) = match looked {
            Ok(answer) => (&[], answer.let_pass(), &[]),
            Err(stopped) => (&stopped.matches, &stopped.let_pass, &stopped.unjudged),
        };
        if let Err(stopped) = looked {
            if self.lines.owner.is_none() {
                self.lines = stopped.lines.clone();
            }
        }
        let is_told = |place: &Place, told: &[Place]| told.contains(place);
        let mut known: Vec<_> = Vec::new();
        for one in matches {
            if !self.matches.iter().any(|told| told.is_one_with(one) && self.may_be_one(&told.place, &one.place)) {
                known.push(one.clone());
            }
        }
        let passes: Vec<LetPass> = let_pass.iter().filter(|one| self.let_pass.iter().all(|told| told.by != one.by)).cloned().collect();
        let failed: Vec<Place> = self.not_judged.iter().filter_map(|one| one.place().cloned()).collect();
        let more: Vec<Unjudged> = unjudged.iter().filter(|one| !matches!(one, Unjudged::Key(_)) && one.place().is_none_or(|place| !is_told(place, &failed))).cloned().collect();
        let mut held: BTreeSet<String> = BTreeSet::new();
        for place in known.iter().map(|one| &one.place).chain(passes.iter().map(|one| &one.place)).chain(more.iter().filter_map(Unjudged::place)) {
            match place {
                Place::File { path, .. } => drop(held.insert(path.clone())),
                Place::Between { first, last, .. } => held.extend([first.clone(), last.clone()]),
                _ => {}
            }
        }
        let unprinted: Vec<usize> = (0..self.source.entries.len()).filter(|k| held.contains(&self.told_path(*k))).collect();
        self.unprinted.extend(unprinted);
        for place in known.iter().map(|one| &one.place).chain(more.iter().filter_map(Unjudged::place)) {
            let Place::Between { first, last, .. } = place else { continue };
            if let ([first], [last]) = (&self.entries_called(first)[..], &self.entries_called(last)[..]) {
                self.apart.extend(words.without_which_none(*first, *last, own).map(|apart| (place.clone(), apart)));
            }
        }
        self.matches.extend(known);
        self.let_pass.extend(passes);
        self.not_judged.extend(more);
    }
}
