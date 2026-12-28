//! What whoever is stopped at a secret is told, and what they can do about it
//! (PUB-2836, PUB-2848).
//!
//! **It is read once, and by somebody who does not know this check.** So it says
//! first that nothing went out, then what was found and where, and then each way on,
//! as a line to type where the way is a command. The words that a check goes by, its
//! list and the document of the owner's lines, stand behind that and in no way of it.
//!
//! **The way that leaves the file out is a line of its own** ([`Plan::without`]): the
//! line that was typed, with a pattern for each thing that holds one, so that the one
//! line is enough where secrets stand in several files; of a secret that files make
//! between them it names those without which the check finds none. What it does and
//! does not do is said beside it: the import goes on without the file, and the commit
//! that the record names holds the file still. To make a working secret useless stands
//! ahead of it.
//!
//! **No line spells a secret.** Where one stands in a file's own name the pattern has
//! `*` in its place, and says what else it takes; and where a line would spell one all
//! the same, that way is given in words alone.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::said::{sentence, several, Struck};
use super::{MetAt, Plan, THE_PATH, THE_TARGET};
use crate::leak_gate::{judged_by, Out, Place, Stopped, Unjudged};
use crate::tree::source::folder::named_whole;
use crate::tree::source::{shown, Origin};
use crate::tree::typed::{pattern_of, Options};

/// How a file that comes in is told by its place among the others, where its path is
/// not spelled.
const FILE: &str = "file ";

/// Up to how many files a line names each: beyond it, it names a folder in the place of
/// all that it holds.
pub(super) const ONE_BY_ONE: usize = 12;

/// How many of the other files are named that a pattern leaves out too.
const MOST: usize = 5;

impl Plan {
    /// Returns the places among the entries of the files that a match's place calls `name`.
    pub(super) fn entries_called(&self, name: &str) -> Vec<usize> {
        let entries = &self.source.entries;
        let by_number = || name.strip_prefix(FILE)?.split_once(' ')?.0.parse::<usize>().ok()?.checked_sub(1).filter(|k| *k < entries.len());
        let by_name: Vec<usize> = (0..entries.len()).filter(|k| shown(entries[*k].path.as_bytes()) == name || self.told_path(*k) == name).collect();
        if by_name.is_empty() { by_number().into_iter().collect() } else { by_name }
    }

    /// Returns the places among the entries of what stands at `place`: of a match that
    /// files make between them those without which it is none
    /// ([`RecordWords::without_which_none`](super::whole::RecordWords::without_which_none)),
    /// and else the second of the two.
    fn entries_at(&self, place: &Place) -> Vec<usize> {
        let named = |name: &str| self.entries_called(name);
        if let Some((_, apart)) = self.apart.iter().find(|(of, _)| of == place) {
            return apart.clone();
        }
        match place {
            Place::File { path, .. } => named(path),
            Place::Between { first, last, .. } => {
                let last = named(last);
                if last.is_empty() { named(first) } else { last }
            }
            Place::Thing(what) => what.strip_prefix(THE_PATH).or_else(|| what.strip_prefix(THE_TARGET)).map(named).unwrap_or_default(),
            Place::Draft { .. } | Place::Text { .. } => Vec::new(),
        }
    }

    /// Returns the places among the entries of all that stops the import, and how many
    /// of the things that stop it are no file's and no symlink's.
    fn what_stops(&self) -> (BTreeSet<usize>, Vec<String>) {
        let failed = self.not_judged.iter().filter(|one| matches!(one, Unjudged::Failed(_))).filter_map(Unjudged::place);
        let places = self.matches.iter().map(|one| &one.place).chain(failed).filter(|place| !self.is_public(place));
        let (mut entries, mut others) = (BTreeSet::new(), Vec::new());
        for place in places {
            let at = self.entries_at(place);
            if at.is_empty() && !others.contains(&place.to_string()) {
                others.push(place.to_string());
            }
            entries.extend(at);
        }
        (entries, others)
    }

    /// Returns the line that was typed with a pattern more for each of `entries`, and
    /// the other files that those patterns take; `None` where it would spell a secret.
    fn without(&self, entries: &BTreeSet<usize>) -> Option<(String, Vec<&String>)> {
        let paths: Vec<&str> = entries.iter().map(|k| self.source.entries[*k].path.as_str()).collect();
        let spells = |path: &str| self.struck().over(path) != path;
        let patterns: Vec<Vec<u8>> = if paths.len() > ONE_BY_ONE && !paths.iter().any(|path| spells(path)) {
            let others = self.source.entries.iter().enumerate().filter(|(k, _)| !entries.contains(k)).map(|(_, entry)| entry.path.as_str());
            let of = |path: &Vec<u8>| path.strip_suffix(b"/").map_or_else(|| pattern_of(path, false), |folder| pattern_of(folder, true));
            named_whole(paths.iter().copied(), others).iter().map(of).collect()
        } else {
            let mut patterns: Vec<Vec<u8>> = paths.iter().map(|path| if spells(path) { with_stars(path, &self.struck()) } else { pattern_of(path.as_bytes(), false) }).collect();
            patterns.dedup();
            patterns
        };
        let mut takes: BTreeMap<usize, &String> = BTreeMap::new();
        for pattern in &patterns {
            let taken: BTreeSet<&String> = self.taken_by(pattern).into_iter().collect();
            takes.extend(self.source.entries.iter().enumerate().filter(|(k, entry)| !entries.contains(k) && taken.contains(&entry.path)).map(|(k, entry)| (k, &entry.path)));
        }
        let reference = if let Origin::Commit(read) = &self.source.origin { read.reference.as_deref() } else { None };
        let options = Options { published: self.published, rule: &self.rule, name: self.named.then_some(&self.label[..]), reference, proof: self.given.proof.as_deref(), allow_dirty: self.given.allow_dirty };
        let line = self.typed.makes_without(options, self.given.plans, &patterns);
        (self.struck().over(&line) == line).then(|| (line, takes.into_values().collect()))
    }

    /// Says how what stops the import is taken out of it, each way by itself.
    pub(super) fn takes_out_ways(&self) -> Vec<String> {
        let names_a_commit = self.of_commit.as_ref();
        let mut ways = Vec::new();
        match (names_a_commit, self.a_folder().is_some()) {
            (Some(commit), true) => ways.push(format!("take it out of the file, commit that, and type the same line again. Commit {commit} and those before it hold it still, so do this only once the secret is useless")),
            (Some(commit), false) => ways.push(format!("take it out by a new commit, and publish that one. Commit {commit} and those before it hold it still, so do this only once the secret is useless")),
            (None, _) => ways.push("take it out of the file, and type the same line again. Where a commit holds it too, do this only once the secret is useless".to_string()),
        }
        if self.goes_on_with.is_some() {
            ways.push("the import goes on under the options that it was begun with, so it cannot leave the file out now: give it up by the line above, and publish anew without the file".to_string());
            return ways;
        }
        let (entries, others) = self.what_stops();
        if !entries.is_empty() {
            let (it, what) = if entries.len() == 1 { ("it", "that file") } else { ("them", "those files") };
            let goes_on = match names_a_commit {
                Some(commit) => format!("The import then goes on without {it}. For a secret that still works this is not enough: the record tells every reader the pattern, and names commit {commit}, which holds {it}"),
                None => format!("The import then goes on without {it}, and the record tells every reader the pattern, and nothing else of {it}. A secret that still works is to be made useless all the same"),
            };
            ways.push(match self.without(&entries) {
                Some((line, takes)) => {
                    let more = match takes.len() {
                        0 => String::new(),
                        n => format!(" It leaves out {} more: {}{}.", several(n as u64, "file", "files"), takes.iter().take(MOST).map(|path| shown(path.as_bytes())).collect::<Vec<_>>().join(", "), if n > MOST { format!(", and {} others", n - MOST) } else { String::new() }),
                    };
                    format!("leave {what} out: `{line}`.{more} {goes_on}")
                }
                None => format!("leave {what} out, by an `--exclude` with a `*` in the place of the secret, since a pattern goes public too. {goes_on}"),
            });
        }
        ways.extend(others.iter().map(|other| format!("give {other} without it: {}", of_another_thing(other))));
        ways
    }

    /// Says, for whoever reads the rows of the plan alone, that the check for secrets
    /// stops the import, by which kind of secret and at what place; nothing where it
    /// does not. The refusal that stands behind the rows has the rest.
    pub(super) fn stopped_in_short(&self) -> Vec<String> {
        if !self.stops() {
            return Vec::new();
        }
        let out = if self.out == 0 { "nothing of it went out" } else { "nothing more of it goes out" };
        let mut lines = vec![format!("STOPPED by the check for secrets: {out}. It found:")];
        lines.extend(self.matches.iter().filter(|one| !self.is_public(&one.place)).map(|one| format!("  {one}")));
        lines.extend(self.not_judged.iter().filter(|one| one.place().is_none_or(|place| !self.is_public(place))).map(|one| format!("  not judged: {one}")));
        lines.push("What can be done stands in the refusal, on standard error.".to_string());
        lines
    }

    /// Says what a published import is stopped by and what can be done, or what stands
    /// in words that are public already.
    pub(super) fn met_in_public(&self) -> Vec<String> {
        let stops = self.stops();
        let n = self.matches.len() as u64;
        let mut lines = vec![match n {
            0 => "It could not judge all of what would go out:".to_string(),
            n => format!("It found {} in what would go out:", several(n, "secret", "secrets")),
        }];
        let is_out = |place: Option<&Place>| if place.is_some_and(|place| self.is_public(place)) { ", which is public already" } else { "" };
        lines.extend(self.matches.iter().map(|one| format!("  {one}{}", is_out(Some(&one.place)))));
        lines.extend(self.not_judged.iter().map(|one| format!("  not judged: {one}{}", is_out(one.place()))));
        let (what, gone) = match (stops, self.met_at) {
            // That nothing went out the refusal opens with.
            (true, MetAt::ThePlan) if self.out == 0 => ("", "that it has not gone out"),
            (true, MetAt::TheDraft) => ("No word of it is public. What was gathered stays in the private draft for good, this with it.", "that it has not gone out, and stays in a private draft"),
            (true, _) => ("This run publishes nothing more of it.", "which of it is public already"),
            (false, _) => ("All of it stands in words that are public already, so it stops nothing: to stop there would save nothing.", "that it is public already"),
        };
        lines.extend(Some(what.to_string()).filter(|what| !what.is_empty()));
        lines.push(format!("An agent first reports this to the person who answers for it: each kind and place above and nothing else of the secret, and {gone}. What is done next is that person's to say, and to let the value pass is the owner's alone."));
        let stopped = Stopped { matches: self.matches.clone(), unjudged: self.not_judged.clone(), unlooked: Vec::new(), let_pass: Vec::new(), lines: self.lines.clone(), out: Out::Nothing, only_merged: false };
        let takes_out = if stops { self.takes_out_ways() } else { vec!["where nothing makes it useless, publish the project's next state without it: what is public now stays readable for good".to_string()] };
        lines.push("What can be done, the first ahead of the others:".to_string());
        lines.extend(stopped.acts_on_files(&takes_out, &|place| self.to_allow(place)).iter().enumerate().map(|(n, act)| format!("  {}. {act}", n + 1)));
        lines.push(sentence(&judged_by()));
        lines.extend(self.lines.told().map(|told| sentence(&told)));
        lines
    }

    /// Returns the same for a private import, which it never stops.
    pub(super) fn met_in_private(&self) -> Vec<String> {
        let mut lines = vec![match self.matches.len() as u64 {
            0 => "The check for secrets could not judge all of what would come in:".to_string(),
            n => format!("The check for secrets found {} in what would come in:", several(n, "secret", "secrets")),
        }];
        lines.extend(self.matches.iter().map(|one| format!("  {one}")));
        lines.extend(self.not_judged.iter().map(|one| format!("  not judged: {one}")));
        lines.push(sentence(&judged_by()));
        lines.extend(self.lines.told().map(|told| sentence(&told)));
        lines.push("A private import is told this and goes on: what it brings in stays on this board for good, for whoever can read the tree.".to_string());
        lines.push("An agent first reports this to the person who answers for it: each kind and place above and nothing else of the secret, and that the import is a private one. What is done next is that person's to say.".to_string());
        let stopped = Stopped { matches: self.matches.clone(), unjudged: self.not_judged.clone(), unlooked: Vec::new(), let_pass: Vec::new(), lines: self.lines.clone(), out: Out::Nothing, only_merged: false };
        let takes_out = ["take the secret out of the files, or leave the file out with `--exclude`; a commit that held it holds it still, so do this after it is useless".to_string()];
        lines.extend(stopped.acts_on_files(&takes_out, &|place| self.to_allow(place)).iter().enumerate().map(|(n, act)| format!("  {}. {act}", n + 1)));
        lines
    }
}

/// Says how a thing that is no file is given otherwise.
fn of_another_thing(what: &str) -> &'static str {
    match what {
        what if what.ends_with("name") && what.contains("branch") => "`--git` with the commit's id, and no `--ref`, follows no branch and names none",
        what if what.starts_with("`--exclude`") => "word that pattern otherwise, with a `*` in the place of the secret",
        what if what.contains("`--per-byte`") => "leave that path out of the line",
        what if what.ends_with("name") => "`--name` calls the project otherwise",
        _ => "whoever wrote it words it otherwise",
    }
}

/// Returns an `--exclude` pattern that takes `path` and spells none of the secrets that
/// `struck` strikes out: `*` stands in the place of each.
fn with_stars(path: &str, struck: &Struck) -> Vec<u8> {
    let mut found: Vec<Range<usize>> = struck.within(path);
    found.sort_by_key(|at| (at.start, std::cmp::Reverse(at.end)));
    let (mut pattern, mut from) = (vec![b'/'], 0);
    // What a pattern gives a sense to is spelled as itself. The first slash is the
    // pattern's own, and a space is spelled apart at its end alone.
    let as_it_is = |from: usize, to: usize| -> Vec<u8> {
        if to == path.len() {
            return pattern_of(path[from..].as_bytes(), false)[1..].to_vec();
        }
        let spelled = pattern_of(&[path[from..to].as_bytes(), b"/"].concat(), false);
        spelled[1..spelled.len() - 1].to_vec()
    };
    for at in found {
        if at.start < from {
            continue;
        }
        pattern.extend(as_it_is(from, at.start));
        // A secret that goes over a slash is as many names as it holds.
        pattern.extend(path[at.clone()].split('/').map(|_| "*").collect::<Vec<_>>().join("/").into_bytes());
        from = at.end;
    }
    pattern.extend(as_it_is(from, path.len()));
    pattern
}
