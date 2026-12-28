//! WHAT A DRAFT GAINED since its publisher was last told of it, and the look
//! that finds it (CLIENT-2375, CLIENT-2377, CLIENT-2947; PUB-2907).
//!
//! **Told.** A panel's enumeration keeps the draft's whole image
//! ([`Enumeration::image`]): the draft as its publisher was last told of it, by
//! an opening or by a re-statement. [`look_again`] reads the draft once more and
//! holds the two images against each other.
//!
//! **Added** is every word that the draft arranges oftener than it did. The two
//! images are paired position by position ([`pair`]): a word that stands in both
//! is the same word wherever it stands, so what only moved is not added, and a
//! word set a second time is added once though its address is an old one. Three
//! things that a pairing by address would call added are none:
//!
//! - words that only have another address since they were published: a
//!   publication puts the draft onto the published words, and the records it
//!   wrote say which words those are ([`Record`]);
//! - a merge's records, which no publication carries;
//! - words that the caller says a merge brought, at its landing.
//!
//! What is told of an added stretch is where it stands in the draft and the
//! document its words were written in ([`DraftStretch`]), and never a word of
//! it: nothing has looked through it yet for a secret (CLIENT-2276, SP-15).
//!
//! **A whole draft is taken again** from the image that was compared, by the one
//! read, so the version holds the draft as that read found it and no word that
//! came later. Its ispans then have other numbers, by which the answers at the
//! windows' parts are keyed. Each answer goes with its words, by their place in
//! the pairing, and to no other: not to another passage under the same number,
//! and not to one that words were put to. Where a number has come to name another
//! passage the re-statement carries the windows, each under its number and with
//! its origin ([`Restatement::windows`]).
//!
//! **A chosen part** stays as it was chosen: the words that stood where they were
//! told, and not whichever copy of them the draft arranges. A chosen ispan is
//! placed by the pairing, whole or in the pieces that are left of it; it is gone
//! where they are, though the same words stand elsewhere; and it joins the
//! version at a second place only where it came to stand there whole since
//! (CLIENT-2328). What else was added is told and taken in by nothing, and
//! nothing goes out where it stands among the chosen words.
//!
//! **Put out by another publication.** Where words of the draft have a new
//! address since, some publication put them out, this draft's own or one that
//! named the draft beside its own ([`Look::put_out`]). [`published_since`] and
//! [`member_of`] say which version that is, and [`Beyond`] what the draft holds
//! beyond it.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde_json::Value;
use skep_address::Address;

use crate::address::{account_of, document_of, parse_address};
use crate::board::answers::ImageIspan;
use crate::board::frames::{self, Slot, MAX_WIRE_LIST, T_CORRESPONDENCE};

use super::enumerate::{enumerate_over, is_merge_record, merged, place_again, read_drafts, read_record_as, Enumeration, Placement, Record};
use super::landed::member_at;
use super::panel::{panel_with, Panel};
use super::parts::{Answer, Part, PartKey, Window};
use super::request::{moved_links, Restatement};
use super::{home_of_link, Door, Fault, Inputs, Ispan, Publisher};

/// One stretch of a draft: where it stands, and whose words it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftStretch {
    /// The V-ordinal of its first position in the draft.
    pub ordinal: u64,
    /// Its positions.
    pub width: u64,
    /// The document its words were written in: the draft itself, for words
    /// typed there.
    pub origin: Address,
}

/// What the publisher asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// The whole draft.
    Whole {
        /// Whether its base or its merge marker moved: the selection is then
        /// taken again whatever else changed, and the re-statement compares no
        /// place (CLIENT-2377).
        again: bool,
    },
    /// A part of it, held as it was chosen.
    Part {
        /// Whether the draft's base is where it was: chosen words that another
        /// publication put out are then followed to the address they were given.
        /// A base that moved says that the draft itself was published, and the
        /// chosen words are told as gone from it, which they are as its own.
        based: bool,
    },
}

/// What a look at a draft that was told before answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// The inputs, the selection taken again where the whole draft was asked for
    /// and it changed.
    pub inputs: Inputs,
    /// The enumeration over them, the answers carried onto it.
    pub enumeration: Enumeration,
    /// The panel.
    pub panel: Panel,
    /// What is to be told, or `None`.
    pub restatement: Option<Restatement>,
    /// Every stretch the draft gained since it was told, whether it stops
    /// anything or not: a word put beside a chosen part stops nothing by itself.
    pub added: Vec<DraftStretch>,
    /// Whether the draft arranges anything otherwise than it was told.
    pub changed: bool,
    /// The records by which words of the draft have a new address since it was
    /// told: those of the publications that put them out.
    pub put_out: Vec<Record>,
}

// ── THE PAIRING ───────────────────────────────────────────────────────────

/// A run of words that both images arrange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Same {
    /// Where it stood.
    told: u64,
    /// Where it stands.
    now: u64,
    /// Its positions.
    width: u64,
}

/// Two images of a draft, paired.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Paired {
    /// The words both arrange, by where they stand now.
    same: Vec<Same>,
    /// V-spans of the later one that the earlier has not.
    added: Vec<(u64, u64)>,
    /// V-spans of the earlier one that the later has not.
    gone: Vec<(u64, u64)>,
}

/// One run of an image, its chain a number.
#[derive(Debug, Clone, Copy)]
struct Run {
    chain: usize,
    first: u64,
    width: u64,
    at: u64,
}

impl Run {
    fn reach(&self) -> u64 {
        self.first + self.width
    }
}

/// Returns an image's runs, each chain by its number in `chains`.
fn runs_of<'i>(image: &'i [ImageIspan], chains: &mut HashMap<&'i str, usize>) -> VecDeque<Run> {
    image
        .iter()
        .filter(|r| r.width > 0)
        .map(|r| {
            let next = chains.len();
            Run { chain: *chains.entry(r.prefix.as_str()).or_insert(next), first: r.first, width: r.width, at: r.ordinal }
        })
        .collect()
}

/// Pairs `told`, a draft's image, with `now`, a later one of it.
///
/// Every position of the later image is paired with a position of the earlier
/// one that holds the same address, each once, as long as there are any: so how
/// many positions are `added` turns on the addresses alone. Where an address
/// stands oftener than before, which of its places is the added one is told by
/// what stands around it: the common start and the common end are paired first,
/// then what lies between by the words that stand once in both, in their order.
///
/// **Cost.** What lies between is cut at both images' edges, chain by chain, and
/// sorted: `O(n log n)` for `n` pieces, where an ispan is one piece for each
/// edge inside it.
pub(crate) fn pair(told: &[ImageIspan], now: &[ImageIspan]) -> Paired {
    let mut chains = HashMap::new();
    let (mut before, mut after) = (runs_of(told, &mut chains), runs_of(now, &mut chains));
    let mut same: Vec<Same> = Vec::new();
    // The common start.
    while let (Some(a), Some(b)) = (before.front_mut(), after.front_mut()) {
        if (a.chain, a.first) != (b.chain, b.first) {
            break;
        }
        let width = a.width.min(b.width);
        same.push(Same { told: a.at, now: b.at, width });
        for (run, list) in [(*a, &mut before), (*b, &mut after)] {
            list.pop_front();
            if run.width > width {
                list.push_front(Run { first: run.first + width, width: run.width - width, at: run.at + width, ..run });
            }
        }
    }
    // The common end.
    while let (Some(a), Some(b)) = (before.back_mut(), after.back_mut()) {
        if (a.chain, a.reach()) != (b.chain, b.reach()) {
            break;
        }
        let width = a.width.min(b.width);
        same.push(Same { told: a.at + a.width - width, now: b.at + b.width - width, width });
        for (run, list) in [(*a, &mut before), (*b, &mut after)] {
            list.pop_back();
            if run.width > width {
                list.push_back(Run { width: run.width - width, ..run });
            }
        }
    }
    // What lies between, in pieces that are the same words or none of each other's.
    let mut edges: HashMap<usize, Vec<u64>> = HashMap::new();
    for run in before.iter().chain(&after) {
        edges.entry(run.chain).or_default().extend([run.first, run.reach()]);
    }
    for cuts in edges.values_mut() {
        cuts.sort_unstable();
        cuts.dedup();
    }
    let pieces = |runs: &VecDeque<Run>| -> Vec<Run> {
        let mut out = Vec::new();
        for run in runs {
            let cuts = &edges[&run.chain];
            let mut from = run.first;
            for &cut in cuts[cuts.partition_point(|cut| *cut <= run.first)..].iter().take_while(|cut| **cut <= run.reach()) {
                out.push(Run { first: from, width: cut - from, at: run.at + (from - run.first), ..*run });
                from = cut;
            }
        }
        out
    };
    let (before, after) = (pieces(&before), pieces(&after));
    let mut standing: HashMap<(usize, u64), Vec<usize>> = HashMap::new();
    for (k, piece) in before.iter().enumerate() {
        standing.entry((piece.chain, piece.first)).or_default().push(k);
    }
    let mut times: HashMap<(usize, u64), usize> = HashMap::new();
    for piece in &after {
        *times.entry((piece.chain, piece.first)).or_default() += 1;
    }
    let mut paired: Vec<Option<usize>> = vec![None; after.len()];
    let mut taken = vec![false; before.len()];
    // The pieces that stand once in both and in one order: the rest is told by
    // which of them it stands between.
    let once: Vec<(usize, usize)> = after.iter().enumerate().filter(|(_, piece)| times[&(piece.chain, piece.first)] == 1).filter_map(|(n, piece)| standing.get(&(piece.chain, piece.first)).filter(|at| at.len() == 1).map(|at| (at[0], n))).collect();
    let in_order = rising(&once);
    for &(t, n) in &in_order {
        paired[n] = Some(t);
        taken[t] = true;
    }
    let ends = in_order.iter().copied().chain(std::iter::once((before.len(), after.len())));
    let mut from = (0, 0);
    for (t_end, n_end) in ends {
        let mut cursor = from.0;
        for n in from.1..n_end {
            let Some(at) = standing.get(&(after[n].chain, after[n].first)) else { continue };
            let next = at[at.partition_point(|t| *t < cursor)..].iter().copied().find(|t| !taken[*t]).filter(|t| *t < t_end);
            if let Some(t) = next {
                paired[n] = Some(t);
                taken[t] = true;
                cursor = t + 1;
            }
        }
        from = (t_end + 1, n_end + 1);
    }
    // What is left stands elsewhere than it did, for as many as there were.
    let mut left: HashMap<(usize, u64), VecDeque<usize>> = standing.into_iter().map(|(key, at)| (key, at.into_iter().filter(|t| !taken[*t]).collect())).collect();
    for (n, piece) in after.iter().enumerate() {
        if paired[n].is_none() {
            paired[n] = left.get_mut(&(piece.chain, piece.first)).and_then(VecDeque::pop_front);
        }
    }
    same.extend(after.iter().zip(&paired).filter_map(|(piece, t)| t.map(|t| Same { told: before[t].at, now: piece.at, width: piece.width })));
    let added = after.iter().zip(&paired).filter(|(_, t)| t.is_none()).map(|(piece, _)| (piece.at, piece.width)).collect();
    let gone = left.into_values().flatten().map(|t| (before[t].at, before[t].width)).collect();
    Paired { same: joined(same), added: merged(added), gone: merged(gone) }
}

/// Returns the longest of `pairs`, sorted by their second member, whose first
/// members rise too.
fn rising(pairs: &[(usize, usize)]) -> Vec<(usize, usize)> {
    // The index that ends the shortest-ended run of each length, and what each
    // comes after.
    let mut ends: Vec<usize> = Vec::new();
    let mut after: Vec<Option<usize>> = Vec::with_capacity(pairs.len());
    for (k, pair) in pairs.iter().enumerate() {
        let at = ends.partition_point(|end| pairs[*end].0 < pair.0);
        after.push(at.checked_sub(1).map(|before| ends[before]));
        if at == ends.len() {
            ends.push(k);
        } else {
            ends[at] = k;
        }
    }
    let mut out = Vec::with_capacity(ends.len());
    let mut at = ends.last().copied();
    while let Some(k) = at {
        out.push(pairs[k]);
        at = after[k];
    }
    out.reverse();
    out
}

/// Returns `same` by where each run stands now, those that go on joined.
fn joined(mut same: Vec<Same>) -> Vec<Same> {
    same.sort_unstable_by_key(|s| s.now);
    let mut out: Vec<Same> = Vec::with_capacity(same.len());
    for s in same {
        match out.last_mut() {
            Some(last) if last.now + last.width == s.now && last.told + last.width == s.told => last.width += s.width,
            _ => out.push(s),
        }
    }
    out
}

impl Paired {
    /// Returns the paired words by where they stood.
    fn by_told(&self) -> Vec<Same> {
        let mut same = self.same.clone();
        same.sort_unstable_by_key(|s| s.told);
        same
    }

    /// Returns where the words of the V-span `now` stood, where every one of
    /// them stood in the earlier image, and there in one run.
    fn told_of(&self, now: (u64, u64)) -> Option<(u64, u64)> {
        let at = self.same.partition_point(|s| s.now <= now.0).checked_sub(1)?;
        let s = &self.same[at];
        (now.0 + now.1 <= s.now + s.width).then(|| (s.told + (now.0 - s.now), now.1))
    }
}

/// Returns where the words of `spans`, V-spans of the earlier image, stand now:
/// `by_told` is [`Paired::by_told`]'s.
fn now_of(by_told: &[Same], spans: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for &span in spans {
        let from = by_told.partition_point(|s| s.told + s.width <= span.0);
        for s in by_told[from..].iter().take_while(|s| s.told < span.0 + span.1) {
            out.extend(overlap((s.told, s.width), span).map(|(at, width)| (s.now + (at - s.told), width)));
        }
    }
    merged(out)
}

/// Returns the overlap of two V-spans.
fn overlap(a: (u64, u64), b: (u64, u64)) -> Option<(u64, u64)> {
    let (from, to) = (a.0.max(b.0), (a.0 + a.1).min(b.0 + b.1));
    (from < to).then(|| (from, to - from))
}

/// Returns `spans` less every position of `cut`, both lists of V-spans.
fn less(spans: &[(u64, u64)], cut: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let cut = merged(cut.to_vec());
    let mut out = Vec::new();
    for &(from, width) in spans {
        let (mut at, end) = (from, from + width);
        for &(c_from, c_width) in &cut[cut.partition_point(|(c, w)| c + w <= from)..] {
            if c_from >= end {
                break;
            }
            if c_from > at {
                out.push((at, c_from - at));
            }
            at = at.max(c_from + c_width);
        }
        if at < end {
            out.push((at, end - at));
        }
    }
    out
}

/// Returns what `image` arranges over `spans`, each ispan at its own ordinal.
fn over(image: &[ImageIspan], spans: &[(u64, u64)]) -> Vec<ImageIspan> {
    let mut out = Vec::new();
    for &span in spans {
        let from = image.partition_point(|r| r.ordinal + r.width <= span.0);
        for r in image[from..].iter().take_while(|r| r.ordinal < span.0 + span.1) {
            if let Some((at, width)) = overlap((r.ordinal, r.width), span) {
                out.push(ImageIspan { prefix: r.prefix.clone(), first: r.first + (at - r.ordinal), width, ordinal: at });
            }
        }
    }
    out
}

/// Returns `spans` of `image` as they are told: each run of one document's words,
/// where it stands and that document.
fn stretches(image: &[ImageIspan], spans: &[(u64, u64)]) -> Vec<DraftStretch> {
    let mut out: Vec<DraftStretch> = Vec::new();
    for r in over(image, spans) {
        let Some(origin) = document_of(&format!("{}.{}", r.prefix, r.first)).and_then(|d| parse_address(&d)) else { continue };
        match out.last_mut() {
            Some(last) if last.ordinal + last.width == r.ordinal && last.origin == origin => last.width += r.width,
            _ => out.push(DraftStretch { ordinal: r.ordinal, width: r.width, origin }),
        }
    }
    out
}

/// Returns `image` with every word that one of `records` names under the address
/// it was published at, each where it stands.
fn as_published(image: &[ImageIspan], records: &[Record]) -> Vec<ImageIspan> {
    let mut by_chain: BTreeMap<&str, Vec<&Record>> = BTreeMap::new();
    for record in records {
        by_chain.entry(record.from.chain.as_str()).or_default().push(record);
    }
    for list in by_chain.values_mut() {
        list.sort_by_key(|record| record.from.first);
    }
    let mut out = Vec::with_capacity(image.len());
    for r in image {
        let reach = r.first + r.width;
        let mut from = r.first;
        let mut push = |prefix: &str, first: u64, from: u64, to: u64| {
            if from < to {
                out.push(ImageIspan { prefix: prefix.to_string(), first, width: to - from, ordinal: r.ordinal + (from - r.first) });
            }
        };
        // A word is published once by any draft, so the records' spans of one
        // chain do not lie across each other.
        let on_chain = by_chain.get(r.prefix.as_str()).map_or(&[][..], Vec::as_slice);
        let first = on_chain.partition_point(|record| record.from.reach() <= r.first);
        for record in on_chain[first..].iter().take_while(|record| record.from.first < reach) {
            let Some((lo, hi)) = record.from.overlap(&r.prefix, from, reach) else { continue };
            push(&r.prefix, from, from, lo);
            push(&record.to.chain, record.to.first + (lo - record.from.first), lo, hi);
            from = hi;
        }
        push(&r.prefix, from, from, reach);
    }
    out
}

/// Returns `ispans`, a list in order, as the image of a document that arranges
/// them alone.
pub(crate) fn image_of(ispans: &[Ispan]) -> Vec<ImageIspan> {
    let mut at = 1;
    ispans
        .iter()
        .map(|ispan| {
            let ordinal = at;
            at += ispan.width;
            ImageIspan { prefix: ispan.chain(), first: ispan.i_start, width: ispan.width, ordinal }
        })
        .collect()
}

/// Returns an image's ispans as a selection of all of it.
///
/// # Errors
///
/// [`Fault::Shape`] at a chain that is no document's.
pub(crate) fn whole_of(image: &[ImageIspan]) -> Result<Vec<Ispan>, Fault> {
    image
        .iter()
        .map(|r| {
            let origin = document_of(&format!("{}.{}", r.prefix, r.first)).and_then(|d| parse_address(&d));
            let origin = origin.ok_or_else(|| Fault::Shape { op: "image".to_string(), body: format!("{} is no document's content", r.prefix) })?;
            Ok(Ispan::new(origin, r.first, r.width))
        })
        .collect()
}

/// Returns the V-spans that a selection stands at, as its ispans are placed.
fn standing_at(selection: &[Ispan], placed: &[Placement]) -> Vec<(u64, u64)> {
    merged(selection.iter().zip(placed).flat_map(|(ispan, placement)| spans_of(ispan, placement)).collect())
}

/// Returns the V-spans one placed ispan stands at.
fn spans_of(ispan: &Ispan, placement: &Placement) -> Vec<(u64, u64)> {
    match placement {
        Placement::Whole { ordinal } => vec![(*ordinal, ispan.width)],
        Placement::Places(ordinals) => ordinals.iter().map(|at| (*at, ispan.width)).collect(),
        Placement::Split(pieces) => pieces.iter().map(|(at, _, width)| (*at, *width)).collect(),
        Placement::Absent => Vec::new(),
    }
}

/// Returns which words of the draft were not chosen, where a part of it was:
/// every stretch that no ispan of the selection stands at, as `e` read it.
///
/// Words that were chosen and that an answer left out or kept private are none of
/// them, and neither are a merge's records among the chosen words: each is told
/// as what it is.
pub fn not_chosen(inputs: &Inputs, e: &Enumeration) -> Vec<DraftStretch> {
    stretches(&e.image, &less(&whole_span(&e.image), &standing_at(&inputs.selection, &e.placed)))
}

/// Returns the one V-span an image covers.
fn whole_span(image: &[ImageIspan]) -> Vec<(u64, u64)> {
    merged(image.iter().map(|r| (r.ordinal, r.width)).collect())
}

// ── THE LOOK ──────────────────────────────────────────────────────────────

/// Reads the draft whole and takes all of it as the selection, by one read, and
/// enumerates over it: the first enumeration of a publication of a whole draft.
///
/// It answers the inputs with that selection beside the enumeration.
///
/// # Errors
///
/// [`super::enumerate()`]'s, but that a draft arranges its own words whole.
pub fn enumerate_whole(p: &Publisher<'_>, inputs: &Inputs) -> Result<(Inputs, Enumeration), Fault> {
    let door = Door::new(p.board, p.token);
    let read = read_drafts(&door, inputs)?;
    let inputs = Inputs { selection: whole_of(&read.image)?, ..inputs.clone() };
    let placed = in_place(&read.image);
    let enumeration = enumerate_over(&door, p, &inputs, read, placed, None)?;
    Ok((inputs, enumeration))
}

/// Returns each ispan of an image placed where it stands.
fn in_place(image: &[ImageIspan]) -> Vec<Placement> {
    image.iter().map(|r| Placement::Whole { ordinal: r.ordinal }).collect()
}

/// Reads a draft again that was told as `first` read it, and says what is to be
/// told now (the module's doc).
///
/// `first` and `first_panel` are the enumeration and the panel that the
/// publisher holds, composed under the answers they stand under; `inputs` are
/// the publication's, on the base and the claim as they stand now; `brought` is,
/// at the landing of a merge, the merged words as the merge put them, none of
/// which is told as added.
///
/// The answers stay with their words. The base's standing and the merge marker
/// are the caller's to read and to add, as at [`super::reread()`].
///
/// # Errors
///
/// [`super::reread()`]'s, and those of the reads that say which added words are
/// old ones under a new address and which are a merge's records.
pub fn look_again(p: &Publisher<'_>, inputs: &Inputs, asked: Asked, first: &Enumeration, first_panel: &Panel, brought: Option<&[Ispan]>) -> Result<Look, Fault> {
    let door = Door::new(p.board, p.token);
    let read = read_drafts(&door, inputs)?;
    let image = read.image.clone();
    let changed = image != first.image;
    let (records, paired) = if changed { paired_through(&door, &inputs.draft, &first.image, &image)? } else { (Vec::new(), pair(&first.image, &image)) };
    let put_out = records.iter().filter(|r| touches(&first.image, &r.from.chain, r.from.first, r.from.reach())).cloned().collect::<Vec<_>>();

    // The selection. A draft that was emptied keeps the ispans it had, each of
    // which is told absent: no version of nothing is built.
    let again = matches!(asked, Asked::Whole { again: true });
    let whole = matches!(asked, Asked::Whole { .. });
    let retaken = whole && (again || changed) && !image.is_empty();
    let inputs = &match asked {
        Asked::Part { based: true } if !put_out.is_empty() => Inputs { selection: followed(&inputs.selection, first, &image, &paired), ..inputs.clone() },
        _ => inputs.clone(),
    };
    let held = place_again(&image, &inputs.selection, first, true, &mut |_| {});
    let held = match asked {
        Asked::Whole { .. } if put_out.is_empty() => held,
        Asked::Whole { .. } => as_published_since(&inputs.selection, held, first, &paired),
        Asked::Part { .. } => as_chosen(&inputs.selection, held, first, &image, &paired),
    };
    let inputs = if retaken { Inputs { selection: whole_of(&image)?, ..inputs.clone() } } else { inputs.clone() };
    let placed = if retaken { in_place(&image) } else { held.clone() };
    let read = enumerate_over(&door, p, &inputs, read, placed, first.base.as_ref())?;
    let answers = if retaken { answers_by_place(first, &read.windows, &paired) } else { first.answers_onto(&read.windows) };
    let enumeration = read.composed(&inputs, &answers, &first.left_out);
    let panel = panel_with(&door, p, &inputs, &enumeration)?;

    // What is told: the links and the marks, the places, the parts' naming, and
    // what was added.
    let mut told = moved_links(first, first_panel, &enumeration, &panel);
    if !(retaken && again) {
        told.selection = first.placed.iter().zip(&held).enumerate().filter(|(_, (a, b))| a != b).map(|(k, (_, b))| (k, b.clone())).collect();
    }
    told.parts = if retaken { renamed_by_place(first, &enumeration.windows, &paired) } else { first.renamed(&enumeration.windows) };
    let mut added = match brought {
        Some(brought) => beyond(&as_published(&first.image, &records), &as_published(&image_of(brought), &records), &as_published(&image, &records)),
        None => paired.added.clone(),
    };
    if !whole {
        added = less(&added, &standing_at(&inputs.selection, &enumeration.placed));
    }
    if !added.is_empty() {
        added = less(&added, &records_among(&door, &inputs, &image, &added)?);
    }
    let among = || {
        let chosen = standing_at(&inputs.selection, &enumeration.placed);
        let (Some(first), Some(last)) = (chosen.first(), chosen.last()) else { return false };
        added.iter().any(|(at, width)| *at > first.0 && at + width < last.0 + last.1)
    };
    let gained = stretches(&image, &added);
    if whole || told.says_something() || among() {
        told.added.clone_from(&gained);
    }
    if retaken && !same_windows(&first.windows, &enumeration.windows) {
        told.windows = enumeration.windows.clone();
    }
    let restatement = told.says_something().then_some(told);
    Ok(Look { inputs, enumeration, panel, restatement, added: gained, changed, put_out })
}

/// Returns whether `image` arranges a word of `[first, reach)` on `chain`.
fn touches(image: &[ImageIspan], chain: &str, first: u64, reach: u64) -> bool {
    image.iter().any(|r| r.prefix == chain && r.first < reach && first < r.first + r.width)
}

/// Pairs two images of a draft, each word that was published since under the one
/// address it was published at, and answers the records that say so.
///
/// The records are read only where words are gone and others stand that were not
/// there: no publication puts a draft onto its words without both.
///
/// # Errors
///
/// The reads' faults.
fn paired_through(door: &Door<'_>, draft: &Address, told: &[ImageIspan], now: &[ImageIspan]) -> Result<(Vec<Record>, Paired), Fault> {
    let paired = pair(told, now);
    if paired.added.is_empty() || paired.gone.is_empty() {
        return Ok((Vec::new(), paired));
    }
    let (came, went) = (over(now, &paired.added), over(told, &paired.gone));
    let records = records_between(door, draft, &came, &went)?;
    if records.is_empty() {
        return Ok((records, paired));
    }
    let paired = pair(&as_published(told, &records), &as_published(now, &records));
    Ok((records, paired))
}

/// Reads the records that name words of `went` as published where words of `came`
/// stand, or the other way about: an old address that a second device, or an
/// undo, put back.
///
/// Each is read in the account its home lies in, as the read-through reads one:
/// the board lets nobody else write it.
fn records_between(door: &Door<'_>, draft: &Address, came: &[ImageIspan], went: &[ImageIspan]) -> Result<Vec<Record>, Fault> {
    door.step("since");
    let subtype = frames::unit_span(T_CORRESPONDENCE).as_array().cloned().unwrap_or_default();
    let spans: Vec<Value> = came.iter().map(|r| frames::i_span(&format!("{}.{}", r.prefix, r.first), r.width)).collect();
    let mut hits: Vec<String> = Vec::new();
    for chunk in spans.chunks(MAX_WIRE_LIST) {
        for frame in [frames::find_links_four(Slot::Any, Slot::Any, Slot::Spans(chunk), Slot::Spans(&subtype)), frames::find_links_four(Slot::Any, Slot::Spans(chunk), Slot::Any, Slot::Spans(&subtype))] {
            hits.extend(door.addrs(&draft.to_string(), &frame)?);
        }
    }
    door.prefetch_links(&hits)?;
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut records = Vec::new();
    for hit in &hits {
        if !seen.insert(hit) {
            continue;
        }
        let Some(owner) = home_of_link(hit).and_then(account_of) else { continue };
        let Some(record) = read_record_as(door, &owner, hit)? else { continue };
        let (from, to) = (&record.from, &record.to);
        let names = |a: &[ImageIspan], b: &[ImageIspan]| touches(a, &from.chain, from.first, from.reach()) && touches(b, &to.chain, to.first, to.reach());
        if names(went, came) || names(came, went) {
            records.push(record);
        }
    }
    Ok(records)
}

/// Returns a chosen part's ispans, each whose words have a new address since
/// under that address, where they stand in one ispan of the draft still.
fn followed(selection: &[Ispan], first: &Enumeration, image: &[ImageIspan], paired: &Paired) -> Vec<Ispan> {
    let by_told = paired.by_told();
    let now = |k: usize, ispan: &Ispan| {
        let placement = first.placed.get(k)?;
        match &over(image, &now_of(&by_told, &spans_of(ispan, placement)))[..] {
            [stands] if stands.width == ispan.width => whole_of(std::slice::from_ref(stands)).ok()?.pop(),
            _ => None,
        }
    };
    selection.iter().enumerate().map(|(k, ispan)| now(k, ispan).unwrap_or_else(|| ispan.clone())).collect()
}

/// Returns a whole draft's held ispans as they are told to stand: `placed` where
/// their addresses do, but that one whose words have a new address since is told
/// where those words stand, and not as gone.
fn as_published_since(selection: &[Ispan], placed: Vec<Placement>, first: &Enumeration, paired: &Paired) -> Vec<Placement> {
    let by_told = paired.by_told();
    let at = |k: usize, placement: Placement| {
        let (Some(ispan), Some(before)) = (selection.get(k), first.placed.get(k)) else { return placement };
        match (&placement, before, &now_of(&by_told, &spans_of(ispan, before))[..]) {
            (Placement::Split(_) | Placement::Absent, Placement::Whole { .. }, [(ordinal, width)]) if *width == ispan.width => Placement::Whole { ordinal: *ordinal },
            _ => placement,
        }
    };
    placed.into_iter().enumerate().map(|(k, placement)| at(k, placement)).collect()
}

/// Returns where a chosen part's ispans stand: each where the words that were
/// chosen do, by the pairing, and at each place that it came to stand at whole
/// since, which `placed`, the places of its addresses, has.
///
/// Words that `image` holds under another address than the ispan's stand in it no
/// longer: what goes out is placed by the ispan's own.
fn as_chosen(selection: &[Ispan], placed: Vec<Placement>, first: &Enumeration, image: &[ImageIspan], paired: &Paired) -> Vec<Placement> {
    let by_told = paired.by_told();
    let holds = |ispan: &Ispan, &(at, i_first, _): &(u64, u64, u64)| image.get(image.partition_point(|r| r.ordinal + r.width <= at)).is_some_and(|r| r.first + (at - r.ordinal) == i_first && r.prefix == ispan.chain());
    let at = |k: usize, placement: Placement| {
        let (Some(ispan), Some(before)) = (selection.get(k), first.placed.get(k)) else { return placement };
        let mut pieces: Vec<(u64, u64, u64)> = Vec::new();
        for (from, i_first, width) in pieces_of(ispan, before) {
            let start = by_told.partition_point(|s| s.told + s.width <= from);
            for s in by_told[start..].iter().take_while(|s| s.told < from + width) {
                pieces.extend(overlap((s.told, s.width), (from, width)).map(|(told, width)| (s.now + (told - s.told), i_first + (told - from), width)));
            }
        }
        pieces.retain(|piece| holds(ispan, piece));
        pieces.sort_unstable();
        if pieces.iter().any(|(.., width)| *width != ispan.width) {
            return Placement::Split(pieces);
        }
        let since = |at: &u64| less(&[(*at, ispan.width)], &paired.added).is_empty();
        let mut places: Vec<u64> = pieces.iter().map(|(at, ..)| *at).chain(spans_of(ispan, &placement).into_iter().filter(|(_, width)| *width == ispan.width).map(|(at, _)| at).filter(since)).collect();
        places.sort_unstable();
        places.dedup();
        match places[..] {
            [] => Placement::Absent,
            [ordinal] => Placement::Whole { ordinal },
            _ => Placement::Places(places),
        }
    };
    placed.into_iter().enumerate().map(|(k, placement)| at(k, placement)).collect()
}

/// Returns the pieces one placed ispan stands in: where, by which of its
/// addresses, and how wide.
fn pieces_of(ispan: &Ispan, placement: &Placement) -> Vec<(u64, u64, u64)> {
    match placement {
        Placement::Split(pieces) => pieces.clone(),
        placement => spans_of(ispan, placement).into_iter().map(|(at, width)| (at, ispan.i_start, width)).collect(),
    }
}

/// Returns the V-spans of `now` that hold neither what `brought` brought nor what
/// stood in `told`.
///
/// A word counts as often as the oftener of the two arranges it: `brought` took
/// the draft's place, so what it brought is not added to what was told.
fn beyond(told: &[ImageIspan], brought: &[ImageIspan], now: &[ImageIspan]) -> Vec<(u64, u64)> {
    let since = pair(brought, now).added;
    let before = over(told, &pair(told, brought).gone);
    pair(&before, &over(now, &since)).added
}

/// Returns the V-spans among `spans` that hold a merge's record.
///
/// Only a draft that the publication names is read for them: no publication
/// carries one, and the enumeration cuts them out of the selection.
fn records_among(door: &Door<'_>, inputs: &Inputs, image: &[ImageIspan], spans: &[(u64, u64)]) -> Result<Vec<(u64, u64)>, Fault> {
    door.step("since");
    let draft = inputs.draft.to_string();
    let mut out = Vec::new();
    for stretch in stretches(image, spans).iter().filter(|stretch| inputs.is_named_draft(&stretch.origin)) {
        out.extend(door.atoms(&draft, stretch.ordinal, stretch.width)?.iter().filter(|(_, bytes)| is_merge_record(bytes)).map(|(at, _)| (*at, 1)));
    }
    Ok(out)
}

// ── THE ANSWERS, BY THEIR WORDS ───────────────────────────────────────────

/// Returns the part of `before`'s windows that held every word `part` holds, by
/// where the words stood, with its key.
fn part_before<'e>(before: &'e Enumeration, part: &Part, paired: &Paired) -> Option<(PartKey, &'e Part)> {
    let (at, width) = paired.told_of((part.ordinal, part.span.width))?;
    before.windows.iter().flat_map(|w| w.parts.iter().enumerate().map(move |(k, held)| (w.key(k), held))).find(|(_, held)| held.ordinal <= at && at + width <= held.ordinal + held.span.width)
}

/// Returns the answers that `first` stands under, each at the part of `now` that
/// holds its words and no others.
///
/// A part that was named since is asked again unless its answer left it out, and
/// so is one that holds a word beside those the answer was given for.
fn answers_by_place(first: &Enumeration, now: &[Window], paired: &Paired) -> BTreeMap<PartKey, Answer> {
    let mut out = BTreeMap::new();
    for window in now {
        for (k, part) in window.parts.iter().enumerate() {
            let Some((key, held)) = part_before(first, part, paired) else { continue };
            let Some(answer) = first.answers.get(&key).copied().filter(|answer| held.admits(*answer)) else { continue };
            let alike = held.record.as_ref().map(|r| &r.link) == part.record.as_ref().map(|r| &r.link);
            if (alike || answer == Answer::Drop) && part.admits(answer) {
                out.insert(window.key(k), answer);
            }
        }
    }
    out
}

/// Returns each part of `now` whose naming differs from what it was where its
/// words stood, with the record that names it now.
fn renamed_by_place(first: &Enumeration, now: &[Window], paired: &Paired) -> Vec<(PartKey, Option<Address>)> {
    let naming = |part: &Part| part.record.as_ref().map(|r| r.link.clone());
    let parts = now.iter().flat_map(|w| w.parts.iter().enumerate().map(move |(k, part)| (w.key(k), part)));
    parts.filter_map(|(key, part)| part_before(first, part, paired).filter(|(_, held)| naming(held) != naming(part)).map(|_| (key, naming(part)))).collect()
}

/// Returns whether two reads' windows ask for the same answers under the same
/// numbers.
fn same_windows(before: &[Window], now: &[Window]) -> bool {
    let asked = |windows: &[Window]| -> Vec<(PartKey, String, u64, u64)> { windows.iter().flat_map(|w| w.parts.iter().enumerate().map(move |(k, part)| (w.key(k), part.span.chain.clone(), part.span.first, part.span.width))).collect() };
    asked(before) == asked(now)
}

// ── ANOTHER PUBLICATION ───────────────────────────────────────────────────

/// Returns the version that `record`'s publication made, where the feed still
/// says so.
///
/// # Errors
///
/// The read's faults.
pub fn member_of(p: &Publisher<'_>, record: &Record) -> Result<Option<Address>, Fault> {
    let door = Door::new(p.board, p.token);
    let (Some(at), Some(document)) = (record.at, record.to.document()) else { return Ok(None) };
    member_at(&door, p, &document, at)
}

/// Returns the version that `draft`'s own newest publication made, where it was
/// made past the position `since`.
///
/// It is the draft's recorded base, which each of its publications moves to the
/// version it made (CLIENT-2289), so a first publication whose answer was lost is
/// found whatever became of the draft's words.
///
/// # Errors
///
/// The reads' faults.
pub fn published_since(p: &Publisher<'_>, draft: &Address, since: u64) -> Result<Option<Address>, Fault> {
    let door = Door::new(p.board, p.token);
    door.step("since");
    let Some(base) = door.metadata(&draft.to_string())?.base else { return Ok(None) };
    let made = door.metadata(&base)?.at;
    Ok(parse_address(&base).filter(|_| made.is_some_and(|made| made > since)))
}

/// A version held against a draft: what the draft holds beyond it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beyond {
    /// The version's image, whole.
    image: Vec<ImageIspan>,
}

impl Beyond {
    /// Reads `member` whole.
    ///
    /// # Errors
    ///
    /// The reads' faults.
    pub fn of(p: &Publisher<'_>, member: &Address) -> Result<Beyond, Fault> {
        let door = Door::new(p.board, p.token);
        door.step("since");
        let member = member.to_string();
        let extent = door.extent(&member)?;
        Ok(Beyond { image: door.image(&member, 1, extent)? })
    }

    /// Returns the stretches of the draft that the version does not hold.
    pub fn lacks(&self, e: &Enumeration) -> Vec<DraftStretch> {
        stretches(&e.image, &pair(&self.image, &e.image).added)
    }

    /// Returns whether the draft says nothing that the version does not: each of
    /// its words stands there, in one order, and nothing that its own base holds
    /// was taken out of it alone.
    pub fn says_it_all(&self, e: &Enumeration) -> bool {
        let paired = pair(&self.image, &e.image);
        let in_order = paired.same.windows(2).all(|two| two[0].told < two[1].told);
        let taken_out = || {
            let left = over(&self.image, &paired.gone);
            e.base.as_ref().is_some_and(|base| left.iter().any(|r| touches(&base.image, &r.prefix, r.first, r.first + r.width)))
        };
        paired.added.is_empty() && in_order && !taken_out()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An image over one chain, each ispan `(first, width)`, end to end.
    fn image(ispans: &[(u64, u64)]) -> Vec<ImageIspan> {
        image_of(&ispans.iter().map(|&(first, width)| Ispan::new(parse_address("1.0.1.0.64").unwrap(), first, width)).collect::<Vec<_>>())
    }

    /// The addresses an image arranges, position by position.
    fn addresses(image: &[ImageIspan]) -> Vec<u64> {
        image.iter().flat_map(|r| r.first..r.first + r.width).collect()
    }

    /// How many words were added turns on the addresses alone, and each word is
    /// paired with one of its own: over every way that some hundreds of drafts, each
    /// cut from a few addresses so that most stand more than once, become another.
    /// The pairing is held against the count of each address, which is what the
    /// promise is made of.
    #[test]
    fn every_word_is_paired_with_one_of_its_own_and_the_rest_are_added() {
        let mut seed = 7u64;
        let mut next = |below: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % below
        };
        let mut draft = || image(&(0..1 + next(6)).map(|_| (1 + next(9), 1 + next(5))).collect::<Vec<_>>());
        for _ in 0..800 {
            let (told, now) = (draft(), draft());
            let paired = pair(&told, &now);
            let (before, after) = (addresses(&told), addresses(&now));
            let at = |from: u64| from as usize - 1;
            for s in &paired.same {
                assert_eq!(before[at(s.told)..at(s.told + s.width)], after[at(s.now)..at(s.now + s.width)], "{told:?} {now:?}: {paired:?}");
            }
            let covered = |spans: &mut dyn Iterator<Item = (u64, u64)>| {
                let mut positions: Vec<u64> = spans.flat_map(|(from, width)| from..from + width).collect();
                positions.sort_unstable();
                positions
            };
            let whole = |words: &[u64]| (1..=words.len() as u64).collect::<Vec<_>>();
            assert_eq!(covered(&mut paired.same.iter().map(|s| (s.now, s.width)).chain(paired.added.iter().copied())), whole(&after), "each word now, once");
            assert_eq!(covered(&mut paired.same.iter().map(|s| (s.told, s.width)).chain(paired.gone.iter().copied())), whole(&before), "each word then, once");
            for address in 1..=14 {
                let times = |words: &[u64]| words.iter().filter(|word| **word == address).count();
                let gained = paired.added.iter().flat_map(|(from, width)| *from..from + width).filter(|p| after[at(*p)] == address).count();
                assert_eq!(gained, times(&after).saturating_sub(times(&before)), "{told:?} {now:?}: {paired:?}");
            }
        }
    }

    /// Of a word that stands oftener than before, the place that is named is the one
    /// that was put there: told by what stands around it, with other words put in at
    /// the same time.
    #[test]
    fn a_second_copy_is_named_where_it_was_put() {
        let told = image(&[(1, 20)]);
        for (now, added) in [
            (vec![(5, 4), (1, 20), (30, 3)], vec![(1, 4), (25, 3)]),
            (vec![(30, 3), (1, 20), (5, 4)], vec![(1, 3), (24, 4)]),
            (vec![(30, 2), (1, 10), (5, 4), (11, 10), (40, 2)], vec![(1, 2), (13, 4), (27, 2)]),
        ] {
            assert_eq!(pair(&told, &image(&now)).added, added, "{now:?}");
        }
    }

    /// What a merge brought is none of what was put in beside it, however often it
    /// stands, and neither is a word that was told before and that the merge took out.
    #[test]
    fn what_a_merge_brought_is_not_beyond_it() {
        let (told, brought) = (image(&[(1, 10), (50, 2)]), image(&[(1, 5), (30, 4), (6, 5)]));
        assert_eq!(beyond(&told, &brought, &brought), []);
        assert_eq!(beyond(&told, &brought, &image(&[(1, 5), (30, 4), (6, 5), (50, 2), (60, 3)])), [(17, 3)]);
        assert_eq!(beyond(&told, &brought, &image(&[(30, 4), (1, 5), (30, 4), (6, 5)])).iter().map(|(_, width)| width).sum::<u64>(), 4);
    }
}
