//! THE SHOT's WINDOW PARTS — what the merge's one shot answers at a window
//! of the merged list (the merge record's §1.5).
//!
//! The merge lands on the trunk with one shot from the head, and it writes
//! no draft first, so its window ispans are found here and composed through
//! the publication family's one core ([`parts`](crate::publication::parts)):
//! each `Family::Window` origin's state read once, a published origin not
//! asked, every other origin's records read, its ispans cut into parts at
//! their edges, each part's answer composed. The caller gives its answers
//! ([`Answers`]) by the key a person reads — a part a record names by the
//! version that publishes its words, ⟨E.j⟩ ([`WindowPart::version`]), any
//! other part by its origin — and no answer is composed for it: with a part
//! unanswered, or an answer that fits nothing, the step refuses before the
//! landing's first write, every part named whole
//! ([`Refusal::WindowPartsOwed`]). The refusal is final in meaning and the
//! same for every caller: `skep merge --publish`, the shell's `merge.land`
//! through [`owed_parts`], and an agent's merge tool once one lands.
//!
//! **What the step reads** (the reads of §1.5 in their order): one
//! `doc_metadata` per distinct window origin at the head, other than a draft
//! the landing names, whose words the shot re-mints; each unpublished
//! origin's records in that origin's own account (`Record::of`), read once
//! over every ispan of M that windows it, a window onto another account's
//! origin among them, none where the origin answers `withheld`, since a
//! registered private document this merger may not read gives up no words
//! and no records; the feed row of each record's commit for the version it
//! names; the first and last words of each part the refusal or the
//! acknowledgment says, read together, a part of a withheld origin saying
//! none with no read; and the records of the draft side's own words, over
//! M's draft-native ispans (the twins, below).
//!
//! **Where a part stands.** A part's own place is its M-ordinal. The words
//! it stands after are read off M, the merged text, since the shot lands in
//! no draft; at the draft landing [`owed_parts`] reads them off the draft.
//!
//! **The re-read.** Just before the send the records are read again
//! ([`recheck`]): a part named, un-named or named by another record since
//! its answer was given, whose answer does not carry ([`answers_onto`]), is
//! refused again with nothing published (PUB-3.108). A leave-out carries.
//!
//! **The answered list** ([`applied`]). What a composition places, what the
//! read-first compares a member with and what a record's verification
//! recomputes are one function of M and the recorded answers, so a landing
//! whose parts were answered reads as landed and verifies `Equal`. A part
//! kept private stays in M's own words, a part windowed becomes the words
//! its record names — the document's own when they lie in its chain, whose
//! bytes the shot signs by value, read through the window's own span — and
//! a part left out is gone.
//!
//! **The draft's kept places** ([`kept_places`]; wire.md §The publish shot
//! and head-float, the kept places). A shot that renders a draft side sends
//! beside each ispan of the draft's words the place the draft holds it at, so
//! the one commit re-windows the draft onto the published words and leaves it
//! showing none of them as its own (the link-sets design §5.7 (viii); B3-S11
//! P5). The ispans that take a place are the draft's own words the shot
//! re-mints and a part answered by its counterpart, whose words the draft
//! holds as a window ([`AnsweredIspan::takes_a_place`]); the trunk's words, a
//! plain window and a part kept private take none, as the board refuses a
//! place beside them (`stray_place_unrecorded`). The places are read off the
//! draft's own image as the composition read it — at the head inside its
//! fences, or as of the draft's named position — never another side's, so
//! M's coalescing is undone where the draft cuts an ispan: one ispan of
//! M the draft holds at two places goes out as two, each at its own place,
//! and no place is named twice. What the draft does not arrange takes none.
//!
//! **What the base carries** ([`carried`]; PUB-6.24). The board's source
//! gate consults no origin for an ispan the shot's base already arranges, so
//! the words a `withheld` at the shot refuses ([`Refusal::WindowWithheld`])
//! are never such an ispan's: the head's image, as the composition read it —
//! at the head inside its fences, or as of the draft's named position — is
//! judged as the board judges the base, its ispans on one chain joined where
//! they overlap or abut.
//!
//! **The twins** (PUB-3.9, the twin fence; wire.md §The publish shot and
//! head-float; the link-sets design §5.5, §5.7). A draft side's word a
//! correspondence record already names as published would be refused
//! `already_published` if sent as new, so it is not: after the window parts
//! are answered the step reads the draft's records over M's draft-native
//! ispans — the fence's own read ([`records_of`]) — and cuts each ispan by
//! them, as the publication family's pre-check does ([`recompose`]). A piece
//! a record covers goes by reference to the record's `to`, the place of its
//! words in the draft beside it, so the one commit re-windows the draft
//! there through the record; a piece no record covers stays the draft's own
//! words. Each twin is carried as an answer windowed to its counterpart, so
//! the list [`applied`] gives and the list a record's verification
//! recomputes agree, wherever the `to` lies. No caller answers it: it is
//! read afresh at every call and is in neither the shot's text
//! ([`ShotParts::text`]) nor its acknowledgment, since a retry after the
//! shot landed finds the shot's own records and must still spell the ids
//! its first call spelled. A publication landing between that read and the
//! send is met by [`retwin`], which reads the records again.
//!
//! The merged list's words are the person's document's, and every word a
//! refusal says comes back as data (SP-10); the program that embeds this
//! library says them, rendered inert (SP-15).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::Value;
use skep_address::Address;

use crate::address::{account_of, parse_address};
use crate::board::answers::ImageIspan;
use crate::board::frames::{self, Slot};
use crate::halt::Halt;
use crate::publication::enumerate::read_record_as;
use crate::publication::landed::recompose;
use crate::publication::parts::{composed_parts, origin_state, parts_of, OriginState};
use crate::publication::parts::{first_origins, in_tree_records};
use crate::publication::{self, answers_onto, compose_part, owned_by, renamed, tree_records, Door, Fault, StoredIspan, OriginAnswer as Answer, OwedAnswer, PartComposition, PartKey, Publisher, Record, Window, MAX_WIRE_LIST};
use crate::unsealed::{self, Goes, Passage};

use super::compose::{Item, PlacedIspan, Ispan, SideIx};
use super::land::{own_fault_face, Merger, Writer};
use super::reads::{content_prefix, records_of, session_ended, values_for, values_of, Family, Merged, Refusal, Side};
use super::record::{choices_text, PartAnswer, RecordedAnswer};
use super::told;

/// The positions read for a part's first words, or for the words before it.
const WORDS_READ: u64 = 64;

/// The most words a passage's first words hold.
const WORDS_SHOWN: usize = 8;

/// The most characters a passage's words are cut to.
const WORDS_BOUND: usize = 200;

/// The caller's answers at a shot's window parts (the merge record's §7).
///
/// Each answer is keyed by what the person reads: a part a record names by
/// the version that publishes its words (⟨E.j⟩), any other part by its
/// origin. No answer stands for "all", and none is given for the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answers {
    /// Window the published words a record names: by ⟨E.j⟩.
    pub window: Vec<Address>,
    /// Leave the words out: by ⟨E.j⟩ where a record names them, by ⟨origin⟩
    /// where none does.
    pub leave_out: Vec<Address>,
    /// Keep the words behind a placeholder: by ⟨origin⟩.
    pub keep_private: Vec<Address>,
}

/// One part as a refusal or an acknowledgment names it (the merge record's
/// §1.5, THE SHOT's WINDOW PARTS).
///
/// It is facts alone (SP-10): the words, the pair and the answers, the sides
/// showing the placeholder and the owner; the embedder says them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowPart {
    /// The part: `ispan` the ispan of M, or of the draft's selection at the
    /// panel's route, and `part` its place in the ispan's window.
    pub key: PartKey,
    /// The part's first words; `None` where this merger may not read them. A value that
    /// the check for secrets stops is told by its kind, here and in `after`.
    pub words: Option<String>,
    /// The words it stands after in the merged text.
    ///
    /// `None` at the merged text's start; an empty text where the words
    /// before it are ones this merger may not read.
    pub after: Option<String>,
    /// The part's first position in the merged list, from 1.
    pub ordinal: u64,
    /// The part's origin.
    pub origin: Address,
    /// The origin's owner, where it is not the merger.
    pub owner: Option<String>,
    /// The part's words, on the origin's chain.
    pub span: StoredIspan,
    /// The record that names the part's words as published, where one does.
    pub record: Option<Address>,
    /// The published words the record names, ⟨E.j⟩'s span of them.
    pub counterpart: Option<StoredIspan>,
    /// ⟨E.j⟩, the member the record's commit minted; the document its `to`
    /// lies in where the feed no longer holds the commit's row.
    pub version: Option<Address>,
    /// Each published side showing the part as a placeholder: the head, a
    /// daughter, or both.
    pub sides: Vec<Address>,
    /// The answers the part admits, in the panel's order.
    pub admits: Vec<Answer>,
    /// The answer given, where one stands.
    pub answer: Option<Answer>,
    /// Whether a record named the part only after its answer was given.
    pub named_since: bool,
}

/// One of the three answers a caller gives by key ([`Answers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    /// [`Answers::window`].
    Window,
    /// [`Answers::leave_out`].
    LeaveOut,
    /// [`Answers::keep_private`].
    KeepPrivate,
}

/// An answer the caller gave that a part of the merge cannot take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Misfit {
    /// The answer fits no part of this merge.
    FitsNothing {
        /// The answer given.
        flag: Flag,
        /// Its key.
        key: Address,
        /// Where the key is an origin all of whose words in this merge a
        /// record names as published: the versions that publish them.
        published_in: Vec<Address>,
    },
    /// Two answers name the same words.
    TwoAnswers {
        /// The first of the two answers.
        first: Flag,
        /// The second.
        second: Flag,
        /// The key both name.
        key: Address,
    },
}

/// The shot's window parts as the step composed them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ShotParts {
    /// M's windows, in their parts, as first read.
    pub(super) windows: Vec<Window>,
    /// The answers standing at their parts.
    pub(super) answered: BTreeMap<PartKey, Answer>,
    /// The list the shot places ([`applied`]).
    pub(super) ispans: Vec<AnsweredIspan>,
    /// Each answer as the record keeps it.
    pub(super) recorded: Vec<PartAnswer>,
    /// The draft side's words a record names as published, each carried as
    /// an answer windowed to the record's `to` (the module's doc, the twins).
    pub(super) twins: Vec<PartAnswer>,
    /// Each answer as the acknowledgment says it.
    pub(super) given: Vec<WindowPart>,
}

impl ShotParts {
    /// Returns the text naming the shot's writes (the `land` module's doc).
    ///
    /// It is the key's text, then the choices that a merger made at its gaps
    /// (CLIENT-2605), then the answers' where any was given: a merge composed again
    /// with other choices or other answers is a write of its own. The twins
    /// are no part of it: a retry after the shot landed reads the shot's own
    /// records, and its ids are the first call's.
    pub(super) fn text(&self, merged: &Merged) -> String {
        let key = format!("{}{}", merged.key.text(), choices_text(&merged.record.gaps));
        if self.recorded.is_empty() {
            return key;
        }
        let answers: Vec<String> = self.recorded.iter().map(|a| format!("{}.{}+{}:{}", a.from.origin, a.from.i_start, a.from.width, a.answer.as_str())).collect();
        format!("{key}~{}", answers.join(","))
    }

    /// Returns every answer the list was composed under, the twins included.
    ///
    /// It is what the record keeps, so `verify` recomputes the list the shot
    /// sent.
    pub(super) fn kept(&self) -> Vec<PartAnswer> {
        self.recorded.iter().chain(&self.twins).cloned().collect()
    }

    /// Sets the twins, and the list the shot places under them ([`applied`]).
    fn set_twins(&mut self, merged: &Merged, twins: Vec<PartAnswer>) {
        self.twins = twins;
        self.ispans = applied(&merged.composed.ispans, &merged.families, &merged.inputs.doc, &self.kept());
    }
}

/// One ispan of the list a shot places: an ispan of M as the answers leave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AnsweredIspan {
    /// The ispan.
    pub(super) ispan: Ispan,
    /// Its family in the shot.
    pub(super) family: Family,
    /// The side a value read prefers.
    pub(super) side: Option<SideIx>,
    /// The ispan its values are read through.
    ///
    /// It is the ispan itself, or the window's own span where the ispan is the
    /// published words a record names.
    pub(super) through: Ispan,
}

impl AnsweredIspan {
    /// Returns whether the shot sends the draft's place beside this ispan.
    ///
    /// It is the draft's words the shot re-mints and a part answered by its
    /// counterpart (the module's doc); the board refuses any other ispan a
    /// place (`stray_place_unrecorded`; wire.md §The publish shot and
    /// head-float).
    fn takes_a_place(&self) -> bool {
        self.family == Family::DraftNative || self.through != self.ispan
    }

    /// Returns the ispan's `width` positions from `offset`.
    fn piece(&self, offset: u64, width: u64) -> AnsweredIspan {
        let cut = |r: &Ispan| Ispan::new(r.origin.clone(), r.i_start + offset, width);
        AnsweredIspan { ispan: cut(&self.ispan), family: self.family, side: self.side, through: cut(&self.through) }
    }
}

/// Returns the list a shot sends, each piece beside its kept place.
///
/// `ispans` are cut where the draft whose `image` is given cuts them, and each
/// piece carries the draft's own place of its words, `None` for an ispan that
/// takes no place and for words the draft does not arrange (the module's
/// doc). A piece is the longest stretch of an ispan the draft holds at one
/// place no earlier piece has named; a stretch it holds nowhere, or only at
/// places already named, goes with no place. Each place is named once, so
/// words the draft arranges twice take its occurrences in V-order, the k-th
/// copy in M the k-th place. The board re-windows the entries in order, each
/// moving only its own width, so the places stay true from the first entry
/// to the last. With no `image` every ispan stands uncut with no place.
pub(super) fn kept_places(ispans: &[AnsweredIspan], image: Option<&[ImageIspan]>) -> Vec<(AnsweredIspan, Option<u64>)> {
    let Some(image) = image else {
        return ispans.iter().map(|answered| (answered.clone(), None)).collect();
    };
    // The draft's stretches no piece has named, in V-order.
    let mut free: Vec<ImageIspan> = image.to_vec();
    let mut out = Vec::with_capacity(ispans.len());
    for answered in ispans {
        if !answered.takes_a_place() {
            out.push((answered.clone(), None));
            continue;
        }
        let through = &answered.through;
        let chain = content_prefix(&through.origin);
        let mut cursor = through.i_start;
        while cursor < through.reach() {
            let holding = free.iter().position(|r| r.prefix == chain && r.first <= cursor && cursor < r.first + r.width);
            let (width, place) = match holding {
                Some(k) => {
                    let r = free.remove(k);
                    let width = (through.reach() - cursor).min(r.first + r.width - cursor);
                    let place = r.ordinal + (cursor - r.first);
                    // What the piece leaves of the stretch, either side of it.
                    let before = cursor - r.first;
                    let after = r.first + r.width - cursor - width;
                    if after > 0 {
                        free.insert(k, ImageIspan { prefix: r.prefix.clone(), first: cursor + width, width: after, ordinal: place + width });
                    }
                    if before > 0 {
                        free.insert(k, ImageIspan { prefix: r.prefix, first: r.first, width: before, ordinal: r.ordinal });
                    }
                    (width, Some(place))
                }
                None => {
                    let next = free.iter().filter(|r| r.prefix == chain && r.first > cursor).map(|r| r.first).min().unwrap_or(through.reach()).min(through.reach());
                    (next - cursor, None)
                }
            };
            out.push((answered.piece(cursor - through.i_start, width), place));
            cursor += width;
        }
    }
    out
}

/// Returns whether the shot's base carries `ispan`: whether `base`'s ispans on
/// `ispan`'s chain, joined where they overlap or abut, hold every word of it.
///
/// It is the source gate's own test of an ispan the base already arranges,
/// which the board carries with no consult (PUB-6.24; wire.md §The publish
/// shot and head-float, the source gate) — so two base ispans adjoining in
/// I-space carry an ispan neither holds whole, wherever the base arranges them.
/// `base` is the base's image, its ispans in V order; an ispan of width 0 holds
/// no word, and is carried.
pub(super) fn carried(base: &[ImageIspan], ispan: &Ispan) -> bool {
    let chain = content_prefix(&ispan.origin);
    let mut held: Vec<(u64, u64)> = base
        .iter()
        .filter(|r| r.prefix == chain)
        .map(|r| (r.first, r.first.saturating_add(r.width)))
        .collect();
    held.sort_unstable();
    // How far the joined ispans hold the ispan's words from its first on.
    let mut reach = ispan.i_start;
    for (first, end) in held {
        if first > reach {
            break;
        }
        reach = reach.max(end);
    }
    reach >= ispan.reach()
}

/// Returns M as `answers` leave it — the list a shot places, the read-first
/// compares a member with and a record's verification recomputes.
///
/// An ispan no answer covers stands; a part kept private stands in its own
/// words; a part left out is gone; a part windowed becomes the published
/// words its record names, the document's own family where they lie in
/// `doc`, a window elsewhere. An ispan is cut only at an answer's edges.
pub(super) fn applied(ispans: &[PlacedIspan], families: &[Family], doc: &Address, answers: &[PartAnswer]) -> Vec<AnsweredIspan> {
    let mut out = Vec::with_capacity(ispans.len());
    for (placed, family) in ispans.iter().zip(families) {
        let ispan = &placed.ispan;
        let mut cursor = ispan.i_start;
        while cursor < ispan.reach() {
            let covering = answers.iter().find(|a| a.from.origin == ispan.origin && a.from.i_start <= cursor && cursor < a.from.reach());
            let end = match covering {
                Some(a) => a.from.reach().min(ispan.reach()),
                None => answers.iter().filter(|a| a.from.origin == ispan.origin && a.from.i_start > cursor).map(|a| a.from.i_start).min().unwrap_or(ispan.reach()).min(ispan.reach()),
            };
            let piece = Ispan::new(ispan.origin.clone(), cursor, end - cursor);
            match covering {
                None => out.push(AnsweredIspan { ispan: piece.clone(), family: *family, side: placed.side, through: piece }),
                Some(a) => match (a.answer, &a.to) {
                    (RecordedAnswer::KeepPrivate, _) => out.push(AnsweredIspan { ispan: piece.clone(), family: *family, side: placed.side, through: piece }),
                    (RecordedAnswer::LeaveOut, _) => {}
                    (RecordedAnswer::Window, Some(to)) => {
                        let published = Ispan::new(to.origin.clone(), to.i_start + (cursor - a.from.i_start), end - cursor);
                        let family = if to.origin == *doc { Family::Own } else { Family::Window };
                        out.push(AnsweredIspan { ispan: published, family, side: placed.side, through: piece });
                    }
                    (RecordedAnswer::Window, None) => {}
                },
            }
            cursor = end;
        }
    }
    out
}

/// Returns each draft-native ispan of `ispans` — a draft side's words a shot
/// re-mints under the trunk — with the V-ordinal, from 1, it lands at in the
/// member the shot mints, the side its words are read through and the ispan
/// they are read as: what a member's words are checked against where the
/// addresses match by width alone (`first_word_difference`).
pub(super) fn re_minted(ispans: &[AnsweredIspan]) -> Vec<(u64, Option<usize>, &Ispan)> {
    let mut at = 1u64;
    let mut out = Vec::new();
    for answered in ispans {
        if answered.family == Family::DraftNative {
            out.push((at, answered.side.map(|s| usize::from(s.0)), &answered.through));
        }
        at = at.saturating_add(answered.ispan.width);
    }
    out
}

/// Returns the shot's window parts and the draft's words named as published.
///
/// The parts are composed from `answers` and the draft's words from its
/// records (the merge record's §1.5), before the landing's first write.
///
/// # Errors
///
/// The reads' refusals, each as itself: a window origin of the person's own
/// that answers `withheld`, [`Refusal::Unreadable`]; the death signal under
/// the merger's token, [`Refusal::SessionEnded`]; a dial fault. Then
/// [`Refusal::OfAChange`] where the shot would let out anything of a change
/// ([`nothing_of_a_change`]). Then
/// [`Refusal::WindowPartsOwed`] where a part stands unanswered or an answer
/// fits nothing, nothing sent. Then the draft's records' read's
/// ([`twins_of`]).
pub(super) fn step(writer: &Writer<'_>, merged: &Merged, answers: &Answers, draft: Option<&Address>) -> Result<ShotParts, Refusal> {
    let door = Door::new(writer.board, writer.merger.token);
    let (windows, withheld) = read_windows(&door, writer.merger.account, merged, draft).map_err(|f| refused(f, writer))?;
    let versions = versions_of(&door, &publisher(writer), &windows).map_err(|f| refused(f, writer))?;
    let (answered, misfits) = bound(&windows, &versions, answers);
    nothing_of_a_change(writer, &door, merged, None, draft, &windows, &answered)?;
    let mut owed = Vec::new();
    let mut recorded = Vec::new();
    for window in &windows {
        for (key, composition) in composed_parts(window, &answered) {
            let part = &window.parts[key.part];
            let from = Ispan::new(window.origin.clone(), part.span.first, part.span.width);
            match composition {
                PartComposition::ByReference(published) => recorded.push(PartAnswer { from, answer: RecordedAnswer::Window, to: Some(Ispan::new(published.origin, published.i_start, published.width)) }),
                PartComposition::KeptPrivate(_) => recorded.push(PartAnswer { from, answer: RecordedAnswer::KeepPrivate, to: None }),
                PartComposition::LeftOut => recorded.push(PartAnswer { from, answer: RecordedAnswer::LeaveOut, to: None }),
                // No answer of the shot's composes publish-first: the words
                // of a part left to be published first stay owed.
                PartComposition::PublishFirst | PartComposition::Owed => owed.push(key),
            }
        }
    }
    let reads = PartReads {
        writer,
        merged,
        source: Source::Merged,
        versions: &versions,
        withheld: &withheld,
    };
    // The answers given, then, where the step refuses, the parts owed: their
    // words read together.
    let refusing = !owed.is_empty() || !misfits.is_empty();
    let mut wanted: Vec<Wanted<'_>> = every_part(&windows)
        .filter(|(w, k)| answered.contains_key(&w.key(*k)))
        .map(|(window, k)| Wanted {
            window,
            k,
            answer: answered.get(&window.key(k)).copied(),
            after: false,
            named_since: false,
        })
        .collect();
    let answered_parts = wanted.len();
    if refusing {
        wanted.extend(every_part(&windows).filter(|(w, k)| owed.contains(&w.key(*k))).map(|(window, k)| Wanted {
            window,
            k,
            answer: None,
            after: true,
            named_since: false,
        }));
    }
    let mut given = reads.parts(&wanted)?;
    if refusing {
        let parts = given.split_off(answered_parts);
        return Err(Refusal::WindowPartsOwed { parts, misfits, given });
    }
    let mut shot = ShotParts { windows, answered, ispans: Vec::new(), recorded, twins: Vec::new(), given };
    shot.set_twins(merged, twins_of(writer, merged)?);
    Ok(shot)
}

/// Returns the draft-native pieces of M a record names as published.
///
/// Each is the answer windowed to the record's `to` that sends it by
/// reference (the module's doc, the twins). The records are the twin fence's
/// own read, of the merger's own draft, over those ispans alone, so a merge
/// with no draft side reads nothing here.
///
/// # Errors
///
/// [`records_of`]'s: `withheld` on the draft as [`Refusal::Unreadable`],
/// `doc_not_registered` as [`Refusal::NoSuchDocument`], the death signal
/// under the merger's token as [`Refusal::SessionEnded`], an answer of
/// another shape faced, a dial fault.
fn twins_of(writer: &Writer<'_>, merged: &Merged) -> Result<Vec<PartAnswer>, Refusal> {
    let native: Vec<Ispan> = merged.composed.ispans.iter().zip(&merged.families).filter(|(_, family)| **family == Family::DraftNative).map(|(placed, _)| placed.ispan.clone()).collect();
    let records = records_of(&writer.reader, writer.merger.account, &native)?;
    let mut twins = Vec::new();
    for ispan in &native {
        let whole = publication::Ispan::new(ispan.origin.clone(), ispan.i_start, ispan.width);
        for (piece, offset, by_reference) in recompose(&whole, &records) {
            if by_reference {
                let from = Ispan::new(ispan.origin.clone(), ispan.i_start + offset, piece.width);
                let to = Ispan::new(piece.origin.clone(), piece.i_start, piece.width);
                twins.push(PartAnswer { from, answer: RecordedAnswer::Window, to: Some(to) });
            }
        }
    }
    Ok(twins)
}

/// Reads the draft side's records again and recomposes the list the shot sends.
///
/// The shot was refused `already_published`, a publication of the draft's
/// words having landed since [`step`]'s read (the module's doc, the twins).
///
/// # Errors
///
/// [`twins_of`]'s.
pub(super) fn retwin(writer: &Writer<'_>, merged: &Merged, shot: &mut ShotParts) -> Result<(), Refusal> {
    let twins = twins_of(writer, merged)?;
    shot.set_twins(merged, twins);
    Ok(())
}

/// Reads the shot's window parts again just before the send (§1.5).
///
/// A part named, un-named or re-named since the step whose answer does not
/// carry onto it is refused again with nothing published (PUB-3.108); a
/// leave-out carries.
///
/// # Errors
///
/// As [`step`]'s reads', then [`Refusal::OfAChange`] as its, then
/// [`Refusal::WindowPartsOwed`] naming each part named since its answer was
/// given.
pub(super) fn recheck(writer: &Writer<'_>, merged: &Merged, shot: &ShotParts, draft: Option<&Address>) -> Result<(), Refusal> {
    let door = Door::new(writer.board, writer.merger.token);
    let (now, withheld) = read_windows(&door, writer.merger.account, merged, draft).map_err(|f| refused(f, writer))?;
    let carried = answers_onto(&shot.windows, &shot.answered, &now);
    nothing_of_a_change(writer, &door, merged, Some(&merged.inputs.doc), draft, &now, &carried)?;
    let moved = renamed(&shot.windows, &now);
    if moved.is_empty() {
        return Ok(());
    }
    let versions = versions_of(&door, &publisher(writer), &now).map_err(|f| refused(f, writer))?;
    let reads = PartReads {
        writer,
        merged,
        source: Source::Merged,
        versions: &versions,
        withheld: &withheld,
    };
    let mut wanted = Vec::new();
    for (key, _) in moved {
        if carried.contains_key(&key) {
            continue;
        }
        let window = now.iter().find(|w| w.ispan == key.ispan).expect("a part `renamed` answered is a part of `now`");
        wanted.push(Wanted {
            window,
            k: key.part,
            answer: None,
            after: true,
            named_since: true,
        });
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let parts = reads.parts(&wanted)?;
    Err(Refusal::WindowPartsOwed { parts, misfits: Vec::new(), given: shot.given.clone() })
}

/// Returns the refusal the panel's route owes for `owed`, parts of the
/// draft `into` the composition landed in — the same refusal the shot makes
/// (`Refusal::WindowPartsOwed`'s `parts`).
///
/// # Errors
///
/// The reads' refusals, each as itself: the versions' feed row, the words'
/// `retrieve_v`; the death signal under the merger's token,
/// [`Refusal::SessionEnded`].
pub fn owed_parts(board: &crate::board::Board, merged: &Merged, merger: Merger<'_>, into: &Address, windows: &[Window], owed: &[OwedAnswer]) -> Result<Vec<WindowPart>, Refusal> {
    let writer = Writer::new(board, merger, super::reads::OnEnd::Rerun);
    let door = Door::new(board, merger.token);
    let versions = versions_of(&door, &publisher(&writer), windows).map_err(|f| refused(f, &writer))?;
    let none = BTreeSet::new();
    let reads = PartReads {
        writer: &writer,
        merged,
        source: Source::Draft(into),
        versions: &versions,
        withheld: &none,
    };
    let wanted = owed
        .iter()
        .map(|o| {
            let window = windows.iter().find(|w| w.ispan == o.part.ispan).ok_or_else(|| own_fault_face("an owed part names no window", format!("{:?}", o.part)))?;
            Ok(Wanted {
                window,
                k: o.part.part,
                answer: None,
                after: true,
                named_since: false,
            })
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    reads.parts(&wanted)
}

/// Returns each answer standing at `windows`' parts as the acknowledgment
/// says it — the panel's route's `Landed::Member::answers`.
///
/// # Errors
///
/// As [`owed_parts`]'s.
pub fn given_parts(board: &crate::board::Board, merged: &Merged, merger: Merger<'_>, into: &Address, windows: &[Window], answers: &BTreeMap<PartKey, Answer>) -> Result<Vec<WindowPart>, Refusal> {
    let writer = Writer::new(board, merger, super::reads::OnEnd::Rerun);
    let door = Door::new(board, merger.token);
    let versions = versions_of(&door, &publisher(&writer), windows).map_err(|f| refused(f, &writer))?;
    let none = BTreeSet::new();
    let reads = PartReads {
        writer: &writer,
        merged,
        source: Source::Draft(into),
        versions: &versions,
        withheld: &none,
    };
    let wanted: Vec<Wanted<'_>> = every_part(windows)
        .filter(|(w, k)| answers.contains_key(&w.key(*k)))
        .map(|(window, k)| Wanted {
            window,
            k,
            answer: answers.get(&window.key(k)).copied(),
            after: false,
            named_since: false,
        })
        .collect();
    reads.parts(&wanted)
}

/// Returns the record's answers for `windows` under `answers` — what a
/// publication the merger's own panel sent is recorded with
/// (`record_published`).
pub fn part_answers(windows: &[Window], answers: &BTreeMap<PartKey, Answer>) -> Vec<PartAnswer> {
    let mut out = Vec::new();
    for window in windows {
        for (k, part) in window.parts.iter().enumerate() {
            let from = Ispan::new(window.origin.clone(), part.span.first, part.span.width);
            match compose_part(window, k, answers.get(&window.key(k)).copied().filter(|a| part.admits(*a))) {
                PartComposition::ByReference(published) => out.push(PartAnswer { from, answer: RecordedAnswer::Window, to: Some(Ispan::new(published.origin, published.i_start, published.width)) }),
                PartComposition::KeptPrivate(_) => out.push(PartAnswer { from, answer: RecordedAnswer::KeepPrivate, to: None }),
                PartComposition::LeftOut => out.push(PartAnswer { from, answer: RecordedAnswer::LeaveOut, to: None }),
                PartComposition::PublishFirst | PartComposition::Owed => {}
            }
        }
    }
    out
}

/// Returns the publication family's hand for the merger, for the reads the
/// step shares with it.
fn publisher<'a>(writer: &Writer<'a>) -> Publisher<'a> {
    Publisher::new(writer.board, writer.merger.token, writer.merger.account, writer.merger.signer, writer.merger.own)
}

/// Reads M's windows through `door` — the one read the step and the
/// re-read share.
///
/// Each ispan of M's `Family::Window` is read for its origin's state, one
/// `doc_metadata` per distinct origin at the head, a draft the landing
/// names passed over as the document's own re-minted words; an unpublished
/// origin's records are read in its own account, none where it answers
/// `withheld`, and the ispan is cut into its parts ([`parts_of`]). Whether a
/// file tree's record holds the words of a part that could be published first
/// is one search over the merger's own origins, made where there is one.
///
/// # Errors
///
/// [`origin_state`]'s and `window_records`' faults, a window of the
/// merger's own answering `withheld` among them.
fn read_windows(door: &Door<'_>, account: &str, merged: &Merged, draft: Option<&Address>) -> Result<(Vec<Window>, BTreeSet<Address>), Fault> {
    let mut states: BTreeMap<String, OriginState> = BTreeMap::new();
    let mut records: BTreeMap<String, Vec<Record>> = BTreeMap::new();
    let mut withheld = BTreeSet::new();
    let mut out = Vec::new();
    let mut ordinal = 1u64;
    for (i, (placed, family)) in merged.composed.ispans.iter().zip(&merged.families).enumerate() {
        let ispan = &placed.ispan;
        let at = ordinal;
        ordinal = ordinal.saturating_add(ispan.width);
        if *family != Family::Window || draft == Some(&ispan.origin) {
            continue;
        }
        let origin = ispan.origin.to_string();
        let state = match states.get(&origin).copied() {
            Some(state) => state,
            None => {
                let state = origin_state(door, &origin)?;
                states.insert(origin.clone(), state);
                state
            }
        };
        let foreign = !owned_by(&origin, account);
        match state {
            OriginState::Published => continue,
            OriginState::Withheld if !foreign => return Err(Fault::Unreadable(ispan.origin.clone())),
            OriginState::Private | OriginState::Withheld => {}
        }
        let piece = publication::Ispan::new(ispan.origin.clone(), ispan.i_start, ispan.width);
        let owner = account_of(&origin).unwrap_or_default();
        if state == OriginState::Withheld {
            withheld.insert(ispan.origin.clone());
        } else if !records.contains_key(&origin) {
            // Every ispan of M onto the origin, its records read once.
            let onto: Vec<publication::Ispan> = merged.composed.ispans.iter().filter(|p| p.ispan.origin == ispan.origin).map(|p| publication::Ispan::new(p.ispan.origin.clone(), p.ispan.i_start, p.ispan.width)).collect();
            records.insert(origin.clone(), origin_records(door, &owner, &origin, &onto)?);
        }
        let held = records.get(&origin).map_or(&[][..], Vec::as_slice);
        // Whether a part's words stand in a file tree's record is asked once
        // every window is cut, below.
        let parts = parts_of(&piece, at, held, foreign);
        out.push(Window {
            ispan: i,
            origin: ispan.origin.clone(),
            owner,
            i_start: ispan.i_start,
            width: ispan.width,
            parts,
        });
    }
    let own = first_origins(&out);
    if !own.is_empty() {
        in_tree_records(&mut out, &tree_records(door, &own)?);
    }
    Ok((out, withheld))
}

/// Refuses a landing that would write into a file tree's record, or publish
/// the words of one: a tree's record is an import's alone (TREE-RECORD-1372,
/// TREE-RECORD-1756).
///
/// One search over `documents`, made before the landing's own write.
///
/// # Errors
///
/// [`Refusal::Halt`] naming the document and its tree; the search's refusals,
/// as every read's of a window.
pub(super) fn no_tree_record<'d>(writer: &Writer<'_>, documents: impl IntoIterator<Item = &'d Address>) -> Result<(), Refusal> {
    let door = Door::new(writer.board, writer.merger.token);
    publication::no_tree_record(&door, documents).map_err(|fault| refused(fault, writer))
}

/// Refuses a landing that would publish a version of `document`, a file of a
/// published project of its own account, by itself (CHANGE-SETS-1218).
///
/// # Errors
///
/// [`Refusal::Halt`] naming the file and its project; the searches' refusals.
pub(super) fn no_file_of_a_project(writer: &Writer<'_>, document: &Address) -> Result<(), Refusal> {
    let door = Door::new(writer.board, writer.merger.token);
    publication::no_file_of_a_project(&door, document).map_err(|fault| refused(fault, writer))
}

/// Refuses a merge that would publish anything of a change: where
/// one of its private sides, or the draft that it names, belongs to one, or where a
/// passage of the merged text was written in such a document and `answered` does not
/// leave it out (CHANGE-SETS-1363).
///
/// A part that a record names as published is passed over, as at a publication: it goes
/// out with the published words, or not at all. `onto` is the document that gets the version,
/// where it is asked whether that is one on which a change was handed in: once a merge, just
/// before the send.
///
/// # Errors
///
/// [`Refusal::OfAChange`]; [`Refusal::OfAProject`] where that is not known; the death
/// signal.
fn nothing_of_a_change(writer: &Writer<'_>, door: &Door<'_>, merged: &Merged, onto: Option<&Address>, draft: Option<&Address>, windows: &[Window], answered: &BTreeMap<PartKey, Answer>) -> Result<(), Refusal> {
    let drafts: Vec<Address> = private_sides(&merged.inputs.sides).chain(draft).cloned().collect();
    let goes_out = |(window, k): &(&Window, usize)| !window.parts[*k].named() && answered.get(&window.key(*k)) != Some(&Answer::Drop);
    let passages: Vec<Passage> = every_part(windows)
        .filter(goes_out)
        .map(|(window, k)| {
            let part = &window.parts[k];
            Passage { origin: window.origin.clone(), first: part.span.first, at: part.ordinal, width: part.span.width }
        })
        .collect();
    unsealed::refuse(door, writer.merger.account, writer.merger.own, Goes { into: &merged.inputs.doc, onto, drafts: &drafts, passages: &passages, links: &[] }).map_err(|fault| refused(fault, writer))
}

/// Returns the drafts among `sides`.
fn private_sides(sides: &[Side]) -> impl Iterator<Item = &Address> {
    sides.iter().filter_map(|side| match side {
        Side::Draft { at, .. } => Some(at),
        _ => None,
    })
}

/// Refuses, ahead of all that a merge asks, one that would publish anything of a change
/// that is not handed in: as [`land`](super::land) refuses it, by the answers that are
/// given with it.
///
/// # Errors
///
/// [`Refusal::OfAChange`]; [`Refusal::OfAProject`] where that is not known; the reads'
/// refusals, as [`land`](super::land)'s.
pub fn publishes_no_change(board: &crate::board::Board, merged: &Merged, merger: Merger<'_>, answers: &Answers) -> Result<(), Refusal> {
    let writer = Writer::new(board, merger, super::reads::OnEnd::Rerun);
    let door = Door::new(board, merger.token);
    let (windows, _) = read_windows(&door, merger.account, merged, None).map_err(|f| refused(f, &writer))?;
    let versions = versions_of(&door, &publisher(&writer), &windows).map_err(|f| refused(f, &writer))?;
    nothing_of_a_change(&writer, &door, merged, None, None, &windows, &bound(&windows, &versions, answers).0)
}

/// Refuses a merge that is to be published where its side is itself a document of a change,
/// or where `doc` is the page on which a change was handed in (CHANGE-SETS-1362), before
/// anything is composed.
///
/// # Errors
///
/// [`Refusal::OfAChange`]; [`Refusal::OfAProject`] where that is not known; the death
/// signal.
pub fn side_of_no_change(board: &crate::board::Board, merger: Merger<'_>, doc: &Address, side: &Side) -> Result<(), Refusal> {
    let writer = Writer::new(board, merger, super::reads::OnEnd::Rerun);
    let door = Door::new(board, merger.token);
    let drafts: Vec<Address> = private_sides(std::slice::from_ref(side)).cloned().collect();
    unsealed::refuse(&door, merger.account, merger.own, Goes { into: doc, onto: Some(doc), drafts: &drafts, passages: &[], links: &[] }).map_err(|fault| refused(fault, &writer))
}

/// Refuses a merge into `draft` where that is a draft of a change, before anything of it is
/// written: whoever named the draft, and also where nobody did and an earlier landing of
/// the same merge stands in it.
///
/// # Errors
///
/// [`Refusal::IntoAChange`]; [`Refusal::OfAProject`] where that is not known; the death
/// signal.
pub fn into_no_change(board: &crate::board::Board, merger: Merger<'_>, draft: &Address) -> Result<(), Refusal> {
    goes_into_no_change(&Writer::new(board, merger, super::reads::OnEnd::Rerun), draft)
}

/// [`into_no_change`], asked by a landing under way.
///
/// # Errors
///
/// As its.
pub(super) fn goes_into_no_change(writer: &Writer<'_>, draft: &Address) -> Result<(), Refusal> {
    let door = Door::new(writer.board, writer.merger.token);
    unsealed::into_no_change(&door, writer.merger.account, draft).map_err(|fault| match fault {
        Fault::OfAChange(kept) => Refusal::IntoAChange(kept),
        Fault::ChangeNotKnown { unreachable: Some(dial), .. } => Refusal::Halt(Halt::Dial(*dial)),
        Fault::ChangeNotKnown { document, why, .. } => Refusal::OfAProject(Halt::face(unsealed::said_not_known(&document, &why, "nothing was merged by this"), "the board did not say it", "run this again")),
        fault => refused(fault, writer),
    })
}

/// Reads the correspondence records homed in `origin` whose `from` covers
/// part of `ispans`, M's ispans onto it, held to `owner` — the origin's own
/// account, since only its owner's commit mints a record homed in it (the
/// link-sets design §5.5).
///
/// It is the publication family's read of a window's records
/// (`publication::parts`' `window_records`) made once for the origin: one
/// four-set read over the record class homed in the origin per
/// `MAX_WIRE_LIST` of the ispans' spans, each span asked once however many
/// ispans hold it, and each hit read once and kept by the reader's own test
/// (`read_record_as`). A record covering no word of an ispan cuts no part of
/// it ([`parts_of`]), and a word is named by one record at most (the twin
/// fence), so each ispan's parts are those a read of its own records cuts.
///
/// # Errors
///
/// The reads' faults.
fn origin_records(door: &Door<'_>, owner: &str, origin: &str, ispans: &[publication::Ispan]) -> Result<Vec<Record>, Fault> {
    let unit = |a: &str| frames::unit_span(a).as_array().cloned().unwrap_or_default();
    let home = unit(origin);
    let subtype = unit(frames::T_CORRESPONDENCE);
    let mut asked = HashSet::new();
    let spans: Vec<Value> = ispans.iter().filter(|r| asked.insert((r.i_start, r.width))).map(|r| frames::i_span(&r.i_start_text(), r.width)).collect();
    let mut out: Vec<Record> = Vec::new();
    for chunk in spans.chunks(MAX_WIRE_LIST) {
        let query = frames::find_links_four(Slot::Spans(&home), Slot::Spans(chunk), Slot::Any, Slot::Spans(&subtype));
        for hit in door.addrs(origin, &query)? {
            if out.iter().any(|r| r.link.to_string() == hit) {
                continue;
            }
            if let Some(record) = read_record_as(door, owner, &hit)? {
                out.push(record);
            }
        }
    }
    Ok(out)
}

/// Returns ⟨E.j⟩ per record link: the member the record's commit minted, the
/// document its `to` lies in where the feed holds no row of it.
///
/// # Errors
///
/// [`member_at`](crate::publication::landed::member_at)'s.
fn versions_of(door: &Door<'_>, p: &Publisher<'_>, windows: &[Window]) -> Result<BTreeMap<String, Address>, Fault> {
    let mut out = BTreeMap::new();
    for record in windows.iter().flat_map(|w| &w.parts).filter_map(|part| part.record.as_ref()) {
        let link = record.link.to_string();
        if out.contains_key(&link) {
            continue;
        }
        let trunk = record.to.document();
        let minted = match (trunk.as_deref(), record.at) {
            (Some(trunk), Some(at)) => publication::landed::member_at(door, p, trunk, at)?,
            _ => None,
        };
        let version = minted.or_else(|| trunk.as_deref().and_then(parse_address)).unwrap_or_else(|| record.link.clone());
        out.insert(link, version);
    }
    Ok(out)
}

/// Binds `answers` to `windows`' parts, by their keys (the module's doc).
///
/// A part a record names takes [`Flag::Window`] or [`Flag::LeaveOut`] under
/// its version, a part no record names [`Flag::KeepPrivate`] or
/// [`Flag::LeaveOut`] under its origin. Answers that fit nothing, and two
/// answers for the same words, are misfits.
fn bound(windows: &[Window], versions: &BTreeMap<String, Address>, answers: &Answers) -> (BTreeMap<PartKey, Answer>, Vec<Misfit>) {
    let version_of = |record: &crate::publication::Record| versions.get(&record.link.to_string()).cloned();
    let mut out = BTreeMap::new();
    for window in windows {
        for (k, part) in window.parts.iter().enumerate() {
            let answer = match &part.record {
                Some(record) => match version_of(record) {
                    Some(version) if answers.window.contains(&version) => Some(Answer::Counterpart),
                    Some(version) if answers.leave_out.contains(&version) => Some(Answer::Drop),
                    _ => None,
                },
                None if answers.keep_private.contains(&window.origin) => Some(Answer::KeepPrivate),
                None if answers.leave_out.contains(&window.origin) => Some(Answer::Drop),
                None => None,
            };
            if let Some(answer) = answer {
                out.insert(window.key(k), answer);
            }
        }
    }
    let named_in = |origin: &Address| -> Vec<Address> {
        let mut out: Vec<Address> = Vec::new();
        for (window, part) in windows.iter().flat_map(|w| w.parts.iter().map(move |p| (w, p))) {
            if window.origin == *origin {
                if let Some(version) = part.record.as_ref().and_then(version_of) {
                    if !out.contains(&version) {
                        out.push(version);
                    }
                }
            }
        }
        out
    };
    let names_version = |key: &Address| windows.iter().flat_map(|w| &w.parts).any(|p| p.record.as_ref().and_then(version_of).as_ref() == Some(key));
    let unnamed_of = |origin: &Address| windows.iter().filter(|w| w.origin == *origin).flat_map(|w| &w.parts).any(|p| !p.named());
    let mut misfits = Vec::new();
    for key in &answers.window {
        if answers.leave_out.contains(key) {
            misfits.push(Misfit::TwoAnswers { first: Flag::Window, second: Flag::LeaveOut, key: key.clone() });
        }
        if !names_version(key) {
            misfits.push(Misfit::FitsNothing { flag: Flag::Window, key: key.clone(), published_in: Vec::new() });
        }
    }
    for key in &answers.keep_private {
        if answers.leave_out.contains(key) {
            misfits.push(Misfit::TwoAnswers { first: Flag::KeepPrivate, second: Flag::LeaveOut, key: key.clone() });
        }
        if !unnamed_of(key) {
            misfits.push(Misfit::FitsNothing { flag: Flag::KeepPrivate, key: key.clone(), published_in: named_in(key) });
        }
    }
    for key in &answers.leave_out {
        if !names_version(key) && !unnamed_of(key) {
            misfits.push(Misfit::FitsNothing { flag: Flag::LeaveOut, key: key.clone(), published_in: named_in(key) });
        }
    }
    (out, misfits)
}

/// Where a part's words are read.
enum Source<'a> {
    /// Off M, the merged text: the shot lands in no draft.
    Merged,
    /// Off the draft the composition landed in.
    Draft(&'a Address),
}

/// What one part's words and naming are read through.
struct PartReads<'a> {
    writer: &'a Writer<'a>,
    merged: &'a Merged,
    source: Source<'a>,
    versions: &'a BTreeMap<String, Address>,
    /// The window origins this merger may not read, as the step's reads of
    /// their states answered them: none off a draft.
    withheld: &'a BTreeSet<Address>,
}

/// One part a refusal or an acknowledgment names.
struct Wanted<'w> {
    /// The part's window.
    window: &'w Window,
    /// The part's index in its window.
    k: usize,
    /// The answer standing at it, where one does.
    answer: Option<Answer>,
    /// Whether the words before it are read.
    after: bool,
    /// Whether a record named it only after its answer was given.
    named_since: bool,
}

/// What one stretch before a part stands for in its words before it.
enum Before {
    /// The read at this index of the batch.
    Read(usize),
    /// Words of an origin this merger may not read: what stood before them
    /// is cut away, as a read of them refused cuts it.
    Withheld,
}

/// Returns every part of `windows`, each with its window, in order.
fn every_part(windows: &[Window]) -> impl Iterator<Item = (&Window, usize)> {
    windows.iter().flat_map(|w| (0..w.parts.len()).map(move |k| (w, k)))
}

impl PartReads<'_> {
    /// Returns each of `wanted` as a refusal or an acknowledgment names it.
    ///
    /// Their words are read together ([`PartReads::words`]): at the shot,
    /// one `values_of` of every part's first words and of the ispans of M
    /// before each part that wants them, each holder's in as few reads as
    /// the budgets allow; off a draft, one `values_by_ordinal` of the
    /// draft's spans. A part of an origin this merger may not read says no
    /// words, and such words before a part cut what stood before them,
    /// with no read. Where the reads together are refused, each part is read
    /// alone ([`PartReads::part`]), so every answer and refusal is a part's
    /// own.
    ///
    /// # Errors
    ///
    /// As [`PartReads::part`]'s.
    fn parts(&self, wanted: &[Wanted<'_>]) -> Result<Vec<WindowPart>, Refusal> {
        match self.words(wanted) {
            Some(words) => Ok(wanted.iter().zip(words).map(|(w, (first, before))| self.named(w, first, before)).collect()),
            None => wanted.iter().map(|w| self.part(w)).collect(),
        }
    }

    /// Reads every part's first words and, where it wants them, the words
    /// before it, together; `None` where the reads are refused.
    fn words(&self, wanted: &[Wanted<'_>]) -> Option<Vec<(Option<String>, Option<String>)>> {
        let merged = self.merged;
        // Each part's first words' read, none where its origin is withheld,
        // and its words before it as the reads they fold.
        let mut plan: Vec<(Option<usize>, Option<Vec<Before>>)> = Vec::with_capacity(wanted.len());
        let items = match &self.source {
            Source::Merged => {
                let mut reads: Vec<(Option<usize>, Ispan)> = Vec::new();
                for w in wanted {
                    let part = &w.window.parts[w.k];
                    let first = (!self.withheld.contains(&w.window.origin)).then(|| {
                        reads.push((None, Ispan::new(w.window.origin.clone(), part.span.first, part.span.width.min(WORDS_READ))));
                        reads.len() - 1
                    });
                    let before = (w.after && part.ordinal > 1).then(|| {
                        let from = part.ordinal.saturating_sub(WORDS_READ).max(1);
                        let mut stretches = Vec::new();
                        let mut at = 1u64;
                        for placed in &merged.composed.ispans {
                            let ispan = &placed.ispan;
                            let (lo, hi) = (at.max(from), (at + ispan.width).min(part.ordinal));
                            if lo < hi {
                                if self.withheld.contains(&ispan.origin) {
                                    stretches.push(Before::Withheld);
                                } else {
                                    reads.push((placed.side.map(|s| s.0 as usize), Ispan::new(ispan.origin.clone(), ispan.i_start + (lo - at), hi - lo)));
                                    stretches.push(Before::Read(reads.len() - 1));
                                }
                            }
                            at = at.saturating_add(ispan.width);
                        }
                        stretches
                    });
                    plan.push((first, before));
                }
                let asked: Vec<(Option<usize>, &Ispan)> = reads.iter().map(|(prefer, ispan)| (*prefer, ispan)).collect();
                values_of(&self.writer.reader, &merged.inputs.doc, &merged.maps, &asked).ok()?
            }
            Source::Draft(into) => {
                let mut spans: Vec<(u64, u64)> = Vec::new();
                for w in wanted {
                    let part = &w.window.parts[w.k];
                    let first = (!self.withheld.contains(&w.window.origin)).then(|| {
                        spans.push((part.ordinal, part.span.width.min(WORDS_READ)));
                        spans.len() - 1
                    });
                    let before = (w.after && part.ordinal > 1).then(|| {
                        let from = part.ordinal.saturating_sub(WORDS_READ).max(1);
                        spans.push((from, part.ordinal - from));
                        vec![Before::Read(spans.len() - 1)]
                    });
                    plan.push((first, before));
                }
                self.writer.reader.values_by_ordinal(into, &spans).ok()?
            }
        };
        let before = |stretches: &[Before]| {
            let mut words: Vec<Item> = Vec::new();
            for stretch in stretches {
                match stretch {
                    Before::Read(i) => words.extend(items[*i].iter().cloned()),
                    Before::Withheld => words.clear(),
                }
            }
            spell_last(&words)
        };
        Some(plan.iter().map(|(first, stretches)| (first.map(|i| spell_first(&items[i])), stretches.as_deref().map(before))).collect())
    }

    /// Returns one part as a refusal or an acknowledgment names it, its
    /// words read alone.
    ///
    /// # Errors
    ///
    /// The words' reads' refusals; a position none of the images holds, the
    /// shot's own fault.
    fn part(&self, w: &Wanted<'_>) -> Result<WindowPart, Refusal> {
        let part = &w.window.parts[w.k];
        let (writer, merged, source) = (self.writer, self.merged, &self.source);
        let reading = Ispan::new(w.window.origin.clone(), part.span.first, part.span.width.min(WORDS_READ));
        let words = first_words(writer, merged, source, &reading, part.ordinal)?;
        let after = if w.after { words_before(writer, merged, source, part.ordinal)? } else { None };
        Ok(self.named(w, words, after))
    }

    /// Returns one part as a refusal or an acknowledgment names it, its
    /// first words `words` and the words before it `after`, a value that the check for
    /// secrets stops told by its kind in either.
    fn named(&self, w: &Wanted<'_>, words: Option<String>, after: Option<String>) -> WindowPart {
        let (window, part) = (w.window, &w.window.parts[w.k]);
        let record = part.record.as_ref().map(|r| r.link.clone());
        let version = part.record.as_ref().and_then(|r| self.versions.get(&r.link.to_string()).cloned());
        let shown = |text: Option<String>| text.map(|text| told::without_secrets(&text, self.writer.merger.own));
        WindowPart {
            key: window.key(w.k),
            words: shown(words),
            after: shown(after),
            ordinal: part.ordinal,
            origin: window.origin.clone(),
            owner: (window.owner != self.writer.merger.account).then(|| window.owner.clone()),
            span: part.span.clone(),
            record,
            counterpart: part.counterpart(),
            version,
            sides: sides_showing(self.merged, &part.span),
            admits: part.admitted(),
            answer: w.answer,
            named_since: w.named_since,
        }
    }
}

/// Returns each published side of `merged` showing `span` as a placeholder.
///
/// The published sides are the head and every daughter side (the merge
/// record's §1.5): a side shows a placeholder where it arranges an ispan of
/// `span`'s own origin chain, which stands behind the placeholder for a
/// reader of that version; a draft side or a fork side is no published
/// version.
fn sides_showing(merged: &Merged, span: &StoredIspan) -> Vec<Address> {
    let mut out = Vec::new();
    for (i, map) in merged.maps.iter().enumerate() {
        let published = i == 0 || matches!(merged.inputs.sides.get(i - 1), Some(Side::Member(_)));
        if published && map.ispans.iter().any(|r| r.prefix == span.chain && r.first < span.reach() && span.first < r.first + r.width) {
            out.push(map.doc.clone());
        }
    }
    out
}

/// Reads the first words of a part.
///
/// `None` where this merger may not read the words.
///
/// # Errors
///
/// The read's refusals but [`Refusal::Unreadable`], which answers `None` —
/// a `withheld` naming no document this client parses at a read by
/// identity is the board's refusal verbatim (SP-18).
fn first_words(writer: &Writer<'_>, merged: &Merged, source: &Source<'_>, reading: &Ispan, ordinal: u64) -> Result<Option<String>, Refusal> {
    let items = match source {
        Source::Merged => values_for(&writer.reader, &merged.inputs.doc, &merged.maps, None, reading),
        Source::Draft(into) => writer.reader.values(into, ordinal, reading.width),
    };
    match items {
        Ok(items) => Ok(Some(spell_first(&items))),
        Err(Refusal::Unreadable(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Reads the words before position `ordinal` of the merged text.
///
/// `None` at the merged text's start; words that cannot be read answer an
/// empty text.
///
/// # Errors
///
/// The reads' refusals but [`Refusal::Unreadable`], as [`first_words`]'s.
fn words_before(writer: &Writer<'_>, merged: &Merged, source: &Source<'_>, ordinal: u64) -> Result<Option<String>, Refusal> {
    if ordinal <= 1 {
        return Ok(None);
    }
    let from = ordinal.saturating_sub(WORDS_READ).max(1);
    let mut items: Vec<Item> = Vec::new();
    match source {
        Source::Draft(into) => match writer.reader.values(into, from, ordinal - from) {
            Ok(read) => items = read,
            Err(Refusal::Unreadable(_)) => {}
            Err(e) => return Err(e),
        },
        Source::Merged => {
            let mut at = 1u64;
            for placed in &merged.composed.ispans {
                let ispan = &placed.ispan;
                let (lo, hi) = (at.max(from), (at + ispan.width).min(ordinal));
                if lo < hi {
                    let piece = Ispan::new(ispan.origin.clone(), ispan.i_start + (lo - at), hi - lo);
                    match values_for(&writer.reader, &merged.inputs.doc, &merged.maps, placed.side.map(|s| s.0 as usize), &piece) {
                        Ok(read) => items.extend(read),
                        Err(Refusal::Unreadable(_)) => items.clear(),
                        Err(e) => return Err(e),
                    }
                }
                at = at.saturating_add(ispan.width);
            }
        }
    }
    Ok(Some(spell_last(&items)))
}

/// Returns a passage's first words, spelled from its values (SP-17).
fn spell_first(items: &[Item]) -> String {
    let text = text_of(items);
    let words: Vec<&str> = text.split_whitespace().take(WORDS_SHOWN).collect();
    clipped(&words.join(" "))
}

/// Returns a passage's last words, spelled from its values (SP-17).
fn spell_last(items: &[Item]) -> String {
    let text = text_of(items);
    let words: Vec<&str> = text.split_whitespace().collect();
    clipped(&words[words.len().saturating_sub(WORDS_SHOWN)..].join(" "))
}

/// Returns the values' bytes as text.
fn text_of(items: &[Item]) -> String {
    String::from_utf8_lossy(&items.concat()).into_owned()
}

/// Returns `text` cut to [`WORDS_BOUND`] characters.
fn clipped(text: &str) -> String {
    text.chars().take(WORDS_BOUND).collect()
}

/// Returns the merge's refusal for a window read's fault.
///
/// The parts are read before a shot, and again after one: where its answer was
/// lost, and for the acknowledgment of a landing by the panel's route. So no
/// face of it says what was written.
fn refused(fault: Fault, writer: &Writer<'_>) -> Refusal {
    match fault {
        Fault::Unreadable(doc) => Refusal::Unreadable(doc),
        Fault::NoSuchDocument(doc) => Refusal::NoSuchDocument(doc),
        Fault::SessionEnded => session_ended("reading the merge's window parts", writer.reader.on_end()),
        Fault::Halt(h) => Refusal::Halt(h),
        Fault::Busy => Refusal::Halt(Halt::face("the board was busy reading a window's records", "scan_busy or history_busy past the bounded reissues", "run this again in a moment")),
        Fault::TreeRecord { .. } => Refusal::OfAProject(Halt::face(fault.to_string(), "a merge writes into no file tree's record: its words are the import's, and stand as they were read", "import the project again")),
        Fault::FileOfAProject { .. } => Refusal::OfAProject(Halt::face(fault.to_string(), "a merge into such a file goes into a change of the project, and never out by itself", "nothing was written")),
        Fault::OfAChange(kept) => Refusal::OfAChange(kept),
        Fault::ChangeNotKnown { document, why, .. } => Refusal::OfAProject(Halt::face(unsealed::said_not_known(&document, &why, "nothing was published by this"), "the board did not say it", "run this again")),
        Fault::Shape { op, body } => Refusal::Halt(Halt::face(format!("`{op}` answered a document this client cannot read"), body, "this board is not speaking the wire this client expects")),
        other => own_fault_face("a window read met a fault it does not expect", format!("{other}")),
    }
}
