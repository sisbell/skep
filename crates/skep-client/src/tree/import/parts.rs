//! The parts of a published record: gathered in the staging draft, and published
//! one after another.
//!
//! **What stands where.** The words of a published record are gathered in one
//! private draft of the account's (TREE-RECORD-1364), the statement first, so that
//! from its first word on no hand can publish that draft (TREE-RECORD-1373). Each
//! part is published from there as the record's next version, and its words then
//! stand public in the draft's place of them.
//!
//! **A part is found by its words' own addresses**, those that the board gave as
//! they were put in, and never by where they stand in the draft. So whatever
//! another hand puts there meanwhile is passed over: it is no part of what is
//! placed, and none of it is signed (PUB-1769).
//!
//! **No word goes out twice** (TREE-RECORD-1428). The board refuses words of a draft
//! that were published before, and a part whose place is taken. Either says that
//! another asking of this run, or another run of this import, has published them:
//! how far the record reaches is then read, and the run goes on from there. Each
//! run cuts the record at the same places, since the plan cuts it by the bounds
//! that its statement holds.
//!
//! **A run that goes on takes up what the draft holds** ([`Run::taken_up`]): as much
//! of its own composition as stands there unpublished, held to it value by value.

use std::collections::BTreeSet;
use std::ops::Range;

use super::ask::Makes;
use super::ended::Out;
use super::signed::{Head, Part};
use super::staging::{Draft, Stood};
use super::{refusal_of, HowFar, Run, Stop};
use crate::allow::Lines;
use crate::board::answers;
use crate::board::frames::{self, Content as Value1};
use crate::board::{acked_addr, acked_at, off_the_wire};
use crate::leak_gate::{Answer as Judged, Place, Thing};
use crate::publication::StoredIspan;
use crate::tree::plan::whole::RecordWords;
use crate::tree::plan::Plan;
use crate::tree::read::{extent, Refusal};

/// The most values that one insert holds (wire.md §Arrangement, `insert`).
const MOST_VALUES: u64 = 262_144;

/// The most bytes of an insert's values, as its request spells them.
const MOST_BYTES: u64 = 8 * 1024 * 1024 - 4096;

/// How often in a row a draft or a record may move under a write of this run.
const TRIES: u32 = 8;

/// The words of a record that stand in its draft and are not public, from the
/// position that the public ones reach.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Staged {
    /// Where they stand, by address, in the record's order.
    spans: Vec<StoredIspan>,
    /// How many they are.
    pub(super) width: u64,
}

impl Staged {
    /// Takes `span` in behind the others, joined to the last where it goes on from
    /// it.
    fn push(&mut self, span: StoredIspan) {
        self.width += span.width;
        match self.spans.last_mut() {
            Some(last) if last.chain == span.chain && last.reach() == span.first => last.width += span.width,
            _ => self.spans.push(span),
        }
    }

    /// Returns the stretches of `span` that are none of them, each with how far into
    /// `span` it begins.
    fn not_among(&self, span: &StoredIspan) -> Vec<(u64, StoredIspan)> {
        let mut known: Vec<Range<u64>> = self.spans.iter().filter(|own| own.chain == span.chain).map(|own| own.first..own.reach()).collect();
        known.sort_by_key(|known| known.start);
        let (mut left, mut from) = (Vec::new(), span.first);
        for known in known.into_iter().chain([span.reach()..span.reach()]) {
            let upto = known.start.min(span.reach());
            if from < upto {
                left.push((from - span.first, StoredIspan { chain: span.chain.clone(), first: from, width: upto - from }));
            }
            from = from.max(known.end);
        }
        left
    }

    /// Returns the first `width` of them.
    fn first(&self, width: u64) -> Vec<StoredIspan> {
        Stood { spans: self.spans.clone() }.of(0, width)
    }

    /// Takes the first `width` of them away: they are public by now.
    fn gone_out(&mut self, width: u64) {
        self.spans = Stood { spans: std::mem::take(&mut self.spans) }.of(width, u64::MAX);
        self.width = self.width.saturating_sub(width);
    }
}

impl Run<'_> {
    /// Puts the record's words at `positions` into the draft, at its end, and takes
    /// where they stand into `staged`. A stored file whose cell is among them is
    /// placed from there on, and where the board gave no verdict it may be.
    pub(super) fn stage_part(&mut self, draft: &mut Draft, plan: &Plan, words: &RecordWords, positions: Range<u64>, staged: &mut Staged) -> Result<(), Stop> {
        let mut at = positions.start;
        self.placed_upto(plan, at);
        while at < positions.end {
            let (values, taken) = one_insert(words, at..positions.end);
            let mut tries = 0;
            loop {
                let id = self.id();
                let frame = frames::insert_values(&draft.address, draft.stands + 1, &values, draft.as_of, Some(&id));
                let answered = self.ask(&frame);
                if matches!(answered, Err(Stop::Unknown { .. })) {
                    self.perhaps_placed(plan, at + taken);
                }
                match answered? {
                    Ok(answer) => {
                        let lost = || Stop::Unknown { why: off_the_wire("insert", "it does not say where the words stand").in_a_line(), makes: Some(Makes::Words) };
                        let (chain, first) = acked_addr(&answer).and_then(|address| address.rsplit_once('.')).ok_or_else(lost)?;
                        draft.as_of = acked_at(&answer).ok_or_else(lost)?;
                        draft.stands += taken;
                        staged.push(StoredIspan { chain: chain.to_string(), first: first.parse().map_err(|_| lost())?, width: taken });
                        break;
                    }
                    // Another hand wrote in the draft, or an asking of this very
                    // insert whose answer was lost: these words are looked for
                    // before they are sent again (TREE-RECORD-1379), since what
                    // stands twice stays twice for good. What else came stays, and
                    // none of it is taken for this run's.
                    Err(rejection) if rejection.key() == "arrangement_moved" && tries < TRIES => {
                        tries += 1;
                        *draft = self.draft(&draft.address)?;
                        if let Some(stands) = self.stands_already(draft, staged, &words.part(&(at..at + taken)), taken)? {
                            staged.push(stands);
                            break;
                        }
                    }
                    Err(rejection) => return Err(Stop::Board(format!("the board refused words of the record: {}", refusal_of(&rejection)))),
                }
            }
            at += taken;
            self.answer.public.stages(&draft.address, staged.width);
            self.placed_upto(plan, at);
        }
        Ok(())
    }

    /// Returns where `own`, `width` values of the record, stand in the draft already,
    /// side by side and beside what `staged` has of it; `None` where they do not.
    fn stands_already(&self, draft: &Draft, staged: &Staged, own: &[Thing<'_>], width: u64) -> Result<Option<StoredIspan>, Stop> {
        let mut at = 0;
        for span in self.arranged(&draft.address, draft.stands)?.spans {
            let begins = at;
            at += span.width;
            if span.document().as_deref() != Some(&draft.address) {
                continue;
            }
            for (into, left) in staged.not_among(&span) {
                // Another hand's words may stand right ahead of them, or right behind.
                let Some(behind) = left.width.checked_sub(width) else { continue };
                for past in BTreeSet::from([0, behind]) {
                    if self.values(&draft.address, begins + into + past, width)?.iter().map(Vec::as_slice).eq(values_of(own)) {
                        return Ok(Some(StoredIspan { chain: left.chain, first: left.first + past, width }));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Returns the words that stand in the draft unpublished and are the record's
    /// own from position `from` on, as far as they go on.
    pub(super) fn taken_up(&mut self, draft: &Draft, words: &RecordWords, from: u64, upto: u64) -> Result<Staged, Stop> {
        let mut staged = Staged::default();
        let mut stands = 0;
        for span in self.arranged(&draft.address, draft.stands)?.spans {
            let at = stands;
            stands += span.width;
            // What was published stands there by the record's own addresses.
            if span.document().as_deref() != Some(&draft.address) || from + staged.width >= upto {
                continue;
            }
            let reach = span.width.min(upto - from - staged.width);
            let held = self.values(&draft.address, at, reach)?;
            let own = values_of(&words.part(&(from + staged.width..from + staged.width + reach)));
            let same = held.iter().zip(own).take_while(|(held, own)| held == own).count() as u64;
            if same > 0 {
                staged.push(StoredIspan { width: same, ..span });
            }
        }
        Ok(staged)
    }

    /// Reads how far the record `record` reaches: its newest version, and how many
    /// positions its publications have placed there.
    pub(super) fn head_of(&self, record: &str) -> Result<Head, Stop> {
        let gone = || Stop::Failed(format!("the record {record} is not on the board"));
        let of = |address: &str| self.reader().metadata(address)?.ok_or_else(gone);
        let member = answers::metadata(&of(record)?).ok_or_else(|| Stop::from(Refusal::shape("doc_metadata")))?.head.ok_or_else(|| Stop::Failed(format!("the record {record} has no version")))?;
        let extent = extent(&of(&member)?).map_err(|fault| Stop::Failed(format!("how far the record {record} reaches does not read: {fault:?}")))?;
        Ok(Head { record: record.to_string(), member, extent })
    }

    /// Publishes the record's words from where they are public on, a part at a time,
    /// each once its words are staged; the first with the tree's title.
    ///
    /// `judged` is the answer of the check for secrets over the whole record. Where a
    /// line of the owner's let anything pass that is still to go out, the lines are
    /// read again before each part (PUB-2917).
    pub(super) fn publish_words(&mut self, tree: &str, plan: &Plan, words: &RecordWords, judged: &mut Judged, draft: &mut Draft, staged: &mut Staged, mut head: Option<Head>) -> Result<Head, Stop> {
        let whole = plan.words.positions;
        let label = plan.words.label.end - plan.words.label.start;
        let editions = plan.editions.as_deref().unwrap_or_default();
        let (mut tries, mut moved) = (0, false);
        loop {
            let from = head.as_ref().map_or(0, |head| head.extent);
            self.public_upto(plan, head.as_ref());
            if from >= whole {
                break;
            }
            let upto = editions.iter().map(|edition| edition.positions.end).find(|end| *end > from).unwrap_or(whole).min(whole);
            if staged.width < upto - from {
                if std::mem::take(&mut moved) {
                    // A publication moves the draft that its words came from: read
                    // before the next insert, which the board would else refuse whole.
                    *draft = self.draft(&draft.address)?;
                }
                let next = from + staged.width;
                self.stage_part(draft, plan, words, next..upto, staged)?;
            }
            let spans = staged.first(upto - from);
            self.lines_still_stand(plan, judged)?;
            let arranged = self.arranged(&draft.address, self.draft(&draft.address)?.stands)?;
            let part = Part {
                judged: judged.over_part(from, words.part(&(from..upto)), spans.iter().map(|span| frames::shot_ispan(&draft.address, &format!("{}.{}", span.chain, span.first), span.width)).collect()).map_err(|fault| Stop::Failed(fault.to_string()))?,
                words: words.part(&(from..upto)),
                places: spans.iter().map(|span| place_of(&arranged, span)).collect(),
            };
            if !std::mem::replace(&mut self.said_public, true) {
                self.seat.goes_public();
            }
            match self.publish_part(tree, label, head.as_ref(), &draft.address, &part)? {
                Ok(landed) => {
                    staged.gone_out(landed.extent - from);
                    self.answer.public.stages(&draft.address, staged.width);
                    (head, tries, moved) = (Some(landed), 0, true);
                    self.answer.titled = true;
                }
                Err(rejection) if tries < TRIES => {
                    tries += 1;
                    let own = |member: &str| crate::address::document_of(member);
                    let record = head.as_ref().map(|head| head.record.clone()).or_else(|| rejection.site().addr.as_deref().and_then(own));
                    match (rejection.key(), record) {
                        ("already_published" | "head_moved", Some(record)) => {
                            let now = self.head_of(&record)?;
                            if now.extent <= from {
                                return Err(self.part_refused(&rejection));
                            }
                            // They went out by another asking, or by another run.
                            staged.gone_out(now.extent - from);
                            self.answer.public.stages(&draft.address, staged.width);
                            (head, moved) = (Some(now), true);
                            self.answer.titled = true;
                        }
                        // The draft moved between its read and the write: where
                        // the words stand in it is read again.
                        ("kept_place_moved", _) => {}
                        _ => return Err(self.part_refused(&rejection)),
                    }
                }
                Err(rejection) => return Err(self.part_refused(&rejection)),
            }
        }
        head.ok_or_else(|| Stop::Failed("the record has no words".to_string()))
    }

    /// Notes in the answer how far the record is public.
    fn public_upto(&mut self, plan: &Plan, head: Option<&Head>) {
        let Some(head) = head else { return };
        self.answer.record = Some(head.record.clone());
        self.answer.public.reaches(&plan.source.entries, &plan.words, head.extent, &|k| plan.told_path(k));
        let public = &self.answer.public;
        self.seat.public(HowFar { positions: head.extent, of: plan.words.positions, files: public.files.unwrap_or_default(), of_files: plan.source.entries.len() as u64 });
    }

    /// Reads the owner's lines again where one let something pass that is still to go
    /// out, and ends the run where it does no more. What went out by a line since
    /// taken back stops nothing: to stop there would save nothing (PUB-2851).
    fn lines_still_stand(&mut self, plan: &Plan, judged: &mut Judged) -> Result<(), Stop> {
        let out = self.answer.public.words.unwrap_or_default();
        if judged.let_pass().iter().all(|one| plan.has_gone_out(&one.place, out)) {
            return Ok(());
        }
        let lines = Lines::read_for(self.board, self.token, &self.account);
        let Err(stopped) = judged.still(&lines) else { return Ok(()) };
        let mut now = plan.clone();
        now.takes_back(&stopped, out);
        let is_out = |place: &Place| plan.has_gone_out(place, out);
        if stopped.matches.iter().all(|one| is_out(&one.place)) && stopped.unjudged.iter().all(|one| one.place().is_some_and(is_out)) {
            return Ok(());
        }
        Err(Stop::Secrets { plan: Box::new(now), out: if out > 0 { Out::Taken } else { Out::Staged } })
    }
}

/// Returns where the first position of `span` stands in the draft, where it stands
/// there still.
fn place_of(arranged: &Stood, span: &StoredIspan) -> Option<u64> {
    let mut at = 1;
    for held in &arranged.spans {
        if held.chain == span.chain && held.first <= span.first && span.reach() <= held.reach() {
            return Some(at + span.first - held.first);
        }
        at += held.width;
    }
    None
}

/// Returns `things` one value at a time.
fn values_of<'t>(things: &[Thing<'t>]) -> Vec<&'t [u8]> {
    things
        .iter()
        .flat_map(|thing| -> Box<dyn Iterator<Item = &'t [u8]> + 't> {
            match *thing {
                Thing::Text(text) => Box::new(text.chunks(1)),
                Thing::Value(value) => Box::new(std::iter::once(value)),
            }
        })
        .collect()
}

/// Returns what one insert takes of the words at `positions`, and how many
/// positions that is.
fn one_insert(words: &RecordWords, positions: Range<u64>) -> (Vec<Value1<'_>>, u64) {
    let upto = positions.end.min(positions.start + MOST_VALUES);
    let (mut values, mut taken, mut bytes) = (Vec::new(), 0, 0);
    for thing in words.part(&(positions.start..upto)) {
        // Six bytes is the most that a request spells one byte of a text in.
        let room = MOST_BYTES.saturating_sub(bytes);
        match thing {
            Thing::Value(value) => {
                let Ok(value) = std::str::from_utf8(value) else { break };
                let spelled = serde_json::Value::from(value).to_string().len() as u64 + 16;
                if taken > 0 && spelled > room {
                    break;
                }
                values.push(Value1::Atom(value));
                (taken, bytes) = (taken + 1, bytes + spelled);
            }
            Thing::Text(text) => {
                let fits = ((room.saturating_sub(16)) / 6).min(text.len() as u64) as usize;
                if fits == 0 {
                    break;
                }
                let part = &text[..fits];
                values.push(std::str::from_utf8(part).map_or(Value1::Bytes(part), Value1::Text));
                (taken, bytes) = (taken + fits as u64, bytes + 6 * fits as u64 + 16);
                if fits < text.len() {
                    break;
                }
            }
        }
    }
    (values, taken)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(first: u64, width: u64) -> StoredIspan {
        StoredIspan { chain: "1.0.1.0.64.0.1".to_string(), first, width }
    }

    /// What is known of a draft's words is taken out of what it holds, wherever in a
    /// stretch it lies: what is left is what an insert with a lost answer, or another
    /// hand, put there.
    #[test]
    fn what_is_left_of_a_stretch_is_what_was_not_known() {
        let staged = |spans: &[(u64, u64)]| {
            let mut staged = Staged::default();
            spans.iter().for_each(|(first, width)| staged.push(span(*first, *width)));
            staged
        };
        let left = |known: &[(u64, u64)], of: (u64, u64)| staged(known).not_among(&span(of.0, of.1)).into_iter().map(|(into, left)| (into, left.first, left.width)).collect::<Vec<_>>();
        assert_eq!(left(&[], (5, 10)), [(0, 5, 10)]);
        assert_eq!(left(&[(1, 9)], (1, 20)), [(9, 10, 11)], "behind what is known");
        assert_eq!(left(&[(1, 4), (10, 5)], (1, 20)), [(4, 5, 5), (14, 15, 6)], "between and behind");
        assert_eq!(left(&[(10, 5), (1, 4)], (3, 9)), [(2, 5, 5)], "in whichever order they came");
        assert_eq!(left(&[(1, 40)], (3, 9)), []);
        let elsewhere = StoredIspan { chain: "1.0.1.0.65.0.1".to_string(), ..span(1, 9) };
        assert_eq!(staged(&[(1, 9)]).not_among(&elsewhere).len(), 1, "another document's");
    }
}
