//! WHAT THE RECORD OF A MERGE TELLS WHERE ITS SIDES ARE NOT READ AS THEY STOOD
//! (CHANGE-SETS-1070, CLIENT-2588).
//!
//! A merge is composed again from its sides as they stood when it was landed, and a
//! board gives up its past states. What a landing left open is on its record all the
//! same, and what went public since stands in a version. So a landing that was published
//! since and whose record has no gap that the rules left is passed by that record, and
//! the states from before it are not asked for ([`Walk::has_no_gap`]). Any other merge is
//! composed, and where that cannot be done each gap on its record is held against the
//! words that go out ([`Walk::told_by_record`]).
//!
//! **A gap is taken for closed** only where the record and the words show it: the
//! merger answered it and the words are as the answer left them, one side's words were
//! taken out whole, the words are gone, or a version has the place as it reads
//! ([`is_closed`]). Any other is not known, and nothing goes out for it (SP-14).
//!
//! **What a private side brought** is told by that side's rows. One into which nothing
//! was landed, copied or put, and that was made from no private draft, brings nothing.
//! Of any other the words are read as they stood and, where they are gone, what goes
//! out is asked in their place ([`Words::stand_in`]). It is asked for nothing where the
//! draft was only typed in since a version that has every word it took from elsewhere
//! ([`Walk::public_since`]).

use super::*;
use crate::merge::compose::SideIx;
use crate::merge::held::ispans_hold;
use crate::merge::settle::{arranged, sides_at};

/// A landing that was told by its record alone: no composition of it is held.
pub(super) struct Passed {
    /// The draft it was landed in, and its position.
    into: Address,
    at: u64,
    record: Option<Record>,
    head: String,
    sides: Vec<String>,
}

/// What goes out, as the gaps of a record are held against it. Every list has its words
/// under the addresses that they were typed at.
#[derive(Debug, Default)]
struct Now {
    text: Vec<Ispan>,
    part: Option<Vec<Ispan>>,
    /// Whether the landing stands in the draft that the text is of.
    stands: bool,
    supersedes: bool,
    /// Whether the draft is as the landing left it.
    unwritten: bool,
    /// The versions that the draft of the landing was published as since.
    since: Vec<Vec<Ispan>>,
    /// The version that what goes out goes on from.
    base: Option<Vec<Ispan>>,
    /// The head and each side of the merge as they stand, in side order, where a gap is
    /// asked for them; none for one that cannot be read.
    sides: Vec<Option<Vec<Ispan>>>,
    /// The newest of `since`, where the draft was only typed in from then on.
    public: Option<Vec<Ispan>>,
}

/// Words that were published, each with the address that it was typed at.
#[derive(Default)]
struct Typed(Vec<(Ispan, Ispan)>);

impl Typed {
    /// Returns `words` under the addresses that they were typed at.
    fn of(&self, words: &[Ispan]) -> Vec<Ispan> {
        let mut out = Vec::new();
        for r in words {
            let mut at = r.i_start;
            while at < r.reach() {
                let here = |(public, _): &&(Ispan, Ispan)| public.origin == r.origin && public.i_start <= at && at < public.reach();
                let (origin, from, next) = match self.0.iter().find(here) {
                    Some((public, typed)) => (&typed.origin, typed.i_start + (at - public.i_start), public.reach().min(r.reach())),
                    None => {
                        let edges = self.0.iter().filter(|(public, _)| public.origin == r.origin && public.i_start > at).map(|(public, _)| public.i_start);
                        (&r.origin, at, edges.min().unwrap_or(r.reach()).min(r.reach()))
                    }
                };
                out.push(Ispan::new(origin.clone(), from, next - at));
                at = next;
            }
        }
        clipped(&out, 1, width(&out) + 1)
    }

    fn word(&self, anchor: &Option<Address>) -> Option<Ispan> {
        self.of(&[position_of(anchor.as_ref()?)?]).pop()
    }
}

/// A gap of a record, its words and those that it lies between under the addresses that
/// they were typed at.
struct OnRecord {
    gap: Gap,
    after: Option<Ispan>,
    before: Option<Ispan>,
    /// The words that the places of the gap's other changes lie between.
    others: Vec<Ispan>,
}

impl OnRecord {
    fn of(gap: &Gap, typed: &Typed) -> OnRecord {
        let ispans = gap.ispans.iter().flat_map(|(side, ispan)| typed.of(std::slice::from_ref(ispan)).into_iter().map(|piece| (*side, piece))).collect();
        let ends = gap.spots.iter().map(|spot| (&spot.after, &spot.before)).chain(gap.removed.iter().map(|removed| (&removed.after, &removed.before)));
        let others = ends.flat_map(|(after, before)| [typed.word(after), typed.word(before)]).flatten().collect();
        OnRecord { after: typed.word(&gap.after), before: typed.word(&gap.before), others, gap: Gap { ispans, ..gap.clone() } }
    }

    fn words(&self) -> Vec<Ispan> {
        self.gap.ispans.iter().map(|(_, ispan)| ispan.clone()).collect()
    }

    /// Returns whether `text` has a word of the gap, or the two that an empty one lies
    /// between.
    fn meets(&self, text: &[Ispan]) -> bool {
        meets(text, &self.words(), &self.after, &self.before)
    }

    /// Returns whether what stands beside the gap's words is asked too: they are one side's
    /// alone, or their order or a line's edge is what is at stake.
    fn with_its_ends(&self) -> bool {
        matches!(self.gap.kind, GapKind::Moves | GapKind::Line) || sides_at(&self.gap).len() < 2
    }

    /// Returns whether `text` has what the merger's answer placed, word for word in one
    /// piece, and nothing of the gap besides.
    fn is_as_answered(&self, text: &[Ispan]) -> bool {
        let mut listed: Vec<Ispan> = Vec::new();
        let mut lay = |ispan: &Ispan| {
            let fresh = ispan.without(&listed);
            listed.extend(fresh);
        };
        match &self.gap.placed {
            Placement::Order(sides) => sides.iter().for_each(|side| self.gap.ispans.iter().filter(|(of, _)| of == side).for_each(|(_, ispan)| lay(ispan))),
            Placement::After | Placement::Before => self.gap.ispans.iter().for_each(|(_, ispan)| lay(ispan)),
            Placement::Omitted => {}
            // What stands there besides the gap's own words is not on record.
            Placement::Whole(_) | Placement::Own => return false,
        }
        let gone = self.words().iter().flat_map(|ispan| ispan.without(&listed)).all(|ispan| hull(text, &[ispan]).is_none());
        let there = match hull(text, &listed) {
            Some((from, to)) => clipped(text, from, to) == clipped(&listed, 1, width(&listed) + 1),
            None => match (&self.after, &self.before) {
                (Some(after), Some(before)) if listed.is_empty() => stands_in(&joined(&[after.clone(), before.clone()]), text),
                _ => false,
            },
        };
        gone && there
    }

    /// Returns the side whose words alone an answer placed, by their pieces.
    fn keeps_one(&self) -> Option<SideIx> {
        let answered = self.gap.resolved_by.as_ref().is_some_and(|by| *by != ResolvedBy::Unknown);
        match self.gap.placed.clone() {
            Placement::Order(placed) if answered && self.gap.kind != GapKind::Moves && placed.len() == 1 && sides_at(&self.gap).len() > 1 => placed.first().copied(),
            _ => None,
        }
    }

    /// Returns whether the pieces of `side`, whose text is `text`, are all that it has at
    /// the place.
    fn is_the_line_of(&self, side: SideIx, text: &[Ispan]) -> bool {
        let at = |word: &Ispan| ordinals_of(text, std::slice::from_ref(word)).first().copied();
        let from = self.after.as_ref().map_or(Some(1), |word| at(word).map(|at| at + 1));
        let to = self.before.as_ref().map_or(Some(width(text) + 1), at);
        let pieces: Vec<Ispan> = self.gap.ispans.iter().filter(|(of, _)| *of == side).map(|(_, ispan)| ispan.clone()).collect();
        from.zip(to).is_some_and(|(from, to)| clipped(text, from, to) == clipped(&pieces, 1, width(&pieces) + 1))
    }

    /// Returns whether `text` has the words around each removal that meets the gap's words.
    /// Where one of them is gone, or the removal lay at an end of the merge, the lines that
    /// are left do not tell what it meets.
    fn has_its_removals(&self, text: &[Ispan]) -> bool {
        let ended = self.gap.removed.iter().all(|removed| removed.after.is_some() && removed.before.is_some());
        self.gap.removed.is_empty() || (ended && self.others.iter().all(|word| !ordinals_of(text, std::slice::from_ref(word)).is_empty()))
    }

    /// Returns whether `version` has the place as `text` reads.
    fn stands_so_in(&self, text: &[Ispan], version: &[Ispan]) -> bool {
        let mut frame = self.words();
        let ends = || self.after.iter().chain(&self.before);
        if self.with_its_ends() {
            frame.extend(ends().chain(&self.others).cloned());
        }
        let Some((from, to)) = hull(text, &frame) else { return false };
        let end = width(text) + 1;
        // Beside a word that it lay beside in the merge, the place is read with that word.
        let is_an_end = |at: u64| ends().any(|word| clipped(text, at, at + 1) == [word.clone()]);
        let from = if from > 1 && is_an_end(from - 1) { from - 1 } else { from };
        let to = if to < end && is_an_end(to) { to + 1 } else { to };
        stands_in(&clipped(text, from, to), version)
    }

    /// Returns whether no two words of the gap, each another side's, were brought nearer
    /// to each other in `text` than `version` has them, by what was taken out between.
    fn is_no_nearer_than_in(&self, text: &[Ispan], version: &[Ispan]) -> bool {
        if self.gap.kind == GapKind::Moves {
            return true;
        }
        let mut of: Vec<(usize, Ispan)> = Vec::new();
        for (side, ispan) in &self.gap.ispans {
            let others: Vec<&Ispan> = self.gap.ispans.iter().filter(|(other, _)| other != side).map(|(_, other)| other).collect();
            of.extend(ispan.without(others).into_iter().map(|alone| (usize::from(side.0), alone)));
        }
        if self.with_its_ends() {
            let ends = self.after.iter().chain(&self.before).chain(&self.others);
            of.extend(ends.enumerate().map(|(k, word)| (usize::from(u8::MAX) + 1 + k, word.clone())));
        }
        let mut stand: Vec<(u64, u64, usize)> = Vec::new();
        let mut at = 1u64;
        for r in text {
            for (whose, words) in of.iter().filter(|(_, words)| words.origin == r.origin) {
                let (lo, hi) = (r.i_start.max(words.i_start), r.reach().min(words.reach()));
                if lo < hi {
                    stand.push((at + (lo - r.i_start), at + (hi - r.i_start), *whose));
                }
            }
            at += r.width;
        }
        stand.sort_unstable();
        stand.windows(2).filter(|two| two[0].2 != two[1].2).all(|two| {
            let (first, then) = (clipped(text, two[0].1 - 1, two[0].1), clipped(text, two[1].0, two[1].0 + 1));
            let between = clipped(text, two[0].1, two[1].0.max(two[0].1));
            let behind = ordinals_of(version, &then);
            ordinals_of(version, &first).into_iter().any(|at| {
                let next = behind.iter().copied().filter(|next| *next > at).min();
                next.is_some_and(|next| clipped(version, at + 1, next).iter().all(|piece| piece.without(&between).is_empty()))
            })
        })
    }
}

/// Returns whether the record and the words together show that nobody has to choose at `of`
/// any more. `false` says that it is not known.
fn is_closed(of: &OnRecord, now: &Now) -> bool {
    let (gap, text) = (&of.gap, now.text.as_slice());
    if by_the_rules(gap) {
        return true;
    }
    let sides = sides_at(gap);
    let answered = gap.resolved_by.as_ref().is_some_and(|by| *by != ResolvedBy::Unknown);
    // One side's pieces without what its line has between them, as an earlier version laid
    // them: nobody was shown what that makes.
    let pieces = of.keeps_one().is_some_and(|side| !now.sides.get(usize::from(side.0)).and_then(Option::as_ref).is_some_and(|text| of.is_the_line_of(side, text)));
    if answered && !pieces && (now.unwritten || (gap.kind != GapKind::Moves && of.is_as_answered(text))) {
        return true;
    }
    let words = of.words();
    if !words.is_empty() && hull(text, &words).is_none() {
        return true;
    }
    if !now.stands && !of.meets(text) {
        return true;
    }
    if !now.supersedes && now.part.as_ref().is_some_and(|part| hull(part, &words).is_none() && of.after.iter().chain(&of.before).all(|end| ordinals_of(part, std::slice::from_ref(end)).is_empty())) {
        return true;
    }
    if !pieces && gap.kind != GapKind::Moves && sides.len() > 1 && sides.iter().any(|side| ispans_hold(gap, &Placement::Order(vec![*side]), &arranged(text))) {
        return true;
    }
    // Whether moved lines stand so as the page's own is not told by their order alone.
    let base = now.base.iter().filter(|_| !now.stands && gap.kind != GapKind::Moves && of.has_its_removals(text));
    now.since.iter().chain(base).any(|version| of.stands_so_in(text, version)) || now.public.as_ref().is_some_and(|version| of.is_no_nearer_than_in(text, version))
}

impl Walk<'_, '_> {
    /// Returns whether `record`, the account's own of `landing`, says that the rules left
    /// no gap, and the draft of it was published since. Of a merge that nobody published
    /// the composition is asked for: the record that its publication writes is made of it.
    pub(super) fn has_no_gap(&self, landing: &Landing, record: &Record, publications: &[(u64, Address, Vec<Address>)]) -> bool {
        let own = account_of(&landing.draft.to_string()).as_deref() == Some(self.account);
        let published = publications.iter().any(|(at, _, drafts)| *at > landing.at && drafts.contains(&landing.draft));
        own && published && self.known(landing).is_none() && record.gaps.iter().all(by_the_rules)
    }

    /// Notes that `landing` was told by its record.
    pub(super) fn pass(&mut self, landing: &Landing, record: Option<Record>) {
        self.passed.push(Passed { into: landing.draft.clone(), at: landing.at, record, head: landing.head.clone(), sides: landing.sides.clone() });
    }

    /// Returns whether an earlier landing can have read otherwise than `later`, which was
    /// passed by its record: that one was composed with other switches than a merge has by
    /// default, or the rules settled a gap in it.
    pub(super) fn passed_otherwise(&self, later: &Landing) -> bool {
        let passed = self.passed.iter().find(|passed| (&passed.into, passed.at) == (&later.draft, later.at));
        passed.is_some_and(|passed| passed.record.as_ref().is_none_or(|record| (record.values.dedup, record.values.retype) != switches_by_default() || record.gaps.iter().any(by_the_rules)))
    }

    /// Returns the texts that the landings of [`Walk::of`] which were passed by their
    /// records were made of: the base, the head, and each side as it stands.
    pub(super) fn passed_texts(&self) -> Result<Vec<Vec<Ispan>>, Unsure> {
        let mut out = Vec::new();
        for passed in self.passed.iter().filter(|passed| self.of.contains(&(passed.into.clone(), passed.at))) {
            let mut docs: Vec<Address> = match &passed.record {
                Some(record) => std::iter::once(&record.base).chain(record.sides.iter().map(SideAt::address)).cloned().collect(),
                None => std::iter::once(&passed.head).chain(&passed.sides).filter_map(|doc| parse_address(doc)).collect(),
            };
            docs.dedup();
            for doc in docs {
                match self.reader.imaged(&doc, None) {
                    Ok(image) => out.push(ispans_of(&image.ispans)?),
                    // Its words are explained by nothing then, and looked for.
                    Err(Refusal::Unreadable(_) | Refusal::NoSuchDocument(_)) => {}
                    Err(other) => return Err(other.into()),
                }
            }
        }
        Ok(out)
    }

    /// Returns whether nothing of `landing` can go out open, told without its composition:
    /// by `on_record`, by the words, and by the versions since. `false` says that it is not
    /// known.
    pub(super) fn told_by_record(&mut self, landing: &Landing, on_record: Option<&Record>, stands: bool, publications: &[(u64, Address, Vec<Address>)], back: usize) -> Result<bool, Unsure> {
        let gaps: Vec<&Gap> = on_record.iter().flat_map(|record| &record.gaps).filter(|gap| !by_the_rules(gap)).collect();
        let named = gaps.iter().flat_map(|gap| {
            let ends = [&gap.after, &gap.before].into_iter().chain(gap.spots.iter().flat_map(|s| [&s.after, &s.before])).chain(gap.removed.iter().flat_map(|r| [&r.after, &r.before]));
            gap.ispans.iter().map(|(_, ispan)| ispan.clone()).chain(ends.filter_map(|end| position_of(end.as_ref()?))).collect::<Vec<_>>()
        });
        let typed = self.typed(&named.collect::<Vec<_>>())?;
        let public = self.public_since(landing, publications, &typed)?;
        let Some(record) = on_record else { return Ok(public.is_some()) };
        if !gaps.is_empty() {
            let gaps: Vec<OnRecord> = gaps.iter().map(|gap| OnRecord::of(gap, &typed)).collect();
            let mut now = self.now(landing, stands, publications, &typed, public.clone())?;
            if gaps.iter().any(|gap| gap.keeps_one().is_some()) {
                for side in &record.sides {
                    now.sides.push(self.version(side.address(), &typed)?);
                }
            }
            if !gaps.iter().all(|gap| is_closed(gap, &now)) {
                return Ok(false);
            }
        }
        if public.is_none() {
            self.brought(landing, record, back)?;
        }
        Ok(true)
    }

    /// Reads what the gaps of `landing` are held against.
    fn now(&self, landing: &Landing, stands: bool, publications: &[(u64, Address, Vec<Address>)], typed: &Typed, public: Option<Vec<Ispan>>) -> Result<Now, Unsure> {
        let mut since = Vec::new();
        let mut read: Vec<&Address> = Vec::new();
        for (_, member, _) in publications.iter().rev().filter(|(at, _, drafts)| *at > landing.at && drafts.contains(&landing.draft)) {
            if !read.contains(&member) {
                read.push(member);
                since.extend(self.version(member, typed)?);
            }
        }
        let is_its_draft = stands && self.going.drafts.first() == Some(&landing.draft);
        let unwritten = is_its_draft && self.reader.metadata(&landing.draft, None)?.arranged_at.position().is_some_and(|changed| changed <= landing.row);
        Ok(Now {
            text: typed.of(self.going.text),
            part: self.going.part.map(|part| typed.of(part)),
            stands,
            supersedes: self.going.supersedes && stands,
            unwritten,
            since,
            base: self.going.base.map(|(_, words)| typed.of(words)),
            sides: Vec::new(),
            public,
        })
    }

    /// Returns the words of `member`, a version or a side as it stands, `None` where this
    /// reader cannot read it.
    fn version(&self, member: &Address, typed: &Typed) -> Result<Option<Vec<Ispan>>, Unsure> {
        match self.going.base {
            Some((base, words)) if base == member => Ok(Some(typed.of(words))),
            _ => match self.reader.imaged(member, None) {
                Ok(image) => Ok(Some(typed.of(&ispans_of(&image.ispans)?))),
                Err(Refusal::Unreadable(_)) => Ok(None),
                Err(other) => Err(other.into()),
            },
        }
    }

    /// Reads which published words are `named`, a record's, and the draft words of what goes
    /// out. Those of a document that this reader cannot read stay as they are, but for a
    /// record's: its words would seem to be gone.
    fn typed(&self, named: &[Ispan]) -> Result<Typed, Unsure> {
        let mut records = owners_records(self.reader, named)?;
        let mut origins: Vec<&Address> = Vec::new();
        for r in self.going.text {
            if origins.contains(&&r.origin) {
                continue;
            }
            origins.push(&r.origin);
            let words: Vec<Ispan> = self.going.text.iter().filter(|other| other.origin == r.origin).cloned().collect();
            match owners_records(self.reader, &words) {
                Ok(more) => records.extend(more),
                Err(Refusal::Unreadable(_) | Refusal::NoSuchDocument(_)) => {}
                Err(other) => return Err(other.into()),
            }
        }
        Ok(Typed(records.iter().filter_map(|record| Some((record.to.ispan()?, record.from.ispan()?))).map(|(to, from)| (Ispan::new(to.origin, to.i_start, to.width), Ispan::new(from.origin, from.i_start, from.width))).collect()))
    }

    /// Returns the words of the newest version that the draft of `landing` was published as
    /// since, where that draft goes out and nothing but typing and taking out was done in it
    /// from then on: every word that it took from elsewhere is the version's, in its order.
    fn public_since(&self, landing: &Landing, publications: &[(u64, Address, Vec<Address>)], typed: &Typed) -> Result<Option<Vec<Ispan>>, Unsure> {
        let draft = &landing.draft;
        if self.going.drafts.first() != Some(draft) {
            return Ok(None);
        }
        let newest = publications.iter().filter(|(at, _, drafts)| *at > landing.at && drafts.contains(draft)).max_by_key(|(at, _, _)| *at);
        let Some((published, member, _)) = newest else { return Ok(None) };
        let rows = self.rows_under(&draft.to_string())?;
        let put = rows.put.iter().any(|(d, at)| d == draft && at > published) || rows.landings.iter().any(|l| l.draft == *draft && l.row > *published);
        if rows.lost || put {
            return Ok(None);
        }
        let Some(version) = self.version(member, typed)? else { return Ok(None) };
        // What was typed in the draft before the landing can be a side's.
        let typed_before = rows.typed.iter().any(|(d, at)| d == draft && *at <= landing.at);
        let mut text = typed.of(self.going.text);
        if !typed_before {
            text.retain(|r| r.origin != *draft);
        }
        Ok(is_part_of(&text, &version).then_some(version))
    }

    /// Takes up the merges that each private side of `landing` brought, the sides told by
    /// `record`: [`Walk::sides`], where the merge is not composed.
    pub(super) fn brought(&mut self, landing: &Landing, record: &Record, back: usize) -> Result<(), Unsure> {
        if back == 0 {
            return Ok(());
        }
        for side in &record.sides {
            let (side, read_at) = match side {
                SideAt::Draft { at, position, .. } => (at, *position),
                SideAt::Fork { at, .. } => (at, None),
                SideAt::Member { .. } => continue,
            };
            let meta = self.reader.metadata(side, None)?;
            if meta.published {
                continue;
            }
            let until = read_at.unwrap_or(landing.at).min(if landing.draft == *side { landing.at.saturating_sub(1) } else { landing.at });
            let rows = self.rows_under(&side.to_string())?;
            if rows.lost {
                return Err(rows_gone());
            }
            let source = meta.source.as_deref().and_then(parse_address);
            let copied = match &source {
                Some(source) if reads::trunk_of(source).is_some_and(|trunk| trunk == *source) => !self.reader.metadata(source, None)?.published,
                _ => false,
            };
            let quotes = copied || rows.put.iter().any(|(d, at)| d == side && *at <= until);
            if !quotes && !rows.landings.iter().any(|l| l.draft == *side && l.row <= until) {
                continue;
            }
            let changed = meta.arranged_at.position();
            let as_it_stands = changed.is_some_and(|changed| changed <= until);
            let read = self.stood_at(side, (!as_it_stands).then_some(until))?;
            let base = match reads::trunk_of(&record.base).filter(|trunk| *trunk != record.base) {
                Some(_) => Some(ispans_of(&self.reader.imaged(&record.base, None)?.ispans)?),
                None => None,
            };
            let stand_in = read.is_none();
            let text = read.unwrap_or_else(|| self.going.text.to_vec());
            let words = Words {
                drafts: std::slice::from_ref(side),
                text: &text,
                base: base.as_deref(),
                marker: None,
                source: source.as_ref(),
                until: Some(until),
                as_it_stands: as_it_stands && !stand_in,
                of_a_side: true,
                stand_in,
                quotes: quotes || !stand_in,
            };
            self.run(&words, back - 1)?;
        }
        Ok(())
    }

    /// Reads the words of `draft` as they stand or, where `until` is given, as they stood by
    /// that position; `None` where the board does not tell that state now.
    fn stood_at(&self, draft: &Address, until: Option<u64>) -> Result<Option<Vec<Ispan>>, Unsure> {
        let at = match until.map(|until| self.position_before(draft, until + 1)).transpose() {
            Ok(at) => at,
            Err(Unsure::Lost(_) | Unsure::Unread(Refusal::HistoryBusy)) => return Ok(None),
            Err(other) => return Err(other),
        };
        match self.reader.imaged(draft, at) {
            Ok(image) => Ok(Some(ispans_of(&image.ispans)?)),
            Err(Refusal::HistoryReclaimed { .. } | Refusal::HistoryBusy) => Ok(None),
            Err(other) => Err(other.into()),
        }
    }
}

#[cfg(test)]
mod tests;
