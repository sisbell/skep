//! WHETHER A DRAFT HAS GONE OUT, and how what is new in one that did goes on
//! (PUB-1782, PUB-1783, PUB-1784, PUB-1988, PUB-1989, PUB-1990).
//!
//! **Told by the board's rows.** A publication's row in the change feed lists
//! the version it made and then the drafts it wrote in: the draft whose text it
//! published first, then each that was named beside it (wire.md §The change
//! feed). [`outings`] reads the rows that name one draft and says of each
//! publication among them what the draft was to it ([`How`]). Neither the
//! draft's base nor its merge marker tells it. A `stage` sets a base, an
//! alternative inherits one, and a merge moves it, so a draft can have a base of
//! its own and have gone out nowhere; and one that did go out can have for its
//! base a version that it did not make.
//!
//! **What counts.** A draft has gone out where a publication made a page or a
//! version of the whole of it or of a part ([`How::Own`]), whatever was done to it
//! since. It has gone out too where another draft's publication named it beside
//! its own and that version held every word it had by then
//! ([`How::Beside`]). The side of a merge has not gone out by that
//! ([`How::Side`]): neither where the merge was published from the head, which
//! leaves the side's base where it was, nor where it was published from the draft
//! that it was landed in, whose rows name the side. A draft with nothing typed in
//! it that only another's publication named leaves no row, so nothing tells of it:
//! it can still be made into a page. And it has gone out where a landing took the words of its
//! record from it ([`How::Landed`]): its row names the versions that it made and, of private
//! documents, the draft alone (wire.md §The change feed, §Landings).
//!
//! **What cannot be told is said** ([`Unsure`]). A row that the board lost names
//! no document, and a past state that it reclaimed is gone. A read that gets no
//! answer, or that does not read whole, tells nothing. None of these is ever taken
//! for a draft that did not go out (SP-14).
//!
//! **The ways on** ([`Ways`]) are calls, each with what it is given. What is new
//! in the draft goes out as the next version of the page that holds its words. A
//! part that was chosen is put beside the words the page has: it takes none of
//! them off, and nothing else of the draft goes out. A text that holds no word of
//! any page the draft went out as gets a page of its own.
//!
//! **Cost.** One page of rows for a draft that no publication names, 4,096 rows to
//! a page. A row that names the draft as another than the first of it, or a
//! version that is not the draft's base, costs a read of a past state or two. The
//! ways on are read only where the draft did go out.

use std::collections::BTreeMap;

use serde_json::Value;
use skep_address::Address;

use crate::address::{account_of, parse_address};
use crate::board::answers::{self, ImageIspan, Metadata};
use crate::board::frames::{self, Slot, T_CORRESPONDENCE};
use crate::board::{ChangesAnswer, ChangesQuery, Rejection};
use crate::halt::Halt;

use super::base::{standing, Standing};
use super::enumerate::{merged, read_record_as};
use super::landed::{recompose, twin_records};
use super::since::{as_published, over, pair, stretches, whole_of, DraftStretch, Paired};
use super::{home_of_link, shape, trunk_of, Door, Fault, Inputs, Ispan, Publisher};

/// The rows a walk asks each page for: the wire's most.
const PAGE: u64 = 1 << 12;

/// How many private drafts back the origin of a draft's words is followed.
const COPIES: usize = 32;

/// What a draft was to a publication whose row names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// The publication was the draft's own, of the whole of it or of a part.
    Own,
    /// It was another draft's, which named this one beside its own.
    Beside {
        /// Whether the version held every word that this draft had by then.
        whole: bool,
    },
    /// It published a merge that this draft was a side of.
    Side,
    /// It was the landing of a change, whose record took words of this draft.
    Landed,
}

/// One publication whose row names a draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outing {
    /// The version it made.
    pub member: Address,
    /// The position it was committed at.
    pub at: u64,
    /// What the draft was to it.
    pub how: How,
}

impl Outing {
    /// Returns whether the draft has gone out by it.
    pub fn went_out(&self) -> bool {
        matches!(self.how, How::Own | How::Landed | How::Beside { whole: true })
    }

    /// Returns the page the version is of.
    pub fn page(&self) -> String {
        page_of(&self.member)
    }
}

/// The publications that name a draft, as one walk of the board's rows read
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outings {
    /// Each, oldest first.
    pub all: Vec<Outing>,
    /// The position the rows were read to: a later walk goes on from it.
    pub through: u64,
}

impl Outings {
    /// Returns whether the draft has gone out.
    pub fn went_out(&self) -> bool {
        self.all.iter().any(Outing::went_out)
    }

    /// Returns the newest publication of the draft's own past the position
    /// `since`.
    pub fn own_since(&self, since: u64) -> Option<&Outing> {
        self.all.iter().rev().find(|outing| outing.how == How::Own && outing.at > since)
    }

    /// Takes up what a later walk of the same draft read.
    pub fn go_on(&mut self, later: Outings) {
        self.all.extend(later.all);
        self.through = self.through.max(later.through);
    }

    /// Returns whether `member` was made by a merge that the draft was a side of.
    pub fn is_side_of(&self, member: &Address) -> bool {
        self.all.iter().any(|outing| outing.how == How::Side && outing.member == *member)
    }
}

/// Why it cannot be told whether a draft went out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsure {
    /// A read that would tell it was refused, got no answer or did not read
    /// whole.
    Unread(Fault),
    /// The board no longer holds what would tell it.
    Lost {
        /// What is gone, in words.
        what: String,
        /// The page that the draft's words may stand on, where something still
        /// names one.
        page: Option<Address>,
    },
}

impl From<Fault> for Unsure {
    fn from(fault: Fault) -> Unsure {
        match &fault {
            Fault::Halt(Halt::Refused(refused)) if refused.code == "history_reclaimed" => Unsure::Lost { what: "the board no longer holds the past state that would tell it".to_string(), page: None },
            _ => Unsure::Unread(fault),
        }
    }
}

/// One publication's row, as it names a draft.
struct Row {
    /// Its position.
    at: u64,
    /// The version it made; `None` on a row that the board lost, which names no
    /// document.
    member: Option<Address>,
    /// The draft whose text it published, where the row names one.
    first: Option<Address>,
    /// Whether it made a page.
    minted: bool,
}

/// What the rows under one draft say.
#[derive(Default)]
struct Rows {
    publications: Vec<Row>,
    /// Each landing of a change whose record was staged in the draft: its position, and each
    /// version that it made.
    records: Vec<(u64, Vec<Address>)>,
    /// Each landing of a merge in the draft: its position, its sides and the base
    /// that it recorded.
    landings: Vec<(u64, Vec<String>, Option<String>)>,
    /// Whether the board lost any of them.
    lost: bool,
    through: u64,
}

/// Returns the page a version is of.
fn page_of(member: &Address) -> String {
    trunk_of(&member.to_string()).unwrap_or_else(|| member.to_string())
}

/// Reads the rows that name `draft` past `since`.
///
/// # Errors
///
/// A page that got no answer, that the board refuses while it rebuilds its feed,
/// or one of whose rows names a document by no address; [`Unsure::Lost`] where the
/// feed no longer reaches back to `since`.
fn rows_of(door: &Door<'_>, draft: &Address, since: u64) -> Result<Rows, Unsure> {
    let under = draft.to_string();
    let mut rows = Rows { through: since, ..Rows::default() };
    let mut limit = PAGE;
    loop {
        door.count();
        let query = ChangesQuery { since: rows.through, under: Some(&under), drafts: true, limit: Some(limit) };
        let page = match door.board.changes(Some(door.token), &query).map_err(|halt| Unsure::Unread(Fault::Halt(halt)))? {
            ChangesAnswer::Page(page) => page,
            ChangesAnswer::TooLarge { fits } => {
                limit = fits;
                continue;
            }
            ChangesAnswer::Closed => return Err(Unsure::Unread(Fault::SessionEnded)),
            ChangesAnswer::HistoryReclaimed { .. } => return Err(Unsure::Lost { what: "the board lost the rows of its change feed that reach back to when the draft was made".to_string(), page: None }),
        };
        for row in &page.changes {
            let unread = || Unsure::Unread(Fault::Shape { op: "changes".to_string(), body: crate::halt::clipped(&row.to_string(), 200).to_string() });
            let docs = answers::row_docs(row).ok_or_else(unread)?;
            let marker = answers::marker_of(row).map_err(|_| unread())?;
            let at = row["at"].as_u64().ok_or_else(unread)?;
            rows.lost |= row["docs"].is_null();
            match row["op"].as_str() {
                Some("publish") => {
                    let member = docs.first().and_then(|m| parse_address(m));
                    let minted = member.as_ref().is_some_and(|m| docs.get(1).is_some_and(|page| page_of(m) == **page));
                    let first = docs.get(if minted { 2 } else { 1 }).and_then(|d| parse_address(d));
                    rows.publications.push(Row { at, member, first, minted });
                }
                Some("land") => rows.records.push((at, answers::versions_made(row).into_iter().filter_map(parse_address).collect())),
                Some("set_arrangement") => {
                    if let Some(marker) = marker {
                        rows.landings.push((at, marker.sides, row["base"].as_str().map(str::to_string)));
                    }
                }
                _ => {}
            }
        }
        rows.through = rows.through.max(page.last);
        if !page.more {
            return Ok(rows);
        }
    }
}

/// Reads `draft`'s `doc_metadata` as of `at`.
fn metadata_at(door: &Door<'_>, draft: &Address, at: u64) -> Result<Metadata, Unsure> {
    let text = draft.to_string();
    let frame = frames::doc_metadata(&[&text]);
    let v = door.read_at(at, &frame)?;
    if let Some(refused) = Rejection::of_one(&v) {
        if refused.key() == "history_reclaimed" {
            return Err(Unsure::Lost { what: "the board no longer holds the past state that would tell it".to_string(), page: None });
        }
        return Err(door.refuse(&text, &refused, &v).into());
    }
    Ok(answers::sole_entry(&v).and_then(answers::metadata).ok_or_else(|| shape(&frame, &v))?)
}

/// Reads the whole image of `doc`, as of `at` where one is given.
fn image_at(door: &Door<'_>, doc: &Address, at: Option<u64>) -> Result<Vec<ImageIspan>, Fault> {
    let text = doc.to_string();
    let read = |frame: &Value, position: Option<u64>| match position.or(at) {
        Some(at) => door.read_at(at, frame),
        None => door.read(frame),
    };
    let frame = frames::span_set(&text);
    let v = read(&frame, None)?;
    if let Some(refused) = Rejection::of(&v) {
        return Err(door.refuse(&text, &refused, &v));
    }
    let extent = answers::content_extent(&v).ok_or_else(|| shape(&frame, &v))?;
    if extent == 0 {
        return Ok(Vec::new());
    }
    let frame = frames::image(&text, 1, extent);
    let v = answers::paged_image(&frame, read)?;
    if let Some(refused) = Rejection::of(&v) {
        return Err(door.refuse(&text, &refused, &v));
    }
    answers::image_ispans(&v, extent).ok_or_else(|| shape(&frame, &v))
}

/// Returns the V-spans of `image` whose words `held` arranges, wherever.
fn standing_in(image: &[ImageIspan], held: &[ImageIspan]) -> Vec<(u64, u64)> {
    let mut by_chain: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    for r in held {
        by_chain.entry(r.prefix.as_str()).or_default().push((r.first, r.width));
    }
    let by_chain: BTreeMap<&str, Vec<(u64, u64)>> = by_chain.into_iter().map(|(chain, spans)| (chain, merged(spans))).collect();
    let mut out = Vec::new();
    for r in image {
        let spans = by_chain.get(r.prefix.as_str()).map_or(&[][..], Vec::as_slice);
        let reach = r.first + r.width;
        let from = spans.partition_point(|(first, width)| first + width <= r.first);
        for (first, width) in spans[from..].iter().take_while(|(first, _)| *first < reach) {
            let (lo, hi) = (r.first.max(*first), reach.min(first + width));
            out.push((r.ordinal + (lo - r.first), hi - lo));
        }
    }
    merged(out)
}

/// Returns how many positions `spans` cover.
fn width_of(spans: &[(u64, u64)]) -> u64 {
    spans.iter().map(|(_, width)| width).sum()
}

/// Reads the publications that name `draft`, past the position `since` or, where
/// none is given, from when it was made.
///
/// # Errors
///
/// [`Unsure`]: what stands in the way of telling whether the draft went out. The
/// session's end is among them, as [`Fault::SessionEnded`].
pub fn outings(p: &Publisher<'_>, draft: &Address, since: Option<u64>) -> Result<Outings, Unsure> {
    let door = Door::new(p.board, p.token);
    outings_with(&door, draft, since)
}

/// Reads them through `door`.
pub(crate) fn outings_with(door: &Door<'_>, draft: &Address, since: Option<u64>) -> Result<Outings, Unsure> {
    door.step("gone_out");
    let from = match since {
        Some(since) => since,
        None => door.metadata(&draft.to_string())?.at.map_or(0, |at| at.saturating_sub(1)),
    };
    let rows = rows_of(door, draft, from)?;
    let mut out = Outings { all: Vec::new(), through: rows.through };
    for (at, versions) in &rows.records {
        // The version that holds words of the draft is the record: a file's are quoted from
        // where they are public.
        out.all.extend(record_of(door, draft, versions)?.map(|member| Outing { member, at: *at, how: How::Landed }));
    }
    if since.is_some() && rows.publications.is_empty() {
        return Ok(out);
    }
    let meta = door.metadata(&draft.to_string())?;
    for row in &rows.publications {
        let Some(member) = &row.member else {
            // The row is all that is left of a publication that wrote in this
            // draft: only the draft's base can still say that it was its own.
            let then = metadata_at(door, draft, row.at).map_err(|unsure| placed(door, draft, unsure))?;
            let made = match then.base.as_deref().and_then(parse_address) {
                Some(base) if door.metadata(&base.to_string())?.at == Some(row.at) => base,
                _ => return Err(placed(door, draft, Unsure::Lost { what: "the board lost the row that would say which draft was published then".to_string(), page: None })),
            };
            out.all.push(Outing { member: made, at: row.at, how: How::Own });
            continue;
        };
        let how = if row.first.as_ref() == Some(draft) {
            if row.minted || own_version(door, draft, &meta, member, row.at, &rows)? { How::Own } else { How::Side }
        } else {
            match &row.first {
                Some(first) if named_as_a_side(door, first, draft, row.at, COPIES)? => How::Side,
                _ => How::Beside { whole: held_whole(door, draft, member, row.at)? },
            }
        };
        out.all.push(Outing { member: member.clone(), at: row.at, how });
    }
    out.all.sort_by_key(|outing| outing.at);
    // A publication of quoted words alone leaves no row under its draft once the
    // board lost its rows. The base it moved is then all there is, and that has to
    // be explained by something else to say nothing.
    if rows.lost && since.is_none() && !out.went_out() {
        if let Some(base) = meta.base.as_deref() {
            if !born_with(door, draft, &meta, base)? && !rows.landings.iter().any(|(_, _, moved)| moved.as_deref() == Some(base)) {
                return Err(Unsure::Lost { what: "the board lost the row that would say which draft made the version that this one is based on".to_string(), page: trunk_of(base).and_then(|page| parse_address(&page)) });
            }
        }
    }
    Ok(out)
}

/// Finds which of `versions`, those that a landing made, is its record, whose words came from
/// `draft`: the one that the draft's own record of what was published from it leads to
/// (wire.md §Landings). Where the board serves none of those, the last of the first versions is
/// named, since a file's next version is none.
fn record_of(door: &Door<'_>, draft: &Address, versions: &[Address]) -> Result<Option<Address>, Unsure> {
    let is_first = |version: &&Address| version.to_string().rsplit_once('.').is_some_and(|(_, number)| number == "1");
    let mut firsts: Vec<&Address> = versions.iter().filter(is_first).collect();
    if firsts.len() > 1 {
        let (home, owner) = (draft.to_string(), account_of(&draft.to_string()).unwrap_or_default());
        let subtype = frames::unit_span(T_CORRESPONDENCE).as_array().cloned().unwrap_or_default();
        let unit = frames::unit_span(&home).as_array().cloned().unwrap_or_default();
        for hit in door.addrs(&home, &frames::find_links_four(Slot::Spans(&unit), Slot::Any, Slot::Any, Slot::Spans(&subtype)))?.iter().rev() {
            let page = read_record_as(door, &owner, hit)?.and_then(|record| record.to.document());
            if let Some(version) = page.and_then(|page| firsts.iter().find(|version| page_of(version) == page)) {
                return Ok(Some((*version).clone()));
            }
        }
    }
    Ok(firsts.pop().cloned())
}

/// Returns whether the version `member` that `draft` was published into at `at`
/// was the draft's own, and not a merge's that was published from the head: only
/// the first moves the draft's base to it (CLIENT-2496).
fn own_version(door: &Door<'_>, draft: &Address, meta: &Metadata, member: &Address, at: u64, rows: &Rows) -> Result<bool, Unsure> {
    let member = member.to_string();
    // A merge that was landed in the draft since has moved the base too, and it may
    // have moved it to this very version: then the base as it stood tells it.
    let moved_since = rows.lost || rows.landings.iter().any(|(landed, _, base)| *landed > at && base.as_deref() == Some(member.as_str()));
    if meta.base.as_deref() == Some(member.as_str()) && !moved_since {
        return Ok(true);
    }
    match metadata_at(door, draft, at) {
        Ok(then) => Ok(then.base.as_deref() == Some(member.as_str())),
        Err(Unsure::Lost { what, .. }) => {
            // The base as it stands tells it all the same where it is older than
            // the version and no merge has put it there since.
            let base = meta.base.as_deref().ok_or(()).and_then(|base| door.metadata(base).map_err(|_| ()));
            let older = base.is_ok_and(|base| base.at.is_some_and(|made| made < at));
            if older && !rows.lost && !rows.landings.iter().any(|(landed, _, _)| *landed > at) {
                return Ok(false);
            }
            Err(Unsure::Lost { what, page: trunk_of(&member).and_then(|page| parse_address(&page)) })
        }
        Err(unsure) => Err(unsure),
    }
}

/// Returns whether a merge that `draft` was a side of was landed in `first`, or in
/// a private draft that `first` was copied from, before the position `at`.
fn named_as_a_side(door: &Door<'_>, first: &Address, draft: &Address, at: u64, copies: usize) -> Result<bool, Unsure> {
    let side = draft.to_string();
    let meta = door.metadata(&first.to_string())?;
    let rows = rows_of(door, first, meta.at.map_or(0, |made| made.saturating_sub(1)))?;
    if rows.landings.iter().any(|(landed, sides, _)| *landed < at && sides.contains(&side)) {
        return Ok(true);
    }
    if rows.lost {
        return Err(Unsure::Lost { what: "the board lost the rows that would say whether a merge of this draft was published".to_string(), page: None });
    }
    let Some(source) = meta.source.as_deref().and_then(parse_address) else { return Ok(false) };
    if copies == 0 || source == *draft || door.metadata(&source.to_string())?.published {
        return Ok(false);
    }
    named_as_a_side(door, &source, draft, meta.at.unwrap_or(at).min(at), copies - 1)
}

/// Returns whether `member` holds every word that `draft` had once the publication
/// at `at` had put it onto the published words.
fn held_whole(door: &Door<'_>, draft: &Address, member: &Address, at: u64) -> Result<bool, Unsure> {
    let version = image_at(door, member, None)?;
    let then = image_at(door, draft, Some(at)).map_err(|fault| match Unsure::from(fault) {
        Unsure::Lost { what, .. } => Unsure::Lost { what, page: trunk_of(&member.to_string()).and_then(|page| parse_address(&page)) },
        unsure => unsure,
    })?;
    let words = then.iter().map(|r| r.width).sum::<u64>();
    Ok(words > 0 && width_of(&standing_in(&then, &version)) == words)
}

/// Returns whether `base` is the base that `draft` was staged with.
fn born_with(door: &Door<'_>, draft: &Address, meta: &Metadata, base: &str) -> Result<bool, Unsure> {
    if meta.source.as_deref() == Some(base) {
        return Ok(true);
    }
    let Some(at) = meta.at else { return Ok(false) };
    Ok(metadata_at(door, draft, at)?.base.as_deref() == Some(base))
}

/// Returns `unsure` with the page that the draft's own records of what was
/// published from it name, where it names none yet and they do.
fn placed(door: &Door<'_>, draft: &Address, unsure: Unsure) -> Unsure {
    let Unsure::Lost { what, page: None } = unsure else { return unsure };
    let page = || -> Option<Address> {
        let home = draft.to_string();
        let subtype = frames::unit_span(T_CORRESPONDENCE).as_array().cloned().unwrap_or_default();
        let unit = frames::unit_span(&home).as_array().cloned().unwrap_or_default();
        let hits = door.addrs(&home, &frames::find_links_four(Slot::Spans(&unit), Slot::Any, Slot::Any, Slot::Spans(&subtype))).ok()?;
        let newest = hits.last()?;
        let owner = home_of_link(newest).and_then(account_of)?;
        let record = read_record_as(door, &owner, newest).ok()??;
        record.to.document().and_then(|page| parse_address(&page))
    };
    Unsure::Lost { what, page: page() }
}

// ── WHAT IS SAID OF ONE THAT DID ──────────────────────────────────────────

/// A draft that has gone out: where its words stand, and how it goes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoneOut {
    /// The version that holds the words: of what was to go out where a page the
    /// draft went out as holds any of it, else the newest the draft went out as.
    pub member: Address,
    /// Whether the version was the draft's own publication.
    pub own: bool,
    /// Each stretch of the draft that the version lacks.
    pub lacks: Vec<DraftStretch>,
    /// How what is new goes on.
    pub ways: Ways,
}

/// The ways on for a draft that has gone out, each a list of calls in order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ways {
    /// What is new goes out as the next version of the page. Empty where the page
    /// holds all that was to go out.
    pub next_version: Vec<Step>,
    /// What was to go out gets a page of its own: offered only where it holds no
    /// word of any page that the draft went out as.
    pub own_page: Vec<Step>,
}

/// A draft that a step names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    /// This one.
    Draft(Address),
    /// The one that the list's `stage` answers.
    Staged,
}

/// One call of a way on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Stage a fresh draft from a version or a draft.
    Stage {
        /// What it is copied from.
        from: Address,
    },
    /// Put words of a draft into the staged one, by reference.
    Copy {
        /// The position they are put at.
        at: u64,
        /// The draft they are in.
        source: Address,
        /// Where they stand there: each stretch's first position and width.
        spans: Vec<(u64, u64)>,
    },
    /// Open the publication, which is then confirmed as any is.
    Open {
        /// The draft it is of.
        draft: Named,
        /// The page it is the next version of, or else the account a new page is
        /// made under.
        doc: Result<Address, Address>,
        /// The drafts named beside it.
        also: Vec<Address>,
        /// The part of it that goes out; the whole where there is none.
        selection: Vec<Ispan>,
        /// Whether a new page claims the draft's edition.
        claim: bool,
    },
    /// Merge the draft with the page's newest version.
    Compose {
        /// The page.
        doc: Address,
        /// The draft.
        draft: Address,
    },
    /// Publish that merge.
    Land,
}

/// Returns what is to be said of the draft that `inputs` name, as `image` has it
/// now: which version among those of `outings` holds its words, and how it goes on.
///
/// `chosen` are the V-spans of the part that was chosen, or `None` for the whole
/// draft. It answers `None` where the draft has not gone out and no version of
/// another draft's publication holds a word of what was chosen.
///
/// # Errors
///
/// The reads' faults.
pub fn gone_out(p: &Publisher<'_>, inputs: &Inputs, image: &[ImageIspan], chosen: Option<&[(u64, u64)]>, outings: &Outings) -> Result<Option<GoneOut>, Fault> {
    let door = Door::new(p.board, p.token);
    door.step("gone_out");
    // Words that stand under the address they were typed at, as an undo or a
    // restore puts them, are held against the version under the one they were
    // published at.
    let records = twin_records(&door, p, inputs, &whole_of(image)?)?;
    let now = as_published(image, &records);
    let whole = vec![(1, image.iter().map(|r| r.width).sum::<u64>())];
    let asked = chosen.map_or(whole, |spans| merged(spans.to_vec()));
    // The newest version of each page that a publication put words of the draft
    // on, newest first: a passage that a publication named beside another stands
    // on that other's page, though the draft as a whole did not go out there.
    let mut pages: Vec<&Outing> = Vec::new();
    for outing in outings.all.iter().rev() {
        if pages.iter().all(|seen| seen.page() != outing.page()) {
            pages.push(outing);
        }
    }
    let mut holder = None;
    let mut newest = None;
    for outing in pages {
        let version = image_at(&door, &outing.member, None)?;
        let held = standing_in(&now, &version);
        if holder.is_none() && !common(&held, &asked).is_empty() && (outing.how != How::Side) {
            holder = Some((outing, version));
        } else if newest.is_none() && outing.went_out() {
            newest = Some((outing, version));
        }
        if holder.is_some() {
            break;
        }
    }
    let shares = holder.is_some();
    let Some((outing, version)) = holder.or(newest) else { return Ok(None) };
    let own = outing.how == How::Own;
    let lacks = stretches(image, &pair(&version, &now).added);
    let page = parse_address(&outing.page()).unwrap_or_else(|| outing.member.clone());
    let going = Going { door: &door, p, inputs, image, now: &now, part: chosen.is_some(), asked: &asked, page: &page, version: &version, member: &outing.member, own };
    let next_version = going.next_version()?;
    let own_page = if shares || inputs.mint.is_none() || going.reads_as_the_page()? { Vec::new() } else { going.own_page() };
    Ok(Some(GoneOut { member: outing.member.clone(), own, lacks, ways: Ways { next_version, own_page } }))
}

/// Returns the overlap of two lists of V-spans, each sorted.
fn common(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for &(from, width) in a {
        for &(other, wide) in b {
            let (lo, hi) = (from.max(other), (from + width).min(other + wide));
            if lo < hi {
                out.push((lo, hi - lo));
            }
        }
    }
    merged(out)
}

/// Returns where each of `spans`, V-spans of a draft, goes in a version that
/// `paired` holds against it: behind the word that it follows in the draft and
/// that the version has too, or at the start. The places are those that the calls
/// name one after the other, each counted with what went in before it.
fn places(paired: &Paired, spans: &[(u64, u64)]) -> Vec<(u64, (u64, u64))> {
    let mut out: Vec<(u64, (u64, u64))> = spans
        .iter()
        .map(|&span| {
            let before = paired.same.partition_point(|s| s.now < span.0).checked_sub(1).map(|k| &paired.same[k]);
            (before.map_or(1, |s| s.told + (span.0 - s.now).min(s.width)), span)
        })
        .collect();
    out.sort_unstable();
    let mut put = 0;
    for (at, span) in &mut out {
        *at += put;
        put += span.1;
    }
    out
}

/// What the ways on are worked out from.
struct Going<'a> {
    door: &'a Door<'a>,
    p: &'a Publisher<'a>,
    inputs: &'a Inputs,
    /// The draft as it arranges its words.
    image: &'a [ImageIspan],
    /// The same, each word under the address it was published at.
    now: &'a [ImageIspan],
    /// Whether a part was chosen, and where what was to go out stands.
    part: bool,
    asked: &'a [(u64, u64)],
    page: &'a Address,
    /// The version that holds the draft's words, and its image.
    member: &'a Address,
    version: &'a [ImageIspan],
    own: bool,
}

impl Going<'_> {
    /// Returns the drafts that a publication from another draft names: this one,
    /// and each it names itself.
    fn beside(&self) -> Vec<Address> {
        std::iter::once(&self.inputs.draft).chain(&self.inputs.also).cloned().collect()
    }

    /// Returns the calls by which what is new goes out as the page's next version.
    ///
    /// The whole of a draft that is based on the page is opened as that page's next
    /// version, or merged with the newest where the page has gone on. A part is
    /// published out of the draft itself, beside the words of the newest version,
    /// where the draft still holds each of those. Else a draft staged from the
    /// newest version takes what is new, each stretch behind the word it follows in
    /// this one: so nothing is taken off the page, and no other word of the draft
    /// goes out.
    fn next_version(&self) -> Result<Vec<Step>, Fault> {
        let head = self.door.metadata(&self.page.to_string())?.head.as_deref().and_then(parse_address).unwrap_or_else(|| self.member.clone());
        let newest = if head == *self.member { self.version.to_vec() } else { image_at(self.door, &head, None)? };
        // What the version lacks of what was asked for, and the newest does too.
        let (then, on_the_newest) = (pair(self.version, self.now), pair(&newest, self.now));
        let fresh = common(&common(&then.added, self.asked), &on_the_newest.added);
        let as_it_went_out = then.added.is_empty() && then.gone.is_empty() && then.same.len() <= 1;
        if fresh.is_empty() && (self.part || !self.own || as_it_went_out) {
            return Ok(Vec::new());
        }
        let meta = self.door.metadata(&self.inputs.draft.to_string())?;
        let base = meta.base.as_deref().and_then(parse_address).filter(|base| page_of(base) == self.page.to_string());
        let at_head = match &base {
            Some(base) => matches!(standing(self.p, self.page, base)?, Standing::AtHead),
            None => false,
        };
        let open = |draft: Named, also: Vec<Address>, selection: Vec<Ispan>| Step::Open { draft, doc: Ok(self.page.clone()), also, selection, claim: false };
        let here = Named::Draft(self.inputs.draft.clone());
        if self.own && base.is_some() && !self.part {
            return Ok(if at_head { vec![open(here, self.inputs.also.clone(), Vec::new())] } else { vec![Step::Compose { doc: self.page.clone(), draft: self.inputs.draft.clone() }, Step::Land] });
        }
        if self.own && at_head && on_the_newest.gone.is_empty() {
            let kept = standing_in(self.now, &newest);
            let spans = merged(kept.into_iter().chain(self.asked.iter().copied()).collect());
            return Ok(vec![open(here, self.inputs.also.clone(), whole_of(&over(self.image, &spans))?)]);
        }
        let mut steps = vec![Step::Stage { from: head }];
        for (at, span) in places(&on_the_newest, &fresh) {
            match steps.last_mut() {
                Some(Step::Copy { at: before, spans, .. }) if *before + width_of(spans) == at => spans.push(span),
                _ => steps.push(Step::Copy { at, source: self.inputs.draft.clone(), spans: vec![span] }),
            }
        }
        steps.push(open(Named::Staged, self.beside(), Vec::new()));
        Ok(steps)
    }

    /// Returns the calls by which what was to go out gets a page of its own: from a
    /// draft of its own, which has gone out nowhere.
    fn own_page(&self) -> Vec<Step> {
        let Some(mint) = self.inputs.mint.clone() else { return Vec::new() };
        let selection = if self.part { whole_of(&over(self.image, self.asked)).unwrap_or_default() } else { Vec::new() };
        vec![Step::Stage { from: self.inputs.draft.clone() }, Step::Open { draft: Named::Staged, doc: Err(mint), also: self.beside(), selection, claim: self.inputs.claim }]
    }

    /// Returns whether what was to go out reads as the page does, though its words
    /// were typed again: then it gets no page of its own.
    fn reads_as_the_page(&self) -> Result<bool, Fault> {
        let wide = self.version.iter().map(|r| r.width).sum::<u64>();
        let words = |doc: &Address, spans: &[(u64, u64)]| -> Result<Vec<String>, Fault> {
            let bytes = self.door.readable(&doc.to_string(), spans)?.into_iter().flatten().collect::<Vec<_>>().concat();
            Ok(String::from_utf8_lossy(&bytes).split_whitespace().map(str::to_string).collect())
        };
        let (text, page) = (words(&self.inputs.draft, self.asked)?, words(self.member, &[(1, wide)])?);
        Ok(text.is_empty() || page.windows(text.len()).any(|run| run == text) || (!page.is_empty() && text.windows(page.len()).any(|run| run == page)))
    }
}

/// Returns each stretch of the draft that `inputs` name, as it stands now, that the
/// version `member` lacks: what was typed since its request went out and, where a part
/// was chosen, what was not.
///
/// # Errors
///
/// The reads' faults.
pub fn lacked_by(p: &Publisher<'_>, inputs: &Inputs, member: &Address) -> Result<Vec<DraftStretch>, Fault> {
    let door = Door::new(p.board, p.token);
    door.step("gone_out");
    let image = image_at(&door, &inputs.draft, None)?;
    let records = twin_records(&door, p, inputs, &whole_of(&image)?)?;
    let version = image_at(&door, member, None)?;
    Ok(stretches(&image, &pair(&version, &as_published(&image, &records)).added))
}

/// Returns `inputs` with each chosen ispan that the draft arranges no longer
/// followed to the words it was published as, where a publication put them out
/// since: they stand in the draft under another address then.
///
/// It answers `None` where nothing chosen is followed.
///
/// # Errors
///
/// The reads' faults.
pub fn followed_through(p: &Publisher<'_>, inputs: &Inputs) -> Result<Option<Inputs>, Fault> {
    let door = Door::new(p.board, p.token);
    door.step("gone_out");
    let image = image_at(&door, &inputs.draft, None)?;
    let records = twin_records(&door, p, inputs, &inputs.selection)?;
    let mut selection: Vec<Ispan> = Vec::new();
    let mut followed = false;
    for ispan in &inputs.selection {
        let chain = ispan.chain();
        let stands = image.iter().any(|r| r.prefix == chain && r.first <= ispan.i_start && ispan.reach() <= r.first + r.width);
        if stands || !inputs.is_named_draft(&ispan.origin) {
            selection.push(ispan.clone());
            continue;
        }
        for (piece, _, by_reference) in recompose(ispan, &records) {
            followed |= by_reference;
            match selection.last_mut() {
                Some(last) if last.origin == piece.origin && last.reach() == piece.i_start => last.width += piece.width,
                _ => selection.push(piece),
            }
        }
    }
    Ok(followed.then(|| Inputs { selection, ..inputs.clone() }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::board::{Board, Token};
    use crate::dial::{DialError, Dialer, Headers, Request, RequestHead, Response, StreamedResponse};
    use crate::origin::Origin;

    /// The page `P`, with two versions, and the drafts `D`, `R` and `C`.
    const P: &str = "1.0.1.0.70";
    const D: &str = "1.0.1.0.64";
    const R: &str = "1.0.1.0.65";
    const C: &str = "1.0.1.0.66";

    /// A board that is its rows, its documents' metadata, now and as of a position,
    /// and their images, each `(first, width)` over the page's chain.
    #[derive(Clone, Default)]
    struct Told {
        /// The status of every page of rows, where it is no 200, with its token.
        refused: Option<(u16, &'static str)>,
        rows: BTreeMap<&'static str, Vec<Value>>,
        meta: BTreeMap<&'static str, Value>,
        then: BTreeMap<(&'static str, u64), Value>,
        /// Past states are reclaimed.
        reclaimed: bool,
        images: BTreeMap<String, Vec<(u64, u64)>>,
    }

    fn reply(status: u16, body: Value) -> Response {
        Response { status, headers: Headers(Vec::new()), body: body.to_string().into_bytes() }
    }

    impl Told {
        fn answer(&self, frame: &Value, at: Option<u64>) -> Value {
            let doc = |v: &Value| v.as_str().unwrap().to_string();
            match frame["op"].as_str().unwrap() {
                "doc_metadata" => {
                    let d = doc(&frame["docs"][0]);
                    let terms = at.and_then(|at| self.then.iter().find(|((of, then), _)| *of == d && *then == at).map(|(_, v)| v)).or_else(|| self.meta.get(d.as_str())).unwrap_or_else(|| panic!("{d} at {at:?}"));
                    let mut entry = json!({"doc": d, "owner": "1.0.1", "published": d.starts_with(P), "base": null, "source": null, "merge": null, "at": 1, "arranged_at": 1});
                    entry.as_object_mut().unwrap().extend(terms.as_object().unwrap().clone());
                    json!({"resp": "doc_metadata", "as_of": 99, "docs": [entry]})
                }
                "retrieve_doc_v_span_set" => {
                    let extent: u64 = self.images[&key(&doc(&frame["doc"]), at)].iter().map(|(_, width)| width).sum();
                    json!({"resp": "span_set", "as_of": 99, "set": [{"start": "1.1", "width": format!("0.{extent}")}]})
                }
                "image" => {
                    let ispans: Vec<Value> = self.images[&key(&doc(&frame["d"]), at)].iter().map(|(first, width)| json!({"i_start": format!("{P}.0.1.{first}"), "width": width.to_string()})).collect();
                    json!({"resp": "ispans", "as_of": 99, "ispans": ispans})
                }
                "find_links_ftt" => json!({"resp": "addrs", "as_of": 99, "addrs": []}),
                op => panic!("{op}"),
            }
        }
    }

    fn key(doc: &str, at: Option<u64>) -> String {
        format!("{doc}@{}", at.map_or("now".to_string(), |at| at.to_string()))
    }

    impl Dialer for Told {
        fn exchange(&self, _: &Origin, req: &Request) -> Result<Response, DialError> {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            Ok(match req.path.as_str() {
                "/op" => reply(200, self.answer(&body, None)),
                "/op-at" if self.reclaimed => reply(410, json!({"error": "history_reclaimed", "floor": 90})),
                "/op-at" => reply(200, self.answer(&body["frame"], body["at"].as_u64())),
                path => match self.refused {
                    Some((status, error)) => reply(status, json!({"error": error})),
                    None => {
                        let under = path.split('&').find_map(|pair| pair.strip_prefix("under=")).unwrap();
                        let rows = self.rows.get(under).cloned().unwrap_or_default();
                        let since = path.split(['?', '&']).find_map(|pair| pair.strip_prefix("since=")).unwrap().parse().unwrap();
                        let last = rows.last().map_or(since, |row| row["at"].as_u64().unwrap());
                        reply(200, json!({"changes": rows, "last": last, "more": false}))
                    }
                },
            })
        }

        fn stream(&self, _: &Origin, _: &RequestHead, _: &mut dyn std::io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
            unreachable!("nothing here streams")
        }
    }

    /// What the rows of `D` say, read from when it was made.
    fn read(told: Told) -> Result<Outings, Unsure> {
        let board = Board::new(Origin::parse("http://127.0.0.1:8642").unwrap(), Arc::new(told));
        let token = Token::parse(&"9f".repeat(16)).unwrap();
        let door = Door::new(&board, &token);
        outings_with(&door, &parse_address(D).unwrap(), None)
    }

    fn publish(at: u64, docs: &[&str]) -> Value {
        json!({"at": at, "op": "publish", "docs": docs, "base": null})
    }

    /// A row that the board lost: its op where the journal still tells it.
    fn lost(at: u64, op: Option<&str>) -> Value {
        json!({"at": at, "op": op, "docs": null, "base": null, "merge": null})
    }

    fn landing(at: u64, draft: &str, side: &str) -> Value {
        json!({"at": at, "op": "set_arrangement", "docs": [draft], "base": format!("{P}.1"), "merge": {"head": format!("{P}.1"), "sides": [side]}})
    }

    /// What a draft was to each publication that its rows name, by the row and by
    /// nothing else that seems to tell it: its base tells that a version was not its
    /// own only where the row leaves it open, and another draft's landing that it was
    /// a side of one, also where that draft is a copy of the one landed in.
    #[test]
    fn a_draft_is_told_what_it_was_to_each_publication() {
        let (v1, v2) = (format!("{P}.1"), format!("{P}.2"));
        let page = |v: &str| json!({"published": true, "at": 20, "base": null, "doc": v});
        let how = |told: Told| read(told).unwrap().all.iter().map(|outing| outing.how).collect::<Vec<_>>();
        let world = |rows: Vec<Value>, of_r: Vec<Value>, base: Option<&str>| Told {
            rows: BTreeMap::from([(D, rows), (R, of_r), (C, vec![landing(8, C, D)])]),
            meta: BTreeMap::from([(D, json!({"at": 5, "base": base})), (R, json!({"at": 6})), (C, json!({"at": 7})), ("1.0.1.0.70.1", page("1")), ("1.0.1.0.70.2", page("2"))]),
            then: BTreeMap::from([((D, 20), json!({"at": 5, "base": base}))]),
            images: BTreeMap::from([(key(&v1, None), vec![(1, 10)]), (key(D, Some(20)), vec![(3, 4)])]),
            ..Told::default()
        };
        assert_eq!(how(world(vec![], vec![], Some(&v1))), [], "a base of its own says nothing");
        assert_eq!(how(world(vec![publish(20, &[&v1, P, D])], vec![], None)), [How::Own], "the page it made");
        assert_eq!(how(world(vec![publish(20, &[&v2, D])], vec![], Some(&v2))), [How::Own], "the version it made");
        assert_eq!(how(world(vec![publish(20, &[&v2, D])], vec![], Some(&v1))), [How::Side], "a merge from the head leaves its base");
        // Written on and brought up to date, the draft has the version for its base after
        // all: a merge put it there, not its own publication.
        let mut brought = landing(30, D, R);
        brought["base"] = json!(v2);
        let mut since = world(vec![publish(20, &[&v2, D]), brought], vec![], Some(&v2));
        since.then.insert((D, 20), json!({"at": 5, "base": v1}));
        assert_eq!(how(since.clone()), [How::Side], "a merge moved its base to the version since");
        since.then.insert((D, 20), json!({"at": 5, "base": v2}));
        assert_eq!(how(since), [How::Own], "it had that base before the merge");
        assert_eq!(how(world(vec![publish(20, &[&v1, P, R, D])], vec![], None)), [How::Beside { whole: true }]);
        assert_eq!(how(world(vec![publish(20, &[&v1, P, R, D])], vec![landing(9, R, D)], None)), [How::Side]);
        let mut copied = world(vec![publish(20, &[&v1, P, R, D])], vec![], None);
        copied.meta.insert(R, json!({"at": 9, "source": C}));
        assert_eq!(how(copied), [How::Side], "a copy of the draft that the merge was landed in");
        let mut lacking = world(vec![publish(20, &[&v1, P, R, D])], vec![], None);
        lacking.images.insert(key(D, Some(20)), vec![(3, 4), (30, 1)]);
        assert_eq!(how(lacking), [How::Beside { whole: false }], "one word of it stands nowhere");
    }

    /// A landing that took its record's words from the draft is one by which it went out. Its row
    /// names the versions of the files and of the record, and the draft alone of what is private;
    /// the version told is the record's.
    #[test]
    fn a_draft_whose_words_a_landing_took_has_gone_out() {
        let lands = |at: u64, docs: &[&str]| json!({"at": at, "op": "land", "docs": docs, "base": null});
        let (file, record) = ("1.0.1.0.80.7", "1.0.1.0.90.1");
        let told = read(Told {
            rows: BTreeMap::from([(D, vec![lands(20, &["1.0.1.0.60", file, record, "1.0.1.0.80", "1.0.1.0.90", D])])]),
            meta: BTreeMap::from([(D, json!({"at": 5, "base": null}))]),
            ..Told::default()
        })
        .unwrap();
        let [outing] = &told.all[..] else { panic!("{:?}", told.all) };
        assert_eq!((outing.member.to_string(), outing.at, outing.how, outing.went_out()), (record.to_string(), 20, How::Landed, true));
    }

    /// A board that cannot say it is never taken to say that the draft did not go out:
    /// a page of rows refused, a row or a past state that is gone, and a base that no
    /// row that is left explains. What still tells it is taken.
    #[test]
    fn what_the_board_can_no_longer_say_is_never_that_it_did_not_go_out() {
        let v1 = format!("{P}.1");
        let world = |rows: Vec<Value>, base: Option<&str>| Told {
            rows: BTreeMap::from([(D, rows)]),
            meta: BTreeMap::from([(D, json!({"at": 5, "base": base, "source": R})), (R, json!({"at": 4})), ("1.0.1.0.70.1", json!({"at": 20, "published": true}))]),
            then: BTreeMap::from([((D, 5), json!({"at": 5, "base": null})), ((D, 20), json!({"at": 5, "base": base}))]),
            ..Told::default()
        };
        for refused in [(503, "feed_rebuilding"), (500, "history_io")] {
            assert!(matches!(read(Told { refused: Some(refused), ..world(vec![], None) }), Err(Unsure::Unread(Fault::Halt(_)))), "{refused:?}");
        }
        assert!(matches!(read(Told { refused: Some((410, "history_reclaimed")), ..world(vec![], None) }), Err(Unsure::Lost { .. })));
        let own = read(world(vec![lost(5, None), lost(20, Some("publish"))], Some(&v1))).unwrap();
        assert_eq!((own.all[0].member.to_string(), own.all[0].how), (v1.clone(), How::Own), "its base was made by that very commit");
        let says = |rows: Vec<Value>, base: Option<&str>| matches!(read(world(rows, base)), Err(Unsure::Lost { .. }));
        assert!(says(vec![lost(20, Some("publish"))], None), "another draft's, and nothing says whose");
        assert!(says(vec![lost(5, None)], Some(&v1)), "words quoted alone leave no row: the base it was not made with is all that is left");
        assert!(!says(vec![lost(5, None)], None), "none can have moved the base of one that has none");
        assert!(matches!(read(Told { reclaimed: true, ..world(vec![publish(20, &[&format!("{P}.2"), D]), landing(30, D, R)], Some(&v1)) }), Err(Unsure::Lost { .. })), "the past state that would tell it is gone");
    }
}
