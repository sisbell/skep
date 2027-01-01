//! A publication put together from what the board serves, as its author signed it.
//!
//! [`Shot::read`] takes a version by its recorded terms: the places that its publication
//! filled, what stands at each, and the base (SIGNED-OPS-1831, SIGNED-OPS-1832).
//! [`Shot::body`] spells that with the links that went out with it, by the one builder
//! that the signer and the board spell it by. A link's end on new words is spelled by
//! places and not by addresses (SIGNED-OPS-1835), so the body needs to know which words
//! are new; [`Lineage`] tells it from the versions before, the recorded base first and
//! each other only where it has to be read.
//!
//! **What a signature leaves to the board** is held here against what was read, once the
//! signature verified ([`Lineage::settle`]): that new words rise in order from where they
//! have to begin (SIGNED-OPS-1821), that no address is given two words
//! (SIGNED-OPS-1838), and that the base is the one behind which the version's address
//! stands ([`base_fits`], SIGNED-OPS-1840).

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use serde_json::Value;
use skep_address::{Address, Nat, Span, Tumbler};
use skep_identity::{entry_body_publication, DepositHome, DepositKind, DepositRow, DepositSlot, EntryBody, MemberPositions, PublishBody, PublishRefusal, ShotBase, SlotElement};

use super::door::{Door, Read, Stop};
use super::places::{Places, Stretch};
use super::state::{self, is_own, Seen, State, MOST_WORDS};
use super::word::{Before, Begins, LinkRead, Met, Place};
use crate::address::parse_address;
use crate::board::answers::{LinkSpan, Metadata, Stretches};
use crate::board::frames::{T_CORRESPONDENCE, T_EDITION, T_READ_WITH};
use crate::board::{LinkValue, T_RETRACTION, T_SUPERSEDES};
use crate::publication::price::REQUEST_BODY_BYTES;

/// The least that one word takes in a signed body: its length and nothing more. An
/// own word of a page costs so much whatever it is.
const LEAST_WORD_BYTES: u64 = 4;

/// The most links of one home that are read for one commit: more than a signed body can hold,
/// whose least link takes more bytes than this leaves it.
///
/// No honest board has so many, nor so many in a row that it does not serve or gives no
/// position for. One that says it has would else keep a reader for good.
const MOST_LINKS: u64 = 1 << 18;

/// The most links of one home that one request asks for, where many follow on each other.
const MOST_AT_ONCE: u64 = 1024;

/// The type that the statement of a change's seal names, its first word.
pub(super) const SEAL: &str = "seal";

/// The numbers of a dotted text as a tumbler.
fn tumbler(text: &str) -> Option<Tumbler> {
    Tumbler::new(text.split('.').map(|number| number.parse::<u64>().ok().map(Nat::from)).collect::<Option<Vec<Nat>>>()?).ok()
}

/// Returns the stored spans of a link's slot, `None` where one is none.
pub(super) fn spans(slot: &[LinkSpan]) -> Option<Vec<Span>> {
    slot.iter().map(|span| Span::new(parse_address(&span.start)?.tumbler().clone(), tumbler(&span.width)?).ok()).collect()
}

/// Returns a link as a word hands it back.
pub(super) fn link_read(address: &str, home: &str, link: &LinkValue, replaces: Option<String>) -> LinkRead {
    LinkRead { address: address.to_string(), home: home.to_string(), ty: link.ty.clone(), from: link.from.clone(), to: link.to.clone(), replaces }
}

/// Returns whether the version at `version` stands behind the recorded base `base`.
///
/// One on the trunk stands behind the one before it, the first behind none or the
/// document itself. One beside the trunk stands behind the one that it is numbered
/// under, or beneath the first behind the document itself.
pub(super) fn base_fits(document: &str, version: &str, base: Option<&str>) -> bool {
    let Some(numbers) = version.strip_prefix(document).and_then(|rest| rest.strip_prefix('.')) else { return false };
    let Some((above, last)) = version.rsplit_once('.') else { return false };
    if !numbers.contains('.') {
        return match last.parse::<u64>() {
            Ok(1) => base.is_none_or(|base| base == document),
            Ok(number) => base == Some(format!("{document}.{}", number.saturating_sub(1)).as_str()),
            Err(_) => false,
        };
    }
    base == Some(above) || (base == Some(document) && above == format!("{document}.1"))
}

/// Some places in a row that a publication filled.
#[derive(Debug, Clone)]
struct Filled {
    /// The addresses there, `place` the number of the first among the filled places.
    run: Stretch,
    /// Its place in the version.
    at: u64,
    /// In which of the stretches it lies.
    stretch: usize,
    own: bool,
}

/// A publication as its version's terms and its page tell it.
#[derive(Debug)]
pub(super) struct Shot {
    pub(super) document: String,
    pub(super) version: String,
    /// Whether the document was made with it.
    pub(super) made: bool,
    pub(super) base: Option<(String, u64)>,
    pub(super) replaced: Option<Vec<(u64, u64, u64)>>,
    filled: Vec<Filled>,
    page: Vec<Stretch>,
    /// The words that were read: from which place on, and in a row.
    words: Vec<(u64, Vec<Read>)>,
    /// Whether every place's word was read.
    whole: bool,
}

impl Shot {
    /// Reads the publication that made `version`.
    ///
    /// **Cost.** One `image` for each 4,096 runs of the page, and one `retrieve_v` for each
    /// 131,072 of its places.
    pub(super) fn read(door: &Door<'_>, document: &str, version: &str, made: bool, meta: &Metadata) -> Result<Shot, Stop> {
        let no_terms = || Stop::Met(Met::NoTerms(version.to_string()));
        let disagree = || Stop::Met(Met::TermsDisagree(version.to_string()));
        let (placed, count) = (meta.placed.ok_or_else(no_terms)?, meta.own_count.ok_or_else(no_terms)?);
        let base = match (&meta.shot_base, meta.base_extent) {
            (Some(base), Some(extent)) => Some((base.clone(), extent)),
            (None, None) => None,
            _ => return Err(no_terms()),
        };
        let replaced = match &meta.stretches {
            Stretches::Unnamed => None,
            Stretches::Whole(list) if base.is_some() => Some(list.clone()),
            Stretches::Whole(_) => return Err(disagree()),
            Stretches::Unread => return Err(no_terms()),
        };
        let stands = images(placed, replaced.as_deref(), count).ok_or_else(disagree)?;
        let page = door.image(version, count, false)?;
        let mut filled = Vec::new();
        let mut number = 1;
        for (stretch, (from, width)) in stands.iter().enumerate() {
            for run in clipped(&page, *from, *width) {
                let own = is_own(document, &run.prefix);
                filled.push(Filled { at: run.place, stretch, own, run: Stretch { place: number, ..run } });
                number += filled.last().map_or(0, |last| last.run.width);
            }
        }
        // No honest board holds a body past its bound, so a count that was made up ends here
        // before a word of it is read.
        let own: u64 = filled.iter().filter(|part| part.own).map(|part| part.run.width).sum();
        if own.saturating_mul(LEAST_WORD_BYTES) > REQUEST_BODY_BYTES as u64 {
            return Err(Met::PastTheBound.into());
        }
        let whole = count <= MOST_WORDS;
        let asked: Vec<(u64, u64)> = if whole { vec![(1, count)] } else { filled.iter().filter(|part| part.own).map(|part| (part.at, part.run.width)).collect() };
        let mut read = door.words(version, &asked)?.into_iter();
        let words = asked.iter().map(|(from, width)| (*from, read.by_ref().take(*width as usize).collect())).collect();
        Ok(Shot { document: document.to_string(), version: version.to_string(), made, base, replaced, filled, page, words, whole })
    }

    /// Returns the words of the places from `at` on, so many as were asked for.
    fn words_at(&self, at: u64, width: u64) -> &[Read] {
        let found = self.words.partition_point(|(from, _)| *from <= at).checked_sub(1).and_then(|index| {
            let (from, words) = &self.words[index];
            let into = usize::try_from(at - from).ok()?;
            words.get(into..into.checked_add(usize::try_from(width).ok()?)?)
        });
        found.unwrap_or(&[])
    }

    /// Returns the filled places that hold words of the document itself, each address at
    /// the first of them.
    fn own(&self) -> Places {
        let mut own = Places::default();
        self.filled.iter().filter(|part| part.own).for_each(|part| own.put(&part.run));
        own
    }

    /// Returns whether this is the seal of a change: whether its first word says so, which
    /// its signature covers.
    pub(super) fn is_a_seal(&self) -> bool {
        let first = self.filled.first().filter(|part| part.own).and_then(|part| self.words_at(part.at, 1).first()).and_then(Read::bytes);
        first.and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok()).is_some_and(|statement| statement["type"] == SEAL)
    }

    /// Returns the signed body, `new` the words that this publication first brought in and
    /// `links` those that went out with it, in their order.
    pub(super) fn body(&self, new: &Places, links: &[Rides]) -> Result<EntryBody, Met> {
        let past = |refusal| match refusal {
            PublishRefusal::PastBudget | PublishRefusal::Unspellable => Met::PastTheBound,
        };
        let disagree = || Met::TermsDisagree(self.version.clone());
        let member = self.base.as_ref().map(|(base, _)| parse_address(base).ok_or_else(disagree)).transpose()?;
        let base = member.as_ref().zip(self.base.as_ref()).map(|(member, (_, extent))| ShotBase { member, extent: *extent });
        let mut body = PublishBody::within(REQUEST_BODY_BYTES, base).map_err(past)?;
        let mut quoted: Option<Stretch> = None;
        let window = |body: PublishBody, run: Option<Stretch>| -> Result<PublishBody, Met> {
            let Some(run) = run else { return Ok(body) };
            let start = parse_address(&run.address()).ok_or_else(disagree)?;
            NonZeroU64::new(run.width).map_or_else(|| Err(disagree()), |width| body.window(&start, width).map_err(past))
        };
        let mut parts = self.filled.iter().peekable();
        for stretch in 0..self.replaced.as_ref().map_or(1, Vec::len) {
            while let Some(part) = parts.next_if(|part| part.stretch == stretch) {
                if !part.own {
                    // One that runs on into the next is one with it.
                    match &mut quoted {
                        Some(run) if run.prefix == part.run.prefix && run.end() == part.run.first => run.width += part.run.width,
                        _ => body = window(body, quoted.replace(part.run.clone()))?,
                    }
                    continue;
                }
                body = window(body, quoted.take())?;
                let words = self.words_at(part.at, part.run.width);
                if words.len() as u64 != part.run.width {
                    return Err(disagree());
                }
                for (into, word) in words.iter().enumerate() {
                    let bytes = word.bytes().ok_or_else(|| Met::Withheld(format!("{}.{}", part.run.prefix, part.run.first + into as u64)))?;
                    body = body.push(bytes).map_err(past)?;
                }
            }
            body = window(body, quoted.take())?;
            if let Some((start, width, _)) = self.replaced.as_ref().and_then(|list| list.get(stretch)) {
                body = body.stretch(*start, *width).map_err(past)?;
            }
        }
        let mut numbers = Places::default();
        self.filled.iter().for_each(|part| numbers.put(&part.run));
        let minted = Minted { version: &self.version, document: self.made.then_some(self.document.as_str()), new, numbers: &numbers };
        let rows = links.iter().map(|link| minted.row(link)).collect::<Option<Vec<OwnedRow>>>().ok_or_else(disagree)?;
        let body = entry_body_publication(body.finish(), &rows.iter().map(OwnedRow::borrow).collect::<Vec<_>>());
        if body.as_bytes().len() > REQUEST_BODY_BYTES {
            return Err(Met::PastTheBound);
        }
        Ok(body)
    }

    /// Returns what was placed, in order, as what stands of a landing's version is told:
    /// each run of the document's own words, each run of another's, one that runs on into
    /// the next being one with it, and the end of each stretch.
    pub(super) fn pieces(&self) -> Result<Vec<Piece>, Met> {
        let disagree = || Met::TermsDisagree(self.version.clone());
        let mut out: Vec<Piece> = Vec::new();
        let mut parts = self.filled.iter().peekable();
        for stretch in 0..self.replaced.as_ref().map_or(1, Vec::len) {
            // The window that the last piece is, where it is one of this stretch.
            let mut before: Option<Stretch> = None;
            while let Some(part) = parts.next_if(|part| part.stretch == stretch) {
                let (start, width) = (parse_address(&part.run.address()).ok_or_else(disagree)?, NonZeroU64::new(part.run.width).ok_or_else(disagree)?);
                if part.own {
                    before = None;
                    out.push(Piece::Words { start, at: part.at, width: part.run.width });
                    continue;
                }
                match (&mut before, out.last_mut()) {
                    (Some(run), Some(Piece::Window { width: held, .. })) if run.prefix == part.run.prefix && run.end() == part.run.first => {
                        run.width += part.run.width;
                        *held = held.saturating_add(part.run.width);
                    }
                    _ => {
                        before = Some(part.run.clone());
                        out.push(Piece::Window { start, width });
                    }
                }
            }
            if let Some((start, width, _)) = self.replaced.as_ref().and_then(|list| list.get(stretch)) {
                out.push(Piece::Stretch { start: *start, width: *width });
            }
        }
        Ok(out)
    }

    /// Returns the values of the `width` places from `at` on, which it filled.
    pub(super) fn values_at(&self, at: u64, width: u64) -> Result<Vec<&[u8]>, Met> {
        let words = self.words_at(at, width);
        if words.len() as u64 != width {
            return Err(Met::TermsDisagree(self.version.clone()));
        }
        words.iter().map(|word| word.bytes().ok_or_else(|| Met::Withheld(self.version.clone()))).collect()
    }

    /// Returns how many places it filled.
    pub(super) fn count(&self) -> u64 {
        self.filled.iter().fold(0, |sum, part| sum.saturating_add(part.run.width))
    }

    /// Takes the words of the places that it filled into `seen`, and returns the first
    /// address that has another word there.
    pub(super) fn seen_in(&self, seen: &mut Seen) -> Option<String> {
        self.filled.iter().find_map(|part| seen.take(&[Stretch { place: part.at, ..part.run.clone() }], self.words_at(part.at, part.run.width), part.at))
    }

    /// Returns whether every word of its page was read.
    pub(super) fn is_whole(&self) -> bool {
        self.whole
    }

    /// Returns what stands at each filled place, `new` the words that are.
    pub(super) fn places(&self, new: &Places) -> Vec<Place> {
        let mut out: Vec<Place> = Vec::new();
        for part in &self.filled {
            if !part.own {
                out.push(Place::Quoted { at: part.at, from: part.run.address(), width: part.run.width });
                continue;
            }
            let mut into = 0;
            while into < part.run.width {
                let first = part.run.first + into;
                let found = new.at(&part.run.prefix, first);
                // As far as the new words go, or up to the next of them.
                let width = match &found {
                    Some(stretch) => stretch.width.min(part.run.width - into),
                    None => new.next(&part.run.prefix, first).map_or(part.run.width - into, |next| (next - first).min(part.run.width - into)),
                };
                let values = self.words_at(part.at + into, width).iter().map(|word| word.bytes().unwrap_or_default().to_vec()).collect();
                out.push(Place::Words { at: part.at + into, chain: part.run.prefix.clone(), first, values, new: found.is_some() });
                into += width;
            }
        }
        out
    }

    /// Returns whether it quotes words, and whether it kept some of its own document's.
    pub(super) fn quotes_and_keeps(&self, new: &Places) -> (bool, bool) {
        let own = self.own().by_place();
        (self.filled.iter().any(|part| !part.own), own.iter().any(|run| new.lacks(run).iter().map(|gone| gone.width).sum::<u64>() > 0))
    }
}

/// One piece of what a version's publication placed ([`Shot::pieces`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Piece {
    /// Words of the document itself: the first one's address, and their places in the version.
    Words { start: Address, at: u64, width: u64 },
    /// Words of another document, from this address on.
    Window { start: Address, width: NonZeroU64 },
    /// The end of a stretch: what it replaces of the base.
    Stretch { start: u64, width: u64 },
}

/// Returns where the filled places stand in the version, each stretch as its first place
/// and how many: where the stretches before left it.
///
/// `None` where the terms do not add up, or name a place past the `count` that there are.
fn images(placed: u64, replaced: Option<&[(u64, u64, u64)]>, count: u64) -> Option<Vec<(u64, u64)>> {
    let Some(list) = replaced else { return (placed <= count).then(|| vec![(1, placed)]) };
    let (mut put, mut gone, mut reached, mut out) = (0u64, 0u64, 1u64, Vec::with_capacity(list.len()));
    for (start, width, filled) in list {
        if *start < reached {
            return None;
        }
        let at = start.checked_add(put)?.checked_sub(gone)?;
        if at.checked_add(*filled)?.checked_sub(1)? > count {
            return None;
        }
        out.push((at, *filled));
        put = put.checked_add(*filled)?;
        gone = gone.checked_add(*width)?;
        reached = start.checked_add(*width)?;
    }
    (put == placed).then_some(out)
}

/// Returns the parts of `runs`, which are in the order of their places, that lie in the
/// `width` places from `from` on.
fn clipped(runs: &[Stretch], from: u64, width: u64) -> Vec<Stretch> {
    let end = from.saturating_add(width);
    let first = runs.partition_point(|run| run.place + run.width <= from);
    let within = runs[first..].iter().take_while(|run| run.place < end);
    within
        .filter_map(|run| {
            let (lo, hi) = (run.place.max(from), (run.place + run.width).min(end));
            (lo < hi).then(|| Stretch { prefix: run.prefix.clone(), first: run.first + (lo - run.place), width: hi - lo, place: lo })
        })
        .collect()
}

/// A link that stands where a publication wrote one.
#[derive(Debug, Clone)]
pub(super) struct Rides {
    pub(super) address: String,
    pub(super) home: String,
    pub(super) link: LinkValue,
}

impl Rides {
    /// Returns whether it is a record of where a draft's words went, which no signature
    /// covers.
    pub(super) fn is_a_record_of_words(&self) -> bool {
        self.link.typed_exactly(T_CORRESPONDENCE)
    }

    /// Returns its act, by its exact type (SIGNED-OPS-1834).
    fn kind(&self) -> DepositKind {
        let leads_from_home = matches!(self.link.from.as_slice(), [one] if one.start == self.home && one.is_unit());
        if self.link.typed_exactly(T_RETRACTION) {
            DepositKind::Retraction
        } else if self.link.typed_exactly(T_READ_WITH) {
            DepositKind::ReadWith
        } else if self.link.typed_exactly(T_SUPERSEDES) {
            DepositKind::Supersede
        } else if self.link.typed_exactly(T_EDITION) && leads_from_home {
            DepositKind::EditionClaim
        } else {
            DepositKind::Copy
        }
    }
}

/// What a commit gave addresses to, which no signer knew: spelled by a mark, or by place.
struct Minted<'m> {
    version: &'m str,
    document: Option<&'m str>,
    new: &'m Places,
    numbers: &'m Places,
}

enum OwnedElement {
    Span(Span),
    Version,
    Document,
}

enum OwnedSlot {
    Stored(Vec<OwnedElement>),
    Places(Vec<MemberPositions>),
}

struct OwnedRow {
    /// The home's address, `None` for one that the commit made.
    home: Option<Address>,
    in_the_version: bool,
    kind: DepositKind,
    ty: OwnedSlot,
    from: OwnedSlot,
    to: OwnedSlot,
}

impl Minted<'_> {
    fn row(&self, rides: &Rides) -> Option<OwnedRow> {
        let in_the_version = rides.home == self.version;
        let by_mark = in_the_version || Some(rides.home.as_str()) == self.document;
        Some(OwnedRow {
            home: if by_mark { None } else { Some(parse_address(&rides.home)?) },
            in_the_version,
            kind: rides.kind(),
            ty: OwnedSlot::Stored(spans(&rides.link.ty)?.into_iter().map(OwnedElement::Span).collect()),
            from: self.end(&rides.link.from)?,
            to: self.end(&rides.link.to)?,
        })
    }

    /// Returns an end as its signer spelled it: whole by places where it holds a new word.
    fn end(&self, slot: &[LinkSpan]) -> Option<OwnedSlot> {
        let words: Option<Vec<Stretch>> = slot.iter().map(words_of).collect();
        if let Some(words) = words.filter(|words| words.iter().any(|run| self.new.touches(run))) {
            if let Some(places) = self.by_places(&words) {
                return Some(OwnedSlot::Places(places));
            }
        }
        let elements = spans(slot)?.into_iter().zip(slot).map(|(stored, span)| match span.is_unit() {
            true if span.start == self.version => OwnedElement::Version,
            true if Some(span.start.as_str()) == self.document => OwnedElement::Document,
            _ => OwnedElement::Span(stored),
        });
        Some(OwnedSlot::Stored(elements.collect()))
    }

    /// Returns the numbers of `words`, each the lowest at which it was placed, and those
    /// that follow on each other as one.
    fn by_places(&self, words: &[Stretch]) -> Option<Vec<MemberPositions>> {
        let mut out: Vec<MemberPositions> = Vec::new();
        for run in words {
            let mut at = run.first;
            while at < run.end() {
                let found = self.numbers.at(&run.prefix, at)?;
                let width = found.width.min(run.end() - at);
                match out.last_mut() {
                    Some(last) if last.ordinal + last.width == found.place => last.width += width,
                    _ => out.push(MemberPositions { ordinal: found.place, width }),
                }
                at += width;
            }
        }
        Some(out)
    }
}

/// Returns the words that a stored span names, `None` where it names none.
fn words_of(span: &LinkSpan) -> Option<Stretch> {
    let (prefix, first) = span.start.rsplit_once('.')?;
    // Words are numbered under the number 1 of a document or a version.
    if !matches!(parse_address(prefix)?.element_field(), Some([kind]) if *kind == Nat::from(1u32)) {
        return None;
    }
    let (first, width) = (first.parse::<u64>().ok()?, span.count()?);
    first.checked_add(width)?;
    Some(Stretch { prefix: prefix.to_string(), first, width, place: 0 })
}

impl OwnedSlot {
    fn borrow(&self) -> DepositSlot<'_> {
        match self {
            OwnedSlot::Stored(elements) => DepositSlot::Stored(
                elements
                    .iter()
                    .map(|element| match element {
                        OwnedElement::Span(span) => SlotElement::Span(span),
                        OwnedElement::Version => SlotElement::Member,
                        OwnedElement::Document => SlotElement::Edition,
                    })
                    .collect(),
            ),
            OwnedSlot::Places(places) => DepositSlot::MemberPositions(places.clone()),
        }
    }
}

impl OwnedRow {
    fn borrow(&self) -> DepositRow<'_> {
        let home = match &self.home {
            Some(address) => DepositHome::Address(address),
            None if self.in_the_version => DepositHome::Member,
            None => DepositHome::Edition,
        };
        DepositRow { home, kind: self.kind, ty: self.ty.borrow(), from: self.from.borrow(), to: self.to.borrow() }
    }
}

/// What was read of the versions before a publication, and which of its words are new by
/// them.
#[derive(Debug)]
pub(super) struct Lineage {
    /// The words that no state read so far held.
    pub(super) new: Places,
    /// The states read: the recorded base alone, or each version made before.
    states: Vec<State>,
    all: bool,
    /// The act's position.
    at: u64,
}

/// What stands beside *signed* of a publication's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Settled {
    pub(super) before: Before,
    pub(super) begins: Begins,
    pub(super) words_left_unread: bool,
}

impl Lineage {
    /// Reads the recorded base of `shot`, at `at`: a version, or what the document held
    /// before its first one, whose metadata is `document`.
    pub(super) fn of_the_base(door: &Door<'_>, shot: &Shot, document: &Metadata, at: u64) -> Result<Lineage, Stop> {
        let base = match &shot.base {
            _ if shot.made => None,
            Some((base, _)) if *base != shot.document => Some(state::version(door, base, &door.metadata(base)?)?),
            _ => state::before_the_first(door, &shot.document, document)?,
        };
        let mut lineage = Lineage { new: Places::default(), states: base.into_iter().collect(), all: false, at };
        lineage.tell_the_new(shot);
        Ok(lineage)
    }

    fn tell_the_new(&mut self, shot: &Shot) {
        let mut held = Places::default();
        self.states.iter().flat_map(|state| &state.runs).for_each(|run| held.put(run));
        self.new = Places::default();
        for run in shot.own().by_place() {
            held.lacks(&run).iter().for_each(|new| self.new.put(new));
        }
    }


    /// Reads every version made before the act, and what the document held before its
    /// first.
    pub(super) fn read_all(&mut self, door: &Door<'_>, shot: &Shot, document: &Metadata) -> Result<(), Stop> {
        if self.all {
            return Ok(());
        }
        let mut states = Vec::new();
        if !shot.made {
            states.extend(state::before_the_first(door, &shot.document, document)?);
            for (version, meta) in state::versions(door, &shot.document)? {
                if version == shot.version {
                    continue;
                }
                if meta.at.ok_or_else(|| Met::NoPosition(version.clone()))? < self.at {
                    states.push(state::version(door, &version, &meta)?);
                }
            }
        }
        (self.states, self.all) = (states, true);
        self.tell_the_new(shot);
        Ok(())
    }

    /// Returns whether an end of `links` holds a word that only the versions not read yet
    /// can tell to be new or old.
    pub(super) fn decides_an_end(&self, links: &[Rides]) -> bool {
        !self.all && links.iter().flat_map(|rides| rides.link.from.iter().chain(&rides.link.to)).filter_map(words_of).any(|run| self.new.touches(&run))
    }

    /// Holds the addresses of `shot`, whose signature verified, to what they have to be,
    /// and tells what stands beside its word.
    ///
    /// Every version before is read where `every` asks for it, for a change's seal, and
    /// where the base alone does not show the new words to rise in order, or shows words
    /// that may have been added to it by themselves.
    pub(super) fn settle(&mut self, door: &Door<'_>, shot: &Shot, document: &Metadata, every: bool) -> Result<Settled, Stop> {
        let (chain, seal) = (format!("{}.0.1", shot.document), shot.is_a_seal());
        // Words behind a version's own places are an addition unless an older one held them.
        let behind = self.states.iter().any(|state| !state.behind(&shot.document).is_empty());
        if every || seal || behind || self.out_of_order(&chain).is_some() || self.too_low(&chain).is_some() {
            self.read_all(door, shot, document)?;
        }
        let mut seen = Seen::default();
        let pages = self.states.iter().filter_map(|state| Some((state.runs.as_slice(), state.words.as_deref()?, 1)));
        let own = shot.words.iter().map(|(from, words)| (shot.page.as_slice(), words.as_slice(), *from));
        for (runs, words, from) in pages.chain(own) {
            let last = from + words.len() as u64;
            let within = clipped(runs, from, last - from);
            if let Some(address) = seen.take(&within, words, from) {
                return Err(Met::OneAddressTwoWords(address).into());
            }
        }
        if let Some(address) = self.out_of_order(&chain) {
            return Err(Met::OutOfOrder(address).into());
        }
        if let Some(address) = self.too_low(&chain) {
            return Err(Met::BeginsTooLow(address).into());
        }
        let words_left_unread = !shot.whole || self.states.iter().any(|state| state.words.is_none());
        if seal && words_left_unread {
            return Err(Met::TooMuch(shot.document.clone()).into());
        }
        let addition = state::addition(&shot.document, &self.states);
        if let Some(addition) = addition.clone().filter(|_| seal) {
            return Err(Met::AdditionBefore(addition).into());
        }
        let next = self.highest(&chain) + 1;
        let begins = match (self.new.by_place().first(), addition) {
            (None, _) => Begins::NoNewWords,
            (Some(_), Some(addition)) => Begins::NotTold { addition },
            (Some(first), None) if first.first == next => Begins::Next,
            (Some(first), None) => {
                let (next, at) = (format!("{chain}.{next}"), first.address());
                if seal {
                    return Err(Met::BeginsTooHigh { next, at }.into());
                }
                Begins::Higher { next, at }
            }
        };
        let before = match (self.states.is_empty(), self.all) {
            (true, _) => Before::None,
            (false, false) => Before::BaseAlone,
            (false, true) => Before::ReadNotJudged,
        };
        Ok(Settled { before, begins, words_left_unread })
    }

    /// Returns the first new word that does not stand at the next address after the one
    /// before it, or that no publication numbered so.
    fn out_of_order(&self, chain: &str) -> Option<String> {
        let new = self.new.by_place();
        let stray = new.iter().find(|run| run.prefix != chain);
        let gap = new.windows(2).find(|pair| pair[0].end() != pair[1].first).map(|pair| &pair[1]);
        stray.or(gap).map(Stretch::address)
    }

    /// Returns the first new word where the document had given its address, or a higher one.
    fn too_low(&self, chain: &str) -> Option<String> {
        self.new.by_place().first().filter(|first| first.first <= self.highest(chain)).map(Stretch::address)
    }

    /// Returns the highest number that the states read show the document to have given.
    fn highest(&self, chain: &str) -> u64 {
        self.states.iter().flat_map(|state| &state.runs).filter(|run| run.prefix == chain).map(|run| run.end() - 1).max().unwrap_or(0)
    }
}

/// Returns the links of a home by their numbers that a commit at `at` wrote, and what is
/// missing among them, where something is.
///
/// A home's links are numbered from 1 with no hole, and their positions never fall, so
/// the first of them is found by halves (wire.md, the position-fenced read). A link with
/// no position is none that stood there before all others: where one could be of this
/// commit, that is told.
///
/// **Cost.** Two requests for each doubling of the home's links at the most, and for those
/// found one for the first 64 and then for twice as many each time.
pub(super) fn written_at(door: &Door<'_>, home: &str, at: u64) -> Result<(Vec<Rides>, Option<Met>), Stop> {
    let address = |number: u64| format!("{home}.0.2.{number}");
    let mut held: BTreeMap<u64, Option<LinkValue>> = BTreeMap::new();
    let read = |numbers: Vec<u64>, held: &mut BTreeMap<u64, Option<LinkValue>>| -> Result<(), Stop> {
        let numbers: Vec<u64> = numbers.into_iter().filter(|number| !held.contains_key(number)).collect();
        let links = door.links(&numbers.iter().map(|number| address(*number)).collect::<Vec<_>>())?;
        held.extend(numbers.into_iter().zip(links));
        Ok(())
    };
    // How far the links go: doubled until none stands, then by halves.
    let mut far = 1u64;
    loop {
        read((0..4).map(|step| far << step).collect(), &mut held)?;
        far <<= 3;
        if held.get(&far).is_none_or(Option::is_none) || far >= 1 << 48 {
            break;
        }
    }
    let mut last = held.iter().rev().find(|(_, link)| link.is_some()).map_or(0, |(number, _)| *number);
    let mut past = held.range(last + 1..).next().map_or(last + 1, |(number, _)| *number);
    while past - last > 1 {
        let middle = last + (past - last) / 2;
        read(vec![middle], &mut held)?;
        if held.get(&middle).is_some_and(Option::is_some) {
            last = middle;
        } else {
            past = middle;
        }
    }
    // The first link of the commit or of a later one.
    let (mut first, mut end) = (1, last + 1);
    let mut missing: Option<Met> = None;
    let mut passed = 0u64;
    while first < end {
        let middle = first + (end - first) / 2;
        // Where a link gives no position, the next that gives one stands for it.
        let mut told = None;
        let (mut number, mut ahead) = (middle, 1);
        while told.is_none() && number < end {
            if !held.contains_key(&number) {
                read((number..end.min(number + ahead)).collect(), &mut held)?;
                ahead = (ahead * 8).min(MOST_AT_ONCE);
            }
            told = held.get(&number).and_then(Option::as_ref).and_then(|link| link.at).map(|position| (number, position));
            passed += u64::from(told.is_none());
            if passed > MOST_LINKS {
                let lacks = if held.get(&number).is_some_and(Option::is_some) { Met::NoPosition(address(number)) } else { Met::LinkMissing(address(number)) };
                return Ok((Vec::new(), Some(lacks)));
            }
            number += 1;
        }
        match told {
            Some((number, position)) if position < at => first = number + 1,
            _ => end = middle,
        }
    }
    let mut out = Vec::new();
    let (mut number, mut ahead) = (first, 64);
    while number <= last {
        if !held.contains_key(&number) {
            read((number..=last.min(number + ahead - 1)).collect(), &mut held)?;
            ahead = (ahead * 2).min(MOST_AT_ONCE);
        }
        match held.get(&number).and_then(Option::as_ref) {
            None => missing = missing.or(Some(Met::LinkMissing(address(number)))),
            Some(link) => match link.at {
                None => missing = missing.or(Some(Met::NoPosition(address(number)))),
                Some(position) if position == at => out.push(Rides { address: address(number), home: home.to_string(), link: link.clone() }),
                Some(_) => break,
            },
        }
        number += 1;
        if number - first > MOST_LINKS {
            return Err(Met::PastTheBound.into());
        }
    }
    // One that is kept back behind the last shows where another stands behind it.
    if number > last {
        read(vec![last + 1, last + 2], &mut held)?;
        if held.get(&(last + 2)).is_some_and(Option::is_some) {
            missing = missing.or(Some(Met::LinkMissing(address(last + 1))));
        }
    }
    Ok((out, missing))
}
