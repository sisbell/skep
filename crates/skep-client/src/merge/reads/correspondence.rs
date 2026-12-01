//! The publication's correspondence records, read and mapped through.
//!
//! [`owners_records`] reads every origin's records among a state's ispans,
//! each in its owner's account, and [`records_of`] the records of the
//! person's own origins alone, the twin fence's read. [`mapped_image`] maps
//! an image through them at its own spelling, each ispan keyed by its
//! I-address prefix: the words a publication made public come back as the
//! published span they became on the trunk's chain, and an ispan minted under
//! a member's chain stays under that chain. It is the mapping of every
//! write of a state the board held — the restore's (the `history` module)
//! and the take-backs' (the `undo` module) — and of a comparison by
//! identity, the diff's. [`mapped`] is the same walk over the core's ispans,
//! each origin the trunk, which no write sends.

use std::collections::HashSet;

use serde_json::Value;
use skep_address::Address;

use crate::address::parse_address;
use crate::board::answers::LinkValue;
use crate::board::{answers, frames, Image, Rejection};
use crate::dial::DialError;
use crate::halt::Halt;
use crate::merge::compose::Ispan;
use crate::publication::enumerate::MAX_WIRE_LIST;
use crate::publication::{self, home_of_link, owned_by};

use super::addresses::account_of;
use super::reader::{shape, Reader};
use super::refusal::Refusal;

// ── the correspondence records ────────────────────────────────────────────

/// Reads the correspondence records of `account`'s own origins, at the head.
///
/// The origins are those among `state`'s ispans. It is the shot's read of its
/// twins (the `windows` module), the twin fence's own: the fence reads the
/// records of each draft the shot names, every one the merger's own, and
/// those alone (wire.md §The publish shot and head-float). So
/// [`records_held_to`] reads each distinct origin `account` owns exactly,
/// every record held to `account`; an origin of another account's is not
/// read, and its words stay as read.
///
/// # Errors
///
/// [`records_held_to`]'s.
pub(crate) fn records_of(
    reader: &Reader<'_>,
    account: &str,
    state: &[Ispan],
) -> Result<Vec<publication::Record>, Refusal> {
    records_held_to(reader, state, |origin| {
        owned_by(&origin.to_string(), account).then(|| account.to_string())
    })
}

/// Reads every origin's correspondence records, each in its owner's account.
///
/// The origins are those among `state`'s ispans, and the reads are made at
/// the head. It is the read every write of a state the board held maps the
/// state through before it is sent — the restore's (the `history` module),
/// the undo's and the withdrawal's undo's (the `undo` module) — and the read
/// a comparison by identity maps its texts through, the diff's
/// (`history::records`). A state or a text can hold another account's
/// draft's words by identity — a window onto the draft, a mark of it or a
/// copy from it — and only that draft's owner's own shot re-mints them and
/// homes a record for them in the draft (wire.md §The publish shot and
/// head-float: every named draft the caller's own; the correspondence
/// records), so each origin's records are read in its owner's account, as a
/// publication reads a window's (the link-sets design §5.5;
/// `publication::parts`'s `window_records`): [`records_held_to`] over every
/// distinct origin, each held to the account it lies in. The board answers
/// a reader only the links homed where it may read (wire.md §The read
/// predicate), so an origin the reader may not read yields no record, and
/// its words stay as read.
///
/// # Errors
///
/// [`records_held_to`]'s.
pub(crate) fn owners_records(
    reader: &Reader<'_>,
    state: &[Ispan],
) -> Result<Vec<publication::Record>, Refusal> {
    records_held_to(reader, state, account_of)
}

/// Reads each origin's correspondence records, held to `held_to`'s account.
///
/// It is the one loop of [`records_of`] and [`owners_records`], over the
/// origins among `state`'s ispans, at the head. Each distinct origin is taken
/// in ispan order, and `held_to` names the account its records are held to,
/// or none, which leaves it unread. One four-set read per chunk of each
/// taken origin's spans, each span once however many ispans of `state` hold
/// it — `{home: [the origin], from: [the spans], ty: [the correspondence
/// class]}`, the twin fence's own read — each hit judged off its address
/// (the owned-home test: a hit homed in no document of that account's
/// exactly is never read), and the hits that pass it read together, one
/// `read_link` list a chunk ([`link_values`]), each kept by `Record::of` as
/// a record of that account's; a hit whose record is kept is not asked
/// again. The reads are made at the head and never at the
/// state's position, since a record minted after the state must be seen.
///
/// # Errors
///
/// The reads' refusals: `withheld` on an origin as [`Refusal::Unreadable`],
/// `doc_not_registered` as [`Refusal::NoSuchDocument`], an answer of
/// another shape faced, the reader's other errors.
fn records_held_to(
    reader: &Reader<'_>,
    state: &[Ispan],
    held_to: impl Fn(&Address) -> Option<String>,
) -> Result<Vec<publication::Record>, Refusal> {
    let subtype =
        frames::unit_span(frames::T_CORRESPONDENCE).as_array().cloned().unwrap_or_default();
    let mut distinct: Vec<&Address> = Vec::new();
    for ispan in state {
        if !distinct.contains(&&ispan.origin) {
            distinct.push(&ispan.origin);
        }
    }
    let mut records: Vec<publication::Record> = Vec::new();
    // The links whose records are kept, as the hits spell them.
    let mut kept: HashSet<String> = HashSet::new();
    for (origin, account) in distinct.into_iter().filter_map(|o| Some((o, held_to(o)?))) {
        let text = origin.to_string();
        let home = frames::unit_span(&text).as_array().cloned().unwrap_or_default();
        let mut asked = HashSet::new();
        let spans: Vec<Value> = state
            .iter()
            .filter(|r| r.origin == *origin && asked.insert((r.i_start, r.width)))
            .map(|r| frames::i_span(&format!("{text}.0.1.{}", r.i_start), r.width))
            .collect();
        for chunk in spans.chunks(MAX_WIRE_LIST) {
            let query = frames::find_links_four(
                frames::Slot::Spans(&home),
                frames::Slot::Spans(chunk),
                frames::Slot::Any,
                frames::Slot::Spans(&subtype),
            );
            let v = reader.answered(origin, &query, None)?;
            if v["resp"].as_str() != Some("addrs") {
                return Err(shape("find_links_ftt", &v).into());
            }
            // The hits to read: each once, none whose record is kept, none
            // homed outside the account's own documents.
            let mut wanted: Vec<&str> = Vec::new();
            for hit in answers::addrs(&v) {
                if kept.contains(hit) || wanted.contains(&hit) {
                    continue;
                }
                if !home_of_link(hit).is_some_and(|h| owned_by(h, &account)) {
                    continue;
                }
                wanted.push(hit);
            }
            let values = link_values(reader, origin, &wanted)?;
            for (hit, value) in wanted.iter().zip(values) {
                let Some(value) = value else { continue };
                if let Some(record) = publication::Record::of(hit, &value, &account) {
                    kept.insert(hit.to_string());
                    records.push(record);
                }
            }
        }
    }
    Ok(records)
}

/// Reads the values of the links `hits`, in order, one `read_link` list a
/// chunk: `None` in the place of a link the board answers as not visible.
///
/// A chunk is as many hits as one wire list carries
/// ([`MAX_WIRE_LIST`]), the cap the query that found them is chunked by.
/// What a chunk's answer carries is not known before it is read — the
/// board holds a list to the spans its link values carry in all and
/// refuses one past them whole (`too_many_items`), and this client reads no
/// answer past its own cap — so a chunk refused either way is read again
/// as its two halves, in order, down to a list of one, whose refusal is
/// the read's. A record's value is three spans, so a draft's records are
/// read a whole chunk a list: the halves are for hits that are no records,
/// links of a wider type whose ends hold many spans.
///
/// # Errors
///
/// The reads' refusals, mapped as [`Reader::answered`] maps them, the
/// refusal of a list of one among them; an answer that is no list of as
/// many entries as hits asked, or an entry that is no link's value, faced.
fn link_values(reader: &Reader<'_>, origin: &Address, hits: &[&str]) -> Result<Vec<Option<LinkValue>>, Refusal> {
    let mut values: Vec<Option<LinkValue>> = Vec::with_capacity(hits.len());
    // The lists still to read, the next one last.
    let mut lists: Vec<&[&str]> = hits.chunks(MAX_WIRE_LIST).rev().collect();
    while let Some(list) = lists.pop() {
        let v = match reader.read(&frames::read_link(list), None) {
            Err(refusal @ Refusal::Halt(Halt::Dial(DialError::TooLarge { .. }))) => {
                halve(list, &mut lists, refusal)?;
                continue;
            }
            read => read?,
        };
        if let Some(rejection) = Rejection::of(&v) {
            let refusal = reader.refuse(Some(origin), &rejection, &v);
            if rejection.key() != "too_many_items" {
                return Err(refusal);
            }
            halve(list, &mut lists, refusal)?;
            continue;
        }
        let entries = answers::list_entries(&v).filter(|entries| entries.len() == list.len()).ok_or_else(|| shape("read_link", &v))?;
        for entry in entries {
            values.push(answers::link_value(entry).ok_or_else(|| shape("read_link", &v))?);
        }
    }
    Ok(values)
}

/// Puts the two halves of `list` back on `lists`, the first to be read next.
///
/// # Errors
///
/// `refusal`, the list's own, where it holds one hit and cannot be halved.
fn halve<'h, 's>(list: &'h [&'s str], lists: &mut Vec<&'h [&'s str]>, refusal: Refusal) -> Result<(), Refusal> {
    if list.len() < 2 {
        return Err(refusal);
    }
    let (first, second) = list.split_at(list.len() / 2);
    lists.push(second);
    lists.push(first);
    Ok(())
}

/// Returns `image` mapped through `records`, each ispan at its own spelling.
///
/// It is what a write of a state the board held sends, and what a
/// comparison by identity across a publication compares. Each ispan is walked
/// from its first I-address on its own chain, the ispan's prefix: the piece
/// the first record covering an I-address covers, up to that record's end
/// or the ispan's, is mapped onto the span the record's `to` names at the same
/// offset; the piece no record covers, up to the next record's start on the
/// chain or the ispan's end, is kept as read; consecutive pieces I-adjacent on
/// one chain are merged; and the ordinals are tiled again from 1. An ispan
/// minted under a member's chain is keyed by that chain, never its trunk's,
/// so it is mapped, kept and compared as itself. An image no record touches
/// comes back with the same identities at the same positions, an ispan a part
/// boundary cut one run again.
///
/// # Errors
///
/// A record that maps a piece past the largest ordinal is the board's
/// fault, faced, and nothing is mapped (SP-19).
pub fn mapped_image(image: &Image, records: &[publication::Record]) -> Result<Image, Halt> {
    let past_the_range = || {
        Halt::face(
            "a correspondence record maps words past the largest ordinal",
            "the record's published span, at the offset of a piece it covers, passes the range of an I-address",
            "this is a board fault; nothing was compared or written",
        )
    };
    let mut pieces: Vec<(String, u64, u64)> = Vec::with_capacity(image.ispans().len());
    for ispan in image.ispans() {
        let mut into = 0u64;
        while into < ispan.width {
            // The ispan's I-addresses lie within `u64` (the image's invariant).
            let (at, left) = (ispan.first + into, ispan.width - into);
            let covering = records.iter().find(|r| {
                r.from.chain == ispan.prefix && r.from.first <= at && at - r.from.first < r.from.width
            });
            let (prefix, first, width) = match covering {
                Some(record) => {
                    let offset = at - record.from.first;
                    let first = record.to.first.checked_add(offset).ok_or_else(past_the_range)?;
                    (&record.to.chain, first, (record.from.width - offset).min(left))
                }
                None => {
                    let next = records
                        .iter()
                        .filter(|r| r.from.chain == ispan.prefix && r.from.first > at)
                        .map(|r| r.from.first - at)
                        .min();
                    (&ispan.prefix, at, next.map_or(left, |next| next.min(left)))
                }
            };
            match pieces.last_mut() {
                Some((last, start, positions))
                    if last == prefix && start.checked_add(*positions) == Some(first) =>
                {
                    *positions += width
                }
                _ => pieces.push((prefix.clone(), first, width)),
            }
            into += width;
        }
    }
    // A mapped piece's last I-address past `u64` is refused here.
    Image::tiled(pieces).ok_or_else(past_the_range)
}

/// Maps `state`, a state as the core's ispans, through `records`.
///
/// It is [`mapped_image`]'s walk over ispans whose origin is the trunk, for
/// drawing a state: a member's own words stand in it as the trunk's
/// positions of the same ordinals, so no write sends it. Each ispan is walked
/// from its first ordinal; the piece a record covers — the first record
/// covering the ordinal — is mapped by `Record::map` onto the published
/// span it became, its origin the document the record's `to` lies in; the
/// piece no record covers is kept as read; I-adjacent pieces of one origin
/// are merged. The order is the state's. An ispan of an origin no record names
/// passes through unchanged, as does a piece whose mapped span this client
/// cannot spell.
pub fn mapped(state: &[Ispan], records: &[publication::Record]) -> Vec<Ispan> {
    let mut out: Vec<Ispan> = Vec::new();
    let mut push = |ispan: Ispan| match out.last_mut() {
        Some(last) if last.origin == ispan.origin && last.reach() == ispan.i_start => {
            last.width += ispan.width
        }
        _ => out.push(ispan),
    };
    for ispan in state {
        let chain = format!("{}.0.1", ispan.origin);
        let mut cursor = ispan.i_start;
        while cursor < ispan.reach() {
            let covering =
                records.iter().find(|r| r.from.overlap(&chain, cursor, cursor + 1).is_some());
            let end = match covering {
                Some(r) => r.from.reach().min(ispan.reach()),
                None => records
                    .iter()
                    .filter_map(|r| {
                        (r.from.chain == chain && r.from.first > cursor).then_some(r.from.first)
                    })
                    .min()
                    .unwrap_or(ispan.reach())
                    .min(ispan.reach()),
            };
            let width = end - cursor;
            let piece = covering
                .and_then(|r| r.map(&chain, cursor, end))
                .and_then(|to| Some(Ispan::new(parse_address(&to.document()?)?, to.first, width)))
                .unwrap_or_else(|| Ispan::new(ispan.origin.clone(), cursor, width));
            push(piece);
            cursor = end;
        }
    }
    out
}
