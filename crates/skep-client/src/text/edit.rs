//! Exact edits of a draft's text: planned, made in one commit, and told.
//!
//! A caller changes a draft as a list of exact edits — "replace this text
//! with that, and that with this" — and all of them land or none, in one commit
//! (skep #1079, #1082). It is the one plan of an edit: the shell's `text.edit`,
//! which the agents' tool calls, and the `skep edit-text` command both make
//! theirs by [`edit`], over [`draft`](super::draft)'s read, find, write and
//! what settles a lost answer. An edit of a project's file in a change is
//! planned by it too ([`prepare`]), and written by `change::edit`, which quotes
//! the new words from the maker's staging draft ([`Prepared::quoted`]).
//!
//! **Checked first** ([`plan`]). The draft's text is read once. Each pair's
//! `old` is then found in the text as the pairs before it leave it — the
//! read's text, changed in memory alone (`Text::splice`) — where it must
//! stand exactly once; a pair that does not is
//! the call's refusal, naming the pair, with nothing written (SP-8). The
//! plan costs one find over the text and one splice of it for each pair.
//!
//! **Minimal changes.** A pair is made as the changes between its `old` and
//! its `new` (`minimal_changes`), never as one stretch:
//! an `old` that spans two changes leaves the text between them standing at
//! the identity it had, and a link on it still follows.
//!
//! **One frame** (`net`). The call writes once: the board's `edit`
//! (wire.md §Arrangement), every change of the call in one commit, typed
//! against the read's position, so the call lands whole or not at all and
//! nothing is ever taken back. No image of the draft is read for it. The
//! frame's changes are the call's NET changes, in the coordinates of the
//! draft as read, ascending and apart, as the board takes them: each is a
//! run of positions the draft held as read that the text the call leaves
//! keeps none of, and the bytes that text holds in their place
//! (`rows::Pieces`, which the plan splices in step with the text). So a
//! pair whose `old` covers bytes an earlier pair of the call inserted mints
//! only what stands in the end, and removes nothing the call itself minted;
//! pairs that leave the text as it was read write nothing, and the call
//! answers `unchanged`.
//!
//! **The addresses.** The board mints a frame's values in the frame's
//! order, which is the order of the draft's positions, not the pairs': the
//! acknowledgment names the first, and every byte the frame mints stands at
//! that address plus the bytes the frame mints before it. Each change of
//! the plan is answered with the address of its own new bytes where they
//! stand in the text the call leaves whole and side by side — where no
//! later pair of the call removed one of them or wrote between two of them
//! (`Standing`) — and with none where a later pair did.
//!
//! **The answer.** One JSON object keyed by `outcome`: `edited`, each pair's changes in the pairs' order; `unchanged`;
//! `refused`, nothing written; and `answer_lost`, an error. A
//! change is named by its ordinal in the draft as the changes planned
//! before it leave it, the bytes it removed and inserted, the I-address its
//! new bytes were minted at and the call's commit, so a caller finds what
//! stands by identity whatever was written after it. An answer lost and
//! settled from the change feed is `edited` at its row's position, no
//! address named (`draft`'s *A lost answer*).
//!
//! **The rows** (skep #1080; the sibling module `rows`). `edited` carries the
//! lines the call changed, numbered, as `lines`, and `masked` beside them
//! where a withheld ispan stands on or before a line they show. They are drawn
//! from the plan's own text — the one read with every pair spliced in, which
//! is the draft exactly as the call's commit left it — and from where each
//! of its positions came from; no read is made for them.
//!
//! **To a person** ([`To::Person`]). A person types a line again where its
//! answer did not come, and reads what is said without the draft beside it. The
//! text that the edit makes, and the words it keeps, are the same as a call's;
//! the answer has more:
//!
//! * an edit that the draft already has, by its whole text, is refused
//!   `stands_already` (`has_it`). `cat` made `cat and dog` stands once in its
//!   own result, and typed again would else be written twice;
//! * where the old words are not there, `new_at` names the lines at which the
//!   new ones stand, five at most; and where the old words stand more than once,
//!   the lines at which this edit may have put them (`made_at`), as `red` made
//!   `a red and red` does;
//! * where the board's word on the write was lost, the draft is read once more
//!   (`read_back`). It is `edited` where the draft reads as the edit leaves it,
//!   and `answer_lost` else, whatever the change feed's row says: another program
//!   that writes under the same key leaves a row like the edit's own. `reads_as_before`
//!   then says whether the draft still read as it did;
//! * `rows` shows the edit as a comparison is shown, what went and what came,
//!   whole; and `as_of` is the position to go back to.

use std::ops::Range;

use serde_json::{json, Value};

use super::diff::Identity;
use super::draft::{answer_lost, read_draft, refused, refused_write, send_edit, Answer, Calls, Edit, Found, Landing, Read, Text, MAX_NEW_BYTES};
use super::minimal_changes;
use super::rows::{diffed, line_of, line_table, rows, Bounds, Pieces, Rows, ROWS_CONTEXT_LINES};
use crate::board::frames::{self, MAX_WIRE_LIST};

/// One pair of the call's: the text to replace, and its replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair<'a> {
    /// The text to replace, not empty.
    pub old: &'a str,
    /// The text to stand in its place, empty where `old` is only removed.
    pub new: &'a str,
}

/// Whom an edit is answered to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    /// A program that made a call: the shell's, for a page or an agent's tool.
    Call,
    /// A person at a terminal (the module doc's *To a person*).
    Person,
}

/// One change of the plan.
///
/// It is the pair it is of, its place among the pair's changes, and the
/// edit it makes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Planned<'a> {
    /// The index of its pair in the call's `edits`.
    pair: usize,
    /// Its index among its pair's changes, ascending in the text.
    change: usize,
    /// The edit, its ordinal in the draft as the changes planned before it
    /// leave it.
    edit: Edit<'a>,
}

/// The new bytes of one planned change, where they stand in the text as
/// planned so far.
///
/// One is kept for a change only while its bytes stand whole and side by
/// side: a later pair that removes one of them, or writes between two of
/// them, drops it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Standing {
    /// The index of the change among the plan's.
    planned: usize,
    /// The position of its first new byte.
    at: u64,
    /// How many new bytes it holds, a position each.
    len: u64,
}

/// The call's changes as planned, and the text they leave told by origin.
#[derive(Debug)]
pub struct Plan<'a> {
    /// The changes, pair by pair in the call's order.
    changes: Vec<Planned<'a>>,
    /// The changes whose new bytes stand whole in the text the call leaves,
    /// each with the position of its first new byte there.
    standing: Vec<Standing>,
    /// Where each position of the text the changes leave came from, which
    /// the frame's changes are cut from and the rows of an `edited` answer
    /// are drawn by.
    pub pieces: Pieces<'a>,
}

/// Plans the call: every pair checked, and made its changes.
///
/// Each pair's `old` is found in `text` as the pairs before it leave it,
/// its minimal changes placed from where it stands, and `text` made to read
/// as the pair leaves it, its pieces spliced in step (`rows::Pieces`) and
/// the new bytes of the changes before it moved, or dropped where the pair
/// removes one or writes between two (`Standing`). `as_of` is the
/// position `text` was read at. Nothing is written.
///
/// # Errors
///
/// The call's own answer for the first pair that fails, naming it (`pair`):
/// `not_found`, `not_unique` with the count and `crosses_atom` with the
/// value that is no text, each as `text.replace` answers it, the ordinal a
/// place in the text as the pairs before leave it.
pub fn plan<'a>(doc: &str, text: &mut Text, as_of: u64, pairs: &[Pair<'a>]) -> Result<Plan<'a>, Answer> {
    let (mut changes, mut standing, mut pieces) = (Vec::new(), Vec::<Standing>::new(), Pieces::of(text.positions()));
    for (k, pair) in pairs.iter().enumerate() {
        let found = match text.find(pair.old.as_bytes()) {
            Found::Once(ordinal) => ordinal,
            Found::Nowhere => return Err(refused(doc, "not_found", json!({"count": 0, "as_of": as_of, "pair": k}))),
            Found::Many(count) => return Err(refused(doc, "not_unique", json!({"count": count, "as_of": as_of, "pair": k}))),
            Found::Across { ordinal, kind } => return Err(refused(doc, "crosses_atom", json!({"ordinal": ordinal.to_string(), "kind": kind, "as_of": as_of, "pair": k}))),
        };
        let minimal = minimal_changes(pair.old, pair.new);
        // The new bytes of the changes before this pair: each run moved by
        // the pair's changes before it, and dropped where one of them
        // removes a byte of it or inserts between two.
        standing.retain_mut(|run| {
            let (first, past) = (run.at, run.at + run.len);
            let (mut added, mut removed) = (0u64, 0u64);
            for change in &minimal {
                let (from, to) = (found + change.old.start as u64, found + change.old.end as u64);
                let cut = if to > from { from < past && to > first } else { first < from && from < past };
                if cut {
                    return false;
                }
                if to <= first {
                    added += change.new.len() as u64;
                    removed += change.old.len() as u64;
                }
            }
            // The changes counted lie before the run, so they remove no
            // more positions than stand before it.
            run.at = first - removed + added;
            true
        });
        for (j, change) in minimal.iter().enumerate() {
            // The changes before this one in the pair are made by its turn:
            // up to its first byte the pair's stretch reads as its new text.
            let ordinal = found.saturating_add(change.new.start as u64);
            if !change.new.is_empty() {
                standing.push(Standing { planned: changes.len(), at: ordinal, len: change.new.len() as u64 });
            }
            changes.push(Planned { pair: k, change: j, edit: Edit { ordinal, removed: change.old.len() as u64, inserted: &pair.new[change.new.clone()] } });
        }
        pieces.splice(found, pair.old, &minimal);
        text.splice(found, pair.old.len(), pair.new.as_bytes());
    }
    Ok(Plan { changes, standing, pieces })
}

/// One change of the call's frame.
///
/// It is a run of the draft's positions as read that the text the call
/// leaves keeps none of, and the bytes that text holds in their place.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Net {
    /// The first position removed as the draft was read, or the one the new
    /// bytes are placed before where none is.
    at: u64,
    /// How many positions of the draft as read are removed.
    width: u64,
    /// The positions of the new bytes in the text the call leaves.
    new: Range<u64>,
}

impl Net {
    /// Returns how many bytes the change mints.
    fn minted(&self) -> u64 {
        self.new.end - self.new.start
    }

    /// Returns the change as the frame spells it, its new bytes read off
    /// `text`, the text the call leaves.
    ///
    /// The bytes are text the pairs spelled, sent as text; bytes that are no
    /// UTF-8 would go as hex, a value a byte all the same.
    fn frame(&self, text: &Text) -> Value {
        let bytes = text.bytes_at(self.new.start, self.new.end);
        match std::str::from_utf8(bytes) {
            Ok(new) => frames::minted(self.at, self.width, new),
            Err(_) => json!({"at": frames::place(self.at), "width": self.width.to_string(), "values": [{"hex": bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()}]}),
        }
    }
}

/// Returns the call's net changes: the frame's changes, in its order.
///
/// They are `pieces`' stretches of changes, each a change of the draft as
/// read: ascending in its positions and apart, a kept position standing
/// between any two.
fn net(pieces: &Pieces<'_>) -> Vec<Net> {
    pieces.changed().into_iter().map(|stretch| Net { at: stretch.gone.start, width: stretch.gone.end - stretch.gone.start, new: stretch.new }).collect()
}

/// The addresses a landed frame minted its bytes at.
///
/// The board mints a frame's values in the frame's order under one
/// frontier, and its acknowledgment names the first.
struct Minted<'n> {
    /// The frame's changes.
    net: &'n [Net],
    /// The components of the first address before its last.
    prefix: String,
    /// The last component of the first address.
    first: u64,
}

impl<'n> Minted<'n> {
    /// Returns the addresses of the frame of `net` acknowledged at `addr`,
    /// its first minted address; none where `addr` is no I-address.
    fn of(net: &'n [Net], addr: &str) -> Option<Minted<'n>> {
        let (prefix, last) = addr.rsplit_once('.')?;
        Some(Minted { net, prefix: prefix.to_string(), first: last.parse().ok()? })
    }

    /// Returns the address of the byte at `position` of the text the call
    /// leaves, where the frame minted it.
    ///
    /// It is the first address plus the bytes the changes before the byte's
    /// own mint, and the bytes of its own before it.
    fn address(&self, position: u64) -> Option<String> {
        let mut before = 0u64;
        for change in self.net {
            if change.new.contains(&position) {
                let ordinal = self.first.checked_add(before)?.checked_add(position - change.new.start)?;
                return Some(format!("{}.{ordinal}", self.prefix));
            }
            before = before.checked_add(change.minted())?;
        }
        None
    }
}

/// Returns the answer of a call that landed.
///
/// Each pair's list names its changes of `plan`, none for a pair that
/// changed nothing, each with the call's commit `at` where one is known and
/// the address its new bytes were minted at where they stand whole in the
/// text the call leaves and `minted` names the frame's addresses; `drawn`
/// is the rows of that text.
fn edited(doc: &str, plan: &Plan<'_>, pairs: usize, at: Option<u64>, minted: Option<&Minted<'_>>, drawn: Rows) -> Answer {
    let mut lists = vec![Vec::new(); pairs];
    for (k, planned) in plan.changes.iter().enumerate() {
        let Edit { ordinal, removed, inserted } = &planned.edit;
        let mut change = json!({"ordinal": ordinal.to_string(), "removed": removed.to_string(), "inserted": inserted.len().to_string()});
        let standing = plan.standing.iter().find(|run| run.planned == k);
        if let Some(addr) = standing.zip(minted).and_then(|(run, minted)| minted.address(run.at)) {
            change["addr"] = Value::from(addr);
        }
        if let Some(at) = at {
            change["at"] = Value::from(at);
        }
        lists[planned.pair].push(change);
    }
    let Rows { lines, masked } = drawn;
    let mut value = json!({"outcome": "edited", "doc": doc, "pairs": lists, "lines": lines});
    if let Some(at) = at {
        value["at"] = Value::from(at);
    }
    if masked {
        value["masked"] = Value::Bool(true);
    }
    Answer::data(value)
}

/// Returns whether the draft reads already as `pairs` leave a text.
///
/// `text` is the draft as read, and `after` and `net` the text and the changes
/// that the pairs would make of it. It is so where what each change would put in
/// stands around its place already, as `(red)` does around the `red` that would be
/// made `(red)`: put back to what the change goes from, each of them, the draft is
/// a text that the pairs, checked as any are, make into the draft's own, whole.
/// Nothing less is taken for it: an edit that adds a second line like the one that
/// stands is refused, and one that turns `bok` into `book` is not.
fn has_it(doc: &str, text: &Text, after: &Text, net: &[Net], pairs: &[Pair<'_>]) -> bool {
    let mut earlier = text.clone();
    // From the last to the first, so that no place moves before its turn.
    for change in net.iter().rev() {
        let new = after.bytes_at(change.new.start, change.new.end);
        let Some(from) = around(text, change, new) else { return false };
        earlier.splice(from, new.len(), text.bytes_at(change.at, change.at + change.width));
    }
    !net.is_empty() && plan(doc, &mut earlier, 0, pairs).is_ok() && earlier.reads_as(text)
}

/// Returns the first position at which `new` stands in `text` around the place of
/// `change`: over all that the change would take out, or touching the place
/// where it would only add.
fn around(text: &Text, change: &Net, new: &[u8]) -> Option<u64> {
    let past = change.at + change.width;
    if (new.len() as u64) < change.width {
        return None;
    }
    text.first_within(new, past.saturating_sub(new.len() as u64).max(1), change.at)
}

/// Returns the lines at which `words` stand in `text`, the first five.
fn lines_with(text: &Text, words: &str) -> Vec<u64> {
    text.places(words.as_bytes(), 5).into_iter().map(|ordinal| line_of(text, ordinal)).collect()
}

/// Returns the lines at which `text` reads as `pair` leaves a text, of the first
/// five places of its new words.
///
/// It is so where the old words, put back at that place, stand once in all of the
/// text: the pair would then have gone in there.
fn made_at(text: &Text, pair: &Pair<'_>) -> Vec<u64> {
    let (old, new) = (pair.old.as_bytes(), pair.new.as_bytes());
    let went_in = |place: &u64| {
        let mut earlier = text.clone();
        earlier.splice(*place, new.len(), old);
        matches!(earlier.find(old), Found::Once(_))
    };
    text.places(new, 5).into_iter().filter(went_in).map(|place| line_of(text, place)).collect()
}

/// Returns the edit as the rows of a comparison: `before` the draft as read,
/// and `after` as the edit leaves it, of `pieces`.
fn compared(before: &Text, after: &Text, pieces: &Pieces<'_>) -> Option<(Vec<String>, bool)> {
    let (was, is) = pieces.images()?;
    let identity = Identity::of(&was, &is).ok()?;
    let plan = identity.lines(&line_table(before, false), &line_table(after, true), ROWS_CONTEXT_LINES);
    let drawn = diffed(before, after, &plan, 0, Bounds::NONE);
    Some((drawn.rows, drawn.masked))
}

/// What a draft reads as, once the board's word on an edit of it was lost.
enum Reads {
    /// As the edit leaves it.
    AsEdited,
    /// As it did before the edit.
    AsBefore,
    /// As neither, or it was not read.
    Otherwise,
}

/// Reads the draft `doc` again, to tell whether an edit came in.
fn read_back(calls: &impl Calls, doc: &str, before: &Text, after: &Text) -> Reads {
    match read_draft(calls, doc) {
        Ok(Ok(Read { text, .. })) if text.reads_as(after) => Reads::AsEdited,
        Ok(Ok(Read { text, .. })) if text.reads_as(before) => Reads::AsBefore,
        _ => Reads::Otherwise,
    }
}

/// An edit that is planned, checked and not written yet.
#[derive(Debug)]
pub struct Prepared<'a> {
    /// The text as it was read; `None` for a call, which is answered without it.
    before: Option<Text>,
    /// The text as the edit leaves it.
    text: Text,
    plan: Plan<'a>,
    net: Vec<Net>,
    /// The position that the text was read at, which the write is typed against.
    pub as_of: u64,
}

impl Prepared<'_> {
    /// Returns the text as the edit leaves it.
    pub fn after(&self) -> &Text {
        &self.text
    }

    /// Returns every new byte of the edit, in the order of its changes.
    pub fn minted(&self) -> Vec<u8> {
        self.net.iter().flat_map(|change| self.text.bytes_at(change.new.start, change.new.end)).copied().collect()
    }

    /// Returns the edit as the changes of a `set_arrangement`, its new bytes quoted
    /// from content position `first` of the document `origin` on, where
    /// [`Prepared::minted`] stands.
    pub fn quoted(&self, origin: &str, first: u64) -> Vec<Value> {
        let mut at = first;
        let quote = |change: &Net| {
            let from = at;
            at += change.minted();
            let ispans = if change.minted() == 0 { Vec::new() } else { vec![frames::shot_ispan(origin, &format!("{origin}.0.1.{from}"), change.minted())] };
            frames::placed(change.at, change.width, &ispans)
        };
        self.net.iter().map(quote).collect()
    }

    /// Returns the edit as the rows of a comparison, and whether a line is masked in
    /// them; `None` for a call.
    pub fn rows(&self) -> Option<(Vec<String>, bool)> {
        compared(self.before.as_ref()?, &self.text, &self.plan.pieces)
    }
}

/// Plans the edits `pairs` of the text that `read` holds, of the draft `doc`, and
/// checks them, answered to `to`. It sends nothing.
///
/// # Errors
///
/// The edit's own answer, where there is nothing to write: [`plan`]'s refusals;
/// `unchanged`; `too_large` naming `new` where the new bytes together pass
/// [`MAX_NEW_BYTES`], and naming `changes` where the net changes are more than one
/// frame lists ([`MAX_WIRE_LIST`]); and, to a person, `stands_already`.
pub fn prepare<'a>(doc: &str, read: Read, pairs: &[Pair<'a>], to: To) -> Result<Prepared<'a>, Answer> {
    let Read { mut text, as_of } = read;
    let before = (to == To::Person).then(|| text.clone());
    let plan = match plan(doc, &mut text, as_of, pairs) {
        Ok(plan) => plan,
        Err(mut answer) => {
            // `text` is as the pairs before the one that failed leave it.
            if let (Some(pair), To::Person) = (answer.value["pair"].as_u64().and_then(|k| pairs.get(k as usize)), to) {
                match answer.value["cause"].as_str() {
                    Some("not_found") => answer.value["new_at"] = json!(lines_with(&text, pair.new)),
                    Some("not_unique") => answer.value["new_at"] = json!(made_at(&text, pair)),
                    _ => {}
                }
            }
            return Err(answer);
        }
    };
    let net = net(&plan.pieces);
    if net.is_empty() {
        return Err(Answer::data(json!({"outcome": "unchanged", "doc": doc, "as_of": as_of})));
    }
    if net.len() > MAX_WIRE_LIST {
        return Err(refused(doc, "too_large", json!({"what": "changes", "changes": net.len().to_string(), "cap": MAX_WIRE_LIST.to_string()})));
    }
    let bytes = net.iter().fold(0u64, |sum, change| sum.saturating_add(change.minted()));
    if bytes > MAX_NEW_BYTES as u64 {
        return Err(refused(doc, "too_large", json!({"what": "new", "bytes": bytes.to_string(), "cap": MAX_NEW_BYTES.to_string()})));
    }
    if before.as_ref().is_some_and(|before| has_it(doc, before, &text, &net, pairs)) {
        let places: Vec<u64> = net.iter().map(|change| before.as_ref().map_or(0, |before| line_of(before, change.at))).take(5).collect();
        return Err(refused(doc, "stands_already", json!({"as_of": as_of, "new_at": places})));
    }
    Ok(Prepared { before, text, plan, net, as_of })
}

/// Makes the edits `pairs` of the draft `doc` through `calls`, answered to `to`.
///
/// In order: the draft's text is read, a published document refused before
/// any of its text is (`read_draft`); every pair is checked, the changes
/// planned and the call's net changes held to the frame's two caps
/// ([`prepare`]); and they are written, one `edit` frame typed
/// against the read (`send_edit`), a call that lands answered with the rows
/// of the planned text (`rows::rows`). Nothing is written before every
/// refusal a read alone decides (SP-8), and a call whose pairs leave the
/// text as it was read writes nothing and answers `unchanged`.
///
/// # Errors
///
/// The board's verdict on a read, or the caller's refusal of it; and the
/// caller's refusal of the write, nothing written (`send_edit`). Every other
/// outcome is an [`Answer`], nothing written where it is `refused`:
/// [`prepare`]'s among them.
pub fn edit<C: Calls>(calls: &C, doc: &str, pairs: &[Pair<'_>], to: To) -> Result<Answer, C::Refusal> {
    let read = match read_draft(calls, doc)? {
        Ok(read) => read,
        Err(answer) => return Ok(answer),
    };
    let Prepared { before, text, plan, net, as_of } = match prepare(doc, read, pairs, to) {
        Ok(prepared) => prepared,
        Err(answer) => return Ok(answer),
    };
    let changes: Vec<Value> = net.iter().map(|change| change.frame(&text)).collect();
    let landing = send_edit(calls, doc, &changes, as_of)?;
    // A person's lost answer is settled by what the draft reads.
    let reads = match (&before, &landing) {
        (Some(before), Landing::Found { .. } | Landing::Lost(_)) => Some(read_back(calls, doc, before, &text)),
        _ => None,
    };
    let landed = |at, minted: Option<&Minted<'_>>| edited(doc, &plan, pairs.len(), at, minted, rows(&text, &plan.pieces));
    let mut answer = match (landing, &reads) {
        (Landing::Acked(ack), _) => {
            let minted = ack["addr"].as_str().and_then(|addr| Minted::of(&net, addr));
            landed(ack["at"].as_u64(), minted.as_ref())
        }
        (Landing::Found { at, .. }, None | Some(Reads::AsEdited)) => landed(Some(at), None),
        (Landing::Lost(_), Some(Reads::AsEdited)) => landed(None, None),
        (Landing::Found { lost, .. } | Landing::Lost(lost), _) => answer_lost(doc, as_of, &lost),
        (Landing::Refused(verdict), _) => refused_write(doc, "refused", Some(verdict)),
    };
    if let Some(before) = &before {
        match answer.value["outcome"].as_str() {
            Some("edited") => {
                answer.value["as_of"] = json!(as_of);
                if let Some((rows, masked)) = compared(before, &text, &plan.pieces) {
                    answer.value["rows"] = json!(rows);
                    if masked {
                        answer.value["masked"] = json!(true);
                    }
                }
            }
            Some("answer_lost") => answer.value["reads_as_before"] = json!(matches!(reads, Some(Reads::AsBefore))),
            _ => {}
        }
    }
    Ok(answer)
}

#[cfg(test)]
mod tests;
