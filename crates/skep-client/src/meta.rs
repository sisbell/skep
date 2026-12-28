//! The links that say what a file is called and what it is.
//!
//! A tree's file is a document, and its name is a link beside it: the path
//! link, from the path's words to the document. An executable file has a
//! second link, from nothing to the document, and a symlink is one link from
//! its own path's words to its target's. This module is those three forms
//! (`names-and-finds.md`, *Names* and *Executable files and symlinks*;
//! `file-metadata.md`, *The slots of a statement*): each composed as a frame
//! with the body a signer signs, a stored link recognized as one of the three,
//! and the words of many names read together.
//!
//! It knows nothing of a snapshot, a piece or a state (LINK-TYPES-1290), so
//! an arrangement that holds links alone may use it. It sends nothing: a form
//! is a value, and [`words`] is pure over the dial its caller hands in, as
//! the readers of [`board`](crate::board) are.
//!
//! **No parent is a kind.** A type slot matches a query by overlap, so a link
//! typed at the family's bare number would answer every narrower question.
//! None is composed here (LINK-TYPES-1230), and one that is met is none of
//! the three (LINK-TYPES-1231). There is no form for the mode `regular`
//! either: a state that stops naming a file's executable link has already
//! undone it (TREE-RECORD-1296).
//!
//! **What the reads cost.** [`words`] sends one `retrieve_i` for every 4,096
//! spans or 131,072 positions asked, or fewer where the room an item takes
//! fills an answer first, and asks for less of any that is refused for its
//! size, as [`read_parts`] says. The three forms and the recognition read
//! nothing.

use serde_json::Value;
use skep_address::{Level, Nat, Span, Tumbler};
use skep_identity::{entry_body_make_link, unit_span, EntryBody, EntrySlot, LinkSlots};

use crate::address::parse_address;
use crate::board::answers::{self, LinkSpan, LinkValue, ListFault};
use crate::board::frames;
use crate::board::parts::{cut, positions, read_parts, Stretch};
use crate::publication::StoredIspan;

pub use crate::board::frames::{T_EXECUTABLE, T_PATH, T_SYMLINK};

#[cfg(test)]
mod tests;

// ── the forms ─────────────────────────────────────────────────────────────

/// One link of the family, composed: what is sent, and what is signed.
///
/// The two are made together over the same spans, so a signature made over
/// `body` is one the board finds true of the link `frame` writes. A tree that
/// is published takes the signature as the frame's `attest`, which its writer
/// adds; a private one needs none.
#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    /// The `make_link` frame, with no `attest`.
    pub frame: Value,
    /// The entry body over the link's three slots as the board stores them.
    pub body: EntryBody,
}

/// Why a link of the family was not composed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormFault {
    /// The home named is no document's own address.
    Home(String),
    /// The document named is no document's own address: a version of one, an
    /// account, a link, or no address.
    Document(String),
    /// A span of words that starts at no content position, or holds none.
    Span(StoredIspan),
    /// No words were named for the path.
    NoWords,
    /// No words were named for the symlink's target.
    NoTarget,
    /// What stands in a list of addresses is no address.
    Address(String),
}

/// Composes a path link: the file `document` of the tree `tree` is called
/// the text `words` hold (TREE-RECORD-1285).
///
/// `words` are the path's own bytes where they were published, by address and
/// not by where a document arranges them now. Nothing is read, so that they
/// hold a path is the caller's to know. `id` is the frame's, where one is
/// sent.
///
/// # Errors
///
/// In this order: [`FormFault::Home`], [`FormFault::NoWords`],
/// [`FormFault::Span`], [`FormFault::Document`].
pub fn path(tree: &str, words: &[StoredIspan], document: &str, id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let from = End::words(words, FormFault::NoWords)?;
    let to = End::document(document)?;
    Ok(form(&home, from, to, T_PATH, id))
}

/// Composes an executable link: the file `document` of the tree `tree` is run
/// (TREE-RECORD-1295).
///
/// It is written once a file. The file is executable at each state that names
/// the link.
///
/// # Errors
///
/// In this order: [`FormFault::Home`], [`FormFault::Document`].
pub fn executable(tree: &str, document: &str, id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let to = End::document(document)?;
    Ok(form(&home, End::empty(), to, T_EXECUTABLE, id))
}

/// Composes a symlink link: the tree `tree` holds, at the path `words` hold,
/// a symlink to the text `target` holds (TREE-RECORD-1297).
///
/// Both ends are words and neither names a document. A target is free text:
/// it is held to none of the rules a name is.
///
/// # Errors
///
/// In this order: [`FormFault::Home`], [`FormFault::NoWords`],
/// [`FormFault::Span`] of the path's words, [`FormFault::NoTarget`],
/// [`FormFault::Span`] of the target's.
pub fn symlink(tree: &str, words: &[StoredIspan], target: &[StoredIspan], id: Option<&str>) -> Result<Form, FormFault> {
    let home = own_document(tree).ok_or_else(|| FormFault::Home(tree.to_string()))?;
    let from = End::words(words, FormFault::NoWords)?;
    let to = End::words(target, FormFault::NoTarget)?;
    Ok(form(&home, from, to, T_SYMLINK, id))
}

/// One end of a link: as the frame spells it, and as the board stores it.
///
/// The three forms of this module are made of these, and so is every other
/// link whose writer wants its frame and its signed body from one place.
pub(crate) struct End {
    wire: Value,
    spans: Vec<Span>,
}

impl End {
    /// Returns the end that names nothing.
    pub(crate) fn empty() -> End {
        End { wire: frames::addrs_end(&[]), spans: Vec::new() }
    }

    /// Returns the address end naming each of `addresses`, in their order:
    /// documents, versions and links alike.
    pub(crate) fn addresses(addresses: &[String]) -> Result<End, FormFault> {
        let parsed = addresses.iter().map(|address| parse_address(address).ok_or_else(|| FormFault::Address(address.clone()))).collect::<Result<Vec<_>, _>>()?;
        let spelled: Vec<String> = parsed.iter().map(ToString::to_string).collect();
        let named: Vec<&str> = spelled.iter().map(String::as_str).collect();
        Ok(End { wire: frames::addrs_end(&named), spans: parsed.iter().map(unit_span).collect() })
    }

    /// Returns the I-span end over `words`, `none` where there are no words.
    pub(crate) fn words(words: &[StoredIspan], none: FormFault) -> Result<End, FormFault> {
        if words.is_empty() {
            return Err(none);
        }
        let spans = words.iter().map(|w| stored(w).ok_or_else(|| FormFault::Span(w.clone()))).collect::<Result<Vec<_>, _>>()?;
        let wire: Vec<Value> = words.iter().map(|w| frames::end_span(&start_of(w, 0), w.width)).collect();
        Ok(End { wire: frames::spans_end(&wire), spans })
    }

    /// Returns the address end naming `document`, a document's own address.
    pub(crate) fn document(document: &str) -> Result<End, FormFault> {
        let fault = || FormFault::Document(document.to_string());
        let own = own_document(document).ok_or_else(fault)?;
        let address = parse_address(&own).ok_or_else(fault)?;
        Ok(End { wire: frames::addrs_end(&[&own]), spans: vec![unit_span(&address)] })
    }
}

/// Returns the form whose ends are `from` and `to`, typed `ty`, a type
/// address spelled as [`frames`] spells it.
pub(crate) fn form(home: &str, from: End, to: End, ty: &str, id: Option<&str>) -> Form {
    let kind: Vec<Span> = parse_address(ty).iter().map(unit_span).collect();
    let body = entry_body_make_link(LinkSlots { from: EntrySlot(&from.spans), to: EntrySlot(&to.spans), ty: EntrySlot(&kind) });
    Form { frame: frames::make_link_ends(home, from.wire, to.wire, ty, id), body }
}

/// Returns the span the board stores for `words`, or `None` where they start
/// at no content position or hold none.
pub(crate) fn stored(words: &StoredIspan) -> Option<Span> {
    let start = parse_address(&start_of(words, 0))?;
    if words.width == 0 || start.element_field()?.len() != 2 || start.subspace() != Some(&skep_address::content_subspace()) {
        return None;
    }
    let depth = start.tumbler().len();
    let width: Vec<Nat> = std::iter::repeat_n(Nat::from(0u32), depth - 1).chain([Nat::from(words.width)]).collect();
    Span::new(start.tumbler().clone(), Tumbler::new(width).ok()?).ok()
}

/// Returns the address `into` positions into `words`.
fn start_of(words: &StoredIspan, into: u64) -> String {
    format!("{}.{}", words.chain, words.first.saturating_add(into))
}

/// Returns `addr` where it is a document's own address, in its one spelling:
/// the document field one number, so no version of it.
pub(crate) fn own_document(addr: &str) -> Option<String> {
    let parsed = parse_address(addr)?;
    (parsed.level() == Level::Document && parsed.document_field()?.len() == 1).then(|| parsed.to_string())
}

// ── a stored link, recognized ─────────────────────────────────────────────

/// What a stored link of the family says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// The document is called the text the words hold.
    Path {
        /// The path's words, in the slot's order. They may be none: a link
        /// with an empty `from` has the shape, and its text is empty.
        words: Vec<StoredIspan>,
        /// The document's own address.
        document: String,
    },
    /// The document is an executable file.
    Executable {
        /// The document's own address.
        document: String,
    },
    /// A symlink stands at the text the words hold.
    Symlink {
        /// The symlink's own path, in the slot's order. As a path's, they may
        /// be none.
        words: Vec<StoredIspan>,
        /// The words of its target, never none.
        target: Vec<StoredIspan>,
    },
}

impl Link {
    /// Returns what `link` says where it is one of the three, else `None`.
    ///
    /// A link is one of the three where its type slot is that kind's one unit
    /// span and its other slots have that kind's shape (TREE-RECORD-1245,
    /// TREE-RECORD-1246): a path's `from` content spans and its `to` one
    /// document's own address; an executable's `from` empty and its `to` the
    /// same; a symlink's `from` content spans and its `to` content spans that
    /// are not none. A link typed at a parent, or by two spans, answers a
    /// question about each kind and is none of them (LINK-TYPES-1231). Whether
    /// the link stands or was retracted is not asked.
    pub fn of(link: &LinkValue) -> Option<Link> {
        if link.typed_exactly(T_PATH) {
            return Some(Link::Path { words: content(&link.from)?, document: one_document(&link.to)? });
        }
        if link.typed_exactly(T_EXECUTABLE) {
            return link.from.is_empty().then(|| one_document(&link.to)).flatten().map(|document| Link::Executable { document });
        }
        if link.typed_exactly(T_SYMLINK) {
            let (words, target) = (content(&link.from)?, content(&link.to)?);
            return (!target.is_empty()).then_some(Link::Symlink { words, target });
        }
        None
    }

    /// Returns the document the link is about: `None` for a symlink.
    pub fn document(&self) -> Option<&str> {
        match self {
            Link::Path { document, .. } | Link::Executable { document } => Some(document),
            Link::Symlink { .. } => None,
        }
    }
}

/// Reads a slot as content spans, or `None` where one of its spans is none.
pub(crate) fn content(slot: &[LinkSpan]) -> Option<Vec<StoredIspan>> {
    slot.iter().map(|span| StoredIspan::of(span).filter(|words| words.width > 0)).collect()
}

/// Returns the one document a slot names by its own unit span.
fn one_document(slot: &[LinkSpan]) -> Option<String> {
    match slot {
        [span] if span.is_unit() => own_document(&span.start),
        _ => None,
    }
}

// ── the words of many names ───────────────────────────────────────────────

/// Why the words of many names were not read.
#[derive(Debug, Clone, PartialEq)]
pub enum WordsFault<E> {
    /// The read itself failed: the dial, a refusal, or an answer that is no
    /// answer to what was asked.
    Read(Box<ListFault<E>>),
    /// The board holds no value at a position a name covers.
    Nothing {
        /// The position's address.
        address: String,
    },
    /// The names hold more bytes than the caller keeps.
    ///
    /// None of them is answered.
    TooHeavy {
        /// The most the caller keeps, in bytes.
        most: u64,
    },
}

impl<E> From<ListFault<E>> for WordsFault<E> {
    fn from(fault: ListFault<E>) -> WordsFault<E> {
        WordsFault::Read(Box::new(fault))
    }
}

/// Reads the words of many names by identity, each name's bytes in the order
/// asked (TREE-RECORD-1345).
///
/// Each of `slots` is one name: the content spans of a link's end, which come
/// back as one text in the slot's order. Two names are never joined, though
/// their words stand side by side in one record and with a line break in one
/// of them: the board is asked each span by itself, and an answer is cut by
/// the widths asked. A name of no spans is an empty text and costs nothing.
///
/// `most` is the most the caller keeps, in bytes, all the names counted
/// together and a value as often as the names cover it. How many positions a
/// name covers says nothing of it: one position may hold a value of megabytes,
/// and many names may cover that one. The read stops at the value that passes
/// it, before that value is kept, and asks for no part after.
///
/// `read` dials one frame and answers its document, under the caller's token
/// or as a guest, and `too_large` says which of its errors is an answer past
/// the client's cap, as [`read_parts`] takes them. A request holds at most
/// 4,096 spans ([`frames::MAX_WIRE_LIST`]) and 131,072 positions
/// ([`frames::MAX_DELIVERY_ITEMS`]), and no more positions than fill an answer
/// at the room each may take ([`frames::I_ITEM_ROOM`]). One the board refuses
/// `too_many_items`, or whose answer passes the cap, is asked again for less,
/// down to one position.
///
/// # Errors
///
/// [`WordsFault::Read`] with the dial's own error, with a refusal other than
/// the list's budget, with that one at a single position, or with an answer
/// of another number of positions than was asked or holding one that is no
/// value; [`WordsFault::Nothing`] where a position holds no value;
/// [`WordsFault::TooHeavy`] at the first value that takes the names past
/// `most`.
pub fn words<E>(slots: &[&[StoredIspan]], most: u64, read: impl FnMut(&Value) -> Result<Value, E>, too_large: impl Fn(&E) -> bool) -> Result<Vec<Vec<u8>>, WordsFault<E>> {
    let mut texts: Vec<Vec<u8>> = slots.iter().map(|_| Vec::new()).collect();
    let mut left = most;
    let asked: Vec<(usize, &StoredIspan)> = slots.iter().enumerate().flat_map(|(name, slot)| slot.iter().map(move |span| (name, span))).collect();
    let widths: Vec<u64> = asked.iter().map(|(_, span)| span.width).collect();
    let room = |span: usize| {
        let words = asked[span].1;
        (frames::I_ITEM_ROOM + start_of(words, words.width).len()) as u64
    };
    let start = |s: &Stretch| start_of(asked[s.span].1, s.into);
    read_parts(
        cut(&widths, room),
        |part| {
            let starts: Vec<String> = part.iter().map(start).collect();
            frames::retrieve_i(&starts.iter().zip(part).map(|(at, s)| (at.as_str(), s.width)).collect::<Vec<_>>())
        },
        start,
        read,
        too_large,
        |part, answer| {
            let Some(values) = answers::i_delivery_values(answer).filter(|values| values.len() as u64 == positions(part)) else { return Ok(false) };
            let mut values = values.into_iter();
            for stretch in part {
                let (name, span) = asked[stretch.span];
                for k in 0..stretch.width {
                    match values.next().flatten() {
                        Some(value) => {
                            left = left.checked_sub(value.len() as u64).ok_or(WordsFault::TooHeavy { most })?;
                            texts[name].extend(value);
                        }
                        None => return Err(WordsFault::Nothing { address: start_of(span, stretch.into.saturating_add(k)) }),
                    }
                }
            }
            Ok(true)
        },
    )?;
    Ok(texts)
}
