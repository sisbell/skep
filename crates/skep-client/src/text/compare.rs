//! What changed in a draft, told by identity (skep #1091).
//!
//! A caller that changed a draft asks what it changed before it hands the
//! work on. [`diff`] compares a draft with `since`, a document whose content the
//! draft holds by identity — a mark, the version that the draft was staged from,
//! a document it copied from — or, in the draft's place, an arrangement given as
//! its I-spans, a change the caller holds as spans and no document arranges. It
//! is the one plan of a comparison: the shell's `text.diff`, which the agents'
//! tool calls, and the `skep diff` command both make theirs by it. It answers the lines that went and came as a unified diff does, with
//! what a diff of two texts cannot say: a block moved by a `rearrange` is
//! the same bytes at another place and is shown as moved, and a block
//! deleted and typed again is other bytes that read the same and is said
//! re-typed. It writes nothing, and a published draft is read as any document is.
//! The plan of the lines is [`super::diff`]'s; this module makes the reads,
//! builds the two texts and draws the answer.
//!
//! **The reads.** Two `image` reads over the whole content, one of `since`
//! and one of `doc`, give the pairs: no text is compared to find them and
//! `compare` is not called. The draft is then imaged, read as text and
//! imaged again, and where the two images differ, or the read found the
//! draft changed between its parts, the three are made again —
//! [`DIFF_TRIES`] times at most, then the call is refused
//! `arrangement_moved`. `stat: true` reads no text: one image of each
//! document, and the counts alone. THE NOW SIDE AS I-SPANS is no document's
//! arrangement: nothing of it is imaged, and its text is the values at the
//! spans' I-addresses, read by identity as the spans gone from a draft are,
//! a span a stretch of the text in the spans' order; the answers name
//! `since` under `doc`, the one document such a call names, and `as_of`
//! where `since` was imaged. Everything after — the mapping, the pairs, the
//! plan, the rows — is the draft's path unchanged, so the rows are the ones
//! a draft arranging those spans is answered.
//!
//! **The mapping.** A publication between the two documents re-mints the
//! draft's words — its shot leaves a draft arranging the member's
//! I-addresses where it arranged its own, and homes a correspondence record
//! for each pair in the draft — so once the draft's last image is read,
//! *both* images are mapped through the records the publications left,
//! read once over the two at every origin among their ispans, each in its
//! owner's own account (`history::records`, and
//! `mapped_image`, the restore's mapping), and the pairs are those of the
//! mapped images, on every path, `stat` too: words a publication re-minted
//! pair with what they were, whether `since` is a mark made before it or
//! the draft published since `doc` copied from it, whether the draft is the
//! person's or another account's its owner published, and a publication
//! landing between the reads finds both images mapped by the records it
//! made. An origin the session may not read yields no record, and its words
//! pair as read. The caller hands the mapping in ([`Mapping`]),
//! and reads the records under the session its calls stand under when it runs.
//!
//! **The text before.** `since` is never read whole. A position the draft
//! still holds is told from the draft's text where it stands
//! (`Identity::sources`), and only the spans the draft holds nowhere are
//! read, by identity: `retrieve_i` of their I-addresses off `since`'s
//! mapped image — a re-minted span's at the member's addresses, which hold
//! the same values — in parts (`parts`) no larger than the delivery
//! budget, the wire's list cap and what the dialer's answer cap holds at the
//! room a position takes (`frames::I_ITEM_ROOM`), a part refused for its
//! size all the same asked again as fewer positions, and no atom's bytes
//! asked, as the draft's text is read (`draft`'s *The text*). A read by
//! identity refuses whole where one span lies in a document the session may
//! not read: every gone span of that origin is then told as one withheld
//! value of its width, as a text read tells a withheld ispan, and the read
//! is made again without them, once for each such origin. A position the
//! board holds no value at is `unread`, never text (SP-14).
//!
//! **The bounds** (SP-17). `since` past [`MAX_DRAFT_POSITIONS`] is refused
//! `too_large` before any text is read, its text being told whole in memory
//! as the draft's is; the draft past it is refused by its own read; and two
//! images that make more pairs than the plan's bound are refused `too_large`
//! too (`diff::MAX_PAIRS`).
//!
//! **The answer.** One JSON object keyed by `outcome`: `unchanged` where
//! every position of both texts stays; else `diffed`, with `shared`, the
//! positions of the draft that `since` holds too, and `bytes`, the change by
//! identity — each count a decimal string. Where the two share no position
//! and neither is empty, that is the whole answer: nothing of `since` is
//! read, and no row is drawn. Else `lines` counts the lines added, removed
//! and moved, `rows` are the hunks from the one asked on (`rows::diffed`),
//! `next_hunk` the hunk to ask next where the rows stopped before the last,
//! and `notes` say the blocks moved, placed twice and re-typed, and the
//! bytes moved within lines. How many rows there are at most is the caller's to
//! say ([`Bounds`]): a call's answer is held to them, and a person is shown
//! all. A `hunk` past the last is refused
//! `no_such_hunk`.
//!
//! **The cost** (SP-23). Three images and one read of the draft's text, as
//! every text call makes, each made again where the draft moved; the
//! records' read, one four-set read per distinct origin among the two
//! images' ispans for each `MAX_WIRE_LIST` spans of it and one `read_link` per
//! hit homed in a document of that origin's own account, and the mapping, a
//! walk of each ispan against the records; one read by identity for each part
//! of the gone spans; and the plan's own cost over the two texts' lines. The
//! call holds the draft's text and the text before, each within
//! [`MAX_DRAFT_POSITIONS`].

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::diff::{Gone, Identity, Note, Source, Unplanned, MAX_PAIRS};
use super::draft::{answer_too_long, content, read, refused, unread, Answer, Calls, Fault, Read, Text, Tiles, Unfinished, WHOLE_CONTENT};
use super::rows::{diffed as diffed_rows, line_table, Bounds, DiffRows, ROWS_CONTEXT_LINES};
use super::MAX_DRAFT_POSITIONS;
use crate::board::parts::{cut, read_parts, Stretch};
use crate::board::{frames, paged_image, whole_image, Image};

/// How many times the draft is imaged and read before the call gives up.
///
/// A draft whose two images differ, or whose read found it changed, is read
/// again; past the count the call is refused `arrangement_moved`.
pub const DIFF_TRIES: usize = 3;

/// The mapping a diff applies to its two images before it plans them.
///
/// It is handed `since`'s image and the draft's last, and answers the two
/// mapped — through the records the publications left, each origin's in its
/// owner's account, as `history::mapped_image` does — or the refusal that ends
/// the call (the module doc's *The mapping*).
pub type Mapping<'m, R> = dyn Fn(&Image, &Image) -> Result<(Image, Image), R> + 'm;

/// The *now* side of a diff, as the call names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NowSide<'a> {
    /// A draft, an address in its one spelling: imaged and read as it
    /// stands.
    Doc(&'a str),
    /// An arrangement given as its I-spans, in order: a change the caller
    /// holds as spans, which no document arranges.
    Ispans(Image),
}

/// What the call is asked: the two sides, and how much of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked<'a> {
    /// The side compared: a draft, or an arrangement given as I-spans.
    pub now: NowSide<'a>,
    /// The document that side is compared with, an address likewise.
    pub since: &'a str,
    /// Whether the counts alone are asked, no text read.
    pub stat: bool,
    /// The hunk the rows start at, from 1.
    pub hunk: u64,
}

/// Reads the whole image of `of`, and the position it was read at.
///
/// The image is read in pages where `of` holds more ispans than one answer
/// carries, each page a call, as one state
/// (`paged_image`): a draft written between two pages is read again from
/// its first, and past the restart bound every page is read as of the last
/// first page's position, [`Calls::op`]'s form of a read at a position. The position answered is
/// the first page's.
///
/// # Errors
///
/// The inner error is the call's own answer: `unread` naming `image` for an
/// answer that is no whole image. The outer one is the board's or the
/// caller's refusal of the read.
pub fn image<C: Calls>(calls: &C, doc: &str, of: &str) -> Result<Result<(Image, u64), Answer>, C::Refusal> {
    image_at(calls, doc, of, None)
}

/// Reads the whole image of `of` as [`image`] does, or as it stood at the position `stood`.
fn image_at<C: Calls>(calls: &C, doc: &str, of: &str, stood: Option<u64>) -> Result<Result<(Image, u64), Answer>, C::Refusal> {
    let answer = paged_image(&frames::image(of, 1, WHOLE_CONTENT), |frame, at| page(calls, frame, stood.or(at)))?;
    Ok(whole_image(&answer).zip(answer["as_of"].as_u64()).ok_or_else(|| unread(doc, "image")))
}

/// Sends one frame of a paged image through the caller.
///
/// The frame goes at the head, or as of `at` in [`Calls::op`]'s form. The
/// row answers a rejection as the board's refusal; the one a paged read
/// acts on, `page_moved`, is handed back as the document the board sent, so
/// the read begins again where the draft changed under it.
///
/// # Errors
///
/// The row's refusal, every other verdict of the board's among them.
fn page<C: Calls>(calls: &C, frame: &Value, at: Option<u64>) -> Result<Value, C::Refusal> {
    let sent = match at {
        None => frame.clone(),
        Some(at) => json!({"at": at, "frame": frame}),
    };
    match calls.op(sent) {
        Err(refusal) => match refusal.refused().filter(|refused| refused.status == 200 && refused.code == "page_moved") {
            Some(refused) => Ok(refused.body.clone()),
            None => Err(refusal),
        },
        answered => answered,
    }
}

/// The draft as the call reads it: its image, its text, and the position.
struct Now {
    /// The draft's whole image.
    image: Image,
    /// The draft's text; empty where the counts alone are asked.
    text: Text,
    /// The position the image was read at.
    as_of: u64,
}

/// Reads the draft `doc`: its image, and its text unless `stat`.
///
/// The text is read between two images, and stands only where the two are
/// one and hold the positions it was read over; else the three reads are
/// made again (the module doc's *The reads*).
///
/// # Errors
///
/// The inner error is the call's own answer: the text read's (`too_large`,
/// `unknown_item`, `unread`), `unread` naming `image`, and
/// `arrangement_moved` where the draft kept moving. The outer one is the
/// board's or the caller's refusal of a read.
fn read_now<C: Calls>(calls: &C, doc: &str, stat: bool) -> Result<Result<Now, Answer>, C::Refusal> {
    for _ in 0..DIFF_TRIES {
        let (first, as_of) = match image(calls, doc, doc)? {
            Ok(read) => read,
            Err(answer) => return Ok(Err(answer)),
        };
        if stat {
            return Ok(Ok(Now { image: first, text: Text::default(), as_of }));
        }
        let text = match read(calls, doc)? {
            Ok(Read { text, .. }) => text,
            Err(answer) if answer.value["cause"] == "arrangement_moved" => continue,
            Err(answer) => return Ok(Err(answer)),
        };
        let second = match image(calls, doc, doc)? {
            Ok((second, _)) => second,
            Err(answer) => return Ok(Err(answer)),
        };
        if first == second && text.positions() == first.extent() {
            return Ok(Ok(Now { image: first, text, as_of }));
        }
    }
    Ok(Err(refused(doc, "arrangement_moved", json!({"reads": DIFF_TRIES}))))
}

/// Reads the now side given as I-spans: the image they are, and their text
/// unless `stat`.
///
/// The spans are an arrangement no document holds, so there is nothing to
/// image and nothing that moves under the read: the text is the values at
/// the spans' I-addresses, read by identity ([`read_gone`], each span a
/// stretch of its own) and set side by side in the spans' order — a span
/// of a document the session may not read told as one withheld value of its
/// width, as a draft's read tells a withheld ispan. The position answered
/// is `at`, where the other side was imaged.
///
/// # Errors
///
/// The inner error is the call's own answer: `too_large` naming `ispans`
/// where their positions pass the cap a draft's text is held to, and the
/// read by identity's (`unread`, `unknown_item`) — a position the board
/// holds no value at among them, which is never text (SP-14). The outer one
/// is the board's or the caller's refusal of a read.
fn read_ispans<C: Calls>(calls: &C, doc: &str, given: &Image, stat: bool, at: u64) -> Result<Result<Now, Answer>, C::Refusal> {
    if stat {
        return Ok(Ok(Now { image: given.clone(), text: Text::default(), as_of: at }));
    }
    if given.extent() > MAX_DRAFT_POSITIONS {
        return Ok(Err(refused(doc, "too_large", json!({"what": "ispans", "positions": given.extent().to_string(), "cap": MAX_DRAFT_POSITIONS.to_string()}))));
    }
    let spans: Vec<Gone> = given.ispans().iter().map(|ispan| Gone { before: ispan.ordinal, prefix: ispan.prefix.clone(), first: ispan.first, width: ispan.width }).collect();
    let read = match read_gone(calls, doc, &spans)? {
        Ok(read) => read,
        Err(answer) => return Ok(Err(answer)),
    };
    let mut text = Text::default();
    for (span, values) in spans.iter().zip(&read) {
        Tiles::of(values).copy(1, span.width.saturating_add(1), &mut text);
    }
    Ok(Ok(Now { image: given.clone(), text, as_of: at }))
}

/// Returns the parts the gone spans are read in.
///
/// Each span is read from `read` positions into it on, each stretch's `into`
/// counted from the span's own first. A part is one `retrieve_i`, cut as the
/// library cuts any (`board::parts::cut`): at most the delivery budget's
/// positions and a wire list's spans, and no more positions than the
/// dialer's answer cap holds at the most room one takes under its span's
/// longest address, its last — an item of its own a position, where the
/// values do not run on — so a part's answer of per-byte values is read
/// whole, however they are stored. A span past a part goes on in the next; a
/// span marked in `withheld`, and one read to its end, is in none.
fn parts(gone: &[Gone], read: &[u64], withheld: &[bool]) -> Vec<Vec<Stretch>> {
    let left: Vec<u64> = gone.iter().enumerate().map(|(span, gone)| if withheld[span] { 0 } else { gone.width.saturating_sub(read[span]) }).collect();
    let room = |span: usize| {
        let digits = gone[span].first.saturating_add(gone[span].width).to_string().len();
        (frames::I_ITEM_ROOM + gone[span].prefix.len() + ".".len() + digits) as u64
    };
    let mut parts = cut(&left, room);
    for stretch in parts.iter_mut().flatten() {
        stretch.into += read[stretch.span];
    }
    parts
}

/// Returns the document the board refused a read by identity over.
///
/// None where `refusal` is no `withheld` of the board's naming one.
fn withheld_origin(refusal: &impl Fault) -> Option<&str> {
    refusal.refused().filter(|refused| refused.code == "withheld")?.body["site"]["addr"].as_str()
}

/// Reads the values of the gone spans by identity, each as a text.
///
/// The spans are read in parts ([`parts`]), a part too large for one answer
/// asked again as fewer positions (`board::parts::read_parts`), each item of
/// the answer — a stretch of a span's positions — pushed as a text read
/// pushes a delivery item. Where the board refuses a part `withheld`, naming a document, every span of that document's content is
/// told as one withheld value of its width and the parts are made again
/// without them — once for each document, a refusal naming one a second
/// time, or one no span lies in, being the call's.
///
/// # Errors
///
/// The inner error is the call's own answer: `unread` naming `retrieve_i`
/// for an answer that is no delivery of the positions asked — an item of
/// another width than it states, one running past its span, items short of
/// the positions or past them — or that holds no value at one of them, and
/// `unknown_item` for a value whose positions cannot be counted. The outer
/// one is the board's or the caller's refusal of a read, a part's for its
/// size only where the part is one position.
fn read_gone<C: Calls>(calls: &C, doc: &str, gone: &[Gone]) -> Result<Result<Vec<Text>, Answer>, C::Refusal> {
    let mut texts: Vec<Text> = gone.iter().map(|_| Text::default()).collect();
    let (mut read, mut withheld) = (vec![0u64; gone.len()], vec![false; gone.len()]);
    let mut origins: BTreeSet<String> = BTreeSet::new();
    loop {
        let asked = read_parts(
            parts(gone, &read, &withheld),
            |part| {
                let starts: Vec<String> = part.iter().map(|asked| format!("{}.{}", gone[asked.span].prefix, gone[asked.span].first.saturating_add(asked.into))).collect();
                frames::retrieve_i(&starts.iter().zip(part).map(|(start, asked)| (start.as_str(), asked.width)).collect::<Vec<_>>())
            },
            |asked| gone[asked.span].prefix.clone(),
            |frame| content(calls, frame),
            answer_too_long,
            |part, delivery| values_of(part, delivery, &mut texts, &mut read),
        );
        let refusal = match asked {
            Ok(()) => return Ok(Ok(texts)),
            Err(Unfinished::Refused(refusal)) => refusal,
            Err(unfinished) => return unfinished.answer(doc, "retrieve_i").map(Err),
        };
        let Some(origin) = withheld_origin(&refusal).filter(|origin| !origins.contains(*origin)).map(str::to_string) else { return Err(refusal) };
        let content = format!("{origin}.0.1");
        let of_origin: Vec<usize> = (0..gone.len()).filter(|span| gone[*span].prefix == content).collect();
        if of_origin.is_empty() {
            return Err(refusal);
        }
        for span in of_origin {
            withheld[span] = true;
            texts[span] = Text::default();
            texts[span].gap(gone[span].width, "withheld");
        }
        origins.insert(origin);
    }
}

/// Reads the answer to `part` of the gone spans into their `texts`, and
/// counts in `read` how far each span is read.
///
/// It answers whether the answer is one to the part: an item is as wide as
/// it says and lies within one span, so one of another width, one that runs
/// past the positions asked, one that holds no value, and items short of the
/// positions or past them are no answer to it.
///
/// # Errors
///
/// [`Unfinished::Uncounted`] for a value whose positions cannot be counted.
fn values_of<R>(part: &[Stretch], delivery: &Value, texts: &mut [Text], read: &mut [u64]) -> Result<bool, Unfinished<R>> {
    let Some(items) = delivery["items"].as_array() else { return Ok(false) };
    let mut items = items.iter();
    for asked in part {
        // The span's items, each a stretch of its positions, until they are
        // all read.
        let mut left = asked.width;
        while left > 0 {
            let Some(item) = items.next().filter(|item| !item["value"].is_null()) else { return Ok(false) };
            let before = texts[asked.span].positions();
            texts[asked.span].push(&item["value"])?;
            let took = texts[asked.span].positions() - before;
            if took == 0 || took > left || item["width"].as_str().and_then(|width| width.parse::<u64>().ok()) != Some(took) {
                return Ok(false);
            }
            left -= took;
        }
        read[asked.span] = asked.into + asked.width;
    }
    Ok(items.next().is_none())
}

/// Returns the text before, told from the draft's text and the gone values.
///
/// Each stretch of it is the positions of `now` it stands at, or the gone
/// span's values, in order (`Identity::sources`).
fn text_before(identity: &Identity, now: &Text, gone: &[Text]) -> Text {
    let standing = Tiles::of(now);
    let gone: Vec<Tiles<'_>> = gone.iter().map(Tiles::of).collect();
    let mut before = Text::default();
    for stretch in identity.sources() {
        match stretch.source {
            Source::Now(at) => standing.copy(at, at.saturating_add(stretch.width), &mut before),
            Source::Gone(span) => {
                if let Some(values) = gone.get(span) {
                    values.copy(1, stretch.width.saturating_add(1), &mut before);
                }
            }
        }
    }
    before
}

/// Returns a note as the answer spells it.
fn note(note: &Note) -> Value {
    let lines = |kind: &str, before: (u64, u64), now: (u64, u64)| json!({"kind": kind, "before": [before.0, before.1], "now": [now.0, now.1]});
    match *note {
        Note::Moved { before, now } => lines("moved", before, now),
        Note::PlacedTwice { before, now } => lines("placed_twice", before, now),
        Note::Retyped { before, now } => lines("retyped", before, now),
        Note::MovedWithinLines { bytes } => json!({"kind": "moved_within_lines", "bytes": bytes.to_string()}),
    }
}

/// Makes the diff `asked` through `calls`, its two images mapped by `map`.
///
/// In order: `since` is imaged, and refused where its text would pass the
/// cap; the draft is imaged and read (`read_now`); the two images are
/// mapped, `map` called once with `since`'s and the draft's last (the
/// module doc's *The mapping*); the identity is planned over what it
/// answers, and the counts answered where they are the whole answer —
/// nothing changed, the counts alone asked, or nothing shared; the gone
/// spans are read by identity (`read_gone`); the text before is told
/// (`text_before`); and the lines are planned and their rows drawn.
/// Nothing is written.
///
/// # Errors
///
/// The board's verdict on a read, or the caller's refusal of it; `map`'s
/// refusal. Every other outcome is an [`Answer`].
pub fn diff<C: Calls>(calls: &C, asked: &Asked<'_>, map: &Mapping<'_, C::Refusal>, bounds: Bounds) -> Result<Answer, C::Refusal> {
    compared(calls, asked, None, map, bounds)
}

/// Compares the draft `doc` with itself as it stood at the position `stood`: every hunk,
/// as [`diff`] answers one, its `since` the draft too.
///
/// # Errors
///
/// [`diff`]'s; a position whose state the board does not keep is the caller's refusal of
/// the read.
pub fn diff_since<C: Calls>(calls: &C, doc: &str, stood: u64, map: &Mapping<'_, C::Refusal>, bounds: Bounds) -> Result<Answer, C::Refusal> {
    compared(calls, &Asked { now: NowSide::Doc(doc), since: doc, stat: false, hunk: 1 }, Some(stood), map, bounds)
}

/// Makes the diff `asked`, its `since` as it stands or as it stood at `stood`.
fn compared<C: Calls>(calls: &C, asked: &Asked<'_>, stood: Option<u64>, map: &Mapping<'_, C::Refusal>, bounds: Bounds) -> Result<Answer, C::Refusal> {
    let Asked { now: side, since, stat, hunk } = asked;
    let (since, stat, hunk) = (*since, *stat, *hunk);
    // The document an answer names: the draft, or — the now side given as
    // I-spans — the one document the call names, `since`.
    let doc = match side {
        NowSide::Doc(doc) => doc,
        NowSide::Ispans(_) => since,
    };
    let (before, read_at) = match image_at(calls, doc, since, stood)? {
        Ok(read) => read,
        Err(answer) => return Ok(answer),
    };
    if !stat && before.extent() > MAX_DRAFT_POSITIONS {
        return Ok(refused(doc, "too_large", json!({"what": "since", "positions": before.extent().to_string(), "cap": MAX_DRAFT_POSITIONS.to_string()})));
    }
    let read = match side {
        NowSide::Doc(doc) => read_now(calls, doc, stat)?,
        NowSide::Ispans(given) => read_ispans(calls, doc, given, stat, read_at)?,
    };
    let Now { image: now, text, as_of } = match read {
        Ok(now) => now,
        Err(answer) => return Ok(answer),
    };
    let (before, now) = map(&before, &now)?;
    let identity = match Identity::of(&before, &now) {
        Ok(identity) => identity,
        Err(Unplanned { pairs }) => return Ok(refused(doc, "too_large", json!({"what": "pairs", "pairs": pairs.to_string(), "cap": MAX_PAIRS.to_string()}))),
    };
    if identity.unchanged() {
        return Ok(Answer::data(json!({"outcome": "unchanged", "doc": doc, "since": since, "as_of": as_of})));
    }
    let mut value = counted(&identity, doc, since, as_of);
    let apart = identity.shared() == 0 && before.extent() > 0 && now.extent() > 0;
    if stat || apart {
        return Ok(Answer::data(value));
    }
    let gone = match read_gone(calls, doc, identity.gone())? {
        Ok(gone) => gone,
        Err(answer) => return Ok(answer),
    };
    let was = text_before(&identity, &text, &gone);
    if let Err(hunks) = draws(&mut value, &identity, &was, &text, hunk, bounds) {
        return Ok(refused(doc, "no_such_hunk", json!({"hunk": hunk, "count": hunks})));
    }
    Ok(Answer::data(value))
}

/// Returns what a comparison that found a change answers ahead of its lines.
fn counted(identity: &Identity, doc: &str, since: &str, as_of: u64) -> Value {
    let bytes = identity.bytes();
    json!({
        "outcome": "diffed", "doc": doc, "since": since, "as_of": as_of, "shared": identity.shared().to_string(),
        "bytes": {"new": bytes.new.to_string(), "gone": bytes.gone.to_string(), "moved": bytes.moved.to_string()},
    })
}

/// Plans the lines of `was` and `text` and writes their counts, their rows from the hunk
/// `hunk` on and what is told beside them into `value`.
///
/// # Errors
///
/// How many hunks there are, where `hunk` is past the last.
fn draws(value: &mut Value, identity: &Identity, was: &Text, text: &Text, hunk: u64, bounds: Bounds) -> Result<(), u64> {
    let plan = identity.lines(&line_table(was, false), &line_table(text, true), ROWS_CONTEXT_LINES);
    let hunks = plan.hunks.len() as u64;
    if hunk > hunks.max(1) {
        return Err(hunks);
    }
    let DiffRows { rows, masked, next_hunk } = diffed_rows(was, text, &plan, (hunk - 1) as usize, bounds);
    value["lines"] = json!({"added": plan.counts.added.to_string(), "removed": plan.counts.removed.to_string(), "moved": plan.counts.moved.to_string()});
    value["rows"] = json!(rows);
    if !plan.notes.is_empty() {
        value["notes"] = Value::Array(plan.notes.iter().map(note).collect());
    }
    if masked {
        value["masked"] = Value::Bool(true);
    }
    if let Some(next) = next_hunk {
        value["next_hunk"] = Value::from(next);
    }
    Ok(())
}

/// Compares two texts that the caller holds, every hunk, and reads nothing: each is its
/// bytes with the addresses that they are known by, a position a byte. A caller whose
/// answer has to be of the very bytes that it read asks here (CHANGE-SETS-1481).
///
/// The answer is [`diff`]'s, but that two texts which share no position have rows too,
/// and that no document and no position is named in it.
///
/// `None` where the two images make more pairs than the plan's bound, or an image is not
/// as long as its text.
#[cfg(all(feature = "merge", feature = "tree"))]
pub(crate) fn held(before: (&Image, &[u8]), now: (&Image, &[u8])) -> Option<Value> {
    if [before, now].iter().any(|(image, bytes)| image.extent() != bytes.len() as u64) {
        return None;
    }
    let identity = Identity::of(before.0, now.0).ok()?;
    let mut value = if identity.unchanged() {
        json!({"outcome": "unchanged"})
    } else {
        let [mut was, mut text] = [Text::default(), Text::default()];
        was.text(before.1);
        text.text(now.1);
        let mut value = counted(&identity, "", "", 0);
        draws(&mut value, &identity, &was, &text, 1, Bounds::NONE).ok()?;
        value
    };
    for none in ["doc", "since", "as_of"] {
        value.as_object_mut()?.remove(none);
    }
    Some(value)
}

#[cfg(test)]
mod tests;
