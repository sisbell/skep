//! A landing's request and the board's word on it, as JSON.
//!
//! The request is one frame: the tree, `parts`, the list of what the landing
//! makes, in order, and the flag `allow_older_seal`, by which the lander asks
//! not to be held to the newest version of what was sealed (CHANGE-SETS-1561).
//! Only a request with that flag can get the member `newer_seal` in its
//! answer, so a client that knows neither meets nothing new.
//!
//! A part says by `make` what it is. Where it leads to what an earlier part
//! makes, it names that part by its place in the list, `{"part": n}`, counted
//! from 0 (CHANGE-SETS-1331). Of a new file that is its first version, and
//! `{"document": n}` is its document. The question
//! what a landing would make and the write that makes it are one frame under
//! two names, `land_preview` and `land`; the write carries its signature beside
//! it. So [`p_landing`] is the one parse for both.
//!
//! **What the parse refuses is form alone.** A place that leads nowhere, a
//! second version of one file and every other fault of a landing are told by
//! its steps (`skep_engine::landing`), once it is known who asks and what has
//! moved. No list of a landing has a cap here: the request's own bytes bound
//! them (CHANGE-SETS-1355), and what one part alone may hold is told with its
//! limit by the price.
//!
//! **The answer** is written by [`landing_reply`]. [`answer_bytes`] holds the
//! size of each thing that it writes, for the price that is made ahead of the
//! work; a test holds the two together.

use serde_json::{Map, Value};
use skep_address::{Address, Span};
use skep_arrangement::{Base, Shot};
use skep_engine::landing::{End, Foretold, Landing, Moved, Named, NewLink, Part, Words};
use skep_febe::{Disposition, OpKind, Rejection, SlotArg};
use skep_kernel::Seq;
use skep_retrieval::DeliveryItem;
use skep_util::json::obj;

use super::marshal::{disposition_name, each_item, j_addr, j_endset, j_nat, j_rejection_pairs, j_seq, j_usize, op_name};
use super::{
    asked_ispan_extent, field, indexed, DaemonOp, p_addr, p_asked_ispan, p_each, p_nat, p_obj, p_shot_ispan, p_str,
    p_stretch, p_u64, to_bytes, Fields, PErr, PResult, Refusal,
};

/// The name of the question what a landing would make.
pub(super) const LAND_PREVIEW: &str = "land_preview";
/// The name of the write that makes one (CHANGE-SETS-1414).
pub(super) const LAND: &str = "land";

/// Parses the frame that asks what a landing would make.
///
/// It takes the optional idempotency `id`, accepted and dropped as at every
/// read, and no signature: an `attest` is an unknown field here.
///
/// # Errors
///
/// A [`Refusal`] where the frame is no object, a member is missing, refused
/// or unknown; it names the part where one is at fault.
pub(super) fn parse_land_preview(v: Value) -> Result<Landing, Refusal> {
    let Value::Object(m) = v else {
        return Err(PErr("request frame must be a JSON object".into()).into());
    };
    let mut fields = Fields(m);
    let _ = fields.string("op")?;
    let _ = fields.req_id()?;
    let landing = p_landing(&mut fields)?;
    fields.finish()?;
    Ok(landing)
}

/// Parses the frame that asks for a landing to be written.
///
/// It is the question's frame with two members that count here: the
/// idempotency `id`, and the `attest`, which is taken as it is presented and
/// verified by nobody yet. One that is missing is told later, once it is known
/// who asks and that nothing has moved.
///
/// # Errors
///
/// As [`parse_land_preview`]'s, and for an `attest` that is none.
pub(super) fn parse_land(v: Value) -> Result<DaemonOp, Refusal> {
    let Value::Object(m) = v else {
        return Err(PErr("request frame must be a JSON object".into()).into());
    };
    let mut fields = Fields(m);
    let _ = fields.string("op")?;
    let id = fields.req_id()?;
    let presented = fields.presented()?;
    let landing = Box::new(p_landing(&mut fields)?);
    fields.finish()?;
    Ok(DaemonOp::Land { landing, id, presented })
}

/// Takes a landing's own members: `tree`, `parts`, and the flag
/// `allow_older_seal`, which is unset where it is absent, `null` or `false`.
fn p_landing(fields: &mut Fields) -> Result<Landing, Refusal> {
    let tree = fields.addr("tree")?;
    let parts = fields.take("parts")?;
    let allow_older_seal = fields.flag("allow_older_seal")?;
    Ok(Landing { tree, parts: indexed(&parts, "parts", p_part)?, allow_older_seal })
}

/// Parses one part by its `make`.
fn p_part(v: &Value) -> PResult<Part> {
    let make = v.as_object().and_then(|m| m.get("make")).ok_or_else(|| PErr("missing field 'make'".into()))?;
    match p_str(make)? {
        "record" => {
            let m = p_obj(v, &["draft", "ispans", "make"])?;
            let draft = field(m, "draft", p_addr)?;
            // The record's words are taken from the draft, which this is no
            // publication of: its recorded base stands.
            Ok(Part::Record(Shot { base: None, draft: Some(draft), keep_base: true, ..p_change(m)? }))
        }
        "links_document" => p_obj(v, &["make"]).map(|_| Part::LinksDocument),
        "version" => {
            let m = p_obj(v, &["base", "base_extent", "doc", "ispans", "make", "stretches"])?;
            let doc = field(m, "doc", p_addr)?;
            // One with no base is told as a landing's fault, by its part.
            let base = match m.get("base") {
                None => None,
                Some(member) => Some(Base {
                    member: p_addr(member).map_err(|e| PErr(format!("base: {e}")))?,
                    extent: field(m, "base_extent", p_nat)?,
                }),
            };
            Ok(Part::Version { doc, shot: Shot { base, ..p_change(m)? } })
        }
        "link" => {
            let m = p_obj(v, &["from", "home", "make", "replaces", "to", "ty"])?;
            let replaces = match m.get("replaces") {
                None => None,
                Some(state) => Some(p_addr(state).map_err(|e| PErr(format!("replaces: {e}")))?),
            };
            Ok(Part::Link(NewLink {
                home: field(m, "home", p_named)?,
                from: field(m, "from", p_end)?,
                to: field(m, "to", p_end)?,
                ty: field(m, "ty", p_type)?,
                replaces,
            }))
        }
        "file" => {
            let m = p_obj(v, &["ispans", "make"])?;
            // One with no list of words is told as a landing's fault, by its
            // part: an empty file says so with an empty list.
            Ok(Part::NewFile(if m.contains_key("ispans") { Some(p_change(m)?) } else { None }))
        }
        _ => Err(PErr("field 'make': expected 'record', 'links_document', 'version', 'link' or 'file'".into())),
    }
}

/// Parses what a version places, its `ispans` and `stretches`.
fn p_change(m: &Map<String, Value>) -> PResult<Shot> {
    let stretches = match m.get("stretches") {
        None => Vec::new(),
        Some(v) => p_each(v, p_stretch).map_err(|e| PErr(format!("stretches: {e}")))?,
    };
    let ispans = field(m, "ispans", |v| p_each(v, p_shot_ispan))?;
    Ok(Shot { base: None, draft: None, also: Vec::new(), keep_base: false, ispans, stretches })
}

/// Parses an address, `{"part": n}`, or `{"document": n}`.
fn p_named(v: &Value) -> PResult<Named> {
    if v.is_object() {
        let m = p_obj(v, &["document", "part"])?;
        return match (m.get("document"), m.get("part")) {
            (Some(_), Some(_)) => Err(PErr("expected one of 'part' and 'document'".into())),
            (Some(_), None) => field(m, "document", p_place).map(Named::Document),
            (None, _) => field(m, "part", p_place).map(Named::Part),
        };
    }
    p_addr(v).map(Named::Address)
}

/// Parses a place. One past what a machine word holds is read as the largest
/// one, at which no request has a part.
fn p_place(v: &Value) -> PResult<usize> {
    p_u64(v).map(|place| usize::try_from(place).unwrap_or(usize::MAX))
}

/// Parses one end of a link: `{"addrs": [...]}`, each an address or a place;
/// `{"spans": [...]}`, words that stand; or `{"words": {"part": n, "spans":
/// [{"ordinal", "width"}]}}`, words of the record.
fn p_end(v: &Value) -> PResult<End> {
    let m = p_obj(v, &["addrs", "spans", "words"])?;
    match (m.get("addrs"), m.get("spans"), m.get("words")) {
        (Some(named), None, None) => {
            p_each(named, p_named).map(End::Named).map_err(|e| PErr(format!("addrs: {e}")))
        }
        (None, Some(spans), None) => p_stood(spans).map(End::Spans),
        (None, None, Some(words)) => {
            let m = p_obj(words, &["part", "spans"])?;
            let spans = field(m, "spans", |v| {
                p_each(v, |v| {
                    let m = p_obj(v, &["ordinal", "width"])?;
                    // A stretch past what a word holds lies in no record.
                    let bounded = |v: &Value| p_nat(v).map(|n| u64::try_from(&n).unwrap_or(u64::MAX));
                    Ok((field(m, "ordinal", bounded)?, field(m, "width", bounded)?))
                })
            })?;
            Ok(End::Words { part: field(m, "part", p_place)?, spans })
        }
        _ => Err(PErr("expected exactly one of 'addrs', 'spans' or 'words'".into())),
    }
}

/// Parses a type slot: addresses or words that stand, and no place.
fn p_type(v: &Value) -> PResult<SlotArg> {
    let m = p_obj(v, &["addrs", "spans"])?;
    match (m.get("addrs"), m.get("spans")) {
        (Some(types), None) => p_each(types, p_addr).map(SlotArg::Addrs).map_err(|e| PErr(format!("addrs: {e}"))),
        (None, Some(spans)) => p_stood(spans).map(SlotArg::Spans),
        _ => Err(PErr("expected exactly one of 'addrs' or 'spans'".into())),
    }
}

fn p_stood(v: &Value) -> PResult<Vec<Span>> {
    p_each(v, |v| asked_ispan_extent(&p_asked_ispan(v)?)).map_err(|e| PErr(format!("spans: {e}")))
}

/// Marshals the board's word on a landing: all that it would make, as of the
/// position that it was worked out over, and the newer seal where one stands.
pub fn landing_reply(as_of: Seq, word: &Foretold) -> Vec<u8> {
    let list = |items: Vec<Value>| Value::Array(items);
    let ispans = |ispans: &[skep_arrangement::Ispan]| {
        list(ispans.iter().map(|i| obj(vec![("i_start", j_addr(i.i_start())), ("width", j_nat(i.width()))])).collect())
    };
    let documents = word.documents.iter().map(|(part, doc)| obj(vec![("part", j_usize(*part)), ("doc", j_addr(doc))]));
    let versions = word.versions.iter().map(|v| {
        let changes = v.changes.iter().map(|c| obj(vec![("at", j_nat(&c.at)), ("ispans", ispans(&c.ispans))]));
        obj(vec![
            ("part", j_usize(v.part)),
            ("doc", j_addr(&v.doc)),
            ("version", j_addr(&v.version)),
            ("base", v.base.as_ref().map_or(Value::Null, j_addr)),
            ("extent", j_nat(&v.extent)),
            ("changes", list(changes.collect())),
        ])
    });
    let record = &word.record;
    let words = record.words.iter().map(|(ispan, words)| {
        let items: Vec<DeliveryItem> = words
            .iter()
            .map(|words| match words {
                Words::Bytes(bytes) => DeliveryItem::Bytes(bytes.clone()),
                Words::Value(value) => DeliveryItem::Content(value.clone()),
            })
            .collect();
        let mut rendered = Vec::new();
        each_item(&items, &mut |item| rendered.push(item));
        obj(vec![
            ("i_start", j_addr(ispan.i_start())),
            ("width", j_nat(ispan.width())),
            ("items", list(rendered)),
        ])
    });
    let links = word.links.iter().map(|l| {
        let home = skep_address::document_of(&l.address).expect("a link stands in a document");
        obj(vec![
            ("part", j_usize(l.part)),
            ("a", j_addr(&l.address)),
            ("home", j_addr(&home)),
            ("from", j_endset(l.link.from_slot())),
            ("to", j_endset(l.link.to_slot())),
            ("ty", j_endset(l.link.type_slot())),
        ])
    });
    let mut pairs = vec![
        ("resp", Value::String(LAND_PREVIEW.into())),
        ("as_of", j_seq(as_of)),
        ("documents", list(documents.collect())),
        ("versions", list(versions.collect())),
        (
            "record",
            obj(vec![
                ("part", j_usize(record.part)),
                ("doc", j_addr(&record.doc)),
                ("version", j_addr(&record.version)),
                ("words", list(words.collect())),
            ]),
        ),
        ("links", list(links.collect())),
        (
            "draft",
            obj(vec![("doc", j_addr(&word.draft)), ("links", j_usize(word.draft_links))]),
        ),
    ];
    pairs.extend(word.newer_seal.as_ref().map(|newer| ("newer_seal", j_addr(newer))));
    to_bytes(&obj(pairs))
}

/// The most bytes that each thing takes in [`landing_reply`]'s answer.
///
/// Each figure is the thing's own frame, with a comma behind it and with every
/// number in it at twenty digits, and takes the length of the longest text
/// that an address in it can have.
pub(crate) mod answer_bytes {
    /// A number's most digits.
    const DIGITS: u64 = 20;

    /// The answer around its lists, with the draft and the record's frame,
    /// each address at `longest`.
    pub(crate) const fn frame(longest: u64) -> u64 {
        220 + 4 * DIGITS + 3 * longest
    }

    /// The member `newer_seal`, its address `longest` long.
    pub(crate) const fn newer_seal(longest: u64) -> u64 {
        18 + longest
    }

    /// An entry of `documents`.
    pub(crate) const fn document(longest: u64) -> u64 {
        20 + DIGITS + longest
    }

    /// An entry of `versions` with none of its changes.
    pub(crate) const fn version(longest: u64) -> u64 {
        75 + 2 * DIGITS + 3 * longest
    }

    /// One change of a version, or one run of the record's words, with
    /// nothing in it.
    pub(crate) const fn change(longest: u64) -> u64 {
        45 + 2 * DIGITS + longest
    }

    /// One run of addresses.
    pub(crate) const fn ispan(longest: u64) -> u64 {
        27 + DIGITS + longest
    }

    /// `units` of the record's words, a run of text or a value each, that
    /// hold `bytes`: six for each byte of text, as a JSON string writes the
    /// worst of them.
    pub(crate) const fn words(units: u64, bytes: u64) -> u64 {
        units.saturating_mul(16).saturating_add(bytes.saturating_mul(6))
    }

    /// An entry of `links` with nothing in its ends, its home's text `home`
    /// long.
    pub(crate) const fn link(home: u64) -> u64 {
        60 + 2 * DIGITS + 5 + 2 * home
    }

    /// One span of a link's end, by the length of its start's text and its
    /// width's.
    pub(crate) const fn span(start: u64, width: u64) -> u64 {
        24 + start + width
    }
}

/// One of a landing's figures beside its limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measured {
    /// The figure's name.
    pub figure: &'static str,
    /// The part that it is of, where it counts for one alone.
    pub part: Option<usize>,
    /// The figure.
    pub value: u64,
    /// The most that it may be.
    pub limit: u64,
    /// Whether it is reckoned, and never too little, or counted.
    pub reckoned: bool,
}

/// Marshals the refusal of a landing that passes a limit, each that it passes
/// with the figure, the limit and by how much.
pub fn landing_over_budget_reply(kind: OpKind, over: &[Measured]) -> Vec<u8> {
    let over = over.iter().map(|m| {
        let mut pairs = vec![
            ("figure", Value::String(m.figure.into())),
            ("value", Value::from(m.value)),
            ("limit", Value::from(m.limit)),
            ("over", Value::from(m.value.saturating_sub(m.limit))),
            ("reckoned", Value::Bool(m.reckoned)),
        ];
        pairs.extend(m.part.map(|part| ("part", j_usize(part))));
        obj(pairs)
    });
    landing_rejected(kind, "landing_over_budget", vec![("over", Value::Array(over.collect()))])
}

/// Marshals the refusal of a landing whose request is at fault, by the
/// fault's name and the part.
pub fn landing_refused_reply(kind: OpKind, part: Option<usize>, fault: &'static str) -> Vec<u8> {
    let mut pairs = vec![("detail", Value::String(fault.into()))];
    pairs.extend(part.map(|part| ("part", j_usize(part))));
    landing_rejected(kind, "landing_refused", pairs)
}

/// Marshals the refusal of a landing over something that has moved: each that
/// has, by its newest address, or `null` where there is none.
pub fn landing_moved_reply(kind: OpKind, moved: &Moved) -> Vec<u8> {
    let newest = |a: &Option<Address>| a.as_ref().map_or(Value::Null, j_addr);
    let mut pairs = Vec::new();
    pairs.extend(moved.state.as_ref().map(|state| ("state", newest(state))));
    pairs.extend(moved.sealed.as_ref().map(|sealed| ("sealed", newest(sealed))));
    if !moved.files.is_empty() {
        let files = moved.files.iter().map(|(part, doc, version)| {
            obj(vec![("part", j_usize(*part)), ("doc", j_addr(doc)), ("newest", newest(version))])
        });
        pairs.push(("files", Value::Array(files.collect())));
    }
    landing_rejected(kind, "landing_moved", vec![("moved", obj(pairs))])
}

/// Marshals another write's own refusal, as a landing's part met it: that
/// write's code, with the part beside it.
pub fn landing_part_refused_reply(part: Option<usize>, rejection: &Rejection) -> Vec<u8> {
    let mut pairs = j_rejection_pairs(rejection);
    pairs.extend(part.map(|part| ("part", j_usize(part))));
    to_bytes(&obj(pairs))
}

/// Each of a landing's own refusals is permanent: the same request is refused
/// again. `kind` is the word or the write, as it was asked.
fn landing_rejected(kind: OpKind, code: &'static str, more: Vec<(&'static str, Value)>) -> Vec<u8> {
    let mut pairs = vec![
        ("resp", Value::String("rejected".into())),
        ("op", Value::String(op_name(kind).into())),
        ("code", Value::String(code.into())),
        ("disposition", Value::String(disposition_name(Disposition::Permanent).into())),
    ];
    pairs.extend(more);
    to_bytes(&obj(pairs))
}

#[cfg(test)]
mod tests;
