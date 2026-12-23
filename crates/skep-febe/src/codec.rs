//! The wire codec seam.
//!
//! The byte format is fixed by no source note (Open build decision 1): the
//! transport supplies the one concrete impl; M10 fixes only the typed
//! [`Request`]/[`Response`]/[`Rejection`] targets, and the rejection a frame
//! that never parsed is given ([`Rejection::unparseable`]).

use std::fmt;

use crate::reject::{FaultSite, RejectCode, Rejection};
use crate::request::{OpKind, Request};
use crate::response::Response;

/// The transport's codec (builder supplies one concrete impl).
///
/// A [`Codec::parse`] failure never reaches `OperationSurface::execute`
/// (which takes an already-parsed [`Request`]), so it has no `Op` and no
/// `OpKind` from `Op::kind()`. The transport surfaces it through M10's
/// never-silent model by wrapping [`Rejection::unparseable`] in
/// `Response::Rejected` and marshaling that via [`Codec::marshal`] — the one
/// never-silent obligation outside M10's exhaustive-dispatch enforcement
/// (Invariants). The classification is M10's either way: the constructor
/// applies the same code and disposition table every other rejection goes
/// through.
///
/// [`Rejection::unparseable`]: crate::Rejection::unparseable
///
/// A marshaled frame carries **no correlation id** (§8). Pairing a reply with
/// its in-flight request is the transport's, by whatever its own envelope
/// carries — never by the request's [`ReqId`], which is an optional
/// idempotency key ([`Request::id`]) and is absent from most requests.
///
/// [`ReqId`]: crate::ReqId
/// [`Request::id`]: crate::Request::id
pub trait Codec {
    /// Parses one wire frame into a [`Request`] — `Op`, id and attestation.
    ///
    /// **The implementer owes the request's size.** Bar two, M10 measures no
    /// field of the [`Op`] it is handed: `values`, `specs`, `cuts`, `regions`,
    /// `rho1`/`rho2`, `to`, `n`, the shot's `ispans` — each ispan's `origin`,
    /// `i_start` and `width` — and its `base`'s `extent`, and every tumbler's
    /// components and magnitudes reach the owning store as presented. The two
    /// received lists M10 measures are EDITLINK's address-form type slot, held
    /// to M7's span budget before it is encoded, and RETRIEVEI's `spans`,
    /// whose widths are summed against the delivery budget before the first
    /// address is expanded; beyond them M10 measures only the successor slots
    /// it resolves for itself, against M7's per-slot budget, the spans a
    /// slot keeps. So this parser
    /// is the only bound on how large a request may be, and a costed frame — a
    /// maximal COMPARE, an `insert` whose values outrun the transaction budget
    /// — reaches the store exactly as it arrives.
    ///
    /// **For some operations, bounding the request's size does not bound its
    /// work.** Three shapes break the correspondence between a frame's size
    /// and its cost, each in its own way, and a transport author should know
    /// them before relying on the paragraph above.
    ///
    /// [`Op::Publish`]'s existence check probes every distinct address the
    /// supplied ispans name, once — their I-extents merged first — stopping
    /// only at the first one M4 does not hold, so over the by-reference ispans
    /// the quantity is the union they name: the stored content the request
    /// points at, and not its repetition of it. A per-array cap on `ispans`
    /// bounds how many extents that union merges, not how far each reaches,
    /// and a per-number digit cap bounds how many digits a `width` is written
    /// with, not how far it walks — one ispan of eighteen digits outruns any
    /// content a store will ever hold. None of M5's own budgets caps it
    /// either: `TooManyValues` holds the draft-native ispans' distinct
    /// positions and the units they are staged as, and `TooManyIspans` counts
    /// placed ispans, so the by-reference walk falls between them. M5
    /// prices the walk and names this layer as the owner of the number:
    /// `Vstream::publish`'s cost paragraph ends by calling the size of the
    /// union the by-reference ispans name one of "the numbers a route that
    /// carries this op owes". It is spent inside the write transaction, under
    /// M2's applier lock, so it is paid by every other writer in the engine
    /// and not by the caller alone. A parser that means to bound it caps the
    /// ispans' widths, summed, here; nothing downstream of this parser does.
    ///
    /// [`Op::RetrieveV`] delivers every active V-position of every ispan it
    /// names — an item per atom or link position, one per maximal run of
    /// single-byte positions, counted at its width, and one per withheld ispan
    /// — and a document's V-extent is virtual: M5 caps the ispans one placing
    /// request places (`MAX_PLACED_ISPANS`) and caps no position count, so a
    /// `copy` transcluding a document's whole extent onto its own tail
    /// doubles that extent for one request's cost. The quantity is therefore
    /// `Σᵢ |specᵢ's span ∩ the arranged extent|`, set by stored state a prior
    /// request grew geometrically rather than by this request's size — so a
    /// cap on `specs` bounds the multiplier and leaves the per-spec term, and
    /// a single spec naming one document names a delivery no field of the
    /// frame prices. M6 holds it: the delivery is refused past
    /// `skep_retrieval::MAX_DELIVERY_ITEMS` items as it is produced, before
    /// the first address past the budget is expanded
    /// (`RejectCode::TooManyItems`); reaching a spec's span is a descent of
    /// its document's ispan-list, which no budget prices. Nor is what the
    /// items render to left to this layer, though one long value placed at
    /// many positions multiplies it: M10 weighs each item before the delivery
    /// keeps it and refuses the delivery whole past
    /// [`Response::MAX_ANSWER_BYTES`], but for its first position. What that
    /// leaves the transport is what it owes the weight
    /// ([`Response::weight`]): no wider a frame, and a value in no more
    /// characters a byte.
    ///
    /// [`Op::LineNumbers`] walks every content ispan of the document it names,
    /// whatever its two lists hold, and asks M4 two counts an ispan: a cost set
    /// by the document's fragmentation, stored state the frame does not
    /// show. M6 holds that walk to its walk budget
    /// (`RejectCode::TooManyItems`). What is left to this layer is the two
    /// lists: each is answered entry for entry and costs one more read of
    /// M4 an entry, so a per-array cap bounds the request and the answer
    /// together.
    ///
    /// The FTT descriptor family ([`Op::FindLinksFtt`] and its two siblings)
    /// has no field to cap. A four-set of `Any` slots constrains nothing M7
    /// can index, so [`Op::FindLinksFtt`] and [`Op::CountFtt`] walk every
    /// active link of every home the reader may read, the first
    /// materializing an address a link: the frame is minimal and uniform
    /// and its cost is wholly stored state. M7 and M8 each document and
    /// accept that walk, so a parser is not being asked to refuse it — only
    /// to know that for this shape it has nothing to measure. Paging does
    /// avoid it: a [`Op::WindowFtt`] page reads the homes it passes — an
    /// address a link-holding home of the candidate set, named whole each
    /// page — and of the links only its own, from the cursor on, a home
    /// under no link-slot constraint read as its key range and no further.
    /// Where a link slot is constrained a page looks at every hit of its
    /// home on the driving slot, a comparison apiece, and holds its own
    /// links alone. The response is what a transport can still bound:
    /// `find_links_ftt` returns the whole matched set where `window_ftt`
    /// pages it.
    ///
    /// [`Op::UniversalGrants`] has that shape unconditionally. It takes no
    /// argument at all, so its frame is the bare op name, and its cost for a
    /// bound principal is the grant fold's live universal index — whose size
    /// the depositors choose, and which grows with the store — times one
    /// registry walk per stored row, the ω compare the narrowing makes. Nor
    /// has it a paged form: the whole covered set comes back in one response,
    /// which is the one thing about it a transport can bound.
    ///
    /// Shape is not the implementer's: `Address`, `Span` and `Tumbler`
    /// validate in their own constructors (and re-enter them on deserialize),
    /// so a parsed argument is well formed by construction and no dispatch arm
    /// re-checks it.
    ///
    /// A [`Request`]'s `id` past [`MAX_REQ_ID_BYTES`] is accepted and simply
    /// not memoized, so a retry re-executes and the client is never told. A
    /// parser that wants it told refuses the id here.
    ///
    /// The production instance (skepd's `JsonCodec`) enforces a per-array
    /// element cap, a per-`insert` minted-value cap, a digit cap per decimal
    /// number and a component cap per tumbler. Those numbers are the
    /// transport's, not M10 policy: a transport with a different frame budget
    /// owes its own.
    ///
    /// **And the component cap prices what M7 stores.** M7's per-slot budget
    /// is a count — spans kept — while a span's live size is set
    /// by its two tumblers' component counts: order half a kilobyte at eight
    /// components, ~16–20 KB at 256. A slot M7 accepts is stored, so this
    /// parser's cap on one tumbler's components multiplies the permanent cost
    /// of every link: at 256 components a slot at budget is ~70 MB live and
    /// ~2 MB journaled, and an [`Op::MakeLink`] of three address-form slots —
    /// names the frame carries itself — stores up to ~200 MB from a ~6 MB
    /// frame, inside M2's per-transaction budget. A resolved slot reaches that
    /// depth without naming it: M5 mints a daughter chain one component per
    /// [`Op::Publish`], bounded only by how deep a base this parser lets a
    /// request name.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] for a frame that is no [`Request`] — an
    /// unknown op or a bad argument encoding — and for any frame past a cap
    /// the implementer enforces.
    ///
    /// [`Op`]: crate::Op
    /// [`Op::MakeLink`]: crate::Op::MakeLink
    /// [`Op::Publish`]: crate::Op::Publish
    /// [`Op::RetrieveV`]: crate::Op::RetrieveV
    /// [`Op::LineNumbers`]: crate::Op::LineNumbers
    /// [`Op::FindLinksFtt`]: crate::Op::FindLinksFtt
    /// [`Op::CountFtt`]: crate::Op::CountFtt
    /// [`Op::WindowFtt`]: crate::Op::WindowFtt
    /// [`Op::UniversalGrants`]: crate::Op::UniversalGrants
    /// [`MAX_REQ_ID_BYTES`]: crate::MAX_REQ_ID_BYTES
    fn parse(&self, frame: &[u8]) -> Result<Request, ParseError>;
    /// Marshals a typed response into wire bytes.
    ///
    /// Total by signature: there is no failure channel, so the implementer
    /// must be able to encode every [`Response`], every `Rejected` among them.
    /// The never-silent contract rests on that totality — an answer M10
    /// produced and the codec cannot render is a silence.
    fn marshal(&self, resp: &Response) -> Vec<u8>;
}

/// A frame that failed to parse.
///
/// The failure is an unknown op, a bad argument encoding, or a frame past a
/// cap the codec enforces. Constructed by the transport's `Codec` impl;
/// `detail` becomes the `Unparseable` rejection's own `detail`, and `site`
/// its site, where the codec localizes the failure to one entry of a list
/// the request carries — a `publish`'s `places`, whose shape is the codec's
/// to refuse entry by entry (`site.index` the entry); `None` for every
/// other failure, as every unparseable frame carried before the member.
///
/// A std error, as a [`Rejection`] is, so the transport author writing the
/// one required [`Codec`] impl can `unwrap`, `expect`, `?` it into a boxed
/// error, and log it with `{}` — the ordinary handling of a parse failure,
/// none of which is available to a bare struct. A value besides, with the
/// workspace's value derives: [`Rejection::unparseable`] consumes one, so a
/// transport that also logs its failure needs to keep a copy, and a codec
/// test comparing an observed failure against an expected one needs to
/// compare them.
///
/// [`Rejection::unparseable`]: crate::Rejection::unparseable
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Optional human-readable cause for the `Unparseable` rejection.
    pub detail: Option<String>,
    /// Where in the request the failure landed, where the codec says.
    pub site: Option<FaultSite>,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(d) => write!(f, "unparseable frame: {d}"),
            None => f.write_str("unparseable frame"),
        }
    }
}

/// Has no `source`: the codec's own cause arrives as `detail` text.
///
/// That is because the byte format — and so the type of anything that failed
/// inside it — is the transport's, not M10's.
impl std::error::Error for ParseError {}

impl Rejection {
    /// Returns the rejection for a frame that never parsed into an [`Op`].
    ///
    /// It is the one rejection M10 cannot raise for itself, since
    /// [`OperationSurface::execute`] takes an already-parsed [`Request`] and
    /// so has no `Op` and no `OpKind` from `Op::kind()`. The transport's
    /// [`Codec`] impl calls this on its own `parse` failure and marshals the
    /// result like any other response, which is how a malformed frame still
    /// gets exactly one answer (Invariants, never-silent).
    ///
    /// Classification stays M10's: the code is `Malformed` and the
    /// disposition is whatever the table says `Malformed` disposes to, so an
    /// unparseable frame is advised exactly as every other `Malformed` is.
    /// `e.detail` rides through as the message, and `e.site` as the site —
    /// the one entry of a request's list the codec localized the failure to,
    /// where it did.
    ///
    /// [`Op`]: crate::Op
    /// [`Codec`]: crate::Codec
    /// [`OperationSurface::execute`]: crate::OperationSurface::execute
    /// [`Request`]: crate::Request
    pub fn unparseable(e: ParseError) -> Rejection {
        let r = Rejection::classified(OpKind::Unparseable, RejectCode::Malformed, e.site);
        match e.detail {
            Some(d) => r.with_detail(d),
            None => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parse-failure rejection is classified as any other `Malformed` is.
    ///
    /// It goes through the same table, and carries the codec's cause when it
    /// has one, and the codec's site — the entry of a request's list the
    /// failure is localized to — when it names one.
    #[test]
    fn an_unparseable_frame_is_classified_by_the_same_table() {
        let rej =
            Rejection::unparseable(ParseError { detail: Some("unknown op".into()), site: None });
        assert_eq!(rej.op, OpKind::Unparseable);
        assert_eq!(rej.code, RejectCode::Malformed);
        assert_eq!(rej.disposition, RejectCode::Malformed.disposition());
        assert_eq!(rej.detail.as_deref(), Some("unknown op"));
        assert!(rej.site.is_none());
        let bare = Rejection::unparseable(ParseError { detail: None, site: None });
        assert!(bare.detail.is_none());
        let sited = Rejection::unparseable(ParseError {
            detail: Some("field 'places': [2]: a place belongs to a draft-native ispan".into()),
            site: Some(FaultSite { index: Some(2), ..FaultSite::default() }),
        });
        assert_eq!(sited.code, RejectCode::Malformed);
        assert_eq!(sited.site.expect("the entry rides the site").index, Some(2));
    }

    /// A parse failure is a std error, as a rejection is.
    ///
    /// It is boxable as `Box<dyn Error + Send + Sync>` (C-GOOD-ERR), and
    /// rendered with the codec's cause when it has one.
    #[test]
    fn a_parse_error_is_a_std_error() {
        fn boxed(
            e: impl std::error::Error + Send + Sync + 'static,
        ) -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(e)
        }

        let e = ParseError { detail: Some("unknown op".into()), site: None };
        assert!(e.to_string().contains("unknown op"));
        assert_eq!(boxed(e).to_string(), "unparseable frame: unknown op");
        assert_eq!(ParseError { detail: None, site: None }.to_string(), "unparseable frame");
    }
}
